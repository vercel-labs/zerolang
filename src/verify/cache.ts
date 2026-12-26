/**
 * Authenticated, capability-scoped, bounded disk cache for read-only verification.
 *
 * Security & soundness invariants:
 * - Mandatory HMAC-SHA256 per entry keyed by `~/.zerolang/cache-key` (no unsigned mode).
 *   Tampered, malformed, or wrong-key files are discarded as empty and never merged or re-signed.
 * - Capability-scoped allowlist: only `verify`, `verify-leaf`, `verify-elf`, and `verify-wasm-leaf`
 *   may construct a `VerifyCacheCapability`. All sealing, mutation, test, run, and audit commands
 *   pass `cache: null` and perform zero cache reads or writes.
 * - Hard bypasses (`--full`, `ZERO_NO_CACHE=1`, `ZERO_IR_SHADOW=1`, `ZERO_CACHE_MAX_KB=0`,
 *   or `waived: true` on a lookup/store) always bypass the cache and cannot be overridden.
 * - Off by default on Windows and in uncompiled Node dev checkouts (`VERIFIER_BUILD_FINGERPRINT === null`)
 *   unless explicitly opted in with `ZERO_NO_CACHE=0` and an isolated `--cache-dir`.
 * - Bounded at 512 KiB by default (`ZERO_CACHE_MAX_KB` 64..4096, hard max 4 MiB; oldest-first FIFO
 *   eviction down to 85% of cap); pure hits perform zero disk writes.
 */
import { createHash, createHmac, timingSafeEqual } from "node:crypto";
import { join, resolve } from "node:path";

import { asArr, asObj, asSafeInt, asString, objGet, parseJson } from "../catalog/json.ts";
import { VERIFIER_BUILD_FINGERPRINT } from "./build-fingerprint.ts";
import {
  CACHE_DIR_ENV,
  VERIFY_CACHE_FILENAME,
  defaultVerifyCacheDir,
  ensureSafePrivateDir,
  findEnclosingGitRoot,
  isPathInsideBlockedRoots,
  openVerifyCacheKey,
  readSafePrivateFile,
  readVerifyCacheKey,
  withVerifyCacheLock,
  writeSafeCacheAtomically,
} from "./safe-cache-io.ts";

export const VERIFY_CACHE_SCHEMA = "zerolang-verify-cache-v3";
export const NO_CACHE_ENV = "ZERO_NO_CACHE";
export const CACHE_MAX_KB_ENV = "ZERO_CACHE_MAX_KB";
export const IR_SHADOW_ENV = "ZERO_IR_SHADOW";

export const DEFAULT_VERIFY_CACHE_MAX_KB = 512;
export const MIN_VERIFY_CACHE_MAX_KB = 64;
export const MAX_VERIFY_CACHE_MAX_KB = 4096;
/** Hard upper bound on entries retained in a single run's pending write batch before FIFO trim. */
export const MAX_PENDING_WRITES_PER_RUN = 4096;
/** Lower-bound serialized JSON envelope overhead per entry (64-hex key + 64-hex mac + metadata). */
const MIN_ENTRY_OVERHEAD_BYTES = 180;

export type VerifyCacheCommand = "verify" | "verify-leaf" | "verify-elf" | "verify-wasm-leaf";
export type VerifyCacheUnit = "catalog-v1" | "leaf-v1" | "wasm-mod-v1";

export const ALLOWED_VERIFY_CACHE_COMMANDS: readonly VerifyCacheCommand[] = [
  "verify",
  "verify-leaf",
  "verify-elf",
  "verify-wasm-leaf",
];

export function isAllowedVerifyCacheCommand(cmd: string): cmd is VerifyCacheCommand {
  return (
    cmd === "verify" ||
    cmd === "verify-leaf" ||
    cmd === "verify-elf" ||
    cmd === "verify-wasm-leaf"
  );
}

export type VerifyCacheStats = {
  hits: number;
  misses: number;
  writes: number;
  bypasses: number;
  rejectedMacs: number;
  flushed: boolean;
  /** Number of entries evicted (from pendingWrites or during flush) to stay within `maxBytes`. */
  evictions: number;
  /** Total entries serialized across all `flush()` calls (bounded to surviving entries + at most 1). */
  serializedEntries: number;
  /** Total full cache-file serializations across all `flush()` calls (at most 1 per flush). */
  flushSerializations: number;
};

export type VerifyCacheAccessOptions = {
  /** When true, waivers apply so reads and writes must bypass the cache. */
  readonly waived?: boolean;
};

export type VerifyCacheEntry = {
  readonly key: string;
  readonly unit: VerifyCacheUnit;
  readonly verifier_fp: string;
  readonly gen: number;
  readonly payload: string;
  readonly mac: string;
};

export type CreateVerifyCacheOptions = {
  readonly command: string;
  readonly full?: boolean;
  readonly cacheDir?: string | null;
  readonly projectDir?: string | null;
  readonly cwd?: string;
  readonly blockedRoots?: readonly string[];
  readonly keyPathOverride?: string;
  readonly maxKbOverride?: number;
  readonly platform?: string;
  readonly env?: Readonly<Record<string, string | undefined>>;
  readonly fingerprintOverride?: string | null;
  readonly toolVersion?: string;
};

export type VerifyCacheKeyInput = {
  readonly verifierFp: string;
  readonly unit: VerifyCacheUnit;
  readonly toolVersion: string;
  readonly target: string;
  readonly optionsDigest: string;
  readonly inputDigest: string;
};

/** Computes the canonical SHA-256 verify cache key from all inputs. */
export function computeVerifyCacheKey(input: VerifyCacheKeyInput): string {
  const hash = createHash("sha256");
  hash.update("zerolang-verify-cache-key-v3\0");
  hash.update("fp:" + input.verifierFp + "\0");
  hash.update("unit:" + input.unit + "\0");
  hash.update("ver:" + input.toolVersion + "\0");
  hash.update("target:" + input.target + "\0");
  hash.update("opts:" + input.optionsDigest + "\0");
  hash.update("in:" + input.inputDigest + "\0");
  return hash.digest("hex");
}

function computeEntryMac(
  hmacKey: string,
  key: string,
  unit: VerifyCacheUnit,
  verifierFp: string,
  payload: string,
): string {
  const h = createHmac("sha256", hmacKey);
  h.update(VERIFY_CACHE_SCHEMA + "\0");
  h.update(key + "\0");
  h.update(unit + "\0");
  h.update(verifierFp + "\0");
  h.update(payload);
  return h.digest("hex");
}

function verifyEntryMac(hmacKey: string, entry: VerifyCacheEntry): boolean {
  const expected = computeEntryMac(hmacKey, entry.key, entry.unit, entry.verifier_fp, entry.payload);
  const a = Buffer.from(entry.mac, "utf8");
  const b = Buffer.from(expected, "utf8");
  if (a.length !== b.length) return false;
  return timingSafeEqual(a, b);
}

function parseMaxKb(raw: string | undefined, override: number | undefined): number {
  if (override !== undefined) {
    if (!Number.isInteger(override) || override <= 0) return 0;
    if (override < MIN_VERIFY_CACHE_MAX_KB) return MIN_VERIFY_CACHE_MAX_KB;
    if (override > MAX_VERIFY_CACHE_MAX_KB) return MAX_VERIFY_CACHE_MAX_KB;
    return override;
  }
  if (raw === undefined || raw.length === 0) return DEFAULT_VERIFY_CACHE_MAX_KB;
  if (!/^[0-9]+$/.test(raw)) return DEFAULT_VERIFY_CACHE_MAX_KB;
  const n = Number.parseInt(raw, 10);
  if (n === 0) return 0;
  if (n < MIN_VERIFY_CACHE_MAX_KB) return MIN_VERIFY_CACHE_MAX_KB;
  if (n > MAX_VERIFY_CACHE_MAX_KB) return MAX_VERIFY_CACHE_MAX_KB;
  return n;
}

function isCacheUnit(v: string): v is VerifyCacheUnit {
  return v === "catalog-v1" || v === "leaf-v1" || v === "wasm-mod-v1";
}

function parseAuthenticatedEntries(
  rawText: string,
  hmacKey: string,
): { entries: VerifyCacheEntry[]; nextGen: number; rejected: number } {
  const parsed = parseJson(rawText);
  if (!parsed.ok) return { entries: [], nextGen: 1, rejected: 1 };
  const root = asObj(parsed.value);
  if (root === null) return { entries: [], nextGen: 1, rejected: 1 };
  const schemaVal = objGet(root, "schema");
  const schemaStr = schemaVal !== null ? asString(schemaVal) : null;
  if (schemaStr !== VERIFY_CACHE_SCHEMA) {
    return { entries: [], nextGen: 1, rejected: 1 };
  }
  const entriesVal = objGet(root, "entries");
  const entriesArr = entriesVal !== null ? asArr(entriesVal) : null;
  if (entriesArr === null) {
    return { entries: [], nextGen: 1, rejected: 1 };
  }

  const valid: VerifyCacheEntry[] = [];
  let maxGen = 0;
  let rejected = 0;
  for (let i = 0; i < entriesArr.length; i++) {
    const item = asObj(entriesArr[i]!);
    if (item === null) {
      rejected += 1;
      continue;
    }
    const keyV = objGet(item, "key");
    const unitV = objGet(item, "unit");
    const fpV = objGet(item, "verifier_fp");
    const genV = objGet(item, "gen");
    const payloadV = objGet(item, "payload");
    const macV = objGet(item, "mac");

    const key = keyV !== null ? asString(keyV) : null;
    const unitRaw = unitV !== null ? asString(unitV) : null;
    const fp = fpV !== null ? asString(fpV) : null;
    const gen = genV !== null ? asSafeInt(genV) : null;
    const payload = payloadV !== null ? asString(payloadV) : null;
    const mac = macV !== null ? asString(macV) : null;

    if (
      key === null ||
      unitRaw === null ||
      !isCacheUnit(unitRaw) ||
      fp === null ||
      gen === null ||
      !Number.isInteger(gen) ||
      gen < 1 ||
      payload === null ||
      mac === null ||
      mac.length !== 64
    ) {
      rejected += 1;
      continue;
    }

    const entry: VerifyCacheEntry = {
      key,
      unit: unitRaw,
      verifier_fp: fp,
      gen,
      payload,
      mac,
    };
    if (!verifyEntryMac(hmacKey, entry)) {
      rejected += 1;
      continue;
    }
    if (gen > maxGen) maxGen = gen;
    valid.push(entry);
  }

  // If every entry failed HMAC verification on a non-empty file, treat the whole file as untrusted.
  if (entriesArr.length > 0 && valid.length === 0) {
    return { entries: [], nextGen: 1, rejected };
  }
  return { entries: valid, nextGen: maxGen + 1, rejected };
}

const CACHE_HEADER = '{"schema":' + JSON.stringify(VERIFY_CACHE_SCHEMA) + ',"entries":[';
const CACHE_FOOTER = "]}\n";
const CACHE_ENVELOPE_BYTES =
  Buffer.byteLength(CACHE_HEADER, "utf8") + Buffer.byteLength(CACHE_FOOTER, "utf8");

function serializeCacheEntry(e: VerifyCacheEntry): string {
  return (
    '{"key":' + JSON.stringify(e.key) +
    ',"unit":' + JSON.stringify(e.unit) +
    ',"verifier_fp":' + JSON.stringify(e.verifier_fp) +
    ',"gen":' + String(e.gen) +
    ',"payload":' + JSON.stringify(e.payload) +
    ',"mac":' + JSON.stringify(e.mac) + "}"
  );
}

export type EvictBudgetResult = {
  readonly buf: Buffer;
  readonly serializedEntries: number;
  readonly evicted: number;
};

/**
 * Evicts oldest entries (`gen` ascending) in a single bulk pass and serializes the cache file
 * exactly once. Walks newest-first and stops as soon as `capBytes` is exceeded so older entries
 * that cannot survive are never serialized at all; when eviction occurs, trims down to 85% of
 * `capBytes` in O(1) per dropped entry.
 */
export function evictToBudget(entries: readonly VerifyCacheEntry[], capBytes: number): EvictBudgetResult {
  // Sort oldest-first (`gen` ascending) so FIFO eviction drops oldest entries first.
  const ordered = entries.slice().sort((a, b) => a.gen - b.gen);
  const keptRev: string[] = [];
  const keptLensRev: number[] = [];
  let totalBytes = CACHE_ENVELOPE_BYTES;
  let serializedEntries = 0;
  let exceededCap = false;

  for (let i = ordered.length - 1; i >= 0; i--) {
    const e = ordered[i] as VerifyCacheEntry;
    const encoded = serializeCacheEntry(e);
    const encodedBytes = Buffer.byteLength(encoded, "utf8");
    serializedEntries += 1;
    const addBytes = keptRev.length === 0 ? encodedBytes : encodedBytes + 1;
    if (totalBytes + addBytes > capBytes) {
      exceededCap = true;
      break;
    }
    keptRev.push(encoded);
    keptLensRev.push(encodedBytes);
    totalBytes += addBytes;
  }

  if (exceededCap) {
    const targetBytes = Math.min(capBytes, Math.max(256, Math.floor(capBytes * 0.85)));
    while (keptRev.length > 0 && totalBytes > targetBytes) {
      const droppedBytes = keptLensRev.pop() as number;
      keptRev.pop();
      totalBytes -= keptRev.length === 0 ? droppedBytes : droppedBytes + 1;
    }
  }

  // Defensive guarantee: final output strictly obeys `capBytes`.
  while (keptRev.length > 0 && totalBytes > capBytes) {
    const droppedBytes = keptLensRev.pop() as number;
    keptRev.pop();
    totalBytes -= keptRev.length === 0 ? droppedBytes : droppedBytes + 1;
  }

  keptRev.reverse();
  const buf = Buffer.from(CACHE_HEADER + keptRev.join(",") + CACHE_FOOTER, "utf8");
  const evicted = ordered.length - keptRev.length;
  return { buf, serializedEntries, evicted };
}

export class VerifyCacheCapability {
  readonly command: VerifyCacheCommand;
  readonly cacheDir: string;
  readonly verifierFp: string;
  readonly toolVersion: string;
  readonly maxBytes: number;
  readonly stats: VerifyCacheStats;
  private readonly blockedRoots: readonly string[];
  private readonly keyPathOverride: string | undefined;
  private loaded: boolean = false;
  private hmacKey: string | null = null;
  private entries: Map<string, VerifyCacheEntry> = new Map<string, VerifyCacheEntry>();
  private pendingWrites: Map<string, { unit: VerifyCacheUnit; payload: string; approxBytes: number }> = new Map();
  private pendingApproxBytes: number = 0;
  private nextGen: number = 1;

  constructor(
    command: VerifyCacheCommand,
    cacheDir: string,
    verifierFp: string,
    maxBytes: number,
    blockedRoots: readonly string[],
    keyPathOverride?: string,
    toolVersion: string = "0.18.1",
  ) {
    this.command = command;
    this.cacheDir = cacheDir;
    this.verifierFp = verifierFp;
    this.toolVersion = toolVersion;
    this.maxBytes = maxBytes;
    this.blockedRoots = blockedRoots;
    this.keyPathOverride = keyPathOverride;
    this.stats = {
      hits: 0,
      misses: 0,
      writes: 0,
      bypasses: 0,
      rejectedMacs: 0,
      flushed: false,
      evictions: 0,
      serializedEntries: 0,
      flushSerializations: 0,
    };
  }

  private ensureLoaded(): void {
    if (this.loaded) return;
    this.loaded = true;

    const key = readVerifyCacheKey(this.blockedRoots, this.keyPathOverride);
    if (key === null) {
      return;
    }
    this.hmacKey = key;

    const cachePath = join(this.cacheDir, VERIFY_CACHE_FILENAME);
    const read = readSafePrivateFile(cachePath, this.maxBytes + 65536);
    if (!read.ok) {
      return;
    }
    const parsed = parseAuthenticatedEntries(read.data.toString("utf8"), key);
    this.stats.rejectedMacs += parsed.rejected;
    this.nextGen = parsed.nextGen;
    for (let i = 0; i < parsed.entries.length; i++) {
      const e = parsed.entries[i] as VerifyCacheEntry;
      this.entries.set(e.key, e);
    }
  }

  /** Looks up an authenticated entry. Returns `null` on miss, waiver bypass, or MAC failure. */
  get(key: string, unit: VerifyCacheUnit, opts?: VerifyCacheAccessOptions): string | null {
    if (opts?.waived === true) {
      this.stats.bypasses += 1;
      return null;
    }
    this.ensureLoaded();
    const pending = this.pendingWrites.get(key);
    if (pending !== undefined && pending.unit === unit) {
      this.stats.hits += 1;
      return pending.payload;
    }
    const entry = this.entries.get(key);
    if (entry === undefined || entry.unit !== unit || entry.verifier_fp !== this.verifierFp) {
      this.stats.misses += 1;
      return null;
    }
    this.stats.hits += 1;
    return entry.payload;
  }

  /** Buffers a new entry to be HMAC-signed and atomically flushed on `flush()`. */
  set(key: string, unit: VerifyCacheUnit, payload: string, opts?: VerifyCacheAccessOptions): void {
    if (opts?.waived === true) {
      this.stats.bypasses += 1;
      return;
    }
    // Reject any single entry that could never fit inside `maxBytes`.
    const payloadBytes = Buffer.byteLength(payload, "utf8");
    if (payloadBytes + 256 > this.maxBytes) {
      return;
    }
    const approxBytes = payloadBytes + MIN_ENTRY_OVERHEAD_BYTES;
    const prev = this.pendingWrites.get(key);
    if (prev !== undefined) {
      this.pendingApproxBytes -= prev.approxBytes;
      this.pendingWrites.delete(key);
    }
    this.pendingWrites.set(key, { unit, payload, approxBytes });
    this.pendingApproxBytes += approxBytes;
    this.stats.writes += 1;

    // Bound per-run pending memory & HMAC work in O(1) FIFO order so an untrusted project
    // with thousands of ranges cannot accumulate unbounded pending entries before flush().
    const pendingByteCap = this.maxBytes * 2;
    while (
      this.pendingWrites.size > 1 &&
      (this.pendingApproxBytes > pendingByteCap || this.pendingWrites.size > MAX_PENDING_WRITES_PER_RUN)
    ) {
      let dropped = false;
      for (const [oldKey, oldVal] of this.pendingWrites) {
        this.pendingWrites.delete(oldKey);
        this.pendingApproxBytes -= oldVal.approxBytes;
        this.stats.evictions += 1;
        dropped = true;
        break;
      }
      if (!dropped) break;
    }
  }

  /**
   * Commits newly buffered entries under the nonblocking lockfile.
   * Pure hits (`pendingWrites.size === 0`) perform zero disk writes.
   */
  flush(nowMs?: number): boolean {
    if (this.pendingWrites.size === 0) {
      return false;
    }
    const key =
      this.hmacKey ?? openVerifyCacheKey(this.blockedRoots, this.keyPathOverride);
    if (key === null) {
      this.pendingWrites.clear();
      this.pendingApproxBytes = 0;
      return false;
    }
    this.hmacKey = key;

    let wrote = false;
    withVerifyCacheLock(
      this.cacheDir,
      (safeDir) => {
        const merged = new Map<string, VerifyCacheEntry>();
        let gen = 1;
        const cachePath = join(safeDir, VERIFY_CACHE_FILENAME);
        const liveRead = readSafePrivateFile(cachePath, this.maxBytes + 65536);
        if (liveRead.ok) {
          const parsed = parseAuthenticatedEntries(liveRead.data.toString("utf8"), key);
          this.stats.rejectedMacs += parsed.rejected;
          // Only merge entries that verified cleanly under our HMAC key.
          for (let i = 0; i < parsed.entries.length; i++) {
            const e = parsed.entries[i] as VerifyCacheEntry;
            merged.set(e.key, e);
          }
          gen = parsed.nextGen;
        }

        for (const [k, pending] of this.pendingWrites) {
          const mac = computeEntryMac(key, k, pending.unit, this.verifierFp, pending.payload);
          const entry: VerifyCacheEntry = {
            key: k,
            unit: pending.unit,
            verifier_fp: this.verifierFp,
            gen,
            payload: pending.payload,
            mac,
          };
          gen += 1;
          merged.set(k, entry);
          this.entries.set(k, entry);
        }
        this.nextGen = gen;

        const evictedRes = evictToBudget(Array.from(merged.values()), this.maxBytes);
        this.stats.flushSerializations += 1;
        this.stats.serializedEntries += evictedRes.serializedEntries;
        this.stats.evictions += evictedRes.evicted;
        if (evictedRes.buf.length <= this.maxBytes) {
          wrote = writeSafeCacheAtomically(safeDir, evictedRes.buf);
        }
      },
      nowMs,
    );

    this.pendingWrites.clear();
    this.pendingApproxBytes = 0;
    if (wrote) {
      this.stats.flushed = true;
    }
    return wrote;
  }
}

/**
 * Constructs a `VerifyCacheCapability` for one of the 4 allowlisted read-only verify commands.
 * Returns `null` (cache disabled, fail-closed) on any non-allowlisted command, hard bypass,
 * insecure/in-repo directory, or disabled runtime/platform.
 */
export function createVerifyCacheCapability(
  opts: CreateVerifyCacheOptions,
): VerifyCacheCapability | null {
  if (!isAllowedVerifyCacheCommand(opts.command)) {
    return null;
  }
  if (opts.full === true) {
    return null;
  }

  const env = opts.env ?? process.env;
  if (env[NO_CACHE_ENV] === "1") {
    return null;
  }
  if (env[IR_SHADOW_ENV] === "1") {
    return null;
  }

  const maxKb = parseMaxKb(env[CACHE_MAX_KB_ENV], opts.maxKbOverride);
  if (maxKb <= 0) {
    return null;
  }

  const platform = opts.platform ?? process.platform;
  const explicitOptIn = env[NO_CACHE_ENV] === "0";
  const explicitDir =
    opts.cacheDir !== undefined && opts.cacheDir !== null && opts.cacheDir.length > 0
      ? opts.cacheDir
      : env[CACHE_DIR_ENV] !== undefined && (env[CACHE_DIR_ENV] as string).length > 0
        ? (env[CACHE_DIR_ENV] as string)
        : null;

  // Windows: disabled by default unless explicitly opted in with ZERO_NO_CACHE=0 and an explicit directory.
  if (platform === "win32" && !(explicitOptIn && explicitDir !== null)) {
    return null;
  }

  // Uncompiled Node dev mode (`VERIFIER_BUILD_FINGERPRINT === null`): disabled by default
  // unless explicitly opted in with ZERO_NO_CACHE=0 and an isolated cache directory.
  const embeddedFp =
    opts.fingerprintOverride !== undefined ? opts.fingerprintOverride : VERIFIER_BUILD_FINGERPRINT;
  let verifierFp: string;
  if (embeddedFp !== null && embeddedFp.length > 0) {
    verifierFp = embeddedFp;
  } else if (explicitOptIn && explicitDir !== null) {
    verifierFp = "dev-node-opt-in";
  } else {
    return null;
  }

  const chosenDir = explicitDir !== null ? resolve(explicitDir) : defaultVerifyCacheDir(platform);
  if (chosenDir === null) {
    return null;
  }

  const blocked: string[] = [];
  if (opts.blockedRoots !== undefined) {
    for (let i = 0; i < opts.blockedRoots.length; i++) {
      blocked.push(opts.blockedRoots[i] as string);
    }
  }
  if (opts.projectDir !== undefined && opts.projectDir !== null && opts.projectDir.length > 0) {
    blocked.push(opts.projectDir);
    const projectGit = findEnclosingGitRoot(opts.projectDir);
    if (projectGit !== null) blocked.push(projectGit);
  }
  const cwd = opts.cwd ?? process.cwd();
  const cwdGit = findEnclosingGitRoot(cwd);
  if (cwdGit !== null) blocked.push(cwdGit);

  if (isPathInsideBlockedRoots(chosenDir, blocked)) {
    return null;
  }

  const dirRes = ensureSafePrivateDir(chosenDir);
  if (!dirRes.ok) {
    return null;
  }

  return new VerifyCacheCapability(
    opts.command,
    dirRes.path,
    verifierFp,
    maxKb * 1024,
    blocked,
    opts.keyPathOverride,
    opts.toolVersion ?? "0.18.1",
  );
}
