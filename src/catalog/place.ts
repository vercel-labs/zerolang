/**
 * Catalog placements: a bundle's bytes pinned into a project range.
 *
 * A placement is the one way a project holds bytes the author did not write. The bundle is
 * validated, statically verified, and copied verbatim; the project records its id, version,
 * and bundle digest, and every later command resolves that bundle from the catalog and
 * checks the pin again. A project file is untrusted input, so nothing it says about a
 * bundle's contract is trusted: the contract comes from the catalog entry the digest names.
 */
import { createHash } from "node:crypto";
import { existsSync, lstatSync, readdirSync, readFileSync, realpathSync, statSync } from "node:fs";
import { dirname, join } from "node:path";

import { parseHexInput } from "../verify/parse-hex.ts";
import { computeVerifyCacheKey, type VerifyCacheCapability } from "../verify/cache.ts";
import { asObj, asSafeInt, asString, objGet, parseJson } from "./json.ts";

import {
  DEFAULT_ARCH,
  archById,
  firstNonTrapOffset,
  trapByteAt,
  type ArchId,
} from "../arch/descriptor.ts";
import type { CatalogRecord, RangeSpec } from "../project/project.ts";
import { limitValue } from "../verify/contract-check.ts";
import type { CallTarget } from "../verify/calls.ts";
import { resolveProjectRangeVa, type CatalogRange } from "../verify/elf.ts";
import type { LeafProfile } from "../verify/isa-profile.ts";
import { digestBytes } from "../receipt/receipt.ts";
import { ARCH_CODE_BIN, type RoutineContract } from "./schema.ts";
import { readContainedRegularFile, resolveSealedRoutinePaths, validateBundleDir } from "./validate.ts";
import { verifyContractBytes } from "./verify.ts";

/** The region the leaf ABI's input pointer points into: the case's input bytes. */
const LEAF_INPUT_REGION = "buf";

export type PlacementProblem = { ok: false; code: string; message: string; offset?: number | null };

export type CatalogBundle = {
  ok: true;
  dir: string;
  id: string;
  version: string;
  bundle_digest: string;
  summary: string;
  contract: RoutineContract;
  bytes: number[];
};

/* The module's own URL, fixed at build time, the same way the guest helper finds its build
 * directory. A checkout's catalog sits beside `src`, three levels above this module. */
const MODULE_URL: string = import.meta.url;

/** The catalog in the checkout this evaluator was built from. */
export function catalogRoot(): string {
  const path: string = MODULE_URL.startsWith("file://") ? MODULE_URL.slice("file://".length) : MODULE_URL;
  return join(dirname(dirname(dirname(path))), "catalog");
}

function sha256Utf8(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

function catalogCacheHitMatches(
  payload: string,
  bundleDigest: string,
  codeSha256: string,
  codeBytes: number,
  verificationMode: string,
): boolean {
  const parsed = parseJson(payload);
  if (!parsed.ok) return false;
  const obj = asObj(parsed.value);
  if (obj === null) return false;
  const okVal = objGet(obj, "ok");
  if (okVal === null || okVal.kind !== "bool" || okVal.value !== true) return false;
  const bdVal = objGet(obj, "bundle_digest");
  const csVal = objGet(obj, "code_sha256");
  const cbVal = objGet(obj, "code_bytes");
  const vmVal = objGet(obj, "verification_mode");
  if (
    bdVal === null || asString(bdVal) !== bundleDigest ||
    csVal === null || asString(csVal) !== codeSha256 ||
    cbVal === null || asSafeInt(cbVal) !== codeBytes ||
    vmVal === null || asString(vmVal) !== verificationMode
  ) {
    return false;
  }
  return true;
}

/**
 * Reads one bundle directory, validates its manifest and digests, and statically verifies
 * its bytes against its contract. When `runCases` is true, the bundle's public cases also
 * run in the isolated guest.
 *
 * When a `VerifyCacheCapability` is passed (allowlisted read-only `verify` / `verify-elf`
 * commands only) and `runCases === false`, `validateBundleDir`, `resolveSealedRoutinePaths`,
 * hex parsing, and legacy `code.bin` checks still run fresh every time; only `verifyCatalogBundle`
 * may be satisfied from an HMAC-authenticated `catalog-v1` entry.
 */
function readBundleDir(
  dir: string,
  runCases: boolean,
  verifyCache: VerifyCacheCapability | null = null,
): CatalogBundle | PlacementProblem {
  const validated = validateBundleDir(dir);
  if (validated.ok === false) {
    return { ok: false, code: validated.code, message: validated.message };
  }
  const resolved = resolveSealedRoutinePaths(dir);
  if (resolved.ok === false) {
    return { ok: false, code: resolved.code, message: resolved.message };
  }
  const contract = resolved.contract;
  const arch = archById(contract.target) ?? DEFAULT_ARCH;
  const parsedHex = parseHexInput(resolved.codeHexData.toString("utf8"));
  if (parsedHex.ok === false) {
    return { ok: false, code: "bad-hex", message: `${dir}/${resolved.codeHexRelPath} parse failed: ${parsedHex.error.message}` };
  }
  const bytes: number[] = parsedHex.bytes;
  // Security Review Finding 2: read legacy `code.bin` ONLY if sealed in `manifest.files` via contained regular read.
  if (resolved.sealedFiles.has(arch.codeBinFile)) {
    const legacyLoaded = readContainedRegularFile(resolved.rootReal, join(dir, arch.codeBinFile));
    if (legacyLoaded.ok === false) {
      return { ok: false, code: "contract-violation", message: legacyLoaded.message };
    }
    const legacyBin = legacyLoaded.data;
    if (legacyBin.length !== bytes.length) {
      return { ok: false, code: "catalog-digest-mismatch", message: `${dir}/${arch.codeBinFile} disagrees with ${resolved.codeHexRelPath}` };
    }
    for (let i = 0; i < bytes.length; i++) {
      if ((legacyBin[i] as number) !== bytes[i]) {
        return { ok: false, code: "catalog-digest-mismatch", message: `${dir}/${arch.codeBinFile} disagrees with ${resolved.codeHexRelPath} at byte ${String(i)}` };
      }
    }
  }
  if (validated.bundleDigest === null) {
    return { ok: false, code: "contract-violation", message: `manifest.json in ${dir} has no bundle digest` };
  }
  // Fail closed if the bundle directory was concurrently swapped between validateBundleDir
  // and resolveSealedRoutinePaths so the snapshot digest and verified bytes always match.
  if (resolved.bundleDigest !== validated.bundleDigest) {
    return {
      ok: false,
      code: "catalog-digest-mismatch",
      message: `bundle ${dir} changed during read (expected ${validated.bundleDigest}, saw ${resolved.bundleDigest ?? "null"})`,
    };
  }
  if (validated.codeSha256 !== null && validated.codeSha256 !== contract.code_sha256) {
    return {
      ok: false,
      code: "catalog-digest-mismatch",
      message: `bundle ${dir} code_sha256 changed during read`,
    };
  }

  let verifiedFromCache = false;
  let cacheKey: string | null = null;
  if (!runCases && verifyCache !== null) {
    const optionsDigest = sha256Utf8(
      "catalog-v1\0id:" +
        contract.id +
        "\0ver:" +
        contract.version +
        "\0digest:" +
        validated.bundleDigest +
        "\0mode:" +
        contract.verification_mode,
    );
    const inputDigest = sha256Utf8(
      "code_hex:" +
        resolved.codeHexSha256 +
        "\0contract:" +
        resolved.contractSha256 +
        "\0rodata:" +
        resolved.rodataSha256,
    );
    cacheKey = computeVerifyCacheKey({
      verifierFp: verifyCache.verifierFp,
      unit: "catalog-v1",
      toolVersion: verifyCache.toolVersion,
      target: contract.target,
      optionsDigest,
      inputDigest,
    });
    const hitPayload = verifyCache.get(cacheKey, "catalog-v1");
    if (
      hitPayload !== null &&
      catalogCacheHitMatches(
        hitPayload,
        validated.bundleDigest,
        contract.code_sha256,
        contract.code_bytes,
        contract.verification_mode,
      )
    ) {
      verifiedFromCache = true;
    }
  }

  if (!verifiedFromCache) {
    // Verify strictly the exact in-memory `(contract, bytes)` snapshot that produced `cacheKey`
    // (zero directory re-read when `runCases === false`), eliminating bundle-swap TOCTOU.
    const verified = verifyContractBytes(
      contract,
      bytes,
      runCases ? dir : null,
      resolved.sealedFiles,
      resolved.rootReal,
    );
    if (verified.ok === false) {
      return { ok: false, code: verified.code, message: verified.message, offset: verified.offset };
    }
    if (!runCases && verifyCache !== null && cacheKey !== null) {
      const payload = JSON.stringify({
        ok: true,
        bundle_digest: validated.bundleDigest,
        code_sha256: contract.code_sha256,
        code_bytes: contract.code_bytes,
        verification_mode: contract.verification_mode,
      });
      verifyCache.set(cacheKey, "catalog-v1", payload);
    }
  }

  return {
    ok: true,
    dir,
    id: contract.id,
    version: contract.version,
    bundle_digest: validated.bundleDigest,
    summary: resolved.intentSummary,
    contract,
    bytes,
  };
}

/** One verified audited syscall primitive from the local catalog, keyed by its code digest. */
export type AuditedSyscallEntry = {
  readonly id: string;
  readonly version: string;
  readonly target: ArchId;
  readonly bundle_digest: string;
  readonly code_sha256: string;
  readonly code_bytes: number;
  readonly side_effect_class: string;
};

function collectBundleDirs(root: string, out: string[]): void {
  if (existsSync(join(root, "manifest.json"))) {
    out.push(root);
    return;
  }
  let entries: string[];
  try {
    entries = readdirSync(root);
  } catch {
    return;
  }
  for (const name of entries) {
    const child = join(root, name);
    try {
      if (statSync(child).isDirectory()) {
        collectBundleDirs(child, out);
      }
    } catch {
      continue;
    }
  }
}

/**
 * Every verified `audited_syscall_primitive` bundle in the checkout's catalog, indexed by
 * its verified `code_sha256`. Bundles that fail validation or verification are excluded so
 * syscall exceptions are tied strictly to verified catalog digests.
 *
 * When a per-invocation `CatalogSnapshotRegistry` is supplied, the immutable snapshot map is
 * built lazily at most once per invocation; no module-global cache is retained across calls.
 */
export function auditedSyscallPrimitives(
  registry?: CatalogSnapshotRegistry,
): ReadonlyMap<string, AuditedSyscallEntry> {
  if (registry !== undefined && registry.auditedPrimitives !== null) {
    return registry.auditedPrimitives;
  }
  const map = new Map<string, AuditedSyscallEntry>();
  const dirs: string[] = [];
  collectBundleDirs(registry !== undefined ? registry.rootDir : catalogRoot(), dirs);
  for (const dir of dirs) {
    let contractText: string;
    try {
      contractText = readFileSync(join(dir, "contract.json"), "utf8");
    } catch {
      continue;
    }
    if (contractText.indexOf("audited_syscall_primitive") < 0) {
      continue;
    }
    const bundle = readBundleDir(dir, false, registry !== undefined ? registry.verifyCache : null);
    if (bundle.ok === false) {
      continue;
    }
    if (
      bundle.contract.verification_mode !== "audited_syscall_primitive" ||
      bundle.contract.memory.side_effect_class.startsWith("syscall:") === false
    ) {
      continue;
    }
    map.set(bundle.contract.code_sha256, {
      id: bundle.id,
      version: bundle.version,
      target: bundle.contract.target,
      bundle_digest: bundle.bundle_digest,
      code_sha256: bundle.contract.code_sha256,
      code_bytes: bundle.contract.code_bytes,
      side_effect_class: bundle.contract.memory.side_effect_class,
    });
  }
  if (registry !== undefined) {
    registry.auditedPrimitives = map;
  }
  return map;
}

/** The bundle a `--bundle` directory names, validated, statically verified, and tested against public cases. */
export function readBundle(dir: string): CatalogBundle | PlacementProblem {
  return readBundleDir(dir, true);
}

type SealedFileStat = {
  readonly path: string;
  readonly ino: number;
  readonly size: number;
  readonly mtimeMs: number;
  readonly ctimeMs: number;
};

type ResolvedBundleCacheEntry = {
  readonly bundle: CatalogBundle;
  readonly sealedStats: readonly SealedFileStat[];
  readonly absentPaths: readonly string[];
};

const MAX_RESOLVED_BUNDLE_CACHE = 512;

export type CatalogSnapshotStats = {
  readonly hits: number;
  readonly misses: number;
  readonly size: number;
  readonly auditedPrimitivesLoaded: boolean;
  readonly auditedPrimitivesSize: number;
};

/**
 * Per-invocation catalog snapshot registry replacing module-global bundle and audited-primitive
 * caches. Repeated resolutions within one verification invocation share verified bundle entries
 * (still validating non-symlink `lstat` metadata and digest pins fail-closed) and an immutable
 * `auditedPrimitives` map without leaking state across separate invocations or tests.
 */
export type CatalogSnapshotRegistry = {
  readonly rootDir: string;
  readonly verifyCache: VerifyCacheCapability | null;
  readonly bundles: Map<string, ResolvedBundleCacheEntry>;
  auditedPrimitives: ReadonlyMap<string, AuditedSyscallEntry> | null;
  hits: number;
  misses: number;
};

/** Creates a fresh per-invocation catalog snapshot registry rooted at `rootDir` (default: checkout catalog). */
export function createCatalogSnapshotRegistry(
  rootDir: string = catalogRoot(),
  verifyCache: VerifyCacheCapability | null = null,
): CatalogSnapshotRegistry {
  return {
    rootDir,
    verifyCache,
    bundles: new Map<string, ResolvedBundleCacheEntry>(),
    auditedPrimitives: null,
    hits: 0,
    misses: 0,
  };
}

/** Snapshot of one per-invocation `CatalogSnapshotRegistry`'s hit/miss and entry statistics. */
export function catalogSnapshotStats(registry: CatalogSnapshotRegistry): CatalogSnapshotStats {
  return {
    hits: registry.hits,
    misses: registry.misses,
    size: registry.bundles.size,
    auditedPrimitivesLoaded: registry.auditedPrimitives !== null,
    auditedPrimitivesSize: registry.auditedPrimitives === null ? 0 : registry.auditedPrimitives.size,
  };
}

function statRegularNoSymlink(filePath: string): SealedFileStat | null {
  try {
    const st = lstatSync(filePath);
    if (st.isSymbolicLink() || !st.isFile()) {
      return null;
    }
    return {
      path: filePath,
      ino: st.ino,
      size: st.size,
      mtimeMs: st.mtimeMs,
      ctimeMs: st.ctimeMs,
    };
  } catch {
    return null;
  }
}

function pathAbsentOnDisk(filePath: string): boolean {
  try {
    lstatSync(filePath);
    return false;
  } catch {
    return true;
  }
}

function captureBundleCacheSnapshot(
  dir: string,
  arch: { codeBinFile: string; rodataBin: string },
): { sealedStats: SealedFileStat[]; absentPaths: string[] } | null {
  const resolved = resolveSealedRoutinePaths(dir);
  if (resolved.ok === false) {
    return null;
  }
  const manifestStat = statRegularNoSymlink(join(resolved.rootReal, "manifest.json"));
  if (manifestStat === null) {
    return null;
  }
  const sealedStats: SealedFileStat[] = [manifestStat];
  const tracked = new Set<string>(["manifest.json"]);
  for (const rel of resolved.sealedFiles) {
    const entryStat = statRegularNoSymlink(join(resolved.rootReal, rel));
    if (entryStat === null) {
      return null;
    }
    sealedStats.push(entryStat);
    tracked.add(rel);
  }
  const absentPaths: string[] = [];
  const legacyCandidates: readonly string[] = [arch.codeBinFile, arch.rodataBin, "contract.json"];
  for (let i = 0; i < legacyCandidates.length; i++) {
    const rel = legacyCandidates[i] as string;
    if (tracked.has(rel)) {
      continue;
    }
    const full = join(resolved.rootReal, rel);
    if (pathAbsentOnDisk(full)) {
      absentPaths.push(full);
    } else {
      const legacyStat = statRegularNoSymlink(full);
      if (legacyStat === null) {
        return null;
      }
      sealedStats.push(legacyStat);
    }
  }
  return { sealedStats, absentPaths };
}

function snapshotUnchanged(entry: ResolvedBundleCacheEntry): boolean {
  for (let i = 0; i < entry.sealedStats.length; i++) {
    const prev = entry.sealedStats[i] as SealedFileStat;
    const cur = statRegularNoSymlink(prev.path);
    if (
      cur === null ||
      cur.ino !== prev.ino ||
      cur.size !== prev.size ||
      cur.mtimeMs !== prev.mtimeMs ||
      cur.ctimeMs !== prev.ctimeMs
    ) {
      return false;
    }
  }
  for (let i = 0; i < entry.absentPaths.length; i++) {
    if (!pathAbsentOnDisk(entry.absentPaths[i] as string)) {
      return false;
    }
  }
  return true;
}

/**
 * Resolves and verifies one bundle directory against `record`, memoizing verified hits
 * in-process only while `manifest.json`, every sealed bundle file, and any legacy binary
 * paths (`code.bin`, `rodata.bin`) keep identical non-symlink `lstat` metadata (`ino`,
 * `size`, `mtimeMs`, `ctimeMs`) or remain absent. Any mutation or newly introduced legacy
 * binary evicts the entry and re-runs full validation and verification fail-closed.
 */
export function resolveBundleAtDir(
  dir: string,
  record: CatalogRecord,
  registry?: CatalogSnapshotRegistry,
): CatalogBundle | PlacementProblem {
  const manifestPath = join(dir, "manifest.json");
  if (existsSync(manifestPath) === false) {
    return {
      ok: false,
      code: "bundle-unknown",
      message: `the catalog holds no ${record.id}@${record.version}`,
    };
  }
  if (registry === undefined) {
    return readBundleDir(dir, false);
  }
  let dirReal: string;
  try {
    dirReal = realpathSync(dir);
  } catch {
    return readBundleDir(dir, false);
  }
  const cacheKey = dirReal + "\0" + record.id + "\0" + record.version + "\0" + record.bundle_digest;
  const cached = registry.bundles.get(cacheKey);
  if (cached !== undefined) {
    if (
      cached.bundle.bundle_digest === record.bundle_digest &&
      snapshotUnchanged(cached)
    ) {
      registry.hits += 1;
      return cached.bundle;
    }
    registry.bundles.delete(cacheKey);
  }
  registry.misses += 1;
  const resolved = readBundleDir(dir, false, registry.verifyCache);
  if (resolved.ok === true && resolved.bundle_digest === record.bundle_digest) {
    const arch = archById(resolved.contract.target) ?? DEFAULT_ARCH;
    const snap = captureBundleCacheSnapshot(dirReal, arch);
    if (snap !== null) {
      if (registry.bundles.size >= MAX_RESOLVED_BUNDLE_CACHE) {
        registry.bundles.clear();
      }
      registry.bundles.set(cacheKey, {
        bundle: resolved,
        sealedStats: snap.sealedStats,
        absentPaths: snap.absentPaths,
      });
    }
  }
  return resolved;
}

/** The bundle a placement record names, re-digested and statically verified, or a refusal. */
export function resolveBundle(
  record: CatalogRecord,
  registry?: CatalogSnapshotRegistry,
): CatalogBundle | PlacementProblem {
  const root = registry !== undefined ? registry.rootDir : catalogRoot();
  const dir = join(root, record.id + "@" + record.version);
  return resolveBundleAtDir(dir, record, registry);
}

/** The record a project range keeps for the bundle placed into it. */
export function recordOf(bundle: CatalogBundle): CatalogRecord {
  return { id: bundle.id, version: bundle.version, bundle_digest: bundle.bundle_digest };
}

/**
 * Checks one placed range against the bundle it names: the pin, the declared length, and
 * the bytes in the image in hand. Any disagreement is a refusal, never a warning.
 */
export function placedRangeProblem(
  app: readonly number[],
  range: RangeSpec,
  bundle: CatalogBundle,
): PlacementProblem | null {
  const record = range.catalog as CatalogRecord;
  const name = range.range_id;
  if (bundle.id !== record.id || bundle.version !== record.version) {
    return {
      ok: false,
      code: "catalog-digest-mismatch",
      message: `range ${name} records ${record.id}@${record.version}, the catalog returned ${bundle.id}@${bundle.version}`,
    };
  }
  if (bundle.bundle_digest !== record.bundle_digest) {
    return {
      ok: false,
      code: "catalog-digest-mismatch",
      message:
        `range ${name} records bundle digest ${record.bundle_digest}, ` +
        `${bundle.id}@${bundle.version} digests to ${bundle.bundle_digest}`,
    };
  }
  if (range.used_length !== bundle.contract.code_bytes) {
    return {
      ok: false,
      code: "catalog-digest-mismatch",
      message:
        `range ${name} holds ${String(range.used_length)} bytes, ` +
        `${bundle.id}@${bundle.version} declares ${String(bundle.contract.code_bytes)}`,
    };
  }
  const used: number[] = [];
  for (let i = range.file_offset; i < range.file_offset + range.used_length && i < app.length; i++) {
    used.push(app[i] as number);
  }
  const digest = digestBytes(used);
  if (digest !== bundle.contract.code_sha256) {
    return {
      ok: false,
      code: "catalog-digest-mismatch",
      message:
        `range ${name} digests to ${digest}, ` +
        `${bundle.id}@${bundle.version} declares ${bundle.contract.code_sha256}`,
    };
  }
  return null;
}

/** Maximum number of catalog placements checked in a single project image. */
export const MAX_CATALOG_PLACEMENTS = 4096;

export type CallTargetOverlap = {
  readonly prevRangeId: string;
  readonly rangeId: string;
  readonly vaddr: number;
};

/**
 * Checks a list of resolved call targets for virtual-address overlaps in `O(n log n)` time via
 * a single sorted interval sweep (never quadratic pairwise comparison).
 */
export function findOverlappingCallTargets(
  targets: readonly CallTarget[],
): { readonly firstOverlap: CallTargetOverlap | null; readonly overlappingIndices: Set<number> } {
  const overlappingIndices = new Set<number>();
  if (targets.length < 2) {
    return { firstOverlap: null, overlappingIndices };
  }
  const spans: { idx: number; rangeId: string; start: number; end: number }[] = [];
  for (let i = 0; i < targets.length; i++) {
    const t = targets[i]!;
    spans.push({
      idx: i,
      rangeId: t.rangeId,
      start: t.entryVa,
      end: t.entryVa + t.contract.code_bytes,
    });
  }
  spans.sort((a, b) => (a.start !== b.start ? a.start - b.start : a.end - b.end));
  let firstOverlap: CallTargetOverlap | null = null;
  let active = spans[0]!;
  for (let i = 1; i < spans.length; i++) {
    const cur = spans[i]!;
    if (cur.start < active.end) {
      overlappingIndices.add(cur.idx);
      if (firstOverlap === null) {
        firstOverlap = { prevRangeId: active.rangeId, rangeId: cur.rangeId, vaddr: cur.start };
      }
      if (cur.end > active.end) {
        active = cur;
      }
    } else {
      active = cur;
    }
  }
  return { firstOverlap, overlappingIndices };
}

/**
 * The call targets every placement in the image in hand names, checked against that image.
 * A caller resolves a `call rel32` against these, so a placement whose bytes moved, whose
 * length changed, or whose bundle no longer matches its pin is refused before any leaf is
 * verified.
 */
export function placementTargets(
  app: readonly number[],
  ranges: readonly RangeSpec[],
  registry?: CatalogSnapshotRegistry,
): { ok: true; targets: CallTarget[] } | PlacementProblem {
  let catalogCount = 0;
  for (let i = 0; i < ranges.length; i++) {
    if (ranges[i]!.catalog !== undefined) {
      catalogCount += 1;
      if (catalogCount > MAX_CATALOG_PLACEMENTS) {
        return {
          ok: false,
          code: "capacity-overflow",
          message: `project declares more than the maximum of ${String(MAX_CATALOG_PLACEMENTS)} catalog placements`,
        };
      }
    }
  }
  const reg = registry ?? createCatalogSnapshotRegistry();
  const targets: CallTarget[] = [];
  for (const range of ranges) {
    if (range.catalog === undefined) {
      continue;
    }
    const resolved = resolveBundle(range.catalog, reg);
    if (resolved.ok === false) {
      return resolved;
    }
    const problem = placedRangeProblem(app, range, resolved);
    if (problem !== null) {
      return problem;
    }
    const allowedOffsets: number[] = [];
    for (const offset of resolved.contract.allowed_entry_offsets) {
      allowedOffsets.push(offset);
    }
    const vaRes = resolveProjectRangeVa(app, range.file_offset, resolved.bytes.length);
    if (vaRes.ok === false) {
      return { ok: false, code: vaRes.code, message: `${range.range_id}: ${vaRes.message}` };
    }
    targets.push({
      rangeId: range.range_id,
      entryVa: vaRes.vaddr,
      allowedOffsets,
      contract: resolved.contract,
      callees: [],
    });
  }
  const overlap = findOverlappingCallTargets(targets);
  if (overlap.firstOverlap !== null) {
    return {
      ok: false,
      code: "elf-range-ambiguous",
      message: `catalog targets ${overlap.firstOverlap.prevRangeId} and ${overlap.firstOverlap.rangeId} overlap at virtual address 0x${overlap.firstOverlap.vaddr.toString(16)}`,
    };
  }
  return { ok: true, targets };
}

/**
 * The `catalog_ranges` list a project carries for `verify-elf`: one record per placement,
 * with the contract fields the syscall policy reads. A project with no placements has no
 * list, and the field stays absent.
 */
export function catalogRangesFor(
  ranges: readonly RangeSpec[],
  registry?: CatalogSnapshotRegistry,
): { ok: true; list: CatalogRange[] } | PlacementProblem {
  const reg = registry ?? createCatalogSnapshotRegistry();
  const list: CatalogRange[] = [];
  for (const range of ranges) {
    if (range.catalog === undefined) {
      continue;
    }
    const resolved = resolveBundle(range.catalog, reg);
    if (resolved.ok === false) {
      return resolved;
    }
    list.push({
      range_id: range.range_id,
      file_offset: range.file_offset,
      capacity: range.capacity,
      used_length: range.used_length,
      verification_mode: resolved.contract.verification_mode,
      side_effect_class: resolved.contract.memory.side_effect_class,
    });
  }
  return { ok: true, list };
}

/**
 * Why the leaf ABI cannot enter a routine with this contract, or null when it can.
 *
 * The leaf ABI hands a routine one read-only input buffer in the profile's pointer register
 * and that buffer's length in the length register, and it reads the result from the result
 * register. No other register is established: one holds whatever the caller left there. A
 * routine that asks for more than that cannot stand where the leaf ABI enters it, and
 * matching the bytes of a bundle proves only that the bundle was copied, never that the
 * entry establishes what the routine's contract requires.
 */
/** Offset from the start of a pinned startup envelope to the leaf entry point it calls. */
export const ENVELOPE_LEAF_OFFSET = 0x100;

export function leafAbiProblem(contract: RoutineContract, profile: LeafProfile): string | null {
  if (contract.verification_mode === "audited_syscall_primitive") {
    return "an audited syscall primitive cannot stand directly at the leaf ABI entry";
  }
  if (contract.abi.stack_bytes > profile.maxStackBytes) {
    return `it requires ${String(contract.abi.stack_bytes)} stack bytes, past the leaf ABI's ${String(profile.maxStackBytes)}-byte cap`;
  }
  for (const param of contract.abi.params) {
    if (param.reg === profile.inputPointerReg) {
      if (param.kind !== "ptr") {
        return `it names ${param.reg} as a ${param.kind}, and the leaf ABI hands ${param.reg} a pointer to the input`;
      }
      if (param.access !== "read") {
        return `it writes through ${param.reg}, and the leaf ABI hands ${param.reg} a read-only input buffer`;
      }
      if (param.regions.indexOf(LEAF_INPUT_REGION) < 0) {
        return `it does not declare the leaf ABI's ${LEAF_INPUT_REGION} region for ${param.reg}`;
      }
      if (param.span_bytes.op !== "param" || param.span_bytes.reg !== profile.inputLengthReg) {
        return `it measures ${param.reg} by something other than ${profile.inputLengthReg}, which holds the input length`;
      }
      continue;
    }
    if (param.reg === profile.inputLengthReg) {
      if (param.kind !== "int") {
        return `it names ${param.reg} as a ${param.kind}, and the leaf ABI hands ${param.reg} the input length`;
      }
      if (param.signed) {
        return `it declares ${param.reg} signed, and the leaf ABI hands ${param.reg} an unsigned length`;
      }
      if (param.min !== 0) {
        return `it requires at least ${String(param.min)} input bytes, and the leaf ABI may hand it none`;
      }
      const declaredMax = limitValue(param.max, profile);
      if (declaredMax < profile.maxInputBytes) {
        return `it accepts at most ${String(declaredMax)} input bytes, and the leaf ABI may hand it up to ${String(profile.maxInputBytes)}`;
      }
      continue;
    }
    return `it takes a parameter in ${param.reg}, which the leaf ABI proves nothing about`;
  }
  return null;
}

/**
 * Checks whether a placed catalog bundle covering a pinned startup envelope's leaf entry
 * satisfies the leaf ABI preconditions and exposes that entry offset.
 */
export function envelopeEntryPlacementProblem(
  envelopeFileOffset: number | null,
  range: RangeSpec,
  bundle: CatalogBundle,
  profile: LeafProfile,
): PlacementProblem | null {
  if (envelopeFileOffset === null) {
    return null;
  }
  const leafEntryOffset = envelopeFileOffset + ENVELOPE_LEAF_OFFSET;
  if (leafEntryOffset < range.file_offset || leafEntryOffset >= range.file_offset + range.capacity) {
    return null;
  }
  const entryDelta = leafEntryOffset - range.file_offset;
  if (bundle.contract.allowed_entry_offsets.indexOf(entryDelta) < 0) {
    return {
      ok: false,
      code: "entry-into-interior",
      message:
        `range ${range.range_id} places ${bundle.id}@${bundle.version} across the pinned envelope entry (offset ${String(entryDelta)}), which is not an allowed entry offset`,
      offset: entryDelta,
    };
  }
  const unfit = leafAbiProblem(bundle.contract, profile);
  if (unfit !== null) {
    return {
      ok: false,
      code: "contract-precondition-failed",
      message:
        `range ${range.range_id} places ${bundle.id}@${bundle.version} at the pinned envelope entry, and ${unfit}`,
      offset: entryDelta,
    };
  }
  return null;
}

/**
 * The image and range table a placement produces: the bundle's bytes verbatim at the
 * range's offset, `0xCC` to the range's capacity, the range's length set to the bundle's
 * code, and the bundle's record on the range.
 */
export function placeInto(
  app: readonly number[],
  range: RangeSpec,
  bundle: CatalogBundle,
): { ok: true; app: number[]; range: RangeSpec } | PlacementProblem {
  if (bundle.bytes.length > range.capacity) {
    return {
      ok: false,
      code: "capacity-overflow",
      message:
        `the bundle is ${String(bundle.bytes.length)} bytes, past the range's capacity of ` +
        String(range.capacity),
    };
  }
  const end = range.file_offset + range.capacity;
  if (app.length < end) {
    return {
      ok: false,
      code: "capacity-overflow",
      message: `the image is ${String(app.length)} bytes, shorter than the range end at ${String(end)}`,
    };
  }
  // A placement fills a slot that holds nothing: a range with bytes in it is the author's,
  // and overwriting them would drop a leaf the receipt already covers.
  if (range.used_length !== 0) {
    return {
      ok: false,
      code: "range-occupied",
      message: `range ${range.range_id} already holds ${String(range.used_length)} bytes`,
    };
  }
  const arch = archById(bundle.contract.target) ?? DEFAULT_ARCH;
  const badOffset = firstNonTrapOffset(arch, app, range.file_offset, end);
  if (badOffset >= 0) {
    return {
      ok: false,
      code: "range-occupied",
      message: `range ${range.range_id} holds a byte at offset ${String(badOffset - range.file_offset)} that is not 0x${arch.trapPatternHex} padding`,
    };
  }
  const nextApp = app.slice();
  for (let i = 0; i < range.capacity; i++) {
    nextApp[range.file_offset + i] =
      i < bundle.bytes.length ? (bundle.bytes[i] as number) : trapByteAt(arch, i - bundle.bytes.length);
  }
  const placed: RangeSpec = {
    range_id: range.range_id,
    file_offset: range.file_offset,
    capacity: range.capacity,
    used_length: bundle.bytes.length,
    allowed_edges: range.allowed_edges.slice(),
    catalog: recordOf(bundle),
  };
  return { ok: true, app: nextApp, range: placed };
}
