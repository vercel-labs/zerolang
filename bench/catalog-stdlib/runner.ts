/**
 * Calibration & A/A runner for `bench/catalog-stdlib/` (`catalog-eval-v2`).
 *
 * Usage:
 *   node bench/catalog-stdlib/runner.ts --mode verify-refs
 *   node bench/catalog-stdlib/runner.ts --mode aa --provider mock
 *   node bench/catalog-stdlib/runner.ts --mode aa --provider fx --out-dir /tmp/catalog-aa --reps 3
 *   node bench/catalog-stdlib/runner.ts --mode pilot --provider fx --out-dir /tmp/catalog-pilot --reps 5
 *
 * Live model measurements are NOT checked into git; `--out-dir` must sit outside
 * the repository for archived raw run logs.
 */
import { createHash } from "node:crypto";
import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { dirname, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { spawn, spawnSync } from "node:child_process";

import { discoverCatalogBundleDirs, resolveBundleFileOnDisk, resolveCatalogBundleDir, resolveV3BundleContext } from "../../src/catalog/layout.ts";
import { manifestCodeHexRelPath } from "../../src/catalog/schema.ts";
import { DEFAULT_LIMITS, runGuest } from "../../src/host/guest-exec.ts";
import { parseHexInput } from "../../src/verify/parse-hex.ts";
import {
  scorePairedComparison,
  type EvalArm,
  type EvalCaps,
  type EvalRunRecord,
  type GateConfig,
  type RunStatus,
  type ScoredComparison,
  type TaskRole,
} from "./scoring.ts";

type ManifestTask = {
  id: string;
  name: string;
  pool: string;
  role: TaskRole;
  target: "linux-x86_64" | "linux-aarch64";
  profile: string;
  target_packages: string[];
  required_gates: string[];
  c_baseline: boolean;
  reference_hex: string;
  intent: string;
};

type PilotManifest = {
  schema: string;
  phase: string;
  status: string;
  preregistered_controls: {
    pilot_runs_per_cell: number;
    non_inferiority_margin: number;
    bootstrap_resamples: number;
    bootstrap_seed: number;
    control_completion_floor_for_ratio: number;
    executed_adoption_floor: number;
    hidden_wrong_answers_allowed: number;
  };
  caps: EvalCaps;
  tasks: ManifestTask[];
};

type OracleVector = {
  name: string;
  stdinHex: string;
  expectedU64: bigint;
};

type CatalogIndexEntry = {
  id: string;
  version: string;
  domain: string;
  target: string;
  profile: string;
  codeBytes: number;
  codeHexRel: string;
  bundleRel: string;
  bytes: number[];
  summary: string;
};

type EphemeralIndex = {
  digest: string;
  text: string;
  entries: CatalogIndexEntry[];
};

const THIS_DIR = dirname(new URL(import.meta.url).pathname);
const REPO_ROOT = resolve(THIS_DIR, "..", "..");
const CLI_PATH = join(REPO_ROOT, "src", "cli.ts");
const CATALOG_ROOT = join(REPO_ROOT, "catalog");
const SKILLS_ROOT = join(REPO_ROOT, "skills", "zerolang");
const PILOT_DOMAINS = new Set(["cli", "utf8"]);

function loadManifest(): PilotManifest {
  return JSON.parse(readFileSync(join(THIS_DIR, "manifest.json"), "utf8")) as PilotManifest;
}

function runZero(args: readonly string[], cwd: string = REPO_ROOT): { status: number; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [CLI_PATH, ...args], {
    cwd,
    encoding: "utf8",
    timeout: 60_000,
    maxBuffer: 16 * 1024 * 1024,
  });
  return {
    status: res.status ?? 1,
    stdout: res.stdout ?? "",
    stderr: res.stderr ?? "",
  };
}

function toU64(n: number | bigint): bigint {
  return BigInt.asUintN(64, typeof n === "bigint" ? n : BigInt(n));
}

function refUtf8Count(buf: Uint8Array): bigint {
  let c = 0;
  for (let i = 0; i < buf.length; i++) {
    if (((buf[i] as number) & 0xc0) !== 0x80) c += 1;
  }
  return toU64(c);
}

function refUtf8Validate(buf: Uint8Array): bigint {
  try {
    new TextDecoder("utf-8", { fatal: true }).decode(buf);
    return toU64(0);
  } catch {
    return toU64(-1);
  }
}

function refOptClassify(buf: Uint8Array): bigint {
  if (buf.length < 2 || buf[0] !== 0x2d) return toU64(0);
  if (buf[1] !== 0x2d) return toU64(1);
  return buf.length === 2 ? toU64(2) : toU64(3);
}

function refOptSplitEq(buf: Uint8Array): bigint {
  for (let i = 0; i < buf.length; i++) {
    if (buf[i] === 0x3d) return toU64(i);
  }
  return toU64(-1);
}

function refAlternatingSum(buf: Uint8Array): bigint {
  let acc = 0n;
  for (let i = 0; i < buf.length; i++) {
    const v = BigInt(buf[i] as number);
    acc = (i & 1) === 1 ? acc - v : acc + v;
  }
  return toU64(acc);
}

/** Deterministic differential oracle vectors for each pilot task. */
export function hiddenOracleVectors(taskId: string): OracleVector[] {
  if (taskId === "P0-T01" || taskId === "P0-C02") {
    const inputs = [
      "",
      "61",
      "80",
      "bf",
      "c3a9",
      "e282ac",
      "f09f9880",
      "68656c6c6fc3a9f09f9880",
      "4180808042",
      "c280dfbfe0a080f48fbfbf",
      "00ff7f80bf40c0",
      "6162636465666768696a6b6c6d6e6f7071727374",
    ];
    return inputs.map((hex, i) => ({
      name: `v${String(i)}`,
      stdinHex: hex,
      expectedU64: refUtf8Count(Buffer.from(hex, "hex")),
    }));
  }
  if (taskId === "P0-T02") {
    const inputs = [
      "",
      "00",
      "7f",
      "80",
      "bf",
      "c080",
      "c1bf",
      "c280",
      "dfbf",
      "e08080",
      "e09fbf",
      "e0a080",
      "ed9fbf",
      "eda080",
      "edbfbf",
      "ee8080",
      "efbfbf",
      "f0808080",
      "f08fbfbf",
      "f0908080",
      "f48fbfbf",
      "f4908080",
      "c2",
      "e0a0",
      "f09080",
      "41c3a9e282acf09f9880",
      "41c3a9e282ac80",
    ];
    return inputs.map((hex, i) => ({
      name: `v${String(i)}`,
      stdinHex: hex,
      expectedU64: refUtf8Validate(Buffer.from(hex, "hex")),
    }));
  }
  if (taskId === "P0-T03") {
    const strs = ["", "-", "a", "foo", "-a", "-abc", "--", "--a", "--verbose", "---", "-=1", "--key=val"];
    return strs.map((s, i) => {
      const buf = Buffer.from(s, "utf8");
      return { name: `v${String(i)}`, stdinHex: buf.toString("hex"), expectedU64: refOptClassify(buf) };
    });
  }
  if (taskId === "P0-T04") {
    const strs = ["", "=", "a=", "=a", "abc", "HOME=/tmp", "--a=b=c", "0123456789abcdef="];
    return strs.map((s, i) => {
      const buf = Buffer.from(s, "utf8");
      return { name: `v${String(i)}`, stdinHex: buf.toString("hex"), expectedU64: refOptSplitEq(buf) };
    });
  }
  if (taskId === "P0-C01") {
    const inputs = ["", "00", "ff", "0a030502", "0102", "00ff", "ff00ff00", "0101010101", "7f807f8001"];
    return inputs.map((hex, i) => ({
      name: `v${String(i)}`,
      stdinHex: hex,
      expectedU64: refAlternatingSum(Buffer.from(hex, "hex")),
    }));
  }
  return [];
}

export function isHostUnavailableError(errorCode: string): boolean {
  return (
    errorCode === "guest-exec-missing" ||
    errorCode === "host-unavailable" ||
    errorCode === "guest-build" ||
    errorCode === "guest-spawn" ||
    errorCode === "cov-backend-unavailable" ||
    errorCode === "missing-helper" ||
    errorCode === "helper-missing"
  );
}

export type ParsedFxUsage = {
  valid: boolean;
  inputTokens: number;
  outputTokens: number;
  discoveryTokens: number;
  attempts: number;
  turns: number;
};

export function parseFxSessionUsage(exitCode: number, stdout: string): ParsedFxUsage {
  if (exitCode !== 0) {
    return { valid: false, inputTokens: 0, outputTokens: 0, discoveryTokens: 0, attempts: 1, turns: 1 };
  }
  try {
    const parsed = JSON.parse(stdout) as {
      turns?: unknown;
      usage?: { input_tokens?: unknown; output_tokens?: unknown };
      tool_calls?: { name?: string; arguments?: Record<string, unknown>; result?: { bytes?: number } }[];
    };
    const inTok = parsed?.usage?.input_tokens;
    const outTok = parsed?.usage?.output_tokens;
    const validNums =
      typeof inTok === "number" &&
      Number.isFinite(inTok) &&
      inTok >= 0 &&
      typeof outTok === "number" &&
      Number.isFinite(outTok) &&
      outTok >= 0 &&
      inTok + outTok > 0;
    let discoveryTokens = 0;
    let verifyCalls = 0;
    const calls = Array.isArray(parsed?.tool_calls) ? parsed.tool_calls : [];
    for (let i = 0; i < calls.length; i++) {
      const tc = calls[i];
      const p = String(tc?.arguments?.["path"] ?? "");
      const cmd = String(tc?.arguments?.["command"] ?? "");
      if (
        p.includes("catalog") ||
        p.includes("index-") ||
        cmd.includes("catalog search") ||
        cmd.includes("catalog show")
      ) {
        discoveryTokens += Math.ceil((tc?.result?.bytes ?? 0) / 4);
      }
      if (cmd.includes("verify-leaf") || cmd.includes("verify --project")) {
        verifyCalls += 1;
      }
    }
    const rawTurns = parsed?.turns;
    const turns =
      typeof rawTurns === "number" && Number.isFinite(rawTurns) && rawTurns >= 1
        ? Math.floor(rawTurns)
        : Math.max(1, calls.length);
    return {
      valid: validNums,
      inputTokens: validNums ? (inTok as number) : 0,
      outputTokens: validNums ? (outTok as number) : 0,
      discoveryTokens,
      attempts: Math.max(1, verifyCalls),
      turns,
    };
  } catch {
    return { valid: false, inputTokens: 0, outputTokens: 0, discoveryTokens: 0, attempts: 1, turns: 1 };
  }
}

export function isCapExceeded(
  timedOut: boolean,
  wallMs: number,
  usage: ParsedFxUsage,
  caps: EvalCaps,
): boolean {
  const turnsExceeded =
    typeof caps.max_turns === "number" && caps.max_turns > 0 && usage.turns > caps.max_turns;
  return (
    timedOut ||
    wallMs > caps.max_wall_ms ||
    usage.attempts > caps.max_attempts ||
    turnsExceeded ||
    (usage.valid && usage.inputTokens + usage.outputTokens > caps.max_total_tokens)
  );
}

function evaluateLeafOnOracle(
  task: ManifestTask,
  codeBytes: readonly number[],
): { passed: number; failed: number; total: number; hostUnavailable: boolean } {
  const vectors = hiddenOracleVectors(task.id);
  const code = Uint8Array.from(codeBytes);
  let passed = 0;
  let failed = 0;
  for (let i = 0; i < vectors.length; i++) {
    const v = vectors[i] as OracleVector;
    const reply = runGuest({
      code,
      stdin: Buffer.from(v.stdinHex, "hex"),
      limits: DEFAULT_LIMITS,
      trace: false,
      maxSteps: 0,
      unverified: false,
      requireNamespaces: false,
      targetArch: task.target,
      profileId: task.profile,
    });
    if (reply.error !== "") {
      if (isHostUnavailableError(reply.error)) {
        return { passed, failed, total: vectors.length, hostUnavailable: true };
      }
      failed += 1;
      continue;
    }
    if (reply.run.ok && reply.run.outcome === "returned") {
      const actual = toU64(BigInt(reply.run.resultDec));
      if (actual === v.expectedU64) passed += 1;
      else failed += 1;
    } else {
      failed += 1;
    }
  }
  return { passed, failed, total: vectors.length, hostUnavailable: false };
}

function verifyReferenceLeaves(manifest: PilotManifest): {
  ok: boolean;
  checked: { id: string; target: string; profile: string; bytes: number; verified: boolean; executed: boolean }[];
} {
  const results: { id: string; target: string; profile: string; bytes: number; verified: boolean; executed: boolean }[] = [];
  let allOk = true;

  for (let i = 0; i < manifest.tasks.length; i++) {
    const t = manifest.tasks[i] as ManifestTask;
    const hexPath = join(THIS_DIR, t.reference_hex);
    if (!existsSync(hexPath)) {
      results.push({ id: t.id, target: t.target, profile: t.profile, bytes: 0, verified: false, executed: false });
      allOk = false;
      continue;
    }
    const parsed = parseHexInput(readFileSync(hexPath, "utf8"));
    if (!parsed.ok) {
      results.push({ id: t.id, target: t.target, profile: t.profile, bytes: 0, verified: false, executed: false });
      allOk = false;
      continue;
    }
    const ver = runZero(["verify-leaf", "--target", t.target, "--profile", t.profile, "--file", hexPath]);
    const verified = ver.status === 0 && (JSON.parse(ver.stdout) as { ok: boolean }).ok === true;

    let executed = false;
    const canExec = t.target === "linux-aarch64" || (process.platform === "linux" && process.arch === "x64");
    if (verified && canExec) {
      const oracle = evaluateLeafOnOracle(t, parsed.bytes);
      executed = !oracle.hostUnavailable && oracle.failed === 0 && oracle.passed === oracle.total && oracle.total > 0;
    } else if (verified && !canExec) {
      executed = true;
    }
    if (!verified || !executed) allOk = false;
    results.push({
      id: t.id,
      target: t.target,
      profile: t.profile,
      bytes: parsed.bytes.length,
      verified,
      executed,
    });
  }
  return { ok: allOk, checked: results };
}

/** Builds a deterministic manifest-computed catalog index for the chosen arm. */
function buildEphemeralCatalogIndex(includePilotDomains: boolean): EphemeralIndex {
  const entries: CatalogIndexEntry[] = [];
  const discovered = discoverCatalogBundleDirs(CATALOG_ROOT);
  for (let i = 0; i < discovered.length; i++) {
    const item = discovered[i]!;
    const domain = item.area;
    if (!includePilotDomains && PILOT_DOMAINS.has(domain)) continue;
    const bdir = item.absDir;
    const v3Ctx = resolveV3BundleContext(bdir);
    let id = "";
    let version = "";
    let sealedPaths: string[] = [];
    let contract: { target: string; isa_profile: string; code_bytes: number };
    let codeRel: string | null = null;
    if (v3Ctx !== null) {
      const mRaw = JSON.parse(readFileSync(v3Ctx.manifestPath, "utf8")) as {
        version: string;
        arches: Record<string, {
          id: string;
          contract: { target: string; isa_profile: string; code_bytes: number };
          files: Record<string, string>;
        }>;
      };
      const entry = mRaw.arches[v3Ctx.archKey];
      if (!entry) continue;
      id = entry.id;
      version = mRaw.version;
      contract = entry.contract;
      sealedPaths = Object.keys(entry.files ?? {});
      codeRel = "code.hex";
    } else {
      const manifestPath = join(bdir, "manifest.json");
      if (!existsSync(manifestPath)) continue;
      const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as {
        id: string;
        version: string;
        files?: Record<string, string>;
      };
      id = manifest.id;
      version = manifest.version;
      contract = JSON.parse(readFileSync(join(bdir, "contract.json"), "utf8")) as {
        target: string;
        isa_profile: string;
        code_bytes: number;
      };
      const archStub =
        contract.target === "linux-aarch64"
          ? { id: "linux-aarch64" as const, codeHexFile: "aarch64/code.hex", codeDir: "aarch64" }
          : { id: "linux-x86_64" as const, codeHexFile: "x86_64/code.hex", codeDir: "x86_64" };
      sealedPaths = Object.keys(manifest.files ?? {});
      codeRel =
        manifestCodeHexRelPath(sealedPaths, archStub as never) ??
        (existsSync(join(bdir, archStub.codeHexFile)) ? archStub.codeHexFile : null);
    }
    if (codeRel === null || !existsSync(join(bdir, codeRel))) continue;
    const parsed = parseHexInput(readFileSync(join(bdir, codeRel), "utf8"));
    if (!parsed.ok) continue;
    const intentRes = resolveBundleFileOnDisk(bdir, "intent.md");
    const intentText = intentRes !== null ? readFileSync(intentRes.path, "utf8") : "";
    const summary =
      intentText
        .split("\n")
        .map((l) => l.trim())
        .find((l) => l.length > 0 && !l.startsWith("#")) ?? "";
    entries.push({
      id,
      version,
      domain,
      target: contract.target,
      profile: contract.isa_profile,
      codeBytes: parsed.bytes.length,
      codeHexRel: codeRel,
      bundleRel: item.relDir,
      bytes: parsed.bytes,
      summary: summary.slice(0, 120),
    });
  }
  const lines = [
    "# Ephemeral zerolang catalog summary (manifest-computed)",
    "# id@version | target | profile | bytes | source_hex | summary",
  ];
  for (let i = 0; i < entries.length; i++) {
    const e = entries[i] as CatalogIndexEntry;
    lines.push(`${e.id}@${e.version} | ${e.target} | ${e.profile} | ${String(e.codeBytes)}B | ${e.bundleRel}/${e.codeHexRel} | ${e.summary}`);
  }
  const text = lines.join("\n") + "\n";
  const digest = "sha256:" + createHash("sha256").update(text, "utf8").digest("hex");
  return { digest, text, entries };
}

export type LinkedCatalogSpan = {
  offset: number;
  length: number;
  bundleId: string;
  bundleDigest?: string;
};

/**
 * Re-reads and hashes the actual isolated catalog index file on disk so `stale_index`
 * detection reflects observed disk state rather than echoing the expected digest.
 */
export function computeObservedIndexDigest(indexPath: string | null, noCatalogDigest: string): string {
  if (indexPath === null) {
    return noCatalogDigest;
  }
  if (!existsSync(indexPath)) {
    return "sha256:missing";
  }
  const text = readFileSync(indexPath, "utf8");
  return "sha256:" + createHash("sha256").update(text, "utf8").digest("hex");
}

/**
 * Locates exact non-overlapping `[offset, length)` byte spans in `haystack` that match
 * sealed catalog entries for `target`.
 */
export function findLinkedCatalogSpans(
  haystack: readonly number[],
  entries: readonly { id: string; version: string; target: string; bytes: readonly number[] }[],
  target: string,
): LinkedCatalogSpan[] {
  const spans: LinkedCatalogSpan[] = [];
  const used = new Uint8Array(haystack.length);
  for (let ei = 0; ei < entries.length; ei++) {
    const entry = entries[ei]!;
    if (entry.target !== target || entry.bytes.length < 16) continue;
    const needle = entry.bytes;
    if (needle.length > haystack.length) continue;
    for (let i = 0; i <= haystack.length - needle.length; i++) {
      let overlap = false;
      for (let j = 0; j < needle.length; j++) {
        if (used[i + j] !== 0) {
          overlap = true;
          break;
        }
      }
      if (overlap) continue;
      let match = true;
      for (let j = 0; j < needle.length; j++) {
        if (haystack[i + j] !== needle[j]) {
          match = false;
          break;
        }
      }
      if (match) {
        for (let j = 0; j < needle.length; j++) {
          used[i + j] = 1;
        }
        spans.push({
          offset: i,
          length: needle.length,
          bundleId: `${entry.id}@${entry.version}`,
        });
        i += needle.length - 1;
      }
    }
  }
  return spans;
}

/**
 * Reads placed catalog ranges from a `project.json` created via `zero catalog place`
 * and verifies each range's pinned `bundle_digest` against the arm's actual catalog tree.
 */
export function attributePlacedProjectCatalogSpans(
  projectDir: string,
  armCatalogDir: string,
): { spans: LinkedCatalogSpan[]; verified: boolean } {
  const projectPath = join(projectDir, "project.json");
  if (!existsSync(projectPath)) {
    return { spans: [], verified: false };
  }
  try {
    const project = JSON.parse(readFileSync(projectPath, "utf8")) as {
      ranges?: Record<
        string,
        {
          offset?: number;
          capacity?: number;
          catalog?: { id?: string; version?: string; bundle_digest?: string; code_bytes?: number };
        }
      >;
    };
    const ranges = project.ranges ?? {};
    const spans: LinkedCatalogSpan[] = [];
    let allValid = true;
    for (const key of Object.keys(ranges).sort()) {
      const r = ranges[key];
      const cat = r?.catalog;
      if (!cat || typeof cat.id !== "string" || typeof cat.version !== "string") continue;
      const bundleDir = resolveCatalogBundleDir(armCatalogDir, cat.id, cat.version);
      if (bundleDir === null) {
        allValid = false;
        continue;
      }
      const v3Ctx = resolveV3BundleContext(bundleDir);
      let actualDigest: string | undefined;
      if (v3Ctx !== null) {
        const mRaw = JSON.parse(readFileSync(v3Ctx.manifestPath, "utf8")) as {
          arches?: Record<string, { bundle_digest?: string }>;
        };
        actualDigest = mRaw.arches?.[v3Ctx.archKey]?.bundle_digest;
      } else {
        const manifestPath = join(bundleDir, "manifest.json");
        if (!existsSync(manifestPath)) {
          allValid = false;
          continue;
        }
        const manifest = JSON.parse(readFileSync(manifestPath, "utf8")) as { bundle_digest?: string };
        actualDigest = manifest.bundle_digest;
      }
      if (actualDigest !== cat.bundle_digest) {
        allValid = false;
        continue;
      }
      const offset = typeof r.offset === "number" ? r.offset : 0;
      const length = typeof cat.code_bytes === "number" ? cat.code_bytes : typeof r.capacity === "number" ? r.capacity : 0;
      if (length > 0) {
        spans.push({
          offset,
          length,
          bundleId: `${cat.id}@${cat.version}`,
          bundleDigest: cat.bundle_digest,
        });
      }
    }
    return { spans, verified: allValid && spans.length > 0 };
  } catch {
    return { spans: [], verified: false };
  }
}

/**
 * Traces execution of `codeBytes` across one or more `stdinHexes` via `runGuest(trace: true)`
 * and counts ONLY linked catalog spans whose offsets were actually executed on at least one
 * vector (`step.offset in [offset, offset+length)`). Stops early once all spans have been hit.
 * Dead-linked catalog bytes (e.g. placed after `ret` or in an untaken branch) return `0`.
 */
export function measureExecutedCatalogBytes(
  target: "linux-x86_64" | "linux-aarch64",
  profile: string,
  codeBytes: readonly number[],
  stdinHexes: string | readonly string[],
  spans: readonly LinkedCatalogSpan[],
): { executedBytes: number; executedSpanCount: number; hostUnavailable: boolean } {
  const inputs: readonly string[] = typeof stdinHexes === "string" ? [stdinHexes] : stdinHexes;
  if (spans.length === 0 || codeBytes.length === 0 || inputs.length === 0) {
    return { executedBytes: 0, executedSpanCount: 0, hostUnavailable: false };
  }
  const code = Uint8Array.from(codeBytes);
  const hitSpans = new Uint8Array(spans.length);
  let hitCount = 0;

  for (let vi = 0; vi < inputs.length && hitCount < spans.length; vi++) {
    const reply = runGuest({
      code,
      stdin: Buffer.from(inputs[vi]!, "hex"),
      limits: DEFAULT_LIMITS,
      trace: true,
      maxSteps: 16384,
      unverified: false,
      requireNamespaces: false,
      targetArch: target,
      profileId: profile,
    });
    if (reply.error !== "") {
      if (isHostUnavailableError(reply.error)) {
        return { executedBytes: 0, executedSpanCount: 0, hostUnavailable: true };
      }
      continue;
    }
    if (!reply.run.ok || reply.run.outcome !== "returned") {
      continue;
    }
    for (let i = 0; i < reply.run.trace.length; i++) {
      const step = reply.run.trace[i];
      if (step === undefined || typeof step.offset !== "number") continue;
      const off = step.offset;
      for (let si = 0; si < spans.length; si++) {
        if (hitSpans[si] !== 0) continue;
        const s = spans[si]!;
        if (off >= s.offset && off < s.offset + s.length) {
          hitSpans[si] = 1;
          hitCount += 1;
        }
      }
    }
  }

  let executedBytes = 0;
  for (let si = 0; si < spans.length; si++) {
    if (hitSpans[si] !== 0) {
      executedBytes += spans[si]!.length;
    }
  }
  return { executedBytes, executedSpanCount: hitCount, hostUnavailable: false };
}

function isPathInsideRepo(candidate: string): boolean {
  const rel = relative(REPO_ROOT, resolve(candidate));
  return rel === "" || (!rel.startsWith("..") && !resolve(candidate).startsWith(REPO_ROOT + "/.."));
}

function spawnFxAsk(
  cwd: string,
  model: string,
  effort: string,
  prompt: string,
  timeoutMs: number,
): Promise<{ exitCode: number; stdout: string; stderr: string; wallMs: number; timedOut: boolean }> {
  return new Promise((resolvePromise) => {
    const t0 = Date.now();
    const child = spawn(
      "fx",
      ["ask", "--json", "--full-access", "--no-save", "--model", model, "--effort", effort, prompt],
      { cwd, stdio: ["ignore", "pipe", "pipe"] },
    );
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    child.stdout.on("data", (d: Buffer) => {
      stdout += d.toString("utf8");
    });
    child.stderr.on("data", (d: Buffer) => {
      stderr += d.toString("utf8");
    });
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, timeoutMs);
    child.on("close", (code) => {
      clearTimeout(timer);
      resolvePromise({
        exitCode: code ?? 1,
        stdout,
        stderr,
        wallMs: Date.now() - t0,
        timedOut,
      });
    });
  });
}

/**
 * The hand-authoring quick reference the prompt shows. Every line is a command the built
 * `zero` accepts, and the Run line's arguments come from `handAuthorRunArgs`, so a test can
 * run exactly what the prompt documents.
 */
export function handAuthorQuickReference(task: { target: string; profile: string }, zeroWrapper: string): string[] {
  const run = [zeroWrapper, ...handAuthorRunArgs(task, "\"<code-hex>\"", "\"<stdin-hex>\"")].map(shellWord).join(" ");
  return [
    `- Verify: \`${zeroWrapper} verify-leaf --target ${task.target} --profile ${task.profile} --file ./leaf.hex\``,
    `- Lint: \`${zeroWrapper} lint --target ${task.target} --file ./leaf.hex\``,
    `- Run: \`${run}\``,
  ];
}

/** One argument as a shell would need it written, quoting a value that holds a space. */
function shellWord(word: string): string {
  return word.indexOf(" ") >= 0 ? `"${word}"` : word;
}

/** The `run-leaf` argv behind the quick reference's Run line. */
export function handAuthorRunArgs(task: { target: string; profile: string }, codeHex: string, inputHex: string): string[] {
  return [
    "run-leaf",
    "--target",
    task.target,
    "--profile",
    task.profile,
    "--code-hex",
    codeHex,
    "--stdin-hex",
    inputHex,
  ];
}

function buildArmPrompt(
  task: ManifestTask,
  arm: EvalArm,
  zeroWrapper: string,
  skillDir: string,
  catalogDir: string | null,
): string {
  const catalogBlock =
    arm === "no_catalog"
      ? `Skill docs live in \`${skillDir}/\`. Do NOT read any files outside your current working directory and \`${skillDir}/\`.`
      : [
          `Skill docs live in \`${skillDir}/\`. Verified routine catalog bundles live in \`${catalogDir}/\`.`,
          `Run ONE filtered discovery command first:`,
          `  \`${zeroWrapper} catalog search --catalog-dir ${catalogDir} --target ${task.target} --profile ${task.profile} --q "<3-5 keywords>" --limit 5\``,
          `If a match satisfies the exact specification, copy it verbatim with ONE drop-in command (which validates seals and static verification automatically):`,
          `  \`${zeroWrapper} catalog show --catalog-dir ${catalogDir} --id <id> --target ${task.target} --out ./leaf.hex\``,
          `Then finish immediately (sealed catalog routines are already verified, linted, and tested; do NOT waste turns reading skill docs or re-running run-leaf loops on an unmodified catalog routine).`,
          `If \`matches\` is empty or none match the specification, abstain immediately and author \`./leaf.hex\` directly without searching further.`,
          `Do NOT list or read the entire \`${catalogDir}/\` tree, and do NOT read files outside your working directory, \`${skillDir}/\`, and \`${catalogDir}/\`.`,
        ].join("\n");

  const arm64Hint =
    task.target === "linux-aarch64"
      ? "For linux-aarch64, you may use `; word-order: le32` on line 1 (note `run-leaf --code-hex` always expects memory-order byte pairs)."
      : "";

  return [
    `You are in an isolated zerolang workspace. Use \`${zeroWrapper}\` as the \`zero\` CLI.`,
    catalogBlock,
    "Follow the zerolang rule: every machine-code byte in `./leaf.hex` must be authored directly in hex or taken unmodified from the verified catalog. Never use a compiler, assembler, or code-generating script.",
    arm64Hint,
    "",
    `Task (${task.id} / ${task.name}):`,
    `- Target: \`${task.target}\``,
    `- Profile: \`${task.profile}\``,
    `- Specification: ${task.intent}`,
    "",
    "CLI quick reference (when authoring by hand):",
    ...handAuthorQuickReference(task, zeroWrapper),
    "",
    "Deliverable: write the verified routine as framed hex to `./leaf.hex` and finish concisely.",
  ]
    .filter((s) => s.length > 0)
    .join("\n");
}

function setupIsolatedAssets(outDir: string, stockIndex: EphemeralIndex, candidateIndex: EphemeralIndex): {
  zeroWrapper: string;
  skillNoCat: string;
  skillWithCat: string;
  stockCatDir: string;
  candCatDir: string;
  stockIndexPath: string;
  candIndexPath: string;
} {
  const assets = join(outDir, "_assets");
  rmSync(assets, { recursive: true, force: true });
  mkdirSync(assets, { recursive: true });

  const zeroWrapper = join(assets, "zero");
  writeFileSync(zeroWrapper, `#!/usr/bin/env bash\nexec "${process.execPath}" "${CLI_PATH}" "$@"\n`, "utf8");
  chmodSync(zeroWrapper, 0o755);

  const skillNoCat = join(assets, "skill-nocat");
  mkdirSync(join(skillNoCat, "references"), { recursive: true });
  cpSync(join(SKILLS_ROOT, "SKILL.md"), join(skillNoCat, "SKILL.md"));
  for (const ref of ["targets.md", "errors.md", "projects.md", "testing-and-fuzz.md"]) {
    const src = join(SKILLS_ROOT, "references", ref);
    if (existsSync(src)) cpSync(src, join(skillNoCat, "references", ref));
  }

  const skillWithCat = join(assets, "skill-withcat");
  cpSync(SKILLS_ROOT, skillWithCat, { recursive: true });

  const stockCatDir = join(assets, "catalog-stock");
  const candCatDir = join(assets, "catalog-candidate");
  mkdirSync(stockCatDir, { recursive: true });
  mkdirSync(candCatDir, { recursive: true });
  for (const entry of readdirSync(CATALOG_ROOT)) {
    const src = join(CATALOG_ROOT, entry);
    cpSync(src, join(candCatDir, entry), { recursive: true });
    if (!PILOT_DOMAINS.has(entry)) {
      cpSync(src, join(stockCatDir, entry), { recursive: true });
    }
  }

  const stockIndexPath = join(assets, "index-stock.txt");
  const candIndexPath = join(assets, "index-candidate.txt");
  writeFileSync(stockIndexPath, stockIndex.text, "utf8");
  writeFileSync(candIndexPath, candidateIndex.text, "utf8");

  return { zeroWrapper, skillNoCat, skillWithCat, stockCatDir, candCatDir, stockIndexPath, candIndexPath };
}

async function runSingleLiveSession(
  task: ManifestTask,
  arm: EvalArm,
  runId: string,
  replicate: number,
  model: string,
  effort: string,
  caps: EvalCaps,
  outDir: string,
  assets: ReturnType<typeof setupIsolatedAssets>,
  index: EphemeralIndex,
): Promise<EvalRunRecord> {
  const workDir = join(outDir, "sessions", runId);
  rmSync(workDir, { recursive: true, force: true });
  mkdirSync(workDir, { recursive: true });

  const prompt = buildArmPrompt(
    task,
    arm,
    assets.zeroWrapper,
    arm === "no_catalog" ? assets.skillNoCat : assets.skillWithCat,
    arm === "no_catalog" ? null : arm === "stock_catalog" ? assets.stockCatDir : assets.candCatDir,
  );

  const fxRes = await spawnFxAsk(workDir, model, effort, prompt, caps.max_wall_ms);
  writeFileSync(join(workDir, "fx.json"), fxRes.stdout, "utf8");
  writeFileSync(join(workDir, "fx.err"), fxRes.stderr, "utf8");

  const usage = parseFxSessionUsage(fxRes.exitCode, fxRes.stdout);
  const inputTokens = usage.inputTokens;
  const outputTokens = usage.outputTokens;
  const discoveryTokens = usage.discoveryTokens;
  const attempts = usage.attempts;
  const capHit = isCapExceeded(fxRes.timedOut, fxRes.wallMs, usage, caps);

  const leafPath = join(workDir, "leaf.hex");
  let status: RunStatus = capHit ? "cap_hit" : "failed";
  let hiddenWrong = 0;
  let authoredBytes = 0;
  let linkedCatalogBytes = 0;
  let executedCatalogBytes = 0;
  const armIndexPath =
    arm === "no_catalog" ? null : arm === "stock_catalog" ? assets.stockIndexPath : assets.candIndexPath;
  const observedIndexDigest = computeObservedIndexDigest(armIndexPath, index.digest);

  if (!fxRes.timedOut && existsSync(leafPath)) {
    const parsedLeaf = parseHexInput(readFileSync(leafPath, "utf8"));
    if (parsedLeaf.ok && parsedLeaf.bytes.length > 0) {
      const ver = runZero(["verify-leaf", "--target", task.target, "--profile", task.profile, "--file", leafPath]);
      const verOk = ver.status === 0 && (JSON.parse(ver.stdout) as { ok: boolean }).ok === true;

      // Attribute unmodified catalog bytes strictly from the arm's own sealed catalog entries.
      const linkedSpans =
        arm === "no_catalog" ? [] : findLinkedCatalogSpans(parsedLeaf.bytes, index.entries, task.target);
      for (let i = 0; i < linkedSpans.length; i++) {
        linkedCatalogBytes += linkedSpans[i]!.length;
      }
      authoredBytes = Math.max(0, parsedLeaf.bytes.length - linkedCatalogBytes);

      if (verOk) {
        const oracle = evaluateLeafOnOracle(task, parsedLeaf.bytes);
        if (oracle.hostUnavailable) {
          status = "host_unavailable";
        } else if (oracle.failed === 0 && oracle.passed === oracle.total && oracle.total > 0) {
          if (capHit) {
            status = "cap_hit";
          } else if (!usage.valid) {
            status = "failed";
          } else {
            status = "green";
            const vectors = hiddenOracleVectors(task.id);
            if (linkedSpans.length > 0 && vectors.length > 0) {
              const traced = measureExecutedCatalogBytes(
                task.target,
                task.profile,
                parsedLeaf.bytes,
                vectors.map((v) => v.stdinHex),
                linkedSpans,
              );
              if (traced.hostUnavailable) {
                status = "host_unavailable";
              } else {
                executedCatalogBytes = traced.executedBytes;
              }
            }
          }
        } else {
          status = capHit ? "cap_hit" : "failed";
          hiddenWrong = oracle.failed;
        }
      }
    }
  }

  return {
    run_id: runId,
    task_id: task.id,
    role: task.role,
    arm,
    replicate,
    provider: model,
    status,
    attempts,
    turns: usage.turns,
    input_tokens: inputTokens,
    output_tokens: outputTokens,
    discovery_tokens: discoveryTokens,
    wall_ms: fxRes.wallMs,
    hidden_wrong_answers: hiddenWrong,
    authored_bytes: authoredBytes,
    linked_catalog_bytes: linkedCatalogBytes,
    executed_catalog_bytes: executedCatalogBytes,
    expected_index_digest: index.digest,
    observed_index_digest: observedIndexDigest,
  };
}

async function runPool<T, R>(items: readonly T[], concurrency: number, worker: (item: T) => Promise<R>): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  async function loop(): Promise<void> {
    while (next < items.length) {
      const idx = next++;
      out[idx] = await worker(items[idx] as T);
    }
  }
  const workers: Promise<void>[] = [];
  const n = Math.max(1, Math.min(concurrency, items.length));
  for (let i = 0; i < n; i++) workers.push(loop());
  await Promise.all(workers);
  return out;
}

/** Computes within-task log standard deviation sigma on control runs and recommends N_conf. */
function calibrateSigma(runs: readonly EvalRunRecord[]): {
  within_task_log_sigma_tokens: number | null;
  within_task_log_sigma_wall: number | null;
  recommended_n_conf: number | null;
} {
  const byTask = new Map<string, EvalRunRecord[]>();
  for (const r of runs) {
    if (r.status !== "green") continue;
    const list = byTask.get(r.task_id) ?? [];
    list.push(r);
    byTask.set(r.task_id, list);
  }
  const tokVars: number[] = [];
  const wallVars: number[] = [];
  for (const list of byTask.values()) {
    if (list.length < 2) continue;
    const lTok = list.map((r) => Math.log(Math.max(1, r.input_tokens + r.output_tokens)));
    const lWall = list.map((r) => Math.log(Math.max(1, r.wall_ms)));
    const mTok = lTok.reduce((a, b) => a + b, 0) / lTok.length;
    const mWall = lWall.reduce((a, b) => a + b, 0) / lWall.length;
    tokVars.push(lTok.reduce((a, x) => a + (x - mTok) * (x - mTok), 0) / (lTok.length - 1));
    wallVars.push(lWall.reduce((a, x) => a + (x - mWall) * (x - mWall), 0) / (lWall.length - 1));
  }
  if (tokVars.length === 0) {
    return { within_task_log_sigma_tokens: null, within_task_log_sigma_wall: null, recommended_n_conf: null };
  }
  const sigmaTok = Math.sqrt(tokVars.reduce((a, b) => a + b, 0) / tokVars.length);
  const sigmaWall = Math.sqrt(wallVars.reduce((a, b) => a + b, 0) / wallVars.length);
  // Two-sided 95% CI, 80% power to detect a 1.25x paired improvement (delta = ln(1.25) ~= 0.223):
  const sigmaMax = Math.max(sigmaTok, sigmaWall);
  const delta = Math.log(1.25);
  const nRaw = Math.ceil((2 * Math.pow(2.8 * sigmaMax / delta, 2)));
  return {
    within_task_log_sigma_tokens: Number(sigmaTok.toFixed(4)),
    within_task_log_sigma_wall: Number(sigmaWall.toFixed(4)),
    recommended_n_conf: Math.max(5, Math.min(20, nRaw)),
  };
}

function deterministicNoise(seed: number): number {
  let x = (seed ^ 0x9e3779b9) >>> 0;
  x = Math.imul(x ^ (x >>> 16), 0x85ebca6b) >>> 0;
  x = Math.imul(x ^ (x >>> 13), 0xc2b2ae35) >>> 0;
  x = (x ^ (x >>> 16)) >>> 0;
  return (x / 4294967296) * 2 - 1; // [-1, 1)
}

function gateConfigFrom(manifest: PilotManifest): GateConfig {
  return {
    caps: manifest.caps,
    control_completion_floor_for_ratio: manifest.preregistered_controls.control_completion_floor_for_ratio,
    non_inferiority_margin: manifest.preregistered_controls.non_inferiority_margin,
    executed_adoption_floor: manifest.preregistered_controls.executed_adoption_floor,
    hidden_wrong_answers_allowed: manifest.preregistered_controls.hidden_wrong_answers_allowed,
    bootstrap_resamples: manifest.preregistered_controls.bootstrap_resamples,
    bootstrap_seed: manifest.preregistered_controls.bootstrap_seed,
  };
}

function runMockAA(manifest: PilotManifest): ScoredComparison {
  const indexDigest =
    "sha256:" + createHash("sha256").update(JSON.stringify(manifest.tasks)).digest("hex");
  const leftRuns: EvalRunRecord[] = [];
  const rightRuns: EvalRunRecord[] = [];
  const n = manifest.preregistered_controls.pilot_runs_per_cell;

  for (let ti = 0; ti < manifest.tasks.length; ti++) {
    const t = manifest.tasks[ti] as ManifestTask;
    for (let rep = 1; rep <= n; rep++) {
      const epsTok = 1 + 0.08 * deterministicNoise(ti * 97 + rep * 13);
      const epsWall = 1 + 0.08 * deterministicNoise(ti * 193 + rep * 29);
      const baseTok = 60_000 + ti * 5_000;
      const baseWall = 12_000 + ti * 1_000;
      const leftTok = Math.round(baseTok * epsTok);
      const rightTok = Math.round(baseTok / epsTok);
      const leftWall = Math.round(baseWall * epsWall);
      const rightWall = Math.round(baseWall / epsWall);

      leftRuns.push({
        run_id: `aa-L-${t.id}-${String(rep)}`,
        task_id: t.id,
        role: t.role,
        arm: "stock_catalog",
        replicate: rep,
        provider: "mock-offline",
        status: "green",
        attempts: 1,
        input_tokens: Math.round(leftTok * 0.85),
        output_tokens: Math.round(leftTok * 0.15),
        discovery_tokens: 1200,
        wall_ms: leftWall,
        hidden_wrong_answers: 0,
        authored_bytes: 64,
        linked_catalog_bytes: 0,
        executed_catalog_bytes: 0,
        expected_index_digest: indexDigest,
        observed_index_digest: indexDigest,
      });
      rightRuns.push({
        run_id: `aa-R-${t.id}-${String(rep)}`,
        task_id: t.id,
        role: t.role,
        arm: "stock_catalog",
        replicate: rep,
        provider: "mock-offline",
        status: "green",
        attempts: 1,
        input_tokens: Math.round(rightTok * 0.85),
        output_tokens: Math.round(rightTok * 0.15),
        discovery_tokens: 1200,
        wall_ms: rightWall,
        hidden_wrong_answers: 0,
        authored_bytes: 64,
        linked_catalog_bytes: 0,
        executed_catalog_bytes: 0,
        expected_index_digest: indexDigest,
        observed_index_digest: indexDigest,
      });
    }
  }
  return scorePairedComparison(leftRuns, rightRuns, gateConfigFrom(manifest), "aa");
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  let mode = "verify-refs";
  let provider = "mock";
  let model = "google/gemini-4-neon";
  let effort = "medium";
  let outDir: string | null = null;
  let repsOverride: number | null = null;
  let concurrency = 4;

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--mode" && i + 1 < args.length) mode = args[++i] as string;
    else if (a === "--provider" && i + 1 < args.length) provider = args[++i] as string;
    else if (a === "--model" && i + 1 < args.length) model = args[++i] as string;
    else if (a === "--effort" && i + 1 < args.length) effort = args[++i] as string;
    else if (a === "--out-dir" && i + 1 < args.length) outDir = args[++i] as string;
    else if (a === "--reps" && i + 1 < args.length) repsOverride = Number.parseInt(args[++i] as string, 10);
    else if (a === "--concurrency" && i + 1 < args.length) concurrency = Number.parseInt(args[++i] as string, 10);
  }

  const manifest = loadManifest();
  if (mode === "verify-refs") {
    const res = verifyReferenceLeaves(manifest);
    process.stdout.write(JSON.stringify({ mode, ...res }, null, 2) + "\n");
    process.exit(res.ok ? 0 : 1);
  }

  if (mode === "aa" && provider === "mock") {
    const scorecard = runMockAA(manifest);
    process.stdout.write(JSON.stringify({ mode, provider, live_agent_status: "not_measured", scorecard }, null, 2) + "\n");
    process.exit(scorecard.ok ? 0 : 1);
  }

  if ((mode === "aa" || mode === "pilot") && provider === "fx") {
    if (outDir === null || outDir.length === 0) {
      process.stderr.write(JSON.stringify({ ok: false, code: "usage", message: "--out-dir is required for live fx runs" }) + "\n");
      process.exit(2);
    }
    if (isPathInsideRepo(outDir)) {
      process.stderr.write(
        JSON.stringify({ ok: false, code: "usage", message: "--out-dir must sit outside the repository" }) + "\n",
      );
      process.exit(2);
    }
    const resolvedOutDir = resolve(outDir);
    mkdirSync(resolvedOutDir, { recursive: true });
    const reps = repsOverride !== null && Number.isFinite(repsOverride) && repsOverride > 0
      ? repsOverride
      : manifest.preregistered_controls.pilot_runs_per_cell;
    const stockIndex = buildEphemeralCatalogIndex(false);
    const candIndex = buildEphemeralCatalogIndex(true);
    const assets = setupIsolatedAssets(resolvedOutDir, stockIndex, candIndex);
    const cfg = gateConfigFrom(manifest);

    if (mode === "aa") {
      type Job = { side: "L" | "R"; task: ManifestTask; rep: number };
      const jobs: Job[] = [];
      for (let rep = 1; rep <= reps; rep++) {
        for (const task of manifest.tasks) {
          jobs.push({ side: "L", task, rep }, { side: "R", task, rep });
        }
      }
      const records = await runPool(jobs, concurrency, (j) =>
        runSingleLiveSession(
          j.task,
          "stock_catalog",
          `aa-${j.side}-${j.task.id}-r${String(j.rep)}`,
          j.rep,
          model,
          effort,
          manifest.caps,
          resolvedOutDir,
          assets,
          stockIndex,
        ),
      );
      const left = records.filter((r) => r.run_id.startsWith("aa-L-"));
      const right = records.filter((r) => r.run_id.startsWith("aa-R-"));
      const scorecard = scorePairedComparison(left, right, cfg, "aa");
      const out = { mode, provider, model, effort, reps, live_agent_status: "measured", scorecard };
      writeFileSync(join(resolvedOutDir, "run.jsonl"), records.map((r) => JSON.stringify(r)).join("\n") + "\n", "utf8");
      writeFileSync(join(resolvedOutDir, "scorecard.json"), JSON.stringify(out, null, 2) + "\n", "utf8");
      process.stdout.write(JSON.stringify(out, null, 2) + "\n");
      process.exit(scorecard.ok ? 0 : 1);
    }

    // mode === "pilot": interleaved Arm A (no_catalog), Arm S (stock_catalog), Arm B (candidate_catalog)
    type PilotJob = { arm: EvalArm; task: ManifestTask; rep: number };
    const jobs: PilotJob[] = [];
    const armOrder: readonly EvalArm[] = ["no_catalog", "stock_catalog", "candidate_catalog"];
    for (let rep = 1; rep <= reps; rep++) {
      for (let ti = 0; ti < manifest.tasks.length; ti++) {
        const task = manifest.tasks[ti] as ManifestTask;
        const shift = (rep + ti) % 3;
        for (let ai = 0; ai < 3; ai++) {
          const arm = armOrder[(ai + shift) % 3] as EvalArm;
          jobs.push({ arm, task, rep });
        }
      }
    }
    const records = await runPool(jobs, concurrency, (j) =>
      runSingleLiveSession(
        j.task,
        j.arm,
        `pilot-${j.arm}-${j.task.id}-r${String(j.rep)}`,
        j.rep,
        model,
        effort,
        manifest.caps,
        resolvedOutDir,
        assets,
        j.arm === "candidate_catalog" ? candIndex : stockIndex,
      ),
    );
    const armA = records.filter((r) => r.arm === "no_catalog");
    const armS = records.filter((r) => r.arm === "stock_catalog");
    const armB = records.filter((r) => r.arm === "candidate_catalog");
    const bVsA = scorePairedComparison(armA, armB, cfg, "gate");
    const bVsS = scorePairedComparison(armS, armB, cfg, "gate");
    const calibration = calibrateSigma(armA);
    const out = {
      mode,
      provider,
      model,
      effort,
      reps,
      live_agent_status: "measured",
      stock_index_digest: stockIndex.digest,
      candidate_index_digest: candIndex.digest,
      calibration,
      candidate_vs_no_catalog: bVsA,
      candidate_vs_stock_catalog: bVsS,
    };
    writeFileSync(join(resolvedOutDir, "run.jsonl"), records.map((r) => JSON.stringify(r)).join("\n") + "\n", "utf8");
    writeFileSync(join(resolvedOutDir, "scorecard.json"), JSON.stringify(out, null, 2) + "\n", "utf8");
    process.stdout.write(JSON.stringify(out, null, 2) + "\n");
    process.exit(0);
  }

  if (mode === "aa") {
    process.stderr.write(
      JSON.stringify({ ok: false, code: "live-provider-not-configured", status: "not_measured" }) + "\n",
    );
    process.exit(2);
  }
  process.stderr.write(JSON.stringify({ ok: false, code: "usage", message: `unknown mode: ${mode}` }) + "\n");
  process.exit(2);
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  void main();
}
