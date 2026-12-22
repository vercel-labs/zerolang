/**
 * Experimental feature registration and CLI command handlers for `prove` (Steps L1 & L2):
 *   - `zero --experimental=prove spec-check --spec <path> [--contract <path>]`
 *   - `zero --experimental=prove spec-fmt --spec <path> [--contract <path>]`
 *   - `zero --experimental=prove spec-eval --spec <path> --cases <path> [--contract <path>] [--max-iters <n>]`
 *   - `zero --experimental=prove prove --hex <path> [--offset <hex> --length <n>] --spec <path> [--contract <path>] [--hints <path>] [--profile <id>] [--emit-smt2 <dir>] [--solver none|z3|bitwuzla|auto] [--timeout-ms <n>]`
 *
 * Commands return `ExperimentalResult` and write nothing directly. The experimental
 * registry appends `"experimental": "prove"` to every JSON report.
 */
import { createHash } from "node:crypto";
import { closeSync, constants, fstatSync, lstatSync, openSync, readSync, renameSync, unlinkSync, writeFileSync } from "node:fs";
import { availableParallelism } from "node:os";
import { join } from "node:path";

import { MAX_JSON_CHARS, parseJson } from "../../catalog/json.ts";
import { validateContract, type RoutineContract } from "../../catalog/schema.ts";
import { decodeArm64Leaf } from "../../verify/decode-arm64.ts";
import { decodeLeaf } from "../../verify/decode-x64.ts";
import { isProveFunctionalSupportedProfile, profileScope } from "../../verify/isa-policy.ts";
import { commonProfileRefusal } from "../../verify/isa-profile.ts";
import { FUNC_V2_PROFILE, profileById, verifyLeafWithStates, type LeafProfile } from "../../verify/index.ts";
import { LEAF_ARM64_PROFILE, arm64NormalizeReg, arm64ProfileById } from "../../verify/isa-arm64.ts";
import { parseHexInput } from "../../verify/parse-hex.ts";
import { parseHexWithGaps } from "../../verify/source-map.ts";
import { decodeWasmModule } from "../../wasm/decode.ts";
import { WASM32_SIMD_PROFILE, WASM64_BROWSER_PROFILE } from "../../wasm/targets.ts";
import { verifyWasmModuleLeaf } from "../../wasm/verify-leaf.ts";
import type { ExperimentalFeature, ExperimentalResult } from "../registry.ts";
import { discoverAnatomyProofTarget } from "./anatomy.ts";
import {
  clearProofCache,
  computeProofCacheKey,
  defaultProveCacheDir,
  PROVE_CACHE_DEFAULT_MAX_MB,
  PROVE_CACHE_SCHEMA,
  readProofCacheEntry,
  writeProofCacheEntry,
  type CachedProofRecord,
  type CachedVcReport,
  type ProofCacheReceipt,
} from "./cache.ts";
import { evaluateCasesJson } from "./eval.ts";
import { formatSpecInfix } from "./format.ts";
import { parseProofHints, type ProofHints, type ProofTarget } from "./hints.ts";
import { parseAndValidateSpec } from "./schema.ts";
import {
  verifySideChannelArm64,
  verifySideChannelWasm32,
  verifySideChannelWasm64,
  verifySideChannelX64,
  type Arm64CtModelId,
  type CtModelId,
  type SecretErasureStatus,
  type SideChannelReceipt,
  type SideChannelSuccess,
  type Wasm32CtModelId,
  type Wasm64CtModelId,
} from "./side-channel/index.ts";
import { emitArm64ProofVcs } from "./smt-arm64.ts";
import { emitWasm32ProofVcs, emitWasm64ProofVcs, resolveWasmFuncBody } from "./smt-wasm32.ts";
import { emitX64ProofVcs } from "./smt-x64.ts";
import {
  clampSolverRlimit,
  clampSolverTimeout,
  computeQuerySetDigest,
  MAX_SOLVER_RLIMIT,
  MIN_SOLVER_RLIMIT,
  resolveSolverPlan,
  solveVcBatchWithEvidence,
  solveVcBatchWithEvidenceAsync,
  type BatchVcOutcome,
  type CrosscheckSummary,
  type ReductionStatus,
  type ResolvedSolverPlan,
  type SolvedQueryRecord,
  type SolverChoice,
  type SolverMode,
  type VcSolveInput,
} from "./solver.ts";
import { IR_X64_SCHEMA } from "../../verify/ir-x64.ts";
import { DEFAULT_QUANTIFIER_CAP, MAX_QUANTIFIER_CAP, PROOF_RECEIPT_SCHEMA } from "./types.ts";

const EXIT_OK = 0;
const EXIT_REFUSED = 1;
const EXIT_USAGE = 2;

type Flag = { name: string; value: string | null };

function parseFlags(argv: readonly string[]): Flag[] {
  const flags: Flag[] = [];
  let i = 0;
  while (i < argv.length) {
    const arg = argv[i] as string;
    i += 1;
    if (!arg.startsWith("--")) {
      continue;
    }
    const eq = arg.indexOf("=");
    if (eq > 0) {
      flags.push({ name: arg.slice(2, eq), value: arg.slice(eq + 1) });
      continue;
    }
    const name = arg.slice(2);
    const next = i < argv.length ? (argv[i] as string) : null;
    if (next !== null && !next.startsWith("--")) {
      flags.push({ name, value: next });
      i += 1;
      continue;
    }
    flags.push({ name, value: null });
  }
  return flags;
}

function flagValue(flags: readonly Flag[], name: string): string | null {
  for (let i = 0; i < flags.length; i++) {
    const f = flags[i] as Flag;
    if (f.name === name) return f.value;
  }
  return null;
}

function flagValues(flags: readonly Flag[], name: string): string[] {
  const out: string[] = [];
  for (let i = 0; i < flags.length; i++) {
    const f = flags[i] as Flag;
    if (f.name === name && f.value !== null) out.push(f.value);
  }
  return out;
}

function parseSignedOffsetStr(raw: string): number | null {
  const s = raw.trim();
  if (s.length === 0) return null;
  let neg = false;
  let body = s;
  if (body.startsWith("-")) {
    neg = true;
    body = body.slice(1);
  } else if (body.startsWith("+")) {
    body = body.slice(1);
  }
  let val: number;
  if (body.startsWith("0x") || body.startsWith("0X")) {
    const hex = body.slice(2);
    if (hex.length === 0 || !/^[0-9a-fA-F]+$/.test(hex)) return null;
    val = parseInt(hex, 16);
  } else {
    if (!/^\d+$/.test(body)) return null;
    val = Number(body);
  }
  if (!Number.isSafeInteger(val)) return null;
  return neg ? -val : val;
}

function usageError(message: string): ExperimentalResult {
  return {
    status: EXIT_USAGE,
    report: null,
    json: null,
    text: null,
    error: JSON.stringify({ ok: false, code: "usage", message }),
  };
}

function jsonOut(status: number, json: string): ExperimentalResult {
  return { status, report: null, json, text: null, error: "" };
}

const O_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const REGULAR_READ_FLAGS: number = constants.O_RDONLY | O_NONBLOCK_FLAG | O_NOFOLLOW_FLAG;

function readBoundedUtf8(path: string, label: string): { ok: true; text: string } | { ok: false; result: ExperimentalResult } {
  if (process.platform === "win32") {
    try {
      if (lstatSync(path).isSymbolicLink()) {
        return {
          ok: false,
          result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-unreadable", message: `${label} path refuses symbolic links: ${path}` })),
        };
      }
    } catch {
      return {
        ok: false,
        result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-not-found", message: `${label} file not found: ${path}` })),
      };
    }
  }
  let fd = -1;
  try {
    fd = openSync(path, REGULAR_READ_FLAGS);
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    let isSym = msg.indexOf("ELOOP") >= 0 || msg.toLowerCase().indexOf("symbolic link") >= 0;
    if (!isSym) {
      try {
        isSym = lstatSync(path).isSymbolicLink();
      } catch {
        isSym = false;
      }
    }
    const code = isSym ? "file-symlink-refused" : msg.indexOf("ENOENT") >= 0 ? "file-not-found" : "file-unreadable";
    return {
      ok: false,
      result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code, message: `${label} file unreadable: ${path}` })),
    };
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return {
        ok: false,
        result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-not-regular", message: `${label} path is not a regular file: ${path}` })),
      };
    }
    if (st.size > MAX_JSON_CHARS) {
      return {
        ok: false,
        result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-too-large", message: `${label} file exceeds ${String(MAX_JSON_CHARS)} bytes` })),
      };
    }
    const limit = MAX_JSON_CHARS + 1;
    const chunks: Buffer[] = [];
    let total = 0;
    while (total < limit) {
      const remaining = limit - total;
      const want = remaining < 65536 ? remaining : 65536;
      const chunk = Buffer.alloc(want);
      const n = readSync(fd, chunk, 0, want, null);
      if (n <= 0) break;
      chunks.push(n === want ? chunk : chunk.subarray(0, n));
      total += n;
    }
    if (total > MAX_JSON_CHARS) {
      return {
        ok: false,
        result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-too-large", message: `${label} file exceeds ${String(MAX_JSON_CHARS)} bytes` })),
      };
    }
    return { ok: true, text: Buffer.concat(chunks, total).toString("utf8") };
  } catch {
    return {
      ok: false,
      result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-unreadable", message: `${label} file unreadable: ${path}` })),
    };
  } finally {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore close failure
      }
    }
  }
}

function parseMaxIters(raw: string | null): { ok: true; value: number } | { ok: false; result: ExperimentalResult } {
  if (raw === null) return { ok: true, value: DEFAULT_QUANTIFIER_CAP };
  if (!/^[0-9]+$/.test(raw)) {
    return { ok: false, result: usageError(`--max-iters must be a positive integer, got '${raw}'`) };
  }
  const n = Number(raw);
  if (!Number.isSafeInteger(n) || n < 1 || n > MAX_QUANTIFIER_CAP) {
    return { ok: false, result: usageError(`--max-iters must be in [1, ${String(MAX_QUANTIFIER_CAP)}]`) };
  }
  return { ok: true, value: n };
}

function parseOptionalTargetFlag(
  flags: readonly Flag[],
): { ok: true; target: ProofTarget | null } | { ok: false; result: ExperimentalResult } {
  const raw = flagValue(flags, "target");
  if (raw === null) return { ok: true, target: null };
  if (raw === "linux-x86_64" || raw === "linux-aarch64" || raw === "wasm32" || raw === "wasm64") {
    return { ok: true, target: raw };
  }
  return { ok: false, result: usageError("--target must be 'linux-x86_64', 'linux-aarch64', 'wasm32', or 'wasm64'") };
}

function loadSpecFromFlags(
  flags: readonly Flag[],
):
  | { ok: true; spec: ReturnType<typeof parseAndValidateSpec> & { ok: true }; target: ProofTarget | null }
  | { ok: false; result: ExperimentalResult } {
  const targetRes = parseOptionalTargetFlag(flags);
  if (!targetRes.ok) return targetRes;

  const specPath = flagValue(flags, "spec");
  if (specPath === null || specPath.length === 0) {
    return { ok: false, result: usageError("missing required --spec <path>") };
  }
  const specFile = readBoundedUtf8(specPath, "spec");
  if (!specFile.ok) return specFile;

  const contractPath = flagValue(flags, "contract");
  let contractText: string | null = null;
  if (contractPath !== null && contractPath.length > 0) {
    const cFile = readBoundedUtf8(contractPath, "contract");
    if (!cFile.ok) return cFile;
    contractText = cFile.text;
  }

  const parsed = parseAndValidateSpec(specFile.text, contractText);
  if (!parsed.ok) {
    return {
      ok: false,
      result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: parsed.code, message: parsed.message })),
    };
  }
  if (contractText !== null && targetRes.target !== null) {
    const cJson = parseJson(contractText);
    if (cJson.ok) {
      const cValid = validateContract(cJson.value);
      if (cValid.ok && cValid.value.target !== targetRes.target) {
        return {
          ok: false,
          result: jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              code: "spec-target-mismatch",
              message: `contract target '${cValid.value.target}' does not match --target '${targetRes.target}'`,
            }),
          ),
        };
      }
    }
  }
  return { ok: true, spec: parsed, target: targetRes.target };
}

function runSpecCheck(args: readonly string[]): ExperimentalResult {
  const flags = parseFlags(args);
  const loaded = loadSpecFromFlags(flags);
  if (!loaded.ok) return loaded.result;
  const sp = loaded.spec.spec;
  const spSecrets = sp.secrets ?? null;
  let declassifiedCount = 0;
  if (spSecrets !== null) {
    for (let i = 0; i < spSecrets.returns.length; i++) {
      if ((spSecrets.returns[i] as (typeof spSecrets.returns)[number]).classification === "declassified") {
        declassifiedCount += 1;
      }
    }
    for (let i = 0; i < spSecrets.outputs.length; i++) {
      if ((spSecrets.outputs[i] as (typeof spSecrets.outputs)[number]).classification === "declassified") {
        declassifiedCount += 1;
      }
    }
  }
  const payload: Record<string, string | number | boolean | null> = {
    ok: true,
    code: "ok",
    schema: sp.schema,
    contractId: sp.contractId,
    params: sp.params.length,
    returns: sp.returns.length,
    lets: sp.lets.length,
    folds: sp.folds.length,
    requires: sp.requires.length,
    ensures: sp.ensures.length,
    stackBytes: sp.stackBytes,
    redZoneBytes: sp.redZoneBytes,
    has_secrets: spSecrets !== null,
    secret_params: spSecrets !== null ? spSecrets.params.length : 0,
    declassified_count: declassifiedCount,
    erase_memory_spans: spSecrets !== null ? spSecrets.erase.memory.length : 0,
  };
  /* `target` appears only when the caller named one, so receipts for the default target keep the
   * shape they had before the flag existed. */
  if (loaded.target !== null) payload.target = loaded.target;
  return jsonOut(EXIT_OK, JSON.stringify(payload));
}

function runSpecFmt(args: readonly string[]): ExperimentalResult {
  const flags = parseFlags(args);
  const loaded = loadSpecFromFlags(flags);
  if (!loaded.ok) return loaded.result;
  return {
    status: EXIT_OK,
    report: null,
    json: null,
    text: formatSpecInfix(loaded.spec.spec),
    error: "",
  };
}

function runSpecEval(args: readonly string[]): ExperimentalResult {
  const flags = parseFlags(args);
  const loaded = loadSpecFromFlags(flags);
  if (!loaded.ok) return loaded.result;

  const casesPath = flagValue(flags, "cases");
  if (casesPath === null || casesPath.length === 0) {
    return usageError("missing required --cases <path>");
  }
  const maxRes = parseMaxIters(flagValue(flags, "max-iters"));
  if (!maxRes.ok) return maxRes.result;

  const casesFile = readBoundedUtf8(casesPath, "cases");
  if (!casesFile.ok) return casesFile.result;

  const report = evaluateCasesJson(loaded.spec.spec, casesFile.text, maxRes.value);
  const out = loaded.target !== null ? { ...report, target: loaded.target } : report;
  return jsonOut(report.ok ? EXIT_OK : EXIT_REFUSED, JSON.stringify(out));
}

function sha256Utf8(text: string): string {
  return "sha256:" + createHash("sha256").update(text).digest("hex");
}

function parseNonNegIntFlag(raw: string | null, flagName: string): { ok: true; value: number | null } | { ok: false; result: ExperimentalResult } {
  if (raw === null) return { ok: true, value: null };
  const s = raw.trim();
  let n = NaN;
  if (/^0x[0-9a-fA-F]+$/.test(s)) {
    n = parseInt(s.slice(2), 16);
  } else if (/^[0-9]+$/.test(s)) {
    n = Number(s);
  }
  if (!Number.isSafeInteger(n) || n < 0 || n > 0x100_0000) {
    return { ok: false, result: usageError(`--${flagName} must be a non-negative integer or 0x hex value`) };
  }
  return { ok: true, value: n };
}

function isSafeVcName(vcName: string): boolean {
  if (vcName.length === 0) return false;
  for (let i = 0; i < vcName.length; i++) {
    const c = vcName.charCodeAt(i);
    const ok = (c >= 97 && c <= 122) || (c >= 48 && c <= 57) || c === 95;
    if (!ok) return false;
  }
  return true;
}

function writeSmtFileSafe(dirPath: string, vcName: string, content: string): boolean {
  if (!isSafeVcName(vcName)) return false;
  const fullPath = join(dirPath, vcName + ".smt2");
  try {
    const existing = lstatSync(fullPath);
    if (existing.isSymbolicLink() || !existing.isFile()) return false;
  } catch {
    // target does not exist yet
  }
  const tmpPath = join(dirPath, "." + vcName + "." + String(process.pid) + ".tmp");
  let wroteTmp = false;
  try {
    writeFileSync(tmpPath, content, { flag: "wx", mode: 0o600 });
    wroteTmp = true;
    renameSync(tmpPath, fullPath);
    return true;
  } catch {
    if (wroteTmp) {
      try {
        unlinkSync(tmpPath);
      } catch {
        // ignore cleanup failure
      }
    }
    return false;
  }
}

function readBoundedBytes(path: string, label: string): { ok: true; bytes: number[] } | { ok: false; result: ExperimentalResult } {
  if (process.platform === "win32") {
    try {
      if (lstatSync(path).isSymbolicLink()) {
        return {
          ok: false,
          result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-unreadable", message: `${label} path refuses symbolic links: ${path}` })),
        };
      }
    } catch {
      return {
        ok: false,
        result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-not-found", message: `${label} file not found: ${path}` })),
      };
    }
  }
  let fd = -1;
  try {
    fd = openSync(path, REGULAR_READ_FLAGS);
  } catch (error) {
    const msg = error instanceof Error ? error.message : String(error);
    const code = msg.indexOf("ELOOP") >= 0 ? "file-symlink-refused" : msg.indexOf("ENOENT") >= 0 ? "file-not-found" : "file-unreadable";
    return {
      ok: false,
      result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code, message: `${label} file unreadable: ${path}` })),
    };
  }
  try {
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-not-regular", message: `${label} path is not a regular file: ${path}` })) };
    }
    if (st.size > MAX_JSON_CHARS) {
      return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-too-large", message: `${label} file exceeds ${String(MAX_JSON_CHARS)} bytes` })) };
    }
    const limit = MAX_JSON_CHARS + 1;
    const chunks: Buffer[] = [];
    let total = 0;
    while (total < limit) {
      const remaining = limit - total;
      const want = remaining < 65536 ? remaining : 65536;
      const chunk = Buffer.alloc(want);
      const n = readSync(fd, chunk, 0, want, null);
      if (n <= 0) break;
      chunks.push(n === want ? chunk : chunk.subarray(0, n));
      total += n;
    }
    if (total > MAX_JSON_CHARS) {
      return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-too-large", message: `${label} file exceeds ${String(MAX_JSON_CHARS)} bytes` })) };
    }
    const merged = Buffer.concat(chunks, total);
    const out: number[] = [];
    for (let i = 0; i < merged.length; i++) out.push(merged[i] as number);
    return { ok: true, bytes: out };
  } catch {
    return { ok: false, result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "file-unreadable", message: `${label} file unreadable: ${path}` })) };
  } finally {
    if (fd >= 0) {
      try { closeSync(fd); } catch { /* ignore */ }
    }
  }
}

type PreparedProve =
  | { kind: "done"; result: ExperimentalResult }
  | {
      kind: "solve";
      target: ProofTarget;
      lowering: string;
      irSchema: string | null;
      proofMode: "full" | "functional" | "side-channel";
      smtOnlyGate: boolean;
      hasSecrets: boolean;
      hasPendingTier2: boolean;
      profileId: string;
      codeBytes: number;
      insnCount: number;
      codeSha256: string;
      rodataOffset: number | null;
      rodataBytes: number | null;
      rodataSha256: string | null;
      elfSegmentAlign: number | null;
      contractSha256: string | null;
      specSha256: string;
      hintsSha256: string | null;
      vcSetSha256: string;
      vcs: readonly VcSolveInput[];
      plan: Extract<ResolvedSolverPlan, { ok: true }>;
      crosscheckSolver: boolean;
      timeoutMs: number;
      rlimit: number | null;
      cacheEnabled: boolean;
      cacheDir: string;
      cacheMaxBytes: number;
      cacheKey: string;
      jobs: number;
      usePersistentZ3: boolean;
      buildSideChannelReceipt: (erasureStatus: SecretErasureStatus) => SideChannelReceipt;
    };

function donePrep(result: ExperimentalResult): PreparedProve {
  return { kind: "done", result };
}

function sha256BytesHex(bytes: readonly number[]): string {
  const buf = Buffer.alloc(bytes.length);
  for (let i = 0; i < bytes.length; i++) buf[i] = bytes[i] as number;
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

function prepareProve(args: readonly string[]): PreparedProve {
  const flags = parseFlags(args);
  const cacheDirRaw = flagValue(flags, "cache-dir");
  const cacheDir = cacheDirRaw !== null && cacheDirRaw.length > 0 ? cacheDirRaw : defaultProveCacheDir();
  const clearCacheFlag = flags.some((f) => f.name === "clear-cache");
  if (clearCacheFlag) {
    const cleared = clearProofCache(cacheDir);
    if (!cleared.ok) {
      return donePrep(
        jsonOut(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            action: "clear-cache",
            code: cleared.code,
            message: cleared.message,
          }),
        ),
      );
    }
    return donePrep(
      jsonOut(
        EXIT_OK,
        JSON.stringify({
          ok: true,
          action: "clear-cache",
          cache_dir: cleared.cacheDir,
          removed_entries: cleared.removedEntries,
          freed_bytes: cleared.freedBytes,
        }),
      ),
    );
  }

  const noCacheFlag = flags.some((f) => f.name === "no-cache");
  const cacheMaxMbRaw = flagValue(flags, "cache-max-mb");
  let cacheMaxMb = PROVE_CACHE_DEFAULT_MAX_MB;
  if (cacheMaxMbRaw !== null) {
    const parsedMb = Number(cacheMaxMbRaw);
    if (!Number.isInteger(parsedMb) || parsedMb < 1 || parsedMb > 10_240) {
      return donePrep(usageError("--cache-max-mb must be an integer in [1, 10240]"));
    }
    cacheMaxMb = parsedMb;
  }
  const cacheMaxBytes = cacheMaxMb * 1024 * 1024;
  const cacheEnabled = !noCacheFlag;

  const targetRaw = flagValue(flags, "target") ?? "linux-x86_64";
  if (targetRaw !== "linux-x86_64" && targetRaw !== "linux-aarch64" && targetRaw !== "wasm32" && targetRaw !== "wasm64") {
    return donePrep(usageError("--target must be 'linux-x86_64', 'linux-aarch64', 'wasm32', or 'wasm64'"));
  }
  const target: ProofTarget = targetRaw;
  const isWasmTarget = target === "wasm32" || target === "wasm64";
  const wasmPath = flagValue(flags, "wasm");
  const funcSelector = flagValue(flags, "func");
  if (isWasmTarget && (funcSelector === null || funcSelector.length === 0)) {
    return donePrep(usageError(`${target} prove requires --func <export-name-or-index>`));
  }

  let hexPath: string | null = null;
  let specPath: string;
  let contractPath: string | null = null;
  let hintsPath: string | null = null;
  if (isWasmTarget && wasmPath !== null && wasmPath.length > 0) {
    const rawSpec = flagValue(flags, "spec");
    if (rawSpec === null || rawSpec.length === 0) {
      return donePrep(usageError("missing required --spec <path>"));
    }
    specPath = rawSpec;
    contractPath = flagValue(flags, "contract");
    hintsPath = flagValue(flags, "hints");
  } else {
    const discovered = discoverAnatomyProofTarget({
      dir: flagValue(flags, "dir"),
      hexPath: flagValue(flags, "hex"),
      specPath: flagValue(flags, "spec"),
      contractPath: flagValue(flags, "contract"),
      hintsPath: flagValue(flags, "hints"),
      arch:
        flagValue(flags, "arch") ??
        (target === "wasm64" ? "wasm64" : target === "wasm32" ? "wasm32" : target === "linux-aarch64" ? "aarch64" : null),
      routine: flagValue(flags, "routine"),
    });
    if (!discovered.ok) {
      return donePrep(
        discovered.code === "usage"
          ? usageError(discovered.message)
          : jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: discovered.code, message: discovered.message })),
      );
    }
    hexPath = discovered.hexPath;
    specPath = discovered.specPath;
    contractPath = discovered.contractPath;
    hintsPath = discovered.hintsPath;
  }
  const specFile = readBoundedUtf8(specPath, "spec");
  if (!specFile.ok) return donePrep(specFile.result);

  let contractText: string | null = null;
  let parsedContract: RoutineContract | null = null;
  if (contractPath !== null && contractPath.length > 0) {
    const cFile = readBoundedUtf8(contractPath, "contract");
    if (!cFile.ok) return donePrep(cFile.result);
    contractText = cFile.text;
  }
  const parsedSpec = parseAndValidateSpec(specFile.text, contractText);
  if (!parsedSpec.ok) {
    return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: parsedSpec.code, message: parsedSpec.message })));
  }
  if (contractText !== null) {
    const cJson = parseJson(contractText);
    if (!cJson.ok) {
      return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "contract-invalid", message: cJson.message })));
    }
    const cValid = validateContract(cJson.value);
    if (!cValid.ok) {
      return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "contract-invalid", message: cValid.errors[0]?.message ?? "invalid contract" })));
    }
    if (isWasmTarget || cValid.value.target !== target) {
      return donePrep(
        jsonOut(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            verdict: "ERROR",
            code: "prove-unsupported-target",
            message: `${target} prover does not support contract target "${cValid.value.target}"`,
          }),
        ),
      );
    }
    parsedContract = cValid.value;
  }

  const profileRaw = flagValue(flags, "profile");
  let profile: LeafProfile | null;
  if (target === "linux-aarch64") {
    if (profileRaw !== null) {
      profile = arm64ProfileById(profileRaw);
    } else if (parsedContract !== null) {
      profile = arm64ProfileById(parsedContract.isa_profile) ?? LEAF_ARM64_PROFILE;
    } else {
      profile = LEAF_ARM64_PROFILE;
    }
  } else {
    if (profileRaw !== null) {
      profile = profileById(profileRaw);
    } else if (parsedContract !== null) {
      profile = profileById(parsedContract.isa_profile) ?? FUNC_V2_PROFILE;
    } else {
      profile = FUNC_V2_PROFILE;
    }
  }
  if (profile === null) {
    return donePrep(usageError(`unknown --profile "${String(profileRaw)}" for target "${target}"`));
  }

  let hints: ProofHints | null = null;
  let hintsSha256: string | null = null;
  if (hintsPath !== null && hintsPath.length > 0) {
    const hFile = readBoundedUtf8(hintsPath, "hints");
    if (!hFile.ok) return donePrep(hFile.result);
    const hRes = parseProofHints(hFile.text, parsedSpec.spec);
    if (!hRes.ok) {
      return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: hRes.code, message: hRes.message })));
    }
    if (hRes.hints.target !== targetRaw) {
      return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "hints-target-mismatch", message: `hints target '${hRes.hints.target}' does not match --target '${targetRaw}'` })));
    }
    hints = hRes.hints;
    hintsSha256 = sha256Utf8(hFile.text);
  }

  let routineBytes: number[] = [];
  let sliceOffset = 0;
  let linkedImageSha256: string | null = null;
  if (isWasmTarget) {
    if (wasmPath !== null && wasmPath.length > 0) {
      const wf = readBoundedBytes(wasmPath, "wasm");
      if (!wf.ok) return donePrep(wf.result);
      routineBytes = wf.bytes;
      linkedImageSha256 = sha256BytesHex(wf.bytes);
    } else {
      const hf = readBoundedUtf8(hexPath as string, "hex");
      if (!hf.ok) return donePrep(hf.result);
      const ph = parseHexInput(hf.text);
      if (!ph.ok) return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "hex-invalid", message: ph.error })));
      routineBytes = ph.bytes;
      linkedImageSha256 = sha256BytesHex(ph.bytes);
    }
  } else {
    const hexFile = readBoundedUtf8(hexPath as string, "hex");
    if (!hexFile.ok) return donePrep(hexFile.result);
    const parsedHex = parseHexWithGaps(hexFile.text, hexPath as string);
    if (!parsedHex.ok) {
      return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "hex-invalid", message: parsedHex.error })));
    }
    const offRes = parseNonNegIntFlag(flagValue(flags, "offset"), "offset");
    if (!offRes.ok) return donePrep(offRes.result);
    const lenRes = parseNonNegIntFlag(flagValue(flags, "length"), "length");
    if (!lenRes.ok) return donePrep(lenRes.result);

    const hexBytes = parsedHex.map.bytes;
    linkedImageSha256 = sha256BytesHex(hexBytes);
    const start = offRes.value ?? 0;
    const end = lenRes.value !== null ? start + lenRes.value : hexBytes.length;
    if (start > hexBytes.length || end > hexBytes.length || end <= start) {
      return donePrep(
        jsonOut(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            code: "hex-range-invalid",
            message: `slice [${String(start)}, ${String(end)}) is outside hex image of ${String(hexBytes.length)} bytes`,
          }),
        ),
      );
    }
    sliceOffset = start;
    routineBytes = hexBytes.slice(start, end);
  }

  const solverRaw = flagValue(flags, "solver") ?? "auto";
  if (
    solverRaw !== "none" &&
    solverRaw !== "z3" &&
    solverRaw !== "bitwuzla" &&
    solverRaw !== "portfolio" &&
    solverRaw !== "auto"
  ) {
    return { kind: "done", result: usageError("--solver must be one of none, z3, bitwuzla, portfolio, auto") };
  }
  const solverChoice: SolverChoice = solverRaw;
  const crosscheckSolver = flags.some((f) => f.name === "crosscheck-solver");
  if (crosscheckSolver && solverChoice === "none") {
    return { kind: "done", result: usageError("--crosscheck-solver cannot be combined with --solver none") };
  }

  const timeoutRaw = flagValue(flags, "timeout-ms");
  let timeoutMs = 15_000;
  if (timeoutRaw !== null) {
    const parsedT = Number(timeoutRaw);
    if (!Number.isFinite(parsedT) || parsedT < 100 || parsedT > 60_000) {
      return { kind: "done", result: usageError("--timeout-ms must be in [100, 60000]") };
    }
    timeoutMs = clampSolverTimeout(parsedT);
  }

  const rlimitRaw = flagValue(flags, "rlimit");
  let rlimit: number | null = null;
  if (rlimitRaw !== null) {
    if (!/^[0-9]+$/.test(rlimitRaw)) {
      return { kind: "done", result: usageError(`--rlimit must be an integer in [${String(MIN_SOLVER_RLIMIT)}, ${String(MAX_SOLVER_RLIMIT)}]`) };
    }
    const parsedR = Number(rlimitRaw);
    if (!Number.isSafeInteger(parsedR) || parsedR < MIN_SOLVER_RLIMIT || parsedR > MAX_SOLVER_RLIMIT) {
      return { kind: "done", result: usageError(`--rlimit must be an integer in [${String(MIN_SOLVER_RLIMIT)}, ${String(MAX_SOLVER_RLIMIT)}]`) };
    }
    rlimit = clampSolverRlimit(parsedR);
  }

  const jobsRaw = flagValue(flags, "jobs");
  let jobs = Math.min(Math.max(1, availableParallelism()), 8);
  if (jobsRaw !== null) {
    const parsedJ = Number(jobsRaw);
    if (!Number.isInteger(parsedJ) || parsedJ < 1 || parsedJ > 32) {
      return { kind: "done", result: usageError("--jobs must be an integer in [1, 32]") };
    }
    jobs = parsedJ;
  }
  const usePersistentZ3 = !flags.some((f) => f.name === "no-persistent-z3");

  const emitDir = flagValue(flags, "emit-smt2");
  if (emitDir !== null && emitDir.length > 0) {
    try {
      const dstStat = lstatSync(emitDir);
      if (dstStat.isSymbolicLink() || !dstStat.isDirectory()) {
        return { kind: "done", result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "emit-dir-invalid", message: `--emit-smt2 path must be a non-symlink directory: ${emitDir}` })) };
      }
    } catch {
      return { kind: "done", result: jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "emit-dir-invalid", message: `--emit-smt2 directory does not exist: ${emitDir}` })) };
    }
  }

  const smtOnlyGate = flags.some((f) => f.name === "smt-only");
  const fragmentExitRaws = flagValues(flags, "fragment-exit");
  if ((smtOnlyGate || fragmentExitRaws.length > 0) && targetRaw !== "linux-x86_64" && targetRaw !== "linux-aarch64") {
    return donePrep(usageError("--smt-only and --fragment-exit are only supported for --target linux-x86_64 and linux-aarch64"));
  }
  if (smtOnlyGate && (parsedContract !== null || profileRaw !== null)) {
    return donePrep(usageError("--smt-only may not be combined with --contract or --profile"));
  }
  const fragmentExits: number[] = [];
  for (let i = 0; i < fragmentExitRaws.length; i++) {
    const off = parseSignedOffsetStr(fragmentExitRaws[i] as string);
    if (off === null) {
      return donePrep(usageError(`invalid --fragment-exit offset '${fragmentExitRaws[i] as string}'`));
    }
    fragmentExits.push(off);
  }

  const modeRaw = flagValue(flags, "mode") ?? "full";
  if (modeRaw !== "full" && modeRaw !== "functional" && modeRaw !== "side-channel") {
    return donePrep(usageError("--mode must be one of full, functional, side-channel"));
  }
  const proofMode: "full" | "functional" | "side-channel" = modeRaw;

  if (!isProveFunctionalSupportedProfile(profile.id) && proofMode !== "side-channel") {
    return donePrep(
      jsonOut(
        EXIT_REFUSED,
        JSON.stringify({
          ok: false,
          verdict: "ERROR",
          code: "profile-verify-only",
          profile: profile.id,
          scope: profileScope(profile.id),
          project_and_prove_supported: false,
          message: `profile ${profile.id} is verify-only and is not supported for --mode ${proofMode} (use --mode side-channel for constant-time checks)`,
        }),
      ),
    );
  }

  const defaultCtModel: CtModelId =
    target === "wasm64"
      ? "wasm64-ct-v1"
      : target === "wasm32"
        ? "wasm32-ct-v1"
        : target === "linux-aarch64"
          ? "aarch64-dit-v1"
          : "x86_64-doitm-v1";
  const ctModelRaw = flagValue(flags, "ct-model") ?? defaultCtModel;
  if (
    ctModelRaw !== "x86_64-doitm-v1" &&
    ctModelRaw !== "x86_64-no-mul-v1" &&
    ctModelRaw !== "aarch64-dit-v1" &&
    ctModelRaw !== "wasm32-ct-v1" &&
    ctModelRaw !== "wasm32-ct-strict-v1" &&
    ctModelRaw !== "wasm64-ct-v1" &&
    ctModelRaw !== "wasm64-ct-strict-v1"
  ) {
    return donePrep(usageError("--ct-model must be one of x86_64-doitm-v1, x86_64-no-mul-v1, aarch64-dit-v1, wasm32-ct-v1, wasm32-ct-strict-v1, wasm64-ct-v1, wasm64-ct-strict-v1"));
  }
  const ctModel: CtModelId = ctModelRaw;
  const isWasm32Model = ctModel === "wasm32-ct-v1" || ctModel === "wasm32-ct-strict-v1";
  const isWasm64Model = ctModel === "wasm64-ct-v1" || ctModel === "wasm64-ct-strict-v1";
  if (target === "wasm32" && !isWasm32Model) {
    return donePrep(usageError(`--ct-model '${ctModel}' is not valid for --target wasm32 (use wasm32-ct-v1 or wasm32-ct-strict-v1)`));
  }
  if (target !== "wasm32" && isWasm32Model) {
    return donePrep(usageError(`--ct-model '${ctModel}' is only valid for --target wasm32`));
  }
  if (target === "wasm64" && !isWasm64Model) {
    return donePrep(usageError(`--ct-model '${ctModel}' is not valid for --target wasm64 (use wasm64-ct-v1 or wasm64-ct-strict-v1)`));
  }
  if (target !== "wasm64" && isWasm64Model) {
    return donePrep(usageError(`--ct-model '${ctModel}' is only valid for --target wasm64`));
  }
  if (target === "linux-aarch64" && ctModel !== "aarch64-dit-v1") {
    return donePrep(usageError(`--ct-model '${ctModel}' is not valid for --target linux-aarch64 (use aarch64-dit-v1)`));
  }
  if (target !== "linux-aarch64" && ctModel === "aarch64-dit-v1") {
    return donePrep(usageError("--ct-model 'aarch64-dit-v1' is only valid for --target linux-aarch64"));
  }

  const contractSha256 = contractText !== null ? sha256Utf8(contractText) : null;

  const hasSecrets = (parsedSpec.spec.secrets ?? null) !== null;

  if (proofMode === "side-channel" && !hasSecrets) {
    return donePrep(
      jsonOut(
        EXIT_REFUSED,
        JSON.stringify({
          ok: false,
          verdict: "ERROR",
          code: "prove-no-secrets-declared",
          message: "--mode side-channel requires a 'secrets' block in spec.json",
        }),
      ),
    );
  }
  if (hasSecrets && proofMode !== "functional") {
    if (targetRaw !== "linux-x86_64" && targetRaw !== "linux-aarch64" && targetRaw !== "wasm32" && targetRaw !== "wasm64") {
      return donePrep(
        jsonOut(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            verdict: "ERROR",
            code: "prove-unsupported-target",
            message: `side-channel proofs currently support --target linux-x86_64, linux-aarch64, wasm32, and wasm64, got '${targetRaw}'`,
          }),
        ),
      );
    }
    if ((targetRaw === "linux-x86_64" || targetRaw === "linux-aarch64") && parsedContract === null) {
      return donePrep(
        jsonOut(
          EXIT_REFUSED,
          JSON.stringify({
            ok: false,
            verdict: "ERROR",
            code: "prove-contract-required",
            message: `${targetRaw} side-channel proofs require --contract <path> as the single source of ABI bindings and disjoint_pairs`,
          }),
        ),
      );
    }
  }

  let sideChannelOk: SideChannelSuccess | null = null;
  if (isWasmTarget) {
    if (hasSecrets && proofMode !== "functional") {
      const isWasm64 = target === "wasm64";
      const wasmLeafProfile = isWasm64 ? WASM64_BROWSER_PROFILE : WASM32_SIMD_PROFILE;
      const decWasm = decodeWasmModule(routineBytes, { simd: true, memory64: isWasm64 });
      let resolvedWasmSelector: string | number = funcSelector as string;
      if (decWasm.ok) {
        const resFunc = resolveWasmFuncBody(decWasm.module, funcSelector as string);
        if (!resFunc.ok) {
          return donePrep(
            jsonOut(
              EXIT_REFUSED,
              JSON.stringify({
                ok: false,
                verdict: "ERROR",
                code: "prove-func-not-found",
                proof_mode: proofMode,
                profile: wasmLeafProfile.id,
                message: resFunc.message,
              }),
            ),
          );
        }
        resolvedWasmSelector = resFunc.funcIndex;
      }
      const wasmLeafCheck = verifyWasmModuleLeaf(routineBytes, {
        profile: wasmLeafProfile,
        funcSelector: resolvedWasmSelector,
      });
      if (!wasmLeafCheck.ok) {
        return donePrep(
          jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "VERIFY_FAILED",
              code: "prove-verify-failed",
              verify_code: wasmLeafCheck.code,
              profile: wasmLeafProfile.id,
              offset: wasmLeafCheck.offset,
              bytes_hex: wasmLeafCheck.bytesHex,
              violated_invariant: wasmLeafCheck.violatedInvariant,
              message: wasmLeafCheck.message,
            }),
          ),
        );
      }
      const scRes = isWasm64
        ? verifySideChannelWasm64(
            routineBytes,
            funcSelector as string,
            parsedSpec.spec,
            hints,
            ctModel as Wasm64CtModelId,
          )
        : verifySideChannelWasm32(
            routineBytes,
            funcSelector as string,
            parsedSpec.spec,
            hints,
            ctModel as Wasm32CtModelId,
          );
      if (!scRes.ok) {
        return donePrep(
          jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "SIDE_CHANNEL_FAILED",
              code: scRes.code,
              proof_mode: proofMode,
              profile: wasmLeafProfile.id,
              contract_sha256: contractSha256,
              offset: scRes.offset,
              bytes_hex: scRes.bytesHex,
              op_name: scRes.opName,
              violated_invariant: scRes.violatedInvariant,
              detail: scRes.detail,
              message: scRes.message,
              side_channel: {
                checked: true,
                ok: false,
                model: ctModel,
                host_jit_erasure_unverified: true,
                secret_erasure: "failed",
              },
            }),
          ),
        );
      }
      sideChannelOk = scRes;
    }
  } else {
    if (!smtOnlyGate) {
      const leafCheck = verifyLeafWithStates(routineBytes, profile, null, parsedContract);
      if (!leafCheck.ok) {
        return donePrep(
          jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "VERIFY_FAILED",
              code: "prove-verify-failed",
              verify_code: leafCheck.result.code,
              profile: profile.id,
              offset: leafCheck.result.offset,
              bytes_hex: leafCheck.result.bytesHex,
              violated_invariant: leafCheck.result.violatedInvariant,
              message: leafCheck.result.message,
            }),
          ),
        );
      }
      if (hasSecrets && proofMode !== "functional") {
        const scRes =
          targetRaw === "linux-aarch64"
            ? verifySideChannelArm64(
                leafCheck.insns,
                leafCheck.states,
                parsedSpec.spec,
                parsedContract as RoutineContract,
                hints,
                profile,
                ctModel as Arm64CtModelId,
              )
            : verifySideChannelX64(
                leafCheck.insns,
                leafCheck.states,
                parsedSpec.spec,
                parsedContract as RoutineContract,
                hints,
                profile,
                ctModel,
              );
        if (!scRes.ok) {
          return donePrep(
            jsonOut(
              EXIT_REFUSED,
              JSON.stringify({
                ok: false,
                verdict: "SIDE_CHANNEL_FAILED",
                code: scRes.code,
                proof_mode: proofMode,
                profile: profile.id,
                contract_sha256: contractSha256,
                offset: scRes.offset,
                bytes_hex: scRes.bytesHex,
                op_name: scRes.opName,
                violated_invariant: scRes.violatedInvariant,
                detail: scRes.detail,
                message: scRes.message,
                side_channel: {
                  checked: true,
                  ok: false,
                  model: ctModel,
                  secret_erasure: "failed",
                },
              }),
            ),
          );
        }
        sideChannelOk = scRes;
      }
    } else if (targetRaw === "linux-aarch64") {
      if (routineBytes.length === 0 || routineBytes.length > 65536) {
        return donePrep(
          jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "VERIFY_FAILED",
              code: "prove-verify-failed",
              verify_code: "capacity-overflow",
              profile: "smt-only",
              message: `routine length ${String(routineBytes.length)} bytes is outside [1, 65536]`,
            }),
          ),
        );
      }
      const decCheck = decodeArm64Leaf(routineBytes);
      if (!decCheck.ok) {
        return donePrep(
          jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "VERIFY_FAILED",
              code: "prove-verify-failed",
              verify_code: "decode-error",
              profile: "smt-only",
              offset: decCheck.offset,
              message: decCheck.message,
            }),
          ),
        );
      }
      for (let i = 0; i < decCheck.insns.length; i++) {
        const di = decCheck.insns[i] as (typeof decCheck.insns)[number];
        const refsX18 =
          (di.dstReg !== null && arm64NormalizeReg(di.dstReg) === "x18") ||
          (di.srcReg !== null && arm64NormalizeReg(di.srcReg) === "x18") ||
          di.readsRegs.some((r) => arm64NormalizeReg(r) === "x18") ||
          di.writesRegs.some((r) => arm64NormalizeReg(r) === "x18");
        if (refsX18) {
          return donePrep(
            jsonOut(
              EXIT_REFUSED,
              JSON.stringify({
                ok: false,
                verdict: "VERIFY_FAILED",
                code: "prove-verify-failed",
                verify_code: "opcode-not-allowed",
                profile: "smt-only",
                offset: di.offset,
                message: `${di.opName} references forbidden platform register x18 under --smt-only`,
              }),
            ),
          );
        }
        if (
          di.opClass === "syscall" ||
          di.opClass === "atomic" ||
          di.opClass === "sysreg" ||
          di.opClass === "adr" ||
          di.opClass === "jmp_indirect"
        ) {
          return donePrep(
            jsonOut(
              EXIT_REFUSED,
              JSON.stringify({
                ok: false,
                verdict: "VERIFY_FAILED",
                code: "prove-verify-failed",
                verify_code: "opcode-not-allowed",
                profile: "smt-only",
                offset: di.offset,
                message: `${di.opName} is forbidden under --smt-only`,
              }),
            ),
          );
        }
        if (di.opClass === "ret") {
          const named = di.srcReg !== null && di.srcReg !== "" ? di.srcReg : (di.readsRegs[0] ?? "x30");
          if (arm64NormalizeReg(named) !== "x30") {
            return donePrep(
              jsonOut(
                EXIT_REFUSED,
                JSON.stringify({
                  ok: false,
                  verdict: "VERIFY_FAILED",
                  code: "prove-verify-failed",
                  verify_code: "opcode-not-allowed",
                  profile: "smt-only",
                  offset: di.offset,
                  message: `ret ${named}: only ret via x30 is allowed under --smt-only`,
                }),
              ),
            );
          }
        }
      }
    } else {
      const FORBIDDEN_SMT_ONLY_OPS = new Set<string>(["syscall", "cld", "std", "ud2", "hlt", "cli", "sti", "int", "int3", "sysenter", "sysexit"]);
      if (routineBytes.length === 0 || routineBytes.length > 65536) {
        return donePrep(
          jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "VERIFY_FAILED",
              code: "prove-verify-failed",
              verify_code: "capacity-overflow",
              profile: "smt-only",
              message: `routine length ${String(routineBytes.length)} bytes is outside [1, 65536]`,
            }),
          ),
        );
      }
      const decCheck = decodeLeaf(routineBytes);
      if (!decCheck.ok) {
        return donePrep(
          jsonOut(
            EXIT_REFUSED,
            JSON.stringify({
              ok: false,
              verdict: "VERIFY_FAILED",
              code: "prove-verify-failed",
              verify_code: "decode-error",
              profile: "smt-only",
              offset: decCheck.offset,
              message: decCheck.message,
            }),
          ),
        );
      }
      for (let i = 0; i < decCheck.insns.length; i++) {
        const di = decCheck.insns[i] as (typeof decCheck.insns)[number];
        const commonRefusal = commonProfileRefusal(di, "smt-only");
        if (commonRefusal !== null && commonRefusal.ok === false) {
          return donePrep(
            jsonOut(
              EXIT_REFUSED,
              JSON.stringify({
                ok: false,
                verdict: "VERIFY_FAILED",
                code: "prove-verify-failed",
                verify_code: commonRefusal.code,
                profile: "smt-only",
                offset: di.offset,
                message: commonRefusal.message,
              }),
            ),
          );
        }
        if (FORBIDDEN_SMT_ONLY_OPS.has(di.opName) || di.lockPrefix) {
          return donePrep(
            jsonOut(
              EXIT_REFUSED,
              JSON.stringify({
                ok: false,
                verdict: "VERIFY_FAILED",
                code: "prove-verify-failed",
                verify_code: "opcode-not-allowed",
                profile: "smt-only",
                offset: di.offset,
                message: `${di.opName} is forbidden under --smt-only`,
              }),
            ),
          );
        }
      }
    }
  }

  const spec = parsedSpec.spec;
  const specSecrets = spec.secrets ?? null;
  const specSha256 = sha256Utf8(specFile.text);

  function buildSideChannelReceipt(erasureStatus: SecretErasureStatus): SideChannelReceipt {
    if (specSecrets === null) {
      return { checked: false };
    }
    if (proofMode === "functional") {
      return { checked: false, skipped_by_mode: true };
    }
    if (sideChannelOk === null) {
      return { checked: false };
    }
    if (sideChannelOk.hostJitErasureUnverified === true) {
      return {
        checked: true,
        ok: erasureStatus === "proved",
        model: sideChannelOk.model,
        assumed_cpu_feature: sideChannelOk.assumedCpuFeature,
        cpu_timing_mode_attested: false,
        host_jit_erasure_unverified: true,
        latency_table_sha256: sideChannelOk.latencyTableSha256,
        transfer_tables_sha256: sideChannelOk.transferTablesSha256,
        constant_time: true,
        secret_erasure: erasureStatus,
        declassified: sideChannelOk.declassified,
        erased_regs_checked: sideChannelOk.erasedRegsChecked,
        erased_stack_bytes: sideChannelOk.erasedStackBytes,
        erased_memory_spans: sideChannelOk.erasedMemorySpans,
      };
    }
    const doitmRev = sideChannelOk.doitmListRevision ?? null;
    if (doitmRev !== null) {
      return {
        checked: true,
        ok: erasureStatus === "proved",
        model: sideChannelOk.model,
        assumed_cpu_feature: sideChannelOk.assumedCpuFeature,
        doitm_list_revision: doitmRev,
        cpu_timing_mode_attested: false,
        latency_table_sha256: sideChannelOk.latencyTableSha256,
        transfer_tables_sha256: sideChannelOk.transferTablesSha256,
        constant_time: true,
        secret_erasure: erasureStatus,
        declassified: sideChannelOk.declassified,
        erased_regs_checked: sideChannelOk.erasedRegsChecked,
        erased_stack_bytes: sideChannelOk.erasedStackBytes,
        erased_memory_spans: sideChannelOk.erasedMemorySpans,
      };
    }
    return {
      checked: true,
      ok: erasureStatus === "proved",
      model: sideChannelOk.model,
      assumed_cpu_feature: sideChannelOk.assumedCpuFeature,
      cpu_timing_mode_attested: false,
      latency_table_sha256: sideChannelOk.latencyTableSha256,
      transfer_tables_sha256: sideChannelOk.transferTablesSha256,
      constant_time: true,
      secret_erasure: erasureStatus,
      declassified: sideChannelOk.declassified,
      erased_regs_checked: sideChannelOk.erasedRegsChecked,
      erased_stack_bytes: sideChannelOk.erasedStackBytes,
      erased_memory_spans: sideChannelOk.erasedMemorySpans,
    };
  }

  // Side-channel-only mode with zero Tier-2 SMT erasure obligations needs no SMT solver.
  if (proofMode === "side-channel" && sideChannelOk !== null && sideChannelOk.tier2EraseObligations.length === 0) {
    const codeHashBuf = Buffer.alloc(routineBytes.length);
    for (let i = 0; i < routineBytes.length; i++) codeHashBuf[i] = routineBytes[i] as number;
    const codeSha = "sha256:" + createHash("sha256").update(codeHashBuf).digest("hex");
    const scReceipt = buildSideChannelReceipt("proved");
    const emptyVcs: string[] = [];
    const emptyQueries: SolvedQueryRecord[] = [];
    const emptyCrosscheck: CrosscheckSummary = { enabled: false, agreed: 0, disagreed: 0, ineligible: 0 };
    const payload =
      profileScope(profile.id) === "verify-only"
        ? JSON.stringify({
            ok: true,
            verdict: "SIDE_CHANNEL_PROVED",
            code: "ok",
            proof_mode: proofMode,
            profile: profile.id,
            scope: "verify-only",
            project_and_prove_supported: false,
            code_bytes: routineBytes.length,
            code_sha256: codeSha,
            contract_sha256: contractSha256,
            spec_sha256: specSha256,
            hints_sha256: hintsSha256,
            vc_set_sha256: null,
            solved_query_set_sha256: null,
            solver: "none",
            solver_version: null,
            solver_mode: "none" as SolverMode,
            secondary_solver: null,
            secondary_solver_version: null,
            crosscheck: emptyCrosscheck,
            vcs: emptyVcs,
            solved_queries: emptyQueries,
            side_channel: scReceipt,
          })
        : JSON.stringify({
            ok: true,
            verdict: "SIDE_CHANNEL_PROVED",
            code: "ok",
            proof_mode: proofMode,
            profile: profile.id,
            code_bytes: routineBytes.length,
            code_sha256: codeSha,
            contract_sha256: contractSha256,
            spec_sha256: specSha256,
            hints_sha256: hintsSha256,
            vc_set_sha256: null,
            solved_query_set_sha256: null,
            solver: "none",
            solver_version: null,
            solver_mode: "none" as SolverMode,
            secondary_solver: null,
            secondary_solver_version: null,
            crosscheck: emptyCrosscheck,
            vcs: emptyVcs,
            solved_queries: emptyQueries,
            side_channel: scReceipt,
          });
    return donePrep(jsonOut(EXIT_OK, payload));
  }

  const emitted =
    target === "wasm64"
      ? emitWasm64ProofVcs(routineBytes, funcSelector as string, parsedSpec.spec, hints, proofMode === "side-channel")
      : target === "wasm32"
        ? emitWasm32ProofVcs(routineBytes, funcSelector as string, parsedSpec.spec, hints, proofMode === "side-channel")
        : target === "linux-aarch64"
          ? emitArm64ProofVcs(routineBytes, parsedSpec.spec, hints, proofMode === "side-channel", smtOnlyGate, fragmentExits)
          : emitX64ProofVcs(routineBytes, parsedSpec.spec, hints, proofMode === "side-channel", smtOnlyGate, fragmentExits);
  if (!emitted.ok) {
    return donePrep(
      jsonOut(
        EXIT_REFUSED,
        JSON.stringify({
          ok: false,
          verdict: emitted.code === "prove-unmodeled-insn" ? "UNMODELED" : "ERROR",
          code: emitted.code,
          proof_mode: proofMode,
          contract_sha256: contractSha256,
          message: emitted.message,
        }),
      ),
    );
  }

  if (emitDir !== null && emitDir.length > 0) {
    for (let i = 0; i < emitted.vcs.length; i++) {
      const vc = emitted.vcs[i] as (typeof emitted.vcs)[number];
      if (!writeSmtFileSafe(emitDir, vc.name, vc.smt2)) {
        return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, code: "emit-write-failed", message: `failed to write ${vc.name}.smt2` })));
      }
    }
  }

  const rodataObj = parsedContract !== null ? parsedContract.rodata : null;
  const rodataOffset: number | null = rodataObj !== null ? Math.ceil(routineBytes.length / Math.max(1, rodataObj.align)) * Math.max(1, rodataObj.align) : null;
  const rodataBytes: number | null = rodataObj !== null ? rodataObj.bytes : null;
  const rodataSha256: string | null = rodataObj !== null ? rodataObj.sha256 : null;
  const elfSegmentAlign: number | null = rodataObj !== null ? Math.max(16, rodataObj.align) : null;

  const effectiveProfileId = smtOnlyGate ? "smt-only" : profile.id;

  const lowering =
    target === "wasm64"
      ? "wasm64-v1"
      : target === "wasm32"
        ? "wasm32-v1"
        : target === "linux-aarch64"
          ? (emitted.lowering ?? "arm64-v1")
          : (emitted.lowering ?? "x64-ir-v1");
  const irSchema =
    isWasmTarget
      ? null
      : target === "linux-aarch64"
        ? (emitted.irSchema ?? null)
        : (emitted.irSchema ?? IR_X64_SCHEMA);
  const hasPendingTier2 = sideChannelOk !== null && sideChannelOk.tier2EraseObligations.length > 0;

  if (solverChoice === "none") {
    const vcSummary = emitted.vcs.map((v) => ({
      name: v.name,
      kind: v.kind,
      status: "emitted",
      ms: 0,
      sha256: v.sha256,
      reduction_checked: false,
      reduction_status: "none" as ReductionStatus,
      solved_query_digests: [] as string[],
    }));
    return donePrep(
      jsonOut(
        EXIT_OK,
        JSON.stringify({
          schema: PROOF_RECEIPT_SCHEMA,
          lowering,
          ir_schema: irSchema,
          ok: true,
          verdict: "EMITTED",
          code: "ok",
          target,
          proof_mode: proofMode,
          profile: effectiveProfileId,
          code_bytes: routineBytes.length,
          insn_count: emitted.insnCount,
          code_sha256: emitted.codeSha256,
          code_va: null,
          rodata_va: null,
          rodata_offset: rodataOffset,
          rodata_bytes: rodataBytes,
          rodata_sha256: rodataSha256,
          elf_segment_align: elfSegmentAlign,
          contract_sha256: contractSha256,
          spec_sha256: specSha256,
          hints_sha256: hintsSha256,
          vc_set_sha256: emitted.vcSetSha256,
          solved_query_set_sha256: null,
          solver: "none",
          solver_version: null,
          solver_mode: "none" as SolverMode,
          secondary_solver: null,
          secondary_solver_version: null,
          crosscheck: { enabled: false, agreed: 0, disagreed: 0, ineligible: 0 } as CrosscheckSummary,
          counterexample: null,
          vcs: vcSummary,
          solved_queries: [] as SolvedQueryRecord[],
          side_channel: buildSideChannelReceipt(hasPendingTier2 ? "pending" : "proved"),
        }),
      ),
    );
  }

  const plan = resolveSolverPlan(solverChoice, crosscheckSolver);
  if (!plan.ok) {
    return donePrep(jsonOut(EXIT_REFUSED, JSON.stringify({ ok: false, verdict: "ERROR", code: plan.code, message: plan.message })));
  }

  const cacheKey = computeProofCacheKey({
    target,
    profileId: effectiveProfileId,
    proofMode,
    smtOnly: smtOnlyGate,
    ctModel: hasSecrets && proofMode !== "functional" ? ctModel : null,
    codeSha256: emitted.codeSha256,
    sliceOffset,
    sliceLength: routineBytes.length,
    linkedImageSha256,
    wasmFuncIndex: isWasmTarget ? (emitted.wasmFuncIndex ?? null) : null,
    specSha256,
    hintsSha256,
    contractSha256,
    fragmentExits,
    callees: [],
    vcSetSha256: emitted.vcSetSha256,
    lowering,
    irSchema,
    solverMode: plan.mode,
    primarySolver: plan.primary,
    primarySolverVersion: plan.primaryVersion,
    secondarySolver: plan.secondary,
    secondarySolverVersion: plan.secondaryVersion,
    crosscheckEnabled: crosscheckSolver,
    timeoutMs,
    rlimit,
  });

  if (cacheEnabled) {
    const cached = readProofCacheEntry(cacheDir, cacheKey);
    if (
      cached !== null &&
      cached.profile === effectiveProfileId &&
      cached.proof_mode === proofMode &&
      cached.smt_only === smtOnlyGate
    ) {
      const cacheReceipt: ProofCacheReceipt = { enabled: true, hit: true, key: cacheKey };
      return donePrep(
        jsonOut(
          EXIT_OK,
          JSON.stringify({
            schema: PROOF_RECEIPT_SCHEMA,
            lowering,
            ir_schema: irSchema,
            ok: true,
            verdict: cached.verdict,
            target,
            code: cached.code,
            proof_mode: cached.proof_mode,
            profile: cached.profile,
            code_bytes: routineBytes.length,
            insn_count: emitted.insnCount,
            code_sha256: emitted.codeSha256,
            code_va: null,
            rodata_va: null,
            rodata_offset: rodataOffset,
            rodata_bytes: rodataBytes,
            rodata_sha256: rodataSha256,
            elf_segment_align: elfSegmentAlign,
            contract_sha256: contractSha256,
            spec_sha256: specSha256,
            hints_sha256: hintsSha256,
            vc_set_sha256: emitted.vcSetSha256,
            solved_query_set_sha256: cached.solved_query_set_sha256,
            solver: cached.solver,
            solver_version: cached.solver_version,
            solver_mode: cached.solver_mode,
            secondary_solver: cached.secondary_solver,
            secondary_solver_version: cached.secondary_solver_version,
            crosscheck: cached.crosscheck,
            rlimit,
            cache: cacheReceipt,
            counterexample: null,
            vcs: cached.vcs,
            solved_queries: cached.solved_queries,
            side_channel: buildSideChannelReceipt("proved"),
          }),
        ),
      );
    }
  }

  return {
    kind: "solve",
    target,
    lowering,
    irSchema,
    proofMode,
    smtOnlyGate,
    hasSecrets,
    hasPendingTier2,
    profileId: effectiveProfileId,
    codeBytes: routineBytes.length,
    insnCount: emitted.insnCount,
    codeSha256: emitted.codeSha256,
    rodataOffset,
    rodataBytes,
    rodataSha256,
    elfSegmentAlign,
    contractSha256,
    specSha256,
    hintsSha256,
    vcSetSha256: emitted.vcSetSha256,
    vcs: emitted.vcs,
    plan,
    crosscheckSolver,
    timeoutMs,
    rlimit,
    cacheEnabled,
    cacheDir,
    cacheMaxBytes,
    cacheKey,
    jobs,
    usePersistentZ3,
    buildSideChannelReceipt,
  };
}

function formatProveBatch(
  prep: Extract<PreparedProve, { kind: "solve" }>,
  batch: BatchVcOutcome,
  solvedQueries: readonly SolvedQueryRecord[],
): ExperimentalResult {
  const vcReports: CachedVcReport[] = [];
  for (let i = 0; i < batch.vcResults.length; i++) {
    const entry = batch.vcResults[i] as (typeof batch.vcResults)[number];
    const r = entry.result;
    vcReports.push({
      name: entry.name,
      kind: entry.kind,
      status: r.status,
      ms: r.ms,
      steps: r.steps !== undefined && r.steps !== null ? r.steps : undefined,
      sha256: entry.sha256,
      reduction_checked: r.reductionChecked,
      reduction_status: r.reductionStatus,
      solved_query_digests: r.solvedQueryDigests,
      detail: r.status === "unsat" || r.status === "sat" ? undefined : r.detail,
    });
  }

  const verdict = batch.ok
    ? prep.proofMode === "side-channel"
      ? "SIDE_CHANNEL_PROVED"
      : prep.proofMode === "functional" && prep.hasSecrets
        ? "FUNCTIONAL_PROVED"
        : "PROVED"
    : batch.verdict;
  const erasureStatus: SecretErasureStatus =
    batch.ok
      ? "proved"
      : verdict === "REFUTED"
        ? "failed"
        : prep.hasPendingTier2
          ? "pending"
          : "proved";
  const solvedQuerySetSha256 = computeQuerySetDigest(solvedQueries);
  const solverLabel = prep.plan.mode === "portfolio" ? "portfolio" : prep.plan.primary;
  if (prep.cacheEnabled && batch.ok) {
    const cacheRecord: CachedProofRecord = {
      schema: PROVE_CACHE_SCHEMA,
      key: prep.cacheKey,
      ok: true,
      verdict,
      code: batch.code,
      profile: prep.profileId,
      proof_mode: prep.proofMode,
      smt_only: prep.smtOnlyGate,
      solver: solverLabel,
      solver_version: prep.plan.primaryVersion,
      solver_mode: prep.plan.mode,
      secondary_solver: prep.plan.secondary,
      secondary_solver_version: prep.plan.secondaryVersion,
      crosscheck: batch.crosscheck,
      solved_query_set_sha256: solvedQuerySetSha256,
      vcs: vcReports,
      solved_queries: [...solvedQueries],
    };
    writeProofCacheEntry(prep.cacheDir, prep.cacheKey, cacheRecord, prep.cacheMaxBytes);
  }
  const cacheReceipt: ProofCacheReceipt = {
    enabled: prep.cacheEnabled,
    hit: false,
    key: prep.cacheEnabled ? prep.cacheKey : null,
  };
  return jsonOut(
    batch.ok ? EXIT_OK : EXIT_REFUSED,
    JSON.stringify({
      schema: PROOF_RECEIPT_SCHEMA,
      lowering: prep.lowering,
      ir_schema: prep.irSchema,
      ok: batch.ok,
      verdict,
      target: prep.target,
      code: batch.code,
      proof_mode: prep.proofMode,
      profile: prep.profileId,
      code_bytes: prep.codeBytes,
      insn_count: prep.insnCount,
      code_sha256: prep.codeSha256,
      code_va: null,
      rodata_va: null,
      rodata_offset: prep.rodataOffset,
      rodata_bytes: prep.rodataBytes,
      rodata_sha256: prep.rodataSha256,
      elf_segment_align: prep.elfSegmentAlign,
      contract_sha256: prep.contractSha256,
      spec_sha256: prep.specSha256,
      hints_sha256: prep.hintsSha256,
      vc_set_sha256: prep.vcSetSha256,
      solved_query_set_sha256: solvedQuerySetSha256,
      solver: solverLabel,
      solver_version: prep.plan.primaryVersion,
      solver_mode: prep.plan.mode,
      secondary_solver: prep.plan.secondary,
      secondary_solver_version: prep.plan.secondaryVersion,
      crosscheck: batch.crosscheck,
      rlimit: prep.rlimit,
      cache: cacheReceipt,
      counterexample: verdict === "REFUTED" ? (batch.counterexample ?? null) : null,
      vcs: vcReports,
      solved_queries: solvedQueries,
      side_channel: prep.buildSideChannelReceipt(erasureStatus),
    }),
  );
}

function runProve(args: readonly string[]): ExperimentalResult {
  const prep = prepareProve(args);
  if (prep.kind === "done") return prep.result;
  const solvedQueries: SolvedQueryRecord[] = [];
  const batch = solveVcBatchWithEvidence({
    solver: prep.plan.primary,
    vcs: prep.vcs,
    timeoutMs: prep.timeoutMs,
    rlimit: prep.rlimit,
    roleScope: "main",
    calleeTarget: null,
    evidenceSink: solvedQueries,
  });
  return formatProveBatch(prep, batch, solvedQueries);
}

async function runProveAsync(args: readonly string[]): Promise<ExperimentalResult> {
  const prep = prepareProve(args);
  if (prep.kind === "done") return prep.result;
  const solvedQueries: SolvedQueryRecord[] = [];
  const batch = await solveVcBatchWithEvidenceAsync({
    solver: prep.plan.primary,
    solverMode: prep.plan.mode,
    secondarySolver: prep.plan.secondary,
    crosscheckSolver: prep.crosscheckSolver,
    jobs: prep.jobs,
    usePersistentZ3: prep.usePersistentZ3,
    vcs: prep.vcs,
    timeoutMs: prep.timeoutMs,
    rlimit: prep.rlimit,
    roleScope: "main",
    calleeTarget: null,
    evidenceSink: solvedQueries,
  });
  return formatProveBatch(prep, batch, solvedQueries);
}

export const PROVE_FEATURE: ExperimentalFeature = {
  name: "prove",
  summary: "Check, evaluate, and SMT-prove zerolang-spec-v1 routine specifications",
  commands: [
    {
      name: "spec-check",
      summary: "parse and typecheck a zerolang-spec-v1 spec.json",
      run: runSpecCheck,
    },
    {
      name: "spec-fmt",
      summary: "render a zerolang-spec-v1 spec.json in read-only infix form",
      run: runSpecFmt,
    },
    {
      name: "spec-eval",
      summary: "concretely evaluate a zerolang-spec-v1 spec against known-answer cases",
      run: runSpecEval,
    },
    {
      name: "prove",
      summary: "emit SMT-LIB2 VCs and discharge functional-correctness proofs over x86-64, aarch64, wasm32, or wasm64 code",
      run: runProve,
      runAsync: runProveAsync,
    },
  ],
};
