/**
 * Bottom-up call-graph DAG batch prover (`zero --experimental=prove prove-all`).
 *
 * Proves a set of routines in one process in topological leaf-to-caller order:
 *  - `--manifest <path>`: reads a `zerolang-prove-all-manifest-v1` JSON file with explicit
 *    routine targets and `depends_on` edges. Every target path must resolve strictly inside
 *    the manifest's directory (no `..` or symlink escape).
 *  - `--dir <path>`: scans a non-symlink directory tree (bounded depth & directory count) for
 *    routine bundles containing `spec.json` that pass `discoverAnatomyProofTarget`.
 *  - Detects duplicate IDs, unknown dependencies, and dependency cycles fail-closed before
 *    running any solver.
 *  - Runs ready targets within each topological wave up to `--jobs <n>` concurrently, sharing
 *    one process (zero per-kernel startup overhead) and forwarding `--no-cache`, `--cache-dir`,
 *    `--cache-max-mb`, `--solver`, `--crosscheck-solver`, `--timeout-ms`, `--rlimit`, and
 *    `--no-persistent-z3`.
 *  - Fails closed on dependency propagation: if any callee fails (`REFUTED`, `VACUOUS`,
 *    `UNKNOWN`, `ERROR`), every transitive caller is marked `SKIPPED_DEPENDENCY` without
 *    running and the batch exits non-zero.
 */
import { closeSync, constants, fstatSync, lstatSync, openSync, readdirSync, readSync, realpathSync } from "node:fs";
import { availableParallelism } from "node:os";
import { dirname, isAbsolute, join, relative, resolve, sep } from "node:path";

import { asArr, asBool, asObj, asString, objGet, parseJson, type JsonObject } from "../../catalog/json.ts";
import { isWithinRoot } from "../../coverage/safe-io.ts";
import type { ExperimentalResult } from "../registry.ts";
import { discoverAnatomyProofTarget } from "./anatomy.ts";
import { PROOF_RECEIPT_SCHEMA } from "./types.ts";

export const PROVE_ALL_MANIFEST_SCHEMA = "zerolang-prove-all-manifest-v1";
export const PROVE_ALL_REPORT_SCHEMA = "zerolang-prove-all-v1";
export const PROVE_ALL_EVENT_SCHEMA = "zerolang-prove-all-event-v1";
export const MAX_PROVE_ALL_MANIFEST_BYTES = 1_048_576;
export const MAX_PROVE_ALL_TARGETS = 512;
export const MAX_PROVE_ALL_DEPS_PER_TARGET = 64;
export const MAX_PROVE_ALL_SCAN_DEPTH = 8;
export const MAX_PROVE_ALL_SCAN_DIRS = 2_048;

const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const O_NONBLOCK_FLAG: number = process.platform === "win32" ? 0 : constants.O_NONBLOCK;
const REGULAR_READ_FLAGS: number = constants.O_RDONLY | O_NONBLOCK_FLAG | O_NOFOLLOW_FLAG;

export type ProveAllTargetSpec = {
  id: string;
  dependsOn: string[];
  target: string | null;
  dir: string | null;
  arch: string | null;
  routine: string | null;
  hex: string | null;
  wasm: string | null;
  func: string | null;
  spec: string | null;
  contract: string | null;
  hints: string | null;
  profile: string | null;
  mode: string | null;
  offset: string | null;
  length: string | null;
  smtOnly: boolean;
  callees?: string[];
  calleeTails?: string[];
};

export type ProveAllDagResult =
  | { ok: true; waves: string[][]; orderedIds: string[] }
  | { ok: false; code: string; message: string; cycleIds: string[] };

export type ProveAllTargetOutcome = {
  id: string;
  wave: number;
  depends_on: string[];
  ok: boolean;
  verdict: string;
  code: string;
  cache_hit: boolean;
  ms: number;
  vc_set_sha256: string | null;
  solved_query_set_sha256: string | null;
  failed_dependencies?: string[];
  message?: string;
};

export type ProveAllReport = {
  schema: string;
  ok: boolean;
  code: string;
  mode: "manifest" | "dir";
  no_cache: boolean;
  jobs: number;
  waves: string[][];
  total: number;
  proved: number;
  emitted: number;
  failed: number;
  skipped: number;
  cache_hits: number;
  wall_ms: number;
  results: ProveAllTargetOutcome[];
};

export type ProveAllOutputFormat = "json" | "ndjson";

export type ProveAllStartEvent = {
  schema: string;
  event: "start";
  mode: "manifest" | "dir";
  jobs: number;
  no_cache: boolean;
  total: number;
  waves: string[][];
  experimental: "prove";
};

export type ProveAllTargetResultEvent = {
  schema: string;
  event: "target_result";
  id: string;
  wave: number;
  depends_on: string[];
  ok: boolean;
  verdict: string;
  code: string;
  cache_hit: boolean;
  ms: number;
  vc_set_sha256: string | null;
  solved_query_set_sha256: string | null;
  failed_dependencies?: string[];
  message?: string;
  experimental: "prove";
};

export type ProveAllSummaryEvent = {
  schema: string;
  event: "summary";
  ok: boolean;
  code: string;
  mode: "manifest" | "dir";
  no_cache: boolean;
  jobs: number;
  total: number;
  proved: number;
  emitted: number;
  failed: number;
  skipped: number;
  cache_hits: number;
  wall_ms: number;
  experimental: "prove";
};

export type ProveAllErrorEvent = {
  schema: string;
  event: "error";
  ok: false;
  code: string;
  message: string;
  cycle_ids?: string[];
  experimental: "prove";
};

export type ProveAllStreamEvent =
  | ProveAllStartEvent
  | ProveAllTargetResultEvent
  | ProveAllSummaryEvent
  | ProveAllErrorEvent;

export function formatProveAllEventJson(ev: ProveAllStreamEvent): string {
  if (ev.event === "start") {
    return (
      `{"schema":${JSON.stringify(ev.schema)}` +
      `,"event":"start"` +
      `,"mode":${JSON.stringify(ev.mode)}` +
      `,"jobs":${String(ev.jobs)}` +
      `,"no_cache":${ev.no_cache ? "true" : "false"}` +
      `,"total":${String(ev.total)}` +
      `,"waves":${JSON.stringify(ev.waves)}` +
      `,"experimental":"prove"}`
    );
  }
  if (ev.event === "target_result") {
    let out =
      `{"schema":${JSON.stringify(ev.schema)}` +
      `,"event":"target_result"` +
      `,"id":${JSON.stringify(ev.id)}` +
      `,"wave":${String(ev.wave)}` +
      `,"depends_on":${JSON.stringify(ev.depends_on)}` +
      `,"ok":${ev.ok ? "true" : "false"}` +
      `,"verdict":${JSON.stringify(ev.verdict)}` +
      `,"code":${JSON.stringify(ev.code)}` +
      `,"cache_hit":${ev.cache_hit ? "true" : "false"}` +
      `,"ms":${String(ev.ms)}` +
      `,"vc_set_sha256":${ev.vc_set_sha256 === null ? "null" : JSON.stringify(ev.vc_set_sha256)}` +
      `,"solved_query_set_sha256":${ev.solved_query_set_sha256 === null ? "null" : JSON.stringify(ev.solved_query_set_sha256)}`;
    if (ev.failed_dependencies !== undefined) {
      out += `,"failed_dependencies":${JSON.stringify(ev.failed_dependencies)}`;
    }
    if (ev.message !== undefined) {
      out += `,"message":${JSON.stringify(ev.message)}`;
    }
    out += `,"experimental":"prove"}`;
    return out;
  }
  if (ev.event === "summary") {
    return (
      `{"schema":${JSON.stringify(ev.schema)}` +
      `,"event":"summary"` +
      `,"ok":${ev.ok ? "true" : "false"}` +
      `,"code":${JSON.stringify(ev.code)}` +
      `,"mode":${JSON.stringify(ev.mode)}` +
      `,"no_cache":${ev.no_cache ? "true" : "false"}` +
      `,"jobs":${String(ev.jobs)}` +
      `,"total":${String(ev.total)}` +
      `,"proved":${String(ev.proved)}` +
      `,"emitted":${String(ev.emitted)}` +
      `,"failed":${String(ev.failed)}` +
      `,"skipped":${String(ev.skipped)}` +
      `,"cache_hits":${String(ev.cache_hits)}` +
      `,"wall_ms":${String(ev.wall_ms)}` +
      `,"experimental":"prove"}`
    );
  }
  let out =
    `{"schema":${JSON.stringify(ev.schema)}` +
    `,"event":"error"` +
    `,"ok":false` +
    `,"code":${JSON.stringify(ev.code)}` +
    `,"message":${JSON.stringify(ev.message)}`;
  if (ev.cycle_ids !== undefined) {
    out += `,"cycle_ids":${JSON.stringify(ev.cycle_ids)}`;
  }
  out += `,"experimental":"prove"}`;
  return out;
}

export type ProveAllRunner = (args: readonly string[]) => Promise<ExperimentalResult>;

export type ProveAllSharedOptions = {
  solver: string | null;
  crosscheckSolver: boolean;
  timeoutMs: string | null;
  rlimit: string | null;
  noCache: boolean;
  cacheDir: string | null;
  cacheMaxMb: string | null;
  noPersistentZ3: boolean;
  jobs: number;
  failFast: boolean;
};

function readBoundedRegularUtf8(
  filePath: string,
  maxBytes: number,
  label: string,
): { ok: true; text: string } | { ok: false; code: string; message: string } {
  try {
    const lst = lstatSync(filePath);
    if (lst.isSymbolicLink() || !lst.isFile()) {
      return { ok: false, code: "prove-all-invalid-file", message: `${label} must be a non-symlink regular file: ${filePath}` };
    }
  } catch {
    return { ok: false, code: "prove-all-missing-file", message: `${label} not found: ${filePath}` };
  }

  let fd = -1;
  try {
    fd = openSync(filePath, REGULAR_READ_FLAGS);
    const st = fstatSync(fd);
    if (!st.isFile()) {
      return { ok: false, code: "prove-all-invalid-file", message: `${label} is not a regular file: ${filePath}` };
    }
    if (st.size > maxBytes) {
      return {
        ok: false,
        code: "prove-all-file-too-large",
        message: `${label} exceeds ${String(maxBytes)} byte limit`,
      };
    }
    const buf = Buffer.alloc(maxBytes + 1);
    let total = 0;
    while (total < buf.length) {
      const n = readSync(fd, buf, total, buf.length - total, null);
      if (n <= 0) break;
      total += n;
    }
    if (total > maxBytes) {
      return {
        ok: false,
        code: "prove-all-file-too-large",
        message: `${label} exceeds ${String(maxBytes)} byte limit`,
      };
    }
    return { ok: true, text: buf.subarray(0, total).toString("utf8") };
  } catch {
    return { ok: false, code: "prove-all-read-failed", message: `failed to read ${label}: ${filePath}` };
  } finally {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // Ignore close error
      }
    }
  }
}

function resolveContainedPath(
  rootReal: string,
  rawPath: string,
  label: string,
): { ok: true; absPath: string } | { ok: false; code: string; message: string } {
  if (rawPath.length === 0 || rawPath.indexOf("\0") >= 0) {
    return { ok: false, code: "prove-all-invalid-path", message: `${label} path must be non-empty` };
  }
  if (isAbsolute(rawPath)) {
    return {
      ok: false,
      code: "prove-all-path-escape",
      message: `${label} must be a relative path inside the manifest root: ${rawPath}`,
    };
  }
  const candidate = resolve(rootReal, rawPath);
  if (!isWithinRoot(candidate, rootReal)) {
    return {
      ok: false,
      code: "prove-all-path-escape",
      message: `${label} escapes manifest root: ${rawPath}`,
    };
  }
  try {
    const lst = lstatSync(candidate);
    if (lst.isSymbolicLink()) {
      return {
        ok: false,
        code: "prove-all-path-escape",
        message: `${label} must not be a symlink: ${rawPath}`,
      };
    }
    const real = realpathSync(candidate);
    if (!isWithinRoot(real, rootReal)) {
      return {
        ok: false,
        code: "prove-all-path-escape",
        message: `${label} symlink target escapes manifest root: ${rawPath}`,
      };
    }
    return { ok: true, absPath: real };
  } catch {
    return {
      ok: false,
      code: "prove-all-missing-file",
      message: `${label} does not exist: ${rawPath}`,
    };
  }
}

const ALLOWED_MANIFEST_ROOT_KEYS = new Set<string>(["schema", "targets"]);
const ALLOWED_MANIFEST_TARGET_KEYS = new Set<string>([
  "id",
  "depends_on",
  "target",
  "dir",
  "arch",
  "routine",
  "hex",
  "wasm",
  "func",
  "spec",
  "contract",
  "hints",
  "profile",
  "mode",
  "offset",
  "length",
  "smt_only",
  "callees",
  "callee_tails",
]);
const ALLOWED_PROVE_TARGETS = new Set<string>([
  "linux-x86_64",
  "linux-aarch64",
  "wasm32",
  "wasm64",
  "wasm32-threads",
  "wasm64-threads",
]);
const ALLOWED_PROVE_ARCHES = new Set<string>([
  "x86_64",
  "x64",
  "linux-x86_64",
  "aarch64",
  "arm64",
  "linux-aarch64",
  "wasm32",
  "wasm",
  "wasm64",
  "wasm32-threads",
  "wasm64-threads",
]);
const ALLOWED_PROVE_MODES = new Set<string>(["full", "functional", "side-channel"]);

function hasControlOrDashPrefix(s: string): boolean {
  if (s.length === 0 || s.startsWith("-")) return true;
  for (let i = 0; i < s.length; i++) {
    const ch = s.charCodeAt(i);
    if (ch < 0x20 || ch === 0x7f) return true;
  }
  return false;
}

function checkAllowedKeys(obj: JsonObject, allowed: Set<string>, label: string): string | null {
  for (let i = 0; i < obj.keys.length; i++) {
    const k = obj.keys[i] as string;
    if (!allowed.has(k)) {
      return `${label} contains unknown key '${k}'`;
    }
  }
  return null;
}

function optionalStringField(
  obj: JsonObject,
  key: string,
): { ok: true; value: string | null } | { ok: false; message: string } {
  const v = objGet(obj, key);
  if (v === null || v.kind === "null") return { ok: true, value: null };
  const s = asString(v);
  if (s === null) return { ok: false, message: `field '${key}' must be a string` };
  if (hasControlOrDashPrefix(s)) {
    return { ok: false, message: `field '${key}' must not be empty, start with '-', or contain control characters` };
  }
  return { ok: true, value: s };
}

function optionalStringOrIntField(
  obj: JsonObject,
  key: string,
): { ok: true; value: string | null } | { ok: false; message: string } {
  const v = objGet(obj, key);
  if (v === null || v.kind === "null") return { ok: true, value: null };
  const s = asString(v);
  if (s !== null) {
    if (hasControlOrDashPrefix(s)) {
      return { ok: false, message: `field '${key}' must not be empty, start with '-', or contain control characters` };
    }
    return { ok: true, value: s };
  }
  if (v.kind === "num" && Number.isInteger(v.value) && v.value >= 0) return { ok: true, value: String(v.value) };
  return { ok: false, message: `field '${key}' must be a string or non-negative integer` };
}

/**
 * Parses and validates a `zerolang-prove-all-manifest-v1` manifest file, ensuring every
 * target path stays strictly inside the manifest's directory root.
 */
export function loadProveAllManifest(
  manifestPath: string,
): { ok: true; targets: ProveAllTargetSpec[] } | { ok: false; code: string; message: string } {
  const readRes = readBoundedRegularUtf8(manifestPath, MAX_PROVE_ALL_MANIFEST_BYTES, "manifest");
  if (!readRes.ok) return readRes;

  let rootReal: string;
  try {
    rootReal = realpathSync(dirname(resolve(manifestPath)));
  } catch {
    return { ok: false, code: "prove-all-invalid-file", message: `unable to resolve manifest directory: ${manifestPath}` };
  }

  const parsed = parseJson(readRes.text);
  if (!parsed.ok) {
    return { ok: false, code: "prove-all-manifest-invalid", message: `invalid manifest JSON: ${parsed.message}` };
  }
  const rootObj = asObj(parsed.value);
  if (rootObj === null) {
    return { ok: false, code: "prove-all-manifest-invalid", message: "manifest root must be a JSON object" };
  }
  const rootKeyErr = checkAllowedKeys(rootObj, ALLOWED_MANIFEST_ROOT_KEYS, "manifest");
  if (rootKeyErr !== null) {
    return { ok: false, code: "prove-all-manifest-invalid", message: rootKeyErr };
  }
  const schemaVal = objGet(rootObj, "schema");
  const schemaStr = schemaVal !== null ? asString(schemaVal) : null;
  if (schemaStr !== PROVE_ALL_MANIFEST_SCHEMA) {
    return {
      ok: false,
      code: "prove-all-manifest-invalid",
      message: `manifest schema must be '${PROVE_ALL_MANIFEST_SCHEMA}'`,
    };
  }
  const targetsVal = objGet(rootObj, "targets");
  const targetsArr = targetsVal !== null ? asArr(targetsVal) : null;
  if (targetsArr === null || targetsArr.length === 0) {
    return { ok: false, code: "prove-all-manifest-invalid", message: "manifest 'targets' must be a non-empty array" };
  }
  if (targetsArr.length > MAX_PROVE_ALL_TARGETS) {
    return {
      ok: false,
      code: "prove-all-manifest-invalid",
      message: `manifest exceeds maximum target count (${String(MAX_PROVE_ALL_TARGETS)})`,
    };
  }

  const targets: ProveAllTargetSpec[] = [];
  for (let i = 0; i < targetsArr.length; i++) {
    const item = asObj(targetsArr[i]!);
    if (item === null) {
      return { ok: false, code: "prove-all-manifest-invalid", message: `targets[${String(i)}] must be an object` };
    }
    const itemKeyErr = checkAllowedKeys(item, ALLOWED_MANIFEST_TARGET_KEYS, `targets[${String(i)}]`);
    if (itemKeyErr !== null) {
      return { ok: false, code: "prove-all-manifest-invalid", message: itemKeyErr };
    }
    const idVal = objGet(item, "id");
    const id = idVal !== null ? asString(idVal) : null;
    if (id === null || id.length === 0 || id.length > 256) {
      return {
        ok: false,
        code: "prove-all-manifest-invalid",
        message: `targets[${String(i)}].id must be a non-empty string`,
      };
    }

    const dependsOn: string[] = [];
    const depsVal = objGet(item, "depends_on");
    if (depsVal !== null && depsVal.kind !== "null") {
      const depsArr = asArr(depsVal);
      if (depsArr === null) {
        return {
          ok: false,
          code: "prove-all-manifest-invalid",
          message: `targets[${String(i)}].depends_on must be an array of strings`,
        };
      }
      if (depsArr.length > MAX_PROVE_ALL_DEPS_PER_TARGET) {
        return {
          ok: false,
          code: "prove-all-manifest-invalid",
          message: `targets[${String(i)}].depends_on exceeds cap (${String(MAX_PROVE_ALL_DEPS_PER_TARGET)})`,
        };
      }
      const seenDep = new Set<string>();
      for (let d = 0; d < depsArr.length; d++) {
        const depStr = asString(depsArr[d]!);
        if (depStr === null || depStr.length === 0) {
          return {
            ok: false,
            code: "prove-all-manifest-invalid",
            message: `targets[${String(i)}].depends_on[${String(d)}] must be a non-empty string`,
          };
        }
        if (!seenDep.has(depStr)) {
          seenDep.add(depStr);
          dependsOn.push(depStr);
        }
      }
    }

    const targetF = optionalStringField(item, "target");
    const dirF = optionalStringField(item, "dir");
    const archF = optionalStringField(item, "arch");
    const routineF = optionalStringField(item, "routine");
    const hexF = optionalStringField(item, "hex");
    const wasmF = optionalStringField(item, "wasm");
    const funcF = optionalStringOrIntField(item, "func");
    const specF = optionalStringField(item, "spec");
    const contractF = optionalStringField(item, "contract");
    const hintsF = optionalStringField(item, "hints");
    const profileF = optionalStringField(item, "profile");
    const modeF = optionalStringField(item, "mode");
    const offsetF = optionalStringOrIntField(item, "offset");
    const lengthF = optionalStringOrIntField(item, "length");

    const strChecks = [
      targetF,
      dirF,
      archF,
      routineF,
      hexF,
      wasmF,
      funcF,
      specF,
      contractF,
      hintsF,
      profileF,
      modeF,
      offsetF,
      lengthF,
    ];
    for (let k = 0; k < strChecks.length; k++) {
      const ck = strChecks[k]!;
      if (!ck.ok) {
        return { ok: false, code: "prove-all-manifest-invalid", message: `targets[${String(i)}]: ${ck.message}` };
      }
    }

    let smtOnly = false;
    const smtOnlyVal = objGet(item, "smt_only");
    if (smtOnlyVal !== null && smtOnlyVal.kind !== "null") {
      const b = asBool(smtOnlyVal);
      if (b === null) {
        return { ok: false, code: "prove-all-manifest-invalid", message: `targets[${String(i)}].smt_only must be boolean` };
      }
      smtOnly = b;
    }

    // Resolve and contain every filesystem path field inside rootReal.
    let absDir: string | null = null;
    if (dirF.ok && dirF.value !== null) {
      const r = resolveContainedPath(rootReal, dirF.value, `targets[${String(i)}].dir`);
      if (!r.ok) return r;
      absDir = r.absPath;
    }
    let absHex: string | null = null;
    if (hexF.ok && hexF.value !== null) {
      const r = resolveContainedPath(rootReal, hexF.value, `targets[${String(i)}].hex`);
      if (!r.ok) return r;
      absHex = r.absPath;
    }
    let absWasm: string | null = null;
    if (wasmF.ok && wasmF.value !== null) {
      const r = resolveContainedPath(rootReal, wasmF.value, `targets[${String(i)}].wasm`);
      if (!r.ok) return r;
      absWasm = r.absPath;
    }
    let absSpec: string | null = null;
    if (specF.ok && specF.value !== null) {
      const r = resolveContainedPath(rootReal, specF.value, `targets[${String(i)}].spec`);
      if (!r.ok) return r;
      absSpec = r.absPath;
    }
    let absContract: string | null = null;
    if (contractF.ok && contractF.value !== null) {
      const r = resolveContainedPath(rootReal, contractF.value, `targets[${String(i)}].contract`);
      if (!r.ok) return r;
      absContract = r.absPath;
    }
    let absHints: string | null = null;
    if (hintsF.ok && hintsF.value !== null) {
      const r = resolveContainedPath(rootReal, hintsF.value, `targets[${String(i)}].hints`);
      if (!r.ok) return r;
      absHints = r.absPath;
    }

    if (absDir === null && absHex === null && absWasm === null) {
      return {
        ok: false,
        code: "prove-all-manifest-invalid",
        message: `targets[${String(i)}] ('${id}') must specify at least one of 'dir', 'hex', or 'wasm'`,
      };
    }

    const targetVal = targetF.ok ? targetF.value : null;
    const archVal = archF.ok ? archF.value : null;
    const routineVal = routineF.ok ? routineF.value : null;
    const funcVal = funcF.ok ? funcF.value : null;
    const profileVal = profileF.ok ? profileF.value : null;
    const modeVal = modeF.ok ? modeF.value : null;
    const offsetVal = offsetF.ok ? offsetF.value : null;
    const lengthVal = lengthF.ok ? lengthF.value : null;

    if (targetVal !== null && !ALLOWED_PROVE_TARGETS.has(targetVal)) {
      return {
        ok: false,
        code: "prove-all-manifest-invalid",
        message: `targets[${String(i)}].target has unsupported value '${targetVal}'`,
      };
    }
    if (archVal !== null && !ALLOWED_PROVE_ARCHES.has(archVal)) {
      return {
        ok: false,
        code: "prove-all-manifest-invalid",
        message: `targets[${String(i)}].arch has unsupported value '${archVal}'`,
      };
    }
    if (modeVal !== null && !ALLOWED_PROVE_MODES.has(modeVal)) {
      return {
        ok: false,
        code: "prove-all-manifest-invalid",
        message: `targets[${String(i)}].mode must be one of full, functional, side-channel`,
      };
    }
    if (profileVal !== null && !/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/.test(profileVal)) {
      return {
        ok: false,
        code: "prove-all-manifest-invalid",
        message: `targets[${String(i)}].profile has invalid characters`,
      };
    }
    if (routineVal !== null && !/^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$/.test(routineVal)) {
      return {
        ok: false,
        code: "prove-all-manifest-invalid",
        message: `targets[${String(i)}].routine has invalid characters`,
      };
    }
    if (funcVal !== null && !/^[a-zA-Z0-9_$][a-zA-Z0-9_$.-]{0,127}$/.test(funcVal)) {
      return {
        ok: false,
        code: "prove-all-manifest-invalid",
        message: `targets[${String(i)}].func has invalid characters`,
      };
    }
    if (offsetVal !== null && !/^(?:0x[0-9a-fA-F]+|[0-9]+)$/.test(offsetVal)) {
      return {
        ok: false,
        code: "prove-all-manifest-invalid",
        message: `targets[${String(i)}].offset must be a non-negative integer or 0x hex value`,
      };
    }
    if (lengthVal !== null && !/^(?:0x[0-9a-fA-F]+|[0-9]+)$/.test(lengthVal)) {
      return {
        ok: false,
        code: "prove-all-manifest-invalid",
        message: `targets[${String(i)}].length must be a non-negative integer or 0x hex value`,
      };
    }
    const isWasmTarget =
      targetVal === "wasm32" ||
      targetVal === "wasm64" ||
      targetVal === "wasm32-threads" ||
      targetVal === "wasm64-threads";

    if (absWasm !== null && !isWasmTarget) {
      return {
        ok: false,
        code: "prove-all-manifest-invalid",
        message: `targets[${String(i)}] ('${id}') specifies 'wasm' without a wasm target`,
      };
    }
    if (absWasm !== null && (absDir !== null || absHex !== null)) {
      return {
        ok: false,
        code: "prove-all-manifest-invalid",
        message: `targets[${String(i)}] ('${id}') cannot combine 'wasm' with 'hex' or 'dir'`,
      };
    }

    // Prevent implicit parent-directory anatomy discovery (`detectRootFromHex` walking up from
    // `<bundle>/src/<arch>/<file>.hex`) from reading specs, contracts, manifests, or hints outside
    // the manifest root.
    if (absDir !== null || absHex !== null) {
      const disc = discoverAnatomyProofTarget({
        dir: absDir,
        hexPath: absHex,
        specPath: absSpec,
        contractPath: absContract,
        hintsPath: absHints,
        arch: archVal ?? targetVal,
        routine: routineVal,
      });
      if (disc.ok) {
        if (disc.anatomyRoot !== null && !isWithinRoot(disc.anatomyRoot, rootReal)) {
          return {
            ok: false,
            code: "prove-all-path-escape",
            message: `targets[${String(i)}] ('${id}') implicit anatomy root escapes manifest root`,
          };
        }
        const discoveredPaths: { label: string; p: string | null }[] = [
          { label: "hex", p: disc.hexPath },
          { label: "spec", p: disc.specPath },
          { label: "contract", p: disc.contractPath },
          { label: "hints", p: disc.hintsPath },
        ];
        for (let k = 0; k < discoveredPaths.length; k++) {
          const entry = discoveredPaths[k]!;
          if (entry.p === null) continue;
          try {
            const real = realpathSync(entry.p);
            if (!isWithinRoot(real, rootReal)) {
              return {
                ok: false,
                code: "prove-all-path-escape",
                message: `targets[${String(i)}] ('${id}') discovered ${entry.label} escapes manifest root`,
              };
            }
          } catch {
            return {
              ok: false,
              code: "prove-all-path-escape",
              message: `targets[${String(i)}] ('${id}') discovered ${entry.label} cannot be resolved inside manifest root`,
            };
          }
        }
      }
    }

    const parseCalleeList = (
      fieldName: "callees" | "callee_tails",
    ): { ok: true; values: string[] } | { ok: false; code: string; message: string } => {
      const raw = objGet(item, fieldName);
      if (raw === null) return { ok: true, values: [] };
      const arr = asArr(raw);
      if (arr === null || arr.length > 32) {
        return {
          ok: false,
          code: "prove-all-manifest-invalid",
          message: `targets[${String(i)}].${fieldName} must be an array of at most 32 callee specs`,
        };
      }
      const out: string[] = [];
      for (let ci = 0; ci < arr.length; ci++) {
        const s = asString(arr[ci]!);
        if (s === null || s.length === 0 || s.length > 2048 || hasControlOrDashPrefix(s)) {
          return {
            ok: false,
            code: "prove-all-manifest-invalid",
            message: `targets[${String(i)}].${fieldName}[${String(ci)}] is invalid`,
          };
        }
        const chainParts = s.split("|");
        if (chainParts.length > 5) {
          return {
            ok: false,
            code: "prove-all-manifest-invalid",
            message: `targets[${String(i)}].${fieldName}[${String(ci)}] exceeds max callee nesting depth 4`,
          };
        }
        const checkCalleeDelimSafe = (
          absPath: string,
          label: string,
        ): { ok: true } | { ok: false; code: string; message: string } => {
          const tail =
            process.platform === "win32" && /^[A-Za-z]:[\\/]/.test(absPath)
              ? absPath.slice(2)
              : absPath;
          if (
            tail.indexOf(":") >= 0 ||
            tail.indexOf("|") >= 0 ||
            tail.indexOf("\0") >= 0 ||
            tail.indexOf("\r") >= 0 ||
            tail.indexOf("\n") >= 0
          ) {
            return {
              ok: false,
              code: "prove-all-manifest-invalid",
              message: `${label} resolved path contains forbidden delimiter ':' or '|'`,
            };
          }
          if (!isWithinRoot(absPath, rootReal)) {
            return {
              ok: false,
              code: "prove-all-path-escape",
              message: `${label} escapes manifest root after resolution`,
            };
          }
          return { ok: true };
        };
        const resolvedChain: string[] = [];
        for (let k = 0; k < chainParts.length; k++) {
          const seg = (chainParts[k] as string).split(":");
          if (seg.length < 3 || seg.length > 5) {
            return {
              ok: false,
              code: "prove-all-manifest-invalid",
              message: `targets[${String(i)}].${fieldName}[${String(ci)}] expects <target>:<hex>:<spec>[:<hints>[:<contract>]]`,
            };
          }
          const offToken = seg[0] as string;
          if (!/^-?(?:0x[0-9a-fA-F]+|[0-9]+)$/.test(offToken)) {
            return {
              ok: false,
              code: "prove-all-manifest-invalid",
              message: `targets[${String(i)}].${fieldName}[${String(ci)}] has invalid target offset '${offToken}'`,
            };
          }
          const cHex = resolveContainedPath(rootReal, seg[1] as string, `targets[${String(i)}].${fieldName}[${String(ci)}].hex`);
          if (!cHex.ok) return cHex;
          const hexSafe = checkCalleeDelimSafe(cHex.absPath, `targets[${String(i)}].${fieldName}[${String(ci)}].hex`);
          if (!hexSafe.ok) return hexSafe;
          const cSpec = resolveContainedPath(rootReal, seg[2] as string, `targets[${String(i)}].${fieldName}[${String(ci)}].spec`);
          if (!cSpec.ok) return cSpec;
          const specSafe = checkCalleeDelimSafe(cSpec.absPath, `targets[${String(i)}].${fieldName}[${String(ci)}].spec`);
          if (!specSafe.ok) return specSafe;
          let resolvedHints = "";
          if (seg.length >= 4 && (seg[3] as string).length > 0) {
            const cHints = resolveContainedPath(rootReal, seg[3] as string, `targets[${String(i)}].${fieldName}[${String(ci)}].hints`);
            if (!cHints.ok) return cHints;
            const hintsSafe = checkCalleeDelimSafe(cHints.absPath, `targets[${String(i)}].${fieldName}[${String(ci)}].hints`);
            if (!hintsSafe.ok) return hintsSafe;
            resolvedHints = cHints.absPath;
          }
          if (seg.length === 5 && (seg[4] as string).length > 0) {
            const cContract = resolveContainedPath(rootReal, seg[4] as string, `targets[${String(i)}].${fieldName}[${String(ci)}].contract`);
            if (!cContract.ok) return cContract;
            const contractSafe = checkCalleeDelimSafe(cContract.absPath, `targets[${String(i)}].${fieldName}[${String(ci)}].contract`);
            if (!contractSafe.ok) return contractSafe;
            resolvedChain.push(`${offToken}:${cHex.absPath}:${cSpec.absPath}:${resolvedHints}:${cContract.absPath}`);
          } else if (resolvedHints.length > 0) {
            resolvedChain.push(`${offToken}:${cHex.absPath}:${cSpec.absPath}:${resolvedHints}`);
          } else {
            resolvedChain.push(`${offToken}:${cHex.absPath}:${cSpec.absPath}`);
          }
        }
        out.push(resolvedChain.join("|"));
      }
      return { ok: true, values: out };
    };

    const parsedCallees = parseCalleeList("callees");
    if (!parsedCallees.ok) return parsedCallees;
    const parsedCalleeTails = parseCalleeList("callee_tails");
    if (!parsedCalleeTails.ok) return parsedCalleeTails;

    targets.push({
      id,
      dependsOn,
      target: targetVal,
      dir: absDir,
      arch: archVal,
      routine: routineVal,
      hex: absHex,
      wasm: absWasm,
      func: funcF.ok ? funcF.value : null,
      spec: absSpec,
      contract: absContract,
      hints: absHints,
      profile: profileF.ok ? profileF.value : null,
      mode: modeF.ok ? modeF.value : null,
      offset: offsetF.ok ? offsetF.value : null,
      length: lengthF.ok ? lengthF.value : null,
      smtOnly,
      callees: parsedCallees.values.length > 0 ? parsedCallees.values : undefined,
      calleeTails: parsedCalleeTails.values.length > 0 ? parsedCalleeTails.values : undefined,
    });
  }

  return { ok: true, targets };
}

/**
 * Discovers proveable routine bundles under `rootDir` (bounded depth/count, refusing symlinks).
 * Any directory whose `discoverAnatomyProofTarget` succeeds is added as a target.
 */
export function discoverProveAllTargetsInDir(
  rootDir: string,
  arch: string | null,
  targetFilter: string | null,
): { ok: true; targets: ProveAllTargetSpec[] } | { ok: false; code: string; message: string } {
  let rootReal: string;
  try {
    const lst = lstatSync(rootDir);
    if (lst.isSymbolicLink() || !lst.isDirectory()) {
      return {
        ok: false,
        code: "prove-all-invalid-dir",
        message: `--dir must be a non-symlink directory: ${rootDir}`,
      };
    }
    rootReal = realpathSync(rootDir);
  } catch {
    return {
      ok: false,
      code: "prove-all-invalid-dir",
      message: `--dir does not exist or cannot be read: ${rootDir}`,
    };
  }

  const targets: ProveAllTargetSpec[] = [];
  const queue: { dir: string; depth: number }[] = [{ dir: rootReal, depth: 0 }];
  let visitedDirs = 0;

  while (queue.length > 0) {
    const cur = queue.shift() as { dir: string; depth: number };
    visitedDirs += 1;
    if (visitedDirs > MAX_PROVE_ALL_SCAN_DIRS) {
      return {
        ok: false,
        code: "prove-all-scan-limit",
        message: `--dir scan exceeded maximum directory count (${String(MAX_PROVE_ALL_SCAN_DIRS)})`,
      };
    }

    const disc = discoverAnatomyProofTarget({
      dir: cur.dir,
      hexPath: null,
      specPath: null,
      contractPath: null,
      hintsPath: null,
      arch: arch ?? targetFilter,
      routine: null,
    });
    if (disc.ok) {
      const rel = relative(rootReal, cur.dir);
      const id = rel.length === 0 ? "." : rel.split(sep).join("/");
      const inferredTarget =
        targetFilter !== null
          ? targetFilter
          : disc.arch === "aarch64"
            ? "linux-aarch64"
            : disc.arch === "wasm32"
              ? "wasm32"
              : disc.arch === "wasm64"
                ? "wasm64"
                : disc.arch === "wasm32-threads"
                  ? "wasm32-threads"
                  : disc.arch === "wasm64-threads"
                    ? "wasm64-threads"
                    : "linux-x86_64";
      targets.push({
        id,
        dependsOn: [],
        target: inferredTarget,
        dir: cur.dir,
        arch: disc.arch,
        routine: disc.routine,
        hex: null,
        wasm: null,
        func: null,
        spec: null,
        contract: null,
        hints: null,
        profile: null,
        mode: null,
        offset: null,
        length: null,
        smtOnly: false,
      });
      if (targets.length > MAX_PROVE_ALL_TARGETS) {
        return {
          ok: false,
          code: "prove-all-scan-limit",
          message: `--dir scan exceeded maximum target count (${String(MAX_PROVE_ALL_TARGETS)})`,
        };
      }
      // Do not descend inside a discovered leaf bundle's internal subdirectories.
      continue;
    }

    if (cur.depth >= MAX_PROVE_ALL_SCAN_DEPTH) continue;
    let names: string[];
    try {
      names = readdirSync(cur.dir);
    } catch {
      continue;
    }
    names.sort();
    for (let i = 0; i < names.length; i++) {
      const name = names[i] as string;
      if (name === ".git" || name === "node_modules" || name === "dist" || name.startsWith(".")) continue;
      const child = join(cur.dir, name);
      try {
        const st = lstatSync(child);
        if (st.isSymbolicLink() || !st.isDirectory()) continue;
        const childReal = realpathSync(child);
        if (!isWithinRoot(childReal, rootReal)) continue;
        queue.push({ dir: childReal, depth: cur.depth + 1 });
      } catch {
        // Ignore unreadable entries
      }
    }
  }

  targets.sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return { ok: true, targets };
}

/**
 * Validates all target IDs and `dependsOn` edges and computes deterministic bottom-up
 * topological DAG waves via Kahn's algorithm (leaves first, callers only after every callee).
 * Fails closed on duplicate IDs, unknown dependencies, self-loops, or cycles.
 */
export function buildProveDag(targets: readonly ProveAllTargetSpec[]): ProveAllDagResult {
  const byId = new Map<string, ProveAllTargetSpec>();
  for (let i = 0; i < targets.length; i++) {
    const t = targets[i] as ProveAllTargetSpec;
    if (byId.has(t.id)) {
      return {
        ok: false,
        code: "prove-all-duplicate-id",
        message: `duplicate target id '${t.id}'`,
        cycleIds: [],
      };
    }
    byId.set(t.id, t);
  }

  const inDegree = new Map<string, number>();
  const dependents = new Map<string, string[]>();
  for (let i = 0; i < targets.length; i++) {
    const t = targets[i] as ProveAllTargetSpec;
    inDegree.set(t.id, 0);
    dependents.set(t.id, []);
  }

  for (let i = 0; i < targets.length; i++) {
    const t = targets[i] as ProveAllTargetSpec;
    for (let d = 0; d < t.dependsOn.length; d++) {
      const dep = t.dependsOn[d] as string;
      if (dep === t.id) {
        return {
          ok: false,
          code: "prove-all-cycle",
          message: `dependency cycle involving '${t.id}'`,
          cycleIds: [t.id],
        };
      }
      if (!byId.has(dep)) {
        return {
          ok: false,
          code: "prove-all-unknown-dependency",
          message: `target '${t.id}' depends on unknown target '${dep}'`,
          cycleIds: [],
        };
      }
      inDegree.set(t.id, (inDegree.get(t.id) ?? 0) + 1);
      (dependents.get(dep) as string[]).push(t.id);
    }
  }

  let currentWave: string[] = [];
  for (const [id, deg] of inDegree) {
    if (deg === 0) currentWave.push(id);
  }
  currentWave.sort();

  const waves: string[][] = [];
  const orderedIds: string[] = [];

  while (currentWave.length > 0) {
    waves.push(currentWave);
    const nextWave: string[] = [];
    for (let i = 0; i < currentWave.length; i++) {
      const id = currentWave[i] as string;
      orderedIds.push(id);
      const callers = dependents.get(id) as string[];
      for (let c = 0; c < callers.length; c++) {
        const callerId = callers[c] as string;
        const nextDeg = (inDegree.get(callerId) ?? 0) - 1;
        inDegree.set(callerId, nextDeg);
        if (nextDeg === 0) nextWave.push(callerId);
      }
    }
    nextWave.sort();
    currentWave = nextWave;
  }

  if (orderedIds.length !== targets.length) {
    const remaining: string[] = [];
    for (const [id, deg] of inDegree) {
      if (deg > 0) remaining.push(id);
    }
    remaining.sort();
    return {
      ok: false,
      code: "prove-all-cycle",
      message: `dependency cycle detected across targets: ${remaining.join(", ")}`,
      cycleIds: remaining,
    };
  }

  return { ok: true, waves, orderedIds };
}

/**
 * Builds the argv vector for a single `zero --experimental=prove prove` invocation inside
 * `prove-all`, keeping per-target `--jobs` bounded so concurrent wave targets never oversubscribe.
 */
export function buildTargetProveArgs(
  spec: ProveAllTargetSpec,
  shared: ProveAllSharedOptions,
  perTargetJobs: number,
): string[] {
  const args: string[] = [];
  const pushFlag = (flagName: string, value: string | null): void => {
    if (value === null) return;
    if (hasControlOrDashPrefix(value)) {
      throw new Error(`refusing unsafe manifest argument for --${flagName}`);
    }
    args.push(`--${flagName}=${value}`);
  };
  pushFlag("target", spec.target);
  pushFlag("dir", spec.dir);
  pushFlag("arch", spec.arch);
  pushFlag("routine", spec.routine);
  pushFlag("hex", spec.hex);
  pushFlag("wasm", spec.wasm);
  pushFlag("func", spec.func);
  pushFlag("spec", spec.spec);
  pushFlag("contract", spec.contract);
  pushFlag("hints", spec.hints);
  pushFlag("profile", spec.profile);
  pushFlag("mode", spec.mode);
  pushFlag("offset", spec.offset);
  pushFlag("length", spec.length);
  if (spec.callees !== undefined) {
    for (let i = 0; i < spec.callees.length; i++) {
      args.push(`--callee=${spec.callees[i] as string}`);
    }
  }
  if (spec.calleeTails !== undefined) {
    for (let i = 0; i < spec.calleeTails.length; i++) {
      args.push(`--callee-tail=${spec.calleeTails[i] as string}`);
    }
  }
  if (spec.smtOnly) args.push("--smt-only");

  if (shared.solver !== null) args.push(`--solver=${shared.solver}`);
  if (shared.crosscheckSolver) args.push("--crosscheck-solver");
  if (shared.timeoutMs !== null) args.push(`--timeout-ms=${shared.timeoutMs}`);
  if (shared.rlimit !== null) args.push(`--rlimit=${shared.rlimit}`);
  if (shared.noCache) args.push("--no-cache");
  if (shared.cacheDir !== null) args.push(`--cache-dir=${shared.cacheDir}`);
  if (shared.cacheMaxMb !== null) args.push(`--cache-max-mb=${shared.cacheMaxMb}`);
  if (shared.noPersistentZ3) args.push("--no-persistent-z3");
  args.push(`--jobs=${String(Math.max(1, perTargetJobs))}`);
  return args;
}

function isSha256DigestStr(s: string | null): boolean {
  return s !== null && /^sha256:[0-9a-f]{64}$/.test(s);
}

function parseSingleProveOutcome(
  spec: ProveAllTargetSpec,
  waveIndex: number,
  res: ExperimentalResult,
  elapsedMs: number,
  allowEmitted: boolean,
): ProveAllTargetOutcome {
  const rawJson = res.json ?? res.text ?? "";
  const parsed = parseJson(rawJson);
  if (!parsed.ok) {
    return {
      id: spec.id,
      wave: waveIndex,
      depends_on: spec.dependsOn,
      ok: false,
      verdict: "ERROR",
      code: "prove-all-bad-receipt",
      cache_hit: false,
      ms: elapsedMs,
      vc_set_sha256: null,
      solved_query_set_sha256: null,
      message: res.error.trim().length > 0 ? res.error.trim().slice(0, 300) : "non-JSON output from prove",
    };
  }
  const obj = asObj(parsed.value);
  if (obj === null) {
    return {
      id: spec.id,
      wave: waveIndex,
      depends_on: spec.dependsOn,
      ok: false,
      verdict: "ERROR",
      code: "prove-all-bad-receipt",
      cache_hit: false,
      ms: elapsedMs,
      vc_set_sha256: null,
      solved_query_set_sha256: null,
      message: "prove receipt root is not an object",
    };
  }

  // Reject any non-proof action receipt (e.g., `--clear-cache` returning `{ ok: true, action: "clear-cache" }`).
  const actionVal = objGet(obj, "action");
  if (actionVal !== null) {
    return {
      id: spec.id,
      wave: waveIndex,
      depends_on: spec.dependsOn,
      ok: false,
      verdict: "ERROR",
      code: "prove-all-non-proof-receipt",
      cache_hit: false,
      ms: elapsedMs,
      vc_set_sha256: null,
      solved_query_set_sha256: null,
      message: "prover returned a non-proof action receipt instead of a proof verdict",
    };
  }

  const okVal = objGet(obj, "ok");
  const okBool = okVal !== null ? asBool(okVal) === true : false;
  const verdictVal = objGet(obj, "verdict");
  const explicitVerdict = verdictVal !== null ? asString(verdictVal) : null;
  // Never infer PROVED from exit status or `ok: true` when an explicit proof verdict is absent.
  const verdict = explicitVerdict ?? "ERROR";
  const schemaVal = objGet(obj, "schema");
  const receiptSchema = schemaVal !== null ? asString(schemaVal) : null;
  const proofModeVal = objGet(obj, "proof_mode");
  const proofMode = proofModeVal !== null ? asString(proofModeVal) : null;
  const vcsVal = objGet(obj, "vcs");
  const vcsArr = vcsVal !== null ? asArr(vcsVal) : null;
  const sideChannelVal = objGet(obj, "side_channel");
  const sideChannelObj = sideChannelVal !== null ? asObj(sideChannelVal) : null;

  const codeVal = objGet(obj, "code");
  const code = (codeVal !== null ? asString(codeVal) : null) ?? (okBool ? "ok" : "prove-failed");
  const msgVal = objGet(obj, "message");
  const msg = msgVal !== null ? asString(msgVal) : null;
  const vcSetVal = objGet(obj, "vc_set_sha256");
  const vcSetSha = vcSetVal !== null ? asString(vcSetVal) : null;
  const querySetVal = objGet(obj, "solved_query_set_sha256");
  const querySetSha = querySetVal !== null ? asString(querySetVal) : null;

  let cacheHit = false;
  const cacheVal = objGet(obj, "cache");
  const cacheObj = cacheVal !== null ? asObj(cacheVal) : null;
  if (cacheObj !== null) {
    const hitVal = objGet(cacheObj, "hit");
    cacheHit = hitVal !== null && asBool(hitVal) === true;
  }

  const profileVal = objGet(obj, "profile");
  const receiptProfile = profileVal !== null ? asString(profileVal) : null;
  const isSmtOnlyProfile = receiptProfile === "smt-only";
  const solverVal = objGet(obj, "solver");
  const receiptSolver = solverVal !== null ? asString(solverVal) : null;
  const solverModeVal = objGet(obj, "solver_mode");
  const receiptSolverMode = solverModeVal !== null ? asString(solverModeVal) : null;
  const sealVal = objGet(obj, "seal");
  const receiptSeal = sealVal !== null ? asString(sealVal) : null;
  const hasSeal = receiptSeal !== null && /^hmac-sha256:[0-9a-f]{64}$/.test(receiptSeal);
  const subjectVal = objGet(obj, "subject");
  const subjectObj = subjectVal !== null ? asObj(subjectVal) : null;
  const subjectImgVal = subjectObj !== null ? objGet(subjectObj, "image_sha256") : null;
  const hasSubject = subjectImgVal !== null && isSha256DigestStr(asString(subjectImgVal));
  const scMemSpansVal = sideChannelObj !== null ? objGet(sideChannelObj, "erased_memory_spans") : null;
  const scMemSpans = scMemSpansVal !== null && scMemSpansVal.kind === "num" ? scMemSpansVal.value : -1;

  const isFunctionalProved =
    !isSmtOnlyProfile &&
    (explicitVerdict === "PROVED" || explicitVerdict === "FUNCTIONAL_PROVED") &&
    receiptSchema === PROOF_RECEIPT_SCHEMA &&
    isSha256DigestStr(vcSetSha) &&
    isSha256DigestStr(querySetSha) &&
    vcsArr !== null &&
    vcsArr.length > 0;
  const isSideChannelProved =
    !isSmtOnlyProfile &&
    explicitVerdict === "SIDE_CHANNEL_PROVED" &&
    proofMode === "side-channel" &&
    receiptSchema === PROOF_RECEIPT_SCHEMA &&
    hasSeal &&
    hasSubject &&
    sideChannelObj !== null &&
    receiptSolver !== "none" &&
    receiptSolverMode !== "none" &&
    ((receiptSolver === "not_applicable" && receiptSolverMode === "not_applicable" && scMemSpans === 0) ||
      ((receiptSolver === "z3" || receiptSolver === "bitwuzla" || receiptSolver === "portfolio") &&
        isSha256DigestStr(vcSetSha) &&
        isSha256DigestStr(querySetSha) &&
        vcsArr !== null &&
        vcsArr.length > 0));
  // Never count EMITTED or UNPROVED (no solver ran) as a passing proof.
  void allowEmitted;
  const passed = res.status === 0 && okBool && (isFunctionalProved || isSideChannelProved);

  const out: ProveAllTargetOutcome = {
    id: spec.id,
    wave: waveIndex,
    depends_on: spec.dependsOn,
    ok: passed,
    verdict: passed ? verdict : explicitVerdict !== null && !okBool ? verdict : "ERROR",
    code: passed ? code : explicitVerdict === null ? "prove-all-missing-verdict" : code,
    cache_hit: cacheHit,
    ms: elapsedMs,
    vc_set_sha256: vcSetSha,
    solved_query_set_sha256: querySetSha,
  };
  if (!passed && msg !== null) {
    out.message = msg;
  }
  return out;
}

function outcomeToStreamEvent(out: ProveAllTargetOutcome): ProveAllTargetResultEvent {
  const ev: ProveAllTargetResultEvent = {
    schema: PROVE_ALL_EVENT_SCHEMA,
    event: "target_result",
    id: out.id,
    wave: out.wave,
    depends_on: out.depends_on,
    ok: out.ok,
    verdict: out.verdict,
    code: out.code,
    cache_hit: out.cache_hit,
    ms: out.ms,
    vc_set_sha256: out.vc_set_sha256,
    solved_query_set_sha256: out.solved_query_set_sha256,
    experimental: "prove",
  };
  if (out.failed_dependencies !== undefined) ev.failed_dependencies = out.failed_dependencies;
  if (out.message !== undefined) ev.message = out.message;
  return ev;
}

/**
 * Executes a validated bottom-up call-graph DAG in one process using up to `shared.jobs`
 * concurrent workers per wave. Fails closed when any callee fails so callers never run on
 * unproved dependencies.
 */
export async function executeProveAllDag(
  targets: readonly ProveAllTargetSpec[],
  dag: Extract<ProveAllDagResult, { ok: true }>,
  mode: "manifest" | "dir",
  shared: ProveAllSharedOptions,
  runner: ProveAllRunner,
  onEvent?: (ev: ProveAllStreamEvent) => void,
): Promise<ProveAllReport> {
  const startedAt = Date.now();
  const byId = new Map<string, ProveAllTargetSpec>();
  for (let i = 0; i < targets.length; i++) {
    const t = targets[i] as ProveAllTargetSpec;
    byId.set(t.id, t);
  }

  if (onEvent !== undefined) {
    onEvent({
      schema: PROVE_ALL_EVENT_SCHEMA,
      event: "start",
      mode,
      jobs: shared.jobs,
      no_cache: shared.noCache,
      total: dag.orderedIds.length,
      waves: dag.waves,
      experimental: "prove",
    });
  }

  const allowEmitted = shared.solver === "none";
  const outcomesById = new Map<string, ProveAllTargetOutcome>();
  let failFastTriggered = false;

  for (let w = 0; w < dag.waves.length; w++) {
    const waveIds = dag.waves[w] as string[];
    const readyToRun: ProveAllTargetSpec[] = [];

    for (let i = 0; i < waveIds.length; i++) {
      const id = waveIds[i] as string;
      const spec = byId.get(id) as ProveAllTargetSpec;
      if (failFastTriggered) {
        const skippedOut: ProveAllTargetOutcome = {
          id,
          wave: w,
          depends_on: spec.dependsOn,
          ok: false,
          verdict: "SKIPPED_FAIL_FAST",
          code: "prove-all-fail-fast",
          cache_hit: false,
          ms: 0,
          vc_set_sha256: null,
          solved_query_set_sha256: null,
        };
        outcomesById.set(id, skippedOut);
        if (onEvent !== undefined) onEvent(outcomeToStreamEvent(skippedOut));
        continue;
      }

      const failedDeps: string[] = [];
      for (let d = 0; d < spec.dependsOn.length; d++) {
        const depId = spec.dependsOn[d] as string;
        const depOut = outcomesById.get(depId);
        if (depOut === undefined || !depOut.ok) {
          failedDeps.push(depId);
        }
      }
      if (failedDeps.length > 0) {
        const skippedOut: ProveAllTargetOutcome = {
          id,
          wave: w,
          depends_on: spec.dependsOn,
          ok: false,
          verdict: "SKIPPED_DEPENDENCY",
          code: "prove-all-dependency-failed",
          cache_hit: false,
          ms: 0,
          vc_set_sha256: null,
          solved_query_set_sha256: null,
          failed_dependencies: failedDeps,
        };
        outcomesById.set(id, skippedOut);
        if (onEvent !== undefined) onEvent(outcomeToStreamEvent(skippedOut));
        continue;
      }

      readyToRun.push(spec);
    }

    if (readyToRun.length === 0) continue;

    const waveWorkers = Math.min(shared.jobs, readyToRun.length);
    const perTargetJobs = Math.max(1, Math.floor(shared.jobs / waveWorkers));
    let cursor = 0;
    const workers: Promise<void>[] = [];

    for (let k = 0; k < waveWorkers; k++) {
      workers.push(
        (async () => {
          while (true) {
            if (shared.failFast && failFastTriggered) break;
            const idx = cursor;
            if (idx >= readyToRun.length) break;
            cursor += 1;
            const spec = readyToRun[idx] as ProveAllTargetSpec;
            const t0 = Date.now();
            const argv = buildTargetProveArgs(spec, shared, perTargetJobs);
            const res = await runner(argv);
            const elapsed = Math.max(0, Date.now() - t0);
            const outcome = parseSingleProveOutcome(spec, w, res, elapsed, allowEmitted);
            outcomesById.set(spec.id, outcome);
            if (onEvent !== undefined) onEvent(outcomeToStreamEvent(outcome));
            if (!outcome.ok && shared.failFast) {
              failFastTriggered = true;
              break;
            }
          }
        })(),
      );
    }
    await Promise.all(workers);

    // Mark any remaining unstarted targets in this wave if fail-fast fired mid-wave.
    for (let i = 0; i < readyToRun.length; i++) {
      const spec = readyToRun[i] as ProveAllTargetSpec;
      if (!outcomesById.has(spec.id)) {
        const skippedOut: ProveAllTargetOutcome = {
          id: spec.id,
          wave: w,
          depends_on: spec.dependsOn,
          ok: false,
          verdict: "SKIPPED_FAIL_FAST",
          code: "prove-all-fail-fast",
          cache_hit: false,
          ms: 0,
          vc_set_sha256: null,
          solved_query_set_sha256: null,
        };
        outcomesById.set(spec.id, skippedOut);
        if (onEvent !== undefined) onEvent(outcomeToStreamEvent(skippedOut));
      }
    }
  }

  const results: ProveAllTargetOutcome[] = [];
  let proved = 0;
  let emitted = 0;
  let failed = 0;
  let skipped = 0;
  let cacheHits = 0;

  for (let i = 0; i < dag.orderedIds.length; i++) {
    const id = dag.orderedIds[i] as string;
    const out = outcomesById.get(id) as ProveAllTargetOutcome;
    results.push(out);
    if (out.cache_hit) cacheHits += 1;
    if (out.verdict === "SKIPPED_DEPENDENCY" || out.verdict === "SKIPPED_FAIL_FAST") {
      skipped += 1;
    } else if (out.ok && out.verdict === "EMITTED") {
      emitted += 1;
    } else if (out.ok) {
      proved += 1;
    } else {
      failed += 1;
    }
  }

  const allOk = failed === 0 && skipped === 0 && (allowEmitted ? emitted + proved === results.length : proved === results.length);
  const wallMs = Math.max(0, Date.now() - startedAt);
  const report: ProveAllReport = {
    schema: PROVE_ALL_REPORT_SCHEMA,
    ok: allOk,
    code: allOk ? "ok" : "prove-all-failed",
    mode,
    no_cache: shared.noCache,
    jobs: shared.jobs,
    waves: dag.waves,
    total: results.length,
    proved,
    emitted,
    failed,
    skipped,
    cache_hits: cacheHits,
    wall_ms: wallMs,
    results,
  };
  if (onEvent !== undefined) {
    onEvent({
      schema: PROVE_ALL_EVENT_SCHEMA,
      event: "summary",
      ok: report.ok,
      code: report.code,
      mode: report.mode,
      no_cache: report.no_cache,
      jobs: report.jobs,
      total: report.total,
      proved: report.proved,
      emitted: report.emitted,
      failed: report.failed,
      skipped: report.skipped,
      cache_hits: report.cache_hits,
      wall_ms: report.wall_ms,
      experimental: "prove",
    });
  }
  return report;
}

export function defaultProveAllJobs(): number {
  return Math.min(Math.max(1, availableParallelism()), 8);
}
