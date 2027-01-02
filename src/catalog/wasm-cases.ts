/**
 * Fail-closed parser and executor for `zerolang-wasm-cases-v1` public test suites
 * sealed inside WebAssembly catalog bundles (`tests/public.json`).
 *
 * Uses closed `parseJson` trees and the built-in WebAssembly interpreter under bounded
 * case counts, step counts, thread counts, result arities, aggregate fuel, and aggregate
 * wall-clock limits so every code path compiles statically under `scriptc --strict`.
 *
 * Schema extensions (all additive and backwards-compatible with `zerolang-wasm-cases-v1`):
 *   - Void (`expected: null` or `expected: []`) and multi-value (`expected: ["i32:1", "i64:2"]`)
 *     returns with exact arity checking. Precedent: W3C WebAssembly Core Specification 2.0
 *     §2.3.5 (Multi-Value Proposal) and the WebAssembly spec testsuite `assert_return`.
 *   - Expected trap assertions (`expected_trap: "<TrapKind>"`), mutually exclusive with
 *     `expected`; budget exhaustion (`timeout` / `out-of-fuel`) never satisfies a trap.
 *     Precedent: W3C WebAssembly Core Specification §4.4 (Traps) and spec testsuite `assert_trap`.
 *   - Bounded float tolerance on `f32`/`f64`/`v128` expected values (`{ value, tolerance, lane_type? }`)
 *     and `mem_checks` (`{ offset, hex, tolerance?, lane_type? }`), failing closed on NaN and
 *     finite-vs-non-finite mismatches. Precedent: IEEE 754-2019 numerical error bounds,
 *     W3C WebAssembly Relaxed SIMD spec, and `zerolang-catalog-cases-v2` tolerance semantics.
 *   - Per-step `mem_writes` and `mem_checks` in multi-step cases, including shared-memory
 *     multi-step persistence. Precedent: `zerolang-catalog-cases-v2` `CatalogStep` and Wasm
 *     spec testsuite multi-invoke sequences.
 *   - Deterministic cooperative multi-thread cases (`threads: [...]`) for imported shared
 *     linear memory modules. Precedent: W3C WebAssembly Threads Proposal and CHESS/Loom
 *     deterministic cooperative schedules (`src/wasm/interp/scheduler.ts`).
 */
import {
  DEFAULT_LIMITS,
  VAL_F32,
  VAL_F64,
  VAL_V128,
  callExport,
  decodeWasmModule,
  f32BitsToNum,
  f64BitsToNum,
  instantiateModule,
  runCooperativeThreads,
  type HostMemory,
  type SchedulePolicy,
  type ThreadPlanEntry,
  type TrapKind,
  type WasmInstance,
  type WasmValue,
} from "../wasm/interp/index.ts";
import { buildHostMemoryImports, parseWasmTypedArg, serializeWasmValue } from "../wasm/trace.ts";
import type { CaseOutcome, CaseReport } from "./execute.ts";
import { asArr, asObj, asSafeInt, asString, objGet, parseJson, type JsonObject, type JsonValue } from "./json.ts";
import { readBundleSealedFile } from "./validate.ts";
import { contractWasmFeatures, type WasmRoutineContract } from "./wasm-contract.ts";

export const WASM_CASES_SCHEMA = "zerolang-wasm-cases-v1";
export const MAX_WASM_PUBLIC_CASES = 128;
export const MAX_WASM_STEPS_PER_CASE = 64;
export const MAX_WASM_TOTAL_STEPS = 512;
export const MAX_WASM_THREADS_PER_CASE = 16;
export const MAX_WASM_RESULTS_PER_STEP = 16;
export const MAX_WASM_SUITE_FUEL = 10_000_000;
export const MAX_WASM_SUITE_WALL_MS = 5_000;

export const VALID_WASM_TRAP_KINDS: readonly TrapKind[] = [
  "unreachable",
  "integer-divide-by-zero",
  "integer-overflow",
  "invalid-conversion-to-integer",
  "out-of-bounds-memory-access",
  "out-of-bounds-table-access",
  "undefined-element",
  "indirect-call-type-mismatch",
  "call-stack-exhausted",
  "uninitialized-element",
  "unaligned-atomic-access",
  "atomic-wait-on-unshared-memory",
  "atomic-wait-on-main-thread",
  "host-trap",
];

export type WasmCasesBudget = {
  maxSuiteFuel?: number;
  maxSuiteWallMs?: number;
};

type WasmFloatLaneType = "f32" | "f64";

type MemWrite = {
  offset: number;
  bytes: number[];
};

type MemCheck = {
  offset: number;
  bytes: number[];
  tolerance: number | null;
  laneType: WasmFloatLaneType | null;
};

type WasmExpectedValue = {
  value: WasmValue;
  tolerance: number | null;
  laneType: WasmFloatLaneType | null;
};

type WasmCaseStep = {
  exportName: string | null;
  args: WasmValue[];
  expected: WasmExpectedValue[] | null;
  expectedTrap: TrapKind | null;
  memWrites: MemWrite[];
  memChecks: MemCheck[];
};

type WasmThreadSpec = {
  exportName: string | null;
  args: WasmValue[];
  expected: WasmExpectedValue[] | null;
  expectedTrap: TrapKind | null;
};

type WasmPublicCase = {
  name: string;
  exportName: string | null;
  memWrites: MemWrite[];
  steps: WasmCaseStep[];
  threads: WasmThreadSpec[] | null;
  schedule: SchedulePolicy;
  scheduleSeed: number;
  quantum: number;
  nsPerStep: number;
  memChecks: MemCheck[];
};

export type WasmCasesRunResult =
  | { ok: true; report: CaseReport }
  | { ok: false; code: "suite-invalid" | "case-invalid" | "case-failed"; message: string; report: CaseReport };

function checkKeys(obj: JsonObject, allowed: readonly string[]): string | null {
  for (let i = 0; i < obj.keys.length; i++) {
    const k = obj.keys[i] as string;
    if (allowed.indexOf(k) < 0) return `unknown field "${k}"`;
  }
  return null;
}

function asFiniteNonNegNum(raw: JsonValue | null): number | null {
  if (raw === null || raw.kind !== "num") return null;
  if (!Number.isFinite(raw.value) || raw.value < 0) return null;
  return raw.value;
}

function parseLaneType(raw: JsonValue | null): WasmFloatLaneType | null {
  const s = asString(raw);
  if (s === "f32" || s === "f64") return s;
  return null;
}

function parseTrapKind(raw: JsonValue | null): TrapKind | null {
  const s = asString(raw);
  if (s === null) return null;
  for (let i = 0; i < VALID_WASM_TRAP_KINDS.length; i++) {
    if (VALID_WASM_TRAP_KINDS[i] === s) return s as TrapKind;
  }
  return null;
}

function parseCompactHex(hex: string): number[] | null {
  const clean = hex.trim();
  if (clean.length === 0) return [];
  if (clean.length % 2 !== 0) return null;
  const out: number[] = [];
  for (let i = 0; i < clean.length; i += 2) {
    const pair = clean.slice(i, i + 2);
    if (!/^[0-9a-fA-F]{2}$/.test(pair)) return null;
    out.push(parseInt(pair, 16));
  }
  return out;
}

function parseMemWriteList(
  raw: JsonValue | null,
  fieldName: string,
): { ok: true; patches: MemWrite[] } | { ok: false; message: string } {
  if (raw === null) return { ok: true, patches: [] };
  const arr = asArr(raw);
  if (arr === null) return { ok: false, message: `${fieldName} must be an array` };
  const patches: MemWrite[] = [];
  for (let i = 0; i < arr.length; i++) {
    const item = asObj(arr[i] ?? null);
    if (item === null) return { ok: false, message: `${fieldName}[${String(i)}] must be an object` };
    const keyErr = checkKeys(item, ["offset", "hex"]);
    if (keyErr !== null) return { ok: false, message: `${fieldName}[${String(i)}]: ${keyErr}` };
    const off = asSafeInt(objGet(item, "offset"));
    const hexStr = asString(objGet(item, "hex"));
    if (off === null || off < 0) return { ok: false, message: `${fieldName}[${String(i)}].offset must be a non-negative integer` };
    if (hexStr === null) return { ok: false, message: `${fieldName}[${String(i)}].hex must be a hex string` };
    const bytes = parseCompactHex(hexStr);
    if (bytes === null) return { ok: false, message: `${fieldName}[${String(i)}].hex is invalid hex` };
    patches.push({ offset: off, bytes });
  }
  return { ok: true, patches };
}

function parseMemCheckList(
  raw: JsonValue | null,
  fieldName: string,
): { ok: true; patches: MemCheck[] } | { ok: false; message: string } {
  if (raw === null) return { ok: true, patches: [] };
  const arr = asArr(raw);
  if (arr === null) return { ok: false, message: `${fieldName} must be an array` };
  const patches: MemCheck[] = [];
  for (let i = 0; i < arr.length; i++) {
    const item = asObj(arr[i] ?? null);
    if (item === null) return { ok: false, message: `${fieldName}[${String(i)}] must be an object` };
    const keyErr = checkKeys(item, ["offset", "hex", "tolerance", "lane_type"]);
    if (keyErr !== null) return { ok: false, message: `${fieldName}[${String(i)}]: ${keyErr}` };
    const off = asSafeInt(objGet(item, "offset"));
    const hexStr = asString(objGet(item, "hex"));
    if (off === null || off < 0) return { ok: false, message: `${fieldName}[${String(i)}].offset must be a non-negative integer` };
    if (hexStr === null) return { ok: false, message: `${fieldName}[${String(i)}].hex must be a hex string` };
    const bytes = parseCompactHex(hexStr);
    if (bytes === null) return { ok: false, message: `${fieldName}[${String(i)}].hex is invalid hex` };

    let tolerance: number | null = null;
    let laneType: WasmFloatLaneType | null = null;
    const tolRaw = objGet(item, "tolerance");
    const laneRaw = objGet(item, "lane_type");
    if (tolRaw !== null) {
      const tol = asFiniteNonNegNum(tolRaw);
      if (tol === null) {
        return { ok: false, message: `${fieldName}[${String(i)}].tolerance must be a finite non-negative number` };
      }
      tolerance = tol;
      if (laneRaw !== null) {
        const lt = parseLaneType(laneRaw);
        if (lt === null) {
          return { ok: false, message: `${fieldName}[${String(i)}].lane_type must be "f32" or "f64"` };
        }
        laneType = lt;
      } else {
        laneType = "f32";
      }
      const laneBytes = laneType === "f64" ? 8 : 4;
      if (bytes.length === 0 || bytes.length % laneBytes !== 0) {
        return {
          ok: false,
          message: `${fieldName}[${String(i)}].hex length (${String(bytes.length)}) must be a positive multiple of ${String(laneBytes)} for ${laneType} tolerance`,
        };
      }
    } else if (laneRaw !== null) {
      return { ok: false, message: `${fieldName}[${String(i)}].lane_type requires tolerance` };
    }
    patches.push({ offset: off, bytes, tolerance, laneType });
  }
  return { ok: true, patches };
}

function parseArgList(raw: JsonValue | null, label: string): { ok: true; args: WasmValue[] } | { ok: false; message: string } {
  const arr = asArr(raw);
  if (arr === null) return { ok: false, message: `${label} must be an array` };
  const out: WasmValue[] = [];
  for (let i = 0; i < arr.length; i++) {
    const s = asString(arr[i] ?? null);
    if (s === null) return { ok: false, message: `${label}[${String(i)}] must be a typed arg string` };
    const v = parseWasmTypedArg(s);
    if (v === null) return { ok: false, message: `${label}[${String(i)}] invalid typed arg "${s}"` };
    out.push(v);
  }
  return { ok: true, args: out };
}

function parseExpectedItem(
  raw: JsonValue,
  label: string,
): { ok: true; item: WasmExpectedValue } | { ok: false; message: string } {
  if (raw.kind === "str") {
    const v = parseWasmTypedArg(raw.value);
    if (v === null) return { ok: false, message: `${label} invalid typed value` };
    return { ok: true, item: { value: v, tolerance: null, laneType: null } };
  }
  if (raw.kind === "obj") {
    const keyErr = checkKeys(raw, ["value", "tolerance", "lane_type"]);
    if (keyErr !== null) return { ok: false, message: `${label}: ${keyErr}` };
    const valStr = asString(objGet(raw, "value"));
    const v = valStr === null ? null : parseWasmTypedArg(valStr);
    if (v === null) return { ok: false, message: `${label}.value invalid typed value` };
    const tol = asFiniteNonNegNum(objGet(raw, "tolerance"));
    if (tol === null) return { ok: false, message: `${label}.tolerance must be a finite non-negative number` };
    const laneRaw = objGet(raw, "lane_type");
    if (v.tag === VAL_F32 || v.tag === VAL_F64) {
      if (laneRaw !== null) {
        return { ok: false, message: `${label}.lane_type is only valid for v128 expectations` };
      }
      return { ok: true, item: { value: v, tolerance: tol, laneType: null } };
    }
    if (v.tag === VAL_V128) {
      const lt = parseLaneType(laneRaw);
      if (lt === null) {
        return { ok: false, message: `${label}.lane_type must be "f32" or "f64" for v128 tolerance` };
      }
      return { ok: true, item: { value: v, tolerance: tol, laneType: lt } };
    }
    return { ok: false, message: `${label}.tolerance is only valid for f32, f64, or v128 expectations` };
  }
  return { ok: false, message: `${label} must be a typed value string or tolerance object` };
}

function parseExpectedSpec(
  raw: JsonValue | null,
  label: string,
): { ok: true; expected: WasmExpectedValue[] } | { ok: false; message: string } {
  if (raw === null) return { ok: false, message: `${label} is missing` };
  if (raw.kind === "null") return { ok: true, expected: [] };
  if (raw.kind === "arr") {
    if (raw.items.length > MAX_WASM_RESULTS_PER_STEP) {
      return {
        ok: false,
        message: `${label} has ${String(raw.items.length)} entries, exceeding cap of ${String(MAX_WASM_RESULTS_PER_STEP)}`,
      };
    }
    const out: WasmExpectedValue[] = [];
    for (let i = 0; i < raw.items.length; i++) {
      const itemRes = parseExpectedItem(raw.items[i] as JsonValue, `${label}[${String(i)}]`);
      if (!itemRes.ok) return itemRes;
      out.push(itemRes.item);
    }
    return { ok: true, expected: out };
  }
  const single = parseExpectedItem(raw, label);
  if (!single.ok) return single;
  return { ok: true, expected: [single.item] };
}

function parseOutcomeExpectation(
  obj: JsonObject,
  label: string,
): { ok: true; expected: WasmExpectedValue[] | null; expectedTrap: TrapKind | null } | { ok: false; message: string } {
  const expRaw = objGet(obj, "expected");
  const trapRaw = objGet(obj, "expected_trap");
  if (expRaw !== null && trapRaw !== null) {
    return { ok: false, message: `${label} cannot mix expected and expected_trap` };
  }
  if (expRaw === null && trapRaw === null) {
    return { ok: false, message: `${label} requires either expected or expected_trap` };
  }
  if (trapRaw !== null) {
    const trap = parseTrapKind(trapRaw);
    if (trap === null) {
      return { ok: false, message: `${label}.expected_trap must be a valid WebAssembly trap kind` };
    }
    return { ok: true, expected: null, expectedTrap: trap };
  }
  const expRes = parseExpectedSpec(expRaw, `${label}.expected`);
  if (!expRes.ok) return expRes;
  return { ok: true, expected: expRes.expected, expectedTrap: null };
}

function wasmValuesEqual(a: WasmValue, b: WasmValue): boolean {
  return (
    a.tag === b.tag &&
    (a.a >>> 0) === (b.a >>> 0) &&
    (a.b >>> 0) === (b.b >>> 0) &&
    (a.c >>> 0) === (b.c >>> 0) &&
    (a.d >>> 0) === (b.d >>> 0)
  );
}

/** True when two float values agree within `tolerance`. NaN never passes; finite vs non-finite fails. */
function withinTolerance(got: number, want: number, tolerance: number): boolean {
  if (!Number.isFinite(got) || !Number.isFinite(want)) return got === want;
  return Math.abs(got - want) <= tolerance;
}

function formatWasmVal(v: WasmValue): string {
  const ser = serializeWasmValue(v);
  return `${ser.type}:${ser.dec.length > 0 ? ser.dec : ser.hex}`;
}

function compareWasmValue(got: WasmValue, exp: WasmExpectedValue): string | null {
  if (got.tag !== exp.value.tag) {
    return `expected ${formatWasmVal(exp.value)}, got ${formatWasmVal(got)}`;
  }
  if (exp.tolerance === null) {
    if (!wasmValuesEqual(got, exp.value)) {
      return `expected ${formatWasmVal(exp.value)}, got ${formatWasmVal(got)}`;
    }
    return null;
  }
  const tol = exp.tolerance;
  if (got.tag === VAL_F32) {
    const g = f32BitsToNum(got.a);
    const w = f32BitsToNum(exp.value.a);
    if ((Number.isFinite(w) && !Number.isFinite(g)) || !withinTolerance(g, w, tol)) {
      return `expected f32:${String(w)} within ${String(tol)}, got f32:${String(g)} (${formatWasmVal(got)})`;
    }
    return null;
  }
  if (got.tag === VAL_F64) {
    const g = f64BitsToNum(got.a, got.b);
    const w = f64BitsToNum(exp.value.a, exp.value.b);
    if ((Number.isFinite(w) && !Number.isFinite(g)) || !withinTolerance(g, w, tol)) {
      return `expected f64:${String(w)} within ${String(tol)}, got f64:${String(g)} (${formatWasmVal(got)})`;
    }
    return null;
  }
  if (got.tag === VAL_V128) {
    if (exp.laneType === "f64") {
      const gotPairs: [number, number][] = [
        [got.a, got.b],
        [got.c, got.d],
      ];
      const wantPairs: [number, number][] = [
        [exp.value.a, exp.value.b],
        [exp.value.c, exp.value.d],
      ];
      for (let lane = 0; lane < 2; lane++) {
        const gp = gotPairs[lane]!;
        const wp = wantPairs[lane]!;
        const g = f64BitsToNum(gp[0], gp[1]);
        const w = f64BitsToNum(wp[0], wp[1]);
        if ((Number.isFinite(w) && !Number.isFinite(g)) || !withinTolerance(g, w, tol)) {
          return `v128 f64 lane ${String(lane)} expected ${String(w)} within ${String(tol)}, got ${String(g)}`;
        }
      }
      return null;
    }
    const gotWords: number[] = [got.a, got.b, got.c, got.d];
    const wantWords: number[] = [exp.value.a, exp.value.b, exp.value.c, exp.value.d];
    for (let lane = 0; lane < 4; lane++) {
      const g = f32BitsToNum(gotWords[lane] as number);
      const w = f32BitsToNum(wantWords[lane] as number);
      if ((Number.isFinite(w) && !Number.isFinite(g)) || !withinTolerance(g, w, tol)) {
        return `v128 f32 lane ${String(lane)} expected ${String(w)} within ${String(tol)}, got ${String(g)}`;
      }
    }
    return null;
  }
  return `tolerance not supported for ${formatWasmVal(got)}`;
}

function compareWasmResults(
  gotValues: readonly WasmValue[],
  expected: readonly WasmExpectedValue[],
  prefix: string,
): string | null {
  if (gotValues.length !== expected.length) {
    return `${prefix}expected ${String(expected.length)} result(s), got ${String(gotValues.length)}`;
  }
  for (let i = 0; i < expected.length; i++) {
    const err = compareWasmValue(gotValues[i]!, expected[i]!);
    if (err !== null) {
      const slot = expected.length > 1 ? `result[${String(i)}] ` : "";
      return `${prefix}${slot}${err}`;
    }
  }
  return null;
}

function parseWasmCasesSuite(text: string): { ok: true; cases: WasmPublicCase[] } | { ok: false; code: "suite-invalid" | "case-invalid"; message: string } {
  const parsed = parseJson(text);
  if (!parsed.ok) {
    return { ok: false, code: "suite-invalid", message: `invalid JSON in tests/public.json: ${parsed.message}` };
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return { ok: false, code: "suite-invalid", message: "tests/public.json must be a JSON object" };
  }
  const rootKeyErr = checkKeys(root, ["schema", "cases"]);
  if (rootKeyErr !== null) {
    return { ok: false, code: "suite-invalid", message: `tests/public.json: ${rootKeyErr}` };
  }
  const schema = asString(objGet(root, "schema"));
  if (schema !== WASM_CASES_SCHEMA) {
    return { ok: false, code: "suite-invalid", message: `tests/public.json schema must be "${WASM_CASES_SCHEMA}"` };
  }
  const casesArr = asArr(objGet(root, "cases"));
  if (casesArr === null || casesArr.length === 0) {
    return { ok: false, code: "suite-invalid", message: "tests/public.json cases must be a non-empty array" };
  }
  if (casesArr.length > MAX_WASM_PUBLIC_CASES) {
    return {
      ok: false,
      code: "suite-invalid",
      message: `tests/public.json has ${String(casesArr.length)} cases, exceeding cap of ${String(MAX_WASM_PUBLIC_CASES)}`,
    };
  }

  const out: WasmPublicCase[] = [];
  let totalSteps = 0;
  for (let i = 0; i < casesArr.length; i++) {
    const obj = asObj(casesArr[i] ?? null);
    if (obj === null) {
      return { ok: false, code: "case-invalid", message: `cases[${String(i)}] must be an object` };
    }
    const name = asString(objGet(obj, "name"));
    if (name === null || name.length === 0) {
      return { ok: false, code: "case-invalid", message: `cases[${String(i)}].name must be a non-empty string` };
    }
    const hasSteps = objGet(obj, "steps") !== null;
    const hasThreads = objGet(obj, "threads") !== null;
    const hasArgs = objGet(obj, "args") !== null;
    const hasExpected = objGet(obj, "expected") !== null;
    const hasExpectedTrap = objGet(obj, "expected_trap") !== null;
    const hasSingle = hasArgs || hasExpected || hasExpectedTrap;

    const formCount = (hasSteps ? 1 : 0) + (hasThreads ? 1 : 0) + (hasSingle ? 1 : 0);
    if (formCount > 1) {
      return {
        ok: false,
        code: "case-invalid",
        message: `case "${name}" cannot mix steps, threads, and args/expected`,
      };
    }
    if (formCount === 0 || (hasSingle && !hasArgs)) {
      return {
        ok: false,
        code: "case-invalid",
        message: `case "${name}" requires (args + expected/expected_trap), steps, or threads`,
      };
    }

    const allowedKeys = hasSteps
      ? ["name", "export", "mem_writes", "steps", "mem_checks"]
      : hasThreads
        ? ["name", "export", "mem_writes", "threads", "mem_checks", "schedule", "schedule_seed", "quantum", "ns_per_step"]
        : ["name", "export", "mem_writes", "args", "expected", "expected_trap", "mem_checks"];
    const caseKeyErr = checkKeys(obj, allowedKeys);
    if (caseKeyErr !== null) {
      return { ok: false, code: "case-invalid", message: `case "${name}": ${caseKeyErr}` };
    }
    const rawCaseExport = objGet(obj, "export");
    let caseExportName: string | null = null;
    if (rawCaseExport !== null) {
      const s = asString(rawCaseExport);
      if (s === null || s.length === 0) {
        return { ok: false, code: "case-invalid", message: `case "${name}".export must be a non-empty string` };
      }
      caseExportName = s;
    }

    const mw = parseMemWriteList(objGet(obj, "mem_writes"), `case "${name}".mem_writes`);
    if (!mw.ok) return { ok: false, code: "case-invalid", message: mw.message };
    const mc = parseMemCheckList(objGet(obj, "mem_checks"), `case "${name}".mem_checks`);
    if (!mc.ok) return { ok: false, code: "case-invalid", message: mc.message };

    const steps: WasmCaseStep[] = [];
    let threads: WasmThreadSpec[] | null = null;
    let schedule: SchedulePolicy = "round-robin";
    let scheduleSeed = 1;
    let quantum = 1;
    let nsPerStep = 100;

    if (hasThreads) {
      const threadsArr = asArr(objGet(obj, "threads"));
      if (threadsArr === null || threadsArr.length === 0) {
        return { ok: false, code: "case-invalid", message: `case "${name}".threads must be a non-empty array` };
      }
      if (threadsArr.length > MAX_WASM_THREADS_PER_CASE) {
        return {
          ok: false,
          code: "case-invalid",
          message: `case "${name}".threads has ${String(threadsArr.length)} entries, exceeding cap of ${String(MAX_WASM_THREADS_PER_CASE)}`,
        };
      }
      const schedRaw = objGet(obj, "schedule");
      if (schedRaw !== null) {
        const s = asString(schedRaw);
        if (s !== "round-robin" && s !== "random") {
          return { ok: false, code: "case-invalid", message: `case "${name}".schedule must be "round-robin" or "random"` };
        }
        schedule = s;
      }
      const seedRaw = objGet(obj, "schedule_seed");
      if (seedRaw !== null) {
        const sd = asSafeInt(seedRaw);
        if (sd === null || sd < 0) {
          return { ok: false, code: "case-invalid", message: `case "${name}".schedule_seed must be a non-negative integer` };
        }
        scheduleSeed = sd;
      }
      const qRaw = objGet(obj, "quantum");
      if (qRaw !== null) {
        const q = asSafeInt(qRaw);
        if (q === null || q < 1 || q > 1024) {
          return { ok: false, code: "case-invalid", message: `case "${name}".quantum must be an integer in [1, 1024]` };
        }
        quantum = q;
      }
      const nsRaw = objGet(obj, "ns_per_step");
      if (nsRaw !== null) {
        const ns = asSafeInt(nsRaw);
        if (ns === null || ns < 1 || ns > 1_000_000) {
          return { ok: false, code: "case-invalid", message: `case "${name}".ns_per_step must be an integer in [1, 1000000]` };
        }
        nsPerStep = ns;
      }

      threads = [];
      for (let t = 0; t < threadsArr.length; t++) {
        const tObj = asObj(threadsArr[t] ?? null);
        if (tObj === null) {
          return { ok: false, code: "case-invalid", message: `case "${name}".threads[${String(t)}] must be an object` };
        }
        const tKeyErr = checkKeys(tObj, ["export", "args", "expected", "expected_trap"]);
        if (tKeyErr !== null) {
          return { ok: false, code: "case-invalid", message: `case "${name}".threads[${String(t)}]: ${tKeyErr}` };
        }
        const rawTExp = objGet(tObj, "export");
        let tExportName: string | null = caseExportName;
        if (rawTExp !== null) {
          const s = asString(rawTExp);
          if (s === null || s.length === 0) {
            return { ok: false, code: "case-invalid", message: `case "${name}".threads[${String(t)}].export must be a non-empty string` };
          }
          tExportName = s;
        }
        const tArgs = parseArgList(objGet(tObj, "args"), `case "${name}".threads[${String(t)}].args`);
        if (!tArgs.ok) return { ok: false, code: "case-invalid", message: tArgs.message };
        const tExp = parseOutcomeExpectation(tObj, `case "${name}".threads[${String(t)}]`);
        if (!tExp.ok) return { ok: false, code: "case-invalid", message: tExp.message };
        threads.push({ exportName: tExportName, args: tArgs.args, expected: tExp.expected, expectedTrap: tExp.expectedTrap });
      }
    } else if (hasSteps) {
      const stepsArr = asArr(objGet(obj, "steps"));
      if (stepsArr === null || stepsArr.length === 0) {
        return { ok: false, code: "case-invalid", message: `case "${name}".steps must be a non-empty array` };
      }
      if (stepsArr.length > MAX_WASM_STEPS_PER_CASE) {
        return {
          ok: false,
          code: "case-invalid",
          message: `case "${name}".steps has ${String(stepsArr.length)} entries, exceeding cap of ${String(MAX_WASM_STEPS_PER_CASE)}`,
        };
      }
      for (let s = 0; s < stepsArr.length; s++) {
        const sObj = asObj(stepsArr[s] ?? null);
        if (sObj === null) {
          return { ok: false, code: "case-invalid", message: `case "${name}".steps[${String(s)}] must be an object` };
        }
        const sKeyErr = checkKeys(sObj, ["export", "args", "expected", "expected_trap", "mem_writes", "mem_checks"]);
        if (sKeyErr !== null) {
          return { ok: false, code: "case-invalid", message: `case "${name}".steps[${String(s)}]: ${sKeyErr}` };
        }
        const rawSExp = objGet(sObj, "export");
        let sExportName: string | null = caseExportName;
        if (rawSExp !== null) {
          const sName = asString(rawSExp);
          if (sName === null || sName.length === 0) {
            return { ok: false, code: "case-invalid", message: `case "${name}".steps[${String(s)}].export must be a non-empty string` };
          }
          sExportName = sName;
        }
        const sArgs = parseArgList(objGet(sObj, "args"), `case "${name}".steps[${String(s)}].args`);
        if (!sArgs.ok) return { ok: false, code: "case-invalid", message: sArgs.message };
        const sExp = parseOutcomeExpectation(sObj, `case "${name}".steps[${String(s)}]`);
        if (!sExp.ok) return { ok: false, code: "case-invalid", message: sExp.message };
        const sMw = parseMemWriteList(objGet(sObj, "mem_writes"), `case "${name}".steps[${String(s)}].mem_writes`);
        if (!sMw.ok) return { ok: false, code: "case-invalid", message: sMw.message };
        const sMc = parseMemCheckList(objGet(sObj, "mem_checks"), `case "${name}".steps[${String(s)}].mem_checks`);
        if (!sMc.ok) return { ok: false, code: "case-invalid", message: sMc.message };
        steps.push({
          exportName: sExportName,
          args: sArgs.args,
          expected: sExp.expected,
          expectedTrap: sExp.expectedTrap,
          memWrites: sMw.patches,
          memChecks: sMc.patches,
        });
      }
    } else {
      const cArgs = parseArgList(objGet(obj, "args"), `case "${name}".args`);
      if (!cArgs.ok) return { ok: false, code: "case-invalid", message: cArgs.message };
      const cExp = parseOutcomeExpectation(obj, `case "${name}"`);
      if (!cExp.ok) return { ok: false, code: "case-invalid", message: cExp.message };
      steps.push({
        exportName: caseExportName,
        args: cArgs.args,
        expected: cExp.expected,
        expectedTrap: cExp.expectedTrap,
        memWrites: [],
        memChecks: [],
      });
    }

    const workUnits = threads !== null ? threads.length : steps.length;
    totalSteps += workUnits;
    if (totalSteps > MAX_WASM_TOTAL_STEPS) {
      return {
        ok: false,
        code: "suite-invalid",
        message: `tests/public.json total steps exceed cap of ${String(MAX_WASM_TOTAL_STEPS)}`,
      };
    }
    out.push({
      name,
      exportName: caseExportName,
      memWrites: mw.patches,
      steps,
      threads,
      schedule,
      scheduleSeed,
      quantum,
      nsPerStep,
      memChecks: mc.patches,
    });
  }

  return { ok: true, cases: out };
}

function readU32LeBytes(bytes: readonly number[] | Uint8Array, offset: number): number {
  return (
    ((bytes[offset] as number) |
      ((bytes[offset + 1] as number) << 8) |
      ((bytes[offset + 2] as number) << 16) |
      ((bytes[offset + 3] as number) << 24)) >>>
    0
  );
}

function applyMemWrites(mem: Uint8Array | undefined, writes: readonly MemWrite[]): string | null {
  for (let p = 0; p < writes.length; p++) {
    const patch = writes[p]!;
    if (mem === undefined || patch.offset + patch.bytes.length > mem.length) {
      return `mem_write at offset ${String(patch.offset)} exceeds linear memory`;
    }
    for (let k = 0; k < patch.bytes.length; k++) {
      mem[patch.offset + k] = (patch.bytes[k] as number) & 0xff;
    }
  }
  return null;
}

function checkMemPatches(mem: Uint8Array, checks: readonly MemCheck[]): string | null {
  for (let i = 0; i < checks.length; i++) {
    const chk = checks[i]!;
    if (chk.offset + chk.bytes.length > mem.length) {
      return `mem_check at offset ${String(chk.offset)} (+${String(chk.bytes.length)}) exceeds memory size ${String(mem.length)}`;
    }
    if (chk.tolerance !== null) {
      const tol = chk.tolerance;
      if (chk.laneType === "f64") {
        const lanes = chk.bytes.length / 8;
        for (let lane = 0; lane < lanes; lane++) {
          const byteOff = lane * 8;
          const gotLo = readU32LeBytes(mem, chk.offset + byteOff);
          const gotHi = readU32LeBytes(mem, chk.offset + byteOff + 4);
          const wantLo = readU32LeBytes(chk.bytes, byteOff);
          const wantHi = readU32LeBytes(chk.bytes, byteOff + 4);
          const got = f64BitsToNum(gotLo, gotHi);
          const want = f64BitsToNum(wantLo, wantHi);
          if ((Number.isFinite(want) && !Number.isFinite(got)) || !withinTolerance(got, want, tol)) {
            return `memory f64 lane ${String(lane)} at offset ${String(chk.offset + byteOff)} expected ${String(want)} within ${String(tol)}, got ${String(got)}`;
          }
        }
      } else {
        const lanes = chk.bytes.length / 4;
        for (let lane = 0; lane < lanes; lane++) {
          const byteOff = lane * 4;
          const gotBits = readU32LeBytes(mem, chk.offset + byteOff);
          const wantBits = readU32LeBytes(chk.bytes, byteOff);
          const got = f32BitsToNum(gotBits);
          const want = f32BitsToNum(wantBits);
          if ((Number.isFinite(want) && !Number.isFinite(got)) || !withinTolerance(got, want, tol)) {
            return `memory f32 lane ${String(lane)} at offset ${String(chk.offset + byteOff)} expected ${String(want)} within ${String(tol)}, got ${String(got)}`;
          }
        }
      }
      continue;
    }
    for (let k = 0; k < chk.bytes.length; k++) {
      const got = mem[chk.offset + k] as number;
      const want = chk.bytes[k] as number;
      if (got !== want) {
        return `memory byte at offset ${String(chk.offset + k)} expected 0x${want.toString(16).padStart(2, "0")}, got 0x${got.toString(16).padStart(2, "0")}`;
      }
    }
  }
  return null;
}

/**
 * Execute every public case sealed in `tests/public.json` for a WebAssembly catalog bundle.
 * Enforces case/step/thread caps, an aggregate suite fuel budget, and an aggregate wall-clock deadline,
 * stopping immediately (fail closed) on the first timeout or budget exhaustion.
 */
export function runWasmPublicCases(
  dirPath: string,
  rootReal: string,
  sealedFiles: ReadonlySet<string>,
  contract: WasmRoutineContract,
  modBytes: readonly number[],
  budget: WasmCasesBudget = {},
): WasmCasesRunResult {
  const emptyReport: CaseReport = { executed: 0, skipped: 0, failed: 0, host: "", cases: [] };
  if (!sealedFiles.has("tests/public.json")) {
    return { ok: true, report: emptyReport };
  }
  const loaded = readBundleSealedFile(dirPath, rootReal, "tests/public.json");
  if (loaded.ok === false) {
    return { ok: false, code: "suite-invalid", message: loaded.message, report: emptyReport };
  }
  const parsedSuite = parseWasmCasesSuite(loaded.data.toString("utf8"));
  if (!parsedSuite.ok) {
    return { ok: false, code: parsedSuite.code, message: parsedSuite.message, report: emptyReport };
  }

  const contractFeatures = contractWasmFeatures(contract);
  const dec = decodeWasmModule(Uint8Array.from(modBytes), { features: contractFeatures });
  if (!dec.ok) {
    return { ok: false, code: "case-failed", message: `module decode failed: ${dec.error}`, report: emptyReport };
  }
  const mod = dec.module;
  const hasImportedSharedMem = mod.imports.some(
    (imp) => imp.desc.kind === "memory" && imp.desc.memoryType.limits.shared === true,
  );

  let remainingFuel =
    budget.maxSuiteFuel !== undefined && budget.maxSuiteFuel > 0
      ? Math.min(budget.maxSuiteFuel, MAX_WASM_SUITE_FUEL)
      : MAX_WASM_SUITE_FUEL;
  const maxWallMs =
    budget.maxSuiteWallMs !== undefined && budget.maxSuiteWallMs > 0
      ? Math.min(budget.maxSuiteWallMs, MAX_WASM_SUITE_WALL_MS)
      : MAX_WASM_SUITE_WALL_MS;
  const suiteDeadlineMs = Date.now() + maxWallMs;

  const allowedExports = new Set<string>();
  allowedExports.add(contract.export);
  if (contract.exports !== undefined) {
    for (let i = 0; i < contract.exports.length; i++) {
      allowedExports.add(contract.exports[i]!.name);
    }
  }
  for (let i = 0; i < parsedSuite.cases.length; i++) {
    const tc = parsedSuite.cases[i]!;
    if (tc.exportName !== null && !allowedExports.has(tc.exportName)) {
      return {
        ok: false,
        code: "case-invalid",
        message: `case "${tc.name}" references undeclared contract export "${tc.exportName}"`,
        report: emptyReport,
      };
    }
    for (let s = 0; s < tc.steps.length; s++) {
      const sn = tc.steps[s]!.exportName;
      if (sn !== null && !allowedExports.has(sn)) {
        return {
          ok: false,
          code: "case-invalid",
          message: `case "${tc.name}" step ${String(s)} references undeclared contract export "${sn}"`,
          report: emptyReport,
        };
      }
    }
    if (tc.threads !== null) {
      for (let t = 0; t < tc.threads.length; t++) {
        const tn = tc.threads[t]!.exportName;
        if (tn !== null && !allowedExports.has(tn)) {
          return {
            ok: false,
            code: "case-invalid",
            message: `case "${tc.name}" thread ${String(t)} references undeclared contract export "${tn}"`,
            report: emptyReport,
          };
        }
      }
    }
  }

  const outcomes: CaseOutcome[] = [];
  let executed = 0;
  let failed = 0;
  let firstFailure = "";

  for (let i = 0; i < parsedSuite.cases.length; i++) {
    const tc = parsedSuite.cases[i]!;
    const remainingWallMs = suiteDeadlineMs - Date.now();
    if (remainingFuel <= 0 || remainingWallMs <= 0) {
      failed += 1;
      const reason = remainingWallMs <= 0 ? "suite wall-clock budget exhausted" : "suite instruction fuel budget exhausted";
      if (firstFailure === "") firstFailure = `${tc.name}: ${reason}`;
      outcomes.push({ name: tc.name, executed: false, ok: false, detail: reason });
      break;
    }

    executed += 1;

    if (tc.threads !== null) {
      if (!hasImportedSharedMem) {
        failed += 1;
        const msg = "threads cases require an imported shared linear memory";
        if (firstFailure === "") firstFailure = `${tc.name}: ${msg}`;
        outcomes.push({ name: tc.name, executed: true, ok: false, detail: msg });
        continue;
      }
      const threadPlan: ThreadPlanEntry[] = [];
      for (let t = 0; t < tc.threads.length; t++) {
        threadPlan.push({
          tid: t,
          exportName: tc.threads[t]!.exportName ?? contract.export,
          args: tc.threads[t]!.args,
        });
      }
      const runRes = runCooperativeThreads(mod, {
        threadPlan,
        initialWrites: tc.memWrites,
        schedule: tc.schedule,
        scheduleSeed: tc.scheduleSeed,
        quantum: tc.quantum,
        nsPerStep: tc.nsPerStep,
        aggregateFuel: remainingFuel,
        timeoutMs: remainingWallMs,
        features: contractFeatures,
      });
      if (!runRes.ok) {
        failed += 1;
        if (firstFailure === "") firstFailure = `${tc.name}: ${runRes.message}`;
        outcomes.push({ name: tc.name, executed: true, ok: false, detail: runRes.message });
        continue;
      }
      remainingFuel = Math.max(0, remainingFuel - runRes.totalSteps);
      if (runRes.status === "timeout" || runRes.status === "out-of-fuel") {
        failed += 1;
        const detail = `aborted suite on ${runRes.status}`;
        if (firstFailure === "") firstFailure = `${tc.name}: ${detail}`;
        outcomes.push({ name: tc.name, executed: true, ok: false, detail });
        break;
      }
      if (runRes.status !== "completed") {
        failed += 1;
        const detail = `threads did not complete (${runRes.status})`;
        if (firstFailure === "") firstFailure = `${tc.name}: ${detail}`;
        outcomes.push({ name: tc.name, executed: true, ok: false, detail });
        continue;
      }
      let threadErr: string | null = null;
      for (let t = 0; t < tc.threads.length; t++) {
        const spec = tc.threads[t]!;
        const w = runRes.workers[t];
        if (w === undefined) {
          threadErr = `thread ${String(t)} missing from scheduler report`;
          break;
        }
        if (spec.expectedTrap !== null) {
          if (w.status !== "trapped") {
            threadErr = `thread ${String(t)} expected trap "${spec.expectedTrap}", got ${w.status}`;
            break;
          }
          if (w.trapPhase !== "export") {
            threadErr = `thread ${String(t)} instantiation failed during ${String(w.trapPhase ?? "start")} (${String(w.trap)}: ${w.trapDetail ?? ""})`;
            break;
          }
          if (w.trap !== spec.expectedTrap) {
            threadErr = `thread ${String(t)} expected trap "${spec.expectedTrap}", got "${String(w.trap)}"`;
            break;
          }
        } else {
          if (w.status !== "returned") {
            const detail = w.trap !== null ? `${w.trap}: ${w.trapDetail ?? ""}` : w.status;
            threadErr = `thread ${String(t)} did not return (${detail})`;
            break;
          }
          const cmpErr = compareWasmResults(w.values, spec.expected!, `thread ${String(t)} `);
          if (cmpErr !== null) {
            threadErr = cmpErr;
            break;
          }
        }
      }
      if (threadErr === null && tc.memChecks.length > 0) {
        threadErr = checkMemPatches(runRes.sharedMemory.bytes, tc.memChecks);
      }
      if (threadErr !== null) {
        failed += 1;
        if (firstFailure === "") firstFailure = `${tc.name}: ${threadErr}`;
        outcomes.push({ name: tc.name, executed: true, ok: false, detail: threadErr });
      } else {
        outcomes.push({ name: tc.name, executed: true, ok: true, detail: "passed" });
      }
      continue;
    }

    if (hasImportedSharedMem) {
      let sharedMem: HostMemory | null = null;
      let workerInst: WasmInstance | null = null;
      let stepErr: string | null = null;
      let budgetTripped = false;
      for (let s = 0; s < tc.steps.length; s++) {
        const stepWallMs = suiteDeadlineMs - Date.now();
        if (remainingFuel <= 0 || stepWallMs <= 0) {
          stepErr = stepWallMs <= 0 ? "suite wall-clock budget exhausted" : "suite instruction fuel budget exhausted";
          budgetTripped = true;
          break;
        }
        const step = tc.steps[s]!;
        const initialWrites: MemWrite[] = s === 0 ? [...tc.memWrites, ...step.memWrites] : step.memWrites;
        const runRes = runCooperativeThreads(mod, {
          threadPlan: [{ tid: 0, exportName: step.exportName ?? contract.export, args: step.args }],
          sharedMemory: sharedMem !== null ? sharedMem : undefined,
          existingInstances: workerInst !== null ? [workerInst] : undefined,
          initialWrites,
          nsPerStep: 100,
          aggregateFuel: remainingFuel,
          timeoutMs: stepWallMs,
          features: contractFeatures,
        });
        if (!runRes.ok) {
          stepErr = tc.steps.length > 1 ? `step ${String(s)} ${runRes.message}` : runRes.message;
          break;
        }
        remainingFuel = Math.max(0, remainingFuel - runRes.totalSteps);
        if (runRes.status === "timeout" || runRes.status === "out-of-fuel") {
          stepErr =
            tc.steps.length > 1
              ? `step ${String(s)} aborted suite on ${runRes.status}`
              : `aborted suite on ${runRes.status}`;
          budgetTripped = true;
          break;
        }
        sharedMem = runRes.sharedMemory;
        workerInst = runRes.instances[0] ?? null;
        const w0 = runRes.workers[0];
        const prefix = tc.steps.length > 1 ? `step ${String(s)} ` : "";
        if (step.expectedTrap !== null) {
          if (runRes.status !== "completed" || w0 === undefined || w0.status !== "trapped") {
            const gotState = w0 !== undefined ? w0.status : runRes.status;
            stepErr = `${prefix}expected trap "${step.expectedTrap}", got ${gotState}`;
            break;
          }
          if (w0.trapPhase !== "export") {
            stepErr = `${prefix}instantiation failed during ${String(w0.trapPhase ?? "start")} (${String(w0.trap)}: ${w0.trapDetail ?? ""})`;
            break;
          }
          if (w0.trap !== step.expectedTrap) {
            stepErr = `${prefix}expected trap "${step.expectedTrap}", got "${String(w0.trap)}"`;
            break;
          }
        } else {
          if (runRes.status !== "completed" || w0 === undefined || w0.status !== "returned") {
            const detail = w0 !== undefined && w0.trap !== null ? `${w0.trap}: ${w0.trapDetail ?? ""}` : runRes.status;
            stepErr = `${prefix}${detail}`;
            break;
          }
          const cmpErr = compareWasmResults(w0.values, step.expected!, prefix);
          if (cmpErr !== null) {
            stepErr = cmpErr;
            break;
          }
        }
        if (step.memChecks.length > 0) {
          const memErr = checkMemPatches(sharedMem.bytes, step.memChecks);
          if (memErr !== null) {
            stepErr = `${prefix}${memErr}`;
            break;
          }
        }
      }
      if (stepErr === null && tc.memChecks.length > 0 && sharedMem !== null) {
        stepErr = checkMemPatches(sharedMem.bytes, tc.memChecks);
      }
      if (stepErr !== null) {
        failed += 1;
        if (firstFailure === "") firstFailure = `${tc.name}: ${stepErr}`;
        outcomes.push({ name: tc.name, executed: true, ok: false, detail: stepErr });
        if (budgetTripped) break;
      } else {
        outcomes.push({ name: tc.name, executed: true, ok: true, detail: "passed" });
      }
      continue;
    }

    const memImports = buildHostMemoryImports(mod, DEFAULT_LIMITS.maxMemoryBytes);
    const instRes = instantiateModule(mod, {
      limits: { fuel: remainingFuel, timeoutMs: remainingWallMs },
      imports: memImports,
      hooks: null,
      features: contractFeatures,
    });
    if (!instRes.ok) {
      failed += 1;
      const detail = `instantiation failed: ${instRes.detail}`;
      if (firstFailure === "") firstFailure = `${tc.name}: ${detail}`;
      outcomes.push({ name: tc.name, executed: true, ok: false, detail });
      continue;
    }
    const inst = instRes.instance;
    remainingFuel = Math.max(0, remainingFuel - Math.max(0, inst.fuelConsumed));
    const mem0 = inst.memories[0];
    const writeErr = applyMemWrites(mem0?.bytes, tc.memWrites);
    if (writeErr !== null) {
      failed += 1;
      if (firstFailure === "") firstFailure = `${tc.name}: ${writeErr}`;
      outcomes.push({ name: tc.name, executed: true, ok: false, detail: writeErr });
      continue;
    }

    let stepErr: string | null = null;
    let budgetTripped = false;
    for (let s = 0; s < tc.steps.length; s++) {
      const stepWallMs = suiteDeadlineMs - Date.now();
      if (remainingFuel <= 0 || stepWallMs <= 0) {
        stepErr = stepWallMs <= 0 ? "suite wall-clock budget exhausted" : "suite instruction fuel budget exhausted";
        budgetTripped = true;
        break;
      }
      const step = tc.steps[s]!;
      const stepWriteErr = applyMemWrites(mem0?.bytes, step.memWrites);
      if (stepWriteErr !== null) {
        stepErr = `step ${String(s)} ${stepWriteErr}`;
        break;
      }
      // `prepareCallByIndex` resets `inst.fuelConsumed = 0` and reloads `inst.limits.fuel`
      // and `inst.limits.timeoutMs` on every `callExport`, so refresh both before each step.
      inst.limits.fuel = remainingFuel;
      inst.limits.timeoutMs = stepWallMs;
      const callRes = callExport(inst, step.exportName ?? contract.export, step.args);
      remainingFuel = Math.max(0, remainingFuel - Math.max(0, inst.fuelConsumed));
      if (callRes.status === "stopped" && (callRes.reason === "timeout" || callRes.reason === "out-of-fuel")) {
        stepErr = `step ${String(s)} aborted suite on ${callRes.reason}`;
        budgetTripped = true;
        break;
      }
      if (step.expectedTrap !== null) {
        if (callRes.status !== "trapped") {
          stepErr = `step ${String(s)} expected trap "${step.expectedTrap}", got ${callRes.status}`;
          break;
        }
        if (callRes.trap !== step.expectedTrap) {
          stepErr = `step ${String(s)} expected trap "${step.expectedTrap}", got "${callRes.trap}"`;
          break;
        }
      } else {
        if (callRes.status !== "returned") {
          stepErr = `step ${String(s)} did not return (${callRes.status})`;
          break;
        }
        const cmpErr = compareWasmResults(callRes.values, step.expected!, `step ${String(s)} `);
        if (cmpErr !== null) {
          stepErr = cmpErr;
          break;
        }
      }
      if (step.memChecks.length > 0) {
        if (mem0 === undefined) {
          stepErr = `step ${String(s)} mem_checks declared but module has no linear memory`;
          break;
        }
        const memErr = checkMemPatches(mem0.bytes, step.memChecks);
        if (memErr !== null) {
          stepErr = `step ${String(s)} ${memErr}`;
          break;
        }
      }
    }
    if (stepErr === null && tc.memChecks.length > 0) {
      if (mem0 === undefined) {
        stepErr = "mem_checks declared but module has no linear memory";
      } else {
        stepErr = checkMemPatches(mem0.bytes, tc.memChecks);
      }
    }
    if (stepErr !== null) {
      failed += 1;
      if (firstFailure === "") firstFailure = `${tc.name}: ${stepErr}`;
      outcomes.push({ name: tc.name, executed: true, ok: false, detail: stepErr });
      if (budgetTripped) break;
    } else {
      outcomes.push({ name: tc.name, executed: true, ok: true, detail: "passed" });
    }
  }

  const report: CaseReport = { executed, skipped: 0, failed, host: "", cases: outcomes };
  if (failed > 0) {
    return { ok: false, code: "case-failed", message: firstFailure, report };
  }
  return { ok: true, report };
}
