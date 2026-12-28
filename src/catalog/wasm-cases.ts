/**
 * Fail-closed parser and executor for `zerolang-wasm-cases-v1` public test suites
 * sealed inside WebAssembly catalog bundles (`tests/public.json`).
 *
 * Uses closed `parseJson` trees and the built-in WebAssembly interpreter under bounded
 * case counts, step counts, aggregate fuel, and aggregate wall-clock limits so every
 * code path compiles statically under `scriptc --strict`.
 */
import { join } from "node:path";

import {
  DEFAULT_LIMITS,
  callExport,
  decodeWasmModule,
  instantiateModule,
  runCooperativeThreads,
  type WasmValue,
} from "../wasm/interp/index.ts";
import { buildHostMemoryImports, parseWasmTypedArg, serializeWasmValue } from "../wasm/trace.ts";
import type { CaseOutcome, CaseReport } from "./execute.ts";
import { asArr, asObj, asSafeInt, asString, objGet, parseJson, type JsonObject } from "./json.ts";
import { readContainedRegularFile } from "./validate.ts";
import { contractWasmFeatures, type WasmRoutineContract } from "./wasm-contract.ts";

export const WASM_CASES_SCHEMA = "zerolang-wasm-cases-v1";
export const MAX_WASM_PUBLIC_CASES = 128;
export const MAX_WASM_STEPS_PER_CASE = 64;
export const MAX_WASM_TOTAL_STEPS = 512;
export const MAX_WASM_SUITE_FUEL = 10_000_000;
export const MAX_WASM_SUITE_WALL_MS = 5_000;

export type WasmCasesBudget = {
  maxSuiteFuel?: number;
  maxSuiteWallMs?: number;
};

type MemPatch = {
  offset: number;
  bytes: number[];
};

type WasmCaseStep = {
  args: WasmValue[];
  expected: WasmValue;
};

type WasmPublicCase = {
  name: string;
  memWrites: MemPatch[];
  steps: WasmCaseStep[];
  memChecks: MemPatch[];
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

function parseMemPatchList(
  raw: ReturnType<typeof objGet>,
  fieldName: string,
): { ok: true; patches: MemPatch[] } | { ok: false; message: string } {
  if (raw === null) return { ok: true, patches: [] };
  const arr = asArr(raw);
  if (arr === null) return { ok: false, message: `${fieldName} must be an array` };
  const patches: MemPatch[] = [];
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

function parseArgList(raw: ReturnType<typeof objGet>, label: string): { ok: true; args: WasmValue[] } | { ok: false; message: string } {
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

function wasmValuesEqual(a: WasmValue, b: WasmValue): boolean {
  return (
    a.tag === b.tag &&
    (a.a >>> 0) === (b.a >>> 0) &&
    (a.b >>> 0) === (b.b >>> 0) &&
    (a.c >>> 0) === (b.c >>> 0) &&
    (a.d >>> 0) === (b.d >>> 0)
  );
}

function formatWasmVal(v: WasmValue): string {
  const ser = serializeWasmValue(v);
  return `${ser.type}:${ser.dec ?? ser.hex}`;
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
    const hasArgs = objGet(obj, "args") !== null;
    const hasExpected = objGet(obj, "expected") !== null;
    if (hasSteps && (hasArgs || hasExpected)) {
      return { ok: false, code: "case-invalid", message: `case "${name}" cannot mix steps with args/expected` };
    }
    if (!hasSteps && (!hasArgs || !hasExpected)) {
      return { ok: false, code: "case-invalid", message: `case "${name}" requires either (args + expected) or steps` };
    }
    const allowedKeys = hasSteps
      ? ["name", "mem_writes", "steps", "mem_checks"]
      : ["name", "mem_writes", "args", "expected", "mem_checks"];
    const caseKeyErr = checkKeys(obj, allowedKeys);
    if (caseKeyErr !== null) {
      return { ok: false, code: "case-invalid", message: `case "${name}": ${caseKeyErr}` };
    }

    const mw = parseMemPatchList(objGet(obj, "mem_writes"), `case "${name}".mem_writes`);
    if (!mw.ok) return { ok: false, code: "case-invalid", message: mw.message };
    const mc = parseMemPatchList(objGet(obj, "mem_checks"), `case "${name}".mem_checks`);
    if (!mc.ok) return { ok: false, code: "case-invalid", message: mc.message };

    const steps: WasmCaseStep[] = [];
    if (hasSteps) {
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
        const sKeyErr = checkKeys(sObj, ["args", "expected"]);
        if (sKeyErr !== null) {
          return { ok: false, code: "case-invalid", message: `case "${name}".steps[${String(s)}]: ${sKeyErr}` };
        }
        const sArgs = parseArgList(objGet(sObj, "args"), `case "${name}".steps[${String(s)}].args`);
        if (!sArgs.ok) return { ok: false, code: "case-invalid", message: sArgs.message };
        const sExpRaw = asString(objGet(sObj, "expected"));
        const sExp = sExpRaw === null ? null : parseWasmTypedArg(sExpRaw);
        if (sExp === null) {
          return { ok: false, code: "case-invalid", message: `case "${name}".steps[${String(s)}].expected invalid typed value` };
        }
        steps.push({ args: sArgs.args, expected: sExp });
      }
    } else {
      const cArgs = parseArgList(objGet(obj, "args"), `case "${name}".args`);
      if (!cArgs.ok) return { ok: false, code: "case-invalid", message: cArgs.message };
      const cExpRaw = asString(objGet(obj, "expected"));
      const cExp = cExpRaw === null ? null : parseWasmTypedArg(cExpRaw);
      if (cExp === null) {
        return { ok: false, code: "case-invalid", message: `case "${name}".expected invalid typed value` };
      }
      steps.push({ args: cArgs.args, expected: cExp });
    }
    totalSteps += steps.length;
    if (totalSteps > MAX_WASM_TOTAL_STEPS) {
      return {
        ok: false,
        code: "suite-invalid",
        message: `tests/public.json total steps exceed cap of ${String(MAX_WASM_TOTAL_STEPS)}`,
      };
    }
    out.push({ name, memWrites: mw.patches, steps, memChecks: mc.patches });
  }

  return { ok: true, cases: out };
}

function checkMemPatches(mem: Uint8Array, checks: readonly MemPatch[]): string | null {
  for (let i = 0; i < checks.length; i++) {
    const chk = checks[i]!;
    if (chk.offset + chk.bytes.length > mem.length) {
      return `mem_check at offset ${String(chk.offset)} (+${String(chk.bytes.length)}) exceeds memory size ${String(mem.length)}`;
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
 * Enforces case/step caps, an aggregate suite fuel budget, and an aggregate wall-clock deadline,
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
  const loaded = readContainedRegularFile(rootReal, join(dirPath, "tests/public.json"));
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

    if (hasImportedSharedMem) {
      if (tc.steps.length !== 1) {
        failed += 1;
        const msg = "shared-memory wasm public cases currently support single-step execution";
        if (firstFailure === "") firstFailure = `${tc.name}: ${msg}`;
        outcomes.push({ name: tc.name, executed: true, ok: false, detail: msg });
        continue;
      }
      const step = tc.steps[0]!;
      const runRes = runCooperativeThreads(mod, {
        threadPlan: [{ tid: 0, exportName: contract.export, args: step.args }],
        initialWrites: tc.memWrites,
        nsPerStep: 100,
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
      const w0 = runRes.workers[0];
      if (runRes.status !== "completed" || w0 === undefined || w0.status !== "returned") {
        failed += 1;
        const detail = w0 !== undefined && w0.trap !== null ? `${w0.trap}: ${w0.trapDetail ?? ""}` : runRes.status;
        if (firstFailure === "") firstFailure = `${tc.name}: ${detail}`;
        outcomes.push({ name: tc.name, executed: true, ok: false, detail });
        continue;
      }
      const gotVal = w0.values[0];
      if (gotVal === undefined || !wasmValuesEqual(gotVal, step.expected)) {
        failed += 1;
        const detail = `expected ${formatWasmVal(step.expected)}, got ${gotVal === undefined ? "void" : formatWasmVal(gotVal)}`;
        if (firstFailure === "") firstFailure = `${tc.name}: ${detail}`;
        outcomes.push({ name: tc.name, executed: true, ok: false, detail });
        continue;
      }
      const memErr = checkMemPatches(runRes.sharedMemory.bytes, tc.memChecks);
      if (memErr !== null) {
        failed += 1;
        if (firstFailure === "") firstFailure = `${tc.name}: ${memErr}`;
        outcomes.push({ name: tc.name, executed: true, ok: false, detail: memErr });
        continue;
      }
      outcomes.push({ name: tc.name, executed: true, ok: true, detail: "passed" });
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
    let writeErr: string | null = null;
    for (let p = 0; p < tc.memWrites.length; p++) {
      const patch = tc.memWrites[p]!;
      if (mem0 === undefined || patch.offset + patch.bytes.length > mem0.bytes.length) {
        writeErr = `mem_write at offset ${String(patch.offset)} exceeds linear memory`;
        break;
      }
      for (let k = 0; k < patch.bytes.length; k++) {
        mem0.bytes[patch.offset + k] = (patch.bytes[k] as number) & 0xff;
      }
    }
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
      // `prepareCallByIndex` resets `inst.fuelConsumed = 0` and reloads `inst.limits.fuel`
      // and `inst.limits.timeoutMs` on every `callExport`, so refresh both before each step.
      inst.limits.fuel = remainingFuel;
      inst.limits.timeoutMs = stepWallMs;
      const step = tc.steps[s]!;
      const callRes = callExport(inst, contract.export, step.args);
      remainingFuel = Math.max(0, remainingFuel - Math.max(0, inst.fuelConsumed));
      if (callRes.status === "stopped" && (callRes.reason === "timeout" || callRes.reason === "out-of-fuel")) {
        stepErr = `step ${String(s)} aborted suite on ${callRes.reason}`;
        budgetTripped = true;
        break;
      }
      if (callRes.status !== "returned") {
        stepErr = `step ${String(s)} did not return (${callRes.status})`;
        break;
      }
      const gotVal = callRes.values[0];
      if (gotVal === undefined || !wasmValuesEqual(gotVal, step.expected)) {
        stepErr = `step ${String(s)} expected ${formatWasmVal(step.expected)}, got ${gotVal === undefined ? "void" : formatWasmVal(gotVal)}`;
        break;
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
