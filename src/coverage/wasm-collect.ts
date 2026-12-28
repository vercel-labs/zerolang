/**
 * WebAssembly (`wasm32` and `wasm64`) dynamic coverage collection through the built-in
 * stepping interpreter (`src/wasm/interp/`).
 *
 * Maps `DebugHooks.onCall` -> true routine entries (never loop backedges), `onStep` ->
 * verified instruction hits (excluding structural delimiters), and `onBranch` -> exact
 * branch arm hits (`if`, `br_if`, `br_table` selector arms, and `select`).
 */
import { createHash } from "node:crypto";

import {
  asArr,
  asObj,
  asString,
  objGet,
  parseJson,
} from "../catalog/json.ts";
import { openEvaluatorKey } from "../receipt/key.ts";
import type { WasmFeatureSet } from "../wasm/types.ts";
import {
  VAL_F32,
  VAL_F64,
  VAL_I32,
  VAL_I64,
  decodeWasmModule,
  f32BitsVal,
  f64BitsVal,
  i32Val,
  i64Val,
  instantiateModule,
  prepareCall,
  run,
  type BranchEvent,
  type CallEvent,
  type DebugHooks,
  type StepTraceEvent,
  type WasmValue,
} from "../wasm/interp/index.ts";
import { CoverageAccumulator } from "./collect.ts";
import type { CoverageMap, CovRawFile, MappedRoutine } from "./types.ts";

export type WasmLiteralCase = {
  name: string;
  invoke: string;
  args: string[];
  expect: string[] | "trap";
};

export type WasmCaseOutcome = {
  name: string;
  ok: boolean;
  detail: string;
};

export type WasmCaseCoverageResult =
  | { ok: true; results: WasmCaseOutcome[]; covraw: CovRawFile }
  | { ok: false; code: string; message: string; results: WasmCaseOutcome[] };

/** Builds `DebugHooks` routing interpreter events directly into `CoverageAccumulator`. */
export function makeWasmDebugHooks(acc: CoverageAccumulator, map: CoverageMap): DebugHooks {
  const entryOffsetByFunc = new Map<number, number>();
  for (let i = 0; i < map.routines.length; i++) {
    const r = map.routines[i] as MappedRoutine;
    if (r.wasm_func_index !== null) {
      entryOffsetByFunc.set(r.wasm_func_index, r.entry_image_offset);
    }
  }

  return {
    onStep: (ev: StepTraceEvent) => {
      acc.recordInsn(ev.byteOffset);
    },
    onCall: (ev: CallEvent) => {
      if (ev.isHost) return;
      const entryOff = entryOffsetByFunc.get(ev.calleeFunc);
      if (entryOff !== undefined) {
        acc.recordEntry(entryOff);
      }
    },
    onReturn: null,
    onMemoryAccess: null,
    onBranch: (ev: BranchEvent) => {
      acc.recordBranchHits(ev.byteOffset, ev.arm, 1);
    },
  };
}

function parseTypedWasmValue(spec: string): WasmValue | null {
  const colon = spec.indexOf(":");
  if (colon <= 0) return null;
  const ty = spec.slice(0, colon);
  const raw = spec.slice(colon + 1);
  if (ty === "i32") {
    const n = Number(raw);
    if (!Number.isInteger(n)) return null;
    return i32Val(n | 0);
  }
  if (ty === "i64") {
    let bi: bigint;
    try {
      bi = BigInt(raw);
    } catch {
      return null;
    }
    const mask = (1n << 32n) - 1n;
    const u64 = BigInt.asUintN(64, bi);
    const lo = Number(u64 & mask) >>> 0;
    const hi = Number((u64 >> 32n) & mask) >>> 0;
    return i64Val(lo, hi);
  }
  if (ty === "f32") {
    const n = Number(raw);
    if (Number.isNaN(n)) return null;
    const buf = new ArrayBuffer(4);
    const dv = new DataView(buf);
    dv.setFloat32(0, n, true);
    return f32BitsVal(dv.getUint32(0, true));
  }
  if (ty === "f64") {
    const n = Number(raw);
    if (Number.isNaN(n)) return null;
    const buf = new ArrayBuffer(8);
    const dv = new DataView(buf);
    dv.setFloat64(0, n, true);
    return f64BitsVal(dv.getUint32(0, true), dv.getUint32(4, true));
  }
  return null;
}

function formatWasmValue(v: WasmValue): string {
  if (v.tag === VAL_I32) return "i32:" + String(v.a | 0);
  if (v.tag === VAL_I64) {
    const u = (BigInt(v.b >>> 0) << 32n) | BigInt(v.a >>> 0);
    return "i64:" + BigInt.asIntN(64, u).toString();
  }
  if (v.tag === VAL_F32) return "f32:0x" + (v.a >>> 0).toString(16);
  if (v.tag === VAL_F64) return "f64:0x" + (v.b >>> 0).toString(16) + "_" + (v.a >>> 0).toString(16);
  return "val:" + String(v.tag);
}

function wasmValuesEqual(a: WasmValue, b: WasmValue): boolean {
  if (a.tag !== b.tag) return false;
  if (a.tag === VAL_I32) return (a.a | 0) === (b.a | 0);
  if (a.tag === VAL_I64) return (a.a >>> 0) === (b.a >>> 0) && (a.b >>> 0) === (b.b >>> 0);
  if (a.tag === VAL_F32) return (a.a >>> 0) === (b.a >>> 0);
  if (a.tag === VAL_F64) return (a.a >>> 0) === (b.a >>> 0) && (a.b >>> 0) === (b.b >>> 0);
  return false;
}

/** Parses a literal WebAssembly coverage cases JSON file (`{ cases: [...] }`). */
export function parseWasmLiteralCases(
  text: string,
): { ok: true; cases: WasmLiteralCase[] } | { ok: false; code: string; message: string } {
  const parsed = parseJson(text);
  if (parsed.ok === false) {
    return { ok: false, code: "case-invalid", message: "wasm cases file is not valid JSON: " + parsed.message };
  }
  const root = asObj(parsed.value);
  if (root === null) return { ok: false, code: "case-invalid", message: "wasm cases root must be an object" };
  const arr = asArr(objGet(root, "cases"));
  if (arr === null) return { ok: false, code: "case-invalid", message: "wasm cases file missing cases array" };
  if (arr.length === 0) {
    return { ok: false, code: "cov-empty-suite", message: "cannot collect coverage on an empty wasm cases file" };
  }
  const out: WasmLiteralCase[] = [];
  for (let i = 0; i < arr.length; i++) {
    const obj = asObj(arr[i] ?? null);
    if (obj === null) return { ok: false, code: "case-invalid", message: "cases[" + String(i) + "] must be an object" };
    const name = asString(objGet(obj, "name"));
    const invoke = asString(objGet(obj, "invoke"));
    const argsRaw = asArr(objGet(obj, "args"));
    const expectVal = objGet(obj, "expect");
    if (name === null || name.length === 0 || invoke === null || invoke.length === 0 || argsRaw === null || expectVal === null) {
      return { ok: false, code: "case-invalid", message: "cases[" + String(i) + "] missing name, invoke, args, or expect" };
    }
    const args: string[] = [];
    for (let j = 0; j < argsRaw.length; j++) {
      const s = asString(argsRaw[j] ?? null);
      if (s === null) return { ok: false, code: "case-invalid", message: name + ": args[" + String(j) + "] must be a string" };
      args.push(s);
    }
    let expect: string[] | "trap";
    if (expectVal.kind === "str" && expectVal.value === "trap") {
      expect = "trap";
    } else {
      const expArr = asArr(expectVal);
      if (expArr === null) {
        return { ok: false, code: "case-invalid", message: name + ": expect must be an array of typed values or \"trap\"" };
      }
      const expList: string[] = [];
      for (let j = 0; j < expArr.length; j++) {
        const s = asString(expArr[j] ?? null);
        if (s === null) return { ok: false, code: "case-invalid", message: name + ": expect[" + String(j) + "] must be a string" };
        expList.push(s);
      }
      expect = expList;
    }
    out.push({ name, invoke, args, expect });
  }
  return { ok: true, cases: out };
}

/**
 * Executes literal WebAssembly test cases in the built-in `wasm32`/`wasm64` interpreter,
 * committing `test_hits` only on passing cases and sealing a `zerolang-covraw-v1` file.
 */
export function runWasmCasesWithCoverage(
  wasmBytes: Uint8Array,
  casesText: string,
  map: CoverageMap,
  toolVersion: string,
  features?: WasmFeatureSet,
): WasmCaseCoverageResult {
  const parsedCases = parseWasmLiteralCases(casesText);
  if (parsedCases.ok === false) {
    return { ok: false, code: parsedCases.code, message: parsedCases.message, results: [] };
  }

  const dec = decodeWasmModule(wasmBytes, { features });
  if (!dec.ok) {
    return { ok: false, code: "wasm-invalid", message: dec.error, results: [] };
  }
  const mod = dec.module;
  const acc = new CoverageAccumulator(map);
  const results: WasmCaseOutcome[] = [];
  let truncated = false;

  for (let i = 0; i < parsedCases.cases.length; i++) {
    const tc = parsedCases.cases[i] as WasmLiteralCase;
    const argVals: WasmValue[] = [];
    for (let j = 0; j < tc.args.length; j++) {
      const v = parseTypedWasmValue(tc.args[j] as string);
      if (v === null) {
        return { ok: false, code: "case-invalid", message: tc.name + ": invalid arg " + String(tc.args[j]), results };
      }
      argVals.push(v);
    }
    let expectedVals: WasmValue[] | null = null;
    if (tc.expect !== "trap") {
      expectedVals = [];
      for (let j = 0; j < tc.expect.length; j++) {
        const v = parseTypedWasmValue(tc.expect[j] as string);
        if (v === null) {
          return { ok: false, code: "case-invalid", message: tc.name + ": invalid expect " + String(tc.expect[j]), results };
        }
        expectedVals.push(v);
      }
    }

    acc.beginCase();
    const hooks = makeWasmDebugHooks(acc, map);
    const instRes = instantiateModule(mod, { limits: null, imports: null, hooks, features });
    if (!instRes.ok) {
      acc.discardCase();
      results.push({ name: tc.name, ok: false, detail: "instantiate failed: " + instRes.detail });
      continue;
    }
    const prep = prepareCall(instRes.instance, tc.invoke, argVals);
    if (!prep.ok) {
      acc.discardCase();
      results.push({ name: tc.name, ok: false, detail: "prepareCall failed: " + prep.detail });
      continue;
    }
    const runRes = run(instRes.instance);
    if (runRes.status === "stopped") {
      acc.discardCase();
      truncated = true;
      results.push({ name: tc.name, ok: false, detail: "stopped: " + runRes.reason });
      continue;
    }
    if (tc.expect === "trap") {
      const ok = runRes.status === "trapped";
      if (ok) acc.commitCase("test");
      else acc.discardCase();
      results.push({
        name: tc.name,
        ok,
        detail: ok ? "trapped as expected (" + runRes.trap + ")" : "expected trap, got returned",
      });
      continue;
    }

    if (runRes.status !== "returned") {
      acc.discardCase();
      const detail = runRes.status === "trapped" ? runRes.trap + " " + runRes.detail : runRes.status;
      results.push({ name: tc.name, ok: false, detail: "unexpected trap: " + detail });
      continue;
    }
    const exp = expectedVals as WasmValue[];
    let matched = runRes.values.length === exp.length;
    if (matched) {
      for (let j = 0; j < exp.length; j++) {
        if (!wasmValuesEqual(runRes.values[j]!, exp[j]!)) {
          matched = false;
          break;
        }
      }
    }
    if (matched) {
      acc.commitCase("test");
    } else {
      acc.discardCase();
    }
    results.push({
      name: tc.name,
      ok: matched,
      detail: matched
        ? "returned " + runRes.values.map(formatWasmValue).join(", ")
        : "expected [" + tc.expect.join(", ") + "], got [" + runRes.values.map(formatWasmValue).join(", ") + "]",
    });
  }

  for (let i = 0; i < results.length; i++) {
    const r = results[i] as WasmCaseOutcome;
    if (!r.ok) {
      return {
        ok: false,
        code: truncated ? "cov-truncated" : "case-failed",
        message: r.name + ": " + r.detail,
        results,
      };
    }
  }

  const keyRes = openEvaluatorKey();
  if (keyRes.ok === false) {
    return { ok: false, code: keyRes.code, message: keyRes.message, results };
  }

  const casesDigest = "sha256:" + createHash("sha256").update(casesText, "utf8").digest("hex");
  const covraw = acc.finalize({
    provenance: "direct",
    sliceOffset: 0,
    sliceLength: wasmBytes.length,
    wasmFuncIndex: null,
    exclusionsDigest: null,
    manifest: {
      tests_digest: casesDigest,
      expected_cases: parsedCases.cases.length,
      completed_cases: acc.committedCases,
      expected_shards: 1,
      completed_shards: 1,
      all_cases_passed: true,
      complete: !truncated && acc.committedCases === parsedCases.cases.length,
      truncated,
      tool_version: toolVersion,
      backend: "wasm-interp",
    },
    evaluatorKey: keyRes.key,
  });

  return { ok: true, results, covraw };
}
