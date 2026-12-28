/**
 * Tests for the parameterized IEEE-754 FP model for WebAssembly Relaxed SIMD
 * (`f32x4.relaxed_madd`, `f32x4.relaxed_nmadd`, `f64x2.relaxed_madd`, `f64x2.relaxed_nmadd`)
 * and the 2-copy relational divergence / parameter-independence check in `zero prove`.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  validateProveReportV2,
  type RelaxedDivergenceReport,
} from "../../src/experimental/prove/index.ts";
import { emitWasm32ProofVcs } from "../../src/experimental/prove/smt-wasm32.ts";
import { parseAndValidateSpec } from "../../src/experimental/prove/schema.ts";
import { runCli } from "../harness.ts";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
const RELAXED = { tailCall: false, relaxedSimd: true, wideArithmetic: false };

function encodeU32Leb(n: number): number[] {
  const out: number[] = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}

function buildWasmMod(
  params: readonly number[],
  results: readonly number[],
  bodyInsns: readonly number[],
  locals: readonly number[] = [0x00],
): Uint8Array {
  const typePayload = [0x01, 0x60, params.length, ...params, results.length, ...results];
  const typeSec = [0x01, ...encodeU32Leb(typePayload.length), ...typePayload];
  const funcSec = [0x03, 0x02, 0x01, 0x00];
  const memSec = [0x05, 0x04, 0x01, 0x01, 0x01, 0x01];
  const exportPayload = [0x02, 0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00, 0x01, 0x66, 0x00, 0x00];
  const exportSec = [0x07, ...encodeU32Leb(exportPayload.length), ...exportPayload];
  const body = [...locals, ...bodyInsns, 0x0b];
  const codePayload = [0x01, ...encodeU32Leb(body.length), ...body];
  const codeSec = [0x0a, ...encodeU32Leb(codePayload.length), ...codePayload];
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...funcSec,
    ...memSec,
    ...exportSec,
    ...codeSec,
  ]);
}

type ProveJsonReport = {
  ok: boolean;
  verdict: string;
  code: string;
  message?: string;
  relaxed_divergence?: RelaxedDivergenceReport;
};

function runProveWasm(
  wasmBytes: Uint8Array,
  specObj: Record<string, unknown>,
  extraArgs: readonly string[] = [],
): { status: number; raw: string; json: ProveJsonReport } {
  const dir = mkdtempSync(join(tmpdir(), "zl-relaxed-fp-div-"));
  try {
    const wasmPath = join(dir, "k.wasm");
    const specPath = join(dir, "k.spec.json");
    writeFileSync(wasmPath, wasmBytes);
    writeFileSync(specPath, JSON.stringify(specObj, null, 2), "utf8");
    const res = runCli([
      "--experimental=prove", "prove", "--no-cache",
      "--target", "wasm32",
      "--wasm-features", "relaxed-simd",
      "--fp-model", "ieee",
      "--wasm", wasmPath,
      "--func", "f",
      "--spec", specPath,
      "--solver", "z3",
      "--json",
      ...extraArgs,
    ]);
    const raw = res.stdout.trim().length > 0 ? res.stdout : res.stderr;
    return { status: res.status, raw, json: JSON.parse(raw) as ProveJsonReport };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

// f(a: f32, b: f32, c: f32) -> i32:
//   lane0 = f32x4.extract_lane 0 (f32x4.relaxed_madd(splat(a), splat(b), splat(c)))
//   if (i32.eqz(i32.reinterpret_f32(lane0))) return 1 else return 2
const F32_MADD_BRANCH_WASM = buildWasmMod(
  [0x7d, 0x7d, 0x7d],
  [0x7f],
  [
    0x20, 0x00, 0xfd, 0x13, // f32x4.splat(a)
    0x20, 0x01, 0xfd, 0x13, // f32x4.splat(b)
    0x20, 0x02, 0xfd, 0x13, // f32x4.splat(c)
    0xfd, 0x85, 0x02,       // f32x4.relaxed_madd
    0xfd, 0x1f, 0x00,       // f32x4.extract_lane 0
    0xbc,                   // i32.reinterpret_f32
    0x45,                   // i32.eqz
    0x04, 0x7f,             // if (result i32)
      0x41, 0x01,           //   i32.const 1
    0x05,                   // else
      0x41, 0x02,           //   i32.const 2
    0x0b,                   // end
  ],
);

test("divergent f32x4.relaxed_madd fixture (a=b=1+2^-12, c=-(1+2^-11), lane0 eqz branch) is flagged with concrete witness", { skip: !HAS_Z3 }, () => {
  // Exact f32 encodings:
  //   a = b = 1 + 2^-12 = 0x3f800800
  //   c     = -(1 + 2^-11) = 0xbf801000
  //   unfused: RNE(a*b) = 1 + 2^-11 -> + c = +0.0 (0x00000000) -> eqz=1 -> arm 1 -> returns 1
  //   fused:   FMA(a,b,c) = +2^-24 (0x33800000)               -> eqz=0 -> arm 0 -> returns 2
  const spec = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "float", sort: "f32" },
      { name: "b", kind: "float", sort: "f32" },
      { name: "c", kind: "float", sort: "f32" },
    ],
    returns: [{ name: "r", sort: "u32" }],
    requires: [
      { op: "fp_bit_eq", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f32", v: "0x3f800800" } },
      { op: "fp_bit_eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "f32", v: "0x3f800800" } },
      { op: "fp_bit_eq", a: { op: "param", name: "c" }, b: { op: "lit", sort: "f32", v: "0xbf801000" } },
    ],
    // Weak postcondition satisfied by BOTH branches so functional VCs are unsat and divergence check must catch it.
    ensures: [
      { op: "uge", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 1 } },
      { op: "ule", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 2 } },
      { op: "mem_unchanged_all" },
    ],
  };

  const { status, raw, json } = runProveWasm(F32_MADD_BRANCH_WASM, spec);
  assert.equal(status, 1, raw);
  assert.equal(json.ok, false, raw);
  assert.equal(json.verdict, "REFUTED", raw);
  assert.equal(json.code, "prove-relaxed-divergence", raw);

  const schemaCheck = validateProveReportV2(raw);
  assert.equal(schemaCheck.ok, true, JSON.stringify(schemaCheck));

  const rdiv = json.relaxed_divergence;
  assert.ok(rdiv !== undefined, "expected relaxed_divergence report");
  assert.equal(rdiv.checked, true);
  assert.equal(rdiv.status, "divergent");
  assert.equal(rdiv.sites.length, 1);
  assert.equal(rdiv.sites[0]!.mnemonic, "f32x4.relaxed_madd");
  assert.equal(rdiv.sites[0]!.role, "fma");

  const w = rdiv.witness;
  assert.ok(w !== null, "expected concrete divergence witness");
  assert.equal(w.scope, "entry");
  assert.equal(w.kind, "branch");
  assert.ok(w.branch !== null);
  assert.equal(w.branch.mnemonic, "if");
  assert.notEqual(w.branch.arm_a, w.branch.arm_b);

  // Concrete inputs must match a=b=1+2^-12, c=-(1+2^-11)
  const inByName = new Map(w.inputs.map((x) => [x.name, x.value]));
  assert.equal(inByName.get("a"), "#x3f800800");
  assert.equal(inByName.get("b"), "#x3f800800");
  assert.equal(inByName.get("c"), "#xbf801000");

  // Two choices must be opposite: one fused (true) and one unfused (false)
  assert.equal(w.choice_a.length, 1);
  assert.equal(w.choice_b.length, 1);
  assert.notEqual(w.choice_a[0]!.value, w.choice_b[0]!.value);
  const meanings = new Set([w.choice_a[0]!.meaning, w.choice_b[0]!.meaning]);
  assert.deepEqual(meanings, new Set(["fused", "unfused"]));

  // Return diff also shows branch 1 vs branch 2
  assert.ok(w.return_diff !== null);
  assert.notEqual(w.return_diff.value_a, w.return_diff.value_b);
});

test("agreeing f32x4.relaxed_madd fixture proves parameter-independence and passes", { skip: !HAS_Z3 }, () => {
  // Concrete agreeing inputs: a = 1.5 (0x3fc00000), b = 2.0 (0x40000000), c = -3.0 (0xc0400000)
  // Both fused and unfused compute 1.5 * 2.0 + (-3.0) = +0.0 -> eqz = 1 -> arm 1 -> returns 1.
  const concreteAgreeSpec = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "float", sort: "f32" },
      { name: "b", kind: "float", sort: "f32" },
      { name: "c", kind: "float", sort: "f32" },
    ],
    returns: [{ name: "r", sort: "u32" }],
    requires: [
      { op: "fp_bit_eq", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f32", v: "0x3fc00000" } },
      { op: "fp_bit_eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "f32", v: "0x40000000" } },
      { op: "fp_bit_eq", a: { op: "param", name: "c" }, b: { op: "lit", sort: "f32", v: "0xc0400000" } },
    ],
    ensures: [
      { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 1 } },
      { op: "mem_unchanged_all" },
    ],
  };

  const res1 = runProveWasm(F32_MADD_BRANCH_WASM, concreteAgreeSpec);
  assert.equal(res1.status, 0, res1.raw);
  assert.equal(res1.json.ok, true, res1.raw);
  assert.equal(res1.json.verdict, "PROVED", res1.raw);
  assert.equal(validateProveReportV2(res1.raw).ok, true);
  assert.ok(res1.json.relaxed_divergence !== undefined);
  assert.equal(res1.json.relaxed_divergence.checked, true);
  assert.equal(res1.json.relaxed_divergence.status, "independent");
  assert.equal(res1.json.relaxed_divergence.witness, null);
  assert.ok(res1.json.relaxed_divergence.queries_checked >= 1);

  // Symbolic agreeing inputs: all finite a >= +0.0 with b = +0.0 and c = +1.0.
  // Both fused and unfused produce +1.0 (nonzero) -> always arm 0 -> returns 2.
  const symbolicAgreeSpec = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "float", sort: "f32" },
      { name: "b", kind: "float", sort: "f32" },
      { name: "c", kind: "float", sort: "f32" },
    ],
    returns: [{ name: "r", sort: "u32" }],
    requires: [
      { op: "fp_is_finite", x: { op: "param", name: "a" } },
      { op: "fp_ge", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f32", v: "0x00000000" } },
      { op: "fp_bit_eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "f32", v: "0x00000000" } },
      { op: "fp_bit_eq", a: { op: "param", name: "c" }, b: { op: "lit", sort: "f32", v: "0x3f800000" } },
    ],
    ensures: [
      { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 2 } },
      { op: "mem_unchanged_all" },
    ],
  };

  const res2 = runProveWasm(F32_MADD_BRANCH_WASM, symbolicAgreeSpec);
  assert.equal(res2.status, 0, res2.raw);
  assert.equal(res2.json.ok, true, res2.raw);
  assert.equal(res2.json.verdict, "PROVED", res2.raw);
  assert.equal(res2.json.relaxed_divergence?.status, "independent");
  assert.equal(res2.json.relaxed_divergence?.witness, null);
});

test("divergence check catches branchless return-value and memory-result divergence with concrete witnesses", { skip: !HAS_Z3 }, () => {
  // 1. Branchless return divergence: f(a, b, c) -> f32 returns lane 0 of f32x4.relaxed_madd
  const retWasm = buildWasmMod(
    [0x7d, 0x7d, 0x7d],
    [0x7d],
    [
      0x20, 0x00, 0xfd, 0x13,
      0x20, 0x01, 0xfd, 0x13,
      0x20, 0x02, 0xfd, 0x13,
      0xfd, 0x85, 0x02,       // f32x4.relaxed_madd
      0xfd, 0x1f, 0x00,       // f32x4.extract_lane 0
    ],
  );
  const retSpec = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "float", sort: "f32" },
      { name: "b", kind: "float", sort: "f32" },
      { name: "c", kind: "float", sort: "f32" },
    ],
    returns: [{ name: "r", sort: "f32" }],
    requires: [
      { op: "fp_bit_eq", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f32", v: "0x3f800800" } },
      { op: "fp_bit_eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "f32", v: "0x3f800800" } },
      { op: "fp_bit_eq", a: { op: "param", name: "c" }, b: { op: "lit", sort: "f32", v: "0xbf801000" } },
    ],
    ensures: [{ op: "fp_is_finite", x: { op: "result", name: "r" } }],
  };
  const retRes = runProveWasm(retWasm, retSpec);
  assert.equal(retRes.status, 1, retRes.raw);
  assert.equal(retRes.json.verdict, "REFUTED");
  assert.equal(retRes.json.code, "prove-relaxed-divergence");
  assert.equal(validateProveReportV2(retRes.raw).ok, true);
  const rw = retRes.json.relaxed_divergence?.witness;
  assert.ok(rw !== null && rw !== undefined);
  assert.equal(rw.kind, "return");
  assert.ok(rw.return_diff !== null);
  const retVals = new Set([rw.return_diff.value_a, rw.return_diff.value_b]);
  assert.deepEqual(retVals, new Set(["#x00000000", "#x33800000"]));
  assert.notEqual(rw.choice_a[0]!.value, rw.choice_b[0]!.value);

  // 2. Branchless memory divergence: f(dst, a, b, c) -> i32 stores v128 result to dst and returns 0
  const memWasm = buildWasmMod(
    [0x7f, 0x7d, 0x7d, 0x7d],
    [0x7f],
    [
      0x20, 0x00,             // dst
      0x20, 0x01, 0xfd, 0x13, // splat(a)
      0x20, 0x02, 0xfd, 0x13, // splat(b)
      0x20, 0x03, 0xfd, 0x13, // splat(c)
      0xfd, 0x85, 0x02,       // f32x4.relaxed_madd
      0xfd, 0x0b, 0x00, 0x00, // v128.store dst
      0x41, 0x00,             // return 0
    ],
  );
  const memSpec = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "dst", kind: "ptr", elem: "u8", access: "readwrite" },
      { name: "a", kind: "float", sort: "f32" },
      { name: "b", kind: "float", sort: "f32" },
      { name: "c", kind: "float", sort: "f32" },
    ],
    returns: [{ name: "r", sort: "u32" }],
    requires: [
      { op: "eq", a: { op: "param", name: "dst" }, b: { op: "lit", sort: "u64", v: 64 } },
      { op: "fp_bit_eq", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f32", v: "0x3f800800" } },
      { op: "fp_bit_eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "f32", v: "0x3f800800" } },
      { op: "fp_bit_eq", a: { op: "param", name: "c" }, b: { op: "lit", sort: "f32", v: "0xbf801000" } },
    ],
    ensures: [
      { op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0 } },
      { op: "frame_outside", ptr: "dst", off: { op: "lit", sort: "u64", v: 0 }, len: { op: "lit", sort: "u64", v: 16 } },
    ],
  };
  const memRes = runProveWasm(memWasm, memSpec);
  assert.equal(memRes.status, 1, memRes.raw);
  assert.equal(memRes.json.verdict, "REFUTED");
  assert.equal(memRes.json.code, "prove-relaxed-divergence");
  assert.equal(validateProveReportV2(memRes.raw).ok, true);
  const mw = memRes.json.relaxed_divergence?.witness;
  assert.ok(mw !== null && mw !== undefined);
  assert.equal(mw.kind, "memory");
  assert.ok(mw.memory_diff !== null);
  assert.notEqual(mw.memory_diff.byte_a, mw.memory_diff.byte_b);
  assert.notEqual(mw.choice_a[0]!.value, mw.choice_b[0]!.value);
});

test("f32x4.relaxed_nmadd and f64x2.relaxed_madd/nmadd parameterized models flag divergence and prove agreement", { skip: !HAS_Z3 }, () => {
  // 1. f32x4.relaxed_nmadd: -(a*b) + c with a=b=1+2^-12, c=+(1+2^-11) -> fused=-2^-24 vs unfused=+0.0
  const nmadd32Wasm = buildWasmMod(
    [0x7d, 0x7d, 0x7d],
    [0x7f],
    [
      0x20, 0x00, 0xfd, 0x13,
      0x20, 0x01, 0xfd, 0x13,
      0x20, 0x02, 0xfd, 0x13,
      0xfd, 0x86, 0x02,       // f32x4.relaxed_nmadd
      0xfd, 0x1f, 0x00,
      0xbc, 0x45,
      0x04, 0x7f, 0x41, 0x01, 0x05, 0x41, 0x02, 0x0b,
    ],
  );
  const nmadd32Spec = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "float", sort: "f32" },
      { name: "b", kind: "float", sort: "f32" },
      { name: "c", kind: "float", sort: "f32" },
    ],
    returns: [{ name: "r", sort: "u32" }],
    requires: [
      { op: "fp_bit_eq", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f32", v: "0x3f800800" } },
      { op: "fp_bit_eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "f32", v: "0x3f800800" } },
      { op: "fp_bit_eq", a: { op: "param", name: "c" }, b: { op: "lit", sort: "f32", v: "0x3f801000" } },
    ],
    ensures: [{ op: "uge", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 1 } }],
  };
  const rNm32 = runProveWasm(nmadd32Wasm, nmadd32Spec);
  assert.equal(rNm32.status, 1, rNm32.raw);
  assert.equal(rNm32.json.code, "prove-relaxed-divergence");
  assert.equal(rNm32.json.relaxed_divergence?.witness?.kind, "branch");
  assert.equal(rNm32.json.relaxed_divergence?.sites[0]?.mnemonic, "f32x4.relaxed_nmadd");

  // 2. f64x2.relaxed_madd: a = 1+2^-26 (0x3ff0000004000000), b = 1+2^-27 (0x3ff0000002000000), c = -(1+2^-26+2^-27) (0xbff0000006000000)
  const madd64Wasm = buildWasmMod(
    [0x7c, 0x7c, 0x7c],
    [0x7f],
    [
      0x20, 0x00, 0xfd, 0x14, // f64x2.splat(a)
      0x20, 0x01, 0xfd, 0x14, // f64x2.splat(b)
      0x20, 0x02, 0xfd, 0x14, // f64x2.splat(c)
      0xfd, 0x87, 0x02,       // f64x2.relaxed_madd
      0xfd, 0x21, 0x00,       // f64x2.extract_lane 0
      0xbd,                   // i64.reinterpret_f64
      0x50,                   // i64.eqz
      0x04, 0x7f, 0x41, 0x01, 0x05, 0x41, 0x02, 0x0b,
    ],
  );
  const madd64DivSpec = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "float", sort: "f64" },
      { name: "b", kind: "float", sort: "f64" },
      { name: "c", kind: "float", sort: "f64" },
    ],
    returns: [{ name: "r", sort: "u32" }],
    requires: [
      { op: "fp_bit_eq", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f64", v: "0x3ff0000004000000" } },
      { op: "fp_bit_eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "f64", v: "0x3ff0000002000000" } },
      { op: "fp_bit_eq", a: { op: "param", name: "c" }, b: { op: "lit", sort: "f64", v: "0xbff0000006000000" } },
    ],
    ensures: [{ op: "uge", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 1 } }],
  };
  const r64Div = runProveWasm(madd64Wasm, madd64DivSpec);
  assert.equal(r64Div.status, 1, r64Div.raw);
  assert.equal(r64Div.json.code, "prove-relaxed-divergence");
  assert.equal(r64Div.json.relaxed_divergence?.witness?.kind, "branch");
  assert.equal(r64Div.json.relaxed_divergence?.sites[0]?.mnemonic, "f64x2.relaxed_madd");

  // Agreeing f64x2.relaxed_madd: 1.5 * 2.0 + (-3.0) = +0.0
  const madd64AgreeSpec = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "float", sort: "f64" },
      { name: "b", kind: "float", sort: "f64" },
      { name: "c", kind: "float", sort: "f64" },
    ],
    returns: [{ name: "r", sort: "u32" }],
    requires: [
      { op: "fp_bit_eq", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f64", v: "0x3ff8000000000000" } },
      { op: "fp_bit_eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "f64", v: "0x4000000000000000" } },
      { op: "fp_bit_eq", a: { op: "param", name: "c" }, b: { op: "lit", sort: "f64", v: "0xc008000000000000" } },
    ],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 1 } }],
  };
  const r64Ok = runProveWasm(madd64Wasm, madd64AgreeSpec);
  assert.equal(r64Ok.status, 0, r64Ok.raw);
  assert.equal(r64Ok.json.verdict, "PROVED");
  assert.equal(r64Ok.json.relaxed_divergence?.status, "independent");

  // 3. f64x2.relaxed_nmadd: -(a*b) + c with c = +(1+2^-26+2^-27) -> divergent
  const nmadd64Wasm = buildWasmMod(
    [0x7c, 0x7c, 0x7c],
    [0x7f],
    [
      0x20, 0x00, 0xfd, 0x14,
      0x20, 0x01, 0xfd, 0x14,
      0x20, 0x02, 0xfd, 0x14,
      0xfd, 0x88, 0x02,       // f64x2.relaxed_nmadd
      0xfd, 0x21, 0x00,
      0xbd, 0x50,
      0x04, 0x7f, 0x41, 0x01, 0x05, 0x41, 0x02, 0x0b,
    ],
  );
  const nmadd64Spec = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "float", sort: "f64" },
      { name: "b", kind: "float", sort: "f64" },
      { name: "c", kind: "float", sort: "f64" },
    ],
    returns: [{ name: "r", sort: "u32" }],
    requires: [
      { op: "fp_bit_eq", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f64", v: "0x3ff0000004000000" } },
      { op: "fp_bit_eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "f64", v: "0x3ff0000002000000" } },
      { op: "fp_bit_eq", a: { op: "param", name: "c" }, b: { op: "lit", sort: "f64", v: "0x3ff0000006000000" } },
    ],
    ensures: [{ op: "uge", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 1 } }],
  };
  const rNm64 = runProveWasm(nmadd64Wasm, nmadd64Spec);
  assert.equal(rNm64.status, 1, rNm64.raw);
  assert.equal(rNm64.json.code, "prove-relaxed-divergence");
  assert.equal(rNm64.json.relaxed_divergence?.sites[0]?.mnemonic, "f64x2.relaxed_nmadd");
});

test("integer relaxed-SIMD divergence is flagged under weak spec and passes when masked", { skip: !HAS_Z3 }, () => {
  const makeSwiz = (mask: boolean) =>
    buildWasmMod(
      [0x7f, 0x7f],
      [0x7f],
      [
        0x20, 0x00, 0xfd, 0x00, 0x00, 0x00, // v128.load(tbl)
        0x20, 0x01, 0xfd, 0x0f,             // i8x16.splat(idx)
        ...(mask ? [0x41, 0x0f, 0xfd, 0x0f, 0xfd, 0x4e] : []),
        0xfd, 0x80, 0x02,                   // i8x16.relaxed_swizzle
        0xfd, 0x16, 0x00,                   // i8x16.extract_lane_u 0
      ],
    );
  const weakSpec = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "tbl_ptr", kind: "ptr", sort: "u64" },
      { name: "idx", kind: "int", sort: "u32" },
    ],
    returns: [{ name: "r", sort: "u32" }],
    requires: [
      { op: "eq", a: { op: "param", name: "tbl_ptr" }, b: { op: "lit", sort: "u64", v: 0 } },
      { op: "eq", a: { op: "param", name: "idx" }, b: { op: "lit", sort: "u32", v: 16 } },
      { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "tbl_ptr", off: { op: "lit", sort: "u64", v: 0 } }, b: { op: "lit", sort: "u8", v: 0x5a } },
    ],
    // Weak spec satisfied by both 0x5a and 0x00
    ensures: [{ op: "ule", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 0xff } }],
  };

  const unmasked = runProveWasm(makeSwiz(false), weakSpec, ["--fp-model", "refuse"]);
  assert.equal(unmasked.status, 1, unmasked.raw);
  assert.equal(unmasked.json.code, "prove-relaxed-divergence");
  const uw = unmasked.json.relaxed_divergence?.witness;
  assert.ok(uw !== null && uw !== undefined);
  assert.equal(uw.kind, "return");
  assert.deepEqual(new Set([uw.choice_a[0]!.meaning, uw.choice_b[0]!.meaning]), new Set(["masked_lookup", "zero"]));
  assert.deepEqual(new Set([uw.return_diff?.value_a, uw.return_diff?.value_b]), new Set(["#x0000005a", "#x00000000"]));

  const masked = runProveWasm(makeSwiz(true), weakSpec, ["--fp-model", "refuse"]);
  assert.equal(masked.status, 0, masked.raw);
  assert.equal(masked.json.verdict, "PROVED");
  assert.equal(masked.json.relaxed_divergence?.status, "independent");
});

test("emitWasm32ProofVcs emits parameterized relaxed FP divergence plan under ieee and refuses under refuse", () => {
  const specJson = JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "float", sort: "f32" },
      { name: "b", kind: "float", sort: "f32" },
      { name: "c", kind: "float", sort: "f32" },
    ],
    returns: [{ name: "r", sort: "u32" }],
    requires: [],
    ensures: [{ op: "uge", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 1 } }],
  });
  const parsed = parseAndValidateSpec(specJson, null);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;

  const refused = emitWasm32ProofVcs(Array.from(F32_MADD_BRANCH_WASM), "f", parsed.spec, null, false, {
    fpModel: "refuse",
    features: RELAXED,
  });
  assert.equal(refused.ok, false);

  const emitted = emitWasm32ProofVcs(Array.from(F32_MADD_BRANCH_WASM), "f", parsed.spec, null, false, {
    fpModel: "ieee",
    features: RELAXED,
  });
  assert.equal(emitted.ok, true, emitted.ok ? "" : emitted.message);
  if (!emitted.ok) return;
  assert.ok(emitted.relaxedDivergencePlan !== null && emitted.relaxedDivergencePlan !== undefined);
  assert.equal(emitted.relaxedDivergencePlan.sites.length, 1);
  assert.equal(emitted.relaxedDivergencePlan.sites[0]!.mnemonic, "f32x4.relaxed_madd");
  assert.ok(emitted.relaxedDivergencePlan.queries.some((q) => q.kind === "branch"));
  // Confirm SMT contains both fused (fp.fma RNE ...) and unfused (fp.add RNE (fp.mul RNE ...))
  const branchQ = emitted.relaxedDivergencePlan.queries.find((q) => q.kind === "branch")!;
  assert.ok(branchQ.smt2.includes("(fp.fma RNE "));
  assert.ok(branchQ.smt2.includes("(fp.add RNE (fp.mul RNE "));
});

test("multi-site relaxed_madd allocates distinct per-site Booleans, NaN inputs avoid spurious payload divergence, and cache round-trips cleanly", { skip: !HAS_Z3 }, () => {
  // 1. Two f32x4.relaxed_madd sites in one function -> two distinct choice Booleans
  const twoSiteWasm = buildWasmMod(
    [0x7d, 0x7d, 0x7d],
    [0x7d],
    [
      // Site 0: v = relaxed_madd(splat(a), splat(b), splat(c))
      0x20, 0x00, 0xfd, 0x13,
      0x20, 0x01, 0xfd, 0x13,
      0x20, 0x02, 0xfd, 0x13,
      0xfd, 0x85, 0x02,
      // Site 1: relaxed_madd(v, splat(1.0), splat(0.0))
      0x43, 0x00, 0x00, 0x80, 0x3f, 0xfd, 0x13,
      0x43, 0x00, 0x00, 0x00, 0x00, 0xfd, 0x13,
      0xfd, 0x85, 0x02,
      0xfd, 0x1f, 0x00,
    ],
  );
  const twoSiteSpec = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "float", sort: "f32" },
      { name: "b", kind: "float", sort: "f32" },
      { name: "c", kind: "float", sort: "f32" },
    ],
    returns: [{ name: "r", sort: "f32" }],
    requires: [
      { op: "fp_bit_eq", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f32", v: "0x3f800800" } },
      { op: "fp_bit_eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "f32", v: "0x3f800800" } },
      { op: "fp_bit_eq", a: { op: "param", name: "c" }, b: { op: "lit", sort: "f32", v: "0xbf801000" } },
    ],
    ensures: [{ op: "fp_is_finite", x: { op: "result", name: "r" } }],
  };
  const twoRes = runProveWasm(twoSiteWasm, twoSiteSpec);
  assert.equal(twoRes.status, 1, twoRes.raw);
  assert.equal(twoRes.json.code, "prove-relaxed-divergence");
  assert.equal(twoRes.json.relaxed_divergence?.sites.length, 2);
  assert.notEqual(
    twoRes.json.relaxed_divergence?.sites[0]?.symbol,
    twoRes.json.relaxed_divergence?.sites[1]?.symbol,
  );
  assert.equal(twoRes.json.relaxed_divergence?.witness?.choice_a.length, 2);
  assert.equal(twoRes.json.relaxed_divergence?.witness?.choice_b.length, 2);

  // 2. NaN input: both fused and unfused produce NaN; shared NaN payload prevents false divergence
  const retWasm = buildWasmMod(
    [0x7d, 0x7d, 0x7d],
    [0x7d],
    [
      0x20, 0x00, 0xfd, 0x13,
      0x20, 0x01, 0xfd, 0x13,
      0x20, 0x02, 0xfd, 0x13,
      0xfd, 0x85, 0x02,
      0xfd, 0x1f, 0x00,
    ],
  );
  const nanSpec = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a", kind: "float", sort: "f32" },
      { name: "b", kind: "float", sort: "f32" },
      { name: "c", kind: "float", sort: "f32" },
    ],
    returns: [{ name: "r", sort: "f32" }],
    requires: [
      { op: "fp_is_nan", x: { op: "param", name: "a" } },
      { op: "fp_is_finite", x: { op: "param", name: "b" } },
      { op: "fp_is_finite", x: { op: "param", name: "c" } },
    ],
    ensures: [{ op: "fp_is_nan", x: { op: "result", name: "r" } }],
  };
  const nanRes = runProveWasm(retWasm, nanSpec);
  assert.equal(nanRes.status, 0, nanRes.raw);
  assert.equal(nanRes.json.verdict, "PROVED");
  assert.equal(nanRes.json.relaxed_divergence?.status, "independent");

  // 3. Memory-loaded v128 inputs witness includes pointer params and concrete loaded values
  const memLoadWasm = buildWasmMod(
    [0x7f, 0x7f, 0x7f],
    [0x7f],
    [
      0x20, 0x00, 0xfd, 0x00, 0x00, 0x00, // v128.load(a_ptr)
      0x20, 0x01, 0xfd, 0x00, 0x00, 0x00, // v128.load(b_ptr)
      0x20, 0x02, 0xfd, 0x00, 0x00, 0x00, // v128.load(c_ptr)
      0xfd, 0x85, 0x02,                   // f32x4.relaxed_madd
      0xfd, 0x1f, 0x00,                   // f32x4.extract_lane 0
      0xbc, 0x45,                         // i32.reinterpret_f32; i32.eqz
      0x04, 0x7f, 0x41, 0x01, 0x05, 0x41, 0x02, 0x0b,
    ],
  );
  const memLoadSpec = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "a_ptr", kind: "ptr", sort: "u64" },
      { name: "b_ptr", kind: "ptr", sort: "u64" },
      { name: "c_ptr", kind: "ptr", sort: "u64" },
    ],
    returns: [{ name: "r", sort: "u32" }],
    requires: [
      { op: "eq", a: { op: "param", name: "a_ptr" }, b: { op: "lit", sort: "u64", v: 0 } },
      { op: "eq", a: { op: "param", name: "b_ptr" }, b: { op: "lit", sort: "u64", v: 16 } },
      { op: "eq", a: { op: "param", name: "c_ptr" }, b: { op: "lit", sort: "u64", v: 32 } },
      // a = 0x3f800800 LE: 00 08 80 3f
      { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "a_ptr", off: { op: "lit", sort: "u64", v: 0 } }, b: { op: "lit", sort: "u8", v: 0x00 } },
      { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "a_ptr", off: { op: "lit", sort: "u64", v: 1 } }, b: { op: "lit", sort: "u8", v: 0x08 } },
      { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "a_ptr", off: { op: "lit", sort: "u64", v: 2 } }, b: { op: "lit", sort: "u8", v: 0x80 } },
      { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "a_ptr", off: { op: "lit", sort: "u64", v: 3 } }, b: { op: "lit", sort: "u8", v: 0x3f } },
      // b = 0x3f800800 LE: 00 08 80 3f
      { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "b_ptr", off: { op: "lit", sort: "u64", v: 0 } }, b: { op: "lit", sort: "u8", v: 0x00 } },
      { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "b_ptr", off: { op: "lit", sort: "u64", v: 1 } }, b: { op: "lit", sort: "u8", v: 0x08 } },
      { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "b_ptr", off: { op: "lit", sort: "u64", v: 2 } }, b: { op: "lit", sort: "u8", v: 0x80 } },
      { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "b_ptr", off: { op: "lit", sort: "u64", v: 3 } }, b: { op: "lit", sort: "u8", v: 0x3f } },
      // c = 0xbf801000 LE: 00 10 80 bf
      { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "c_ptr", off: { op: "lit", sort: "u64", v: 0 } }, b: { op: "lit", sort: "u8", v: 0x00 } },
      { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "c_ptr", off: { op: "lit", sort: "u64", v: 1 } }, b: { op: "lit", sort: "u8", v: 0x10 } },
      { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "c_ptr", off: { op: "lit", sort: "u64", v: 2 } }, b: { op: "lit", sort: "u8", v: 0x80 } },
      { op: "eq", a: { op: "load_u8", mem: "pre", ptr: "c_ptr", off: { op: "lit", sort: "u64", v: 3 } }, b: { op: "lit", sort: "u8", v: 0xbf } },
    ],
    ensures: [{ op: "uge", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 1 } }],
  };
  const mlRes = runProveWasm(memLoadWasm, memLoadSpec);
  assert.equal(mlRes.status, 1, mlRes.raw);
  assert.equal(mlRes.json.code, "prove-relaxed-divergence");
  const mlw = mlRes.json.relaxed_divergence?.witness;
  assert.ok(mlw !== null && mlw !== undefined);
  assert.equal(mlw.kind, "branch");
  assert.ok(mlw.inputs.some((x) => x.name === "mem_load_0_val"));

  // 4. Proof cache round-trip: agreeing proof caches and hits cleanly with relaxed_divergence preserved
  const dir = mkdtempSync(join(tmpdir(), "zl-relaxed-cache-"));
  try {
    const cacheDir = join(dir, "cache");
    const wasmPath = join(dir, "k.wasm");
    const specPath = join(dir, "k.spec.json");
    writeFileSync(wasmPath, F32_MADD_BRANCH_WASM);
    writeFileSync(
      specPath,
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [
          { name: "a", kind: "float", sort: "f32" },
          { name: "b", kind: "float", sort: "f32" },
          { name: "c", kind: "float", sort: "f32" },
        ],
        returns: [{ name: "r", sort: "u32" }],
        requires: [
          { op: "fp_bit_eq", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f32", v: "0x3fc00000" } },
          { op: "fp_bit_eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "f32", v: "0x40000000" } },
          { op: "fp_bit_eq", a: { op: "param", name: "c" }, b: { op: "lit", sort: "f32", v: "0xc0400000" } },
        ],
        ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 1 } }],
      }),
      "utf8",
    );
    const args = [
      "--experimental=prove", "prove",
      "--cache-dir", cacheDir,
      "--target", "wasm32",
      "--wasm-features", "relaxed-simd",
      "--fp-model", "ieee",
      "--wasm", wasmPath,
      "--func", "f",
      "--spec", specPath,
      "--solver", "z3",
      "--json",
    ];
    const miss = runCli(args);
    assert.equal(miss.status, 0, miss.stdout + miss.stderr);
    const missObj = JSON.parse(miss.stdout) as ProveJsonReport & { cache?: { hit: boolean } };
    assert.equal(missObj.cache?.hit, false);
    assert.equal(missObj.relaxed_divergence?.status, "independent");

    const hit = runCli(args);
    assert.equal(hit.status, 0, hit.stdout + hit.stderr);
    const hitObj = JSON.parse(hit.stdout) as ProveJsonReport & { cache?: { hit: boolean } };
    assert.equal(hitObj.cache?.hit, true);
    assert.equal(hitObj.relaxed_divergence?.status, "independent");
    assert.equal(validateProveReportV2(hit.stdout).ok, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("cutpoint invariant containing FP arithmetic declares NaN symbols in divergence queries (loop regression)", { skip: !HAS_Z3 }, () => {
  // f(n: i32, a: f32, b: f32, c: f32) -> f32
  // local4 = f32.add(a, b)
  // block {
  //   loop {                                  // insn index 5 (cutpoint!)
  //     if (i32.eqz(n)) br 1
  //     local4 = extract_lane 0 (f32x4.relaxed_madd(splat(local4), splat(1.0), splat(c)))
  //     n = n - 1
  //     br 0
  //   }
  // }
  // return local4
  const loopWasm = buildWasmMod(
    [0x7f, 0x7d, 0x7d, 0x7d],
    [0x7d],
    [
      0x20, 0x01,             // 0: local.get 1 (a)
      0x20, 0x02,             // 1: local.get 2 (b)
      0x92,                   // 2: f32.add
      0xbc,                   // 3: i32.reinterpret_f32
      0x21, 0x04,             // 4: local.set 4 (acc_bits)
      0x02, 0x40,             // 5: block
      0x03, 0x40,             // 6: loop (cutpoint)
      0x20, 0x00,             // 7: local.get 0 (n)
      0x45,                   // 8: i32.eqz
      0x0d, 0x01,             // 9: br_if 1
      0x20, 0x04, 0xbe, 0xfd, 0x13, // 10-12: f32x4.splat(f32.reinterpret_i32(acc_bits))
      0x43, 0x00, 0x00, 0x80, 0x3f, 0xfd, 0x13, // 13-14: f32x4.splat(1.0)
      0x43, 0x00, 0x00, 0x00, 0x00, 0xfd, 0x13, // 15-16: f32x4.splat(+0.0)
      0xfd, 0x85, 0x02,       // 17: f32x4.relaxed_madd
      0xfd, 0x1f, 0x00,       // 18: f32x4.extract_lane 0
      0xbc,                   // 19: i32.reinterpret_f32
      0x21, 0x04,             // 20: local.set 4 (acc_bits)
      0x20, 0x00,             // 21: local.get 0 (n)
      0x41, 0x01,             // 22: i32.const 1
      0x6b,                   // 23: i32.sub
      0x21, 0x00,             // 24: local.set 0 (n)
      0x0c, 0x00,             // 25: br 0
      0x0b,                   // 26: end loop
      0x0b,                   // 27: end block
      0x20, 0x04,             // 28: local.get 4 (acc_bits)
      0xbe,                   // 29: f32.reinterpret_i32
    ],
    [0x01, 0x01, 0x7f],       // 1 local: local4: i32
  );

  const spec = {
    schema: "zerolang-spec-v1",
    params: [
      { name: "n", kind: "int", sort: "u32" },
      { name: "a", kind: "float", sort: "f32" },
      { name: "b", kind: "float", sort: "f32" },
      { name: "c", kind: "float", sort: "f32" },
    ],
    returns: [{ name: "r", sort: "f32" }],
    requires: [
      { op: "ule", a: { op: "param", name: "n" }, b: { op: "lit", sort: "u32", v: 4 } },
      { op: "fp_bit_eq", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f32", v: "0x3f800000" } }, // 1.0
      { op: "fp_bit_eq", a: { op: "param", name: "b" }, b: { op: "lit", sort: "f32", v: "0x40000000" } }, // 2.0
      { op: "fp_bit_eq", a: { op: "param", name: "c" }, b: { op: "lit", sort: "f32", v: "0x00000000" } }, // +0.0
    ],
    ensures: [
      {
        op: "fp_eq",
        a: { op: "result", name: "r" },
        b: { op: "fp_add", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } },
      },
    ],
  };

  // Cutpoint invariant uses `fp_add` (triggers `spec_fpnan_*` declaration during `lowerInv`)
  const hints = {
    schema: "zerolang-proof-hints-v1",
    target: "wasm32",
    invariants: [
      {
        offset: 7,
        expr: {
          op: "and",
          args: [
            { op: "ule", a: { op: "reg", name: "local0", sort: "u32" }, b: { op: "lit", sort: "u32", v: 4 } },
            { op: "eq", a: { op: "reg", name: "local4", sort: "u32" }, b: { op: "lit", sort: "u32", v: 0x40400000 } },
            {
              op: "fp_bit_eq",
              a: { op: "fp_add", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } },
              b: { op: "lit", sort: "f32", v: "0x40400000" },
            },
          ],
        },
        ranking: { op: "zext", target: "u64", x: { op: "reg", name: "local0", sort: "u32" } },
      },
    ],
  };

  const dir = mkdtempSync(join(tmpdir(), "zl-relaxed-loop-fp-inv-"));
  try {
    const wasmPath = join(dir, "loop.wasm");
    const specPath = join(dir, "loop.spec.json");
    const hintsPath = join(dir, "loop.hints.json");
    writeFileSync(wasmPath, loopWasm);
    writeFileSync(specPath, JSON.stringify(spec, null, 2), "utf8");
    writeFileSync(hintsPath, JSON.stringify(hints, null, 2), "utf8");
    const res = runCli([
      "--experimental=prove", "prove", "--no-cache",
      "--target", "wasm32",
      "--wasm-features", "relaxed-simd",
      "--fp-model", "ieee",
      "--wasm", wasmPath,
      "--func", "f",
      "--spec", specPath,
      "--hints", hintsPath,
      "--solver", "z3",
      "--json",
    ]);
    const raw = res.stdout.trim().length > 0 ? res.stdout : res.stderr;
    const json = JSON.parse(raw) as ProveJsonReport;
    assert.equal(res.status, 0, raw);
    assert.equal(json.ok, true, raw);
    assert.equal(json.verdict, "PROVED", raw);
    assert.equal(json.relaxed_divergence?.status, "independent", raw);
    assert.equal(validateProveReportV2(raw).ok, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
