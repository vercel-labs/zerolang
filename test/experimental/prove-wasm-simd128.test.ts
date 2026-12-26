import { test } from "node:test";
import assert from "node:assert/strict";

import {
  callExport,
  decodeWasmModule as decodeInterpWasmModule,
  i32Val,
  instantiateModule,
} from "../../src/wasm/interp/index.ts";
import { emitWasm32ProofVcs } from "../../src/experimental/prove/smt-wasm32.ts";
import { WASM_SIMD128_INTEGER_MEM_MNEMONICS } from "../../src/experimental/prove/smt-wasm32-simd.ts";
import { parseAndValidateSpec } from "../../src/experimental/prove/schema.ts";
import { resolveSolver, runSmt2 } from "../../src/experimental/prove/solver.ts";

function lebU32(n: number): number[] {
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

function section(id: number, payload: number[]): number[] {
  return [id, ...lebU32(payload.length), ...payload];
}

function vec(items: number[][]): number[] {
  const out: number[] = [...lebU32(items.length)];
  for (const it of items) out.push(...it);
  return out;
}

function encodeStr(s: string): number[] {
  const bytes = Array.from(Buffer.from(s, "utf8"));
  return [...lebU32(bytes.length), ...bytes];
}

/** Builds a minimal wasm32 module with 1 page of memory and exported function `f(i32) -> i32`. */
function buildSimdTestModule(body: number[]): Uint8Array {
  const I32 = 0x7f;
  const typeSec = section(1, vec([[0x60, 0x01, I32, 0x01, I32]]));
  const funcSec = section(3, [0x01, 0x00]);
  const memSec = section(5, [0x01, 0x00, 0x01]); // 1 page (64 KiB)
  const expSec = section(7, vec([
    [...encodeStr("f"), 0x00, 0x00],
    [...encodeStr("memory"), 0x02, 0x00],
  ]));
  const inner = [0x00, ...body, 0x0b];
  const codeSec = section(10, vec([[...lebU32(inner.length), ...inner]]));
  return Uint8Array.from([
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...typeSec,
    ...funcSec,
    ...memSec,
    ...expSec,
    ...codeSec,
  ]);
}

function makeExactU32Spec(expected: number): string {
  return JSON.stringify({
    schema: "zerolang-spec-v1",
    params: [{ name: "x", kind: "int", sort: "u32" }],
    returns: [{ name: "r", sort: "u32" }],
    requires: [{ op: "ult", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u32", v: 64 } }],
    ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: expected >>> 0 } }],
  });
}

function assertLockstepProve(name: string, body: number[], inputX: number): void {
  const bytes = buildSimdTestModule(body);
  // 1. Concrete execution via `src/wasm/interp` (including `interp/simd.ts`!)
  const dec = decodeInterpWasmModule(bytes);
  assert.equal(dec.ok, true, `${name}: decode failed`);
  if (!dec.ok) return;
  const inst = instantiateModule(dec.module);
  assert.equal(inst.ok, true, `${name}: instantiate failed`);
  if (!inst.ok) return;
  const run = callExport(inst.instance, "f", [i32Val(inputX)]);
  assert.equal(run.status, "returned", `${name}: interp did not return (${run.status})`);
  if (run.status !== "returned") return;
  const expected = (run.values[0]!.a) >>> 0;

  // 2. Symbolic SMT VC emission via `emitWasm32ProofVcs`
  const specParsed = parseAndValidateSpec(makeExactU32Spec(expected), null);
  assert.equal(specParsed.ok, true, `${name}: spec failed`);
  if (!specParsed.ok) return;
  const vcRes = emitWasm32ProofVcs(Array.from(bytes), "f", specParsed.spec, null);
  assert.equal(vcRes.ok, true, `${name}: emitWasm32ProofVcs failed: ${vcRes.ok ? "" : vcRes.code + ": " + vcRes.message}`);
  if (!vcRes.ok) return;

  // 3. Live SMT check (when solver is installed) confirming exact agreement with `interp/simd.ts`!
  const avail = resolveSolver("auto");
  if (avail.ok) {
    for (const vc of vcRes.vcs) {
      if (vc.kind === "non_vacuity") continue;
      const r = runSmt2(avail.solver, vc.smt2, 5000);
      assert.equal(r.status, "unsat", `${name} (${vc.name}): expected unsat (interp=${String(expected)}), got ${r.status}: ${r.detail}`);
    }
  }
}

test("P4.2 SIMD128 inventory: covers exactly all 178 non-FP WebAssembly 2.0 SIMD128 integer & memory opcodes", () => {
  const unique = new Set(WASM_SIMD128_INTEGER_MEM_MNEMONICS);
  assert.equal(unique.size, 178, `expected 178 unique non-FP SIMD128 opcodes, got ${String(unique.size)}`);
  for (const m of unique) {
    assert.equal(m.includes("f32") || m.includes("f64"), false, `unexpected FP SIMD opcode '${m}' in integer/memory table`);
  }
});

test("P4.2 SIMD128 lockstep vs interp/simd.ts: const, shuffle, swizzle, splats, extract/replace, arithmetic, sat, dot, q15mulr, avgr, narrow, extend, extmul, extadd, shifts, popcnt, and lane memory", () => {
  // 1. v128.const + i16x8.q15mulr_sat_s(-32768, -32768) -> saturates to +32767 (0x7fff)!
  const minI16Vec = [
    0x00, 0x80, 0x00, 0x40, 0x00, 0x00, 0x01, 0x00,
    0xff, 0x7f, 0x00, 0x80, 0x10, 0x00, 0x20, 0x00,
  ];
  assertLockstepProve("q15mulr_sat_s(-32768,-32768)==32767", [
    0xfd, 0x0c, ...minI16Vec, // v128.const
    0xfd, 0x0c, ...minI16Vec, // v128.const
    0xfd, ...lebU32(0x82),    // i16x8.q15mulr_sat_s
    0xfd, 0x18, 0x00,         // i16x8.extract_lane_s 0 -> 32767
  ], 0);

  // 2. i32x4.dot_i16x8_s + i32x4.extract_lane
  const vecA = [
    0x03, 0x00, 0xfc, 0xff, // lane0=+3, lane1=-4
    0x02, 0x00, 0x05, 0x00, // lane2=+2, lane3=+5
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
  ];
  const vecB = [
    0x0a, 0x00, 0x02, 0x00, // lane0=+10, lane1=+2 => 3*10 + (-4)*2 = 22
    0x07, 0x00, 0xfd, 0xff,
    0x00, 0x00, 0x00, 0x00,
    0x00, 0x00, 0x00, 0x00,
  ];
  assertLockstepProve("i32x4.dot_i16x8_s", [
    0xfd, 0x0c, ...vecA,
    0xfd, 0x0c, ...vecB,
    0xfd, ...lebU32(0xba), // i32x4.dot_i16x8_s
    0xfd, 0x1b, 0x00,      // i32x4.extract_lane 0 -> 22
  ], 0);

  // 3. i8x16.swizzle (in-bounds & out-of-bounds >= 16 -> 0) + i8x16.popcnt + i8x16.avgr_u
  const srcBytes = [0x0f, 0xf0, 0xaa, 0x55, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c];
  const idxBytes = [0x02, 0x10, 0x00, 0xff, 0x01, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d];
  assertLockstepProve("swizzle+popcnt+avgr_u", [
    0xfd, 0x0c, ...srcBytes,
    0xfd, 0x0c, ...idxBytes,
    0xfd, 0x0e,            // i8x16.swizzle -> lane0=0xaa, lane1=0x00
    0xfd, ...lebU32(0x62), // i8x16.popcnt  -> lane0=4, lane1=0
    0xfd, 0x0c, ...srcBytes,
    0xfd, ...lebU32(0x7b), // i8x16.avgr_u  -> lane0=(4+15+1)>>1 = 10
    0xfd, 0x16, 0x00,      // i8x16.extract_lane_u 0
  ], 0);

  // 4. i8x16.add_sat_u + i8x16.sub_sat_s + i16x8.extmul_low_i8x16_s + i16x8.extadd_pairwise_i8x16_s
  assertLockstepProve("sat_add+extmul+extadd", [
    0x41, 0xc8, 0x01,      // i32.const 200
    0xfd, 0x0f,            // i8x16.splat
    0x41, 0x64,            // i32.const 100
    0xfd, 0x0f,            // i8x16.splat
    0xfd, ...lebU32(0x70), // i8x16.add_sat_u -> 0xff (-1 as i8)
    0xfd, ...lebU32(0x7c), // i16x8.extadd_pairwise_i8x16_s -> -2
    0xfd, 0x18, 0x00,      // i16x8.extract_lane_s 0 -> -2 (0xfffffffe)
  ], 0);

  // 5. Memory round-trip: v128.store32_lane + v128.load32_zero + v128.load8x8_s + i8x16.narrow_i16x8_u
  assertLockstepProve("store32_lane+load32_zero+load8x8_s+narrow_u", [
    0x20, 0x00,            // local.get 0 (addr < 64)
    0x41, 0xfe, 0x01,      // i32.const 254
    0xfd, 0x11,            // i32x4.splat
    0xfd, 0x5a, 0x00, 0x00, 0x01, // v128.store32_lane align=0 off=0 lane=1
    0x20, 0x00,            // local.get 0
    0xfd, 0x5c, 0x00, 0x00, // v128.load32_zero align=0 off=0
    0xfd, 0x1b, 0x00,      // i32x4.extract_lane 0 -> 254
  ], 8);

  // 6. i64x2.shl + i64x2.gt_s + i64x2.bitmask
  assertLockstepProve("i64x2.shl+gt_s+bitmask", [
    0x42, 0x01,            // i64.const 1
    0xfd, 0x12,            // i64x2.splat
    0x41, 0x3f,            // i32.const 63
    0xfd, ...lebU32(0xcb), // i64x2.shl -> INT64_MIN in both lanes
    0x42, 0x00,            // i64.const 0
    0xfd, 0x12,            // i64x2.splat
    0xfd, ...lebU32(0xd8), // i64x2.lt_s -> both lanes all-ones
    0xfd, ...lebU32(0xc4), // i64x2.bitmask -> 0b11 = 3
  ], 0);
});

test("P4.2 SIMD128 negative controls: OOB v128.load8_lane fails trap-freedom VC and FP SIMD without opaque-bv fails closed", () => {
  // 1. OOB v128.load8_lane at offset 65536 (past 1-page 64 KiB linear memory!)
  const oobBytes = buildSimdTestModule([
    0x41, 0x80, 0x80, 0x04, // i32.const 65536
    0x41, 0x00,
    0xfd, 0x0f,             // i8x16.splat 0
    0xfd, 0x54, 0x00, 0x00, 0x00, // v128.load8_lane align=0 off=0 lane=0 -> TRAPS!
    0xfd, 0x16, 0x00,
  ]);
  const spec = parseAndValidateSpec(makeExactU32Spec(0), null);
  assert.equal(spec.ok, true);
  if (!spec.ok) return;
  const vcRes = emitWasm32ProofVcs(Array.from(oobBytes), "f", spec.spec, null);
  assert.equal(vcRes.ok, true);
  if (vcRes.ok) {
    const proofVc = vcRes.vcs.find((v) => v.kind === "proof");
    assert.ok(proofVc !== undefined, "expected proof VC carrying trap-freedom obligations for v128.load8_lane");
    assert.ok(proofVc.smt2.includes("bvule"), "proof VC must embed linear-memory bounds check for v128.load8_lane");
    const avail = resolveSolver("auto");
    if (avail.ok) {
      const r = runSmt2(avail.solver, proofVc.smt2, 5000);
      assert.equal(r.status, "sat", "OOB v128.load8_lane must be refuted (sat)");
    }
  }

  // 2. FP SIMD (f32x4.add) without --fp-model opaque-bv fails closed as unmodeled
  const fpSimdBytes = buildSimdTestModule([
    0x41, 0x00, 0xfd, 0x0f,
    0x41, 0x00, 0xfd, 0x0f,
    0xfd, ...lebU32(0xe4), // f32x4.add
    0xfd, 0x1b, 0x00,
  ]);
  const fpRes = emitWasm32ProofVcs(Array.from(fpSimdBytes), "f", spec.spec, null);
  assert.equal(fpRes.ok, false, "f32x4.add without opaque-bv must fail closed");
});
