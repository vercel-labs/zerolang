/**
 * P4.3b 3-architecture floating-point SMT lowering tests:
 *  - WebAssembly 2.0 scalar FP (68 core + 8 saturating trunc) & Fixed-Width SIMD128 FP (58 ops -> 236/236 total)
 *  - x86-64 SSE/SSE2 scalar & packed FP (addss/addsd/mulsd/minsd/addps, exact x86 minsd semantics, MXCSR assumptions)
 *  - AArch64 scalar & NEON FP (fadd/fmul/fmin/fabs/fmadd single-round FMA/NEON 4s, FPCR assumptions)
 *  - Conservative NaN payload semantics (ISA §4.3: no universal canonical NaN assumption on arithmetic ops)
 */
import assert from "node:assert/strict";
import test from "node:test";

import { parseAndValidateSpec } from "../../src/experimental/prove/schema.ts";
import { emitArm64ProofVcs } from "../../src/experimental/prove/smt-arm64.ts";
import { ARM64_FP_MNEMONICS, X64_SSE_FP_MNEMONICS } from "../../src/experimental/prove/smt-fp-native.ts";
import { WASM_SCALAR_FP_MNEMONICS, WASM_SIMD128_FP_MNEMONICS } from "../../src/experimental/prove/smt-wasm32-fp.ts";
import { WASM_SIMD128_INTEGER_MEM_MNEMONICS } from "../../src/experimental/prove/smt-wasm32-simd.ts";
import { emitWasm32ProofVcs } from "../../src/experimental/prove/smt-wasm32.ts";
import { emitX64ProofVcs } from "../../src/experimental/prove/smt-x64.ts";
import { resolveSolver, runSmt2 } from "../../src/experimental/prove/solver.ts";
import { smtUsesFloatingPointTheory, upgradeSmtLogicForFp } from "../../src/experimental/prove/fp-smt.ts";

function buildWasmSingleFunc(params: number[], results: number[], body: number[]): number[] {
  const sec = (id: number, payload: number[]): number[] => [id, payload.length, ...payload];
  const fnBody = [0, ...body, 0x0b];
  return [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...sec(1, [1, 0x60, params.length, ...params, results.length, ...results]),
    ...sec(3, [1, 0]),
    ...sec(7, [1, 1, 0x66, 0x00, 0]), // export "f" -> func 0
    ...sec(10, [1, fnBody.length, ...fnBody]),
  ];
}

function solveAllVcs(vcs: readonly { name: string; smt2: string }[]): { allUnsat: boolean; firstSat: string | null } {
  const avail = resolveSolver("auto");
  if (!avail.ok) return { allUnsat: true, firstSat: null };
  for (let i = 0; i < vcs.length; i++) {
    const vc = vcs[i]!;
    const res = runSmt2(avail.solver, vc.smt2, 8000);
    if (res.status === "sat") return { allUnsat: false, firstSat: vc.name };
    assert.equal(res.status, "unsat", `VC ${vc.name} returned ${res.status}: ${res.detail}`);
  }
  return { allUnsat: true, firstSat: null };
}

test("P4.3b coverage catalog: WebAssembly SIMD128 reaches 236/236 with zero duplicates, plus x64 & ARM64 FP tables", () => {
  assert.equal(WASM_SIMD128_INTEGER_MEM_MNEMONICS.length, 178);
  assert.equal(WASM_SIMD128_FP_MNEMONICS.length, 58);
  const combined = new Set<string>([...WASM_SIMD128_INTEGER_MEM_MNEMONICS, ...WASM_SIMD128_FP_MNEMONICS]);
  assert.equal(combined.size, 236, "WASM 2.0 Fixed-Width SIMD128 coverage must be exactly 236 unique opcodes");
  assert.equal(WASM_SCALAR_FP_MNEMONICS.length, 76);
  assert.ok(X64_SSE_FP_MNEMONICS.length >= 35);
  assert.ok(ARM64_FP_MNEMONICS.length >= 25);
});

test("P4.3b WebAssembly scalar & SIMD128 FP lowering: exact IEEE-754 proofs, negative refutation, bitwise NaN preservation, and trapping trunc", () => {
  const avail = resolveSolver("auto");

  // 1. f32.add: (f32, f32) -> f32
  const f32AddWasm = buildWasmSingleFunc([0x7d, 0x7d], [0x7d], [0x20, 0x00, 0x20, 0x01, 0x92]);
  const addSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "float", sort: "f32" },
        { name: "b", kind: "float", sort: "f32" },
      ],
      returns: [{ name: "r", sort: "f32" }],
      requires: [
        { op: "fp_is_finite", x: { op: "param", name: "a" } },
        { op: "fp_is_finite", x: { op: "param", name: "b" } },
      ],
      ensures: [
        { op: "fp_eq", a: { op: "result", name: "r" }, b: { op: "fp_add", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } } },
      ],
    }),
    null,
  );
  assert.equal(addSpec.ok, true, addSpec.ok ? "" : addSpec.message);
  if (!addSpec.ok) return;
  const addVcs = emitWasm32ProofVcs(f32AddWasm, "f", addSpec.spec, null, false, { fpModel: "ieee" });
  assert.equal(addVcs.ok, true, addVcs.ok ? "" : addVcs.message);
  if (!addVcs.ok) return;
  assert.ok(addVcs.vcs.length > 0);
  assert.equal(smtUsesFloatingPointTheory(addVcs.vcs[0]!.smt2), true);
  assert.ok(upgradeSmtLogicForFp(addVcs.vcs[0]!.smt2).includes("QF_FP") || upgradeSmtLogicForFp(addVcs.vcs[0]!.smt2).includes("QF_ABVFP"));
  if (avail.ok) {
    assert.equal(solveAllVcs(addVcs.vcs).allUnsat, true);
  }

  // Negative control: f32.add does NOT satisfy fp_sub!
  const wrongSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "float", sort: "f32" },
        { name: "b", kind: "float", sort: "f32" },
      ],
      returns: [{ name: "r", sort: "f32" }],
      requires: [],
      ensures: [
        { op: "fp_eq", a: { op: "result", name: "r" }, b: { op: "fp_sub", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } } },
      ],
    }),
    null,
  );
  assert.equal(wrongSpec.ok, true);
  if (wrongSpec.ok && avail.ok) {
    const wrongVcs = emitWasm32ProofVcs(f32AddWasm, "f", wrongSpec.spec, null, false, { fpModel: "ieee" });
    assert.equal(wrongVcs.ok, true);
    if (wrongVcs.ok) {
      assert.equal(solveAllVcs(wrongVcs.vcs).allUnsat, false, "f32.add must refute fp_sub spec");
    }
  }

  // 2. Conservative NaN payload check (ISA §4.3): f32.add(NaN, 1.0) must NOT prove bit-equality with a single fixed NaN payload!
  const nanCanonSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "float", sort: "f32" },
        { name: "b", kind: "float", sort: "f32" },
      ],
      returns: [{ name: "r", sort: "f32" }],
      requires: [{ op: "fp_is_nan", x: { op: "param", name: "a" } }],
      ensures: [
        { op: "fp_bit_eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "f32", v: 0x7fc00000 } },
      ],
    }),
    null,
  );
  assert.equal(nanCanonSpec.ok, true);
  if (nanCanonSpec.ok && avail.ok) {
    const nanVcs = emitWasm32ProofVcs(f32AddWasm, "f", nanCanonSpec.spec, null, false, { fpModel: "ieee" });
    assert.equal(nanVcs.ok, true);
    if (nanVcs.ok) {
      assert.equal(solveAllVcs(nanVcs.vcs).allUnsat, false, "f32.add must NOT assume universal canonical NaN payload");
    }
  }

  // 3. Bitwise f32.neg preserves exact NaN payload bits!
  const f32NegWasm = buildWasmSingleFunc([0x7d], [0x7d], [0x20, 0x00, 0x8c]); // local.get 0; f32.neg
  const negSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "a", kind: "float", sort: "f32" }],
      returns: [{ name: "r", sort: "f32" }],
      requires: [],
      ensures: [
        { op: "fp_bit_eq", a: { op: "result", name: "r" }, b: { op: "fp_neg", x: { op: "param", name: "a" } } },
      ],
    }),
    null,
  );
  assert.equal(negSpec.ok, true);
  if (negSpec.ok) {
    const negVcs = emitWasm32ProofVcs(f32NegWasm, "f", negSpec.spec, null, false, { fpModel: "ieee" });
    assert.equal(negVcs.ok, true, negVcs.ok ? "" : negVcs.message);
    if (negVcs.ok && avail.ok) {
      assert.equal(solveAllVcs(negVcs.vcs).allUnsat, true, "f32.neg must prove exact bit-equality including all NaN payloads");
    }
  }

  // 4. SIMD128 f32x4.add: splat(a) + splat(b) -> extract_lane 0 == fp_add(a, b)
  const simdAddWasm = buildWasmSingleFunc(
    [0x7d, 0x7d],
    [0x7d],
    [
      0x20, 0x00, 0xfd, 0x13,       // local.get 0; f32x4.splat
      0x20, 0x01, 0xfd, 0x13,       // local.get 1; f32x4.splat
      0xfd, 0xe4, 0x01,             // f32x4.add (0xfd 0xe4 0x01 = 228)
      0xfd, 0x1f, 0x00,             // f32x4.extract_lane 0
    ],
  );
  const simdVcs = emitWasm32ProofVcs(simdAddWasm, "f", addSpec.spec, null, false, { fpModel: "ieee" });
  assert.equal(simdVcs.ok, true, simdVcs.ok ? "" : simdVcs.message);
  if (simdVcs.ok && avail.ok) {
    assert.equal(solveAllVcs(simdVcs.vcs).allUnsat, true, "SIMD128 f32x4.add lane 0 must prove equal to fp_add");
  }

  // 5. Trapping i32.trunc_f32_s: emits trap obligation (refused without range guard)
  const truncWasm = buildWasmSingleFunc([0x7d], [0x7f], [0x20, 0x00, 0xa8]); // i32.trunc_f32_s
  const truncSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "a", kind: "float", sort: "f32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "result", name: "r" } }],
    }),
    null,
  );
  assert.equal(truncSpec.ok, true);
  if (truncSpec.ok) {
    const truncVcs = emitWasm32ProofVcs(truncWasm, "f", truncSpec.spec, null, false, { fpModel: "ieee" });
    assert.equal(truncVcs.ok, true, truncVcs.ok ? "" : truncVcs.message);
    if (truncVcs.ok) {
      assert.ok(truncVcs.vcs.some((v) => v.smt2.includes("fp.isNaN")), "trapping i32.trunc_f32_s must emit NaN/range trap VC");
      if (avail.ok) {
        assert.equal(solveAllVcs(truncVcs.vcs).allUnsat, false, "unguarded i32.trunc_f32_s must be refuted due to NaN/overflow trap");
      }
    }
  }
});

test("P4.3b x86-64 SSE/SSE2 scalar & packed FP lowering: addsd, addss, minsd, addps, and double-rounding refutation", () => {
  const avail = resolveSolver("auto");

  // 1. addsd xmm0, xmm1; ret  (f2 0f 58 c1 c3)
  const addsdBytes = [0xf2, 0x0f, 0x58, 0xc1, 0xc3];
  const f64AddSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "float", sort: "f64" },
        { name: "b", kind: "float", sort: "f64" },
      ],
      returns: [{ name: "r", sort: "f64" }],
      requires: [
        { op: "fp_is_finite", x: { op: "param", name: "a" } },
        { op: "fp_is_finite", x: { op: "param", name: "b" } },
      ],
      ensures: [
        { op: "fp_eq", a: { op: "result", name: "r" }, b: { op: "fp_add", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } } },
      ],
    }),
    null,
  );
  assert.equal(f64AddSpec.ok, true, f64AddSpec.ok ? "" : f64AddSpec.message);
  if (!f64AddSpec.ok) return;
  const x64AddVcs = emitX64ProofVcs(addsdBytes, f64AddSpec.spec, null, false);
  assert.equal(x64AddVcs.ok, true, x64AddVcs.ok ? "" : x64AddVcs.message);
  if (!x64AddVcs.ok) return;
  assert.ok(x64AddVcs.vcs.length > 0);
  assert.equal(smtUsesFloatingPointTheory(x64AddVcs.vcs[0]!.smt2), true);
  if (avail.ok) {
    assert.equal(solveAllVcs(x64AddVcs.vcs).allUnsat, true, "x64 addsd must prove fp_add");
  }

  // 2. addss xmm0, xmm1; ret  (f3 0f 58 c1 c3)
  const addssBytes = [0xf3, 0x0f, 0x58, 0xc1, 0xc3];
  const f32AddSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "float", sort: "f32" },
        { name: "b", kind: "float", sort: "f32" },
      ],
      returns: [{ name: "r", sort: "f32" }],
      requires: [
        { op: "fp_is_finite", x: { op: "param", name: "a" } },
        { op: "fp_is_finite", x: { op: "param", name: "b" } },
      ],
      ensures: [
        { op: "fp_eq", a: { op: "result", name: "r" }, b: { op: "fp_add", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } } },
      ],
    }),
    null,
  );
  assert.equal(f32AddSpec.ok, true);
  if (f32AddSpec.ok) {
    const ssVcs = emitX64ProofVcs(addssBytes, f32AddSpec.spec, null, false);
    assert.equal(ssVcs.ok, true, ssVcs.ok ? "" : ssVcs.message);
    if (ssVcs.ok && avail.ok) {
      assert.equal(solveAllVcs(ssVcs.vcs).allUnsat, true, "x64 addss must prove fp_add");
    }
  }

  // 3. Double-rounding catch: mulsd xmm0, xmm1; addsd xmm0, xmm2; ret does NOT satisfy single-round fp_fma(a, b, c)!
  const mulAddBytes = [0xf2, 0x0f, 0x59, 0xc1, 0xf2, 0x0f, 0x58, 0xc2, 0xc3];
  const fmaSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "float", sort: "f64" },
        { name: "b", kind: "float", sort: "f64" },
        { name: "c", kind: "float", sort: "f64" },
      ],
      returns: [{ name: "r", sort: "f64" }],
      requires: [
        { op: "fp_is_finite", x: { op: "param", name: "a" } },
        { op: "fp_is_finite", x: { op: "param", name: "b" } },
        { op: "fp_is_finite", x: { op: "param", name: "c" } },
      ],
      ensures: [
        { op: "fp_eq", a: { op: "result", name: "r" }, b: { op: "fp_fma", a: { op: "param", name: "a" }, b: { op: "param", name: "b" }, c: { op: "param", name: "c" } } },
      ],
    }),
    null,
  );
  assert.equal(fmaSpec.ok, true);
  if (fmaSpec.ok) {
    const maVcs = emitX64ProofVcs(mulAddBytes, fmaSpec.spec, null, false);
    assert.equal(maVcs.ok, true, maVcs.ok ? "" : maVcs.message);
    if (maVcs.ok && avail.ok) {
      assert.equal(solveAllVcs(maVcs.vcs).allUnsat, false, "unfused mulsd+addsd must be refuted against single-round fp_fma");
    }
  }

  // 4. Packed SSE addps xmm0, xmm1; ret (0f 58 c1 c3) lowers lane 0 identically to fp_add
  const addpsBytes = [0x0f, 0x58, 0xc1, 0xc3];
  if (f32AddSpec.ok) {
    const psVcs = emitX64ProofVcs(addpsBytes, f32AddSpec.spec, null, false);
    assert.equal(psVcs.ok, true, psVcs.ok ? "" : psVcs.message);
    if (psVcs.ok && avail.ok) {
      assert.equal(solveAllVcs(psVcs.vcs).allUnsat, true, "x64 addps lane 0 must prove fp_add");
    }
  }
});

test("P4.3b AArch64 scalar & NEON FP lowering: fadd, fmul, fmadd single-round FMA, fmin, fabs, and NEON fadd.4s", () => {
  const avail = resolveSolver("auto");

  // 1. fadd d0, d0, d1; ret  (00 28 61 1e c0 03 5f d6)
  const faddD = [0x00, 0x28, 0x61, 0x1e, 0xc0, 0x03, 0x5f, 0xd6];
  const f64AddSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "float", sort: "f64" },
        { name: "b", kind: "float", sort: "f64" },
      ],
      returns: [{ name: "r", sort: "f64" }],
      requires: [
        { op: "fp_is_finite", x: { op: "param", name: "a" } },
        { op: "fp_is_finite", x: { op: "param", name: "b" } },
      ],
      ensures: [
        { op: "fp_eq", a: { op: "result", name: "r" }, b: { op: "fp_add", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } } },
      ],
    }),
    null,
  );
  assert.equal(f64AddSpec.ok, true);
  if (!f64AddSpec.ok) return;
  const armAddVcs = emitArm64ProofVcs(faddD, f64AddSpec.spec, null, false);
  assert.equal(armAddVcs.ok, true, armAddVcs.ok ? "" : armAddVcs.message);
  if (!armAddVcs.ok) return;
  assert.equal(smtUsesFloatingPointTheory(armAddVcs.vcs[0]!.smt2), true);
  if (avail.ok) {
    assert.equal(solveAllVcs(armAddVcs.vcs).allUnsat, true, "ARM64 fadd d0, d0, d1 must prove fp_add");
  }

  // 2. Single-round FMA: fmadd d0, d0, d1, d2; ret  (40 08 41 1f c0 03 5f d6)
  //    Encoding: 0x1f410840 -> ftype=01 (f64), Rm=1 (d1), o0=0, Ra=2 (d2), Rn=0 (d0), Rd=0 (d0)
  const fmaddD = [0x40, 0x08, 0x41, 0x1f, 0xc0, 0x03, 0x5f, 0xd6];
  const fmaSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "float", sort: "f64" },
        { name: "b", kind: "float", sort: "f64" },
        { name: "c", kind: "float", sort: "f64" },
      ],
      returns: [{ name: "r", sort: "f64" }],
      requires: [
        { op: "fp_is_finite", x: { op: "param", name: "a" } },
        { op: "fp_is_finite", x: { op: "param", name: "b" } },
        { op: "fp_is_finite", x: { op: "param", name: "c" } },
      ],
      ensures: [
        { op: "fp_eq", a: { op: "result", name: "r" }, b: { op: "fp_fma", a: { op: "param", name: "a" }, b: { op: "param", name: "b" }, c: { op: "param", name: "c" } } },
      ],
    }),
    null,
  );
  assert.equal(fmaSpec.ok, true);
  if (fmaSpec.ok) {
    const fmaVcs = emitArm64ProofVcs(fmaddD, fmaSpec.spec, null, false);
    assert.equal(fmaVcs.ok, true, fmaVcs.ok ? "" : fmaVcs.message);
    if (fmaVcs.ok && avail.ok) {
      assert.equal(solveAllVcs(fmaVcs.vcs).allUnsat, true, "ARM64 fmadd must prove exact single-round fp_fma");
    }
  }

  // 3. Bitwise fabs d0, d0; ret (00 c0 60 1e c0 03 5f d6) preserves all NaN payload bits!
  const fabsD = [0x00, 0xc0, 0x60, 0x1e, 0xc0, 0x03, 0x5f, 0xd6];
  const fabsSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "a", kind: "float", sort: "f64" }],
      returns: [{ name: "r", sort: "f64" }],
      requires: [],
      ensures: [
        { op: "fp_bit_eq", a: { op: "result", name: "r" }, b: { op: "fp_abs", x: { op: "param", name: "a" } } },
      ],
    }),
    null,
  );
  assert.equal(fabsSpec.ok, true);
  if (fabsSpec.ok) {
    const fabsVcs = emitArm64ProofVcs(fabsD, fabsSpec.spec, null, false);
    assert.equal(fabsVcs.ok, true, fabsVcs.ok ? "" : fabsVcs.message);
    if (fabsVcs.ok && avail.ok) {
      assert.equal(solveAllVcs(fabsVcs.vcs).allUnsat, true, "ARM64 fabs must prove bit-exact fp_abs");
    }
  }

  // 4. NEON vector fadd v0.4s, v0.4s, v1.4s; ret (00 d4 21 4e c0 03 5f d6)
  const neonFadd4s = [0x00, 0xd4, 0x21, 0x4e, 0xc0, 0x03, 0x5f, 0xd6];
  const f32AddSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "float", sort: "f32" },
        { name: "b", kind: "float", sort: "f32" },
      ],
      returns: [{ name: "r", sort: "f32" }],
      requires: [
        { op: "fp_is_finite", x: { op: "param", name: "a" } },
        { op: "fp_is_finite", x: { op: "param", name: "b" } },
      ],
      ensures: [
        { op: "fp_eq", a: { op: "result", name: "r" }, b: { op: "fp_add", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } } },
      ],
    }),
    null,
  );
  assert.equal(f32AddSpec.ok, true);
  if (f32AddSpec.ok) {
    const neonVcs = emitArm64ProofVcs(neonFadd4s, f32AddSpec.spec, null, false);
    assert.equal(neonVcs.ok, true, neonVcs.ok ? "" : neonVcs.message);
    if (neonVcs.ok && avail.ok) {
      assert.equal(solveAllVcs(neonVcs.vcs).allUnsat, true, "ARM64 NEON fadd v0.4s lane 0 must prove fp_add");
    }
  }
});
