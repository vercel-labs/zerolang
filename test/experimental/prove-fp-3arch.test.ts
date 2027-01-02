/**
 * P4.3b 3-architecture floating-point SMT lowering tests:
 *  - WebAssembly 2.0 scalar FP (68 core + 8 saturating trunc) & Fixed-Width SIMD128 FP (58 ops -> 236/236 total)
 *  - x86-64 SSE/SSE2 scalar & packed FP (addss/addsd/mulsd/minsd/addps, exact x86 minsd semantics, MXCSR assumptions)
 *  - AArch64 scalar & NEON FP (fadd/fmul/fmin/fabs/fmadd single-round FMA/NEON 4s, FPCR assumptions)
 *  - Conservative NaN payload semantics (ISA §4.3: no universal canonical NaN assumption on arithmetic ops)
 */
import assert from "node:assert/strict";
import test from "node:test";

import { parseProofHints } from "../../src/experimental/prove/hints.ts";
import { parseAndValidateSpec } from "../../src/experimental/prove/schema.ts";
import { emitArm64ProofVcs } from "../../src/experimental/prove/smt-arm64.ts";
import { ARM64_FP_MNEMONICS, X64_SSE_FP_MNEMONICS } from "../../src/experimental/prove/smt-fp-native.ts";
import { packBytesLeCompact, WASM_SCALAR_FP_MNEMONICS, WASM_SIMD128_FP_MNEMONICS } from "../../src/experimental/prove/smt-wasm32-fp.ts";
import { WASM_SIMD128_INTEGER_MEM_MNEMONICS } from "../../src/experimental/prove/smt-wasm32-simd.ts";
import { buildWasmBindings, emitWasm32ProofVcs } from "../../src/experimental/prove/smt-wasm32.ts";
import { emitX64ProofVcs } from "../../src/experimental/prove/smt-x64.ts";
import { isBitwuzlaEligible, resolveSolver, runSmt2 } from "../../src/experimental/prove/solver.ts";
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

function resolveFpTestSolver() {
  const z3 = resolveSolver("z3");
  if (z3.ok) return z3;
  return resolveSolver("auto");
}

function solveAllVcs(vcs: readonly { name: string; kind: "non_vacuity" | "proof"; smt2: string }[]): { allUnsat: boolean; firstSat: string | null } {
  const avail = resolveFpTestSolver();
  if (!avail.ok) return { allUnsat: true, firstSat: null };
  for (let i = 0; i < vcs.length; i++) {
    const vc = vcs[i]!;
    const res = runSmt2(avail.solver, vc.smt2, 25_000);
    if (vc.kind === "non_vacuity") {
      assert.equal(res.status, "sat", `non_vacuity VC ${vc.name} must be sat, got ${res.status}: ${res.detail}`);
      continue;
    }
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
  const avail = resolveFpTestSolver();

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
        { op: "fp_bit_eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "f32", v: "0x7fc00000" } },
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

  // 5. Trapping i32.trunc_f32_s: emits safe predicate (not (or (fp.isNaN ...) ...)) so
  //    unguarded inputs refute and in-range finite inputs prove trap-free!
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
      const trapVc = truncVcs.vcs.find((v) => v.name.includes("trap") || v.smt2.includes("fp.isNaN"));
      assert.ok(trapVc !== undefined, "trapping i32.trunc_f32_s must emit NaN/range trap VC");
      // Safe predicate is `(not (or (fp.isNaN ...) lo hi))`, then VC checks `(not <safe>)`
      assert.ok(trapVc.smt2.includes("(not (or (fp.isNaN "), "trap VC must encode the safe in-range predicate (not (or (fp.isNaN ...)))");
      if (avail.ok) {
        assert.equal(solveAllVcs(truncVcs.vcs).allUnsat, false, "unguarded i32.trunc_f32_s must be refuted due to NaN/overflow trap");
      }
    }
  }
  const guardedTruncSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "a", kind: "float", sort: "f32" }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [
        { op: "fp_ge", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f32", v: "0x00000000" } }, // >= 0.0
        { op: "fp_le", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f32", v: "0x42c80000" } }, // <= 100.0
      ],
      ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "result", name: "r" } }],
    }),
    null,
  );
  assert.equal(guardedTruncSpec.ok, true);
  if (guardedTruncSpec.ok && avail.ok) {
    const guardedVcs = emitWasm32ProofVcs(truncWasm, "f", guardedTruncSpec.spec, null, false, { fpModel: "ieee" });
    assert.equal(guardedVcs.ok, true, guardedVcs.ok ? "" : guardedVcs.message);
    if (guardedVcs.ok) {
      assert.equal(solveAllVcs(guardedVcs.vcs).allUnsat, true, "in-range guarded i32.trunc_f32_s must prove trap-free");
    }
  }
});

test("P4.3b x86-64 SSE/SSE2 scalar & packed FP lowering: addsd, addss, minsd, addps, and double-rounding refutation", () => {
  const avail = resolveFpTestSolver();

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

  // 3. Double-rounding catch: mulss xmm0, xmm1; addss xmm0, xmm2; ret does NOT satisfy single-round fp_fma(a, b, c)!
  const mulAddBytes = [0xf3, 0x0f, 0x59, 0xc1, 0xf3, 0x0f, 0x58, 0xc2, 0xc3];
  const fmaSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "float", sort: "f32" },
        { name: "b", kind: "float", sort: "f32" },
        { name: "c", kind: "float", sort: "f32" },
      ],
      returns: [{ name: "r", sort: "f32" }],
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
      assert.equal(solveAllVcs(maVcs.vcs).allUnsat, false, "unfused mulss+addss must be refuted against single-round fp_fma");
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
  const avail = resolveFpTestSolver();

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

  // 2. Single-round FMA: fmadd s0, s0, s1, s2; ret (00 08 01 1f c0 03 5f d6) proves exact single-round f32 fp_fma,
  //    and fmadd d0, d0, d1, d2; ret (00 08 41 1f c0 03 5f d6) lowers to exact f64 (fp.fma RNE ...).
  //    Encoding: 0x1f010800 -> ftype=00 (f32), Rm=1 (s1), o0=0, Ra=2 (s2), Rn=0 (s0), Rd=0 (s0)
  const fmaddS = [0x00, 0x08, 0x01, 0x1f, 0xc0, 0x03, 0x5f, 0xd6];
  const fmaSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "float", sort: "f32" },
        { name: "b", kind: "float", sort: "f32" },
        { name: "c", kind: "float", sort: "f32" },
      ],
      returns: [{ name: "r", sort: "f32" }],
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
    const fmaVcs = emitArm64ProofVcs(fmaddS, fmaSpec.spec, null, false);
    assert.equal(fmaVcs.ok, true, fmaVcs.ok ? "" : fmaVcs.message);
    if (fmaVcs.ok && avail.ok) {
      assert.equal(solveAllVcs(fmaVcs.vcs).allUnsat, true, "ARM64 fmadd.s must prove exact single-round fp_fma");
    }
  }
  // Double-precision fmadd d0, d0, d1, d2; ret (0x1f410800): verify exact single-round (fp.fma RNE ...) VC emission
  const fmaddD = [0x00, 0x08, 0x41, 0x1f, 0xc0, 0x03, 0x5f, 0xd6];
  const fma64Spec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "float", sort: "f64" },
        { name: "b", kind: "float", sort: "f64" },
        { name: "c", kind: "float", sort: "f64" },
      ],
      returns: [{ name: "r", sort: "f64" }],
      requires: [],
      ensures: [
        { op: "fp_eq", a: { op: "result", name: "r" }, b: { op: "fp_fma", a: { op: "param", name: "a" }, b: { op: "param", name: "b" }, c: { op: "param", name: "c" } } },
      ],
    }),
    null,
  );
  assert.equal(fma64Spec.ok, true);
  if (fma64Spec.ok) {
    const fma64Vcs = emitArm64ProofVcs(fmaddD, fma64Spec.spec, null, false);
    assert.equal(fma64Vcs.ok, true, fma64Vcs.ok ? "" : fma64Vcs.message);
    if (fma64Vcs.ok) {
      assert.ok(fma64Vcs.vcs.some((v) => v.smt2.includes("(fp.fma RNE ")), "ARM64 fmadd.d must emit exact (fp.fma RNE ...)");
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

test("P4.3b review regressions: float lets emit 32/64-bit sorts and FP arithmetic in requires declares NaN symbols in vc_non_vacuity across all 3 targets", () => {
  const avail = resolveFpTestSolver();
  const letReqSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "float", sort: "f64" },
        { name: "b", kind: "float", sort: "f64" },
      ],
      returns: [{ name: "r", sort: "f64" }],
      lets: {
        s: { op: "fp_add", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } },
      },
      requires: [
        { op: "fp_is_finite", x: { op: "let", name: "s" } },
      ],
      ensures: [
        { op: "fp_eq", a: { op: "result", name: "r" }, b: { op: "let", name: "s" } },
      ],
    }),
    null,
  );
  assert.equal(letReqSpec.ok, true, letReqSpec.ok ? "" : letReqSpec.message);
  if (!letReqSpec.ok) return;

  const targets: { name: string; res: ReturnType<typeof emitX64ProofVcs> }[] = [
    { name: "x64", res: emitX64ProofVcs([0xf2, 0x0f, 0x58, 0xc1, 0xc3], letReqSpec.spec, null, false) },
    { name: "arm64", res: emitArm64ProofVcs([0x00, 0x28, 0x61, 0x1e, 0xc0, 0x03, 0x5f, 0xd6], letReqSpec.spec, null, false) },
    {
      name: "wasm32",
      res: emitWasm32ProofVcs(buildWasmSingleFunc([0x7c, 0x7c], [0x7c], [0x20, 0x00, 0x20, 0x01, 0xa0]), "f", letReqSpec.spec, null, false, { fpModel: "ieee" }),
    },
  ];
  for (const t of targets) {
    assert.equal(t.res.ok, true, `${t.name}: ${t.res.ok ? "" : t.res.message}`);
    if (!t.res.ok) continue;
    const nv = t.res.vcs.find((v) => v.kind === "non_vacuity");
    assert.ok(nv !== undefined, `${t.name}: must emit non_vacuity VC`);
    assert.ok(!nv.smt2.includes("(_ BitVec 1)"), `${t.name}: float let must never declare (_ BitVec 1):\n${nv.smt2}`);
    assert.ok(nv.smt2.includes("(_ BitVec 64)"), `${t.name}: f64 let must declare (_ BitVec 64)`);
    assert.ok(nv.smt2.includes("declare-const ") && nv.smt2.includes("spec_fpbv_"), `${t.name}: vc_non_vacuity must declare spec_fpbv_* witness symbols used in requires/lets`);
    if (avail.ok) {
      assert.equal(solveAllVcs(t.res.vcs).allUnsat, true, `${t.name}: float let + requires must prove cleanly`);
    }
  }
});

test("P4.3b security regressions: ARM64 fminnm/fmaxnm sNaN returns NaN (not finite operand) and native x64/ARM64 honor non-RNE rounding modes (RTZ/RTP/RTN)", () => {
  const avail = resolveFpTestSolver();

  // 1. ARM64 scalar fminnm/fmaxnm & NEON fminnm.4s/fmaxnm.4s with signaling NaN input:
  //    Scalar fminnm d0, d0, d1: 0x1e617800 -> [0x00, 0x78, 0x61, 0x1e]
  //    Scalar fmaxnm d0, d0, d1: 0x1e616800 -> [0x00, 0x68, 0x61, 0x1e]
  //    NEON   fminnm v0.4s, v0.4s, v1.4s: 0x4ea1c400 -> [0x00, 0xc4, 0xa1, 0x4e]
  //    NEON   fmaxnm v0.4s, v0.4s, v1.4s: 0x4e21c400 -> [0x00, 0xc4, 0x21, 0x4e]
  const f64SNaN = "0x7ff0000000000001"; // quiet bit 51 == 0 -> signaling NaN
  const f32SNaN = "0x7f800001";         // quiet bit 22 == 0 -> signaling NaN (hex string = raw IEEE-754 bits)

  const snanFiniteF64Spec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "float", sort: "f64" },
        { name: "b", kind: "float", sort: "f64" },
      ],
      returns: [{ name: "r", sort: "f64" }],
      requires: [
        { op: "fp_bit_eq", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f64", v: f64SNaN } },
        { op: "fp_is_finite", x: { op: "param", name: "b" } },
      ],
      // Negative control: MUST FAIL TO PROVE because sNaN input produces NaN, never a finite result!
      ensures: [{ op: "fp_is_finite", x: { op: "result", name: "r" } }],
    }),
    null,
  );
  assert.equal(snanFiniteF64Spec.ok, true, snanFiniteF64Spec.ok ? "" : snanFiniteF64Spec.message);
  if (snanFiniteF64Spec.ok) {
    for (const [label, insns] of [
      ["fminnm.d", [0x00, 0x78, 0x61, 0x1e, 0xc0, 0x03, 0x5f, 0xd6]],
      ["fmaxnm.d", [0x00, 0x68, 0x61, 0x1e, 0xc0, 0x03, 0x5f, 0xd6]],
    ] as const) {
      const vcs = emitArm64ProofVcs(insns, snanFiniteF64Spec.spec, null, false);
      assert.equal(vcs.ok, true, `${label}: ${vcs.ok ? "" : vcs.message}`);
      if (vcs.ok) {
        const proofVc = vcs.vcs.find((v) => v.kind === "proof")!;
        assert.ok(proofVc.smt2.includes("(_ extract 51 51)"), `${label} must check f64 quiet-NaN bit 51 to distinguish sNaN from qNaN`);
        if (avail.ok) {
          assert.equal(solveAllVcs(vcs.vcs).allUnsat, false, `${label}: finite postcondition with sNaN input must be REFUTED`);
        }
      }
    }
  }

  const snanFiniteF32Spec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [
        { name: "a", kind: "float", sort: "f32" },
        { name: "b", kind: "float", sort: "f32" },
      ],
      returns: [{ name: "r", sort: "f32" }],
      requires: [
        { op: "fp_bit_eq", a: { op: "param", name: "a" }, b: { op: "lit", sort: "f32", v: f32SNaN } },
        { op: "fp_is_finite", x: { op: "param", name: "b" } },
      ],
      ensures: [{ op: "fp_is_finite", x: { op: "result", name: "r" } }],
    }),
    null,
  );
  assert.equal(snanFiniteF32Spec.ok, true);
  if (snanFiniteF32Spec.ok) {
    for (const [label, insns] of [
      ["fminnm.4s", [0x00, 0xc4, 0xa1, 0x4e, 0xc0, 0x03, 0x5f, 0xd6]],
      ["fmaxnm.4s", [0x00, 0xc4, 0x21, 0x4e, 0xc0, 0x03, 0x5f, 0xd6]],
    ] as const) {
      const vcs = emitArm64ProofVcs(insns, snanFiniteF32Spec.spec, null, false);
      assert.equal(vcs.ok, true, `${label}: ${vcs.ok ? "" : vcs.message}`);
      if (vcs.ok) {
        const proofVc = vcs.vcs.find((v) => v.kind === "proof")!;
        assert.ok(proofVc.smt2.includes("(_ extract 22 22)"), `${label} must check f32 quiet-NaN bit 22 to distinguish sNaN from qNaN`);
        if (avail.ok) {
          assert.equal(solveAllVcs(vcs.vcs).allUnsat, false, `${label}: finite postcondition with sNaN input must be REFUTED`);
        }
      }
    }
  }

  // 2. Non-RNE rounding modes (RTZ, RTP, RTN) on BOTH x86-64 SSE (addsd) and ARM64 (fadd d0, d0, d1):
  //    Each mode must emit its declared SMT rounding mode and REFUTE an RNE postcondition while PROVING the matching mode!
  const archCases = [
    {
      arch: "x64",
      register: "MXCSR" as const,
      emit: (sp: Parameters<typeof emitX64ProofVcs>[1]) => emitX64ProofVcs([0xf2, 0x0f, 0x58, 0xc1, 0xc3], sp, null, false),
    },
    {
      arch: "arm64",
      register: "FPCR" as const,
      emit: (sp: Parameters<typeof emitArm64ProofVcs>[1]) =>
        emitArm64ProofVcs([0x00, 0x28, 0x61, 0x1e, 0xc0, 0x03, 0x5f, 0xd6], sp, null, false),
    },
  ] as const;
  for (const mode of ["RTZ", "RTP", "RTN"] as const) {
    for (const { arch, register, emit } of archCases) {
      const matchSpec = parseAndValidateSpec(
        JSON.stringify({
          schema: "zerolang-spec-v1",
          fp_env: { register, rounding_mode: mode, flush_to_zero: false, denormals_are_zero: false },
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
            { op: "fp_eq", a: { op: "result", name: "r" }, b: { op: "fp_add", rm: mode, a: { op: "param", name: "a" }, b: { op: "param", name: "b" } } },
          ],
        }),
        null,
      );
      const mismatchRneSpec = parseAndValidateSpec(
        JSON.stringify({
          schema: "zerolang-spec-v1",
          fp_env: { register, rounding_mode: mode, flush_to_zero: false, denormals_are_zero: false },
          params: [
            { name: "a", kind: "float", sort: "f64" },
            { name: "b", kind: "float", sort: "f64" },
          ],
          returns: [{ name: "r", sort: "f64" }],
          requires: [
            { op: "fp_is_finite", x: { op: "param", name: "a" } },
            { op: "fp_is_finite", x: { op: "param", name: "b" } },
          ],
          // Negative control: declares fp_env rounding_mode=mode, but asserts RNE postcondition -> MUST BE REFUTED!
          ensures: [
            { op: "fp_eq", a: { op: "result", name: "r" }, b: { op: "fp_add", rm: "RNE", a: { op: "param", name: "a" }, b: { op: "param", name: "b" } } },
          ],
        }),
        null,
      );
      assert.equal(matchSpec.ok, true);
      assert.equal(mismatchRneSpec.ok, true);
      if (!matchSpec.ok || !mismatchRneSpec.ok) continue;

      const okVcs = emit(matchSpec.spec);
      assert.equal(okVcs.ok, true, `${arch}/${mode}: ${okVcs.ok ? "" : okVcs.message}`);
      if (okVcs.ok) {
        const proofVc = okVcs.vcs.find((v) => v.kind === "proof")!;
        assert.ok(proofVc.smt2.includes(`(fp.add ${mode} `), `${arch}/${mode}: instruction lowering must emit (fp.add ${mode} ...)`);
        assert.ok(!proofVc.smt2.includes("(fp.add RNE "), `${arch}/${mode}: must not hardcode RNE when fp_env declares ${mode}`);
        if (avail.ok) {
          assert.equal(solveAllVcs(okVcs.vcs).allUnsat, true, `${arch}/${mode}: matching rounding mode must prove`);
        }
      }
      const badVcs = emit(mismatchRneSpec.spec);
      assert.equal(badVcs.ok, true, `${arch}/${mode} negative: ${badVcs.ok ? "" : badVcs.message}`);
      if (badVcs.ok && avail.ok) {
        assert.equal(solveAllVcs(badVcs.vcs).allUnsat, false, `${arch}/${mode}: RNE postcondition under ${mode} fp_env must be REFUTED`);
      }
    }
  }

  // 3. Width-exact lane packing: packBytesLeCompact must ALWAYS emit a width-exact extract,
  //    never returning a wider 64/128-bit source term directly when only 32 low bits are read!
  const wideBytes = [
    "((_ extract 7 0) p_x)",
    "((_ extract 15 8) p_x)",
    "((_ extract 23 16) p_x)",
    "((_ extract 31 24) p_x)",
    "((_ extract 39 32) p_x)",
    "((_ extract 47 40) p_x)",
    "((_ extract 55 48) p_x)",
    "((_ extract 63 56) p_x)",
  ];
  assert.equal(packBytesLeCompact(wideBytes, 0, 4), "((_ extract 31 0) p_x)");
  assert.equal(packBytesLeCompact(wideBytes, 4, 4), "((_ extract 63 32) p_x)");

  // Solver routing: pure QF_FPBV stays Bitwuzla-eligible, while Z3's `fp.to_ieee_bv` extension routes to Z3!
  assert.equal(isBitwuzlaEligible("(set-logic QF_FPBV)\n(declare-const a Float32)\n(assert (fp.isFinite a))\n(check-sat)\n"), true);
  assert.equal(isBitwuzlaEligible("(set-logic QF_FPBV)\n(declare-const a Float32)\n(assert (= (fp.to_ieee_bv a) #x00000000))\n(check-sat)\n"), false);

  // End-to-end WASM SIMD128 width-exact lane tests:
  // (a) 128-bit `v128` local (`local.get 0; f32x4.convert_i32x4_s; f32x4.extract_lane 0`) exercises `lanesOf` on a bare
  //     128-bit `(_ BitVec 128)` term: every lane must emit an exact 32-bit `(_ extract hi lo)` slice, NEVER the 128-bit term!
  const v128LocalBody = [0x01, 0x01, 0x7b, 0x20, 0x00, 0xfd, 0xfa, 0x01, 0xfd, 0x1f, 0x00, 0x0b];
  const v128LocalWasm = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7d,
    0x03, 0x02, 0x01, 0x00,
    0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,
    0x0a, v128LocalBody.length + 2, 0x01, v128LocalBody.length, ...v128LocalBody,
  ];
  const v128ZeroSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [],
      returns: [{ name: "r", sort: "f32" }],
      requires: [],
      ensures: [{ op: "fp_bit_eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "f32", v: "0x00000000" } }],
    }),
    null,
  );
  assert.equal(v128ZeroSpec.ok, true);
  if (v128ZeroSpec.ok) {
    const v128Vcs = emitWasm32ProofVcs(v128LocalWasm, "f", v128ZeroSpec.spec, null, false, { fpModel: "ieee" });
    assert.equal(v128Vcs.ok, true, v128Vcs.ok ? "" : v128Vcs.message);
    if (v128Vcs.ok) {
      const pVc = v128Vcs.vcs.find((v) => v.kind === "proof")!;
      assert.ok(pVc.smt2.includes("((_ to_fp 8 24) RNE ((_ extract 31 0) "), "lane 0 must convert exact 32-bit extract, never full 128-bit v128");
      assert.ok(pVc.smt2.includes("((_ to_fp 8 24) RNE ((_ extract 63 32) "), "lane 1 must convert exact 32-bit extract");
      assert.ok(!pVc.smt2.includes("((_ to_fp 8 24) RNE we_t0)"), "must never pass bare 128-bit v128 symbol to to_fp");
      if (avail.ok) {
        assert.equal(solveAllVcs(v128Vcs.vcs).allUnsat, true, "zero v128 local lane 0 converts cleanly to 0.0f");
      }
    }
  }

  // (b) Negative control for 64-bit -> 32-bit lane conversion:
  //     (param $x i64) (result f32): i64x2.splat; f32x4.convert_i32x4_s; f32x4.extract_lane 0
  //     For x = 0x00000001_00000000 (2^32): low 32-bit lane is 0 -> result MUST be 0.0f (`0x00000000`),
  //     and a false spec asserting `2^32` (`0x4f800000`) MUST BE REFUTED!
  const wideLaneWasm = buildWasmSingleFunc(
    [0x7e], // i64
    [0x7d], // f32
    [
      0x20, 0x00,       // local.get 0
      0xfd, 0x12,       // i64x2.splat
      0xfd, 0xfa, 0x01, // f32x4.convert_i32x4_s (250)
      0xfd, 0x1f, 0x00, // f32x4.extract_lane 0
    ],
  );
  const wideLaneTrueSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "r", sort: "f32" }],
      requires: [{ op: "eq", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: "0x100000000" } }],
      ensures: [{ op: "fp_bit_eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "f32", v: "0x00000000" } }],
    }),
    null,
  );
  const wideLaneFalseSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "int", sort: "u64" }],
      returns: [{ name: "r", sort: "f32" }],
      requires: [{ op: "eq", a: { op: "param", name: "x" }, b: { op: "lit", sort: "u64", v: "0x100000000" } }],
      // Negative control: 2^32 (0x4f800000) only matches if the full 64-bit source were converted instead of its 32-bit lane!
      ensures: [{ op: "fp_bit_eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "f32", v: "0x4f800000" } }],
    }),
    null,
  );
  assert.equal(wideLaneTrueSpec.ok, true, wideLaneTrueSpec.ok ? "" : wideLaneTrueSpec.message);
  assert.equal(wideLaneFalseSpec.ok, true, wideLaneFalseSpec.ok ? "" : wideLaneFalseSpec.message);
  if (wideLaneTrueSpec.ok && wideLaneFalseSpec.ok) {
    const trueVcs = emitWasm32ProofVcs(wideLaneWasm, "f", wideLaneTrueSpec.spec, null, false, { fpModel: "ieee" });
    const falseVcs = emitWasm32ProofVcs(wideLaneWasm, "f", wideLaneFalseSpec.spec, null, false, { fpModel: "ieee" });
    assert.equal(trueVcs.ok, true, trueVcs.ok ? "" : trueVcs.message);
    assert.equal(falseVcs.ok, true, falseVcs.ok ? "" : falseVcs.message);
    if (trueVcs.ok && falseVcs.ok && avail.ok) {
      assert.equal(solveAllVcs(trueVcs.vcs).allUnsat, true, "low 32-bit lane of 0x100000000 converts to 0.0f");
      assert.equal(solveAllVcs(falseVcs.vcs).allUnsat, false, "false 64-bit conversion spec (2^32) MUST BE REFUTED");
    }
  }

  // 4. WebAssembly float result/parameter binding strictness:
  //    An i32-returning wasm function (e.g. `i32.const 3`) must NEVER bind to an f32 or f64 result
  //    (default `ret0` or explicit hint local), and an i32 parameter must NEVER bind to an f32/f64 param!
  const i32RetThreeWasm = buildWasmSingleFunc([0x7f], [0x7f], [0x41, 0x03]); // (param i32) (result i32) -> 3
  for (const floatSort of ["f32", "f64"] as const) {
    const fakeFloatRetSpec = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "a", kind: "int", sort: "u32" }],
        returns: [{ name: "r", sort: floatSort }],
        requires: [],
        ensures: [
          {
            op: "fp_bit_eq",
            a: { op: "result", name: "r" },
            b: { op: "lit", sort: floatSort, v: floatSort === "f32" ? "0x00000001" : "0x0000000000000001" },
          },
        ],
      }),
      null,
    );
    assert.equal(fakeFloatRetSpec.ok, true);
    if (fakeFloatRetSpec.ok) {
      const vcs = emitWasm32ProofVcs(i32RetThreeWasm, "f", fakeFloatRetSpec.spec, null, false, { fpModel: "ieee" });
      assert.equal(vcs.ok, false, `i32 ret0 must refuse binding to ${floatSort} result`);
      if (!vcs.ok) assert.equal(vcs.code, "prove-invalid-bindings");

      const bindRet = buildWasmBindings(fakeFloatRetSpec.spec, null, 1, ["i32"], ["i32"]);
      assert.equal(bindRet.ok, false, `buildWasmBindings must refuse i32 ret0 -> ${floatSort}`);
      if (!bindRet.ok) assert.equal(bindRet.code, "prove-invalid-bindings");

      const parsedHints = parseProofHints(
        JSON.stringify({
          schema: "zerolang-proof-hints-v1",
          target: "wasm32",
          ret_bindings: { r: "local0" },
        }),
        fakeFloatRetSpec.spec,
      );
      assert.equal(parsedHints.ok, true, parsedHints.ok ? "" : parsedHints.message);
      if (parsedHints.ok) {
        const bindLocalRet = buildWasmBindings(fakeFloatRetSpec.spec, parsedHints.hints, 1, ["i32"], ["i32"]);
        assert.equal(bindLocalRet.ok, false, `buildWasmBindings must refuse hinted i32 local0 -> ${floatSort} return`);
        if (!bindLocalRet.ok) assert.equal(bindLocalRet.code, "prove-invalid-bindings");
      }

      const fakeFloatParamSpec = parseAndValidateSpec(
        JSON.stringify({
          schema: "zerolang-spec-v1",
          params: [{ name: "a", kind: "float", sort: floatSort }],
          returns: [{ name: "r", sort: "u32" }],
          requires: [],
          ensures: [{ op: "eq", a: { op: "result", name: "r" }, b: { op: "lit", sort: "u32", v: 3 } }],
        }),
        null,
      );
      assert.equal(fakeFloatParamSpec.ok, true);
      if (fakeFloatParamSpec.ok) {
        const bindParam = buildWasmBindings(fakeFloatParamSpec.spec, null, 1, ["i32"], ["i32"]);
        assert.equal(bindParam.ok, false, `buildWasmBindings must refuse i32 local0 -> ${floatSort} param`);
        if (!bindParam.ok) assert.equal(bindParam.code, "prove-invalid-bindings");
      }

      const okBind = buildWasmBindings(fakeFloatRetSpec.spec, null, 1, [floatSort], ["i32"]);
      assert.equal(okBind.ok, true, `buildWasmBindings must accept matching ${floatSort} ret0 -> ${floatSort}`);
    }
  }
});

test("Native IEEE float vec4f proof class: x64 shufps, arm64 vec4f_lane, and negative controls", () => {
  const avail = resolveFpTestSolver();

  // Negative schema controls for vec4f_lane
  const badLane = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "v", kind: "float", sort: "vec4f" }],
      returns: [{ name: "r", sort: "f32" }],
      requires: [],
      ensures: [{ op: "fp_bit_eq", a: { op: "result", name: "r" }, b: { op: "vec4f_lane", x: { op: "param", name: "v" }, lane: 4 } }],
    }),
    null,
  );
  assert.equal(badLane.ok, false);
  if (!badLane.ok) assert.equal(badLane.code, "spec-invalid");

  const badType = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "float", sort: "f32" }],
      returns: [{ name: "r", sort: "f32" }],
      requires: [],
      ensures: [{ op: "fp_bit_eq", a: { op: "result", name: "r" }, b: { op: "vec4f_lane", x: { op: "param", name: "x" }, lane: 0 } }],
    }),
    null,
  );
  assert.equal(badType.ok, false);
  if (!badType.ok) assert.equal(badType.code, "spec-type-error");

  // x64 shufps xmm0, xmm0, 0x00; ret (0f c6 c0 00 c3): broadcasts lane 0 across all 4 lanes
  const x64Bcast = [0x0f, 0xc6, 0xc0, 0x00, 0xc3];
  // arm64 dup v0.4s, v0.s[0]; ret (00 04 04 4e c0 03 5f d6)
  const arm64Bcast = [0x00, 0x04, 0x04, 0x4e, 0xc0, 0x03, 0x5f, 0xd6];
  const bcastSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "v", kind: "float", sort: "vec4f" }],
      returns: [{ name: "out", sort: "vec4f" }],
      requires: [],
      ensures: [0, 1, 2, 3].map((lane) => ({
        op: "fp_bit_eq",
        a: { op: "vec4f_lane", x: { op: "result", name: "out" }, lane },
        b: { op: "vec4f_lane", x: { op: "param", name: "v" }, lane: 0 },
      })),
    }),
    null,
  );
  assert.equal(bcastSpec.ok, true, bcastSpec.ok ? "" : bcastSpec.message);
  if (bcastSpec.ok) {
    const x64Vcs = emitX64ProofVcs(x64Bcast, bcastSpec.spec, null, false);
    assert.equal(x64Vcs.ok, true, x64Vcs.ok ? "" : x64Vcs.message);
    const armVcs = emitArm64ProofVcs(arm64Bcast, bcastSpec.spec, null, false);
    assert.equal(armVcs.ok, true, armVcs.ok ? "" : armVcs.message);
    if (x64Vcs.ok && armVcs.ok && avail.ok) {
      assert.equal(solveAllVcs(x64Vcs.vcs).allUnsat, true, "x64 shufps broadcast must prove all 4 lanes equal lane 0");
      assert.equal(solveAllVcs(armVcs.vcs).allUnsat, true, "arm64 dup.4s broadcast must prove all 4 lanes equal lane 0");
    }
  }

  // Negative semantic control: shufps broadcast must refute out[3] == v[3]
  const wrongLaneSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "v", kind: "float", sort: "vec4f" }],
      returns: [{ name: "out", sort: "vec4f" }],
      requires: [],
      ensures: [
        {
          op: "fp_bit_eq",
          a: { op: "vec4f_lane", x: { op: "result", name: "out" }, lane: 3 },
          b: { op: "vec4f_lane", x: { op: "param", name: "v" }, lane: 3 },
        },
      ],
    }),
    null,
  );
  assert.equal(wrongLaneSpec.ok, true);
  if (wrongLaneSpec.ok && avail.ok) {
    const wrongVcs = emitX64ProofVcs(x64Bcast, wrongLaneSpec.spec, null, false);
    assert.equal(wrongVcs.ok, true);
    if (wrongVcs.ok) {
      assert.equal(solveAllVcs(wrongVcs.vcs).allUnsat, false, "shufps 0x00 must refute out[3] == v[3]");
    }
  }
});

test("Wasm goal splitting enforces pre-allocation conjunct and premises*conjuncts budget (fail-closed)", () => {
  // Minimal valid wasm32 module exporting f(f32) -> f32 returning local.get 0
  const idF32Wasm = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x06, 0x01, 0x60, 0x01, 0x7d, 0x01, 0x7d,
    0x03, 0x02, 0x01, 0x00,
    0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,
    0x0a, 0x06, 0x01, 0x04, 0x00, 0x20, 0x00, 0x0b,
  ];
  const manyEnsures = [];
  for (let i = 0; i < 140; i++) {
    manyEnsures.push({
      op: "fp_bit_eq",
      a: { op: "result", name: "r" },
      b: { op: "param", name: "x" },
    });
  }
  const oversizedFpSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "float", sort: "f32" }],
      returns: [{ name: "r", sort: "f32" }],
      requires: [],
      ensures: manyEnsures,
    }),
    null,
  );
  assert.equal(oversizedFpSpec.ok, true, oversizedFpSpec.ok ? "" : oversizedFpSpec.message);
  if (oversizedFpSpec.ok) {
    const res = emitWasm32ProofVcs(idF32Wasm, "f", oversizedFpSpec.spec, null, false, { fpModel: "ieee" });
    assert.equal(res.ok, false, "wasm goal splitting with >128 IEEE FP conjuncts must fail closed before allocating");
    if (!res.ok) assert.equal(res.code, "prove-vc-budget");
  }

  // Also test memory-select split budget on non-FP wasm32 spec (>128 memory-select ensures)
  // Minimal wasm32 module with 1 page linear memory exporting g(i32) -> i32 returning local.get 0
  const memIdWasm = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
    0x03, 0x02, 0x01, 0x00,
    0x05, 0x03, 0x01, 0x00, 0x01,
    0x07, 0x05, 0x01, 0x01, 0x67, 0x00, 0x00,
    0x0a, 0x06, 0x01, 0x04, 0x00, 0x20, 0x00, 0x0b,
  ];
  const manyMemEnsures = [];
  for (let i = 0; i < 130; i++) {
    manyMemEnsures.push({
      op: "eq",
      a: { op: "load_u8", mem: "post", ptr: "p", off: { op: "lit", sort: "u64", v: i } },
      b: { op: "lit", sort: "u8", v: 0 },
    });
  }
  const oversizedMemSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 256, nullable: true }],
      returns: [{ name: "r", sort: "u32" }],
      requires: [{ op: "ule", a: { op: "trunc", target: "u32", x: { op: "param", name: "p" } }, b: { op: "lit", sort: "u32", v: 65000 } }],
      ensures: manyMemEnsures,
    }),
    null,
  );
  assert.equal(oversizedMemSpec.ok, true, oversizedMemSpec.ok ? "" : oversizedMemSpec.message);
  if (oversizedMemSpec.ok) {
    const res = emitWasm32ProofVcs(memIdWasm, "g", oversizedMemSpec.spec, null, false);
    assert.equal(res.ok, false, "wasm goal splitting with >128 memory-select conjuncts must fail closed before allocating");
    if (!res.ok) assert.equal(res.code, "prove-vc-budget");
  }

  // Also test premises * conjuncts line cap when conjuncts <= 128 (80 conjuncts * ~900 requires > 65,536 lines)
  const manyRequires = [];
  for (let i = 0; i < 900; i++) {
    manyRequires.push({
      op: "fp_bit_eq",
      a: { op: "param", name: "x" },
      b: { op: "param", name: "x" },
    });
  }
  const eightyEnsures = manyEnsures.slice(0, 80);
  const quadraticFpSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "x", kind: "float", sort: "f32" }],
      returns: [{ name: "r", sort: "f32" }],
      requires: manyRequires,
      ensures: eightyEnsures,
    }),
    null,
  );
  assert.equal(quadraticFpSpec.ok, true, quadraticFpSpec.ok ? "" : quadraticFpSpec.message);
  if (quadraticFpSpec.ok) {
    const res = emitWasm32ProofVcs(idF32Wasm, "f", quadraticFpSpec.spec, null, false, { fpModel: "ieee" });
    assert.equal(res.ok, false, "wasm goal splitting exceeding premises*conjuncts line budget must fail closed");
    if (!res.ok) assert.equal(res.code, "prove-vc-budget");
  }
});

test("x86-64 CVTSI2SS/CVTSI2SD memory forms size the load from srcWidth (8 bytes with REX.W, 4 bytes without)", () => {
  const avail = resolveFpTestSolver();

  const cases: readonly {
    readonly label: string;
    readonly retSort: "f32" | "f64";
    readonly bytes64: readonly number[];
    readonly bytes32: readonly number[];
  }[] = [
    {
      label: "cvtsi2ss",
      retSort: "f32",
      // f3 48 0f 2a 07 c3 = cvtsi2ss xmm0, qword ptr [rdi]; ret
      bytes64: [0xf3, 0x48, 0x0f, 0x2a, 0x07, 0xc3],
      // f3 0f 2a 07 c3    = cvtsi2ss xmm0, dword ptr [rdi]; ret
      bytes32: [0xf3, 0x0f, 0x2a, 0x07, 0xc3],
    },
    {
      label: "cvtsi2sd",
      retSort: "f64",
      // f2 48 0f 2a 07 c3 = cvtsi2sd xmm0, qword ptr [rdi]; ret
      bytes64: [0xf2, 0x48, 0x0f, 0x2a, 0x07, 0xc3],
      // f2 0f 2a 07 c3    = cvtsi2sd xmm0, dword ptr [rdi]; ret
      bytes32: [0xf2, 0x0f, 0x2a, 0x07, 0xc3],
    },
  ];

  for (const tc of cases) {
    // 1. Negative: REX.W memory form against a 4-byte buffer MUST emit an 8-byte read & bounds check (never false PROVED).
    const spec4 = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 4 }],
        returns: [{ name: "r", sort: tc.retSort }],
        requires: [],
        ensures: [{ op: "fp_is_finite", x: { op: "result", name: "r" } }],
      }),
      null,
    );
    assert.equal(spec4.ok, true, spec4.ok ? "" : spec4.message);
    if (!spec4.ok) continue;

    const vcs64On4 = emitX64ProofVcs(tc.bytes64, spec4.spec, null, false, true);
    assert.equal(vcs64On4.ok, true, vcs64On4.ok ? "" : vcs64On4.message);
    if (!vcs64On4.ok) continue;
    const memBounds64On4 = vcs64On4.vcs.find((v) => v.name.includes("mem_bounds"));
    assert.ok(memBounds64On4 !== undefined, `${tc.label} REX.W memory form must emit a memory-bounds VC`);
    assert.ok(
      memBounds64On4.smt2.includes("(bvadd s0_rdi #x0000000000000008)"),
      `${tc.label} REX.W memory form must bounds-check an 8-byte read`,
    );
    const allSmt64On4 = vcs64On4.vcs.map((v) => v.smt2).join("\n");
    assert.ok(
      allSmt64On4.includes("#x0000000000000007"),
      `${tc.label} REX.W memory form must load all 8 bytes`,
    );
    if (avail.ok) {
      const solved = solveAllVcs(vcs64On4.vcs);
      assert.equal(solved.allUnsat, false, `${tc.label} REX.W memory form on 4-byte buffer must be REFUTED, not PROVED`);
    }

    // 2. Positive: 32-bit (non-REX.W) memory form on a 4-byte buffer loads 4 bytes and proves cleanly.
    const vcs32On4 = emitX64ProofVcs(tc.bytes32, spec4.spec, null, false, true);
    assert.equal(vcs32On4.ok, true, vcs32On4.ok ? "" : vcs32On4.message);
    if (!vcs32On4.ok) continue;
    const memBounds32On4 = vcs32On4.vcs.find((v) => v.name.includes("mem_bounds"));
    assert.ok(memBounds32On4 !== undefined, `${tc.label} 32-bit memory form must emit a memory-bounds VC`);
    assert.equal(
      memBounds32On4.smt2.includes("(bvadd s0_rdi #x0000000000000008)"),
      false,
      `${tc.label} 32-bit memory form must bounds-check a 4-byte read, not 8 bytes`,
    );
    const allSmt32On4 = vcs32On4.vcs.map((v) => v.smt2).join("\n");
    assert.equal(
      allSmt32On4.includes("#x0000000000000007"),
      false,
      `${tc.label} 32-bit memory form must not load byte offset 7`,
    );
    if (avail.ok) {
      assert.equal(solveAllVcs(vcs32On4.vcs).allUnsat, true, `${tc.label} 32-bit memory form on 4-byte buffer must prove`);
    }

    // 3. Positive: REX.W memory form on an 8-byte buffer reads all 8 bytes (upper 32 bits matter: 2^32 -> 4294967296.0, NOT 0.0!).
    const expectedBits = tc.retSort === "f32" ? 0x4f800000 : "0x41f0000000000000";
    const expectedSort = tc.retSort === "f32" ? "u32" : "u64";
    const spec8 = parseAndValidateSpec(
      JSON.stringify({
        schema: "zerolang-spec-v1",
        params: [{ name: "p", kind: "ptr", elem: "u8", access: "read", fixed_span: 8 }],
        returns: [{ name: "r", sort: tc.retSort }],
        requires: [
          {
            op: "eq",
            a: { op: "load_u64", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } },
            b: { op: "lit", sort: "u64", v: 4294967296 },
          },
        ],
        ensures: [
          {
            op: "fp_bit_eq",
            a: { op: "result", name: "r" },
            b: { op: "fp_from_bv", to: tc.retSort, x: { op: "lit", sort: expectedSort, v: expectedBits } },
          },
        ],
      }),
      null,
    );
    assert.equal(spec8.ok, true, spec8.ok ? "" : spec8.message);
    if (!spec8.ok) continue;
    const vcs64On8 = emitX64ProofVcs(tc.bytes64, spec8.spec, null, false, true);
    assert.equal(vcs64On8.ok, true, vcs64On8.ok ? "" : vcs64On8.message);
    if (vcs64On8.ok) {
      const proofSmt = vcs64On8.vcs.map((v) => v.smt2).join("\n");
      assert.ok(
        proofSmt.includes("#x0000000000000007") && proofSmt.includes("(fp.to_ieee_bv ((_ to_fp "),
        `${tc.label} REX.W memory form must convert full 64-bit loaded bitvector`,
      );
      if (avail.ok) {
        assert.equal(
          solveAllVcs(vcs64On8.vcs).allUnsat,
          true,
          `${tc.label} REX.W memory form on 8-byte buffer must prove exact 64-bit conversion`,
        );
      }
    }
  }
});

test("ARM64 scalar half-precision fcvt (S->H, D->H, H->S, H->D) fails closed in symbolic FP proving while S<->D fcvt proves", () => {
  const avail = resolveFpTestSolver();

  // Spec claiming (a: f32) -> (r: f64) returns fp_to_fp(f64, a).
  // Previously `fcvt h0, s0` (ftype=0, opcode=7) fell into the ftype=0 S->D branch and was falsely accepted.
  const sToDSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "a", kind: "float", sort: "f32" }],
      returns: [{ name: "r", sort: "f64" }],
      requires: [{ op: "fp_is_finite", x: { op: "param", name: "a" } }],
      ensures: [
        {
          op: "fp_eq",
          a: { op: "result", name: "r" },
          b: { op: "fp_to_fp", to: "f64", x: { op: "param", name: "a" } },
        },
      ],
    }),
    null,
  );
  assert.equal(sToDSpec.ok, true, sToDSpec.ok ? "" : sToDSpec.message);
  if (!sToDSpec.ok) return;

  // Spec claiming (a: f64) -> (r: f32) returns fp_to_fp(f32, a).
  // Previously `fcvt h0, d0` (ftype=1, opcode=7) fell into the ftype=1 D->S branch and was falsely accepted.
  const dToSSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      params: [{ name: "a", kind: "float", sort: "f64" }],
      returns: [{ name: "r", sort: "f32" }],
      requires: [{ op: "fp_is_finite", x: { op: "param", name: "a" } }],
      ensures: [
        {
          op: "fp_eq",
          a: { op: "result", name: "r" },
          b: { op: "fp_to_fp", to: "f32", x: { op: "param", name: "a" } },
        },
      ],
    }),
    null,
  );
  assert.equal(dToSSpec.ok, true, dToSSpec.ok ? "" : dToSSpec.message);
  if (!dToSSpec.ok) return;

  // Negative: all half-precision fcvt directions and bfcvt must fail closed with prove-unmodeled-insn.
  const rejected: readonly { label: string; bytes: number[]; spec: typeof sToDSpec.spec }[] = [
    // fcvt h0, s0 (0x1e23c000); ret
    { label: "fcvt h0, s0", bytes: [0x00, 0xc0, 0x23, 0x1e, 0xc0, 0x03, 0x5f, 0xd6], spec: sToDSpec.spec },
    // fcvt h0, d0 (0x1e63c000); ret
    { label: "fcvt h0, d0", bytes: [0x00, 0xc0, 0x63, 0x1e, 0xc0, 0x03, 0x5f, 0xd6], spec: dToSSpec.spec },
    // fcvt s0, h0 (0x1ee24000); ret
    { label: "fcvt s0, h0", bytes: [0x00, 0x40, 0xe2, 0x1e, 0xc0, 0x03, 0x5f, 0xd6], spec: dToSSpec.spec },
    // fcvt d0, h0 (0x1ee2c000); ret
    { label: "fcvt d0, h0", bytes: [0x00, 0xc0, 0xe2, 0x1e, 0xc0, 0x03, 0x5f, 0xd6], spec: sToDSpec.spec },
    // bfcvt h0, s0 (0x1e634000); ret
    { label: "bfcvt h0, s0", bytes: [0x00, 0x40, 0x63, 0x1e, 0xc0, 0x03, 0x5f, 0xd6], spec: dToSSpec.spec },
  ];
  for (const tc of rejected) {
    const res = emitArm64ProofVcs(tc.bytes, tc.spec, null, false);
    assert.equal(res.ok, false, `${tc.label} must fail closed in functional FP proving`);
    if (!res.ok) {
      assert.equal(res.code, "prove-unmodeled-insn", `${tc.label}: expected prove-unmodeled-insn`);
    }
  }

  // Positive control: genuine fcvt d0, s0 (0x1e22c000) and fcvt s0, d0 (0x1e624000) still emit and prove.
  const fcvtDS = emitArm64ProofVcs([0x00, 0xc0, 0x22, 0x1e, 0xc0, 0x03, 0x5f, 0xd6], sToDSpec.spec, null, false);
  assert.equal(fcvtDS.ok, true, fcvtDS.ok ? "" : fcvtDS.message);
  if (fcvtDS.ok && avail.ok) {
    assert.equal(solveAllVcs(fcvtDS.vcs).allUnsat, true, "fcvt d0, s0 must prove");
  }
  const fcvtSD = emitArm64ProofVcs([0x00, 0x40, 0x62, 0x1e, 0xc0, 0x03, 0x5f, 0xd6], dToSSpec.spec, null, false);
  assert.equal(fcvtSD.ok, true, fcvtSD.ok ? "" : fcvtSD.message);
  if (fcvtSD.ok && avail.ok) {
    assert.equal(solveAllVcs(fcvtSD.vcs).allUnsat, true, "fcvt s0, d0 must prove");
  }
});
