import { test } from "node:test";
import assert from "node:assert/strict";

import {
  F32_NEG_ZERO,
  F32_POS_ZERO,
  F64_NEG_ZERO,
  F64_POS_ZERO,
  f32BitsFromNumber,
  f32BitsToNumber,
  f64BitsFromNumber,
  f64BitsToNumber,
  fpAdd,
  fpBitEq,
  fpCmp,
  fpConvertSort,
  fpDiv,
  fpFma,
  fpMax,
  fpMin,
  fpMul,
  fpNeg,
  fpPred,
  fpSqrt,
  fpSub,
} from "../../src/experimental/prove/fp-ieee.ts";
import {
  DEFAULT_ARM64_FP_ENV,
  DEFAULT_X64_FP_ENV,
  defaultFpEnvForTarget,
  formatFpEnvAssumptions,
  fpBitsToSmtLit,
  fpBinOpToSmt,
  fpBitEqBvToSmt,
  fpCmpToSmt,
  fpEnvCacheTag,
  fpFmaToSmt,
  fpFromBvSmt,
  fpPredToSmt,
  fpSortToSmt,
  fpToBvWitnessConstraint,
  selectFpSmtLogic,
  smtUsesFloatingPointTheory,
} from "../../src/experimental/prove/fp-smt.ts";
import { parseAndValidateSpec } from "../../src/experimental/prove/schema.ts";
import { evaluateCasesJson } from "../../src/experimental/prove/eval.ts";
import { isBitwuzlaEligible, isCvc5Eligible, resolveSolver, runSmt2 } from "../../src/experimental/prove/solver.ts";

test("P4.3a fp-ieee: exact single-round FMA catches catastrophic cancellation & double-rounding ties", () => {
  // 1. f32 catastrophic cancellation:
  //    a = 1 + 2^-23 (0x3f800001), b = 1 - 2^-23 (0x3f7ffffe -> wait: 1 - 2^-24 is 0x3f7fffff; 1 - 2^-23 is 0x3f7ffffe)
  //    Exact product: (1 + 2^-23) * (1 - 2^-23) = 1 - 2^-46.
  //    Double-rounded f32: f32(a * b) rounds to 1.0, so f32(a * b) + (-1.0) === 0.0 (WRONG!).
  //    Single-round FMA: fma(a, b, -1.0) === -2^-46 (exact: sign=1, exp=127-46=81=0x51 -> 0xa8800000).
  const a32 = { lo: 0x3f800001, hi: 0 };
  const b32 = { lo: 0x3f7ffffe, hi: 0 };
  const negOne32 = f32BitsFromNumber(-1.0);
  const fma32 = fpFma("f32", a32, b32, negOne32, "RNE");
  assert.equal(fma32.lo, 0xa8800000, "f32 single-round FMA must return exact -2^-46, not double-rounded 0.0");
  // Verify double-rounded mul + add indeed produces 0.0 (confirming FMA distinction!)
  const dbl32 = fpAdd("f32", fpMul("f32", a32, b32, "RNE"), negOne32, "RNE");
  assert.equal(dbl32.lo, 0x00000000);

  // 2. f64 catastrophic cancellation:
  //    a = 1 + 2^-52 (0x3ff00000_00000001), b = 1 + 2^-52, c = -(1 + 2^-51) (0xbff00000_00000002)
  //    Exact: (1 + 2^-52)^2 - (1 + 2^-51) = 2^-104 (exp = 1023 - 104 = 919 = 0x397 -> hi=0x39700000, lo=0).
  //    Double-rounded JS (a*b + c) gives 0.0; single-round FMA gives exact 2^-104!
  const a64 = { lo: 0x00000001, hi: 0x3ff00000 };
  const c64 = { lo: 0x00000002, hi: 0xbff00000 };
  const fma64 = fpFma("f64", a64, a64, c64, "RNE");
  assert.equal(fma64.hi, 0x39700000);
  assert.equal(fma64.lo, 0x00000000);

  // 3. Exact IEEE-754 signed-zero FMA rules across RNE vs RTN
  assert.equal(fpBitEq("f32", fpFma("f32", F32_POS_ZERO, F32_NEG_ZERO, F32_POS_ZERO, "RNE"), F32_POS_ZERO), true);
  assert.equal(fpBitEq("f32", fpFma("f32", F32_POS_ZERO, F32_NEG_ZERO, F32_POS_ZERO, "RTN"), F32_NEG_ZERO), true);
  assert.equal(fpBitEq("f32", fpFma("f32", F32_POS_ZERO, F32_NEG_ZERO, F32_NEG_ZERO, "RNE"), F32_NEG_ZERO), true);
  assert.equal(fpBitEq("f64", fpFma("f64", F64_POS_ZERO, F64_NEG_ZERO, F64_POS_ZERO, "RTN"), F64_NEG_ZERO), true);

  // 4. Special values: Inf*0 = qNaN, Inf + (-Inf) = qNaN
  const inf32 = { lo: 0x7f800000, hi: 0 };
  const negInf32 = { lo: 0xff800000, hi: 0 };
  assert.equal(fpPred("f32", fpFma("f32", inf32, F32_POS_ZERO, f32BitsFromNumber(1), "RNE"), "is_nan"), true);
  assert.equal(fpPred("f32", fpFma("f32", inf32, f32BitsFromNumber(1), negInf32, "RNE"), "is_nan"), true);

  // 5. Subnormal tininess & rounding modes (1/3 in f32: RNE vs RTZ vs RTP vs RTN)
  const one32 = f32BitsFromNumber(1);
  const three32 = f32BitsFromNumber(3);
  const divRne = fpDiv("f32", one32, three32, "RNE");
  const divRtp = fpDiv("f32", one32, three32, "RTP");
  const divRtz = fpDiv("f32", one32, three32, "RTZ");
  assert.equal(divRne.lo, 0x3eaaaaab);
  assert.equal(divRtz.lo, 0x3eaaaaaa);
  assert.equal(divRtp.lo, 0x3eaaaaab);

  // 6. Exact sqrt(2.0) in f64 (0x3ff6a09e_667f3bcd) and sqrt(-0.0) = -0.0
  const sqrt2 = fpSqrt("f64", f64BitsFromNumber(2.0), "RNE");
  assert.equal(sqrt2.hi, 0x3ff6a09e);
  assert.equal(sqrt2.lo, 0x667f3bcd);
  assert.equal(fpBitEq("f64", fpSqrt("f64", F64_NEG_ZERO, "RNE"), F64_NEG_ZERO), true);

  // 7. Overflow rounding mode distinction: MAX_F32 * 2 -> +Inf under RNE/RTP, MAX_F32 under RTZ/RTN
  const max32 = { lo: 0x7f7fffff, hi: 0 };
  const two32 = f32BitsFromNumber(2);
  assert.equal(fpMul("f32", max32, two32, "RNE").lo, 0x7f800000);
  assert.equal(fpMul("f32", max32, two32, "RTZ").lo, 0x7f7fffff);
  assert.equal(fpMul("f32", max32, two32, "RTN").lo, 0x7f7fffff);

  // 8. Predicates, comparisons, min/max, conversions
  assert.equal(fpCmp("f32", F32_POS_ZERO, F32_NEG_ZERO, "fp_eq"), true);
  assert.equal(fpCmp("f32", F32_POS_ZERO, F32_NEG_ZERO, "fp_bit_eq"), false);
  assert.equal(fpBitEq("f32", fpMin("f32", F32_POS_ZERO, F32_NEG_ZERO), F32_NEG_ZERO), true);
  assert.equal(fpBitEq("f32", fpMax("f32", F32_POS_ZERO, F32_NEG_ZERO), F32_POS_ZERO), true);
  assert.equal(fpPred("f32", { lo: 0x00000001, hi: 0 }, "is_subnormal"), true);
  assert.equal(fpPred("f32", { lo: 0x00000001, hi: 0 }, "is_finite"), true);
  assert.equal(f32BitsToNumber(fpConvertSort("f64", "f32", f64BitsFromNumber(3.5), "RNE")), 3.5);
  assert.equal(f64BitsToNumber(fpSub("f64", f64BitsFromNumber(5.25), fpNeg("f64", f64BitsFromNumber(1.75)), "RNE")), 7.0);
});

test("P4.3a schema + eval: parses f32/f64 sorts, fp_fma, fp_env assumptions, and refuses FTZ/DAZ", () => {
  const specJson = JSON.stringify({
    schema: "zerolang-spec-v1",
    fp_env: {
      register: "MXCSR",
      rounding_mode: "RNE",
      flush_to_zero: false,
      denormals_are_zero: false,
      exceptions_masked: true,
    },
    params: [
      { name: "a", kind: "float", sort: "f32" },
      { name: "b", kind: "float", sort: "f32" },
      { name: "c", kind: "float", sort: "f32" },
    ],
    returns: [{ name: "out", sort: "f32" }],
    requires: [
      { op: "fp_is_finite", x: { op: "param", name: "a" } },
      { op: "fp_is_finite", x: { op: "param", name: "b" } },
      { op: "fp_is_finite", x: { op: "param", name: "c" } },
    ],
    ensures: [
      {
        op: "fp_bit_eq",
        a: { op: "result", name: "out" },
        b: {
          op: "fp_fma",
          rm: "RNE",
          a: { op: "param", name: "a" },
          b: { op: "param", name: "b" },
          c: { op: "param", name: "c" },
        },
      },
    ],
  });

  const parsed = parseAndValidateSpec(specJson, null);
  assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.message);
  if (!parsed.ok) return;
  assert.equal(parsed.spec.fpEnv?.register, "MXCSR");

  // Concrete evaluation passes on exact single-round FMA witness (0xa8800000) and fails on double-rounded 0x00000000!
  const passSuite = JSON.stringify({
    cases: [
      {
        name: "fma_catastrophic_cancellation_exact",
        inputs: { a: "0x3f800001", b: "0x3f7ffffe", c: -1.0 },
        expected: { out: "0xa8800000" },
      },
    ],
  });
  const passRep = evaluateCasesJson(parsed.spec, passSuite);
  assert.equal(passRep.ok, true, passRep.message);
  assert.equal(passRep.passed, 1);

  const failSuite = JSON.stringify({
    cases: [
      {
        name: "double_rounded_zero_rejected",
        inputs: { a: "0x3f800001", b: "0x3f7ffffe", c: -1.0 },
        expected: { out: "0x00000000" },
      },
    ],
  });
  const failRep = evaluateCasesJson(parsed.spec, failSuite);
  assert.equal(failRep.ok, false);
  assert.equal(failRep.failed, 1);

  // Negative: FTZ=true or DAZ=true fails closed at schema validation!
  const ftzSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      fp_env: { register: "MXCSR", rounding_mode: "RNE", flush_to_zero: true },
      params: [{ name: "a", kind: "float", sort: "f32" }],
      returns: [{ name: "r", sort: "f32" }],
      requires: [],
      ensures: [{ op: "fp_bit_eq", a: { op: "result", name: "r" }, b: { op: "param", name: "a" } }],
    }),
    null,
  );
  assert.equal(ftzSpec.ok, false);
  if (!ftzSpec.ok) assert.equal(ftzSpec.code, "spec-unsupported-fp-env");

  // Negative: exceptions_masked=false fails closed — FP lowering only models masked exceptions
  // and never emits the trap/fault obligations an unmasked environment would require.
  const unmaskedSpec = parseAndValidateSpec(
    JSON.stringify({
      schema: "zerolang-spec-v1",
      fp_env: { register: "MXCSR", rounding_mode: "RNE", exceptions_masked: false },
      params: [{ name: "a", kind: "float", sort: "f32" }],
      returns: [{ name: "r", sort: "f32" }],
      requires: [],
      ensures: [{ op: "fp_bit_eq", a: { op: "result", name: "r" }, b: { op: "param", name: "a" } }],
    }),
    null,
  );
  assert.equal(unmaskedSpec.ok, false);
  if (!unmaskedSpec.ok) assert.equal(unmaskedSpec.code, "spec-unsupported-fp-env");

  // Environment assumption helpers & cache tags differ across MXCSR vs FPCR vs rounding modes
  assert.deepEqual(defaultFpEnvForTarget("linux-x86_64"), DEFAULT_X64_FP_ENV);
  assert.deepEqual(defaultFpEnvForTarget("linux-aarch64"), DEFAULT_ARM64_FP_ENV);
  assert.ok(formatFpEnvAssumptions(DEFAULT_X64_FP_ENV).some((s) => s.includes("MXCSR")));
  assert.ok(formatFpEnvAssumptions(DEFAULT_ARM64_FP_ENV).some((s) => s.includes("FPCR")));
  assert.notEqual(
    fpEnvCacheTag(DEFAULT_X64_FP_ENV),
    fpEnvCacheTag({ ...DEFAULT_X64_FP_ENV, rounding_mode: "RTZ" }),
  );
});

test("P4.3a fp-smt + solver routing: standard QF_BVFP witness is eligible for z3, bitwuzla, and cvc5 and proves exact FMA", async () => {
  const aLit = fpBitsToSmtLit("f32", 0x3f800001, 0);
  const bLit = fpBitsToSmtLit("f32", 0x3f7ffffe, 0);
  const cLit = fpBitsToSmtLit("f32", 0xbf800000, 0);

  const smtBody = [
    `(declare-const a ${fpSortToSmt("f32")})`,
    `(declare-const b ${fpSortToSmt("f32")})`,
    `(declare-const c ${fpSortToSmt("f32")})`,
    `(declare-const w (_ BitVec 32))`,
    `(assert (= a ${aLit}))`,
    `(assert (= b ${bLit}))`,
    `(assert (= c ${cLit}))`,
    `(assert ${fpToBvWitnessConstraint("f32", "w", fpFmaToSmt("a", "b", "c", "RNE"))})`,
    `(assert (not ${fpBitEqBvToSmt("w", "#xa8800000")}))`,
    `(check-sat)`,
  ].join("\n");
  const logic = selectFpSmtLogic(smtBody);
  assert.equal(logic, "QF_BVFP");
  const smt2 = `(set-logic ${logic})\n${smtBody}\n`;

  assert.equal(smtUsesFloatingPointTheory(smt2), true);
  assert.equal(isBitwuzlaEligible(smt2), true, "standard to_fp witness QF_BVFP query must be Bitwuzla-eligible");
  assert.equal(isCvc5Eligible(smt2), true, "standard to_fp witness QF_BVFP query must be cvc5-eligible");

  // Legacy Z3 extension `fp.to_ieee_bv` must still route away from Bitwuzla and cvc5.
  const legacyZ3OnlySmt = `(set-logic QF_BVFP)\n(declare-const a Float32)\n(assert (= (fp.to_ieee_bv a) #x00000000))\n(check-sat)\n`;
  assert.equal(isBitwuzlaEligible(legacyZ3OnlySmt), false, "fp.to_ieee_bv is a Z3 extension and must route away from Bitwuzla");
  assert.equal(isCvc5Eligible(legacyZ3OnlySmt), false, "fp.to_ieee_bv is a Z3 extension and must route away from cvc5");

  assert.equal(fpFromBvSmt("f32", "x"), "((_ to_fp 8 24) x)");
  assert.equal(fpBinOpToSmt("fp_add", "a", "b", "RTZ"), "(fp.add RTZ a b)");
  assert.equal(fpPredToSmt("is_finite", "a"), "(and (not (fp.isNaN a)) (not (fp.isInfinite a)))");

  // Live solver verification across all installed solvers (z3, bitwuzla, cvc5)!
  for (const s of ["z3", "bitwuzla", "cvc5"] as const) {
    const info = resolveSolver(s);
    if (info.ok) {
      const res = runSmt2(s, smt2, 5000);
      assert.equal(res.status, "unsat", `${s}: expected unsat proving exact single-round FMA, got ${res.status}: ${res.detail}`);
    }
  }

  // PR #1060 review regressions:
  // 1. fpToBvWitnessConstraint binds witness `w` via standard SMT-LIB2 `(= ((_ to_fp eb sb) w) x)`
  const witnessCstr = fpToBvWitnessConstraint("f32", "w_bv", "x");
  assert.equal(witnessCstr, "(= ((_ to_fp 8 24) w_bv) x)");

  // 2. fp_min / fp_max propagate NaN and order -0.0 < +0.0 identically to fpMin / fpMax
  const minExpr = fpBinOpToSmt("fp_min", "a", "b");
  const maxExpr = fpBinOpToSmt("fp_max", "a", "b");
  assert.ok(minExpr.includes("(fp.isNaN a)") && minExpr.includes("(fp.isNegative a)"));
  assert.ok(maxExpr.includes("(fp.isNaN a)") && maxExpr.includes("(fp.isPositive a)"));

  // 3. fp_bit_eq lowers exclusively over raw bit-vectors via fpBitEqBvToSmt (true for identical NaNs, false for distinct NaNs)
  assert.equal(fpCmpToSmt("fp_eq", "a", "b"), "(fp.eq a b)");
  assert.equal(fpBitEqBvToSmt("a_bv", "b_bv"), "(= a_bv b_bv)");

  // Verify all 3 review regressions against every installed SMT solver!
  const posZero = fpBitsToSmtLit("f32", 0x00000000, 0);
  const negZero = fpBitsToSmtLit("f32", 0x80000000, 0);
  const nan1 = fpBitsToSmtLit("f32", 0x7fc00001, 0);
  const one = fpBitsToSmtLit("f32", 0x3f800000, 0);
  const regSmt = [
    "(set-logic QF_BVFP)",
    "(declare-const w_bv (_ BitVec 32))",
    `(declare-const x ${fpSortToSmt("f32")})`,
    `(assert (= x ${one}))`,
    `(assert ${fpToBvWitnessConstraint("f32", "w_bv", "x")})`,
    // Check non-NaN witness equals #x3f800000
    `(assert (or`,
    `  (not (= w_bv #x3f800000))`,
    // Check fp_min(+0.0, -0.0) is -0.0 and fp_max(+0.0, -0.0) is +0.0
    `  (not (= ${fpBinOpToSmt("fp_min", posZero, negZero)} ${negZero}))`,
    `  (not (= ${fpBinOpToSmt("fp_max", posZero, negZero)} ${posZero}))`,
    // Check fp_min(NaN, 1.0) and fp_max(1.0, NaN) are NaN
    `  (not (fp.isNaN ${fpBinOpToSmt("fp_min", nan1, one)}))`,
    `  (not (fp.isNaN ${fpBinOpToSmt("fp_max", one, nan1)}))`,
    // Check raw-BV bit equality: identical NaN bits compare true, distinct NaN bits compare false
    `  (not ${fpBitEqBvToSmt("#x7fc00001", "#x7fc00001")})`,
    `  ${fpBitEqBvToSmt("#x7fc00001", "#x7fc00002")}`,
    `))`,
    "(check-sat)",
  ].join("\n");
  for (const s of ["z3", "bitwuzla", "cvc5"] as const) {
    const info = resolveSolver(s);
    if (info.ok) {
      const r = runSmt2(s, regSmt, 5000);
      assert.equal(r.status, "unsat", `${s}: PR #1060 SMT review regressions failed: ${r.status} ${r.detail}`);
    }
  }
});
