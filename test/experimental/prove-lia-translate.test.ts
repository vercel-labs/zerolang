/**
 * Focused Speed step 2 tests for Gate 0-checked BV concat simplification and
 * `QF_AUFBV -> QF_AUFLIA` lowering (`lia-translate.ts`, `reduction-check.ts`, `solver.ts`).
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { test } from "node:test";

import {
  checkBvToAufliaTranslation,
  checkConcatExtractSimplification,
  sha256Smt,
  simplifyBvConcatExtracts,
  solveVcBatchWithEvidenceAsync,
  tryCheckedLowerQfBvToQfAuflia,
  tryLowerQfBvToQfAuflia,
  type SolvedQueryRecord,
} from "../../src/experimental/prove/index.ts";

const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
const REQUIRE_Z3 = process.env["ZERO_REQUIRE_Z3"] === "1";

test("simplifyBvConcatExtracts + checkConcatExtractSimplification eliminate dead byte concats and fail closed on forged rewrites", () => {
  const orig = [
    "(set-logic QF_ABV)",
    "(set-option :produce-models false)",
    "(declare-const p (_ BitVec 64))",
    "(declare-const dst (_ BitVec 64))",
    "(declare-const m0 (Array (_ BitVec 64) (_ BitVec 8)))",
    "(declare-const m1 (Array (_ BitVec 64) (_ BitVec 8)))",
    "(declare-const t0 (_ BitVec 64))",
    "(assert (= t0 (concat (concat (concat (concat (concat (concat (concat (select m0 (bvadd p #x0000000000000007)) (select m0 (bvadd p #x0000000000000006))) (select m0 (bvadd p #x0000000000000005))) (select m0 (bvadd p #x0000000000000004))) (select m0 (bvadd p #x0000000000000003))) (select m0 (bvadd p #x0000000000000002))) (select m0 (bvadd p #x0000000000000001))) (select m0 p))))",
    "(assert (= m1 (store (store m0 dst ((_ extract 7 0) t0)) (bvadd dst #x0000000000000001) ((_ extract 15 8) t0))))",
    "(assert (= (bvshl p (bvand #x0000000000000008 #x000000000000003f)) #x0000000000000000))",
    "(assert (not (= (select m1 (bvadd dst #x0000000000000001)) (select m0 (bvadd p #x0000000000000001)))))",
    "(check-sat)",
  ].join("\n");

  const simp = simplifyBvConcatExtracts(orig);
  assert.ok(!simp.includes("concat"), "dead concat temporary should be eliminated");
  assert.ok(!simp.includes("t0"), "dead temp declaration and uses should be eliminated");
  assert.ok(simp.includes("(bvshl p #x0000000000000008)"), "literal bvand should fold to #x...08");

  const chk = checkConcatExtractSimplification(orig, simp);
  assert.equal(chk.ok, true);
  if (chk.ok) {
    assert.equal(chk.eliminatedVars, 1);
    assert.equal(chk.rewrittenAssertions, 2);
  }

  // Negative 1: wrong lane substituted (`p` instead of `bvadd p 1`) MUST fail
  const badLane = simp.replace(
    "(store (store m0 dst (select m0 p)) (bvadd dst #x0000000000000001) (select m0 (bvadd p #x0000000000000001)))",
    "(store (store m0 dst (select m0 p)) (bvadd dst #x0000000000000001) (select m0 p))",
  );
  const chkBadLane = checkConcatExtractSimplification(orig, badLane);
  assert.equal(chkBadLane.ok, false);
  if (!chkBadLane.ok) assert.equal(chkBadLane.code, "simplify-unchecked-assertion");

  // Negative 2: extra forged `(assert false)` MUST fail
  const badExtra = simp.replace("(check-sat)", "(assert false)\n(check-sat)");
  const chkBadExtra = checkConcatExtractSimplification(orig, badExtra);
  assert.equal(chkBadExtra.ok, false);
  if (!chkBadExtra.ok) assert.equal(chkBadExtra.code, "simplify-unchecked-assertion");

  // Negative 3: dropping a declaration (`dst`) that is still referenced MUST fail
  const badDrop = orig.replace("(declare-const dst (_ BitVec 64))\n", "");
  const chkBadDrop = checkConcatExtractSimplification(orig, badDrop);
  assert.equal(chkBadDrop.ok, false);
  if (!chkBadDrop.ok) assert.equal(chkBadDrop.code, "simplify-dangling-ref");
});

test("tryLowerQfBvToQfAuflia + checkBvToAufliaTranslation accept extended linear BV ops and fail closed on unsound rewrites", () => {
  const bv = [
    "(set-logic QF_AUFBV)",
    "(set-option :produce-models false)",
    "(declare-const p (_ BitVec 64))",
    "(declare-const n (_ BitVec 32))",
    "(declare-const b (_ BitVec 8))",
    "(declare-const mem (Array (_ BitVec 64) (_ BitVec 8)))",
    "(declare-fun fold_0 ((_ BitVec 64)) (_ BitVec 64))",
    "(assert (bvuge (bvadd p ((_ zero_extend 32) n)) p))",
    "(assert (= (bvand p #x000000000000000f) #x0000000000000000))",
    "(assert (= (bvshl (fold_0 p) #x0000000000000008) (bvmul (fold_0 p) #x0000000000000100)))",
    "(assert (= ((_ extract 7 0) (bvor n #x00000001)) b))",
    "(assert (= (select mem p) b))",
    "(check-sat)",
  ].join("\n");

  const lia = tryLowerQfBvToQfAuflia(bv);
  assert.ok(lia !== null, "extended linear BV query should lower cleanly");
  const chk = checkBvToAufliaTranslation(bv, lia as string);
  assert.equal(chk.ok, true);
  if (chk.ok) {
    assert.equal(chk.sourceAssertions, 5);
    assert.equal(chk.translatedAssertions, 5);
    assert.ok(chk.rangeAssertions >= 4);
  }

  // Negative 1: raw `+` instead of `uadd64` MUST fail
  const badPlus = (lia as string).replace("(uadd64 p n)", "(+ p n)");
  const chkBadPlus = checkBvToAufliaTranslation(bv, badPlus);
  assert.equal(chkBadPlus.ok, false);
  if (!chkBadPlus.ok) assert.equal(chkBadPlus.code, "translation-unchecked-assertion");

  // Negative 2: tampered `uadd64` helper dropping wraparound MUST fail
  const badHelper = (lia as string).replace(
    "(ite (< (+ a b) M64) (+ a b) (- (+ a b) M64))",
    "(+ a b)",
  );
  const chkBadHelper = checkBvToAufliaTranslation(bv, badHelper);
  assert.equal(chkBadHelper.ok, false);
  if (!chkBadHelper.ok) assert.equal(chkBadHelper.code, "translation-helper-mismatch");

  // Negative 3: tightened range bound `(< p 256)` on a 64-bit var MUST fail
  const badRange = (lia as string).replace("(< p M64)", "(< p 256)");
  const chkBadRange = checkBvToAufliaTranslation(bv, badRange);
  assert.equal(chkBadRange.ok, false);
  if (!chkBadRange.ok) assert.equal(chkBadRange.code, "translation-unchecked-assertion");

  // Negative 4: non-power-of-two `bvand` mask (#x0000000000000005) declines cleanly
  const nonMask = [
    "(set-logic QF_BV)",
    "(declare-const x (_ BitVec 64))",
    "(assert (= (bvand x #x0000000000000005) #x0000000000000000))",
    "(check-sat)",
  ].join("\n");
  assert.equal(tryCheckedLowerQfBvToQfAuflia(nonMask), null);

  // Negative 5: quantified query declines cleanly
  const quant = [
    "(set-logic AUFBV)",
    "(declare-const x (_ BitVec 64))",
    "(assert (forall ((y (_ BitVec 64))) (= (bvadd x y) (bvadd y x))))",
    "(check-sat)",
  ].join("\n");
  assert.equal(tryCheckedLowerQfBvToQfAuflia(quant), null);
});

test("tryLowerQfBvToQfAuflia + checkBvToAufliaTranslation support u16 and u65 and fail closed on tampered helpers, bounds, and invalid widths", async () => {
  const b65One = "#b" + "0".repeat(64) + "1";
  const b65Mask15 = "#b" + "0".repeat(61) + "1111";
  const b65Shift1 = "#b" + "0".repeat(64) + "1";
  const bv = [
    "(set-logic QF_AUFBV)",
    "(set-option :produce-models false)",
    "(declare-const p (_ BitVec 64))",
    "(declare-const n (_ BitVec 64))",
    "(declare-const w (_ BitVec 16))",
    "(declare-const w2 (_ BitVec 16))",
    "(declare-const s65 (_ BitVec 65))",
    "(declare-const b (_ BitVec 8))",
    "(declare-const mem16 (Array (_ BitVec 64) (_ BitVec 16)))",
    // u16 arithmetic, masks, shifts, extracts, zero_extend, concat, array select, indexed literal
    "(assert (= (bvadd w #x0001) w2))",
    "(assert (= (bvsub w2 (_ bv1 16)) w))",
    "(assert (= (bvand w #x000f) ((_ zero_extend 8) (bvand b #x0f))))",
    "(assert (= (bvand w #xfff0) (bvshl (bvlshr w #x0004) #x0004)))",
    "(assert (= (bvmul w #x0003) (bvadd w (bvshl w #x0001))))",
    "(assert (= (bvor w #x0001) (bvor #x0001 w)))",
    "(assert (= ((_ extract 15 0) p) (select mem16 p)))",
    "(assert (= (concat b b) w))",
    "(assert (bvule ((_ zero_extend 48) w) p))",
    // u65 arithmetic, zero_extend 1, u65ToSmt (concat #b0/#b1 #x...), indexed literal (_ bv1 65), 65-bit binary literal
    `(assert (= s65 (bvadd ((_ zero_extend 1) p) ((_ zero_extend 1) n))))`,
    "(assert (bvule s65 (concat #b1 #x0000000000000000)))",
    "(assert (bvuge s65 (concat #b0 #x0000000000000000)))",
    `(assert (= (bvsub (bvadd s65 (_ bv1 65)) ${b65One}) s65))`,
    `(assert (= (bvand s65 ${b65Mask15}) (bvand ${b65Mask15} s65)))`,
    `(assert (= (bvshl s65 ${b65Shift1}) (bvmul s65 (_ bv2 65))))`,
    "(assert (= ((_ extract 15 0) s65) ((_ extract 15 0) (bvadd p n))))",
    "(check-sat)",
  ].join("\n");

  const lia = tryLowerQfBvToQfAuflia(bv);
  assert.ok(lia !== null, "u16/u65 linear BV query should lower cleanly");
  assert.ok(lia.includes("(define-fun M16 () Int 65536)"), "should emit M16 helper");
  assert.ok(lia.includes("(define-fun uadd16 "), "should emit uadd16 helper");
  assert.ok(lia.includes("(define-fun usub16 "), "should emit usub16 helper");
  assert.ok(lia.includes("(define-fun M65 () Int 36893488147419103232)"), "should emit M65 helper");
  assert.ok(lia.includes("(define-fun uadd65 "), "should emit uadd65 helper");
  assert.ok(lia.includes("(define-fun usub65 "), "should emit usub65 helper");

  const chk = checkBvToAufliaTranslation(bv, lia);
  assert.equal(chk.ok, true, chk.ok ? "" : `${chk.code}: ${chk.message}`);

  // Negative 1: tampered M16 modulus (65535 instead of 65536) MUST fail
  const badM16 = lia.replace("(define-fun M16 () Int 65536)", "(define-fun M16 () Int 65535)");
  const chkBadM16 = checkBvToAufliaTranslation(bv, badM16);
  assert.equal(chkBadM16.ok, false);
  if (!chkBadM16.ok) assert.equal(chkBadM16.code, "translation-helper-mismatch");

  // Negative 2: tampered M65 modulus (2^64 instead of 2^65) MUST fail
  const badM65 = lia.replace(
    "(define-fun M65 () Int 36893488147419103232)",
    "(define-fun M65 () Int 18446744073709551616)",
  );
  const chkBadM65 = checkBvToAufliaTranslation(bv, badM65);
  assert.equal(chkBadM65.ok, false);
  if (!chkBadM65.ok) assert.equal(chkBadM65.code, "translation-helper-mismatch");

  // Negative 3: tampered uadd65 helper dropping wraparound MUST fail
  const badUadd65 = lia.replace(
    "(define-fun uadd65 ((a Int) (b Int)) Int (ite (< (+ a b) M65) (+ a b) (- (+ a b) M65)))",
    "(define-fun uadd65 ((a Int) (b Int)) Int (+ a b))",
  );
  const chkBadUadd65 = checkBvToAufliaTranslation(bv, badUadd65);
  assert.equal(chkBadUadd65.ok, false);
  if (!chkBadUadd65.ok) assert.equal(chkBadUadd65.code, "translation-helper-mismatch");

  // Negative 4: tightened range bound (< w M8) on a 16-bit var MUST fail
  const badRange16 = lia.replace("(< w M16)", "(< w 256)");
  const chkBadRange16 = checkBvToAufliaTranslation(bv, badRange16);
  assert.equal(chkBadRange16.ok, false);
  if (!chkBadRange16.ok) assert.equal(chkBadRange16.code, "translation-unchecked-assertion");

  // Negative 5: tightened range bound (< s65 M64) on a 65-bit var MUST fail
  const badRange65 = lia.replace("(< s65 M65)", "(< s65 M64)");
  const chkBadRange65 = checkBvToAufliaTranslation(bv, badRange65);
  assert.equal(chkBadRange65.ok, false);
  if (!chkBadRange65.ok) assert.equal(chkBadRange65.code, "translation-unchecked-assertion");

  // Negative 6: out-of-range indexed literal (_ bv65536 16) and (_ bv36893488147419103232 65) MUST decline
  const oobLit16 = [
    "(set-logic QF_BV)",
    "(declare-const w (_ BitVec 16))",
    "(assert (= w (_ bv65536 16)))",
    "(check-sat)",
  ].join("\n");
  assert.equal(tryCheckedLowerQfBvToQfAuflia(oobLit16), null);

  const oobLit65 = [
    "(set-logic QF_BV)",
    "(declare-const s (_ BitVec 65))",
    "(assert (= s (_ bv36893488147419103232 65)))",
    "(check-sat)",
  ].join("\n");
  assert.equal(tryCheckedLowerQfBvToQfAuflia(oobLit65), null);

  // Negative 7: unsupported widths (bv17, bv66, bv128) still decline cleanly
  for (const badW of [17, 66, 128]) {
    const q = [
      "(set-logic QF_BV)",
      `(declare-const x (_ BitVec ${String(badW)}))`,
      "(assert (= x x))",
      "(check-sat)",
    ].join("\n");
    assert.equal(tryCheckedLowerQfBvToQfAuflia(q), null, `bv${String(badW)} must decline`);
  }

  if (!HAS_Z3) {
    assert.equal(REQUIRE_Z3, false, "ZERO_REQUIRE_Z3=1 set but z3 missing");
    return;
  }

  // Live Z3 positive: valid u16 + u65 overflow-free pointer+len proof VC discharges via lia_fastpath
  const validU16U65Vc = [
    "(set-logic QF_BV)",
    "(set-option :produce-models false)",
    "(declare-const p (_ BitVec 64))",
    "(declare-const n (_ BitVec 16))",
    "(assert (bvule p #xffffffffffff0000))",
    "(assert (not (bvule (bvadd ((_ zero_extend 1) p) ((_ zero_extend 49) n)) (concat #b1 #x0000000000000000))))",
    "(check-sat)",
  ].join("\n");
  const sinkValid: SolvedQueryRecord[] = [];
  const resValid = await solveVcBatchWithEvidenceAsync({
    solver: "z3",
    solverMode: "single",
    vcs: [{ name: "vc_u16_u65_bounds", kind: "proof", smt2: validU16U65Vc, sha256: sha256Smt(validU16U65Vc) }],
    timeoutMs: 5_000,
    evidenceSink: sinkValid,
  });
  assert.equal(resValid.ok, true);
  assert.equal(resValid.verdict, "PROVED");
  assert.equal(sinkValid[0]?.role, "lia_fastpath");
  assert.equal(sinkValid[0]?.reduction_checked, true);

  // Live Z3 negative: false u16 wraparound claim (bvugt (bvadd x #x0001) x) MUST refute (never false PROVED)
  const falseU16Wrap = [
    "(set-logic QF_BV)",
    "(set-option :produce-models false)",
    "(declare-const x (_ BitVec 16))",
    "(assert (not (bvugt (bvadd x #x0001) x)))",
    "(check-sat)",
  ].join("\n");
  const resFalse16 = await solveVcBatchWithEvidenceAsync({
    solver: "z3",
    solverMode: "single",
    vcs: [{ name: "vc_u16_wrap_false", kind: "proof", smt2: falseU16Wrap, sha256: sha256Smt(falseU16Wrap) }],
    timeoutMs: 5_000,
    evidenceSink: [],
  });
  assert.equal(resFalse16.ok, false);
  assert.equal(resFalse16.verdict, "REFUTED");

  // Live Z3 negative: false u65 wraparound claim MUST refute (never false PROVED)
  const falseU65Wrap = [
    "(set-logic QF_BV)",
    "(set-option :produce-models false)",
    "(declare-const s (_ BitVec 65))",
    "(assert (not (bvugt (bvadd s (_ bv1 65)) s)))",
    "(check-sat)",
  ].join("\n");
  const resFalse65 = await solveVcBatchWithEvidenceAsync({
    solver: "z3",
    solverMode: "single",
    vcs: [{ name: "vc_u65_wrap_false", kind: "proof", smt2: falseU65Wrap, sha256: sha256Smt(falseU65Wrap) }],
    timeoutMs: 5_000,
    evidenceSink: [],
  });
  assert.equal(resFalse65.ok, false);
  assert.equal(resFalse65.verdict, "REFUTED");
});

test("live Z3 integration: Gate 0-checked LIA fast path discharges unsat proof VCs and falls back to BV on sat refutations", async () => {
  if (!HAS_Z3) {
    assert.equal(REQUIRE_Z3, false, "ZERO_REQUIRE_Z3=1 set but z3 missing");
    return;
  }

  // 1. Valid proof VC with dead 8-byte concat + extract + bv32 zero_extend + power-of-2 mask
  const validVc = [
    "(set-logic QF_ABV)",
    "(set-option :produce-models false)",
    "(declare-const p (_ BitVec 64))",
    "(declare-const n (_ BitVec 32))",
    "(declare-const m0 (Array (_ BitVec 64) (_ BitVec 8)))",
    "(declare-const m1 (Array (_ BitVec 64) (_ BitVec 8)))",
    "(declare-const t0 (_ BitVec 64))",
    "(assert (bvuge (bvadd p ((_ zero_extend 32) n)) p))",
    "(assert (bvuge n #x00000008))",
    "(assert (= (bvand p #x000000000000000f) #x0000000000000000))",
    "(assert (= t0 (concat (concat (concat (concat (concat (concat (concat (select m0 (bvadd p #x0000000000000007)) (select m0 (bvadd p #x0000000000000006))) (select m0 (bvadd p #x0000000000000005))) (select m0 (bvadd p #x0000000000000004))) (select m0 (bvadd p #x0000000000000003))) (select m0 (bvadd p #x0000000000000002))) (select m0 (bvadd p #x0000000000000001))) (select m0 p))))",
    "(assert (= m1 (store m0 (bvadd p #x0000000000000001) ((_ extract 15 8) t0))))",
    "(assert (not (= (select m1 (bvadd p #x0000000000000001)) (select m0 (bvadd p #x0000000000000001)))))",
    "(check-sat)",
  ].join("\n");

  const sinkOk: SolvedQueryRecord[] = [];
  const resOk = await solveVcBatchWithEvidenceAsync({
    solver: "z3",
    solverMode: "single",
    vcs: [{ name: "vc_concat_mask", kind: "proof", smt2: validVc, sha256: sha256Smt(validVc) }],
    timeoutMs: 5_000,
    evidenceSink: sinkOk,
  });
  assert.equal(resOk.ok, true);
  assert.equal(resOk.verdict, "PROVED");
  assert.equal(sinkOk.length, 1);
  assert.equal(sinkOk[0]?.role, "lia_fastpath");
  assert.equal(sinkOk[0]?.reduction_checked, true);
  assert.equal(sinkOk[0]?.status, "unsat");

  // 2. False proof VC: LIA returns sat -> MUST fall back to original BV and report REFUTED
  const falseVc = [
    "(set-logic QF_BV)",
    "(set-option :produce-models false)",
    "(declare-const x (_ BitVec 64))",
    "(assert (bvult x #x0000000000000010))",
    "(assert (not (bvult x #x0000000000000008)))",
    "(check-sat)",
  ].join("\n");
  const sinkRef: SolvedQueryRecord[] = [];
  const resRef = await solveVcBatchWithEvidenceAsync({
    solver: "z3",
    solverMode: "single",
    vcs: [{ name: "vc_false", kind: "proof", smt2: falseVc, sha256: sha256Smt(falseVc) }],
    timeoutMs: 5_000,
    evidenceSink: sinkRef,
  });
  assert.equal(resRef.ok, false);
  assert.equal(resRef.verdict, "REFUTED");
  assert.equal(sinkRef.length, 2);
  assert.equal(sinkRef[0]?.role, "lia_fastpath");
  assert.equal(sinkRef[0]?.status, "sat");
  assert.equal(sinkRef[1]?.role, "original");
  assert.equal(sinkRef[1]?.status, "sat");

  // 3. PR #694 review regression (PRRT_kwDOSejWrM7HLzNe):
  // Substituting a concat byte beneath a `let` that shadows that byte's free symbol MUST NOT
  // capture the shadowed symbol or turn a SAT proof VC into a false PROVED.
  const letCaptureVc = [
    "(set-logic QF_BV)",
    "(set-option :produce-models false)",
    "(declare-const x (_ BitVec 8))",
    "(declare-const t0 (_ BitVec 16))",
    "(assert (= t0 (concat x #x00)))",
    "(assert (let ((x #xff)) (= ((_ extract 15 8) t0) #x00)))",
    "(check-sat)",
  ].join("\n");
  const simpCapture = simplifyBvConcatExtracts(letCaptureVc);
  assert.ok(simpCapture.includes("((_ extract 15 8) t0)"), "must not capture-substitute concat byte under shadowing let");
  assert.equal(checkConcatExtractSimplification(letCaptureVc, simpCapture).ok, true);
  // A forged rewrite that performed the capturing substitution MUST fail the independent checker.
  const forgedCapture = [
    "(set-logic QF_BV)",
    "(set-option :produce-models false)",
    "(declare-const x (_ BitVec 8))",
    "(assert (let ((x #xff)) (= x #x00)))",
    "(check-sat)",
  ].join("\n");
  assert.equal(checkConcatExtractSimplification(letCaptureVc, forgedCapture).ok, false);
  const resCapture = await solveVcBatchWithEvidenceAsync({
    solver: "z3",
    solverMode: "single",
    vcs: [{ name: "vc_let_capture", kind: "proof", smt2: letCaptureVc, sha256: sha256Smt(letCaptureVc) }],
    timeoutMs: 5_000,
    evidenceSink: [],
  });
  assert.equal(resCapture.ok, false);
  assert.equal(resCapture.verdict, "REFUTED");

  // 4. PR #694 review regression (PRRT_kwDOSejWrM7HLzNm):
  // Range bounds for `(select m x)` inside a `let` that shadows global `m` with a narrower array
  // MUST NOT leak to top level and constrain the wider global `(select m x)` to falsely prove SAT.
  const letRangeLeakVc = [
    "(set-logic QF_ABV)",
    "(set-option :produce-models false)",
    "(declare-const x (_ BitVec 64))",
    "(declare-const mem (Array (_ BitVec 64) (_ BitVec 8)))",
    "(declare-const m (Array (_ BitVec 64) (_ BitVec 64)))",
    "(assert (let ((m mem)) (= (select m x) #x00)))",
    "(assert (bvugt (select m x) #x00000000000000ff))",
    "(check-sat)",
  ].join("\n");
  const loweredLeak = tryLowerQfBvToQfAuflia(letRangeLeakVc);
  assert.ok(loweredLeak !== null);
  assert.ok(!loweredLeak.includes("(< (select m x) M8)"), "must not hoist let-local 8-bit bound onto 64-bit global (select m x)");
  assert.equal(checkBvToAufliaTranslation(letRangeLeakVc, loweredLeak).ok, true);
  // A forged LIA script that hoists the 8-bit bound onto global `(select m x)` MUST fail the checker.
  const forgedLeak = loweredLeak.replace(
    "(check-sat)",
    "(assert (and (<= 0 (select m x)) (< (select m x) 256)))\n(check-sat)",
  );
  assert.equal(checkBvToAufliaTranslation(letRangeLeakVc, forgedLeak).ok, false);
  const resLeak = await solveVcBatchWithEvidenceAsync({
    solver: "z3",
    solverMode: "single",
    vcs: [{ name: "vc_let_range_leak", kind: "proof", smt2: letRangeLeakVc, sha256: sha256Smt(letRangeLeakVc) }],
    timeoutMs: 5_000,
    evidenceSink: [],
  });
  assert.equal(resLeak.ok, false);
  assert.equal(resLeak.verdict, "REFUTED");

  // 5. PR #694 Security Review regression: deep nested `(bvor ... #x...1)` MUST stay linear via
  // `(define-fun bvor1 ...)` (never 3^N exponential blowup) and discharge cleanly under live Z3.
  let deepExpr = "x";
  for (let d = 0; d < 40; d++) {
    deepExpr = `(bvor ${deepExpr} #x0000000000000001)`;
  }
  const deepBvorVc = [
    "(set-logic QF_BV)",
    "(set-option :produce-models false)",
    "(declare-const x (_ BitVec 64))",
    `(assert (not (= (bvand ${deepExpr} #x0000000000000001) #x0000000000000001)))`,
    "(check-sat)",
  ].join("\n");
  const deepLia = tryLowerQfBvToQfAuflia(deepBvorVc);
  assert.ok(deepLia !== null, "depth-40 nested bvor-by-1 must lower cleanly");
  assert.ok(deepLia.length < 4_000, `depth-40 lowered LIA must stay linear, got ${String(deepLia.length)} chars`);
  assert.ok(deepLia.includes("(define-fun bvor1 "), "must share subterms via bvor1 helper");
  assert.equal(checkBvToAufliaTranslation(deepBvorVc, deepLia).ok, true);
  const sinkDeep: SolvedQueryRecord[] = [];
  const resDeep = await solveVcBatchWithEvidenceAsync({
    solver: "z3",
    solverMode: "single",
    vcs: [{ name: "vc_deep_bvor1", kind: "proof", smt2: deepBvorVc, sha256: sha256Smt(deepBvorVc) }],
    timeoutMs: 5_000,
    evidenceSink: sinkDeep,
  });
  assert.equal(resDeep.ok, true);
  assert.equal(resDeep.verdict, "PROVED");
  assert.equal(sinkDeep[0]?.role, "lia_fastpath");
});
