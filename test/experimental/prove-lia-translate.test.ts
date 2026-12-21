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
