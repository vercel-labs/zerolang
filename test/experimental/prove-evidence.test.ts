/**
 * Focused Gate 0 evidence tests for `--experimental=prove`:
 *   1. Standalone SMT-LIB2 reduction checker (`reduction-check.ts`): positive and
 *      fail-closed negative fixtures across verbatim assertions, fold/forall
 *      instantiations, multi-part goal splitting & chaining, fresh conservative
 *      definitions, and disallowed commands.
 *   2. Cumulative per-VC wall deadline (`solver.ts`): no per-part budget reset,
 *      no second-level rounding, tight kill grace, and fallback within remaining budget.
 *   3. Full solved-query digest recording (main VCs, reduced parts, fallbacks,
 *      callees, and callee entailment VCs) and live CLI receipt verification.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import {
  checkVcReduction,
  computeQuerySetDigest,
  emitX64ProofVcs,
  parseAndValidateSpec,
  parseProofHints,
  resolveSolver,
  runSmt2,
  sha256Smt,
  solveVcBatchWithEvidence,
  solveVcWithEvidence,
  solveVcWithEvidenceAsync,
  type SolvedQueryRecord,
  type VcSolveInput,
} from "../../src/experimental/prove/index.ts";
import { parseHexWithGaps } from "../../src/verify/source-map.ts";
import { ROOT } from "../harness.ts";

const FIXTURES = join(ROOT, "test/experimental/fixtures/prove");

function runZero(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [join(ROOT, "src/cli.ts"), ...args], {
    encoding: "utf8",
    timeout: 60_000,
  });
  return { status: res.status ?? 1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

test("Gate 0 reduction checker: real 0grep-count_lf_scalar qfSmt2 fold weakenings pass standalone check", () => {
  const hexText = readFileSync(join(FIXTURES, "0grep-count_lf_scalar.hex"), "utf8");
  const specText = readFileSync(join(FIXTURES, "0grep-count_lf_scalar.spec.json"), "utf8");
  const hintsText = readFileSync(join(FIXTURES, "0grep-count_lf_scalar.x86_64.proof.json"), "utf8");

  const parsedHex = parseHexWithGaps(hexText, "0grep-count_lf_scalar.hex");
  assert.equal(parsedHex.ok, true);
  const parsedSpec = parseAndValidateSpec(specText, null);
  assert.equal(parsedSpec.ok, true);
  if (!parsedHex.ok || !parsedSpec.ok) return;
  const parsedHints = parseProofHints(hintsText, parsedSpec.spec);
  assert.equal(parsedHints.ok, true);
  if (!parsedHints.ok) return;

  const emitted = emitX64ProofVcs(parsedHex.map.bytes, parsedSpec.spec, parsedHints.hints);
  assert.equal(emitted.ok, true);
  if (!emitted.ok) return;

  let checkedCount = 0;
  for (const vc of emitted.vcs) {
    if (vc.kind === "proof" && vc.qfSmt2 !== undefined) {
      const r = checkVcReduction(vc.smt2, [vc.qfSmt2]);
      assert.equal(r.ok, true, `${vc.name}: ${r.ok ? "" : `${r.code}: ${r.message}`}`);
      if (r.ok) {
        assert.equal(r.partCount, 1);
        assert.ok(r.instantiationsChecked >= 1, `${vc.name} expected >= 1 fold instantiation checked`);
        checkedCount += 1;
      }
    }
  }
  assert.ok(checkedCount >= 1, "expected at least one qfSmt2 fold weakening VC");
});

test("Gate 0 reduction checker: positive multi-part chaining, fresh definitions, and direct forall substitution", () => {
  const orig = [
    "(set-option :produce-models false)",
    "(declare-const x (_ BitVec 64))",
    "(declare-const y (_ BitVec 64))",
    "(declare-fun f ((_ BitVec 64)) (_ BitVec 64))",
    "(assert (bvult x #x0000000000000010))",
    "(assert (forall ((k (_ BitVec 64))) (=> (bvult k #x0000000000000010) (= (f k) (bvadd k #x0000000000000001)))))",
    "(assert (not (and (= (f x) (bvadd x #x0000000000000001)) (bvule (f x) #x0000000000000010))))",
    "(check-sat)",
  ].join("\n");

  // Part 0 proves conjunct 1 via direct capture-avoiding forall substitution + fresh conservative constant
  const part0 = [
    "(set-option :produce-models false)",
    "(declare-const x (_ BitVec 64))",
    "(declare-const y (_ BitVec 64))",
    "(declare-fun f ((_ BitVec 64)) (_ BitVec 64))",
    "(declare-const tmp_0 (_ BitVec 64))",
    "(assert (= tmp_0 (bvadd x #x0000000000000001)))",
    "(assert (bvult x #x0000000000000010))",
    "(assert (=> (bvult x #x0000000000000010) (= (f x) (bvadd x #x0000000000000001))))",
    "(assert (not (= (f x) (bvadd x #x0000000000000001))))",
    "(check-sat)",
  ].join("\n");

  // Part 1 chains part 0's proved goal to prove conjunct 2
  const part1 = [
    "(set-option :produce-models false)",
    "(declare-const x (_ BitVec 64))",
    "(declare-const y (_ BitVec 64))",
    "(declare-fun f ((_ BitVec 64)) (_ BitVec 64))",
    "(assert (bvult x #x0000000000000010))",
    "(assert (= (f x) (bvadd x #x0000000000000001)))",
    "(assert (not (bvule (f x) #x0000000000000010)))",
    "(check-sat)",
  ].join("\n");

  const res = checkVcReduction(orig, [part0, part1]);
  assert.equal(res.ok, true, res.ok ? "" : `${res.code}: ${res.message}`);
  if (res.ok) {
    assert.equal(res.partCount, 2);
    assert.equal(res.originalGoalConjuncts, 2);
    assert.equal(res.instantiationsChecked, 1);
    assert.equal(res.freshDefsChecked, 1);
    assert.equal(res.chainedGoalsUsed, 1);
  }
});

test("Gate 0 reduction checker: negative fixtures fail closed on forged assertions, cycles, dropped goals, and negated foralls", () => {
  const baseOrig = [
    "(declare-const x (_ BitVec 64))",
    "(declare-const y (_ BitVec 64))",
    "(assert (bvult x #x0000000000000010))",
    "(assert (not (forall ((k (_ BitVec 64))) (= k #x0000000000000000))))",
    "(assert (not (and (= x y) (bvult y #x0000000000000010))))",
    "(check-sat)",
  ].join("\n");

  // 1. Empty parts
  const rEmpty = checkVcReduction(baseOrig, []);
  assert.equal(rEmpty.ok, false);
  if (!rEmpty.ok) assert.equal(rEmpty.code, "reduction-empty-parts");

  // 2. Forged `(assert false)`
  const rFalse = checkVcReduction(baseOrig, [
    "(declare-const x (_ BitVec 64))\n(declare-const y (_ BitVec 64))\n(assert false)\n(assert (not (and (= x y) (bvult y #x0000000000000010))))\n(check-sat)",
  ]);
  assert.equal(rFalse.ok, false);
  if (!rFalse.ok) assert.equal(rFalse.code, "reduction-unchecked-assertion");

  // 3. Dropped goal conjunct (proves only `(= x y)`)
  const rIncomplete = checkVcReduction(baseOrig, [
    "(declare-const x (_ BitVec 64))\n(declare-const y (_ BitVec 64))\n(assert (bvult x #x0000000000000010))\n(assert (not (= x y)))\n(check-sat)",
  ]);
  assert.equal(rIncomplete.ok, false);
  if (!rIncomplete.ok) assert.equal(rIncomplete.code, "reduction-incomplete-goal");

  // 4. Forward / circular goal chaining (part 0 assumes part 1's goal before part 1 runs)
  const rCirc = checkVcReduction(baseOrig, [
    "(declare-const x (_ BitVec 64))\n(declare-const y (_ BitVec 64))\n(assert (bvult y #x0000000000000010))\n(assert (not (= x y)))\n(check-sat)",
    "(declare-const x (_ BitVec 64))\n(declare-const y (_ BitVec 64))\n(assert (= x y))\n(assert (not (bvult y #x0000000000000010)))\n(check-sat)",
  ]);
  assert.equal(rCirc.ok, false);
  if (!rCirc.ok) assert.equal(rCirc.code, "reduction-unchecked-assertion");

  // 5. Duplicate fresh constant definition (`f = 0` and `f = 1`)
  const rDupFresh = checkVcReduction(baseOrig, [
    "(declare-const x (_ BitVec 64))\n(declare-const y (_ BitVec 64))\n(declare-const f (_ BitVec 64))\n(assert (= f #x0000000000000000))\n(assert (= f #x0000000000000001))\n(assert (not (and (= x y) (bvult y #x0000000000000010))))\n(check-sat)",
  ]);
  assert.equal(rDupFresh.ok, false);
  if (!rDupFresh.ok) assert.equal(rDupFresh.code, "reduction-duplicate-fresh-def");

  // 6. Cyclic fresh definition `(= f (bvadd f #x0000000000000001))`
  const rCycleFresh = checkVcReduction(baseOrig, [
    "(declare-const x (_ BitVec 64))\n(declare-const y (_ BitVec 64))\n(declare-const f (_ BitVec 64))\n(assert (= f (bvadd f #x0000000000000001)))\n(assert (not (and (= x y) (bvult y #x0000000000000010))))\n(check-sat)",
  ]);
  assert.equal(rCycleFresh.ok, false);
  if (!rCycleFresh.ok) assert.equal(rCycleFresh.code, "reduction-unchecked-assertion");

  // 7. Redeclaring original constant with different sort
  const rSortMismatch = checkVcReduction(baseOrig, [
    "(declare-const x Bool)\n(declare-const y (_ BitVec 64))\n(assert (not (and (= x y) (bvult y #x0000000000000010))))\n(check-sat)",
  ]);
  assert.equal(rSortMismatch.ok, false);
  if (!rSortMismatch.ok) assert.equal(rSortMismatch.code, "reduction-decl-mismatch");

  // 8. Instantiating a NEGATED `(not (forall ...))` hypothesis must be refused
  const rNegForall = checkVcReduction(baseOrig, [
    "(declare-const x (_ BitVec 64))\n(declare-const y (_ BitVec 64))\n(assert (= x #x0000000000000000))\n(assert (not (and (= x y) (bvult y #x0000000000000010))))\n(check-sat)",
  ]);
  assert.equal(rNegForall.ok, false);
  if (!rNegForall.ok) assert.equal(rNegForall.code, "reduction-unchecked-assertion");

  // 9. Disallowed command `(echo "unsat")`
  const rEcho = checkVcReduction(baseOrig, [
    '(declare-const x (_ BitVec 64))\n(declare-const y (_ BitVec 64))\n(echo "unsat")\n(assert (not (and (= x y) (bvult y #x0000000000000010))))\n(check-sat)',
  ]);
  assert.equal(rEcho.ok, false);
  if (!rEcho.ok) assert.equal(rEcho.code, "reduction-disallowed-command");

  // 10. Fresh symbol leaked into a part goal cannot cover original goal
  const rLeak = checkVcReduction(baseOrig, [
    "(declare-const x (_ BitVec 64))\n(declare-const y (_ BitVec 64))\n(declare-const f (_ BitVec 64))\n(assert (= f x))\n(assert (not (and (= f y) (bvult y #x0000000000000010))))\n(check-sat)",
  ]);
  assert.equal(rLeak.ok, false);
  if (!rLeak.ok) assert.equal(rLeak.code, "reduction-incomplete-goal");

  // 11. PR #662 review regression: quantifier instantiation with mismatched bound-variable sort MUST fail
  const sortOrig = [
    "(declare-const x (_ BitVec 64))",
    "(assert (forall ((k (_ BitVec 8))) (not (= k k))))",
    "(assert (not (= x #x0000000000000000)))",
    "(check-sat)",
  ].join("\n");
  const rWrongSortSubst = checkVcReduction(sortOrig, [
    "(declare-const x (_ BitVec 64))\n(assert (not (= x x)))\n(assert (not (= x #x0000000000000000)))\n(check-sat)",
  ]);
  assert.equal(rWrongSortSubst.ok, false);
  if (!rWrongSortSubst.ok) assert.equal(rWrongSortSubst.code, "reduction-unchecked-assertion");

  const rWrongSortLet = checkVcReduction(sortOrig, [
    "(declare-const x (_ BitVec 64))\n(assert (let ((k x)) (not (= k k))))\n(assert (not (= x #x0000000000000000)))\n(check-sat)",
  ]);
  assert.equal(rWrongSortLet.ok, false);
  if (!rWrongSortLet.ok) assert.equal(rWrongSortLet.code, "reduction-unchecked-assertion");

  // 12. PR #662 review regression: omitting original decl and redefining its quoted alias `|x|` MUST fail
  const rQuotedAlias = checkVcReduction(baseOrig, [
    "(define-fun |x| () (_ BitVec 64) #x0000000000000000)\n(declare-const y (_ BitVec 64))\n(assert (not (and (= x y) (bvult y #x0000000000000010))))\n(check-sat)",
  ]);
  assert.equal(rQuotedAlias.ok, false);
  if (!rQuotedAlias.ok) assert.equal(rQuotedAlias.code, "reduction-decl-mismatch");

  // 13. PR #662 review regression: repeated substitution bypassing inner binder-capture check MUST fail
  const captureOrig = [
    "(declare-const y (_ BitVec 64))",
    "(assert (forall ((x (_ BitVec 64))) (and (= x x) (exists ((y (_ BitVec 64))) (not (= x y))))))",
    "(assert (not (= y #x0000000000000000)))",
    "(check-sat)",
  ].join("\n");
  const rCapture = checkVcReduction(captureOrig, [
    "(declare-const y (_ BitVec 64))\n(assert (and (= y y) (exists ((y (_ BitVec 64))) (not (= y y)))))\n(assert (not (= y #x0000000000000000)))\n(check-sat)",
  ]);
  assert.equal(rCapture.ok, false);
  if (!rCapture.ok) assert.equal(rCapture.code, "reduction-unchecked-assertion");

  // 14. PR #662 review regression (PRRT_kwDOSejWrM7Gvcyz): fresh constants/define-funs with builtin names MUST fail
  const builtinOrig = [
    "(declare-const x (_ BitVec 64))",
    "(assert (not (= x #x0000000000000000)))",
    "(check-sat)",
  ].join("\n");
  const rBuiltinCycleBv = checkVcReduction(builtinOrig, [
    "(declare-const x (_ BitVec 64))\n(declare-const bvadd (_ BitVec 64))\n(assert (= bvadd (bvadd bvadd #x0000000000000001)))\n(assert (not (= x #x0000000000000000)))\n(check-sat)",
  ]);
  assert.equal(rBuiltinCycleBv.ok, false);
  if (!rBuiltinCycleBv.ok) assert.equal(rBuiltinCycleBv.code, "reduction-decl-mismatch");

  const rBuiltinCycleQuoted = checkVcReduction(builtinOrig, [
    "(declare-const x (_ BitVec 64))\n(declare-const |not| Bool)\n(assert (= |not| (not |not|)))\n(assert (not (= x #x0000000000000000)))\n(check-sat)",
  ]);
  assert.equal(rBuiltinCycleQuoted.ok, false);
  if (!rBuiltinCycleQuoted.ok) assert.equal(rBuiltinCycleQuoted.code, "reduction-decl-mismatch");

  const rBuiltinDefFun = checkVcReduction(builtinOrig, [
    "(declare-const x (_ BitVec 64))\n(define-fun bvadd () (_ BitVec 64) x)\n(assert (not (= x #x0000000000000000)))\n(check-sat)",
  ]);
  assert.equal(rBuiltinDefFun.ok, false);
  if (!rBuiltinDefFun.ok) assert.equal(rBuiltinDefFun.code, "reduction-decl-mismatch");
});

test("Gate 0 cumulative time limit: parts and fallback share one deadline without resetting, and weakened sat falls back to original", async () => {
  const orig = [
    "(declare-const x (_ BitVec 64))",
    "(assert (bvult x #x0000000000000010))",
    "(assert (not (and (bvult x #x0000000000000020) (bvult x #x0000000000000030))))",
    "(check-sat)",
  ].join("\n");
  const p0 = [
    "(declare-const x (_ BitVec 64))",
    "(assert (bvult x #x0000000000000010))",
    "(assert (not (bvult x #x0000000000000020)))",
    "(check-sat)",
  ].join("\n");
  const p1 = [
    "(declare-const x (_ BitVec 64))",
    "(assert (bvult x #x0000000000000010))",
    "(assert (not (bvult x #x0000000000000030)))",
    "(check-sat)",
  ].join("\n");
  const vc: VcSolveInput = {
    name: "vc_cum_test",
    kind: "proof",
    smt2: orig,
    qfParts: [p0, p1],
    sha256: sha256Smt(orig),
  };

  // Case A: p0 consumes 800ms, which is past the reduction's 75% share (750ms) of a 1000ms deadline,
  // so no further part is dispatched and the original formula is asked with the remaining 200ms — and
  // proves it. A reduction that would exceed its share must not starve the VC it is checking.
  {
    let clock = 10_000;
    const seenBudgets: number[] = [];
    const sink: SolvedQueryRecord[] = [];
    const res = solveVcWithEvidence({
      solver: "z3",
      vc,
      timeoutMs: 1000,
      evidenceSink: sink,
      nowMs: () => clock,
      runQuery: (_solver, smt2, rem) => {
        seenBudgets.push(rem);
        if (smt2 === p0) {
          clock += 800;
          return { status: "unsat", ms: 800, detail: "unsat" };
        }
        clock += 200;
        return { status: "unsat", ms: 200, detail: "unsat" };
      },
    });
    // Each part may ask for at most the reduction's remaining share (750ms here), so the original
    // keeps its reserved share and is asked with it.
    assert.deepEqual(seenBudgets, [750, 200]);
    assert.equal(res.status, "unsat");
    assert.equal(res.reductionStatus, "fallback");
    assert.equal(sink.length, 2, "the reduction stops at its share and the original is asked");
    assert.equal(sink[0]?.role, "reduced_part");
    assert.equal(sink[0]?.query_sha256, sha256Smt(p0));
    assert.equal(sink[1]?.role, "fallback_original");
    assert.equal(sink[1]?.query_sha256, sha256Smt(orig));
    assert.equal(sink[1]?.status, "unsat");
  }

  // Case A2: inside the share, parts still share one deadline without resetting: with a 2000ms
  // deadline (1500ms share), p1 gets exactly the 600ms p0 left and consumes it.
  {
    let clock = 10_000;
    const seenBudgets: number[] = [];
    const sink: SolvedQueryRecord[] = [];
    const res = solveVcWithEvidence({
      solver: "z3",
      vc,
      timeoutMs: 2000,
      evidenceSink: sink,
      nowMs: () => clock,
      runQuery: (_solver, smt2, rem) => {
        seenBudgets.push(rem);
        if (smt2 === p0) {
          clock += 900;
          return { status: "unsat", ms: 900, detail: "unsat" };
        }
        clock += 600;
        return { status: "unknown", ms: 600, detail: "unknown" };
      },
    });
    // p0 asks its 1500ms share, p1 the 600ms that share has left, and the original the 500ms remaining.
    assert.deepEqual(seenBudgets, [1500, 600, 500]);
    assert.equal(res.status, "unknown");
    assert.equal(res.reductionStatus, "fallback");
  }

  // Case A3: async solver (`solveVcWithEvidenceAsync`) caps each reduced part to the remaining
  // reduction share (750ms of 1000ms) in both sequential (`partJobs: 1`) and parallel (`partJobs: 2`)
  // modes, so a slow part timing out at its cap still leaves 250ms for the original formula.
  for (const pj of [1, 2] as const) {
    let clock = 10_000;
    const seenBudgets: number[] = [];
    const sink: SolvedQueryRecord[] = [];
    const res = await solveVcWithEvidenceAsync({
      solver: "z3",
      vc,
      timeoutMs: 1000,
      partJobs: pj,
      evidenceSink: sink,
      nowMs: () => clock,
      startQuery: (solver, smt2, rem) => {
        seenBudgets.push(rem);
        if (smt2 === p0 || smt2 === p1) {
          clock = 10_750;
          return {
            solver,
            promise: Promise.resolve({ status: "timeout", ms: rem, detail: "reduction share cap" }),
            cancel: () => {},
          };
        }
        clock += 150;
        return {
          solver,
          promise: Promise.resolve({ status: "unsat", ms: 150, detail: "unsat" }),
          cancel: () => {},
        };
      },
    });
    assert.ok(seenBudgets[0]! <= 750, `partJobs=${String(pj)}: async reduced part must receive <= 750ms, got ${String(seenBudgets[0])}`);
    assert.equal(seenBudgets[seenBudgets.length - 1], 250, `partJobs=${String(pj)}: original fallback must keep 250ms remaining`);
    assert.equal(res.status, "unsat");
    assert.equal(res.reductionStatus, "fallback");
    assert.equal(sink[sink.length - 1]?.role, "fallback_original");
  }

  // Case B: weakened part returns `sat` -> MUST fall back to original VC within remaining budget,
  // never trusting a weakened part's `sat` as REFUTED.
  {
    let clock = 20_000;
    const seenBudgets: number[] = [];
    const sink: SolvedQueryRecord[] = [];
    const res = solveVcWithEvidence({
      solver: "z3",
      vc,
      timeoutMs: 1000,
      evidenceSink: sink,
      nowMs: () => clock,
      runQuery: (_solver, smt2, rem) => {
        seenBudgets.push(rem);
        if (smt2 === p0) {
          clock += 250;
          return { status: "sat", ms: 250, detail: "sat" };
        }
        clock += 100;
        return { status: "unsat", ms: 100, detail: "unsat" };
      },
    });
    assert.deepEqual(seenBudgets, [750, 750]);
    assert.equal(res.status, "unsat");
    assert.equal(res.reductionStatus, "fallback");
    assert.equal(sink.length, 2);
    assert.equal(sink[0]?.role, "reduced_part");
    assert.equal(sink[0]?.status, "sat");
    assert.equal(sink[1]?.role, "fallback_original");
    assert.equal(sink[1]?.status, "unsat");
  }

  // Case B2: exactConjunctSplit=true accepts sat when premises are byte-identical,
  // and still fails closed to fallback_original if any premise was dropped.
  {
    const exactVc: VcSolveInput = { ...vc, exactConjunctSplit: true };
    const sink: SolvedQueryRecord[] = [];
    const res = solveVcWithEvidence({
      solver: "z3",
      vc: exactVc,
      timeoutMs: 1000,
      evidenceSink: sink,
      runQuery: (_solver, smt2) => (smt2 === p0 ? { status: "sat", ms: 10, detail: "sat" } : { status: "unsat", ms: 10, detail: "unsat" }),
    });
    assert.equal(res.status, "sat");
    assert.equal(sink.length, 1);
    assert.equal(sink[0]?.role, "reduced_part");
  }
  {
    const droppedPremisePart = [
      "(declare-const x (_ BitVec 64))",
      "(assert (not (bvult x #x0000000000000020)))",
      "(check-sat)",
    ].join("\n");
    const weakenedExactVc: VcSolveInput = { ...vc, qfParts: [droppedPremisePart, p1], exactConjunctSplit: true };
    const sink: SolvedQueryRecord[] = [];
    const res = solveVcWithEvidence({
      solver: "z3",
      vc: weakenedExactVc,
      timeoutMs: 1000,
      evidenceSink: sink,
      runQuery: (_solver, smt2) =>
        smt2 === droppedPremisePart ? { status: "sat", ms: 10, detail: "sat" } : { status: "unsat", ms: 10, detail: "unsat" },
    });
    assert.equal(res.status, "unsat");
    assert.equal(res.reductionStatus, "fallback");
    assert.equal(sink[sink.length - 1]?.role, "fallback_original");
  }

  // Case C: forged/invalid reduction is REJECTED before dispatching to solver, falling back to original.
  {
    const forgedVc: VcSolveInput = {
      name: "vc_forged",
      kind: "proof",
      smt2: orig,
      qfParts: ["(declare-const x (_ BitVec 64))\n(assert false)\n(assert (not (and (bvult x #x0000000000000020) (bvult x #x0000000000000030))))\n(check-sat)"],
      sha256: sha256Smt(orig),
    };
    const seenSmts: string[] = [];
    const sink: SolvedQueryRecord[] = [];
    const res = solveVcWithEvidence({
      solver: "z3",
      vc: forgedVc,
      timeoutMs: 1000,
      evidenceSink: sink,
      runQuery: (_solver, smt2) => {
        seenSmts.push(smt2);
        return { status: "unsat", ms: 12, detail: "unsat" };
      },
    });
    assert.equal(seenSmts.length, 1);
    assert.equal(seenSmts[0], orig, "forged part must never be dispatched to solver");
    assert.equal(res.reductionChecked, false);
    assert.equal(res.reductionStatus, "rejected");
    assert.ok(res.reductionError !== null && res.reductionError.startsWith("reduction-unchecked-assertion:"));
    assert.equal(sink.length, 1);
    assert.equal(sink[0]?.role, "fallback_original");
    assert.equal(sink[0]?.query_sha256, sha256Smt(orig));
  }
});

test("Gate 0 callee + entailment + main query digests are all recorded in one evidence sink", () => {
  const cNv = "(declare-const a (_ BitVec 64))\n(check-sat)\n";
  const cVc = "(declare-const a (_ BitVec 64))\n(assert (not (= a a)))\n(check-sat)\n";
  const eVc = "(declare-const a (_ BitVec 64))\n(assert (not (= a a)))\n(check-sat)\n";
  const mVc = "(declare-const b (_ BitVec 64))\n(assert (not (= b b)))\n(check-sat)\n";

  const sink: SolvedQueryRecord[] = [];
  const fakeRunner = (_solver: "z3" | "bitwuzla" | "cvc5", smt2: string) => ({
    status: smt2 === cNv ? ("sat" as const) : ("unsat" as const),
    ms: 5,
    detail: smt2 === cNv ? "sat" : "unsat",
  });

  const calleeOut = solveVcBatchWithEvidence({
    solver: "z3",
    vcs: [
      { name: "vc_non_vacuity", kind: "non_vacuity", smt2: cNv, sha256: sha256Smt(cNv) },
      { name: "vc_entry_0_ret", kind: "proof", smt2: cVc, sha256: sha256Smt(cVc) },
    ],
    timeoutMs: 1000,
    roleScope: "callee",
    calleeTarget: "-0x120",
    evidenceSink: sink,
    runQuery: fakeRunner,
  });
  assert.equal(calleeOut.ok, true);

  const entailOut = solveVcBatchWithEvidence({
    solver: "z3",
    vcs: [{ name: "vc_callee_entail_0", kind: "proof", smt2: eVc, sha256: sha256Smt(eVc) }],
    timeoutMs: 1000,
    roleScope: "callee_entailment",
    calleeTarget: "-0x120",
    evidenceSink: sink,
    runQuery: fakeRunner,
  });
  assert.equal(entailOut.ok, true);

  const mainOut = solveVcBatchWithEvidence({
    solver: "z3",
    vcs: [{ name: "vc_entry_0_ret", kind: "proof", smt2: mVc, sha256: sha256Smt(mVc) }],
    timeoutMs: 1000,
    roleScope: "main",
    calleeTarget: null,
    evidenceSink: sink,
    runQuery: fakeRunner,
  });
  assert.equal(mainOut.ok, true);

  assert.equal(sink.length, 4);
  assert.deepEqual(
    sink.map((r) => [r.role, r.callee_target, r.query_sha256]),
    [
      ["callee_non_vacuity", "-0x120", sha256Smt(cNv)],
      ["callee_original", "-0x120", sha256Smt(cVc)],
      ["callee_entailment", "-0x120", sha256Smt(eVc)],
      ["original", null, sha256Smt(mVc)],
    ],
  );
  const d1 = computeQuerySetDigest(sink);
  const d2 = computeQuerySetDigest(sink);
  assert.equal(d1, d2);
  assert.ok(d1.startsWith("sha256:"));
});

test("Gate 0 live Z3: exact millisecond timeout (-t:<ms>) and CLI solved_queries evidence receipt", () => {
  const z3 = resolveSolver("z3");
  if (!z3.ok) return;

  // 1. Live exact millisecond timeout test: 150 ms limit on hard 3-variable nonlinear bvmul must not round up to 1s + 3s = 4s
  const hardSmt = [
    "(set-logic QF_BV)",
    "(declare-const a (_ BitVec 64))",
    "(declare-const b (_ BitVec 64))",
    "(declare-const c (_ BitVec 64))",
    "(assert (bvugt a #x0000000100000000))",
    "(assert (bvugt b #x0000000100000000))",
    "(assert (= (bvmul a b) #x123456789abcdef1))",
    "(assert (= (bvmul (bvxor a c) (bvadd b c)) #x0fedcba987654321))",
    "(assert (= (bvmul (bvadd a c) (bvxor b c)) #x13579bdf2468ace1))",
    "(check-sat)",
  ].join("\n");
  const t0 = Date.now();
  const tr = runSmt2("z3", hardSmt, 150);
  const wallMs = Date.now() - t0;
  assert.equal(tr.status, "timeout", `expected timeout, got ${tr.status} (${tr.detail})`);
  assert.ok(wallMs < 1000, `expected tight 150ms timeout (< 1000ms), took ${String(wallMs)}ms`);

  // 2. Live CLI receipt on 0grep-count_lf_scalar: records solved_queries + reduction_checked + exact digests
  const res = runZero([
    "--experimental=prove", "prove",
    "--hex", join(FIXTURES, "0grep-count_lf_scalar.hex"),
    "--spec", join(FIXTURES, "0grep-count_lf_scalar.spec.json"),
    "--hints", join(FIXTURES, "0grep-count_lf_scalar.x86_64.proof.json"),
    "--solver", "z3",
  ]);
  assert.equal(res.status, 0, res.stdout + res.stderr);
  const j = JSON.parse(res.stdout) as {
    ok: boolean;
    verdict: string;
    solved_query_set_sha256: string | null;
    vcs: { name: string; kind: string; sha256: string; reduction_checked: boolean; reduction_status: string; solved_query_digests: string[] }[];
    solved_queries: SolvedQueryRecord[];
  };
  assert.equal(j.ok, true);
  assert.equal(j.verdict, "PROVED");
  assert.ok(j.solved_queries.length >= j.vcs.length);
  assert.equal(j.solved_query_set_sha256, computeQuerySetDigest(j.solved_queries));

  const checkedVcs = j.vcs.filter((v) => v.reduction_checked && v.reduction_status === "checked");
  assert.ok(checkedVcs.length >= 1, "expected checked qfSmt2 reductions on count_lf_scalar");
  for (const cv of checkedVcs) {
    assert.equal(cv.solved_query_digests.length, 1);
    assert.notEqual(cv.solved_query_digests[0], cv.sha256, "solved query digest must hash the reduced query actually sent to Z3");
  }
  const nv = j.vcs.find((v) => v.kind === "non_vacuity");
  assert.ok(nv !== undefined);
  assert.equal(nv.reduction_checked, false);
  assert.equal(nv.solved_query_digests[0], nv.sha256);

  // 3. `--solver none` (UNPROVED, exit 1) records 0 solved queries and null digest
  const emitRes = runZero([
    "--experimental=prove", "prove",
    "--hex", join(FIXTURES, "0grep-is_ascii_word_byte.hex"),
    "--spec", join(FIXTURES, "0grep-is_ascii_word_byte.spec.json"),
    "--hints", join(FIXTURES, "0grep-is_ascii_word_byte.x86_64.proof.json"),
    "--solver", "none",
  ]);
  assert.equal(emitRes.status, 1, emitRes.stdout + emitRes.stderr);
  const ej = JSON.parse(emitRes.stdout) as { ok: boolean; verdict: string; code: string; solved_query_set_sha256: string | null; solved_queries: unknown[] };
  assert.equal(ej.ok, false);
  assert.equal(ej.verdict, "UNPROVED");
  assert.equal(ej.code, "prove-no-solver");
  assert.equal(ej.solved_query_set_sha256, null);
  assert.equal(ej.solved_queries.length, 0);
});

test("Gate 0 reduction checker: universal intro inside (ite (exists ...)) enforces eigenvariable freshness and exact assumption discharge", async () => {
  // Invalid (SAT) original VC: `else` holds unconditionally under `∀q. m[q] != 0x2a`,
  // while `then` claims `∀k < r. m[k] != 0x2a` without any hypothesis guaranteeing it.
  const invalidIteOrig = [
    "(set-logic AUFBV)",
    "(declare-const r (_ BitVec 64))",
    "(declare-const m (Array (_ BitVec 64) (_ BitVec 8)))",
    "(assert (=> (forall ((q (_ BitVec 64))) (not (= (select m q) #x2a))) (= r #x0000000000000020)))",
    "(assert (not (ite (exists ((q (_ BitVec 64))) (= (select m q) #x2a)) (forall ((k (_ BitVec 64))) (=> (bvult k r) (not (= (select m k) #x2a)))) (= r #x0000000000000020))))",
    "(check-sat)",
  ].join("\n");

  const validElsePart = [
    "(set-logic AUFBV)",
    "(declare-const r (_ BitVec 64))",
    "(declare-const m (Array (_ BitVec 64) (_ BitVec 8)))",
    "(assert (=> (forall ((q (_ BitVec 64))) (not (= (select m q) #x2a))) (= r #x0000000000000020)))",
    "(assert (forall ((q (_ BitVec 64))) (not (= (select m q) #x2a))))",
    "(assert (not (= r #x0000000000000020)))",
    "(check-sat)",
  ].join("\n");

  // Negative 1: `then`-branch adds a pending assumption constraining the Skolem `sk_0`.
  const constrainedThenPending = [
    "(set-logic QF_ABV)",
    "(declare-const r (_ BitVec 64))",
    "(declare-const m (Array (_ BitVec 64) (_ BitVec 8)))",
    "(declare-const ew_0 (_ BitVec 64))",
    "(declare-const sk_0 (_ BitVec 64))",
    "(assert (= (select m ew_0) #x2a))",
    "(assert (not (bvult sk_0 r)))",
    "(assert (not (=> (bvult sk_0 r) (not (= (select m sk_0) #x2a)))))",
    "(check-sat)",
  ].join("\n");
  const rNeg1 = checkVcReduction(invalidIteOrig, [constrainedThenPending, validElsePart]);
  assert.equal(rNeg1.ok, false, "constrained Skolem via pending assumption in then-branch must be rejected");
  if (!rNeg1.ok) assert.equal(rNeg1.code, "reduction-unchecked-assertion");

  // Negative 2: `then`-branch constrains `sk_0` via a conservative fresh definition `(= sk_0 r)`.
  const constrainedThenDef = [
    "(set-logic QF_ABV)",
    "(declare-const r (_ BitVec 64))",
    "(declare-const m (Array (_ BitVec 64) (_ BitVec 8)))",
    "(declare-const ew_0 (_ BitVec 64))",
    "(declare-const sk_0 (_ BitVec 64))",
    "(assert (= (select m ew_0) #x2a))",
    "(assert (= sk_0 r))",
    "(assert (not (=> (bvult sk_0 r) (not (= (select m sk_0) #x2a)))))",
    "(check-sat)",
  ].join("\n");
  const rNeg2 = checkVcReduction(invalidIteOrig, [constrainedThenDef, validElsePart]);
  assert.equal(rNeg2.ok, false, "Skolem constrained by fresh definition must be rejected");

  // Negative 3: `then`-branch attempts to smuggle a Skolem constraint via conditional goal chaining (b').
  const smuggleHelper = [
    "(set-logic QF_ABV)",
    "(declare-const r (_ BitVec 64))",
    "(declare-const m (Array (_ BitVec 64) (_ BitVec 8)))",
    "(declare-const ew_0 (_ BitVec 64))",
    "(declare-const sk_0 (_ BitVec 64))",
    "(assert (= (select m ew_0) #x2a))",
    "(assert (= sk_0 r))",
    "(assert (not (not (bvult sk_0 r))))",
    "(check-sat)",
  ].join("\n");
  const rNeg3 = checkVcReduction(invalidIteOrig, [smuggleHelper, constrainedThenPending, validElsePart]);
  assert.equal(rNeg3.ok, false, "part-local defined Skolem must not chain into a later part as unconstrained");

  // Negative 4: `else`-branch universal intro with a constrained Skolem must be rejected.
  const invalidElseForallOrig = [
    "(set-logic AUFBV)",
    "(declare-const r (_ BitVec 64))",
    "(declare-const m (Array (_ BitVec 64) (_ BitVec 8)))",
    "(assert (not (ite (exists ((q (_ BitVec 64))) (= (select m q) #x2a)) (= r r) (forall ((k (_ BitVec 64))) (= k #x0000000000000000)))))",
    "(check-sat)",
  ].join("\n");
  const trivialThen = [
    "(set-logic QF_ABV)",
    "(declare-const r (_ BitVec 64))",
    "(declare-const m (Array (_ BitVec 64) (_ BitVec 8)))",
    "(declare-const ew_0 (_ BitVec 64))",
    "(assert (= (select m ew_0) #x2a))",
    "(assert (not (= r r)))",
    "(check-sat)",
  ].join("\n");
  const constrainedElseForall = [
    "(set-logic AUFBV)",
    "(declare-const r (_ BitVec 64))",
    "(declare-const m (Array (_ BitVec 64) (_ BitVec 8)))",
    "(declare-const sk_0 (_ BitVec 64))",
    "(assert (forall ((q (_ BitVec 64))) (not (= (select m q) #x2a))))",
    "(assert (bvult sk_0 #x0000000000000001))",
    "(assert (not (= sk_0 #x0000000000000000)))",
    "(check-sat)",
  ].join("\n");
  const rNeg4 = checkVcReduction(invalidElseForallOrig, [trivialThen, constrainedElseForall]);
  assert.equal(rNeg4.ok, false, "constrained Skolem in else-branch universal intro must be rejected");

  // Negative 5: extra undischarged assumption on a non-Skolem symbol in a branch must be rejected.
  const extraNonSkolemOrig = [
    "(set-logic AUFBV)",
    "(declare-const r (_ BitVec 64))",
    "(declare-const m (Array (_ BitVec 64) (_ BitVec 8)))",
    "(assert (not (ite (exists ((q (_ BitVec 64))) (= (select m q) #x2a)) (= r r) (= r #x0000000000000020))))",
    "(check-sat)",
  ].join("\n");
  const constrainedElsePlain = [
    "(set-logic AUFBV)",
    "(declare-const r (_ BitVec 64))",
    "(declare-const m (Array (_ BitVec 64) (_ BitVec 8)))",
    "(assert (forall ((q (_ BitVec 64))) (not (= (select m q) #x2a))))",
    "(assert (= r #x0000000000000020))",
    "(assert (not (= r #x0000000000000020)))",
    "(check-sat)",
  ].join("\n");
  const rNeg5 = checkVcReduction(extraNonSkolemOrig, [trivialThen, constrainedElsePlain]);
  assert.equal(rNeg5.ok, false, "extra pending assumption in else-branch must not be silently discharged");

  // Negative 6: piggybacking an unproved/constrained branch case alongside a valid (ite (exists ...)) proof must fail closed.
  const validIteOrig = [
    "(set-logic AUFBV)",
    "(declare-const r (_ BitVec 64))",
    "(declare-const m (Array (_ BitVec 64) (_ BitVec 8)))",
    "(assert (forall ((k (_ BitVec 64))) (=> (bvult k r) (not (= (select m k) #x2a)))))",
    "(assert (=> (forall ((q (_ BitVec 64))) (not (= (select m q) #x2a))) (= r #x0000000000000020)))",
    "(assert (not (ite (exists ((q (_ BitVec 64))) (= (select m q) #x2a)) (forall ((k (_ BitVec 64))) (=> (bvult k r) (not (= (select m k) #x2a)))) (= r #x0000000000000020))))",
    "(check-sat)",
  ].join("\n");
  const validThenPart = [
    "(set-logic QF_ABV)",
    "(declare-const r (_ BitVec 64))",
    "(declare-const m (Array (_ BitVec 64) (_ BitVec 8)))",
    "(declare-const ew_0 (_ BitVec 64))",
    "(declare-const sk_0 (_ BitVec 64))",
    "(assert (= (select m ew_0) #x2a))",
    "(assert (=> (bvult sk_0 r) (not (= (select m sk_0) #x2a))))",
    "(assert (not (=> (bvult sk_0 r) (not (= (select m sk_0) #x2a)))))",
    "(check-sat)",
  ].join("\n");
  const rNeg6 = checkVcReduction(validIteOrig, [validThenPart, constrainedThenPending, validElsePart]);
  assert.equal(rNeg6.ok, false, "extra constrained branch part must not be marked discharged when another part proves the branch");

  // Negative 7: Excluded Middle must not merge a Skolem record with a witness record sharing the same name.
  const witnessEmOrig = [
    "(set-logic AUFBV)",
    "(declare-const p Bool)",
    "(assert (= p (forall ((v (_ BitVec 64))) (not (= v #x0000000000000000)))))",
    "(assert (not p))",
    "(assert (not (forall ((k (_ BitVec 64))) (= k #x0000000000000000))))",
    "(check-sat)",
  ].join("\n");
  const emSkolemPart = [
    "(set-logic QF_BV)",
    "(declare-const p Bool)",
    "(declare-const sk_0 (_ BitVec 64))",
    "(assert (bvult sk_0 #x0000000000000001))",
    "(assert (not (= sk_0 #x0000000000000000)))",
    "(check-sat)",
  ].join("\n");
  const emWitnessPart = [
    "(set-logic QF_BV)",
    "(declare-const p Bool)",
    "(declare-const sk_0 (_ BitVec 64))",
    "(assert (not (not (= sk_0 #x0000000000000000))))",
    "(assert (not (bvult sk_0 #x0000000000000001)))",
    "(assert (not (= sk_0 #x0000000000000000)))",
    "(check-sat)",
  ].join("\n");
  const rNeg7 = checkVcReduction(witnessEmOrig, [emSkolemPart, emWitnessPart]);
  assert.equal(rNeg7.ok, false, "Excluded Middle must not merge a Skolem goal with an existential-witness goal");

  // Negative 8: capture-avoiding universal intro rejects Skolem colliding with an inner binder.
  const captureForallOrig = [
    "(set-logic AUFBV)",
    "(assert (not (forall ((k (_ BitVec 64))) (forall ((sk_0 (_ BitVec 64))) (= k sk_0)))))",
    "(check-sat)",
  ].join("\n");
  const captureForallPart = [
    "(set-logic AUFBV)",
    "(declare-const sk_0 (_ BitVec 64))",
    "(assert (not (forall ((sk_0 (_ BitVec 64))) (= sk_0 sk_0))))",
    "(check-sat)",
  ].join("\n");
  const rNeg8 = checkVcReduction(captureForallOrig, [captureForallPart]);
  assert.equal(rNeg8.ok, false, "universal intro must reject Skolem name captured by inner quantifier binder");

  // Positive 1: genuine universal proof inside (ite (exists ...)) passes reduction check.
  const rPos1 = checkVcReduction(validIteOrig, [validThenPart, validElsePart]);
  assert.equal(rPos1.ok, true, rPos1.ok ? "" : `${rPos1.code}: ${rPos1.message}`);

  // Positive 2: genuine universal proof inside (ite (exists ...)) using a closed Excluded Middle split on `sk_0`.
  const validThenSplitA = [
    "(set-logic QF_ABV)",
    "(declare-const r (_ BitVec 64))",
    "(declare-const m (Array (_ BitVec 64) (_ BitVec 8)))",
    "(declare-const ew_0 (_ BitVec 64))",
    "(declare-const sk_0 (_ BitVec 64))",
    "(assert (= (select m ew_0) #x2a))",
    "(assert (bvult sk_0 r))",
    "(assert (=> (bvult sk_0 r) (not (= (select m sk_0) #x2a))))",
    "(assert (not (=> (bvult sk_0 r) (not (= (select m sk_0) #x2a)))))",
    "(check-sat)",
  ].join("\n");
  const validThenSplitB = [
    "(set-logic QF_ABV)",
    "(declare-const r (_ BitVec 64))",
    "(declare-const m (Array (_ BitVec 64) (_ BitVec 8)))",
    "(declare-const ew_0 (_ BitVec 64))",
    "(declare-const sk_0 (_ BitVec 64))",
    "(assert (= (select m ew_0) #x2a))",
    "(assert (not (bvult sk_0 r)))",
    "(assert (not (=> (bvult sk_0 r) (not (= (select m sk_0) #x2a)))))",
    "(check-sat)",
  ].join("\n");
  const rPos2 = checkVcReduction(validIteOrig, [validThenSplitA, validThenSplitB, validElsePart]);
  assert.equal(rPos2.ok, true, rPos2.ok ? "" : `${rPos2.code}: ${rPos2.message}`);

  // Live Z3 check via exported solver APIs (`solveVcWithEvidence` and `solveVcWithEvidenceAsync`):
  // invalid reduction must be rejected and fall back to original VC (reporting `sat`, never false `unsat`),
  // while the genuine universal proof must succeed with `unsat` and `reductionChecked: true`.
  const z3 = resolveSolver("z3");
  if (!z3.ok && process.env.ZERO_REQUIRE_Z3 !== "1") return;
  assert.equal(z3.ok, true, "ZERO_REQUIRE_Z3=1 requires z3 on PATH");

  const invalidVc: VcSolveInput = {
    name: "vc_invalid_skolem_constraint",
    kind: "proof",
    smt2: invalidIteOrig,
    qfParts: [constrainedThenPending, validElsePart],
    sha256: sha256Smt(invalidIteOrig),
  };
  const syncInvalid = solveVcWithEvidence({
    solver: "z3",
    vc: invalidVc,
    timeoutMs: 10_000,
    collectCounterexample: false,
  });
  assert.equal(syncInvalid.reductionStatus, "rejected");
  assert.equal(syncInvalid.reductionChecked, false);
  assert.equal(syncInvalid.status, "sat", `invalid VC must not return unsat; got ${syncInvalid.status} (${syncInvalid.detail})`);

  const asyncInvalid = await solveVcWithEvidenceAsync({
    solver: "z3",
    vc: invalidVc,
    timeoutMs: 10_000,
    collectCounterexample: false,
  });
  assert.equal(asyncInvalid.reductionStatus, "rejected");
  assert.equal(asyncInvalid.reductionChecked, false);
  assert.equal(asyncInvalid.status, "sat", `async invalid VC must not return unsat; got ${asyncInvalid.status} (${asyncInvalid.detail})`);

  const validVc: VcSolveInput = {
    name: "vc_valid_ite_exists_universal",
    kind: "proof",
    smt2: validIteOrig,
    qfParts: [validThenPart, validElsePart],
    sha256: sha256Smt(validIteOrig),
  };
  const syncValid = solveVcWithEvidence({
    solver: "z3",
    vc: validVc,
    timeoutMs: 10_000,
    collectCounterexample: false,
  });
  assert.equal(syncValid.reductionStatus, "checked");
  assert.equal(syncValid.reductionChecked, true);
  assert.equal(syncValid.status, "unsat", `valid VC must prove unsat; got ${syncValid.status} (${syncValid.detail})`);

  const asyncValid = await solveVcWithEvidenceAsync({
    solver: "z3",
    vc: validVc,
    timeoutMs: 10_000,
    collectCounterexample: false,
  });
  assert.equal(asyncValid.reductionStatus, "checked");
  assert.equal(asyncValid.reductionChecked, true);
  assert.equal(asyncValid.status, "unsat", `async valid VC must prove unsat; got ${asyncValid.status} (${asyncValid.detail})`);
});
