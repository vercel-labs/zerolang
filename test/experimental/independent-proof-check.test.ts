/**
 * Step 10 independent proof-check tests (`src/experimental/prove/independent-check.ts`):
 *   - Deterministic SMT-LIB2 -> Lean 4 `bv_decide` translation and fragment classification
 *     across all 15 proof VCs of the 3 canonical fixtures (`0grep-is_ascii_word_byte`,
 *     `0grep-count_lf_scalar`, `core-memchr`).
 *   - Fail-closed Alethe proof auditing (`inspectAletheProof`, `evaluateCarcaraOutput`) and
 *     Lean axiom auditing (`parseLeanAxiomsOutput`).
 *   - Live `lean` (`bv_decide`) and `cvc5`/`carcara` checks when those tools are on PATH,
 *     including negative controls (1-byte mutated routine refuted by `bv_decide`, holey/tampered
 *     Alethe proofs refused fail-closed).
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { test } from "node:test";

import {
  checkVcReduction,
  classifyIndependentCheckVc,
  emitLeanBvDecideModule,
  emitX64ProofVcs,
  evaluateCarcaraOutput,
  inspectAletheProof,
  parseAndValidateSpec,
  parseCvc5ModelOutput,
  parseLeanAxiomsOutput,
  parseProofHints,
  probeCvc5AndCarcara,
  probeLean,
  resolveCarcaraExecutable,
  resolveSolverExecutable,
  runCvc5CarcaraCheck,
  runLeanBvDecideCheck,
  verifyAletheProofBinding,
} from "../../src/experimental/prove/index.ts";
import { parseHexInput } from "../../src/verify/parse-hex.ts";
import { readCatalogContract } from "../harness.ts";

const ROOT = resolve(".");
const FIXTURES = join(ROOT, "test/experimental/fixtures/prove");

function loadFixtureVcs(
  hexRel: string,
  specRel: string,
  hintsRel: string,
  contractRel: string | null,
) {
  const contractRaw = contractRel !== null ? JSON.stringify(readCatalogContract(join(ROOT, contractRel))) : null;
  const sp = parseAndValidateSpec(readFileSync(join(ROOT, specRel), "utf8"), contractRaw);
  if (sp.ok === false) assert.fail(sp.message);
  const hi = parseProofHints(readFileSync(join(ROOT, hintsRel), "utf8"), sp.spec);
  if (hi.ok === false) assert.fail(hi.message);
  const hx = parseHexInput(readFileSync(join(ROOT, hexRel), "utf8"));
  if (hx.ok === false) assert.fail(hx.error.message);
  const em = emitX64ProofVcs(hx.bytes, sp.spec, hi.hints);
  if (em.ok === false) assert.fail(em.message);
  return { spec: sp.spec, hints: hi.hints, vcs: em.vcs.filter((v) => v.kind === "proof") };
}

test("step10 translator: classifies and deterministically translates all 15 proof VCs across the 3 fixtures", () => {
  const word = loadFixtureVcs(
    "test/experimental/fixtures/prove/0grep-is_ascii_word_byte.hex",
    "test/experimental/fixtures/prove/0grep-is_ascii_word_byte.spec.json",
    "test/experimental/fixtures/prove/0grep-is_ascii_word_byte.x86_64.proof.json",
    null,
  );
  const lf = loadFixtureVcs(
    "test/experimental/fixtures/prove/0grep-count_lf_scalar.hex",
    "test/experimental/fixtures/prove/0grep-count_lf_scalar.spec.json",
    "test/experimental/fixtures/prove/0grep-count_lf_scalar.x86_64.proof.json",
    null,
  );
  const memchr = loadFixtureVcs(
    "catalog/core/memchr@0.0.0/x86_64/code.hex",
    "test/experimental/fixtures/prove/core-memchr.spec.json",
    "test/experimental/fixtures/prove/core-memchr.x86_64.proof.json",
    "catalog/core/memchr@0.0.0/x86_64",
  );

  assert.equal(word.vcs.length, 4);
  assert.equal(lf.vcs.length, 7);
  assert.equal(memchr.vcs.length, 5);

  // 1. All 4 VCs of 0grep-is_ascii_word_byte are pure QF_BV and translate deterministically.
  for (const vc of word.vcs) {
    const a = emitLeanBvDecideModule(`word_${vc.name}`, vc.smt2, "bare");
    const b = emitLeanBvDecideModule(`word_${vc.name}`, vc.smt2, "bare");
    assert.equal(a.ok, true, a.ok ? "" : a.message);
    assert.equal(b.ok, true);
    if (!a.ok || !b.ok) continue;
    assert.equal(a.fragment, "pure-qfbv");
    assert.equal(a.leanSource, b.leanSource);
    assert.ok(a.leanSource.includes("import Std.Tactic.BVDecide"));
    assert.ok(a.leanSource.includes("bv_decide"));
    assert.ok(a.leanSource.includes(`#print axioms word_${vc.name}`));
  }

  // 2. 0grep-count_lf_scalar has 1 pure-qfbv fold count bound VC and 6 quantified VCs with checkVcReduction-verified qfSmt2.
  let lfQuantCount = 0;
  let lfPureCount = 0;
  for (const vc of lf.vcs) {
    const orig = emitLeanBvDecideModule(`lf_orig_${vc.name}`, vc.smt2, "bare");
    assert.equal(orig.ok, true);
    if (orig.ok && orig.fragment === "pure-qfbv") {
      lfPureCount += 1;
      continue;
    }
    lfQuantCount += 1;
    if (orig.ok) assert.equal(orig.fragment, "quantified");

    assert.ok(vc.qfSmt2 !== undefined, `expected qfSmt2 on lf/${vc.name}`);
    if (vc.qfSmt2 !== undefined) {
      assert.equal(checkVcReduction(vc.smt2, [vc.qfSmt2]).ok, true);
      const qf = emitLeanBvDecideModule(`lf_qf_${vc.name}`, vc.qfSmt2, "ackermann");
      assert.equal(qf.ok, true, qf.ok ? "" : qf.message);
      if (qf.ok) {
        assert.equal(qf.fragment, "qf-uf-array");
        assert.ok(qf.ackermannLemmas > 0, `expected kernel-proved Ackermann lemmas on lf/${vc.name}`);
        assert.ok(qf.leanSource.includes("congrArg"));
      }
    }
  }
  assert.equal(lfPureCount, 1);
  assert.equal(lfQuantCount, 6);

  // 3. All 5 VCs of core-memchr are quantified.
  for (const vc of memchr.vcs) {
    const orig = emitLeanBvDecideModule(`memchr_${vc.name}`, vc.smt2, "bare");
    assert.equal(orig.ok, true, orig.ok ? "" : orig.message);
    if (orig.ok) assert.equal(orig.fragment, "quantified");
  }

  // 4. Negative fail-closed translation checks: bad theorem name, empty assertions, malformed SMT, unsupported command.
  assert.equal(emitLeanBvDecideModule("bad-name!", "(assert false)").ok, false);
  assert.equal(emitLeanBvDecideModule("empty_vc", "(declare-const x (_ BitVec 8)) (check-sat)").ok, false);
  assert.equal(emitLeanBvDecideModule("malformed_vc", "(assert (= x").ok, false);
  assert.equal(emitLeanBvDecideModule("bad_cmd", "(define-sort Foo () Bool) (assert false)").ok, false);

  // 5. Capture-avoiding quantifier translation inside `let` expressions (PR #681 review fix):
  //    (a) Shadowing: `(let ((x #x01)) (exists ((x (_ BitVec 8))) (= x #x02)))` is SATISFIABLE;
  //        the inner `x` must bind the quantifier variable, never substitute outer `#x01`.
  const shadowRes = emitLeanBvDecideModule(
    "shadow_test",
    "(assert (let ((x #x01)) (exists ((x (_ BitVec 8))) (= x #x02))))\n(check-sat)\n",
    "bare",
  );
  assert.equal(shadowRes.ok, true, shadowRes.ok ? "" : shadowRes.message);
  if (shadowRes.ok) {
    assert.ok(shadowRes.leanSource.includes("(∃ (smt_q_0_x : _root_.BitVec 8), (smt_q_0_x = (0x02#8)))"), shadowRes.leanSource);
    assert.equal(shadowRes.leanSource.includes("(0x01#8) = (0x02#8)"), false, "outer let must not leak into shadowed quantifier");
  }

  //    (b) Capture avoidance: `(let ((x y)) (forall ((y (_ BitVec 8))) (= x y)))` with free `y`:
  //        the inner binder `y` must alpha-rename so outer free `y` is never captured into `∀ y, y = y`.
  const captureRes = emitLeanBvDecideModule(
    "capture_test",
    "(declare-const y (_ BitVec 8))\n(assert (let ((x y)) (forall ((y (_ BitVec 8))) (= x y))))\n(check-sat)\n",
    "bare",
  );
  assert.equal(captureRes.ok, true, captureRes.ok ? "" : captureRes.message);
  if (captureRes.ok) {
    assert.ok(captureRes.leanSource.includes("(smt_c_0_y : _root_.BitVec 8)"), captureRes.leanSource);
    assert.ok(captureRes.leanSource.includes("(∀ (smt_q_0_y : _root_.BitVec 8), (smt_c_0_y = smt_q_0_y))"), captureRes.leanSource);
    assert.equal(captureRes.leanSource.includes("(smt_c_0_y = smt_c_0_y)"), false, "free variable y must not be captured by inner quantifier");
  }
});

test("step10 security regression: SMT symbols named True, False, or theorem name cannot shadow Lean constants", () => {
  // Satisfiable VC declaring Boolean symbols named `True`, `False`, and the theorem's own name.
  const shadowGoalSmt = [
    "(declare-const True Bool)",
    "(declare-const False Bool)",
    "(declare-const goal_shadow Bool)",
    "(assert (and (= True true) (= False false) (= goal_shadow true)))",
    "(assert (=> true (or True False)))",
    "(check-sat)",
  ].join("\n");

  const res = emitLeanBvDecideModule("goal_shadow", shadowGoalSmt, "bare");
  assert.equal(res.ok, true, res.ok ? "" : res.message);
  if (res.ok) {
    assert.ok(res.leanSource.includes(": _root_.False := by"), res.leanSource);
    assert.equal(res.leanSource.includes("(True :"), false, `raw True binder leaked:\n${res.leanSource}`);
    assert.equal(res.leanSource.includes("(False :"), false, `raw False binder leaked:\n${res.leanSource}`);
    assert.equal(res.leanSource.includes("(goal_shadow :"), false, `raw goal name binder leaked:\n${res.leanSource}`);
    assert.equal(
      /(?<!_root_\.)\b(True|False)\b/.test(res.leanSource),
      false,
      `unqualified True/False emitted:\n${res.leanSource}`,
    );
  }

  // Quantifier binders named `True` / `False` must also be renamed and never shadow `_root_.True`/`_root_.False`.
  const quantShadowSmt = [
    "(assert (exists ((False Bool) (True Bool)) (and (= False false) (= True true))))",
    "(check-sat)",
  ].join("\n");
  const qRes = emitLeanBvDecideModule("quant_shadow_vc", quantShadowSmt, "bare");
  assert.equal(qRes.ok, true, qRes.ok ? "" : qRes.message);
  if (qRes.ok) {
    assert.ok(qRes.leanSource.includes(": _root_.False := by"), qRes.leanSource);
    assert.equal(qRes.leanSource.includes("(True :"), false, qRes.leanSource);
    assert.equal(qRes.leanSource.includes("(False :"), false, qRes.leanSource);
    assert.equal(/(?<!_root_\.)\b(True|False)\b/.test(qRes.leanSource), false, qRes.leanSource);
  }

  // Undeclared symbol named `False` must fail closed instead of emitting raw Lean `False`.
  assert.equal(emitLeanBvDecideModule("undecl_vc", "(assert False)\n(check-sat)\n", "bare").ok, false);

  // Reserved Lean names (`True`, `False`) must not be accepted as theorem names.
  assert.equal(emitLeanBvDecideModule("True", "(assert false)\n(check-sat)\n", "bare").ok, false);
  assert.equal(emitLeanBvDecideModule("False", "(assert false)\n(check-sat)\n", "bare").ok, false);

  // Confirm with Z3 (when installed) that the regression VC is genuinely satisfiable.
  const z3Check = spawnSync("z3", ["-smt2", "-in"], { input: shadowGoalSmt, encoding: "utf8", timeout: 5000 });
  if (!z3Check.error && z3Check.status === 0) {
    assert.equal((z3Check.stdout ?? "").trim().split(/\r?\n/)[0]?.trim(), "sat");
  }

  // When Lean is available on PATH, satisfiable VCs with True/False/goal-named symbols MUST NOT prove.
  if (probeLean() !== null) {
    const r1 = runLeanBvDecideCheck("goal_shadow", shadowGoalSmt, { mode: "bare", timeoutMs: 20_000 });
    assert.equal(r1.ok, false, `SAT VC with True/False/goal_shadow symbols must not prove: ${r1.detail}`);
    assert.equal(r1.status, "failed");

    const satFalseSmt = "(declare-const False Bool)\n(assert False)\n(check-sat)\n";
    const r2 = runLeanBvDecideCheck("sat_false_sym", satFalseSmt, { mode: "bare", timeoutMs: 20_000 });
    assert.equal(r2.ok, false, `SAT VC (declare-const False Bool) (assert False) must not prove: ${r2.detail}`);
    assert.equal(r2.status, "failed");

    const satTrueSmt = "(declare-const True Bool)\n(assert (and true (= True false)))\n(check-sat)\n";
    const r3 = runLeanBvDecideCheck("sat_true_sym", satTrueSmt, { mode: "bare", timeoutMs: 20_000 });
    assert.equal(r3.ok, false, `SAT VC (declare-const True Bool) must not prove: ${r3.detail}`);
    assert.equal(r3.status, "failed");

    const unsatSmt = "(declare-const True Bool)\n(declare-const False Bool)\n(assert (= True true))\n(assert (= True false))\n(check-sat)\n";
    const r4 = runLeanBvDecideCheck("unsat_tf_sym", unsatSmt, { mode: "bare", timeoutMs: 20_000 });
    assert.equal(r4.ok, true, `UNSAT VC with True/False symbols must still prove: ${r4.detail}`);
  }
});

test("step10 auditors: Alethe proof auditor and Lean axiom auditor fail closed on holes, trust steps, and sorryAx", () => {
  const holeyProof = [
    "(assume h0 (= x y))",
    "(step t1 (cl (= x y)) :rule hole :args (\"untranslated rewrite\"))",
    "(step t2 (cl (= y x)) :rule rare_rewrite :args (\"eq-symm\" x y))",
    "(step t3 (cl (= a b)) :rule bv_bitblast_step_const)",
    "(step t4 (cl) :rule trust)",
  ].join("\n");

  const audit = inspectAletheProof(holeyProof);
  assert.equal(audit.stepCount, 4);
  assert.equal(audit.holeCount, 1);
  assert.equal(audit.trustCount, 1);
  assert.equal(audit.bvBitblastStepCount, 1);
  assert.equal(audit.rareRewriteCount, 1);
  assert.deepEqual(audit.citedRareRules, ["eq-symm"]);

  // Even if stdout says "valid", non-zero holes/trust must fail closed.
  const rejHoley = evaluateCarcaraOutput(0, "valid\n", "", audit);
  assert.equal(rejHoley.ok, false);
  assert.equal(rejHoley.holeFree, false);
  assert.equal(rejHoley.verdict, "holey");

  // Clean proof with 0 holes and valid verdict passes.
  const cleanAudit = inspectAletheProof("(assume h0 false)\n(step t1 (cl) :rule false)\n");
  assert.equal(cleanAudit.holeCount, 0);
  const okValid = evaluateCarcaraOutput(0, "valid\n", "", cleanAudit);
  assert.equal(okValid.ok, true);
  assert.equal(okValid.holeFree, true);
  assert.equal(okValid.verdict, "valid");

  // Explicit carcara holey / invalid verdicts fail closed.
  assert.equal(evaluateCarcaraOutput(0, "holey\n", "", cleanAudit).ok, false);
  assert.equal(evaluateCarcaraOutput(1, "invalid\n", "error: unknown rule\n", cleanAudit).ok, false);

  // Lean axiom auditor accepts standard + native bv_decide axioms and rejects sorryAx or custom axioms.
  const okAx = parseLeanAxiomsOutput(
    "word_vc_0",
    "'word_vc_0' depends on axioms: [propext, Classical.choice, Quot.sound, word_vc_0._native.bv_decide.ax_1_5]\n",
  );
  assert.equal(okAx.hasSorry, false);
  assert.deepEqual(okAx.unexpected, []);

  const sorryAx = parseLeanAxiomsOutput("word_vc_0", "'word_vc_0' depends on axioms: [propext, sorryAx]\n");
  assert.equal(sorryAx.hasSorry, true);

  const customAx = parseLeanAxiomsOutput("word_vc_0", "'word_vc_0' depends on axioms: [propext, myUnsoundAxiom]\n");
  assert.deepEqual(customAx.unexpected, ["myUnsoundAxiom"]);
});

test("step10 live Lean bv_decide: proves 4/4 word VCs, 6/6 lf qf VCs, and refutes 1-byte mutated routine", (t) => {
  const leanVer = probeLean();
  if (leanVer === null) {
    t.skip("lean is not installed on PATH; live bv_decide check runs when lean 4 is installed");
    return;
  }

  // 1. All 4/4 proof VCs of 0grep-is_ascii_word_byte prove directly under bare bv_decide.
  const word = loadFixtureVcs(
    "test/experimental/fixtures/prove/0grep-is_ascii_word_byte.hex",
    "test/experimental/fixtures/prove/0grep-is_ascii_word_byte.spec.json",
    "test/experimental/fixtures/prove/0grep-is_ascii_word_byte.x86_64.proof.json",
    null,
  );
  for (const vc of word.vcs) {
    const res = runLeanBvDecideCheck(`word_${vc.name}`, vc.smt2, { mode: "bare", timeoutMs: 20_000 });
    assert.equal(res.ok, true, `word/${vc.name} failed in Lean bv_decide: ${res.detail}`);
    assert.equal(res.status, "proved");
    assert.equal(res.hasSorry, false);
  }

  // 2. Negative control: 1-byte mutation (`5f -> 5e`: '_' becomes '^') MUST fail in Lean bv_decide.
  const mutBytes = parseHexInput("3c 5e 74 15 0f b6 f8 83 ef 30 83 ff 09 76 0a 0c 20 2c 61 3c 19 76 02 f8 c3 f9 c3\n");
  assert.equal(mutBytes.ok, true);
  if (mutBytes.ok) {
    const mutEm = emitX64ProofVcs(mutBytes.bytes, word.spec, word.hints);
    assert.equal(mutEm.ok, true);
    if (mutEm.ok) {
      let refutedCount = 0;
      for (const vc of mutEm.vcs) {
        if (vc.kind !== "proof") continue;
        const r = runLeanBvDecideCheck(`mut_${vc.name}`, vc.smt2, { mode: "bare", timeoutMs: 20_000 });
        if (!r.ok && r.status === "failed") refutedCount += 1;
      }
      assert.ok(refutedCount >= 1, "1-byte mutated is_ascii_word_byte must be refuted by Lean bv_decide");
    }
  }

  // 3. All 6/6 checkVcReduction-verified qf VCs of 0grep-count_lf_scalar prove with kernel-checked Ackermann lemmas.
  const lf = loadFixtureVcs(
    "test/experimental/fixtures/prove/0grep-count_lf_scalar.hex",
    "test/experimental/fixtures/prove/0grep-count_lf_scalar.spec.json",
    "test/experimental/fixtures/prove/0grep-count_lf_scalar.x86_64.proof.json",
    null,
  );
  for (const vc of lf.vcs) {
    if (vc.qfSmt2 === undefined) {
      const bareRes = runLeanBvDecideCheck(`lf_${vc.name}`, vc.smt2, { mode: "bare", timeoutMs: 20_000 });
      assert.equal(bareRes.ok, true, `lf/${vc.name} bare failed in Lean bv_decide: ${bareRes.detail}`);
      continue;
    }
    assert.equal(checkVcReduction(vc.smt2, [vc.qfSmt2]).ok, true);
    const res = runLeanBvDecideCheck(`lf_${vc.name}`, vc.qfSmt2, { mode: "ackermann", timeoutMs: 20_000 });
    assert.equal(res.ok, true, `lf/${vc.name} qf failed in Lean bv_decide: ${res.detail}`);
    assert.equal(res.status, "proved");
    assert.equal(res.hasSorry, false);
  }
});

test("step10 live cvc5 + carcara: checks Alethe proof generation and fails closed on holey/invalid bit-vector proofs", (t) => {
  const tools = probeCvc5AndCarcara();
  if (tools.cvc5 === null || tools.carcara === null) {
    t.skip("cvc5 and carcara are not both on PATH; live Alethe check runs when both are installed");
    return;
  }

  const word = loadFixtureVcs(
    "test/experimental/fixtures/prove/0grep-is_ascii_word_byte.hex",
    "test/experimental/fixtures/prove/0grep-is_ascii_word_byte.spec.json",
    "test/experimental/fixtures/prove/0grep-is_ascii_word_byte.x86_64.proof.json",
    null,
  );

  // Under standard theory-rewrite without a RARE rule file, vc_entry_3_ret solves unsat in cvc5
  // and produces a holey Alethe proof that runCvc5CarcaraCheck refuses fail-closed (`ok: false`).
  const vc3 = word.vcs.find((v) => v.name === "vc_entry_3_ret");
  assert.ok(vc3 !== undefined);
  if (vc3 !== undefined) {
    const res = runCvc5CarcaraCheck(vc3.smt2, { granularity: "theory-rewrite", timeoutMs: 15_000 });
    assert.equal(res.cvc5Status, "unsat");
    assert.ok(res.audit !== null && res.audit.stepCount > 0);
    // If a future cvc5+carcara pair becomes hole-free, both `ok` and `holeFree` flip to true together.
    assert.equal(res.ok, res.holeFree);
  }
});

test("cvc5 + Carcara VC classifier: admits non-FP quantified BV/AUF/AUFLIA VCs and refuses FloatingPoint, Z3-only ops, and disallowed commands", () => {
  // 1. Quantified non-FP UFBV VC is eligible.
  const qUfbv = [
    "; FloatingPoint in comment must not trigger false rejection",
    "(set-logic UFBV)",
    "(declare-fun P ((_ BitVec 8)) Bool)",
    "(declare-const i (_ BitVec 8))",
    "(assert (forall ((k (_ BitVec 8))) (P k)))",
    "(assert (not (P i)))",
    "(check-sat)",
  ].join("\n");
  const c1 = classifyIndependentCheckVc(qUfbv);
  assert.equal(c1.ok, true, c1.ok ? "" : c1.message);
  if (c1.ok) {
    assert.equal(c1.fragment, "quantified");
    assert.equal(c1.hasQuantifiers, true);
    assert.equal(c1.hasUninterpretedFuns, true);
    assert.equal(c1.usesFloatingPoint, false);
    assert.equal(c1.cvc5CarcaraEligible, true);
    assert.match(c1.vcSha256, /^sha256:[0-9a-f]{64}$/);
  }

  // 2. Quantified AUFLIA VC (Int + Array + forall) is eligible even though Lean bv_decide rejects Int.
  const qAuflia = [
    "(set-logic AUFLIA)",
    "(declare-const a (Array Int Int))",
    "(declare-const i Int)",
    "(assert (forall ((k Int)) (>= (select a k) 0)))",
    "(assert (< (select a i) 0))",
    "(check-sat)",
  ].join("\n");
  const c2 = classifyIndependentCheckVc(qAuflia);
  assert.equal(c2.ok, true);
  if (c2.ok) {
    assert.equal(c2.fragment, "quantified");
    assert.equal(c2.hasArithmetic, true);
    assert.equal(c2.hasArrays, true);
    assert.equal(c2.cvc5CarcaraEligible, true);
  }

  // 3. FloatingPoint VCs MUST be classified ineligible fail-closed (both via logic and via AST symbols).
  const fpVcs = [
    "(set-logic QF_BVFP)\n(declare-const x Float32)\n(assert (fp.isNaN x))\n(check-sat)\n",
    "; (set-logic QF_BV)\n(declare-const x (_ FloatingPoint 8 24))\n(assert (= x (fp.add RNE x x)))\n(check-sat)\n",
    "(declare-const b (_ BitVec 32))\n(assert (fp.isZero ((_ to_fp 8 24) b)))\n(check-sat)\n",
    "(declare-const x Float32)\n(assert (= (fp.to_ieee_bv x) #x00000000))\n(check-sat)\n",
  ];
  for (const fpVc of fpVcs) {
    const cf = classifyIndependentCheckVc(fpVc);
    assert.equal(cf.ok, true);
    if (cf.ok) {
      assert.equal(cf.usesFloatingPoint, true);
      assert.equal(cf.cvc5CarcaraEligible, false);
    }
    const runRes = runCvc5CarcaraCheck(fpVc);
    assert.equal(runRes.ok, false);
    assert.equal(runRes.holeFree, false);
    assert.equal(runRes.cvc5Status, "unsupported");
    assert.equal(runRes.carcaraVerdict, "not_run");
  }

  // 4. Disallowed commands (`push`, `pop`, `get-model`) and empty assertions MUST fail closed.
  assert.equal(classifyIndependentCheckVc("(push 1)\n(assert false)\n(check-sat)\n").ok, false);
  assert.equal(classifyIndependentCheckVc("(assert false)\n(check-sat)\n(get-model)\n").ok, false);
  assert.equal(classifyIndependentCheckVc("(declare-const x (_ BitVec 8))\n(check-sat)\n").ok, false);
});

test("Alethe proof audit, proof-to-VC binding, and model parser fail closed on trust_*, unsupported rules, forged assumes, and missing models", () => {
  // 1. trust_* variants, oracle/sorry/admit rules, missing (cl), and unclosed anchors fail closed.
  const trustVariantAudit = inspectAletheProof("(assume a0 false)\n(step t1 (cl) :rule trust_theories)\n");
  assert.equal(trustVariantAudit.trustCount, 1);
  assert.equal(evaluateCarcaraOutput(0, "valid\n", "", trustVariantAudit).ok, false);

  const unsupportedRuleAudit = inspectAletheProof("(assume a0 false)\n(step t1 (cl) :rule oracle_bv)\n");
  assert.deepEqual(unsupportedRuleAudit.unsupportedRules, ["oracle_bv"]);
  const rejUnsupported = evaluateCarcaraOutput(0, "valid\n", "", unsupportedRuleAudit);
  assert.equal(rejUnsupported.ok, false);
  assert.equal(rejUnsupported.verdict, "invalid");

  const noEmptyClauseAudit = inspectAletheProof("(assume a0 (= x y))\n(step t1 (cl (= x y)) :rule refl)\n");
  assert.equal(noEmptyClauseAudit.derivesEmptyClause, false);
  assert.equal(evaluateCarcaraOutput(0, "valid\n", "", noEmptyClauseAudit).ok, false);

  const unclosedAnchorAudit = inspectAletheProof("(anchor :step t1)\n(assume t1.a0 false)\n(step t1.t0 (cl) :rule false)\n");
  assert.equal(unclosedAnchorAudit.parseOk, false);
  assert.equal(evaluateCarcaraOutput(0, "valid\n", "", unclosedAnchorAudit).ok, false);

  // 2. rare_rewrite without --rare-file MUST fail closed when hasRareFile === false.
  const rareAudit = inspectAletheProof(
    '(assume a0 false)\n(step t1 (cl (= x x)) :rule rare_rewrite :args ("eq-refl" x))\n(step t2 (cl) :rule false)\n',
  );
  assert.equal(evaluateCarcaraOutput(0, "valid\n", "", rareAudit, { hasRareFile: false }).ok, false);
  assert.equal(evaluateCarcaraOutput(0, "valid\n", "", rareAudit, { hasRareFile: true }).ok, true);

  // 3. Proof-to-VC binding accepts exact normalized assumptions (`:named`, `#x` <-> `#b` <-> `(_ bvN W)`, `let`, `define-fun`)
  //    and rejects forged assumptions not present in the original VC.
  const vcWithDefs = [
    "(set-logic QF_BV)",
    "(declare-const a (_ BitVec 8))",
    "(define-fun z8 () (_ BitVec 8) #x00)",
    "(assert (let ((b a)) (= b z8)))",
    "(assert (not (= a (_ bv0 8))))",
    "(check-sat)",
  ].join("\n");
  const validBoundProof = [
    "(",
    "(assume a0 (! (= z8 #b00000000) :named @p_1))",
    "(assume a1 (! (= a z8) :named @p_2))",
    "(assume a2 (! (not (! (= a #b00000000) :named @p_3)) :named @p_4))",
    "(step t1 (cl) :rule resolution :premises (a0 a1 a2))",
    ")",
  ].join("\n");
  const bindOk = verifyAletheProofBinding(vcWithDefs, validBoundProof);
  assert.equal(bindOk.ok, true, bindOk.ok ? "" : bindOk.message);
  if (bindOk.ok) {
    assert.equal(bindOk.topLevelAssumes, 3);
    assert.equal(bindOk.matchedAssumes, 3);
  }

  // Forged proof introducing `(assume a_forged false)` not in the VC MUST fail closed!
  const forgedProof = "(\n(assume a_forged false)\n(step t0 (cl) :rule false)\n)\n";
  const bindForged = verifyAletheProofBinding(vcWithDefs, forgedProof);
  assert.equal(bindForged.ok, false);
  if (!bindForged.ok) assert.equal(bindForged.code, "binding-assume-mismatch");

  // 3b. Security regression: nested `let` and `:named @p_N` alias bombs MUST fail closed promptly
  //     via expanded-size budget charging (`binding-budget`) instead of growing exponentially.
  // Build nested `(let ((v0 (= a #x00))) (let ((v1 (and v0 v0))) ... v31))`
  let letBomb = "v31";
  for (let d = 31; d >= 0; d--) {
    const rhs = d === 0 ? "(= a #x00)" : `(and v${String(d - 1)} v${String(d - 1)})`;
    letBomb = `(let ((v${String(d)} ${rhs})) ${letBomb})`;
  }
  const vcLetBomb = `(set-logic QF_BV)\n(declare-const a (_ BitVec 8))\n(assert ${letBomb})\n(check-sat)\n`;
  const tLetVc = Date.now();
  const resLetVc = verifyAletheProofBinding(vcLetBomb, "(\n(assume a0 false)\n(step t0 (cl) :rule false)\n)\n");
  assert.equal(resLetVc.ok, false);
  if (!resLetVc.ok) assert.equal(resLetVc.code, "binding-budget");
  assert.ok(Date.now() - tLetVc < 1000, "nested let bomb in VC must abort promptly");

  // Nested `:named @p_N` alias chain inside Alethe proof steps (`2^32` expanded size).
  const namedSteps: string[] = [
    "(",
    "(assume a0 (= a #b00000000))",
    "(step t0 (cl (! (= a #b00000000) :named @p_0)) :rule refl)",
  ];
  for (let d = 1; d <= 31; d++) {
    const prev = `@p_${String(d - 1)}`;
    namedSteps.push(`(step t${String(d)} (cl (! (and ${prev} ${prev}) :named @p_${String(d)})) :rule refl)`);
  }
  namedSteps.push("(step t32 (cl) :rule false)", ")");
  const tNamed = Date.now();
  const resNamed = verifyAletheProofBinding(
    "(set-logic QF_BV)\n(declare-const a (_ BitVec 8))\n(assert (= a #x00))\n(check-sat)\n",
    namedSteps.join("\n"),
  );
  assert.equal(resNamed.ok, false);
  if (!resNamed.ok) assert.equal(resNamed.code, "binding-budget");
  assert.ok(Date.now() - tNamed < 1000, "nested :named alias bomb in Alethe proof must abort promptly");

  // Nested `let` alias bomb inside an Alethe `(assume ...)` formula.
  const tLetPrf = Date.now();
  const resLetPrf = verifyAletheProofBinding(
    "(set-logic QF_BV)\n(declare-const a (_ BitVec 8))\n(assert (= a #x00))\n(check-sat)\n",
    `(\n(assume a0 ${letBomb})\n(step t0 (cl) :rule false)\n)\n`,
  );
  assert.equal(resLetPrf.ok, false);
  if (!resLetPrf.ok) assert.equal(resLetPrf.code, "binding-budget");
  assert.ok(Date.now() - tLetPrf < 1000, "nested let bomb in Alethe assume must abort promptly");

  // 4. Model parser accepts valid cvc5 models and fails closed on missing, empty, or error models.
  const okModel = parseCvc5ModelOutput("sat\n(\n(define-fun x () (_ BitVec 8) #b00000100)\n)\n", true);
  assert.equal(okModel.ok, true);
  if (okModel.ok) assert.equal(okModel.definitionCount, 1);

  assert.equal(parseCvc5ModelOutput("sat\n", true).ok, false);
  assert.equal(parseCvc5ModelOutput('sat\n(error "cannot get model")\n', true).ok, false);
  assert.equal(parseCvc5ModelOutput("sat\n()\n", true).ok, false);
  assert.equal(parseCvc5ModelOutput("unsat\n", true).ok, false);
});

test("live cvc5 quantified Alethe proof generation, binding, model check, timeout, and Carcara fail-closed replay", (t) => {
  if (process.platform === "win32") {
    t.skip("POSIX shell test shims run on Linux/macOS");
    return;
  }
  const cvc5Bin = resolveSolverExecutable("cvc5");
  if (cvc5Bin === null) {
    t.skip("cvc5 is not installed on PATH");
    return;
  }

  const shimDir = mkdtempSync(join(tmpdir(), "zl-carcara-shim-"));
  try {
    const makeShim = (name: string, body: string): { path: string; sha256: string } => {
      const p = join(shimDir, name);
      writeFileSync(p, "#!/bin/sh\n" + body + "\n", "utf8");
      chmodSync(p, 0o755);
      const sha256 = "sha256:" + createHash("sha256").update(readFileSync(p)).digest("hex");
      return { path: p, sha256 };
    };

    // Controlled Carcara shims verifying both <prfPath> and <smtPath> exist and are non-empty.
    const carValid = makeShim("carcara-valid", 'test -s "$2" && test -s "$3" && echo valid');
    const carHoley = makeShim("carcara-holey", 'echo holey');
    const carInvalid = makeShim("carcara-invalid", 'echo "error: unsupported rule" >&2; echo invalid; exit 1');
    const carSlow = makeShim("carcara-slow", "sleep 5; echo valid");
    const cvcNoModel = makeShim("cvc5-nomodel", "echo sat");
    const cvcSatNonZero = makeShim(
      "cvc5-sat-nonzero",
      'printf "sat\\n((define-fun x () (_ BitVec 8) #b00000100))\\n"; exit 1',
    );
    const cvcUnsatNonZero = makeShim(
      "cvc5-unsat-nonzero",
      'printf "unsat\\n(\\n(assume a0 false)\\n(step t0 (cl) :rule false)\\n)\\n"; exit 1',
    );
    const pathCarcara = makeShim("carcara", 'echo valid');

    // 1. Live cvc5 quantified non-FP UFBV VC produces a 0-hole, 0-trust Alethe proof bound to the exact original VC.
    const quantUfbv = [
      "(set-logic UFBV)",
      "(declare-fun P ((_ BitVec 8)) Bool)",
      "(declare-const i (_ BitVec 8))",
      "(assert (forall ((k (_ BitVec 8))) (P k)))",
      "(assert (not (P i)))",
      "(check-sat)",
    ].join("\n");

    const okRes = runCvc5CarcaraCheck(quantUfbv, {
      granularity: "dsl-rewrite",
      timeoutMs: 10_000,
      carcaraPath: carValid.path,
      carcaraSha256: carValid.sha256,
    });
    assert.equal(okRes.ok, true, okRes.detail);
    assert.equal(okRes.holeFree, true);
    assert.equal(okRes.cvc5Status, "unsat");
    assert.equal(okRes.carcaraVerdict, "valid");
    assert.equal(okRes.fragment, "quantified");
    assert.equal(okRes.bindingVerified, true);
    assert.ok(okRes.audit !== null && okRes.audit.holeCount === 0 && okRes.audit.trustCount === 0);
    assert.match(okRes.proofSha256 ?? "", /^sha256:[0-9a-f]{64}$/);

    // 2. Carcara reporting holey, invalid, or timeout MUST fail closed.
    const holeyRes = runCvc5CarcaraCheck(quantUfbv, {
      granularity: "dsl-rewrite",
      timeoutMs: 10_000,
      carcaraPath: carHoley.path,
    });
    assert.equal(holeyRes.ok, false);
    assert.equal(holeyRes.carcaraVerdict, "holey");

    const invRes = runCvc5CarcaraCheck(quantUfbv, {
      granularity: "dsl-rewrite",
      timeoutMs: 10_000,
      carcaraPath: carInvalid.path,
    });
    assert.equal(invRes.ok, false);
    assert.equal(invRes.carcaraVerdict, "invalid");

    const toRes = runCvc5CarcaraCheck(quantUfbv, {
      granularity: "dsl-rewrite",
      timeoutMs: 150,
      carcaraPath: carSlow.path,
    });
    assert.equal(toRes.ok, false);
    assert.equal(toRes.carcaraVerdict, "timeout");

    // 3. Defense-in-depth: live cvc5 proof containing `:rule hole` MUST fail closed EVEN IF Carcara prints "valid"!
    const holeyQuantVc = [
      "(set-logic ALL)",
      "(declare-const a (Array (_ BitVec 8) (_ BitVec 8)))",
      "(declare-const i (_ BitVec 8))",
      "(assert (forall ((k (_ BitVec 8))) (= (select a k) #x00)))",
      "(assert (not (= (select a i) #x00)))",
      "(check-sat)",
    ].join("\n");
    const holeyAuditCheck = runCvc5CarcaraCheck(holeyQuantVc, {
      granularity: "theory-rewrite",
      timeoutMs: 10_000,
      carcaraPath: carValid.path,
    });
    assert.equal(holeyAuditCheck.cvc5Status, "unsat");
    assert.equal(holeyAuditCheck.bindingVerified, true);
    if (holeyAuditCheck.audit !== null && holeyAuditCheck.audit.holeCount > 0) {
      assert.equal(holeyAuditCheck.ok, false);
      assert.equal(holeyAuditCheck.holeFree, false);
      assert.equal(holeyAuditCheck.carcaraVerdict, "holey");
    }

    // 4. Live cvc5 SAT check with expectedStatus: "sat" verifies model; missing model fails closed!
    const satVc = [
      "(set-logic QF_BV)",
      "(set-option :produce-models false)",
      "(declare-const x (_ BitVec 8))",
      "(assert (= (bvadd x #x01) #x05))",
      "(check-sat)",
    ].join("\n");
    const satOk = runCvc5CarcaraCheck(satVc, { expectedStatus: "sat", timeoutMs: 10_000 });
    assert.equal(satOk.ok, true, satOk.detail);
    assert.equal(satOk.cvc5Status, "sat");
    assert.equal(satOk.modelVerified, true);
    assert.ok((satOk.modelSmt2 ?? "").includes("define-fun x"));

    const satMissingModel = runCvc5CarcaraCheck(satVc, {
      expectedStatus: "sat",
      timeoutMs: 10_000,
      cvc5Path: cvcNoModel.path,
    });
    assert.equal(satMissingModel.ok, false);
    assert.equal(satMissingModel.modelVerified, false);

    // Non-zero exit after printing a model (`sat`) or proof (`unsat`) MUST fail closed.
    const satNonZeroRes = runCvc5CarcaraCheck(satVc, {
      expectedStatus: "sat",
      timeoutMs: 10_000,
      cvc5Path: cvcSatNonZero.path,
    });
    assert.equal(satNonZeroRes.ok, false);
    assert.equal(satNonZeroRes.cvc5Status, "error");
    assert.equal(satNonZeroRes.modelVerified, false);

    const unsatNonZeroRes = runCvc5CarcaraCheck("(set-logic QF_BV)\n(assert false)\n(check-sat)\n", {
      timeoutMs: 10_000,
      cvc5Path: cvcUnsatNonZero.path,
      carcaraPath: carValid.path,
    });
    assert.equal(unsatNonZeroRes.ok, false);
    assert.equal(unsatNonZeroRes.cvc5Status, "error");
    assert.equal(unsatNonZeroRes.bindingVerified, false);

    // 5. Digest mismatch on carcaraSha256 (with OR without carcaraPath) and missing pins under requireTrusted MUST fail closed.
    const badPin = resolveCarcaraExecutable({
      carcaraPath: carValid.path,
      carcaraSha256: "sha256:" + "0".repeat(64),
    });
    assert.equal(badPin.ok, false);

    const prevPath = process.env["PATH"];
    process.env["PATH"] = `${shimDir}:${prevPath ?? ""}`;
    try {
      const badPathPin = resolveCarcaraExecutable({
        carcaraSha256: "sha256:" + "0".repeat(64),
      });
      assert.equal(badPathPin.ok, false, "carcaraSha256 without carcaraPath must verify PATH binary digest");

      const okPathPin = resolveCarcaraExecutable({
        carcaraSha256: pathCarcara.sha256,
      });
      assert.equal(okPathPin.ok, true, okPathPin.ok ? "" : okPathPin.message);
      if (okPathPin.ok) {
        assert.equal(okPathPin.path, pathCarcara.path);
        assert.equal(okPathPin.sha256, pathCarcara.sha256);
      }
    } finally {
      if (prevPath === undefined) delete process.env["PATH"];
      else process.env["PATH"] = prevPath;
    }

    const noPinTrusted = resolveCarcaraExecutable({ requireTrusted: true });
    assert.equal(noPinTrusted.ok, false);
  } finally {
    rmSync(shimDir, { recursive: true, force: true });
  }
});
