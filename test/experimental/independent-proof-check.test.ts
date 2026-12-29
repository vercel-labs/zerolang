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
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { test } from "node:test";

import {
  checkVcReduction,
  emitLeanBvDecideModule,
  emitX64ProofVcs,
  evaluateCarcaraOutput,
  inspectAletheProof,
  parseAndValidateSpec,
  parseLeanAxiomsOutput,
  parseProofHints,
  probeCvc5AndCarcara,
  probeLean,
  runCvc5CarcaraCheck,
  runLeanBvDecideCheck,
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
  assert.equal(lf.vcs.length, 6);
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

  // 2. All 6 VCs of 0grep-count_lf_scalar are quantified on orig and qf-uf-array on checkVcReduction-verified qfSmt2.
  for (const vc of lf.vcs) {
    const orig = emitLeanBvDecideModule(`lf_orig_${vc.name}`, vc.smt2, "bare");
    assert.equal(orig.ok, true);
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
    assert.ok(vc.qfSmt2 !== undefined);
    if (vc.qfSmt2 === undefined) continue;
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
