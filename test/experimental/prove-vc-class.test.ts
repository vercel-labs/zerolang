import assert from "node:assert/strict";
import { test } from "node:test";

import { buildVcCensus, classifySmtVc } from "../../src/experimental/prove/vc-class.ts";

test("classifySmtVc classifies pure QF_BV, arrays, quantifiers, LIA fast-path, and FP VCs accurately", () => {
  const pure = classifySmtVc({
    vc_name: "vc_pure_bv",
    smt2: "(set-logic QF_BV)\n(declare-const x (_ BitVec 64))\n(assert (not (= (bvxor x x) #x0000000000000000)))\n(check-sat)\n",
  });
  assert.deepEqual(pure.classes, ["pure_qf_bv"]);
  assert.equal(pure.max_assurance_cap, "mechanized_certified");
  assert.deepEqual(pure.blocking_reasons, []);

  const arr = classifySmtVc({
    vc_name: "vc_array",
    smt2: "(set-logic QF_ABV)\n(declare-const mem (Array (_ BitVec 64) (_ BitVec 8)))\n(assert (= (select (store mem #x0000000000000000 #x2a) #x0000000000000000) #x2a))\n",
  });
  assert.equal(arr.uses_arrays, true);
  assert.equal(arr.primary_class, "arrays_read_over_write");
  assert.equal(arr.max_assurance_cap, "mechanized_certified");

  const quant = classifySmtVc({
    vc_name: "vc_quant",
    smt2: "(declare-const mem (Array (_ BitVec 64) (_ BitVec 8)))\n(assert (forall ((i (_ BitVec 64))) (=> (bvult i #x0000000000000008) (= (select mem i) #x00))))\n",
  });
  assert.equal(quant.uses_quantifiers, true);
  assert.equal(quant.uses_arrays, true);
  assert.equal(quant.primary_class, "quantified_hypotheses");
  assert.equal(quant.max_assurance_cap, "solver_crosschecked");
  assert.ok(quant.blocking_reasons.includes("quantified-hypotheses-require-verified-ground-instances"));

  const lia = classifySmtVc({
    vc_name: "vc_lia",
    smt2: "(set-logic QF_LIA)\n(declare-const n Int)\n(assert (> n 0))\n",
    used_lia_translate: true,
  });
  assert.equal(lia.uses_lia, true);
  assert.equal(lia.max_assurance_cap, "solver_crosschecked");
  assert.ok(lia.blocking_reasons.includes("lia-translate-requires-bv-resolve-or-lia-certificate"));

  const fp = classifySmtVc({
    vc_name: "vc_fp",
    smt2: "(set-logic QF_BVFP)\n(declare-const a Float32)\n(assert (fp.isNaN (fp.add RNE a a)))\n",
  });
  assert.equal(fp.uses_fp, true);
  assert.equal(fp.primary_class, "floating_point");
  assert.equal(fp.max_assurance_cap, "solver_crosschecked");
  assert.ok(fp.blocking_reasons.includes("floating-point-capped-at-solver-crosschecked"));
});

test("classifySmtVc negative controls block cache hits and flag rewriter-closed goals while ignoring comments", () => {
  // Comment mentioning `forall` and `fp.add` MUST NOT misclassify a pure QF_BV VC.
  const commented = classifySmtVc({
    vc_name: "vc_comment_only",
    smt2: "; note: no forall or fp.add or Array here\n(set-logic QF_BV)\n(declare-const x (_ BitVec 32))\n(assert (= x x))\n",
  });
  assert.deepEqual(commented.classes, ["pure_qf_bv"]);
  assert.equal(commented.max_assurance_cap, "mechanized_certified");

  // Cache hit MUST be blocked on certified paths (`A2-14`).
  const cached = classifySmtVc({
    vc_name: "vc_cached",
    smt2: "(set-logic QF_BV)\n(assert false)\n",
    cache_hit: true,
  });
  assert.equal(cached.max_assurance_cap, "blocked");
  assert.ok(cached.blocking_reasons.includes("cache-hit-disallowed-on-certified-path"));

  // Rewriter-closed VC cannot claim mechanized_certified without explicit rewrite steps.
  const rw = classifySmtVc({
    vc_name: "vc_rewriter",
    smt2: "(set-logic QF_BV)\n(assert false)\n",
    rewriter_closed: true,
  });
  assert.equal(rw.max_assurance_cap, "solver_crosschecked");
  assert.ok(rw.blocking_reasons.includes("rewriter-closed-requires-explicit-rewrite-certificate"));

  const census = buildVcCensus([
    { vc_name: "a", smt2: "(set-logic QF_BV)(assert false)" },
    { vc_name: "b", smt2: "(set-logic QF_BVFP)(assert (fp.isNaN x))" },
    { vc_name: "c", smt2: "(set-logic QF_BV)(assert false)", cache_hit: true },
  ]);
  assert.equal(census.total_vcs, 3);
  assert.equal(census.certified_eligible_count, 1);
  assert.equal(census.fp_capped_count, 1);
  assert.equal(census.cache_blocked_count, 1);

  // `(set-logic ALL)` on a pure BV VC MUST NOT be misclassified as floating_point.
  const logicAll = classifySmtVc({
    vc_name: "vc_logic_all_bv",
    smt2: "(set-logic ALL)\n(declare-const x (_ BitVec 64))\n(assert (= x x))\n",
  });
  assert.equal(logicAll.uses_fp, false);
  assert.deepEqual(logicAll.classes, ["pure_qf_bv"]);
  assert.equal(logicAll.max_assurance_cap, "mechanized_certified");

  // Semicolon inside a quoted SMT-LIB symbol `|a;b|` MUST NOT truncate subsequent `forall` or `Int` tokens.
  const quotedSemi = classifySmtVc({
    vc_name: "vc_quoted_semicolon",
    smt2: "(declare-const |sym;comment| (_ BitVec 64)) (assert (forall ((i Int)) (> i 0)))\n",
  });
  assert.equal(quotedSemi.uses_quantifiers, true);
  assert.equal(quotedSemi.uses_lia, true);
  assert.equal(quotedSemi.max_assurance_cap, "solver_crosschecked");

  // Quoted theory aliases `|Int|` and `|Float32|` MUST still be detected and capped (`#discussion_r5067017062`).
  const quotedInt = classifySmtVc({
    vc_name: "vc_quoted_int",
    smt2: "(declare-const n |Int|)\n(assert (> n 0))\n",
  });
  assert.equal(quotedInt.uses_lia, true);
  assert.equal(quotedInt.max_assurance_cap, "solver_crosschecked");

  const quotedFp = classifySmtVc({
    vc_name: "vc_quoted_fp",
    smt2: "(declare-const a |Float32|)\n(assert (= a a))\n",
  });
  assert.equal(quotedFp.uses_fp, true);
  assert.equal(quotedFp.max_assurance_cap, "solver_crosschecked");
});
