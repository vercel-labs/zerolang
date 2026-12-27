import assert from "node:assert/strict";
import { test } from "node:test";

import { parseStrictSExpr, verifyGroundInstantiations } from "../../src/experimental/prove/ground-instances.ts";

test("verifyGroundInstantiations instantiates quantified array hypotheses deterministically", () => {
  const formula =
    "(forall ((i (_ BitVec 64))) (=> (bvult i #x0000000000000004) (= (select mem (bvadd base i)) #x00)))";
  const res = verifyGroundInstantiations(formula, [
    { i: "#x0000000000000000" },
    { i: "#x0000000000000001" },
    { i: "(bvadd offset #x0000000000000002)" },
  ]);
  assert.equal(res.ok, true);
  if (res.ok) {
    assert.deepEqual(res.bound_vars, ["i"]);
    assert.equal(res.instance_count, 3);
    assert.equal(
      res.ground_assertions[0],
      "(assert (=> (bvult #x0000000000000000 #x0000000000000004) (= (select mem (bvadd base #x0000000000000000)) #x00)))",
    );
    assert.equal(res.ground_conjunction_sha256.length, 64);
    const res2 = verifyGroundInstantiations(formula, [
      { i: "#x0000000000000000" },
      { i: "#x0000000000000001" },
      { i: "(bvadd offset #x0000000000000002)" },
    ]);
    assert.equal(res2.ok, true);
    if (res2.ok) assert.equal(res2.ground_conjunction_sha256, res.ground_conjunction_sha256);
  }
});

test("verifyGroundInstantiations negative controls refuse malformed, missing, extra, non-ground, and nested quantifier inputs", () => {
  const formula = "(forall ((i (_ BitVec 64)) (j (_ BitVec 64))) (= (bvadd i j) (bvadd j i)))";

  // 1. Trailing tokens rejected by strict parser.
  assert.equal(parseStrictSExpr("(= a b) (extra)"), null);

  // 2. Existential quantifier rejected.
  const ex = verifyGroundInstantiations("(exists ((i (_ BitVec 64))) (= i #x0000000000000000))", [{ i: "#x00" }]);
  assert.equal(ex.ok, false);
  if (!ex.ok) assert.equal(ex.code, "not-universal-quantifier");

  // 3. Empty instance list rejected.
  const empty = verifyGroundInstantiations(formula, []);
  assert.equal(empty.ok, false);
  if (!empty.ok) assert.equal(empty.code, "empty-instances");

  // 4. Missing binding rejected.
  const missing = verifyGroundInstantiations(formula, [{ i: "#x00" }]);
  assert.equal(missing.ok, false);
  if (!missing.ok) assert.equal(missing.code, "missing-binding");

  // 5. Unexpected extra binding rejected.
  const extra = verifyGroundInstantiations(formula, [{ i: "#x00", j: "#x01", k: "#x02" }]);
  assert.equal(extra.ok, false);
  if (!extra.ok) assert.equal(extra.code, "unexpected-binding");

  // 6. Non-ground term referencing bound variable or blacklisted free variable rejected.
  const nonGroundBound = verifyGroundInstantiations(formula, [{ i: "(bvadd j #x01)", j: "#x00" }]);
  assert.equal(nonGroundBound.ok, false);
  if (!nonGroundBound.ok) assert.equal(nonGroundBound.code, "non-ground-term");

  const nonGroundFree = verifyGroundInstantiations(formula, [{ i: "skolem_x", j: "#x00" }], ["skolem_x"]);
  assert.equal(nonGroundFree.ok, false);
  if (!nonGroundFree.ok) assert.equal(nonGroundFree.code, "non-ground-term");

  // 7. Nested quantifier / let injection rejected.
  const nestedBody = verifyGroundInstantiations(
    "(forall ((i (_ BitVec 64))) (forall ((k (_ BitVec 64))) (= i k)))",
    [{ i: "#x00" }],
  );
  assert.equal(nestedBody.ok, false);
  if (!nestedBody.ok) assert.equal(nestedBody.code, "nested-quantifier-disallowed");

  const letTerm = verifyGroundInstantiations(formula, [{ i: "(let ((z #x00)) z)", j: "#x01" }]);
  assert.equal(letTerm.ok, false);
  if (!letTerm.ok) assert.equal(letTerm.code, "nested-quantifier-disallowed");

  // 8. SMT-LIB `match` binder inside body or ground term MUST be refused (`#discussion_r5067016843`).
  const matchBody = verifyGroundInstantiations(
    "(forall ((x T)) (match x ((c y) (= x y))))",
    [{ x: "y" }],
  );
  assert.equal(matchBody.ok, false);
  if (!matchBody.ok) assert.equal(matchBody.code, "nested-quantifier-disallowed");

  const matchTerm = verifyGroundInstantiations(formula, [{ i: "(match d ((c v) v))", j: "#x01" }]);
  assert.equal(matchTerm.ok, false);
  if (!matchTerm.ok) assert.equal(matchTerm.code, "nested-quantifier-disallowed");

  // 9. Malformed SMT-LIB bit-vector / binary literals (`#xGG`, `#b2`, `#x`, `#z0`) MUST be rejected (`#discussion_r5067016849`).
  for (const badAtom of ["#xGG", "#b2", "#x", "#b", "#z0", "123abc"]) {
    assert.equal(parseStrictSExpr(badAtom), null, `expected malformed atom '${badAtom}' to fail`);
    const badRes = verifyGroundInstantiations(formula, [{ i: badAtom, j: "#x01" }]);
    assert.equal(badRes.ok, false, `expected malformed ground term '${badAtom}' to fail`);
    if (!badRes.ok) assert.equal(badRes.code, "malformed-sexpr");
  }
});
