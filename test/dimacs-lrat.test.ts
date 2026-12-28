import assert from "node:assert/strict";
import { test } from "node:test";

import {
  computeDimacsCnfSha256,
  parseDimacsCnf,
  serializeDimacsCnf,
  verifyLratProof,
  type DimacsCnf,
} from "../src/verify/dimacs-lrat.ts";

test("DIMACS serializer/parser satisfies exact round-trip parse(serialize(C)) === C and rejects malformed/truncated inputs", () => {
  const cnf: DimacsCnf = {
    numVars: 2,
    clauses: [
      [1, 2],
      [1, -2],
      [-1, 2],
      [-1, -2],
    ],
  };
  const serialized = serializeDimacsCnf(cnf);
  const parsed = parseDimacsCnf(serialized);
  assert.equal(parsed.ok, true);
  if (parsed.ok) {
    assert.deepEqual(parsed.cnf, cnf);
    assert.equal(parsed.sha256, computeDimacsCnfSha256(serialized));
  }

  const rTrunc = parseDimacsCnf("p cnf 2 1\n1 2\n");
  assert.equal(rTrunc.ok, false);
  if (!rTrunc.ok) assert.equal(rTrunc.code, "dimacs-truncated-clause");

  const rDrop = parseDimacsCnf("p cnf 2 4\n1 2 0\n1 -2 0\n");
  assert.equal(rDrop.ok, false);
  if (!rDrop.ok) assert.equal(rDrop.code, "dimacs-clause-count-mismatch");

  const rGarbage = parseDimacsCnf("p cnf 2 1\n1 2 0\ngarbage\n");
  assert.equal(rGarbage.ok, false);
  if (!rGarbage.ok) assert.equal(rGarbage.code, "dimacs-bad-token");

  const rOor = parseDimacsCnf("p cnf 2 1\n1 3 0\n");
  assert.equal(rOor.ok, false);
  if (!rOor.ok) assert.equal(rOor.code, "dimacs-literal-out-of-range");

  const rNoHdr = parseDimacsCnf("1 2 0\n");
  assert.equal(rNoHdr.ok, false);
  if (!rNoHdr.ok) assert.equal(rNoHdr.code, "dimacs-missing-header");
});

test("verifyLratProof accepts valid RUP LRAT refutation and rejects wrong CNF digest, forged step, deleted hint, or incomplete proof", () => {
  const cnf: DimacsCnf = {
    numVars: 2,
    clauses: [
      [1, 2],
      [1, -2],
      [-1, 2],
      [-1, -2],
    ],
  };
  const dimacs = serializeDimacsCnf(cnf);
  const cnfSha = computeDimacsCnfSha256(dimacs);
  const goodLrat = [
    "5 1 0 1 2 0",
    "6 -1 0 3 4 0",
    "7 0 5 6 0",
  ].join("\n") + "\n";

  const ok = verifyLratProof(dimacs, goodLrat, cnfSha);
  assert.equal(ok.ok, true, ok.ok ? "" : ok.message);
  if (ok.ok) {
    assert.equal(ok.cnfSha256, cnfSha);
    assert.equal(ok.stepsChecked, 3);
    assert.equal(ok.emptyClauseId, 7);
  }

  const rWrongCnf = verifyLratProof(dimacs, goodLrat, "sha256:" + "0".repeat(64));
  assert.equal(rWrongCnf.ok, false);
  if (!rWrongCnf.ok) assert.equal(rWrongCnf.code, "lrat-cnf-digest-mismatch");

  const rForged = verifyLratProof(dimacs, "5 0 1 0\n");
  assert.equal(rForged.ok, false);
  if (!rForged.ok) assert.equal(rForged.code, "lrat-hint-not-unit");

  const rDeleted = verifyLratProof(dimacs, "5 d 1 0\n6 1 0 1 2 0\n");
  assert.equal(rDeleted.ok, false);
  if (!rDeleted.ok) assert.equal(rDeleted.code, "lrat-missing-hint");

  const rIncomplete = verifyLratProof(dimacs, "5 1 0 1 2 0\n6 -1 0 3 4 0\n");
  assert.equal(rIncomplete.ok, false);
  if (!rIncomplete.ok) assert.equal(rIncomplete.code, "lrat-no-empty-clause");

  const rBadComment = verifyLratProof(dimacs, "corrupt\n" + goodLrat);
  assert.equal(rBadComment.ok, false);
  if (!rBadComment.ok) assert.equal(rBadComment.code, "lrat-bad-comment");

  const rTaut = verifyLratProof(dimacs, "5 1 -1 0 1 0\n");
  assert.equal(rTaut.ok, false);
  if (!rTaut.ok) assert.equal(rTaut.code, "lrat-tautological-clause");

  const rTrailing = verifyLratProof(dimacs, goodLrat + "8 1 0 1 0\n");
  assert.equal(rTrailing.ok, false);
  if (!rTrailing.ok) assert.equal(rTrailing.code, "lrat-trailing-tokens");
});
