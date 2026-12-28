import assert from "node:assert/strict";
import { test } from "node:test";

import {
  verifyArrayReductionCertificate,
  type ArrayReductionCertificate,
} from "../../src/experimental/prove/array-row-check.ts";

test("verifyArrayReductionCertificate certifies valid read-over-write (row_eq + row_neq) and Ackermann congruence reduction", () => {
  const cert: ArrayReductionCertificate = {
    originalSmt2:
      "(and (= (select (store mem addr1 val1) addr1) val1) (= (select (store mem addr1 val1) addr2) (select mem addr3)))",
    steps: [
      { kind: "row_eq", target: "(select (store mem addr1 val1) addr1)", result: "val1" },
      { kind: "row_neq", target: "(select (store mem addr1 val1) addr2)", result: "(select mem addr2)" },
      { kind: "ackermann", baseArray: "mem", index: "addr2", freshSymbol: "mem_r0" },
      { kind: "ackermann", baseArray: "mem", index: "addr3", freshSymbol: "mem_r1" },
    ],
    reducedSmt2: "(and (= val1 val1) (= mem_r0 mem_r1))",
    claimedObligations: [
      "(= addr1 addr1)",
      "(not (= addr1 addr2))",
      "(=> (= addr2 addr3) (= mem_r0 mem_r1))",
    ],
  };

  const res = verifyArrayReductionCertificate(cert);
  assert.equal(res.ok, true, res.ok ? "" : res.message);
  if (res.ok) {
    assert.equal(res.stepsVerified, 4);
    assert.equal(res.requiredObligations.length, 3);
    assert.match(res.certificateSha256, /^sha256:[0-9a-f]{64}$/);
  }
});

test("verifyArrayReductionCertificate negative controls reject wrong row value, missing congruence, non-fresh symbol, residual select, and reduced mismatch", () => {
  // 1. Wrong value claimed for row_eq MUST fail.
  const badRowEq = verifyArrayReductionCertificate({
    originalSmt2: "(= (select (store mem addr1 val1) addr1) val2)",
    steps: [{ kind: "row_eq", target: "(select (store mem addr1 val1) addr1)", result: "val2" }],
    reducedSmt2: "(= val2 val2)",
    claimedObligations: ["(= addr1 addr1)"],
  });
  assert.equal(badRowEq.ok, false);
  if (!badRowEq.ok) assert.equal(badRowEq.code, "array-invalid-step");

  // 2. Missing Ackermann congruence axiom MUST fail.
  const missingCong = verifyArrayReductionCertificate({
    originalSmt2: "(= (select mem i) (select mem j))",
    steps: [
      { kind: "ackermann", baseArray: "mem", index: "i", freshSymbol: "s0" },
      { kind: "ackermann", baseArray: "mem", index: "j", freshSymbol: "s1" },
    ],
    reducedSmt2: "(= s0 s1)",
    claimedObligations: [],
  });
  assert.equal(missingCong.ok, false);
  if (!missingCong.ok) assert.equal(missingCong.code, "array-missing-obligation");

  // 3. Reusing an existing variable as Ackermann freshSymbol (capture) MUST fail.
  const nonFresh = verifyArrayReductionCertificate({
    originalSmt2: "(= (select mem i) x)",
    steps: [{ kind: "ackermann", baseArray: "mem", index: "i", freshSymbol: "x" }],
    reducedSmt2: "(= x x)",
    claimedObligations: [],
  });
  assert.equal(nonFresh.ok, false);
  if (!nonFresh.ok) assert.equal(nonFresh.code, "array-symbol-not-fresh");

  // 4. Residual uneliminated `select` MUST fail.
  const residual = verifyArrayReductionCertificate({
    originalSmt2: "(= (select mem i) #x00)",
    steps: [],
    reducedSmt2: "(= (select mem i) #x00)",
    claimedObligations: [],
  });
  assert.equal(residual.ok, false);
  if (!residual.ok) assert.equal(residual.code, "array-residual-op");

  // 5. Reduced formula mismatch MUST fail.
  const mismatch = verifyArrayReductionCertificate({
    originalSmt2: "(= (select mem i) #x00)",
    steps: [{ kind: "ackermann", baseArray: "mem", index: "i", freshSymbol: "s0" }],
    reducedSmt2: "(= s0 #x01)",
    claimedObligations: [],
  });
  assert.equal(mismatch.ok, false);
  if (!mismatch.ok) assert.equal(mismatch.code, "array-reduced-mismatch");
});
