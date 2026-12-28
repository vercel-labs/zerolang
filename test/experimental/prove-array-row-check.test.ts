import assert from "node:assert/strict";
import { test } from "node:test";

import {
  verifyArrayReductionCertificate,
  type ArrayReductionCertificate,
} from "../../src/experimental/prove/array-row-check.ts";

test("verifyArrayReductionCertificate certifies sound read-over-write (row_eq + row_neq + row_ite) and Ackermann congruence reduction", () => {
  const cert: ArrayReductionCertificate = {
    originalSmt2:
      "(and (= (select (store mem addr1 val1) addr1) val1) (= (select (store mem #x00 val1) #x04) (select (store mem addr1 val1) addr2)))",
    steps: [
      { kind: "row_eq", target: "(select (store mem addr1 val1) addr1)", result: "val1" },
      { kind: "row_neq", target: "(select (store mem #x00 val1) #x04)", result: "(select mem #x04)" },
      {
        kind: "row_ite",
        target: "(select (store mem addr1 val1) addr2)",
        result: "(ite (= addr1 addr2) val1 (select mem addr2))",
      },
      { kind: "ackermann", baseArray: "mem", index: "#x04", freshSymbol: "mem_r0" },
      { kind: "ackermann", baseArray: "mem", index: "addr2", freshSymbol: "mem_r1" },
    ],
    reducedSmt2: "(and (= val1 val1) (= mem_r0 (ite (= addr1 addr2) val1 mem_r1)))",
    claimedObligations: ["(=> (= #x04 addr2) (= mem_r0 mem_r1))"],
  };

  const res = verifyArrayReductionCertificate(cert);
  assert.equal(res.ok, true, res.ok ? "" : res.message);
  if (res.ok) {
    assert.equal(res.stepsVerified, 5);
    assert.equal(res.requiredObligations.length, 1);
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
      { kind: "ackermann", baseArray: "mem", index: "i", freshSymbol: "ack_0" },
      { kind: "ackermann", baseArray: "mem", index: "j", freshSymbol: "ack_1" },
    ],
    reducedSmt2: "(= ack_0 ack_1)",
    claimedObligations: [],
  });
  assert.equal(missingCong.ok, false);
  if (!missingCong.ok) assert.equal(missingCong.code, "array-missing-obligation");

  // 3. Reusing an existing variable as Ackermann freshSymbol (capture) MUST fail.
  const nonFresh = verifyArrayReductionCertificate({
    originalSmt2: "(= (select mem i) ack_x)",
    steps: [{ kind: "ackermann", baseArray: "mem", index: "i", freshSymbol: "ack_x" }],
    reducedSmt2: "(= ack_x ack_x)",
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
    steps: [{ kind: "ackermann", baseArray: "mem", index: "i", freshSymbol: "ack_0" }],
    reducedSmt2: "(= ack_0 #x01)",
    claimedObligations: [],
  });
  assert.equal(mismatch.ok, false);
  if (!mismatch.ok) assert.equal(mismatch.code, "array-reduced-mismatch");

  // 6. Unsound symbolic `row_eq` on distinct symbolic indices (`addr1` vs `addr2`) MUST fail closed
  // (assuming `(= addr1 addr2)` silently drops the `addr1 != addr2` branch!).
  const unsoundRowEq = verifyArrayReductionCertificate({
    originalSmt2: "(= (select (store mem addr1 val1) addr2) val1)",
    steps: [{ kind: "row_eq", target: "(select (store mem addr1 val1) addr2)", result: "val1" }],
    reducedSmt2: "(= val1 val1)",
    claimedObligations: ["(= addr1 addr2)"],
  });
  assert.equal(unsoundRowEq.ok, false);

  // 7. Unsound symbolic `row_neq` on symbolic indices (`addr1` vs `addr2`) MUST fail closed
  // (must use unconditional `row_ite` when indices are not provably distinct constants!).
  const unsoundRowNeq = verifyArrayReductionCertificate({
    originalSmt2: "(= (select (store mem addr1 val1) addr2) #x00)",
    steps: [
      { kind: "row_neq", target: "(select (store mem addr1 val1) addr2)", result: "(select mem addr2)" },
      { kind: "ackermann", baseArray: "mem", index: "addr2", freshSymbol: "s0" },
    ],
    reducedSmt2: "(= s0 #x00)",
    claimedObligations: ["(not (= addr1 addr2))"],
  });
  assert.equal(unsoundRowNeq.ok, false);

  // 8. Quoted SMT-LIB array op `|select|` MUST NOT escape residual-op detection.
  const quotedSelect = verifyArrayReductionCertificate({
    originalSmt2: "(= (|select| mem i) #x00)",
    steps: [],
    reducedSmt2: "(= (|select| mem i) #x00)",
    claimedObligations: [],
  });
  assert.equal(quotedSelect.ok, false);

  // 9. Interpreted SMT-LIB constants/operators across all sorts (Bool, RegLan, Strings, FP, BV, Seq)
  // MUST NOT be accepted as fresh Ackermann symbols (enforced by strict uninterpreted allowlist).
  for (const reserved of ["true", "false", "and", "bvadd", "re.none", "re.all", "re.allchar", "seq.empty", "RNE"]) {
    const resReserved = verifyArrayReductionCertificate({
      originalSmt2: "(= (select mem i) p)",
      steps: [{ kind: "ackermann", baseArray: "mem", index: "i", freshSymbol: reserved }],
      reducedSmt2: `(= ${reserved} p)`,
      claimedObligations: [],
    });
    assert.equal(resReserved.ok, false, `interpreted symbol '${reserved}' must be rejected as freshSymbol`);
    if (!resReserved.ok) assert.equal(resReserved.code, "array-symbol-not-fresh");
  }

  // 10. Exponential `row_ite` AST node blowup MUST fail closed promptly via node-count budget.
  let dupTarget = "(select (store mem k0 v0) j0)";
  const expSteps: Array<{ readonly kind: "row_ite"; readonly target: string; readonly result: string }> = [];
  for (let d = 1; d <= 16; d++) {
    const prev = dupTarget;
    const storeExpr = `(store mem k${String(d)} v${String(d)})`;
    dupTarget = `(select ${storeExpr} ${prev})`;
    expSteps.push({
      kind: "row_ite",
      target: dupTarget,
      result: `(ite (= k${String(d)} ${prev}) v${String(d)} (select mem ${prev}))`,
    });
  }
  const tBlow = Date.now();
  const resBlow = verifyArrayReductionCertificate({
    originalSmt2: `(= ${dupTarget} #x00)`,
    steps: expSteps.reverse(),
    reducedSmt2: "(= #x00 #x00)",
    claimedObligations: [],
  });
  assert.equal(resBlow.ok, false);
  if (!resBlow.ok) assert.equal(resBlow.code, "array-budget-exceeded");
  assert.ok(Date.now() - tBlow < 2000, "exponential row_ite blowup must abort promptly");
});
