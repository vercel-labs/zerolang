import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  buildRowNeqSideObligationQuery,
  createIndependentRowNeqDischarger,
  verifyArrayReductionCertificate,
  type ArrayReductionCertificate,
  type RowNeqObligationDischarger,
} from "../../src/experimental/prove/array-row-check.ts";
import { resolveSolverExecutable } from "../../src/experimental/prove/solver.ts";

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

test("verifyArrayReductionCertificate handles concrete BV hex/bin normalization and symbolic strided-store row_neq side-obligations", () => {
  // 1. Concrete BV hex vs binary literal equivalence (#x04 == #b00000100) and distinctness (#x04 != #b00000101).
  const concreteCert: ArrayReductionCertificate = {
    originalSmt2:
      "(and (= (select (store mem #x04 val1) #b00000100) val1) (= (select (store mem #x04 val1) #b00000101) (select mem #b00000101)))",
    steps: [
      { kind: "row_eq", target: "(select (store mem #x04 val1) #b00000100)", result: "val1" },
      { kind: "row_neq", target: "(select (store mem #x04 val1) #b00000101)", result: "(select mem #b00000101)" },
      { kind: "ackermann", baseArray: "mem", index: "#b00000101", freshSymbol: "ack_b5" },
    ],
    reducedSmt2: "(and (= val1 val1) (= ack_b5 ack_b5))",
    claimedObligations: [],
  };
  const concreteRes = verifyArrayReductionCertificate(concreteCert);
  assert.equal(concreteRes.ok, true, concreteRes.ok ? "" : concreteRes.message);
  if (concreteRes.ok) {
    assert.deepEqual(concreteRes.rowNeqObligations, []);
    assert.equal(concreteRes.vcContextSha256, null);
  }

  // 2. Symbolic strided-store certificate (`i != i + 1`) with deterministic mock Carcara-bound discharger.
  const originalFormula = "(= (select (store mem i val1) (bvadd i #x0000000000000001)) #x00)";
  const vcContextSmt2 = [
    "(set-logic QF_ABV)",
    "(declare-const mem (Array (_ BitVec 64) (_ BitVec 8)))",
    "(declare-const i (_ BitVec 64))",
    "(declare-const val1 (_ BitVec 8))",
    `(assert ${originalFormula})`,
    "(check-sat)",
  ].join("\n");

  const stridedCert: ArrayReductionCertificate = {
    originalSmt2: originalFormula,
    steps: [
      {
        kind: "row_neq",
        target: "(select (store mem i val1) (bvadd i #x0000000000000001))",
        result: "(select mem (bvadd i #x0000000000000001))",
      },
      {
        kind: "ackermann",
        baseArray: "mem",
        index: "(bvadd i #x0000000000000001)",
        freshSymbol: "ack_strided_0",
      },
    ],
    reducedSmt2: "(= ack_strided_0 #x00)",
    claimedObligations: ["(not (= i (bvadd i #x0000000000000001)))"],
  };

  let observedQuery = "";
  const mockDischarger: RowNeqObligationDischarger = (req) => {
    observedQuery = req.querySmt2;
    assert.equal(req.lemmaSmt2, "(not (= i (bvadd i #x0000000000000001)))");
    assert.ok(req.querySmt2.includes("(assert (= i (bvadd i #x0000000000000001)))"));
    return { ok: true, dischargedBy: "cvc5+carcara", proofSha256: "sha256:" + "a".repeat(64) };
  };

  const mockRes = verifyArrayReductionCertificate(stridedCert, {
    vcContextSmt2,
    dischargeRowNeq: mockDischarger,
  });
  assert.equal(mockRes.ok, true, mockRes.ok ? "" : mockRes.message);
  assert.ok(observedQuery.includes("(check-sat)"));
  if (mockRes.ok) {
    assert.deepEqual(mockRes.rowNeqObligations, ["(not (= i (bvadd i #x0000000000000001)))"]);
    assert.equal(mockRes.rowNeqSideObligations.length, 1);
    assert.equal(mockRes.rowNeqSideObligations[0]?.dischargedBy, "cvc5+carcara");
    assert.equal(mockRes.rowNeqSideObligations[0]?.proofSha256, "sha256:" + "a".repeat(64));
    assert.match(mockRes.vcContextSha256 ?? "", /^sha256:[0-9a-f]{64}$/);
  }

  // 3. Standalone query builder emits identical lemma and query digest.
  const built = buildRowNeqSideObligationQuery(vcContextSmt2, originalFormula, "i", "(bvadd i #x0000000000000001)");
  assert.equal(built.ok, true, built.ok ? "" : built.message);
  if (built.ok && mockRes.ok) {
    assert.equal(built.lemmaSmt2, mockRes.rowNeqSideObligations[0]?.lemmaSmt2);
    assert.equal(built.querySha256, mockRes.rowNeqSideObligations[0]?.querySha256);
    assert.equal(built.vcContextSha256, mockRes.vcContextSha256);
  }
});

test("verifyArrayReductionCertificate live SMT discharge for symbolic strided-store and context-entailed row_neq", (t) => {
  const hasZ3 = resolveSolverExecutable("z3") !== null;
  const hasCvc5 = resolveSolverExecutable("cvc5") !== null;
  if (!hasZ3 && !hasCvc5) {
    t.skip("neither z3 nor cvc5 is on PATH; live symbolic row_neq discharge runs when a solver is installed");
    return;
  }

  const discharger =
    hasZ3 && hasCvc5
      ? createIndependentRowNeqDischarger({ mode: "dual-solver", solver: "z3", secondarySolver: "cvc5", timeoutMs: 10_000 })
      : createIndependentRowNeqDischarger({ mode: "solver", solver: hasCvc5 ? "cvc5" : "z3", timeoutMs: 10_000 });

  // 1. Multi-step symbolic strided store: i, i+1, read at i+2 (BV64).
  const multiOrig =
    "(= (select (store (store mem i v0) (bvadd i #x0000000000000001) v1) (bvadd i #x0000000000000002)) #x00)";
  const multiVc = [
    "(set-logic QF_ABV)",
    "(declare-const mem (Array (_ BitVec 64) (_ BitVec 8)))",
    "(declare-const i (_ BitVec 64))",
    "(declare-const v0 (_ BitVec 8))",
    "(declare-const v1 (_ BitVec 8))",
    `(assert ${multiOrig})`,
    "(check-sat)",
  ].join("\n");

  const multiCert: ArrayReductionCertificate = {
    originalSmt2: multiOrig,
    steps: [
      {
        kind: "row_neq",
        target: "(select (store (store mem i v0) (bvadd i #x0000000000000001) v1) (bvadd i #x0000000000000002))",
        result: "(select (store mem i v0) (bvadd i #x0000000000000002))",
      },
      {
        kind: "row_neq",
        target: "(select (store mem i v0) (bvadd i #x0000000000000002))",
        result: "(select mem (bvadd i #x0000000000000002))",
      },
      {
        kind: "ackermann",
        baseArray: "mem",
        index: "(bvadd i #x0000000000000002)",
        freshSymbol: "ack_r2",
      },
    ],
    reducedSmt2: "(= ack_r2 #x00)",
    claimedObligations: [
      "(not (= (bvadd i #x0000000000000001) (bvadd i #x0000000000000002)))",
      "(not (= i (bvadd i #x0000000000000002)))",
    ],
  };

  const multiRes = verifyArrayReductionCertificate(multiCert, { vcContextSmt2: multiVc, dischargeRowNeq: discharger });
  assert.equal(multiRes.ok, true, multiRes.ok ? "" : multiRes.message);
  if (multiRes.ok) {
    assert.equal(multiRes.rowNeqSideObligations.length, 2);
  }

  // 2. Context-entailed symbolic distinctness (`addr1 <u addr2` => `addr1 != addr2`).
  const ctxOrig = "(= (select (store mem addr1 v0) addr2) #x00)";
  const ctxVc = [
    "(set-logic QF_ABV)",
    "(declare-const mem (Array (_ BitVec 64) (_ BitVec 8)))",
    "(declare-const addr1 (_ BitVec 64))",
    "(declare-const addr2 (_ BitVec 64))",
    "(declare-const v0 (_ BitVec 8))",
    "(assert (bvult addr1 addr2))",
    `(assert ${ctxOrig})`,
    "(check-sat)",
  ].join("\n");
  const ctxCert: ArrayReductionCertificate = {
    originalSmt2: ctxOrig,
    steps: [
      { kind: "row_neq", target: "(select (store mem addr1 v0) addr2)", result: "(select mem addr2)" },
      { kind: "ackermann", baseArray: "mem", index: "addr2", freshSymbol: "ack_a2" },
    ],
    reducedSmt2: "(= ack_a2 #x00)",
    claimedObligations: ["(not (= addr1 addr2))"],
  };
  const ctxRes = verifyArrayReductionCertificate(ctxCert, { vcContextSmt2: ctxVc, dischargeRowNeq: discharger });
  assert.equal(ctxRes.ok, true, ctxRes.ok ? "" : ctxRes.message);

  // 3. Negative live control: symbolic `addr1` vs `addr2` WITHOUT `(bvult addr1 addr2)` MUST be refuted (sat) and fail closed!
  const unguardedVc = [
    "(set-logic QF_ABV)",
    "(declare-const mem (Array (_ BitVec 64) (_ BitVec 8)))",
    "(declare-const addr1 (_ BitVec 64))",
    "(declare-const addr2 (_ BitVec 64))",
    "(declare-const v0 (_ BitVec 8))",
    `(assert ${ctxOrig})`,
    "(check-sat)",
  ].join("\n");
  const unguardedRes = verifyArrayReductionCertificate(ctxCert, {
    vcContextSmt2: unguardedVc,
    dischargeRowNeq: discharger,
  });
  assert.equal(unguardedRes.ok, false);
  if (!unguardedRes.ok) {
    assert.equal(unguardedRes.code, "array-row-neq-not-discharged");
    assert.ok(unguardedRes.message.includes("row-neq-sat"), unguardedRes.message);
  }

  // 4. Negative live control: symbolic stride `i` vs `(bvadd i stride)` where `stride` can be 0 MUST fail closed!
  const strideOrig = "(= (select (store mem i v0) (bvadd i stride)) #x00)";
  const strideVc = [
    "(set-logic QF_ABV)",
    "(declare-const mem (Array (_ BitVec 64) (_ BitVec 8)))",
    "(declare-const i (_ BitVec 64))",
    "(declare-const stride (_ BitVec 64))",
    "(declare-const v0 (_ BitVec 8))",
    `(assert ${strideOrig})`,
    "(check-sat)",
  ].join("\n");
  const strideRes = verifyArrayReductionCertificate(
    {
      originalSmt2: strideOrig,
      steps: [
        { kind: "row_neq", target: "(select (store mem i v0) (bvadd i stride))", result: "(select mem (bvadd i stride))" },
        { kind: "ackermann", baseArray: "mem", index: "(bvadd i stride)", freshSymbol: "ack_st" },
      ],
      reducedSmt2: "(= ack_st #x00)",
      claimedObligations: ["(not (= i (bvadd i stride)))"],
    },
    { vcContextSmt2: strideVc, dischargeRowNeq: discharger },
  );
  assert.equal(strideRes.ok, false);
  if (!strideRes.ok) assert.equal(strideRes.code, "array-row-neq-not-discharged");
});

test("verifyArrayReductionCertificate symbolic row_neq negative controls fail closed on context mismatch, missing claim, ack symbol, and failed discharge", () => {
  const orig = "(= (select (store mem i val1) (bvadd i #x01)) #x00)";
  const validVc = [
    "(set-logic QF_ABV)",
    "(declare-const mem (Array (_ BitVec 8) (_ BitVec 8)))",
    "(declare-const i (_ BitVec 8))",
    "(declare-const val1 (_ BitVec 8))",
    `(assert ${orig})`,
    "(check-sat)",
  ].join("\n");

  const okDischarger: RowNeqObligationDischarger = () => ({ ok: true, dischargedBy: "mock" });

  // 1. Missing `(not (= i (bvadd i #x01)))` in claimedObligations MUST fail closed.
  const missingClaim = verifyArrayReductionCertificate(
    {
      originalSmt2: orig,
      steps: [
        { kind: "row_neq", target: "(select (store mem i val1) (bvadd i #x01))", result: "(select mem (bvadd i #x01))" },
        { kind: "ackermann", baseArray: "mem", index: "(bvadd i #x01)", freshSymbol: "ack_0" },
      ],
      reducedSmt2: "(= ack_0 #x00)",
      claimedObligations: [],
    },
    { vcContextSmt2: validVc, dischargeRowNeq: okDischarger },
  );
  assert.equal(missingClaim.ok, false);
  if (!missingClaim.ok) assert.equal(missingClaim.code, "array-missing-obligation");

  // 2. Forged/unrelated contradictory VC context (`(assert false)`) that does NOT contain originalSmt2 MUST fail closed.
  const forgedVc = [
    "(set-logic QF_ABV)",
    "(declare-const mem (Array (_ BitVec 8) (_ BitVec 8)))",
    "(declare-const i (_ BitVec 8))",
    "(declare-const val1 (_ BitVec 8))",
    "(assert false)",
    "(check-sat)",
  ].join("\n");
  const forgedRes = verifyArrayReductionCertificate(
    {
      originalSmt2: orig,
      steps: [
        { kind: "row_neq", target: "(select (store mem i val1) (bvadd i #x01))", result: "(select mem (bvadd i #x01))" },
        { kind: "ackermann", baseArray: "mem", index: "(bvadd i #x01)", freshSymbol: "ack_0" },
      ],
      reducedSmt2: "(= ack_0 #x00)",
      claimedObligations: ["(not (= i (bvadd i #x01)))"],
    },
    { vcContextSmt2: forgedVc, dischargeRowNeq: okDischarger },
  );
  assert.equal(forgedRes.ok, false);
  if (!forgedRes.ok) assert.equal(forgedRes.code, "array-context-mismatch");

  // 3. Disallowed command `(push 1)` in vcContextSmt2 MUST fail closed.
  const badCmdVc = `(set-logic QF_ABV)\n(push 1)\n(assert ${orig})\n(check-sat)\n`;
  const badCmdRes = verifyArrayReductionCertificate(
    {
      originalSmt2: orig,
      steps: [
        { kind: "row_neq", target: "(select (store mem i val1) (bvadd i #x01))", result: "(select mem (bvadd i #x01))" },
        { kind: "ackermann", baseArray: "mem", index: "(bvadd i #x01)", freshSymbol: "ack_0" },
      ],
      reducedSmt2: "(= ack_0 #x00)",
      claimedObligations: ["(not (= i (bvadd i #x01)))"],
    },
    { vcContextSmt2: badCmdVc, dischargeRowNeq: okDischarger },
  );
  assert.equal(badCmdRes.ok, false);
  if (!badCmdRes.ok) assert.equal(badCmdRes.code, "array-context-invalid");

  // 4. Symbolic row_neq referencing an earlier Ackermann fresh symbol MUST fail closed.
  const ackIdxOrig = "(= (select (store mem (select idx_arr #x00) val1) k) #x00)";
  const ackIdxVc = [
    "(set-logic QF_ABV)",
    "(declare-const mem (Array (_ BitVec 8) (_ BitVec 8)))",
    "(declare-const idx_arr (Array (_ BitVec 8) (_ BitVec 8)))",
    "(declare-const k (_ BitVec 8))",
    "(declare-const val1 (_ BitVec 8))",
    `(assert ${ackIdxOrig})`,
    "(check-sat)",
  ].join("\n");
  const ackIdxRes = verifyArrayReductionCertificate(
    {
      originalSmt2: ackIdxOrig,
      steps: [
        { kind: "ackermann", baseArray: "idx_arr", index: "#x00", freshSymbol: "ack_idx" },
        { kind: "row_neq", target: "(select (store mem ack_idx val1) k)", result: "(select mem k)" },
        { kind: "ackermann", baseArray: "mem", index: "k", freshSymbol: "ack_val" },
      ],
      reducedSmt2: "(= ack_val #x00)",
      claimedObligations: ["(not (= ack_idx k))"],
    },
    { vcContextSmt2: ackIdxVc, dischargeRowNeq: okDischarger },
  );
  assert.equal(ackIdxRes.ok, false);
  if (!ackIdxRes.ok) assert.equal(ackIdxRes.code, "array-unsound-row-neq");

  // 5. Failing dischargers (holey, timeout, invalid, empty dischargedBy) MUST fail closed.
  for (const code of ["row-neq-holey", "row-neq-timeout", "row-neq-invalid", "row-neq-unknown"] as const) {
    const failRes = verifyArrayReductionCertificate(
      {
        originalSmt2: orig,
        steps: [
          { kind: "row_neq", target: "(select (store mem i val1) (bvadd i #x01))", result: "(select mem (bvadd i #x01))" },
          { kind: "ackermann", baseArray: "mem", index: "(bvadd i #x01)", freshSymbol: "ack_0" },
        ],
        reducedSmt2: "(= ack_0 #x00)",
        claimedObligations: ["(not (= i (bvadd i #x01)))"],
      },
      {
        vcContextSmt2: validVc,
        dischargeRowNeq: () => ({ ok: false, code, message: `simulated ${code}` }),
      },
    );
    assert.equal(failRes.ok, false);
    if (!failRes.ok) assert.equal(failRes.code, "array-row-neq-not-discharged");
  }

  // 6. Dual-solver with identical primary/secondary solver MUST fail closed.
  const badDual = createIndependentRowNeqDischarger({ mode: "dual-solver", solver: "cvc5", secondarySolver: "cvc5" });
  const badDualRes = verifyArrayReductionCertificate(
    {
      originalSmt2: orig,
      steps: [
        { kind: "row_neq", target: "(select (store mem i val1) (bvadd i #x01))", result: "(select mem (bvadd i #x01))" },
        { kind: "ackermann", baseArray: "mem", index: "(bvadd i #x01)", freshSymbol: "ack_0" },
      ],
      reducedSmt2: "(= ack_0 #x00)",
      claimedObligations: ["(not (= i (bvadd i #x01)))"],
    },
    { vcContextSmt2: validVc, dischargeRowNeq: badDual },
  );
  assert.equal(badDualRes.ok, false);
  if (!badDualRes.ok) assert.equal(badDualRes.code, "array-row-neq-not-discharged");
});

test("verifyArrayReductionCertificate end-to-end live cvc5+carcara row_neq side-obligation discharge and requireTrusted failure", (t) => {
  if (process.platform === "win32") {
    t.skip("POSIX shell test shims run on Linux/macOS");
    return;
  }
  if (resolveSolverExecutable("cvc5") === null) {
    t.skip("cvc5 is not installed on PATH");
    return;
  }

  const shimDir = mkdtempSync(join(tmpdir(), "zl-rowneq-carcara-"));
  try {
    const validPath = join(shimDir, "carcara-valid");
    writeFileSync(validPath, '#!/bin/sh\ntest -s "$2" && test -s "$3" && echo valid\n', "utf8");
    chmodSync(validPath, 0o755);
    const validSha = "sha256:" + createHash("sha256").update(readFileSync(validPath)).digest("hex");

    const holeyPath = join(shimDir, "carcara-holey");
    writeFileSync(holeyPath, "#!/bin/sh\necho holey\n", "utf8");
    chmodSync(holeyPath, 0o755);

    const orig = "(= (select (store mem a val1) b) #x00)";
    const vc = [
      "(set-logic QF_ABV)",
      "(declare-const mem (Array (_ BitVec 8) (_ BitVec 8)))",
      "(declare-const a (_ BitVec 8))",
      "(declare-const b (_ BitVec 8))",
      "(declare-const val1 (_ BitVec 8))",
      "(assert (not (= a b)))",
      `(assert ${orig})`,
      "(check-sat)",
    ].join("\n");
    const cert: ArrayReductionCertificate = {
      originalSmt2: orig,
      steps: [
        { kind: "row_neq", target: "(select (store mem a val1) b)", result: "(select mem b)" },
        { kind: "ackermann", baseArray: "mem", index: "b", freshSymbol: "ack_b0" },
      ],
      reducedSmt2: "(= ack_b0 #x00)",
      claimedObligations: ["(not (= a b))"],
    };

    // Positive: live cvc5 emits a 0-hole Alethe proof bound to exact VC + (= a b), verified by Carcara.
    const ccOk = createIndependentRowNeqDischarger({
      mode: "cvc5-carcara",
      granularity: "dsl-rewrite",
      timeoutMs: 10_000,
      carcaraPath: validPath,
      carcaraSha256: validSha,
    });
    const okRes = verifyArrayReductionCertificate(cert, { vcContextSmt2: vc, dischargeRowNeq: ccOk });
    assert.equal(okRes.ok, true, okRes.ok ? "" : okRes.message);
    if (okRes.ok) {
      assert.equal(okRes.rowNeqSideObligations.length, 1);
      assert.equal(okRes.rowNeqSideObligations[0]?.dischargedBy, "cvc5+carcara");
      assert.match(okRes.rowNeqSideObligations[0]?.proofSha256 ?? "", /^sha256:[0-9a-f]{64}$/);
    }

    // Negative: holey Carcara verdict fails closed.
    const ccHoley = createIndependentRowNeqDischarger({
      mode: "cvc5-carcara",
      granularity: "dsl-rewrite",
      timeoutMs: 10_000,
      carcaraPath: holeyPath,
    });
    const holeyRes = verifyArrayReductionCertificate(cert, { vcContextSmt2: vc, dischargeRowNeq: ccHoley });
    assert.equal(holeyRes.ok, false);
    if (!holeyRes.ok) {
      assert.equal(holeyRes.code, "array-row-neq-not-discharged");
      assert.ok(holeyRes.message.includes("row-neq-holey"), holeyRes.message);
    }

    // Negative: requireTrusted without pinned solver config fails closed.
    const ccTrusted = createIndependentRowNeqDischarger({
      mode: "cvc5-carcara",
      requireTrusted: true,
      timeoutMs: 10_000,
    });
    const trustedRes = verifyArrayReductionCertificate(cert, { vcContextSmt2: vc, dischargeRowNeq: ccTrusted });
    assert.equal(trustedRes.ok, false);
    if (!trustedRes.ok) assert.equal(trustedRes.code, "array-row-neq-not-discharged");
  } finally {
    rmSync(shimDir, { recursive: true, force: true });
  }
});
