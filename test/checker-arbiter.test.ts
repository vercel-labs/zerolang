import assert from "node:assert/strict";
import { test } from "node:test";

import {
  arbitrateKernelCheckedVerdicts,
  evaluateCrossMissCorrelation,
  type MutantDualOutcome,
  type SingleCheckerVerdict,
} from "../src/verify/checker-arbiter.ts";

const STMT = "a".repeat(64);
const IMG = "b".repeat(64);

const NODE_OK: SingleCheckerVerdict = {
  checker_id: "zerolang-verifier-v1",
  runtime: "node",
  accepted: true,
  statement_id: STMT,
  image_sha256: IMG,
  code: "ok",
};

const STRICT_OK: SingleCheckerVerdict = {
  checker_id: "zerolang-verifier-v1",
  runtime: "scriptc_strict",
  accepted: true,
  statement_id: STMT,
  image_sha256: IMG,
  code: "ok",
};

const SPEC2_OK: SingleCheckerVerdict = {
  checker_id: "spec-derived-checker-v1",
  runtime: "independent_spec",
  accepted: true,
  statement_id: STMT,
  image_sha256: IMG,
  code: "ok",
};

test("arbitrateKernelCheckedVerdicts accepts unanimous dual-runtime + independent spec-checker verdicts", () => {
  const res = arbitrateKernelCheckedVerdicts({
    expected_statement_id: STMT,
    expected_image_sha256: IMG,
    checker1_node: NODE_OK,
    checker1_strict: STRICT_OK,
    checker2_spec: SPEC2_OK,
  });
  assert.equal(res.ok, true);
  assert.equal(res.label, "kernel_checked_dual_runtime");
  assert.deepEqual(res.reasons, []);
});

test("arbitrateKernelCheckedVerdicts negative controls refuse missing verdict, disagreement, digest mismatch, and identical checker_id", () => {
  const missingStrict = arbitrateKernelCheckedVerdicts({
    expected_statement_id: STMT,
    expected_image_sha256: IMG,
    checker1_node: NODE_OK,
    checker1_strict: null,
    checker2_spec: SPEC2_OK,
  });
  assert.equal(missingStrict.ok, false);
  assert.equal(missingStrict.label, "rejected");

  const disagree = arbitrateKernelCheckedVerdicts({
    expected_statement_id: STMT,
    expected_image_sha256: IMG,
    checker1_node: NODE_OK,
    checker1_strict: STRICT_OK,
    checker2_spec: { ...SPEC2_OK, accepted: false, code: "bounds-unproved" },
  });
  assert.equal(disagree.ok, false);
  assert.ok(disagree.reasons.some((r) => r.includes("bounds-unproved")));

  const badStmt = arbitrateKernelCheckedVerdicts({
    expected_statement_id: STMT,
    expected_image_sha256: IMG,
    checker1_node: { ...NODE_OK, statement_id: "c".repeat(64) },
    checker1_strict: STRICT_OK,
    checker2_spec: SPEC2_OK,
  });
  assert.equal(badStmt.ok, false);
  assert.ok(badStmt.reasons.some((r) => r.includes("statement_id mismatch")));

  const sameId = arbitrateKernelCheckedVerdicts({
    expected_statement_id: STMT,
    expected_image_sha256: IMG,
    checker1_node: NODE_OK,
    checker1_strict: STRICT_OK,
    checker2_spec: { ...SPEC2_OK, checker_id: NODE_OK.checker_id },
  });
  assert.equal(sameId.ok, false);
  assert.ok(sameId.reasons.some((r) => r.includes("distinct checker_id")));
});

test("evaluateCrossMissCorrelation passes when checker2 catches checker1 survivors and fails on shared false accepts or duplicates", () => {
  const complementary: MutantDualOutcome[] = [
    { mutant_id: "m1", kind: "unsound", checker1_killed: true, checker2_killed: true },
    { mutant_id: "m2", kind: "unsound", checker1_killed: true, checker2_killed: false },
    { mutant_id: "m3", kind: "unsound", checker1_killed: false, checker2_killed: true },
    { mutant_id: "m4", kind: "conservative_equivalent", checker1_killed: false, checker2_killed: false },
  ];
  const okRes = evaluateCrossMissCorrelation(complementary);
  assert.equal(okRes.ok, true, JSON.stringify(okRes.violations));
  assert.equal(okRes.unsound_total, 3);
  assert.equal(okRes.checker1_survived, 1);
  assert.equal(okRes.both_survived, 0);
  assert.equal(okRes.combined_kill_rate, 1);
  assert.equal(okRes.cross_miss_correlation, 0);

  const sharedMiss: MutantDualOutcome[] = [
    ...Array.from({ length: 24 }, (_, idx) => ({
      mutant_id: `ok_${String(idx)}`,
      kind: "unsound" as const,
      checker1_killed: true,
      checker2_killed: true,
    })),
    { mutant_id: "shared_false_accept", kind: "unsound", checker1_killed: false, checker2_killed: false },
  ];
  const failRes = evaluateCrossMissCorrelation(sharedMiss);
  assert.equal(failRes.ok, false);
  assert.equal(failRes.both_survived, 1);
  assert.equal(failRes.cross_miss_correlation, 1);
  assert.ok(failRes.violations.some((v) => v.includes("shared_false_accept")));

  const dupRes = evaluateCrossMissCorrelation([
    { mutant_id: "m1", kind: "unsound", checker1_killed: true, checker2_killed: true },
    { mutant_id: "m1", kind: "unsound", checker1_killed: true, checker2_killed: true },
  ]);
  assert.equal(dupRes.ok, false);
  assert.ok(dupRes.violations.some((v) => v.includes("duplicate mutant_id")));

  const emptyRes = evaluateCrossMissCorrelation([]);
  assert.equal(emptyRes.ok, false);
});
