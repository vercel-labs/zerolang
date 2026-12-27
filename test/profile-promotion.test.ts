import assert from "node:assert/strict";
import { test } from "node:test";

import {
  evaluateProfilePromotion,
  type ProfilePromotionCandidate,
} from "../src/verify/profile-promotion.ts";

const GOOD_CANDIDATE: ProfilePromotionCandidate = {
  profile_id: "zerolang-leaf-v1",
  positive_fixture_pass: 12,
  positive_fixture_fail: 0,
  negative_fixture_pass: 18,
  negative_fixture_fail: 0,
  mutation_kill_rate: 0.975,
  surviving_false_accepts: 0,
  blind_recall: {
    frozen_generator_commit: "a".repeat(40),
    separate_from_regressions: true,
    held_out_total: 4,
    first_attempt_detected: 3,
  },
  arch_coverage: [
    { arch: "x86_64", total_exec_bytes: 48_199, mechanized_certified_bytes: 2_755 },
    { arch: "aarch64", total_exec_bytes: 44_000, mechanized_certified_bytes: 2_400 },
    { arch: "wasm32", total_exec_bytes: 12_000, mechanized_certified_bytes: 1_200 },
    { arch: "wasm64", total_exec_bytes: 8_000, mechanized_certified_bytes: 800 },
  ],
};

test("evaluateProfilePromotion approves candidate meeting fixtures, zero false-accept survivors, blind recall, and all-arch coverage", () => {
  const res = evaluateProfilePromotion(GOOD_CANDIDATE);
  assert.equal(res.ok, true, JSON.stringify(res.violations));
  assert.equal(res.blind_recall_rate, 0.75);
  assert.equal(res.total_exec_bytes, 112_199);
  assert.equal(res.mechanized_certified_bytes, 7_155);
});

test("evaluateProfilePromotion negative controls block missing negative fixtures, false-accept survivors, conflated blind recall, and missing arch", () => {
  const noNeg = evaluateProfilePromotion({ ...GOOD_CANDIDATE, negative_fixture_pass: 0 });
  assert.equal(noNeg.ok, false);

  const falseAccept = evaluateProfilePromotion({ ...GOOD_CANDIDATE, surviving_false_accepts: 1 });
  assert.equal(falseAccept.ok, false);
  assert.ok(falseAccept.violations.some((v) => v.includes("surviving_false_accepts")));

  const conflated = evaluateProfilePromotion({
    ...GOOD_CANDIDATE,
    blind_recall: { ...GOOD_CANDIDATE.blind_recall, separate_from_regressions: false },
  });
  assert.equal(conflated.ok, false);

  const missingWasm64 = evaluateProfilePromotion({
    ...GOOD_CANDIDATE,
    arch_coverage: GOOD_CANDIDATE.arch_coverage.slice(0, 3),
  });
  assert.equal(missingWasm64.ok, false);
  assert.ok(missingWasm64.violations.some((v) => v.includes("wasm64")));

  const zeroCertifiedArch = evaluateProfilePromotion({
    ...GOOD_CANDIDATE,
    arch_coverage: GOOD_CANDIDATE.arch_coverage.map((c) =>
      c.arch === "wasm64" ? { ...c, mechanized_certified_bytes: 0 } : c,
    ),
  });
  assert.equal(zeroCertifiedArch.ok, false);
  assert.ok(zeroCertifiedArch.violations.some((v) => v.includes("wasm64") && v.includes("mechanized_certified_bytes")));
});
