import assert from "node:assert/strict";
import { test } from "node:test";

import {
  BUILTIN_HELD_OUT_SOUNDNESS_CASES,
  digestHeldOutArtifact,
  evaluateBlindRecallGate,
} from "../src/verify/blind-recall-gate.ts";
import { evaluateProfilePromotion } from "../src/verify/profile-promotion.ts";

const FROZEN_SHA = "a".repeat(40);

test("evaluateBlindRecallGate achieves 100% first-attempt recall on built-in live held-out controls and feeds evaluateProfilePromotion", () => {
  const report = evaluateBlindRecallGate(BUILTIN_HELD_OUT_SOUNDNESS_CASES, {
    frozen_generator_commit: FROZEN_SHA,
    separate_from_regressions: true,
    min_recall_rate: 1.0,
  });
  assert.equal(report.ok, true, JSON.stringify(report.violations));
  assert.equal(report.blind_recall_rate, 1.0);
  assert.equal(report.evidence.held_out_total, BUILTIN_HELD_OUT_SOUNDNESS_CASES.length);
  assert.equal(report.evidence.first_attempt_detected, BUILTIN_HELD_OUT_SOUNDNESS_CASES.length);
  assert.match(report.report_sha256, /^sha256:[0-9a-f]{64}$/);

  const promo = evaluateProfilePromotion({
    profile_id: "strict-hardened-v1",
    positive_fixture_pass: 10,
    positive_fixture_fail: 0,
    negative_fixture_pass: 10,
    negative_fixture_fail: 0,
    mutation_kill_rate: 0.98,
    surviving_false_accepts: 0,
    blind_recall: report.evidence,
    arch_coverage: [
      { arch: "x86_64", total_exec_bytes: 1000, mechanized_certified_bytes: 200 },
      { arch: "aarch64", total_exec_bytes: 1000, mechanized_certified_bytes: 200 },
      { arch: "wasm32", total_exec_bytes: 1000, mechanized_certified_bytes: 200 },
      { arch: "wasm64", total_exec_bytes: 1000, mechanized_certified_bytes: 200 },
    ],
  });
  assert.equal(promo.ok, true, JSON.stringify(promo.violations));
});

test("evaluateBlindRecallGate negative controls fail on missed detection, bad commit SHA, mixed regression reporting, duplicate IDs, and throwing cases", () => {
  // 1. Weakened verifier that misses a held-out case MUST fail threshold.
  const weakened = evaluateBlindRecallGate(
    [
      BUILTIN_HELD_OUT_SOUNDNESS_CASES[0]!,
      {
        id: "missed-control",
        category: "decoder",
        description: "Simulated missed soundness defect",
        runFirstAttempt: () => false,
      },
    ],
    {
      frozen_generator_commit: FROZEN_SHA,
      separate_from_regressions: true,
      min_recall_rate: 0.75,
    },
  );
  assert.equal(weakened.ok, false);
  assert.equal(weakened.blind_recall_rate, 0.5);

  // 2. Non-40-hex commit SHA MUST fail closed.
  const badSha = evaluateBlindRecallGate(BUILTIN_HELD_OUT_SOUNDNESS_CASES, {
    frozen_generator_commit: "HEAD",
    separate_from_regressions: true,
    min_recall_rate: 0.5,
  });
  assert.equal(badSha.ok, false);

  // 3. Mixing blind recall with regressions MUST fail closed.
  const mixed = evaluateBlindRecallGate(BUILTIN_HELD_OUT_SOUNDNESS_CASES, {
    frozen_generator_commit: FROZEN_SHA,
    separate_from_regressions: false,
    min_recall_rate: 0.5,
  });
  assert.equal(mixed.ok, false);

  // 4. Duplicate case IDs MUST fail closed.
  const dup = evaluateBlindRecallGate(
    [BUILTIN_HELD_OUT_SOUNDNESS_CASES[0]!, BUILTIN_HELD_OUT_SOUNDNESS_CASES[0]!],
    {
      frozen_generator_commit: FROZEN_SHA,
      separate_from_regressions: true,
      min_recall_rate: 0.5,
    },
  );
  assert.equal(dup.ok, false);

  // 5. Throwing verifier callback MUST fail closed without crashing.
  const throwsRes = evaluateBlindRecallGate(
    [
      {
        id: "throwing-case",
        category: "wasm",
        description: "Verifier throws unexpectedly",
        runFirstAttempt: () => {
          throw new Error("boom");
        },
      },
    ],
    {
      frozen_generator_commit: FROZEN_SHA,
      separate_from_regressions: true,
      min_recall_rate: 0.5,
    },
  );
  assert.equal(throwsRes.ok, false);
});

test("BUILTIN_HELD_OUT_SOUNDNESS_CASES are disjoint from existing regression fixtures and overlap fails closed", () => {
  const existingRegressionDigests = new Set<string>([
    // Regression fixtures from test/fp-env.test.ts and test/certified-fragments.test.ts
    digestHeldOutArtifact([0xeb, 0x01, 0xb8, 0x0f, 0xae, 0x17, 0xc3]),
    digestHeldOutArtifact([0x00, 0x00, 0x5f, 0xd6]),
    digestHeldOutArtifact([0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00, 0xc3]),
    digestHeldOutArtifact([0x0f, 0xae, 0x17, 0xc3]),
    digestHeldOutArtifact([0x00, 0x44, 0x1b, 0xd5, 0xc0, 0x03, 0x5f, 0xd6]),
    digestHeldOutArtifact([0xe8, 0x40, 0x00, 0x00, 0x00, 0xc3]),
    digestHeldOutArtifact([0x10, 0x00, 0x00, 0x14]),
  ]);

  // Positive: built-in held-out controls are strictly disjoint from known regression fixtures.
  const disjoint = evaluateBlindRecallGate(BUILTIN_HELD_OUT_SOUNDNESS_CASES, {
    frozen_generator_commit: FROZEN_SHA,
    separate_from_regressions: true,
    min_recall_rate: 1.0,
    excluded_regression_digests: existingRegressionDigests,
  });
  assert.equal(disjoint.ok, true, JSON.stringify(disjoint.violations));
  assert.equal(disjoint.blind_recall_rate, 1.0);

  // Negative: replaying a known regression fixture MUST fail closed and NOT count toward recall.
  const replayed = evaluateBlindRecallGate(
    [
      {
        id: "replayed-regression",
        category: "fp_env",
        description: "Replays existing fp-env regression fixture",
        artifact_sha256: digestHeldOutArtifact([0x00, 0x00, 0x5f, 0xd6]),
        runFirstAttempt: () => true,
      },
    ],
    {
      frozen_generator_commit: FROZEN_SHA,
      separate_from_regressions: true,
      min_recall_rate: 0.5,
      excluded_regression_digests: existingRegressionDigests,
    },
  );
  assert.equal(replayed.ok, false);
  assert.equal(replayed.evidence.first_attempt_detected, 0);
  assert.ok(replayed.violations.some((v) => v.includes("replays a known regression fixture")));
});
