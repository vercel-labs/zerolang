import assert from "node:assert/strict";
import { test } from "node:test";

import {
  evaluateArm64ThreePartGate,
  type Arm64FrozenBaseline,
  type Arm64ThreePartReport,
} from "../src/verify/arm64-decoder-gate.ts";

const BASELINE: Arm64FrozenBaseline = {
  expected_in_process_accepted: 1_153_886_713,
  expected_in_process_refused: 4_294_967_296 - 1_153_886_713,
  expected_llvm_mc_accepted: 10_000,
  required_classes: ["alu", "mov", "jcc", "jmp", "call", "ret", "neon_arith"],
  require_arm_asl: false,
};

const GOOD_REPORT: Arm64ThreePartReport = {
  in_process_dual: {
    checked_words: 4_294_967_296,
    accepted_words: 1_153_886_713,
    refused_words: 4_294_967_296 - 1_153_886_713,
    disagreements: 0,
  },
  llvm_mc_outside: {
    checked_words: 20_000,
    accepted_words: 10_481,
    refused_words: 9_519,
    disagreements: 0,
  },
  arm_asl_reference: null,
  per_class: {
    alu: { positives: 12, negatives: 4 },
    mov: { positives: 10, negatives: 3 },
    jcc: { positives: 8, negatives: 2 },
    jmp: { positives: 4, negatives: 2 },
    call: { positives: 3, negatives: 2 },
    ret: { positives: 2, negatives: 1 },
    neon_arith: { positives: 16, negatives: 5 },
  },
};

test("evaluateArm64ThreePartGate accepts exact frozen baseline with nonzero per-class positives and negatives", () => {
  const res = evaluateArm64ThreePartGate(GOOD_REPORT, BASELINE);
  assert.equal(res.ok, true, JSON.stringify(res.violations));
  assert.equal(res.arm_asl_status, "pending");

  const withAsl = evaluateArm64ThreePartGate(
    {
      ...GOOD_REPORT,
      arm_asl_reference: { checked_words: 1_153_886_713, accepted_words: 1_153_886_713, refused_words: 0, disagreements: 0 },
    },
    { ...BASELINE, require_arm_asl: true },
  );
  assert.equal(withAsl.ok, true);
  assert.equal(withAsl.arm_asl_status, "verified");
});

test("evaluateArm64ThreePartGate negative controls catch acceptance drift, disagreements, missing negatives, and absent ASL", () => {
  // 1. Unintended acceptance-set widening (+1 accepted, -1 refused) MUST fail.
  const drifted = evaluateArm64ThreePartGate(
    {
      ...GOOD_REPORT,
      in_process_dual: {
        ...GOOD_REPORT.in_process_dual,
        accepted_words: GOOD_REPORT.in_process_dual.accepted_words + 1,
        refused_words: GOOD_REPORT.in_process_dual.refused_words - 1,
      },
    },
    BASELINE,
  );
  assert.equal(drifted.ok, false);
  assert.ok(drifted.violations.some((v) => v.includes("acceptance drift")));
  assert.ok(drifted.violations.some((v) => v.includes("refused-word drift")));

  // 2. Any outside disagreement MUST fail.
  const disagree = evaluateArm64ThreePartGate(
    { ...GOOD_REPORT, llvm_mc_outside: { ...GOOD_REPORT.llvm_mc_outside, disagreements: 1 } },
    BASELINE,
  );
  assert.equal(disagree.ok, false);
  assert.ok(disagree.violations.some((v) => v.includes("disagreements")));

  // 3. Zero negative fixtures on a required opcode class MUST fail (`A2-17`).
  const noNeg = evaluateArm64ThreePartGate(
    { ...GOOD_REPORT, per_class: { ...GOOD_REPORT.per_class, alu: { positives: 12, negatives: 0 } } },
    BASELINE,
  );
  assert.equal(noNeg.ok, false);
  assert.ok(noNeg.violations.some((v) => v.includes("zero negative fixtures")));

  // 4. Required Arm ASL layer absent MUST fail.
  const missingAsl = evaluateArm64ThreePartGate(GOOD_REPORT, { ...BASELINE, require_arm_asl: true });
  assert.equal(missingAsl.ok, false);
  assert.ok(missingAsl.violations.some((v) => v.includes("arm_asl_reference")));

  // 5. Inconsistent, negative, or fractional ASL counts with zero disagreements MUST NOT mark arm_asl_status verified.
  for (const badAsl of [
    { checked_words: 100, accepted_words: 50, refused_words: 10, disagreements: 0 },
    { checked_words: 100, accepted_words: 110, refused_words: -10, disagreements: 0 },
    { checked_words: 100.5, accepted_words: 100.5, refused_words: 0, disagreements: 0 },
  ]) {
    const res = evaluateArm64ThreePartGate(
      { ...GOOD_REPORT, arm_asl_reference: badAsl },
      { ...BASELINE, require_arm_asl: true },
    );
    assert.equal(res.ok, false);
    assert.equal(res.arm_asl_status, "pending");
  }
});
