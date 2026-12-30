import assert from "node:assert/strict";
import { test } from "node:test";

import {
  evaluateDecoderAcceptanceGate,
  type DecoderAcceptanceBaseline,
  type DecoderAcceptanceSnapshot,
} from "../src/verify/decoder-acceptance-gate.ts";
import { runDecoderAcceptanceCiGate } from "../scripts/check-decoder-acceptance.ts";

const BASELINE: DecoderAcceptanceBaseline = {
  arch: "aarch64",
  expectedAcceptedCount: 1_153_886_713,
  expectedRefusedReferenceAccepted: 42_000,
  expectedClasses: ["alu", "branch", "load_store", "neon"],
};

const GOOD_SNAPSHOT: DecoderAcceptanceSnapshot = {
  arch: "aarch64",
  acceptedCount: 1_153_886_713,
  refusedReferenceAccepted: 42_000,
  singleFieldMutantsTotal: 24,
  singleFieldMutantsKilled: 24,
  dualInProcessMutantsTotal: 12,
  dualInProcessMutantsKilled: 12,
  classes: [
    { opClass: "alu", positives: 50, negatives: 10 },
    { opClass: "branch", positives: 20, negatives: 8 },
    { opClass: "load_store", positives: 40, negatives: 12 },
    { opClass: "neon", positives: 30, negatives: 6 },
  ],
};

test("evaluateDecoderAcceptanceGate passes exact frozen baseline with 100% mutant kills and deterministic digest", () => {
  const r1 = evaluateDecoderAcceptanceGate(GOOD_SNAPSHOT, BASELINE);
  assert.equal(r1.ok, true, JSON.stringify(r1.violations));
  assert.equal(r1.classCount, 4);
  assert.match(r1.snapshotSha256, /^sha256:[0-9a-f]{64}$/);

  const r2 = evaluateDecoderAcceptanceGate(
    { ...GOOD_SNAPSHOT, classes: [...GOOD_SNAPSHOT.classes].reverse() },
    BASELINE,
  );
  assert.equal(r2.ok, true);
  assert.equal(r1.snapshotSha256, r2.snapshotSha256);
});

test("evaluateDecoderAcceptanceGate negative controls reject drift, zero class negatives, dropped/added classes, and surviving mutants", () => {
  const drift = evaluateDecoderAcceptanceGate({ ...GOOD_SNAPSHOT, acceptedCount: 1_153_886_712 }, BASELINE);
  assert.equal(drift.ok, false);
  assert.ok(drift.violations.some((v) => v.code === "decoder-gate-accepted-drift"));

  const refDrift = evaluateDecoderAcceptanceGate({ ...GOOD_SNAPSHOT, refusedReferenceAccepted: 42_001 }, BASELINE);
  assert.equal(refDrift.ok, false);
  assert.ok(refDrift.violations.some((v) => v.code === "decoder-gate-refused-ref-drift"));

  const zeroNeg = evaluateDecoderAcceptanceGate(
    {
      ...GOOD_SNAPSHOT,
      classes: GOOD_SNAPSHOT.classes.map((c) => (c.opClass === "neon" ? { ...c, negatives: 0 } : c)),
    },
    BASELINE,
  );
  assert.equal(zeroNeg.ok, false);
  assert.ok(zeroNeg.violations.some((v) => v.code === "decoder-gate-missing-negatives"));

  const dropped = evaluateDecoderAcceptanceGate(
    { ...GOOD_SNAPSHOT, classes: GOOD_SNAPSHOT.classes.slice(0, 3) },
    BASELINE,
  );
  assert.equal(dropped.ok, false);
  assert.ok(dropped.violations.some((v) => v.code === "decoder-gate-missing-class"));

  const survSingle = evaluateDecoderAcceptanceGate(
    { ...GOOD_SNAPSHOT, singleFieldMutantsKilled: 23 },
    BASELINE,
  );
  assert.equal(survSingle.ok, false);
  assert.ok(survSingle.violations.some((v) => v.code === "decoder-gate-single-field-mutant-survived"));

  const survDual = evaluateDecoderAcceptanceGate(
    { ...GOOD_SNAPSHOT, dualInProcessMutantsKilled: 11 },
    BASELINE,
  );
  assert.equal(survDual.ok, false);
  assert.ok(survDual.violations.some((v) => v.code === "decoder-gate-dual-mutant-survived"));
});

test("runDecoderAcceptanceCiGate executes live x86-64 and AArch64 dual-decoder probes with zero disagreements", () => {
  const report = runDecoderAcceptanceCiGate();
  assert.equal(report.ok, true, JSON.stringify(report.violations));
  assert.equal(report.disagreements, 0);
  assert.equal(report.x86_64.ok, true);
  assert.equal(report.aarch64.ok, true);
  assert.equal(report.arm64_three_part.ok, true);
});
