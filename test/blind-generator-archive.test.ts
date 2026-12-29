import assert from "node:assert/strict";
import { test } from "node:test";

import {
  BLIND_ARCHIVE_SCHEMA,
  buildFrozenBlindGeneratorArchive,
  evaluateBlindGeneratorArchive,
  parseBlindGeneratorArchiveJson,
  validateBlindGeneratorArchive,
} from "../src/verify/blind-generator-archive.ts";
import { digestHeldOutArtifact } from "../src/verify/blind-recall-gate.ts";
import { evaluateProfilePromotion } from "../src/verify/profile-promotion.ts";

const FROZEN_COMMIT = "9".repeat(40);

test("buildFrozenBlindGeneratorArchive round-trips JSON, enforces disjointness, achieves 100% first-attempt recall, and feeds evaluateProfilePromotion", () => {
  const archive = buildFrozenBlindGeneratorArchive({
    generator_id: "zerolang-soundness-mutator-v1",
    frozen_generator_commit: FROZEN_COMMIT,
    generator_seed: 20261229,
  });
  assert.equal(archive.schema, BLIND_ARCHIVE_SCHEMA);
  assert.equal(archive.entries.length, 7);

  const serialized = JSON.stringify(archive, null, 2);
  const parsed = parseBlindGeneratorArchiveJson(serialized);
  assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.message);
  if (!parsed.ok) return;

  const knownRegressions = new Set<string>([
    digestHeldOutArtifact([0x0f, 0xae, 0x17, 0xc3]),
    digestHeldOutArtifact([0x00, 0x61, 0x73, 0x6d]),
  ]);

  const val = validateBlindGeneratorArchive(parsed.archive, knownRegressions);
  assert.equal(val.ok, true, val.ok ? "" : JSON.stringify(val.violations));

  const report = evaluateBlindGeneratorArchive(parsed.archive, {
    min_recall_rate: 1.0,
    excluded_regression_digests: knownRegressions,
  });
  assert.equal(report.ok, true, JSON.stringify(report.violations));
  assert.equal(report.blind_recall_rate, 1);
  assert.equal(report.evidence.first_attempt_detected, 7);
  assert.equal(report.evidence.separate_from_regressions, true);

  const promo = evaluateProfilePromotion({
    profile_id: "zerolang-hardened-v1",
    positive_fixture_pass: 4,
    positive_fixture_fail: 0,
    negative_fixture_pass: 4,
    negative_fixture_fail: 0,
    mutation_kill_rate: 0.99,
    surviving_false_accepts: 0,
    blind_recall: report.evidence,
    arch_coverage: [
      { arch: "x86_64", total_exec_bytes: 1000, mechanized_certified_bytes: 200 },
      { arch: "aarch64", total_exec_bytes: 1000, mechanized_certified_bytes: 200 },
      { arch: "wasm32", total_exec_bytes: 1000, mechanized_certified_bytes: 100 },
      { arch: "wasm64", total_exec_bytes: 1000, mechanized_certified_bytes: 50 },
    ],
  });
  assert.equal(promo.ok, true, JSON.stringify(promo.violations));
});

test("blind-generator-archive negative controls refuse tampered archive_sha256, entry tampering, regression overlap, duplicates, and bad commit", () => {
  const archive = buildFrozenBlindGeneratorArchive({
    generator_id: "zerolang-soundness-mutator-v1",
    frozen_generator_commit: FROZEN_COMMIT,
    generator_seed: 7,
  });

  const badSha = validateBlindGeneratorArchive({ ...archive, archive_sha256: "sha256:" + "0".repeat(64) });
  assert.equal(badSha.ok, false);

  const badEntries = archive.entries.slice();
  badEntries[0] = { ...badEntries[0]!, artifact_data: "c3" };
  const badPayload = evaluateBlindGeneratorArchive(
    { ...archive, entries: badEntries },
    { min_recall_rate: 0.5 },
  );
  assert.equal(badPayload.ok, false);
  assert.ok(badPayload.violations.some((v) => v.includes("artifact_sha256 mismatch")));

  const overlap = new Set<string>([archive.entries[0]!.artifact_sha256]);
  const negOverlap = evaluateBlindGeneratorArchive(archive, {
    min_recall_rate: 0.5,
    excluded_regression_digests: overlap,
  });
  assert.equal(negOverlap.ok, false);
  assert.ok(negOverlap.violations.some((v) => v.includes("overlaps known regression")));

  const dup = validateBlindGeneratorArchive({
    ...archive,
    entries: [archive.entries[0]!, archive.entries[0]!],
  });
  assert.equal(dup.ok, false);
  if (!dup.ok) assert.ok(dup.violations.some((v) => v.includes("duplicate id")));

  assert.throws(() =>
    buildFrozenBlindGeneratorArchive({
      generator_id: "g",
      frozen_generator_commit: "short",
      generator_seed: 1,
    }),
  );

  // 6. Binary entry marked `utf8` (attempting to bypass regression byte-digest exclusion) MUST fail closed!
  const spoofedHex = "0fae17c3";
  const spoofedEntry = {
    ...archive.entries[0]!,
    category: "fp_env" as const,
    artifact_encoding: "utf8" as const,
    artifact_data: spoofedHex,
    artifact_sha256: digestHeldOutArtifact(spoofedHex),
  };
  const spoofedVal = validateBlindGeneratorArchive({
    ...archive,
    entries: [spoofedEntry],
  });
  assert.equal(spoofedVal.ok, false);
  if (!spoofedVal.ok) {
    assert.ok(spoofedVal.violations.some((v) => v.includes("requires artifact_encoding 'hex'")));
  }
});
