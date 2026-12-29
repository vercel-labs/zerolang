import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { evaluateProfilePromotion } from "../src/verify/profile-promotion.ts";
import {
  isNonVacuousStrongSpec,
  measureStrongSpecCatalogCoverage,
  toPromotionArchCoverage,
} from "../src/verify/strong-spec-coverage.ts";

const REPO_ROOT = join(import.meta.dirname, "..");

test("measureStrongSpecCatalogCoverage measures live catalog across all 4 arches and enforces mechanized_certified honesty", () => {
  const report = measureStrongSpecCatalogCoverage(join(REPO_ROOT, "catalog"));
  assert.equal(report.schema, "zerolang-strong-spec-coverage-v1");
  assert.equal(report.per_arch.length, 4);
  assert.ok(report.total_bundles > 1000);
  assert.ok(report.strong_spec_bundles >= 100, `expected >= 100 strong-spec bundles, got ${String(report.strong_spec_bundles)}`);
  assert.ok(report.strong_spec_with_proof_bundles >= 100);

  for (const row of report.per_arch) {
    assert.ok(row.total_bundles >= 1, `expected >= 1 bundle for ${row.arch}`);
    assert.ok(row.strong_spec_bytes <= row.total_exec_bytes);
    assert.ok(row.strong_spec_with_proof_bytes <= row.strong_spec_bytes);
  }

  const uncertifiedCov = toPromotionArchCoverage(report);
  for (const c of uncertifiedCov) assert.equal(c.mechanized_certified_bytes, 0);

  const denied = evaluateProfilePromotion({
    profile_id: "zerolang-hardened-v1",
    positive_fixture_pass: 2,
    positive_fixture_fail: 0,
    negative_fixture_pass: 2,
    negative_fixture_fail: 0,
    mutation_kill_rate: 0.98,
    surviving_false_accepts: 0,
    blind_recall: {
      frozen_generator_commit: "a".repeat(40),
      separate_from_regressions: true,
      held_out_total: 5,
      first_attempt_detected: 5,
    },
    arch_coverage: uncertifiedCov,
  });
  assert.equal(denied.ok, false, "profile promotion MUST fail when mechanized_certified_bytes is 0");
});

test("isNonVacuousStrongSpec and measureStrongSpecCatalogCoverage negative controls reject vacuous specs, empty ensures, and missing catalog dir", () => {
  assert.equal(
    isNonVacuousStrongSpec(JSON.stringify({ schema: "zerolang-spec-v1", ensures: [{ op: "eq", a: { op: "ret" }, b: { op: "lit", v: 0 } }] })),
    true,
  );
  assert.equal(isNonVacuousStrongSpec(JSON.stringify({ schema: "zerolang-spec-v1", ensures: [] })), false);
  assert.equal(
    isNonVacuousStrongSpec(JSON.stringify({ schema: "zerolang-spec-v1", ensures: [{ op: "lit", v: true }] })),
    false,
  );
  // Boolean-operator tautologies MUST be refused as vacuous (`#discussion_r5088691436`).
  assert.equal(
    isNonVacuousStrongSpec(JSON.stringify({ schema: "zerolang-spec-v1", ensures: [{ op: "and", args: [{ op: "lit", v: true }, { op: "not", a: { op: "lit", v: false } }] }] })),
    false,
  );
  assert.equal(
    isNonVacuousStrongSpec(JSON.stringify({ schema: "zerolang-spec-v1", ensures: [{ op: "or", args: [{ op: "lit", v: true }, { op: "eq", a: { op: "ret" }, b: { op: "lit", v: 0 } }] }] })),
    false,
  );
  assert.equal(
    isNonVacuousStrongSpec(JSON.stringify({ schema: "zerolang-spec-v1", ensures: [{ op: "implies", a: { op: "lit", v: false }, b: { op: "eq", a: { op: "ret" }, b: { op: "lit", v: 0 } } }] })),
    false,
  );
  assert.equal(
    isNonVacuousStrongSpec(JSON.stringify({ schema: "zerolang-spec-v1", ensures: [{ op: "eq", a: { op: "ret" }, b: { op: "ret" } }] })),
    false,
  );
  assert.equal(isNonVacuousStrongSpec(JSON.stringify({ schema: "wrong-schema", ensures: [{ op: "eq", a: { op: "ret" }, b: { op: "lit", v: 1 } }] })), false);
  assert.equal(isNonVacuousStrongSpec("not-json"), false);

  const tmp = mkdtempSync(join(tmpdir(), "zerolang-spec-cov-"));
  try {
    const bdir = join(tmp, "demo/vacuous@0.0.0");
    mkdirSync(join(bdir, "x86_64"), { recursive: true });
    writeFileSync(join(bdir, "contract.json"), '{"id":"demo/vacuous","version":"0.0.0"}\n', "utf8");
    writeFileSync(join(bdir, "spec.json"), '{"schema":"zerolang-spec-v1","ensures":[{"op":"lit","v":true}]}\n', "utf8");
    writeFileSync(join(bdir, "x86_64/code.hex"), "c3\n", "utf8");

    // Non-vacuous spec with wrong-arch proof.json target MUST NOT count toward strong_spec_with_proof!
    const wdir = join(tmp, "demo/wrong_target@0.0.0");
    mkdirSync(join(wdir, "x86_64"), { recursive: true });
    mkdirSync(join(wdir, "proof/x86_64"), { recursive: true });
    writeFileSync(join(wdir, "contract.json"), '{"id":"demo/wrong_target","version":"0.0.0"}\n', "utf8");
    writeFileSync(join(wdir, "spec.json"), '{"schema":"zerolang-spec-v1","ensures":[{"op":"eq","a":{"op":"ret"},"b":{"op":"lit","v":0}}]}\n', "utf8");
    writeFileSync(join(wdir, "x86_64/code.hex"), "c3\n", "utf8");
    writeFileSync(join(wdir, "proof/x86_64/proof.json"), '{"schema":"zerolang-proof-hints-v1","target":"linux-aarch64"}\n', "utf8");

    const syn = measureStrongSpecCatalogCoverage(tmp);
    const x64 = syn.per_arch.find((r) => r.arch === "x86_64")!;
    assert.equal(x64.total_bundles, 2);
    assert.equal(x64.vacuous_spec_bundles, 1);
    assert.equal(x64.strong_spec_bundles, 1);
    assert.equal(x64.strong_spec_with_proof_bundles, 0, "mismatched proof target must not count as proof coverage");
    assert.equal(x64.strong_spec_bytes, 1);
    assert.equal(x64.strong_spec_with_proof_bytes, 0);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }

  assert.throws(() => measureStrongSpecCatalogCoverage(join(tmp, "does-not-exist")));
});
