import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { evaluateProfilePromotion } from "../src/verify/profile-promotion.ts";
import {
  checkProofHintsRetExprSoundness,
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

test("checkProofHintsRetExprSoundness memoizes shared hint lets in O(|V|+|E|) and enforces depth/node budgets fail-closed", () => {
  // 1. 28-level doubling let DAG rooted at forbidden load_u8(pre): would take 2^28 (~268M) visits without memoization.
  const badDagLets: Record<string, unknown> = {
    d0: { op: "load_u8", mem: "pre", ptr: "p", off: { op: "lit", sort: "u64", v: 0 } },
  };
  for (let i = 1; i <= 28; i++) {
    const prev = `d${String(i - 1)}`;
    badDagLets[`d${String(i)}`] = { op: "add", a: { op: "let", name: prev }, b: { op: "let", name: prev } };
  }
  const badDagHints = JSON.stringify({
    schema: "zerolang-proof-hints-v1",
    target: "linux-x86_64",
    lets: badDagLets,
    ret_exprs: { out: { op: "let", name: "d28" } },
  });
  const t0 = Date.now();
  const badDagRes = checkProofHintsRetExprSoundness(badDagHints, "x86_64");
  const badDagMs = Date.now() - t0;
  assert.equal(badDagRes.ok, false, "doubling let DAG rooted at pre-load must be rejected");
  assert.equal(badDagRes.code, "raw-ret-expr-disallowed-op");
  assert.ok(badDagMs < 500, `expected linear memoized DAG check, took ${String(badDagMs)}ms`);

  // 2. 28-level doubling let DAG rooted at valid exit register: finishes fast and is accepted.
  const okDagLets: Record<string, unknown> = {
    d0: { op: "reg", name: "rax", sort: "u64" },
  };
  for (let i = 1; i <= 28; i++) {
    const prev = `d${String(i - 1)}`;
    okDagLets[`d${String(i)}`] = { op: "add", a: { op: "let", name: prev }, b: { op: "let", name: prev } };
  }
  const okDagHints = JSON.stringify({
    schema: "zerolang-proof-hints-v1",
    target: "linux-x86_64",
    lets: okDagLets,
    ret_exprs: { out: { op: "let", name: "d28" } },
  });
  const t1 = Date.now();
  const okDagRes = checkProofHintsRetExprSoundness(okDagHints, "x86_64");
  const okDagMs = Date.now() - t1;
  assert.equal(okDagRes.ok, true, okDagRes.message);
  assert.ok(okDagMs < 500, `expected linear memoized valid DAG check, took ${String(okDagMs)}ms`);

  // 3. Deep alias chain exceeding max depth (80 chained lets): fails closed quickly.
  const deepLets: Record<string, unknown> = {
    c0: { op: "reg", name: "rax", sort: "u64" },
  };
  for (let i = 1; i <= 80; i++) {
    deepLets[`c${String(i)}`] = { op: "let", name: `c${String(i - 1)}` };
  }
  const deepHints = JSON.stringify({
    schema: "zerolang-proof-hints-v1",
    target: "linux-x86_64",
    lets: deepLets,
    ret_exprs: { out: { op: "let", name: "c80" } },
  });
  const t2 = Date.now();
  const deepRes = checkProofHintsRetExprSoundness(deepHints, "x86_64");
  const deepMs = Date.now() - t2;
  assert.equal(deepRes.ok, false, "deep alias chain > max depth must fail closed");
  assert.equal(deepRes.code, "raw-ret-expr-depth-exceeded");
  assert.ok(deepMs < 500, `expected fast depth-cap rejection, took ${String(deepMs)}ms`);

  // 4. Cyclic hint let (`a -> b -> a`): fails closed immediately.
  const cyclicHints = JSON.stringify({
    schema: "zerolang-proof-hints-v1",
    target: "linux-x86_64",
    lets: { a: { op: "let", name: "b" }, b: { op: "let", name: "a" } },
    ret_exprs: { out: { op: "let", name: "a" } },
  });
  const cycRes = checkProofHintsRetExprSoundness(cyclicHints, "x86_64");
  assert.equal(cycRes.ok, false);
  assert.equal(cycRes.code, "raw-ret-expr-cyclic-let");

  // 5. Aggregate node/work budget overflow: fails closed with raw-ret-expr-budget-exceeded.
  const wideArgs: unknown[] = [{ op: "reg", name: "rax", sort: "u64" }];
  for (let i = 0; i < 60; i++) {
    wideArgs.push({ op: "lit", sort: "u64", v: i });
  }
  const wideHints = JSON.stringify({
    schema: "zerolang-proof-hints-v1",
    target: "linux-x86_64",
    ret_exprs: { out: { op: "and", args: wideArgs } },
  });
  const budgetRes = checkProofHintsRetExprSoundness(wideHints, "x86_64", 32);
  assert.equal(budgetRes.ok, false);
  assert.equal(budgetRes.code, "raw-ret-expr-budget-exceeded");

  // 6. End-to-end catalog coverage scan must reject the doubling let DAG and finish fast.
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-spec-cov-dos-"));
  try {
    const bdir = join(tmp, "demo/dos_hints@0.0.0");
    mkdirSync(join(bdir, "x86_64"), { recursive: true });
    mkdirSync(join(bdir, "proof/x86_64"), { recursive: true });
    writeFileSync(join(bdir, "contract.json"), '{"id":"demo/dos_hints","version":"0.0.0"}\n', "utf8");
    writeFileSync(join(bdir, "spec.json"), '{"schema":"zerolang-spec-v1","ensures":[{"op":"eq","a":{"op":"ret"},"b":{"op":"lit","v":0}}]}\n', "utf8");
    writeFileSync(join(bdir, "x86_64/code.hex"), "c3\n", "utf8");
    writeFileSync(join(bdir, "proof/x86_64/proof.json"), badDagHints, "utf8");
    const t3 = Date.now();
    const cov = measureStrongSpecCatalogCoverage(tmp);
    const covMs = Date.now() - t3;
    const x64 = cov.per_arch.find((r) => r.arch === "x86_64")!;
    assert.equal(x64.strong_spec_bundles, 1);
    assert.equal(x64.strong_spec_with_proof_bundles, 0, "malicious doubling let DAG must not count toward proof coverage");
    assert.ok(covMs < 1000, `expected fast catalog scan on doubling DAG, took ${String(covMs)}ms`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
