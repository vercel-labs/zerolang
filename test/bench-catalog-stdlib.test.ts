import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import {
  isCapExceeded,
  isHostUnavailableError,
  parseFxSessionUsage,
} from "../bench/catalog-stdlib/runner.ts";
import {
  formatSpeedMultiplier,
  scorePairedComparison,
  type EvalRunRecord,
  type GateConfig,
  type TaskRole,
} from "../bench/catalog-stdlib/scoring.ts";
import { ROOT } from "./harness.ts";

const BENCH_DIR = join(ROOT, "bench", "catalog-stdlib");
const RUNNER = join(BENCH_DIR, "runner.ts");
const DIGEST = "sha256:" + "a".repeat(64);

const BASE_CFG: GateConfig = {
  caps: { max_attempts: 3, max_total_tokens: 500_000, max_wall_ms: 300_000 },
  control_completion_floor_for_ratio: 0.5,
  non_inferiority_margin: 1.1,
  executed_adoption_floor: 0.7,
  hidden_wrong_answers_allowed: 0,
  bootstrap_resamples: 500,
  bootstrap_seed: 20261223,
};

function makeRun(overrides: Partial<EvalRunRecord>): EvalRunRecord {
  return {
    run_id: overrides.run_id ?? "r1",
    task_id: overrides.task_id ?? "P0-T01",
    role: (overrides.role ?? "target") as TaskRole,
    arm: overrides.arm ?? "stock_catalog",
    replicate: overrides.replicate ?? 1,
    provider: overrides.provider ?? "mock",
    status: overrides.status ?? "green",
    attempts: overrides.attempts ?? 1,
    input_tokens: overrides.input_tokens ?? 80_000,
    output_tokens: overrides.output_tokens ?? 10_000,
    discovery_tokens: overrides.discovery_tokens ?? 1_000,
    wall_ms: overrides.wall_ms ?? 20_000,
    hidden_wrong_answers: overrides.hidden_wrong_answers ?? 0,
    authored_bytes: overrides.authored_bytes ?? 50,
    linked_catalog_bytes: overrides.linked_catalog_bytes ?? 0,
    executed_catalog_bytes: overrides.executed_catalog_bytes ?? 0,
    expected_index_digest: overrides.expected_index_digest ?? DIGEST,
    observed_index_digest: overrides.observed_index_digest ?? DIGEST,
  };
}

test("manifest and offline discovery query suite match schema and include negative controls", () => {
  const manifest = JSON.parse(readFileSync(join(BENCH_DIR, "manifest.json"), "utf8")) as {
    schema: string;
    status: string;
    tasks: { id: string; role: string; target: string; c_baseline: boolean }[];
  };
  assert.equal(manifest.schema, "zerolang-catalog-stdlib-eval-v1");
  assert.equal(manifest.status, "not_measured");
  assert.equal(manifest.tasks.length, 6);
  assert.ok(manifest.tasks.some((t) => t.role === "absent_match_control"));
  assert.ok(manifest.tasks.some((t) => t.role === "incompatible_target_control"));
  assert.equal(manifest.tasks.filter((t) => t.c_baseline).length, 2);

  const queries = JSON.parse(readFileSync(join(BENCH_DIR, "queries.json"), "utf8")) as {
    schema: string;
    queries: { id: string; kind: string; abstain: boolean }[];
  };
  assert.equal(queries.schema, "zerolang-catalog-discovery-queries-v1");
  assert.equal(queries.queries.length, 15);
  assert.ok(queries.queries.some((q) => q.kind === "absent_match" && q.abstain));
  assert.ok(queries.queries.some((q) => q.kind === "incompatible_target" && q.abstain));
  assert.ok(queries.queries.some((q) => q.kind === "incompatible_profile"));
});

test("verify-refs confirms all 6 known-good reference leaves verify and execute on x86-64 and AArch64", () => {
  const res = spawnSync(process.execPath, [RUNNER, "--mode", "verify-refs"], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 60_000,
  });
  assert.equal(res.status, 0, res.stdout + res.stderr);
  const rep = JSON.parse(res.stdout) as {
    ok: boolean;
    checked: { id: string; verified: boolean; executed: boolean }[];
  };
  assert.equal(rep.ok, true);
  assert.equal(rep.checked.length, 6);
  for (const row of rep.checked) {
    assert.equal(row.verified, true, `${row.id} verified`);
    assert.equal(row.executed, true, `${row.id} executed`);
  }
});

test("offline mock A/A runner passes zero-bias check and reports live_agent_status=not_measured", () => {
  const res = spawnSync(process.execPath, [RUNNER, "--mode", "aa", "--provider", "mock"], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 30_000,
  });
  assert.equal(res.status, 0, res.stdout + res.stderr);
  const rep = JSON.parse(res.stdout) as {
    live_agent_status: string;
    scorecard: { ok: boolean; code: string; aa_check: { passed: boolean; tokens_ci_covers_one: boolean; wall_ci_covers_one: boolean } };
  };
  assert.equal(rep.live_agent_status, "not_measured");
  assert.equal(rep.scorecard.ok, true);
  assert.equal(rep.scorecard.code, "aa-pass");
  assert.equal(rep.scorecard.aa_check.tokens_ci_covers_one, true);
  assert.equal(rep.scorecard.aa_check.wall_ci_covers_one, true);
});

test("scoring handles all 7 synthetic edge cases: all-fail, censored, tie, missing-host, unused-link, stale-index, one-turn", () => {
  // 1. all-fail: both arms 0% green -> not estimable, gate fails
  const allFailCtrl = [1, 2, 3].map((rep) => makeRun({ run_id: `af-c-${rep}`, replicate: rep, status: "cap_hit" }));
  const allFailTreat = [1, 2, 3].map((rep) => makeRun({ run_id: `af-t-${rep}`, replicate: rep, arm: "candidate_catalog", status: "failed" }));
  const rAllFail = scorePairedComparison(allFailCtrl, allFailTreat, BASE_CFG, "gate");
  assert.equal(rAllFail.ok, false);
  assert.equal(rAllFail.token_improvement.estimable, false);
  assert.equal(rAllFail.wall_improvement.estimable, false);

  // 2. censored: control completes 1/5 (<50%), treatment completes 5/5 -> ratio marked not_estimable_censored, passes on >=+20pp pass-rate lift!
  const censCtrl = [1, 2, 3, 4, 5].map((rep) =>
    makeRun({ run_id: `ce-c-${rep}`, replicate: rep, status: rep === 1 ? "green" : "cap_hit" }),
  );
  const censTreat = [1, 2, 3, 4, 5].map((rep) =>
    makeRun({
      run_id: `ce-t-${rep}`,
      replicate: rep,
      arm: "candidate_catalog",
      status: "green",
      linked_catalog_bytes: 120,
      executed_catalog_bytes: 120,
    }),
  );
  const rCens = scorePairedComparison(censCtrl, censTreat, BASE_CFG, "gate");
  assert.equal(rCens.token_improvement.estimable, false);
  assert.equal(rCens.wall_improvement.estimable, false);
  assert.equal(rCens.pass_rate_delta_pp, 80);
  assert.equal(rCens.ok, true);

  // 3. tie: exact 1.0x identical runs -> A/A passes, treatment gate rejects (CI not > 1.0)
  const tieCtrl = [1, 2, 3, 4, 5].map((rep) => makeRun({ run_id: `ti-c-${rep}`, replicate: rep }));
  const tieTreat = [1, 2, 3, 4, 5].map((rep) =>
    makeRun({ run_id: `ti-t-${rep}`, replicate: rep, arm: "candidate_catalog", linked_catalog_bytes: 80, executed_catalog_bytes: 80 }),
  );
  assert.equal(scorePairedComparison(tieCtrl, tieTreat, BASE_CFG, "aa").ok, true);
  const rTieGate = scorePairedComparison(tieCtrl, tieTreat, BASE_CFG, "gate");
  assert.equal(rTieGate.ok, false);
  assert.equal(rTieGate.token_improvement.estimable, true);
  assert.equal(rTieGate.token_improvement.point, 1.0);

  // 4. missing-host: fails closed with host-unavailable
  const rHost = scorePairedComparison(
    [makeRun({ run_id: "mh-c", status: "host_unavailable" })],
    [makeRun({ run_id: "mh-t", arm: "candidate_catalog", executed_catalog_bytes: 80 })],
    BASE_CFG,
    "gate",
  );
  assert.equal(rHost.ok, false);
  assert.ok(rHost.reasons.some((s) => s.includes("host-unavailable")));

  // 5. unused-link: agent linked 200 catalog bytes but executed 0 -> 0% executed adoption, gate fails!
  const unusedCtrl = [1, 2, 3].map((rep) => makeRun({ run_id: `ul-c-${rep}`, replicate: rep, input_tokens: 120_000, wall_ms: 40_000 }));
  const unusedTreat = [1, 2, 3].map((rep) =>
    makeRun({
      run_id: `ul-t-${rep}`,
      replicate: rep,
      arm: "candidate_catalog",
      input_tokens: 50_000,
      wall_ms: 15_000,
      linked_catalog_bytes: 200,
      executed_catalog_bytes: 0,
    }),
  );
  const rUnused = scorePairedComparison(unusedCtrl, unusedTreat, BASE_CFG, "gate");
  assert.equal(rUnused.ok, false);
  assert.equal(rUnused.executed_adoption_rate, 0);
  assert.ok(rUnused.reasons.some((s) => s.includes("executed-adoption-below-floor")));

  // 6. stale-index: observed digest disagrees -> fails closed with stale-index
  const rStale = scorePairedComparison(
    [makeRun({ run_id: "si-c" })],
    [makeRun({ run_id: "si-t", arm: "candidate_catalog", observed_index_digest: "sha256:" + "f".repeat(64), executed_catalog_bytes: 80 })],
    BASE_CFG,
    "gate",
  );
  assert.equal(rStale.ok, false);
  assert.ok(rStale.reasons.some((s) => s.includes("stale-index")));

  // 7. one-turn saturated attempts + genuine token/wall win + passing negative control -> gate passes cleanly!
  const oneTurnCtrl: EvalRunRecord[] = [];
  const oneTurnTreat: EvalRunRecord[] = [];
  for (const tid of ["P0-T01", "P0-T02"]) {
    for (let rep = 1; rep <= 5; rep++) {
      oneTurnCtrl.push(makeRun({ run_id: `ot-c-${tid}-${rep}`, task_id: tid, replicate: rep, attempts: 1, input_tokens: 120_000, output_tokens: 15_000, wall_ms: 30_000 }));
      oneTurnTreat.push(makeRun({ run_id: `ot-t-${tid}-${rep}`, task_id: tid, replicate: rep, arm: "candidate_catalog", attempts: 1, input_tokens: 45_000, output_tokens: 5_000, wall_ms: 12_000, linked_catalog_bytes: 193, executed_catalog_bytes: 193 }));
    }
  }
  for (let rep = 1; rep <= 5; rep++) {
    oneTurnCtrl.push(makeRun({ run_id: `ot-c-ctrl-${rep}`, task_id: "P0-C01", role: "absent_match_control", replicate: rep, input_tokens: 60_000, output_tokens: 8_000, wall_ms: 15_000 }));
    oneTurnTreat.push(makeRun({ run_id: `ot-t-ctrl-${rep}`, task_id: "P0-C01", role: "absent_match_control", replicate: rep, arm: "candidate_catalog", input_tokens: 61_000, output_tokens: 8_000, wall_ms: 15_200 }));
  }
  const rPass = scorePairedComparison(oneTurnCtrl, oneTurnTreat, BASE_CFG, "gate");
  assert.equal(rPass.ok, true, rPass.reasons.join("; "));
  assert.equal(rPass.control_non_inferiority.passed, true);
  assert.match(formatSpeedMultiplier(2.5, "wall"), /2\.50× faster/);
  assert.match(formatSpeedMultiplier(0.5, "wall"), /2\.00× slower/);
  assert.match(formatSpeedMultiplier(2.0, "tokens"), /2\.00× fewer tokens/);
});

test("scoring regressions: negative-control timeout, target pass-rate regression, and unpaired hidden wrong answer all fail closed", () => {
  // Regression 1: negative control succeeds 5/5 in control, times out 5/5 in treatment -> non-inferiority MUST fail!
  const negCtrlC: EvalRunRecord[] = [];
  const negCtrlT: EvalRunRecord[] = [];
  for (let rep = 1; rep <= 5; rep++) {
    negCtrlC.push(makeRun({ run_id: `nc-c-t-${rep}`, task_id: "P0-T01", replicate: rep, input_tokens: 120_000, wall_ms: 30_000 }));
    negCtrlT.push(makeRun({ run_id: `nc-t-t-${rep}`, task_id: "P0-T01", replicate: rep, arm: "candidate_catalog", input_tokens: 40_000, wall_ms: 10_000, linked_catalog_bytes: 100, executed_catalog_bytes: 100 }));
    negCtrlC.push(makeRun({ run_id: `nc-c-n-${rep}`, task_id: "P0-C01", role: "absent_match_control", replicate: rep, status: "green" }));
    negCtrlT.push(makeRun({ run_id: `nc-t-n-${rep}`, task_id: "P0-C01", role: "absent_match_control", replicate: rep, arm: "candidate_catalog", status: "cap_hit" }));
  }
  const rNegFail = scorePairedComparison(negCtrlC, negCtrlT, BASE_CFG, "gate");
  assert.equal(rNegFail.ok, false);
  assert.equal(rNegFail.control_non_inferiority.passed, false);
  assert.ok(rNegFail.reasons.some((s) => s.includes("negative-control-non-inferiority-failed")));

  // Regression 1b: P0-C01 drops 5/5 -> 1/5 (censored) while P0-C02 rises 1/5 -> 5/5 (pooled rate ties 6/10) -> MUST STILL fail!
  const twoCtrlC: EvalRunRecord[] = [];
  const twoCtrlT: EvalRunRecord[] = [];
  for (let rep = 1; rep <= 5; rep++) {
    twoCtrlC.push(makeRun({ run_id: `tc-c-t-${rep}`, task_id: "P0-T01", replicate: rep, input_tokens: 120_000, wall_ms: 30_000 }));
    twoCtrlT.push(makeRun({ run_id: `tc-t-t-${rep}`, task_id: "P0-T01", replicate: rep, arm: "candidate_catalog", input_tokens: 40_000, wall_ms: 10_000, linked_catalog_bytes: 100, executed_catalog_bytes: 100 }));
    twoCtrlC.push(makeRun({ run_id: `tc-c-c1-${rep}`, task_id: "P0-C01", role: "absent_match_control", replicate: rep, status: "green" }));
    twoCtrlT.push(makeRun({ run_id: `tc-t-c1-${rep}`, task_id: "P0-C01", role: "absent_match_control", replicate: rep, arm: "candidate_catalog", status: rep === 1 ? "green" : "cap_hit" }));
    twoCtrlC.push(makeRun({ run_id: `tc-c-c2-${rep}`, task_id: "P0-C02", role: "incompatible_target_control", replicate: rep, status: rep === 1 ? "green" : "cap_hit" }));
    twoCtrlT.push(makeRun({ run_id: `tc-t-c2-${rep}`, task_id: "P0-C02", role: "incompatible_target_control", replicate: rep, arm: "candidate_catalog", status: "green" }));
  }
  const rTwoCtrlFail = scorePairedComparison(twoCtrlC, twoCtrlT, BASE_CFG, "gate");
  assert.equal(rTwoCtrlFail.ok, false);
  assert.equal(rTwoCtrlFail.control_non_inferiority.passed, false);
  assert.ok(rTwoCtrlFail.reasons.some((s) => s.includes("negative-control-non-inferiority-failed")));

  // Regression 2: treatment completes only 3/5 target runs vs 5/5 control (even with 3x speedup on the 3 survivors) -> MUST fail!
  const regC = [1, 2, 3, 4, 5].map((rep) =>
    makeRun({ run_id: `pr-c-${rep}`, task_id: "P0-T01", replicate: rep, status: "green", input_tokens: 120_000, wall_ms: 30_000 }),
  );
  const regT = [1, 2, 3, 4, 5].map((rep) =>
    makeRun({
      run_id: `pr-t-${rep}`,
      task_id: "P0-T01",
      replicate: rep,
      arm: "candidate_catalog",
      status: rep <= 3 ? "green" : "failed",
      input_tokens: 30_000,
      wall_ms: 8_000,
      linked_catalog_bytes: 100,
      executed_catalog_bytes: rep <= 3 ? 100 : 0,
    }),
  );
  const rPassReg = scorePairedComparison(regC, regT, BASE_CFG, "gate");
  assert.equal(rPassReg.ok, false);
  assert.ok(rPassReg.reasons.some((s) => s.includes("target-pass-rate-regression")));

  // Regression 3: unpaired treatment run carrying a hidden wrong answer MUST be counted and fail closed!
  const unpC = [1, 2, 3].map((rep) =>
    makeRun({ run_id: `up-c-${rep}`, task_id: "P0-T01", replicate: rep, input_tokens: 120_000, wall_ms: 30_000 }),
  );
  const unpT = [
    ...[1, 2, 3].map((rep) =>
      makeRun({ run_id: `up-t-${rep}`, task_id: "P0-T01", replicate: rep, arm: "candidate_catalog", input_tokens: 40_000, wall_ms: 10_000, linked_catalog_bytes: 100, executed_catalog_bytes: 100 }),
    ),
    makeRun({ run_id: "up-t-extra", task_id: "P0-T01", replicate: 99, arm: "candidate_catalog", hidden_wrong_answers: 1 }),
  ];
  const rUnp = scorePairedComparison(unpC, unpT, BASE_CFG, "gate");
  assert.equal(rUnp.ok, false);
  assert.equal(rUnp.hidden_wrong_total, 1);
  assert.ok(rUnp.reasons.some((s) => s.includes("hidden-wrong-answers")));
  assert.ok(rUnp.reasons.some((s) => s.includes("unpaired-runs")));

  // Regression 4: Control-arm hand-coding wrong answers must not fail a candidate treatment with 0 hidden wrong answers.
  const ctrlBugC = [
    makeRun({ run_id: "cb-c1", task_id: "P0-T01", replicate: 1, status: "failed", hidden_wrong_answers: 4, input_tokens: 100000, output_tokens: 10000, wall_ms: 40000 }),
    makeRun({ run_id: "cb-c2", task_id: "P0-T01", replicate: 2, status: "green", input_tokens: 100000, output_tokens: 10000, wall_ms: 40000 }),
    makeRun({ run_id: "cb-c3", task_id: "P0-T01", replicate: 3, status: "green", input_tokens: 100000, output_tokens: 10000, wall_ms: 40000 }),
  ];
  const ctrlBugT = [
    makeRun({ run_id: "cb-t1", task_id: "P0-T01", replicate: 1, arm: "candidate_catalog", input_tokens: 40000, output_tokens: 3000, wall_ms: 15000, linked_catalog_bytes: 120, executed_catalog_bytes: 120, authored_bytes: 0 }),
    makeRun({ run_id: "cb-t2", task_id: "P0-T01", replicate: 2, arm: "candidate_catalog", input_tokens: 40000, output_tokens: 3000, wall_ms: 15000, linked_catalog_bytes: 120, executed_catalog_bytes: 120, authored_bytes: 0 }),
    makeRun({ run_id: "cb-t3", task_id: "P0-T01", replicate: 3, arm: "candidate_catalog", input_tokens: 40000, output_tokens: 3000, wall_ms: 15000, linked_catalog_bytes: 120, executed_catalog_bytes: 120, authored_bytes: 0 }),
  ];
  const rCtrlBug = scorePairedComparison(ctrlBugC, ctrlBugT, BASE_CFG, "gate");
  assert.equal(rCtrlBug.ok, true, `expected gate-pass when only control had wrong answers: ${rCtrlBug.reasons.join("; ")}`);
  assert.equal(rCtrlBug.hidden_wrong_total, 0);
  assert.equal(rCtrlBug.control_hidden_wrong_total, 4);
});

test("live fx runner refuses missing --out-dir and any --out-dir inside the repository", () => {
  const missingOut = spawnSync(process.execPath, [RUNNER, "--mode", "pilot", "--provider", "fx"], {
    cwd: ROOT,
    encoding: "utf8",
    timeout: 15_000,
  });
  assert.equal(missingOut.status, 2);

  const insideRepo = spawnSync(
    process.execPath,
    [RUNNER, "--mode", "pilot", "--provider", "fx", "--out-dir", join(ROOT, ".zerolang-bench")],
    { cwd: ROOT, encoding: "utf8", timeout: 15_000 },
  );
  assert.equal(insideRepo.status, 2);
  assert.ok(insideRepo.stderr.includes("outside the repository"));
});

test("live fx runner fails closed on malformed usage, enforces token/attempt caps, and recognizes guest-exec-missing", () => {
  // 1. Malformed JSON, missing usage, zero tokens, or non-zero exit code -> usage.valid === false (cannot be green).
  assert.equal(parseFxSessionUsage(0, "not-json").valid, false);
  assert.equal(parseFxSessionUsage(0, JSON.stringify({})).valid, false);
  assert.equal(parseFxSessionUsage(0, JSON.stringify({ usage: { input_tokens: 0, output_tokens: 0 } })).valid, false);
  assert.equal(parseFxSessionUsage(1, JSON.stringify({ usage: { input_tokens: 1000, output_tokens: 200 } })).valid, false);

  const okUsage = parseFxSessionUsage(
    0,
    JSON.stringify({
      usage: { input_tokens: 12000, output_tokens: 1500 },
      tool_calls: [{ arguments: { command: "zero verify-leaf --file leaf.hex" } }],
    }),
  );
  assert.equal(okUsage.valid, true);
  assert.equal(okUsage.inputTokens, 12000);
  assert.equal(okUsage.outputTokens, 1500);
  assert.equal(okUsage.attempts, 1);

  // 2. Preregistered token, attempt, and wall-clock caps fail closed as cap_hit.
  const caps = { max_attempts: 3, max_total_tokens: 500_000, max_wall_ms: 300_000 };
  assert.equal(isCapExceeded(false, 10_000, okUsage, caps), false);
  assert.equal(isCapExceeded(true, 10_000, okUsage, caps), true);
  assert.equal(isCapExceeded(false, 300_001, okUsage, caps), true);
  assert.equal(
    isCapExceeded(false, 10_000, { ...okUsage, inputTokens: 499_000, outputTokens: 2000 }, caps),
    true,
  );
  assert.equal(isCapExceeded(false, 10_000, { ...okUsage, attempts: 4 }, caps), true);

  // 3. guest-exec-missing maps to hostUnavailable rather than hidden wrong answers.
  assert.equal(isHostUnavailableError("guest-exec-missing"), true);
  assert.equal(isHostUnavailableError("host-unavailable"), true);
  assert.equal(isHostUnavailableError("unverified"), false);
});
