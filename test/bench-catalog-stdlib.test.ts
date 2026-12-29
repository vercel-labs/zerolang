import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  attributePlacedProjectCatalogSpans,
  computeObservedIndexDigest,
  findLinkedCatalogSpans,
  handAuthorQuickReference,
  handAuthorRunArgs,
  isCapExceeded,
  isHostUnavailableError,
  measureExecutedCatalogBytes,
  parseFxSessionUsage,
} from "../bench/catalog-stdlib/runner.ts";
import {
  formatSpeedMultiplier,
  scorePairedComparison,
  type EvalRunRecord,
  type GateConfig,
  type TaskRole,
} from "../bench/catalog-stdlib/scoring.ts";
import { ROOT, cli, readHexFile, runCli } from "./harness.ts";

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
    ...(overrides.turns !== undefined ? { turns: overrides.turns } : {}),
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

  // Regression 5: In A/A mode, hidden wrong answers in EITHER arm MUST fail closed (aa-fail).
  const aaC = [1, 2, 3].map((rep) =>
    makeRun({ run_id: `aa-c-${rep}`, task_id: "P0-T01", replicate: rep, input_tokens: 100000, output_tokens: 10000, wall_ms: 40000, hidden_wrong_answers: rep === 1 ? 1 : 0 }),
  );
  const aaT = [1, 2, 3].map((rep) =>
    makeRun({ run_id: `aa-t-${rep}`, task_id: "P0-T01", replicate: rep, arm: "no_catalog", input_tokens: 100000, output_tokens: 10000, wall_ms: 40000 }),
  );
  const rAaCtrlWrong = scorePairedComparison(aaC, aaT, BASE_CFG, "aa");
  assert.equal(rAaCtrlWrong.ok, false);
  assert.equal(rAaCtrlWrong.code, "aa-fail");
  assert.ok(rAaCtrlWrong.reasons.some((s) => s.includes("hidden-wrong-answers")));
  const rAaTreatWrong = scorePairedComparison(aaT, aaC, BASE_CFG, "aa");
  assert.equal(rAaTreatWrong.ok, false);
  assert.equal(rAaTreatWrong.code, "aa-fail");
  assert.ok(rAaTreatWrong.reasons.some((s) => s.includes("hidden-wrong-answers")));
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

/** Splits one documented command line into argv, honoring the double quotes the prompt writes. */
function splitDocumentedCommand(command: string): string[] {
  const words: string[] = [];
  let current = "";
  let quoted = false;
  for (const ch of command) {
    if (ch === '"') {
      quoted = !quoted;
      continue;
    }
    if (ch === " " && !quoted) {
      if (current.length > 0) words.push(current);
      current = "";
      continue;
    }
    current += ch;
  }
  if (current.length > 0) words.push(current);
  return words;
}

/** The `zero` command line as absolute argv, so a documented command can run in any directory. */
function zeroArgv(): string[] {
  const { file, prefix } = cli();
  const absolute = (part: string): string => (part.startsWith("/") ? part : join(ROOT, part));
  return [absolute(file), ...prefix.map(absolute)];
}

/** Runs one documented command line in `cwd` with the prompt's wrapper replaced by this build. */
function runDocumented(command: string, wrapper: string, cwd: string): { status: number; stdout: string; stderr: string } {
  const argv = splitDocumentedCommand(command);
  assert.equal(argv[0], wrapper, `documented command must start with the wrapper: ${command}`);
  const zero = zeroArgv();
  const result = spawnSync(zero[0] as string, [...zero.slice(1), ...argv.slice(1)], {
    cwd,
    encoding: "utf8",
    timeout: 60_000,
  });
  return { status: result.status ?? -1, stdout: result.stdout ?? "", stderr: result.stderr ?? "" };
}

test("hand-authoring quick reference documents only supported commands, and each documented command runs", () => {
  const manifest = JSON.parse(readFileSync(join(BENCH_DIR, "manifest.json"), "utf8")) as {
    tasks: { id: string; target: string; profile: string; reference_hex: string }[];
  };
  const pairs: { target: string; profile: string; referenceHex: string }[] = [];
  for (const task of manifest.tasks) {
    if (pairs.some((p) => p.target === task.target && p.profile === task.profile)) continue;
    pairs.push({ target: task.target, profile: task.profile, referenceHex: task.reference_hex });
  }
  assert.ok(pairs.length >= 2, "the manifest must cover more than one target/profile pair");

  const wrapper = "zero";
  const sandbox = mkdtempSync(join(tmpdir(), "zl-quickref-"));
  try {
    for (const pair of pairs) {
      const lines = handAuthorQuickReference({ target: pair.target, profile: pair.profile }, wrapper);
      const label = `${pair.target}/${pair.profile}`;
      assert.equal(lines.join("\n").includes("--input-hex"), false, `${label}: the quick reference must not name a flag run-leaf rejects`);
      assert.equal(lines.length, 3, `${label}: verify, lint, and run`);
      const commands: string[] = [];
      for (const line of lines) {
        const command = /`([^`]+)`/.exec(line)?.[1];
        assert.ok(command !== undefined, `${label}: each line holds one backticked command: ${line}`);
        assert.equal(command.includes("--input-hex"), false, `${label}: ${command}`);
        commands.push(command);
      }

      // Verify and lint the documented way, against a real reference leaf in a workspace of its own.
      copyFileSync(join(BENCH_DIR, pair.referenceHex), join(sandbox, "leaf.hex"));
      for (const [name, documented] of [["verify", commands[0] as string], ["lint", commands[1] as string]] as const) {
        const out = runDocumented(documented, wrapper, sandbox);
        assert.equal(out.status, 0, `${label}: documented ${name} failed: ${out.stdout}${out.stderr}`);
        assert.equal((JSON.parse(out.stdout) as { ok: boolean }).ok, true, `${label}: documented ${name} not ok`);
      }

      // Run it with the documented flags and inline hex, which must never be a usage error.
      const codeHex = readHexFile(join(sandbox, "leaf.hex")).toString("hex");
      const runArgv = handAuthorRunArgs({ target: pair.target, profile: pair.profile }, codeHex, "00");
      const runWords = splitDocumentedCommand(commands[2] as string);
      assert.equal(runWords[0], wrapper, `${label}: the run line must start with the wrapper`);
      const documented = runWords
        .slice(1)
        .map((word) => (word === "<code-hex>" ? codeHex : word === "<stdin-hex>" ? "00" : word));
      assert.deepEqual(documented, runArgv, `${label}: the prompt's run line must be the argv form`);
      const zero = zeroArgv();
      const run = spawnSync(zero[0] as string, [...zero.slice(1), ...runArgv], {
        cwd: sandbox,
        encoding: "utf8",
        timeout: 60_000,
      });
      // run-leaf reports a refusal (a usage error included) as JSON on stderr, a run on stdout.
      const runText = (run.stdout ?? "").trim().length > 0 ? (run.stdout as string) : (run.stderr ?? "");
      const runJson = JSON.parse(runText.trim()) as { ok?: boolean; error?: string };
      assert.notEqual(runJson.error, "usage", `${label}: run-leaf rejected the documented flags: ${runText}`);
      if (runJson.ok === true) {
        assert.equal(run.status, 0, `${label}: a documented run that succeeded must exit 0`);
      } else {
        // A host without the isolation helper or its namespaces reports that instead of running;
        // the contract this test holds is that the documented flags themselves are accepted.
        assert.equal(typeof runJson.error, "string", `${label}: a refusal must name its reason: ${runText}`);
      }
    }
  } finally {
    rmSync(sandbox, { recursive: true, force: true });
  }

  // Negative fixture: the spelling the quick reference used to show is refused as a usage error.
  const legacy = runCli(["run-leaf", "--code-hex", "31c0c3", "--input-hex", "00"]);
  const legacyJson = JSON.parse((legacy.stdout.trim().length > 0 ? legacy.stdout : legacy.stderr).trim()) as {
    ok: boolean;
    error?: string;
    detail?: string;
  };
  assert.equal(legacyJson.ok, false);
  assert.equal(legacyJson.error, "usage");
  assert.equal(legacyJson.detail, "--input-hex");
});

test("Phase 0 harness: turns accounting, turns non-inferiority, unrelated_control, and independent index digest", () => {
  // 1. parseFxSessionUsage extracts explicit turns and falls back to tool_calls length; isCapExceeded enforces max_turns.
  const uExplicit = parseFxSessionUsage(
    0,
    JSON.stringify({
      turns: 4,
      usage: { input_tokens: 1000, output_tokens: 200 },
      tool_calls: [{ name: "shell", arguments: { command: "zero verify-leaf" }, result: { bytes: 40 } }],
    }),
  );
  assert.equal(uExplicit.valid, true);
  assert.equal(uExplicit.turns, 4);
  assert.equal(
    isCapExceeded(false, 1000, uExplicit, { ...BASE_CFG.caps, max_turns: 3 }),
    true,
    "turns > max_turns must hit cap",
  );
  assert.equal(isCapExceeded(false, 1000, uExplicit, { ...BASE_CFG.caps, max_turns: 4 }), false);

  const uFallback = parseFxSessionUsage(
    0,
    JSON.stringify({
      usage: { input_tokens: 1000, output_tokens: 200 },
      tool_calls: [
        { name: "shell", arguments: { command: "zero catalog search" }, result: { bytes: 80 } },
        { name: "shell", arguments: { command: "zero verify-leaf" }, result: { bytes: 40 } },
      ],
    }),
  );
  assert.equal(uFallback.turns, 2);

  // 2. Turns non-inferiority fails closed when treatment uses > 1.10x more turns despite fewer tokens.
  const ctrlTurns = [1, 2, 3, 4, 5].map((rep) =>
    makeRun({ run_id: `tr-c-${rep}`, replicate: rep, input_tokens: 90_000, output_tokens: 10_000, wall_ms: 20_000, turns: 2 }),
  );
  const treatTurns = [1, 2, 3, 4, 5].map((rep) =>
    makeRun({
      run_id: `tr-t-${rep}`,
      replicate: rep,
      arm: "candidate_catalog",
      input_tokens: 40_000,
      output_tokens: 4_000,
      wall_ms: 10_000,
      turns: 5,
      linked_catalog_bytes: 64,
      executed_catalog_bytes: 64,
    }),
  );
  const rTurnsFail = scorePairedComparison(ctrlTurns, treatTurns, BASE_CFG, "gate");
  assert.equal(rTurnsFail.ok, false);
  assert.equal(rTurnsFail.turns_improvement.estimable, true);
  assert.ok(rTurnsFail.reasons.some((r) => r.includes("turns-non-inferiority-failed")));

  // 3. unrelated_control regression > 1.10x fails closed.
  const ctrlUnrel = [
    ...[1, 2, 3, 4, 5].map((rep) => makeRun({ run_id: `ur-tc-${rep}`, task_id: "P0-T01", replicate: rep, input_tokens: 90_000, output_tokens: 10_000, wall_ms: 20_000, turns: 3 })),
    ...[1, 2, 3, 4, 5].map((rep) => makeRun({ run_id: `ur-uc-${rep}`, task_id: "P0-U01", role: "unrelated_control", replicate: rep, input_tokens: 30_000, output_tokens: 5_000, wall_ms: 10_000, turns: 2 })),
  ];
  const treatUnrel = [
    ...[1, 2, 3, 4, 5].map((rep) => makeRun({ run_id: `ur-tt-${rep}`, task_id: "P0-T01", arm: "candidate_catalog", replicate: rep, input_tokens: 40_000, output_tokens: 4_000, wall_ms: 10_000, turns: 2, linked_catalog_bytes: 64, executed_catalog_bytes: 64 })),
    ...[1, 2, 3, 4, 5].map((rep) => makeRun({ run_id: `ur-ut-${rep}`, task_id: "P0-U01", role: "unrelated_control", arm: "candidate_catalog", replicate: rep, input_tokens: 55_000, output_tokens: 8_000, wall_ms: 18_000, turns: 3 })),
  ];
  const rUnrelFail = scorePairedComparison(ctrlUnrel, treatUnrel, BASE_CFG, "gate");
  assert.equal(rUnrelFail.ok, false);
  assert.equal(rUnrelFail.control_non_inferiority.passed, false);

  // 4. computeObservedIndexDigest detects intact, tampered, and missing index files on disk.
  const tmp = mkdtempSync(join(tmpdir(), "zl-p0-idx-"));
  try {
    const idxPath = join(tmp, "index.txt");
    writeFileSync(idxPath, "# catalog index v1\n", "utf8");
    const d1 = computeObservedIndexDigest(idxPath, DIGEST);
    assert.match(d1, /^sha256:[0-9a-f]{64}$/);
    writeFileSync(idxPath, "# catalog index tampered\n", "utf8");
    const d2 = computeObservedIndexDigest(idxPath, DIGEST);
    assert.notEqual(d1, d2);
    rmSync(idxPath);
    assert.equal(computeObservedIndexDigest(idxPath, DIGEST), "sha256:missing");
    assert.equal(computeObservedIndexDigest(null, DIGEST), DIGEST);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("Phase 0 harness: execution trace distinguishes dead-linked vs executed catalog bytes and verifies project.json digests", () => {
  // Hand-authored x86-64 leaf:
  //   Live: 16 bytes of nops + xor eax,eax; ret (all executed -> executedBytes == 16)
  //   Dead: xor eax,eax; ret followed by 16 bytes of unreachable nops (linkedBytes == 16, executedBytes == 0)
  const nop16 = Array.from({ length: 16 }, () => 0x90);
  const entryStub = [{ id: "test/nop16", version: "0.0.0", target: "linux-x86_64", bytes: nop16 }];

  const deadLeaf = [0x31, 0xc0, 0xc3, ...nop16];
  const deadSpans = findLinkedCatalogSpans(deadLeaf, entryStub, "linux-x86_64");
  assert.equal(deadSpans.length, 1);
  assert.equal(deadSpans[0]!.offset, 3);
  assert.equal(deadSpans[0]!.length, 16);
  const deadTraced = measureExecutedCatalogBytes("linux-x86_64", "zerolang-leaf-v1", deadLeaf, "", deadSpans);
  assert.equal(deadTraced.hostUnavailable, false);
  assert.equal(deadTraced.executedBytes, 0, "dead-linked catalog bytes after ret must record 0 executed bytes");

  const liveLeaf = [...nop16, 0x31, 0xc0, 0xc3];
  const liveSpans = findLinkedCatalogSpans(liveLeaf, entryStub, "linux-x86_64");
  assert.equal(liveSpans.length, 1);
  assert.equal(liveSpans[0]!.offset, 0);
  const liveTraced = measureExecutedCatalogBytes("linux-x86_64", "zerolang-leaf-v1", liveLeaf, "", liveSpans);
  assert.equal(liveTraced.hostUnavailable, false);
  assert.equal(liveTraced.executedBytes, 16, "executed catalog span must be attributed");

  // Duplicate routine copy: test rsi, rsi; jz +16 skips first copy when len == 0 and executes second copy.
  const dupLeaf = [0x48, 0x85, 0xf6, 0x74, 0x10, ...nop16, ...nop16, 0x31, 0xc0, 0xc3];
  const dupSpans = findLinkedCatalogSpans(dupLeaf, entryStub, "linux-x86_64");
  assert.equal(dupSpans.length, 2, "must record all non-overlapping occurrences of a catalog routine");
  assert.equal(dupSpans[0]!.offset, 5);
  assert.equal(dupSpans[1]!.offset, 21);
  const dupTraced = measureExecutedCatalogBytes("linux-x86_64", "zerolang-leaf-v1", dupLeaf, "", dupSpans);
  assert.equal(dupTraced.hostUnavailable, false);
  assert.equal(dupTraced.executedBytes, 16, "later executed copy must be credited");
  assert.equal(dupTraced.executedSpanCount, 1);

  // Input-dependent execution: cmp rsi, 2; jb +16 skips catalog routine on short inputs, executes on len >= 2.
  const branchLeaf = [0x48, 0x83, 0xfe, 0x02, 0x72, 0x10, ...nop16, 0x31, 0xc0, 0xc3];
  const branchSpans = findLinkedCatalogSpans(branchLeaf, entryStub, "linux-x86_64");
  assert.equal(branchSpans.length, 1);
  const shortOnly = measureExecutedCatalogBytes("linux-x86_64", "zerolang-leaf-v1", branchLeaf, ["", "01"], branchSpans);
  assert.equal(shortOnly.executedBytes, 0);
  const allVecs = measureExecutedCatalogBytes("linux-x86_64", "zerolang-leaf-v1", branchLeaf, ["", "01", "0102"], branchSpans);
  assert.equal(allVecs.hostUnavailable, false);
  assert.equal(allVecs.executedBytes, 16, "tracing union across oracle vectors must credit input-dependent execution");

  // Verify project.json placed-range attribution against real sealed catalog bundle digest (positive + tampered negative).
  const tmp = mkdtempSync(join(tmpdir(), "zl-p0-proj-"));
  try {
    const realManifest = JSON.parse(
      readFileSync(join(ROOT, "catalog", "core", "x86_64", "find_byte@0.0.0", "manifest.json"), "utf8"),
    ) as { bundle_digest: string };
    const goodProj = join(tmp, "good");
    mkdirSync(goodProj, { recursive: true });
    writeFileSync(
      join(goodProj, "project.json"),
      JSON.stringify({
        ranges: {
          find_byte: {
            offset: 4160,
            capacity: 64,
            catalog: { id: "core/find_byte", version: "0.0.0", bundle_digest: realManifest.bundle_digest, code_bytes: 28 },
          },
        },
      }),
      "utf8",
    );
    const okAttr = attributePlacedProjectCatalogSpans(goodProj, join(ROOT, "catalog"));
    assert.equal(okAttr.verified, true);
    assert.equal(okAttr.spans.length, 1);
    assert.equal(okAttr.spans[0]!.length, 28);

    const badProj = join(tmp, "bad");
    mkdirSync(badProj, { recursive: true });
    writeFileSync(
      join(badProj, "project.json"),
      JSON.stringify({
        ranges: {
          find_byte: {
            offset: 4160,
            capacity: 64,
            catalog: { id: "core/find_byte", version: "0.0.0", bundle_digest: "sha256:" + "0".repeat(64), code_bytes: 28 },
          },
        },
      }),
      "utf8",
    );
    const badAttr = attributePlacedProjectCatalogSpans(badProj, join(ROOT, "catalog"));
    assert.equal(badAttr.verified, false);
    assert.equal(badAttr.spans.length, 0);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
