/**
 * Statistical scorer, censored failure accounting, A/A bias detector, and
 * non-inferiority gate evaluator for `bench/catalog-stdlib/` (`catalog-eval-v2`).
 *
 * Design invariants:
 *   - Full-budget accounting: failed attempts/runs are charged at the preregistered cap
 *     for budget-adjusted effort; observed time/tokens-to-green are NEVER manufactured
 *     from timeout caps (tasks where control completes < 50% are marked
 *     `not_estimable_censored` and scored on pass-rate delta only).
 *   - Executed reuse only: catalog adoption counts ONLY green runs with
 *     `executedCatalogBytes > 0`, never dead/unused linked bytes.
 *   - Fail closed on `host_unavailable` runs and `stale_index` digest mismatches.
 *   - Task-clustered paired bootstrap 95% CI with deterministic PRNG (`mulberry32`).
 *   - Speed and token comparisons are formatted as "N× faster/slower" or "N× fewer/more",
 *     never bare ratios.
 */

export type EvalArm = "no_catalog" | "stock_catalog" | "candidate_catalog";

export type TaskRole =
  | "target"
  | "absent_match_control"
  | "incompatible_target_control"
  | "unrelated_control";

export type RunStatus = "green" | "failed" | "cap_hit" | "host_unavailable";

export type EvalCaps = {
  max_attempts: number;
  max_total_tokens: number;
  max_wall_ms: number;
  max_turns?: number;
};

export type EvalRunRecord = {
  run_id: string;
  task_id: string;
  role: TaskRole;
  arm: EvalArm;
  replicate: number;
  provider: string;
  status: RunStatus;
  attempts: number;
  turns?: number;
  input_tokens: number;
  output_tokens: number;
  discovery_tokens: number;
  wall_ms: number;
  hidden_wrong_answers: number;
  authored_bytes: number;
  linked_catalog_bytes: number;
  executed_catalog_bytes: number;
  expected_index_digest: string;
  observed_index_digest: string;
};

export type RatioEstimate =
  | {
      estimable: true;
      point: number;
      ci95_low: number;
      ci95_high: number;
      label: string;
      tasks_used: number;
      censored_tasks: number;
    }
  | {
      estimable: false;
      reason: "not_estimable_censored" | "no_paired_tasks";
      point: null;
      ci95_low: null;
      ci95_high: null;
      label: string;
      tasks_used: number;
      censored_tasks: number;
    };

export type GateConfig = {
  caps: EvalCaps;
  control_completion_floor_for_ratio: number;
  non_inferiority_margin: number;
  executed_adoption_floor: number;
  hidden_wrong_answers_allowed: number;
  bootstrap_resamples: number;
  bootstrap_seed: number;
};

export type ScoredComparison = {
  ok: boolean;
  code: string;
  reasons: string[];
  total_pairs: number;
  control_green_rate: number;
  treatment_green_rate: number;
  pass_rate_delta_pp: number;
  hidden_wrong_total: number;
  control_hidden_wrong_total: number;
  executed_adoption_rate: number;
  executed_catalog_byte_share: number;
  token_improvement: RatioEstimate;
  wall_improvement: RatioEstimate;
  turns_improvement: RatioEstimate;
  control_non_inferiority: {
    checked: boolean;
    passed: boolean;
    token_ratio: RatioEstimate;
    wall_ratio: RatioEstimate;
  };
  aa_check?: {
    passed: boolean;
    tokens_ci_covers_one: boolean;
    wall_ci_covers_one: boolean;
  };
};

function mulberry32(seed: number): () => number {
  let state = seed >>> 0;
  return (): number => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function median(values: readonly number[]): number {
  const sorted = values.slice().sort((a, b) => a - b);
  const n = sorted.length;
  if (n === 0) return 0;
  const mid = Math.floor(n / 2);
  if (n % 2 === 1) return sorted[mid] as number;
  return ((sorted[mid - 1] as number) + (sorted[mid] as number)) / 2;
}

function quantile(sorted: readonly number[], q: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.max(0, Math.min(sorted.length - 1, Math.floor(q * (sorted.length - 1))));
  return sorted[idx] as number;
}

export function formatSpeedMultiplier(ratio: number, axis: "tokens" | "wall" | "turns"): string {
  if (!Number.isFinite(ratio) || ratio <= 0) {
    return "not estimable";
  }
  if (Math.abs(ratio - 1.0) < 0.005) {
    if (axis === "tokens") return "1.00× parity (tokens)";
    if (axis === "turns") return "1.00× parity (turns)";
    return "1.00× parity (speed)";
  }
  if (ratio > 1.0) {
    if (axis === "tokens") return `${ratio.toFixed(2)}× fewer tokens`;
    if (axis === "turns") return `${ratio.toFixed(2)}× fewer turns`;
    return `${ratio.toFixed(2)}× faster`;
  }
  const inv = 1.0 / ratio;
  if (axis === "tokens") return `${inv.toFixed(2)}× more tokens`;
  if (axis === "turns") return `${inv.toFixed(2)}× more turns`;
  return `${inv.toFixed(2)}× slower`;
}

function effectiveTokens(run: EvalRunRecord, caps: EvalCaps): number {
  const total = run.input_tokens + run.output_tokens;
  if (run.status !== "green") {
    return Math.max(total, caps.max_total_tokens);
  }
  return Math.max(1, total);
}

function effectiveWallMs(run: EvalRunRecord, caps: EvalCaps): number {
  if (run.status !== "green") {
    return Math.max(run.wall_ms, caps.max_wall_ms);
  }
  return Math.max(1, run.wall_ms);
}

function effectiveTurns(run: EvalRunRecord, caps: EvalCaps): number {
  const raw = typeof run.turns === "number" && Number.isFinite(run.turns) && run.turns > 0
    ? run.turns
    : Math.max(1, run.attempts);
  if (run.status !== "green" && typeof caps.max_turns === "number" && caps.max_turns > 0) {
    return Math.max(raw, caps.max_turns);
  }
  return Math.max(1, raw);
}

type PairedRun = {
  task_id: string;
  control: EvalRunRecord;
  treatment: EvalRunRecord;
};

/**
 * Task-clustered paired bootstrap over paired log improvement `log(control / treatment)`:
 * values > 1.0 mean treatment used fewer tokens / fewer turns / was faster than control.
 * Tasks where control completion rate is below `control_completion_floor_for_ratio`
 * (or where no paired green observations exist) are treated as censored and excluded
 * from the ratio estimator.
 */
function estimateClusteredRatio(
  pairs: readonly PairedRun[],
  axis: "tokens" | "wall" | "turns",
  cfg: GateConfig,
): RatioEstimate {
  if (pairs.length === 0) {
    return {
      estimable: false,
      reason: "no_paired_tasks",
      point: null,
      ci95_low: null,
      ci95_high: null,
      label: "not estimable (no paired tasks)",
      tasks_used: 0,
      censored_tasks: 0,
    };
  }

  const byTask = new Map<string, PairedRun[]>();
  for (let i = 0; i < pairs.length; i++) {
    const p = pairs[i] as PairedRun;
    const list = byTask.get(p.task_id);
    if (list === undefined) {
      byTask.set(p.task_id, [p]);
    } else {
      list.push(p);
    }
  }

  const taskClusters: number[][] = [];
  let censoredTasks = 0;
  const taskIds = Array.from(byTask.keys()).sort();
  for (let i = 0; i < taskIds.length; i++) {
    const list = byTask.get(taskIds[i] as string) as PairedRun[];
    let ctrlGreen = 0;
    let treatGreen = 0;
    const logRatios: number[] = [];
    for (let j = 0; j < list.length; j++) {
      const pair = list[j] as PairedRun;
      if (pair.control.status === "green") ctrlGreen += 1;
      if (pair.treatment.status === "green") treatGreen += 1;
      if (pair.control.status === "green" && pair.treatment.status === "green") {
        const cVal =
          axis === "tokens"
            ? effectiveTokens(pair.control, cfg.caps)
            : axis === "turns"
              ? effectiveTurns(pair.control, cfg.caps)
              : effectiveWallMs(pair.control, cfg.caps);
        const tVal =
          axis === "tokens"
            ? effectiveTokens(pair.treatment, cfg.caps)
            : axis === "turns"
              ? effectiveTurns(pair.treatment, cfg.caps)
              : effectiveWallMs(pair.treatment, cfg.caps);
        logRatios.push(Math.log(cVal / tVal));
      }
    }
    const ctrlRate = ctrlGreen / list.length;
    const treatRate = treatGreen / list.length;
    if (
      ctrlRate < cfg.control_completion_floor_for_ratio ||
      treatRate < cfg.control_completion_floor_for_ratio ||
      logRatios.length === 0
    ) {
      censoredTasks += 1;
      continue;
    }
    taskClusters.push(logRatios);
  }

  if (taskClusters.length === 0) {
    return {
      estimable: false,
      reason: "not_estimable_censored",
      point: null,
      ci95_low: null,
      ci95_high: null,
      label: "not estimable (censored)",
      tasks_used: 0,
      censored_tasks: censoredTasks,
    };
  }

  let meanTaskLog = 0;
  for (let i = 0; i < taskClusters.length; i++) {
    meanTaskLog += median(taskClusters[i] as number[]);
  }
  meanTaskLog /= taskClusters.length;
  const point = Math.exp(meanTaskLog);

  const axisSalt = axis === "tokens" ? 0x13579bdf : axis === "turns" ? 0x369cf258 : 0x2468ace0;
  const rng = mulberry32(cfg.bootstrap_seed ^ axisSalt);
  const samples: number[] = [];
  const resamples = Math.max(100, cfg.bootstrap_resamples);
  for (let r = 0; r < resamples; r++) {
    let sum = 0;
    for (let t = 0; t < taskClusters.length; t++) {
      const clusterIdx = Math.floor(rng() * taskClusters.length);
      const cluster = taskClusters[clusterIdx] as number[];
      const drawn: number[] = [];
      for (let k = 0; k < cluster.length; k++) {
        drawn.push(cluster[Math.floor(rng() * cluster.length)] as number);
      }
      sum += median(drawn);
    }
    samples.push(Math.exp(sum / taskClusters.length));
  }
  samples.sort((a, b) => a - b);
  const low = quantile(samples, 0.025);
  const high = quantile(samples, 0.975);

  return {
    estimable: true,
    point,
    ci95_low: low,
    ci95_high: high,
    label: formatSpeedMultiplier(point, axis),
    tasks_used: taskClusters.length,
    censored_tasks: censoredTasks,
  };
}

function pairRuns(
  controlRuns: readonly EvalRunRecord[],
  treatmentRuns: readonly EvalRunRecord[],
): PairedRun[] {
  const ctrlMap = new Map<string, EvalRunRecord>();
  for (let i = 0; i < controlRuns.length; i++) {
    const r = controlRuns[i] as EvalRunRecord;
    ctrlMap.set(`${r.task_id}#${String(r.replicate)}#${r.provider}`, r);
  }
  const pairs: PairedRun[] = [];
  for (let i = 0; i < treatmentRuns.length; i++) {
    const t = treatmentRuns[i] as EvalRunRecord;
    const key = `${t.task_id}#${String(t.replicate)}#${t.provider}`;
    const c = ctrlMap.get(key);
    if (c !== undefined) {
      pairs.push({ task_id: t.task_id, control: c, treatment: t });
    }
  }
  pairs.sort((a, b) =>
    a.task_id !== b.task_id
      ? a.task_id < b.task_id
        ? -1
        : 1
      : a.control.replicate - b.control.replicate,
  );
  return pairs;
}

/**
 * Evaluates a paired comparison (`mode = "gate"` or `mode = "aa"`), failing closed on
 * missing hosts, stale index digests, hidden wrong answers, dead-link adoption, or
 * non-inferiority violations on negative controls.
 */
export function scorePairedComparison(
  controlRuns: readonly EvalRunRecord[],
  treatmentRuns: readonly EvalRunRecord[],
  cfg: GateConfig,
  mode: "gate" | "aa" = "gate",
): ScoredComparison {
  const reasons: string[] = [];
  const allRuns: EvalRunRecord[] = [...controlRuns, ...treatmentRuns];

  let controlHiddenWrong = 0;
  let treatmentHiddenWrong = 0;
  // Fail closed on missing host or stale index digest across ANY run (including unpaired runs).
  // Hidden wrong answers are tracked per arm so a control-arm hand-coding bug never penalizes
  // a candidate catalog that eliminated the bug, while any treatment wrong answer (even on an
  // unpaired run) still fails closed.
  for (let i = 0; i < controlRuns.length; i++) {
    controlHiddenWrong += (controlRuns[i] as EvalRunRecord).hidden_wrong_answers;
  }
  for (let i = 0; i < treatmentRuns.length; i++) {
    treatmentHiddenWrong += (treatmentRuns[i] as EvalRunRecord).hidden_wrong_answers;
  }
  for (let i = 0; i < allRuns.length; i++) {
    const r = allRuns[i] as EvalRunRecord;
    if (r.status === "host_unavailable") {
      reasons.push(`host-unavailable on ${r.run_id} (${r.task_id})`);
    }
    if (r.expected_index_digest !== r.observed_index_digest) {
      reasons.push(
        `stale-index on ${r.run_id}: expected ${r.expected_index_digest}, observed ${r.observed_index_digest}`,
      );
    }
  }

  const pairs = pairRuns(controlRuns, treatmentRuns);
  if (pairs.length === 0) {
    reasons.push("no paired runs found");
  }
  if (pairs.length !== controlRuns.length || pairs.length !== treatmentRuns.length) {
    reasons.push(
      `unpaired-runs: control=${String(controlRuns.length)}, treatment=${String(treatmentRuns.length)}, paired=${String(pairs.length)}`,
    );
  }

  const targetPairs: PairedRun[] = [];
  const controlPairs: PairedRun[] = [];
  let ctrlGreen = 0;
  let treatGreen = 0;
  let targetCtrlGreen = 0;
  let targetTreatGreen = 0;
  let targetTreatAdopted = 0;
  let totalAuthoredExec = 0;
  let totalCatalogExec = 0;

  for (let i = 0; i < pairs.length; i++) {
    const p = pairs[i] as PairedRun;
    if (p.control.status === "green") ctrlGreen += 1;
    if (p.treatment.status === "green") treatGreen += 1;

    if (p.control.role === "target") {
      targetPairs.push(p);
      if (p.control.status === "green") targetCtrlGreen += 1;
      if (p.treatment.status === "green") {
        targetTreatGreen += 1;
        totalAuthoredExec += p.treatment.authored_bytes;
        totalCatalogExec += p.treatment.executed_catalog_bytes;
        if (p.treatment.executed_catalog_bytes > 0) {
          targetTreatAdopted += 1;
        }
      }
    } else {
      controlPairs.push(p);
    }
  }

  const totalPairs = pairs.length;
  const ctrlRate = totalPairs === 0 ? 0 : ctrlGreen / totalPairs;
  const treatRate = totalPairs === 0 ? 0 : treatGreen / totalPairs;
  const targetCtrlRate = targetPairs.length === 0 ? 0 : targetCtrlGreen / targetPairs.length;
  const targetTreatRate = targetPairs.length === 0 ? 0 : targetTreatGreen / targetPairs.length;
  const passDeltaPp = (treatRate - ctrlRate) * 100;
  const executedAdoptionRate = targetTreatGreen === 0 ? 0 : targetTreatAdopted / targetTreatGreen;
  const execByteDenom = totalAuthoredExec + totalCatalogExec;
  const executedCatalogByteShare = execByteDenom === 0 ? 0 : totalCatalogExec / execByteDenom;

  const evalPairs = targetPairs.length > 0 ? targetPairs : pairs;
  const tokenImprovement = estimateClusteredRatio(evalPairs, "tokens", cfg);
  const wallImprovement = estimateClusteredRatio(evalPairs, "wall", cfg);
  const turnsImprovement = estimateClusteredRatio(evalPairs, "turns", cfg);

  const ctrlTokenRatio = estimateClusteredRatio(controlPairs, "tokens", cfg);
  const ctrlWallRatio = estimateClusteredRatio(controlPairs, "wall", cfg);
  const minAllowedRatio = 1.0 / cfg.non_inferiority_margin;
  // Check EVERY negative-control task individually so a censored regression on one negative
  // control cannot be masked by gains on another negative control.
  const controlByTask = new Map<string, PairedRun[]>();
  for (let i = 0; i < controlPairs.length; i++) {
    const p = controlPairs[i] as PairedRun;
    const list = controlByTask.get(p.task_id);
    if (list === undefined) {
      controlByTask.set(p.task_id, [p]);
    } else {
      list.push(p);
    }
  }
  let allNegCtrlTasksOk = true;
  let anyNegCtrlNeedsRatios = false;
  for (const [, list] of controlByTask) {
    let tCtrlGreen = 0;
    let tTreatGreen = 0;
    let tBothGreen = 0;
    for (let j = 0; j < list.length; j++) {
      const p = list[j] as PairedRun;
      if (p.control.status === "green") tCtrlGreen += 1;
      if (p.treatment.status === "green") tTreatGreen += 1;
      if (p.control.status === "green" && p.treatment.status === "green") tBothGreen += 1;
    }
    const tCtrlRate = tCtrlGreen / list.length;
    const tTreatRate = tTreatGreen / list.length;
    if (tTreatRate < tCtrlRate) {
      allNegCtrlTasksOk = false;
      break;
    }
    if (tCtrlRate >= cfg.control_completion_floor_for_ratio) {
      anyNegCtrlNeedsRatios = true;
      if (tTreatRate < cfg.control_completion_floor_for_ratio || tBothGreen === 0) {
        allNegCtrlTasksOk = false;
        break;
      }
    }
  }
  const ctrlNonInfPassed =
    controlPairs.length === 0 ||
    (allNegCtrlTasksOk &&
      (!anyNegCtrlNeedsRatios
        ? true
        : ctrlTokenRatio.estimable &&
          ctrlWallRatio.estimable &&
          ctrlTokenRatio.ci95_low >= minAllowedRatio &&
          ctrlWallRatio.ci95_low >= minAllowedRatio));

  const gatedHiddenWrong =
    mode === "aa" ? controlHiddenWrong + treatmentHiddenWrong : treatmentHiddenWrong;
  if (gatedHiddenWrong > cfg.hidden_wrong_answers_allowed) {
    reasons.push(`hidden-wrong-answers: ${String(gatedHiddenWrong)} > ${String(cfg.hidden_wrong_answers_allowed)}`);
  }

  if (mode === "aa") {
    const tokCovers =
      tokenImprovement.estimable &&
      tokenImprovement.ci95_low <= 1.0 + 1e-9 &&
      tokenImprovement.ci95_high >= 1.0 - 1e-9;
    const wallCovers =
      wallImprovement.estimable &&
      wallImprovement.ci95_low <= 1.0 + 1e-9 &&
      wallImprovement.ci95_high >= 1.0 - 1e-9;
    if (!tokCovers) {
      reasons.push("aa-token-bias: 95% CI does not cover 1.0");
    }
    if (!wallCovers) {
      reasons.push("aa-wall-bias: 95% CI does not cover 1.0");
    }
    const ok = reasons.length === 0;
    return {
      ok,
      code: ok ? "aa-pass" : "aa-fail",
      reasons,
      total_pairs: totalPairs,
      control_green_rate: ctrlRate,
      treatment_green_rate: treatRate,
      pass_rate_delta_pp: passDeltaPp,
      hidden_wrong_total: treatmentHiddenWrong,
      control_hidden_wrong_total: controlHiddenWrong,
      executed_adoption_rate: executedAdoptionRate,
      executed_catalog_byte_share: executedCatalogByteShare,
      token_improvement: tokenImprovement,
      wall_improvement: wallImprovement,
      turns_improvement: turnsImprovement,
      control_non_inferiority: {
        checked: controlPairs.length > 0,
        passed: ctrlNonInfPassed,
        token_ratio: ctrlTokenRatio,
        wall_ratio: ctrlWallRatio,
      },
      aa_check: {
        passed: ok,
        tokens_ci_covers_one: tokCovers,
        wall_ci_covers_one: wallCovers,
      },
    };
  }

  // Confirmatory gate rules
  if (treatGreen === 0) {
    reasons.push("zero-green-runs in treatment arm");
  }
  if (treatRate < ctrlRate) {
    reasons.push(
      `pass-rate-regression: treatment=${(treatRate * 100).toFixed(1)}% < control=${(ctrlRate * 100).toFixed(1)}%`,
    );
  }
  if (targetPairs.length > 0 && targetTreatRate < targetCtrlRate) {
    reasons.push(
      `target-pass-rate-regression: treatment=${(targetTreatRate * 100).toFixed(1)}% < control=${(targetCtrlRate * 100).toFixed(1)}%`,
    );
  }
  if (targetPairs.length > 0 && executedAdoptionRate < cfg.executed_adoption_floor) {
    reasons.push(
      `executed-adoption-below-floor: ${(executedAdoptionRate * 100).toFixed(1)}% < ${(cfg.executed_adoption_floor * 100).toFixed(1)}%`,
    );
  }
  if (tokenImprovement.estimable) {
    if (tokenImprovement.ci95_low <= 1.0) {
      reasons.push(`token-ci-not-above-parity: 95% CI low=${tokenImprovement.ci95_low.toFixed(3)}`);
    }
  } else if (passDeltaPp < 20.0) {
    reasons.push(
      `censored-ratio-without-pass-lift: ${tokenImprovement.reason}, pass_rate_delta=${passDeltaPp.toFixed(1)}pp`,
    );
  }
  if (wallImprovement.estimable && wallImprovement.ci95_low <= 1.0) {
    reasons.push(`wall-ci-not-above-parity: 95% CI low=${wallImprovement.ci95_low.toFixed(3)}`);
  }
  if (turnsImprovement.estimable && turnsImprovement.ci95_low < minAllowedRatio) {
    reasons.push(
      `turns-non-inferiority-failed: 95% CI low=${turnsImprovement.ci95_low.toFixed(3)} < ${minAllowedRatio.toFixed(3)}`,
    );
  }
  if (!ctrlNonInfPassed) {
    reasons.push(`negative-control-non-inferiority-failed (margin ${String(cfg.non_inferiority_margin)}×)`);
  }

  const ok = reasons.length === 0;
  return {
    ok,
    code: ok ? "gate-pass" : "gate-fail",
    reasons,
    total_pairs: totalPairs,
    control_green_rate: ctrlRate,
    treatment_green_rate: treatRate,
    pass_rate_delta_pp: passDeltaPp,
    hidden_wrong_total: treatmentHiddenWrong,
    control_hidden_wrong_total: controlHiddenWrong,
    executed_adoption_rate: executedAdoptionRate,
    executed_catalog_byte_share: executedCatalogByteShare,
    token_improvement: tokenImprovement,
    wall_improvement: wallImprovement,
    turns_improvement: turnsImprovement,
    control_non_inferiority: {
      checked: controlPairs.length > 0,
      passed: ctrlNonInfPassed,
      token_ratio: ctrlTokenRatio,
      wall_ratio: ctrlWallRatio,
    },
  };
}
