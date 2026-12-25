/**
 * Scorecard, dollar-cost comparison, per-gate/per-task pass rates, and token-sink
 * ranking for `bench/gate-eval/`.
 *
 * Reuses `bench/catalog-stdlib/scoring.ts` for paired statistical comparison and
 * multiplier formatting (`N× faster/slower`, `N× fewer/more`, never bare ratios).
 */
import {
  formatSpeedMultiplier,
  scorePairedComparison,
  type EvalCaps,
  type EvalRunRecord,
  type GateConfig,
  type RatioEstimate,
  type RunStatus,
  type ScoredComparison,
} from "../catalog-stdlib/scoring.ts";
import type { TokenSinkStats } from "./ablation.ts";

export type GateEvalRecord = {
  readonly run_id: string;
  readonly task_id: string;
  readonly task_name: string;
  readonly gate: 1 | 2 | 3 | 4;
  readonly kind: "author" | "edit" | "build";
  readonly arm: string;
  readonly replicate: number;
  readonly model: string;
  readonly effort: string;
  readonly status: RunStatus;
  readonly attempts: number;
  readonly input_tokens: number;
  readonly output_tokens: number;
  readonly cache_read_tokens: number;
  readonly cache_write_tokens: number;
  readonly cost_usd: number;
  readonly cost_usd_uncached: number;
  readonly pricing_source: string;
  readonly wall_ms: number;
  readonly hidden_wrong_answers: number;
  readonly authored_bytes: number;
  readonly catalog_bytes: number;
  readonly outside_span_mutations: number;
  readonly skill_bytes: number;
  readonly skill_digest: string;
  readonly tool_digest: string;
  readonly sinks: TokenSinkStats;
  readonly detail: string;
};

export type TaskSummaryRow = {
  readonly task_id: string;
  readonly task_name: string;
  readonly gate: 1 | 2 | 3 | 4;
  readonly kind: "author" | "edit" | "build";
  readonly model: string;
  readonly arm: string;
  readonly runs: number;
  readonly green: number;
  readonly pass_rate: number;
  readonly hidden_wrong_total: number;
  readonly median_input_tokens: number;
  readonly median_output_tokens: number;
  readonly median_total_tokens: number;
  readonly median_cost_usd: number;
  readonly mean_cost_usd: number;
  readonly median_wall_ms: number;
  readonly mean_search_slice_calls: number;
  readonly mean_scope_calls: number;
  readonly mean_whole_file_read_bytes: number;
};

export type SinkRankEntry = {
  readonly sink:
    | "whole_file_reads"
    | "error_output"
    | "skill_reads"
    | "upfront_index_reads"
    | "retries";
  readonly total_bytes: number;
  readonly total_calls: number;
  readonly mean_bytes_per_run: number;
  readonly share_of_tool_result_bytes: number;
};

export type AxisMultiplier = {
  readonly estimable: boolean;
  readonly point: number | null;
  readonly ci95_low: number | null;
  readonly ci95_high: number | null;
  readonly label: string;
};

export type PairedArmSummary = {
  readonly arm_control: string;
  readonly arm_treatment: string;
  readonly model: string;
  readonly catalog_harness_scorecard: ScoredComparison;
  readonly pass_rate_control: number;
  readonly pass_rate_treatment: number;
  readonly pass_rate_delta_pp: number;
  readonly tokens_total: AxisMultiplier;
  readonly tokens_input: AxisMultiplier;
  readonly tokens_output: AxisMultiplier;
  readonly cost_usd: AxisMultiplier;
  readonly wall_time: AxisMultiplier;
  readonly median_control: {
    readonly input_tokens: number;
    readonly output_tokens: number;
    readonly total_tokens: number;
    readonly cost_usd: number;
    readonly wall_ms: number;
  };
  readonly median_treatment: {
    readonly input_tokens: number;
    readonly output_tokens: number;
    readonly total_tokens: number;
    readonly cost_usd: number;
    readonly wall_ms: number;
  };
};

function median(values: readonly number[]): number {
  if (values.length === 0) return 0;
  const sorted = values.slice().sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[mid] as number;
  return ((sorted[mid - 1] as number) + (sorted[mid] as number)) / 2;
}

function mean(values: readonly number[]): number {
  if (values.length === 0) return 0;
  let sum = 0;
  for (let i = 0; i < values.length; i++) sum += values[i] as number;
  return sum / values.length;
}

function mulberry32(seed: number): () => number {
  let state = seed >>> 0;
  return (): number => {
    state = (state + 0x6d2b79f5) >>> 0;
    let t = Math.imul(state ^ (state >>> 15), 1 | state);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function quantile(sorted: readonly number[], q: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.max(0, Math.min(sorted.length - 1, Math.floor(q * (sorted.length - 1))));
  return sorted[idx] as number;
}

export function formatCostMultiplier(ratio: number): string {
  if (!Number.isFinite(ratio) || ratio <= 0) return "not estimable";
  if (Math.abs(ratio - 1.0) < 0.005) return "1.00× parity (cost)";
  if (ratio > 1.0) return `${ratio.toFixed(2)}× fewer dollars`;
  return `${(1.0 / ratio).toFixed(2)}× more dollars`;
}

function formatAxisLabel(ratio: number, kind: "tokens" | "wall" | "cost"): string {
  if (kind === "cost") return formatCostMultiplier(ratio);
  return formatSpeedMultiplier(ratio, kind);
}

function toCatalogEvalRecord(r: GateEvalRecord, isTreatment: boolean): EvalRunRecord {
  return {
    run_id: r.run_id,
    task_id: r.task_id,
    role: "target",
    arm: isTreatment ? "candidate_catalog" : "stock_catalog",
    replicate: r.replicate,
    provider: r.model,
    status: r.status,
    attempts: r.attempts,
    input_tokens: r.input_tokens,
    output_tokens: r.output_tokens,
    discovery_tokens: Math.ceil((r.sinks.skillReadBytes + r.sinks.indexReadBytes) / 4),
    wall_ms: r.wall_ms,
    hidden_wrong_answers: r.hidden_wrong_answers,
    authored_bytes: r.authored_bytes,
    linked_catalog_bytes: r.catalog_bytes,
    executed_catalog_bytes: r.status === "green" ? r.catalog_bytes : 0,
    expected_index_digest: "gate-eval-v1",
    observed_index_digest: "gate-eval-v1",
  };
}

function estimatePairedAxis(
  pairs: readonly { control: GateEvalRecord; treatment: GateEvalRecord }[],
  extract: (r: GateEvalRecord) => number,
  kind: "tokens" | "wall" | "cost",
  cfg: GateConfig,
  seedSalt: number,
): AxisMultiplier {
  const byTask = new Map<string, { control: GateEvalRecord; treatment: GateEvalRecord }[]>();
  for (let i = 0; i < pairs.length; i++) {
    const p = pairs[i]!;
    const list = byTask.get(p.control.task_id);
    if (list === undefined) byTask.set(p.control.task_id, [p]);
    else list.push(p);
  }

  const clusters: number[][] = [];
  for (const taskId of Array.from(byTask.keys()).sort()) {
    const list = byTask.get(taskId)!;
    let cGreen = 0;
    let tGreen = 0;
    const logs: number[] = [];
    for (let i = 0; i < list.length; i++) {
      const p = list[i]!;
      if (p.control.status === "green") cGreen += 1;
      if (p.treatment.status === "green") tGreen += 1;
      if (p.control.status === "green" && p.treatment.status === "green") {
        const cv = Math.max(1e-9, extract(p.control));
        const tv = Math.max(1e-9, extract(p.treatment));
        logs.push(Math.log(cv / tv));
      }
    }
    if (
      cGreen / list.length < cfg.control_completion_floor_for_ratio ||
      tGreen / list.length < cfg.control_completion_floor_for_ratio ||
      logs.length === 0
    ) {
      continue;
    }
    clusters.push(logs);
  }

  if (clusters.length === 0) {
    return {
      estimable: false,
      point: null,
      ci95_low: null,
      ci95_high: null,
      label: "not estimable (censored)",
    };
  }

  let meanLog = 0;
  for (let i = 0; i < clusters.length; i++) {
    meanLog += median(clusters[i]!);
  }
  meanLog /= clusters.length;
  const point = Math.exp(meanLog);

  const rng = mulberry32((cfg.bootstrap_seed ^ seedSalt) >>> 0);
  const samples: number[] = [];
  const resamples = Math.max(100, cfg.bootstrap_resamples);
  for (let r = 0; r < resamples; r++) {
    let sum = 0;
    for (let t = 0; t < clusters.length; t++) {
      const cluster = clusters[Math.floor(rng() * clusters.length)]!;
      const drawn: number[] = [];
      for (let k = 0; k < cluster.length; k++) {
        drawn.push(cluster[Math.floor(rng() * cluster.length)] as number);
      }
      sum += median(drawn);
    }
    samples.push(Math.exp(sum / clusters.length));
  }
  samples.sort((a, b) => a - b);

  return {
    estimable: true,
    point: Number(point.toFixed(4)),
    ci95_low: Number(quantile(samples, 0.025).toFixed(4)),
    ci95_high: Number(quantile(samples, 0.975).toFixed(4)),
    label: formatAxisLabel(point, kind),
  };
}

function fromRatioEstimate(est: RatioEstimate): AxisMultiplier {
  return {
    estimable: est.estimable,
    point: est.point === null ? null : Number(est.point.toFixed(4)),
    ci95_low: est.ci95_low === null ? null : Number(est.ci95_low.toFixed(4)),
    ci95_high: est.ci95_high === null ? null : Number(est.ci95_high.toFixed(4)),
    label: est.label,
  };
}

export function summarizeByTask(records: readonly GateEvalRecord[]): TaskSummaryRow[] {
  const groups = new Map<string, GateEvalRecord[]>();
  for (let i = 0; i < records.length; i++) {
    const r = records[i]!;
    const key = `${r.arm}|${r.model}|${r.task_id}`;
    const list = groups.get(key);
    if (list === undefined) groups.set(key, [r]);
    else list.push(r);
  }

  const rows: TaskSummaryRow[] = [];
  for (const key of Array.from(groups.keys()).sort()) {
    const list = groups.get(key)!;
    const first = list[0]!;
    const green = list.filter((r) => r.status === "green").length;
    rows.push({
      task_id: first.task_id,
      task_name: first.task_name,
      gate: first.gate,
      kind: first.kind,
      model: first.model,
      arm: first.arm,
      runs: list.length,
      green,
      pass_rate: Number((green / list.length).toFixed(4)),
      hidden_wrong_total: list.reduce((a, r) => a + r.hidden_wrong_answers, 0),
      median_input_tokens: Math.round(median(list.map((r) => r.input_tokens))),
      median_output_tokens: Math.round(median(list.map((r) => r.output_tokens))),
      median_total_tokens: Math.round(median(list.map((r) => r.input_tokens + r.output_tokens))),
      median_cost_usd: Number(median(list.map((r) => r.cost_usd)).toFixed(6)),
      mean_cost_usd: Number(mean(list.map((r) => r.cost_usd)).toFixed(6)),
      median_wall_ms: Math.round(median(list.map((r) => r.wall_ms))),
      mean_search_slice_calls: Number(mean(list.map((r) => r.sinks.searchSliceCalls)).toFixed(2)),
      mean_scope_calls: Number(mean(list.map((r) => r.sinks.scopeFlagCalls)).toFixed(2)),
      mean_whole_file_read_bytes: Math.round(mean(list.map((r) => r.sinks.wholeFileReadBytes))),
    });
  }
  return rows;
}

export function rankTokenSinks(records: readonly GateEvalRecord[]): SinkRankEntry[] {
  const n = Math.max(1, records.length);
  const totalResultBytes = Math.max(
    1,
    records.reduce((a, r) => a + r.sinks.totalToolResultBytes, 0),
  );

  const wholeFileBytes = records.reduce((a, r) => a + r.sinks.wholeFileReadBytes, 0);
  const wholeFileCalls = records.reduce((a, r) => a + r.sinks.wholeFileReadCalls, 0);
  const errorBytes = records.reduce((a, r) => a + r.sinks.errorOutputBytes, 0);
  const errorCalls = records.reduce((a, r) => a + r.sinks.errorOutputCalls, 0);
  const skillBytes = records.reduce((a, r) => a + r.sinks.skillReadBytes, 0);
  const skillCalls = records.reduce((a, r) => a + r.sinks.skillReadCalls, 0);
  const indexBytes = records.reduce((a, r) => a + r.sinks.indexReadBytes, 0);
  const indexCalls = records.reduce((a, r) => a + r.sinks.indexReadCalls, 0);
  const retryCalls = records.reduce((a, r) => a + r.sinks.retryCalls, 0);
  const retryBytes = records.reduce(
    (a, r) => a + (r.sinks.retryCalls > 0 ? Math.round((r.sinks.errorOutputBytes * r.sinks.retryCalls) / Math.max(1, r.sinks.errorOutputCalls)) : 0),
    0,
  );

  const entries: SinkRankEntry[] = [
    {
      sink: "whole_file_reads",
      total_bytes: wholeFileBytes,
      total_calls: wholeFileCalls,
      mean_bytes_per_run: Math.round(wholeFileBytes / n),
      share_of_tool_result_bytes: Number((wholeFileBytes / totalResultBytes).toFixed(4)),
    },
    {
      sink: "error_output",
      total_bytes: errorBytes,
      total_calls: errorCalls,
      mean_bytes_per_run: Math.round(errorBytes / n),
      share_of_tool_result_bytes: Number((errorBytes / totalResultBytes).toFixed(4)),
    },
    {
      sink: "skill_reads",
      total_bytes: skillBytes,
      total_calls: skillCalls,
      mean_bytes_per_run: Math.round(skillBytes / n),
      share_of_tool_result_bytes: Number((skillBytes / totalResultBytes).toFixed(4)),
    },
    {
      sink: "upfront_index_reads",
      total_bytes: indexBytes,
      total_calls: indexCalls,
      mean_bytes_per_run: Math.round(indexBytes / n),
      share_of_tool_result_bytes: Number((indexBytes / totalResultBytes).toFixed(4)),
    },
    {
      sink: "retries",
      total_bytes: retryBytes,
      total_calls: retryCalls,
      mean_bytes_per_run: Math.round(retryBytes / n),
      share_of_tool_result_bytes: Number((retryBytes / totalResultBytes).toFixed(4)),
    },
  ];

  entries.sort((a, b) => b.total_bytes - a.total_bytes || b.total_calls - a.total_calls);
  return entries;
}

export function compareGateArms(
  controlRuns: readonly GateEvalRecord[],
  treatmentRuns: readonly GateEvalRecord[],
  cfg: GateConfig,
  mode: "gate" | "aa" = "gate",
): PairedArmSummary {
  const catalogCtrl = controlRuns.map((r) => toCatalogEvalRecord(r, false));
  const catalogTreat = treatmentRuns.map((r) => toCatalogEvalRecord(r, true));
  const catalogScorecard = scorePairedComparison(catalogCtrl, catalogTreat, cfg, mode);

  const ctrlMap = new Map<string, GateEvalRecord>();
  for (let i = 0; i < controlRuns.length; i++) {
    const r = controlRuns[i]!;
    ctrlMap.set(`${r.task_id}#${String(r.replicate)}#${r.model}`, r);
  }
  const pairs: { control: GateEvalRecord; treatment: GateEvalRecord }[] = [];
  for (let i = 0; i < treatmentRuns.length; i++) {
    const t = treatmentRuns[i]!;
    const c = ctrlMap.get(`${t.task_id}#${String(t.replicate)}#${t.model}`);
    if (c !== undefined) pairs.push({ control: c, treatment: t });
  }

  const cGreen = controlRuns.filter((r) => r.status === "green").length;
  const tGreen = treatmentRuns.filter((r) => r.status === "green").length;
  const cRate = controlRuns.length === 0 ? 0 : cGreen / controlRuns.length;
  const tRate = treatmentRuns.length === 0 ? 0 : tGreen / treatmentRuns.length;

  const capAware = (r: GateEvalRecord, caps: EvalCaps, field: "in" | "out" | "cost"): number => {
    if (field === "in") return r.status === "green" ? Math.max(1, r.input_tokens) : Math.max(r.input_tokens, caps.max_total_tokens);
    if (field === "out") return r.status === "green" ? Math.max(1, r.output_tokens) : Math.max(r.output_tokens, Math.round(caps.max_total_tokens * 0.15));
    return Math.max(1e-6, r.cost_usd);
  };

  return {
    arm_control: controlRuns[0]?.arm ?? "control",
    arm_treatment: treatmentRuns[0]?.arm ?? "treatment",
    model: controlRuns[0]?.model ?? treatmentRuns[0]?.model ?? "unknown",
    catalog_harness_scorecard: catalogScorecard,
    pass_rate_control: Number(cRate.toFixed(4)),
    pass_rate_treatment: Number(tRate.toFixed(4)),
    pass_rate_delta_pp: Number(((tRate - cRate) * 100).toFixed(2)),
    tokens_total: fromRatioEstimate(catalogScorecard.token_improvement),
    tokens_input: estimatePairedAxis(pairs, (r) => capAware(r, cfg.caps, "in"), "tokens", cfg, 0x11111111),
    tokens_output: estimatePairedAxis(pairs, (r) => capAware(r, cfg.caps, "out"), "tokens", cfg, 0x22222222),
    cost_usd: estimatePairedAxis(pairs, (r) => capAware(r, cfg.caps, "cost"), "cost", cfg, 0x33333333),
    wall_time: fromRatioEstimate(catalogScorecard.wall_improvement),
    median_control: {
      input_tokens: Math.round(median(controlRuns.map((r) => r.input_tokens))),
      output_tokens: Math.round(median(controlRuns.map((r) => r.output_tokens))),
      total_tokens: Math.round(median(controlRuns.map((r) => r.input_tokens + r.output_tokens))),
      cost_usd: Number(median(controlRuns.map((r) => r.cost_usd)).toFixed(6)),
      wall_ms: Math.round(median(controlRuns.map((r) => r.wall_ms))),
    },
    median_treatment: {
      input_tokens: Math.round(median(treatmentRuns.map((r) => r.input_tokens))),
      output_tokens: Math.round(median(treatmentRuns.map((r) => r.output_tokens))),
      total_tokens: Math.round(median(treatmentRuns.map((r) => r.input_tokens + r.output_tokens))),
      cost_usd: Number(median(treatmentRuns.map((r) => r.cost_usd)).toFixed(6)),
      wall_ms: Math.round(median(treatmentRuns.map((r) => r.wall_ms))),
    },
  };
}
