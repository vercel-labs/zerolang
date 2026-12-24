/**
 * Two-tier AX (agent experience) no-regression gate for `bench/gate-eval/`.
 *
 * Tier 1 (deterministic, every PR): hashes the Linux agent-visible surface
 * (`skills/zerolang/SKILL.md`, `skills/zerolang/references/*.md`, default `zero --help`
 * text/JSON, and Gate 1-4 task intents). When byte-identical to main, Linux agent cost
 * cannot have regressed and no live model run is needed.
 *
 * Tier 2 (fail-closed scorer over paired `run.jsonl`, run after a passing live A/A when
 * Tier 1 changes): validates pairing integrity, rejects mock/empty/zero-completion runs,
 * rejects any hidden wrong answer or pass-rate drop, and enforces the preregistered
 * non-inferiority margin on tokens, USD spend, and (optionally, same-hardware) wall time.
 */
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { existsSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import type { EvalCaps, GateConfig, RunStatus } from "../catalog-stdlib/scoring.ts";
import { compareGateArms, type AxisMultiplier, type GateEvalRecord, type PairedArmSummary } from "./scoring.ts";

export const AX_SURFACE_SCHEMA = "zerolang-ax-surface-v1";
export const AX_SCORE_SCHEMA = "zerolang-ax-score-v1";

export type SurfaceFileEntry = {
  readonly path: string;
  readonly bytes: number;
  readonly sha256: string;
};

export type LinuxAgentSurfaceSnapshot = {
  readonly schema: typeof AX_SURFACE_SCHEMA;
  readonly skill_md_path: string;
  readonly skill_md_bytes: number;
  readonly skill_md_sha256: string;
  readonly skill_references: readonly SurfaceFileEntry[];
  readonly help_text_bytes: number;
  readonly help_text_sha256: string;
  readonly help_json_bytes: number;
  readonly help_json_sha256: string;
  readonly manifest_tasks_sha256: string;
  readonly overall_sha256: string;
};

export type SurfaceDiffResult = {
  readonly schema: typeof AX_SURFACE_SCHEMA;
  readonly ok: boolean;
  readonly code: "tier1-identical" | "tier1-surface-changed";
  readonly skill_md_changed: boolean;
  readonly skill_md_byte_delta: number;
  readonly changed_fields: readonly string[];
  readonly requires_tier2_live: boolean;
};

export type AxFailureCode =
  | "ax-malformed-jsonl"
  | "ax-invalid-metrics"
  | "ax-host-unavailable"
  | "ax-empty-run"
  | "ax-mock-record"
  | "ax-duplicate-pair"
  | "ax-incomplete-pairs"
  | "ax-zero-completions"
  | "ax-hidden-wrong-answer"
  | "ax-regression-pass-rate"
  | "ax-inconclusive"
  | "ax-regression-tokens"
  | "ax-regression-cost"
  | "ax-regression-wall";

export type AxFailure = {
  readonly code: AxFailureCode;
  readonly model: string | null;
  readonly message: string;
};

export type AxScoreOptions = {
  readonly controlArm: string;
  readonly treatmentArm: string;
  readonly nonInferiorityMargin?: number;
  readonly compareWall?: boolean;
  readonly allowMock?: boolean;
  readonly maxHiddenWrongAnswers?: number;
  readonly bootstrapResamples?: number;
  readonly bootstrapSeed?: number;
  readonly controlCompletionFloor?: number;
  readonly caps?: EvalCaps;
};

export type AxScoreVerdict = {
  readonly schema: typeof AX_SCORE_SCHEMA;
  readonly ok: boolean;
  readonly code: "ax-pass" | AxFailureCode;
  readonly control_arm: string;
  readonly treatment_arm: string;
  readonly non_inferiority_margin: number;
  readonly compare_wall: boolean;
  readonly models_scored: readonly string[];
  readonly total_pairs: number;
  readonly comparisons: readonly PairedArmSummary[];
  readonly failures: readonly AxFailure[];
};

const DEFAULT_CAPS: EvalCaps = {
  max_attempts: 10,
  max_total_tokens: 500_000,
  max_wall_ms: 300_000,
};

const VALID_STATUSES: readonly RunStatus[] = ["green", "failed", "cap_hit", "host_unavailable"];

function sha256Hex(data: Buffer | string): string {
  return "sha256:" + createHash("sha256").update(data).digest("hex");
}

function runZeroHelp(rootDir: string, zeroCmd: readonly string[], args: readonly string[]): Buffer {
  const bin = zeroCmd[0];
  if (bin === undefined) {
    throw new Error("zeroCmd must have at least one element");
  }
  const res = spawnSync(bin, [...zeroCmd.slice(1), ...args], {
    cwd: rootDir,
    encoding: "buffer",
    timeout: 30_000,
    env: { ...process.env, ZERO_EXPERIMENTAL: "" },
  });
  if (res.error !== undefined) {
    throw new Error(`failed to execute zero help (${args.join(" ")}): ${res.error.message}`);
  }
  if (res.status !== 0) {
    const errText = res.stderr ? res.stderr.toString("utf8") : "";
    throw new Error(`zero ${args.join(" ")} exited ${String(res.status)}: ${errText}`);
  }
  return res.stdout ?? Buffer.alloc(0);
}

/** Computes a deterministic Tier-1 snapshot of the Linux agent-visible surface. */
export function computeLinuxAgentSurface(opts: {
  readonly rootDir: string;
  readonly zeroCmd?: readonly string[];
}): LinuxAgentSurfaceSnapshot {
  const rootDir = resolve(opts.rootDir);
  const zeroCmd = opts.zeroCmd ?? [process.execPath, join(rootDir, "src", "cli.ts")];

  const skillMdPath = "skills/zerolang/SKILL.md";
  const skillMdBuf = readFileSync(join(rootDir, skillMdPath));
  const skillMdSha = sha256Hex(skillMdBuf);

  const refsDir = join(rootDir, "skills", "zerolang", "references");
  const refFiles: SurfaceFileEntry[] = [];
  if (existsSync(refsDir)) {
    const names = readdirSync(refsDir).filter((n) => n.endsWith(".md")).sort();
    for (let i = 0; i < names.length; i++) {
      const name = names[i]!;
      const rel = `skills/zerolang/references/${name}`;
      const buf = readFileSync(join(refsDir, name));
      refFiles.push({ path: rel, bytes: buf.length, sha256: sha256Hex(buf) });
    }
  }

  const helpTextBuf = runZeroHelp(rootDir, zeroCmd, ["--help"]);
  const helpJsonBuf = runZeroHelp(rootDir, zeroCmd, ["--help", "--json"]);

  const manifestRaw = readFileSync(join(rootDir, "bench", "gate-eval", "manifest.json"), "utf8");
  const manifestObj = JSON.parse(manifestRaw) as { tasks?: unknown };
  const manifestTasksSha = sha256Hex(JSON.stringify(manifestObj.tasks ?? []));

  const corePayload = {
    schema: AX_SURFACE_SCHEMA as typeof AX_SURFACE_SCHEMA,
    skill_md_path: skillMdPath,
    skill_md_bytes: skillMdBuf.length,
    skill_md_sha256: skillMdSha,
    skill_references: refFiles,
    help_text_bytes: helpTextBuf.length,
    help_text_sha256: sha256Hex(helpTextBuf),
    help_json_bytes: helpJsonBuf.length,
    help_json_sha256: sha256Hex(helpJsonBuf),
    manifest_tasks_sha256: manifestTasksSha,
  };

  return {
    ...corePayload,
    overall_sha256: sha256Hex(JSON.stringify(corePayload)),
  };
}

/** Compares two Tier-1 snapshots and reports whether any Linux agent-visible byte changed. */
export function compareLinuxAgentSurface(
  baseline: LinuxAgentSurfaceSnapshot,
  candidate: LinuxAgentSurfaceSnapshot,
): SurfaceDiffResult {
  const changed: string[] = [];
  const skillMdChanged =
    baseline.skill_md_sha256 !== candidate.skill_md_sha256 ||
    baseline.skill_md_bytes !== candidate.skill_md_bytes;
  if (skillMdChanged) changed.push("skills/zerolang/SKILL.md");

  const baseRefs = new Map<string, SurfaceFileEntry>();
  for (let i = 0; i < baseline.skill_references.length; i++) {
    const r = baseline.skill_references[i]!;
    baseRefs.set(r.path, r);
  }
  const candRefs = new Map<string, SurfaceFileEntry>();
  for (let i = 0; i < candidate.skill_references.length; i++) {
    const r = candidate.skill_references[i]!;
    candRefs.set(r.path, r);
  }
  const allRefPaths = Array.from(new Set([...baseRefs.keys(), ...candRefs.keys()])).sort();
  for (let i = 0; i < allRefPaths.length; i++) {
    const p = allRefPaths[i]!;
    const b = baseRefs.get(p);
    const c = candRefs.get(p);
    if (b === undefined || c === undefined || b.sha256 !== c.sha256 || b.bytes !== c.bytes) {
      changed.push(p);
    }
  }

  if (baseline.help_text_sha256 !== candidate.help_text_sha256) changed.push("zero --help");
  if (baseline.help_json_sha256 !== candidate.help_json_sha256) changed.push("zero --help --json");
  if (baseline.manifest_tasks_sha256 !== candidate.manifest_tasks_sha256) {
    changed.push("bench/gate-eval/manifest.json#tasks");
  }

  const identical = changed.length === 0 && baseline.overall_sha256 === candidate.overall_sha256;
  return {
    schema: AX_SURFACE_SCHEMA,
    ok: identical,
    code: identical ? "tier1-identical" : "tier1-surface-changed",
    skill_md_changed: skillMdChanged,
    skill_md_byte_delta: candidate.skill_md_bytes - baseline.skill_md_bytes,
    changed_fields: changed,
    requires_tier2_live: !identical,
  };
}

function isNonEmptyString(v: unknown): v is string {
  return typeof v === "string" && v.length > 0;
}

function isFiniteNumber(v: unknown): v is number {
  return typeof v === "number" && Number.isFinite(v);
}

function isValidStatus(v: unknown): v is RunStatus {
  return typeof v === "string" && (VALID_STATUSES as readonly string[]).includes(v);
}

/** Parses `run.jsonl` fail-closed, rejecting malformed lines or missing required fields. */
export function parseRunJsonl(
  text: string,
): { readonly ok: true; readonly records: GateEvalRecord[] } | { readonly ok: false; readonly code: "ax-malformed-jsonl"; readonly message: string; readonly line: number } {
  const lines = text.split(/\r?\n/);
  const records: GateEvalRecord[] = [];
  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i]!.trim();
    if (raw.length === 0) continue;
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw);
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      return { ok: false, code: "ax-malformed-jsonl", message: `invalid JSON on line ${String(i + 1)}: ${msg}`, line: i + 1 };
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
      return { ok: false, code: "ax-malformed-jsonl", message: `line ${String(i + 1)} is not a JSON object`, line: i + 1 };
    }
    const obj = parsed as Record<string, unknown>;
    if (
      !isNonEmptyString(obj["run_id"]) ||
      !isNonEmptyString(obj["task_id"]) ||
      !isNonEmptyString(obj["arm"]) ||
      !isNonEmptyString(obj["model"]) ||
      !isValidStatus(obj["status"]) ||
      !isFiniteNumber(obj["replicate"]) ||
      !Number.isInteger(obj["replicate"]) ||
      (obj["replicate"] as number) < 1 ||
      !isFiniteNumber(obj["input_tokens"]) ||
      (obj["input_tokens"] as number) < 0 ||
      !isFiniteNumber(obj["output_tokens"]) ||
      (obj["output_tokens"] as number) < 0 ||
      !isFiniteNumber(obj["cost_usd"]) ||
      (obj["cost_usd"] as number) < 0 ||
      !isFiniteNumber(obj["wall_ms"]) ||
      (obj["wall_ms"] as number) < 0 ||
      !isFiniteNumber(obj["hidden_wrong_answers"]) ||
      (obj["hidden_wrong_answers"] as number) < 0 ||
      (obj["cache_read_tokens"] !== undefined && (!isFiniteNumber(obj["cache_read_tokens"]) || (obj["cache_read_tokens"] as number) < 0)) ||
      (obj["cache_write_tokens"] !== undefined && (!isFiniteNumber(obj["cache_write_tokens"]) || (obj["cache_write_tokens"] as number) < 0)) ||
      (obj["cost_usd_uncached"] !== undefined && (!isFiniteNumber(obj["cost_usd_uncached"]) || (obj["cost_usd_uncached"] as number) < 0))
    ) {
      return {
        ok: false,
        code: "ax-malformed-jsonl",
        message: `line ${String(i + 1)} is missing or has invalid/negative required GateEvalRecord fields`,
        line: i + 1,
      };
    }
    if (
      obj["status"] === "green" &&
      (obj["input_tokens"] as number) + (obj["output_tokens"] as number) <= 0
    ) {
      return {
        ok: false,
        code: "ax-malformed-jsonl",
        message: `line ${String(i + 1)} is a green record with zero measured tokens`,
        line: i + 1,
      };
    }
    records.push(obj as unknown as GateEvalRecord);
  }
  return { ok: true, records };
}

function isMockRecord(r: GateEvalRecord): boolean {
  const ps = typeof r.pricing_source === "string" ? r.pricing_source.toLowerCase() : "";
  const det = typeof r.detail === "string" ? r.detail.toLowerCase() : "";
  const rid = r.run_id.toLowerCase();
  return ps === "mock" || det.startsWith("mock") || rid.startsWith("mock-") || rid.startsWith("mock_");
}

function checkAxisNonInferiority(
  axis: AxisMultiplier,
  margin: number,
  code: "ax-regression-tokens" | "ax-regression-cost" | "ax-regression-wall",
  axisLabel: string,
  model: string,
  failures: AxFailure[],
): void {
  if (!axis.estimable || axis.point === null || axis.ci95_low === null) {
    failures.push({
      code: "ax-inconclusive",
      model,
      message: `${axisLabel} comparison is not estimable (${axis.label})`,
    });
    return;
  }
  const minRatio = 1.0 / margin;
  if (axis.point < minRatio || axis.ci95_low < minRatio) {
    const worstMultiplier = axis.ci95_low > 0 ? 1.0 / axis.ci95_low : Number.POSITIVE_INFINITY;
    failures.push({
      code,
      model,
      message: `${axisLabel} regressed past ${margin.toFixed(2)}× non-inferiority margin (${axis.label}; worst 95% CI ${worstMultiplier.toFixed(2)}× more)`,
    });
  }
}

/** Fail-closed AX gate scorer over paired `GateEvalRecord` runs. */
export function scoreAxGateRecords(
  records: readonly GateEvalRecord[],
  opts: AxScoreOptions,
): AxScoreVerdict {
  const margin = opts.nonInferiorityMargin ?? 1.1;
  const compareWall = opts.compareWall ?? false;
  const allowMock = opts.allowMock ?? false;
  const maxHiddenWrong = opts.maxHiddenWrongAnswers ?? 0;
  const cfg: GateConfig = {
    caps: opts.caps ?? DEFAULT_CAPS,
    control_completion_floor_for_ratio: opts.controlCompletionFloor ?? 0.5,
    non_inferiority_margin: margin,
    executed_adoption_floor: 0,
    hidden_wrong_answers_allowed: maxHiddenWrong,
    bootstrap_resamples: opts.bootstrapResamples ?? 2000,
    bootstrap_seed: opts.bootstrapSeed ?? 20261224,
  };

  const failures: AxFailure[] = [];

  if (records.length === 0) {
    failures.push({ code: "ax-empty-run", model: null, message: "run.jsonl contains zero records" });
    return {
      schema: AX_SCORE_SCHEMA,
      ok: false,
      code: "ax-empty-run",
      control_arm: opts.controlArm,
      treatment_arm: opts.treatmentArm,
      non_inferiority_margin: margin,
      compare_wall: compareWall,
      models_scored: [],
      total_pairs: 0,
      comparisons: [],
      failures,
    };
  }

  if (!allowMock) {
    for (let i = 0; i < records.length; i++) {
      const r = records[i]!;
      if (isMockRecord(r)) {
        failures.push({
          code: "ax-mock-record",
          model: r.model,
          message: `mock or unmeasured record refused fail-closed (${r.run_id})`,
        });
        break;
      }
    }
  }

  const relevant = records.filter((r) => r.arm === opts.controlArm || r.arm === opts.treatmentArm);
  if (relevant.length === 0) {
    failures.push({
      code: "ax-incomplete-pairs",
      model: null,
      message: `no records matched control arm '${opts.controlArm}' or treatment arm '${opts.treatmentArm}'`,
    });
  }

  const seen = new Set<string>();
  const ctrlByKey = new Map<string, GateEvalRecord>();
  const treatByKey = new Map<string, GateEvalRecord>();
  const modelSet = new Set<string>();

  for (let i = 0; i < relevant.length; i++) {
    const r = relevant[i]!;
    if (r.status === "host_unavailable") {
      failures.push({
        code: "ax-host-unavailable",
        model: r.model,
        message: `host_unavailable record refused fail-closed (${r.run_id}, task=${r.task_id}, arm=${r.arm})`,
      });
    }
    if (
      !isFiniteNumber(r.input_tokens) ||
      r.input_tokens < 0 ||
      !isFiniteNumber(r.output_tokens) ||
      r.output_tokens < 0 ||
      !isFiniteNumber(r.cost_usd) ||
      r.cost_usd < 0 ||
      !isFiniteNumber(r.wall_ms) ||
      r.wall_ms < 0 ||
      !isFiniteNumber(r.hidden_wrong_answers) ||
      r.hidden_wrong_answers < 0 ||
      (r.status === "green" && r.input_tokens + r.output_tokens <= 0)
    ) {
      failures.push({
        code: "ax-invalid-metrics",
        model: r.model,
        message: `invalid or zero-token green metrics in record ${r.run_id} (status=${r.status}, in=${String(r.input_tokens)}, out=${String(r.output_tokens)}, cost=${String(r.cost_usd)})`,
      });
    }
    modelSet.add(r.model);
    const armKey = `${r.model}#${r.task_id}#${String(r.replicate)}#${r.arm}`;
    if (seen.has(armKey)) {
      failures.push({
        code: "ax-duplicate-pair",
        model: r.model,
        message: `duplicate record for (${r.model}, ${r.task_id}, rep ${String(r.replicate)}, arm ${r.arm})`,
      });
      continue;
    }
    seen.add(armKey);
    const pairKey = `${r.model}#${r.task_id}#${String(r.replicate)}`;
    if (r.arm === opts.controlArm) ctrlByKey.set(pairKey, r);
    else treatByKey.set(pairKey, r);
  }

  const allPairKeys = Array.from(new Set([...ctrlByKey.keys(), ...treatByKey.keys()])).sort();
  let matchedPairs = 0;
  for (let i = 0; i < allPairKeys.length; i++) {
    const pk = allPairKeys[i]!;
    const c = ctrlByKey.get(pk);
    const t = treatByKey.get(pk);
    if (c === undefined || t === undefined) {
      const m = (c ?? t)?.model ?? null;
      failures.push({
        code: "ax-incomplete-pairs",
        model: m,
        message: `missing paired arm for key ${pk} (${c === undefined ? `missing ${opts.controlArm}` : `missing ${opts.treatmentArm}`})`,
      });
    } else {
      matchedPairs += 1;
    }
  }

  const models = Array.from(modelSet).sort();
  const comparisons: PairedArmSummary[] = [];

  for (let mi = 0; mi < models.length; mi++) {
    const model = models[mi]!;
    const ctrl = relevant.filter((r) => r.model === model && r.arm === opts.controlArm);
    const treat = relevant.filter((r) => r.model === model && r.arm === opts.treatmentArm);

    const ctrlGreen = ctrl.filter((r) => r.status === "green").length;
    const treatGreen = treat.filter((r) => r.status === "green").length;
    if (ctrlGreen === 0 || treatGreen === 0) {
      failures.push({
        code: "ax-zero-completions",
        model,
        message: `zero green completions (${opts.controlArm}=${String(ctrlGreen)}/${String(ctrl.length)}, ${opts.treatmentArm}=${String(treatGreen)}/${String(treat.length)})`,
      });
      continue;
    }

    let hiddenWrong = 0;
    for (let i = 0; i < treat.length; i++) {
      hiddenWrong += treat[i]!.hidden_wrong_answers;
    }
    if (hiddenWrong > maxHiddenWrong) {
      failures.push({
        code: "ax-hidden-wrong-answer",
        model,
        message: `treatment arm '${opts.treatmentArm}' had ${String(hiddenWrong)} hidden wrong answers (max allowed ${String(maxHiddenWrong)})`,
      });
    }

    const cmp = compareGateArms(ctrl, treat, cfg, "gate");
    comparisons.push(cmp);

    if (cmp.pass_rate_treatment < cmp.pass_rate_control) {
      failures.push({
        code: "ax-regression-pass-rate",
        model,
        message: `pass rate regressed from ${(cmp.pass_rate_control * 100).toFixed(1)}% to ${(cmp.pass_rate_treatment * 100).toFixed(1)}% (${String(cmp.pass_rate_delta_pp)} pp)`,
      });
    }

    checkAxisNonInferiority(cmp.tokens_total, margin, "ax-regression-tokens", "total tokens", model, failures);
    checkAxisNonInferiority(cmp.cost_usd, margin, "ax-regression-cost", "USD spend", model, failures);
    if (compareWall) {
      checkAxisNonInferiority(cmp.wall_time, margin, "ax-regression-wall", "wall time", model, failures);
    }

    // All-attempts (failure-inclusive) spend, token, and wall checks: never allow regressions
    // confined to failed/cap_hit runs to slip past green-pair bootstrap estimates.
    let ctrlAllCost = 0;
    let treatAllCost = 0;
    let ctrlAllTokens = 0;
    let treatAllTokens = 0;
    let ctrlAllWall = 0;
    let treatAllWall = 0;
    for (let i = 0; i < ctrl.length; i++) {
      const r = ctrl[i]!;
      ctrlAllCost += r.cost_usd;
      ctrlAllTokens += r.input_tokens + r.output_tokens;
      ctrlAllWall += r.wall_ms;
    }
    for (let i = 0; i < treat.length; i++) {
      const r = treat[i]!;
      treatAllCost += r.cost_usd;
      treatAllTokens += r.input_tokens + r.output_tokens;
      treatAllWall += r.wall_ms;
    }
    if (
      (ctrlAllCost === 0 && treatAllCost > 0) ||
      (ctrlAllCost > 0 && treatAllCost > ctrlAllCost * margin)
    ) {
      const mult = ctrlAllCost > 0 ? treatAllCost / ctrlAllCost : Number.POSITIVE_INFINITY;
      failures.push({
        code: "ax-regression-cost",
        model,
        message: `all-attempts USD spend regressed past ${margin.toFixed(2)}× margin (${mult.toFixed(2)}× more dollars: control=$${ctrlAllCost.toFixed(4)}, treatment=$${treatAllCost.toFixed(4)})`,
      });
    }
    if (
      (ctrlAllTokens === 0 && treatAllTokens > 0) ||
      (ctrlAllTokens > 0 && treatAllTokens > ctrlAllTokens * margin)
    ) {
      const mult = ctrlAllTokens > 0 ? treatAllTokens / ctrlAllTokens : Number.POSITIVE_INFINITY;
      failures.push({
        code: "ax-regression-tokens",
        model,
        message: `all-attempts total tokens regressed past ${margin.toFixed(2)}× margin (${mult.toFixed(2)}× more tokens: control=${String(ctrlAllTokens)}, treatment=${String(treatAllTokens)})`,
      });
    }
    if (
      compareWall &&
      ((ctrlAllWall === 0 && treatAllWall > 0) ||
        (ctrlAllWall > 0 && treatAllWall > ctrlAllWall * margin))
    ) {
      const mult = ctrlAllWall > 0 ? treatAllWall / ctrlAllWall : Number.POSITIVE_INFINITY;
      failures.push({
        code: "ax-regression-wall",
        model,
        message: `all-attempts wall time regressed past ${margin.toFixed(2)}× margin (${mult.toFixed(2)}× slower: control=${String(ctrlAllWall)}ms, treatment=${String(treatAllWall)}ms)`,
      });
    }
  }

  const ok = failures.length === 0 && comparisons.length > 0;
  const code: "ax-pass" | AxFailureCode = ok
    ? "ax-pass"
    : (failures[0]?.code ?? "ax-inconclusive");

  return {
    schema: AX_SCORE_SCHEMA,
    ok,
    code,
    control_arm: opts.controlArm,
    treatment_arm: opts.treatmentArm,
    non_inferiority_margin: margin,
    compare_wall: compareWall,
    models_scored: models,
    total_pairs: matchedPairs,
    comparisons,
    failures,
  };
}

function flagVal(args: readonly string[], name: string): string | null {
  const key = `--${name}`;
  for (let i = 0; i < args.length; i++) {
    if (args[i] === key && i + 1 < args.length) return args[i + 1]!;
  }
  return null;
}

function hasFlag(args: readonly string[], name: string): boolean {
  return args.includes(`--${name}`);
}

function cliMain(argv: readonly string[]): number {
  const mode = flagVal(argv, "mode");
  const rootDir = resolve(dirname(fileURLToPath(import.meta.url)), "..", "..");

  if (mode === "surface-snapshot") {
    const outPath = flagVal(argv, "out");
    const snap = computeLinuxAgentSurface({ rootDir });
    const text = JSON.stringify(snap, null, 2) + "\n";
    if (outPath !== null) writeFileSync(outPath, text, "utf8");
    process.stdout.write(text);
    return 0;
  }

  if (mode === "surface-check") {
    const baselinePath = flagVal(argv, "baseline");
    if (baselinePath === null) {
      process.stderr.write(JSON.stringify({ ok: false, code: "usage", message: "surface-check requires --baseline <snapshot.json>" }) + "\n");
      return 2;
    }
    const baseline = JSON.parse(readFileSync(baselinePath, "utf8")) as LinuxAgentSurfaceSnapshot;
    const candidate = computeLinuxAgentSurface({ rootDir });
    const diff = compareLinuxAgentSurface(baseline, candidate);
    process.stdout.write(JSON.stringify(diff, null, 2) + "\n");
    return diff.ok ? 0 : 1;
  }

  if (mode === "score") {
    const jsonlPath = flagVal(argv, "run-jsonl");
    const controlArm = flagVal(argv, "control-arm") ?? "before";
    const treatmentArm = flagVal(argv, "treatment-arm") ?? "after";
    const marginRaw = flagVal(argv, "margin");
    const margin = marginRaw !== null ? Number(marginRaw) : 1.1;
    if (jsonlPath === null || !Number.isFinite(margin) || margin < 1.0) {
      process.stderr.write(
        JSON.stringify({ ok: false, code: "usage", message: "score requires --run-jsonl <path> and finite --margin >= 1.0" }) + "\n",
      );
      return 2;
    }
    const parsed = parseRunJsonl(readFileSync(jsonlPath, "utf8"));
    if (!parsed.ok) {
      process.stdout.write(JSON.stringify(parsed, null, 2) + "\n");
      return 1;
    }
    const verdict = scoreAxGateRecords(parsed.records, {
      controlArm,
      treatmentArm,
      nonInferiorityMargin: margin,
      compareWall: hasFlag(argv, "compare-wall"),
      allowMock: hasFlag(argv, "allow-mock"),
    });
    process.stdout.write(JSON.stringify(verdict, null, 2) + "\n");
    return verdict.ok ? 0 : 1;
  }

  process.stderr.write(
    JSON.stringify({ ok: false, code: "usage", message: "ax-gate requires --mode surface-snapshot|surface-check|score" }) + "\n",
  );
  return 2;
}

const isMain = process.argv[1] !== undefined && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isMain) {
  process.exit(cliMain(process.argv.slice(2)));
}
