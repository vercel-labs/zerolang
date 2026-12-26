/**
 * Gate 1-4 agent evaluation and ablation runner (`bench/gate-eval/`).
 *
 * Covers author (Gate 1), edit (Gates 2-3), and complete-program build (Gate 4)
 * tasks with fresh isolated sessions across Vercel AI Gateway models
 * (`google/gemini-4-neon`, `openai/gpt-6.3-astra`), API dollar-cost accounting,
 * tool and skill-section ablations, and per-sink token attribution.
 *
 * Usage:
 *   node bench/gate-eval/runner.ts --mode aa --provider mock
 *   node bench/gate-eval/runner.ts --mode ablate --provider mock --ablate-tool cmd:slice
 *   node bench/gate-eval/runner.ts --mode eval --provider gateway --out-dir /tmp/gate-eval \
 *     --models google/gemini-4-neon,openai/gpt-6.3-astra --gates 1,2,3,4 --reps 3
 *   node bench/gate-eval/runner.ts --mode ablate --provider gateway --out-dir /tmp/gate-ablate \
 *     --models google/gemini-4-neon --gates 2,3 --reps 3 \
 *     --arm-a-name before --arm-a-zero /path/to/before/zero --arm-a-skill /path/to/before/skills/zerolang \
 *     --arm-b-name after  --arm-b-zero /path/to/after/zero  --arm-b-skill /path/to/after/skills/zerolang
 *
 * Live run logs stay strictly outside the repository (`--out-dir` inside the
 * repository exits 2).
 */
import { spawn } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, isAbsolute, join, relative, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import type { EvalCaps, GateConfig, RunStatus } from "../catalog-stdlib/scoring.ts";
import {
  analyzeToolCallSinks,
  materializeArmAssets,
  type ArmConfig,
  type BuiltArmAssets,
  type TokenSinkStats,
  type ToolCallRecord,
} from "./ablation.ts";
import {
  evaluateTaskDeliverable,
  prepareTaskWorkspace,
  type GateTask,
  type OracleEvaluation,
} from "./oracles.ts";
import {
  evaluateToolsTaskDeliverable,
  prepareToolsTaskWorkspace,
} from "./oracles-tools-eval.ts";
import {
  evaluateOsCapTaskDeliverable,
  prepareOsCapTaskWorkspace,
} from "./oracles-os-cap.ts";
import {
  computeApiCost,
  loadPricingTable,
  type ModelPricing,
} from "./pricing.ts";
import {
  compareGateArms,
  rankTokenSinks,
  summarizeByTask,
  type GateEvalRecord,
  type PairedArmSummary,
} from "./scoring.ts";

export type EvalSuiteId = "gates1-4" | "tools-eval" | "tools-capability" | "os-cap";

export const EVAL_SUITES: readonly EvalSuiteId[] = ["gates1-4", "tools-eval", "tools-capability", "os-cap"];

export type ScoringPolicy = "non-inferiority" | "capability-only";

export type GateManifest = {
  readonly schema: string;
  readonly suite?: EvalSuiteId;
  readonly scoring_policy?: ScoringPolicy;
  readonly status: string;
  readonly models: readonly string[];
  readonly default_effort: string;
  readonly caps: EvalCaps;
  readonly preregistered_controls: {
    readonly default_reps: number;
    readonly non_inferiority_margin: number;
    readonly bootstrap_resamples: number;
    readonly bootstrap_seed: number;
    readonly control_completion_floor_for_ratio: number;
    readonly executed_adoption_floor: number;
    readonly hidden_wrong_answers_allowed: number;
  };
  readonly tasks: readonly GateTask[];
};

export type CapabilityLiftRow = {
  readonly task_id: string;
  readonly control_pass_rate: number;
  readonly treatment_pass_rate: number;
  readonly pass_rate_delta: number;
  readonly control_n: number;
  readonly treatment_n: number;
};

export function isEvalSuiteId(raw: string): raw is EvalSuiteId {
  return raw === "gates1-4" || raw === "tools-eval" || raw === "tools-capability" || raw === "os-cap";
}

function manifestFileForSuite(suite: EvalSuiteId): string {
  if (suite === "tools-eval") return "manifest-tools-eval.json";
  if (suite === "tools-capability") return "manifest-tools-capability.json";
  if (suite === "os-cap") return "manifest-os-cap.json";
  return "manifest.json";
}

export function loadSuiteManifest(suite: EvalSuiteId = "gates1-4"): GateManifest {
  return JSON.parse(readFileSync(join(THIS_DIR, manifestFileForSuite(suite)), "utf8")) as GateManifest;
}

const UNSHIPPED_CONTROL_MARKERS: readonly string[] = [
  "zero test --diff",
  "zero trace-elf",
  "zero clobbers",
];

/** Validates suite manifest integrity and control-arm solvability rules fail-closed. */
export function validateSuiteManifest(
  suite: EvalSuiteId,
  manifest: GateManifest,
): { readonly ok: true } | { readonly ok: false; readonly errors: readonly string[] } {
  const errors: string[] = [];
  if (!Array.isArray(manifest.tasks) || manifest.tasks.length === 0) {
    errors.push(`suite ${suite} has no tasks`);
  }
  const seen = new Set<string>();
  const policy: ScoringPolicy = manifest.scoring_policy ?? (suite === "tools-capability" ? "capability-only" : "non-inferiority");
  for (let i = 0; i < manifest.tasks.length; i++) {
    const t = manifest.tasks[i]!;
    if (seen.has(t.id)) errors.push(`duplicate task id: ${t.id}`);
    seen.add(t.id);
    if (t.intent.trim().length === 0) errors.push(`task ${t.id} has empty intent`);
    if (t.deliverable.trim().length === 0) errors.push(`task ${t.id} has empty deliverable`);
    if (policy === "non-inferiority") {
      const lower = t.intent.toLowerCase();
      for (let m = 0; m < UNSHIPPED_CONTROL_MARKERS.length; m++) {
        const marker = UNSHIPPED_CONTROL_MARKERS[m]!;
        if (lower.includes(marker)) {
          errors.push(`non-inferiority task ${t.id} mandates unshipped command "${marker}"`);
        }
      }
    }
  }
  return errors.length === 0 ? { ok: true } : { ok: false, errors };
}

export function prepareSuiteTaskWorkspace(suite: EvalSuiteId, task: GateTask, workDir: string): void {
  if (suite === "gates1-4") {
    prepareTaskWorkspace(task, workDir);
    return;
  }
  if (suite === "os-cap") {
    prepareOsCapTaskWorkspace(task, workDir);
    return;
  }
  prepareToolsTaskWorkspace(task, workDir);
}

export function evaluateSuiteTaskDeliverable(
  suite: EvalSuiteId,
  task: GateTask,
  workDir: string,
): OracleEvaluation {
  if (suite === "gates1-4") {
    return evaluateTaskDeliverable(task, workDir);
  }
  if (suite === "os-cap") {
    return evaluateOsCapTaskDeliverable(task, workDir);
  }
  return evaluateToolsTaskDeliverable(task, workDir);
}

export function summarizeCapabilityLift(
  control: readonly GateEvalRecord[],
  treatment: readonly GateEvalRecord[],
): CapabilityLiftRow[] {
  const ids = Array.from(new Set([...control.map((r) => r.task_id), ...treatment.map((r) => r.task_id)])).sort();
  const rows: CapabilityLiftRow[] = [];
  for (let i = 0; i < ids.length; i++) {
    const id = ids[i]!;
    const c = control.filter((r) => r.task_id === id);
    const t = treatment.filter((r) => r.task_id === id);
    const cRate = c.length > 0 ? c.filter((r) => r.status === "green").length / c.length : 0;
    const tRate = t.length > 0 ? t.filter((r) => r.status === "green").length / t.length : 0;
    rows.push({
      task_id: id,
      control_pass_rate: cRate,
      treatment_pass_rate: tRate,
      pass_rate_delta: tRate - cRate,
      control_n: c.length,
      treatment_n: t.length,
    });
  }
  return rows;
}

export type ParsedSessionMetrics = {
  readonly valid: boolean;
  readonly inputTokens: number;
  readonly outputTokens: number;
  readonly cacheReadTokens: number;
  readonly cacheWriteTokens: number;
  readonly attempts: number;
  readonly steps: number;
  readonly sinks: TokenSinkStats;
};

const THIS_DIR = dirname(new URL(import.meta.url).pathname);
const REPO_ROOT = resolve(THIS_DIR, "..", "..");
const DEFAULT_CLI_PATH = join(REPO_ROOT, "src", "cli.ts");
const DEFAULT_SKILL_DIR = join(REPO_ROOT, "skills", "zerolang");
const SESSION_RUNNER_BIN = process.env["ZEROLANG_SESSION_RUNNER"] ?? "fx";

function gateConfigFrom(manifest: GateManifest): GateConfig {
  return {
    caps: manifest.caps,
    control_completion_floor_for_ratio: manifest.preregistered_controls.control_completion_floor_for_ratio,
    non_inferiority_margin: manifest.preregistered_controls.non_inferiority_margin,
    executed_adoption_floor: manifest.preregistered_controls.executed_adoption_floor,
    hidden_wrong_answers_allowed: manifest.preregistered_controls.hidden_wrong_answers_allowed,
    bootstrap_resamples: manifest.preregistered_controls.bootstrap_resamples,
    bootstrap_seed: manifest.preregistered_controls.bootstrap_seed,
  };
}

function isPathInsideRepo(candidate: string): boolean {
  const resolved = resolve(candidate);
  const rel = relative(REPO_ROOT, resolved);
  if (rel === "" || (!rel.startsWith("..") && !isAbsolute(rel))) {
    return true;
  }
  if (existsSync(resolved)) {
    try {
      const realRepo = realpathSync(REPO_ROOT);
      const realCand = realpathSync(resolved);
      const realRel = relative(realRepo, realCand);
      return realRel === "" || (!realRel.startsWith("..") && !isAbsolute(realRel));
    } catch {
      return true;
    }
  }
  return false;
}

const EMPTY_SINKS: TokenSinkStats = {
  totalToolCalls: 0,
  totalToolResultBytes: 0,
  wholeFileReadCalls: 0,
  wholeFileReadBytes: 0,
  skillReadCalls: 0,
  skillReadBytes: 0,
  indexReadCalls: 0,
  indexReadBytes: 0,
  errorOutputCalls: 0,
  errorOutputBytes: 0,
  searchSliceCalls: 0,
  searchSliceBytes: 0,
  scopeFlagCalls: 0,
  retryCalls: 0,
  verifyCalls: 0,
  lintCalls: 0,
};

export function parseSessionMetrics(exitCode: number, stdout: string): ParsedSessionMetrics {
  try {
    const parsed = JSON.parse(stdout) as {
      usage?: {
        input_tokens?: unknown;
        output_tokens?: unknown;
        cache_read_tokens?: unknown;
        cache_write_tokens?: unknown;
      };
      steps?: unknown;
      tool_calls?: ToolCallRecord[];
    };
    const inTok = parsed?.usage?.input_tokens;
    const outTok = parsed?.usage?.output_tokens;
    const cacheRead = parsed?.usage?.cache_read_tokens;
    const cacheWrite = parsed?.usage?.cache_write_tokens;
    const validNums =
      typeof inTok === "number" &&
      Number.isFinite(inTok) &&
      inTok >= 0 &&
      typeof outTok === "number" &&
      Number.isFinite(outTok) &&
      outTok >= 0 &&
      inTok + outTok > 0;
    const calls = Array.isArray(parsed?.tool_calls) ? parsed.tool_calls : [];
    const sinks = analyzeToolCallSinks(calls);
    const steps = typeof parsed?.steps === "number" && Number.isFinite(parsed.steps) ? parsed.steps : 0;
    const attempts = Math.max(1, sinks.verifyCalls + sinks.lintCalls > 0 ? sinks.retryCalls + 1 : 1);

    return {
      valid: exitCode === 0 && validNums,
      inputTokens: validNums ? (inTok as number) : 0,
      outputTokens: validNums ? (outTok as number) : 0,
      cacheReadTokens:
        typeof cacheRead === "number" && Number.isFinite(cacheRead) && cacheRead >= 0 ? cacheRead : 0,
      cacheWriteTokens:
        typeof cacheWrite === "number" && Number.isFinite(cacheWrite) && cacheWrite >= 0 ? cacheWrite : 0,
      attempts,
      steps,
      sinks,
    };
  } catch {
    return {
      valid: false,
      inputTokens: 0,
      outputTokens: 0,
      cacheReadTokens: 0,
      cacheWriteTokens: 0,
      attempts: 1,
      steps: 0,
      sinks: EMPTY_SINKS,
    };
  }
}

export function gatewayExitCode(
  mode: string,
  comparisons: readonly PairedArmSummary[],
): number {
  if (mode === "aa" || mode === "ablate") {
    const ok = comparisons.length > 0 && comparisons.every((c) => c.catalog_harness_scorecard.ok);
    return ok ? 0 : 1;
  }
  return 0;
}

export function isGateCapExceeded(
  timedOut: boolean,
  wallMs: number,
  metrics: ParsedSessionMetrics,
  caps: EvalCaps,
): boolean {
  return (
    timedOut ||
    wallMs > caps.max_wall_ms ||
    metrics.attempts > caps.max_attempts ||
    metrics.inputTokens + metrics.outputTokens > caps.max_total_tokens
  );
}

function buildTaskPrompt(
  task: GateTask,
  assets: BuiltArmAssets,
  promptSuffix?: string,
): string {
  const hasSkill = existsSync(join(assets.skillDir, "SKILL.md"));
  const skillLine = hasSkill
    ? `Read \`${assets.skillDir}/SKILL.md\` first for the zerolang workflow and CLI commands, and consult \`${assets.skillDir}/references/\` only when needed. Do not read files outside your current working directory and \`${assets.skillDir}/\`.`
    : "No skill docs are provided in this workspace. Use `zero --help` if needed, and do not read files outside your current working directory.";

  const lines = [
    `You are in an isolated zerolang workspace. Use \`${assets.zeroWrapper}\` as the \`zero\` CLI.`,
    skillLine,
    "Follow the zerolang rule: every machine-code byte must be authored directly as hex bytes or taken unmodified from a verified catalog bundle. Never use a compiler, assembler, or code-generating script.",
    "",
    `Task (${task.id} / Gate ${String(task.gate)} / ${task.kind} / ${task.name}):`,
    `- Target: \`${task.target}\``,
    `- Profile: \`${task.profile}\``,
    `- Specification: ${task.intent}`,
    "",
    "Work concisely and stop as soon as the deliverable passes all checks.",
  ];
  if (promptSuffix !== undefined && promptSuffix.trim().length > 0) {
    lines.push("", promptSuffix.trim());
  }
  return lines.join("\n");
}

function spawnGatewaySession(
  cwd: string,
  model: string,
  effort: string,
  prompt: string,
  timeoutMs: number,
): Promise<{ exitCode: number; stdout: string; stderr: string; wallMs: number; timedOut: boolean }> {
  return new Promise((resolvePromise) => {
    const t0 = Date.now();
    const child = spawn(
      SESSION_RUNNER_BIN,
      ["ask", "--json", "--full-access", "--no-save", "--model", model, "--effort", effort, prompt],
      { cwd, stdio: ["ignore", "pipe", "pipe"] },
    );
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    child.stdout.on("data", (d: Buffer) => {
      stdout += d.toString("utf8");
    });
    child.stderr.on("data", (d: Buffer) => {
      stderr += d.toString("utf8");
    });
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill("SIGKILL");
    }, timeoutMs);
    child.on("close", (code) => {
      clearTimeout(timer);
      resolvePromise({
        exitCode: code ?? 1,
        stdout,
        stderr,
        wallMs: Date.now() - t0,
        timedOut,
      });
    });
  });
}

async function runLiveSession(
  suite: EvalSuiteId,
  task: GateTask,
  arm: ArmConfig,
  assets: BuiltArmAssets,
  runId: string,
  replicate: number,
  model: string,
  effort: string,
  caps: EvalCaps,
  pricingTable: Readonly<Record<string, ModelPricing>>,
  outDir: string,
): Promise<GateEvalRecord> {
  const workDir = join(outDir, "sessions", runId);
  rmSync(workDir, { recursive: true, force: true });
  prepareSuiteTaskWorkspace(suite, task, workDir);

  const prompt = buildTaskPrompt(task, assets, arm.promptSuffix);
  const res = await spawnGatewaySession(workDir, model, effort, prompt, caps.max_wall_ms);
  writeFileSync(join(workDir, "session.json"), res.stdout, "utf8");
  writeFileSync(join(workDir, "session.err"), res.stderr, "utf8");

  const metrics = parseSessionMetrics(res.exitCode, res.stdout);
  const capHit = isGateCapExceeded(res.timedOut, res.wallMs, metrics, caps);
  const avgCtx =
    metrics.steps > 0 ? Math.round(metrics.inputTokens / metrics.steps) : metrics.inputTokens;
  const cost = computeApiCost(
    model,
    {
      inputTokens: metrics.inputTokens,
      outputTokens: metrics.outputTokens,
      cacheReadTokens: metrics.cacheReadTokens,
      cacheWriteTokens: metrics.cacheWriteTokens,
    },
    pricingTable,
    avgCtx,
  );

  let status: RunStatus = capHit ? "cap_hit" : "failed";
  let hiddenWrong = 0;
  let authoredBytes = 0;
  let catalogBytes = 0;
  let outsideSpanMutations = 0;
  let detail = res.timedOut ? "timed out" : "failed";

  if (!res.timedOut) {
    const oracle = evaluateSuiteTaskDeliverable(suite, task, workDir);
    authoredBytes = oracle.authoredBytes;
    catalogBytes = oracle.catalogBytes;
    outsideSpanMutations = oracle.outsideSpanMutations;
    detail = oracle.detail;

    if (oracle.hostUnavailable) {
      status = "host_unavailable";
    } else if (oracle.verified && oracle.failed === 0 && oracle.passed === oracle.total && oracle.total > 0) {
      if (capHit) status = "cap_hit";
      else if (!metrics.valid) status = "failed";
      else status = "green";
    } else {
      status = capHit ? "cap_hit" : "failed";
      hiddenWrong = oracle.verified ? oracle.failed : 0;
    }
  }

  return {
    run_id: runId,
    task_id: task.id,
    task_name: task.name,
    gate: task.gate,
    kind: task.kind,
    arm: arm.name,
    replicate,
    model,
    effort,
    status,
    attempts: metrics.attempts,
    input_tokens: metrics.inputTokens,
    output_tokens: metrics.outputTokens,
    cache_read_tokens: metrics.cacheReadTokens,
    cache_write_tokens: metrics.cacheWriteTokens,
    cost_usd: cost.costUsd,
    cost_usd_uncached: cost.costUsdUncached,
    pricing_source: cost.pricingSource,
    wall_ms: res.wallMs,
    hidden_wrong_answers: hiddenWrong,
    authored_bytes: authoredBytes,
    catalog_bytes: catalogBytes,
    outside_span_mutations: outsideSpanMutations,
    skill_bytes: assets.skillBytes,
    skill_digest: assets.skillDigest,
    tool_digest: assets.toolDigest,
    sinks: metrics.sinks,
    detail,
  };
}

async function runPool<T, R>(
  items: readonly T[],
  concurrency: number,
  worker: (item: T) => Promise<R>,
): Promise<R[]> {
  const out = new Array<R>(items.length);
  let next = 0;
  async function loop(): Promise<void> {
    while (next < items.length) {
      const idx = next++;
      out[idx] = await worker(items[idx] as T);
    }
  }
  const n = Math.max(1, Math.min(concurrency, items.length));
  const workers: Promise<void>[] = [];
  for (let i = 0; i < n; i++) workers.push(loop());
  await Promise.all(workers);
  return out;
}

function deterministicNoise(seed: number): number {
  let x = (seed ^ 0x9e3779b9) >>> 0;
  x = Math.imul(x ^ (x >>> 16), 0x85ebca6b) >>> 0;
  x = Math.imul(x ^ (x >>> 13), 0xc2b2ae35) >>> 0;
  x = (x ^ (x >>> 16)) >>> 0;
  return (x / 4294967296) * 2 - 1;
}

function buildMockRecord(
  task: GateTask,
  armName: string,
  model: string,
  replicate: number,
  seed: number,
  tokenScale: number,
  wallScale: number,
  pricingTable: Readonly<Record<string, ModelPricing>>,
): GateEvalRecord {
  const noiseTok = 1 + 0.06 * deterministicNoise(seed * 97 + replicate * 13);
  const noiseWall = 1 + 0.06 * deterministicNoise(seed * 193 + replicate * 29);
  const baseIn = (task.gate === 2 || task.gate === 3 ? 65_000 : 38_000) + task.gate * 4_000;
  const baseOut = 4_500 + task.gate * 800;
  const inputTokens = Math.round(baseIn * tokenScale * noiseTok);
  const outputTokens = Math.round(baseOut * tokenScale * noiseTok);
  const cacheReadTokens = Math.round(inputTokens * 0.65);
  const wallMs = Math.round((14_000 + task.gate * 3_500) * wallScale * noiseWall);
  const cost = computeApiCost(
    model,
    { inputTokens, outputTokens, cacheReadTokens, cacheWriteTokens: 0 },
    pricingTable,
  );
  const wholeBytes = task.gate === 2 || task.gate === 3 ? Math.round(48_000 * tokenScale) : 0;
  const sliceCalls = tokenScale < 0.9 ? 2 : 0;

  return {
    run_id: `mock-${armName}-${model.replace("/", "_")}-${task.id}-r${String(replicate)}`,
    task_id: task.id,
    task_name: task.name,
    gate: task.gate,
    kind: task.kind,
    arm: armName,
    replicate,
    model,
    effort: "medium",
    status: "green",
    attempts: 1,
    input_tokens: inputTokens,
    output_tokens: outputTokens,
    cache_read_tokens: cacheReadTokens,
    cache_write_tokens: 0,
    cost_usd: cost.costUsd,
    cost_usd_uncached: cost.costUsdUncached,
    pricing_source: cost.pricingSource,
    wall_ms: wallMs,
    hidden_wrong_answers: 0,
    authored_bytes: 48,
    catalog_bytes: task.gate === 4 ? 32 : 0,
    outside_span_mutations: 0,
    skill_bytes: 18_000,
    skill_digest: "sha256:mock-skill",
    tool_digest: "sha256:mock-tool",
    sinks: {
      totalToolCalls: 6,
      totalToolResultBytes: wholeBytes + 6_500,
      wholeFileReadCalls: wholeBytes > 0 ? 1 : 0,
      wholeFileReadBytes: wholeBytes,
      skillReadCalls: 1,
      skillReadBytes: 4_200,
      indexReadCalls: 0,
      indexReadBytes: 0,
      errorOutputCalls: 0,
      errorOutputBytes: 0,
      searchSliceCalls: sliceCalls,
      searchSliceBytes: sliceCalls * 1_800,
      scopeFlagCalls: sliceCalls > 0 ? 1 : 0,
      retryCalls: 0,
      verifyCalls: 1,
      lintCalls: 1,
    },
    detail: "ok",
  };
}

function selectTasks(
  allTasks: readonly GateTask[],
  gatesFilter: readonly number[] | null,
  taskIdsFilter: readonly string[] | null,
): GateTask[] {
  return allTasks.filter((t) => {
    if (gatesFilter !== null && !gatesFilter.includes(t.gate)) return false;
    if (taskIdsFilter !== null && !taskIdsFilter.includes(t.id)) return false;
    return true;
  });
}

function verifyFixtures(
  suite: EvalSuiteId,
  tasks: readonly GateTask[],
): { ok: boolean; checked: { id: string; ok: boolean; detail: string }[] } {
  const checked: { id: string; ok: boolean; detail: string }[] = [];
  const tmpBase = mkdtempSync(join(tmpdir(), "zerolang-gate-fixtures-"));
  chmodSync(tmpBase, 0o700);
  let allOk = true;
  try {
    for (let i = 0; i < tasks.length; i++) {
      const t = tasks[i]!;
      const dir = join(tmpBase, t.id);
      try {
        prepareSuiteTaskWorkspace(suite, t, dir);
        checked.push({ id: t.id, ok: true, detail: "prepared" });
      } catch (err) {
        allOk = false;
        checked.push({ id: t.id, ok: false, detail: err instanceof Error ? err.message : String(err) });
      }
    }
  } finally {
    rmSync(tmpBase, { recursive: true, force: true });
  }
  return { ok: allOk, checked };
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  let mode = "aa";
  let provider = "mock";
  let suiteArg = "gates1-4";
  let outDir: string | null = null;
  let modelsArg: string | null = null;
  let gatesArg: string | null = null;
  let tasksArg: string | null = null;
  let effortOverride: string | null = null;
  let repsOverride: number | null = null;
  let concurrency = 4;
  let pricingFile: string | null = null;

  let armAName = "control";
  let armAZero = DEFAULT_CLI_PATH;
  let armASkill = DEFAULT_SKILL_DIR;
  const armAAblateSkill: string[] = [];
  const armAAblateTool: string[] = [];

  let armBName = "treatment";
  let armBZero = DEFAULT_CLI_PATH;
  let armBSkill = DEFAULT_SKILL_DIR;
  const armBAblateSkill: string[] = [];
  const armBAblateTool: string[] = [];

  const shorthandAblateSkill: string[] = [];
  const shorthandAblateTool: string[] = [];

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--mode" && i + 1 < args.length) mode = args[++i] as string;
    else if (a === "--provider" && i + 1 < args.length) provider = args[++i] as string;
    else if (a === "--suite" && i + 1 < args.length) suiteArg = args[++i] as string;
    else if (a === "--out-dir" && i + 1 < args.length) outDir = args[++i] as string;
    else if (a === "--models" && i + 1 < args.length) modelsArg = args[++i] as string;
    else if (a === "--model" && i + 1 < args.length) modelsArg = args[++i] as string;
    else if (a === "--gates" && i + 1 < args.length) gatesArg = args[++i] as string;
    else if (a === "--tasks" && i + 1 < args.length) tasksArg = args[++i] as string;
    else if (a === "--effort" && i + 1 < args.length) effortOverride = args[++i] as string;
    else if (a === "--reps" && i + 1 < args.length) repsOverride = Number.parseInt(args[++i] as string, 10);
    else if (a === "--concurrency" && i + 1 < args.length) concurrency = Number.parseInt(args[++i] as string, 10);
    else if (a === "--pricing-file" && i + 1 < args.length) pricingFile = args[++i] as string;
    else if (a === "--arm-a-name" && i + 1 < args.length) armAName = args[++i] as string;
    else if (a === "--arm-a-zero" && i + 1 < args.length) armAZero = resolve(args[++i] as string);
    else if (a === "--arm-a-skill" && i + 1 < args.length) armASkill = resolve(args[++i] as string);
    else if (a === "--arm-a-ablate-skill" && i + 1 < args.length) armAAblateSkill.push(args[++i] as string);
    else if (a === "--arm-a-ablate-tool" && i + 1 < args.length) armAAblateTool.push(args[++i] as string);
    else if (a === "--arm-b-name" && i + 1 < args.length) armBName = args[++i] as string;
    else if (a === "--arm-b-zero" && i + 1 < args.length) armBZero = resolve(args[++i] as string);
    else if (a === "--arm-b-skill" && i + 1 < args.length) armBSkill = resolve(args[++i] as string);
    else if (a === "--arm-b-ablate-skill" && i + 1 < args.length) armBAblateSkill.push(args[++i] as string);
    else if (a === "--arm-b-ablate-tool" && i + 1 < args.length) armBAblateTool.push(args[++i] as string);
    else if (a === "--ablate-skill" && i + 1 < args.length) shorthandAblateSkill.push(args[++i] as string);
    else if (a === "--ablate-tool" && i + 1 < args.length) shorthandAblateTool.push(args[++i] as string);
    else {
      process.stderr.write(JSON.stringify({ ok: false, code: "usage", message: `unknown flag: ${String(a)}` }) + "\n");
      process.exit(2);
    }
  }

  if (!isEvalSuiteId(suiteArg)) {
    process.stderr.write(
      JSON.stringify({
        ok: false,
        code: "usage",
        message: `unknown --suite "${suiteArg}"; expected one of ${EVAL_SUITES.join(", ")}`,
      }) + "\n",
    );
    process.exit(2);
  }
  const suite: EvalSuiteId = suiteArg;

  if (shorthandAblateSkill.length > 0 || shorthandAblateTool.length > 0) {
    if (armAName === "control") armAName = "without_ablation_target";
    if (armBName === "treatment") armBName = "with_ablation_target";
    for (const s of shorthandAblateSkill) armAAblateSkill.push(s);
    for (const t of shorthandAblateTool) armAAblateTool.push(t);
  }

  const manifest = loadSuiteManifest(suite);
  const manifestCheck = validateSuiteManifest(suite, manifest);
  if (!manifestCheck.ok) {
    process.stderr.write(
      JSON.stringify({ ok: false, code: "invalid-manifest", suite, errors: manifestCheck.errors }) + "\n",
    );
    process.exit(2);
  }
  const scoringPolicy: ScoringPolicy =
    manifest.scoring_policy ?? (suite === "tools-capability" ? "capability-only" : "non-inferiority");
  const pricingTable = loadPricingTable(pricingFile);
  const gatesFilter =
    gatesArg === null
      ? null
      : gatesArg
          .split(",")
          .map((s) => Number.parseInt(s.trim(), 10))
          .filter((n) => Number.isFinite(n));
  const taskIdsFilter =
    tasksArg === null ? null : tasksArg.split(",").map((s) => s.trim()).filter((s) => s.length > 0);
  const tasks = selectTasks(manifest.tasks, gatesFilter, taskIdsFilter);
  if (tasks.length === 0) {
    process.stderr.write(JSON.stringify({ ok: false, code: "usage", message: "no tasks matched filters" }) + "\n");
    process.exit(2);
  }

  if (mode === "verify-fixtures") {
    const res = verifyFixtures(suite, tasks);
    process.stdout.write(JSON.stringify({ mode, suite, ...res }, null, 2) + "\n");
    process.exit(res.ok ? 0 : 1);
  }

  const models =
    modelsArg === null
      ? [...manifest.models]
      : modelsArg.split(",").map((s) => s.trim()).filter((s) => s.length > 0);
  const effort = effortOverride ?? manifest.default_effort;
  const reps =
    repsOverride !== null && Number.isFinite(repsOverride) && repsOverride > 0
      ? repsOverride
      : manifest.preregistered_controls.default_reps;
  const cfg = gateConfigFrom(manifest);

  if (provider === "mock") {
    if (mode === "aa") {
      const comparisons: PairedArmSummary[] = [];
      const allRecords: GateEvalRecord[] = [];
      for (let mi = 0; mi < models.length; mi++) {
        const model = models[mi]!;
        const left: GateEvalRecord[] = [];
        const right: GateEvalRecord[] = [];
        for (let ti = 0; ti < tasks.length; ti++) {
          const task = tasks[ti]!;
          for (let rep = 1; rep <= reps; rep++) {
            const seed = mi * 1000 + ti * 31 + rep;
            const eps = 1 + 0.05 * deterministicNoise(seed);
            left.push(buildMockRecord(task, "aa_left", model, rep, seed, eps, eps, pricingTable));
            right.push(buildMockRecord(task, "aa_right", model, rep, seed, 1 / eps, 1 / eps, pricingTable));
          }
        }
        allRecords.push(...left, ...right);
        comparisons.push(compareGateArms(left, right, cfg, "aa"));
      }
      const ok = comparisons.every((c) => c.catalog_harness_scorecard.ok);
      process.stdout.write(
        JSON.stringify(
          {
            mode,
            suite,
            scoring_policy: scoringPolicy,
            provider,
            live_agent_status: "not_measured",
            models,
            reps,
            comparisons,
            per_task: summarizeByTask(allRecords),
            token_sinks: rankTokenSinks(allRecords),
          },
          null,
          2,
        ) + "\n",
      );
      process.exit(ok ? 0 : 1);
    }

    if (mode === "ablate" || mode === "eval") {
      const comparisons: PairedArmSummary[] = [];
      const capabilityLiftByModel: Record<string, CapabilityLiftRow[]> = {};
      const allRecords: GateEvalRecord[] = [];
      for (let mi = 0; mi < models.length; mi++) {
        const model = models[mi]!;
        const ctrl: GateEvalRecord[] = [];
        const treat: GateEvalRecord[] = [];
        for (let ti = 0; ti < tasks.length; ti++) {
          const task = tasks[ti]!;
          for (let rep = 1; rep <= reps; rep++) {
            const seed = mi * 1000 + ti * 31 + rep;
            const ctrlRec = buildMockRecord(task, armAName, model, rep, seed, 1.0, 1.0, pricingTable);
            ctrl.push(
              scoringPolicy === "capability-only" ? { ...ctrlRec, status: "failed", detail: "capability_absent" } : ctrlRec,
            );
            if (mode === "ablate") {
              treat.push(buildMockRecord(task, armBName, model, rep, seed, 0.72, 0.78, pricingTable));
            }
          }
        }
        allRecords.push(...ctrl, ...treat);
        if (mode === "ablate") {
          if (scoringPolicy === "capability-only") {
            capabilityLiftByModel[model] = summarizeCapabilityLift(ctrl, treat);
          } else {
            comparisons.push(compareGateArms(ctrl, treat, cfg, "gate"));
          }
        }
      }
      process.stdout.write(
        JSON.stringify(
          {
            mode,
            suite,
            scoring_policy: scoringPolicy,
            provider,
            live_agent_status: "not_measured",
            models,
            reps,
            arm_a: { name: armAName, ablate_skill: armAAblateSkill, ablate_tool: armAAblateTool },
            arm_b: mode === "ablate" ? { name: armBName, ablate_skill: armBAblateSkill, ablate_tool: armBAblateTool } : null,
            comparisons,
            ...(scoringPolicy === "capability-only" && mode === "ablate"
              ? { capability_lift: capabilityLiftByModel }
              : {}),
            per_task: summarizeByTask(allRecords),
            token_sinks: rankTokenSinks(allRecords),
          },
          null,
          2,
        ) + "\n",
      );
      process.exit(0);
    }
  }

  if (provider === "gateway") {
    if (outDir === null || outDir.length === 0) {
      process.stderr.write(
        JSON.stringify({ ok: false, code: "usage", message: "--out-dir is required for live gateway runs" }) + "\n",
      );
      process.exit(2);
    }
    if (isPathInsideRepo(outDir)) {
      process.stderr.write(
        JSON.stringify({ ok: false, code: "usage", message: "--out-dir must sit outside the repository" }) + "\n",
      );
      process.exit(2);
    }

    const resolvedOutDir = resolve(outDir);
    mkdirSync(resolvedOutDir, { recursive: true });
    const assetsRoot = join(resolvedOutDir, "_assets");

    const armA: ArmConfig = {
      name: mode === "aa" ? "aa_left" : armAName,
      zeroBin: armAZero,
      skillDir: armASkill,
      ablateSkill: armAAblateSkill,
      ablateTool: armAAblateTool,
    };
    const armB: ArmConfig =
      mode === "aa"
        ? { ...armA, name: "aa_right" }
        : {
            name: armBName,
            zeroBin: armBZero,
            skillDir: armBSkill,
            ablateSkill: armBAblateSkill,
            ablateTool: armBAblateTool,
          };

    const assetsA = materializeArmAssets(assetsRoot, armA);
    const assetsB = mode === "eval" ? null : materializeArmAssets(assetsRoot, armB);

    type Job = {
      readonly arm: ArmConfig;
      readonly assets: BuiltArmAssets;
      readonly model: string;
      readonly task: GateTask;
      readonly rep: number;
    };

    const jobs: Job[] = [];
    for (let rep = 1; rep <= reps; rep++) {
      for (let ti = 0; ti < tasks.length; ti++) {
        const task = tasks[ti]!;
        for (let mi = 0; mi < models.length; mi++) {
          const model = models[mi]!;
          if (mode === "eval") {
            jobs.push({ arm: armA, assets: assetsA, model, task, rep });
          } else {
            // Interleaved paired order alternating by (rep + ti + mi) parity.
            const firstB = ((rep + ti + mi) & 1) === 1;
            const pair: [Job, Job] = [
              { arm: armA, assets: assetsA, model, task, rep },
              { arm: armB, assets: assetsB as BuiltArmAssets, model, task, rep },
            ];
            jobs.push(firstB ? pair[1] : pair[0], firstB ? pair[0] : pair[1]);
          }
        }
      }
    }

    const records = await runPool(jobs, concurrency, (j) => {
      const modelSlug = j.model.replace(/[^a-zA-Z0-9._-]/g, "_");
      const armSlug = j.arm.name.replace(/[^a-zA-Z0-9._-]/g, "_");
      const runId = `${mode}-${armSlug}-${modelSlug}-${j.task.id}-r${String(j.rep)}`;
      return runLiveSession(
        suite,
        j.task,
        j.arm,
        j.assets,
        runId,
        j.rep,
        j.model,
        effort,
        manifest.caps,
        pricingTable,
        resolvedOutDir,
      );
    });

    const comparisons: PairedArmSummary[] = [];
    const capabilityLiftByModel: Record<string, CapabilityLiftRow[]> = {};
    if (mode === "aa" || mode === "ablate") {
      for (let mi = 0; mi < models.length; mi++) {
        const model = models[mi]!;
        const ctrl = records.filter((r) => r.model === model && r.arm === armA.name);
        const treat = records.filter((r) => r.model === model && r.arm === armB.name);
        if (scoringPolicy === "capability-only" && mode === "ablate") {
          capabilityLiftByModel[model] = summarizeCapabilityLift(ctrl, treat);
        } else {
          comparisons.push(compareGateArms(ctrl, treat, cfg, mode === "aa" ? "aa" : "gate"));
        }
      }
    }

    const out = {
      schema: manifest.schema,
      suite,
      scoring_policy: scoringPolicy,
      mode,
      provider,
      live_agent_status: "measured",
      models,
      effort,
      reps,
      arm_a: {
        name: armA.name,
        zero_bin: armA.zeroBin,
        skill_dir: armA.skillDir,
        skill_bytes: assetsA.skillBytes,
        skill_digest: assetsA.skillDigest,
        tool_digest: assetsA.toolDigest,
        ablate_skill: armA.ablateSkill,
        ablate_tool: armA.ablateTool,
      },
      arm_b:
        assetsB === null
          ? null
          : {
              name: armB.name,
              zero_bin: armB.zeroBin,
              skill_dir: armB.skillDir,
              skill_bytes: assetsB.skillBytes,
              skill_digest: assetsB.skillDigest,
              tool_digest: assetsB.toolDigest,
              ablate_skill: armB.ablateSkill,
              ablate_tool: armB.ablateTool,
            },
      comparisons,
      ...(scoringPolicy === "capability-only" && mode === "ablate"
        ? { capability_lift: capabilityLiftByModel }
        : {}),
      per_task: summarizeByTask(records),
      token_sinks_overall: rankTokenSinks(records),
      token_sinks_by_arm: {
        [armA.name]: rankTokenSinks(records.filter((r) => r.arm === armA.name)),
        ...(assetsB === null
          ? {}
          : { [armB.name]: rankTokenSinks(records.filter((r) => r.arm === armB.name)) }),
      },
    };

    writeFileSync(
      join(resolvedOutDir, "run.jsonl"),
      records.map((r) => JSON.stringify(r)).join("\n") + "\n",
      "utf8",
    );
    writeFileSync(
      join(resolvedOutDir, "scorecard.json"),
      JSON.stringify(out, null, 2) + "\n",
      "utf8",
    );
    process.stdout.write(JSON.stringify(out, null, 2) + "\n");
    if (scoringPolicy === "capability-only" && mode === "ablate") {
      process.exit(0);
    }
    process.exit(gatewayExitCode(mode, comparisons));
  }

  process.stderr.write(
    JSON.stringify({ ok: false, code: "usage", message: `unsupported mode/provider: ${mode}/${provider}` }) + "\n",
  );
  process.exit(2);
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  void main();
}
