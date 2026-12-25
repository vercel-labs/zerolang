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
} from "./oracles.ts";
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

type GateManifest = {
  readonly schema: string;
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

function loadManifest(): GateManifest {
  return JSON.parse(readFileSync(join(THIS_DIR, "manifest.json"), "utf8")) as GateManifest;
}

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
  prepareTaskWorkspace(task, workDir);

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
    const oracle = evaluateTaskDeliverable(task, workDir);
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

function verifyFixtures(tasks: readonly GateTask[]): { ok: boolean; checked: { id: string; ok: boolean; detail: string }[] } {
  const checked: { id: string; ok: boolean; detail: string }[] = [];
  const tmpBase = mkdtempSync(join(tmpdir(), "zerolang-gate-fixtures-"));
  chmodSync(tmpBase, 0o700);
  let allOk = true;
  try {
    for (let i = 0; i < tasks.length; i++) {
      const t = tasks[i]!;
      const dir = join(tmpBase, t.id);
      try {
        prepareTaskWorkspace(t, dir);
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

  if (shorthandAblateSkill.length > 0 || shorthandAblateTool.length > 0) {
    if (armAName === "control") armAName = "without_ablation_target";
    if (armBName === "treatment") armBName = "with_ablation_target";
    for (const s of shorthandAblateSkill) armAAblateSkill.push(s);
    for (const t of shorthandAblateTool) armAAblateTool.push(t);
  }

  const manifest = loadManifest();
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
    const res = verifyFixtures(tasks);
    process.stdout.write(JSON.stringify({ mode, ...res }, null, 2) + "\n");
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
      const allRecords: GateEvalRecord[] = [];
      for (let mi = 0; mi < models.length; mi++) {
        const model = models[mi]!;
        const ctrl: GateEvalRecord[] = [];
        const treat: GateEvalRecord[] = [];
        for (let ti = 0; ti < tasks.length; ti++) {
          const task = tasks[ti]!;
          for (let rep = 1; rep <= reps; rep++) {
            const seed = mi * 1000 + ti * 31 + rep;
            ctrl.push(buildMockRecord(task, armAName, model, rep, seed, 1.0, 1.0, pricingTable));
            if (mode === "ablate") {
              treat.push(buildMockRecord(task, armBName, model, rep, seed, 0.72, 0.78, pricingTable));
            }
          }
        }
        allRecords.push(...ctrl, ...treat);
        if (mode === "ablate") {
          comparisons.push(compareGateArms(ctrl, treat, cfg, "gate"));
        }
      }
      process.stdout.write(
        JSON.stringify(
          {
            mode,
            provider,
            live_agent_status: "not_measured",
            models,
            reps,
            arm_a: { name: armAName, ablate_skill: armAAblateSkill, ablate_tool: armAAblateTool },
            arm_b: mode === "ablate" ? { name: armBName, ablate_skill: armBAblateSkill, ablate_tool: armBAblateTool } : null,
            comparisons,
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
    if (mode === "aa" || mode === "ablate") {
      for (let mi = 0; mi < models.length; mi++) {
        const model = models[mi]!;
        const ctrl = records.filter((r) => r.model === model && r.arm === armA.name);
        const treat = records.filter((r) => r.model === model && r.arm === armB.name);
        comparisons.push(compareGateArms(ctrl, treat, cfg, mode === "aa" ? "aa" : "gate"));
      }
    }

    const out = {
      schema: manifest.schema,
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
