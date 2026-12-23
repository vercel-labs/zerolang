/**
 * Preregistered catalog-upgrade benchmark harness.
 *
 * The manifest beside this file fixes the tasks, controls, models, session count, budgets,
 * seed, and reporting rules in git before any run. This harness only executes that fixed
 * plan: it validates the manifest, derives a deterministic randomized cell order from the
 * seed, charges every attempt at its full budget, writes a sanitized raw log, and prints a
 * summary with per-arm median, mean, min-max spread, pass rate, and authored versus
 * catalog bytes.
 *
 * Providers are adapters behind `ModelProvider`. The offline mock provider is deterministic
 * from (seed, model, task, control, session), so the harness runs in CI without network
 * access. A real provider plugs into the same interface and must report usage for every
 * attempt, including failures.
 *
 * Usage:
 *   node bench/catalog-upgrade/run.ts --validate
 *   node bench/catalog-upgrade/run.ts --provider mock --out .bench/catalog-upgrade
 */
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const HERE = dirname(fileURLToPath(import.meta.url));
export const MANIFEST_PATH = join(HERE, "manifest.json");
const REPO_ROOT = dirname(dirname(HERE));

export type Control = { id: string; catalog: string; description: string };
export type Task = { id: string; category: string; prompt: string; acceptance: string };
export type Budgets = { max_steps: number; wall_ms: number; attempts_per_range: number };
export type Manifest = {
  schema: string;
  gate: string;
  preregistered: string;
  seed: number;
  models: string[];
  min_models: number;
  sessions_per_cell: number;
  budgets: Budgets;
  controls: Control[];
  tasks: Task[];
  reporting: { per_cell: string[]; per_arm: string[]; artifacts: string[]; accounting: string };
  thresholds: {
    hidden_wrong_answers: number;
    min_pass_rate_per_arm: number;
    require_all_cells: boolean;
    token_threshold: number | null;
    token_threshold_reason: string;
  };
};

export type AttemptUsage = {
  inputTokens: number;
  outputTokens: number;
  costUsd: number;
  wallMs: number;
  authoredBytes: number;
  catalogBytes: number;
  passed: boolean;
  hiddenWrongAnswers: number;
  detail: string;
};

export type AttemptContext = { control: string; task: string; session: number };

export type ModelProvider = {
  id: string;
  complete(prompt: string, budget: { maxSteps: number; wallMs: number }, context: AttemptContext): AttemptUsage;
};

export type Cell = {
  index: number;
  task: Task;
  control: Control;
  model: string;
  session: number;
};

export type CellResult = Cell & {
  usage: AttemptUsage;
  totalTokens: number;
};

/** Deterministic 32-bit generator, so the randomized order is reproducible from the seed. */
function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function asString(value: unknown): string | null {
  return typeof value === "string" && value.length > 0 ? value : null;
}

function asNumber(value: unknown): number | null {
  return typeof value === "number" && Number.isFinite(value) ? value : null;
}

/** Reads the manifest, refusing a shape the harness cannot run exactly as preregistered. */
export function parseManifest(raw: unknown): { ok: true; manifest: Manifest } | { ok: false; message: string } {
  if (!isRecord(raw)) return { ok: false, message: "manifest is not an object" };
  if (asString(raw["schema"]) !== "zerolang-bench-manifest-v1") return { ok: false, message: "schema must be zerolang-bench-manifest-v1" };
  const seed = asNumber(raw["seed"]);
  if (seed === null) return { ok: false, message: "seed must be a number" };
  const minModels = asNumber(raw["min_models"]);
  const sessions = asNumber(raw["sessions_per_cell"]);
  if (minModels === null || minModels < 2) return { ok: false, message: "min_models must be 2 or more" };
  if (sessions === null || sessions < 3) return { ok: false, message: "sessions_per_cell must be 3 or more" };
  const modelsRaw = raw["models"];
  if (!Array.isArray(modelsRaw)) return { ok: false, message: "models must be an array" };
  const models: string[] = [];
  for (const m of modelsRaw) {
    const id = asString(m);
    if (id === null) return { ok: false, message: "every model must be a non-empty string" };
    models.push(id);
  }
  if (models.length < minModels) return { ok: false, message: `models has ${String(models.length)} entries, min_models is ${String(minModels)}` };
  const bud = raw["budgets"];
  if (!isRecord(bud)) return { ok: false, message: "budgets is missing" };
  const maxSteps = asNumber(bud["max_steps"]);
  const wallMs = asNumber(bud["wall_ms"]);
  const attempts = asNumber(bud["attempts_per_range"]);
  if (maxSteps === null || wallMs === null || attempts === null) return { ok: false, message: "budgets needs max_steps, wall_ms, and attempts_per_range" };
  const controlsRaw = raw["controls"];
  if (!Array.isArray(controlsRaw) || controlsRaw.length < 2) return { ok: false, message: "controls needs at least two entries" };
  const controls: Control[] = [];
  for (const c of controlsRaw) {
    if (!isRecord(c)) return { ok: false, message: "every control must be an object" };
    const id = asString(c["id"]);
    const catalog = asString(c["catalog"]);
    const description = asString(c["description"]);
    if (id === null || catalog === null || description === null) return { ok: false, message: "every control needs id, catalog, and description" };
    controls.push({ id, catalog, description });
  }
  const tasksRaw = raw["tasks"];
  if (!Array.isArray(tasksRaw) || tasksRaw.length < 2) return { ok: false, message: "tasks needs at least two entries" };
  const tasks: Task[] = [];
  for (const t of tasksRaw) {
    if (!isRecord(t)) return { ok: false, message: "every task must be an object" };
    const id = asString(t["id"]);
    const category = asString(t["category"]);
    const prompt = asString(t["prompt"]);
    const acceptance = asString(t["acceptance"]);
    if (id === null || category === null || prompt === null || acceptance === null) return { ok: false, message: "every task needs id, category, prompt, and acceptance" };
    tasks.push({ id, category, prompt, acceptance });
  }
  const th = raw["thresholds"];
  if (!isRecord(th)) return { ok: false, message: "thresholds is missing" };
  const wrong = asNumber(th["hidden_wrong_answers"]);
  const minPass = asNumber(th["min_pass_rate_per_arm"]);
  if (wrong === null || minPass === null) return { ok: false, message: "thresholds needs hidden_wrong_answers and min_pass_rate_per_arm" };
  const reporting = raw["reporting"];
  if (!isRecord(reporting)) return { ok: false, message: "reporting is missing" };
  const perCell = reporting["per_cell"];
  const perArm = reporting["per_arm"];
  const artifacts = reporting["artifacts"];
  const accounting = asString(reporting["accounting"]);
  if (!Array.isArray(perCell) || !Array.isArray(perArm) || !Array.isArray(artifacts) || accounting === null) {
    return { ok: false, message: "reporting needs per_cell, per_arm, artifacts, and accounting" };
  }
  const tokenThreshold = th["token_threshold"];
  if (tokenThreshold !== null && tokenThreshold !== undefined && typeof tokenThreshold !== "number") {
    return { ok: false, message: "token_threshold must be null or a number" };
  }
  return {
    ok: true,
    manifest: {
      schema: "zerolang-bench-manifest-v1",
      gate: asString(raw["gate"]) ?? "catalog-upgrade",
      preregistered: asString(raw["preregistered"]) ?? "",
      seed,
      models,
      min_models: minModels,
      sessions_per_cell: sessions,
      budgets: { max_steps: maxSteps, wall_ms: wallMs, attempts_per_range: attempts },
      controls,
      tasks,
      reporting: {
        per_cell: perCell.map((v) => String(v)),
        per_arm: perArm.map((v) => String(v)),
        artifacts: artifacts.map((v) => String(v)),
        accounting,
      },
      thresholds: {
        hidden_wrong_answers: wrong,
        min_pass_rate_per_arm: minPass,
        require_all_cells: th["require_all_cells"] === true,
        token_threshold: typeof tokenThreshold === "number" ? tokenThreshold : null,
        token_threshold_reason: asString(th["token_threshold_reason"]) ?? "",
      },
    },
  };
}

/** Every cell of the preregistered design, in randomized order fixed by the seed. */
export function planCells(manifest: Manifest): Cell[] {
  const cells: Cell[] = [];
  for (const task of manifest.tasks) {
    for (const control of manifest.controls) {
      for (const model of manifest.models) {
        for (let session = 1; session <= manifest.sessions_per_cell; session++) {
          cells.push({ index: cells.length, task, control, model, session });
        }
      }
    }
  }
  const rand = mulberry32(manifest.seed);
  for (let i = cells.length - 1; i > 0; i--) {
    const j = Math.floor(rand() * (i + 1));
    const a = cells[i] as Cell;
    const b = cells[j] as Cell;
    cells[i] = b;
    cells[j] = a;
  }
  for (let i = 0; i < cells.length; i++) (cells[i] as Cell).index = i;
  return cells;
}

function hashToUnit(text: string): number {
  const digest = createHash("sha256").update(text).digest();
  return (digest[0] as number) / 256;
}

/** Deterministic offline provider: same inputs always give the same charged result. */
export function mockProvider(model: string, seed: number): ModelProvider {
  return {
    id: model,
    complete(prompt: string, budget: { maxSteps: number; wallMs: number }, context: AttemptContext): AttemptUsage {
      const unit = hashToUnit(`${String(seed)}|${model}|${context.control}|${context.task}|${String(context.session)}|${prompt}|${String(budget.maxSteps)}`);
      const inputTokens = 40_000 + Math.floor(unit * 260_000);
      const outputTokens = 4_000 + Math.floor(unit * 9_000);
      return {
        inputTokens,
        outputTokens,
        costUsd: Math.round((inputTokens * 0.000003 + outputTokens * 0.000015) * 1000) / 1000,
        wallMs: 30_000 + Math.floor(unit * 600_000),
        authoredBytes: Math.floor(unit * 240),
        catalogBytes: context.control !== "no-catalog" && unit > 0.5 ? Math.floor(unit * 180) : 0,
        passed: unit > 0.12,
        hiddenWrongAnswers: 0,
        detail: unit > 0.12 ? "verified and matched the hidden cases" : "budget exhausted before a verified program",
      };
    },
  };
}

/* Credential shapes, applied to plain text before any JSON serialization. The first two
 * consume the whole header value, so an `Authorization: Bearer <token>` line loses the
 * token and not just the scheme. Order matters: the header rules run first. */
const SECRET_PATTERNS: readonly RegExp[] = [
  /\b(?:proxy-)?authorization["']?\s*[:=]\s*["']?(?:bearer|basic|digest|negotiate|token)?\s*[^\s"',}]+/gi,
  /\b(?:bearer|basic|digest)\s+[A-Za-z0-9._~+/=-]{8,}/gi,
  /\b(?:token|secret|api[_-]?key|password|passwd|credential)s?["']?\s*[=:]\s*["']?[^\s"',}]+/gi,
  /\bgh[pousr]_[A-Za-z0-9]{20,}/g,
  /\bgithub_pat_[A-Za-z0-9_]{20,}/g,
  /\bsk-[A-Za-z0-9_-]{16,}/g,
  /\bxox[baprs]-[A-Za-z0-9-]{10,}/g,
  /\bAKIA[0-9A-Z]{16}\b/g,
  /\bAIza[0-9A-Za-z_-]{35}\b/g,
  /\bglpat-[A-Za-z0-9_-]{20,}/g,
];

/* Long provider details are capped as a field, before serialization, so a cap can never
 * truncate a serialized line and leave invalid JSON behind. */
const MAX_FIELD_CHARS = 2000;

/** Plain text with repository paths, control characters, and credentials removed. */
export function sanitizeText(text: string, repoRoot: string): string {
  let out = repoRoot.length > 0 ? text.split(repoRoot).join("<repo>") : text;
  out = out.split("\u0000").join("");
  for (const re of SECRET_PATTERNS) out = out.replace(re, "<redacted>");
  return out;
}

/** One string field: sanitized, then capped, which is safe because it is still a field. */
export function sanitizeField(text: string, repoRoot: string): string {
  const out = sanitizeText(text, repoRoot);
  return out.length > MAX_FIELD_CHARS ? out.slice(0, MAX_FIELD_CHARS) + "…" : out;
}

export type LogRecord = Record<string, string | number | boolean | null>;

/** One JSONL line built from a record whose string fields are already sanitized. */
export function formatLogRecord(record: LogRecord, repoRoot: string): string {
  const clean: LogRecord = {};
  for (const key of Object.keys(record)) {
    const value = record[key];
    if (typeof value === "string") clean[key] = sanitizeField(value, repoRoot);
    else clean[key] = value === undefined ? null : value;
  }
  return JSON.stringify(clean);
}

export type ArmSummary = {
  control: string;
  cells: number;
  sessions: number;
  medianTotalTokens: number;
  meanTotalTokens: number;
  minTotalTokens: number;
  maxTotalTokens: number;
  passRate: number;
  meanAuthoredBytes: number;
  catalogBytes: number;
  hiddenWrongAnswers: number;
};

export type RunSummary = {
  schema: "zerolang-bench-summary-v1";
  gate: string;
  seed: number;
  provider: string;
  manifestSha256: string;
  cells: number;
  models: string[];
  arms: ArmSummary[];
  cellsWithFailures: number;
  logLines: number;
};

function median(values: readonly number[]): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const mid = Math.floor(sorted.length / 2);
  if (sorted.length % 2 === 1) return sorted[mid] as number;
  return Math.round(((sorted[mid - 1] as number) + (sorted[mid] as number)) / 2);
}

export function summarize(manifest: Manifest, providerId: string, manifestSha256: string, results: readonly CellResult[]): RunSummary {
  const arms: ArmSummary[] = [];
  for (const control of manifest.controls) {
    const rows = results.filter((r) => r.control.id === control.id);
    const tokens = rows.map((r) => r.totalTokens);
    const passed = rows.filter((r) => r.usage.passed).length;
    const authored = rows.reduce((sum, r) => sum + r.usage.authoredBytes, 0);
    arms.push({
      control: control.id,
      cells: rows.length,
      sessions: manifest.sessions_per_cell,
      medianTotalTokens: median(tokens),
      meanTotalTokens: tokens.length === 0 ? 0 : Math.round(tokens.reduce((a, b) => a + b, 0) / tokens.length),
      minTotalTokens: tokens.length === 0 ? 0 : Math.min(...tokens),
      maxTotalTokens: tokens.length === 0 ? 0 : Math.max(...tokens),
      passRate: rows.length === 0 ? 0 : passed / rows.length,
      meanAuthoredBytes: rows.length === 0 ? 0 : Math.round(authored / rows.length),
      catalogBytes: rows.reduce((sum, r) => sum + r.usage.catalogBytes, 0),
      hiddenWrongAnswers: rows.reduce((sum, r) => sum + r.usage.hiddenWrongAnswers, 0),
    });
  }
  return {
    schema: "zerolang-bench-summary-v1",
    gate: manifest.gate,
    seed: manifest.seed,
    provider: providerId,
    manifestSha256,
    cells: results.length,
    models: [...manifest.models],
    arms,
    cellsWithFailures: results.filter((r) => !r.usage.passed).length,
    logLines: results.length,
  };
}

/** Runs every preregistered cell once against one provider and returns results plus log lines. */
export function runBenchmark(
  manifest: Manifest,
  providerFor: (model: string) => ModelProvider,
  repoRoot: string,
): { results: CellResult[]; logLines: string[] } {
  const results: CellResult[] = [];
  const logLines: string[] = [];
  for (const cell of planCells(manifest)) {
    const provider = providerFor(cell.model);
    const usage = provider.complete(
      cell.task.prompt,
      { maxSteps: manifest.budgets.max_steps, wallMs: manifest.budgets.wall_ms },
      { control: cell.control.id, task: cell.task.id, session: cell.session },
    );
    const totalTokens = usage.inputTokens + usage.outputTokens;
    results.push({ ...cell, usage, totalTokens });
    logLines.push(
      formatLogRecord(
        {
          cell: cell.index,
          task: cell.task.id,
          control: cell.control.id,
          model: cell.model,
          session: cell.session,
          input_tokens: usage.inputTokens,
          output_tokens: usage.outputTokens,
          total_tokens: totalTokens,
          cost_usd: usage.costUsd,
          wall_ms: usage.wallMs,
          authored_bytes: usage.authoredBytes,
          catalog_bytes: usage.catalogBytes,
          passed: usage.passed,
          hidden_wrong_answers: usage.hiddenWrongAnswers,
          detail: usage.detail,
        },
        repoRoot,
      ),
    );
  }
  return { results, logLines };
}

/** Fails closed when a run cannot meet the preregistered gates. */
export function checkThresholds(manifest: Manifest, summary: RunSummary): string[] {
  const problems: string[] = [];
  if (manifest.thresholds.require_all_cells) {
    const expected = manifest.tasks.length * manifest.controls.length * manifest.models.length * manifest.sessions_per_cell;
    if (summary.cells !== expected) problems.push(`ran ${String(summary.cells)} cells, the manifest requires ${String(expected)}`);
  }
  for (const arm of summary.arms) {
    if (arm.hiddenWrongAnswers > manifest.thresholds.hidden_wrong_answers) {
      problems.push(`${arm.control}: ${String(arm.hiddenWrongAnswers)} hidden wrong answers`);
    }
    if (arm.passRate < manifest.thresholds.min_pass_rate_per_arm) {
      problems.push(`${arm.control}: pass rate ${arm.passRate.toFixed(3)} is below ${manifest.thresholds.min_pass_rate_per_arm.toFixed(3)}`);
    }
  }
  return problems;
}

function main(argv: readonly string[]): number {
  const args = new Map<string, string>();
  let validateOnly = false;
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] as string;
    if (a === "--validate") {
      validateOnly = true;
      continue;
    }
    if (a.startsWith("--") && i + 1 < argv.length) {
      args.set(a.slice(2), argv[i + 1] as string);
      i += 1;
    }
  }
  const manifestPath = resolve(args.get("manifest") ?? MANIFEST_PATH);
  const raw = JSON.parse(readFileSync(manifestPath, "utf8")) as unknown;
  const parsed = parseManifest(raw);
  if (!parsed.ok) {
    process.stderr.write(`manifest rejected: ${parsed.message}\n`);
    return 1;
  }
  const manifest = parsed.manifest;
  const manifestSha = createHash("sha256").update(JSON.stringify(raw)).digest("hex");
  if (validateOnly) {
    const cells = planCells(manifest);
    process.stdout.write(
      JSON.stringify({ ok: true, schema: manifest.schema, cells: cells.length, models: manifest.models.length, sha256: manifestSha }) + "\n",
    );
    return 0;
  }
  const providerName = args.get("provider") ?? "mock";
  if (providerName !== "mock") {
    process.stderr.write(`unknown provider ${providerName}: only the offline mock provider ships with this harness\n`);
    return 2;
  }
  const providerFor = (model: string): ModelProvider => mockProvider(model, manifest.seed);
  const { results, logLines } = runBenchmark(manifest, providerFor, REPO_ROOT);
  const summary = summarize(manifest, providerName, manifestSha, results);
  const outDir = resolve(args.get("out") ?? join(REPO_ROOT, ".bench/catalog-upgrade"));
  mkdirSync(outDir, { recursive: true });
  writeFileSync(join(outDir, "run.jsonl"), logLines.join("\n") + "\n", "utf8");
  writeFileSync(join(outDir, "summary.json"), JSON.stringify(summary, null, 2) + "\n", "utf8");
  process.stdout.write(JSON.stringify(summary, null, 2) + "\n");
  const problems = checkThresholds(manifest, summary);
  if (problems.length > 0) {
    for (const p of problems) process.stderr.write(`gate: ${p}\n`);
    return 1;
  }
  return 0;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exitCode = main(process.argv.slice(2));
}
