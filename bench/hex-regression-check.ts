/**
 * Preregistered `.hex` startup and verification benchmark harness.
 *
 * Measures three representative default `.hex` workloads (cold startup, leaf verification,
 * and full project verification) under Node and `dist/zero` (`scriptc --strict`). Records
 * raw per-iteration millisecond samples and reports comparisons strictly as "N× faster" or
 * "N× slower" rather than bare ratios.
 *
 * Usage:
 *   node bench/hex-regression-check.ts [--runtime node|strict|both] [--iterations N]
 *     [--warmup N] [--baseline PATH] [--write-baseline PATH] [--max-slowdown FACTOR]
 *
 * With `--baseline`, the baseline is the preregistered gate: the run must measure exactly the
 * workloads and runtimes the baseline records, on the same platform and CPU architecture. The
 * run refuses (exit 2) an unreadable, malformed, duplicated, or foreign-platform baseline, and
 * fails (exit 1) when the baseline does not cover a workload of this run or records one this
 * run would skip, instead of reporting success without comparing it.
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";

const ROOT: string = fileURLToPath(new URL("..", import.meta.url));
const DIST_ZERO: string = join(ROOT, "dist", "zero");
const SUM_LEAF_X64: string =
  "31 c0 48 85 f6 74 11 31 d2 0f b6 0c 17 48 01 c8 48 ff c2 48 39 f2 72 f1 c3";

type RuntimeMode = "node" | "strict" | "both";
type RuntimeName = "node" | "strict";

type WorkloadStats = {
  workload: string;
  runtime: RuntimeName;
  iterations: number;
  warmup: number;
  minMs: number;
  medianMs: number;
  p95Ms: number;
  maxMs: number;
  samplesMs: number[];
};

type ComparisonRecord = {
  workload: string;
  runtime: RuntimeName;
  baselineMedianMs: number;
  currentMedianMs: number;
  speedDelta: string;
  withinTolerance: boolean;
};

type BenchReport = {
  schema: "zerolang-hex-bench-v1";
  platform: string;
  arch: string;
  nodeVersion: string;
  maxSlowdown: number;
  ok: boolean;
  workloads: WorkloadStats[];
  comparisons: ComparisonRecord[];
  /** Every workload of this run the supplied baseline does not cover, and vice versa. */
  baselineErrors: string[];
};

type CliOptions = {
  runtime: RuntimeMode;
  iterations: number;
  warmup: number;
  baselinePath: string | null;
  writeBaselinePath: string | null;
  maxSlowdown: number;
};

function parsePositiveInt(raw: string): number | null {
  if (/^[0-9]+$/.test(raw) === false) return null;
  const val = Number(raw);
  return Number.isSafeInteger(val) && val > 0 ? val : null;
}

function parseNonNegativeInt(raw: string): number | null {
  if (/^[0-9]+$/.test(raw) === false) return null;
  const val = Number(raw);
  return Number.isSafeInteger(val) && val >= 0 ? val : null;
}

function parsePositiveFloat(raw: string): number | null {
  const val = Number(raw);
  return Number.isFinite(val) && val >= 1.0 ? val : null;
}

function parseArgs(argv: readonly string[]): CliOptions | null {
  const opts: CliOptions = {
    runtime: existsSync(DIST_ZERO) ? "both" : "node",
    iterations: 15,
    warmup: 3,
    baselinePath: null,
    writeBaselinePath: null,
    maxSlowdown: 1.35,
  };
  for (let i = 2; i < argv.length; i++) {
    const arg = argv[i] as string;
    const take = (): string | null => {
      const eq = arg.indexOf("=");
      if (eq > 0) return arg.slice(eq + 1);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith("-")) return null;
      i += 1;
      return next;
    };
    if (arg === "--runtime" || arg.startsWith("--runtime=")) {
      const val = take();
      if (val !== "node" && val !== "strict" && val !== "both") return null;
      opts.runtime = val;
    } else if (arg === "--iterations" || arg.startsWith("--iterations=")) {
      const val = take();
      const parsed = val === null ? null : parsePositiveInt(val);
      if (parsed === null) return null;
      opts.iterations = parsed;
    } else if (arg === "--warmup" || arg.startsWith("--warmup=")) {
      const val = take();
      const parsed = val === null ? null : parseNonNegativeInt(val);
      if (parsed === null) return null;
      opts.warmup = parsed;
    } else if (arg === "--baseline" || arg.startsWith("--baseline=")) {
      const val = take();
      if (val === null || val.length === 0) return null;
      opts.baselinePath = resolve(val);
    } else if (arg === "--write-baseline" || arg.startsWith("--write-baseline=")) {
      const val = take();
      if (val === null || val.length === 0) return null;
      opts.writeBaselinePath = resolve(val);
    } else if (arg === "--max-slowdown" || arg.startsWith("--max-slowdown=")) {
      const val = take();
      const parsed = val === null ? null : parsePositiveFloat(val);
      if (parsed === null) return null;
      opts.maxSlowdown = parsed;
    } else if (arg === "--json") {
      // Output is always JSON.
    } else {
      return null;
    }
  }
  return opts;
}

function roundMs(value: number): number {
  return Math.round(value * 1000) / 1000;
}

function percentile(sorted: readonly number[], p: number): number {
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.ceil(sorted.length * p) - 1));
  return sorted[idx] as number;
}

function formatSpeedDelta(baselineMs: number, currentMs: number): string {
  if (baselineMs <= 0 || currentMs <= 0) return "1.00× faster";
  if (currentMs <= baselineMs) {
    const mult = baselineMs / currentMs;
    return mult.toFixed(2) + "× faster";
  }
  const mult = currentMs / baselineMs;
  return mult.toFixed(2) + "× slower";
}

function commandFor(runtime: RuntimeName, args: readonly string[]): { file: string; argv: string[] } {  if (runtime === "strict") {
    return { file: DIST_ZERO, argv: [...args] };
  }
  return { file: process.execPath, argv: ["src/cli.ts", ...args] };
}

function measureWorkload(
  name: string,
  runtime: RuntimeName,
  args: readonly string[],
  warmup: number,
  iterations: number,
  env: NodeJS.ProcessEnv,
): WorkloadStats {
  const { file, argv } = commandFor(runtime, args);
  for (let i = 0; i < warmup; i++) {
    const warm = spawnSync(file, argv, { cwd: ROOT, encoding: "utf8", timeout: 30_000, env });
    if (warm.status !== 0) {
      throw new Error(`warmup failed for ${name} (${runtime}): exit ${String(warm.status)} ${warm.stderr ?? ""}`);
    }
  }
  const samples: number[] = [];
  for (let i = 0; i < iterations; i++) {
    const start = performance.now();
    const run = spawnSync(file, argv, { cwd: ROOT, encoding: "utf8", timeout: 30_000, env });
    const elapsed = performance.now() - start;
    if (run.status !== 0) {
      throw new Error(`run failed for ${name} (${runtime}): exit ${String(run.status)} ${run.stderr ?? ""}`);
    }
    samples.push(roundMs(elapsed));
  }
  const sorted = [...samples].sort((a, b) => a - b);
  return {
    workload: name,
    runtime,
    iterations,
    warmup,
    minMs: sorted[0] as number,
    medianMs: percentile(sorted, 0.5),
    p95Ms: percentile(sorted, 0.95),
    maxMs: sorted[sorted.length - 1] as number,
    samplesMs: samples,
  };
}

function workloadKey(workload: string, runtime: RuntimeName): string {
  return workload + " (" + runtime + ")";
}

function isFinitePositiveMs(value: unknown): boolean {
  return typeof value === "number" && Number.isFinite(value) && value > 0;
}

type BaselineRead =
  | { ok: true; report: BenchReport }
  | { ok: false; message: string };

/**
 * Reads a baseline report, refusing anything that is not a `zerolang-hex-bench-v1` report
 * with one well-formed entry per workload and runtime. A baseline that cannot be trusted is
 * an unusable check, so the caller refuses the run instead of comparing against part of it.
 */
function readBaseline(path: string): BaselineRead {
  let text: string;
  try {
    text = readFileSync(path, "utf8");
  } catch (err) {
    return { ok: false, message: "cannot read baseline " + path + ": " + String((err as Error).message) };
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text) as unknown;
  } catch {
    return { ok: false, message: "baseline " + path + " is not JSON" };
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, message: "baseline " + path + " is not a zerolang-hex-bench-v1 report" };
  }
  const report = parsed as Record<string, unknown>;
  if (report["schema"] !== "zerolang-hex-bench-v1") {
    return {
      ok: false,
      message:
        "baseline " + path + " has schema " + JSON.stringify(report["schema"]) +
        ", expected zerolang-hex-bench-v1",
    };
  }
  const entries = report["workloads"];
  if (!Array.isArray(entries)) {
    return { ok: false, message: "baseline " + path + " has no workloads array" };
  }
  if (entries.length === 0) {
    return { ok: false, message: "baseline " + path + " records no workloads" };
  }
  const seen = new Set<string>();
  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i] as unknown;
    if (entry === null || typeof entry !== "object" || Array.isArray(entry)) {
      return { ok: false, message: "baseline " + path + " has a malformed workload entry" };
    }
    const record = entry as Record<string, unknown>;
    const workload = record["workload"];
    const runtime = record["runtime"];
    if (typeof workload !== "string" || workload.length === 0) {
      return { ok: false, message: "baseline " + path + " has a workload entry without a name" };
    }
    if (runtime !== "node" && runtime !== "strict") {
      return {
        ok: false,
        message: "baseline " + path + " has workload " + workload + " with runtime " + JSON.stringify(runtime),
      };
    }
    if (!isFinitePositiveMs(record["medianMs"])) {
      return {
        ok: false,
        message: "baseline " + path + " has workload " + workloadKey(workload, runtime) + " without a positive medianMs",
      };
    }
    const key = workloadKey(workload, runtime);
    if (seen.has(key)) {
      return { ok: false, message: "baseline " + path + " records " + key + " twice" };
    }
    seen.add(key);
  }
  return { ok: true, report: parsed as unknown as BenchReport };
}

function main(): number {
  const opts = parseArgs(process.argv);
  if (opts === null) {
    process.stderr.write(
      JSON.stringify({
        ok: false,
        error: "usage",
        message:
          "usage: node bench/hex-regression-check.ts [--runtime node|strict|both] [--iterations N] [--warmup N] [--baseline PATH] [--write-baseline PATH] [--max-slowdown FACTOR]",
      }) + "\n",
    );
    return 2;
  }

  const runtimes: RuntimeName[] =
    opts.runtime === "both" ? ["node", "strict"] : [opts.runtime];
  if (runtimes.includes("strict") && !existsSync(DIST_ZERO)) {
    process.stderr.write(
      JSON.stringify({
        ok: false,
        error: "missing-strict-binary",
        message: "dist/zero is not built yet, run pnpm run build or pass --runtime node",
      }) + "\n",
    );
    return 2;
  }

  let base: BenchReport | null = null;
  if (opts.baselinePath !== null) {
    const parsedBaseline = readBaseline(opts.baselinePath);
    if (!parsedBaseline.ok) {
      process.stderr.write(
        JSON.stringify({ ok: false, error: "invalid-baseline", message: parsedBaseline.message }) + "\n",
      );
      return 2;
    }
    base = parsedBaseline.report;
    // Timings from another platform or CPU compare two machines, not two commits.
    if (base.platform !== process.platform || base.arch !== process.arch) {
      process.stderr.write(
        JSON.stringify({
          ok: false,
          error: "baseline-platform-mismatch",
          message:
            "baseline " + opts.baselinePath + " was recorded on " + String(base.platform) + "/" +
            String(base.arch) + ", this run is " + process.platform + "/" + process.arch,
        }) + "\n",
      );
      return 2;
    }
  }

  const tempRoot = mkdtempSync(join(tmpdir(), "zerolang-hex-bench-"));
  const keyFile = join(tempRoot, "key");
  const projectDir = join(tempRoot, "pie-proj");
  const env: NodeJS.ProcessEnv = { ...process.env, ZEROLANG_KEY_FILE: keyFile };

  try {
    const setup = spawnSync(
      process.execPath,
      ["src/cli.ts", "create", projectDir, "--template", "elf64-pie"],
      { cwd: ROOT, encoding: "utf8", timeout: 30_000, env },
    );
    if (setup.status !== 0) {
      throw new Error("failed to scaffold benchmark project: " + (setup.stderr ?? ""));
    }

    const specs: readonly { name: string; args: readonly string[] }[] = [
      { name: "cold-version", args: ["--version", "--json"] },
      { name: "verify-leaf-sum", args: ["verify-leaf", "--hex", SUM_LEAF_X64] },
      { name: "verify-project-pie", args: ["verify", "--project", projectDir, "--full"] },
    ];

    // The baseline is the preregistered gate, so it decides which workloads this run must
    // measure before any iteration is spent: a baseline that does not cover a workload, or
    // records one this run would skip, fails the run instead of reporting success.
    const planned: { workload: string; runtime: RuntimeName }[] = [];
    for (const rt of runtimes) {
      for (const spec of specs) {
        planned.push({ workload: spec.name, runtime: rt });
      }
    }
    const baselineErrors: string[] = [];
    if (base !== null) {
      for (const entry of planned) {
        if (base.workloads.every((w) => w.workload !== entry.workload || w.runtime !== entry.runtime)) {
          baselineErrors.push("baseline has no entry for " + workloadKey(entry.workload, entry.runtime));
        }
      }
      for (const entry of base.workloads) {
        if (planned.every((w) => w.workload !== entry.workload || w.runtime !== entry.runtime)) {
          baselineErrors.push(
            "baseline entry " + workloadKey(entry.workload, entry.runtime) + " was not measured in this run",
          );
        }
      }
    }
    if (baselineErrors.length > 0) {
      process.stderr.write(
        JSON.stringify({
          ok: false,
          error: "baseline-coverage",
          baselineErrors,
          message: "baseline " + String(opts.baselinePath) + " does not cover this run",
        }) + "\n",
      );
      return 1;
    }

    const workloads: WorkloadStats[] = [];
    for (const rt of runtimes) {
      for (const spec of specs) {
        workloads.push(measureWorkload(spec.name, rt, spec.args, opts.warmup, opts.iterations, env));
      }
    }

    const comparisons: ComparisonRecord[] = [];
    let allOk = true;
    if (base !== null) {
      for (const current of workloads) {
        const match = base.workloads.find(
          (w) => w.workload === current.workload && w.runtime === current.runtime,
        );
        if (match === undefined) {
          // Unreachable after the coverage check above, but never skip a check silently.
          throw new Error("baseline lost the entry for " + workloadKey(current.workload, current.runtime));
        }
        const limit = match.medianMs * opts.maxSlowdown;
        const withinTolerance = current.medianMs <= limit;
        if (!withinTolerance) {
          allOk = false;
        }
        comparisons.push({
          workload: current.workload,
          runtime: current.runtime,
          baselineMedianMs: match.medianMs,
          currentMedianMs: current.medianMs,
          speedDelta: formatSpeedDelta(match.medianMs, current.medianMs),
          withinTolerance,
        });
      }
    }

    const report: BenchReport = {
      schema: "zerolang-hex-bench-v1",
      platform: process.platform,
      arch: process.arch,
      nodeVersion: process.version,
      maxSlowdown: opts.maxSlowdown,
      ok: allOk,
      workloads,
      comparisons,
      baselineErrors,
    };

    if (opts.writeBaselinePath !== null) {
      mkdirSync(dirname(opts.writeBaselinePath), { recursive: true });
      writeFileSync(opts.writeBaselinePath, JSON.stringify(report, null, 2) + "\n", "utf8");
    }

    process.stdout.write(JSON.stringify(report, null, 2) + "\n");
    return allOk ? 0 : 1;
  } finally {
    rmSync(tempRoot, { recursive: true, force: true });
  }
}

process.exitCode = main();
