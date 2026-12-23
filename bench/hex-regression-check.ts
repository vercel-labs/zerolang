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

function commandFor(runtime: RuntimeName, args: readonly string[]): { file: string; argv: string[] } {
  if (runtime === "strict") {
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

    const workloads: WorkloadStats[] = [];
    for (const rt of runtimes) {
      for (const spec of specs) {
        workloads.push(measureWorkload(spec.name, rt, spec.args, opts.warmup, opts.iterations, env));
      }
    }

    const comparisons: ComparisonRecord[] = [];
    let allOk = true;
    if (opts.baselinePath !== null) {
      const baseText = readFileSync(opts.baselinePath, "utf8");
      const base = JSON.parse(baseText) as BenchReport;
      for (const current of workloads) {
        const match = base.workloads.find(
          (w) => w.workload === current.workload && w.runtime === current.runtime,
        );
        if (match === undefined) continue;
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
