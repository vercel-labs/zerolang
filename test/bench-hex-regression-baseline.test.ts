/**
 * `bench/hex-regression-check.ts` baseline gating.
 *
 * A supplied baseline is the preregistered gate, so a run it does not cover must never be
 * reported as a passing check: the harness refuses an unusable baseline (exit 2) and fails
 * (exit 1) when the baseline and the run measure different workloads, in either direction.
 * The comparison itself stays the existing tolerance check.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ROOT } from "./harness.ts";

const SCRIPT = join(ROOT, "bench", "hex-regression-check.ts");

type WorkloadEntry = {
  workload: string;
  runtime: "node" | "strict";
  iterations: number;
  warmup: number;
  minMs: number;
  medianMs: number;
  p95Ms: number;
  maxMs: number;
  samplesMs: number[];
};

function workloadEntry(workload: string, runtime: "node" | "strict", medianMs: number): WorkloadEntry {
  return {
    workload,
    runtime,
    iterations: 1,
    warmup: 0,
    minMs: medianMs,
    medianMs,
    p95Ms: medianMs,
    maxMs: medianMs,
    samplesMs: [medianMs],
  };
}

function baselineText(workloads: readonly WorkloadEntry[], overrides: Record<string, unknown> = {}): string {
  const report: Record<string, unknown> = {
    schema: "zerolang-hex-bench-v1",
    platform: process.platform,
    arch: process.arch,
    nodeVersion: process.version,
    maxSlowdown: 1.35,
    ok: true,
    workloads,
    comparisons: [],
    ...overrides,
  };
  return JSON.stringify(report, null, 2) + "\n";
}

function withBaseline<T>(text: string, fn: (path: string) => T): T {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-hex-bench-test-"));
  const path = join(dir, "baseline.json");
  writeFileSync(path, text, "utf8");
  try {
    return fn(path);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

type BenchRun = { status: number | null; stdout: string; stderr: string };

/** Runs the harness without measuring: every refusal happens before the first iteration. */
function runRefused(baselinePath: string, extra: readonly string[] = []): BenchRun {
  const res = spawnSync(
    process.execPath,
    [SCRIPT, "--runtime", "node", "--iterations", "1", "--warmup", "0", "--baseline", baselinePath, ...extra],
    { cwd: ROOT, encoding: "utf8", timeout: 120_000 },
  );
  return { status: res.status, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

function refusal(stderr: string): { ok: boolean; error: string; baselineErrors?: string[]; message: string } {
  const line = stderr.trim().split("\n").slice(-1)[0] as string;
  return JSON.parse(line) as { ok: boolean; error: string; baselineErrors?: string[]; message: string };
}

test("bench: a baseline that cannot be read or trusted is refused", () => {
  const missing = withBaseline("", (path) => runRefused(join(path, "absent.json")));
  assert.equal(missing.status, 2, missing.stderr);
  const missingJson = refusal(missing.stderr);
  assert.equal(missingJson.ok, false);
  assert.equal(missingJson.error, "invalid-baseline");
  assert.match(missingJson.message, /cannot read baseline/);

  const wrongSchema = withBaseline(baselineText([workloadEntry("cold-version", "node", 10)], { schema: "other-v1" }), runRefused);
  assert.equal(wrongSchema.status, 2, wrongSchema.stderr);
  assert.equal(refusal(wrongSchema.stderr).error, "invalid-baseline");

  const notJson = withBaseline("not json at all\n", runRefused);
  assert.equal(notJson.status, 2, notJson.stderr);
  assert.equal(refusal(notJson.stderr).error, "invalid-baseline");

  const duplicated = withBaseline(
    baselineText([workloadEntry("cold-version", "node", 10), workloadEntry("cold-version", "node", 12)]),
    runRefused,
  );
  assert.equal(duplicated.status, 2, duplicated.stderr);
  assert.match(refusal(duplicated.stderr).message, /records cold-version \(node\) twice/);

  const noMedian = withBaseline(
    baselineText([{ ...workloadEntry("cold-version", "node", 10), medianMs: 0 }]),
    runRefused,
  );
  assert.equal(noMedian.status, 2, noMedian.stderr);
  assert.match(refusal(noMedian.stderr).message, /without a positive medianMs/);
});

test("bench: a baseline recorded on another platform is refused instead of compared", () => {
  const foreign = withBaseline(
    baselineText([workloadEntry("cold-version", "node", 10)], {
      platform: process.platform === "darwin" ? "linux" : "darwin",
    }),
    runRefused,
  );
  assert.equal(foreign.status, 2, foreign.stderr);
  const parsed = refusal(foreign.stderr);
  assert.equal(parsed.error, "baseline-platform-mismatch");
  assert.match(parsed.message, /this run is /);
});

test("bench: a baseline that does not cover a workload of the run fails instead of skipping it", () => {
  const partial = withBaseline(baselineText([workloadEntry("cold-version", "node", 1e6)]), runRefused);
  assert.equal(partial.status, 1, partial.stdout + partial.stderr);
  const parsed = refusal(partial.stderr);
  assert.equal(parsed.ok, false);
  assert.equal(parsed.error, "baseline-coverage");
  assert.deepEqual(parsed.baselineErrors, [
    "baseline has no entry for verify-leaf-sum (node)",
    "baseline has no entry for verify-project-pie (node)",
  ]);
});

test("bench: a baseline workload this run would skip fails instead of disappearing", () => {
  const extra = withBaseline(
    baselineText([
      workloadEntry("cold-version", "node", 1e6),
      workloadEntry("verify-leaf-sum", "node", 1e6),
      workloadEntry("verify-project-pie", "node", 1e6),
      workloadEntry("cold-version", "strict", 1e6),
    ]),
    runRefused,
  );
  assert.equal(extra.status, 1, extra.stdout + extra.stderr);
  const parsed = refusal(extra.stderr);
  assert.equal(parsed.error, "baseline-coverage");
  assert.deepEqual(parsed.baselineErrors, ["baseline entry cold-version (strict) was not measured in this run"]);
});

test("bench: a covering baseline compares every workload and reports the run as passing", () => {
  const text = baselineText([
    workloadEntry("cold-version", "node", 1e6),
    workloadEntry("verify-leaf-sum", "node", 1e6),
    workloadEntry("verify-project-pie", "node", 1e6),
  ]);
  const run = withBaseline(text, (path) => {
    const res = spawnSync(
      process.execPath,
      [SCRIPT, "--runtime", "node", "--iterations", "1", "--warmup", "0", "--baseline", path],
      { cwd: ROOT, encoding: "utf8", timeout: 120_000 },
    );
    return { status: res.status, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
  });
  assert.equal(run.status, 0, run.stderr);
  const report = JSON.parse(run.stdout) as {
    ok: boolean;
    baselineErrors: string[];
    comparisons: { workload: string; runtime: string; withinTolerance: boolean; speedDelta: string }[];
  };
  assert.equal(report.ok, true);
  assert.deepEqual(report.baselineErrors, []);
  assert.deepEqual(
    report.comparisons.map((c) => c.workload + " (" + c.runtime + ")"),
    ["cold-version (node)", "verify-leaf-sum (node)", "verify-project-pie (node)"],
  );
  for (const comparison of report.comparisons) {
    assert.equal(comparison.withinTolerance, true);
    assert.match(comparison.speedDelta, /^[0-9]+\.[0-9]{2}× (faster|slower)$/);
  }
});

test("bench: a workload slower than its baseline tolerance fails the run", () => {
  const text = baselineText([
    workloadEntry("cold-version", "node", 0.001),
    workloadEntry("verify-leaf-sum", "node", 1e6),
    workloadEntry("verify-project-pie", "node", 1e6),
  ]);
  const run = withBaseline(text, (path) => {
    const res = spawnSync(
      process.execPath,
      [SCRIPT, "--runtime", "node", "--iterations", "1", "--warmup", "0", "--baseline", path],
      { cwd: ROOT, encoding: "utf8", timeout: 120_000 },
    );
    return { status: res.status, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
  });
  assert.equal(run.status, 1, run.stderr);
  const report = JSON.parse(run.stdout) as {
    ok: boolean;
    baselineErrors: string[];
    comparisons: { workload: string; withinTolerance: boolean; speedDelta: string }[];
  };
  assert.equal(report.ok, false);
  assert.deepEqual(report.baselineErrors, []);
  const slow = report.comparisons.find((c) => c.workload === "cold-version");
  assert.ok(slow !== undefined);
  assert.equal(slow.withinTolerance, false);
  assert.match(slow.speedDelta, /× slower$/);
});

test("bench: --suite rejects invalid values and gates full suite workloads against baseline coverage", () => {
  const badSuite = spawnSync(
    process.execPath,
    [SCRIPT, "--suite", "invalid", "--runtime", "node", "--iterations", "1", "--warmup", "0"],
    { cwd: ROOT, encoding: "utf8", timeout: 30_000 },
  );
  assert.equal(badSuite.status, 2, badSuite.stderr);
  assert.equal(refusal(badSuite.stderr).error, "usage");

  const defaultOnly = baselineText([
    workloadEntry("cold-version", "node", 1e6),
    workloadEntry("verify-leaf-sum", "node", 1e6),
    workloadEntry("verify-project-pie", "node", 1e6),
  ]);
  const fullMissing = withBaseline(defaultOnly, (path) => runRefused(path, ["--suite", "full"]));
  assert.equal(fullMissing.status, 1, fullMissing.stdout + fullMissing.stderr);
  const parsed = refusal(fullMissing.stderr);
  assert.equal(parsed.error, "baseline-coverage");
  assert.deepEqual(parsed.baselineErrors, [
    "baseline has no entry for verify-project-multi-range-elf (node)",
    "baseline has no entry for verify-ocean-wasm (node)",
    "baseline has no entry for verify-0grep-wasm (node)",
    "baseline has no entry for verify-catalog-all (node)",
  ]);
});

test("bench: --suite full runs all registered workloads cleanly when strict binary is available", (t) => {
  const distZero = join(ROOT, "dist", "zero");
  if (!existsSync(distZero)) {
    t.skip("dist/zero not built");
    return;
  }
  const res = spawnSync(
    process.execPath,
    [SCRIPT, "--suite", "full", "--runtime", "strict", "--iterations", "1", "--warmup", "0"],
    { cwd: ROOT, encoding: "utf8", timeout: 120_000 },
  );
  assert.equal(res.status, 0, res.stdout + res.stderr);
  const report = JSON.parse(res.stdout) as {
    ok: boolean;
    workloads: { workload: string; runtime: string; medianMs: number }[];
  };
  assert.equal(report.ok, true);
  assert.deepEqual(
    report.workloads.map((w) => w.workload),
    [
      "cold-version",
      "verify-leaf-sum",
      "verify-project-pie",
      "verify-project-multi-range-elf",
      "verify-ocean-wasm",
      "verify-0grep-wasm",
      "verify-catalog-all",
    ],
  );
  for (const w of report.workloads) {
    assert.equal(w.runtime, "strict");
    assert.ok(w.medianMs > 0, `expected positive medianMs for ${w.workload}`);
  }
});
