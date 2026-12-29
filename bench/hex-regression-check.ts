/**
 * Preregistered `.hex` startup and verification benchmark harness.
 *
 * Measures representative `.hex` workloads under Node and `dist/zero` (`scriptc --strict`).
 * Records raw per-iteration millisecond samples and reports comparisons strictly as "N× faster"
 * or "N× slower" rather than bare ratios.
 *
 * Suites (`--suite default|full`, default: `default`):
 *   - `default`: cold startup, leaf verification, and `elf64-pie` project verification (3 workloads,
 *     used by PR CI latency gating).
 *   - `full`: all `default` workloads plus a passing 12-range `elf64-pie-simd` ELF project,
 *     `examples/ocean-wasm`, `0grep-wasm`, and all passing `catalog/` bundles (189 currently,
 *     skipping only the 2 named audited L2 exceptions).
 *
 * Usage:
 *   node bench/hex-regression-check.ts [--suite default|full] [--runtime node|strict|both]
 *     [--iterations N] [--warmup N] [--baseline PATH] [--write-baseline PATH]
 *     [--max-slowdown FACTOR]
 *
 * With `--baseline`, the baseline is the preregistered gate: the run must measure exactly the
 * workloads and runtimes the baseline records, on the same platform and CPU architecture. The
 * run refuses (exit 2) an unreadable, malformed, duplicated, or foreign-platform baseline, and
 * fails (exit 1) when the baseline does not cover a workload of this run or records one this
 * run would skip, instead of reporting success without comparing it.
 */
import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, relative, resolve } from "node:path";
import { discoverCatalogBundleDirs, resolveV3BundleContext } from "../src/catalog/layout.ts";
import { performance } from "node:perf_hooks";
import { fileURLToPath } from "node:url";

const ROOT: string = fileURLToPath(new URL("..", import.meta.url));
const DIST_ZERO: string = join(ROOT, "dist", "zero");
const CATALOG_DIR: string = join(ROOT, "catalog");
const OCEAN_WASM_PATH: string = join(ROOT, "examples", "ocean-wasm", "ocean.wasm");
const ZGREP_WASM_HEX_PATH: string = join(
  ROOT,
  "test",
  "experimental",
  "fixtures",
  "prove",
  "0grep-wasm.hex",
);
const SUM_LEAF_X64: string =
  "31 c0 48 85 f6 74 11 31 d2 0f b6 0c 17 48 01 c8 48 ff c2 48 39 f2 72 f1 c3";
const SUM_LEAF_BYTES: Buffer = Buffer.from(SUM_LEAF_X64.replace(/\s+/g, ""), "hex");

/** Catalog bundles pinned as audited L2 exceptions in `test/safe-default-phase3-catalog.test.ts`. */
const AUDITED_CATALOG_EXCEPTIONS: ReadonlySet<string> = new Set([
  "core/fmt_u64_hex@0.0.0/x86_64",
  "geom/bvh_build_sah@0.0.1/x86_64",
]);

const MULTI_RANGE_CATALOG_BUNDLES: readonly string[] = [
  "core/memchr@0.0.0/x86_64",
  "core/fnv1a_64@0.0.0/x86_64",
  "core/adler32@0.0.0/x86_64",
  "core/strlen@0.0.0/x86_64",
];

type SuiteMode = "default" | "full";
type RuntimeMode = "node" | "strict" | "both";
type RuntimeName = "node" | "strict";

type WorkloadSpec =
  | { kind: "single"; name: string; args: readonly string[] }
  | { kind: "batch"; name: string; invocations: readonly (readonly string[])[] };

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
  suite: SuiteMode;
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
    suite: "default",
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
    if (arg === "--suite" || arg.startsWith("--suite=")) {
      const val = take();
      if (val !== "default" && val !== "full") return null;
      opts.suite = val;
    } else if (arg === "--runtime" || arg.startsWith("--runtime=")) {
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

function runOneInvocation(
  name: string,
  runtime: RuntimeName,
  args: readonly string[],
  phase: "warmup" | "run",
  env: NodeJS.ProcessEnv,
): void {
  const { file, argv } = commandFor(runtime, args);
  const res = spawnSync(file, argv, { cwd: ROOT, encoding: "utf8", timeout: 30_000, env });
  if (res.status !== 0) {
    throw new Error(
      `${phase} failed for ${name} (${runtime}): exit ${String(res.status)} ${res.stdout ?? ""}${res.stderr ?? ""}`,
    );
  }
}

function measureWorkload(
  spec: WorkloadSpec,
  runtime: RuntimeName,
  warmup: number,
  iterations: number,
  env: NodeJS.ProcessEnv,
): WorkloadStats {
  const invocations: readonly (readonly string[])[] =
    spec.kind === "single" ? [spec.args] : spec.invocations;

  for (let i = 0; i < warmup; i++) {
    for (const args of invocations) {
      runOneInvocation(spec.name, runtime, args, "warmup", env);
    }
  }
  const samples: number[] = [];
  for (let i = 0; i < iterations; i++) {
    const start = performance.now();
    for (const args of invocations) {
      runOneInvocation(spec.name, runtime, args, "run", env);
    }
    const elapsed = performance.now() - start;
    samples.push(roundMs(elapsed));
  }
  const sorted = [...samples].sort((a, b) => a - b);
  return {
    workload: spec.name,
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

function parseSimpleHexBytes(hexText: string): Buffer {
  const bytes: number[] = [];
  for (const rawLine of hexText.split(/\r?\n/)) {
    const noSemi = rawLine.split(";", 1)[0] ?? "";
    const noHash = (noSemi.split("#", 1)[0] ?? "").trim();
    if (noHash.length === 0) continue;
    const colon = noHash.indexOf(":");
    const body = (colon >= 0 ? noHash.slice(colon + 1) : noHash).replace(/\s+/g, "");
    for (let i = 0; i < body.length; i += 2) {
      bytes.push(Number.parseInt(body.slice(i, i + 2), 16));
    }
  }
  return Buffer.from(bytes);
}

function setupMultiRangeElfProject(projectDir: string, env: NodeJS.ProcessEnv): void {
  const setup = spawnSync(
    process.execPath,
    ["src/cli.ts", "create", projectDir, "--template", "elf64-pie-simd"],
    { cwd: ROOT, encoding: "utf8", timeout: 30_000, env },
  );
  if (setup.status !== 0) {
    throw new Error("failed to scaffold multi-range ELF project: " + (setup.stderr ?? ""));
  }

  const pjsonPath = join(projectDir, "project.json");
  const pjson = JSON.parse(readFileSync(pjsonPath, "utf8")) as Record<string, unknown>;
  const appPath = join(projectDir, "app");
  const app = Buffer.from(readFileSync(appPath));
  // Standalone multi-range fixture verified via `--full` without store receipts.
  rmSync(join(projectDir, ".zerolang"), { recursive: true, force: true });

  const ranges: Record<string, unknown>[] = [];
  for (let i = 0; i < 8; i++) {
    const off = 0x1100 + i * 256;
    app.fill(0xcc, off, off + 256);
    SUM_LEAF_BYTES.copy(app, off);
    ranges.push({
      range_id: i === 0 ? "leaf_main" : "leaf_helper_" + String(i),
      file_offset: off,
      capacity: 256,
      used_length: SUM_LEAF_BYTES.length,
      allowed_edges: [],
    });
  }

  const catalogRanges: Record<string, unknown>[] = [];
  for (let i = 0; i < MULTI_RANGE_CATALOG_BUNDLES.length; i++) {
    const rel = MULTI_RANGE_CATALOG_BUNDLES[i] as string;
    const bundleDir = join(CATALOG_DIR, rel);
    const v3Ctx = resolveV3BundleContext(bundleDir);
    let id = "";
    let version = "";
    let bundleDigest = "";
    let contract: { verification_mode: string; memory: { side_effect_class: string } };
    let codePath = "";
    if (v3Ctx !== null) {
      const mRaw = JSON.parse(readFileSync(v3Ctx.manifestPath, "utf8")) as {
        version: string;
        arches: Record<string, {
          id: string;
          bundle_digest: string;
          contract: { verification_mode: string; memory: { side_effect_class: string } };
        }>;
      };
      const entry = mRaw.arches[v3Ctx.archKey]!;
      id = entry.id;
      version = mRaw.version;
      bundleDigest = entry.bundle_digest;
      contract = entry.contract;
      codePath = join(bundleDir, "code.hex");
    } else {
      const manifest = JSON.parse(readFileSync(join(bundleDir, "manifest.json"), "utf8")) as {
        id: string;
        version: string;
        bundle_digest: string;
        files: Record<string, string>;
      };
      id = manifest.id;
      version = manifest.version;
      bundleDigest = manifest.bundle_digest;
      contract = JSON.parse(readFileSync(join(bundleDir, "contract.json"), "utf8")) as {
        verification_mode: string;
        memory: { side_effect_class: string };
      };
      const hexRel = Object.keys(manifest.files).find((f) => f.endsWith(".hex"));
      if (hexRel === undefined) {
        throw new Error("missing .hex file in catalog bundle " + rel);
      }
      codePath = join(bundleDir, hexRel);
    }
    const code = parseSimpleHexBytes(readFileSync(codePath, "utf8"));
    const off = 0x1900 + i * 256;
    app.fill(0xcc, off, off + 256);
    code.copy(app, off);
    const rangeId = "cat_" + String(i);
    ranges.push({
      range_id: rangeId,
      file_offset: off,
      capacity: 256,
      used_length: code.length,
      allowed_edges: [],
      catalog: {
        id,
        version,
        bundle_digest: bundleDigest,
      },
    });
    catalogRanges.push({
      range_id: rangeId,
      file_offset: off,
      capacity: 256,
      used_length: code.length,
      verification_mode: contract.verification_mode,
      side_effect_class: contract.memory.side_effect_class,
    });
  }

  pjson["ranges"] = ranges;
  pjson["catalog_ranges"] = catalogRanges;
  writeFileSync(appPath, app);
  writeFileSync(pjsonPath, JSON.stringify(pjson, null, 2) + "\n", "utf8");
}

function discoverPassingCatalogBundles(): string[] {
  const all = discoverCatalogBundleDirs(CATALOG_DIR).map((b) => b.absDir).sort();

  const passing: string[] = [];
  const skipped = new Set<string>();
  for (const abs of all) {
    const rel = relative(CATALOG_DIR, abs).replaceAll("\\", "/");
    if (AUDITED_CATALOG_EXCEPTIONS.has(rel)) {
      skipped.add(rel);
      continue;
    }
    passing.push(abs);
  }
  for (const exc of AUDITED_CATALOG_EXCEPTIONS) {
    if (!skipped.has(exc)) {
      throw new Error("audited catalog exception missing from catalog/: " + exc);
    }
  }
  if (passing.length === 0) {
    throw new Error("no passing catalog bundles discovered under " + CATALOG_DIR);
  }
  return passing;
}

function plannedWorkloadNames(suite: SuiteMode): readonly string[] {
  const base = ["cold-version", "verify-leaf-sum", "verify-project-pie"];
  if (suite === "default") return base;
  return [
    ...base,
    "verify-project-multi-range-elf",
    "verify-ocean-wasm",
    "verify-0grep-wasm",
    "verify-catalog-all",
  ];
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
          "usage: node bench/hex-regression-check.ts [--suite default|full] [--runtime node|strict|both] [--iterations N] [--warmup N] [--baseline PATH] [--write-baseline PATH] [--max-slowdown FACTOR]",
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

  // The baseline is the preregistered gate, so it decides which workloads this run must
  // measure before any fixture setup or iteration is spent: a baseline that does not cover a
  // workload, or records one this run would skip, fails the run instead of reporting success.
  const plannedNames = plannedWorkloadNames(opts.suite);
  const planned: { workload: string; runtime: RuntimeName }[] = [];
  for (const rt of runtimes) {
    for (const name of plannedNames) {
      planned.push({ workload: name, runtime: rt });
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

    const specs: WorkloadSpec[] = [
      { kind: "single", name: "cold-version", args: ["--version", "--json"] },
      { kind: "single", name: "verify-leaf-sum", args: ["verify-leaf", "--hex", SUM_LEAF_X64] },
      { kind: "single", name: "verify-project-pie", args: ["verify", "--project", projectDir, "--full"] },
    ];

    if (opts.suite === "full") {
      const multiElfDir = join(tempRoot, "multi-elf-proj");
      setupMultiRangeElfProject(multiElfDir, env);

      const zgrepWasmPath = join(tempRoot, "0grep-wasm.wasm");
      const packWasm = spawnSync(
        process.execPath,
        ["src/cli.ts", "pack", "--file", ZGREP_WASM_HEX_PATH, "--out", zgrepWasmPath],
        { cwd: ROOT, encoding: "utf8", timeout: 30_000, env },
      );
      if (packWasm.status !== 0) {
        throw new Error("failed to pack 0grep-wasm fixture: " + (packWasm.stderr ?? ""));
      }

      const catalogBundles = discoverPassingCatalogBundles();
      specs.push(
        {
          kind: "single",
          name: "verify-project-multi-range-elf",
          args: ["verify", "--project", multiElfDir, "--full"],
        },
        {
          kind: "single",
          name: "verify-ocean-wasm",
          args: ["verify-wasm-leaf", "--wasm", OCEAN_WASM_PATH, "--target", "wasm32-browser", "--json"],
        },
        {
          kind: "single",
          name: "verify-0grep-wasm",
          args: ["verify-wasm-leaf", "--wasm", zgrepWasmPath, "--target", "wasm32-browser", "--json"],
        },
        {
          kind: "batch",
          name: "verify-catalog-all",
          invocations: catalogBundles.map((dir) => {
            const args = ["catalog", "verify", "--dir", dir, "--json"];
            try {
              const v3Ctx = resolveV3BundleContext(dir);
              let wasmFeatures: string[] | undefined;
              if (v3Ctx !== null) {
                const m = JSON.parse(readFileSync(v3Ctx.manifestPath, "utf8")) as {
                  arches: Record<string, { contract?: { wasm_features?: string[] } }>;
                };
                wasmFeatures = m.arches[v3Ctx.archKey]?.contract?.wasm_features;
              } else {
                const raw = JSON.parse(readFileSync(join(dir, "contract.json"), "utf8")) as {
                  wasm_features?: string[];
                };
                wasmFeatures = raw.wasm_features;
              }
              if (Array.isArray(wasmFeatures) && wasmFeatures.length > 0) {
                args.push("--wasm-features", wasmFeatures.join(","));
              }
            } catch {
              // Ignore bundles without readable contract
            }
            return args;
          }),
        },
      );
    }

    const workloads: WorkloadStats[] = [];
    for (const rt of runtimes) {
      for (const spec of specs) {
        workloads.push(measureWorkload(spec, rt, opts.warmup, opts.iterations, env));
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
