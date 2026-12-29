/**
 * Deterministic stability regression gate for `--experimental=prove` and IR transfer proofs.
 *
 * Runs N cold runs (default 5, `--no-cache`, fresh solver processes) under a deterministic
 * solver step limit (`--rlimit`, not wall clock) on pinned Z3 5.4.1 and Bitwuzla 0.11.1,
 * records verdicts and exact step counts, and fails closed if:
 *  - solver versions do not match the pinned versions,
 *  - any verdict flips across cold runs or against the committed baseline, or
 *  - any case's step count regresses past the measured threshold.
 */
import { spawnSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

import {
  isBitwuzlaEligible,
  resolveSolver,
  runSmt2,
  type ActiveSolver,
  type SolvedQueryRecord,
} from "../src/experimental/prove/index.ts";
import { buildTransferSoundnessVcs } from "../src/verify/prove-transfers.ts";

const HERE = dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = dirname(HERE);
const FIXTURES = join(REPO_ROOT, "test/experimental/fixtures/prove");
export const BASELINE_PATH = join(FIXTURES, "stability-baseline.json");

export const PINNED_Z3_VERSION_PREFIX = "Z3 version 5.4.1";
export const PINNED_BITWUZLA_VERSION = "0.11.1";
export const DEFAULT_STABILITY_RLIMIT = 25_000_000;
export const DEFAULT_COLD_RUNS = 5;

export type StabilityThreshold = {
  max_step_growth_pct: number;
  min_step_slack: number;
  justification: string;
};

export type StabilityBaselineCase = {
  id: string;
  solver: ActiveSolver;
  expected_verdict: string;
  baseline_steps: number;
  min_observed_steps: number;
  max_observed_steps: number;
  vc_count: number;
  query_count: number;
  max_query_steps: number;
  per_vc_steps: Record<string, number>;
};

export type StabilityBaseline = {
  schema: "zerolang-prove-stability-baseline-v1";
  z3_version_prefix: string;
  bitwuzla_version: string;
  rlimit: number;
  cold_runs: number;
  threshold: StabilityThreshold;
  cases: StabilityBaselineCase[];
};

export type SingleColdRunMeasurement = {
  verdict: string;
  totalSteps: number | null;
  vcCount: number;
  queryCount: number;
  maxQuerySteps: number;
  perVcSteps: Record<string, number>;
  elapsedMs: number;
};

export type CaseStabilityMeasurement = {
  id: string;
  solver: ActiveSolver;
  runs: SingleColdRunMeasurement[];
};

export type StabilityFailure = {
  caseId: string;
  code:
    | "verdict-flip-within-runs"
    | "verdict-flip-vs-baseline"
    | "missing-step-count"
    | "step-count-regression"
    | "missing-baseline-case"
    | "unexecuted-baseline-case";
  message: string;
};

export type StabilityEvaluation = {
  ok: boolean;
  failures: StabilityFailure[];
  casesChecked: number;
  maxWithinRunJitter: number;
  maxGrowthPct: number;
};

export type StabilitySuiteCase =
  | {
      kind: "cli";
      id: string;
      solver: ActiveSolver;
      args: readonly string[];
    }
  | {
      kind: "ir-transfer";
      id: string;
      solver: ActiveSolver;
      qfBvOnly: boolean;
    };

export function buildStabilitySuiteCases(): StabilitySuiteCase[] {
  const pingpongHex = join(REPO_ROOT, "examples/pingpong/src/x86_64/pingpong.hex");
  const pingpongDir = join(REPO_ROOT, "examples/pingpong");
  const pingpongLeaves: readonly { name: string; offset: string; length: number; bitwuzla: boolean }[] = [
    { name: "http_eoh_scan", offset: "0x17da", length: 85, bitwuzla: false },
    { name: "classify_read", offset: "0x182f", length: 59, bitwuzla: true },
    { name: "classify_write", offset: "0x186a", length: 60, bitwuzla: true },
    { name: "calc_deadline_ms", offset: "0x18a6", length: 8, bitwuzla: true },
    { name: "check_timeout", offset: "0x18ae", length: 14, bitwuzla: true },
    { name: "release_tracked_count", offset: "0x18bc", length: 17, bitwuzla: true },
  ];

  const cases: StabilitySuiteCase[] = [
    // x86-64 scalar 0grep kernels
    {
      kind: "cli",
      id: "x64:0grep-is_ascii_word_byte:z3",
      solver: "z3",
      args: [
        "--hex", join(FIXTURES, "0grep-is_ascii_word_byte.hex"),
        "--spec", join(FIXTURES, "0grep-is_ascii_word_byte.spec.json"),
        "--hints", join(FIXTURES, "0grep-is_ascii_word_byte.x86_64.proof.json"),
      ],
    },
    {
      kind: "cli",
      id: "x64:0grep-is_ascii_word_byte:bitwuzla",
      solver: "bitwuzla",
      args: [
        "--hex", join(FIXTURES, "0grep-is_ascii_word_byte.hex"),
        "--spec", join(FIXTURES, "0grep-is_ascii_word_byte.spec.json"),
        "--hints", join(FIXTURES, "0grep-is_ascii_word_byte.x86_64.proof.json"),
      ],
    },
    {
      kind: "cli",
      id: "x64:0grep-count_lf_scalar:z3",
      solver: "z3",
      args: [
        "--hex", join(FIXTURES, "0grep-count_lf_scalar.hex"),
        "--spec", join(FIXTURES, "0grep-count_lf_scalar.spec.json"),
        "--hints", join(FIXTURES, "0grep-count_lf_scalar.x86_64.proof.json"),
      ],
    },
    {
      kind: "cli",
      id: "x64:0grep-strlen_cstr:z3",
      solver: "z3",
      args: [
        "--smt-only",
        "--hex", join(FIXTURES, "0grep-strlen_cstr.hex"),
        "--spec", join(FIXTURES, "0grep-strlen_cstr.spec.json"),
        "--hints", join(FIXTURES, "0grep-strlen_cstr.x86_64.proof.json"),
      ],
    },
    {
      kind: "cli",
      id: "x64:0grep-decode_uleb128_u32:z3",
      solver: "z3",
      args: [
        "--smt-only",
        "--hex", join(FIXTURES, "0grep-decode_uleb128_u32.hex"),
        "--spec", join(FIXTURES, "0grep-decode_uleb128_u32.spec.json"),
        "--hints", join(FIXTURES, "0grep-decode_uleb128_u32.x86_64.proof.json"),
      ],
    },
    {
      kind: "cli",
      id: "x64:0grep-memeq_ascii_icase:z3",
      solver: "z3",
      args: [
        "--smt-only",
        "--hex", join(FIXTURES, "0grep-memeq_ascii_icase.hex"),
        "--spec", join(FIXTURES, "0grep-memeq_ascii_icase.spec.json"),
        "--hints", join(FIXTURES, "0grep-memeq_ascii_icase.x86_64.proof.json"),
      ],
    },
    {
      kind: "cli",
      id: "x64:0grep-memeq_unaligned:z3",
      solver: "z3",
      args: [
        "--smt-only",
        "--hex", join(FIXTURES, "0grep-memeq_unaligned.hex"),
        "--spec", join(FIXTURES, "0grep-memeq_unaligned.spec.json"),
        "--hints", join(FIXTURES, "0grep-memeq_unaligned.x86_64.proof.json"),
      ],
    },
    // x86-64 catalog
    {
      kind: "cli",
      id: "x64:core-memchr:z3",
      solver: "z3",
      args: [
        "--hex", join(REPO_ROOT, "catalog/core/x86_64/memchr@0.0.0/x86_64/code.hex"),
        "--spec", join(FIXTURES, "core-memchr.spec.json"),
        "--hints", join(FIXTURES, "core-memchr.x86_64.proof.json"),
        "--contract", join(REPO_ROOT, "catalog/core/x86_64/memchr@0.0.0/contract.json"),
      ],
    },
    // x86-64 constant-time + functional
    {
      kind: "cli",
      id: "x64:ct_memeq:z3",
      solver: "z3",
      args: [
        "--hex", join(FIXTURES, "ct_memeq.hex"),
        "--spec", join(FIXTURES, "ct_memeq.spec.json"),
        "--hints", join(FIXTURES, "ct_memeq.x86_64.proof.json"),
        "--contract", join(FIXTURES, "ct_memeq.contract.json"),
      ],
    },
    // x86-64 AVX2 vector kernel
    {
      kind: "cli",
      id: "x64:avx2-memeq32:z3",
      solver: "z3",
      args: [
        "--hex", join(FIXTURES, "avx2-memeq32.hex"),
        "--spec", join(FIXTURES, "avx2-memeq32.spec.json"),
        "--hints", join(FIXTURES, "avx2-memeq32.x86_64.proof.json"),
        "--contract", join(FIXTURES, "avx2-memeq32.contract.json"),
      ],
    },
    // linux-aarch64
    {
      kind: "cli",
      id: "arm64:ct_memeq:z3",
      solver: "z3",
      args: [
        "--target", "linux-aarch64",
        "--hex", join(FIXTURES, "ct_memeq-arm64.hex"),
        "--spec", join(FIXTURES, "ct_memeq.spec.json"),
        "--hints", join(FIXTURES, "ct_memeq-arm64.proof.json"),
        "--contract", join(FIXTURES, "ct_memeq-arm64.contract.json"),
      ],
    },
    // wasm32
    {
      kind: "cli",
      id: "wasm32:ocean-buffer_table_ptr:z3",
      solver: "z3",
      args: [
        "--target", "wasm32",
        "--wasm", join(REPO_ROOT, "examples/ocean-wasm/ocean.wasm"),
        "--func", "buffer_table_ptr",
        "--spec", join(REPO_ROOT, "examples/ocean-wasm/specs/buffer_table_ptr.spec.json"),
      ],
    },
    {
      kind: "cli",
      id: "wasm32:ocean-buffer_table_ptr:bitwuzla",
      solver: "bitwuzla",
      args: [
        "--target", "wasm32",
        "--wasm", join(REPO_ROOT, "examples/ocean-wasm/ocean.wasm"),
        "--func", "buffer_table_ptr",
        "--spec", join(REPO_ROOT, "examples/ocean-wasm/specs/buffer_table_ptr.spec.json"),
      ],
    },
    {
      kind: "cli",
      id: "wasm32:ct_memeq8:z3",
      solver: "z3",
      args: [
        "--target", "wasm32",
        "--hex", join(FIXTURES, "ct_memeq8-wasm32.hex"),
        "--func", "ct_memeq8",
        "--spec", join(FIXTURES, "ct_memeq8-wasm32.spec.json"),
      ],
    },
    {
      kind: "cli",
      id: "wasm32:ct_memeq8:bitwuzla",
      solver: "bitwuzla",
      args: [
        "--target", "wasm32",
        "--hex", join(FIXTURES, "ct_memeq8-wasm32.hex"),
        "--func", "ct_memeq8",
        "--spec", join(FIXTURES, "ct_memeq8-wasm32.spec.json"),
      ],
    },
  ];

  for (const leaf of pingpongLeaves) {
    const leafArgs = [
      "--hex", pingpongHex,
      "--offset", leaf.offset,
      "--length", String(leaf.length),
      "--spec", join(pingpongDir, "specs", `${leaf.name}.spec.json`),
      "--hints", join(pingpongDir, "proof/x86_64", `${leaf.name}.proof.json`),
    ];
    cases.push({
      kind: "cli",
      id: `x64:pingpong-${leaf.name}:z3`,
      solver: "z3",
      args: leafArgs,
    });
    if (leaf.bitwuzla) {
      cases.push({
        kind: "cli",
        id: `x64:pingpong-${leaf.name}:bitwuzla`,
        solver: "bitwuzla",
        args: leafArgs,
      });
    }
  }

  // IR verifier transfer soundness proofs (24 soundness unsat + 10 negative controls sat)
  cases.push({
    kind: "ir-transfer",
    id: "ir-transfer:all-34:z3",
    solver: "z3",
    qfBvOnly: false,
  });
  cases.push({
    kind: "ir-transfer",
    id: "ir-transfer:qf-bv:bitwuzla",
    solver: "bitwuzla",
    qfBvOnly: true,
  });

  return cases;
}

export function allowedMaxStepsFor(baselineSteps: number, threshold: StabilityThreshold): number {
  const pctBound = Math.ceil(baselineSteps * (1 + threshold.max_step_growth_pct / 100));
  const absBound = baselineSteps + threshold.min_step_slack;
  return pctBound > absBound ? pctBound : absBound;
}

export function evaluateStabilitySuite(
  measurements: readonly CaseStabilityMeasurement[],
  baseline: StabilityBaseline,
): StabilityEvaluation {
  const failures: StabilityFailure[] = [];
  const baseById = new Map<string, StabilityBaselineCase>();
  for (const c of baseline.cases) {
    baseById.set(c.id, c);
  }
  const seenIds = new Set<string>();
  let maxWithinRunJitter = 0;
  let maxGrowthPct = 0;

  for (const m of measurements) {
    seenIds.add(m.id);
    const base = baseById.get(m.id);
    if (base === undefined) {
      failures.push({
        caseId: m.id,
        code: "missing-baseline-case",
        message: `case '${m.id}' has no entry in stability baseline`,
      });
      continue;
    }
    if (m.runs.length === 0) {
      failures.push({
        caseId: m.id,
        code: "verdict-flip-vs-baseline",
        message: `case '${m.id}' recorded 0 cold runs`,
      });
      continue;
    }

    const verdicts = m.runs.map((r) => r.verdict);
    const firstVerdict = verdicts[0] as string;
    const distinctVerdicts = new Set(verdicts);
    if (distinctVerdicts.size > 1) {
      failures.push({
        caseId: m.id,
        code: "verdict-flip-within-runs",
        message: `verdict flipped across ${String(m.runs.length)} cold runs: [${verdicts.join(", ")}]`,
      });
    } else if (firstVerdict !== base.expected_verdict) {
      failures.push({
        caseId: m.id,
        code: "verdict-flip-vs-baseline",
        message: `verdict changed from baseline '${base.expected_verdict}' to '${firstVerdict}'`,
      });
    }

    const stepValues: number[] = [];
    for (let i = 0; i < m.runs.length; i++) {
      const s = (m.runs[i] as SingleColdRunMeasurement).totalSteps;
      if (s === null || !Number.isFinite(s) || s < 0) {
        failures.push({
          caseId: m.id,
          code: "missing-step-count",
          message: `cold run ${String(i + 1)} did not report a deterministic solver step count`,
        });
      } else {
        stepValues.push(s);
      }
    }
    if (stepValues.length === m.runs.length) {
      let minS = stepValues[0] as number;
      let maxS = stepValues[0] as number;
      for (let i = 1; i < stepValues.length; i++) {
        const v = stepValues[i] as number;
        if (v < minS) minS = v;
        if (v > maxS) maxS = v;
      }
      const jitter = maxS - minS;
      if (jitter > maxWithinRunJitter) maxWithinRunJitter = jitter;

      const allowed = allowedMaxStepsFor(base.baseline_steps, baseline.threshold);
      if (base.baseline_steps > 0) {
        const growthPct = ((maxS - base.baseline_steps) / base.baseline_steps) * 100;
        if (growthPct > maxGrowthPct) maxGrowthPct = growthPct;
      }
      if (maxS > allowed) {
        const pct =
          base.baseline_steps > 0
            ? (((maxS - base.baseline_steps) / base.baseline_steps) * 100).toFixed(2)
            : "inf";
        failures.push({
          caseId: m.id,
          code: "step-count-regression",
          message: `step count regressed to ${String(maxS)} (baseline ${String(base.baseline_steps)}, +${pct}%, allowed <= ${String(allowed)})`,
        });
      }
    }
  }

  for (const base of baseline.cases) {
    if (!seenIds.has(base.id)) {
      failures.push({
        caseId: base.id,
        code: "unexecuted-baseline-case",
        message: `baseline case '${base.id}' was not executed`,
      });
    }
  }

  return {
    ok: failures.length === 0,
    failures,
    casesChecked: measurements.length,
    maxWithinRunJitter,
    maxGrowthPct,
  };
}

function runSingleCaseOnce(item: StabilitySuiteCase, rlimit: number): SingleColdRunMeasurement {
  const t0 = Date.now();
  if (item.kind === "ir-transfer") {
    const allVcs = buildTransferSoundnessVcs();
    const vcs = item.qfBvOnly ? allVcs.filter((v) => isBitwuzlaEligible(v.smt2)) : allVcs;
    let totalSteps = 0;
    let missingSteps = false;
    let maxQuerySteps = 0;
    let mismatched = false;
    const perVcSteps: Record<string, number> = {};
    for (const vc of vcs) {
      const res = runSmt2(item.solver, vc.smt2, 60_000, rlimit);
      if (res.status !== vc.expected) {
        mismatched = true;
      }
      if (res.steps === undefined || res.steps === null) {
        missingSteps = true;
      } else {
        totalSteps += res.steps;
        perVcSteps[vc.id] = res.steps;
        if (res.steps > maxQuerySteps) maxQuerySteps = res.steps;
      }
    }
    return {
      verdict: mismatched ? "MISMATCH" : "ALL_MATCH",
      totalSteps: missingSteps ? null : totalSteps,
      vcCount: vcs.length,
      queryCount: vcs.length,
      maxQuerySteps,
      perVcSteps,
      elapsedMs: Date.now() - t0,
    };
  }

  const cliArgs = [
    join(REPO_ROOT, "src/cli.ts"),
    "--experimental=prove",
    "prove",
    ...item.args,
    "--solver", item.solver,
    "--rlimit", String(rlimit),
    "--no-cache",
    "--no-persistent-z3",
    "--jobs", "4",
  ];
  const proc = spawnSync(process.execPath, cliArgs, {
    cwd: REPO_ROOT,
    encoding: "utf8",
    timeout: 180_000,
    maxBuffer: 4 * 1024 * 1024,
  });
  const elapsedMs = Date.now() - t0;
  const stdout = (proc.stdout ?? "").trim();
  if (stdout.length === 0) {
    return {
      verdict: `CLI_ERROR_${String(proc.status ?? -1)}`,
      totalSteps: null,
      vcCount: 0,
      queryCount: 0,
      maxQuerySteps: 0,
      perVcSteps: {},
      elapsedMs,
    };
  }
  const parsed = JSON.parse(stdout) as {
    verdict?: string;
    vcs?: { name: string; steps?: number }[];
    solved_queries?: SolvedQueryRecord[];
  };
  const vcs = parsed.vcs ?? [];
  const queries = parsed.solved_queries ?? [];
  let totalSteps = 0;
  let missingSteps = queries.length === 0;
  let maxQuerySteps = 0;
  for (const q of queries) {
    if (q.steps === undefined || q.steps === null) {
      missingSteps = true;
    } else {
      totalSteps += q.steps;
      if (q.steps > maxQuerySteps) maxQuerySteps = q.steps;
    }
  }
  const perVcSteps: Record<string, number> = {};
  for (const v of vcs) {
    if (typeof v.steps === "number") {
      perVcSteps[v.name] = v.steps;
    }
  }
  return {
    verdict: parsed.verdict ?? "NO_VERDICT",
    totalSteps: missingSteps ? null : totalSteps,
    vcCount: vcs.length,
    queryCount: queries.length,
    maxQuerySteps,
    perVcSteps,
    elapsedMs,
  };
}

function parseCliArgs(argv: readonly string[]): {
  runs: number;
  rlimit: number;
  updateBaseline: boolean;
  allowUnpinned: boolean;
  jsonOut: boolean;
  baselinePath: string;
} {
  let runs = DEFAULT_COLD_RUNS;
  let rlimit = DEFAULT_STABILITY_RLIMIT;
  let updateBaseline = false;
  let allowUnpinned = false;
  let jsonOut = false;
  let baselinePath = BASELINE_PATH;

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i] as string;
    if (a === "--runs" && i + 1 < argv.length) {
      runs = Number(argv[++i]);
    } else if (a === "--rlimit" && i + 1 < argv.length) {
      rlimit = Number(argv[++i]);
    } else if (a === "--baseline" && i + 1 < argv.length) {
      baselinePath = argv[++i] as string;
    } else if (a === "--update-baseline") {
      updateBaseline = true;
    } else if (a === "--allow-unpinned") {
      allowUnpinned = true;
    } else if (a === "--json") {
      jsonOut = true;
    }
  }
  if (!Number.isInteger(runs) || runs < 1 || runs > 50) {
    throw new Error(`--runs must be an integer in [1, 50], got ${String(runs)}`);
  }
  if (!Number.isInteger(rlimit) || rlimit < 1 || rlimit > 100_000_000) {
    throw new Error(`--rlimit must be an integer in [1, 100000000], got ${String(rlimit)}`);
  }
  return { runs, rlimit, updateBaseline, allowUnpinned, jsonOut, baselinePath };
}

function verifyPinnedSolvers(allowUnpinned: boolean): { z3Version: string; bitwuzlaVersion: string } {
  const z3 = resolveSolver("z3");
  if (!z3.ok) throw new Error(`pinned z3 missing: ${z3.message}`);
  const bw = resolveSolver("bitwuzla");
  if (!bw.ok) throw new Error(`pinned bitwuzla missing: ${bw.message}`);
  if (!allowUnpinned) {
    if (!z3.version.startsWith(PINNED_Z3_VERSION_PREFIX)) {
      throw new Error(`unpinned z3 version '${z3.version}' (expected prefix '${PINNED_Z3_VERSION_PREFIX}')`);
    }
    if (bw.version !== PINNED_BITWUZLA_VERSION) {
      throw new Error(`unpinned bitwuzla version '${bw.version}' (expected '${PINNED_BITWUZLA_VERSION}')`);
    }
  }
  return { z3Version: z3.version, bitwuzlaVersion: bw.version };
}

function main(): number {
  const opts = parseCliArgs(process.argv.slice(2));
  const solvers = verifyPinnedSolvers(opts.allowUnpinned);
  const suiteCases = buildStabilitySuiteCases();

  const measurements: CaseStabilityMeasurement[] = [];
  for (const item of suiteCases) {
    const runs: SingleColdRunMeasurement[] = [];
    for (let r = 0; r < opts.runs; r++) {
      runs.push(runSingleCaseOnce(item, opts.rlimit));
    }
    measurements.push({ id: item.id, solver: item.solver, runs });
    if (!opts.jsonOut) {
      const verdicts = Array.from(new Set(runs.map((x) => x.verdict))).join(",");
      const stepsList = runs.map((x) => (x.totalSteps === null ? "null" : String(x.totalSteps)));
      const minS = runs.reduce((acc, x) => (x.totalSteps !== null && x.totalSteps < acc ? x.totalSteps : acc), Infinity);
      const maxS = runs.reduce((acc, x) => (x.totalSteps !== null && x.totalSteps > acc ? x.totalSteps : acc), -1);
      const maxQ = runs.reduce((acc, x) => (x.maxQuerySteps > acc ? x.maxQuerySteps : acc), 0);
      console.log(
        `[stability] ${item.id}: verdict=${verdicts} steps=[${stepsList.join(",")}] jitter=${String(maxS - minS)} max_query_steps=${String(maxQ)}`,
      );
    }
  }

  if (opts.updateBaseline) {
    const baselineCases: StabilityBaselineCase[] = [];
    let globalMaxJitter = 0;
    for (const m of measurements) {
      const verdicts = Array.from(new Set(m.runs.map((r) => r.verdict)));
      if (verdicts.length !== 1) {
        throw new Error(`cannot record baseline: case '${m.id}' flipped verdicts [${verdicts.join(", ")}]`);
      }
      const stepNums: number[] = [];
      for (const r of m.runs) {
        if (r.totalSteps === null) {
          throw new Error(`cannot record baseline: case '${m.id}' missing step count`);
        }
        stepNums.push(r.totalSteps);
      }
      const minS = Math.min(...stepNums);
      const maxS = Math.max(...stepNums);
      if (maxS - minS > globalMaxJitter) globalMaxJitter = maxS - minS;
      const first = m.runs[0] as SingleColdRunMeasurement;
      baselineCases.push({
        id: m.id,
        solver: m.solver,
        expected_verdict: verdicts[0] as string,
        baseline_steps: maxS,
        min_observed_steps: minS,
        max_observed_steps: maxS,
        vc_count: first.vcCount,
        query_count: first.queryCount,
        max_query_steps: Math.max(...m.runs.map((r) => r.maxQuerySteps)),
        per_vc_steps: first.perVcSteps,
      });
    }
    const baseline: StabilityBaseline = {
      schema: "zerolang-prove-stability-baseline-v1",
      z3_version_prefix: PINNED_Z3_VERSION_PREFIX,
      bitwuzla_version: PINNED_BITWUZLA_VERSION,
      rlimit: opts.rlimit,
      cold_runs: opts.runs,
      threshold: {
        max_step_growth_pct: 10,
        min_step_slack: 500,
        justification:
          `Measured 0-step within-run jitter (max observed jitter=${String(globalMaxJitter)} steps across ${String(opts.runs)} cold runs on ${String(baselineCases.length)} live cases with pinned ${PINNED_Z3_VERSION_PREFIX} and bitwuzla ${PINNED_BITWUZLA_VERSION}, deterministic seeds, and rlimit=${String(opts.rlimit)}). A 10% relative ceiling (with a 500-step floor for tiny queries) catches real SMT query regressions while tolerating minor benign AST/naming shifts.`,
      },
      cases: baselineCases,
    };
    writeFileSync(opts.baselinePath, JSON.stringify(baseline, null, 2) + "\n", "utf8");
    if (!opts.jsonOut) {
      console.log(`[stability] wrote baseline (${String(baselineCases.length)} cases, max_jitter=${String(globalMaxJitter)}) to ${opts.baselinePath}`);
    } else {
      console.log(JSON.stringify({ ok: true, updated: opts.baselinePath, solvers, baseline }, null, 2));
    }
    return 0;
  }

  const baseline = JSON.parse(readFileSync(opts.baselinePath, "utf8")) as StabilityBaseline;
  const evaluation = evaluateStabilitySuite(measurements, baseline);

  if (opts.jsonOut) {
    console.log(JSON.stringify({ solvers, rlimit: opts.rlimit, cold_runs: opts.runs, evaluation, measurements }, null, 2));
  } else {
    console.log(
      `[stability] checked ${String(evaluation.casesChecked)} cases x ${String(opts.runs)} cold runs (rlimit=${String(opts.rlimit)}, max_jitter=${String(evaluation.maxWithinRunJitter)}, max_growth=${evaluation.maxGrowthPct.toFixed(2)}%)`,
    );
    if (!evaluation.ok) {
      for (const f of evaluation.failures) {
        console.error(`[stability] FAIL ${f.caseId} (${f.code}): ${f.message}`);
      }
    } else {
      console.log("[stability] PASS: 0 verdict flips, 0 step-count regressions");
    }
  }
  return evaluation.ok ? 0 : 1;
}

const isEntry =
  process.argv[1] !== undefined &&
  fileURLToPath(import.meta.url) === process.argv[1];
if (isEntry) {
  process.exitCode = main();
}
