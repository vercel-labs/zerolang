/**
 * Tests for deterministic solver step limits (`--rlimit`), Z3/Bitwuzla statistics
 * parsing, and the stability regression gate (`scripts/prove-stability-gate.ts`).
 */
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import {
  allowedMaxStepsFor,
  BASELINE_PATH,
  evaluateStabilitySuite,
  PINNED_BITWUZLA_VERSION,
  PINNED_Z3_VERSION_PREFIX,
  type CaseStabilityMeasurement,
  type StabilityBaseline,
} from "../../scripts/prove-stability-gate.ts";
import {
  MAX_SOLVER_RLIMIT,
  Z3_DETERMINISTIC_ARGV,
  clampSolverRlimit,
  computeProofCacheKey,
  parseBitwuzlaStatsOutput,
  parseZ3StatsOutput,
  resolveSolver,
  sha256Smt,
  solveVcBatchWithEvidence,
  type ProofCacheKeyInputs,
  type SolvedQueryRecord,
} from "../../src/experimental/prove/index.ts";
import { ROOT, runCli } from "../harness.ts";

const FIXTURES = join(ROOT, "test/experimental/fixtures/prove");

test("parseZ3StatsOutput parses valid verdict + :rlimit-count and fails closed on injection", () => {
  const ok = parseZ3StatsOutput(
    "unsat\n(:max-memory 16.84\n :memory 16.84\n :num-allocs 7658\n :rlimit-count 6934\n :total-time 0.01)\n",
  );
  assert.equal(ok.verdict, "unsat");
  assert.equal(ok.steps, 6934);
  assert.equal(ok.unexpected, null);

  const satOk = parseZ3StatsOutput("sat\n(:rlimit-count 2)\n");
  assert.equal(satOk.verdict, "sat");
  assert.equal(satOk.steps, 2);

  const unkOk = parseZ3StatsOutput("unknown\n(:rlimit-count 100)\n");
  assert.equal(unkOk.verdict, "unknown");
  assert.equal(unkOk.steps, 100);

  // Forged extra echo line must fail closed
  const forged = parseZ3StatsOutput("unsat\nunsat\n(:rlimit-count 1)\n");
  assert.equal(forged.verdict, null);
  assert.ok(forged.unexpected !== null);

  // Malformed stats S-expression must fail closed
  const malformed = parseZ3StatsOutput("unsat\n(not-a-keyword 1)\n");
  assert.equal(malformed.verdict, null);
});

test("parseBitwuzlaStatsOutput parses valid verdict + deterministic counters and fails closed on errors", () => {
  const ok = parseBitwuzlaStatsOutput(
    [
      "unsat",
      "parser::smt2::num_assertions: 4",
      "rewriter::num_rewrites: 14",
      "solver::bv::bitblast::cnf::num_clauses: 400",
      "solver::engine::lemmas::total: 10",
      "solving_context::time_solve: 2ms",
    ].join("\n"),
  );
  assert.equal(ok.verdict, "unsat");
  assert.equal(ok.steps, 424);
  assert.equal(ok.unexpected, null);

  const errOut = parseBitwuzlaStatsOutput("unsat\nbitwuzla: unexpected syntax error\n");
  assert.equal(errOut.verdict, null);
});

test("clampSolverRlimit, Z3_DETERMINISTIC_ARGV, and computeProofCacheKey bind rlimit cleanly", () => {
  assert.equal(clampSolverRlimit(0), 1);
  assert.equal(clampSolverRlimit(500_000), 500_000);
  assert.equal(clampSolverRlimit(400_000_000), 400_000_000);
  assert.equal(clampSolverRlimit(9_999_999_999), MAX_SOLVER_RLIMIT);
  assert.ok(Z3_DETERMINISTIC_ARGV.includes("smt.random_seed=0"));
  assert.ok(Z3_DETERMINISTIC_ARGV.includes("sat.random_seed=0"));
  assert.ok(Z3_DETERMINISTIC_ARGV.includes("fp.spacer.random_seed=0"));
  assert.ok(Z3_DETERMINISTIC_ARGV.includes("sat.threads=1"));
  assert.ok(Z3_DETERMINISTIC_ARGV.includes("parallel.enable=false"));

  const base: ProofCacheKeyInputs = {
    target: "linux-x86_64",
    profileId: "zerolang-func-v2",
    proofMode: "full",
    smtOnly: false,
    ctModel: null,
    codeSha256: "sha256:" + "1".repeat(64),
    sliceOffset: 0,
    sliceLength: 16,
    linkedImageSha256: "sha256:" + "2".repeat(64),
    wasmFuncIndex: null,
    specSha256: "sha256:" + "3".repeat(64),
    hintsSha256: null,
    contractSha256: null,
    fragmentExits: [],
    callees: [],
    vcSetSha256: "sha256:" + "4".repeat(64),
    lowering: "x64-ir-v1",
    irSchema: "zerolang-ir-x64-v1",
    solverMode: "single",
    primarySolver: "z3",
    primarySolverVersion: "Z3 version 5.4.1",
    secondarySolver: null,
    secondarySolverVersion: null,
    crosscheckEnabled: false,
    timeoutMs: 15_000,
    rlimit: null,
  };
  const kNull = computeProofCacheKey(base);
  const k1 = computeProofCacheKey({ ...base, rlimit: 1_000_000 });
  const k2 = computeProofCacheKey({ ...base, rlimit: 2_000_000 });
  assert.notEqual(kNull, k1);
  assert.notEqual(k1, k2);
});

test("evaluateStabilitySuite passes on stable measurements and fails on verdict flips or step regressions", () => {
  const baseline: StabilityBaseline = {
    schema: "zerolang-prove-stability-baseline-v1",
    z3_version_prefix: PINNED_Z3_VERSION_PREFIX,
    bitwuzla_version: PINNED_BITWUZLA_VERSION,
    rlimit: 25_000_000,
    cold_runs: 5,
    threshold: {
      max_step_growth_pct: 10,
      min_step_slack: 500,
      justification: "test",
    },
    cases: [
      {
        id: "case-a",
        solver: "z3",
        expected_verdict: "PROVED",
        baseline_steps: 10_000,
        min_observed_steps: 10_000,
        max_observed_steps: 10_000,
        vc_count: 2,
        query_count: 2,
        max_query_steps: 8_000,
        per_vc_steps: { vc_1: 10_000 },
      },
    ],
  };

  assert.equal(allowedMaxStepsFor(10_000, baseline.threshold), 11_000);
  assert.equal(allowedMaxStepsFor(100, baseline.threshold), 600);

  const mkRun = (verdict: string, totalSteps: number | null) => ({
    verdict,
    totalSteps,
    vcCount: 2,
    queryCount: 2,
    maxQuerySteps: totalSteps ?? 0,
    perVcSteps: {},
    elapsedMs: 10,
  });

  // 1. Clean pass
  const passEval = evaluateStabilitySuite(
    [{ id: "case-a", solver: "z3", runs: [mkRun("PROVED", 10_000), mkRun("PROVED", 10_000), mkRun("PROVED", 10_500)] }],
    baseline,
  );
  assert.equal(passEval.ok, true);
  assert.equal(passEval.failures.length, 0);

  // 2. Within-run verdict flip fails
  const flipWithin = evaluateStabilitySuite(
    [{ id: "case-a", solver: "z3", runs: [mkRun("PROVED", 10_000), mkRun("UNKNOWN", 10_000)] }],
    baseline,
  );
  assert.equal(flipWithin.ok, false);
  assert.equal(flipWithin.failures[0]?.code, "verdict-flip-within-runs");

  // 3. Baseline verdict flip fails
  const flipBase = evaluateStabilitySuite(
    [{ id: "case-a", solver: "z3", runs: [mkRun("REFUTED", 10_000), mkRun("REFUTED", 10_000)] }],
    baseline,
  );
  assert.equal(flipBase.ok, false);
  assert.equal(flipBase.failures[0]?.code, "verdict-flip-vs-baseline");

  // 4. Step regression past threshold fails
  const regressed = evaluateStabilitySuite(
    [{ id: "case-a", solver: "z3", runs: [mkRun("PROVED", 11_001), mkRun("PROVED", 11_001)] }],
    baseline,
  );
  assert.equal(regressed.ok, false);
  assert.equal(regressed.failures[0]?.code, "step-count-regression");

  // 5. Missing step count fails
  const missingSteps = evaluateStabilitySuite(
    [{ id: "case-a", solver: "z3", runs: [mkRun("PROVED", null)] }],
    baseline,
  );
  assert.equal(missingSteps.ok, false);
  assert.equal(missingSteps.failures[0]?.code, "missing-step-count");

  // 6. Unexecuted baseline case fails
  const emptyRuns: CaseStabilityMeasurement[] = [];
  const missingCase = evaluateStabilitySuite(emptyRuns, baseline);
  assert.equal(missingCase.ok, false);
  assert.equal(missingCase.failures[0]?.code, "unexecuted-baseline-case");
});

test("committed stability-baseline.json is well-formed and pins Z3 5.4.1 + Bitwuzla 0.11.1", () => {
  const baseline = JSON.parse(readFileSync(BASELINE_PATH, "utf8")) as StabilityBaseline;
  assert.equal(baseline.schema, "zerolang-prove-stability-baseline-v1");
  assert.equal(baseline.z3_version_prefix, PINNED_Z3_VERSION_PREFIX);
  assert.equal(baseline.bitwuzla_version, PINNED_BITWUZLA_VERSION);
  assert.equal(baseline.cold_runs, 5);
  assert.ok(baseline.rlimit >= 1_000_000);
  assert.ok(baseline.cases.length >= 20);
  assert.ok(baseline.threshold.justification.length > 20);
  for (const c of baseline.cases) {
    assert.ok(c.expected_verdict === "PROVED" || c.expected_verdict === "ALL_MATCH", `${c.id}: ${c.expected_verdict}`);
    assert.ok(c.baseline_steps >= 0);
    assert.equal(c.min_observed_steps, c.max_observed_steps, `${c.id} expected 0 within-run jitter`);
  }
});

test("CLI --rlimit flag validates usage and produces deterministic Z3 and Bitwuzla step counts", () => {
  const wordArgs = [
    "--experimental=prove", "prove",
    "--hex", join(FIXTURES, "0grep-is_ascii_word_byte.hex"),
    "--spec", join(FIXTURES, "0grep-is_ascii_word_byte.spec.json"),
    "--hints", join(FIXTURES, "0grep-is_ascii_word_byte.x86_64.proof.json"),
    "--no-cache",
  ];

  // Usage validation (works without solvers)
  for (const bad of ["0", "-5", "abc", String(MAX_SOLVER_RLIMIT + 1)]) {
    const r = runCli([...wordArgs, "--solver", "none", "--rlimit", bad]);
    assert.equal(r.status, 2, `expected exit 2 for --rlimit ${bad}, got ${String(r.status)}`);
  }
  for (const badSeed of ["-1", "abc", "2147483648"]) {
    const r = runCli([...wordArgs, "--solver", "none", "--seed", badSeed]);
    assert.equal(r.status, 2, `expected exit 2 for --seed ${badSeed}, got ${String(r.status)}`);
  }

  const z3 = resolveSolver("z3");
  if (process.env["ZERO_REQUIRE_Z3"] === "1") {
    assert.equal(z3.ok, true, "ZERO_REQUIRE_Z3=1 but z3 not found");
  }
  if (z3.ok) {
    // 1. Sufficient rlimit: PROVED with deterministic steps matching between fresh and persistent Z3
    const fresh1 = runCli([...wordArgs, "--solver", "z3", "--rlimit", "1000000", "--no-persistent-z3", "--jobs", "1"]);
    assert.equal(fresh1.status, 0, fresh1.stdout + fresh1.stderr);
    const j1 = JSON.parse(fresh1.stdout) as {
      verdict: string;
      rlimit: number | null;
      vcs: { name: string; steps?: number }[];
      solved_queries: SolvedQueryRecord[];
    };
    assert.equal(j1.verdict, "PROVED");
    assert.equal(j1.rlimit, 1_000_000);

    // Sync batch with explicit seed must preserve default counterexample extraction on REFUTED VCs.
    const refutableSmt2 = "(set-logic QF_BV)\n(declare-const p_x (_ BitVec 64))\n(assert (= p_x #x000000000000002a))\n(check-sat)\n";
    const ceSink: SolvedQueryRecord[] = [];
    const syncRefuted = solveVcBatchWithEvidence({
      solver: "z3",
      vcs: [{ name: "vc_ce_sync", kind: "proof", smt2: refutableSmt2, sha256: sha256Smt(refutableSmt2) }],
      timeoutMs: 5_000,
      rlimit: 1_000_000,
      seed: 1,
      evidenceSink: ceSink,
    });
    assert.equal(syncRefuted.verdict, "REFUTED");
    assert.ok(syncRefuted.counterexample !== null && syncRefuted.counterexample !== undefined, "sync REFUTED batch must extract default counterexample");
    assert.ok(j1.solved_queries.length > 0);
    for (const q of j1.solved_queries) {
      assert.equal(typeof q.steps, "number", `missing steps on ${q.vc_name}`);
    }

    const persistent = runCli([...wordArgs, "--solver", "z3", "--rlimit", "1000000", "--jobs", "2"]);
    assert.equal(persistent.status, 0, persistent.stdout + persistent.stderr);
    const jp = JSON.parse(persistent.stdout) as {
      verdict: string;
      vcs: { name: string; steps?: number }[];
    };
    assert.equal(jp.verdict, "PROVED");
    assert.deepEqual(
      jp.vcs.map((v) => ({ name: v.name, steps: v.steps })),
      j1.vcs.map((v) => ({ name: v.name, steps: v.steps })),
    );

    // 2. Tiny rlimit: fails closed deterministically with UNKNOWN (rlimit exhausted)
    const tiny = runCli([...wordArgs, "--solver", "z3", "--rlimit", "10", "--no-persistent-z3", "--jobs", "1"]);
    assert.equal(tiny.status, 1);
    const jTiny = JSON.parse(tiny.stdout) as { verdict: string; code: string; vcs: { detail?: string }[] };
    assert.equal(jTiny.verdict, "UNKNOWN");
    assert.equal(jTiny.code, "prove-unknown");
    assert.ok(
      jTiny.vcs.some((v) => typeof v.detail === "string" && v.detail.includes("rlimit")),
      `expected rlimit exhaustion detail, got ${JSON.stringify(jTiny.vcs)}`,
    );
  }

  const bw = resolveSolver("bitwuzla");
  if (process.env["ZERO_REQUIRE_BITWUZLA"] === "1") {
    assert.equal(bw.ok, true, "ZERO_REQUIRE_BITWUZLA=1 but bitwuzla not found");
  }
  if (bw.ok) {
    const b1 = runCli([...wordArgs, "--solver", "bitwuzla", "--rlimit", "1000000", "--jobs", "1"]);
    const b2 = runCli([...wordArgs, "--solver", "bitwuzla", "--rlimit", "1000000", "--jobs", "1"]);
    assert.equal(b1.status, 0, b1.stdout + b1.stderr);
    assert.equal(b2.status, 0, b2.stdout + b2.stderr);
    const jb1 = JSON.parse(b1.stdout) as { verdict: string; vcs: { name: string; status: string; steps?: number }[] };
    const jb2 = JSON.parse(b2.stdout) as { verdict: string; vcs: { name: string; status: string; steps?: number }[] };
    assert.equal(jb1.verdict, "PROVED");
    assert.deepEqual(
      jb1.vcs.map((v) => ({ name: v.name, status: v.status, steps: v.steps })),
      jb2.vcs.map((v) => ({ name: v.name, status: v.status, steps: v.steps })),
    );

    // Tiny rlimit on Bitwuzla must also fail closed when reported steps exceed rlimit
    const bTiny = runCli([...wordArgs, "--solver", "bitwuzla", "--rlimit", "10", "--jobs", "1"]);
    assert.equal(bTiny.status, 1);
    const jbTiny = JSON.parse(bTiny.stdout) as { verdict: string; code: string; vcs: { detail?: string }[] };
    assert.equal(jbTiny.verdict, "UNKNOWN");
    assert.equal(jbTiny.code, "prove-unknown");
    assert.ok(
      jbTiny.vcs.some((v) => typeof v.detail === "string" && v.detail.includes("rlimit")),
      `expected bitwuzla rlimit exceeded detail, got ${JSON.stringify(jbTiny.vcs)}`,
    );
  }
});
