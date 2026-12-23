/**
 * Focused Speed step 4 tests for:
 *  1. `isPersistentZ3Safe` AST validation (positive + fail-closed command/option injection rejection).
 *  2. Multi-core `--jobs <n>` worker pool: LPT longest-first scheduling, sibling cancellation on
 *     first REFUTED/VACUOUS, parallel `qfParts`, and deterministic result/evidence ordering.
 *  3. Live Z3 5.4.1 persistent worker pool vs fresh-process equivalence across 10 randomized
 *     query orderings, sort-colliding symbol names, injected timeouts, and error recovery.
 *  4. Live CLI `--jobs 1` vs `--jobs 4` vs `--no-persistent-z3` parity (supporting `ZERO_BIN`).
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { join, resolve } from "node:path";
import { test } from "node:test";

import {
  computeQuerySetDigest,
  isPersistentZ3Safe,
  PersistentZ3Pool,
  solveVcBatchWithEvidenceAsync,
  startSmt2Async,
  type ActiveSolver,
  type AsyncQueryStarter,
  type AsyncSolverHandle,
  type SmtCheckResult,
  type SolvedQueryRecord,
  type VcSolveInput,
} from "../../src/experimental/prove/index.ts";
import { ROOT } from "../harness.ts";

const FIXTURES = join(ROOT, "test/experimental/fixtures/prove");
const HAS_Z3 = spawnSync("z3", ["--version"], { encoding: "utf8" }).status === 0;
const REQUIRE_Z3 = process.env["ZERO_REQUIRE_Z3"] === "1";

function sha256Smt(s: string): string {
  return "sha256:" + createHash("sha256").update(s, "utf8").digest("hex");
}

function runZeroCli(args: readonly string[], timeoutMs = 60_000) {
  const zeroBin = process.env["ZERO_BIN"];
  if (zeroBin !== undefined && zeroBin.length > 0) {
    return spawnSync(resolve(ROOT, zeroBin), args, { cwd: ROOT, encoding: "utf8", timeout: timeoutMs });
  }
  return spawnSync(process.execPath, ["src/cli.ts", ...args], { cwd: ROOT, encoding: "utf8", timeout: timeoutMs });
}

test("isPersistentZ3Safe accepts clean single-check-sat queries and fails closed on injection/tampering", () => {
  const cleanBv = [
    "(set-logic QF_BV)",
    "(set-option :produce-models false)",
    "(declare-const x (_ BitVec 64))",
    "(assert (not (= (bvadd x #x0000000000000000) x)))",
    "(check-sat)",
  ].join("\n");
  assert.equal(isPersistentZ3Safe(cleanBv), true);

  const cleanAufbv = [
    "(set-logic AUFBV)",
    "(set-option :produce-models false)",
    "(declare-fun f ((_ BitVec 64)) (_ BitVec 64))",
    "(assert (forall ((i (_ BitVec 64))) (= (f i) (f i))))",
    "(check-sat)",
  ].join("\n");
  assert.equal(isPersistentZ3Safe(cleanAufbv), true);

  const rejected: { name: string; smt: string }[] = [
    { name: "echo_injection", smt: "(set-logic QF_BV)\n(echo \"unsat\")\n(check-sat)" },
    { name: "exit_command", smt: "(set-logic QF_BV)\n(exit)\n(check-sat)" },
    { name: "reset_command", smt: "(set-logic QF_BV)\n(reset)\n(check-sat)" },
    { name: "push_command", smt: "(set-logic QF_BV)\n(push 1)\n(check-sat)" },
    { name: "get_model", smt: "(set-logic QF_BV)\n(check-sat)\n(get-model)" },
    { name: "timeout_option", smt: "(set-logic QF_BV)\n(set-option :timeout 999999)\n(check-sat)" },
    { name: "rlimit_option", smt: "(set-logic QF_BV)\n(set-option :rlimit 0)\n(check-sat)" },
    { name: "print_success", smt: "(set-logic QF_BV)\n(set-option :print-success true)\n(check-sat)" },
    { name: "produce_models_true", smt: "(set-logic QF_BV)\n(set-option :produce-models true)\n(check-sat)" },
    { name: "two_check_sats", smt: "(set-logic QF_BV)\n(check-sat)\n(check-sat)" },
    { name: "no_check_sat", smt: "(set-logic QF_BV)\n(assert true)" },
    { name: "trailing_assert", smt: "(set-logic QF_BV)\n(check-sat)\n(assert true)" },
    { name: "malformed_sexpr", smt: "(set-logic QF_BV\n(check-sat)" },
  ];
  for (const r of rejected) {
    assert.equal(isPersistentZ3Safe(r.smt), false, `${r.name} must be rejected by isPersistentZ3Safe`);
  }
});

test("parallel worker pool (--jobs): LPT scheduling, deterministic order, sibling cancellation, and parallel qfParts", async () => {
  const mkSmt = (tag: string, padLen: number) =>
    `(set-logic QF_BV)\n; ${tag} ${"p".repeat(padLen)}\n(declare-const x (_ BitVec 8))\n(assert (= x x))\n(check-sat)`;

  const vcs: VcSolveInput[] = [
    { name: "vc_non_vacuity", kind: "non_vacuity", smt2: mkSmt("nv", 5), sha256: sha256Smt("nv") },
    { name: "vc_small", kind: "proof", smt2: mkSmt("small", 10), sha256: sha256Smt("small") },
    { name: "vc_large", kind: "proof", smt2: mkSmt("large", 400), sha256: sha256Smt("large") },
    { name: "vc_medium", kind: "proof", smt2: mkSmt("med", 150), sha256: sha256Smt("med") },
  ];

  // 1. LPT start order + deterministic output & evidence digest parity (--jobs 1 vs --jobs 4)
  const startedOrder: string[] = [];
  const makeMockStarter = (delays: Record<string, number>, recordStarts: boolean): AsyncQueryStarter => {
    return (solver: ActiveSolver, smt2: string): AsyncSolverHandle => {
      const m = /; (\w+) /.exec(smt2);
      const tag = m !== null ? (m[1] as string) : "unknown";
      if (recordStarts) startedOrder.push(tag);
      const delay = delays[tag] ?? 5;
      let timer: ReturnType<typeof setTimeout> | null = null;
      let resolveFn: ((r: SmtCheckResult) => void) | null = null;
      const promise = new Promise<SmtCheckResult>((resolve) => {
        resolveFn = resolve;
        timer = setTimeout(() => {
          timer = null;
          resolve({
            status: tag === "nv" ? "sat" : "unsat",
            ms: delay,
            detail: tag === "nv" ? "sat" : "unsat",
          });
        }, delay);
      });
      return {
        solver,
        promise,
        cancel: () => {
          if (timer !== null) {
            clearTimeout(timer);
            timer = null;
            resolveFn?.({ status: "timeout", ms: 0, detail: "cancelled" });
          }
        },
      };
    };
  };

  const sink1: SolvedQueryRecord[] = [];
  const res1 = await solveVcBatchWithEvidenceAsync({
    solver: "z3",
    jobs: 1,
    disableLiaFastpath: true,
    vcs,
    timeoutMs: 5_000,
    evidenceSink: sink1,
    startQuery: makeMockStarter({ nv: 2, small: 2, large: 25, med: 10 }, false),
  });

  const sink4: SolvedQueryRecord[] = [];
  const res4 = await solveVcBatchWithEvidenceAsync({
    solver: "z3",
    jobs: 4,
    disableLiaFastpath: true,
    vcs,
    timeoutMs: 5_000,
    evidenceSink: sink4,
    startQuery: makeMockStarter({ nv: 2, small: 2, large: 25, med: 10 }, true),
  });

  assert.equal(res1.verdict, "PROVED");
  assert.equal(res4.verdict, "PROVED");
  // LPT order: non_vacuity first, then large -> med -> small
  assert.deepEqual(startedOrder, ["nv", "large", "med", "small"]);
  // Output VC order and evidence digest are 100% deterministic and identical across --jobs 1 and --jobs 4
  assert.deepEqual(
    res4.vcResults.map((v) => v.name),
    res1.vcResults.map((v) => v.name),
  );
  assert.equal(computeQuerySetDigest(sink4), computeQuerySetDigest(sink1));

  // 2. Early cancellation: first REFUTED cancels slow sibling VCs immediately
  let siblingCancelled = 0;
  const cancelStarter: AsyncQueryStarter = (solver: ActiveSolver, smt2: string): AsyncSolverHandle => {
    const m = /; (\w+) /.exec(smt2);
    const tag = m !== null ? (m[1] as string) : "unknown";
    let timer: ReturnType<typeof setTimeout> | null = null;
    let resolveFn: ((r: SmtCheckResult) => void) | null = null;
    const promise = new Promise<SmtCheckResult>((resolve) => {
      resolveFn = resolve;
      const delay = tag === "med" ? 15 : tag === "nv" ? 5 : 4_000;
      timer = setTimeout(() => {
        timer = null;
        if (tag === "nv") resolve({ status: "sat", ms: delay, detail: "sat" });
        else if (tag === "med") resolve({ status: "sat", ms: delay, detail: "sat" });
        else resolve({ status: "unsat", ms: delay, detail: "unsat" });
      }, delay);
    });
    return {
      solver,
      promise,
      cancel: () => {
        if (timer !== null) {
          clearTimeout(timer);
          timer = null;
          siblingCancelled += 1;
          resolveFn?.({ status: "timeout", ms: 0, detail: "cancelled" });
        }
      },
    };
  };

  const t0 = Date.now();
  const resCancel = await solveVcBatchWithEvidenceAsync({
    solver: "z3",
    jobs: 4,
    disableLiaFastpath: true,
    vcs,
    timeoutMs: 5_000,
    evidenceSink: [],
    startQuery: cancelStarter,
  });
  const cancelElapsed = Date.now() - t0;
  assert.equal(resCancel.verdict, "REFUTED");
  assert.ok(siblingCancelled >= 1, `expected slow sibling VCs to be cancelled, got ${String(siblingCancelled)}`);
  assert.ok(cancelElapsed < 1_000, `early cancellation should finish fast, took ${String(cancelElapsed)}ms`);

  // 2b. PR #702 review regression (PRRT_kwDOSejWrM7HRFmF):
  // A fast failing proof VC MUST NOT cancel a slower `non_vacuity` check or mask `VACUOUS`.
  let proofRanOnVacuous = false;
  const vacuousRaceStarter: AsyncQueryStarter = (solver: ActiveSolver, smt2: string): AsyncSolverHandle => {
    const m = /; (\w+) /.exec(smt2);
    const tag = m !== null ? (m[1] as string) : "unknown";
    if (tag !== "nv") proofRanOnVacuous = true;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let resolveFn: ((r: SmtCheckResult) => void) | null = null;
    const promise = new Promise<SmtCheckResult>((resolve) => {
      resolveFn = resolve;
      const delay = tag === "nv" ? 40 : 5;
      timer = setTimeout(() => {
        timer = null;
        if (tag === "nv") resolve({ status: "unsat", ms: delay, detail: "unsat" });
        else resolve({ status: "sat", ms: delay, detail: "sat" });
      }, delay);
    });
    return {
      solver,
      promise,
      cancel: () => {
        if (timer !== null) {
          clearTimeout(timer);
          timer = null;
          resolveFn?.({ status: "timeout", ms: 0, detail: "cancelled" });
        }
      },
    };
  };
  const resVac = await solveVcBatchWithEvidenceAsync({
    solver: "z3",
    jobs: 4,
    disableLiaFastpath: true,
    vcs,
    timeoutMs: 5_000,
    evidenceSink: [],
    startQuery: vacuousRaceStarter,
  });
  assert.equal(resVac.verdict, "VACUOUS", "vacuous spec must never be masked as REFUTED or UNKNOWN under --jobs > 1");
  assert.equal(proofRanOnVacuous, false, "proof VCs must not start before non_vacuity passes");

  // 3. Parallel qfParts within a single VC: concurrent solving + deterministic part order + sibling cancel on sat
  const partOrig = [
    "(set-logic QF_BV)",
    "(declare-const x (_ BitVec 8))",
    "(assert (not (and (= x x) (= (bvadd x #x00) x) (= (bvsub x #x00) x) (= (bvor x #x00) x))))",
    "(check-sat)",
  ].join("\n");
  const mkPart = (eq: string) => `(set-logic QF_BV)\n(declare-const x (_ BitVec 8))\n(assert (not ${eq}))\n(check-sat)`;
  const parts = [
    mkPart("(= x x)"),
    mkPart("(= (bvadd x #x00) x)"),
    mkPart("(= (bvsub x #x00) x)"),
    mkPart("(= (bvor x #x00) x)"),
  ];
  let maxInFlight = 0;
  let inFlight = 0;
  const partStarter: AsyncQueryStarter = (solver: ActiveSolver): AsyncSolverHandle => {
    inFlight += 1;
    if (inFlight > maxInFlight) maxInFlight = inFlight;
    let timer: ReturnType<typeof setTimeout> | null = null;
    let resolveFn: ((r: SmtCheckResult) => void) | null = null;
    const promise = new Promise<SmtCheckResult>((resolve) => {
      resolveFn = resolve;
      timer = setTimeout(() => {
        timer = null;
        inFlight -= 1;
        resolve({ status: "unsat", ms: 20, detail: "unsat" });
      }, 20);
    });
    return {
      solver,
      promise,
      cancel: () => {
        if (timer !== null) {
          clearTimeout(timer);
          timer = null;
          inFlight -= 1;
          resolveFn?.({ status: "timeout", ms: 0, detail: "cancelled" });
        }
      },
    };
  };

  const partSink: SolvedQueryRecord[] = [];
  const resParts = await solveVcBatchWithEvidenceAsync({
    solver: "z3",
    jobs: 4,
    disableLiaFastpath: true,
    vcs: [{ name: "vc_multi_part", kind: "proof", smt2: partOrig, qfParts: parts, sha256: sha256Smt(partOrig) }],
    timeoutMs: 5_000,
    evidenceSink: partSink,
    startQuery: partStarter,
  });
  assert.equal(resParts.verdict, "PROVED");
  assert.ok(maxInFlight >= 2, `expected parallel qfParts concurrency >= 2, got ${String(maxInFlight)}`);
  assert.deepEqual(
    partSink.map((q) => q.part_index),
    [0, 1, 2, 3],
  );
});

test("live Z3 persistent worker pool matches fresh processes across 10 randomized orderings and forced timeouts", { skip: !HAS_Z3 && !REQUIRE_Z3 }, async () => {
  if (!HAS_Z3) assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is missing");

  // Mix of QF_BV, QF_AUFLIA, AUFBV, sat, unsat, and colliding symbol name `x` with different sorts
  const corpus: { id: string; smt2: string; expected: "sat" | "unsat" }[] = [
    {
      id: "bv8_unsat",
      smt2: "(set-logic QF_BV)\n(set-option :produce-models false)\n(declare-const x (_ BitVec 8))\n(assert (not (= (bvadd x #x00) x)))\n(check-sat)",
      expected: "unsat",
    },
    {
      id: "int_sat",
      smt2: "(set-logic QF_AUFLIA)\n(set-option :produce-models false)\n(declare-const x Int)\n(assert (= (+ x 3) 10))\n(check-sat)",
      expected: "sat",
    },
    {
      id: "bv64_sat",
      smt2: "(set-logic QF_BV)\n(set-option :produce-models false)\n(declare-const x (_ BitVec 64))\n(assert (bvult x #x0000000000000005))\n(assert (bvugt x #x0000000000000002))\n(check-sat)",
      expected: "sat",
    },
    {
      id: "lia_unsat",
      smt2: "(set-logic QF_AUFLIA)\n(set-option :produce-models false)\n(declare-const x Int)\n(assert (>= x 0))\n(assert (< x 0))\n(check-sat)",
      expected: "unsat",
    },
    {
      id: "aufbv_unsat",
      smt2: "(set-logic AUFBV)\n(set-option :produce-models false)\n(declare-const x (_ BitVec 64))\n(declare-const m (Array (_ BitVec 64) (_ BitVec 8)))\n(assert (not (= (select (store m x #x2a) x) #x2a)))\n(check-sat)",
      expected: "unsat",
    },
    {
      id: "bool_sat",
      smt2: "(set-logic QF_BV)\n(set-option :produce-models false)\n(declare-const x Bool)\n(assert x)\n(check-sat)",
      expected: "sat",
    },
  ];

  // Baseline verdicts from fresh one-shot processes
  const freshExpected = new Map<string, string>();
  for (const item of corpus) {
    const r = await startSmt2Async("z3", item.smt2, 5_000).promise;
    assert.equal(r.status, item.expected, `fresh z3 mismatch on ${item.id}: ${r.detail}`);
    freshExpected.set(item.id, r.status);
  }

  // Deterministic PRNG for 10 randomized orderings
  let seed = 0x5eed1234;
  const nextRand = (): number => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return seed;
  };

  const pool = new PersistentZ3Pool(1);
  try {
    const starter = pool.createStarter(startSmt2Async);
    for (let round = 0; round < 10; round++) {
      const shuffled = corpus.slice();
      for (let i = shuffled.length - 1; i > 0; i--) {
        const j = nextRand() % (i + 1);
        const tmp = shuffled[i]!;
        shuffled[i] = shuffled[j]!;
        shuffled[j] = tmp;
      }
      for (const item of shuffled) {
        const r = await starter("z3", item.smt2, 5_000).promise;
        assert.equal(
          r.status,
          freshExpected.get(item.id),
          `round ${String(round)} ${item.id}: persistent z3 disagreed with fresh z3 (${r.status}: ${r.detail})`,
        );
      }
    }
    const midStats = pool.stats();
    assert.equal(midStats.queriesServed, 60);
    assert.equal(midStats.spawns, 1, "60 clean queries on 1 slot should reuse 1 persistent z3 process");
    assert.equal(midStats.respawns, 0);

    // Forced timeout recovery: hard 64-bit multiplication under 30ms timeout MUST respawn worker
    const hardTimeoutSmt = [
      "(set-logic QF_BV)",
      "(set-option :produce-models false)",
      "(declare-const a (_ BitVec 64))",
      "(declare-const b (_ BitVec 64))",
      "(declare-const c (_ BitVec 64))",
      "(assert (= (bvmul a b) #x0123456789abcdef))",
      "(assert (= (bvmul b c) #xfedcba9876543211))",
      "(assert (bvugt a #x0000000000000001))",
      "(assert (bvugt b #x0000000000000001))",
      "(check-sat)",
    ].join("\n");
    const rTo = await starter("z3", hardTimeoutSmt, 30).promise;
    assert.ok(rTo.status === "timeout" || rTo.status === "unknown", `expected timeout/unknown, got ${rTo.status}`);
    assert.equal(pool.stats().respawns, 1, "timed-out persistent z3 worker must be discarded immediately");

    // Error recovery: undeclared symbol triggers Z3 (error ...) -> MUST respawn worker
    const badSmt = "(set-logic QF_BV)\n(assert (= undeclared_sym #x00))\n(check-sat)";
    const rErr = await starter("z3", badSmt, 5_000).promise;
    assert.equal(rErr.status, "error");
    assert.equal(pool.stats().respawns, 2, "errored persistent z3 worker must be discarded immediately");

    // Subsequent clean queries after forced timeout + error MUST still match fresh Z3 exactly
    for (const item of corpus) {
      const rAfter = await starter("z3", item.smt2, 5_000).promise;
      assert.equal(rAfter.status, freshExpected.get(item.id), `post-recovery mismatch on ${item.id}`);
    }
    assert.equal(pool.stats().spawns, 3, "expected 1 initial spawn + 2 clean respawns");

    // PR #702 review regression (PRRT_kwDOSejWrM7HRFmO):
    // Cancelling a persistent worker mid-write on a large payload MUST NOT throw an unhandled
    // stdin EPIPE error, and the slot must recover cleanly on the next query.
    const bigPad = "; " + "x".repeat(512 * 1024) + "\n";
    const bigSmt = `(set-logic QF_BV)\n${bigPad}(declare-const x (_ BitVec 8))\n(assert (= x x))\n(check-sat)`;
    const bigHandle = starter("z3", bigSmt, 5_000);
    bigHandle.cancel();
    const rBig = await bigHandle.promise;
    assert.ok(
      rBig.status === "timeout" || rBig.status === "error",
      `cancelled mid-write query must return timeout/error cleanly, got ${rBig.status}`,
    );
    const rRecover = await starter("z3", corpus[0]!.smt2, 5_000).promise;
    assert.equal(rRecover.status, corpus[0]!.expected, "slot must recover after mid-write cancel");
  } finally {
    pool.close();
  }
});

test("live CLI --jobs 1 vs --jobs 4 vs --no-persistent-z3 parity and flag validation", { skip: !HAS_Z3 && !REQUIRE_Z3 }, () => {
  if (!HAS_Z3) assert.fail("ZERO_REQUIRE_Z3=1 is set but z3 is missing");

  const baseArgs = [
    "--experimental=prove",
    "prove",
    "--hex",
    join(FIXTURES, "0grep-count_lf_scalar.hex"),
    "--spec",
    join(FIXTURES, "0grep-count_lf_scalar.spec.json"),
    "--hints",
    join(FIXTURES, "0grep-count_lf_scalar.x86_64.proof.json"),
    "--solver",
    "z3",
    "--no-cache",
  ];

  const r1 = runZeroCli([...baseArgs, "--jobs", "1"]);
  assert.equal(r1.status, 0, r1.stderr);
  const j1 = JSON.parse(r1.stdout) as {
    verdict: string;
    vc_set_sha256: string;
    solved_query_set_sha256: string;
    vcs: { name: string; status: string }[];
  };
  assert.equal(j1.verdict, "PROVED");

  const r4 = runZeroCli([...baseArgs, "--jobs", "4"]);
  assert.equal(r4.status, 0, r4.stderr);
  const j4 = JSON.parse(r4.stdout) as typeof j1;
  assert.equal(j4.verdict, "PROVED");
  assert.equal(j4.vc_set_sha256, j1.vc_set_sha256);
  assert.equal(j4.solved_query_set_sha256, j1.solved_query_set_sha256);
  assert.deepEqual(
    j4.vcs.map((v) => `${v.name}:${v.status}`),
    j1.vcs.map((v) => `${v.name}:${v.status}`),
  );

  const rFresh = runZeroCli([...baseArgs, "--jobs", "1", "--no-persistent-z3"]);
  assert.equal(rFresh.status, 0, rFresh.stderr);
  const jFresh = JSON.parse(rFresh.stdout) as typeof j1;
  assert.equal(jFresh.verdict, "PROVED");
  assert.equal(jFresh.solved_query_set_sha256, j1.solved_query_set_sha256);

  // Invalid --jobs values fail closed with exit 2
  const rBad0 = runZeroCli([...baseArgs, "--jobs", "0"]);
  assert.equal(rBad0.status, 2);
  const rBad99 = runZeroCli([...baseArgs, "--jobs", "99"]);
  assert.equal(rBad99.status, 2);
});

test("waveStarter exempts rlimit step-budget queries from wall-clock queue expiration while enforcing it without rlimit", async () => {
  const mkVc = (name: string) => {
    const smt2 = [
      "(set-logic QF_BV)",
      "(declare-const x (_ BitVec 64))",
      "(assert (not (= x x)))",
      "(check-sat)",
    ].join("\n");
    return {
      name,
      kind: "proof" as const,
      smt2,
      sha256: `sha256:${name}`,
      qfParts: [smt2, smt2, smt2],
    };
  };
  const runWithClock = async (rlimit: number | null) => {
    let now = 10_000;
    let dispatched = 0;
    const seenRlimits: (number | null | undefined)[] = [];
    const starter: AsyncQueryStarter = (solver, _smt2, _remMs, rl) => {
      dispatched += 1;
      seenRlimits.push(rl);
      return {
        solver,
        promise: new Promise((resolve) => {
          setTimeout(() => {
            // Advance synthetic wall clock well past the 1_000 ms timeout while siblings wait for a permit.
            now += 5_000;
            resolve({ status: "unsat", ms: 1, detail: "unsat", steps: 7 });
          }, 15);
        }),
        cancel: () => {},
      };
    };
    const out = await solveVcBatchWithEvidenceAsync({
      vcs: [mkVc("vc_a"), mkVc("vc_b")],
      solver: "z3",
      timeoutMs: 1_000,
      rlimit,
      jobs: 2,
      disableLiaFastpath: true,
      evidenceSink: [],
      startQuery: starter,
      nowMs: () => now,
    });
    return { out, dispatched, seenRlimits };
  };

  // With rlimit set, queued queries must NOT expire against wall-clock timeoutMs.
  const withRlimit = await runWithClock(500_000);
  assert.equal(withRlimit.out.verdict, "PROVED");
  assert.equal(withRlimit.dispatched, 6);
  for (const rl of withRlimit.seenRlimits) assert.equal(rl, 500_000);

  // Without rlimit, wall-clock timeoutMs applies and queued queries expire once the clock passes the deadline.
  const withoutRlimit = await runWithClock(null);
  assert.equal(withoutRlimit.out.verdict, "UNKNOWN");
  assert.ok(withoutRlimit.dispatched < 6, `expected queued parts to time out without rlimit, got ${String(withoutRlimit.dispatched)} dispatches`);
});
