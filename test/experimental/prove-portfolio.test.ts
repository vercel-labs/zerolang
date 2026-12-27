/**
 * Focused Speed step 1 tests for `--experimental=prove`:
 *   1. `isBitwuzlaEligible` query classifier (QF BV/Array/UF vs quantified / Int / Real).
 *   2. `resolveSolverPlan` fail-closed rules for `portfolio` and `--crosscheck-solver`.
 *   3. Side-by-side `z3` + `bitwuzla` racing (`raceSolversSideBySide`): first decisive
 *      answer wins and cancels the slower solver; non-decisive first exit lets sibling win.
 *   4. Side-by-side `--crosscheck-solver` (`crosscheckSolversSideBySide`): agreement,
 *      fail-closed disagreement (`ERROR` / `prove-solver-disagreement`), companion timeout
 *      refusal, and ineligible quantified tracking.
 *   5. Live `z3` + `bitwuzla` CLI runs (`--solver portfolio`, `--solver bitwuzla`,
 *      `--solver portfolio --crosscheck-solver`) on real routines and mutations.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  computeQuerySetDigest,
  crosscheckSolversSideBySide,
  isBitwuzlaEligible,
  raceSolversSideBySide,
  resolveSolver,
  resolveSolverPlan,
  runSmt2,
  sha256Smt,
  solveVcBatchWithEvidenceAsync,
  type ActiveSolver,
  type AsyncSolverHandle,
  type SmtCheckResult,
  type SolvedQueryRecord,
  type VcSolveInput,
} from "../../src/experimental/prove/index.ts";
import { ROOT } from "../harness.ts";

const FIXTURES = join(ROOT, "test/experimental/fixtures/prove");

function runZero(args: readonly string[]): { status: number; stdout: string; stderr: string } {
  const res = spawnSync(process.execPath, [join(ROOT, "src/cli.ts"), ...args], {
    encoding: "utf8",
    timeout: 60_000,
  });
  return { status: res.status ?? 1, stdout: res.stdout ?? "", stderr: res.stderr ?? "" };
}

function delayedHandle(
  solver: ActiveSolver,
  delayMs: number,
  result: SmtCheckResult,
  cancelledLog: ActiveSolver[],
): AsyncSolverHandle {
  let done = false;
  let resolveFn: (r: SmtCheckResult) => void = () => {};
  let timer: ReturnType<typeof setTimeout> | null = null;
  const promise = new Promise<SmtCheckResult>((resolve) => {
    resolveFn = resolve;
    timer = setTimeout(() => {
      if (!done) {
        done = true;
        resolve(result);
      }
    }, delayMs);
  });
  const cancel = (): void => {
    if (done) return;
    done = true;
    cancelledLog.push(solver);
    if (timer !== null) clearTimeout(timer);
    resolveFn({ status: "timeout", ms: 0, detail: `${solver} cancelled` });
  };
  return { solver, promise, cancel };
}

test("isBitwuzlaEligible classifies QF bit-vector/array/UF vs quantified and Int/Real queries", () => {
  assert.equal(
    isBitwuzlaEligible(
      "(set-option :produce-models false)\n(declare-const a (_ BitVec 64))\n(declare-const m (Array (_ BitVec 64) (_ BitVec 8)))\n(assert (= (select m a) #x0a))\n(check-sat)\n",
    ),
    true,
  );
  assert.equal(
    isBitwuzlaEligible(
      "; forall Int comment\n(declare-const x (_ BitVec 64))\n(assert (= x #x0000000000000001))\n(check-sat)\n",
    ),
    true,
  );
  assert.equal(
    isBitwuzlaEligible(
      "(declare-const n (_ BitVec 64))\n(assert (forall ((k (_ BitVec 64))) (bvult k n)))\n(check-sat)\n",
    ),
    false,
  );
  assert.equal(
    isBitwuzlaEligible("(set-logic QF_AUFLIA)\n(declare-const x Int)\n(assert (> x 0))\n(check-sat)\n"),
    false,
  );
  assert.equal(isBitwuzlaEligible("(unclosed"), false);
});

test("resolveSolverPlan fails closed when solvers are missing and gates side-by-side racing on >= 2 cores", () => {
  const onlyZ3 = (bin: ActiveSolver) => (bin === "z3" ? "Z3 5.4.1" : null);
  const onlyBw = (bin: ActiveSolver) => (bin === "bitwuzla" ? "0.11.1" : null);
  const both = (bin: ActiveSolver) => (bin === "z3" ? "Z3 5.4.1" : "0.11.1");

  const pMissingBw = resolveSolverPlan("portfolio", false, onlyZ3, 4);
  assert.equal(pMissingBw.ok, false);
  if (!pMissingBw.ok) assert.equal(pMissingBw.code, "solver-not-found");

  const pMissingZ3 = resolveSolverPlan("portfolio", false, onlyBw, 4);
  assert.equal(pMissingZ3.ok, false);
  if (!pMissingZ3.ok) assert.equal(pMissingZ3.code, "solver-not-found");

  const ccMissingBw = resolveSolverPlan("z3", true, onlyZ3, 4);
  assert.equal(ccMissingBw.ok, false);
  if (!ccMissingBw.ok) assert.equal(ccMissingBw.code, "solver-not-found");

  // On 4 cores: portfolio and auto both enable side-by-side racing
  const p4 = resolveSolverPlan("portfolio", false, both, 4);
  assert.equal(p4.ok, true);
  if (p4.ok) assert.equal(p4.mode, "portfolio");

  const auto4 = resolveSolverPlan("auto", false, both, 4);
  assert.equal(auto4.ok, true);
  if (auto4.ok) assert.equal(auto4.mode, "portfolio");

  // On 1 core: never race two competing solvers; fall back cleanly to single z3
  const p1 = resolveSolverPlan("portfolio", false, both, 1);
  assert.equal(p1.ok, true);
  if (p1.ok) {
    assert.equal(p1.mode, "single");
    assert.equal(p1.primary, "z3");
  }

  const auto1 = resolveSolverPlan("auto", false, both, 1);
  assert.equal(auto1.ok, true);
  if (auto1.ok) {
    assert.equal(auto1.mode, "single");
    assert.equal(auto1.primary, "z3");
  }
});

test("resolveSolverPlan never probes a solver the plan cannot use (no unpinned PATH bitwuzla under --solver z3)", () => {
  // Record which binaries the plan actually probes/executes. Regression for the security
  // finding that an unpinned `bitwuzla` from PATH was executed during planning even when
  // `--solver z3 --require-trusted-solver` pinned a trusted z3.
  const probed: string[] = [];
  const recordingProbe = (bin: ActiveSolver): string => {
    probed.push(bin);
    return bin === "z3" ? "Z3 5.4.1" : "0.11.1";
  };

  // With explicit z3 (no crosscheck), only z3 is needed — bitwuzla must never be probed/run.
  probed.length = 0;
  const z3Plan = resolveSolverPlan("z3", false, recordingProbe, 4);
  assert.equal(z3Plan.ok, true);
  assert.deepEqual(probed, ["z3"], "--solver z3 must not probe (execute) bitwuzla from PATH");

  // With explicit bitwuzla (no crosscheck), only bitwuzla is needed — z3 must not be probed.
  probed.length = 0;
  const bwPlan = resolveSolverPlan("bitwuzla", false, recordingProbe, 4);
  assert.equal(bwPlan.ok, true);
  assert.deepEqual(probed, ["bitwuzla"], "--solver bitwuzla must not probe (execute) z3 from PATH");

  // Crosscheck and portfolio legitimately need both, so both are probed.
  probed.length = 0;
  resolveSolverPlan("z3", true, recordingProbe, 4);
  assert.deepEqual(probed.slice().sort(), ["bitwuzla", "z3"], "--crosscheck-solver must probe both z3 and bitwuzla");

  probed.length = 0;
  resolveSolverPlan("portfolio", false, recordingProbe, 4);
  assert.deepEqual(probed.slice().sort(), ["bitwuzla", "z3"], "portfolio must probe both z3 and bitwuzla");

  // `auto` still probes both (it falls through to the both-available logic).
  probed.length = 0;
  resolveSolverPlan("auto", false, recordingProbe, 4);
  assert.deepEqual(probed.slice().sort(), ["bitwuzla", "z3"], "auto must probe both z3 and bitwuzla");
});

test("raceSolversSideBySide: first decisive answer wins and immediately cancels slower sibling", async () => {
  const smt = "(declare-const x (_ BitVec 64))\n(assert (not (= x x)))\n(check-sat)\n";

  // 1. bitwuzla finishes in 10ms while z3 would take 500ms -> bitwuzla wins and z3 is cancelled immediately
  {
    const cancelled: ActiveSolver[] = [];
    const race = await raceSolversSideBySide(smt, 5000, (solver) =>
      solver === "bitwuzla"
        ? delayedHandle("bitwuzla", 10, { status: "unsat", ms: 10, detail: "unsat" }, cancelled)
        : delayedHandle("z3", 500, { status: "unsat", ms: 500, detail: "unsat" }, cancelled),
    );
    assert.equal(race.winner, "bitwuzla");
    assert.equal(race.result.status, "unsat");
    assert.equal(race.loserCancelled, true);
    assert.deepEqual(cancelled, ["z3"]);
    assert.equal(race.attempts.length, 2);
    assert.equal(race.attempts[0]?.solver, "bitwuzla");
    assert.equal(race.attempts[1]?.solver, "z3");
    assert.equal(race.attempts[1]?.result.status, "timeout");
  }

  // 2. z3 finishes in 10ms while bitwuzla would take 500ms -> z3 wins and bitwuzla is cancelled immediately
  {
    const cancelled: ActiveSolver[] = [];
    const race = await raceSolversSideBySide(smt, 5000, (solver) =>
      solver === "z3"
        ? delayedHandle("z3", 10, { status: "unsat", ms: 10, detail: "unsat" }, cancelled)
        : delayedHandle("bitwuzla", 500, { status: "unsat", ms: 500, detail: "unsat" }, cancelled),
    );
    assert.equal(race.winner, "z3");
    assert.equal(race.result.status, "unsat");
    assert.equal(race.loserCancelled, true);
    assert.deepEqual(cancelled, ["bitwuzla"]);
    assert.equal(race.attempts.length, 2);
    assert.equal(race.attempts[0]?.solver, "z3");
    assert.equal(race.attempts[1]?.solver, "bitwuzla");
    assert.equal(race.attempts[1]?.result.status, "timeout");
  }

  // 2b. PR #684 review regression (PRRT_kwDOSejWrM7G-sIo): batch evidence sink records BOTH winner and cancelled sibling
  {
    const cancelled: ActiveSolver[] = [];
    const sink: SolvedQueryRecord[] = [];
    const vc: VcSolveInput = { name: "vc_race_ev", kind: "proof", smt2: smt, sha256: sha256Smt(smt) };
    const out = await solveVcBatchWithEvidenceAsync({
      solver: "z3",
      solverMode: "portfolio",
      secondarySolver: "bitwuzla",
      parallelism: 4,
      vcs: [vc],
      timeoutMs: 5000,
      evidenceSink: sink,
      startQuery: (solver) =>
        solver === "bitwuzla"
          ? delayedHandle("bitwuzla", 10, { status: "unsat", ms: 10, detail: "unsat" }, cancelled)
          : delayedHandle("z3", 500, { status: "unsat", ms: 500, detail: "unsat" }, cancelled),
    });
    assert.equal(out.ok, true);
    assert.equal(sink.length, 2);
    assert.equal(sink[0]?.solver, "bitwuzla");
    assert.equal(sink[0]?.status, "unsat");
    assert.equal(sink[1]?.solver, "z3");
    assert.equal(sink[1]?.status, "timeout");
    assert.equal(out.vcResults[0]?.result.solvedQueryDigests.length, 2);
    assert.notEqual(computeQuerySetDigest(sink), computeQuerySetDigest([sink[0] as SolvedQueryRecord]));
  }

  // 3. First exit is non-decisive (`unknown`) -> sibling continues and wins with `unsat`
  {
    const cancelled: ActiveSolver[] = [];
    const race = await raceSolversSideBySide(smt, 5000, (solver) =>
      solver === "bitwuzla"
        ? delayedHandle("bitwuzla", 5, { status: "unknown", ms: 5, detail: "unknown" }, cancelled)
        : delayedHandle("z3", 25, { status: "unsat", ms: 25, detail: "unsat" }, cancelled),
    );
    assert.equal(race.winner, "z3");
    assert.equal(race.result.status, "unsat");
    assert.equal(race.loserCancelled, false);
    assert.equal(race.attempts.length, 2);
  }
});

test("crosscheckSolversSideBySide and batch execution enforce two-solver agreement and fail closed on disagreement", async () => {
  const bvQuery = "(declare-const x (_ BitVec 64))\n(assert (not (= x x)))\n(check-sat)\n";
  const quantQuery = "(declare-const n (_ BitVec 64))\n(assert (forall ((k (_ BitVec 64))) (= k k)))\n(assert (not (= n n)))\n(check-sat)\n";
  const vcBv: VcSolveInput = { name: "vc_bv", kind: "proof", smt2: bvQuery, sha256: sha256Smt(bvQuery) };
  const vcQ: VcSolveInput = { name: "vc_q", kind: "proof", smt2: quantQuery, sha256: sha256Smt(quantQuery) };

  // 1. Agreement + quantified ineligible tracking
  {
    const sink: SolvedQueryRecord[] = [];
    const out = await solveVcBatchWithEvidenceAsync({
      solver: "z3",
      solverMode: "portfolio",
      secondarySolver: "bitwuzla",
      crosscheckSolver: true,
      vcs: [vcBv, vcQ],
      timeoutMs: 2000,
      evidenceSink: sink,
      startQuery: (solver) => ({
        solver,
        promise: Promise.resolve({ status: "unsat", ms: 5, detail: "unsat" }),
        cancel: () => {},
      }),
    });
    assert.equal(out.ok, true);
    assert.equal(out.verdict, "PROVED");
    assert.deepEqual(out.crosscheck, { enabled: true, agreed: 1, disagreed: 0, ineligible: 1 });
    assert.equal(sink.length, 3);
  }

  // 2. Disagreement (z3=unsat vs bitwuzla=sat) -> ERROR / prove-solver-disagreement
  {
    const cc = await crosscheckSolversSideBySide(bvQuery, 2000, (solver) => ({
      solver,
      promise: Promise.resolve(
        solver === "z3"
          ? { status: "unsat", ms: 5, detail: "unsat" }
          : { status: "sat", ms: 7, detail: "sat" },
      ),
      cancel: () => {},
    }));
    assert.equal(cc.disagreed, true);
    assert.equal(cc.combined.status, "error");

    const sink: SolvedQueryRecord[] = [];
    const out = await solveVcBatchWithEvidenceAsync({
      solver: "z3",
      solverMode: "portfolio",
      secondarySolver: "bitwuzla",
      crosscheckSolver: true,
      vcs: [vcBv],
      timeoutMs: 2000,
      evidenceSink: sink,
      startQuery: (solver) => ({
        solver,
        promise: Promise.resolve(
          solver === "z3"
            ? { status: "unsat", ms: 5, detail: "unsat" }
            : { status: "sat", ms: 7, detail: "sat" },
        ),
        cancel: () => {},
      }),
    });
    assert.equal(out.ok, false);
    assert.equal(out.verdict, "ERROR");
    assert.equal(out.code, "prove-solver-disagreement");
    assert.deepEqual(out.crosscheck, { enabled: true, agreed: 0, disagreed: 1, ineligible: 0 });
  }

  // 3. Companion timeout -> fails closed with UNKNOWN (never PROVED)
  {
    const sink: SolvedQueryRecord[] = [];
    const out = await solveVcBatchWithEvidenceAsync({
      solver: "z3",
      solverMode: "portfolio",
      secondarySolver: "bitwuzla",
      crosscheckSolver: true,
      vcs: [vcBv],
      timeoutMs: 2000,
      evidenceSink: sink,
      startQuery: (solver) => ({
        solver,
        promise: Promise.resolve(
          solver === "z3"
            ? { status: "unsat", ms: 5, detail: "unsat" }
            : { status: "timeout", ms: 1995, detail: "timeout" },
        ),
        cancel: () => {},
      }),
    });
    assert.equal(out.ok, false);
    assert.equal(out.verdict, "UNKNOWN");
    assert.equal(out.code, "prove-unknown");
  }

  // 4. On 1 core (`parallelism: 1`), portfolio mode runs single z3 with zero contention
  {
    const called: ActiveSolver[] = [];
    const sink: SolvedQueryRecord[] = [];
    const out = await solveVcBatchWithEvidenceAsync({
      solver: "z3",
      solverMode: "portfolio",
      secondarySolver: "bitwuzla",
      parallelism: 1,
      vcs: [vcBv],
      timeoutMs: 2000,
      evidenceSink: sink,
      startQuery: (solver) => {
        called.push(solver);
        return { solver, promise: Promise.resolve({ status: "unsat", ms: 5, detail: "unsat" }), cancel: () => {} };
      },
    });
    assert.equal(out.ok, true);
    assert.deepEqual(called, ["z3"]);
  }
});

test("live side-by-side z3 + bitwuzla: direct flags, portfolio race, and --crosscheck-solver CLI", async () => {
  const z3 = resolveSolver("z3");
  const bw = resolveSolver("bitwuzla");
  if (process.env["ZERO_REQUIRE_BITWUZLA"] === "1") {
    assert.equal(z3.ok, true, "ZERO_REQUIRE_BITWUZLA=1 but z3 not found");
    assert.equal(bw.ok, true, "ZERO_REQUIRE_BITWUZLA=1 but bitwuzla not found");
  }
  if (!z3.ok || !bw.ok) return;

  // 1. Direct bitwuzla unsat + real timeout
  const bwUnsat = runSmt2("bitwuzla", "(set-option :produce-models false)\n(declare-const a (_ BitVec 64))\n(assert (not (= a a)))\n(check-sat)\n", 1000);
  assert.equal(bwUnsat.status, "unsat", bwUnsat.detail);

  // 128-bit semiprime factoring (`(2^63 + 29) * (2^63 + 61)`): satisfiable so low-bit
  // propagation cannot refute it, ensuring a deterministic Bitwuzla timeout at 150 ms.
  const bwHard = [
    "(set-logic QF_BV)",
    "(declare-const a (_ BitVec 128))",
    "(declare-const b (_ BitVec 128))",
    "(assert (bvugt a #x00000000000000000000000000000001))",
    "(assert (bvugt b #x00000000000000000000000000000001))",
    "(assert (bvult a #x00000000000000010000000000000000))",
    "(assert (bvult b #x00000000000000010000000000000000))",
    "(assert (= (bvmul a b) #x400000000000002d00000000000006e9))",
    "(check-sat)",
  ].join("\n");
  const bwTo = runSmt2("bitwuzla", bwHard, 150);
  assert.equal(bwTo.status, "timeout", `expected bitwuzla timeout, got ${bwTo.status} (${bwTo.detail})`);

  // 2. Live side-by-side race on a query where bitwuzla beats z3
  const bwFastQuery = [
    "(set-logic QF_BV)",
    "(declare-const a (_ BitVec 64))",
    "(declare-const b (_ BitVec 64))",
    "(assert (bvugt a #x000000000000ffff))",
    "(assert (bvugt b #x000000000000ffff))",
    "(assert (= (bvmul a b) #x0000000100000000))",
    "(assert (= (bvxor a b) #x123456789abcdef0))",
    "(check-sat)",
  ].join("\n");
  const liveRace = await raceSolversSideBySide(bwFastQuery, 5000);
  assert.equal(liveRace.result.status, "sat");
  assert.ok(liveRace.result.ms < 1000);

  // 3. Usage error on --solver none --crosscheck-solver
  const badUsage = runZero([
    "--experimental=prove", "prove",
    "--hex", join(FIXTURES, "0grep-is_ascii_word_byte.hex"),
    "--spec", join(FIXTURES, "0grep-is_ascii_word_byte.spec.json"),
    "--hints", join(FIXTURES, "0grep-is_ascii_word_byte.x86_64.proof.json"),
    "--solver", "none",
    "--crosscheck-solver",
  ]);
  assert.equal(badUsage.status, 2);

  // 4. Live CLI `--solver portfolio --crosscheck-solver` on 0grep-is_ascii_word_byte
  const pWord = runZero([
    "--experimental=prove", "prove",
    "--hex", join(FIXTURES, "0grep-is_ascii_word_byte.hex"),
    "--spec", join(FIXTURES, "0grep-is_ascii_word_byte.spec.json"),
    "--hints", join(FIXTURES, "0grep-is_ascii_word_byte.x86_64.proof.json"),
    "--solver", "portfolio",
    "--crosscheck-solver",
  ]);
  assert.equal(pWord.status, 0, pWord.stdout + pWord.stderr);
  const jWord = JSON.parse(pWord.stdout) as {
    ok: boolean;
    verdict: string;
    solver: string;
    solver_mode: string;
    secondary_solver: string;
    crosscheck: { enabled: boolean; agreed: number; disagreed: number; ineligible: number };
    solved_query_set_sha256: string;
    solved_queries: SolvedQueryRecord[];
    vcs: { name: string }[];
  };
  assert.equal(jWord.ok, true);
  assert.equal(jWord.verdict, "PROVED");
  assert.ok(jWord.solver_mode === "portfolio" || jWord.solver_mode === "single");
  assert.equal(jWord.secondary_solver, "bitwuzla");
  assert.equal(jWord.crosscheck.enabled, true);
  assert.equal(jWord.crosscheck.disagreed, 0);
  assert.equal(jWord.crosscheck.agreed, jWord.vcs.length);
  assert.equal(jWord.solved_query_set_sha256, computeQuerySetDigest(jWord.solved_queries));

  // 5. Live CLI `--solver portfolio --crosscheck-solver` on 0grep-count_lf_scalar
  const pLf = runZero([
    "--experimental=prove", "prove",
    "--hex", join(FIXTURES, "0grep-count_lf_scalar.hex"),
    "--spec", join(FIXTURES, "0grep-count_lf_scalar.spec.json"),
    "--hints", join(FIXTURES, "0grep-count_lf_scalar.x86_64.proof.json"),
    "--solver", "portfolio",
    "--crosscheck-solver",
  ]);
  assert.equal(pLf.status, 0, pLf.stdout + pLf.stderr);
  const jLf = JSON.parse(pLf.stdout) as { ok: boolean; verdict: string; crosscheck: { agreed: number; disagreed: number; ineligible: number } };
  assert.equal(jLf.ok, true);
  assert.equal(jLf.verdict, "PROVED");
  assert.equal(jLf.crosscheck.disagreed, 0);
  assert.ok(jLf.crosscheck.agreed >= 1);
  assert.ok(jLf.crosscheck.ineligible >= 1);

  // 6. Live CLI 1-byte mutation under `--solver portfolio --crosscheck-solver` -> REFUTED
  const tmpDir = mkdtempSync(join(tmpdir(), "zl-portfolio-mut-"));
  try {
    const mutHex = join(tmpDir, "mut-word.hex");
    writeFileSync(mutHex, "3c 5e 74 15 0f b6 f8 83 ef 30 83 ff 09 76 0a 0c 20 2c 61 3c 19 76 02 f8 c3 f9 c3\n", "utf8");
    const pMut = runZero([
      "--experimental=prove", "prove",
      "--hex", mutHex,
      "--spec", join(FIXTURES, "0grep-is_ascii_word_byte.spec.json"),
      "--hints", join(FIXTURES, "0grep-is_ascii_word_byte.x86_64.proof.json"),
      "--solver", "portfolio",
      "--crosscheck-solver",
    ]);
    assert.equal(pMut.status, 1);
    const jMut = JSON.parse(pMut.stdout) as { verdict: string; code: string; crosscheck: { agreed: number; disagreed: number } };
    assert.equal(jMut.verdict, "REFUTED");
    assert.equal(jMut.code, "prove-refuted");
    assert.equal(jMut.crosscheck.disagreed, 0);
    assert.ok(jMut.crosscheck.agreed >= 2);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});
