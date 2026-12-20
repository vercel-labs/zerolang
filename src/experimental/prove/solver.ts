/**
 * External SMT-LIB2 solver runner (`z3` and `bitwuzla`) and Gate 0 evidence recorder
 * for `--experimental=prove`.
 *
 * Security & soundness invariants:
 * - Only fixed solver names ("z3" or "bitwuzla") are ever spawned via `spawnSync`
 *   with an explicit argv array (never a shell, never an untrusted binary path).
 * - Per-VC cumulative wall deadlines are clamped to [100, 60000] ms and shared across
 *   all reduced parts, fallbacks, and retries of that original VC (no per-part reset).
 * - Exact millisecond timeouts (`-t:<ms>` for z3, `--time-limit=<ms>` for bitwuzla)
 *   are passed without second-level rounding, with a tight 250 ms OS kill grace.
 * - Every reduced/split query set must pass the standalone `checkVcReduction` check
 *   before any part is dispatched or trusted; rejected reductions fall back directly
 *   to the original VC within the same cumulative deadline.
 * - Every dispatched query (main routine, reduced parts, fallbacks, callees, and
 *   callee entailment VCs) records its exact SHA-256 digest, role, status, and ms.
 */

import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";

import { checkVcReduction } from "./reduction-check.ts";

export type SolverChoice = "none" | "z3" | "bitwuzla" | "auto";
export type ActiveSolver = "z3" | "bitwuzla";

export type SmtCheckStatus = "unsat" | "sat" | "unknown" | "timeout" | "error";

export type SmtCheckResult = {
  status: SmtCheckStatus;
  ms: number;
  detail: string;
};

export type SolverInfo =
  | {
      ok: true;
      solver: ActiveSolver;
      version: string;
    }
  | {
      ok: false;
      code: string;
      message: string;
    };

export type VcDeadline = {
  readonly limitMs: number;
  readonly startedAtMs: number;
  readonly deadlineMs: number;
};

export type SolvedQueryRole =
  | "non_vacuity"
  | "original"
  | "reduced_part"
  | "refute_confirmation"
  | "fallback_original"
  | "callee_non_vacuity"
  | "callee_original"
  | "callee_reduced_part"
  | "callee_refute_confirmation"
  | "callee_fallback_original"
  | "callee_entailment";

export type SolvedQueryRecord = {
  vc_name: string;
  role: SolvedQueryRole;
  part_index: number | null;
  query_sha256: string;
  solver: ActiveSolver;
  status: SmtCheckStatus;
  ms: number;
  reduction_checked: boolean;
  callee_target: string | null;
  detail?: string;
};

export type ReductionStatus = "none" | "checked" | "rejected" | "fallback";

export type VcSolveInput = {
  name: string;
  kind: "non_vacuity" | "proof";
  smt2: string;
  qfSmt2?: string;
  qfParts?: readonly string[];
  /**
   * A sound strengthening of `smt2` (`smt2` plus a bounded fold count): `sat` here means `sat`
   * for `smt2`, so a weakening that answers `sat` can be confirmed as a counterexample without
   * asking the solver for the quantified original.
   */
  refuteSmt2?: string;
  sha256: string;
};

export type QueryRunner = (solver: ActiveSolver, smt2: string, remainingMs: number) => SmtCheckResult;

export type SolveVcOptions = {
  solver: ActiveSolver;
  vc: VcSolveInput;
  timeoutMs: number;
  roleScope?: "main" | "callee" | "callee_entailment";
  calleeTarget?: string | null;
  evidenceSink?: SolvedQueryRecord[];
  runQuery?: QueryRunner;
  nowMs?: () => number;
};

export type VcSolveResult = {
  status: SmtCheckStatus;
  ms: number;
  detail: string;
  reductionChecked: boolean;
  reductionStatus: ReductionStatus;
  reductionError: string | null;
  solvedQueryDigests: string[];
  queries: SolvedQueryRecord[];
};

const MIN_TIMEOUT_MS = 100;
const MAX_TIMEOUT_MS = 60_000;
const HARD_KILL_GRACE_MS = 250;
const SOFT_TIMEOUT_SLACK_MS = 25;
const MAX_SOLVER_OUTPUT_BYTES = 1_048_576;

export function clampSolverTimeout(ms: number): number {
  if (!Number.isFinite(ms)) return 15_000;
  const rounded = Math.floor(ms);
  if (rounded < MIN_TIMEOUT_MS) return MIN_TIMEOUT_MS;
  if (rounded > MAX_TIMEOUT_MS) return MAX_TIMEOUT_MS;
  return rounded;
}

export function sha256Smt(smt2: string): string {
  return "sha256:" + createHash("sha256").update(smt2).digest("hex");
}

/**
 * Deterministic digest over every solved query record in execution order (callees included).
 */
export function computeQuerySetDigest(records: readonly SolvedQueryRecord[]): string {
  const h = createHash("sha256");
  for (let i = 0; i < records.length; i++) {
    const r = records[i] as SolvedQueryRecord;
    h.update(r.vc_name);
    h.update("\0");
    h.update(r.role);
    h.update("\0");
    h.update(r.part_index === null ? "" : String(r.part_index));
    h.update("\0");
    h.update(r.query_sha256);
    h.update("\0");
    h.update(r.solver);
    h.update("\0");
    h.update(r.status);
    h.update("\0");
    h.update(r.reduction_checked ? "1" : "0");
    h.update("\0");
    h.update(r.callee_target ?? "");
    h.update("\n");
  }
  return "sha256:" + h.digest("hex");
}

export function createVcDeadline(limitMs: number, nowMs?: number): VcDeadline {
  const clamped = clampSolverTimeout(limitMs);
  const start = nowMs !== undefined ? nowMs : Date.now();
  return {
    limitMs: clamped,
    startedAtMs: start,
    deadlineMs: start + clamped,
  };
}

export function remainingBudgetMs(deadline: VcDeadline, nowMs?: number): number {
  const now = nowMs !== undefined ? nowMs : Date.now();
  const rem = deadline.deadlineMs - now;
  return rem > 0 ? rem : 0;
}

export function elapsedBudgetMs(deadline: VcDeadline, nowMs?: number): number {
  const now = nowMs !== undefined ? nowMs : Date.now();
  const el = now - deadline.startedAtMs;
  return el > 0 ? el : 0;
}

function probeBinary(bin: ActiveSolver): string | null {
  const res = spawnSync(bin, ["--version"], {
    encoding: "utf8",
    timeout: 5000,
    maxBuffer: 65536,
  });
  if (res.error !== undefined || res.status !== 0) {
    return null;
  }
  const firstLine = (res.stdout ?? "").split(/\r?\n/)[0] ?? "";
  const trimmed = firstLine.trim();
  return trimmed.length > 0 ? trimmed : bin;
}

export function resolveSolver(choice: SolverChoice): SolverInfo {
  if (choice === "z3") {
    const v = probeBinary("z3");
    if (v === null) {
      return { ok: false, code: "solver-not-found", message: "z3 executable not found on PATH" };
    }
    return { ok: true, solver: "z3", version: v };
  }
  if (choice === "bitwuzla") {
    const v = probeBinary("bitwuzla");
    if (v === null) {
      return { ok: false, code: "solver-not-found", message: "bitwuzla executable not found on PATH" };
    }
    return { ok: true, solver: "bitwuzla", version: v };
  }
  // auto: prefer z3 (handles quantified invariants and folds), fall back to bitwuzla
  const zv = probeBinary("z3");
  if (zv !== null) return { ok: true, solver: "z3", version: zv };
  const bv = probeBinary("bitwuzla");
  if (bv !== null) return { ok: true, solver: "bitwuzla", version: bv };
  return { ok: false, code: "solver-not-found", message: "no supported SMT solver (z3 or bitwuzla) found on PATH" };
}

function runSmt2ExactBudget(solver: ActiveSolver, smt2: string, rawBudgetMs: number): SmtCheckResult {
  const budgetMs = Math.floor(rawBudgetMs);
  if (!Number.isFinite(budgetMs) || budgetMs <= 0) {
    return { status: "timeout", ms: 0, detail: `${solver} cumulative VC time limit exhausted` };
  }
  const effectiveMs = budgetMs > MAX_TIMEOUT_MS ? MAX_TIMEOUT_MS : budgetMs;
  const args: string[] =
    solver === "z3"
      ? ["-in", "-smt2", "-t:" + String(effectiveMs)]
      : ["--smt2", "--time-limit=" + String(effectiveMs)];

  const t0 = Date.now();
  const res = spawnSync(solver, args, {
    input: smt2,
    encoding: "utf8",
    timeout: effectiveMs + HARD_KILL_GRACE_MS,
    maxBuffer: MAX_SOLVER_OUTPUT_BYTES,
  });
  const ms = Date.now() - t0;

  if (res.error !== undefined) {
    const emsg = res.error.message;
    if (emsg.indexOf("ETIMEDOUT") >= 0) {
      return { status: "timeout", ms, detail: `${solver} timed out after ${String(effectiveMs)}ms` };
    }
    return { status: "error", ms, detail: `${solver} spawn failed: ${emsg}` };
  }
  if (res.signal === "SIGTERM" || res.signal === "SIGKILL") {
    return { status: "timeout", ms, detail: `${solver} killed by ${res.signal} after ${String(effectiveMs)}ms` };
  }

  const stderrTrim = (res.stderr ?? "").trim();
  const rawLines = (res.stdout ?? "").split(/\r?\n/);
  const nonEmpty: string[] = [];
  for (let i = 0; i < rawLines.length; i++) {
    const t = (rawLines[i] as string).trim();
    if (t.length > 0) nonEmpty.push(t);
  }
  // Timeout exits non-zero on some solvers after printing a lone "timeout".
  if (nonEmpty.length === 1 && nonEmpty[0] === "timeout" && stderrTrim.length === 0) {
    return { status: "timeout", ms, detail: "timeout" };
  }
  if (res.status !== 0 || stderrTrim.length > 0) {
    const errDetail = (stderrTrim + " " + nonEmpty.join(" ")).trim().slice(0, 400);
    return { status: "error", ms, detail: errDetail.length > 0 ? errDetail : `${solver} exited ${String(res.status)}` };
  }
  // Fail closed unless stdout is one exact solver verdict line (prevents injected echo forgery).
  if (nonEmpty.length === 1) {
    const tok = nonEmpty[0] as string;
    if (tok === "unsat") return { status: "unsat", ms, detail: "unsat" };
    if (tok === "sat") return { status: "sat", ms, detail: "sat" };
    if (tok === "unknown") {
      // Z3 `-t:<ms>` prints `unknown` with exit 0 when the soft millisecond timeout fires.
      if (ms >= effectiveMs - SOFT_TIMEOUT_SLACK_MS) {
        return { status: "timeout", ms, detail: `${solver} timed out after ${String(effectiveMs)}ms` };
      }
      return { status: "unknown", ms, detail: "unknown" };
    }
  }
  const errDetail = nonEmpty.join(" | ").slice(0, 400);
  return {
    status: "error",
    ms,
    detail: errDetail.length > 0 ? `unexpected solver output: ${errDetail}` : `${solver} produced no output`,
  };
}

export function runSmt2(solver: ActiveSolver, smt2: string, timeoutMs: number): SmtCheckResult {
  return runSmt2ExactBudget(solver, smt2, clampSolverTimeout(timeoutMs));
}

function roleFor(
  scope: "main" | "callee" | "callee_entailment",
  kind: "non_vacuity" | "original" | "reduced_part" | "refute_confirmation" | "fallback_original",
): SolvedQueryRole {
  if (scope === "callee_entailment") return "callee_entailment";
  if (scope === "callee") {
    if (kind === "non_vacuity") return "callee_non_vacuity";
    if (kind === "reduced_part") return "callee_reduced_part";
    if (kind === "refute_confirmation") return "callee_refute_confirmation";
    if (kind === "fallback_original") return "callee_fallback_original";
    return "callee_original";
  }
  return kind;
}

/**
 * Solves one original verification condition under a single cumulative wall deadline,
 * checking any reduced/split parts with the standalone reduction checker before trusting
 * them, and recording every dispatched query's exact SHA-256 digest.
 */
export function solveVcWithEvidence(opts: SolveVcOptions): VcSolveResult {
  const scope = opts.roleScope ?? "main";
  const calleeTarget = opts.calleeTarget ?? null;
  const runner: QueryRunner = opts.runQuery ?? runSmt2ExactBudget;
  const nowFn: () => number = opts.nowMs ?? Date.now;
  const vc = opts.vc;

  const deadline = createVcDeadline(opts.timeoutMs, nowFn());
  const queries: SolvedQueryRecord[] = [];
  const digests: string[] = [];

  function record(
    role: SolvedQueryRole,
    partIndex: number | null,
    smt2: string,
    res: SmtCheckResult,
    reductionChecked: boolean,
  ): SolvedQueryRecord {
    const qHash = sha256Smt(smt2);
    const rec: SolvedQueryRecord = {
      vc_name: vc.name,
      role,
      part_index: partIndex,
      query_sha256: qHash,
      solver: opts.solver,
      status: res.status,
      ms: res.ms,
      reduction_checked: reductionChecked,
      callee_target: calleeTarget,
      detail: res.status === "unsat" || res.status === "sat" ? undefined : res.detail,
    };
    queries.push(rec);
    digests.push(qHash);
    if (opts.evidenceSink !== undefined) {
      opts.evidenceSink.push(rec);
    }
    return rec;
  }

  function runWithCumulativeBudget(
    role: SolvedQueryRole,
    partIndex: number | null,
    smt2: string,
    reductionChecked: boolean,
  ): SmtCheckResult {
    const rem = remainingBudgetMs(deadline, nowFn());
    if (rem <= 0) {
      const toRes: SmtCheckResult = {
        status: "timeout",
        ms: 0,
        detail: `${opts.solver} cumulative VC time limit (${String(deadline.limitMs)}ms) exhausted`,
      };
      record(role, partIndex, smt2, toRes, reductionChecked);
      return toRes;
    }
    const res = runner(opts.solver, smt2, rem);
    record(role, partIndex, smt2, res, reductionChecked);
    return res;
  }

  let candidateParts: readonly string[] | null = null;
  if (vc.kind === "proof") {
    if (vc.qfParts !== undefined && vc.qfParts.length > 0) {
      candidateParts = vc.qfParts;
    } else if (vc.qfSmt2 !== undefined) {
      candidateParts = [vc.qfSmt2];
    }
  }

  let reductionStatus: ReductionStatus = "none";
  let reductionError: string | null = null;
  let totalMs = 0;
  let satPart: SmtCheckResult | null = null;

  if (candidateParts !== null) {
    const check = checkVcReduction(vc.smt2, candidateParts);
    if (!check.ok) {
      // Fail closed on any reduction check failure: do NOT dispatch or trust unverified parts.
      reductionStatus = "rejected";
      reductionError = check.code + ": " + check.message;
    } else {
      let allUnsat = true;
      for (let p = 0; p < candidateParts.length; p++) {
        const pr = runWithCumulativeBudget(
          roleFor(scope, "reduced_part"),
          p,
          candidateParts[p] as string,
          true,
        );
        totalMs += pr.ms;
        if (pr.status !== "unsat") {
          allUnsat = false;
          if (pr.status === "sat") satPart = pr;
          break;
        }
      }
      if (allUnsat) {
        return {
          status: "unsat",
          ms: totalMs,
          detail: "unsat",
          reductionChecked: true,
          reductionStatus: "checked",
          reductionError: null,
          solvedQueryDigests: digests,
          queries,
        };
      }
      reductionStatus = "fallback";
      /* A weakening that answered `sat` says nothing about the original, so the answer is
       * confirmed against the strengthening before the original is asked: `sat` there settles a
       * counterexample, and anything else falls back to the quantified formula below. */
      if (satPart !== null && vc.refuteSmt2 !== undefined) {
        const confirmed = runWithCumulativeBudget(
          roleFor(scope, "refute_confirmation"),
          null,
          vc.refuteSmt2,
          false,
        );
        totalMs += confirmed.ms;
        if (confirmed.status === "sat") {
          return {
            status: "sat",
            ms: totalMs,
            detail: "sat",
            reductionChecked: false,
            reductionStatus,
            reductionError,
            solvedQueryDigests: digests,
            queries,
          };
        }
      }
    }
  }

  const origRole: SolvedQueryRole =
    vc.kind === "non_vacuity"
      ? roleFor(scope, "non_vacuity")
      : reductionStatus === "fallback" || reductionStatus === "rejected"
        ? roleFor(scope, "fallback_original")
        : roleFor(scope, "original");

  const origRes = runWithCumulativeBudget(origRole, null, vc.smt2, false);
  totalMs += origRes.ms;

  return {
    status: origRes.status,
    ms: totalMs,
    detail: origRes.detail,
    reductionChecked: false,
    reductionStatus,
    reductionError,
    solvedQueryDigests: digests,
    queries,
  };
}

export type BatchVcOutcome = {
  ok: boolean;
  verdict: "PROVED" | "REFUTED" | "VACUOUS" | "UNKNOWN";
  code: string;
  vcResults: {
    name: string;
    kind: "non_vacuity" | "proof";
    sha256: string;
    result: VcSolveResult;
  }[];
};

/**
 * Solves an ordered list of VCs (main routine, callee, or callee entailment), enforcing
 * one cumulative time limit per original VC and appending every dispatched query digest
 * to `evidenceSink`.
 */
export function solveVcBatchWithEvidence(opts: {
  solver: ActiveSolver;
  vcs: readonly VcSolveInput[];
  timeoutMs: number;
  roleScope?: "main" | "callee" | "callee_entailment";
  calleeTarget?: string | null;
  evidenceSink: SolvedQueryRecord[];
  runQuery?: QueryRunner;
  nowMs?: () => number;
}): BatchVcOutcome {
  const vcResults: BatchVcOutcome["vcResults"] = [];
  let verdict: BatchVcOutcome["verdict"] = "PROVED";
  let code = "ok";

  for (let i = 0; i < opts.vcs.length; i++) {
    const vc = opts.vcs[i] as VcSolveInput;
    const result = solveVcWithEvidence({
      solver: opts.solver,
      vc,
      timeoutMs: opts.timeoutMs,
      roleScope: opts.roleScope,
      calleeTarget: opts.calleeTarget,
      evidenceSink: opts.evidenceSink,
      runQuery: opts.runQuery,
      nowMs: opts.nowMs,
    });
    vcResults.push({ name: vc.name, kind: vc.kind, sha256: vc.sha256, result });

    if (vc.kind === "non_vacuity") {
      if (result.status === "unsat") {
        verdict = "VACUOUS";
        code = "prove-vacuous";
        break;
      }
      if (result.status !== "sat") {
        verdict = "UNKNOWN";
        code = "prove-unknown";
        break;
      }
    } else {
      if (result.status === "sat") {
        verdict = "REFUTED";
        code = "prove-refuted";
        break;
      }
      if (result.status !== "unsat") {
        verdict = "UNKNOWN";
        code = "prove-unknown";
        break;
      }
    }
  }

  return {
    ok: verdict === "PROVED",
    verdict,
    code,
    vcResults,
  };
}
