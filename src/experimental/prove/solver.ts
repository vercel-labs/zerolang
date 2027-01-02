/**
 * External SMT-LIB2 solver runner (`z3` and `bitwuzla`), side-by-side portfolio
 * racer (first decisive answer wins), two-solver crosscheck (`--crosscheck-solver`),
 * and Gate 0 evidence recorder for `--experimental=prove`.
 *
 * Security & soundness invariants:
 * - Only fixed solver names ("z3" or "bitwuzla") are ever spawned with an explicit
 *   argv array (never a shell, never an untrusted binary path).
 * - Per-VC cumulative wall deadlines are clamped to [100, 60000] ms and shared across
 *   all reduced parts, side-by-side races, crosschecks, and fallbacks of that original VC.
 * - Exact millisecond timeouts (`-t:<ms>` for z3, `--lang smt2 --time-limit <ms>` for
 *   bitwuzla) are passed without second-level rounding, with a tight 250 ms OS kill grace.
 * - Every reduced/split query set must pass the standalone `checkVcReduction` check
 *   before any part is dispatched or trusted; rejected reductions fall back directly
 *   to the original VC within the same cumulative deadline.
 * - In portfolio mode, `z3` and `bitwuzla` launch side by side on every bitwuzla-eligible
 *   query; the first decisive `sat` or `unsat` answer wins and immediately kills the
 *   slower process. Quantified or integer queries route directly to `z3`.
 * - Under `--crosscheck-solver`, both `z3` and `bitwuzla` run side by side on every
 *   eligible query; any `sat` vs `unsat` disagreement fails closed immediately with
 *   `prove-solver-disagreement`, and any unconfirmed timeout/unknown/error blocks `PROVED`.
 * - Every dispatched query records its exact SHA-256 digest, role, solver, status, and ms.
 */

import { createHash } from "node:crypto";
import { resolveAttestedSolverExecutable } from "./attestation.ts";
import { smtUsesFloatingPointTheory, splitSmtTopAndClauses, upgradeSmtLogicForFp } from "./fp-smt.ts";
import { spawn, spawnSync } from "node:child_process";
import { accessSync, constants, realpathSync, statSync } from "node:fs";
import { availableParallelism, tmpdir } from "node:os";
import { join, resolve } from "node:path";

import {
  extractUnweakenedCounterexample,
  extractUnweakenedCounterexampleAsync,
  type ExtractCounterexampleOptions,
  type ProofCounterexample,
} from "./counterexample.ts";
import { tryCheckedLowerQfBvToQfAuflia } from "./lia-translate.ts";
import { checkVcReduction, parseSmtScript, type SExpr } from "./reduction-check.ts";
import { PersistentZ3Pool } from "./z3-pool.ts";

export type SolverChoice = "none" | "z3" | "bitwuzla" | "cvc5" | "portfolio" | "auto";
export type ActiveSolver = "z3" | "bitwuzla" | "cvc5";
export type SolverMode = "none" | "single" | "portfolio";

export type SmtCheckStatus = "unsat" | "sat" | "unknown" | "timeout" | "error";

export type SmtCheckResult = {
  status: SmtCheckStatus;
  ms: number;
  detail: string;
  steps?: number | null;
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

export type ResolvedSolverPlan =
  | {
      ok: true;
      mode: "single" | "portfolio";
      primary: ActiveSolver;
      primaryVersion: string;
      secondary: ActiveSolver | null;
      secondaryVersion: string | null;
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
  | "lia_fastpath"
  | "refute_confirmation"
  | "fallback_original"
  | "crosscheck"
  | "callee_non_vacuity"
  | "callee_original"
  | "callee_reduced_part"
  | "callee_lia_fastpath"
  | "callee_refute_confirmation"
  | "callee_fallback_original"
  | "callee_crosscheck"
  | "callee_entailment";

export type SolvedQueryRecord = {
  vc_name: string;
  role: SolvedQueryRole;
  part_index: number | null;
  query_sha256: string;
  solver: ActiveSolver;
  status: SmtCheckStatus;
  ms: number;
  steps?: number | null;
  reduction_checked: boolean;
  callee_target: string | null;
  detail?: string;
};

export type ReductionStatus = "none" | "checked" | "rejected" | "fallback";

export type CrosscheckSummary = {
  enabled: boolean;
  agreed: number;
  disagreed: number;
  ineligible: number;
};

export type VcSolveInput = {
  name: string;
  kind: "non_vacuity" | "proof";
  smt2: string;
  qfSmt2?: string;
  qfParts?: readonly string[];
  /** True only when `qfParts` are exact-premise goal-conjunct splits (verified by `isExactGoalConjunctSplit`). */
  exactConjunctSplit?: boolean;
  /**
   * A sound strengthening of `smt2` (`smt2` plus a bounded fold count): `sat` here means `sat`
   * for `smt2`, so a weakening that answers `sat` can be confirmed as a counterexample without
   * asking the solver for the quantified original.
   */
  refuteSmt2?: string;
  sha256: string;
};

export type QueryRunner = (
  solver: ActiveSolver,
  smt2: string,
  remainingMs: number,
  rlimit?: number | null,
) => SmtCheckResult;

export type AsyncSolverHandle = {
  readonly solver: ActiveSolver;
  readonly promise: Promise<SmtCheckResult>;
  readonly cancel: () => void;
};

export type AsyncQueryStarter = (
  solver: ActiveSolver,
  smt2: string,
  remainingMs: number,
  rlimit?: number | null,
) => AsyncSolverHandle;

export type SideBySideAttempt = {
  solver: ActiveSolver;
  result: SmtCheckResult;
};

export type RaceOutcome = {
  winner: ActiveSolver;
  result: SmtCheckResult;
  attempts: SideBySideAttempt[];
  loserCancelled: boolean;
};

export type SolveVcOptions = {
  solver: ActiveSolver;
  vc: VcSolveInput;
  timeoutMs: number;
  rlimit?: number | null;
  seed?: number;
  roleScope?: "main" | "callee" | "callee_entailment";
  calleeTarget?: string | null;
  disableLiaFastpath?: boolean;
  collectCounterexample?: boolean;
  extractCounterexample?: (opts: ExtractCounterexampleOptions) => ProofCounterexample | null;
  evidenceSink?: SolvedQueryRecord[];
  runQuery?: QueryRunner;
  nowMs?: () => number;
};

export type BatchAbortSignal = {
  aborted: boolean;
  cancels: Set<() => void>;
};

export type SolveVcAsyncOptions = {
  solver: ActiveSolver;
  solverMode?: "single" | "portfolio";
  secondarySolver?: ActiveSolver | null;
  crosscheckSolver?: boolean;
  /** Available CPU cores; side-by-side racing runs only when `parallelism >= 2` (defaults to `os.availableParallelism()`). */
  parallelism?: number;
  /** Maximum concurrent `qfParts` workers within this VC (defaults to `1`). */
  partJobs?: number;
  /** Optional shared cancellation signal to cancel in-flight solver processes when a sibling VC fails. */
  abortSignal?: BatchAbortSignal;
  disableLiaFastpath?: boolean;
  collectCounterexample?: boolean;
  extractCounterexample?: (opts: ExtractCounterexampleOptions) => Promise<ProofCounterexample | null>;
  vc: VcSolveInput;
  timeoutMs: number;
  rlimit?: number | null;
  roleScope?: "main" | "callee" | "callee_entailment";
  calleeTarget?: string | null;
  evidenceSink?: SolvedQueryRecord[];
  startQuery?: AsyncQueryStarter;
  nowMs?: () => number;
};

export type VcSolveResult = {
  status: SmtCheckStatus;
  ms: number;
  steps?: number | null;
  detail: string;
  solverDisagreement: boolean;
  reductionChecked: boolean;
  reductionStatus: ReductionStatus;
  reductionError: string | null;
  crosscheck: CrosscheckSummary;
  solvedQueryDigests: string[];
  queries: SolvedQueryRecord[];
  counterexample?: ProofCounterexample | null;
};

const MIN_TIMEOUT_MS = 100;
export const MAX_SOLVER_TIMEOUT_MS = 180_000;
const MAX_TIMEOUT_MS = MAX_SOLVER_TIMEOUT_MS;
const HARD_KILL_GRACE_MS = 250;
const SOFT_TIMEOUT_SLACK_MS = 25;
const MAX_SOLVER_OUTPUT_BYTES = 1_048_576;

export const MIN_SOLVER_RLIMIT = 1;
export const MAX_SOLVER_RLIMIT = 1_000_000_000;
export const DEFAULT_SOLVER_SEED = 0;
export const MAX_SOLVER_SEED = 2_147_483_647;

export function normalizeSolverSeed(seed: number | null | undefined): number {
  if (seed === undefined || seed === null || !Number.isFinite(seed)) return DEFAULT_SOLVER_SEED;
  const rounded = Math.floor(seed);
  if (rounded < 0) return DEFAULT_SOLVER_SEED;
  if (rounded > MAX_SOLVER_SEED) return MAX_SOLVER_SEED;
  return rounded;
}

export function clampSolverRlimit(rlimit: number): number {
  if (!Number.isFinite(rlimit)) return 1_000_000;
  const rounded = Math.floor(rlimit);
  if (rounded < MIN_SOLVER_RLIMIT) return MIN_SOLVER_RLIMIT;
  if (rounded > MAX_SOLVER_RLIMIT) return MAX_SOLVER_RLIMIT;
  return rounded;
}

function normalizeRlimit(rlimit: number | null | undefined): number | null {
  if (rlimit === undefined || rlimit === null) return null;
  if (!Number.isFinite(rlimit) || rlimit <= 0) return null;
  return clampSolverRlimit(rlimit);
}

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

/**
 * Classifies whether an SMT-LIB2 query is eligible for `bitwuzla` (quantifier-free
 * bit-vector, array, uninterpreted-function, and Boolean logic, with no `forall`,
 * `exists`, `Int`, or `Real`). Uses the standalone S-expression parser so comments
 * and symbol names cannot fool the check.
 */
export function isBitwuzlaEligible(smt2: string): boolean {
  const parsed = parseSmtScript(smt2);
  if (!parsed.ok) return false;

  const stack: SExpr[] = [];
  for (let i = 0; i < parsed.forms.length; i++) {
    const form = parsed.forms[i] as SExpr;
    if (form.kind === "list" && form.items.length === 2) {
      const head = form.items[0] as SExpr;
      const arg = form.items[1] as SExpr;
      if (head.kind === "atom" && head.text === "set-logic" && arg.kind === "atom") {
        const logic = arg.text;
        if (
          logic.indexOf("LIA") >= 0 ||
          logic.indexOf("NIA") >= 0 ||
          logic.indexOf("LRA") >= 0 ||
          logic.indexOf("NRA") >= 0 ||
          logic.indexOf("IDL") >= 0 ||
          logic.indexOf("RDL") >= 0 ||
          logic.indexOf("S") >= 0
        ) {
          return false;
        }
        if (logic !== "ALL" && !logic.startsWith("QF_")) {
          return false;
        }
      }
    }
    stack.push(form);
  }

  while (stack.length > 0) {
    const node = stack.pop() as SExpr;
    if (node.kind === "atom") {
      if (node.text === "Int" || node.text === "Real" || node.text === "fp.to_ieee_bv") return false;
      continue;
    }
    if (node.items.length > 0) {
      const head = node.items[0] as SExpr;
      if (head.kind === "atom" && (head.text === "forall" || head.text === "exists")) {
        return false;
      }
      for (let i = node.items.length - 1; i >= 0; i--) {
        stack.push(node.items[i] as SExpr);
      }
    }
  }
  return true;
}

/**
 * Classifies whether an SMT-LIB2 query is eligible for `cvc5`.
 *
 * Precedent: SMT-LIB2 v2.6 standard (Barrett, Fontaine, Tinelli) and cvc5 (Barbosa et al.,
 * TACAS 2022). `cvc5` supports QF_BV, QF_ABV, QF_AUFBV, QF_BVFP, QF_ABVFP, QF_AUFBVFP,
 * QF_AUFLIA, and quantified `ALL`, but rejects Z3-only non-standard extensions such as
 * `fp.to_ieee_bv`. Uses the standalone S-expression parser so comments cannot fool the check.
 */
export function isCvc5Eligible(smt2: string): boolean {
  const parsed = parseSmtScript(smt2);
  if (!parsed.ok) return false;
  const stack: SExpr[] = [];
  for (let i = 0; i < parsed.forms.length; i++) {
    stack.push(parsed.forms[i] as SExpr);
  }
  while (stack.length > 0) {
    const node = stack.pop() as SExpr;
    if (node.kind === "atom") {
      if (node.text === "fp.to_ieee_bv") return false;
      continue;
    }
    for (let i = node.items.length - 1; i >= 0; i--) {
      stack.push(node.items[i] as SExpr);
    }
  }
  return true;
}

/** Returns true iff `solver` supports the theories and syntax present in `smt2`. */
export function isSolverEligible(solver: ActiveSolver, smt2: string): boolean {
  if (solver === "z3") return true;
  if (solver === "bitwuzla") return isBitwuzlaEligible(smt2);
  return isCvc5Eligible(smt2);
}

export function z3DeterministicArgv(seed: number = DEFAULT_SOLVER_SEED): string[] {
  const s = String(normalizeSolverSeed(seed));
  return [
    "smt.random_seed=" + s,
    "sat.random_seed=" + s,
    "fp.spacer.random_seed=" + s,
    "sat.threads=1",
    "parallel.enable=false",
  ];
}

export const Z3_DETERMINISTIC_ARGV: readonly string[] = [
  "smt.random_seed=0",
  "sat.random_seed=0",
  "fp.spacer.random_seed=0",
  "sat.threads=1",
  "parallel.enable=false",
];

function solverArgv(
  solver: ActiveSolver,
  effectiveMs: number,
  rlimit: number | null,
  seed: number = DEFAULT_SOLVER_SEED,
  hasQuantifiers: boolean = false,
): string[] {
  const normSeed = normalizeSolverSeed(seed);
  if (solver === "z3") {
    return rlimit !== null
      ? ["-in", "-smt2", "rlimit=" + String(rlimit), "-t:" + String(effectiveMs), ...z3DeterministicArgv(normSeed), "-st"]
      : ["-in", "-smt2", "-t:" + String(effectiveMs), ...z3DeterministicArgv(normSeed)];
  }
  if (solver === "bitwuzla") {
    return rlimit !== null
      ? ["--lang", "smt2", "--seed", String(normSeed), "--time-limit", String(effectiveMs), "--stats"]
      : ["--lang", "smt2", "--seed", String(normSeed), "--time-limit", String(effectiveMs)];
  }
  const cvc5Base =
    rlimit !== null
      ? ["--lang", "smt2", "--rlimit-per=" + String(rlimit), "--tlimit-per=" + String(effectiveMs), "--seed=" + String(normSeed), "--stats-internal"]
      : ["--lang", "smt2", "--tlimit-per=" + String(effectiveMs), "--seed=" + String(normSeed)];
  if (hasQuantifiers) {
    cvc5Base.push("--mbqi");
  }
  return cvc5Base;
}

/**
 * Prepares an SMT-LIB2 script for the target solver:
 * - Upgrades floating-point scripts to the narrowest standard SMT-LIB2 logic (`QF_BVFP`/`QF_ABVFP`/`QF_AUFBVFP`/`ALL`).
 * - For `cvc5`, inserts an explicit `(set-logic ...)` declaration when the script omits one so
 *   `cvc5` never emits a missing-logic stderr warning or falls back to `ALL` on quantifier-free VCs.
 */
export function prepareSmt2ForSolver(solver: ActiveSolver, smt2: string): string {
  const upgraded = upgradeSmtLogicForFp(smt2);
  if (solver !== "cvc5" || upgraded.indexOf("(set-logic ") >= 0) {
    return upgraded;
  }
  const hasQuant = upgraded.indexOf("(forall ") >= 0 || upgraded.indexOf("(exists ") >= 0;
  const hasArith =
    upgraded.indexOf(" Int)") >= 0 ||
    upgraded.indexOf(" Int ") >= 0 ||
    upgraded.indexOf(" Real)") >= 0 ||
    upgraded.indexOf(" Real ") >= 0;
  const logic = hasQuant || hasArith ? "ALL" : "QF_AUFBV";
  return `(set-logic ${logic})\n${upgraded}`;
}

export type ParsedSolverStats = {
  verdict: string | null;
  steps: number | null;
  unexpected: string | null;
};

/**
 * Parses Z3 stdout when statistics are enabled (`-st` or `(get-info :all-statistics)`).
 * Fails closed unless stdout consists of exactly one verdict token followed by one balanced
 * `(:key value ...)` S-expression list. Extracts `:rlimit-count` as the deterministic step count.
 */
export function parseZ3StatsOutput(stdout: string): ParsedSolverStats {
  const rawLines = stdout.split(/\r?\n/);
  const nonEmpty: string[] = [];
  for (let i = 0; i < rawLines.length; i++) {
    const t = (rawLines[i] as string).trim();
    if (t.length > 0) nonEmpty.push(t);
  }
  if (nonEmpty.length === 0) {
    return { verdict: null, steps: null, unexpected: "z3 produced no output" };
  }
  const first = nonEmpty[0] as string;
  if (first !== "unsat" && first !== "sat" && first !== "unknown" && first !== "timeout") {
    return { verdict: null, steps: null, unexpected: nonEmpty.join(" | ").slice(0, 400) };
  }
  if (nonEmpty.length === 1) {
    return { verdict: first, steps: null, unexpected: null };
  }
  const statsText = nonEmpty.slice(1).join("\n");
  const parsed = parseSmtScript(statsText);
  if (!parsed.ok || parsed.forms.length !== 1) {
    return { verdict: null, steps: null, unexpected: nonEmpty.join(" | ").slice(0, 400) };
  }
  const form = parsed.forms[0] as SExpr;
  if (form.kind !== "list" || form.items.length % 2 !== 0) {
    return { verdict: null, steps: null, unexpected: nonEmpty.join(" | ").slice(0, 400) };
  }
  let rlimitCount: number | null = null;
  for (let i = 0; i < form.items.length; i += 2) {
    const k = form.items[i] as SExpr;
    const v = form.items[i + 1] as SExpr;
    if (k.kind !== "atom" || !k.text.startsWith(":") || v.kind !== "atom") {
      return { verdict: null, steps: null, unexpected: nonEmpty.join(" | ").slice(0, 400) };
    }
    if (k.text === ":rlimit-count" && /^[0-9]+$/.test(v.text)) {
      const n = Number(v.text);
      if (Number.isSafeInteger(n) && n >= 0) {
        rlimitCount = n;
      }
    }
  }
  return { verdict: first, steps: rlimitCount, unexpected: null };
}

/**
 * Parses Bitwuzla stdout when `--stats` is enabled.
 * Fails closed unless stdout consists of one exact verdict line followed strictly by `key: value`
 * statistic lines. Computes a deterministic step count from rewrite, CNF clause, and engine lemma
 * counters.
 */
export function parseBitwuzlaStatsOutput(stdout: string): ParsedSolverStats {
  const rawLines = stdout.split(/\r?\n/);
  const nonEmpty: string[] = [];
  for (let i = 0; i < rawLines.length; i++) {
    const t = (rawLines[i] as string).trim();
    if (t.length > 0) nonEmpty.push(t);
  }
  if (nonEmpty.length === 0) {
    return { verdict: null, steps: null, unexpected: "bitwuzla produced no output" };
  }
  const first = nonEmpty[0] as string;
  if (first !== "unsat" && first !== "sat" && first !== "unknown" && first !== "timeout") {
    return { verdict: null, steps: null, unexpected: nonEmpty.join(" | ").slice(0, 400) };
  }
  if (nonEmpty.length === 1) {
    return { verdict: first, steps: null, unexpected: null };
  }
  let rewrites = 0;
  let clauses = 0;
  let lemmas = 0;
  let sawCounter = false;
  for (let i = 1; i < nonEmpty.length; i++) {
    const line = nonEmpty[i] as string;
    const colon = line.indexOf(": ");
    if (colon <= 0) {
      return { verdict: null, steps: null, unexpected: nonEmpty.join(" | ").slice(0, 400) };
    }
    const key = line.slice(0, colon);
    const val = line.slice(colon + 2).trim();
    if (
      key.indexOf("::") < 0 ||
      !/^[A-Za-z0-9_:().-]+$/.test(key) ||
      !/^[0-9]+(\.[0-9]+)?(ms|s|us|ns|%)?$/.test(val)
    ) {
      return { verdict: null, steps: null, unexpected: nonEmpty.join(" | ").slice(0, 400) };
    }
    if (/^[0-9]+$/.test(val)) {
      const n = Number(val);
      if (Number.isSafeInteger(n) && n >= 0) {
        if (key === "rewriter::num_rewrites") {
          rewrites = n;
          sawCounter = true;
        } else if (key === "solver::bv::bitblast::cnf::num_clauses") {
          clauses = n;
          sawCounter = true;
        } else if (key === "solver::engine::lemmas::total") {
          lemmas = n;
          sawCounter = true;
        }
      }
    }
  }
  return { verdict: first, steps: sawCounter ? rewrites + clauses + lemmas : null, unexpected: null };
}

/**
 * Parses `cvc5` stdout + stderr when `--stats-internal` is enabled.
 * Fails closed unless stdout consists of one exact verdict token and every non-empty stderr line
 * is a `key = value` statistic line. Extracts `resource::resourceUnitsUsed` as the deterministic
 * step count.
 */
export function parseCvc5StatsOutput(stdout: string, stderr: string): ParsedSolverStats {
  const rawOut = stdout.split(/\r?\n/);
  const nonEmptyOut: string[] = [];
  for (let i = 0; i < rawOut.length; i++) {
    const t = (rawOut[i] as string).trim();
    if (t.length > 0) nonEmptyOut.push(t);
  }
  if (nonEmptyOut.length !== 1) {
    const detail = nonEmptyOut.length === 0 ? "cvc5 produced no output" : nonEmptyOut.join(" | ").slice(0, 400);
    return { verdict: null, steps: null, unexpected: detail };
  }
  const first = nonEmptyOut[0] as string;
  if (first !== "unsat" && first !== "sat" && first !== "unknown" && first !== "timeout") {
    return { verdict: null, steps: null, unexpected: nonEmptyOut.join(" | ").slice(0, 400) };
  }

  let unitsUsed: number | null = null;
  const rawErr = stderr.split(/\r?\n/);
  for (let i = 0; i < rawErr.length; i++) {
    const line = (rawErr[i] as string).trim();
    if (line.length === 0) continue;
    const eq = line.indexOf(" = ");
    if (eq <= 0) {
      return { verdict: null, steps: null, unexpected: line.slice(0, 400) };
    }
    const key = line.slice(0, eq);
    const val = line.slice(eq + 3).trim();
    if (!/^[A-Za-z0-9_:.-]+$/.test(key) || val.length === 0) {
      return { verdict: null, steps: null, unexpected: line.slice(0, 400) };
    }
    if (key === "resource::resourceUnitsUsed" && /^[0-9]+$/.test(val)) {
      const n = Number(val);
      if (Number.isSafeInteger(n) && n >= 0) {
        unitsUsed = n;
      }
    }
  }
  return { verdict: first, steps: unitsUsed, unexpected: null };
}

function interpretSolverExit(
  solver: ActiveSolver,
  effectiveMs: number,
  ms: number,
  exitCode: number | null,
  signal: string | null,
  stdout: string,
  stderr: string,
  timedOut: boolean,
  rlimit: number | null,
): SmtCheckResult {
  if (timedOut || signal === "SIGTERM" || signal === "SIGKILL") {
    return {
      status: "timeout",
      ms,
      detail: signal !== null ? `${solver} killed by ${signal} after ${String(effectiveMs)}ms` : `${solver} timed out after ${String(effectiveMs)}ms`,
    };
  }
  const stderrTrim = stderr.trim();
  const rawLines = stdout.split(/\r?\n/);
  const nonEmpty: string[] = [];
  for (let i = 0; i < rawLines.length; i++) {
    const t = (rawLines[i] as string).trim();
    if (t.length > 0) nonEmpty.push(t);
  }
  if (nonEmpty.length === 1 && nonEmpty[0] === "timeout" && stderrTrim.length === 0) {
    return { status: "timeout", ms, detail: "timeout" };
  }
  if (
    solver === "cvc5" &&
    (signal === "SIGABRT" || exitCode !== 0) &&
    stderrTrim.indexOf("interrupted by timeout") >= 0
  ) {
    return { status: "timeout", ms, detail: `cvc5 timed out after ${String(effectiveMs)}ms` };
  }
  if (exitCode !== 0) {
    const errDetail = (stderrTrim + " " + nonEmpty.join(" ")).trim().slice(0, 400);
    return { status: "error", ms, detail: errDetail.length > 0 ? errDetail : `${solver} exited ${String(exitCode)}` };
  }
  if (rlimit !== null && solver === "cvc5") {
    const stats = parseCvc5StatsOutput(stdout, stderr);
    if (stats.verdict === "unsat" || stats.verdict === "sat") {
      if (stats.steps === null) {
        return {
          status: "unknown",
          ms,
          detail: `cvc5 did not report resource count under rlimit (${String(rlimit)})`,
          steps: null,
        };
      }
      if (stats.steps > rlimit) {
        return {
          status: "unknown",
          ms,
          detail: `cvc5 rlimit (${String(rlimit)}) exceeded at ${String(stats.steps)} steps`,
          steps: stats.steps,
        };
      }
      return { status: stats.verdict, ms, detail: stats.verdict, steps: stats.steps };
    }
    if (stats.verdict === "timeout") {
      return { status: "timeout", ms, detail: "timeout", steps: stats.steps };
    }
    if (stats.verdict === "unknown") {
      if (stats.steps !== null && stats.steps >= rlimit) {
        return {
          status: "unknown",
          ms,
          detail: `cvc5 rlimit (${String(rlimit)}) exhausted at ${String(stats.steps)} steps`,
          steps: stats.steps,
        };
      }
      if (ms >= effectiveMs - SOFT_TIMEOUT_SLACK_MS) {
        return {
          status: "timeout",
          ms,
          detail: `${solver} timed out after ${String(effectiveMs)}ms`,
          steps: stats.steps,
        };
      }
      return { status: "unknown", ms, detail: "unknown", steps: stats.steps };
    }
    const errDetail = stats.unexpected ?? (stderrTrim + " " + nonEmpty.join(" ")).trim().slice(0, 400);
    return {
      status: "error",
      ms,
      detail: errDetail.length > 0 ? `unexpected solver output: ${errDetail}` : `${solver} produced no output`,
    };
  }
  if (rlimit !== null && solver === "bitwuzla") {
    const combinedStats =
      nonEmpty.length === 1 && stderrTrim.length > 0
        ? (nonEmpty[0] as string) + "\n" + stderrTrim
        : stdout;
    const stats = parseBitwuzlaStatsOutput(combinedStats);
    if (stats.verdict === "unsat" || stats.verdict === "sat") {
      if (stats.steps === null) {
        return {
          status: "unknown",
          ms,
          detail: `bitwuzla did not report step count under rlimit (${String(rlimit)})`,
          steps: null,
        };
      }
      if (stats.steps > rlimit) {
        return {
          status: "unknown",
          ms,
          detail: `bitwuzla rlimit (${String(rlimit)}) exceeded at ${String(stats.steps)} steps`,
          steps: stats.steps,
        };
      }
      return { status: stats.verdict, ms, detail: stats.verdict, steps: stats.steps };
    }
    if (stats.verdict === "timeout") {
      return { status: "timeout", ms, detail: "timeout", steps: stats.steps };
    }
    if (stats.verdict === "unknown") {
      return { status: "unknown", ms, detail: "unknown", steps: stats.steps };
    }
    const errDetail = (stderrTrim + " " + nonEmpty.join(" ")).trim().slice(0, 400);
    return {
      status: "error",
      ms,
      detail: errDetail.length > 0 ? `unexpected solver output: ${errDetail}` : `${solver} produced no output`,
    };
  }
  if (stderrTrim.length > 0) {
    const errDetail = (stderrTrim + " " + nonEmpty.join(" ")).trim().slice(0, 400);
    return { status: "error", ms, detail: errDetail.length > 0 ? errDetail : `${solver} exited ${String(exitCode)}` };
  }
  if (rlimit !== null) {
    const stats = parseZ3StatsOutput(stdout);
    if (stats.verdict === "unsat") {
      return { status: "unsat", ms, detail: "unsat", steps: stats.steps };
    }
    if (stats.verdict === "sat") {
      return { status: "sat", ms, detail: "sat", steps: stats.steps };
    }
    if (stats.verdict === "timeout") {
      return { status: "timeout", ms, detail: "timeout", steps: stats.steps };
    }
    if (stats.verdict === "unknown") {
      if (stats.steps !== null && stats.steps >= rlimit) {
        return {
          status: "unknown",
          ms,
          detail: `z3 rlimit (${String(rlimit)}) exhausted at ${String(stats.steps)} steps`,
          steps: stats.steps,
        };
      }
      if (ms >= effectiveMs - SOFT_TIMEOUT_SLACK_MS) {
        return {
          status: "timeout",
          ms,
          detail: `${solver} timed out after ${String(effectiveMs)}ms`,
          steps: stats.steps,
        };
      }
      return { status: "unknown", ms, detail: "unknown", steps: stats.steps };
    }
    const errDetail = stats.unexpected ?? nonEmpty.join(" | ").slice(0, 400);
    return {
      status: "error",
      ms,
      detail: errDetail.length > 0 ? `unexpected solver output: ${errDetail}` : `${solver} produced no output`,
    };
  }
  // Fail closed unless stdout is one exact solver verdict line (prevents injected echo forgery).
  if (nonEmpty.length === 1) {
    const tok = nonEmpty[0] as string;
    if (tok === "unsat") return { status: "unsat", ms, detail: "unsat" };
    if (tok === "sat") return { status: "sat", ms, detail: "sat" };
    if (tok === "unknown") {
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

export const MCP_WORKSPACE_DIR_ENV = "ZERO_MCP_WORKSPACE_DIR";

function safeRealpath(target: string): string {
  try {
    return realpathSync(target);
  } catch {
    return target;
  }
}

function normalizeForCompare(pathText: string, isWin: boolean): string {
  const unified = isWin ? pathText.replaceAll("/", "\\").toLowerCase() : pathText;
  let end = unified.length;
  const minLen = isWin && /^[a-z]:\\/.test(unified) ? 3 : 1;
  while (end > minLen && (unified.charAt(end - 1) === "\\" || unified.charAt(end - 1) === "/")) {
    end -= 1;
  }
  return unified.slice(0, end);
}

function isSameOrInsideDir(candidate: string, parentDir: string, isWin: boolean): boolean {
  const cand = normalizeForCompare(candidate, isWin);
  const parent = normalizeForCompare(parentDir, isWin);
  if (cand === parent) return true;
  const sep = isWin ? "\\" : "/";
  const prefix = parent.endsWith(sep) ? parent : parent + sep;
  return cand.startsWith(prefix);
}

function isStrictAbsoluteDir(dir: string, isWin: boolean): boolean {
  if (dir.length === 0) return false;
  if (isWin) {
    return /^[A-Za-z]:[\\/]/.test(dir);
  }
  return dir.startsWith("/");
}

/**
 * Builds a child environment for solver spawns that disables Windows cwd-first executable lookup.
 */
export function solverSpawnEnv(): Record<string, string> {
  const out: Record<string, string> = {};
  const keys = Object.keys(process.env);
  for (let i = 0; i < keys.length; i += 1) {
    const k = keys[i] as string;
    const v = process.env[k];
    if (typeof v === "string") {
      out[k] = v;
    }
  }
  out["NoDefaultCurrentDirectoryInExePath"] = "1";
  return out;
}

export type ResolveSolverExecOptions = {
  readonly pathEnv?: string;
  readonly cwd?: string;
  readonly excludeDir?: string | null;
  readonly platform?: string;
  /** When true, return only evaluator-pinned, SHA-256-verified solver paths; never fall back to PATH. */
  readonly requireTrusted?: boolean;
};

/**
 * Resolves `z3`, `bitwuzla`, or `cvc5` to an absolute executable path from validated absolute
 * `PATH` entries strictly outside `cwd` and `ZERO_MCP_WORKSPACE_DIR` (or an evaluator-pinned
 * binary when configured). When `opts.requireTrusted === true`, returns ONLY a pinned and
 * SHA-256-verified executable path and never falls back to `PATH`.
 */
export function resolveSolverExecutable(
  bin: ActiveSolver,
  opts?: ResolveSolverExecOptions,
): string | null {
  if (opts === undefined || opts.pathEnv === undefined) {
    const attested = resolveAttestedSolverExecutable(bin);
    if (attested.error !== null) {
      return null;
    }
    if (attested.trusted && attested.path !== null) {
      return attested.path;
    }
    if (opts?.requireTrusted === true) {
      return null;
    }
  }
  if (opts?.requireTrusted === true) {
    return null;
  }
  const platform = opts?.platform ?? process.platform;
  const isWin = platform === "win32";
  const pathEnv = opts?.pathEnv ?? process.env["PATH"] ?? process.env["Path"] ?? "";
  if (pathEnv.length === 0) return null;

  const cwdRaw = opts?.cwd ?? process.cwd();
  const cwdAbs = isWin ? cwdRaw : resolve(cwdRaw);
  const cwdReal = safeRealpath(cwdAbs);

  const exclRaw =
    opts?.excludeDir !== undefined ? opts.excludeDir : (process.env["ZERO_MCP_WORKSPACE_DIR"] ?? null);
  const exclAbs = exclRaw !== null && exclRaw.length > 0 ? (isWin ? exclRaw : resolve(exclRaw)) : null;
  const exclReal = exclAbs !== null ? safeRealpath(exclAbs) : null;

  const sep = isWin ? ";" : ":";
  const entries = pathEnv.split(sep);
  const fileName = isWin ? bin + ".exe" : bin;

  for (let i = 0; i < entries.length; i += 1) {
    let dir = (entries[i] as string).trim();
    if (isWin && dir.startsWith('"') && dir.endsWith('"') && dir.length >= 2) {
      dir = dir.slice(1, dir.length - 1).trim();
    }
    if (isStrictAbsoluteDir(dir, isWin) === false) {
      continue;
    }
    const dirReal = safeRealpath(dir);
    if (isSameOrInsideDir(dir, cwdAbs, isWin) || isSameOrInsideDir(dirReal, cwdReal, isWin)) {
      continue;
    }
    if (
      exclAbs !== null &&
      exclReal !== null &&
      (isSameOrInsideDir(dir, exclAbs, isWin) || isSameOrInsideDir(dirReal, exclReal, isWin))
    ) {
      continue;
    }

    const candidate = isWin
      ? (dir.endsWith("\\") || dir.endsWith("/") ? dir + fileName : dir + "\\" + fileName)
      : join(dir, fileName);

    let isRegular = false;
    try {
      isRegular = statSync(candidate).isFile();
    } catch {
      isRegular = false;
    }
    if (isRegular === false) {
      continue;
    }
    if (isWin === false) {
      try {
        accessSync(candidate, constants.X_OK);
      } catch {
        continue;
      }
    }
    const candReal = safeRealpath(candidate);
    if (isSameOrInsideDir(candReal, cwdReal, isWin)) {
      continue;
    }
    if (exclReal !== null && isSameOrInsideDir(candReal, exclReal, isWin)) {
      continue;
    }
    return candidate;
  }

  return null;
}

export function probeSolverBinary(bin: ActiveSolver, requireTrusted: boolean = false): string | null {
  const exe = resolveSolverExecutable(bin, requireTrusted ? { requireTrusted: true } : undefined);
  if (exe === null) {
    return null;
  }
  const res = spawnSync(exe, ["--version"], {
    cwd: tmpdir(),
    env: solverSpawnEnv(),
    encoding: "utf8",
    timeout: 5000,
    maxBuffer: 65536,
    windowsHide: true,
  });
  if (res.error !== undefined || res.status !== 0) {
    return null;
  }
  const firstLine = (res.stdout ?? "").split(/\r?\n/)[0] ?? "";
  const trimmed = firstLine.trim();
  return trimmed.length > 0 ? trimmed : bin;
}

function probeBinary(bin: ActiveSolver, requireTrusted: boolean = false): string | null {
  return probeSolverBinary(bin, requireTrusted);
}

export const SOLVER_INSTALL_HINT =
  "Install z3 (e.g. `apt install z3`, `brew install z3`, or `pip install z3-solver`), bitwuzla, or cvc5 and ensure it is on PATH, or pass `--solver z3|bitwuzla|cvc5`.";

export function resolveSolver(choice: SolverChoice, requireTrusted: boolean = false): SolverInfo {
  if (choice === "z3") {
    const v = probeBinary("z3", requireTrusted);
    if (v === null) {
      return { ok: false, code: "solver-not-found", message: `z3 executable not found on PATH. ${SOLVER_INSTALL_HINT}` };
    }
    return { ok: true, solver: "z3", version: v };
  }
  if (choice === "bitwuzla") {
    const v = probeBinary("bitwuzla", requireTrusted);
    if (v === null) {
      return { ok: false, code: "solver-not-found", message: `bitwuzla executable not found on PATH. ${SOLVER_INSTALL_HINT}` };
    }
    return { ok: true, solver: "bitwuzla", version: v };
  }
  if (choice === "cvc5") {
    const v = probeBinary("cvc5", requireTrusted);
    if (v === null) {
      return { ok: false, code: "solver-not-found", message: `cvc5 executable not found on PATH. ${SOLVER_INSTALL_HINT}` };
    }
    return { ok: true, solver: "cvc5", version: v };
  }
  const zv = probeBinary("z3", requireTrusted);
  if (zv !== null) return { ok: true, solver: "z3", version: zv };
  const bv = probeBinary("bitwuzla", requireTrusted);
  if (bv !== null) return { ok: true, solver: "bitwuzla", version: bv };
  const cv = probeBinary("cvc5", requireTrusted);
  if (cv !== null) return { ok: true, solver: "cvc5", version: cv };
  return {
    ok: false,
    code: "solver-not-found",
    message: `no supported SMT solver (z3, bitwuzla, or cvc5) found on PATH. ${SOLVER_INSTALL_HINT}`,
  };
}

/**
 * Resolves single or side-by-side two-solver portfolio plans across `z3`, `bitwuzla`, and `cvc5`.
 * Only probes solvers the chosen plan can actually execute (never probing an unused PATH binary
 * when an explicit single solver is requested). When `requireTrusted === true`, only pinned and
 * SHA-256-verified solver binaries are ever probed or executed. Fails closed if `--solver portfolio`
 * or `--crosscheck-solver` is requested and fewer than two solvers are available.
 */
export function resolveSolverPlan(
  choice: Exclude<SolverChoice, "none">,
  crosscheck: boolean,
  probeFn?: (bin: ActiveSolver) => string | null,
  parallelism?: number,
  requireTrusted: boolean = false,
): ResolvedSolverPlan {
  const probe = probeFn ?? ((bin: ActiveSolver) => probeBinary(bin, requireTrusted));
  const cores = parallelism !== undefined ? parallelism : availableParallelism();
  const canRace = cores >= 2;

  if (!crosscheck) {
    if (choice === "z3") {
      const zv = probe("z3");
      if (zv === null) {
        return { ok: false, code: "solver-not-found", message: `z3 executable not found on PATH. ${SOLVER_INSTALL_HINT}` };
      }
      return { ok: true, mode: "single", primary: "z3", primaryVersion: zv, secondary: null, secondaryVersion: null };
    }
    if (choice === "bitwuzla") {
      const bv = probe("bitwuzla");
      if (bv === null) {
        return { ok: false, code: "solver-not-found", message: `bitwuzla executable not found on PATH. ${SOLVER_INSTALL_HINT}` };
      }
      return { ok: true, mode: "single", primary: "bitwuzla", primaryVersion: bv, secondary: null, secondaryVersion: null };
    }
    if (choice === "cvc5") {
      const cv = probe("cvc5");
      if (cv === null) {
        return { ok: false, code: "solver-not-found", message: `cvc5 executable not found on PATH. ${SOLVER_INSTALL_HINT}` };
      }
      return { ok: true, mode: "single", primary: "cvc5", primaryVersion: cv, secondary: null, secondaryVersion: null };
    }
  }

  if (choice === "portfolio") {
    const zv = probe("z3");
    const bv = probe("bitwuzla");
    if (zv !== null && bv !== null) {
      if (!canRace) {
        return {
          ok: true,
          mode: "single",
          primary: "z3",
          primaryVersion: zv,
          secondary: crosscheck ? "bitwuzla" : null,
          secondaryVersion: crosscheck ? bv : null,
        };
      }
      return { ok: true, mode: "portfolio", primary: "z3", primaryVersion: zv, secondary: "bitwuzla", secondaryVersion: bv };
    }
    const cv = probe("cvc5");
    if (zv !== null && cv !== null) {
      if (!canRace) {
        return {
          ok: true,
          mode: "single",
          primary: "z3",
          primaryVersion: zv,
          secondary: crosscheck ? "cvc5" : null,
          secondaryVersion: crosscheck ? cv : null,
        };
      }
      return { ok: true, mode: "portfolio", primary: "z3", primaryVersion: zv, secondary: "cvc5", secondaryVersion: cv };
    }
    if (cv !== null && bv !== null) {
      if (!canRace) {
        return {
          ok: true,
          mode: "single",
          primary: "cvc5",
          primaryVersion: cv,
          secondary: crosscheck ? "bitwuzla" : null,
          secondaryVersion: crosscheck ? bv : null,
        };
      }
      return { ok: true, mode: "portfolio", primary: "cvc5", primaryVersion: cv, secondary: "bitwuzla", secondaryVersion: bv };
    }
    return {
      ok: false,
      code: "solver-not-found",
      message: `--solver portfolio requires at least two supported SMT solvers (z3, bitwuzla, or cvc5) on PATH. ${SOLVER_INSTALL_HINT}`,
    };
  }

  if (crosscheck) {
    if (choice === "z3") {
      const zv = probe("z3");
      const bv = probe("bitwuzla");
      if (zv !== null && bv !== null) {
        return { ok: true, mode: "single", primary: "z3", primaryVersion: zv, secondary: "bitwuzla", secondaryVersion: bv };
      }
      const cv = bv === null ? probe("cvc5") : null;
      if (zv !== null && cv !== null) {
        return { ok: true, mode: "single", primary: "z3", primaryVersion: zv, secondary: "cvc5", secondaryVersion: cv };
      }
      return {
        ok: false,
        code: "solver-not-found",
        message: `--crosscheck-solver with --solver z3 requires z3 and a second solver (bitwuzla or cvc5) on PATH. ${SOLVER_INSTALL_HINT}`,
      };
    }
    if (choice === "bitwuzla") {
      const bv = probe("bitwuzla");
      const zv = probe("z3");
      if (bv !== null && zv !== null) {
        return { ok: true, mode: "single", primary: "bitwuzla", primaryVersion: bv, secondary: "z3", secondaryVersion: zv };
      }
      const cv = zv === null ? probe("cvc5") : null;
      if (bv !== null && cv !== null) {
        return { ok: true, mode: "single", primary: "bitwuzla", primaryVersion: bv, secondary: "cvc5", secondaryVersion: cv };
      }
      return {
        ok: false,
        code: "solver-not-found",
        message: `--crosscheck-solver with --solver bitwuzla requires bitwuzla and a second solver (z3 or cvc5) on PATH. ${SOLVER_INSTALL_HINT}`,
      };
    }
    if (choice === "cvc5") {
      const cv = probe("cvc5");
      const zv = probe("z3");
      if (cv !== null && zv !== null) {
        return { ok: true, mode: "single", primary: "cvc5", primaryVersion: cv, secondary: "z3", secondaryVersion: zv };
      }
      const bv = zv === null ? probe("bitwuzla") : null;
      if (cv !== null && bv !== null) {
        return { ok: true, mode: "single", primary: "cvc5", primaryVersion: cv, secondary: "bitwuzla", secondaryVersion: bv };
      }
      return {
        ok: false,
        code: "solver-not-found",
        message: `--crosscheck-solver with --solver cvc5 requires cvc5 and a second solver (z3 or bitwuzla) on PATH. ${SOLVER_INSTALL_HINT}`,
      };
    }
    // choice === "auto" with crosscheck
    const zv = probe("z3");
    const bv = probe("bitwuzla");
    if (zv !== null && bv !== null) {
      return { ok: true, mode: canRace ? "portfolio" : "single", primary: "z3", primaryVersion: zv, secondary: "bitwuzla", secondaryVersion: bv };
    }
    const cv = probe("cvc5");
    if (zv !== null && cv !== null) {
      return { ok: true, mode: canRace ? "portfolio" : "single", primary: "z3", primaryVersion: zv, secondary: "cvc5", secondaryVersion: cv };
    }
    if (cv !== null && bv !== null) {
      return { ok: true, mode: canRace ? "portfolio" : "single", primary: "cvc5", primaryVersion: cv, secondary: "bitwuzla", secondaryVersion: bv };
    }
    return {
      ok: false,
      code: "solver-not-found",
      message: `--crosscheck-solver requires at least two supported SMT solvers (z3, bitwuzla, or cvc5) on PATH. ${SOLVER_INSTALL_HINT}`,
    };
  }

  // choice === "auto" without crosscheck
  const zv = probe("z3");
  const bv = probe("bitwuzla");
  if (zv !== null && bv !== null && canRace) {
    return { ok: true, mode: "portfolio", primary: "z3", primaryVersion: zv, secondary: "bitwuzla", secondaryVersion: bv };
  }
  if (zv !== null) {
    return { ok: true, mode: "single", primary: "z3", primaryVersion: zv, secondary: null, secondaryVersion: null };
  }
  if (bv !== null) {
    return { ok: true, mode: "single", primary: "bitwuzla", primaryVersion: bv, secondary: null, secondaryVersion: null };
  }
  const cv = probe("cvc5");
  if (cv !== null) {
    return { ok: true, mode: "single", primary: "cvc5", primaryVersion: cv, secondary: null, secondaryVersion: null };
  }
  return {
    ok: false,
    code: "solver-not-found",
    message: `no supported SMT solver (z3, bitwuzla, or cvc5) found on PATH. ${SOLVER_INSTALL_HINT}`,
  };
}

function runSmt2ExactBudget(
  solver: ActiveSolver,
  smt2: string,
  rawBudgetMs: number,
  rawRlimit?: number | null,
  rawSeed?: number,
  requireTrusted: boolean = false,
): SmtCheckResult {
  const rlimit = normalizeRlimit(rawRlimit);
  const seed = normalizeSolverSeed(rawSeed);
  const budgetMs = Math.floor(rawBudgetMs);
  if (!Number.isFinite(budgetMs) || budgetMs <= 0) {
    return { status: "timeout", ms: 0, detail: `${solver} cumulative VC time limit exhausted` };
  }
  const effectiveMs = budgetMs > MAX_TIMEOUT_MS ? MAX_TIMEOUT_MS : budgetMs;
  const exe = resolveSolverExecutable(solver, requireTrusted ? { requireTrusted: true } : undefined);
  if (exe === null) {
    return {
      status: "error",
      ms: 0,
      detail: requireTrusted
        ? `${solver} is not pinned in evaluator solver config under --require-trusted-solver`
        : `${solver} executable not found on PATH outside working directory`,
    };
  }
  const effectiveSmt2 = prepareSmt2ForSolver(solver, smt2);
  const hasQuant = effectiveSmt2.indexOf("(forall ") >= 0 || effectiveSmt2.indexOf("(exists ") >= 0;
  const args = solverArgv(solver, effectiveMs, rlimit, seed, hasQuant);

  const t0 = Date.now();
  const res = spawnSync(exe, args, {
    cwd: tmpdir(),
    env: solverSpawnEnv(),
    input: effectiveSmt2,
    encoding: "utf8",
    timeout: effectiveMs + HARD_KILL_GRACE_MS,
    maxBuffer: MAX_SOLVER_OUTPUT_BYTES,
    windowsHide: true,
  });
  const ms = Date.now() - t0;

  if (res.error !== undefined) {
    const emsg = res.error.message;
    if (emsg.indexOf("ETIMEDOUT") >= 0) {
      return { status: "timeout", ms, detail: `${solver} timed out after ${String(effectiveMs)}ms` };
    }
    return { status: "error", ms, detail: `${solver} spawn failed: ${emsg}` };
  }
  return interpretSolverExit(
    solver,
    effectiveMs,
    ms,
    res.status,
    res.signal ?? null,
    res.stdout ?? "",
    res.stderr ?? "",
    false,
    rlimit,
  );
}

export function runSmt2(
  solver: ActiveSolver,
  smt2: string,
  timeoutMs: number,
  rlimit?: number | null,
): SmtCheckResult {
  return runSmt2ExactBudget(solver, smt2, clampSolverTimeout(timeoutMs), rlimit, DEFAULT_SOLVER_SEED, false);
}

/** Runs `runSmt2` strictly against evaluator-pinned, SHA-256-verified solver paths (never PATH). */
export function runSmt2Trusted(
  solver: ActiveSolver,
  smt2: string,
  timeoutMs: number,
  rlimit?: number | null,
): SmtCheckResult {
  return runSmt2ExactBudget(solver, smt2, clampSolverTimeout(timeoutMs), rlimit, DEFAULT_SOLVER_SEED, true);
}

/**
 * Spawns one solver process asynchronously with an exact millisecond budget, optional
 * deterministic solver step limit, and explicit seed.
 */
function startSmt2AsyncSeeded(
  solver: ActiveSolver,
  smt2: string,
  rawBudgetMs: number,
  rawRlimit: number | null | undefined,
  rawSeed: number | undefined,
): AsyncSolverHandle {
  const rlimit = normalizeRlimit(rawRlimit);
  const seed = normalizeSolverSeed(rawSeed);
  const budgetMs = Math.floor(rawBudgetMs);
  if (!Number.isFinite(budgetMs) || budgetMs <= 0) {
    return {
      solver,
      promise: Promise.resolve({ status: "timeout", ms: 0, detail: `${solver} cumulative VC time limit exhausted` }),
      cancel: () => {},
    };
  }
  const effectiveMs = budgetMs > MAX_TIMEOUT_MS ? MAX_TIMEOUT_MS : budgetMs;
  const exe = resolveSolverExecutable(solver);
  if (exe === null) {
    return {
      solver,
      promise: Promise.resolve({
        status: "error",
        ms: 0,
        detail: `${solver} executable not found on PATH outside working directory`,
      }),
      cancel: () => {},
    };
  }
  const effectiveSmt2 = prepareSmt2ForSolver(solver, smt2);
  const hasQuant = effectiveSmt2.indexOf("(forall ") >= 0 || effectiveSmt2.indexOf("(exists ") >= 0;
  const args = solverArgv(solver, effectiveMs, rlimit, seed, hasQuant);
  const t0 = Date.now();
  const child = spawn(exe, args, {
    cwd: tmpdir(),
    env: solverSpawnEnv(),
    stdio: ["pipe", "pipe", "pipe"],
    windowsHide: true,
  });

  let settled = false;
  let cancelled = false;
  let hardTimedOut = false;
  let stdout = "";
  let stderr = "";
  let outBytes = 0;
  let overflowed = false;

  const timer = setTimeout(() => {
    if (!settled) {
      hardTimedOut = true;
      try {
        child.kill("SIGKILL");
      } catch {
        // ignore if already exited
      }
    }
  }, effectiveMs + HARD_KILL_GRACE_MS);

  const cancel = (): void => {
    if (settled) return;
    cancelled = true;
    clearTimeout(timer);
    try {
      child.kill("SIGKILL");
    } catch {
      // ignore if already exited
    }
  };

  const promise = new Promise<SmtCheckResult>((resolve) => {
    const finish = (res: SmtCheckResult): void => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolve(res);
    };

    if (child.stdout !== null) {
      child.stdout.on("data", (chunk: Buffer) => {
        outBytes += chunk.length;
        if (outBytes > MAX_SOLVER_OUTPUT_BYTES) {
          overflowed = true;
          try {
            child.kill("SIGKILL");
          } catch {
            // ignore
          }
          return;
        }
        stdout += chunk.toString("utf8");
      });
    }
    if (child.stderr !== null) {
      child.stderr.on("data", (chunk: Buffer) => {
        outBytes += chunk.length;
        if (outBytes > MAX_SOLVER_OUTPUT_BYTES) {
          overflowed = true;
          try {
            child.kill("SIGKILL");
          } catch {
            // ignore
          }
          return;
        }
        stderr += chunk.toString("utf8");
      });
    }
    if (child.stdin !== null) {
      child.stdin.on("error", () => {
        // EPIPE when solver exits early before consuming stdin
      });
      child.stdin.end(effectiveSmt2);
    }

    child.on("error", (err: Error) => {
      finish({ status: "error", ms: Date.now() - t0, detail: `${solver} spawn failed: ${err.message}` });
    });

    child.on("close", (code: number | null, signal: NodeJS.Signals | null) => {
      const ms = Date.now() - t0;
      if (cancelled) {
        finish({ status: "timeout", ms, detail: `${solver} cancelled after sibling solver decided` });
        return;
      }
      if (overflowed) {
        finish({ status: "error", ms, detail: `${solver} output exceeded ${String(MAX_SOLVER_OUTPUT_BYTES)} bytes` });
        return;
      }
      finish(interpretSolverExit(solver, effectiveMs, ms, code, signal, stdout, stderr, hardTimedOut, rlimit));
    });
  });

  return { solver, promise, cancel };
}

/**
 * Spawns one solver process asynchronously with an exact millisecond budget (and optional
 * deterministic solver step limit) and a `cancel()` handle that kills it with SIGKILL
 * immediately when a racing sibling wins. Kept at exact 4-parameter `AsyncQueryStarter` arity.
 */
export function startSmt2Async(
  solver: ActiveSolver,
  smt2: string,
  rawBudgetMs: number,
  rawRlimit?: number | null,
): AsyncSolverHandle {
  return startSmt2AsyncSeeded(solver, smt2, rawBudgetMs, rawRlimit, DEFAULT_SOLVER_SEED);
}

/**
 * Runs two solvers side by side on the same SMT-LIB2 query (defaults to `z3` + `bitwuzla`).
 * The first decisive answer (`sat` or `unsat`) wins and immediately cancels the slower solver.
 * If the first solver to exit returns non-decisive (`unknown`, `timeout`, `error`), the
 * second solver continues running until it decides or the budget expires.
 */
export async function raceSolversSideBySide(
  smt2: string,
  budgetMs: number,
  startFn?: AsyncQueryStarter,
  rlimit?: number | null,
  primary: ActiveSolver = "z3",
  secondary: ActiveSolver = "bitwuzla",
): Promise<RaceOutcome> {
  const starter: AsyncQueryStarter = startFn ?? startSmt2Async;
  const hA = starter(primary, smt2, budgetMs, rlimit);
  const hB = starter(secondary, smt2, budgetMs, rlimit);

  return new Promise<RaceOutcome>((resolve) => {
    let decided = false;
    let finishedCount = 0;
    const attempts: SideBySideAttempt[] = [];
    let lastAttempt: SideBySideAttempt | null = null;

    const onDone = (mine: AsyncSolverHandle, other: AsyncSolverHandle, res: SmtCheckResult): void => {
      finishedCount += 1;
      if (decided) return;
      const att: SideBySideAttempt = { solver: mine.solver, result: res };
      attempts.push(att);
      lastAttempt = att;
      if (res.status === "unsat" || res.status === "sat") {
        decided = true;
        const otherStillRunning = finishedCount < 2;
        other.cancel();
        if (otherStillRunning) {
          attempts.push({
            solver: other.solver,
            result: {
              status: "timeout",
              ms: res.ms,
              detail: `${other.solver} cancelled after ${mine.solver} decided`,
            },
          });
        }
        resolve({
          winner: mine.solver,
          result: res,
          attempts,
          loserCancelled: otherStillRunning,
        });
        return;
      }
      if (finishedCount >= 2 && lastAttempt !== null) {
        decided = true;
        resolve({
          winner: lastAttempt.solver,
          result: lastAttempt.result,
          attempts,
          loserCancelled: false,
        });
      }
    };

    void hA.promise.then((r) => onDone(hA, hB, r));
    void hB.promise.then((r) => onDone(hB, hA, r));
  });
}

/**
 * Runs two solvers side by side on the same query (defaults to `z3` + `bitwuzla`) and waits for
 * both to finish to check two-solver agreement. Fails closed on any `sat`/`unsat` disagreement or
 * if either solver fails to confirm the verdict.
 */
export async function crosscheckSolversSideBySide(
  smt2: string,
  budgetMs: number,
  startFn?: AsyncQueryStarter,
  rlimit?: number | null,
  primarySolver: ActiveSolver = "z3",
  secondarySolver: ActiveSolver = "bitwuzla",
): Promise<{
  z3: SmtCheckResult;
  bitwuzla: SmtCheckResult;
  primary: SmtCheckResult;
  secondary: SmtCheckResult;
  primarySolver: ActiveSolver;
  secondarySolver: ActiveSolver;
  agreed: boolean;
  disagreed: boolean;
  combined: SmtCheckResult;
}> {
  const starter: AsyncQueryStarter = startFn ?? startSmt2Async;
  const hA = starter(primarySolver, smt2, budgetMs, rlimit);
  const hB = starter(secondarySolver, smt2, budgetMs, rlimit);
  const results = await Promise.all([hA.promise, hB.promise]);
  const rA = results[0] as SmtCheckResult;
  const rB = results[1] as SmtCheckResult;
  const wallMs = rA.ms > rB.ms ? rA.ms : rB.ms;
  const z3Res = primarySolver === "z3" ? rA : secondarySolver === "z3" ? rB : rA;
  const bwRes = primarySolver === "bitwuzla" ? rA : secondarySolver === "bitwuzla" ? rB : rB;

  if ((rA.status === "unsat" && rB.status === "unsat") || (rA.status === "sat" && rB.status === "sat")) {
    return {
      z3: z3Res,
      bitwuzla: bwRes,
      primary: rA,
      secondary: rB,
      primarySolver,
      secondarySolver,
      agreed: true,
      disagreed: false,
      combined: { status: rA.status, ms: wallMs, detail: rA.status },
    };
  }
  if ((rA.status === "unsat" && rB.status === "sat") || (rA.status === "sat" && rB.status === "unsat")) {
    return {
      z3: z3Res,
      bitwuzla: bwRes,
      primary: rA,
      secondary: rB,
      primarySolver,
      secondarySolver,
      agreed: false,
      disagreed: true,
      combined: {
        status: "error",
        ms: wallMs,
        detail: `solver disagreement on ${sha256Smt(smt2)}: ${primarySolver}=${rA.status} vs ${secondarySolver}=${rB.status}`,
      },
    };
  }
  const failStatus: SmtCheckStatus =
    rA.status !== "unsat" && rA.status !== "sat" ? rA.status : rB.status;
  return {
    z3: z3Res,
    bitwuzla: bwRes,
    primary: rA,
    secondary: rB,
    primarySolver,
    secondarySolver,
    agreed: false,
    disagreed: false,
    combined: {
      status: failStatus,
      ms: wallMs,
      detail: `crosscheck unconfirmed: ${primarySolver}=${rA.status} (${rA.detail}) vs ${secondarySolver}=${rB.status} (${rB.detail})`,
    },
  };
}

function u64HexToDecimal(hex16: string): string {
  // Exact 64-bit unsigned hex -> decimal without BigInt (scriptc --strict safe).
  const digits: number[] = [0];
  for (let i = 0; i < hex16.length; i++) {
    const c = hex16.charCodeAt(i);
    const v = c >= 48 && c <= 57 ? c - 48 : c >= 65 && c <= 70 ? c - 55 : c - 87;
    let carry = v;
    for (let j = 0; j < digits.length; j++) {
      const cur = (digits[j] as number) * 16 + carry;
      digits[j] = cur % 10;
      carry = Math.floor(cur / 10);
    }
    while (carry > 0) {
      digits.push(carry % 10);
      carry = Math.floor(carry / 10);
    }
  }
  let out = "";
  for (let j = digits.length - 1; j >= 0; j--) out += String(digits[j] as number);
  return out;
}

/**
 * Verify via exact S-expression sort inference that every `(bvadd ...)`, `(bvsub ...)`,
 * `(bvult ...)`, `(bvule ...)`, `(bvugt ...)`, and `(bvuge ...)` in `text` has strictly
 * `bv64` operands (never `bv8`), so rewriting them to `uadd64`/`usub64`/`<`/`<=`/`>`/`>=`
 * is a 100% bit-exact isomorphism.
 */
function checkBv64LinearExpr(
  text: string,
  bv64Vars: Set<string>,
  bv8Vars: Set<string>,
  memVars: Set<string>,
  boolVars: Set<string>,
  ufNames: Set<string>,
): boolean {
  const n = text.length;
  let pos = 0;
  function skipWs(): void {
    while (pos < n) {
      const c = text.charCodeAt(pos);
      if (c === 32 || c === 9 || c === 10 || c === 13) pos += 1;
      else break;
    }
  }
  function inferSort(depth: number): "bv64" | "bv8" | "bool" | "mem" | null {
    if (depth > 256) return null;
    skipWs();
    if (pos >= n) return null;
    if (text.charCodeAt(pos) !== 40) {
      const start = pos;
      while (pos < n) {
        const c = text.charCodeAt(pos);
        if (c === 32 || c === 9 || c === 10 || c === 13 || c === 40 || c === 41) break;
        pos += 1;
      }
      const tok = text.slice(start, pos);
      if (tok === "true" || tok === "false") return "bool";
      if (tok.startsWith("#x")) {
        if (tok.length === 18) return "bv64";
        if (tok.length === 4) return "bv8";
        return null;
      }
      if (bv64Vars.has(tok)) return "bv64";
      if (bv8Vars.has(tok)) return "bv8";
      if (memVars.has(tok)) return "mem";
      if (boolVars.has(tok)) return "bool";
      return null;
    }
    pos += 1; // '('
    skipWs();
    const headStart = pos;
    while (pos < n) {
      const c = text.charCodeAt(pos);
      if (c === 32 || c === 9 || c === 10 || c === 13 || c === 40 || c === 41) break;
      pos += 1;
    }
    const head = text.slice(headStart, pos);
    const args: ("bv64" | "bv8" | "bool" | "mem")[] = [];
    while (true) {
      skipWs();
      if (pos >= n) return null;
      if (text.charCodeAt(pos) === 41) {
        pos += 1;
        break;
      }
      const a = inferSort(depth + 1);
      if (a === null) return null;
      args.push(a);
    }
    if (head === "assert") return args.length === 1 && args[0] === "bool" ? "bool" : null;
    if (head === "not") return args.length === 1 && args[0] === "bool" ? "bool" : null;
    if (head === "and" || head === "or" || head === "=>") {
      for (let i = 0; i < args.length; i++) if (args[i] !== "bool") return null;
      return "bool";
    }
    if (head === "=") {
      return args.length === 2 && args[0] === args[1] ? "bool" : null;
    }
    if (head === "ite") {
      return args.length === 3 && args[0] === "bool" && args[1] === args[2] ? (args[1] ?? null) : null;
    }
    if (head === "bvadd" || head === "bvsub") {
      return args.length === 2 && args[0] === "bv64" && args[1] === "bv64" ? "bv64" : null;
    }
    if (head === "bvult" || head === "bvule" || head === "bvugt" || head === "bvuge") {
      return args.length === 2 && args[0] === "bv64" && args[1] === "bv64" ? "bool" : null;
    }
    if (head === "select") {
      return args.length === 2 && args[0] === "mem" && args[1] === "bv64" ? "bv8" : null;
    }
    if (head === "store") {
      return args.length === 3 && args[0] === "mem" && args[1] === "bv64" && args[2] === "bv8" ? "mem" : null;
    }
    if (ufNames.has(head)) {
      return args.length === 1 && args[0] === "bv64" ? "bv64" : null;
    }
    return null;
  }
  const s = inferSort(0);
  skipWs();
  return s === "bool" && pos === n;
}

/**
 * Exact bit-precise isomorphism from linear 64-bit `QF_AUFBV` (`bvadd`/`bvsub`/unsigned
 * comparisons + 8-bit memory arrays + `fold_k` UFs) to `QF_AUFLIA` using exact mod-2^64
 * arithmetic (`uadd64`/`usub64`). Returns `null` if any non-linear BV op, unsupported
 * bit-width, quantifier, or 8-bit arithmetic/comparison appears.
 */
function tryConvertQfBvToQfAuflia(smt: string): string | null {
  if (smtUsesFloatingPointTheory(smt)) {
    return null;
  }
  if (
    /\b(?:bvand|bvor|bvxor|bvshl|bvlshr|bvashr|bvmul|bvudiv|bvurem|bvsdiv|bvsrem|bvslt|bvsle|bvsgt|bvsge|bvnot|bvneg|extract|concat|zero_extend|sign_extend|forall|exists|let)\b/.test(
      smt,
    )
  ) {
    return null;
  }
  let bvPos = 0;
  while ((bvPos = smt.indexOf("(_ BitVec ", bvPos)) >= 0) {
    const after = smt.slice(bvPos + 10);
    if (!after.startsWith("64)") && !after.startsWith("8)")) return null;
    bvPos += 10;
  }
  const lines = smt.split("\n");
  const out: string[] = [
    "(set-logic QF_AUFLIA)",
    "(set-option :produce-models false)",
    "(define-fun M64 () Int 18446744073709551616)",
    "(define-fun uadd64 ((a Int) (b Int)) Int (ite (< (+ a b) M64) (+ a b) (- (+ a b) M64)))",
    "(define-fun usub64 ((a Int) (b Int)) Int (ite (>= a b) (- a b) (+ (- a b) M64)))",
  ];
  const rangeAsserts: string[] = [];
  const bv64Vars = new Set<string>();
  const bv8Vars = new Set<string>();
  const memVars = new Set<string>();
  const boolVars = new Set<string>();
  const ufNames = new Set<string>();
  const ufTerms = new Set<string>();

  const isReservedLiaName = (nm: string): boolean => nm === "M64" || nm === "uadd64" || nm === "usub64";

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i] as string;
    if (line.length === 0 || line.startsWith(";") || line.startsWith("(set-logic ") || line.startsWith("(set-option ")) continue;
    let m: RegExpExecArray | null;
    if ((m = /^\(declare-const ([a-zA-Z0-9_]+) \(_ BitVec 64\)\)$/.exec(line)) !== null) {
      const nm = m[1] as string;
      if (isReservedLiaName(nm)) return null;
      bv64Vars.add(nm);
      out.push("(declare-const " + nm + " Int)");
      rangeAsserts.push("(assert (and (<= 0 " + nm + ") (< " + nm + " M64)))");
      continue;
    }
    if ((m = /^\(declare-const ([a-zA-Z0-9_]+) \(_ BitVec 8\)\)$/.exec(line)) !== null) {
      const nm = m[1] as string;
      if (isReservedLiaName(nm)) return null;
      bv8Vars.add(nm);
      out.push("(declare-const " + nm + " Int)");
      rangeAsserts.push("(assert (and (<= 0 " + nm + ") (< " + nm + " 256)))");
      continue;
    }
    if ((m = /^\(declare-const ([a-zA-Z0-9_]+) \(Array \(_ BitVec 64\) \(_ BitVec 8\)\)\)$/.exec(line)) !== null) {
      const nm = m[1] as string;
      if (isReservedLiaName(nm)) return null;
      memVars.add(nm);
      out.push("(declare-const " + nm + " (Array Int Int))");
      continue;
    }
    if ((m = /^\(declare-const ([a-zA-Z0-9_]+) Bool\)$/.exec(line)) !== null) {
      const nm = m[1] as string;
      if (isReservedLiaName(nm)) return null;
      boolVars.add(nm);
      out.push(line);
      continue;
    }
    if ((m = /^\(declare-fun ([a-zA-Z0-9_]+) \(\(_ BitVec 64\)\) \(_ BitVec 64\)\)$/.exec(line)) !== null) {
      const nm = m[1] as string;
      if (isReservedLiaName(nm)) return null;
      ufNames.add(nm);
      out.push("(declare-fun " + nm + " (Int) Int)");
      continue;
    }
    if (line.startsWith("(declare-const ") || line.startsWith("(declare-fun ")) {
      return null;
    }
    if (line === "(check-sat)") {
      for (const ft of ufTerms) {
        rangeAsserts.push("(assert (and (<= 0 " + ft + ") (< " + ft + " M64)))");
      }
      for (let k = 0; k < rangeAsserts.length; k++) out.push(rangeAsserts[k] as string);
      out.push("(check-sat)");
      continue;
    }
    if (!checkBv64LinearExpr(line, bv64Vars, bv8Vars, memVars, boolVars, ufNames)) {
      return null;
    }
    let rw = line
      .replace(/#x([0-9a-fA-F]{16})\b/g, (_all: string, h: string) => u64HexToDecimal(h))
      .replace(/#x([0-9a-fA-F]{2})\b/g, (_all: string, h: string) => String(parseInt(h, 16)))
      .replace(/\bbvadd\b/g, "uadd64")
      .replace(/\bbvsub\b/g, "usub64")
      .replace(/\bbvult\b/g, "<")
      .replace(/\bbvule\b/g, "<=")
      .replace(/\bbvugt\b/g, ">")
      .replace(/\bbvuge\b/g, ">=");
    if (rw.indexOf("#x") >= 0 || rw.indexOf("#b") >= 0) return null;
    let fPos = 0;
    while ((fPos = rw.indexOf("(fold_", fPos)) >= 0) {
      let d = 0;
      let q = fPos;
      for (; q < rw.length; q++) {
        const ch = rw.charCodeAt(q);
        if (ch === 40) d += 1;
        else if (ch === 41) {
          d -= 1;
          if (d === 0) {
            q += 1;
            break;
          }
        }
      }
      ufTerms.add(rw.slice(fPos, q));
      fPos += 1;
    }
    out.push(rw);
  }
  return out.join("\n") + "\n";
}

function roleFor(
  scope: "main" | "callee" | "callee_entailment",
  kind:
    | "non_vacuity"
    | "original"
    | "reduced_part"
    | "lia_fastpath"
    | "refute_confirmation"
    | "fallback_original"
    | "crosscheck",
): SolvedQueryRole {
  if (scope === "callee_entailment") {
    if (kind === "crosscheck") return "callee_crosscheck";
    if (kind === "lia_fastpath") return "callee_lia_fastpath";
    return "callee_entailment";
  }
  if (scope === "callee") {
    if (kind === "non_vacuity") return "callee_non_vacuity";
    if (kind === "reduced_part") return "callee_reduced_part";
    if (kind === "lia_fastpath") return "callee_lia_fastpath";
    if (kind === "refute_confirmation") return "callee_refute_confirmation";
    if (kind === "fallback_original") return "callee_fallback_original";
    if (kind === "crosscheck") return "callee_crosscheck";
    return "callee_original";
  }
  return kind;
}

function sumQuerySteps(queries: readonly SolvedQueryRecord[]): number | null {
  let total = 0;
  let seen = false;
  for (let i = 0; i < queries.length; i++) {
    const s = (queries[i] as SolvedQueryRecord).steps;
    if (s !== undefined && s !== null) {
      total += s;
      seen = true;
    }
  }
  return seen ? total : null;
}

/**
 * Returns true iff `partSmt2` has byte-identical declarations/premises to `origSmt2` and its
 * negated goal is a non-empty subset of the top-level conjuncts of `origSmt2`'s goal. Any `sat`
 * model of such a part is mathematically guaranteed to be a genuine unweakened model of `origSmt2`.
 */
function isExactGoalConjunctSplit(origSmt2: string, partSmt2: string): boolean {
  const oLines = origSmt2.trim().split("\n");
  const pLines = partSmt2.trim().split("\n");
  if (oLines.length < 2 || oLines.length !== pLines.length) return false;
  if (oLines[oLines.length - 1] !== "(check-sat)" || pLines[pLines.length - 1] !== "(check-sat)") return false;
  for (let i = 0; i < oLines.length - 2; i++) {
    if (oLines[i] !== pLines[i]) return false;
  }
  const oGoalLine = oLines[oLines.length - 2] as string;
  const pGoalLine = pLines[pLines.length - 2] as string;
  if (!oGoalLine.startsWith("(assert (not ") || !oGoalLine.endsWith("))")) return false;
  if (!pGoalLine.startsWith("(assert (not ") || !pGoalLine.endsWith("))")) return false;
  const oGoal = oGoalLine.slice("(assert (not ".length, oGoalLine.length - 2);
  const pGoal = pGoalLine.slice("(assert (not ".length, pGoalLine.length - 2);
  const oClauses = splitSmtTopAndClauses(oGoal);
  const pClauses = splitSmtTopAndClauses(pGoal);
  const oSet = new Set<string>(oClauses);
  return pClauses.length > 0 && pClauses.every((c) => oSet.has(c));
}

/**
 * Synchronous single-solver VC execution with Gate 0 reduction check, cumulative deadline
 * (or deterministic `rlimit` step budget), and query-digest recording.
 */
export function solveVcWithEvidence(opts: SolveVcOptions): VcSolveResult {
  const scope = opts.roleScope ?? "main";
  const calleeTarget = opts.calleeTarget ?? null;
  const rlimit = normalizeRlimit(opts.rlimit);
  const seed = normalizeSolverSeed(opts.seed);
  const runner: QueryRunner =
    opts.runQuery ?? ((solver, smt2, remMs, rl) => runSmt2ExactBudget(solver, smt2, remMs, rl, seed));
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
      steps: res.steps !== undefined && res.steps !== null ? res.steps : undefined,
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

  const LIA_FASTPATH_CAP_MS = 1_500;
  /* The share of a VC's deadline the reduction may spend before the original formula is asked. */
  const REDUCTION_BUDGET_SHARE = 0.75;
  const allowLiaFastpath = opts.disableLiaFastpath !== true && vc.kind === "proof" && opts.solver === "z3";

  function runWithCumulativeBudget(
    role: SolvedQueryRole,
    partIndex: number | null,
    smt2: string,
    reductionChecked: boolean,
    capMs?: number,
  ): SmtCheckResult {
    if (allowLiaFastpath && role !== "refute_confirmation" && role !== "callee_refute_confirmation") {
      const remLia = rlimit !== null ? deadline.limitMs : remainingBudgetMs(deadline, nowFn());
      if (rlimit !== null || remLia > 0) {
        const liaSmt2 = tryCheckedLowerQfBvToQfAuflia(smt2);
        if (liaSmt2 !== null) {
          const lr = runner("z3", liaSmt2, rlimit !== null ? deadline.limitMs : Math.min(remLia, LIA_FASTPATH_CAP_MS), rlimit);
          record(roleFor(scope, "lia_fastpath"), partIndex, liaSmt2, lr, true);
          if (lr.status === "unsat") {
            return lr;
          }
          totalMs += lr.ms;
        }
      }
    }
    const rem = rlimit !== null ? deadline.limitMs : remainingBudgetMs(deadline, nowFn());
    if (rlimit === null && rem <= 0) {
      const toRes: SmtCheckResult = {
        status: "timeout",
        ms: 0,
        detail: `${opts.solver} cumulative VC time limit (${String(deadline.limitMs)}ms) exhausted`,
      };
      record(role, partIndex, smt2, toRes, reductionChecked);
      return toRes;
    }
    const budget = rlimit !== null ? deadline.limitMs : capMs !== undefined && capMs < rem ? capMs : rem;
    const res = runner(opts.solver, smt2, budget, rlimit);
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
      reductionStatus = "rejected";
      reductionError = check.code + ": " + check.message;
    } else {
      /* The reduction cross-checks a weakening of the VC, and the original formula still has to
       * be asked when it does not close. Give it at most its share of the deadline, so a large
       * fan-out cannot starve the proof of the VC itself. */
      const reductionBudgetMs =
        rlimit !== null ? Number.POSITIVE_INFINITY : Math.floor(deadline.limitMs * REDUCTION_BUDGET_SHARE);
      let allUnsat = true;
      let satPartSmt2: string | null = null;
      for (let p = 0; p < candidateParts.length; p++) {
        if (totalMs >= reductionBudgetMs) {
          allUnsat = false;
          break;
        }
        const partSmt = candidateParts[p] as string;
        const partCapMs = rlimit !== null ? undefined : Math.max(1, reductionBudgetMs - totalMs);
        const pr = runWithCumulativeBudget(roleFor(scope, "reduced_part"), p, partSmt, true, partCapMs);
        totalMs += pr.ms;
        if (pr.status !== "unsat") {
          allUnsat = false;
          if (pr.status === "sat") {
            satPart = pr;
            satPartSmt2 = partSmt;
          }
          break;
        }
      }
      if (allUnsat) {
        return {
          status: "unsat",
          ms: totalMs,
          steps: sumQuerySteps(queries),
          detail: "unsat",
          solverDisagreement: false,
          reductionChecked: true,
          reductionStatus: "checked",
          reductionError: null,
          crosscheck: { enabled: false, agreed: 0, disagreed: 0, ineligible: 0 },
          solvedQueryDigests: digests,
          queries,
        };
      }
      if (vc.exactConjunctSplit === true && satPart !== null && satPartSmt2 !== null && isExactGoalConjunctSplit(vc.smt2, satPartSmt2)) {
        const shouldExtract = opts.collectCounterexample ?? (opts.runQuery === undefined);
        let counterexample: ProofCounterexample | null = null;
        if (vc.kind === "proof" && (opts.extractCounterexample !== undefined || shouldExtract)) {
          const ceOpts: ExtractCounterexampleOptions = {
            vcName: vc.name,
            solver: opts.solver,
            originalSmt2: vc.smt2,
            candidateSmt2: satPartSmt2,
            source: "refute_confirmation",
            remainingMs: Math.max(remainingBudgetMs(deadline, nowFn()), 1000),
          };
          counterexample =
            opts.extractCounterexample !== undefined
              ? opts.extractCounterexample(ceOpts)
              : extractUnweakenedCounterexample(ceOpts);
        }
        return {
          status: "sat",
          ms: totalMs,
          steps: sumQuerySteps(queries),
          detail: "sat",
          solverDisagreement: false,
          reductionChecked: true,
          reductionStatus: "checked",
          reductionError: null,
          crosscheck: { enabled: false, agreed: 0, disagreed: 0, ineligible: 0 },
          solvedQueryDigests: digests,
          queries,
          counterexample,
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
          const shouldExtract = opts.collectCounterexample ?? (opts.runQuery === undefined);
          let counterexample: ProofCounterexample | null = null;
          if (vc.kind === "proof" && (opts.extractCounterexample !== undefined || shouldExtract)) {
            const ceOpts: ExtractCounterexampleOptions = {
              vcName: vc.name,
              solver: opts.solver,
              originalSmt2: vc.smt2,
              candidateSmt2: vc.refuteSmt2,
              source: "refute_confirmation",
              remainingMs: Math.max(remainingBudgetMs(deadline, nowFn()), 1000),
            };
            counterexample =
              opts.extractCounterexample !== undefined
                ? opts.extractCounterexample(ceOpts)
                : extractUnweakenedCounterexample(ceOpts);
          }
          return {
            status: "sat",
            ms: totalMs,
            steps: sumQuerySteps(queries),
            detail: "sat",
            solverDisagreement: false,
            reductionChecked: false,
            reductionStatus,
            reductionError,
            crosscheck: { enabled: false, agreed: 0, disagreed: 0, ineligible: 0 },
            solvedQueryDigests: digests,
            queries,
            counterexample,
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

  let counterexample: ProofCounterexample | null = null;
  const shouldExtract = opts.collectCounterexample ?? (opts.runQuery === undefined);
  if (vc.kind === "proof" && origRes.status === "sat" && (opts.extractCounterexample !== undefined || shouldExtract)) {
    const ceOpts: ExtractCounterexampleOptions = {
      vcName: vc.name,
      solver: opts.solver,
      originalSmt2: vc.smt2,
      candidateSmt2: vc.smt2,
      source: "original",
      remainingMs: Math.max(remainingBudgetMs(deadline, nowFn()), 1000),
    };
    counterexample =
      opts.extractCounterexample !== undefined
        ? opts.extractCounterexample(ceOpts)
        : extractUnweakenedCounterexample(ceOpts);
  }

  return {
    status: origRes.status,
    ms: totalMs,
    steps: sumQuerySteps(queries),
    detail: origRes.detail,
    solverDisagreement: false,
    reductionChecked: false,
    reductionStatus,
    reductionError,
    crosscheck: { enabled: false, agreed: 0, disagreed: 0, ineligible: 0 },
    solvedQueryDigests: digests,
    queries,
    counterexample,
  };
}

function createAbortSignal(): BatchAbortSignal {
  return { aborted: false, cancels: new Set<() => void>() };
}

function triggerAbort(sig: BatchAbortSignal): void {
  if (sig.aborted) return;
  sig.aborted = true;
  const fns: (() => void)[] = [];
  for (const fn of sig.cancels) fns.push(fn);
  sig.cancels.clear();
  for (let i = 0; i < fns.length; i++) {
    try {
      (fns[i] as () => void)();
    } catch {
      // Ignore cancel callback errors
    }
  }
}

function wrapStarterWithAbort(base: AsyncQueryStarter, sig: BatchAbortSignal | undefined): AsyncQueryStarter {
  if (sig === undefined) return base;
  return (solver: ActiveSolver, smt2: string, remainingMs: number, rlimit?: number | null): AsyncSolverHandle => {
    if (sig.aborted) {
      return {
        solver,
        promise: Promise.resolve({ status: "timeout", ms: 0, detail: `${solver} cancelled` }),
        cancel: () => {},
      };
    }
    const handle = base(solver, smt2, remainingMs, rlimit);
    const cancelFn = handle.cancel;
    sig.cancels.add(cancelFn);
    const wrappedPromise = handle.promise.then((res) => {
      sig.cancels.delete(cancelFn);
      return res;
    });
    return {
      solver: handle.solver,
      promise: wrappedPromise,
      cancel: () => {
        sig.cancels.delete(cancelFn);
        cancelFn();
      },
    };
  };
}

function vcWorkWeight(vc: VcSolveInput): number {
  if (vc.qfParts !== undefined && vc.qfParts.length > 0) {
    let total = 0;
    for (let i = 0; i < vc.qfParts.length; i++) {
      total += (vc.qfParts[i] as string).length;
    }
    return total;
  }
  if (vc.qfSmt2 !== undefined) return vc.qfSmt2.length;
  return vc.smt2.length;
}

/**
 * Asynchronous VC execution supporting side-by-side `z3` + `bitwuzla` portfolio racing
 * (first answer wins), side-by-side `--crosscheck-solver` two-solver agreement, and
 * parallel `qfParts` execution under one cumulative deadline per original VC and Gate 0's
 * standalone reduction checker.
 */
export async function solveVcWithEvidenceAsync(opts: SolveVcAsyncOptions): Promise<VcSolveResult> {
  const scope = opts.roleScope ?? "main";
  const calleeTarget = opts.calleeTarget ?? null;
  const rlimit = normalizeRlimit(opts.rlimit);
  const solverMode = opts.solverMode ?? "single";
  const crosscheckEnabled = opts.crosscheckSolver === true;
  const cores = opts.parallelism !== undefined ? opts.parallelism : availableParallelism();
  const canRace = cores >= 2;
  const partJobs = opts.partJobs !== undefined ? Math.max(1, Math.min(32, Math.floor(opts.partJobs))) : 1;
  const extAbort = opts.abortSignal;
  const baseStarter: AsyncQueryStarter = opts.startQuery ?? startSmt2Async;
  const starter: AsyncQueryStarter = wrapStarterWithAbort(baseStarter, extAbort);
  const nowFn: () => number = opts.nowMs ?? Date.now;
  const vc = opts.vc;

  let deadline = createVcDeadline(opts.timeoutMs, nowFn());
  const queries: SolvedQueryRecord[] = [];
  const digests: string[] = [];
  let ccAgreed = 0;
  let ccDisagreed = 0;
  let ccIneligible = 0;
  let solverDisagreement = false;
  let totalWallMs = 0;
  let lastSatSolver: ActiveSolver = opts.solver;

  function recordTo(
    targetList: SolvedQueryRecord[] | null,
    solverUsed: ActiveSolver,
    role: SolvedQueryRole,
    partIndex: number | null,
    smt2: string,
    res: SmtCheckResult,
    reductionChecked: boolean,
  ): SolvedQueryRecord {
    if (res.status === "sat") {
      lastSatSolver = solverUsed;
    }
    const qHash = sha256Smt(smt2);
    const rec: SolvedQueryRecord = {
      vc_name: vc.name,
      role,
      part_index: partIndex,
      query_sha256: qHash,
      solver: solverUsed,
      status: res.status,
      ms: res.ms,
      steps: res.steps !== undefined && res.steps !== null ? res.steps : undefined,
      reduction_checked: reductionChecked,
      callee_target: calleeTarget,
      detail: res.status === "unsat" || res.status === "sat" ? undefined : res.detail,
    };
    if (targetList !== null) {
      targetList.push(rec);
    } else {
      queries.push(rec);
      digests.push(qHash);
      if (opts.evidenceSink !== undefined) {
        opts.evidenceSink.push(rec);
      }
    }
    return rec;
  }

  const primarySolver: ActiveSolver = opts.solver;
  const secondarySolver: ActiveSolver | null =
    opts.secondarySolver !== undefined && opts.secondarySolver !== null
      ? opts.secondarySolver
      : solverMode === "portfolio" || crosscheckEnabled
        ? (primarySolver === "z3" ? "bitwuzla" : "z3")
        : null;
  const hasZ3InPlan = primarySolver === "z3" || secondarySolver === "z3";
  const LIA_FASTPATH_CAP_MS = 1_500;
  /* The share of a VC's deadline the reduction may spend before the original formula is asked. */
  const REDUCTION_BUDGET_SHARE = 0.75;
  const allowLiaFastpath =
    opts.disableLiaFastpath !== true &&
    !crosscheckEnabled &&
    vc.kind === "proof" &&
    (primarySolver === "z3" || (solverMode === "portfolio" && hasZ3InPlan));

  async function solveQueryAsync(
    role: SolvedQueryRole,
    partIndex: number | null,
    smt2: string,
    reductionChecked: boolean,
    queryStarter: AsyncQueryStarter = starter,
    recordSink: SolvedQueryRecord[] | null = null,
    localAbort?: BatchAbortSignal,
    queryDeadline: VcDeadline = deadline,
  ): Promise<SmtCheckResult> {
    if ((extAbort !== undefined && extAbort.aborted) || (localAbort !== undefined && localAbort.aborted)) {
      return { status: "timeout", ms: 0, detail: "cancelled" };
    }
    // 0. Speed step 2: Gate 0-checked QF_AUFBV -> QF_AUFLIA fast path for proof VCs (never non_vacuity / refuteSmt2).
    if (allowLiaFastpath && role !== "refute_confirmation" && role !== "callee_refute_confirmation") {
      const remLia = rlimit !== null ? queryDeadline.limitMs : remainingBudgetMs(queryDeadline, nowFn());
      if (rlimit !== null || remLia > 0) {
        const liaSmt2 = tryCheckedLowerQfBvToQfAuflia(smt2);
        if (liaSmt2 !== null) {
          const lr = await queryStarter(
            "z3",
            liaSmt2,
            rlimit !== null ? queryDeadline.limitMs : Math.min(remLia, LIA_FASTPATH_CAP_MS),
            rlimit,
          ).promise;
          recordTo(recordSink, "z3", roleFor(scope, "lia_fastpath"), partIndex, liaSmt2, lr, true);
          totalWallMs += lr.ms;
          if (lr.status === "unsat") {
            return lr;
          }
        }
      }
    }

    if ((extAbort !== undefined && extAbort.aborted) || (localAbort !== undefined && localAbort.aborted)) {
      return { status: "timeout", ms: 0, detail: "cancelled" };
    }

    const rem = rlimit !== null ? queryDeadline.limitMs : remainingBudgetMs(queryDeadline, nowFn());
    if (rlimit === null && rem <= 0) {
      const toRes: SmtCheckResult = {
        status: "timeout",
        ms: 0,
        detail: `${opts.solver} cumulative VC time limit (${String(queryDeadline.limitMs)}ms) exhausted`,
      };
      recordTo(recordSink, opts.solver, role, partIndex, smt2, toRes, reductionChecked);
      return toRes;
    }

    const primaryEligible = isSolverEligible(primarySolver, smt2);
    const secondaryEligible =
      secondarySolver !== null && secondarySolver !== primarySolver && isSolverEligible(secondarySolver, smt2);

    // 1. Two-solver crosscheck mode: side by side on 2+ cores, sequential on 1 core to avoid thrashing.
    if (crosscheckEnabled && primaryEligible && secondaryEligible && secondarySolver !== null) {
      const primaryRole = role;
      const ccRole = roleFor(scope, "crosscheck");
      if (canRace) {
        const cc = await crosscheckSolversSideBySide(smt2, rem, queryStarter, rlimit, primarySolver, secondarySolver);
        recordTo(recordSink, primarySolver, primaryRole, partIndex, smt2, cc.primary, reductionChecked);
        recordTo(recordSink, secondarySolver, ccRole, partIndex, smt2, cc.secondary, reductionChecked);
        totalWallMs += cc.combined.ms;
        if (cc.agreed) ccAgreed += 1;
        if (cc.disagreed) {
          ccDisagreed += 1;
          solverDisagreement = true;
        }
        return cc.combined;
      }
      // 1-core sequential crosscheck within the single cumulative deadline
      const firstSolver: ActiveSolver = primarySolver;
      const secondSolver: ActiveSolver = secondarySolver;
      const r1 = await queryStarter(firstSolver, smt2, rem, rlimit).promise;
      recordTo(recordSink, firstSolver, primaryRole, partIndex, smt2, r1, reductionChecked);
      totalWallMs += r1.ms;
      if (r1.status !== "unsat" && r1.status !== "sat") {
        return r1;
      }
      const rem2 = rlimit !== null ? queryDeadline.limitMs : remainingBudgetMs(queryDeadline, nowFn());
      const r2: SmtCheckResult =
        rlimit === null && rem2 <= 0
          ? { status: "timeout", ms: 0, detail: `${secondSolver} cumulative VC time limit (${String(queryDeadline.limitMs)}ms) exhausted` }
          : await queryStarter(secondSolver, smt2, rem2, rlimit).promise;
      recordTo(recordSink, secondSolver, ccRole, partIndex, smt2, r2, reductionChecked);
      totalWallMs += r2.ms;
      if (r1.status === r2.status) {
        ccAgreed += 1;
        return r1;
      }
      if ((r1.status === "unsat" && r2.status === "sat") || (r1.status === "sat" && r2.status === "unsat")) {
        ccDisagreed += 1;
        solverDisagreement = true;
        return {
          status: "error",
          ms: r2.ms,
          detail: `solver disagreement on ${sha256Smt(smt2)}: ${firstSolver}=${r1.status} vs ${secondSolver}=${r2.status}`,
        };
      }
      return {
        status: r2.status,
        ms: r2.ms,
        detail: `crosscheck unconfirmed: ${firstSolver}=${r1.status} vs ${secondSolver}=${r2.status} (${r2.detail})`,
      };
    }

    // 2. Side-by-side portfolio mode (only when 2+ cores are free; on 1 core run single primary with zero contention).
    if (solverMode === "portfolio" && primaryEligible && secondaryEligible && secondarySolver !== null && canRace) {
      const race = await raceSolversSideBySide(smt2, rem, queryStarter, rlimit, primarySolver, secondarySolver);
      for (let i = 0; i < race.attempts.length; i++) {
        const a = race.attempts[i] as SideBySideAttempt;
        recordTo(recordSink, a.solver, role, partIndex, smt2, a.result, reductionChecked);
      }
      totalWallMs += race.result.ms;
      return race.result;
    }

    // 3. Single solver (either single mode, or query ineligible for one of the racing solvers).
    const chosen: ActiveSolver = primaryEligible
      ? primarySolver
      : secondaryEligible && secondarySolver !== null
        ? secondarySolver
        : primarySolver;
    if (crosscheckEnabled && !(primaryEligible && secondaryEligible)) {
      ccIneligible += 1;
    }
    const handle = queryStarter(chosen, smt2, rem, rlimit);
    const res = await handle.promise;
    recordTo(recordSink, chosen, role, partIndex, smt2, res, reductionChecked);
    totalWallMs += res.ms;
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

  if (candidateParts !== null) {
    const check = checkVcReduction(vc.smt2, candidateParts);
    if (!check.ok) {
      reductionStatus = "rejected";
      reductionError = check.code + ": " + check.message;
    } else {
      // Start the cumulative solver deadline after deterministic AST reduction checking completes
      // so solver parts + fallback share one full `timeoutMs` budget.
      const reductionStartMs = nowFn();
      deadline = createVcDeadline(opts.timeoutMs, reductionStartMs);
      /* The reduction cross-checks a weakening of the VC, and the original formula still has to
       * be asked when it does not close: cap every reduced part (sequential or parallel) to the
       * reduction share of the deadline so a slow part cannot starve the original VC. */
      const reductionBudgetMs =
        rlimit !== null ? Number.POSITIVE_INFINITY : Math.floor(deadline.limitMs * REDUCTION_BUDGET_SHARE);
      const reductionDeadline: VcDeadline =
        rlimit !== null ? deadline : createVcDeadline(Math.max(1, reductionBudgetMs), reductionStartMs);
      let allUnsat = true;
      let disagreementDetail = "";
      let satPart: SmtCheckResult | null = null;
      let satPartSmt2: string | null = null;
      if (partJobs >= 2 && candidateParts.length >= 2) {
        const partAbort = createAbortSignal();
        const partStarter = wrapStarterWithAbort(starter, partAbort);
        const order: number[] = [];
        for (let p = 0; p < candidateParts.length; p++) order.push(p);
        order.sort((a, b) => (candidateParts[b] as string).length - (candidateParts[a] as string).length);
        const perPartRecords: SolvedQueryRecord[][] = [];
        for (let p = 0; p < candidateParts.length; p++) perPartRecords.push([]);
        let cursor = 0;
        const workerCount = Math.min(partJobs, candidateParts.length);
        const workers: Promise<void>[] = [];
        for (let w = 0; w < workerCount; w++) {
          workers.push(
            (async () => {
              while (!partAbort.aborted && (extAbort === undefined || !extAbort.aborted)) {
                if (rlimit === null && remainingBudgetMs(reductionDeadline, nowFn()) <= 0) {
                  allUnsat = false;
                  triggerAbort(partAbort);
                  break;
                }
                const pos = cursor;
                if (pos >= order.length) break;
                cursor += 1;
                const p = order[pos] as number;
                const pr = await solveQueryAsync(
                  roleFor(scope, "reduced_part"),
                  p,
                  candidateParts[p] as string,
                  true,
                  partStarter,
                  perPartRecords[p] as SolvedQueryRecord[],
                  partAbort,
                  reductionDeadline,
                );
                if (solverDisagreement) {
                  allUnsat = false;
                  if (disagreementDetail.length === 0) disagreementDetail = pr.detail;
                  triggerAbort(partAbort);
                  break;
                }
                if (pr.status !== "unsat") {
                  allUnsat = false;
                  if (pr.status === "sat" && satPart === null) {
                    satPart = pr;
                    satPartSmt2 = candidateParts[p] as string;
                  }
                  triggerAbort(partAbort);
                  break;
                }
              }
            })(),
          );
        }
        await Promise.all(workers);
        // Merge part evidence in deterministic partIndex order.
        for (let p = 0; p < perPartRecords.length; p++) {
          const recs = perPartRecords[p] as SolvedQueryRecord[];
          for (let r = 0; r < recs.length; r++) {
            const rec = recs[r] as SolvedQueryRecord;
            queries.push(rec);
            digests.push(rec.query_sha256);
            if (opts.evidenceSink !== undefined) opts.evidenceSink.push(rec);
          }
        }
      } else {
        for (let p = 0; p < candidateParts.length; p++) {
          if (extAbort !== undefined && extAbort.aborted) {
            allUnsat = false;
            break;
          }
          if (rlimit === null && deadline.limitMs - remainingBudgetMs(deadline, nowFn()) >= reductionBudgetMs) {
            allUnsat = false;
            break;
          }
          const pr = await solveQueryAsync(
            roleFor(scope, "reduced_part"),
            p,
            candidateParts[p] as string,
            true,
            starter,
            null,
            undefined,
            reductionDeadline,
          );
          if (solverDisagreement) {
            allUnsat = false;
            disagreementDetail = pr.detail;
            break;
          }
          if (pr.status !== "unsat") {
            allUnsat = false;
            if (pr.status === "sat") {
              satPart = pr;
              satPartSmt2 = candidateParts[p] as string;
            }
            break;
          }
        }
      }
      if (solverDisagreement) {
        return {
          status: "error",
          ms: totalWallMs,
          steps: sumQuerySteps(queries),
          detail: disagreementDetail,
          solverDisagreement: true,
          reductionChecked: false,
          reductionStatus: "checked",
          reductionError: null,
          crosscheck: { enabled: crosscheckEnabled, agreed: ccAgreed, disagreed: ccDisagreed, ineligible: ccIneligible },
          solvedQueryDigests: digests,
          queries,
        };
      }
      if (allUnsat) {
        return {
          status: "unsat",
          ms: totalWallMs,
          steps: sumQuerySteps(queries),
          detail: "unsat",
          solverDisagreement: false,
          reductionChecked: true,
          reductionStatus: "checked",
          reductionError: null,
          crosscheck: { enabled: crosscheckEnabled, agreed: ccAgreed, disagreed: ccDisagreed, ineligible: ccIneligible },
          solvedQueryDigests: digests,
          queries,
        };
      }
      if (vc.exactConjunctSplit === true && satPart !== null && satPartSmt2 !== null && isExactGoalConjunctSplit(vc.smt2, satPartSmt2)) {
        const shouldExtract = opts.collectCounterexample ?? (opts.startQuery === undefined);
        let counterexample: ProofCounterexample | null = null;
        if (vc.kind === "proof" && (opts.extractCounterexample !== undefined || shouldExtract)) {
          const ceOpts: ExtractCounterexampleOptions = {
            vcName: vc.name,
            solver: lastSatSolver,
            originalSmt2: vc.smt2,
            candidateSmt2: satPartSmt2,
            source: "refute_confirmation",
            remainingMs: Math.max(remainingBudgetMs(deadline, nowFn()), 1000),
          };
          counterexample =
            opts.extractCounterexample !== undefined
              ? await opts.extractCounterexample(ceOpts)
              : await extractUnweakenedCounterexampleAsync(ceOpts);
        }
        return {
          status: "sat",
          ms: totalWallMs,
          steps: sumQuerySteps(queries),
          detail: "sat",
          solverDisagreement: false,
          reductionChecked: true,
          reductionStatus: "checked",
          reductionError: null,
          crosscheck: { enabled: crosscheckEnabled, agreed: ccAgreed, disagreed: ccDisagreed, ineligible: ccIneligible },
          solvedQueryDigests: digests,
          queries,
          counterexample,
        };
      }
      reductionStatus = "fallback";
      if (satPart !== null && vc.refuteSmt2 !== undefined) {
        const confirmed = await solveQueryAsync(
          roleFor(scope, "refute_confirmation"),
          null,
          vc.refuteSmt2,
          false,
        );
        if (solverDisagreement) {
          return {
            status: "error",
            ms: totalWallMs,
            steps: sumQuerySteps(queries),
            detail: confirmed.detail,
            solverDisagreement: true,
            reductionChecked: false,
            reductionStatus,
            reductionError,
            crosscheck: { enabled: crosscheckEnabled, agreed: ccAgreed, disagreed: ccDisagreed, ineligible: ccIneligible },
            solvedQueryDigests: digests,
            queries,
          };
        }
        if (confirmed.status === "sat") {
          const shouldExtract = opts.collectCounterexample ?? (opts.startQuery === undefined);
          let counterexample: ProofCounterexample | null = null;
          if (vc.kind === "proof" && (opts.extractCounterexample !== undefined || shouldExtract)) {
            const ceOpts: ExtractCounterexampleOptions = {
              vcName: vc.name,
              solver: lastSatSolver,
              originalSmt2: vc.smt2,
              candidateSmt2: vc.refuteSmt2,
              source: "refute_confirmation",
              remainingMs: Math.max(remainingBudgetMs(deadline, nowFn()), 1000),
            };
            counterexample =
              opts.extractCounterexample !== undefined
                ? await opts.extractCounterexample(ceOpts)
                : await extractUnweakenedCounterexampleAsync(ceOpts);
          }
          return {
            status: "sat",
            ms: totalWallMs,
            steps: sumQuerySteps(queries),
            detail: "sat",
            solverDisagreement: false,
            reductionChecked: false,
            reductionStatus,
            reductionError,
            crosscheck: { enabled: crosscheckEnabled, agreed: ccAgreed, disagreed: ccDisagreed, ineligible: ccIneligible },
            solvedQueryDigests: digests,
            queries,
            counterexample,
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

  const origRes = await solveQueryAsync(origRole, null, vc.smt2, false);

  let counterexample: ProofCounterexample | null = null;
  const shouldExtract = opts.collectCounterexample ?? (opts.startQuery === undefined);
  if (
    vc.kind === "proof" &&
    origRes.status === "sat" &&
    !solverDisagreement &&
    (opts.extractCounterexample !== undefined || shouldExtract)
  ) {
    const ceOpts: ExtractCounterexampleOptions = {
      vcName: vc.name,
      solver: lastSatSolver,
      originalSmt2: vc.smt2,
      candidateSmt2: vc.smt2,
      source: "original",
      remainingMs: Math.max(remainingBudgetMs(deadline, nowFn()), 1000),
    };
    counterexample =
      opts.extractCounterexample !== undefined
        ? await opts.extractCounterexample(ceOpts)
        : await extractUnweakenedCounterexampleAsync(ceOpts);
  }

  return {
    status: origRes.status,
    ms: totalWallMs,
    steps: sumQuerySteps(queries),
    detail: origRes.detail,
    solverDisagreement,
    reductionChecked: false,
    reductionStatus,
    reductionError,
    crosscheck: { enabled: crosscheckEnabled, agreed: ccAgreed, disagreed: ccDisagreed, ineligible: ccIneligible },
    solvedQueryDigests: digests,
    queries,
    counterexample,
  };
}

export type BatchVcOutcome = {
  ok: boolean;
  verdict: "PROVED" | "REFUTED" | "VACUOUS" | "UNKNOWN" | "ERROR";
  code: string;
  crosscheck: CrosscheckSummary;
  counterexample?: ProofCounterexample | null;
  vcResults: {
    name: string;
    kind: "non_vacuity" | "proof";
    sha256: string;
    result: VcSolveResult;
  }[];
};

export function solveVcBatchWithEvidence(opts: {
  solver: ActiveSolver;
  vcs: readonly VcSolveInput[];
  timeoutMs: number;
  rlimit?: number | null;
  seed?: number;
  roleScope?: "main" | "callee" | "callee_entailment";
  calleeTarget?: string | null;
  evidenceSink: SolvedQueryRecord[];
  runQuery?: QueryRunner;
  nowMs?: () => number;
}): BatchVcOutcome {
  const seed = normalizeSolverSeed(opts.seed);
  const vcResults: BatchVcOutcome["vcResults"] = [];
  let verdict: BatchVcOutcome["verdict"] = "PROVED";
  let code = "ok";

  let batchCounterexample: ProofCounterexample | null = null;
  for (let i = 0; i < opts.vcs.length; i++) {
    const vc = opts.vcs[i] as VcSolveInput;
    const result = solveVcWithEvidence({
      solver: opts.solver,
      vc,
      timeoutMs: opts.timeoutMs,
      rlimit: opts.rlimit,
      seed,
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
        batchCounterexample = result.counterexample ?? null;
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
    crosscheck: { enabled: false, agreed: 0, disagreed: 0, ineligible: 0 },
    counterexample: batchCounterexample,
    vcResults,
  };
}

export async function solveVcBatchWithEvidenceAsync(opts: {
  solver: ActiveSolver;
  solverMode?: "single" | "portfolio";
  secondarySolver?: ActiveSolver | null;
  crosscheckSolver?: boolean;
  parallelism?: number;
  /** Maximum concurrent VC / part worker slots (defaults to `1`). */
  jobs?: number;
  /** Reuse isolated `(reset)`-framed persistent `z3 -in -smt2` workers (defaults to `true`). */
  usePersistentZ3?: boolean;
  disableLiaFastpath?: boolean;
  collectCounterexample?: boolean;
  extractCounterexample?: (opts: ExtractCounterexampleOptions) => Promise<ProofCounterexample | null>;
  vcs: readonly VcSolveInput[];
  timeoutMs: number;
  rlimit?: number | null;
  seed?: number;
  roleScope?: "main" | "callee" | "callee_entailment";
  calleeTarget?: string | null;
  evidenceSink: SolvedQueryRecord[];
  startQuery?: AsyncQueryStarter;
  nowMs?: () => number;
}): Promise<BatchVcOutcome> {
  const seed = normalizeSolverSeed(opts.seed);
  const crosscheckEnabled = opts.crosscheckSolver === true;
  const collectCe = opts.collectCounterexample ?? (opts.startQuery === undefined);
  const effectiveJobs = opts.jobs !== undefined ? Math.max(1, Math.min(32, Math.floor(opts.jobs))) : 1;
  const seededStartSmt2Async: AsyncQueryStarter = (solver, smt2, remMs, rl) =>
    startSmt2AsyncSeeded(solver, smt2, remMs, rl, seed);
  const wantPersistent =
    opts.usePersistentZ3 !== false &&
    opts.startQuery === undefined &&
    (opts.solver === "z3" ||
      opts.secondarySolver === "z3" ||
      (opts.solverMode === "portfolio" && opts.secondarySolver === undefined));
  const pool = wantPersistent ? new PersistentZ3Pool(effectiveJobs, seed) : null;
  const batchStarter: AsyncQueryStarter =
    opts.startQuery !== undefined
      ? opts.startQuery
      : pool !== null
        ? pool.createStarter(seededStartSmt2Async)
        : seededStartSmt2Async;

  try {
    if (effectiveJobs <= 1 || opts.vcs.length <= 1) {
      const vcResults: BatchVcOutcome["vcResults"] = [];
      let verdict: BatchVcOutcome["verdict"] = "PROVED";
      let code = "ok";
      let agreed = 0;
      let disagreed = 0;
      let ineligible = 0;
      let batchCounterexample: ProofCounterexample | null = null;

      for (let i = 0; i < opts.vcs.length; i++) {
        const vc = opts.vcs[i] as VcSolveInput;
        const result = await solveVcWithEvidenceAsync({
          solver: opts.solver,
          solverMode: opts.solverMode,
          secondarySolver: opts.secondarySolver,
          crosscheckSolver: crosscheckEnabled,
          parallelism: opts.parallelism,
          partJobs: effectiveJobs,
          disableLiaFastpath: opts.disableLiaFastpath,
          collectCounterexample: collectCe,
          extractCounterexample: opts.extractCounterexample,
          vc,
          timeoutMs: opts.timeoutMs,
          rlimit: opts.rlimit,
          roleScope: opts.roleScope,
          calleeTarget: opts.calleeTarget,
          evidenceSink: opts.evidenceSink,
          startQuery: batchStarter,
          nowMs: opts.nowMs,
        });
        agreed += result.crosscheck.agreed;
        disagreed += result.crosscheck.disagreed;
        ineligible += result.crosscheck.ineligible;
        vcResults.push({ name: vc.name, kind: vc.kind, sha256: vc.sha256, result });

        if (result.solverDisagreement) {
          verdict = "ERROR";
          code = "prove-solver-disagreement";
          break;
        }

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
            batchCounterexample = result.counterexample ?? null;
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
        crosscheck: { enabled: crosscheckEnabled, agreed, disagreed, ineligible },
        counterexample: batchCounterexample,
        vcResults,
      };
    }

    // Multi-worker pool:
    // Phase 1: discharge all `non_vacuity` checks to completion BEFORE starting proof VCs so a
    // fast failing proof can never cancel `non_vacuity` and mask a `VACUOUS` verdict.
    // Phase 2: schedule proof VCs longest-first (LPT), cancelling sibling proof VCs immediately
    // on first decisive failure, while emitting results and evidence in deterministic input order.
    const nonVacIndices: number[] = [];
    const proofIndices: number[] = [];
    for (let i = 0; i < opts.vcs.length; i++) {
      const vc = opts.vcs[i] as VcSolveInput;
      if (vc.kind === "non_vacuity") nonVacIndices.push(i);
      else proofIndices.push(i);
    }
    proofIndices.sort((a, b) => vcWorkWeight(opts.vcs[b] as VcSolveInput) - vcWorkWeight(opts.vcs[a] as VcSolveInput));

    const resultsByIdx: (VcSolveResult | null)[] = [];
    const evidenceByIdx: SolvedQueryRecord[][] = [];
    for (let i = 0; i < opts.vcs.length; i++) {
      resultsByIdx.push(null);
      evidenceByIdx.push([]);
    }

    const runWave = async (indices: readonly number[]): Promise<boolean> => {
      if (indices.length === 0) return true;
      const waveAbort = createAbortSignal();
      // Heavy multi-part VCs (>= 64 parts) already saturate all `effectiveJobs` cores on their own;
      // running them with `workerCount = 1` prevents sibling heavy VCs from dividing CPU while all
      // per-VC deadlines tick simultaneously.
      const hasHeavyMultiPart = indices.some((idx) => {
        const v = opts.vcs[idx] as VcSolveInput;
        return v.qfParts !== undefined && v.qfParts.length >= 32;
      });
      const workerCount = hasHeavyMultiPart ? 1 : Math.min(effectiveJobs, indices.length);
      let activePermits = 0;
      const waiters: (() => void)[] = [];
      const acquirePermit = (): Promise<void> => {
        if (activePermits < effectiveJobs) {
          activePermits += 1;
          return Promise.resolve();
        }
        return new Promise<void>((resolve) => {
          waiters.push(() => {
            activePermits += 1;
            resolve();
          });
        });
      };
      const releasePermit = (): void => {
        activePermits -= 1;
        const next = waiters.shift();
        if (next !== undefined) next();
      };
      const nowFn: () => number = opts.nowMs ?? Date.now;
      const baseBatchStarter: AsyncQueryStarter = batchStarter ?? startSmt2Async;
      const waveStarter: AsyncQueryStarter = (solver, smt2, remainingMs, rlimit): AsyncSolverHandle => {
        let cancelled = false;
        let innerCancel: (() => void) | null = null;
        const queuedDeadlineMs = nowFn() + remainingMs;
        const promise = (async (): Promise<SmtCheckResult> => {
          await acquirePermit();
          if (cancelled || waveAbort.aborted) {
            releasePermit();
            return { status: "timeout", ms: 0, detail: `${solver} cancelled` };
          }
          const hasRlimit = rlimit !== undefined && rlimit !== null;
          let dispatchMs = remainingMs;
          if (!hasRlimit) {
            const afterWaitMs = Math.max(0, queuedDeadlineMs - nowFn());
            if (afterWaitMs <= 0) {
              releasePermit();
              return { status: "timeout", ms: 0, detail: `${solver} timeout while queued` };
            }
            dispatchMs = afterWaitMs;
          }
          const h = baseBatchStarter(solver, smt2, dispatchMs, rlimit);
          innerCancel = h.cancel;
          try {
            return await h.promise;
          } finally {
            innerCancel = null;
            releasePermit();
          }
        })();
        return {
          solver,
          promise,
          cancel: () => {
            cancelled = true;
            if (innerCancel !== null) innerCancel();
          },
        };
      };
      let cursor = 0;
      let waveOk = true;

      const workers: Promise<void>[] = [];
      for (let w = 0; w < workerCount; w++) {
        workers.push(
          (async () => {
            while (!waveAbort.aborted) {
              const pos = cursor;
              if (pos >= indices.length) break;
              cursor += 1;
              const origIdx = indices[pos] as number;
              const vc = opts.vcs[origIdx] as VcSolveInput;
              const localSink = evidenceByIdx[origIdx] as SolvedQueryRecord[];
              const result = await solveVcWithEvidenceAsync({
                solver: opts.solver,
                solverMode: opts.solverMode,
                secondarySolver: opts.secondarySolver,
                crosscheckSolver: crosscheckEnabled,
                parallelism: opts.parallelism,
                partJobs: Math.max(1, Math.floor(effectiveJobs / workerCount)),
                abortSignal: waveAbort,
                disableLiaFastpath: opts.disableLiaFastpath,
                collectCounterexample: collectCe,
                extractCounterexample: opts.extractCounterexample,
                vc,
                timeoutMs: opts.timeoutMs,
                rlimit: opts.rlimit,
                roleScope: opts.roleScope,
                calleeTarget: opts.calleeTarget,
                evidenceSink: localSink,
                startQuery: waveStarter,
                nowMs: opts.nowMs,
              });
              resultsByIdx[origIdx] = result;

              let fatal = false;
              if (result.solverDisagreement) {
                fatal = true;
              } else if (vc.kind === "non_vacuity") {
                if (result.status !== "sat") fatal = true;
              } else {
                if (result.status !== "unsat") fatal = true;
              }
              if (fatal) {
                waveOk = false;
                triggerAbort(waveAbort);
                break;
              }
            }
          })(),
        );
      }
      await Promise.all(workers);
      return waveOk;
    };

    const nonVacPassed = await runWave(nonVacIndices);
    if (nonVacPassed) {
      const lightProofIndices: number[] = [];
      const heavyProofIndices: number[] = [];
      for (let i = 0; i < proofIndices.length; i++) {
        const idx = proofIndices[i] as number;
        const v = opts.vcs[idx] as VcSolveInput;
        if (v.qfParts !== undefined && v.qfParts.length >= 32) {
          heavyProofIndices.push(idx);
        } else {
          lightProofIndices.push(idx);
        }
      }
      const lightPassed = await runWave(lightProofIndices);
      if (lightPassed) {
        await runWave(heavyProofIndices);
      }
    }

    const vcResults: BatchVcOutcome["vcResults"] = [];
    let agreed = 0;
    let disagreed = 0;
    let ineligible = 0;
    let hasError = false;
    let hasVacuous = false;
    let hasRefuted = false;
    let hasUnknown = false;
    let batchCounterexample: ProofCounterexample | null = null;

    for (let i = 0; i < opts.vcs.length; i++) {
      const vc = opts.vcs[i] as VcSolveInput;
      const res = resultsByIdx[i] as VcSolveResult | null;
      if (res === null) continue;
      agreed += res.crosscheck.agreed;
      disagreed += res.crosscheck.disagreed;
      ineligible += res.crosscheck.ineligible;
      vcResults.push({ name: vc.name, kind: vc.kind, sha256: vc.sha256, result: res });
      const ev = evidenceByIdx[i] as SolvedQueryRecord[];
      for (let e = 0; e < ev.length; e++) {
        opts.evidenceSink.push(ev[e] as SolvedQueryRecord);
      }

      if (res.solverDisagreement) {
        hasError = true;
      } else if (vc.kind === "non_vacuity") {
        if (res.status === "unsat") hasVacuous = true;
        else if (res.status !== "sat") hasUnknown = true;
      } else {
        if (res.status === "sat") {
          hasRefuted = true;
          if (batchCounterexample === null && res.counterexample !== undefined && res.counterexample !== null) {
            batchCounterexample = res.counterexample;
          }
        } else if (res.status !== "unsat") hasUnknown = true;
      }
    }

    let verdict: BatchVcOutcome["verdict"] = "PROVED";
    let code = "ok";
    if (hasError) {
      verdict = "ERROR";
      code = "prove-solver-disagreement";
    } else if (hasVacuous) {
      verdict = "VACUOUS";
      code = "prove-vacuous";
    } else if (hasRefuted) {
      verdict = "REFUTED";
      code = "prove-refuted";
    } else if (hasUnknown) {
      verdict = "UNKNOWN";
      code = "prove-unknown";
    }

    return {
      ok: verdict === "PROVED",
      verdict,
      code,
      crosscheck: { enabled: crosscheckEnabled, agreed, disagreed, ineligible },
      counterexample: verdict === "REFUTED" ? batchCounterexample : null,
      vcResults,
    };
  } finally {
    if (pool !== null) pool.close();
  }
}
