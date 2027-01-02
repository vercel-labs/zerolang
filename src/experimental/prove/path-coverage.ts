/**
 * Sound `entry-witness` path coverage computation for `--experimental=prove`.
 *
 * Invariants:
 * - Only runs after a non-vacuous, verified functional proof (`ok === true`,
 *   `verdict === "PROVED" || verdict === "FUNCTIONAL_PROVED"`, `non_vacuity === "sat"`,
 *   non-empty `proof` VCs all `"unsat"`, and `profile !== "smt-only"`).
 * - Never credits instructions or branch arms from cutpoint over-approximation SAT,
 *   callee-summary over-approximation SAT, interference-havoc SAT, or weakened queries.
 * - Every `feasible_insns` / `feasible_arms` entry is witnessed either unconditionally from
 *   entry (`path.length === 0`, guaranteed by `vc_non_vacuity === "sat"`) or by an unweakened
 *   `sat` result on the exact entry path formula under `requires`.
 * - Every `infeasible_arms` entry is backed by unweakened `unsat` across all entry paths
 *   reaching the arm AND guaranteed not reachable via any cutpoint or over-approximated edge.
 * - Any arm with `unknown` / `timeout` / `error` / solver-disagreement status, or reachable
 *   only via cutpoints / over-approximation, is classified in `unknown_arms` and never earns
 *   proof-coverage bytes or branch credit.
 */
import type { ProofPathArm, ProofPathCoverage } from "./attestation.ts";
import { buildEntryWitnessPathCoverage, routineOnlyPathCoverage } from "./attestation.ts";
import {
  runSmt2,
  startSmt2Async,
  type ActiveSolver,
  type AsyncQueryStarter,
  type BatchVcOutcome,
  type QueryRunner,
  type SmtCheckResult,
} from "./solver.ts";
import { PersistentZ3Pool } from "./z3-pool.ts";

export type EntryWitnessPathRecord = {
  /** Executable instruction offsets visited along the exact (non-over-approximated) entry prefix. */
  insns: readonly number[];
  /** Branch arms taken along the exact (non-over-approximated) entry prefix. */
  arms: readonly ProofPathArm[];
  /**
   * Unweakened SMT-LIB2 feasibility query (`Pre ∧ defs ∧ path ∧ (check-sat)`) for the exact entry
   * prefix, or `null` when the exact prefix has no branch conditions (`path.length === 0`).
   */
  smt2: string | null;
  /** True when execution continued past an over-approximation (e.g. callee summary). */
  truncatedByApprox: boolean;
};

export type EntryWitnessArmQuery = {
  image_offset: number;
  arm: number;
  /** Unweakened SMT-LIB2 feasibility query for this arm from entry under `requires`. */
  smt2: string;
  /** Optional arm-body executable instruction offsets witnessed feasible when this arm query is `sat`. */
  insns?: readonly number[];
};

export type EntryWitnessPlan = {
  /**
   * True when offsets are already absolute image offsets (WebAssembly module byte offsets).
   * False when offsets are slice-relative (native x86-64 / AArch64) and must be shifted by `sliceOffset`.
   */
  offsetsAreAbsolute: boolean;
  /**
   * Executable instruction offsets executed unconditionally from entry (`path.length === 0`,
   * prior to any over-approximation). Guaranteed feasible once `vc_non_vacuity` is `sat`
   * and all proof VCs are `unsat`.
   */
  unconditionalInsns: readonly number[];
  /** Exact entry-originating symbolic paths (one per exit of `entryRun`). */
  entryPaths: readonly EntryWitnessPathRecord[];
  /**
   * Per-arm feasibility queries for non-splitting conditional instructions (specifically
   * WebAssembly `select`, which defines `arm: 0` (cond == 0) and `arm: 1` (cond != 0) without
   * splitting control flow).
   */
  selectArmQueries: readonly EntryWitnessArmQuery[];
  /**
   * Exact-prefix per-arm queries for splitting branches (`if`, `br_if`, `jcc`, `cbz`, etc.),
   * consulted only as a fallback when an arm was neither witnessed `sat` by any exit path nor
   * proved `unsat` across all exit paths.
   */
  armPrefixQueries: readonly EntryWitnessArmQuery[];
  /** Every branch arm present in the routine's decoded instructions (in the same offset coordinates). */
  allBranchArms: readonly ProofPathArm[];
  /**
   * Branch arms reachable via cutpoint/loop runs or after an over-approximation. Such arms
   * must never be classified as `infeasible_arms` merely because entry paths did not witness them.
   */
  mayReachViaCutpointOrApprox: readonly ProofPathArm[];
};

export type PathCoverageSolveStatus = "sat" | "unsat" | "unknown";

export type EntryWitnessEligibilityInput = {
  ok: boolean;
  verdict: string;
  smtOnlyGate: boolean;
  vcResults: BatchVcOutcome["vcResults"];
};

/**
 * Returns true strictly when a routine proof is complete, non-vacuous, and eligible for
 * `entry-witness` path coverage attestation.
 */
export function isEligibleForEntryWitness(input: EntryWitnessEligibilityInput): boolean {
  if (!input.ok) return false;
  if (input.smtOnlyGate) return false;
  if (input.verdict !== "PROVED" && input.verdict !== "FUNCTIONAL_PROVED") return false;
  let proofCount = 0;
  let nonVacCount = 0;
  for (let i = 0; i < input.vcResults.length; i++) {
    const entry = input.vcResults[i]!;
    if (entry.kind === "proof") {
      proofCount += 1;
      if (entry.result.status !== "unsat") return false;
    } else if (entry.kind === "non_vacuity") {
      nonVacCount += 1;
      if (entry.result.status !== "sat") return false;
    }
  }
  return proofCount > 0 && nonVacCount > 0;
}

function armKey(imageOffset: number, arm: number): string {
  return String(imageOffset) + ":" + String(arm);
}

function normalizeStatus(res: SmtCheckResult): PathCoverageSolveStatus {
  if (res.status === "sat") return "sat";
  if (res.status === "unsat") return "unsat";
  return "unknown";
}

function needsSolverCalls(plan: EntryWitnessPlan): boolean {
  for (let i = 0; i < plan.entryPaths.length; i++) {
    if (plan.entryPaths[i]!.smt2 !== null) return true;
  }
  if (plan.selectArmQueries.length > 0) return true;
  return false;
}

export type EvaluateEntryWitnessOptions = {
  plan: EntryWitnessPlan;
  sliceOffset: number;
  solver: ActiveSolver;
  solverMode?: "single" | "portfolio";
  secondarySolver?: ActiveSolver | null;
  crosscheckSolver?: boolean;
  timeoutMs: number;
  rlimit?: number | null;
  usePersistentZ3?: boolean;
  runQuery?: QueryRunner;
  startQuery?: AsyncQueryStarter;
};

function buildQueryExecutorSync(
  opts: EvaluateEntryWitnessOptions,
): (smt2: string) => PathCoverageSolveStatus {
  const runner: QueryRunner = opts.runQuery ?? runSmt2;
  const solverMode = opts.solverMode ?? "single";
  const secondary = opts.secondarySolver ?? null;
  const crosscheck = opts.crosscheckSolver === true;
  const rlimit = opts.rlimit ?? null;

  return (smt2: string): PathCoverageSolveStatus => {
    const primaryStatus = normalizeStatus(runner(opts.solver, smt2, opts.timeoutMs, rlimit));
    if (crosscheck && secondary !== null) {
      const secStatus = normalizeStatus(runner(secondary, smt2, opts.timeoutMs, rlimit));
      if (primaryStatus === "sat" && secStatus === "sat") return "sat";
      if (primaryStatus === "unsat" && secStatus === "unsat") return "unsat";
      return "unknown";
    }
    if (primaryStatus === "sat" || primaryStatus === "unsat") return primaryStatus;
    if (solverMode === "portfolio" && secondary !== null) {
      return normalizeStatus(runner(secondary, smt2, opts.timeoutMs, rlimit));
    }
    return "unknown";
  };
}

function buildQueryExecutorAsync(
  opts: EvaluateEntryWitnessOptions,
  starter: AsyncQueryStarter,
): (smt2: string) => Promise<PathCoverageSolveStatus> {
  const solverMode = opts.solverMode ?? "single";
  const secondary = opts.secondarySolver ?? null;
  const crosscheck = opts.crosscheckSolver === true;
  const rlimit = opts.rlimit ?? null;

  return async (smt2: string): Promise<PathCoverageSolveStatus> => {
    const primaryStatus = normalizeStatus(await starter(opts.solver, smt2, opts.timeoutMs, rlimit).promise);
    if (crosscheck && secondary !== null) {
      const secStatus = normalizeStatus(await starter(secondary, smt2, opts.timeoutMs, rlimit).promise);
      if (primaryStatus === "sat" && secStatus === "sat") return "sat";
      if (primaryStatus === "unsat" && secStatus === "unsat") return "unsat";
      return "unknown";
    }
    if (primaryStatus === "sat" || primaryStatus === "unsat") return primaryStatus;
    if (solverMode === "portfolio" && secondary !== null) {
      return normalizeStatus(await starter(secondary, smt2, opts.timeoutMs, rlimit).promise);
    }
    return "unknown";
  };
}

function collectArmSets(
  plan: EntryWitnessPlan,
  sliceOffset: number,
): {
  shift: (off: number) => number;
  cutpointOrApproxSet: Set<string>;
  selectByArm: Map<string, { arm: ProofPathArm; queries: string[]; insns: number[] }>;
  prefixByArm: Map<string, { arm: ProofPathArm; queries: string[] }>;
} {
  const shift = (off: number): number => (plan.offsetsAreAbsolute ? off : sliceOffset + off);
  const cutpointOrApproxSet = new Set<string>();
  for (let i = 0; i < plan.mayReachViaCutpointOrApprox.length; i++) {
    const a = plan.mayReachViaCutpointOrApprox[i]!;
    cutpointOrApproxSet.add(armKey(shift(a.image_offset), a.arm));
  }

  const selectByArm = new Map<string, { arm: ProofPathArm; queries: string[]; insns: number[] }>();
  for (let i = 0; i < plan.selectArmQueries.length; i++) {
    const q = plan.selectArmQueries[i]!;
    const sa: ProofPathArm = { image_offset: shift(q.image_offset), arm: q.arm };
    const k = armKey(sa.image_offset, sa.arm);
    const existing = selectByArm.get(k);
    if (existing === undefined) {
      selectByArm.set(k, { arm: sa, queries: [q.smt2], insns: q.insns !== undefined ? q.insns.slice() : [] });
    } else {
      existing.queries.push(q.smt2);
      if (q.insns !== undefined) {
        for (let j = 0; j < q.insns.length; j++) existing.insns.push(q.insns[j] as number);
      }
    }
  }

  const prefixByArm = new Map<string, { arm: ProofPathArm; queries: string[] }>();
  for (let i = 0; i < plan.armPrefixQueries.length; i++) {
    const q = plan.armPrefixQueries[i]!;
    const sa: ProofPathArm = { image_offset: shift(q.image_offset), arm: q.arm };
    const k = armKey(sa.image_offset, sa.arm);
    const existing = prefixByArm.get(k);
    if (existing === undefined) {
      prefixByArm.set(k, { arm: sa, queries: [q.smt2] });
    } else {
      existing.queries.push(q.smt2);
    }
  }

  return { shift, cutpointOrApproxSet, selectByArm, prefixByArm };
}

/**
 * Evaluates an `EntryWitnessPlan` synchronously and returns a canonical `entry-witness`
 * `ProofPathCoverage` attestation.
 */
export function evaluateEntryWitnessPlanSync(opts: EvaluateEntryWitnessOptions): ProofPathCoverage {
  const { plan, sliceOffset } = opts;
  const { shift, cutpointOrApproxSet, selectByArm, prefixByArm } = collectArmSets(plan, sliceOffset);
  const exec = buildQueryExecutorSync(opts);

  const feasibleInsns = new Set<number>();
  for (let i = 0; i < plan.unconditionalInsns.length; i++) {
    feasibleInsns.add(shift(plan.unconditionalInsns[i] as number));
  }

  const feasibleArms = new Map<string, ProofPathArm>();
  const infeasibleArms = new Map<string, ProofPathArm>();
  const unknownArms = new Map<string, ProofPathArm>();
  const armSawUnknown = new Set<string>();
  const armSawUnsat = new Set<string>();
  const armSawAnyEntryPath = new Set<string>();

  for (let i = 0; i < plan.entryPaths.length; i++) {
    const p = plan.entryPaths[i]!;
    for (let j = 0; j < p.arms.length; j++) {
      const a = p.arms[j]!;
      armSawAnyEntryPath.add(armKey(shift(a.image_offset), a.arm));
    }
    const status: PathCoverageSolveStatus = p.smt2 === null ? "sat" : exec(p.smt2);
    if (status === "sat") {
      for (let j = 0; j < p.insns.length; j++) {
        feasibleInsns.add(shift(p.insns[j] as number));
      }
      for (let j = 0; j < p.arms.length; j++) {
        const a = p.arms[j]!;
        const sa: ProofPathArm = { image_offset: shift(a.image_offset), arm: a.arm };
        feasibleArms.set(armKey(sa.image_offset, sa.arm), sa);
      }
    } else if (status === "unsat") {
      for (let j = 0; j < p.arms.length; j++) {
        const a = p.arms[j]!;
        armSawUnsat.add(armKey(shift(a.image_offset), a.arm));
      }
    } else {
      for (let j = 0; j < p.arms.length; j++) {
        const a = p.arms[j]!;
        armSawUnknown.add(armKey(shift(a.image_offset), a.arm));
      }
    }
  }

  // Evaluate non-splitting select arm queries.
  for (const [k, entry] of selectByArm.entries()) {
    if (feasibleArms.has(k)) continue;
    let anySat = false;
    let allUnsat = true;
    for (let i = 0; i < entry.queries.length; i++) {
      const st = exec(entry.queries[i] as string);
      if (st === "sat") {
        anySat = true;
        feasibleArms.set(k, entry.arm);
        for (let j = 0; j < entry.insns.length; j++) {
          feasibleInsns.add(shift(entry.insns[j] as number));
        }
        break;
      }
      if (st !== "unsat") allUnsat = false;
    }
    if (!anySat) {
      if (allUnsat && !cutpointOrApproxSet.has(k)) {
        infeasibleArms.set(k, entry.arm);
      } else {
        unknownArms.set(k, entry.arm);
      }
    }
  }

  // Classify every remaining branch arm in the routine soundly.
  for (let i = 0; i < plan.allBranchArms.length; i++) {
    const rawArm = plan.allBranchArms[i]!;
    const sa: ProofPathArm = { image_offset: shift(rawArm.image_offset), arm: rawArm.arm };
    const k = armKey(sa.image_offset, sa.arm);
    if (feasibleArms.has(k) || infeasibleArms.has(k) || unknownArms.has(k)) continue;

    if (armSawUnknown.has(k)) {
      const pref = prefixByArm.get(k);
      if (pref !== undefined && pref.queries.length > 0) {
        let anySat = false;
        let allUnsat = true;
        for (let qi = 0; qi < pref.queries.length; qi++) {
          const st = exec(pref.queries[qi] as string);
          if (st === "sat") {
            anySat = true;
            feasibleArms.set(k, sa);
            break;
          }
          if (st !== "unsat") allUnsat = false;
        }
        if (!anySat) {
          if (allUnsat && !cutpointOrApproxSet.has(k)) {
            infeasibleArms.set(k, sa);
          } else {
            unknownArms.set(k, sa);
          }
        }
      } else {
        unknownArms.set(k, sa);
      }
    } else if (armSawUnsat.has(k)) {
      if (!cutpointOrApproxSet.has(k)) {
        infeasibleArms.set(k, sa);
      } else {
        unknownArms.set(k, sa);
      }
    } else if (!armSawAnyEntryPath.has(k)) {
      if (!cutpointOrApproxSet.has(k)) {
        infeasibleArms.set(k, sa);
      } else {
        unknownArms.set(k, sa);
      }
    } else {
      unknownArms.set(k, sa);
    }
  }

  return buildEntryWitnessPathCoverage({
    feasibleInsns: Array.from(feasibleInsns),
    feasibleArms: Array.from(feasibleArms.values()),
    infeasibleArms: Array.from(infeasibleArms.values()),
    unknownArms: Array.from(unknownArms.values()),
  });
}

/**
 * Evaluates an `EntryWitnessPlan` asynchronously (reusing a persistent Z3 worker when
 * applicable) and returns a canonical `entry-witness` `ProofPathCoverage` attestation.
 */
export async function evaluateEntryWitnessPlanAsync(
  opts: EvaluateEntryWitnessOptions,
): Promise<ProofPathCoverage> {
  const { plan, sliceOffset } = opts;
  const { shift, cutpointOrApproxSet, selectByArm, prefixByArm } = collectArmSets(plan, sliceOffset);

  const hasSolverWork = needsSolverCalls(plan);
  const wantPersistent =
    hasSolverWork &&
    opts.usePersistentZ3 !== false &&
    opts.startQuery === undefined &&
    (opts.solver === "z3" ||
      opts.secondarySolver === "z3" ||
      (opts.solverMode === "portfolio" && opts.secondarySolver === undefined));
  const pool = wantPersistent ? new PersistentZ3Pool(1) : null;
  const starter: AsyncQueryStarter =
    opts.startQuery !== undefined
      ? opts.startQuery
      : pool !== null
        ? pool.createStarter(startSmt2Async)
        : startSmt2Async;
  const exec = buildQueryExecutorAsync(opts, starter);

  try {
    const feasibleInsns = new Set<number>();
    for (let i = 0; i < plan.unconditionalInsns.length; i++) {
      feasibleInsns.add(shift(plan.unconditionalInsns[i] as number));
    }

    const feasibleArms = new Map<string, ProofPathArm>();
    const infeasibleArms = new Map<string, ProofPathArm>();
    const unknownArms = new Map<string, ProofPathArm>();
    const armSawUnknown = new Set<string>();
    const armSawUnsat = new Set<string>();
    const armSawAnyEntryPath = new Set<string>();

    for (let i = 0; i < plan.entryPaths.length; i++) {
      const p = plan.entryPaths[i]!;
      for (let j = 0; j < p.arms.length; j++) {
        const a = p.arms[j]!;
        armSawAnyEntryPath.add(armKey(shift(a.image_offset), a.arm));
      }
      const status: PathCoverageSolveStatus = p.smt2 === null ? "sat" : await exec(p.smt2);
      if (status === "sat") {
        for (let j = 0; j < p.insns.length; j++) {
          feasibleInsns.add(shift(p.insns[j] as number));
        }
        for (let j = 0; j < p.arms.length; j++) {
          const a = p.arms[j]!;
          const sa: ProofPathArm = { image_offset: shift(a.image_offset), arm: a.arm };
          feasibleArms.set(armKey(sa.image_offset, sa.arm), sa);
        }
      } else if (status === "unsat") {
        for (let j = 0; j < p.arms.length; j++) {
          const a = p.arms[j]!;
          armSawUnsat.add(armKey(shift(a.image_offset), a.arm));
        }
      } else {
        for (let j = 0; j < p.arms.length; j++) {
          const a = p.arms[j]!;
          armSawUnknown.add(armKey(shift(a.image_offset), a.arm));
        }
      }
    }

    // Evaluate non-splitting select arm queries.
    for (const [k, entry] of selectByArm.entries()) {
      if (feasibleArms.has(k)) continue;
      let anySat = false;
      let allUnsat = true;
      for (let i = 0; i < entry.queries.length; i++) {
        const st = await exec(entry.queries[i] as string);
        if (st === "sat") {
          anySat = true;
          feasibleArms.set(k, entry.arm);
          for (let j = 0; j < entry.insns.length; j++) {
            feasibleInsns.add(shift(entry.insns[j] as number));
          }
          break;
        }
        if (st !== "unsat") allUnsat = false;
      }
      if (!anySat) {
        if (allUnsat && !cutpointOrApproxSet.has(k)) {
          infeasibleArms.set(k, entry.arm);
        } else {
          unknownArms.set(k, entry.arm);
        }
      }
    }

    // Classify every remaining branch arm in the routine soundly.
    for (let i = 0; i < plan.allBranchArms.length; i++) {
      const rawArm = plan.allBranchArms[i]!;
      const sa: ProofPathArm = { image_offset: shift(rawArm.image_offset), arm: rawArm.arm };
      const k = armKey(sa.image_offset, sa.arm);
      if (feasibleArms.has(k) || infeasibleArms.has(k) || unknownArms.has(k)) continue;

      if (armSawUnknown.has(k)) {
        const pref = prefixByArm.get(k);
        if (pref !== undefined && pref.queries.length > 0) {
          let anySat = false;
          let allUnsat = true;
          for (let qi = 0; qi < pref.queries.length; qi++) {
            const st = await exec(pref.queries[qi] as string);
            if (st === "sat") {
              anySat = true;
              feasibleArms.set(k, sa);
              break;
            }
            if (st !== "unsat") allUnsat = false;
          }
          if (!anySat) {
            if (allUnsat && !cutpointOrApproxSet.has(k)) {
              infeasibleArms.set(k, sa);
            } else {
              unknownArms.set(k, sa);
            }
          }
        } else {
          unknownArms.set(k, sa);
        }
      } else if (armSawUnsat.has(k)) {
        if (!cutpointOrApproxSet.has(k)) {
          infeasibleArms.set(k, sa);
        } else {
          unknownArms.set(k, sa);
        }
      } else if (!armSawAnyEntryPath.has(k)) {
        if (!cutpointOrApproxSet.has(k)) {
          infeasibleArms.set(k, sa);
        } else {
          unknownArms.set(k, sa);
        }
      } else {
        unknownArms.set(k, sa);
      }
    }

    return buildEntryWitnessPathCoverage({
      feasibleInsns: Array.from(feasibleInsns),
      feasibleArms: Array.from(feasibleArms.values()),
      infeasibleArms: Array.from(infeasibleArms.values()),
      unknownArms: Array.from(unknownArms.values()),
    });
  } finally {
    if (pool !== null) {
      pool.close();
    }
  }
}

/**
 * Convenience guard returning `routineOnlyPathCoverage()` whenever proof eligibility fails
 * or no plan was emitted (e.g. `interference-havoc`).
 */
export function resolveRoutineOnlyFallback(): ProofPathCoverage {
  return routineOnlyPathCoverage();
}
