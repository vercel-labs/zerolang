/**
 * Dual-runtime + independent second-checker fail-closed arbiter and cross-miss correlation gate
 * (`P2.1` / `A2-05`, `FB2-19`).
 *
 * Enforces two invariants:
 *   1. `arbitrateKernelCheckedVerdicts`: requires unanimous `accept` with matching `statement_id`
 *      and `image_sha256` across independent raw-input replays:
 *      - `checker1_node` (primary verifier under Node)
 *      - `checker1_strict` (primary verifier under `scriptc --strict`)
 *      - `checker2_spec` (independent spec-derived second checker)
 *      Any disagreement, missing verdict, or digest mismatch fails closed.
 *   2. `evaluateCrossMissCorrelation`: computes exact cross-miss correlation
 *      (`both_survived / checker1_survived`) and combined kill rate over a mutation matrix,
 *      failing closed on duplicate mutant IDs or any confirmed surviving false accept (`FB2-18`, `FB2-19`).
 */

export type SingleCheckerVerdict = {
  readonly checker_id: string;
  readonly runtime: "node" | "scriptc_strict" | "independent_spec";
  readonly accepted: boolean;
  readonly statement_id: string;
  readonly image_sha256: string;
  readonly code: string;
};

export type ArbiterResult = {
  readonly ok: boolean;
  readonly label: "kernel_checked_dual_runtime" | "rejected";
  readonly statement_id: string;
  readonly image_sha256: string;
  readonly reasons: readonly string[];
};

const HEX64_RE = /^[0-9a-f]{64}$/;

export function arbitrateKernelCheckedVerdicts(input: {
  readonly expected_statement_id: string;
  readonly expected_image_sha256: string;
  readonly checker1_node: SingleCheckerVerdict | null;
  readonly checker1_strict: SingleCheckerVerdict | null;
  readonly checker2_spec: SingleCheckerVerdict | null;
}): ArbiterResult {
  const reasons: string[] = [];
  if (!HEX64_RE.test(input.expected_statement_id)) {
    reasons.push("invalid expected_statement_id (must be 64 lowercase hex chars)");
  }
  if (!HEX64_RE.test(input.expected_image_sha256)) {
    reasons.push("invalid expected_image_sha256 (must be 64 lowercase hex chars)");
  }

  const required: readonly {
    readonly slot: string;
    readonly expectedRuntime: SingleCheckerVerdict["runtime"];
    readonly verdict: SingleCheckerVerdict | null;
  }[] = [
    { slot: "checker1_node", expectedRuntime: "node", verdict: input.checker1_node },
    { slot: "checker1_strict", expectedRuntime: "scriptc_strict", verdict: input.checker1_strict },
    { slot: "checker2_spec", expectedRuntime: "independent_spec", verdict: input.checker2_spec },
  ];

  const seenCheckerIds = new Set<string>();
  for (let i = 0; i < required.length; i++) {
    const req = required[i]!;
    if (req.verdict === null) {
      reasons.push(`${req.slot}: missing required independent replay verdict`);
      continue;
    }
    const v = req.verdict;
    if (v.runtime !== req.expectedRuntime) {
      reasons.push(`${req.slot}: expected runtime '${req.expectedRuntime}', got '${v.runtime}'`);
    }
    if (v.checker_id.trim().length === 0) {
      reasons.push(`${req.slot}: empty checker_id`);
    } else {
      seenCheckerIds.add(v.checker_id.trim());
    }
    if (v.statement_id !== input.expected_statement_id) {
      reasons.push(`${req.slot}: statement_id mismatch`);
    }
    if (v.image_sha256 !== input.expected_image_sha256) {
      reasons.push(`${req.slot}: image_sha256 mismatch`);
    }
    if (!v.accepted) {
      reasons.push(`${req.slot}: refused (${v.code})`);
    }
  }

  if (
    input.checker1_node !== null &&
    input.checker2_spec !== null &&
    input.checker1_node.checker_id.trim() === input.checker2_spec.checker_id.trim()
  ) {
    reasons.push("checker2_spec must have a distinct checker_id from checker1_node");
  }
  if (
    input.checker1_strict !== null &&
    input.checker2_spec !== null &&
    input.checker1_strict.checker_id.trim() === input.checker2_spec.checker_id.trim()
  ) {
    reasons.push("checker2_spec must have a distinct checker_id from checker1_strict");
  }
  if (seenCheckerIds.size < 2 && reasons.length === 0) {
    reasons.push("arbiter requires at least two distinct checker implementations");
  }

  const ok = reasons.length === 0;
  return {
    ok,
    label: ok ? "kernel_checked_dual_runtime" : "rejected",
    statement_id: input.expected_statement_id,
    image_sha256: input.expected_image_sha256,
    reasons,
  };
}

export type MutantDualOutcome = {
  readonly mutant_id: string;
  readonly kind: "unsound" | "conservative_equivalent" | "build_fail";
  readonly checker1_killed: boolean;
  readonly checker2_killed: boolean;
};

export type CrossMissGatePolicy = {
  readonly min_combined_kill_rate: number;
  readonly max_cross_miss_correlation: number;
};

export type CrossMissGateReport = {
  readonly ok: boolean;
  readonly unsound_total: number;
  readonly checker1_survived: number;
  readonly both_survived: number;
  readonly combined_killed: number;
  readonly combined_kill_rate: number;
  readonly cross_miss_correlation: number;
  readonly violations: readonly string[];
};

export function evaluateCrossMissCorrelation(
  outcomes: readonly MutantDualOutcome[],
  policy: CrossMissGatePolicy = { min_combined_kill_rate: 0.95, max_cross_miss_correlation: 0.25 },
): CrossMissGateReport {
  const violations: string[] = [];
  if (
    !Number.isFinite(policy.min_combined_kill_rate) ||
    policy.min_combined_kill_rate < 0 ||
    policy.min_combined_kill_rate > 1
  ) {
    violations.push("invalid min_combined_kill_rate");
  }
  if (
    !Number.isFinite(policy.max_cross_miss_correlation) ||
    policy.max_cross_miss_correlation < 0 ||
    policy.max_cross_miss_correlation > 1
  ) {
    violations.push("invalid max_cross_miss_correlation");
  }

  let unsoundTotal = 0;
  let checker1Survived = 0;
  let checker2Killed = 0;
  let bothSurvived = 0;
  let combinedKilled = 0;
  const seenIds = new Set<string>();

  for (let i = 0; i < outcomes.length; i++) {
    const o = outcomes[i]!;
    const id = o.mutant_id.trim();
    if (id.length === 0) {
      violations.push(`empty mutant_id at index ${String(i)}`);
      continue;
    }
    if (seenIds.has(id)) {
      violations.push(`duplicate mutant_id '${id}'`);
      continue;
    }
    seenIds.add(id);
    if (o.kind !== "unsound" && o.kind !== "conservative_equivalent" && o.kind !== "build_fail") {
      violations.push(`invalid mutant kind '${String(o.kind)}' for '${id}'`);
      continue;
    }
    if (o.kind !== "unsound") continue;
    unsoundTotal += 1;
    if (o.checker2_killed) {
      checker2Killed += 1;
    }
    if (o.checker1_killed || o.checker2_killed) {
      combinedKilled += 1;
    }
    if (!o.checker1_killed) {
      checker1Survived += 1;
      if (!o.checker2_killed) {
        bothSurvived += 1;
        violations.push(`confirmed surviving false accept on both checkers: ${id}`);
      }
    }
  }

  if (unsoundTotal === 0) {
    violations.push("zero unsound mutants evaluated");
  } else if (checker2Killed === 0) {
    violations.push("checker2 killed zero unsound mutants (independent second checker non-functional)");
  }

  const combinedKillRate = unsoundTotal > 0 ? combinedKilled / unsoundTotal : 0;
  const crossMissCorrelation = checker1Survived > 0 ? bothSurvived / checker1Survived : 0;

  if (unsoundTotal > 0 && combinedKillRate < policy.min_combined_kill_rate) {
    violations.push(
      `combined kill rate ${combinedKillRate.toFixed(4)} below threshold ${policy.min_combined_kill_rate.toFixed(4)}`,
    );
  }
  if (crossMissCorrelation > policy.max_cross_miss_correlation) {
    violations.push(
      `cross-miss correlation ${crossMissCorrelation.toFixed(4)} exceeds threshold ${policy.max_cross_miss_correlation.toFixed(4)}`,
    );
  }

  return {
    ok: violations.length === 0,
    unsound_total: unsoundTotal,
    checker1_survived: checker1Survived,
    both_survived: bothSurvived,
    combined_killed: combinedKilled,
    combined_kill_rate: combinedKillRate,
    cross_miss_correlation: crossMissCorrelation,
    violations,
  };
}
