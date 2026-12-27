/**
 * Profile promotion & hardened-default release gate (`P4.1` / `A2-08`, `A2-17`, `A2-18`).
 *
 * Prevents promoting any verification profile to default/hardened status unless:
 *   1. Both positive and negative deployment fixtures pass with zero failures.
 *   2. Mutation kill rate meets threshold AND `surviving_false_accepts === 0`.
 *   3. Blind first-attempt fuzzer recall is measured on a frozen 40-hex generator commit
 *      separately from regression tests (`A2-17`).
 *   4. Per-architecture executable-byte coverage in `mechanized_certified` is valid and non-empty.
 */

export type ArchByteCoverage = {
  readonly arch: "x86_64" | "aarch64" | "wasm32" | "wasm64";
  readonly total_exec_bytes: number;
  readonly mechanized_certified_bytes: number;
};

export type BlindRecallEvidence = {
  readonly frozen_generator_commit: string;
  readonly separate_from_regressions: boolean;
  readonly held_out_total: number;
  readonly first_attempt_detected: number;
};

export type ProfilePromotionCandidate = {
  readonly profile_id: string;
  readonly positive_fixture_pass: number;
  readonly positive_fixture_fail: number;
  readonly negative_fixture_pass: number;
  readonly negative_fixture_fail: number;
  readonly mutation_kill_rate: number;
  readonly surviving_false_accepts: number;
  readonly blind_recall: BlindRecallEvidence;
  readonly arch_coverage: readonly ArchByteCoverage[];
};

export type ProfilePromotionPolicy = {
  readonly min_mutation_kill_rate: number;
  readonly min_blind_recall_rate: number;
  readonly required_arches: readonly ArchByteCoverage["arch"][];
};

export type ProfilePromotionEvaluation = {
  readonly ok: boolean;
  readonly profile_id: string;
  readonly blind_recall_rate: number;
  readonly total_exec_bytes: number;
  readonly mechanized_certified_bytes: number;
  readonly mechanized_certified_pct: number;
  readonly violations: readonly string[];
};

const COMMIT40_RE = /^[0-9a-f]{40}$/;

function isNonNegInt(n: number): boolean {
  return Number.isSafeInteger(n) && n >= 0;
}

export function evaluateProfilePromotion(
  cand: ProfilePromotionCandidate,
  policy: ProfilePromotionPolicy = {
    min_mutation_kill_rate: 0.95,
    min_blind_recall_rate: 0.5,
    required_arches: ["x86_64", "aarch64", "wasm32", "wasm64"],
  },
): ProfilePromotionEvaluation {
  const violations: string[] = [];

  if (cand.profile_id.trim().length === 0) {
    violations.push("profile_id must be non-empty");
  }

  if (!isNonNegInt(cand.positive_fixture_pass) || cand.positive_fixture_pass < 1) {
    violations.push("at least 1 passing positive deployment fixture is required");
  }
  if (!isNonNegInt(cand.positive_fixture_fail) || cand.positive_fixture_fail !== 0) {
    violations.push(`positive_fixture_fail must be 0 (got ${String(cand.positive_fixture_fail)})`);
  }
  if (!isNonNegInt(cand.negative_fixture_pass) || cand.negative_fixture_pass < 1) {
    violations.push("at least 1 passing negative deployment fixture is required");
  }
  if (!isNonNegInt(cand.negative_fixture_fail) || cand.negative_fixture_fail !== 0) {
    violations.push(`negative_fixture_fail must be 0 (got ${String(cand.negative_fixture_fail)})`);
  }

  if (
    !Number.isFinite(cand.mutation_kill_rate) ||
    cand.mutation_kill_rate < 0 ||
    cand.mutation_kill_rate > 1
  ) {
    violations.push("mutation_kill_rate must be finite in [0, 1]");
  } else if (cand.mutation_kill_rate < policy.min_mutation_kill_rate) {
    violations.push(
      `mutation_kill_rate ${cand.mutation_kill_rate.toFixed(4)} below threshold ${policy.min_mutation_kill_rate.toFixed(4)}`,
    );
  }
  if (!isNonNegInt(cand.surviving_false_accepts) || cand.surviving_false_accepts !== 0) {
    violations.push(`surviving_false_accepts must be 0 (got ${String(cand.surviving_false_accepts)})`);
  }

  const br = cand.blind_recall;
  if (!COMMIT40_RE.test(br.frozen_generator_commit)) {
    violations.push("blind_recall.frozen_generator_commit must be a 40-char lowercase hex commit SHA");
  }
  if (!br.separate_from_regressions) {
    violations.push("blind_recall must be reported separately from regression tests");
  }
  let blindRecallRate = 0;
  if (!isNonNegInt(br.held_out_total) || br.held_out_total < 1) {
    violations.push("blind_recall.held_out_total must be >= 1");
  } else if (!isNonNegInt(br.first_attempt_detected) || br.first_attempt_detected > br.held_out_total) {
    violations.push("blind_recall.first_attempt_detected out of valid range [0, held_out_total]");
  } else {
    blindRecallRate = br.first_attempt_detected / br.held_out_total;
    if (blindRecallRate < policy.min_blind_recall_rate) {
      violations.push(
        `blind_recall_rate ${blindRecallRate.toFixed(4)} below threshold ${policy.min_blind_recall_rate.toFixed(4)}`,
      );
    }
  }

  const seenArches = new Map<string, ArchByteCoverage>();
  let totalExecBytes = 0;
  let totalMechBytes = 0;
  for (let i = 0; i < cand.arch_coverage.length; i++) {
    const cov = cand.arch_coverage[i]!;
    if (seenArches.has(cov.arch)) {
      violations.push(`duplicate arch_coverage entry for '${cov.arch}'`);
      continue;
    }
    seenArches.set(cov.arch, cov);
    if (!isNonNegInt(cov.total_exec_bytes) || cov.total_exec_bytes <= 0) {
      violations.push(`${cov.arch}: total_exec_bytes must be a positive integer`);
      continue;
    }
    if (!isNonNegInt(cov.mechanized_certified_bytes) || cov.mechanized_certified_bytes > cov.total_exec_bytes) {
      violations.push(`${cov.arch}: mechanized_certified_bytes out of [0, total_exec_bytes]`);
      continue;
    }
    totalExecBytes += cov.total_exec_bytes;
    totalMechBytes += cov.mechanized_certified_bytes;
  }

  for (let i = 0; i < policy.required_arches.length; i++) {
    const req = policy.required_arches[i]!;
    const cov = seenArches.get(req);
    if (cov === undefined) {
      violations.push(`missing required arch_coverage for '${req}'`);
    } else if (!isNonNegInt(cov.mechanized_certified_bytes) || cov.mechanized_certified_bytes <= 0) {
      violations.push(`${req}: required architecture must have non-empty mechanized_certified_bytes (> 0)`);
    }
  }

  const mechPct = totalExecBytes > 0 ? (totalMechBytes / totalExecBytes) * 100 : 0;

  return {
    ok: violations.length === 0,
    profile_id: cand.profile_id,
    blind_recall_rate: blindRecallRate,
    total_exec_bytes: totalExecBytes,
    mechanized_certified_bytes: totalMechBytes,
    mechanized_certified_pct: mechPct,
    violations,
  };
}
