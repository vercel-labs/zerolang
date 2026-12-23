/**
 * CI coverage threshold gate evaluator (`--min`, `--min-bytes`, `--min-insns`,
 * `--min-branches`, `--min-routines`, `--min-lines`, `--max-excluded`).
 *
 * Uses exact integer basis-point cross-multiplication (`covered * 10000 >= thresholdBp * total`)
 * so Node 24 and `scriptc --strict` produce identical verdicts at every boundary.
 */
import type {
  CoverageBucket,
  CoverageSummaryReport,
  GateFailure,
  GateVerdict,
} from "./types.ts";

export type GateThresholds = {
  minBytesBp: number | null;
  minInsnsBp: number | null;
  minBranchesBp: number | null;
  minRoutinesBp: number | null;
  minLinesBp: number | null;
  /** Cap on excluded bytes as a share of gross executable bytes in basis points (0..10000). */
  maxExcludedBp: number;
};

/**
 * Parses a decimal percentage string in `0..100` with up to 2 fractional digits into
 * integer basis points (`0..10000`). Returns `null` on invalid syntax or out-of-range values.
 */
export function parseThresholdBp(raw: string): number | null {
  const s = raw.trim();
  if (s.length === 0) return null;
  let dotIdx = -1;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c === 46) {
      if (dotIdx >= 0) return null;
      dotIdx = i;
    } else if (c < 48 || c > 57) {
      return null;
    }
  }
  const intPartStr = dotIdx < 0 ? s : s.slice(0, dotIdx);
  const fracPartStr = dotIdx < 0 ? "" : s.slice(dotIdx + 1);
  if (intPartStr.length === 0 || intPartStr.length > 3 || fracPartStr.length > 2) return null;
  if (dotIdx >= 0 && fracPartStr.length === 0) return null;
  const intPart = Number(intPartStr);
  const fracPart = fracPartStr.length === 0 ? 0 : Number(fracPartStr.padEnd(2, "0"));
  const bp = intPart * 100 + fracPart;
  if (!Number.isInteger(bp) || bp < 0 || bp > 10000) return null;
  return bp;
}

export function hasAnyMinThreshold(t: GateThresholds): boolean {
  return (
    t.minBytesBp !== null ||
    t.minInsnsBp !== null ||
    t.minBranchesBp !== null ||
    t.minRoutinesBp !== null ||
    t.minLinesBp !== null
  );
}

function checkBucket(
  metric: string,
  bucket: CoverageBucket,
  thresholdBp: number | null,
  failures: GateFailure[],
): void {
  if (thresholdBp === null) return;
  const requiredPct = thresholdBp / 100;
  if (bucket.total === 0) {
    failures.push({
      metric,
      code: "cov-empty-metric",
      actual_covered: 0,
      actual_total: 0,
      actual_pct: null,
      required_pct: requiredPct,
      message:
        metric +
        " coverage is N/A (0 total) while --min-" +
        metric +
        " requires " +
        requiredPct.toFixed(2) +
        "%",
    });
    return;
  }
  if (bucket.covered * 10000 < thresholdBp * bucket.total) {
    failures.push({
      metric,
      code: "cov-below-min",
      actual_covered: bucket.covered,
      actual_total: bucket.total,
      actual_pct: bucket.pct_covered,
      required_pct: requiredPct,
      message:
        metric +
        " coverage " +
        String(bucket.covered) +
        "/" +
        String(bucket.total) +
        " (" +
        (bucket.pct_covered === null ? "N/A" : bucket.pct_covered.toFixed(1) + "%") +
        ") is below required " +
        requiredPct.toFixed(2) +
        "%",
    });
  }
}

/**
 * Evaluates all active `--min*` and `--max-excluded` thresholds against full untruncated totals.
 */
export function evaluateCoverageGate(
  report: CoverageSummaryReport,
  thresholds: GateThresholds,
  explicitMaxExcluded: boolean,
): GateVerdict {
  const active = hasAnyMinThreshold(thresholds) || explicitMaxExcluded;
  const failures: GateFailure[] = [];

  if (active && report.truncated) {
    failures.push({
      metric: "completeness",
      code: "cov-truncated",
      actual_covered: 0,
      actual_total: 1,
      actual_pct: 0,
      required_pct: 100,
      message: "cannot pass coverage gate on truncated counters",
    });
  } else if (active && !report.complete) {
    failures.push({
      metric: "completeness",
      code: "cov-incomplete",
      actual_covered: 0,
      actual_total: 1,
      actual_pct: 0,
      required_pct: 100,
      message: "cannot pass coverage gate on incomplete counters",
    });
  }

  if (active) {
    const grossBytes = report.gross.bytes.total;
    const excludedBytes = report.excluded.bytes;
    const capBp = thresholds.maxExcludedBp;
    if (
      (capBp === 0 && excludedBytes > 0) ||
      (grossBytes > 0 && excludedBytes * 10000 > capBp * grossBytes)
    ) {
      failures.push({
        metric: "excluded",
        code: "cov-exclusion-budget-exceeded",
        actual_covered: excludedBytes,
        actual_total: grossBytes,
        actual_pct: report.excluded.pct_of_gross_bytes,
        required_pct: capBp / 100,
        message:
          "excluded bytes " +
          String(excludedBytes) +
          "/" +
          String(grossBytes) +
          " (" +
          (report.excluded.pct_of_gross_bytes === null
            ? "0.0%"
            : report.excluded.pct_of_gross_bytes.toFixed(1) + "%") +
          ") exceed --max-excluded cap of " +
          (capBp / 100).toFixed(2) +
          "%",
      });
    }
  }

  checkBucket("bytes", report.summary.bytes, thresholds.minBytesBp, failures);
  checkBucket("insns", report.summary.instructions, thresholds.minInsnsBp, failures);
  checkBucket("branches", report.summary.branches, thresholds.minBranchesBp, failures);
  checkBucket("routines", report.summary.routines, thresholds.minRoutinesBp, failures);
  checkBucket("lines", report.summary.lines, thresholds.minLinesBp, failures);

  let code: GateVerdict["code"] = "ok";
  if (failures.length > 0) {
    code = failures[0]!.code;
  }

  return {
    active,
    passed: failures.length === 0,
    code,
    thresholds: {
      bytes_pct: thresholds.minBytesBp === null ? null : thresholds.minBytesBp / 100,
      insns_pct: thresholds.minInsnsBp === null ? null : thresholds.minInsnsBp / 100,
      branches_pct: thresholds.minBranchesBp === null ? null : thresholds.minBranchesBp / 100,
      routines_pct: thresholds.minRoutinesBp === null ? null : thresholds.minRoutinesBp / 100,
      lines_pct: thresholds.minLinesBp === null ? null : thresholds.minLinesBp / 100,
      max_excluded_pct: thresholds.maxExcludedBp / 100,
    },
    failures,
  };
}
