/**
 * Coverage aggregation and `llvm-cov report` summary table renderer.
 *
 * Keeps `test_hits` and `fuzz_hits` separate, applies the conservative all-covered rule
 * for multi-instruction hex lines, counts routine coverage from true entry events rather
 * than loop backedges, and reports `null` (`N/A`) whenever a denominator is zero.
 */
import type { ValidatedExclusions } from "./exclusions.ts";
import {
  COVERAGE_REPORT_SCHEMA,
  saturatingAdd,
  type CoverageBucket,
  type CoverageMap,
  type CoverageScope,
  type CoverageStatus,
  type CoverageSummary,
  type CoverageSummaryReport,
  type CovRawBranchCount,
  type CovRawEntryCount,
  type CovRawFile,
  type CovRawInsnCount,
  type ExcludedSummary,
  type MappedBranch,
  type MappedInsn,
  type MappedLine,
  type MappedRoutine,
  type RoutineSummary,
} from "./types.ts";

export type SummarizeOptions = {
  scope?: CoverageScope;
  requirePassingTestsOnly?: boolean;
  exclusions?: ValidatedExclusions | null;
};

/** Computes a rounded tenth-of-a-percent value (`0.0` to `100.0`), or `null` when total is 0. */
export function pctTenths(covered: number, total: number): number | null {
  if (total <= 0) return null;
  return Math.round((covered / total) * 1000) / 10;
}

function makeBucket(total: number, proved: number, testedOnly: number, excluded: number): CoverageBucket {
  const covered = proved + testedOnly;
  const uncovered = total - covered;
  return {
    total,
    proved,
    tested_only: testedOnly,
    covered,
    uncovered: uncovered < 0 ? 0 : uncovered,
    excluded,
    pct_covered: pctTenths(covered, total),
    pct_proved: pctTenths(proved, total),
  };
}

function addBuckets(a: CoverageBucket, b: CoverageBucket): CoverageBucket {
  return makeBucket(
    a.total + b.total,
    a.proved + b.proved,
    a.tested_only + b.tested_only,
    a.excluded + b.excluded,
  );
}

/**
 * Summarizes a verified `CoverageMap` against an optional merged `CovRawFile`.
 */
export function summarizeCoverage(
  map: CoverageMap,
  counters: CovRawFile | null,
  options: SummarizeOptions = {},
): CoverageSummaryReport {
  const scope: CoverageScope = options.scope ?? "authored";
  const requirePassingTestsOnly = options.requirePassingTestsOnly ?? false;
  const exclusions = options.exclusions ?? null;
  const excludedSet: ReadonlySet<number> = exclusions !== null ? exclusions.excludedInsnOffsets : new Set<number>();

  const entryByRange = new Map<string, CovRawEntryCount>();
  const insnHitsByOffset = new Map<number, CovRawInsnCount>();
  const branchHitsByKey = new Map<string, CovRawBranchCount>();

  if (counters !== null) {
    for (let i = 0; i < counters.entries.length; i++) {
      const e = counters.entries[i] as CovRawEntryCount;
      entryByRange.set(e.range_id, e);
    }
    for (let i = 0; i < counters.insns.length; i++) {
      const r = counters.insns[i] as CovRawInsnCount;
      insnHitsByOffset.set(r.image_offset, r);
    }
    for (let i = 0; i < counters.branches.length; i++) {
      const r = counters.branches[i] as CovRawBranchCount;
      branchHitsByKey.set(String(r.image_offset) + ":" + String(r.arm), r);
    }
  }

  const effectiveHits = (testHits: number, fuzzHits: number): number => {
    if (requirePassingTestsOnly) return testHits;
    return saturatingAdd(testHits, fuzzHits).value;
  };

  const routineSummaries: RoutineSummary[] = [];
  let totalBytes = makeBucket(0, 0, 0, 0);
  let totalInsns = makeBucket(0, 0, 0, 0);
  let totalBranches = makeBucket(0, 0, 0, 0);
  let totalLines = makeBucket(0, 0, 0, 0);
  let grossBytes = makeBucket(0, 0, 0, 0);
  let grossInsns = makeBucket(0, 0, 0, 0);
  let grossBranches = makeBucket(0, 0, 0, 0);
  let grossLines = makeBucket(0, 0, 0, 0);
  let routinesTotal = 0;
  let routinesGrossTotal = 0;
  let routinesProved = 0;
  let routinesTestedOnly = 0;
  let routinesExcluded = 0;

  for (let ri = 0; ri < map.routines.length; ri++) {
    const routine = map.routines[ri] as MappedRoutine;

    let rBytesGross = 0;
    let rBytesExcl = 0;
    let rBytesTested = 0;
    let rInsnsGross = 0;
    let rInsnsExcl = 0;
    let rInsnsTested = 0;
    const insnCoveredSet = new Set<number>();

    for (let i = 0; i < routine.insns.length; i++) {
      const insn = routine.insns[i] as MappedInsn;
      const isExcl = excludedSet.has(insn.image_offset);
      const rec = insnHitsByOffset.get(insn.image_offset);
      const hits = rec === undefined ? 0 : effectiveHits(rec.test_hits, rec.fuzz_hits);
      rBytesGross += insn.length;
      rInsnsGross += 1;
      if (isExcl) {
        rBytesExcl += insn.length;
        rInsnsExcl += 1;
      } else if (hits > 0) {
        rBytesTested += insn.length;
        rInsnsTested += 1;
        insnCoveredSet.add(insn.image_offset);
      }
    }

    let rBranchesGross = 0;
    let rBranchesExcl = 0;
    let rBranchesTested = 0;
    for (let i = 0; i < routine.branches.length; i++) {
      const br = routine.branches[i] as MappedBranch;
      const isExcl = excludedSet.has(br.image_offset);
      for (let k = 0; k < br.arms.length; k++) {
        const arm = br.arms[k]!.arm;
        const rec = branchHitsByKey.get(String(br.image_offset) + ":" + String(arm));
        const hits = rec === undefined ? 0 : effectiveHits(rec.test_hits, rec.fuzz_hits);
        rBranchesGross += 1;
        if (isExcl) {
          rBranchesExcl += 1;
        } else if (hits > 0) {
          rBranchesTested += 1;
        }
      }
    }

    // Conservative all-covered line rule with cascading exclusions:
    // if every instruction on a line is excluded, the line is excluded; otherwise every
    // non-excluded instruction on the line must be covered for the line to count as covered.
    let rLinesGross = 0;
    let rLinesExcl = 0;
    let rLinesTested = 0;
    let rLinesGrossTested = 0;
    for (let i = 0; i < routine.lines.length; i++) {
      const line = routine.lines[i] as MappedLine;
      if (!line.executable || line.insn_offsets.length === 0) continue;
      rLinesGross += 1;
      let nonExclCount = 0;
      let allNonExclCovered = true;
      let allGrossCovered = true;
      for (let j = 0; j < line.insn_offsets.length; j++) {
        const off = line.insn_offsets[j] as number;
        const covered = insnCoveredSet.has(off);
        if (!covered) {
          allGrossCovered = false;
        }
        if (excludedSet.has(off)) continue;
        nonExclCount += 1;
        if (!covered) {
          allNonExclCovered = false;
        }
      }
      if (allGrossCovered) {
        rLinesGrossTested += 1;
      }
      if (nonExclCount === 0) {
        rLinesExcl += 1;
      } else if (allNonExclCovered) {
        rLinesTested += 1;
      }
    }

    const entryRec = entryByRange.get(routine.range_id);
    const testEntries = entryRec === undefined ? 0 : entryRec.test_entries;
    const fuzzEntries = entryRec === undefined ? 0 : entryRec.fuzz_entries;
    const entryHits = effectiveHits(testEntries, fuzzEntries);

    const allRoutineExcluded = rInsnsGross > 0 && rInsnsExcl === rInsnsGross;
    const status: CoverageStatus =
      entryHits > 0 || rInsnsTested > 0 ? "tested" : "uncovered";

    const rBytes = makeBucket(rBytesGross - rBytesExcl, 0, rBytesTested, rBytesExcl);
    const rInsns = makeBucket(rInsnsGross - rInsnsExcl, 0, rInsnsTested, rInsnsExcl);
    const rBranches = makeBucket(rBranchesGross - rBranchesExcl, 0, rBranchesTested, rBranchesExcl);
    const rLines = makeBucket(rLinesGross - rLinesExcl, 0, rLinesTested, rLinesExcl);

    routineSummaries.push({
      range_id: routine.range_id,
      scope: routine.scope,
      entry_hits: entryHits,
      test_entries: testEntries,
      fuzz_entries: fuzzEntries,
      routine_spec_proved: false,
      all_instructions_proved: false,
      status,
      bytes: rBytes,
      instructions: rInsns,
      branches: rBranches,
      lines: rLines,
      catalog_pin: routine.catalog_pin,
    });

    if (scope === "all" || routine.scope === "authored") {
      totalBytes = addBuckets(totalBytes, rBytes);
      totalInsns = addBuckets(totalInsns, rInsns);
      totalBranches = addBuckets(totalBranches, rBranches);
      totalLines = addBuckets(totalLines, rLines);

      grossBytes = addBuckets(grossBytes, makeBucket(rBytesGross, 0, rBytesTested, rBytesExcl));
      grossInsns = addBuckets(grossInsns, makeBucket(rInsnsGross, 0, rInsnsTested, rInsnsExcl));
      grossBranches = addBuckets(grossBranches, makeBucket(rBranchesGross, 0, rBranchesTested, rBranchesExcl));
      grossLines = addBuckets(grossLines, makeBucket(rLinesGross, 0, rLinesGrossTested, rLinesExcl));

      routinesGrossTotal += 1;
      if (allRoutineExcluded) {
        routinesExcluded += 1;
      } else {
        routinesTotal += 1;
        if (entryHits > 0) {
          routinesTestedOnly += 1;
        }
      }
    }
  }

  const totalRoutines = makeBucket(routinesTotal, routinesProved, routinesTestedOnly, routinesExcluded);
  const grossRoutines = makeBucket(routinesGrossTotal, routinesProved, routinesTestedOnly, routinesExcluded);

  const summary: CoverageSummary = {
    scope,
    require_passing_tests_only: requirePassingTestsOnly,
    bytes: totalBytes,
    instructions: totalInsns,
    branches: totalBranches,
    routines: totalRoutines,
    lines: totalLines,
  };
  const gross: CoverageSummary = {
    scope,
    require_passing_tests_only: requirePassingTestsOnly,
    bytes: grossBytes,
    instructions: grossInsns,
    branches: grossBranches,
    routines: grossRoutines,
    lines: grossLines,
  };
  const excluded: ExcludedSummary = {
    entries: exclusions !== null ? exclusions.entries.length : 0,
    bytes: totalBytes.excluded,
    instructions: totalInsns.excluded,
    branches: totalBranches.excluded,
    lines: totalLines.excluded,
    routines: routinesExcluded,
    pct_of_gross_bytes: pctTenths(totalBytes.excluded, grossBytes.total),
  };

  const report: CoverageSummaryReport = {
    schema: COVERAGE_REPORT_SCHEMA,
    ok: true,
    code: "ok",
    target: map.target,
    project: map.project,
    image_sha256: map.image_sha256,
    map_digest: map.map_digest,
    selector_mode: map.selector_mode,
    scope,
    complete: counters === null ? false : counters.manifest.complete,
    truncated: counters === null ? false : counters.manifest.truncated,
    saturated: counters === null ? false : counters.manifest.saturated,
    exclusions_digest: exclusions !== null ? exclusions.digest : null,
    excluded,
    gross,
    summary,
    routines: routineSummaries,
  };
  if (map.verification_subject_digest !== undefined && map.verification_subject_digest !== null) {
    report.verification_subject_digest = map.verification_subject_digest;
    report.whole_image_verified = false;
    report.whole_run_complete = false;
  } else if (counters !== null && counters.manifest.whole_run_complete !== undefined) {
    report.whole_run_complete = counters.manifest.whole_run_complete;
  }
  return report;
}

function fmtPct(value: number | null): string {
  if (value === null) return "N/A";
  const fixed = value.toFixed(1);
  return fixed + "%";
}

function fmtFrac(covered: number, total: number): string {
  if (total === 0) return "N/A";
  return String(covered) + "/" + String(total);
}

function padRight(text: string, width: number): string {
  if (text.length >= width) return text;
  return text + " ".repeat(width - text.length);
}

/** Renders an `llvm-cov report` style plain ASCII summary table. */
export function formatSummaryTable(report: CoverageSummaryReport): string {
  const lines: string[] = [];
  lines.push(
    padRight("Routine", 18) +
    padRight("Scope", 10) +
    padRight("Bytes", 10) +
    padRight("Proved", 10) +
    padRight("Tested-only", 13) +
    padRight("Uncov", 7) +
    padRight("Excl", 6) +
    padRight("Insns", 9) +
    padRight("Branches", 10) +
    padRight("Lines", 9) +
    "Entries",
  );

  for (let i = 0; i < report.routines.length; i++) {
    const r = report.routines[i] as RoutineSummary;
    const testedOnlyPct = pctTenths(r.bytes.tested_only, r.bytes.total);
    lines.push(
      padRight(r.range_id, 18) +
      padRight(r.scope, 10) +
      padRight(fmtFrac(r.bytes.covered, r.bytes.total), 10) +
      padRight(fmtPct(r.bytes.pct_proved), 10) +
      padRight(fmtPct(testedOnlyPct), 13) +
      padRight(String(r.bytes.uncovered), 7) +
      padRight(String(r.bytes.excluded), 6) +
      padRight(fmtFrac(r.instructions.covered, r.instructions.total), 9) +
      padRight(fmtFrac(r.branches.covered, r.branches.total), 10) +
      padRight(fmtFrac(r.lines.covered, r.lines.total), 9) +
      String(r.entry_hits),
    );
  }

  const s = report.summary;
  const totalTestedOnlyPct = pctTenths(s.bytes.tested_only, s.bytes.total);
  lines.push(
    padRight("TOTAL (" + s.scope + ")", 28) +
    padRight(fmtFrac(s.bytes.covered, s.bytes.total), 10) +
    padRight(fmtPct(s.bytes.pct_proved), 10) +
    padRight(fmtPct(totalTestedOnlyPct), 13) +
    padRight(String(s.bytes.uncovered), 7) +
    padRight(String(s.bytes.excluded), 6) +
    padRight(fmtFrac(s.instructions.covered, s.instructions.total), 9) +
    padRight(fmtFrac(s.branches.covered, s.branches.total), 10) +
    padRight(fmtFrac(s.lines.covered, s.lines.total), 9) +
    fmtFrac(s.routines.covered, s.routines.total),
  );

  return lines.join("\n");
}
