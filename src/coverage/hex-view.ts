/**
 * Annotated hex view renderer (`zero coverage show`), modeled on `gcov` (`#####` for
 * uncovered executable lines, `-` for non-executable lines) and `llvm-cov show`
 * (`--show-branches=count`).
 */
import type { ValidatedExclusions } from "./exclusions.ts";
import { pctTenths } from "./summary.ts";
import {
  saturatingAdd,
  type BranchArmSpec,
  type CoverageMap,
  type CoverageScope,
  type CovRawBranchCount,
  type CovRawFile,
  type CovRawInsnCount,
  type MappedBranch,
  type MappedInsn,
  type MappedLine,
  type MappedRoutine,
} from "./types.ts";

export type HexViewOptions = {
  scope?: CoverageScope;
  onlyUncovered?: boolean;
  contextLines?: number;
  requirePassingTestsOnly?: boolean;
  exclusions?: ValidatedExclusions | null;
};

function padLeft(text: string, width: number): string {
  if (text.length >= width) return text;
  return " ".repeat(width - text.length) + text;
}

function fmtHexAddr(offset: number): string {
  return offset.toString(16).padStart(4, "0");
}

function fmtPct(value: number | null): string {
  if (value === null) return "N/A";
  return value.toFixed(1) + "%";
}

function formatArmLabel(arm: BranchArmSpec, routineBase: number): string {
  if (arm.target_offset !== null) {
    const local = arm.target_offset >= routineBase ? arm.target_offset - routineBase : arm.target_offset;
    return arm.kind + " -> " + fmtHexAddr(local);
  }
  return arm.kind + " #" + String(arm.arm);
}

/**
 * Renders a deterministic plain-ASCII annotated hex listing marking uncovered executable
 * lines with `#####` and printing inline branch outcomes beneath every conditional branch.
 * A line is uncovered only when none of its counted instructions executed, and its hit
 * count is the highest count of those instructions, as in the `DA:` record of the LCOV
 * export.
 */
export function renderHexView(
  map: CoverageMap,
  counters: CovRawFile | null,
  options: HexViewOptions = {},
): string {
  const scope: CoverageScope = options.scope ?? "authored";
  const onlyUncovered = options.onlyUncovered ?? false;
  const contextLines = options.contextLines !== undefined && options.contextLines >= 0 ? options.contextLines : 2;
  const requirePassingTestsOnly = options.requirePassingTestsOnly ?? false;
  const excludedSet: ReadonlySet<number> =
    options.exclusions !== undefined && options.exclusions !== null
      ? options.exclusions.excludedInsnOffsets
      : new Set<number>();

  const insnHitsByOffset = new Map<number, CovRawInsnCount>();
  const branchHitsByKey = new Map<string, CovRawBranchCount>();

  if (counters !== null) {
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

  const blocks: string[] = [];

  for (let ri = 0; ri < map.routines.length; ri++) {
    const routine = map.routines[ri] as MappedRoutine;
    if (scope !== "all" && routine.scope !== "authored") continue;

    let bytesTotal = 0;
    let bytesTested = 0;
    let bytesExcluded = 0;
    for (let i = 0; i < routine.insns.length; i++) {
      const insn = routine.insns[i] as MappedInsn;
      if (excludedSet.has(insn.image_offset)) {
        bytesExcluded += insn.length;
        continue;
      }
      bytesTotal += insn.length;
      const rec = insnHitsByOffset.get(insn.image_offset);
      const h = rec === undefined ? 0 : effectiveHits(rec.test_hits, rec.fuzz_hits);
      if (h > 0) bytesTested += insn.length;
    }
    const bytesUncov = bytesTotal - bytesTested;

    const branchesByLine = new Map<number, MappedBranch[]>();
    for (let i = 0; i < routine.branches.length; i++) {
      const br = routine.branches[i] as MappedBranch;
      const list = branchesByLine.get(br.line);
      if (list === undefined) {
        branchesByLine.set(br.line, [br]);
      } else {
        list.push(br);
      }
    }

    const lineStatus: string[] = [];
    const lineHitsText: string[] = [];
    const lineHasGap: boolean[] = [];

    for (let i = 0; i < routine.lines.length; i++) {
      const line = routine.lines[i] as MappedLine;
      if (!line.executable || line.insn_offsets.length === 0) {
        lineStatus.push("-");
        lineHitsText.push("-");
        lineHasGap.push(false);
        continue;
      }
      // The line's count is how often it executed, so it is the highest count of any
      // counted instruction on it, matching the `DA:` record `coverage export --format lcov`
      // writes for the same line. A branch inside the line can skip its tail, and the
      // instructions before it still executed.
      let lineHits = -1;
      for (let j = 0; j < line.insn_offsets.length; j++) {
        const off = line.insn_offsets[j] as number;
        if (excludedSet.has(off)) continue;
        const rec = insnHitsByOffset.get(off);
        const h = rec === undefined ? 0 : effectiveHits(rec.test_hits, rec.fuzz_hits);
        if (h > lineHits) lineHits = h;
      }
      if (lineHits < 0) {
        lineStatus.push("X");
        lineHitsText.push("-");
        lineHasGap.push(false);
        continue;
      }
      const hits = lineHits;
      const isUncov = hits === 0;
      lineStatus.push(isUncov ? "#####" : "T");
      lineHitsText.push(String(hits));

      let gap = isUncov;
      const lineBranches = branchesByLine.get(line.line);
      if (!gap && lineBranches !== undefined) {
        for (let b = 0; b < lineBranches.length; b++) {
          const br = lineBranches[b] as MappedBranch;
          for (let k = 0; k < br.arms.length; k++) {
            const armRec = branchHitsByKey.get(String(br.image_offset) + ":" + String(br.arms[k]!.arm));
            const armHits = armRec === undefined ? 0 : effectiveHits(armRec.test_hits, armRec.fuzz_hits);
            if (armHits === 0) {
              gap = true;
              break;
            }
          }
          if (gap) break;
        }
      }
      lineHasGap.push(gap);
    }

    const showMask: boolean[] = [];
    for (let i = 0; i < routine.lines.length; i++) {
      showMask.push(!onlyUncovered);
    }
    if (onlyUncovered) {
      for (let i = 0; i < routine.lines.length; i++) {
        if (!lineHasGap[i]) continue;
        const lo = i - contextLines < 0 ? 0 : i - contextLines;
        const hi = i + contextLines >= routine.lines.length ? routine.lines.length - 1 : i + contextLines;
        for (let k = lo; k <= hi; k++) {
          showMask[k] = true;
        }
      }
    }

    const out: string[] = [];
    out.push(
      "Range: " + routine.range_id +
      " (file_offset 0x" + routine.file_offset.toString(16) +
      ", used " + String(routine.used_length) + "/" + String(routine.capacity) +
      " bytes, target " + map.target + ")",
    );
    out.push(
      "Bytes: " + String(bytesTested) + "/" + String(bytesTotal) +
      " covered (" + fmtPct(pctTenths(bytesTested, bytesTotal)) + ")" +
      "  Proved: 0 (0.0%)" +
      "  Tested-only: " + String(bytesTested) + " (" + fmtPct(pctTenths(bytesTested, bytesTotal)) + ")" +
      "  Uncovered: " + String(bytesUncov) + " (" + fmtPct(pctTenths(bytesUncov, bytesTotal)) + ")" +
      "  Excluded: " + String(bytesExcluded),
    );
    out.push("");
    out.push("line  status   hits | hex source");

    let printedAny = false;
    let lastShown = -1;
    for (let i = 0; i < routine.lines.length; i++) {
      if (!showMask[i]) continue;
      if (onlyUncovered && lastShown >= 0 && i > lastShown + 1) {
        out.push("                    | ...");
      }
      printedAny = true;
      lastShown = i;
      const line = routine.lines[i] as MappedLine;
      out.push(
        padLeft(String(line.line), 4) +
        "  " +
        padLeft(lineStatus[i] as string, 6) +
        "  " +
        padLeft(lineHitsText[i] as string, 5) +
        " | " +
        line.text,
      );

      const lineBranches = branchesByLine.get(line.line);
      if (lineBranches !== undefined) {
        for (let b = 0; b < lineBranches.length; b++) {
          const br = lineBranches[b] as MappedBranch;
          const parts: string[] = [];
          for (let k = 0; k < br.arms.length; k++) {
            const arm = br.arms[k] as BranchArmSpec;
            const armRec = branchHitsByKey.get(String(br.image_offset) + ":" + String(arm.arm));
            const armHits = armRec === undefined ? 0 : effectiveHits(armRec.test_hits, armRec.fuzz_hits);
            const tag = armHits > 0 ? "T (" + String(armHits) + ")" : "UNCOVERED (0)";
            parts.push(formatArmLabel(arm, routine.file_offset) + " " + tag);
          }
          out.push(
            "                    |   branch " + fmtHexAddr(br.offset) + ": " + parts.join("  "),
          );
        }
      }
    }

    if (onlyUncovered && !printedAny) {
      out.push("                    | (no uncovered lines or branches)");
    }

    blocks.push(out.join("\n"));
  }

  return blocks.join("\n\n");
}
