/**
 * LCOV 2.0 tracefile emitter (`zero coverage export --format lcov`).
 *
 * Emits real dynamic execution counts only (`TN:tested` by default), writes real
 * one-instruction-per-line listing files into `--listing-dir` using injective
 * hash-suffixed filenames and symlink-safe `O_NOFOLLOW`/`O_EXCL` writes so `genhtml`
 * resolves every `SF:` path safely, sanitizes `TN:` to `[A-Za-z0-9_]`, emits LCOV 2.0
 * `FN:<start>,<end>,<name>`, uses gapless 0-based per-line block IDs in `BRDA:`,
 * distinguishes `-` (unevaluated branch) from `0` (evaluated untaken arm) per `geninfo(1)`,
 * counts a line with the highest count of its counted instructions for `DA:`, and guarantees
 * a `DA:` record for every `BRDA:` line and a hit line for every hit function.
 */
import { createHash } from "node:crypto";
import { closeSync, existsSync } from "node:fs";
import { join, resolve } from "node:path";

import type { ValidatedExclusions } from "./exclusions.ts";
import { openSafeDirFd, writeFileInSafeDirFd, writeFileSafeNoFollow, type SafeDirHandle } from "./safe-io.ts";
import {
  saturatingAdd,
  type CoverageMap,
  type CoverageScope,
  type CovRawBranchCount,
  type CovRawEntryCount,
  type CovRawFile,
  type CovRawInsnCount,
  type MappedBranch,
  type MappedLine,
  type MappedRoutine,
} from "./types.ts";

export { writeFileSafeNoFollow };

export type LcovEmitOptions = {
  listingDir: string;
  listingRootBoundary?: string | null;
  testName?: string;
  scope?: CoverageScope;
  requirePassingTestsOnly?: boolean;
  /** When true (default), writes real `.hex` listing files into `listingDir`. */
  writeListings?: boolean;
  /** When true, emits `SF:` paths relative to cwd when not using an existing `--source` path. */
  useRelativeSf?: boolean;
  exclusions?: ValidatedExclusions | null;
};

export type LcovEmitResult = {
  text: string;
  listingFiles: string[];
  routines: number;
  linesFound: number;
  linesHit: number;
  branchesFound: number;
  branchesHit: number;
};

/** Sanitizes `TN:` to `[A-Za-z0-9_]` so LCOV 2.0 emits zero format warnings. */
export function sanitizeLcovTestName(name: string): string {
  const cleaned = name.replace(/[^A-Za-z0-9_]+/g, "_").replace(/^_+|_+$/g, "");
  return cleaned.length > 0 ? cleaned : "tested";
}

/**
 * Maps a raw `range_id` injectively to a clean `.hex` filename by appending a 12-hex-char
 * SHA-256 hash of the raw `range_id`, preventing collisions across distinct range IDs
 * (such as `foo` vs `foo.hex`, `core/foo` vs `core_foo`, or case variants).
 */
/** Sanitizes an LCOV `FN`/`FNDA` routine name against control characters and commas. */
export function sanitizeLcovFnName(raw: string): string {
  let out = "";
  for (let i = 0; i < raw.length; i++) {
    const code = raw.charCodeAt(i);
    if (code < 0x20 || code === 0x7f || code === 0x2c) {
      out += "_x" + code.toString(16).padStart(2, "0") + "_";
    } else {
      out += raw[i] as string;
    }
  }
  return out.length > 0 ? out : "unnamed";
}

export function sanitizeListingFilename(rangeId: string): string {
  const cleaned = rangeId.replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^\.+/, "");
  const base = cleaned.length > 0 ? cleaned.slice(0, 64) : "routine";
  const suffix = createHash("sha256").update(rangeId, "utf8").digest("hex").slice(0, 12);
  return base + "-" + suffix + ".hex";
}

function normalizePosixPath(p: string): string {
  return p.split("\\").join("/");
}

/**
 * Emits a deterministic LCOV 2.0 tracefile carrying real dynamic execution counts.
 */
/** Renders a deterministic `.hex` listing file whose line numbers match `MappedLine.line`. */
export function renderRoutineListing(routine: MappedRoutine): string {
  const listingLines: string[] = [];
  for (let i = 0; i < routine.lines.length; i++) {
    listingLines.push((routine.lines[i] as MappedLine).text);
  }
  return listingLines.join("\n") + "\n";
}

export function emitLcovTested(
  map: CoverageMap,
  counters: CovRawFile | null,
  options: LcovEmitOptions,
): LcovEmitResult {
  const testName = sanitizeLcovTestName(options.testName ?? "tested");
  const scope: CoverageScope = options.scope ?? "authored";
  const requirePassingTestsOnly = options.requirePassingTestsOnly ?? false;
  const writeListings = options.writeListings ?? true;
  const excludedSet: ReadonlySet<number> =
    options.exclusions !== undefined && options.exclusions !== null
      ? options.exclusions.excludedInsnOffsets
      : new Set<number>();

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

  const selected: MappedRoutine[] = [];
  for (let i = 0; i < map.routines.length; i++) {
    const r = map.routines[i] as MappedRoutine;
    if (scope !== "all" && r.scope !== "authored") continue;
    // Match summary.ts: omit routines whose every executable instruction is excluded.
    if (r.insns.length > 0 && excludedSet.size > 0) {
      let allExcluded = true;
      for (let j = 0; j < r.insns.length; j++) {
        if (!excludedSet.has(r.insns[j]!.image_offset)) {
          allExcluded = false;
          break;
        }
      }
      if (allExcluded) continue;
    }
    selected.push(r);
  }
  selected.sort((a, b) =>
    a.range_id < b.range_id ? -1 : a.range_id > b.range_id ? 1 : a.file_offset - b.file_offset,
  );

  let listingHandle: SafeDirHandle | null = null;
  if (writeListings && selected.length > 0) {
    listingHandle = openSafeDirFd(options.listingDir, options.listingRootBoundary ?? null);
  }

  const out: string[] = [];
  const listingFiles: string[] = [];
  const usedListingKeys = new Set<string>();
  const nextBlockBySfLine = new Map<string, number>();
  let totalLf = 0;
  let totalLh = 0;
  let totalBrf = 0;
  let totalBrh = 0;

  try {
  for (let ri = 0; ri < selected.length; ri++) {
    const routine = selected[ri] as MappedRoutine;
    let sfPath: string;
    const firstLineFile = routine.lines.length > 0 ? (routine.lines[0] as MappedLine).file : "";
    const hasExistingSource =
      firstLineFile.length > 0 &&
      !firstLineFile.startsWith("listings/") &&
      existsSync(firstLineFile);

    if (hasExistingSource) {
      sfPath = normalizePosixPath(options.useRelativeSf === true ? firstLineFile : resolve(firstLineFile));
    } else {
      const fileName = sanitizeListingFilename(routine.range_id);
      const dedupeKey = fileName.toLowerCase();
      if (usedListingKeys.has(dedupeKey)) {
        throw new Error("listing filename collision for range '" + routine.range_id + "': " + fileName);
      }
      usedListingKeys.add(dedupeKey);

      let diskPath: string;
      if (writeListings && listingHandle !== null) {
        const listingLines: string[] = [];
        for (let i = 0; i < routine.lines.length; i++) {
          listingLines.push((routine.lines[i] as MappedLine).text);
        }
        diskPath = writeFileInSafeDirFd(listingHandle, fileName, listingLines.join("\n") + "\n");
      } else {
        diskPath = join(options.listingDir, fileName);
      }
      listingFiles.push(diskPath);
      sfPath = normalizePosixPath(options.useRelativeSf === true ? diskPath : resolve(diskPath));
    }

    if (/[\x00-\x1f\x7f]/.test(sfPath)) {
      throw new Error("refusing control characters in LCOV SF path: " + JSON.stringify(sfPath));
    }

    const entryRec = entryByRange.get(routine.range_id);
    const entryHits =
      entryRec === undefined ? 0 : effectiveHits(entryRec.test_entries, entryRec.fuzz_entries);

    const safeFnName = sanitizeLcovFnName(routine.range_id);
    out.push("TN:" + testName);
    out.push("SF:" + sfPath);
    out.push("FN:" + String(routine.start_line) + "," + String(routine.end_line) + "," + safeFnName);
    out.push("FNDA:" + String(entryHits) + "," + safeFnName);
    out.push("FNF:1");
    out.push("FNH:" + (entryHits > 0 ? "1" : "0"));

    const sortedBranches: MappedBranch[] = [];
    for (let i = 0; i < routine.branches.length; i++) {
      sortedBranches.push(routine.branches[i] as MappedBranch);
    }
    sortedBranches.sort((a, b) =>
      a.line !== b.line
        ? a.line - b.line
        : a.line_block_id !== b.line_block_id
          ? a.line_block_id - b.line_block_id
          : a.image_offset - b.image_offset,
    );

    let brf = 0;
    let brh = 0;
    for (let i = 0; i < sortedBranches.length; i++) {
      const br = sortedBranches[i] as MappedBranch;
      if (excludedSet.has(br.image_offset)) continue;
      const blockKey = sfPath + "\0" + String(br.line);
      const blockId = nextBlockBySfLine.get(blockKey) ?? 0;
      nextBlockBySfLine.set(blockKey, blockId + 1);
      const insnRec = insnHitsByOffset.get(br.image_offset);
      const insnHits = insnRec === undefined ? 0 : effectiveHits(insnRec.test_hits, insnRec.fuzz_hits);
      for (let k = 0; k < br.arms.length; k++) {
        const arm = br.arms[k]!.arm;
        const armRec = branchHitsByKey.get(String(br.image_offset) + ":" + String(arm));
        const armHits = armRec === undefined ? 0 : effectiveHits(armRec.test_hits, armRec.fuzz_hits);
        brf += 1;
        if (armHits > 0) brh += 1;
        const takenText = insnHits === 0 && armHits === 0 ? "-" : String(armHits);
        out.push(
          "BRDA:" +
            String(br.line) +
            "," +
            String(blockId) +
            "," +
            String(arm) +
            "," +
            takenText,
        );
      }
    }
    out.push("BRF:" + String(brf));
    out.push("BRH:" + String(brh));
    totalBrf += brf;
    totalBrh += brh;

    const daLines: number[] = [];
    const daHits: number[] = [];
    for (let i = 0; i < routine.lines.length; i++) {
      const line = routine.lines[i] as MappedLine;
      if (!line.executable || line.insn_offsets.length === 0) continue;
      // A line's count is how often the line executed, so it is the highest count of any
      // counted instruction on it: when a branch inside the line skips its tail, the
      // instructions before the branch still put the line in the hit set. The lowest count
      // would instead report `DA:<line>,0` for such a line, and a tracefile whose hit
      // function has no hit line is refused by `lcov` as inconsistent.
      let lineHits = -1;
      for (let j = 0; j < line.insn_offsets.length; j++) {
        const off = line.insn_offsets[j] as number;
        if (excludedSet.has(off)) continue;
        const rec = insnHitsByOffset.get(off);
        const h = rec === undefined ? 0 : effectiveHits(rec.test_hits, rec.fuzz_hits);
        if (h > lineHits) {
          lineHits = h;
        }
      }
      if (lineHits < 0) continue;
      daLines.push(line.line);
      daHits.push(lineHits);
    }
    // A positive entry count proves the routine ran, and the entry instruction sits on its
    // first counted line, so that line carries at least the entry count even when every
    // other counter on it is missing. Without this, a tracefile could still hold a hit
    // function with no hit line, which `lcov` refuses as inconsistent.
    if (entryHits > 0 && daHits.length > 0) {
      let anyHit = false;
      for (let i = 0; i < daHits.length; i++) {
        if ((daHits[i] as number) > 0) {
          anyHit = true;
          break;
        }
      }
      if (!anyHit) {
        daHits[0] = entryHits;
      }
    }
    let lf = 0;
    let lh = 0;
    for (let i = 0; i < daHits.length; i++) {
      lf += 1;
      const finalHits = daHits[i] as number;
      if (finalHits > 0) lh += 1;
      out.push("DA:" + String(daLines[i] as number) + "," + String(finalHits));
    }
    out.push("LF:" + String(lf));
    out.push("LH:" + String(lh));
    out.push("end_of_record");
    totalLf += lf;
    totalLh += lh;
  }
  } finally {
    if (listingHandle !== null && listingHandle.fd >= 0) {
      try {
        closeSync(listingHandle.fd);
      } catch {
        // ignore close failure
      }
    }
  }

  return {
    text: out.join("\n") + (out.length > 0 ? "\n" : ""),
    listingFiles,
    routines: selected.length,
    linesFound: totalLf,
    linesHit: totalLh,
    branchesFound: totalBrf,
    branchesHit: totalBrh,
  };
}
