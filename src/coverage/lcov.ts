/**
 * LCOV 2.0 tracefile emitter (`zero coverage export --format lcov`).
 *
 * Emits real dynamic execution counts only (`TN:tested` by default), writes real
 * one-instruction-per-line listing files into `--listing-dir` using injective
 * hash-suffixed filenames and symlink-safe `O_NOFOLLOW`/`O_EXCL` writes so `genhtml`
 * resolves every `SF:` path safely, sanitizes `TN:` to `[A-Za-z0-9_]`, emits LCOV 2.0
 * `FN:<start>,<end>,<name>`, uses gapless 0-based per-line block IDs in `BRDA:`,
 * distinguishes `-` (unevaluated branch) from `0` (evaluated untaken arm) per `geninfo(1)`,
 * and guarantees a `DA:` record for every `BRDA:` line.
 */
import { createHash } from "node:crypto";
import {
  closeSync,
  constants,
  existsSync,
  lstatSync,
  mkdirSync,
  openSync,
  renameSync,
  type Stats,
  unlinkSync,
  writeSync,
} from "node:fs";
import { join, resolve, sep } from "node:path";

import type { ValidatedExclusions } from "./exclusions.ts";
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

const O_NOFOLLOW_FLAG: number = process.platform === "win32" ? 0 : constants.O_NOFOLLOW;
const EXCLUSIVE_WRITE_FLAGS: number =
  constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL | O_NOFOLLOW_FLAG;

export type LcovEmitOptions = {
  listingDir: string;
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
export function sanitizeListingFilename(rangeId: string): string {
  const cleaned = rangeId.replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^\.+/, "");
  const base = cleaned.length > 0 ? cleaned.slice(0, 64) : "routine";
  const suffix = createHash("sha256").update(rangeId, "utf8").digest("hex").slice(0, 12);
  return base + "-" + suffix + ".hex";
}

function normalizePosixPath(p: string): string {
  return p.split("\\").join("/");
}

function lstatOrNull(path: string): Stats | null {
  try {
    return lstatSync(path);
  } catch {
    return null;
  }
}

/** Ensures `dir` is a real non-symlink directory (creating it if absent). */
function ensureSafeListingDir(dir: string): string {
  const resolvedDir = resolve(dir);
  const existing = lstatOrNull(resolvedDir);
  if (existing !== null) {
    if (existing.isSymbolicLink() || !existing.isDirectory()) {
      throw new Error("listing directory must be a real directory, not a symlink or file: " + dir);
    }
  } else {
    mkdirSync(resolvedDir, { recursive: true });
    const created = lstatSync(resolvedDir);
    if (created.isSymbolicLink() || !created.isDirectory()) {
      throw new Error("listing directory must be a real directory: " + dir);
    }
  }
  return resolvedDir;
}

/**
 * Writes `content` to `destPath` strictly inside `resolvedDir`, refusing any pre-existing
 * symlink (including broken symlinks) or non-regular file at `destPath` and creating the
 * staged file with `O_EXCL | O_NOFOLLOW`.
 */
export function writeFileSafeNoFollow(destPath: string, content: string, resolvedDir: string | null): void {
  const resolvedDest = resolve(destPath);
  if (resolvedDir !== null) {
    const prefix = resolvedDir.endsWith(sep) ? resolvedDir : resolvedDir + sep;
    if (!resolvedDest.startsWith(prefix)) {
      throw new Error("refusing to write outside listing directory: " + destPath);
    }
  }
  const before = lstatOrNull(resolvedDest);
  if (before !== null && (before.isSymbolicLink() || !before.isFile())) {
    throw new Error("refusing to overwrite symlink or non-regular file: " + destPath);
  }

  const nonce = createHash("sha256")
    .update(resolvedDest + ":" + String(process.pid) + ":" + String(Date.now()) + ":" + String(content.length))
    .digest("hex")
    .slice(0, 12);
  const tmpPath = resolvedDest + ".tmp-" + nonce;
  const buf = Buffer.from(content, "utf8");
  let fd = -1;
  try {
    fd = openSync(tmpPath, EXCLUSIVE_WRITE_FLAGS, 0o600);
    let written = 0;
    while (written < buf.length) {
      const n = writeSync(fd, buf, written, buf.length - written);
      if (n <= 0) break;
      written += n;
    }
    closeSync(fd);
    fd = -1;
    const after = lstatOrNull(resolvedDest);
    if (after !== null && (after.isSymbolicLink() || !after.isFile())) {
      throw new Error("refusing to overwrite symlink or non-regular file: " + destPath);
    }
    renameSync(tmpPath, resolvedDest);
  } catch (err) {
    if (fd >= 0) {
      try {
        closeSync(fd);
      } catch {
        // ignore close failure
      }
    }
    try {
      if (lstatOrNull(tmpPath) !== null) unlinkSync(tmpPath);
    } catch {
      // ignore cleanup failure
    }
    throw err;
  }
}

/**
 * Emits a deterministic LCOV 2.0 tracefile carrying real dynamic execution counts.
 */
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
    if (scope === "all" || r.scope === "authored") {
      selected.push(r);
    }
  }
  selected.sort((a, b) =>
    a.range_id < b.range_id ? -1 : a.range_id > b.range_id ? 1 : a.file_offset - b.file_offset,
  );

  let resolvedListingDir: string | null = null;
  if (writeListings && selected.length > 0) {
    resolvedListingDir = ensureSafeListingDir(options.listingDir);
  }

  const out: string[] = [];
  const listingFiles: string[] = [];
  const usedListingKeys = new Set<string>();
  let totalLf = 0;
  let totalLh = 0;
  let totalBrf = 0;
  let totalBrh = 0;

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

      const diskPath = join(options.listingDir, fileName);
      if (writeListings) {
        const listingLines: string[] = [];
        for (let i = 0; i < routine.lines.length; i++) {
          listingLines.push((routine.lines[i] as MappedLine).text);
        }
        writeFileSafeNoFollow(diskPath, listingLines.join("\n") + "\n", resolvedListingDir);
      }
      listingFiles.push(diskPath);
      sfPath = normalizePosixPath(options.useRelativeSf === true ? diskPath : resolve(diskPath));
    }

    const entryRec = entryByRange.get(routine.range_id);
    const entryHits =
      entryRec === undefined ? 0 : effectiveHits(entryRec.test_entries, entryRec.fuzz_entries);

    out.push("TN:" + testName);
    out.push("SF:" + sfPath);
    out.push("FN:" + String(routine.start_line) + "," + String(routine.end_line) + "," + routine.range_id);
    out.push("FNDA:" + String(entryHits) + "," + routine.range_id);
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
            String(br.line_block_id) +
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

    let lf = 0;
    let lh = 0;
    for (let i = 0; i < routine.lines.length; i++) {
      const line = routine.lines[i] as MappedLine;
      if (!line.executable || line.insn_offsets.length === 0) continue;
      let lineHits = -1;
      let nonExcl = 0;
      for (let j = 0; j < line.insn_offsets.length; j++) {
        const off = line.insn_offsets[j] as number;
        if (excludedSet.has(off)) continue;
        nonExcl += 1;
        const rec = insnHitsByOffset.get(off);
        const h = rec === undefined ? 0 : effectiveHits(rec.test_hits, rec.fuzz_hits);
        if (lineHits < 0 || h < lineHits) {
          lineHits = h;
        }
      }
      if (nonExcl === 0) continue;
      lf += 1;
      const finalHits = lineHits < 0 ? 0 : lineHits;
      if (finalHits > 0) lh += 1;
      out.push("DA:" + String(line.line) + "," + String(finalHits));
    }
    out.push("LF:" + String(lf));
    out.push("LH:" + String(lh));
    out.push("end_of_record");
    totalLf += lf;
    totalLh += lh;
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
