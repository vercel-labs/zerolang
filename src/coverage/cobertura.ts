/**
 * Cobertura (`coverage-04.dtd`) XML exporter (`zero coverage export --format cobertura`).
 *
 * Emits deterministic, XML-escaped Cobertura XML with exact line and branch rates,
 * compatible with Jenkins, GitLab, Azure Pipelines, and `gcovr --xml` consumers.
 * When a routine has no existing `--source` file on disk, writes a real injective
 * `.hex` listing file into `listingDir` via fd-anchored `safe-io.ts` so Cobertura
 * consumers always resolve real annotated code files.
 */
import { closeSync, existsSync } from "node:fs";
import { join, resolve } from "node:path";

import type { ValidatedExclusions } from "./exclusions.ts";
import { renderRoutineListing, sanitizeListingFilename } from "./lcov.ts";
import { openSafeDirFd, writeFileInSafeDirFd, type SafeDirHandle } from "./safe-io.ts";
import {
  saturatingAdd,
  type CoverageMap,
  type CoverageScope,
  type CovRawBranchCount,
  type CovRawFile,
  type CovRawInsnCount,
  type MappedBranch,
  type MappedLine,
  type MappedRoutine,
} from "./types.ts";

export type CoberturaEmitOptions = {
  scope?: CoverageScope;
  requirePassingTestsOnly?: boolean;
  exclusions?: ValidatedExclusions | null;
  toolVersion?: string;
  /** Directory where `.hex` listing files are written when routines lack an existing `--source` file. */
  listingDir?: string | null;
  /** When true (default), writes `.hex` listing files into `listingDir`. */
  writeListings?: boolean;
};

export type CoberturaEmitResult = {
  xml: string;
  routines: number;
  linesValid: number;
  linesCovered: number;
  branchesValid: number;
  branchesCovered: number;
  listingFiles: string[];
};

function escapeXmlAttr(s: string): string {
  let out = "";
  for (let i = 0; i < s.length; i++) {
    const code = s.charCodeAt(i);
    const ch = s[i] as string;
    if (code < 0x20 || code === 0x7f) {
      out += "_x" + code.toString(16).padStart(2, "0") + "_";
    } else if (ch === "&") {
      out += "&amp;";
    } else if (ch === "<") {
      out += "&lt;";
    } else if (ch === ">") {
      out += "&gt;";
    } else if (ch === '"') {
      out += "&quot;";
    } else if (ch === "'") {
      out += "&apos;";
    } else {
      out += ch;
    }
  }
  return out;
}

function fmtRate(covered: number, total: number): string {
  if (total <= 0) return "0.0000";
  return (covered / total).toFixed(4);
}

/**
 * Emits deterministic Cobertura (`coverage-04.dtd`) XML carrying real dynamic execution counts.
 */
export function emitCoberturaXml(
  map: CoverageMap,
  counters: CovRawFile | null,
  options: CoberturaEmitOptions = {},
): CoberturaEmitResult {
  const scope: CoverageScope = options.scope ?? "authored";
  const requirePassingTestsOnly = options.requirePassingTestsOnly ?? false;
  const toolVersion = options.toolVersion ?? "0.15.0";
  const writeListings = options.writeListings ?? true;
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

  const selected: MappedRoutine[] = [];
  for (let i = 0; i < map.routines.length; i++) {
    const r = map.routines[i] as MappedRoutine;
    if (scope !== "all" && r.scope !== "authored") continue;
    if (r.insns.length > 0 && excludedSet.size > 0) {
      let allExcl = true;
      for (let j = 0; j < r.insns.length; j++) {
        if (!excludedSet.has(r.insns[j]!.image_offset)) {
          allExcl = false;
          break;
        }
      }
      if (allExcl) continue;
    }
    selected.push(r);
  }
  selected.sort((a, b) =>
    a.range_id < b.range_id ? -1 : a.range_id > b.range_id ? 1 : a.file_offset - b.file_offset,
  );

  let totalLv = 0;
  let totalLc = 0;
  let totalBv = 0;
  let totalBc = 0;

  const classBlocks: string[] = [];
  const listingFiles: string[] = [];
  const usedListingNames = new Map<string, string>();
  const listingDirOpt =
    options.listingDir !== undefined && options.listingDir !== null && options.listingDir.length > 0
      ? options.listingDir
      : null;
  let listingHandle: SafeDirHandle | null = null;
  if (writeListings && listingDirOpt !== null && selected.length > 0) {
    listingHandle = openSafeDirFd(listingDirOpt, null);
  }

  try {
    for (let ri = 0; ri < selected.length; ri++) {
      const routine = selected[ri] as MappedRoutine;

      const branchesByLine = new Map<number, MappedBranch[]>();
      for (let i = 0; i < routine.branches.length; i++) {
        const br = routine.branches[i] as MappedBranch;
        if (excludedSet.has(br.image_offset)) continue;
        const list = branchesByLine.get(br.line);
        if (list === undefined) branchesByLine.set(br.line, [br]);
        else list.push(br);
      }

      let rLv = 0;
      let rLc = 0;
      let rBv = 0;
      let rBc = 0;
      const lineXml: string[] = [];

      for (let i = 0; i < routine.lines.length; i++) {
        const line = routine.lines[i] as MappedLine;
        if (!line.executable || line.insn_offsets.length === 0) continue;
        let nonExcl = 0;
        let minHits = -1;
        for (let j = 0; j < line.insn_offsets.length; j++) {
          const off = line.insn_offsets[j] as number;
          if (excludedSet.has(off)) continue;
          nonExcl += 1;
          const rec = insnHitsByOffset.get(off);
          const h = rec === undefined ? 0 : effectiveHits(rec.test_hits, rec.fuzz_hits);
          if (minHits < 0 || h < minHits) minHits = h;
        }
        if (nonExcl === 0) continue;
        const hits = minHits < 0 ? 0 : minHits;
        rLv += 1;
        if (hits > 0) rLc += 1;

        const lineBranches = branchesByLine.get(line.line);
        if (lineBranches !== undefined && lineBranches.length > 0) {
          let armsTotal = 0;
          let armsHit = 0;
          for (let b = 0; b < lineBranches.length; b++) {
            const br = lineBranches[b] as MappedBranch;
            for (let k = 0; k < br.arms.length; k++) {
              const armRec = branchHitsByKey.get(String(br.image_offset) + ":" + String(br.arms[k]!.arm));
              const ah = armRec === undefined ? 0 : effectiveHits(armRec.test_hits, armRec.fuzz_hits);
              armsTotal += 1;
              if (ah > 0) armsHit += 1;
            }
          }
          rBv += armsTotal;
          rBc += armsHit;
          const condPct = armsTotal > 0 ? Math.round((armsHit / armsTotal) * 100) : 0;
          lineXml.push(
            '            <line number="' +
              String(line.line) +
              '" hits="' +
              String(hits) +
              '" branch="true" condition-coverage="' +
              String(condPct) +
              "% (" +
              String(armsHit) +
              "/" +
              String(armsTotal) +
              ')"/>',
          );
        } else {
          lineXml.push(
            '            <line number="' + String(line.line) + '" hits="' + String(hits) + '" branch="false"/>',
          );
        }
      }

      totalLv += rLv;
      totalLc += rLc;
      totalBv += rBv;
      totalBc += rBc;

      const rawFirstFile =
        routine.lines.length > 0 && (routine.lines[0] as MappedLine).file.length > 0
          ? (routine.lines[0] as MappedLine).file
          : "";
      let filename = rawFirstFile;
      if (filename.length === 0 || !existsSync(filename)) {
        const baseName = sanitizeListingFilename(routine.range_id);
        const folded = baseName.toLowerCase();
        const prevOwner = usedListingNames.get(folded);
        if (prevOwner !== undefined && prevOwner !== routine.range_id) {
          throw new Error(
            "Cobertura listing filename collision between ranges " + prevOwner + " and " + routine.range_id,
          );
        }
        usedListingNames.set(folded, routine.range_id);
        if (listingHandle !== null) {
          const listingText = renderRoutineListing(routine);
          const writtenPath = writeFileInSafeDirFd(listingHandle, baseName, listingText);
          listingFiles.push(writtenPath);
          filename = writtenPath.split("\\").join("/");
        } else if (listingDirOpt !== null) {
          filename = resolve(join(listingDirOpt, baseName)).split("\\").join("/");
        } else {
          filename = baseName;
        }
      } else {
        filename = resolve(filename).split("\\").join("/");
      }

      const lr = fmtRate(rLc, rLv);
      const br = fmtRate(rBc, rBv);
      const rName = escapeXmlAttr(routine.range_id);
      const fName = escapeXmlAttr(filename);

      classBlocks.push(
        [
          '        <class name="' + rName + '" filename="' + fName + '" line-rate="' + lr + '" branch-rate="' + br + '" complexity="0">',
          "          <methods>",
          '            <method name="' + rName + '" signature="()" line-rate="' + lr + '" branch-rate="' + br + '">',
          "              <lines>",
          ...lineXml.map((l) => "    " + l),
          "              </lines>",
          "            </method>",
          "          </methods>",
          "          <lines>",
          ...lineXml,
          "          </lines>",
          "        </class>",
        ].join("\n"),
      );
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

  const pkgName = escapeXmlAttr(map.target);
  const overallLr = fmtRate(totalLc, totalLv);
  const overallBr = fmtRate(totalBc, totalBv);

  const xml = [
    '<?xml version="1.0" encoding="UTF-8"?>',
    '<!DOCTYPE coverage SYSTEM "http://cobertura.sourceforge.net/xml/coverage-04.dtd">',
    '<coverage line-rate="' +
      overallLr +
      '" branch-rate="' +
      overallBr +
      '" lines-covered="' +
      String(totalLc) +
      '" lines-valid="' +
      String(totalLv) +
      '" branches-covered="' +
      String(totalBc) +
      '" branches-valid="' +
      String(totalBv) +
      '" complexity="0" version="' +
      escapeXmlAttr(toolVersion) +
      '" timestamp="0">',
    "  <sources>",
    "    <source>.</source>",
    "  </sources>",
    "  <packages>",
    '    <package name="' + pkgName + '" line-rate="' + overallLr + '" branch-rate="' + overallBr + '" complexity="0">',
    "      <classes>",
    ...classBlocks,
    "      </classes>",
    "    </package>",
    "  </packages>",
    "</coverage>",
    "",
  ].join("\n");

  return {
    xml,
    routines: selected.length,
    linesValid: totalLv,
    linesCovered: totalLc,
    branchesValid: totalBv,
    branchesCovered: totalBc,
    listingFiles,
  };
}
