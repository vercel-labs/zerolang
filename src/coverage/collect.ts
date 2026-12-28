/**
 * Per-case dynamic coverage accumulation and sealed `zerolang-covraw-v1` persistence.
 *
 * Each case writes into isolated scratch maps and commits into the run's totals only
 * when the caller certifies the case passed (for `test`) or completed cleanly without
 * hitting limits (for `fuzz`). Failing cases, setup probes, crash-shrinker retries, and
 * limit-stopped runs are discarded and never pollute coverage counts.
 */
import { closeSync, existsSync } from "node:fs";
import { join } from "node:path";
import type { Arm64CoverageSink } from "../arm64/emu/index.ts";
import { isArm64EmuBackend, isLeafCoverageBackendAvailable, runGuest, type RunReply } from "../host/guest-exec.ts";
import type { GuestCoverage } from "../host/protocol.ts";
import {
  formatLeafCaseDetail,
  hexToBytes,
  leafResultMatchesExpected,
  limitsFor,
  parseExpectedLeafInt,
  parseSuite,
  type TestCase,
} from "../host/runner.ts";
import { findRange, testsDigest, usedBytes, type Project, type RangeSpec } from "../project/project.ts";
import { openEvaluatorKey } from "../receipt/key.ts";
import type { CaseResult } from "../receipt/receipt.ts";
import { buildCovRawFile, serializeCovRawFile } from "./covraw.ts";
import { loadAndValidateExclusions } from "./exclusions.ts";
import { openSafeDirFd, writeFileInSafeDirFd } from "./safe-io.ts";
import {
  saturatingAdd,
  type CoverageMap,
  type CoverageProvenance,
  type CoverageSubject,
  type CovRawBranchCount,
  type CovRawEntryCount,
  type CovRawFile,
  type CovRawInsnCount,
  type CovRawManifest,
  type MappedRoutine,
} from "./types.ts";

export type CaseSourceKind = "test" | "fuzz";

/**
 * Accumulates verified per-instruction, per-branch, and true routine-entry counts across
 * cases, saturating at `2^53 - 1` and keeping `test` and `fuzz` counts strictly separate.
 */
export class CoverageAccumulator {
  private readonly map: CoverageMap;
  private readonly entryOffsetToRange: Map<number, string> = new Map<number, string>();

  private readonly totalEntries: Map<string, CovRawEntryCount> = new Map<string, CovRawEntryCount>();
  private readonly totalInsns: Map<number, CovRawInsnCount> = new Map<number, CovRawInsnCount>();
  private readonly totalBranches: Map<string, CovRawBranchCount> = new Map<string, CovRawBranchCount>();

  private readonly caseEntries: Map<string, number> = new Map<string, number>();
  private readonly caseInsns: Map<number, number> = new Map<number, number>();
  private readonly caseBranches: Map<string, { offset: number; arm: number; hits: number }> = new Map();

  public saturated: boolean = false;
  public committedCases: number = 0;

  public constructor(map: CoverageMap) {
    this.map = map;
    for (let i = 0; i < map.routines.length; i++) {
      const r = map.routines[i] as MappedRoutine;
      this.entryOffsetToRange.set(r.entry_image_offset, r.range_id);
    }
  }

  /** Clears per-case scratch counters before starting a new case. */
  public beginCase(): void {
    this.caseEntries.clear();
    this.caseInsns.clear();
    this.caseBranches.clear();
  }

  /** Discards per-case scratch counters (used on failed, faulted, or limit-stopped cases). */
  public discardCase(): void {
    this.caseEntries.clear();
    this.caseInsns.clear();
    this.caseBranches.clear();
  }

  /** Records one true routine entry event at `imageOffset` (never loop backedges). */
  public recordEntry(imageOffset: number): void {
    const rid = this.entryOffsetToRange.get(imageOffset);
    if (rid === undefined) return;
    const prev = this.caseEntries.get(rid) ?? 0;
    const next = saturatingAdd(prev, 1);
    this.caseEntries.set(rid, next.value);
    if (next.saturated) this.saturated = true;
  }

  /** Records `hits` executions of the verified instruction at `imageOffset`. */
  public recordInsnHits(imageOffset: number, hits: number): void {
    if (hits <= 0 || !this.map.insn_by_offset.has(imageOffset)) return;
    const prev = this.caseInsns.get(imageOffset) ?? 0;
    const next = saturatingAdd(prev, hits);
    this.caseInsns.set(imageOffset, next.value);
    if (next.saturated) this.saturated = true;
  }

  /** Records one verified instruction execution at `imageOffset`. */
  public recordInsn(imageOffset: number): void {
    this.recordInsnHits(imageOffset, 1);
  }

  /** Records `hits` executions of branch arm `arm` at `imageOffset`. */
  public recordBranchHits(imageOffset: number, arm: number, hits: number): void {
    if (hits <= 0) return;
    const br = this.map.branch_by_offset.get(imageOffset);
    if (br === undefined || arm < 0 || arm >= br.arms.length) return;
    const key = String(imageOffset) + ":" + String(arm);
    const prev = this.caseBranches.get(key);
    if (prev === undefined) {
      const clamped = saturatingAdd(0, hits);
      this.caseBranches.set(key, { offset: imageOffset, arm, hits: clamped.value });
      if (clamped.saturated) this.saturated = true;
    } else {
      const next = saturatingAdd(prev.hits, hits);
      prev.hits = next.value;
      if (next.saturated) this.saturated = true;
    }
  }

  /** Records one verified conditional branch outcome at `imageOffset`. */
  public recordBranchDecision(imageOffset: number, taken: boolean): void {
    const br = this.map.branch_by_offset.get(imageOffset);
    if (br === undefined) return;
    // Clamp degenerate 1-arm branches (disp 0) to arm 0; standard 2-way branches use 0=fallthrough, 1=taken.
    const arm = br.arms.length <= 1 ? 0 : taken ? 1 : 0;
    this.recordBranchHits(imageOffset, arm, 1);
  }

  /**
   * Ingests compact `(offset, hits)` and `(from, to, hits)` counters emitted by
   * `native/guest-exec.c --coverage` for a leaf anchored at `rangeFileOffset`.
   */
  public recordNativeLeafCoverage(rangeFileOffset: number, cov: GuestCoverage): void {
    if (cov.saturated) this.saturated = true;
    if (cov.steps > 0) {
      this.recordEntry(rangeFileOffset);
    }
    for (let i = 0; i < cov.insns.length; i++) {
      const pair = cov.insns[i]!;
      this.recordInsnHits(rangeFileOffset + (pair[0] as number), pair[1] as number);
    }
    for (let i = 0; i < cov.edges.length; i++) {
      const edge = cov.edges[i]!;
      const fromImage = rangeFileOffset + (edge[0] as number);
      const toImage = rangeFileOffset + (edge[1] as number);
      const hits = edge[2] as number;
      const br = this.map.branch_by_offset.get(fromImage);
      if (br === undefined) continue;
      for (let k = 0; k < br.arms.length; k++) {
        const armSpec = br.arms[k]!;
        if (armSpec.target_offset === toImage) {
          this.recordBranchHits(fromImage, armSpec.arm, hits);
          break;
        }
      }
    }
  }

  /**
   * Ingests compact `(fileOffset, hits)` and `(fromOff, toOff, hits)` counters emitted by
   * `native/guest-exec.c --elf --coverage` for a whole-ELF run. Detects true routine entry
   * events from external-caller transitions into `entry_image_offset` (never double-counting
   * intra-routine loop backedges).
   */
  public recordNativeElfCoverage(cov: GuestCoverage): void {
    if (cov.saturated) this.saturated = true;
    const hitInsnOffsets = new Set<number>();
    for (let i = 0; i < cov.insns.length; i++) {
      const pair = cov.insns[i]!;
      const off = pair[0] as number;
      const hits = pair[1] as number;
      if (hits > 0) hitInsnOffsets.add(off);
      this.recordInsnHits(off, hits);
    }

    const routineByEntry = new Map<number, { range_id: string; start: number; end: number }>();
    for (let i = 0; i < this.map.routines.length; i++) {
      const r = this.map.routines[i]!;
      routineByEntry.set(r.entry_image_offset, {
        range_id: r.range_id,
        start: r.file_offset,
        end: r.file_offset + r.used_length,
      });
    }

    const externalEntries = new Map<string, number>();
    for (let i = 0; i < cov.edges.length; i++) {
      const edge = cov.edges[i]!;
      const fromOff = edge[0] as number;
      const toOff = edge[1] as number;
      const hits = edge[2] as number;

      // Branch arm matching
      const br = this.map.branch_by_offset.get(fromOff);
      if (br !== undefined) {
        for (let k = 0; k < br.arms.length; k++) {
          const armSpec = br.arms[k]!;
          if (armSpec.target_offset === toOff) {
            this.recordBranchHits(fromOff, armSpec.arm, hits);
            break;
          }
        }
      }

      // True routine entry: caller outside [routine.start, routine.end) entering routine's entry_image_offset.
      const targetRoutine = routineByEntry.get(toOff);
      if (targetRoutine !== undefined && (fromOff < targetRoutine.start || fromOff >= targetRoutine.end)) {
        const prev = externalEntries.get(targetRoutine.range_id) ?? 0;
        const next = saturatingAdd(prev, hits);
        externalEntries.set(targetRoutine.range_id, next.value);
        if (next.saturated) this.saturated = true;
      }
    }

    for (let i = 0; i < this.map.routines.length; i++) {
      const r = this.map.routines[i]!;
      const ext = externalEntries.get(r.range_id) ?? 0;
      if (ext > 0) {
        const prev = this.caseEntries.get(r.range_id) ?? 0;
        const next = saturatingAdd(prev, ext);
        this.caseEntries.set(r.range_id, next.value);
        if (next.saturated) this.saturated = true;
      } else if (hitInsnOffsets.has(r.entry_image_offset)) {
        // ELF entry point or directly entered routine with no external-caller edge: count 1 entry.
        this.recordEntry(r.entry_image_offset);
      }
    }
  }

  /**
   * Ingests instruction PC steps captured by `runGuestDebug` (hardware-breakpoint `--step-from`
   * followed by `PTRACE_SINGLESTEP` or AArch64 emulation) for an opt-in `--unverified` foreign
   * ELF run. Maps each runtime PC (`pc - loadBias` for PIE `ET_DYN`) through executable `PT_LOAD`
   * segments to exact ELF file offsets and credits instruction hits, branch arms, and routine
   * entries for every mapped routine.
   */
  public recordForeignDebugStepsCoverage(
    stepPcs: readonly string[],
    loadBiasHex: string,
    elfType: "ET_EXEC" | "ET_DYN",
    loadSegments: readonly { flags: number; fileOffset: number; vaddr: number; fileSize: number }[],
  ): number {
    const parseHexAddr = (raw: string): number | null => {
      const s = raw.startsWith("0x") || raw.startsWith("0X") ? raw.slice(2) : raw;
      if (s.length === 0 || s.length > 16) return null;
      let val = 0;
      for (let i = 0; i < s.length; i++) {
        const c = s.charCodeAt(i);
        let d = -1;
        if (c >= 48 && c <= 57) d = c - 48;
        else if (c >= 65 && c <= 70) d = c - 55;
        else if (c >= 97 && c <= 102) d = c - 87;
        else return null;
        if (val > 562949953421311) return null; // > (2^53 - 1) / 16
        val = val * 16 + d;
      }
      return Number.isSafeInteger(val) ? val : null;
    };

    const loadBias = parseHexAddr(loadBiasHex) ?? 0;
    const execSegs: { fileOffset: number; vaddr: number; fileSize: number }[] = [];
    for (let i = 0; i < loadSegments.length; i++) {
      const seg = loadSegments[i]!;
      if ((seg.flags & 1) !== 0 && seg.fileSize > 0) {
        execSegs.push({ fileOffset: seg.fileOffset, vaddr: seg.vaddr, fileSize: seg.fileSize });
      }
    }

    const vaToFileOffset = (pc: number): number | null => {
      const va = elfType === "ET_DYN" && loadBias > 0 && pc >= loadBias ? pc - loadBias : pc;
      for (let i = 0; i < execSegs.length; i++) {
        const seg = execSegs[i]!;
        if (va >= seg.vaddr && va < seg.vaddr + seg.fileSize) {
          return seg.fileOffset + (va - seg.vaddr);
        }
      }
      return null;
    };

    const routineByEntry = new Map<number, { range_id: string; start: number; end: number }>();
    for (let i = 0; i < this.map.routines.length; i++) {
      const r = this.map.routines[i]!;
      routineByEntry.set(r.entry_image_offset, {
        range_id: r.range_id,
        start: r.file_offset,
        end: r.file_offset + r.used_length,
      });
    }

    let prevOff: number | null = null;
    let mappedSteps = 0;
    for (let i = 0; i < stepPcs.length; i++) {
      const pc = parseHexAddr(stepPcs[i] as string);
      if (pc === null) {
        prevOff = null;
        continue;
      }
      const curOff = vaToFileOffset(pc);
      if (curOff === null) {
        prevOff = null;
        continue;
      }
      if (this.map.insn_by_offset.has(curOff)) {
        mappedSteps += 1;
        this.recordInsn(curOff);
        const targetRoutine = routineByEntry.get(curOff);
        if (
          targetRoutine !== undefined &&
          (prevOff === null || prevOff < targetRoutine.start || prevOff >= targetRoutine.end)
        ) {
          this.recordEntry(curOff);
        }
      }
      if (prevOff !== null) {
        const br = this.map.branch_by_offset.get(prevOff);
        if (br !== undefined) {
          for (let k = 0; k < br.arms.length; k++) {
            const armSpec = br.arms[k]!;
            if (armSpec.target_offset === curOff) {
              this.recordBranchHits(prevOff, armSpec.arm, 1);
              break;
            }
          }
        }
      }
      prevOff = curOff;
    }
    return mappedSteps;
  }

  /**
   * Entry-gated ingestion of native leaf counters for a verified foreign ELF symbol anchored at
   * `rangeFileOffset`. Credits instruction and branch hits ONLY when the symbol's entry
   * (`offset 0`) was actually executed during the run.
   */
  public recordForeignLeafEntryGatedCoverage(cov: GuestCoverage, rangeFileOffset: number): boolean {
    if (cov.saturated) this.saturated = true;
    let entered = false;
    for (let i = 0; i < cov.insns.length; i++) {
      const pair = cov.insns[i]!;
      if ((pair[0] as number) === 0 && (pair[1] as number) > 0) {
        entered = true;
        break;
      }
    }
    if (!entered) {
      return false;
    }
    this.recordNativeLeafCoverage(rangeFileOffset, cov);
    return true;
  }

  /**
   * Entry-gated ingestion of whole-ELF native counters for one or more verified foreign symbols.
   * For each mapped symbol routine, hits inside `[file_offset, file_offset + used_length)` are
   * credited ONLY if the routine's `entry_image_offset` was actually entered during the run;
   * hits outside mapped symbols or in unentered routines are discarded.
   */
  public recordForeignElfEntryGatedCoverage(cov: GuestCoverage): boolean {
    if (cov.saturated) this.saturated = true;
    const hitOffsets = new Set<number>();
    for (let i = 0; i < cov.insns.length; i++) {
      const pair = cov.insns[i]!;
      if ((pair[1] as number) > 0) {
        hitOffsets.add(pair[0] as number);
      }
    }

    const routineByEntry = new Map<number, { range_id: string; start: number; end: number }>();
    for (let i = 0; i < this.map.routines.length; i++) {
      const r = this.map.routines[i]!;
      routineByEntry.set(r.entry_image_offset, {
        range_id: r.range_id,
        start: r.file_offset,
        end: r.file_offset + r.used_length,
      });
    }

    const externalEntries = new Map<string, number>();
    for (let i = 0; i < cov.edges.length; i++) {
      const edge = cov.edges[i]!;
      const fromOff = edge[0] as number;
      const toOff = edge[1] as number;
      const hits = edge[2] as number;
      const targetRoutine = routineByEntry.get(toOff);
      if (targetRoutine !== undefined && hits > 0 && (fromOff < targetRoutine.start || fromOff >= targetRoutine.end)) {
        const prev = externalEntries.get(targetRoutine.range_id) ?? 0;
        const next = saturatingAdd(prev, hits);
        externalEntries.set(targetRoutine.range_id, next.value);
        if (next.saturated) this.saturated = true;
      }
    }

    const enteredRanges = new Set<string>();
    for (let i = 0; i < this.map.routines.length; i++) {
      const r = this.map.routines[i]!;
      const ext = externalEntries.get(r.range_id) ?? 0;
      if (ext > 0) {
        enteredRanges.add(r.range_id);
        const prev = this.caseEntries.get(r.range_id) ?? 0;
        const next = saturatingAdd(prev, ext);
        this.caseEntries.set(r.range_id, next.value);
        if (next.saturated) this.saturated = true;
      } else if (hitOffsets.has(r.entry_image_offset)) {
        enteredRanges.add(r.range_id);
        this.recordEntry(r.entry_image_offset);
      }
    }

    if (enteredRanges.size === 0) {
      return false;
    }

    for (let i = 0; i < cov.insns.length; i++) {
      const pair = cov.insns[i]!;
      const off = pair[0] as number;
      const hits = pair[1] as number;
      const mapped = this.map.insn_by_offset.get(off);
      if (mapped === undefined || !enteredRanges.has(mapped.range_id)) continue;
      this.recordInsnHits(off, hits);
    }

    for (let i = 0; i < cov.edges.length; i++) {
      const edge = cov.edges[i]!;
      const fromOff = edge[0] as number;
      const toOff = edge[1] as number;
      const hits = edge[2] as number;
      const br = this.map.branch_by_offset.get(fromOff);
      if (br === undefined || !enteredRanges.has(br.range_id)) continue;
      for (let k = 0; k < br.arms.length; k++) {
        const armSpec = br.arms[k]!;
        if (armSpec.target_offset === toOff) {
          this.recordBranchHits(fromOff, armSpec.arm, hits);
          break;
        }
      }
    }

    return true;
  }

  /** Builds an `Arm64CoverageSink` for a leaf run anchored at `rangeFileOffset`. */
  public makeArm64LeafSink(rangeFileOffset: number): Arm64CoverageSink {
    return {
      onEntry: (localOff: number) => {
        this.recordEntry(rangeFileOffset + localOff);
      },
      onInsn: (localOff: number) => {
        this.recordInsn(rangeFileOffset + localOff);
      },
      onBranch: (localOff: number, taken: boolean) => {
        this.recordBranchDecision(rangeFileOffset + localOff, taken);
      },
    };
  }

  /** Builds an `Arm64CoverageSink` for a whole-ELF run using image file offsets directly. */
  public makeArm64ElfSink(): Arm64CoverageSink {
    return {
      onEntry: (fileOff: number) => {
        this.recordEntry(fileOff);
      },
      onInsn: (fileOff: number) => {
        this.recordInsn(fileOff);
      },
      onBranch: (fileOff: number, taken: boolean) => {
        this.recordBranchDecision(fileOff, taken);
      },
    };
  }

  /** Commits the current case's scratch counts into either `test` or `fuzz` totals. */
  public commitCase(kind: CaseSourceKind): void {
    this.caseEntries.forEach((count, rid) => {
      const prev = this.totalEntries.get(rid);
      if (prev === undefined) {
        this.totalEntries.set(rid, {
          range_id: rid,
          test_entries: kind === "test" ? count : 0,
          fuzz_entries: kind === "fuzz" ? count : 0,
        });
      } else if (kind === "test") {
        const res = saturatingAdd(prev.test_entries, count);
        prev.test_entries = res.value;
        if (res.saturated) this.saturated = true;
      } else {
        const res = saturatingAdd(prev.fuzz_entries, count);
        prev.fuzz_entries = res.value;
        if (res.saturated) this.saturated = true;
      }
    });

    this.caseInsns.forEach((count, off) => {
      const prev = this.totalInsns.get(off);
      if (prev === undefined) {
        this.totalInsns.set(off, {
          image_offset: off,
          test_hits: kind === "test" ? count : 0,
          fuzz_hits: kind === "fuzz" ? count : 0,
        });
      } else if (kind === "test") {
        const res = saturatingAdd(prev.test_hits, count);
        prev.test_hits = res.value;
        if (res.saturated) this.saturated = true;
      } else {
        const res = saturatingAdd(prev.fuzz_hits, count);
        prev.fuzz_hits = res.value;
        if (res.saturated) this.saturated = true;
      }
    });

    this.caseBranches.forEach((rec, key) => {
      const prev = this.totalBranches.get(key);
      if (prev === undefined) {
        this.totalBranches.set(key, {
          image_offset: rec.offset,
          arm: rec.arm,
          test_hits: kind === "test" ? rec.hits : 0,
          fuzz_hits: kind === "fuzz" ? rec.hits : 0,
        });
      } else if (kind === "test") {
        const res = saturatingAdd(prev.test_hits, rec.hits);
        prev.test_hits = res.value;
        if (res.saturated) this.saturated = true;
      } else {
        const res = saturatingAdd(prev.fuzz_hits, rec.hits);
        prev.fuzz_hits = res.value;
        if (res.saturated) this.saturated = true;
      }
    });

    this.committedCases += 1;
    this.discardCase();
  }

  /** Finalizes the accumulated counts into a canonical (and optionally sealed) `CovRawFile`. */
  public finalize(input: {
    provenance: CoverageProvenance;
    sliceOffset: number;
    sliceLength: number;
    wasmFuncIndex: number | null;
    exclusionsDigest: string | null;
    manifest: Omit<CovRawManifest, "saturated">;
    evaluatorKey: string | null;
  }): CovRawFile {
    const entries: CovRawEntryCount[] = [];
    this.totalEntries.forEach((v) => entries.push(v));
    const insns: CovRawInsnCount[] = [];
    this.totalInsns.forEach((v) => insns.push(v));
    const branches: CovRawBranchCount[] = [];
    this.totalBranches.forEach((v) => branches.push(v));

    const subject: CoverageSubject = {
      target: this.map.target,
      image_sha256: this.map.image_sha256,
      slice_offset: input.sliceOffset,
      slice_length: input.sliceLength,
      wasm_func_index: input.wasmFuncIndex,
      map_digest: this.map.map_digest,
      selector_mode: this.map.selector_mode,
      exclusions_digest: input.exclusionsDigest,
    };
    if (this.map.verification_subject_digest !== undefined && this.map.verification_subject_digest !== null) {
      subject.verification_subject_digest = this.map.verification_subject_digest;
    }

    return buildCovRawFile({
      provenance: input.provenance,
      subject,
      manifest: {
        ...input.manifest,
        saturated: this.saturated,
      },
      entries,
      insns,
      branches,
      evaluatorKey: input.evaluatorKey,
    });
  }
}

/**
 * Writes a `CovRawFile` to `dir` using a deterministic content-derived filename
 * (`<run_id_hex16>.covraw.json`, avoiding PID-namespace collisions).
 */
export function writeCovRawToDir(
  dir: string,
  file: CovRawFile,
  rootBoundary: string | null = null,
): string {
  const hex = file.run_id.startsWith("sha256:") ? file.run_id.slice(7, 23) : file.run_id.slice(0, 16);
  const fileName = hex + ".covraw.json";
  const handle = openSafeDirFd(dir, rootBoundary);
  try {
    return writeFileInSafeDirFd(handle, fileName, serializeCovRawFile(file) + "\n");
  } finally {
    if (handle.fd >= 0) {
      try {
        closeSync(handle.fd);
      } catch {
        // ignore close failure
      }
    }
  }
}

export type LeafTestCoverageResult =
  | { ok: true; results: CaseResult[]; covraw: CovRawFile }
  | { ok: false; status: number; code: string; message: string; results: CaseResult[] };

/**
 * Runs a project's `tests/public.json` cases against `range` in the judging engine,
 * committing counters into `test_hits` only for passing cases and sealing the resulting
 * `zerolang-covraw-v1` file only after every case passes.
 */
export function runProjectLeafCasesWithCoverage(
  project: Project,
  range: RangeSpec,
  map: CoverageMap,
  toolVersion: string,
  maxCoverageSteps?: number,
): LeafTestCoverageResult {
  if (!isLeafCoverageBackendAvailable(project.file.target)) {
    return {
      ok: false,
      status: 2,
      code: "cov-backend-unavailable",
      message: "leaf coverage collection is not available on this host for target " + project.file.target,
      results: [],
    };
  }
  const useArm64Emu = isArm64EmuBackend(project.file.target);
  const parsed = parseSuite(project.tests);
  const results: CaseResult[] = [];
  if (parsed.suite === null) {
    return {
      ok: false,
      status: 1,
      code: "case-invalid",
      message: parsed.detail === "" ? parsed.error : parsed.detail,
      results,
    };
  }
  if (parsed.suite.cases.length === 0) {
    return {
      ok: false,
      status: 1,
      code: "cov-empty-suite",
      message: "cannot collect test coverage on a project with no public cases",
      results,
    };
  }

  const acc = new CoverageAccumulator(map);
  let truncated = false;
  let allSameRange = true;

  for (let i = 0; i < parsed.suite.cases.length; i++) {
    const testCase = parsed.suite.cases[i] as TestCase;
    let caseRange: RangeSpec = range;
    if (testCase.range !== undefined && testCase.range !== "" && testCase.range !== range.range_id) {
      const foundRange = findRange(project, testCase.range);
      if (foundRange === null) {
        return {
          ok: false,
          status: 1,
          code: "range-unknown",
          message: testCase.name + ": no range named " + testCase.range,
          results,
        };
      }
      caseRange = foundRange;
      allSameRange = false;
    }
    const leaf = usedBytes(project.app, caseRange);
    const code = Uint8Array.from(leaf);
    const input = hexToBytes(testCase.stdin_hex);
    if (input === null) {
      return {
        ok: false,
        status: 1,
        code: "case-invalid",
        message: testCase.name + ": stdin_hex is not hex",
        results,
      };
    }
    acc.beginCase();
    const reply: RunReply = runGuest({
      code,
      stdin: input,
      limits: limitsFor(testCase),
      trace: false,
      maxSteps: 0,
      unverified: false,
      requireNamespaces: true,
      targetArch: project.file.target,
      profileId: project.file.abi,
      coverage: useArm64Emu ? acc.makeArm64LeafSink(caseRange.file_offset) : null,
      collectCoverage: !useArm64Emu,
      maxCoverageSteps,
    });
    if (reply.error !== "") {
      acc.discardCase();
      if (reply.error === "cov-backend-unavailable") {
        return { ok: false, status: 2, code: reply.error, message: reply.detail, results };
      }
      return { ok: false, status: 1, code: "host-unavailable", message: reply.error + ": " + reply.detail, results };
    }
    const run = reply.run;
    if (!useArm64Emu && run.coverage !== undefined) {
      if (run.coverage.truncated) truncated = true;
      acc.recordNativeLeafCoverage(caseRange.file_offset, run.coverage);
    }
    const expected = parseExpectedLeafInt(testCase.stdout);
    const ok =
      leafResultMatchesExpected(run.outcome, run.result, run.resultDec, expected) &&
      !(run.coverage !== undefined && run.coverage.truncated);
    if (ok) {
      acc.commitCase("test");
    } else {
      acc.discardCase();
      if (run.outcome === "timeout" || run.outcome === "cpu-limit" || run.outcome === "step-limit") {
        truncated = true;
      }
    }
    results.push({
      name: testCase.name,
      ok,
      detail: formatLeafCaseDetail(run.outcome, run.result, run.resultDec, expected, ok),
    });
  }

  for (let i = 0; i < results.length; i++) {
    const r = results[i] as CaseResult;
    if (!r.ok) {
      return {
        ok: false,
        status: 1,
        code: truncated ? "cov-truncated" : "case-failed",
        message: r.name + ": " + r.detail,
        results,
      };
    }
  }

  const keyRes = openEvaluatorKey();
  if (keyRes.ok === false) {
    return { ok: false, status: 1, code: keyRes.code, message: keyRes.message, results };
  }

  let exclusionsDigest: string | null = null;
  const projectExclPath = join(project.dir, "coverage-exclusions.json");
  if (existsSync(projectExclPath)) {
    const exclRes = loadAndValidateExclusions(projectExclPath, map);
    if (exclRes.ok === false) {
      return { ok: false, status: 1, code: exclRes.code, message: exclRes.message, results };
    }
    exclusionsDigest = exclRes.exclusions.digest;
  }

  const covraw = acc.finalize({
    provenance: "direct",
    sliceOffset: allSameRange ? range.file_offset : 0,
    sliceLength: allSameRange ? range.used_length : project.app.length,
    wasmFuncIndex: null,
    exclusionsDigest,
    manifest: {
      tests_digest: testsDigest(project),
      expected_cases: parsed.suite.cases.length,
      completed_cases: acc.committedCases,
      expected_shards: 1,
      completed_shards: 1,
      all_cases_passed: true,
      complete: !truncated && acc.committedCases === parsed.suite.cases.length,
      truncated,
      tool_version: toolVersion,
      backend: useArm64Emu
        ? "arm64-emu"
        : project.file.target === "linux-aarch64"
          ? "guest-exec-arm64"
          : "guest-exec-x64",
    },
    evaluatorKey: keyRes.key,
  });

  return { ok: true, results, covraw };
}
