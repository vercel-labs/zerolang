/**
 * Verified static coverage mapping (`zerolang-covmap-v1`).
 *
 * The executable denominator comes strictly from verified spans (`verifyElf`,
 * `verifyLeaf`, or `verifyWasmModuleLeaf` across all module functions). Author
 * comments (`data:` markers, local labels) never exclude executable bytes or
 * define routines. A `--source` file supplies line numbers only, must match the
 * verified bytes byte-for-byte, and fails closed if any `data:` marker overlaps
 * verified executable code.
 */
import { createHash } from "node:crypto";

import { archById, type ArchDescriptor } from "../arch/descriptor.ts";
import {
  decodeForArch,
  defaultProfileForArch,
  profileByIdForArch,
  profileForAbiForArch,
} from "../arch/dispatch.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import {
  resolveForeignAbiContext,
  type ForeignAbiId,
  type ForeignSignatureId,
} from "../foreign/abi.ts";
import { buildPinnedElfCallTable } from "../foreign/call-table.ts";
import {
  buildSymbolSubjectAndProvenance,
  extractElfRoRegions,
  parseForeignElf,
  resolveElfSymbol,
  type ElfSymbolEntry,
  type LoadSegment,
  type ResolvedElfSymbol,
} from "../foreign/elf-symbols.ts";
import type { ElfSymbolProvenance, ForeignSymbolSubject } from "../foreign/subject.ts";
import {
  createCatalogSnapshotRegistry,
  placedRangeProblem,
  placementTargets,
  resolveBundle,
} from "../catalog/place.ts";
import { usedBytes, type Project, type RangeSpec } from "../project/project.ts";
import { digestBytes } from "../receipt/receipt.ts";
import type { CallContext } from "../verify/calls.ts";
import { buildCfg } from "../verify/cfg.ts";
import type { ForeignAbiVerifyContext } from "../verify/domain.ts";
import { resolveProjectRangeVa } from "../verify/elf.ts";
import { verifyElfAgainstProject } from "../verify/elf-project.ts";
import { hasElfMagic, verifyElfHardening, type ElfLayout } from "../verify/elf.ts";
import { verifyLeaf } from "../verify/index.ts";
import type { LeafProfile } from "../verify/isa-profile.ts";
import { discoverJumpTables, type JumpTableContext } from "../verify/jump-tables.ts";
import type { ByteSourceMap, SourceLine } from "../verify/source-map.ts";
import {
  decodeWasmModule as decodePrimaryWasmModule,
  resolveWasmDefinedFuncSelector,
  type WasmInsn as PrimaryWasmInsn,
} from "../wasm/decode.ts";
import { decodeWasmModule as decodeInterpWasmModule } from "../wasm/interp/decode.ts";
import { isWasm64Target, isWasmTarget, isWasmThreadsTarget, validateWasmTargetAndAbi, wasmTargetById } from "../wasm/targets.ts";
import { EMPTY_WASM_FEATURES, WASM_HARD_MAX_MODULE_BYTES, normalizeWasmFeatures, type WasmFeatureSet } from "../wasm/types.ts";
import { verifyWasmModuleLeaf } from "../wasm/verify-leaf.ts";
import {
  COVERAGE_MAP_SCHEMA,
  type BranchArmSpec,
  type CatalogPinInfo,
  type CoverageMap,
  type CoverageMapResult,
  type MappedBranch,
  type MappedInsn,
  type MappedLine,
  type MappedRoutine,
  type RoutineScope,
  type SelectorMode,
} from "./types.ts";

/** WebAssembly structural block delimiters excluded consistently from insns, bytes, and lines. */
export function isWasmStructuralDelimiter(opcode: number): boolean {
  return opcode === 0x02 || opcode === 0x03 || opcode === 0x05 || opcode === 0x0b;
}

function formatHexOffset(offset: number): string {
  return offset.toString(16).padStart(4, "0");
}

function bytesEqual(a: readonly number[], b: readonly number[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if ((a[i] as number) !== (b[i] as number)) return false;
  }
  return true;
}

function computeMapDigest(
  target: string,
  imageSha256: string,
  selectorMode: SelectorMode,
  routines: readonly MappedRoutine[],
  verificationSubjectDigest: string | null = null,
): string {
  const hash = createHash("sha256");
  hash.update(COVERAGE_MAP_SCHEMA + "\n");
  hash.update(target + "\n" + imageSha256 + "\n" + selectorMode + "\n");
  if (verificationSubjectDigest !== null) {
    hash.update("SUBJ:" + verificationSubjectDigest + "\n");
  }
  for (let i = 0; i < routines.length; i++) {
    const r = routines[i] as MappedRoutine;
    hash.update(
      "R:" + r.range_id + ":" + r.scope + ":" + String(r.file_offset) + ":" + String(r.used_length) + ":" +
        String(r.entry_image_offset) + ":" + String(r.wasm_func_index ?? -1) + "\n",
    );
    for (let j = 0; j < r.insns.length; j++) {
      const insn = r.insns[j] as MappedInsn;
      hash.update("I:" + String(insn.image_offset) + ":" + String(insn.length) + ":" + insn.bytes_hex + "\n");
    }
    for (let j = 0; j < r.branches.length; j++) {
      const br = r.branches[j] as MappedBranch;
      let armSpec = "";
      for (let k = 0; k < br.arms.length; k++) {
        const arm = br.arms[k] as BranchArmSpec;
        armSpec += (k > 0 ? "," : "") + String(arm.arm) + "=" + arm.kind + ":" + String(arm.target_offset ?? -1);
      }
      hash.update("B:" + String(br.image_offset) + ":" + armSpec + "\n");
    }
  }
  return "sha256:" + hash.digest("hex");
}

type SourceLinePlacement =
  | { ok: true; insnLines: number[]; insnSplits: number[][]; lines: MappedLine[]; startLine: number; endLine: number }
  | { ok: false; code: string; message: string; offset: number | null };

/**
 * Maps verified instructions to a verified `--source` `ByteSourceMap`, or builds
 * canonical 1-instruction-per-line framing when `sourceMap` is null.
 *
 * Refuses any byte mismatch (`cov-source-mismatch`) and refuses any `data:` marker
 * overlapping verified executable bytes (`cov-source-contradiction`).
 */
function frameRoutineLines(
  rangeId: string,
  fileOffset: number,
  expectedBytes: readonly number[],
  insns: readonly { image_offset: number; offset: number; length: number; bytes_hex: string; mnemonic: string }[],
  sourceMap: ByteSourceMap | null,
  sourceBaseOffset: number,
): SourceLinePlacement {
  if (sourceMap === null) {
    const file = "listings/" + rangeId + ".hex";
    const lines: MappedLine[] = [];
    const insnLines: number[] = [];
    const insnSplits: number[][] = [];
    lines.push({
      file,
      line: 1,
      range_id: rangeId,
      executable: false,
      insn_offsets: [],
      text: "# " + rangeId,
    });
    for (let i = 0; i < insns.length; i++) {
      const insn = insns[i]!;
      const lineNo = i + 2;
      insnLines.push(lineNo);
      insnSplits.push([]);
      lines.push({
        file,
        line: lineNo,
        range_id: rangeId,
        executable: true,
        insn_offsets: [insn.image_offset],
        text: formatHexOffset(insn.offset) + ": " + insn.bytes_hex + " # " + insn.mnemonic,
      });
    }
    const startLine = insns.length > 0 ? 2 : 1;
    const endLine = insns.length > 0 ? insns.length + 1 : 1;
    return { ok: true, insnLines, insnSplits, lines, startLine, endLine };
  }

  // Verify the source bytes match the verified bytes byte-for-byte over the routine span.
  if (sourceBaseOffset + expectedBytes.length > sourceMap.bytes.length) {
    return {
      ok: false,
      code: "cov-source-mismatch",
      message: "source " + sourceMap.file + " is shorter than verified range " + rangeId,
      offset: fileOffset,
    };
  }
  for (let i = 0; i < expectedBytes.length; i++) {
    if ((sourceMap.bytes[sourceBaseOffset + i] as number) !== (expectedBytes[i] as number)) {
      return {
        ok: false,
        code: "cov-source-mismatch",
        message: "source " + sourceMap.file + " differs from verified bytes in range " + rangeId + " at byte " + String(i),
        offset: fileOffset + i,
      };
    }
  }

  // Index source lines carrying bytes inside `[sourceBaseOffset, sourceBaseOffset + expectedBytes.length)`.
  const spanEnd = sourceBaseOffset + expectedBytes.length;
  const relevantLines: SourceLine[] = [];
  for (let i = 0; i < sourceMap.lines.length; i++) {
    const sl = sourceMap.lines[i] as SourceLine;
    if (sl.endByte > sourceBaseOffset && sl.startByte < spanEnd) {
      relevantLines.push(sl);
    }
  }

  const insnLines: number[] = [];
  const insnSplits: number[][] = [];
  const lineToInsns = new Map<number, number[]>();

  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    const start = sourceBaseOffset + insn.offset;
    const end = start + insn.length;
    let firstLine = -1;
    const splits: number[] = [];

    for (let j = 0; j < relevantLines.length; j++) {
      const sl = relevantLines[j] as SourceLine;
      if (sl.endByte <= start || sl.startByte >= end) continue;
      if (sl.spanKind === "data") {
        return {
          ok: false,
          code: "cov-source-contradiction",
          message:
            "source " + sourceMap.file + " line " + String(sl.line) +
            " marks verified executable bytes at offset " + String(insn.image_offset) + " as data",
          offset: insn.image_offset,
        };
      }
      if (firstLine < 0) {
        firstLine = sl.line;
      } else if (splits.indexOf(sl.line) < 0) {
        splits.push(sl.line);
      }
    }

    if (firstLine < 0) {
      return {
        ok: false,
        code: "cov-source-mismatch",
        message: "source " + sourceMap.file + " has no line covering verified instruction at offset " + String(insn.image_offset),
        offset: insn.image_offset,
      };
    }

    insnLines.push(firstLine);
    insnSplits.push(splits);
    const list = lineToInsns.get(firstLine);
    if (list === undefined) {
      lineToInsns.set(firstLine, [insn.image_offset]);
    } else {
      list.push(insn.image_offset);
    }
  }

  const lines: MappedLine[] = [];
  let startLine = 0;
  let endLine = 0;
  for (let i = 0; i < sourceMap.sourceLines.length; i++) {
    const lineNo = i + 1;
    const insnOffsets = lineToInsns.get(lineNo);
    const isExec = insnOffsets !== undefined && insnOffsets.length > 0;
    if (isExec) {
      if (startLine === 0) startLine = lineNo;
      endLine = lineNo;
    }
    lines.push({
      file: sourceMap.file,
      line: lineNo,
      range_id: rangeId,
      executable: isExec,
      insn_offsets: isExec ? insnOffsets : [],
      text: sourceMap.sourceLines[i] as string,
    });
  }

  return {
    ok: true,
    insnLines,
    insnSplits,
    lines,
    startLine: startLine === 0 ? 1 : startLine,
    endLine: endLine === 0 ? 1 : endLine,
  };
}

/** Assigns gapless 0-based `line_block_id` per source line across sorted branches. */
function assignPerLineBlockIds(branches: MappedBranch[]): void {
  const nextByLine = new Map<number, number>();
  for (let i = 0; i < branches.length; i++) {
    const br = branches[i] as MappedBranch;
    const cur = nextByLine.get(br.line) ?? 0;
    br.line_block_id = cur;
    nextByLine.set(br.line, cur + 1);
  }
}

function mapNativeRoutine(input: {
  arch: ArchDescriptor;
  rangeId: string;
  scope: RoutineScope;
  fileOffset: number;
  capacity: number;
  bytes: readonly number[];
  catalogPin: CatalogPinInfo | null;
  sourceMap: ByteSourceMap | null;
  sourceBaseOffset: number;
  jumpTableCtx?: JumpTableContext | null;
}): { ok: true; routine: MappedRoutine } | { ok: false; code: string; message: string; offset: number | null } {
  if (input.bytes.length === 0) {
    return {
      ok: true,
      routine: {
        range_id: input.rangeId,
        scope: input.scope,
        file_offset: input.fileOffset,
        used_length: 0,
        capacity: input.capacity,
        entry_image_offset: input.fileOffset,
        wasm_func_index: null,
        start_line: 1,
        end_line: 1,
        catalog_pin: input.catalogPin,
        insns: [],
        branches: [],
        lines: [],
      },
    };
  }

  const decoded = decodeForArch(input.arch, input.bytes);
  if (decoded.ok === false) {
    return {
      ok: false,
      code: decoded.code,
      message: "failed to decode verified range " + input.rangeId + ": " + decoded.message,
      offset: input.fileOffset + decoded.offset,
    };
  }

  const indexOf = new Map<number, number>();
  for (let i = 0; i < decoded.insns.length; i++) {
    indexOf.set((decoded.insns[i] as DecodedInsn).offset, i);
  }

  const jt = discoverJumpTables(
    decoded.insns,
    indexOf,
    input.bytes.length,
    input.jumpTableCtx ?? null,
    input.arch,
  );
  const jumpTargets = jt.ok ? jt.targetsByJmpIndex : null;
  const cfgRes = buildCfg(decoded.insns, indexOf, input.bytes.length, null, jumpTargets);

  const flatInsns: { image_offset: number; offset: number; length: number; bytes_hex: string; mnemonic: string }[] = [];
  for (let i = 0; i < decoded.insns.length; i++) {
    const insn = decoded.insns[i] as DecodedInsn;
    flatInsns.push({
      image_offset: input.fileOffset + insn.offset,
      offset: insn.offset,
      length: insn.length,
      bytes_hex: insn.bytesHex,
      mnemonic: insn.opName,
    });
  }

  const framed = frameRoutineLines(
    input.rangeId,
    input.fileOffset,
    input.bytes,
    flatInsns,
    input.sourceMap,
    input.sourceBaseOffset,
  );
  if (framed.ok === false) {
    return framed;
  }

  const mappedInsns: MappedInsn[] = [];
  const mappedBranches: MappedBranch[] = [];

  for (let i = 0; i < decoded.insns.length; i++) {
    const insn = decoded.insns[i] as DecodedInsn;
    const blockId = cfgRes.ok ? (cfgRes.cfg.blocks.of[i] as number) : 0;
    const lineNo = framed.insnLines[i] as number;
    const splitLines = framed.insnSplits[i] as number[];
    const imageOffset = input.fileOffset + insn.offset;

    mappedInsns.push({
      image_offset: imageOffset,
      range_id: input.rangeId,
      offset: insn.offset,
      length: insn.length,
      bytes_hex: insn.bytesHex,
      mnemonic: insn.opName,
      block_id: blockId,
      line: lineNo,
      split_lines: splitLines,
    });

    if (insn.branchKind === "jcc") {
      const fallthrough = insn.offset + insn.length;
      const target = insn.branchTarget;
      const arms: BranchArmSpec[] = [];
      if (target !== null && target === fallthrough) {
        // Degenerate displacement-0 conditional jump: one distinct CFG arc.
        arms.push({ arm: 0, kind: "fallthrough", target_offset: input.fileOffset + fallthrough });
      } else {
        arms.push({ arm: 0, kind: "fallthrough", target_offset: input.fileOffset + fallthrough });
        arms.push({
          arm: 1,
          kind: "taken",
          target_offset: target === null ? null : input.fileOffset + target,
        });
      }
      mappedBranches.push({
        image_offset: imageOffset,
        range_id: input.rangeId,
        offset: insn.offset,
        line: lineNo,
        block_id: blockId,
        line_block_id: 0,
        mnemonic: insn.opName,
        arms,
      });
    } else if (jumpTargets !== null && jumpTargets.has(i)) {
      const uniqueTargetIndices = jumpTargets.get(i) as readonly number[];
      const arms: BranchArmSpec[] = [];
      for (let t = 0; t < uniqueTargetIndices.length; t++) {
        const targetInsn = decoded.insns[uniqueTargetIndices[t] as number] as DecodedInsn;
        arms.push({
          arm: t,
          kind: "table",
          target_offset: input.fileOffset + targetInsn.offset,
        });
      }
      if (arms.length > 0) {
        mappedBranches.push({
          image_offset: imageOffset,
          range_id: input.rangeId,
          offset: insn.offset,
          line: lineNo,
          block_id: blockId,
          line_block_id: 0,
          mnemonic: insn.opName,
          arms,
        });
      }
    }
  }

  assignPerLineBlockIds(mappedBranches);

  return {
    ok: true,
    routine: {
      range_id: input.rangeId,
      scope: input.scope,
      file_offset: input.fileOffset,
      used_length: input.bytes.length,
      capacity: input.capacity,
      entry_image_offset: input.fileOffset,
      wasm_func_index: null,
      start_line: framed.startLine,
      end_line: framed.endLine,
      catalog_pin: input.catalogPin,
      insns: mappedInsns,
      branches: mappedBranches,
      lines: framed.lines,
    },
  };
}

function finalizeMap(
  target: string,
  project: string,
  imageSha256: string,
  selectorMode: SelectorMode,
  routines: MappedRoutine[],
  verificationSubjectDigest: string | null = null,
): CoverageMapResult {
  const insnByOffset = new Map<number, MappedInsn>();
  const branchByOffset = new Map<number, MappedBranch>();
  const occupiedBytes = new Set<number>();
  let totalInsns = 0;

  for (let i = 0; i < routines.length; i++) {
    const r = routines[i] as MappedRoutine;
    for (let j = 0; j < r.insns.length; j++) {
      const insn = r.insns[j] as MappedInsn;
      totalInsns += 1;
      if (insnByOffset.has(insn.image_offset)) {
        return {
          ok: false,
          code: "cov-overlapping-spans",
          message: "duplicate executable instruction at image offset " + String(insn.image_offset),
          offset: insn.image_offset,
        };
      }
      for (let b = 0; b < insn.length; b++) {
        const byteOff = insn.image_offset + b;
        if (occupiedBytes.has(byteOff)) {
          return {
            ok: false,
            code: "cov-overlapping-spans",
            message: "executable byte at image offset " + String(byteOff) + " belongs to multiple instructions",
            offset: byteOff,
          };
        }
        occupiedBytes.add(byteOff);
      }
      insnByOffset.set(insn.image_offset, insn);
    }
    for (let j = 0; j < r.branches.length; j++) {
      const br = r.branches[j] as MappedBranch;
      branchByOffset.set(br.image_offset, br);
    }
  }

  if (totalInsns === 0) {
    return {
      ok: false,
      code: "cov-empty-target",
      message: "target contains zero verified executable instructions",
      offset: null,
    };
  }

  const mapDigest = computeMapDigest(
    target,
    imageSha256,
    selectorMode,
    routines,
    verificationSubjectDigest,
  );
  const map: CoverageMap = {
    schema: COVERAGE_MAP_SCHEMA,
    target,
    project,
    image_sha256: imageSha256,
    map_digest: mapDigest,
    selector_mode: selectorMode,
    routines,
    insn_by_offset: insnByOffset,
    branch_by_offset: branchByOffset,
  };
  if (verificationSubjectDigest !== null) {
    map.verification_subject_digest = verificationSubjectDigest;
  }
  return {
    ok: true,
    map,
  };
}

/**
 * Builds a verified static `CoverageMap` for a standalone native leaf (`linux-x86_64` or
 * `linux-aarch64`). Verifies via `verifyLeaf` before mapping.
 */
export function buildLeafCoverageMap(
  bytes: readonly number[],
  target: string,
  name: string,
  sourceMap: ByteSourceMap | null = null,
  profile: LeafProfile | null = null,
): CoverageMapResult {
  const arch = archById(target);
  if (arch === null) {
    return { ok: false, code: "cov-target-unsupported", message: "unsupported native target " + target, offset: null };
  }
  const effectiveProfile = profile ?? defaultProfileForArch(arch);
  const verified = verifyLeaf(bytes, effectiveProfile);
  if (verified.ok === false) {
    return {
      ok: false,
      code: verified.code,
      message: "leaf failed verification: " + verified.message,
      offset: verified.offset,
    };
  }
  const mapped = mapNativeRoutine({
    arch,
    rangeId: name,
    scope: "authored",
    fileOffset: 0,
    capacity: bytes.length,
    bytes,
    catalogPin: null,
    sourceMap,
    sourceBaseOffset: 0,
  });
  if (mapped.ok === false) {
    return mapped;
  }
  return finalizeMap(target, name, digestBytes(bytes), "distinct-arcs", [mapped.routine]);
}

export type ProjectMapOptions = {
  sourceMap?: ByteSourceMap | null;
  layout?: ElfLayout;
  maxBssBytes?: number;
  rangeFilter?: string | null;
};

/**
 * Builds a verified static `CoverageMap` for a native `zerolang` project directory.
 *
 * Verifies the ELF image (via `verifyElfAgainstProject`) or every authored leaf range
 * (via `verifyLeaf`) and checks every placed catalog bundle digest before mapping.
 */
export function buildProjectCoverageMap(project: Project, options: ProjectMapOptions = {}): CoverageMapResult {
  if (isWasmTarget(project.file.target)) {
    return buildWasmCoverageMap(Uint8Array.from(project.app), project.file.target, project.dir, options.sourceMap ?? null);
  }
  const arch = archById(project.file.target);
  if (arch === null) {
    return {
      ok: false,
      code: "cov-target-unsupported",
      message: "project target " + project.file.target + " is not a native ELF project target",
      offset: null,
    };
  }
  const profile = profileForAbiForArch(arch, project.file.abi);
  if (profile === null) {
    return {
      ok: false,
      code: "project-invalid",
      message: "no verifier profile for abi " + project.file.abi,
      offset: null,
    };
  }

  const catalogRegistry = createCatalogSnapshotRegistry();
  const elfProvedDataRanges = hasElfMagic(project.app);
  if (elfProvedDataRanges) {
    const verdict = verifyElfAgainstProject(project.app, project.dir, {
      layout: options.layout ?? "envelope",
      maxBssBytes: options.maxBssBytes,
      catalogRegistry,
    });
    if (verdict.status === "refused") {
      return {
        ok: false,
        code: verdict.report.code,
        message: "ELF image failed verification: " + verdict.report.message,
        offset: verdict.report.offset,
      };
    }
    if (verdict.status === "project") {
      return { ok: false, code: verdict.code, message: verdict.message, offset: null };
    }
    if (verdict.status === "usage") {
      return { ok: false, code: "project-invalid", message: verdict.message, offset: null };
    }
  } else {
    const placed = placementTargets(project.app, project.file.ranges, catalogRegistry);
    if (placed.ok === false) {
      return { ok: false, code: placed.code, message: placed.message, offset: null };
    }
    for (let i = 0; i < project.file.ranges.length; i++) {
      const range = project.file.ranges[i] as RangeSpec;
      if (range.catalog !== undefined) continue;
      const bytes = usedBytes(project.app, range);
      if (bytes.length === 0) continue;
      const callerVaRes = resolveProjectRangeVa(project.app, range.file_offset, bytes.length);
      if (callerVaRes.ok === false) {
        return {
          ok: false,
          code: callerVaRes.code,
          message: callerVaRes.message,
          offset: range.file_offset,
        };
      }
      const res = verifyLeaf(bytes, profile, {
        callerRangeId: range.range_id,
        callerVa: callerVaRes.vaddr,
        targets: placed.targets,
      });
      if (res.ok === false) {
        return {
          ok: false,
          code: res.code,
          message: "range " + range.range_id + " failed verification: " + res.message,
          offset: res.offset === null ? range.file_offset : range.file_offset + res.offset,
        };
      }
    }
  }

  const routines: MappedRoutine[] = [];
  const sourceMap = options.sourceMap ?? null;
  const rangeFilter = options.rangeFilter ?? null;

  for (let i = 0; i < project.file.ranges.length; i++) {
    const range = project.file.ranges[i] as RangeSpec;
    // Only exclude `kind: "data"` from coverage when an ELF layout proved the range non-executable;
    // raw images have no segment permissions, so every range counts as code.
    if (elfProvedDataRanges && range.kind === "data") {
      continue;
    }
    if (rangeFilter !== null && range.range_id !== rangeFilter) {
      continue;
    }
    const bytes = usedBytes(project.app, range);
    let scope: RoutineScope = "authored";
    let catalogPin: CatalogPinInfo | null = null;

    if (range.catalog !== undefined) {
      const resolved = resolveBundle(range.catalog, catalogRegistry);
      if (resolved.ok === false) {
        return { ok: false, code: resolved.code, message: resolved.message, offset: range.file_offset };
      }
      const pinProblem = placedRangeProblem(project.app, range, resolved);
      if (pinProblem !== null) {
        return {
          ok: false,
          code: pinProblem.code,
          message: pinProblem.message,
          offset: range.file_offset,
        };
      }
      if (!bytesEqual(bytes, resolved.bytes)) {
        return {
          ok: false,
          code: "catalog-bytes-mismatch",
          message: "placed catalog range " + range.range_id + " bytes do not match pinned bundle",
          offset: range.file_offset,
        };
      }
      scope = "catalog";
      catalogPin = {
        id: range.catalog.id,
        version: range.catalog.version,
        bundle_digest: range.catalog.bundle_digest,
      };
    }

    const useSource = sourceMap !== null && sourceMap.bytes.length === project.app.length ? sourceMap : null;
    const rangeSource = sourceMap !== null && useSource === null && project.file.ranges.length === 1 ? sourceMap : useSource;
    const sourceBase = useSource !== null ? range.file_offset : 0;

    if (sourceMap !== null && rangeSource === null) {
      return {
        ok: false,
        code: "cov-source-mismatch",
        message: "source " + sourceMap.file + " length does not match project image",
        offset: range.file_offset,
      };
    }

    const mapped = mapNativeRoutine({
      arch,
      rangeId: range.range_id,
      scope,
      fileOffset: range.file_offset,
      capacity: range.capacity,
      bytes,
      catalogPin,
      sourceMap: rangeSource,
      sourceBaseOffset: sourceBase,
    });
    if (mapped.ok === false) {
      return mapped;
    }
    routines.push(mapped.routine);
  }

  return finalizeMap(project.file.target, project.dir, digestBytes(project.app), "distinct-arcs", routines);
}

/**
 * Builds a verified static `CoverageMap` for a WebAssembly (`wasm32-*` or `wasm64-*`)
 * module. Verifies ALL defined function roots via `verifyWasmModuleLeaf`, cross-checks
 * instruction offsets between both shipped wasm decoders, and excludes structural
 * delimiters (`block`, `loop`, `else`, `end`) consistently across insns, bytes, and lines.
 */
/**
 * Escapes ASCII control characters (`0x00..0x1f`, `0x7f`) and LCOV record commas (`,`)
 * in untrusted WebAssembly export names so they can never inject LCOV records or emit
 * invalid XML 1.0 characters in Cobertura/JSON exports.
 */
export function sanitizeRoutineDisplayName(raw: string): string {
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

export type WasmCoverageMapOptions = {
  readonly allowUnboundedMemory?: boolean;
  readonly maxModuleBytes?: number | null;
  readonly profileId?: string | null;
};

export function buildWasmCoverageMap(
  wasmBytes: Uint8Array,
  target: string,
  name: string,
  sourceMap: ByteSourceMap | null = null,
  features: WasmFeatureSet = EMPTY_WASM_FEATURES,
  funcSelector: string | null = null,
  options: WasmCoverageMapOptions = {},
): CoverageMapResult {
  const normFeatures = normalizeWasmFeatures(features);
  if (!isWasmTarget(target)) {
    return { ok: false, code: "cov-target-unsupported", message: "unsupported WebAssembly target " + target, offset: null };
  }
  const targetInfo = wasmTargetById(target);
  if (targetInfo === null || isWasmThreadsTarget(target)) {
    return {
      ok: false,
      code: "cov-target-unsupported",
      message: isWasmThreadsTarget(target)
        ? `WebAssembly threads coverage mapping is not supported for target ${target}`
        : "unknown WebAssembly target " + target,
      offset: null,
    };
  }
  const requestedAbi =
    options.profileId !== undefined && options.profileId !== null && options.profileId.length > 0
      ? options.profileId
      : targetInfo.defaultAbi;
  const wasmAbi = validateWasmTargetAndAbi(target, requestedAbi);
  if (wasmAbi.ok === false) {
    return { ok: false, code: wasmAbi.code, message: wasmAbi.message, offset: null };
  }

  const byteList: number[] = [];
  for (let i = 0; i < wasmBytes.length; i++) {
    byteList.push(wasmBytes[i] as number);
  }

  const isMem64 = isWasm64Target(target);
  const primary = decodePrimaryWasmModule(wasmBytes, { simd: true, memory64: isMem64, features: normFeatures });
  if (primary.ok === false) {
    return { ok: false, code: primary.code, message: primary.message, offset: primary.offset };
  }

  // Resolve optional `--func` selector ONCE via the shared resolver before verifying, so
  // verifier and coverage map are guaranteed to target the exact same function index.
  let selectedFuncIndex: number | null = null;
  if (funcSelector !== null && funcSelector.length > 0) {
    const resolvedSel = resolveWasmDefinedFuncSelector(primary.module, funcSelector);
    if (resolvedSel.ok === false) {
      return {
        ok: false,
        code: resolvedSel.code,
        message: resolvedSel.message,
        offset: null,
      };
    }
    selectedFuncIndex = resolvedSel.funcIndex;
  }

  let effectiveProfile = wasmAbi.profile;
  if (options.maxModuleBytes !== undefined && options.maxModuleBytes !== null) {
    if (
      !Number.isSafeInteger(options.maxModuleBytes) ||
      options.maxModuleBytes < 1 ||
      options.maxModuleBytes > WASM_HARD_MAX_MODULE_BYTES
    ) {
      return {
        ok: false,
        code: "cov-usage",
        message: `--max-module-bytes must be an integer between 1 and ${String(WASM_HARD_MAX_MODULE_BYTES)}`,
        offset: null,
      };
    }
    effectiveProfile = { ...effectiveProfile, maxModuleBytes: options.maxModuleBytes };
  }
  const allowUnboundedMemory = options.allowUnboundedMemory === true;
  const verified =
    selectedFuncIndex !== null
      ? verifyWasmModuleLeaf(byteList, {
          profile: effectiveProfile,
          features: normFeatures,
          funcSelector: selectedFuncIndex,
          allowUnboundedMemory,
        })
      : verifyWasmModuleLeaf(byteList, {
          profile: effectiveProfile,
          features: normFeatures,
          allowUnboundedMemory,
        });
  if (verified.ok === false) {
    return {
      ok: false,
      code: verified.code,
      message: "WebAssembly module failed verification: " + verified.message,
      offset: verified.offset,
    };
  }

  const interp = decodeInterpWasmModule(wasmBytes, { features: normFeatures });
  if (interp.ok === false) {
    return { ok: false, code: "cov-decoder-mismatch", message: interp.error, offset: interp.offset };
  }

  if (primary.module.codes.length !== interp.module.codes.length) {
    return {
      ok: false,
      code: "cov-decoder-mismatch",
      message: "primary and interpreter wasm decoders disagree on function count",
      offset: null,
    };
  }

  // Build export name map: funcIndex -> first exported name (sanitized against control chars/commas).
  const exportNameByFunc = new Map<number, string>();
  for (let i = 0; i < primary.module.exports.length; i++) {
    const exp = primary.module.exports[i]!;
    if (exp.kind === "func" && !exportNameByFunc.has(exp.index)) {
      exportNameByFunc.set(exp.index, sanitizeRoutineDisplayName(exp.name));
    }
  }

  let importedFuncCount = 0;
  for (let i = 0; i < primary.module.imports.length; i++) {
    if (primary.module.imports[i]!.desc.kind === "func") importedFuncCount += 1;
  }

  // Assign globally unique display names per wasm function index so an export named `func_1`
  // (or two exports whose sanitized names collide) can NEVER merge two functions' entry counters.
  const candidateCounts = new Map<string, number>();
  const defaultFuncNames = new Set<string>();
  for (let ci = 0; ci < primary.module.codes.length; ci++) {
    const fnIdx = importedFuncCount + ci;
    defaultFuncNames.add("func_" + String(fnIdx));
    const cand = exportNameByFunc.get(fnIdx) ?? ("func_" + String(fnIdx));
    candidateCounts.set(cand, (candidateCounts.get(cand) ?? 0) + 1);
  }
  const uniqueNameByFunc = new Map<number, string>();
  const usedNames = new Set<string>();
  for (let ci = 0; ci < primary.module.codes.length; ci++) {
    const fnIdx = importedFuncCount + ci;
    const rawExp = exportNameByFunc.get(fnIdx);
    const defaultName = "func_" + String(fnIdx);
    const cand = rawExp ?? defaultName;
    const collidesWithOtherDefault = rawExp !== undefined && rawExp !== defaultName && defaultFuncNames.has(rawExp);
    const needsDisambig = (candidateCounts.get(cand) ?? 0) > 1 || collidesWithOtherDefault || usedNames.has(cand);
    let finalName = needsDisambig ? cand + "#func_" + String(fnIdx) : cand;
    while (usedNames.has(finalName)) {
      finalName = finalName + "_" + String(fnIdx);
    }
    usedNames.add(finalName);
    uniqueNameByFunc.set(fnIdx, finalName);
  }

  const routines: MappedRoutine[] = [];
  for (let ci = 0; ci < primary.module.codes.length; ci++) {
    const pBody = primary.module.codes[ci]!;
    const globalFuncIndex = importedFuncCount + ci;
    if (selectedFuncIndex !== null && globalFuncIndex !== selectedFuncIndex) {
      continue;
    }
    const iBody = interp.module.codes[ci]!;
    if (pBody.insns.length !== iBody.insns.length) {
      return {
        ok: false,
        code: "cov-decoder-mismatch",
        message: "wasm decoders disagree on instruction count in function " + String(globalFuncIndex),
        offset: pBody.bodyOffset,
      };
    }

    const routineName = uniqueNameByFunc.get(globalFuncIndex) ?? ("func_" + String(globalFuncIndex));
    const flatInsns: { image_offset: number; offset: number; length: number; bytes_hex: string; mnemonic: string }[] = [];
    const execPrimary: PrimaryWasmInsn[] = [];

    for (let k = 0; k < pBody.insns.length; k++) {
      const pi = pBody.insns[k]!;
      const ii = iBody.insns[k]!;
      if (pi.offset !== ii.byteOffset || pi.length !== ii.length || pi.opcode !== ii.opcode) {
        return {
          ok: false,
          code: "cov-decoder-mismatch",
          message:
            "wasm decoders disagree at function " + String(pBody.funcIndex) +
            " instruction " + String(k) + " (offset " + String(pi.offset) + " vs " + String(ii.byteOffset) + ")",
          offset: pi.offset,
        };
      }
      if (isWasmStructuralDelimiter(pi.opcode)) {
        continue;
      }
      execPrimary.push(pi);
      flatInsns.push({
        image_offset: pi.offset,
        offset: pi.offset - pBody.instructionsOffset,
        length: pi.length,
        bytes_hex: pi.bytesHex,
        mnemonic: pi.mnemonic,
      });
    }

    const bodySlice: number[] = [];
    const bodyEnd = pBody.bodyOffset + pBody.bodySize;
    for (let b = pBody.instructionsOffset; b < bodyEnd && b < byteList.length; b++) {
      bodySlice.push(byteList[b] as number);
    }

    const framed = frameRoutineLines(
      routineName,
      pBody.instructionsOffset,
      bodySlice,
      flatInsns,
      sourceMap,
      pBody.instructionsOffset,
    );
    if (framed.ok === false) {
      return framed;
    }

    const mappedInsns: MappedInsn[] = [];
    const mappedBranches: MappedBranch[] = [];
    let execBytes = 0;

    for (let k = 0; k < execPrimary.length; k++) {
      const pi = execPrimary[k]!;
      const lineNo = framed.insnLines[k] as number;
      const splitLines = framed.insnSplits[k] as number[];
      execBytes += pi.length;
      mappedInsns.push({
        image_offset: pi.offset,
        range_id: routineName,
        offset: pi.offset - pBody.instructionsOffset,
        length: pi.length,
        bytes_hex: pi.bytesHex,
        mnemonic: pi.mnemonic,
        block_id: 0,
        line: lineNo,
        split_lines: splitLines,
      });

      if (pi.opcode === 0x04) {
        mappedBranches.push({
          image_offset: pi.offset,
          range_id: routineName,
          offset: pi.offset - pBody.instructionsOffset,
          line: lineNo,
          block_id: 0,
          line_block_id: 0,
          mnemonic: pi.mnemonic,
          arms: [
            { arm: 0, kind: "else", target_offset: null },
            { arm: 1, kind: "then", target_offset: null },
          ],
        });
      } else if (pi.opcode === 0x0d) {
        mappedBranches.push({
          image_offset: pi.offset,
          range_id: routineName,
          offset: pi.offset - pBody.instructionsOffset,
          line: lineNo,
          block_id: 0,
          line_block_id: 0,
          mnemonic: pi.mnemonic,
          arms: [
            { arm: 0, kind: "fallthrough", target_offset: null },
            { arm: 1, kind: "taken", target_offset: null },
          ],
        });
      } else if (pi.opcode === 0x0e && pi.imm.kind === "br_table") {
        const arms: BranchArmSpec[] = [];
        for (let t = 0; t < pi.imm.targets.length; t++) {
          arms.push({ arm: t, kind: "table", target_offset: null });
        }
        arms.push({ arm: pi.imm.targets.length, kind: "default", target_offset: null });
        mappedBranches.push({
          image_offset: pi.offset,
          range_id: routineName,
          offset: pi.offset - pBody.instructionsOffset,
          line: lineNo,
          block_id: 0,
          line_block_id: 0,
          mnemonic: pi.mnemonic,
          arms,
        });
      } else if (pi.opcode === 0x1b || pi.opcode === 0x1c) {
        mappedBranches.push({
          image_offset: pi.offset,
          range_id: routineName,
          offset: pi.offset - pBody.instructionsOffset,
          line: lineNo,
          block_id: 0,
          line_block_id: 0,
          mnemonic: pi.mnemonic,
          arms: [
            { arm: 0, kind: "else", target_offset: null },
            { arm: 1, kind: "then", target_offset: null },
          ],
        });
      }
    }

    assignPerLineBlockIds(mappedBranches);
    routines.push({
      range_id: routineName,
      scope: "authored",
      file_offset: pBody.instructionsOffset,
      used_length: execBytes,
      capacity: pBody.bodySize,
      entry_image_offset: pBody.instructionsOffset,
      wasm_func_index: globalFuncIndex,
      start_line: framed.startLine,
      end_line: framed.endLine,
      catalog_pin: null,
      insns: mappedInsns,
      branches: mappedBranches,
      lines: framed.lines,
    });
  }

  return finalizeMap(target, name, digestBytes(byteList), "selector-arms", routines);
}

export type ForeignSymbolCoverageMapOptions = {
  symbol: string;
  symbolVa?: number | null;
  label?: string;
  target?: string | null;
  profile?: string | null;
  abi?: string | null;
  signature?: string | null;
  callerStackBytes?: number;
  maxLeafBytes?: number | null;
  elfCalls?: "auto" | readonly string[] | null;
};

export type ForeignSymbolCoverageMapResult =
  | {
      ok: true;
      map: CoverageMap;
      resolvedSymbol: ResolvedElfSymbol;
      subject: ForeignSymbolSubject;
      provenance: ElfSymbolProvenance;
      profile: LeafProfile;
      abiId: ForeignAbiId;
      signatureId: ForeignSignatureId;
      callerStackBytes: number;
      abiCtx: ForeignAbiVerifyContext;
      loadSegments: LoadSegment[];
    }
  | {
      ok: false;
      code: string;
      message: string;
      offset: number | null;
      isUsage?: boolean;
    };

/**
 * Builds a verified static `CoverageMap` for a single resolved symbol inside a foreign ELF64
 * binary. Only the selected symbol is verified (whole foreign binaries are never verified);
 * the resulting `ForeignSymbolSubject.verification_subject_digest` is bound into both
 * `map.verification_subject_digest` and `map.map_digest`.
 */
export function buildForeignSymbolCoverageMap(
  elfBytes: Uint8Array,
  options: ForeignSymbolCoverageMapOptions,
): ForeignSymbolCoverageMapResult {
  const parsed = parseForeignElf(elfBytes);
  if (parsed.ok === false) {
    return { ok: false, code: parsed.code, message: parsed.message, offset: null };
  }
  const elf = parsed.elf;
  if (options.target !== undefined && options.target !== null && options.target !== elf.target) {
    return {
      ok: false,
      code: "cov-target-mismatch",
      message: `--target "${options.target}" conflicts with ELF e_machine target "${elf.target}"`,
      offset: null,
      isUsage: true,
    };
  }
  const resolvedRes = resolveElfSymbol(elfBytes, elf, options.symbol, options.symbolVa ?? null);
  if (resolvedRes.ok === false) {
    return { ok: false, code: resolvedRes.code, message: resolvedRes.message, offset: null };
  }
  const sym = resolvedRes.resolved;
  const arch = archById(sym.target);
  if (arch === null) {
    return {
      ok: false,
      code: "cov-target-unsupported",
      message: "unsupported foreign ELF target " + sym.target,
      offset: null,
    };
  }

  let profile: LeafProfile = defaultProfileForArch(arch);
  if (options.profile !== undefined && options.profile !== null) {
    const resolvedProfile = profileByIdForArch(arch, options.profile);
    if (resolvedProfile === null) {
      return {
        ok: false,
        code: "cov-profile-mismatch",
        message: `profile "${options.profile}" is not valid for target "${arch.id}"`,
        offset: null,
        isUsage: true,
      };
    }
    profile = resolvedProfile;
  }
  if (options.maxLeafBytes !== undefined && options.maxLeafBytes !== null) {
    if (!Number.isSafeInteger(options.maxLeafBytes) || options.maxLeafBytes < 1 || options.maxLeafBytes > 65536) {
      return {
        ok: false,
        code: "usage",
        message: "--max-leaf-bytes must be an integer between 1 and 65536",
        offset: null,
        isUsage: true,
      };
    }
    profile = { ...profile, maxLeafBytes: options.maxLeafBytes };
  }

  const abiRes = resolveForeignAbiContext({
    abi: options.abi ?? null,
    target: sym.target,
    signature: options.signature ?? "buf-len-to-u64",
    callerStackBytes: options.callerStackBytes ?? 0,
    profile,
    hasExplicitContract: false,
  });
  if (abiRes.ok === false) {
    return {
      ok: false,
      code: abiRes.code,
      message: abiRes.message,
      offset: null,
      isUsage: abiRes.isUsage,
    };
  }

  const jumpTableCtx: JumpTableContext = {
    codeVa: sym.vaddr,
    roRegions: sym.roRegions,
    isPie: sym.elfType === "ET_DYN",
  };

  let callCtx: CallContext | null = null;
  if (options.elfCalls !== undefined && options.elfCalls !== null) {
    const builtTable = buildPinnedElfCallTable(elfBytes, elf, sym, {
      mode: options.elfCalls,
      profile,
      arch,
      abiCtx: abiRes.verifyCtx,
    });
    if (builtTable.ok === false) {
      return {
        ok: false,
        code: builtTable.code,
        message: builtTable.message,
        offset: null,
      };
    }
    callCtx = builtTable.callCtx;
  }

  const verified = verifyLeaf(
    sym.codeBytes,
    profile,
    callCtx,
    null,
    null,
    "bytes",
    null,
    jumpTableCtx,
    abiRes.verifyCtx,
  );
  if (verified.ok === false) {
    return {
      ok: false,
      code: verified.code,
      message: "foreign symbol failed verification: " + verified.message,
      offset: verified.offset,
    };
  }

  const effectiveSig: ForeignSignatureId = abiRes.signatureId ?? "buf-len-to-u64";
  const builtSubject = buildSymbolSubjectAndProvenance(sym, {
    profileId: profile.id,
    abiId: abiRes.spec.id,
    signatureId: effectiveSig,
    callerStackBytes: abiRes.callerStackBytes,
  });

  const mapped = mapNativeRoutine({
    arch,
    rangeId: sym.symbol,
    scope: "authored",
    fileOffset: sym.fileOffset,
    capacity: sym.size,
    bytes: sym.codeBytes,
    catalogPin: null,
    sourceMap: null,
    sourceBaseOffset: 0,
    jumpTableCtx,
  });
  if (mapped.ok === false) {
    return mapped;
  }

  const finalized = finalizeMap(
    sym.target,
    options.label ?? sym.symbol,
    sym.elfSha256,
    "distinct-arcs",
    [mapped.routine],
    builtSubject.subject.verification_subject_digest,
  );
  if (finalized.ok === false) {
    return finalized;
  }

  return {
    ok: true,
    map: finalized.map,
    resolvedSymbol: sym,
    subject: builtSubject.subject,
    provenance: builtSubject.provenance,
    profile,
    abiId: abiRes.spec.id,
    signatureId: effectiveSig,
    callerStackBytes: abiRes.callerStackBytes,
    abiCtx: abiRes.verifyCtx,
    loadSegments: elf.loadSegments,
  };
}

export const DEFAULT_FOREIGN_DECODED_MAX_SYMBOLS = 64;
export const MAX_FOREIGN_DECODED_SYMBOLS = 512;
export const DEFAULT_FOREIGN_DECODED_MAX_BYTES = 16384;
export const MAX_FOREIGN_DECODED_BYTES = 65536;
export const MAX_FOREIGN_DECODED_BUCKET_ENTRIES = 8192;
export const MAX_FOREIGN_DECODED_ATTEMPTS = 2048;

export type ForeignDecodedRoutineMeta = {
  symbol: string;
  rangeId: string;
  vaddr: number;
  fileOffset: number;
  size: number;
};

export type ForeignDecodedCoverageMapOptions = {
  symbol?: string | null;
  symbolVa?: number | null;
  match?: string | null;
  maxSymbols?: number | null;
  maxLeafBytes?: number | null;
  label?: string;
  target?: string | null;
};

export type ForeignDecodedCoverageMapResult =
  | {
      ok: true;
      map: CoverageMap;
      target: "linux-x86_64" | "linux-aarch64";
      elfType: "ET_EXEC" | "ET_DYN";
      elfSha256: string;
      entry: number;
      hasInterp: boolean;
      hasTls: boolean;
      loadSegments: LoadSegment[];
      resolvedSymbol: ResolvedElfSymbol | null;
      routinesMeta: ForeignDecodedRoutineMeta[];
      skippedSymbols: number;
      symbolsByName: Map<string, ElfSymbolEntry[]>;
    }
  | {
      ok: false;
      code: string;
      message: string;
      offset: number | null;
      isUsage?: boolean;
    };

/**
 * Builds an unverified decoded `CoverageMap` for one named symbol or a bounded set of executable
 * symbols inside a foreign ELF64 binary (`--elf <path> --unverified`).
 *
 * Unlike `buildForeignSymbolCoverageMap`, this path does not run `verifyLeaf` and NEVER sets a
 * `verification_subject_digest`; callers must report `whole_image_verified: false`,
 * `unverified: true`, and refuse `--require-sealed`.
 */
export function buildForeignDecodedCoverageMap(
  elfBytes: Uint8Array,
  options: ForeignDecodedCoverageMapOptions = {},
): ForeignDecodedCoverageMapResult {
  const parsed = parseForeignElf(elfBytes);
  if (parsed.ok === false) {
    return { ok: false, code: parsed.code, message: parsed.message, offset: null };
  }
  const elf = parsed.elf;
  if (options.target !== undefined && options.target !== null && options.target !== elf.target) {
    return {
      ok: false,
      code: "cov-target-mismatch",
      message: `--target "${options.target}" conflicts with ELF e_machine target "${elf.target}"`,
      offset: null,
      isUsage: true,
    };
  }
  const arch = archById(elf.target);
  if (arch === null) {
    return {
      ok: false,
      code: "cov-target-unsupported",
      message: "unsupported foreign ELF target " + elf.target,
      offset: null,
    };
  }

  const maxBytes =
    options.maxLeafBytes !== undefined && options.maxLeafBytes !== null
      ? options.maxLeafBytes
      : DEFAULT_FOREIGN_DECODED_MAX_BYTES;
  if (!Number.isSafeInteger(maxBytes) || maxBytes < 1 || maxBytes > MAX_FOREIGN_DECODED_BYTES) {
    return {
      ok: false,
      code: "usage",
      message: `--max-leaf-bytes must be an integer between 1 and ${String(MAX_FOREIGN_DECODED_BYTES)}`,
      offset: null,
      isUsage: true,
    };
  }

  const maxSymbols =
    options.maxSymbols !== undefined && options.maxSymbols !== null
      ? options.maxSymbols
      : DEFAULT_FOREIGN_DECODED_MAX_SYMBOLS;
  if (!Number.isSafeInteger(maxSymbols) || maxSymbols < 1 || maxSymbols > MAX_FOREIGN_DECODED_SYMBOLS) {
    return {
      ok: false,
      code: "usage",
      message: `--max-symbols must be an integer between 1 and ${String(MAX_FOREIGN_DECODED_SYMBOLS)}`,
      offset: null,
      isUsage: true,
    };
  }

  const hardening = verifyElfHardening(elfBytes, { expectedTarget: elf.target });
  const hasInterp = hardening.elf.hardening.has_interp === true;
  const hasTls = hardening.elf.hardening.has_tls === true;

  const routines: MappedRoutine[] = [];
  const routinesMeta: ForeignDecodedRoutineMeta[] = [];
  let resolvedSingle: ResolvedElfSymbol | null = null;
  let skippedSymbols = 0;

  if (options.symbol !== undefined && options.symbol !== null) {
    const res = resolveElfSymbol(elfBytes, elf, options.symbol, options.symbolVa ?? null);
    if (res.ok === false) {
      return { ok: false, code: res.code, message: res.message, offset: null };
    }
    const sym = res.resolved;
    if (sym.size > maxBytes) {
      return {
        ok: false,
        code: "capacity-overflow",
        message: `symbol "${sym.symbol}" is ${String(sym.size)} bytes, past --max-leaf-bytes ${String(maxBytes)}`,
        offset: null,
      };
    }
    const jumpTableCtx: JumpTableContext = {
      codeVa: sym.vaddr,
      roRegions: sym.roRegions,
      isPie: sym.elfType === "ET_DYN",
    };
    const rangeId = sanitizeRoutineDisplayName(sym.symbol);
    const mapped = mapNativeRoutine({
      arch,
      rangeId,
      scope: "authored",
      fileOffset: sym.fileOffset,
      capacity: sym.size,
      bytes: sym.codeBytes,
      catalogPin: null,
      sourceMap: null,
      sourceBaseOffset: 0,
      jumpTableCtx,
    });
    if (mapped.ok === false) {
      return mapped;
    }
    routines.push(mapped.routine);
    routinesMeta.push({
      symbol: sym.symbol,
      rangeId,
      vaddr: sym.vaddr,
      fileOffset: sym.fileOffset,
      size: sym.size,
    });
    resolvedSingle = sym;
  } else {
    // Validate ELF-wide read-only regions and their relocation freedom once per file before
    // looping over candidate symbols so cached results are reused and ELF-wide failures fail closed.
    const roCheck = extractElfRoRegions(elfBytes, elf);
    if (roCheck.ok === false) {
      return { ok: false, code: roCheck.code, message: roCheck.message, offset: null };
    }

    const matchNeedle = options.match ?? null;
    const usedNames = new Set<string>();
    const seenSymbolNames = new Set<string>();
    const seenFileSpans = new Set<string>();
    const mappedSpans: { lo: number; hi: number }[] = [];
    const maxResolutionAttempts = Math.min(Math.max(maxSymbols * 4, 256), MAX_FOREIGN_DECODED_ATTEMPTS);
    let resolutionAttempts = 0;
    let bucketEntriesScanned = 0;
    let duplicateAliasesSkipped = 0;

    for (let i = 0; i < elf.symbols.length && routines.length < maxSymbols; i++) {
      const entry = elf.symbols[i] as ElfSymbolEntry;
      if (entry.kind !== "func" || !entry.executable || entry.size <= 0 || entry.fileOffset === null) {
        continue;
      }
      if (matchNeedle !== null && matchNeedle.length > 0 && entry.name.indexOf(matchNeedle) < 0) {
        continue;
      }
      // Visit each unique symbol name once via its prebuilt symbolsByName bucket so repeated
      // identical aliases cannot trigger quadratic rescans.
      if (seenSymbolNames.has(entry.name)) {
        skippedSymbols += 1;
        duplicateAliasesSkipped += 1;
        if (duplicateAliasesSkipped > MAX_FOREIGN_DECODED_BUCKET_ENTRIES) {
          return {
            ok: false,
            code: "cov-symbol-budget-exceeded",
            message: `ELF symbol table exceeded the ${String(MAX_FOREIGN_DECODED_BUCKET_ENTRIES)}-entry duplicate alias limit; pass --symbol <name> or a narrower --match`,
            offset: null,
          };
        }
        continue;
      }
      seenSymbolNames.add(entry.name);

      const bucket = elf.symbolsByName.get(entry.name) ?? [];
      bucketEntriesScanned += bucket.length;
      if (bucketEntriesScanned > MAX_FOREIGN_DECODED_BUCKET_ENTRIES) {
        return {
          ok: false,
          code: "cov-symbol-budget-exceeded",
          message: `ELF symbol table exceeded the ${String(MAX_FOREIGN_DECODED_BUCKET_ENTRIES)}-entry symbol scan budget; pass --symbol <name> or a narrower --match`,
          offset: null,
        };
      }

      // Single pass over this name's bucket to deduplicate identical (vaddr, size) aliases and
      // filter IFUNC or conflicting-size entries before resolving code bytes.
      const ifuncVas = new Set<number>();
      const sizeByVa = new Map<number, number>();
      const conflictVas = new Set<number>();
      const candidates: ElfSymbolEntry[] = [];
      for (let b = 0; b < bucket.length; b++) {
        const m = bucket[b] as ElfSymbolEntry;
        if (m.kind === "ifunc") {
          ifuncVas.add(m.vaddr);
          continue;
        }
        const prevSize = sizeByVa.get(m.vaddr);
        if (prevSize === undefined) {
          sizeByVa.set(m.vaddr, m.size);
          candidates.push(m);
        } else if (prevSize !== m.size) {
          conflictVas.add(m.vaddr);
        }
      }

      for (let c = 0; c < candidates.length && routines.length < maxSymbols; c++) {
        const cand = candidates[c] as ElfSymbolEntry;
        if (ifuncVas.has(cand.vaddr) || conflictVas.has(cand.vaddr)) {
          skippedSymbols += 1;
          continue;
        }
        if (cand.kind !== "func" || !cand.executable || cand.size <= 0 || cand.fileOffset === null) {
          continue;
        }
        if (cand.size > maxBytes) {
          skippedSymbols += 1;
          continue;
        }

        const lo = cand.fileOffset;
        const hi = cand.fileOffset + cand.size;
        const spanKey = String(lo) + ":" + String(cand.size);
        let overlaps = seenFileSpans.has(spanKey);
        if (!overlaps) {
          for (let j = 0; j < mappedSpans.length; j++) {
            const sp = mappedSpans[j]!;
            if (lo < sp.hi && sp.lo < hi) {
              overlaps = true;
              break;
            }
          }
        }
        if (overlaps) {
          skippedSymbols += 1;
          duplicateAliasesSkipped += 1;
          if (duplicateAliasesSkipped > MAX_FOREIGN_DECODED_BUCKET_ENTRIES) {
            return {
              ok: false,
              code: "cov-symbol-budget-exceeded",
              message: `ELF symbol table exceeded the ${String(MAX_FOREIGN_DECODED_BUCKET_ENTRIES)}-entry overlapping alias limit; pass --symbol <name> or a narrower --match`,
              offset: null,
            };
          }
          continue;
        }
        seenFileSpans.add(spanKey);

        resolutionAttempts += 1;
        if (resolutionAttempts > maxResolutionAttempts) {
          return {
            ok: false,
            code: "cov-symbol-budget-exceeded",
            message: `ELF symbol resolution exceeded the ${String(maxResolutionAttempts)}-attempt budget (${String(routines.length)} mapped, ${String(skippedSymbols)} skipped); pass --symbol <name> or a narrower --match`,
            offset: null,
          };
        }
        bucketEntriesScanned += bucket.length;
        if (bucketEntriesScanned > MAX_FOREIGN_DECODED_BUCKET_ENTRIES) {
          return {
            ok: false,
            code: "cov-symbol-budget-exceeded",
            message: `ELF symbol table exceeded the ${String(MAX_FOREIGN_DECODED_BUCKET_ENTRIES)}-entry symbol scan budget; pass --symbol <name> or a narrower --match`,
            offset: null,
          };
        }

        const res = resolveElfSymbol(elfBytes, elf, cand.name, cand.vaddr);
        if (res.ok === false) {
          skippedSymbols += 1;
          continue;
        }
        const sym = res.resolved;
        let rangeId = sanitizeRoutineDisplayName(sym.symbol);
        if (usedNames.has(rangeId)) {
          rangeId = rangeId + "@0x" + sym.vaddr.toString(16);
        }
        if (usedNames.has(rangeId)) {
          skippedSymbols += 1;
          continue;
        }
        const jumpTableCtx: JumpTableContext = {
          codeVa: sym.vaddr,
          roRegions: sym.roRegions,
          isPie: sym.elfType === "ET_DYN",
        };
        const mapped = mapNativeRoutine({
          arch,
          rangeId,
          scope: "authored",
          fileOffset: sym.fileOffset,
          capacity: sym.size,
          bytes: sym.codeBytes,
          catalogPin: null,
          sourceMap: null,
          sourceBaseOffset: 0,
          jumpTableCtx,
        });
        if (mapped.ok === false) {
          skippedSymbols += 1;
          continue;
        }
        usedNames.add(rangeId);
        mappedSpans.push({ lo, hi });
        routines.push(mapped.routine);
        routinesMeta.push({
          symbol: sym.symbol,
          rangeId,
          vaddr: sym.vaddr,
          fileOffset: sym.fileOffset,
          size: sym.size,
        });
      }
    }

    if (routines.length === 0) {
      return {
        ok: false,
        code: "cov-no-decodable-symbols",
        message:
          matchNeedle !== null && matchNeedle.length > 0
            ? `no decodable executable symbols matched "${matchNeedle}" (skipped ${String(skippedSymbols)})`
            : `no decodable executable symbols found in ELF binary (source_table=${elf.sourceTable}, skipped=${String(skippedSymbols)})`,
        offset: null,
      };
    }
  }

  const label =
    options.label !== undefined
      ? options.label
      : options.symbol !== undefined && options.symbol !== null
        ? options.symbol
        : "foreign-elf";
  const finalized = finalizeMap(elf.target, label, elf.elfSha256, "distinct-arcs", routines, null);
  if (finalized.ok === false) {
    return finalized;
  }

  return {
    ok: true,
    map: finalized.map,
    target: elf.target,
    elfType: elf.elfType,
    elfSha256: elf.elfSha256,
    entry: elf.entry,
    hasInterp,
    hasTls,
    loadSegments: elf.loadSegments,
    resolvedSymbol: resolvedSingle,
    routinesMeta,
    skippedSymbols,
    symbolsByName: elf.symbolsByName,
  };
}
