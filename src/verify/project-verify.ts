/**
 * Unified safe-by-default whole-project verification (`zero verify --project <dir>`).
 *
 * Composes five fail-closed checks into one verdict:
 *   1. Whole-image ELF64 verification (`verifyElf`) when `app` is an ELF64 executable,
 *      including W^X, NX stack, trap padding, guard gaps, CET notes, and derived syscalls.
 *   2. Per-range static verification (`verifyLeaf` for native targets, `verifyWasmModuleLeaf`
 *      for `wasm32`) with receipt-backed incremental skipping of unchanged ranges when the
 *      evaluator's authenticated receipt covers them (unless `--full` is set).
 *   3. Catalog placement static verification and pin check (`resolveBundle` + `placedRangeProblem`).
 *   4. Exception ledger and inline `@unsafe` source audit (`auditProject`). A range failure
 *      is waived only when an approved, non-stale exception matches `(range_id, offset, kind)`
 *      and the failure code is overridable.
 *   5. Optional read-only source lint (`lintSource`) when `--source <hex>` is supplied.
 */
import { DEFAULT_ARCH, archById, type ArchDescriptor } from "../arch/descriptor.ts";
import {
  auditProject,
  coveringExceptionForFailure,
  readProjectExceptions,
  verifyRangeWithWaivers,
  waiverWindowsByRange,
  type AuditReport,
  type ExceptionsSnapshot,
  type RangeFailureFact,
  type WaivedViolation,
} from "../audit/audit.ts";
import {
  parseExceptionsJson,
  verifyExceptionReviewerWaivers,
  type ExceptionsLedger,
} from "../audit/exceptions.ts";
import {
  MAX_CATALOG_PLACEMENTS,
  catalogRegistryRoot,
  createCatalogSnapshotRegistry,
  envelopeEntryPlacementProblem,
  findOverlappingCallTargets,
  placedRangeProblem,
  resolveBundle,
  type CatalogBundle,
  type CatalogSnapshotRegistry,
} from "../catalog/place.ts";
import { lintSource, type LintFinding } from "../lint/lint.ts";
import {
  loadProject,
  profileForAbi,
  usedBytes,
  type Project,
  type RangeSpec,
} from "../project/project.ts";
import { readEvaluatorKey } from "../receipt/key.ts";
import { checkReceipt, digestBytes, type RangeRecord } from "../receipt/receipt.ts";
import { currentDigest, loadRevision } from "../store/store.ts";
import type { CallTarget } from "./calls.ts";
import {
  hasElfMagic,
  inspectImageEnvelope,
  resolveProjectRangeVa,
  verifyElf,
  type AuthoredRange,
  type CatalogRange,
  type DataRange,
  type ElfCetPolicy,
  type ElfLayout,
  type ElfVerifyResult,
} from "./elf.ts";
import { codeVaForRange, extractElfRoRegions, type JumpTableContext, type RoDataRegion } from "./jump-tables.ts";
import {
  type JobsSpec,
  type ParallelAuthoredRangeInput,
  type ParallelCatalogPlacementInput,
  type ParallelRangeOutcome,
  type ParallelRoRegionSlice,
  catalogPlacementKey,
  isCompiledVerifyRuntime,
  resolveWorkerCount,
  runParallelAuthoredRanges,
  runParallelCatalogPlacements,
} from "./parallel-pool.ts";
import { parseHexWithMap } from "./source-map.ts";
import {
  ALL_LINKING_AXES,
  MAX_LINKING_GRAPH_EDGES,
  MAX_LINKING_TABLE_TARGETS,
  evaluateCheckedImageLinking,
  type CheckedLinkingResult,
  type CheckedLinkingViolation,
  type LinkedCallEdge,
  type LinkedRangeSummary,
  type LinkingAxis,
} from "./checked-linking.ts";
import type { ProvedRecursionEdgeWitness } from "./recursion.ts";
import { createSpanDecodeMemo, decodeSpanMemoized, type SpanDecodeMemo } from "./span-decode-memo.ts";
import { decodeForArch } from "../arch/dispatch.ts";
import { deriveArm64FormKeyFromDecoded, deriveX64FormKeyFromDecoded } from "./isa-policy.ts";
import type { VerifyCacheCapability } from "./cache.ts";
import {
  allowedSyscallOffsetsByRange,
  deriveAllowedSyscalls,
  deriveProvedSyscallSummary,
  type AllowedRangeSyscalls,
  type ProvedSyscallSummary,
  type SyscallMemoryProofKind,
  type SyscallOffsetRange,
} from "./syscalls.ts";
import { decodeWasmModule, type WasmDecodedModule, type WasmInsn } from "../wasm/decode.ts";
import type { OperatorGrantId } from "./syscall-catalog.ts";
import { isWasm64Target, isWasmTarget, isWasmThreadsTarget, validateWasmTargetAndAbi } from "../wasm/targets.ts";
import {
  MAX_MODULE_VERIFY_WORK,
  type WasmLeafVerifyResult,
  type WasmMemorySubRegion,
  verifyWasmModuleLeaf,
} from "../wasm/verify-leaf.ts";

/**
 * True when a range contains instructions whose verification depends on external read-only
 * segment contents or final virtual addresses (constant jump tables, AArch64 `adr`/`ldr_lit`,
 * or RIP-relative loads/LEAs). Such ranges cannot reuse a range-local code-only cache entry.
 */
function rangeDependsOnExternalRoData(
  arch: ArchDescriptor,
  spanOffset: number,
  bytes: readonly number[],
  decodeMemo: SpanDecodeMemo,
): boolean {
  const decoded = decodeSpanMemoized(decodeMemo, arch, spanOffset, bytes);
  if (decoded.ok === false) return true;
  for (let i = 0; i < decoded.insns.length; i++) {
    const insn = decoded.insns[i]!;
    if (insn.opClass === "jmp_indirect" || insn.opClass === "adr" || insn.opClass === "ldr_lit") {
      return true;
    }
    for (let j = 0; j < insn.memAccess.length; j++) {
      if (insn.memAccess[j]!.ripRelative) return true;
    }
  }
  return false;
}

export type ProjectVerifyOptions = {
  projectDir: string;
  verifierVersion: string;
  layout?: ElfLayout;
  maxBssBytes?: number;
  maxImageBytes?: number;
  requireGuardGaps?: boolean;
  cet?: ElfCetPolicy;
  btiPac?: ElfCetPolicy;
  indirectTargets?: readonly number[];
  /** Optional wasm32 linear-memory sub-regions (must not conflict with project.json memory_subregions). */
  memorySubRegions?: readonly WasmMemorySubRegion[];
  /** Force full re-verification of every range even when `--trust-local-receipt` is supplied. */
  full?: boolean;
  /**
   * Opt-in shortcut permitting `verifyProject` to skip unchanged ranges covered by a local
   * revision receipt. Defaults to `false` so every range is verified fresh on disk.
   */
  trustLocalReceipt?: boolean;
  /** Optional verifier build fingerprint required on receipts when `trustLocalReceipt` is enabled. */
  buildFingerprint?: string | null;
  sourceText?: string | null;
  sourceName?: string | null;
  sourceRangeId?: string | null;
  /** Optional per-invocation catalog snapshot registry. */
  catalogRegistry?: CatalogSnapshotRegistry;
  /** Optional lazy, digest-verified per-span decode memo shared across `verifyElf` and per-range checks. */
  decodeMemo?: SpanDecodeMemo;
  /** Worker thread count for independent authored-range verification (`1` default, `2..32`, or `"auto"`). */
  jobs?: JobsSpec;
  /** Optional authenticated read-only verify cache capability (allowlisted `verify` command only). */
  verifyCache?: VerifyCacheCapability | null;
  /** Optional externally supplied Ed25519 reviewer public keyring (`key_id -> PEM`) for signed waivers. */
  reviewerKeyring?: Readonly<Record<string, string>> | null;
  /** Optional caller-supplied UTC ISO-8601 clock for checking reviewer waiver expiry. */
  reviewerClockUtc?: string | null;
  /** When true, every entry in `exceptions.json` MUST carry a valid Ed25519 `reviewer_waiver`. */
  requireSignedWaivers?: boolean;
  /** When true, fail closed if whole-image checked linking (`checked-linking.ts`) reports any violation. */
  requireCheckedLinking?: boolean;
  /** Optional shared Wasm verification work budget (defaults to `{ remaining: MAX_MODULE_VERIFY_WORK }`). */
  wasmWorkBudget?: WasmWorkBudget;
  /** Optional checked-linking graph edge cap (clamped to MAX_LINKING_GRAPH_EDGES). */
  maxLinkingGraphEdges?: number;
  /** Optional checked-linking Wasm table target cap (clamped to MAX_LINKING_TABLE_TARGETS). */
  maxLinkingTableTargets?: number;
  /** Optional whole-image worst-case stack budget in bytes enforced during checked linking. */
  maxLinkingStackBytes?: number;
};

export type RangeVerifySummary = {
  range_id: string;
  kind: "authored" | "catalog" | "data";
  ok: boolean;
  code: string;
  message: string;
  cached: boolean;
  waived_by: string | null;
  /** Every exception that waived a violation in this range, in the order they were found. */
  waivers?: string[];
  bytes: number;
  offset: number | null;
};

export type ProjectLintSummary = {
  checked: boolean;
  ok: boolean;
  problems: LintFinding[];
};

export type ProjectVerifyReport = {
  ok: boolean;
  code: string;
  verdict?: "verified" | "verified_with_waivers" | "rejected";
  message: string;
  project: string;
  target: string;
  abi: string;
  elf: ElfVerifyResult | null;
  derived_syscalls: string[];
  proved_syscalls?: string[];
  required_grants?: OperatorGrantId[];
  memory_proof?: Record<string, SyscallMemoryProofKind>;
  native_threads_unmodeled?: boolean;
  ranges: RangeVerifySummary[];
  cached_ranges: number;
  verified_ranges: number;
  waived_ranges?: number;
  receipt_shortcut?: "local_self_signed";
  checked_linking?: CheckedLinkingResult;
  audit: AuditReport | null;
  lint: ProjectLintSummary;
};

function sameEdges(a: readonly number[], b: readonly number[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

/**
 * Checks whether the current revision's authenticated receipt allows skipping unchanged
 * ranges whose live bytes, placement offsets, capacity, used length, and allowed edges
 * match the recorded receipt verbatim, and whose catalog placements are unchanged.
 */
function authenticatedRangeRecords(
  project: Project,
  verifierVersion: string,
  exceptionsText: string | null,
  full: boolean,
  trustLocalReceipt: boolean,
  buildFingerprint: string | null,
  maxImageBytes?: number,
): Map<string, RangeRecord> {
  const cached = new Map<string, RangeRecord>();
  if (full || trustLocalReceipt !== true) return cached;
  const key = readEvaluatorKey();
  if (key === null) return cached;
  const current = currentDigest(project.dir);
  if (current === null) return cached;
  const rev = loadRevision(project.dir, current);
  if (rev.ok === false) return cached;
  const receipt = rev.sealed.receipt;
  if (
    receipt.verifier.version !== verifierVersion ||
    receipt.target !== project.file.target ||
    receipt.abi !== project.file.abi
  ) {
    return cached;
  }
  if (
    buildFingerprint !== null &&
    (receipt.verifier.build_fingerprint ?? null) !== buildFingerprint
  ) {
    return cached;
  }
  const checked = checkReceipt(
    rev.sealed,
    {
      app: rev.app,
      intent: project.intent,
      tests: project.tests,
      intentPresent: project.intentPresent,
      testsPresent: project.testsPresent,
      exceptions: exceptionsText,
      maxImageBytes,
    },
    key,
  );
  if (checked.ok === false) return cached;

  // Never trust any cached range if any placed catalog bundle changed, moved, or was added/removed.
  const receiptCatalogById = new Map<string, RangeRecord>();
  for (let i = 0; i < receipt.ranges.length; i++) {
    const rr = receipt.ranges[i]!;
    if (rr.bundle !== undefined) {
      receiptCatalogById.set(rr.range_id, rr);
    }
  }
  let projectCatalogCount = 0;
  for (let i = 0; i < project.file.ranges.length; i++) {
    const range = project.file.ranges[i]!;
    if (range.catalog !== undefined) {
      projectCatalogCount += 1;
      const rr = receiptCatalogById.get(range.range_id);
      if (
        rr === undefined ||
        rr.bundle === undefined ||
        rr.bundle.digest !== range.catalog.bundle_digest ||
        rr.file_offset !== range.file_offset ||
        rr.capacity !== range.capacity ||
        rr.used_length !== range.used_length
      ) {
        return new Map<string, RangeRecord>();
      }
    }
  }
  if (projectCatalogCount !== receiptCatalogById.size) {
    return new Map<string, RangeRecord>();
  }

  // Treat any range label (`kind`) change or range-table structural change as an edit that
  // invalidates cached verdicts so every range is re-checked from scratch.
  const receiptById = new Map<string, RangeRecord>();
  for (let i = 0; i < receipt.ranges.length; i++) {
    const rr = receipt.ranges[i]!;
    receiptById.set(rr.range_id, rr);
  }
  if (project.file.ranges.length !== receipt.ranges.length) {
    return new Map<string, RangeRecord>();
  }
  for (let i = 0; i < project.file.ranges.length; i++) {
    const range = project.file.ranges[i]!;
    const rr = receiptById.get(range.range_id);
    if (rr === undefined) {
      return new Map<string, RangeRecord>();
    }
    const projectKind = range.kind === "data" ? "data" : "code";
    const receiptKind = rr.kind === "data" ? "data" : "code";
    if (projectKind !== receiptKind) {
      return new Map<string, RangeRecord>();
    }
  }

  for (let i = 0; i < receipt.ranges.length; i++) {
    const rr = receipt.ranges[i]!;
    cached.set(rr.range_id, rr);
  }
  return cached;
}

type WasmDataRangeCheckResult =
  | { ok: true }
  | { ok: false; code: string; message: string; offset: number | null };

type WasmWorkBudget = { remaining: number };

type WasmCodeInterval = {
  start: number;
  end: number;
  funcIndex: number;
};

type WasmCodeIntervalIndex = {
  intervals: WasmCodeInterval[];
  maxEnd: number[];
  maxEndIdx: number[];
};

function wasmBudgetMessage(): string {
  return `module verification work budget (${String(MAX_MODULE_VERIFY_WORK)}) exceeded during data-range verification`;
}

function wasmLinkingBudgetMessage(): string {
  return `module verification work budget (${String(MAX_MODULE_VERIFY_WORK)}) exceeded during checked-linking verification`;
}

type WasmNonDataRangeInterval = {
  readonly range_id: string;
  readonly start: number;
  readonly end: number;
};

type WasmNonDataRangeIndex = {
  readonly ranges: readonly WasmNonDataRangeInterval[];
  readonly prefixMaxEnd: readonly number[];
};

function buildWasmNonDataRangeIndex(
  projectRanges: readonly RangeSpec[],
  workBudget: WasmWorkBudget,
): WasmNonDataRangeIndex | null {
  const ranges: WasmNonDataRangeInterval[] = [];
  for (let ri = 0; ri < projectRanges.length; ri++) {
    workBudget.remaining -= 1;
    if (workBudget.remaining < 0) return null;
    const r = projectRanges[ri]!;
    if (r.kind === "data") continue;
    const rLen = r.used_length > 0 ? r.used_length : r.capacity;
    ranges.push({
      range_id: r.range_id,
      start: r.file_offset,
      end: r.file_offset + rLen,
    });
  }
  const n = ranges.length;
  if (n > 1) {
    workBudget.remaining -= n * Math.ceil(Math.log2(n + 1));
    if (workBudget.remaining < 0) return null;
    ranges.sort((a, b) =>
      a.start !== b.start ? a.start - b.start : a.range_id < b.range_id ? -1 : a.range_id > b.range_id ? 1 : 0,
    );
  }
  const prefixMaxEnd: number[] = [];
  let runningEnd = -1;
  for (let i = 0; i < n; i++) {
    workBudget.remaining -= 1;
    if (workBudget.remaining < 0) return null;
    const end = ranges[i]!.end;
    if (end > runningEnd) runningEnd = end;
    prefixMaxEnd.push(runningEnd);
  }
  return { ranges, prefixMaxEnd };
}

function findOverlappingNonDataRanges(
  index: WasmNonDataRangeIndex,
  fnStart: number,
  fnEnd: number,
  workBudget: WasmWorkBudget,
): string[] | null {
  const ranges = index.ranges;
  const n = ranges.length;
  if (n === 0) return [];
  // Rightmost index with ranges[idx].start < fnEnd
  let lo = 0;
  let hi = n - 1;
  let hiIdx = -1;
  while (lo <= hi) {
    workBudget.remaining -= 1;
    if (workBudget.remaining < 0) return null;
    const mid = (lo + hi) >>> 1;
    if (ranges[mid]!.start < fnEnd) {
      hiIdx = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  if (hiIdx < 0 || index.prefixMaxEnd[hiIdx]! <= fnStart) {
    return [];
  }
  // Leftmost index in [0..hiIdx] with prefixMaxEnd[idx] > fnStart
  lo = 0;
  hi = hiIdx;
  let loIdx = hiIdx;
  while (lo <= hi) {
    workBudget.remaining -= 1;
    if (workBudget.remaining < 0) return null;
    const mid = (lo + hi) >>> 1;
    if (index.prefixMaxEnd[mid]! > fnStart) {
      loIdx = mid;
      hi = mid - 1;
    } else {
      lo = mid + 1;
    }
  }
  const overlapping: string[] = [];
  for (let ri = loIdx; ri <= hiIdx; ri++) {
    workBudget.remaining -= 1;
    if (workBudget.remaining < 0) return null;
    const nr = ranges[ri]!;
    if (nr.end > fnStart) {
      overlapping.push(nr.range_id);
    }
  }
  return overlapping;
}

function buildWasmCodeIntervalIndex(
  mod: WasmDecodedModule,
  workBudget: WasmWorkBudget,
): WasmCodeIntervalIndex | null {
  const n = mod.codes.length;
  const intervals: WasmCodeInterval[] = [];
  let isSorted = true;
  let prevStart = -1;
  for (let i = 0; i < n; i++) {
    workBudget.remaining -= 1;
    if (workBudget.remaining < 0) return null;
    const code = mod.codes[i]!;
    const start = code.sizeOffset;
    const end = code.bodyOffset + code.bodySize;
    if (i > 0 && start < prevStart) {
      isSorted = false;
    }
    prevStart = start;
    intervals.push({ start, end, funcIndex: code.funcIndex });
  }
  if (!isSorted && n > 1) {
    workBudget.remaining -= n * Math.ceil(Math.log2(n + 1));
    if (workBudget.remaining < 0) return null;
    intervals.sort((a, b) => a.start - b.start);
  }
  const maxEnd: number[] = [];
  const maxEndIdx: number[] = [];
  let runningEnd = -1;
  let runningIdx = -1;
  for (let i = 0; i < intervals.length; i++) {
    const iv = intervals[i]!;
    if (iv.end > runningEnd) {
      runningEnd = iv.end;
      runningIdx = i;
    }
    maxEnd.push(runningEnd);
    maxEndIdx.push(runningIdx);
  }
  return { intervals, maxEnd, maxEndIdx };
}

function findOverlappingCodeInterval(
  index: WasmCodeIntervalIndex,
  rangeStart: number,
  rangeEnd: number,
  workBudget: WasmWorkBudget,
): { kind: "none" } | { kind: "budget" } | { kind: "overlap"; interval: WasmCodeInterval } {
  const intervals = index.intervals;
  if (intervals.length === 0) return { kind: "none" };
  let lo = 0;
  let hi = intervals.length - 1;
  let idx = -1;
  while (lo <= hi) {
    workBudget.remaining -= 1;
    if (workBudget.remaining < 0) return { kind: "budget" };
    const mid = (lo + hi) >>> 1;
    if (intervals[mid]!.start < rangeEnd) {
      idx = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  if (idx < 0) return { kind: "none" };
  if (index.maxEnd[idx]! > rangeStart) {
    return { kind: "overlap", interval: intervals[index.maxEndIdx[idx]!]! };
  }
  return { kind: "none" };
}

function buildSortedSubRegions(
  subRegions: readonly WasmMemorySubRegion[] | undefined,
  workBudget: WasmWorkBudget,
): WasmMemorySubRegion[] | null {
  if (subRegions === undefined || subRegions.length === 0) return [];
  const n = subRegions.length;
  const out: WasmMemorySubRegion[] = [];
  let isSorted = true;
  let prevBase = -1;
  for (let i = 0; i < n; i++) {
    workBudget.remaining -= 1;
    if (workBudget.remaining < 0) return null;
    const sr = subRegions[i]!;
    if (i > 0 && sr.base < prevBase) {
      isSorted = false;
    }
    prevBase = sr.base;
    out.push(sr);
  }
  if (!isSorted && n > 1) {
    workBudget.remaining -= n * Math.ceil(Math.log2(n + 1));
    if (workBudget.remaining < 0) return null;
    out.sort((a, b) => a.base - b.base);
  }
  return out;
}

function findCoveringSubRegion(
  sortedSubRegions: readonly WasmMemorySubRegion[],
  memStart: number,
  memEnd: number,
  needWrite: boolean,
  workBudget: WasmWorkBudget,
): { kind: "matched" } | { kind: "unmatched" } | { kind: "budget" } {
  let lo = 0;
  let hi = sortedSubRegions.length - 1;
  let idx = -1;
  while (lo <= hi) {
    workBudget.remaining -= 1;
    if (workBudget.remaining < 0) return { kind: "budget" };
    const mid = (lo + hi) >>> 1;
    if (sortedSubRegions[mid]!.base <= memStart) {
      idx = mid;
      lo = mid + 1;
    } else {
      hi = mid - 1;
    }
  }
  if (idx < 0) return { kind: "unmatched" };
  const sr = sortedSubRegions[idx]!;
  if (memStart >= sr.base && memEnd <= sr.base + sr.size) {
    if (!needWrite || sr.access === "read_write") {
      return { kind: "matched" };
    }
  }
  return { kind: "unmatched" };
}

function extractActiveDataOffset(
  offsetExpr: readonly WasmInsn[] | null,
  isMemory64: boolean,
): number | null {
  if (offsetExpr === null || offsetExpr.length === 0 || offsetExpr.length > 2) return null;
  if (offsetExpr.length === 2 && offsetExpr[1]!.opcode !== 0x0b) return null;
  const first = offsetExpr[0]!;
  if (isMemory64) {
    if (first.opcode !== 0x42 || first.imm.kind !== "i64") return null;
    const hi = first.imm.hi >>> 0;
    const lo = first.imm.lo >>> 0;
    if (hi > 0x1fffff) return null;
    return hi * 4294967296 + lo;
  }
  if (first.opcode !== 0x41 || first.imm.kind !== "i32") return null;
  return first.imm.value >>> 0;
}

function verifyWasmDataRange(
  range: RangeSpec,
  mod: WasmDecodedModule,
  isMemory64: boolean,
  codeIndex: WasmCodeIntervalIndex,
  sortedSubRegions: readonly WasmMemorySubRegion[],
  workBudget: WasmWorkBudget,
): WasmDataRangeCheckResult {
  const segIndex = range.wasm_data_segment ?? -1;
  if (segIndex < 0 || segIndex >= mod.data.length) {
    return {
      ok: false,
      code: "wasm-data-segment-missing",
      message: `range ${range.range_id}: data segment ${String(segIndex)} does not exist (module has ${String(mod.data.length)} data segment(s))`,
      offset: range.file_offset,
    };
  }
  const seg = mod.data[segIndex]!;
  if (seg.mode !== range.segment_mode) {
    return {
      ok: false,
      code: "wasm-data-segment-mode-mismatch",
      message: `range ${range.range_id}: declared segment_mode "${String(range.segment_mode)}" does not match decoded data segment ${String(segIndex)} mode "${seg.mode}"`,
      offset: range.file_offset,
    };
  }
  const rangeStart = range.file_offset;
  const rangeEnd = range.file_offset + range.capacity;
  const codeOverlap = findOverlappingCodeInterval(codeIndex, rangeStart, rangeEnd, workBudget);
  if (codeOverlap.kind === "budget") {
    return {
      ok: false,
      code: "wasm-verify-budget",
      message: wasmBudgetMessage(),
      offset: rangeStart,
    };
  }
  if (codeOverlap.kind === "overlap") {
    const code = codeOverlap.interval;
    return {
      ok: false,
      code: "data-range-covers-code",
      message: `range ${range.range_id}: capacity [${String(rangeStart)}, ${String(rangeEnd)}) overlaps code body ${String(code.funcIndex)} [${String(code.start)}, ${String(code.end)})`,
      offset: rangeStart,
    };
  }
  const segStart = seg.dataOffset;
  const segEnd = seg.dataOffset + seg.dataLength;
  if (rangeStart < segStart || rangeEnd > segEnd) {
    return {
      ok: false,
      code: "wasm-data-range-out-of-segment",
      message: `range ${range.range_id}: full capacity [${String(rangeStart)}, ${String(rangeEnd)}) lies outside data segment ${String(segIndex)} payload [${String(segStart)}, ${String(segEnd)})`,
      offset: rangeStart,
    };
  }
  if (range.segment_mode === "active") {
    const declaredMemIdx = range.memory_index ?? 0;
    const decodedMemIdx = seg.memoryIndex ?? 0;
    if (declaredMemIdx !== decodedMemIdx) {
      return {
        ok: false,
        code: "wasm-data-memory-index-mismatch",
        message: `range ${range.range_id}: declared memory_index ${String(declaredMemIdx)} does not match data segment ${String(segIndex)} memory index ${String(decodedMemIdx)}`,
        offset: rangeStart,
      };
    }
    const segMemBase = extractActiveDataOffset(seg.offsetExpr, isMemory64);
    if (segMemBase === null) {
      return {
        ok: false,
        code: "wasm-data-memory-offset-mismatch",
        message: `range ${range.range_id}: data segment ${String(segIndex)} does not have a constant ${isMemory64 ? "i64" : "i32"} offset expression`,
        offset: rangeStart,
      };
    }
    const expectedMemOffset = segMemBase + (rangeStart - segStart);
    if (range.memory_offset !== expectedMemOffset) {
      return {
        ok: false,
        code: "wasm-data-memory-offset-mismatch",
        message: `range ${range.range_id}: declared memory_offset ${String(range.memory_offset)} does not match decoded linear-memory offset ${String(expectedMemOffset)}`,
        offset: rangeStart,
      };
    }
    if (sortedSubRegions.length > 0) {
      const memStart = expectedMemOffset;
      const memEnd = expectedMemOffset + range.capacity;
      const needWrite = range.access === "read_write";
      const srCheck = findCoveringSubRegion(sortedSubRegions, memStart, memEnd, needWrite, workBudget);
      if (srCheck.kind === "budget") {
        return {
          ok: false,
          code: "wasm-verify-budget",
          message: wasmBudgetMessage(),
          offset: rangeStart,
        };
      }
      if (srCheck.kind === "unmatched") {
        return {
          ok: false,
          code: "wasm-data-subregion-mismatch",
          message: `range ${range.range_id}: linear-memory span [${String(memStart)}, ${String(memEnd)}) (${range.access ?? "read"}) is not covered by a compatible memory_subregions entry`,
          offset: rangeStart,
        };
      }
    }
  }
  return { ok: true };
}

export function verifyProject(options: ProjectVerifyOptions): ProjectVerifyReport {
  const loaded = loadProject(options.projectDir, {
    maxImageBytes: options.maxImageBytes,
    allowMissingSpecFiles: true,
  });
  if (loaded.ok === false) {
    return {
      ok: false,
      code: loaded.code,
      message: loaded.message,
      project: options.projectDir,
      target: "",
      abi: "",
      elf: null,
      derived_syscalls: [],
      ranges: [],
      cached_ranges: 0,
      verified_ranges: 0,
      audit: null,
      lint: { checked: false, ok: true, problems: [] },
    };
  }
  const project = loaded.project;

  // Read and validate exceptions.json (if present) up front, failing closed immediately on
  // symlink/oversized/malformed ledgers before any caching or verification runs.
  const exFile = readProjectExceptions(project.dir);
  if (exFile.kind === "error") {
    return {
      ok: false,
      code: exFile.code,
      message: exFile.message,
      project: project.dir,
      target: project.file.target,
      abi: project.file.abi,
      elf: null,
      derived_syscalls: [],
      ranges: [],
      cached_ranges: 0,
      verified_ranges: 0,
      audit: null,
      lint: { checked: false, ok: true, problems: [] },
    };
  }
  let ledger: ExceptionsLedger | null = null;
  let exceptionsText: string | null = null;
  let exceptionsSnapshot: ExceptionsSnapshot = { kind: "absent" };
  if (exFile.kind === "present") {
    exceptionsText = exFile.text;
    const parsed = parseExceptionsJson(exFile.text);
    if (parsed.ok === false) {
      return {
        ok: false,
        code: parsed.code,
        message: parsed.message,
        project: project.dir,
        target: project.file.target,
        abi: project.file.abi,
        elf: null,
        derived_syscalls: [],
        ranges: [],
        cached_ranges: 0,
        verified_ranges: 0,
        audit: null,
        lint: { checked: false, ok: true, problems: [] },
      };
    }
    ledger = parsed.ledger;
    exceptionsSnapshot = { kind: "present", text: exFile.text, sha256: exFile.sha256, ledger };

    const hasSignedEntry = ledger.exceptions.some((e) => e.reviewer_waiver !== undefined && e.reviewer_waiver !== null);
    const hasKeyring = options.reviewerKeyring !== undefined && options.reviewerKeyring !== null;
    const requireSigned = options.requireSignedWaivers === true || hasKeyring || hasSignedEntry;
    if (requireSigned && ledger.exceptions.length > 0) {
      const appDigestRaw = digestBytes(project.app);
      const imageShaHex = appDigestRaw.startsWith("sha256:")
        ? appDigestRaw.slice("sha256:".length)
        : appDigestRaw;
      const rangeFileOffsets = new Map<string, number>();
      for (let ri = 0; ri < project.file.ranges.length; ri++) {
        const r = project.file.ranges[ri]!;
        rangeFileOffsets.set(r.range_id, r.file_offset);
      }
      const waiverCheck = verifyExceptionReviewerWaivers(ledger, {
        target: project.file.target,
        abi: project.file.abi,
        expected_image_sha256: imageShaHex,
        range_file_offsets: rangeFileOffsets,
        trusted_keys: options.reviewerKeyring ?? {},
        now_utc: options.reviewerClockUtc ?? new Date().toISOString(),
        require_signed_waivers: true,
      });
      if (!waiverCheck.ok) {
        return {
          ok: false,
          code: waiverCheck.code,
          message: waiverCheck.message,
          project: project.dir,
          target: project.file.target,
          abi: project.file.abi,
          elf: null,
          derived_syscalls: [],
          ranges: [],
          cached_ranges: 0,
          verified_ranges: 0,
          audit: null,
          lint: { checked: false, ok: true, problems: [] },
        };
      }
    }
  }

  const decodeMemo = options.decodeMemo ?? createSpanDecodeMemo();

  const rangesWithExceptions = new Set<string>();
  if (ledger !== null) {
    for (let i = 0; i < ledger.exceptions.length; i++) {
      rangesWithExceptions.add(ledger.exceptions[i]!.range_id);
    }
  }

  const cachedRecords = authenticatedRangeRecords(
    project,
    options.verifierVersion,
    exceptionsText,
    options.full === true,
    options.trustLocalReceipt === true,
    options.buildFingerprint !== undefined ? options.buildFingerprint : null,
    options.maxImageBytes,
  );

  // Resolve and statically verify every placed catalog bundle once up front, checking its
  // pin and bytes against the live image so neither `verifyElf`, range verification, nor
  // call-target resolution ever trusts an unverified or tampered placement.
  type CatalogRangeOutcome =
    | { ok: true; bundle: CatalogBundle }
    | { ok: false; code: string; message: string; offset: number | null };
  const catalogRegistry = options.catalogRegistry ?? createCatalogSnapshotRegistry();
  const catalogOutcomes = new Map<string, CatalogRangeOutcome>();
  const jobsSpec: JobsSpec = options.jobs ?? 1;
  const isCompiledRuntime = isCompiledVerifyRuntime();
  const verifiedCatalogRanges: CatalogRange[] = [];
  const verifiedTargets: CallTarget[] = [];
  let firstCatalogError: { code: string; message: string } | null = null;
  if (!isWasmTarget(project.file.target)) {
    const layout = options.layout ?? "envelope";
    const arch = archById(project.file.target) ?? DEFAULT_ARCH;
    const projectProf = profileForAbi(project.file.abi, arch);
    const inspectedEnv = layout === "envelope" ? inspectImageEnvelope(project.app, options.maxImageBytes) : null;
    const envelopeFileOffset =
      inspectedEnv !== null && inspectedEnv.kind === "pinned" && inspectedEnv.ok ? inspectedEnv.fileOffset : null;
    let catalogCount = 0;
    for (let i = 0; i < project.file.ranges.length; i++) {
      if (project.file.ranges[i]!.catalog !== undefined) catalogCount += 1;
    }
    if (catalogCount > MAX_CATALOG_PLACEMENTS) {
      const msg = `project declares ${String(catalogCount)} catalog placements, exceeding cap of ${String(MAX_CATALOG_PLACEMENTS)}`;
      firstCatalogError = { code: "capacity-overflow", message: msg };
      for (let i = 0; i < project.file.ranges.length; i++) {
        const range = project.file.ranges[i]!;
        if (range.catalog !== undefined) {
          catalogOutcomes.set(range.range_id, {
            ok: false,
            code: "capacity-overflow",
            message: msg,
            offset: range.file_offset,
          });
        }
      }
    } else {
      let parallelResolvedBundles: Map<string, CatalogBundle> | null = null;
      if (jobsSpec !== 1 && catalogCount > 1 && catalogRegistry.verifyCache === null) {
        const uniqueRecords: ParallelCatalogPlacementInput[] = [];
        const seenKeys = new Set<string>();
        for (let i = 0; i < project.file.ranges.length; i++) {
          const cat = project.file.ranges[i]!.catalog;
          if (cat === undefined) continue;
          const key = catalogPlacementKey(cat.id, cat.version, cat.bundle_digest);
          if (seenKeys.has(key)) continue;
          seenKeys.add(key);
          uniqueRecords.push({ id: cat.id, version: cat.version, bundleDigest: cat.bundle_digest });
        }
        const catWorkers = resolveWorkerCount(jobsSpec, uniqueRecords.length, isCompiledRuntime);
        /* A root that cannot be used is reported by the sequential pass below, per placement, as
         * `catalog-unavailable`; the parallel pass simply does not start. */
        const parallelRoot = catWorkers > 1 ? catalogRegistryRoot(catalogRegistry) : null;
        if (catWorkers > 1 && parallelRoot !== null && parallelRoot.ok) {
          const catPar = runParallelCatalogPlacements(
            parallelRoot.root,
            uniqueRecords,
            catWorkers,
          );
          if (catPar.ok) {
            parallelResolvedBundles = new Map<string, CatalogBundle>();
            for (let bi = 0; bi < catPar.bundles.length; bi++) {
              const b = catPar.bundles[bi]!;
              parallelResolvedBundles.set(catalogPlacementKey(b.id, b.version, b.bundle_digest), b);
            }
          }
        }
      }
      const candidateTargetOffsets: number[] = [];
      for (let i = 0; i < project.file.ranges.length; i++) {
        const range = project.file.ranges[i]!;
        if (range.catalog === undefined) {
          continue;
        }
        const parallelBundle =
          parallelResolvedBundles !== null
            ? parallelResolvedBundles.get(
                catalogPlacementKey(
                  range.catalog.id,
                  range.catalog.version,
                  range.catalog.bundle_digest,
                ),
              )
            : undefined;
        const resolved = parallelBundle !== undefined ? parallelBundle : resolveBundle(range.catalog, catalogRegistry);
        if (resolved.ok === false) {
          const outcome: CatalogRangeOutcome = {
            ok: false,
            code: resolved.code,
            message: resolved.message,
            offset: resolved.offset ?? null,
          };
          catalogOutcomes.set(range.range_id, outcome);
          if (firstCatalogError === null) {
            firstCatalogError = { code: resolved.code, message: resolved.message };
          }
          continue;
        }
        const problem =
          placedRangeProblem(project.app, range, resolved) ??
          (projectProf !== null
            ? envelopeEntryPlacementProblem(envelopeFileOffset, range, resolved, projectProf)
            : null);
        if (problem !== null) {
          const outcome: CatalogRangeOutcome = {
            ok: false,
            code: problem.code,
            message: problem.message,
            offset: problem.offset ?? null,
          };
          catalogOutcomes.set(range.range_id, outcome);
          if (firstCatalogError === null) {
            firstCatalogError = { code: problem.code, message: problem.message };
          }
          continue;
        }
        catalogOutcomes.set(range.range_id, { ok: true, bundle: resolved });
        verifiedCatalogRanges.push({
          range_id: range.range_id,
          file_offset: range.file_offset,
          capacity: range.capacity,
          used_length: range.used_length,
          verification_mode: resolved.contract.verification_mode,
          side_effect_class: resolved.contract.memory.side_effect_class,
        });
        const allowedOffsets: number[] = [];
        for (let j = 0; j < resolved.contract.allowed_entry_offsets.length; j++) {
          allowedOffsets.push(resolved.contract.allowed_entry_offsets[j]!);
        }
        const targetVaRes = resolveProjectRangeVa(project.app, range.file_offset, resolved.bytes.length);
        if (targetVaRes.ok === false) {
          const msg = `${range.range_id}: ${targetVaRes.message}`;
          catalogOutcomes.set(range.range_id, { ok: false, code: targetVaRes.code, message: msg, offset: range.file_offset });
          if (firstCatalogError === null) firstCatalogError = { code: targetVaRes.code, message: msg };
          continue;
        }
        const decodedTarget = decodeForArch(arch, resolved.bytes);
        let verifiedFormKeys: string[] | undefined = undefined;
        if (decodedTarget.ok) {
          const fkSet = new Set<string>();
          for (let j = 0; j < decodedTarget.insns.length; j++) {
            const insn = decodedTarget.insns[j]!;
            const fk =
              insn.formKey ??
              (arch.id === "linux-aarch64"
                ? deriveArm64FormKeyFromDecoded(insn)
                : deriveX64FormKeyFromDecoded(insn));
            fkSet.add(fk);
          }
          verifiedFormKeys = Array.from(fkSet).sort();
        }
        verifiedTargets.push({
          rangeId: range.range_id,
          entryVa: targetVaRes.vaddr,
          allowedOffsets,
          contract: resolved.contract,
          callees: [],
          ...(verifiedFormKeys !== undefined ? { verifiedFormKeys } : {}),
        });
        candidateTargetOffsets.push(range.file_offset);
      }
      const overlap = findOverlappingCallTargets(verifiedTargets);
      if (overlap.firstOverlap !== null) {
        const msg = `catalog targets ${overlap.firstOverlap.prevRangeId} and ${overlap.firstOverlap.rangeId} overlap at virtual address 0x${overlap.firstOverlap.vaddr.toString(16)}`;
        if (firstCatalogError === null) firstCatalogError = { code: "elf-range-ambiguous", message: msg };
        const keptTargets: CallTarget[] = [];
        for (let ti = 0; ti < verifiedTargets.length; ti++) {
          const t = verifiedTargets[ti]!;
          if (overlap.overlappingIndices.has(ti)) {
            catalogOutcomes.set(t.rangeId, {
              ok: false,
              code: "elf-range-ambiguous",
              message: msg,
              offset: candidateTargetOffsets[ti] ?? null,
            });
          } else {
            keptTargets.push(t);
          }
        }
        verifiedTargets.length = 0;
        for (let ti = 0; ti < keptTargets.length; ti++) verifiedTargets.push(keptTargets[ti]!);
      }
    }
  }

  let elfResult: ElfVerifyResult | null = null;
  let derivedSyscalls: string[] = [];
  let provedSummary: ProvedSyscallSummary | null = null;
  const wasmWorkBudget: WasmWorkBudget = options.wasmWorkBudget ?? { remaining: MAX_MODULE_VERIFY_WORK };
  const wasmDecodedModuleOut: { module: WasmDecodedModule | null } = { module: null };
  if (!isWasmTarget(project.file.target) && hasElfMagic(project.app)) {
    const authored: AuthoredRange[] = [];
    const dataRanges: DataRange[] = [];
    for (let i = 0; i < project.file.ranges.length; i++) {
      const r = project.file.ranges[i]!;
      if (r.kind === "data") {
        dataRanges.push({
          range_id: r.range_id,
          file_offset: r.file_offset,
          capacity: r.capacity,
          used_length: r.used_length,
        });
        continue;
      }
      authored.push({
        range_id: r.range_id,
        file_offset: r.file_offset,
        capacity: r.capacity,
        used_length: r.used_length,
        allowed_edges: r.allowed_edges,
      });
    }
    if (firstCatalogError !== null) {
      return {
        ok: false,
        code: firstCatalogError.code,
        message: firstCatalogError.message,
        project: project.dir,
        target: project.file.target,
        abi: project.file.abi,
        elf: null,
        derived_syscalls: [],
        ranges: [],
        cached_ranges: 0,
        verified_ranges: 0,
        audit: null,
        lint: { checked: false, ok: true, problems: [] },
      };
    }
    const arch = archById(project.file.target) ?? DEFAULT_ARCH;
    const elfProfile = profileForAbi(project.file.abi, arch);
    /* Every placement in `verifiedCatalogRanges` already resolved to its bundle and matched
     * the live image, so its bytes are the shipped bundle's and the syscall policy may trust
     * its stack discipline. */
    const pinnedCatalog: string[] = [];
    for (const range of verifiedCatalogRanges) {
      pinnedCatalog.push(range.range_id);
    }
    const effectiveLayout: ElfLayout = options.layout ?? "envelope";
    elfResult = verifyElf(project.app, {
      ranges: authored,
      catalog: verifiedCatalogRanges,
      dataRanges,
      pinnedCatalog,
      layout: effectiveLayout,
      arch,
      profile: elfProfile ?? undefined,
      maxBssBytes: options.maxBssBytes,
      maxImageBytes: options.maxImageBytes,
      requireGuardGaps: options.requireGuardGaps,
      cet: options.cet ?? "optional",
      btiPac: options.btiPac ?? "optional",
      indirectTargets: options.indirectTargets,
      allowedSyscalls: project.file.allowed_syscalls,
      catalogRegistry,
      decodeMemo,
    });
    if (elfResult.ok) {
      derivedSyscalls = deriveAllowedSyscalls(elfResult.syscalls);
      provedSummary = deriveProvedSyscallSummary(elfResult.syscalls);
    }
  }

  let allowedSyscallsByRange: Map<string, AllowedRangeSyscalls> | null = null;
  if (
    elfResult !== null &&
    elfResult.ok === true &&
    project.file.allowed_syscalls !== undefined &&
    project.file.allowed_syscalls.length > 0
  ) {
    const syscallRanges: SyscallOffsetRange[] = [];
    for (let i = 0; i < project.file.ranges.length; i++) {
      const r = project.file.ranges[i]!;
      syscallRanges.push({
        range_id: r.range_id,
        file_offset: r.file_offset,
        used_length: r.used_length,
      });
    }
    allowedSyscallsByRange = allowedSyscallOffsetsByRange(syscallRanges, elfResult.syscalls);
  }

  const rangeSummaries: RangeVerifySummary[] = [];
  const rangeFrameBytes = new Map<string, number>();
  const rangeStackBudgetBytes = new Map<string, number>();
  const rangeMaxDepth = new Map<string, number>();
  const rangeRecursionWitnesses = new Map<string, readonly ProvedRecursionEdgeWitness[]>();
  const failureFacts: RangeFailureFact[] = [];
  /** Violations an exception waived, so audit judges each exception against what it covered. */
  const waivedFacts: RangeFailureFact[] = [];
  /** Waiver spans by range, built once so no range's verification walks the whole ledger. */
  const waiverWindows = waiverWindowsByRange(ledger);
  let cachedCount = 0;
  let verifiedCount = 0;
  /** The wasm module's own verdict, which is independent of how many ranges a project declares. */
  let wasmFailure: WasmLeafVerifyResult | null = null;

  if (isWasmTarget(project.file.target)) {
    if (isWasmThreadsTarget(project.file.target)) {
      return {
        ok: false,
        code: "target-not-implemented",
        message: `WebAssembly threads project verification is not yet implemented for target ${project.file.target}`,
        project: project.dir,
        target: project.file.target,
        abi: project.file.abi,
        elf: null,
        derived_syscalls: [],
        ranges: [],
        cached_ranges: 0,
        verified_ranges: 0,
        audit: null,
        lint: { checked: false, ok: true, problems: [] },
      };
    }
    const checked = validateWasmTargetAndAbi(project.file.target, project.file.abi);
    if (checked.ok === false) {
      return {
        ok: false,
        code: checked.code,
        message: checked.message,
        project: project.dir,
        target: project.file.target,
        abi: project.file.abi,
        elf: null,
        derived_syscalls: [],
        ranges: [],
        cached_ranges: 0,
        verified_ranges: 0,
        audit: null,
        lint: { checked: false, ok: true, problems: [] },
      };
    }
    const isMemory64 = isWasm64Target(project.file.target);
    const projectSubs = project.file.memory_subregions;
    const cliSubs = options.memorySubRegions;
    if (
      projectSubs !== undefined &&
      projectSubs.length > 0 &&
      cliSubs !== undefined &&
      cliSubs.length > 0
    ) {
      return {
        ok: false,
        code: "invalid-memory-region",
        message:
          "project.json already pins memory_subregions; refusing conflicting CLI --memory-subregions override",
        project: project.dir,
        target: project.file.target,
        abi: project.file.abi,
        elf: null,
        derived_syscalls: [],
        ranges: [],
        cached_ranges: 0,
        verified_ranges: 0,
        audit: null,
        lint: { checked: false, ok: true, problems: [] },
      };
    }
    const effectiveSubRegions =
      projectSubs !== undefined && projectSubs.length > 0 ? projectSubs : cliSubs;
    const wasmWaiversByRange = new Map<string, string[]>();
    const wasmWaiverChecker =
      ledger === null
        ? null
        : (site: {
            funcIndex: number;
            offset: number;
            code: string;
            message: string;
            bytesHex: string | null;
          }): string | null => {
            for (let ri = 0; ri < project.file.ranges.length; ri++) {
              const r = project.file.ranges[ri]!;
              if (site.offset < r.file_offset || site.offset >= r.file_offset + r.used_length) {
                continue;
              }
              const relOffset = site.offset - r.file_offset;
              const fact: RangeFailureFact = {
                range_id: r.range_id,
                ok: false,
                code: site.code,
                offset: relOffset,
                message: site.message,
                bytesHex: site.bytesHex,
              };
              const waiver = coveringExceptionForFailure(ledger, fact);
              if (waiver !== null) {
                waivedFacts.push(fact);
                const list = wasmWaiversByRange.get(r.range_id);
                if (list === undefined) {
                  wasmWaiversByRange.set(r.range_id, [waiver.id]);
                } else if (list.indexOf(waiver.id) < 0) {
                  list.push(waiver.id);
                }
                return waiver.id;
              }
            }
            return null;
          };
    const hasWasmDataRanges = project.file.ranges.some((r) => r.kind === "data");
    const wasmRes = verifyWasmModuleLeaf(project.app, {
      profile: checked.profile,
      waiverChecker: wasmWaiverChecker,
      memorySubRegions: effectiveSubRegions,
      workBudget: wasmWorkBudget,
      decodedModuleOut: hasWasmDataRanges ? wasmDecodedModuleOut : undefined,
      // Never cache around data-range validation (`verifyWasmDataRange` must run live with `decodedModuleOut`).
      verifyCache: hasWasmDataRanges ? null : (options.verifyCache ?? null),
    });
    if (wasmRes.ok === false) {
      wasmFailure = wasmRes;
    }
    let codeIndex: WasmCodeIntervalIndex | null = null;
    let sortedSubRegions: WasmMemorySubRegion[] | null = null;
    for (let i = 0; i < project.file.ranges.length; i++) {
      const r = project.file.ranges[i]!;
      const rangeWaivers = wasmWaiversByRange.get(r.range_id) ?? [];
      if (r.kind === "data") {
        // When whole-module verification has already failed, stop without decoding or
        // validating data ranges against the module.
        if (wasmRes.ok === false) {
          failureFacts.push({
            range_id: r.range_id,
            ok: false,
            code: wasmRes.code,
            offset: wasmRes.offset,
            message: wasmRes.message,
            bytesHex: wasmRes.bytesHex,
          });
          rangeSummaries.push({
            range_id: r.range_id,
            kind: "data",
            ok: false,
            code: wasmRes.code,
            message: wasmRes.message,
            cached: false,
            waived_by: null,
            waivers: rangeWaivers.length === 0 ? undefined : rangeWaivers,
            bytes: r.used_length,
            offset: wasmRes.offset,
          });
          continue;
        }
        wasmWorkBudget.remaining -= 1;
        let dataOk = true;
        let dataCode = "verified";
        let dataMsg = wasmRes.message;
        let dataOffset: number | null = wasmRes.offset;
        if (wasmWorkBudget.remaining < 0) {
          dataOk = false;
          dataCode = "wasm-verify-budget";
          dataMsg = wasmBudgetMessage();
          dataOffset = r.file_offset;
        } else if (wasmDecodedModuleOut.module === null) {
          dataOk = false;
          dataCode = "wasm-decode-failed";
          dataMsg = "failed to decode WebAssembly module";
          dataOffset = r.file_offset;
        } else {
          if (codeIndex === null) {
            codeIndex = buildWasmCodeIntervalIndex(wasmDecodedModuleOut.module, wasmWorkBudget);
            if (codeIndex !== null) {
              sortedSubRegions = buildSortedSubRegions(effectiveSubRegions, wasmWorkBudget);
            }
          }
          if (codeIndex === null || sortedSubRegions === null) {
            dataOk = false;
            dataCode = "wasm-verify-budget";
            dataMsg = wasmBudgetMessage();
            dataOffset = r.file_offset;
          } else {
            const dCheck = verifyWasmDataRange(
              r,
              wasmDecodedModuleOut.module,
              isMemory64,
              codeIndex,
              sortedSubRegions,
              wasmWorkBudget,
            );
            if (dCheck.ok === false) {
              dataOk = false;
              dataCode = dCheck.code;
              dataMsg = dCheck.message;
              dataOffset = dCheck.offset;
            }
          }
        }
        failureFacts.push({
          range_id: r.range_id,
          ok: dataOk,
          code: dataCode,
          offset: dataOffset,
          message: dataMsg,
          bytesHex: wasmRes.bytesHex,
        });
        rangeSummaries.push({
          range_id: r.range_id,
          kind: "data",
          ok: dataOk,
          code: dataOk ? (rangeWaivers.length === 0 ? "verified" : "waived") : dataCode,
          message: dataMsg,
          cached: false,
          waived_by: !dataOk || rangeWaivers.length === 0 ? null : (rangeWaivers[0] as string),
          waivers: rangeWaivers.length === 0 ? undefined : rangeWaivers,
          bytes: r.used_length,
          offset: dataOffset,
        });
        if (dataOk === false) {
          break;
        }
        continue;
      }
      const failureInRange =
        wasmRes.ok === false &&
        wasmRes.offset !== null &&
        wasmRes.offset >= r.file_offset &&
        wasmRes.offset < r.file_offset + r.used_length;
      const relFailOffset =
        failureInRange && wasmRes.offset !== null ? wasmRes.offset - r.file_offset : wasmRes.offset;
      const rangeOk = wasmRes.ok;
      const fact: RangeFailureFact = {
        range_id: r.range_id,
        ok: rangeOk,
        code: wasmRes.code,
        offset: relFailOffset,
        message: wasmRes.message,
        bytesHex: wasmRes.bytesHex,
      };
      failureFacts.push(fact);
      rangeSummaries.push({
        range_id: r.range_id,
        kind: "authored",
        ok: rangeOk,
        code: rangeOk ? (rangeWaivers.length === 0 ? "verified" : "waived") : wasmRes.code,
        message: wasmRes.message,
        cached: false,
        waived_by: !rangeOk || rangeWaivers.length === 0 ? null : (rangeWaivers[0] as string),
        waivers: rangeWaivers.length === 0 ? undefined : rangeWaivers,
        bytes: r.used_length,
        offset: relFailOffset,
      });
    }
    verifiedCount = rangeSummaries.length;
  } else {
    if (options.memorySubRegions !== undefined && options.memorySubRegions.length > 0) {
      return {
        ok: false,
        code: "invalid-memory-region",
        message: "memory_subregions is only supported on WebAssembly targets",
        project: project.dir,
        target: project.file.target,
        abi: project.file.abi,
        elf: elfResult,
        derived_syscalls: derivedSyscalls,
        ranges: [],
        cached_ranges: 0,
        verified_ranges: 0,
        audit: null,
        lint: { checked: false, ok: true, problems: [] },
      };
    }
    const arch = archById(project.file.target) ?? DEFAULT_ARCH;
    const profile = profileForAbi(project.file.abi, arch);
    if (profile === null) {
      return {
        ok: false,
        code: "abi-unsupported",
        message: "no verifier profile for abi " + project.file.abi,
        project: project.dir,
        target: project.file.target,
        abi: project.file.abi,
        elf: elfResult,
        derived_syscalls: derivedSyscalls,
        ranges: [],
        cached_ranges: 0,
        verified_ranges: 0,
        audit: null,
        lint: { checked: false, ok: true, problems: [] },
      };
    }

    let cachedRoRegions: RoDataRegion[] | null = null;

    // Optional parallel authored-range verification across worker threads (default jobs=1 stays sequential).
    // Main thread has already validated project/ELF/placements/syscalls; any refusal, worker failure,
    // timeout, or post-join SAB integrity mismatch discards parallel outputs and replays sequentially.
    let parallelOutcomes: Map<string, ParallelRangeOutcome> | null = null;
    if (jobsSpec !== 1) {
      const parallelEligible: ParallelAuthoredRangeInput[] = [];
      let totalAuthoredBytes = 0;
      for (let pi = 0; pi < project.file.ranges.length; pi++) {
        const range = project.file.ranges[pi]!;
        if (range.catalog !== undefined || range.kind === "data") continue;
        if (range.file_offset + range.used_length > project.app.length) continue;
        const wlist = waiverWindows.get(range.range_id);
        if (wlist !== undefined && wlist.length > 0) continue;
        const bytes = usedBytes(project.app, range);
        const cachedRec = cachedRecords.get(range.range_id);
        const canUseCache =
          cachedRec !== undefined &&
          cachedRec.kind !== "data" &&
          verifiedTargets.length === 0 &&
          !rangesWithExceptions.has(range.range_id) &&
          cachedRec.file_offset === range.file_offset &&
          cachedRec.capacity === range.capacity &&
          cachedRec.used_length === range.used_length &&
          sameEdges(cachedRec.allowed_edges, range.allowed_edges) &&
          digestBytes(bytes) === cachedRec.digest &&
          !rangeDependsOnExternalRoData(arch, range.file_offset, bytes, decodeMemo);
        if (canUseCache) continue;
        let callerVa = range.file_offset;
        if (verifiedTargets.length > 0) {
          const callerVaRes = resolveProjectRangeVa(project.app, range.file_offset, bytes.length);
          if (callerVaRes.ok === false) continue;
          callerVa = callerVaRes.vaddr;
        }
        const codeVa =
          elfResult !== null && elfResult.elf.segments.length > 0
            ? codeVaForRange(elfResult.elf.segments, range.file_offset, bytes.length)
            : null;
        totalAuthoredBytes += bytes.length;
        parallelEligible.push({
          rangeId: range.range_id,
          fileOffset: range.file_offset,
          usedLength: range.used_length,
          codeVa,
          callerVa,
          allowedSyscalls:
            allowedSyscallsByRange !== null ? (allowedSyscallsByRange.get(range.range_id) ?? null) : null,
        });
      }
      const skipSmallAuthoredWithLargeTargetTable =
        verifiedTargets.length > 0 && totalAuthoredBytes < verifiedTargets.length * 64;
      const workerCount = skipSmallAuthoredWithLargeTargetTable
        ? 1
        : resolveWorkerCount(jobsSpec, parallelEligible.length, isCompiledRuntime);
      if (workerCount > 1) {
        const roSlices: ParallelRoRegionSlice[] = [];
        if (elfResult !== null && elfResult.elf.segments.length > 0) {
          for (let si = 0; si < elfResult.elf.segments.length; si++) {
            const seg = elfResult.elf.segments[si]!;
            if (seg.type !== 1) continue;
            if ((seg.flags & 4) === 0 || (seg.flags & 2) !== 0 || (seg.flags & 1) !== 0) continue;
            if (seg.file_size <= 0 || seg.file_offset < 0 || seg.file_offset + seg.file_size > project.app.length) {
              continue;
            }
            roSlices.push({ vaddr: seg.vaddr, fileOffset: seg.file_offset, size: seg.file_size });
          }
        }
        const parRes = runParallelAuthoredRanges(
          project.app,
          project.file.target,
          project.file.abi,
          elfResult !== null && elfResult.elf.type === 3,
          roSlices,
          verifiedTargets,
          parallelEligible,
          workerCount,
        );
        if (parRes.ok) {
          parallelOutcomes = new Map<string, ParallelRangeOutcome>();
          for (let oi = 0; oi < parRes.outcomes.length; oi++) {
            const o = parRes.outcomes[oi]!;
            parallelOutcomes.set(o.rangeId, o);
          }
        }
      }
    }

    for (let i = 0; i < project.file.ranges.length; i++) {
      const range = project.file.ranges[i]!;
      if (range.kind === "data") {
        // A native data range is excluded from instruction decoding only when a verified ELF64
        // image proves its full capacity lies strictly outside every executable PT_LOAD page
        // and unreachable by e_entry or any control flow.
        if (!hasElfMagic(project.app)) {
          const msg = "data ranges require a verified ELF64 image proving they lie outside all executable segments";
          failureFacts.push({
            range_id: range.range_id,
            ok: false,
            code: "data-range-unproved",
            offset: range.file_offset,
            message: msg,
          });
          rangeSummaries.push({
            range_id: range.range_id,
            kind: "data",
            ok: false,
            code: "data-range-unproved",
            message: msg,
            cached: false,
            waived_by: null,
            bytes: range.used_length,
            offset: range.file_offset,
          });
          verifiedCount += 1;
          continue;
        }
        if (elfResult === null || elfResult.ok === false) {
          const code = elfResult !== null ? elfResult.code : "data-range-unproved";
          const msg = elfResult !== null ? elfResult.message : "data range could not be proven non-executable";
          const off = elfResult !== null ? elfResult.offset : range.file_offset;
          failureFacts.push({
            range_id: range.range_id,
            ok: false,
            code,
            offset: off,
            message: msg,
          });
          rangeSummaries.push({
            range_id: range.range_id,
            kind: "data",
            ok: false,
            code,
            message: msg,
            cached: false,
            waived_by: null,
            bytes: range.used_length,
            offset: off,
          });
          verifiedCount += 1;
          continue;
        }
        const dataEnd = range.file_offset + range.capacity;
        if (dataEnd > project.app.length) {
          const msg =
            "declares " + String(range.capacity) + " bytes at offset " +
            String(range.file_offset) + ", ending at " + String(dataEnd) +
            ", past the image's " + String(project.app.length) + " bytes";
          failureFacts.push({
            range_id: range.range_id,
            ok: false,
            code: "image-truncated",
            offset: range.file_offset,
            message: msg,
          });
          rangeSummaries.push({
            range_id: range.range_id,
            kind: "data",
            ok: false,
            code: "image-truncated",
            message: msg,
            cached: false,
            waived_by: null,
            bytes: project.app.length > range.file_offset ? project.app.length - range.file_offset : 0,
            offset: range.file_offset,
          });
          verifiedCount += 1;
          continue;
        }
        failureFacts.push({
          range_id: range.range_id,
          ok: true,
          code: "verified",
          offset: null,
          message: "proven non-executable ELF data range",
        });
        rangeSummaries.push({
          range_id: range.range_id,
          kind: "data",
          ok: true,
          code: "verified",
          message: "proven non-executable ELF data range",
          cached: false,
          waived_by: null,
          bytes: range.used_length,
          offset: null,
        });
        verifiedCount += 1;
        continue;
      }
      if (range.catalog !== undefined) {
        const outcome = catalogOutcomes.get(range.range_id);
        if (outcome === undefined || outcome.ok === false) {
          rangeSummaries.push({
            range_id: range.range_id,
            kind: "catalog",
            ok: false,
            code: outcome === undefined ? "bundle-unknown" : outcome.code,
            message: outcome === undefined ? "catalog placement was not resolved" : outcome.message,
            cached: false,
            waived_by: null,
            bytes: range.used_length,
            offset: outcome === undefined ? null : outcome.offset,
          });
          verifiedCount += 1;
          continue;
        }
        const catContract = outcome.bundle.contract;
        // Always use the statically verified `abi.stack_bytes` upper bound for catalog ranges
        // (never an unverified smaller `abi.recursion.frame_bytes` declaration).
        rangeFrameBytes.set(range.range_id, catContract.abi.stack_bytes);
        rangeStackBudgetBytes.set(range.range_id, catContract.abi.stack_bytes);
        if (catContract.abi.recursion !== undefined) {
          rangeMaxDepth.set(range.range_id, catContract.abi.recursion.max_depth);
        }
        rangeSummaries.push({
          range_id: range.range_id,
          kind: "catalog",
          ok: true,
          code: "verified",
          message: "catalog placement verified",
          cached: false,
          waived_by: null,
          bytes: range.used_length,
          offset: null,
        });
        verifiedCount += 1;
        continue;
      }

      // `usedBytes` stops at the end of the image, so a range that declares more bytes than
      // the image holds would verify a shorter leaf than the project declares. Refuse it
      // before either the receipt cache or fresh verification sees a truncated leaf.
      const declaredEnd = range.file_offset + range.used_length;
      if (declaredEnd > project.app.length) {
        rangeSummaries.push({
          range_id: range.range_id,
          kind: "authored",
          ok: false,
          code: "image-truncated",
          message:
            "declares " + String(range.used_length) + " bytes at offset " +
            String(range.file_offset) + ", ending at " + String(declaredEnd) +
            ", past the image's " + String(project.app.length) + " bytes",
          cached: false,
          waived_by: null,
          bytes: project.app.length > range.file_offset ? project.app.length - range.file_offset : 0,
          offset: null,
        });
        verifiedCount += 1;
        continue;
      }

      const bytes = usedBytes(project.app, range);
      const cachedRec = cachedRecords.get(range.range_id);
      // Do not bypass verification via the file-offset-only receipt cache when the project
      // exposes catalog call targets (ELF PT_LOAD load biases or call-target VAs can shift
      // resolved call targets) or when whole-image linking stack budgeting is enforced
      // (receipts do not store per-range frame_bytes).
      const canUseCache =
        cachedRec !== undefined &&
        cachedRec.kind !== "data" &&
        verifiedTargets.length === 0 &&
        options.maxLinkingStackBytes === undefined &&
        !rangesWithExceptions.has(range.range_id) &&
        cachedRec.file_offset === range.file_offset &&
        cachedRec.capacity === range.capacity &&
        cachedRec.used_length === range.used_length &&
        sameEdges(cachedRec.allowed_edges, range.allowed_edges) &&
        digestBytes(bytes) === cachedRec.digest &&
        !rangeDependsOnExternalRoData(arch, range.file_offset, bytes, decodeMemo);

      if (canUseCache) {
        cachedCount += 1;
        failureFacts.push({
          range_id: range.range_id,
          ok: true,
          code: "verified",
          offset: null,
          message: "verified via authenticated receipt",
        });
        rangeSummaries.push({
          range_id: range.range_id,
          kind: "authored",
          ok: true,
          code: "verified",
          message: "verified via authenticated receipt",
          cached: true,
          waived_by: null,
          bytes: bytes.length,
          offset: null,
        });
        continue;
      }

      verifiedCount += 1;
      const parallelHit = parallelOutcomes !== null ? parallelOutcomes.get(range.range_id) : undefined;
      if (parallelHit !== undefined) {
        if (parallelHit.stackBytes !== undefined) {
          rangeFrameBytes.set(range.range_id, parallelHit.stackBytes);
        }
        failureFacts.push({
          range_id: range.range_id,
          ok: parallelHit.ok,
          code: parallelHit.code,
          offset: parallelHit.offset,
          message: parallelHit.message,
        });
        rangeSummaries.push({
          range_id: range.range_id,
          kind: "authored",
          ok: parallelHit.ok,
          code: parallelHit.ok ? "verified" : parallelHit.code,
          message: parallelHit.message,
          cached: false,
          waived_by: null,
          bytes: parallelHit.bytes,
          offset: parallelHit.offset,
        });
        continue;
      }
      let callerVaForCall = range.file_offset;
      if (verifiedTargets.length > 0) {
        const callerVaRes = resolveProjectRangeVa(project.app, range.file_offset, bytes.length);
        if (callerVaRes.ok === false) {
          failureFacts.push({
            range_id: range.range_id,
            ok: false,
            code: callerVaRes.code,
            offset: range.file_offset,
            message: callerVaRes.message,
          });
          rangeSummaries.push({
            range_id: range.range_id,
            kind: "authored",
            ok: false,
            code: callerVaRes.code,
            message: callerVaRes.message,
            cached: false,
            waived_by: null,
            bytes: bytes.length,
            offset: range.file_offset,
          });
          continue;
        }
        callerVaForCall = callerVaRes.vaddr;
      }
      const callCtx =
        verifiedTargets.length > 0
          ? { callerRangeId: range.range_id, callerVa: callerVaForCall, targets: verifiedTargets }
          : null;
      let jumpTableCtx: JumpTableContext | null = null;
      if (elfResult !== null && elfResult.elf.segments.length > 0) {
        const rangeCodeVa = codeVaForRange(elfResult.elf.segments, range.file_offset, bytes.length);
        if (rangeCodeVa !== null) {
          if (cachedRoRegions === null) {
            cachedRoRegions = extractElfRoRegions(project.app, elfResult.elf.segments);
          }
          if (cachedRoRegions.length > 0) {
            jumpTableCtx = { codeVa: rangeCodeVa, roRegions: cachedRoRegions, isPie: elfResult.elf.type === 3 };
          }
        }
      }
      /* An exception waives the violation it covers, at the instruction it was reviewed
       * at. Verification still runs every other instruction, so a later access the
       * exception does not cover is reported and fails the range. */
      const scan = verifyRangeWithWaivers(
        range.range_id,
        bytes,
        profile,
        callCtx,
        waiverWindows.get(range.range_id) ?? null,
        jumpTableCtx,
        allowedSyscallsByRange !== null ? (allowedSyscallsByRange.get(range.range_id) ?? null) : null,
        { decodeMemo, spanOffset: range.file_offset },
        options.verifyCache ?? null,
      );
      if (scan.facts !== undefined && scan.facts !== null) {
        rangeFrameBytes.set(
          range.range_id,
          scan.facts.ownFrameBytes !== undefined ? scan.facts.ownFrameBytes : scan.facts.stackBytes,
        );
        if (scan.facts.maxRecursionDepth !== undefined && scan.facts.maxRecursionDepth > 0) {
          rangeMaxDepth.set(range.range_id, scan.facts.maxRecursionDepth);
        }
        if (scan.facts.recursionEdgeWitnesses !== undefined && scan.facts.recursionEdgeWitnesses.length > 0) {
          rangeRecursionWitnesses.set(range.range_id, scan.facts.recursionEdgeWitnesses);
        }
      }
      const waivers: string[] = [];
      for (let w = 0; w < scan.waived.length; w++) {
        const site = scan.waived[w] as WaivedViolation;
        waivers.push(site.exceptionId);
        waivedFacts.push(site.fact);
      }
      failureFacts.push(scan.verdict);
      rangeSummaries.push({
        range_id: range.range_id,
        kind: "authored",
        ok: scan.ok,
        code: scan.ok ? (waivers.length === 0 ? "verified" : "waived") : scan.verdict.code,
        message: scan.verdict.message,
        cached: false,
        waived_by: !scan.ok || waivers.length === 0 ? null : (waivers[0] as string),
        waivers: waivers.length === 0 ? undefined : waivers,
        bytes: bytes.length,
        offset: scan.verdict.offset,
      });
    }
  }

  const audit = auditProject({
    project,
    sourceText: options.sourceText,
    sourceName: options.sourceName,
    sourceRangeId: options.sourceRangeId,
    rangeVerdicts: failureFacts,
    waivedSites: waivedFacts,
    exceptionsSnapshot,
  });

  const lintSummary: ProjectLintSummary = { checked: false, ok: true, problems: [] };
  if (
    options.sourceText !== undefined &&
    options.sourceText !== null &&
    !isWasmTarget(project.file.target)
  ) {
    lintSummary.checked = true;
    const arch = archById(project.file.target) ?? DEFAULT_ARCH;
    const parsed = parseHexWithMap(options.sourceText, options.sourceName ?? "source.hex");
    if (parsed.ok === false) {
      lintSummary.ok = false;
      lintSummary.problems.push({
        severity: "problem",
        code: parsed.error.code,
        message: parsed.error.message,
        line: parsed.error.line,
        offset: 0,
        authorComment: "",
        decodedMnemonic: null,
        instructionOffset: 0,
      });
    } else {
      const linted = lintSource(parsed.map, null, arch, { suppressVerifierDupes: true });
      if (linted.ok === false) {
        lintSummary.ok = false;
        lintSummary.problems.push({
          severity: "problem",
          code: linted.code,
          message: linted.message,
          line: linted.line ?? 0,
          offset: 0,
          authorComment: "",
          decodedMnemonic: null,
          instructionOffset: 0,
        });
      } else {
        lintSummary.problems = linted.report.problems;
        lintSummary.ok = linted.report.problems.length === 0;
      }
    }
  }

  // Decide final fail-closed verdict.
  if (elfResult !== null && elfResult.ok === false) {
    return {
      ok: false,
      code: elfResult.code,
      message: elfResult.message,
      project: project.dir,
      target: project.file.target,
      abi: project.file.abi,
      elf: elfResult,
      derived_syscalls: derivedSyscalls,
      ranges: rangeSummaries,
      cached_ranges: cachedCount,
      verified_ranges: verifiedCount,
      audit,
      lint: lintSummary,
    };
  }
  // Every waivable wasm site was already checked in-place against its scoped exception; any
  // remaining module failure is unwaived and fails the project closed.
  if (wasmFailure !== null) {
    return {
      ok: false,
      code: wasmFailure.code,
      message: wasmFailure.message,
      project: project.dir,
      target: project.file.target,
      abi: project.file.abi,
      elf: elfResult,
      derived_syscalls: derivedSyscalls,
      ranges: rangeSummaries,
      cached_ranges: cachedCount,
      verified_ranges: verifiedCount,
      audit,
      lint: lintSummary,
    };
  }
  const withProvedFields = (report: ProjectVerifyReport): ProjectVerifyReport => {
    if (provedSummary !== null) {
      report.proved_syscalls = provedSummary.proved_syscalls;
      report.required_grants = provedSummary.required_grants;
      report.memory_proof = provedSummary.memory_proof;
      if (provedSummary.native_threads_unmodeled === true) {
        report.native_threads_unmodeled = true;
      }
    }
    if (cachedCount > 0) {
      report.receipt_shortcut = "local_self_signed";
    }
    return report;
  };
  if (audit.ok === false) {
    return withProvedFields({
      ok: false,
      code: audit.code,
      message: audit.message,
      project: project.dir,
      target: project.file.target,
      abi: project.file.abi,
      elf: elfResult,
      derived_syscalls: derivedSyscalls,
      ranges: rangeSummaries,
      cached_ranges: cachedCount,
      verified_ranges: verifiedCount,
      audit,
      lint: lintSummary,
    });
  }
  let firstFailed: RangeVerifySummary | null = null;
  for (let i = 0; i < rangeSummaries.length; i++) {
    const rs = rangeSummaries[i]!;
    if (rs.ok === false) {
      if (rs.kind === "catalog") {
        firstFailed = rs;
        break;
      }
      if (firstFailed === null) {
        firstFailed = rs;
      }
    }
  }
  if (firstFailed !== null) {
    return withProvedFields({
      ok: false,
      code: firstFailed.code,
      message: "range " + firstFailed.range_id + ": " + firstFailed.message,
      project: project.dir,
      target: project.file.target,
      abi: project.file.abi,
      elf: elfResult,
      derived_syscalls: derivedSyscalls,
      ranges: rangeSummaries,
      cached_ranges: cachedCount,
      verified_ranges: verifiedCount,
      audit,
      lint: lintSummary,
    });
  }
  if (lintSummary.ok === false) {
    const first = lintSummary.problems[0];
    return withProvedFields({
      ok: false,
      code: first === undefined ? "lint-failed" : first.code,
      message: first === undefined ? "source lint failed" : first.message,
      project: project.dir,
      target: project.file.target,
      abi: project.file.abi,
      elf: elfResult,
      derived_syscalls: derivedSyscalls,
      ranges: rangeSummaries,
      cached_ranges: cachedCount,
      verified_ranges: verifiedCount,
      audit,
      lint: lintSummary,
    });
  }

  let waivedRangesCount = 0;
  for (let i = 0; i < rangeSummaries.length; i++) {
    const rs = rangeSummaries[i]!;
    if (rs.waived_by !== null || (rs.waivers !== undefined && rs.waivers.length > 0)) {
      waivedRangesCount += 1;
    }
  }
  const hasWaivers = waivedRangesCount > 0 || waivedFacts.length > 0;

  let checkedLinking: CheckedLinkingResult | undefined = undefined;
  if (rangeSummaries.length === 0 && options.requireCheckedLinking === true) {
    return withProvedFields({
      ok: false,
      code: "checked-linking-failed",
      message: "whole-image checked linking failed: project defines no verifiable ranges",
      project: project.dir,
      target: project.file.target,
      abi: project.file.abi,
      elf: elfResult,
      derived_syscalls: derivedSyscalls,
      ranges: rangeSummaries,
      cached_ranges: cachedCount,
      verified_ranges: verifiedCount,
      waived_ranges: waivedRangesCount,
      audit,
      lint: lintSummary,
    });
  }
  if (rangeSummaries.length > 0) {
    const baseProvedAxes: readonly LinkingAxis[] = [
      "memory_spatial",
      "memory_temporal",
      "control_flow",
      "syscalls",
      "termination",
    ];
    const waivedAxesByRange = new Map<string, Set<LinkingAxis>>();
    if (ledger !== null) {
      for (let i = 0; i < ledger.exceptions.length; i++) {
        const ex = ledger.exceptions[i]!;
        let set = waivedAxesByRange.get(ex.range_id);
        if (set === undefined) {
          set = new Set<LinkingAxis>();
          waivedAxesByRange.set(ex.range_id, set);
        }
        if (ex.kind === "mem-bounds" || ex.kind === "stack-frame" || ex.kind === "opcode-ext") {
          set.add("memory_spatial");
        } else if (ex.kind === "indirect-cf") {
          set.add("control_flow");
        } else if (ex.kind === "loop-termination" || ex.kind === "recursion") {
          set.add("termination");
        } else if (ex.kind === "raw-syscall") {
          set.add("syscalls");
        } else {
          // Unknown waiver kind fails closed by invalidating every base axis on the range.
          for (let a = 0; a < baseProvedAxes.length; a++) {
            set.add(baseProvedAxes[a]!);
          }
        }
      }
    }
    const rangeSpecById = new Map<string, RangeSpec>();
    for (let i = 0; i < project.file.ranges.length; i++) {
      const r = project.file.ranges[i]!;
      rangeSpecById.set(r.range_id, r);
    }
    const linkedRanges: LinkedRangeSummary[] = [];
    for (let i = 0; i < rangeSummaries.length; i++) {
      const rs = rangeSummaries[i]!;
      const rangeWaived = waivedAxesByRange.get(rs.range_id);
      const waivedSet = new Set<LinkingAxis>();
      if (rangeWaived !== undefined) {
        for (const ax of rangeWaived) {
          waivedSet.add(ax);
        }
      }
      if (waivedSet.size === 0 && (rs.waived_by !== null || (rs.waivers !== undefined && rs.waivers.length > 0))) {
        for (let a = 0; a < baseProvedAxes.length; a++) {
          waivedSet.add(baseProvedAxes[a]!);
        }
      }
      const waivedList: LinkingAxis[] = Array.from(waivedSet);
      const provedList: LinkingAxis[] = [];
      if (rs.ok) {
        for (let a = 0; a < baseProvedAxes.length; a++) {
          const ax = baseProvedAxes[a]!;
          if (!waivedSet.has(ax)) {
            provedList.push(ax);
          }
        }
      }
      const spec = rangeSpecById.get(rs.range_id);
      const secretIface = spec?.secret_interface;
      const frameBytes = rangeFrameBytes.get(rs.range_id);
      const stackBudget = rangeStackBudgetBytes.get(rs.range_id);
      const maxDepth = rangeMaxDepth.get(rs.range_id);
      const frameBytesKnown = rs.kind === "data" || frameBytes !== undefined;
      linkedRanges.push({
        range_id: rs.range_id,
        verified: rs.ok,
        abi: project.file.abi,
        accepts_secret: secretIface !== undefined ? secretIface.accepts_secret : false,
        proved_axes: provedList,
        waived_axes: waivedList,
        ...(frameBytes !== undefined ? { frame_bytes: frameBytes } : {}),
        ...(!frameBytesKnown ? { frame_bytes_unknown: true } : {}),
        ...(stackBudget !== undefined ? { stack_budget_bytes: stackBudget } : {}),
        ...(maxDepth !== undefined ? { max_depth: maxDepth } : {}),
        ...(secretIface?.requires_ct === true ? { requires_ct: true } : {}),
        ...(secretIface?.requires_secret_erasure === true ? { requires_secret_erasure: true } : {}),
      });
    }

    // Extract real cross-range call / tail-call / indirect-call edges and resolve the actual entry
    // range(s) for EVERY architecture (native x86-64/AArch64 AND WebAssembly wasm32/wasm64).
    const maxTableTargets =
      options.maxLinkingTableTargets !== undefined &&
      Number.isSafeInteger(options.maxLinkingTableTargets) &&
      options.maxLinkingTableTargets >= 0
        ? Math.min(options.maxLinkingTableTargets, MAX_LINKING_TABLE_TARGETS)
        : MAX_LINKING_TABLE_TARGETS;
    const maxGraphEdges =
      options.maxLinkingGraphEdges !== undefined &&
      Number.isSafeInteger(options.maxLinkingGraphEdges) &&
      options.maxLinkingGraphEdges >= 0
        ? Math.min(options.maxLinkingGraphEdges, MAX_LINKING_GRAPH_EDGES)
        : MAX_LINKING_GRAPH_EDGES;
    const edges: LinkedCallEdge[] = [];
    const seenEdges = new Set<string>();
    const extractionViolations: CheckedLinkingViolation[] = [];
    const seenExtractionViolations = new Set<string>();
    const pushExtractionViolation = (
      code: CheckedLinkingViolation["code"],
      rangeId: string,
      message: string,
    ): void => {
      const key = `${code}:${rangeId}:${message}`;
      if (!seenExtractionViolations.has(key)) {
        seenExtractionViolations.add(key);
        extractionViolations.push({ code, range_id: rangeId, message });
      }
    };
    let graphBudgetExceeded = false;
    let graphBudgetMessage = "";
    let wasmLinkingBudgetExhausted = false;
    const chargeWasmLinkingWork = (cost: number = 1): boolean => {
      wasmWorkBudget.remaining -= cost;
      if (wasmWorkBudget.remaining < 0) {
        wasmLinkingBudgetExhausted = true;
        graphBudgetExceeded = true;
        graphBudgetMessage = wasmLinkingBudgetMessage();
        return false;
      }
      return true;
    };
    const pushEdge = (
      fromRange: string,
      toRange: string,
      kind: "call" | "tail_call",
      witness?: ProvedRecursionEdgeWitness,
    ): void => {
      const edgeKey = `${fromRange}->${toRange}:${kind}`;
      if (!seenEdges.has(edgeKey)) {
        if (edges.length >= maxGraphEdges) {
          graphBudgetExceeded = true;
          graphBudgetMessage = `checked-linking graph exceeded edge budget (${String(maxGraphEdges)})`;
          return;
        }
        seenEdges.add(edgeKey);
        const fromSecret = rangeSpecById.get(fromRange)?.secret_interface;
        const passesSecret =
          fromSecret !== undefined &&
          (fromSecret.passes_secret === true ||
            (fromSecret.secret_callees !== undefined &&
              fromSecret.secret_callees.indexOf(toRange) >= 0));
        edges.push({
          from_range: fromRange,
          to_range: toRange,
          kind,
          passes_secret: passesSecret,
          ...(witness !== undefined
            ? {
                measure_id: witness.measureId,
                rank_decrease: witness.rankDecrease,
                call_stack_bytes: witness.callStackBytes,
              }
            : {}),
        });
      }
    };
    let resolvedEntryRangeId: string | null = null;
    let resolvedEntryRangeIds: string[] | null = null;
    if (isWasmTarget(project.file.target)) {
      let decodedWasmMod: WasmDecodedModule | null = wasmDecodedModuleOut.module;
      if (decodedWasmMod === null) {
        const wDec = decodeWasmModule(project.app, {
          simd: true,
          memory64: isWasm64Target(project.file.target),
          threads: isWasmThreadsTarget(project.file.target),
          features: { tailCall: true, relaxedSimd: true, wideArithmetic: true },
          skipBytesHex: true,
        });
        if (wDec.ok) decodedWasmMod = wDec.module;
      }
      if (decodedWasmMod === null) {
        pushExtractionViolation(
          "missing-entry-range",
          "",
          "failed to decode WebAssembly module for checked linking",
        );
      } else {
        const mod: WasmDecodedModule = decodedWasmMod;
        let importedFuncCount = 0;
        let importedTableCount = 0;
        let importedGlobalCount = 0;
        const importedTableTypes: string[] = [];
        const importedGlobalTypes: string[] = [];
        for (let i = 0; i < mod.imports.length; i++) {
          if (!chargeWasmLinkingWork()) break;
          const imp = mod.imports[i]!;
          if (imp.desc.kind === "func") importedFuncCount += 1;
          else if (imp.desc.kind === "table") {
            importedTableCount += 1;
            importedTableTypes.push(imp.desc.tableType.elemType);
          } else if (imp.desc.kind === "global") {
            importedGlobalCount += 1;
            importedGlobalTypes.push(imp.desc.globalType.valType);
          }
        }
        const tableElemTypeAt = (tIdx: number): string | null => {
          if (tIdx < importedTableCount) return importedTableTypes[tIdx] ?? null;
          return mod.tables[tIdx - importedTableCount]?.elemType ?? null;
        };

        // Map EVERY defined Wasm function to EVERY non-data range its body overlaps using a
        // sorted interval index (O((R + F) log R + overlaps)) charged to `wasmWorkBudget` so
        // waivers in a later/tail range of a multi-range function are ALWAYS linked without
        // quadratic scanning.
        const funcToRanges = new Map<number, string[]>();
        const rangeIndex = graphBudgetExceeded ? null : buildWasmNonDataRangeIndex(project.file.ranges, wasmWorkBudget);
        if (!graphBudgetExceeded && rangeIndex === null) {
          wasmLinkingBudgetExhausted = true;
          graphBudgetExceeded = true;
          graphBudgetMessage = wasmLinkingBudgetMessage();
        }
        if (!graphBudgetExceeded && rangeIndex !== null) {
          for (let ci = 0; ci < mod.codes.length; ci++) {
            if (!chargeWasmLinkingWork()) break;
            const code = mod.codes[ci]!;
            const fnStart = code.instructionsOffset;
            const fnEnd = Math.max(fnStart + 1, code.bodyOffset + code.bodySize);
            const overlapping = findOverlappingNonDataRanges(rangeIndex, fnStart, fnEnd, wasmWorkBudget);
            if (overlapping === null) {
              wasmLinkingBudgetExhausted = true;
              graphBudgetExceeded = true;
              graphBudgetMessage = wasmLinkingBudgetMessage();
              break;
            }
            if (overlapping.length > 0) {
              funcToRanges.set(code.funcIndex, overlapping);
              // Link the function's head range to every subsequent range spanned by the same body.
              const headRange = overlapping[0]!;
              for (let oi = 1; oi < overlapping.length; oi++) {
                pushEdge(headRange, overlapping[oi]!, "call");
                if (graphBudgetExceeded) break;
              }
            }
          }
        }

        // Only ACTIVE element segments populate tables at instantiation time. Passive and
        // declarative segments never populate tables directly (passive segments require
        // `table.init`, which is treated fail-closed below).
        const tableTargets = new Map<number, Set<number>>();
        const unknownTables = new Set<number>();
        let allTablesDynamicallyMutated = false;
        let totalCollectedTargets = 0;
        for (let ti = 0; ti < importedTableCount; ti++) {
          unknownTables.add(ti);
        }
        for (let ei = 0; ei < mod.elements.length; ei++) {
          if (graphBudgetExceeded) break;
          const el = mod.elements[ei]!;
          if (el.mode !== "active") continue;
          const tIdx = el.tableIndex ?? 0;
          let set = tableTargets.get(tIdx);
          if (set === undefined) {
            set = new Set<number>();
            tableTargets.set(tIdx, set);
          }
          if (el.funcIndices !== null) {
            for (let k = 0; k < el.funcIndices.length; k++) {
              const fnIdx = el.funcIndices[k]!;
              if (!set.has(fnIdx)) {
                totalCollectedTargets += 1;
                if (totalCollectedTargets > maxTableTargets) {
                  graphBudgetExceeded = true;
                  graphBudgetMessage = `checked-linking active table targets exceeded budget (${String(maxTableTargets)})`;
                  break;
                }
                set.add(fnIdx);
              }
            }
          }
          if (graphBudgetExceeded) break;
          if (el.initExprs !== null) {
            for (let k = 0; k < el.initExprs.length; k++) {
              const expr = el.initExprs[k]!;
              let sawFuncRef = false;
              let sawOnlyNullOrFunc = true;
              for (let ii = 0; ii < expr.length; ii++) {
                const insn = expr[ii]!;
                if (insn.mnemonic === "ref.func" && insn.imm.kind === "u32") {
                  if (!set.has(insn.imm.value)) {
                    totalCollectedTargets += 1;
                    if (totalCollectedTargets > maxTableTargets) {
                      graphBudgetExceeded = true;
                      graphBudgetMessage = `checked-linking active table targets exceeded budget (${String(maxTableTargets)})`;
                      break;
                    }
                    set.add(insn.imm.value);
                  }
                  sawFuncRef = true;
                } else if (insn.mnemonic === "end" || insn.mnemonic === "ref.null") {
                  // static null or terminator
                } else {
                  sawOnlyNullOrFunc = false;
                }
              }
              if (graphBudgetExceeded) break;
              if (!sawOnlyNullOrFunc) {
                unknownTables.add(tIdx);
              }
            }
          }
        }

        // First scan for dynamic table mutations (`table.init`, `table.set`, `table.grow`,
        // `table.copy`, `table.fill`): any mutated table is treated fail-closed for `call_indirect`.
        for (let ci = 0; ci < mod.codes.length; ci++) {
          if (graphBudgetExceeded || !chargeWasmLinkingWork()) break;
          const code = mod.codes[ci]!;
          for (let ii = 0; ii < code.insns.length; ii++) {
            if (!chargeWasmLinkingWork()) break;
            const m = code.insns[ii]!.mnemonic;
            if (
              m === "table.init" ||
              m === "table.set" ||
              m === "table.grow" ||
              m === "table.copy" ||
              m === "table.fill"
            ) {
              allTablesDynamicallyMutated = true;
              break;
            }
          }
          if (allTablesDynamicallyMutated || graphBudgetExceeded) break;
        }

        // Extract every cross-range direct (`call`/`return_call`) and indirect
        // (`call_indirect`/`return_call_indirect`) edge, filtering indirect targets by structural
        // Wasm function signature equality (`typeIndex`) and deduplicating per
        // `(fromRange, tableIndex, typeIndex, edgeKind)`.
        const funcTypesEqual = (aIdx: number, bIdx: number): boolean => {
          if (aIdx === bIdx) return true;
          const a = mod.types[aIdx];
          const b = mod.types[bIdx];
          if (a === undefined || b === undefined) return false;
          if (a.params.length !== b.params.length || a.results.length !== b.results.length) return false;
          for (let i = 0; i < a.params.length; i++) {
            if (a.params[i] !== b.params[i]) return false;
          }
          for (let i = 0; i < a.results.length; i++) {
            if (a.results[i] !== b.results[i]) return false;
          }
          return true;
        };
        const expandedIndirectKeys = new Set<string>();
        const escapingFuncRefs = new Set<number>();
        const readFuncrefGlobals = new Set<number>();
        const readFuncrefTables = new Set<number>();
        for (let ci = 0; ci < mod.codes.length; ci++) {
          if (graphBudgetExceeded || !chargeWasmLinkingWork()) break;
          const code = mod.codes[ci]!;
          const fromRanges = funcToRanges.get(code.funcIndex);
          const fromHead = fromRanges !== undefined && fromRanges.length > 0 ? fromRanges[0]! : null;
          for (let ii = 0; ii < code.insns.length; ii++) {
            if (graphBudgetExceeded || !chargeWasmLinkingWork()) break;
            const insn = code.insns[ii]!;
            if (insn.mnemonic === "ref.func" && insn.imm.kind === "u32") {
              if (insn.imm.value >= importedFuncCount) {
                escapingFuncRefs.add(insn.imm.value);
              }
              continue;
            }
            if (insn.mnemonic === "global.get" && insn.imm.kind === "u32") {
              const gIdx = insn.imm.value;
              const gType =
                gIdx < importedGlobalCount
                  ? importedGlobalTypes[gIdx]
                  : mod.globals[gIdx - importedGlobalCount]?.globalType.valType;
              if (gType === "funcref") {
                readFuncrefGlobals.add(gIdx);
              }
              continue;
            }
            if (insn.mnemonic === "table.get" && insn.imm.kind === "u32") {
              const tIdx = insn.imm.value;
              if (tableElemTypeAt(tIdx) === "funcref") {
                readFuncrefTables.add(tIdx);
              }
              continue;
            }
            if (fromHead === null) continue;
            if ((insn.mnemonic === "call" || insn.mnemonic === "return_call") && insn.imm.kind === "u32") {
              const calleeIdx = insn.imm.value;
              if (calleeIdx < importedFuncCount) continue;
              const edgeKind: "call" | "tail_call" = insn.mnemonic === "return_call" ? "tail_call" : "call";
              const toRanges = funcToRanges.get(calleeIdx);
              if (toRanges === undefined || toRanges.length === 0) {
                pushExtractionViolation(
                  "dangling-call-target",
                  fromHead,
                  `${edgeKind} from '${fromHead}' targets unmapped Wasm function #${String(calleeIdx)}`,
                );
              } else {
                const toHead = toRanges[0]!;
                if (toHead !== fromHead) {
                  pushEdge(fromHead, toHead, edgeKind);
                }
              }
            } else if (
              (insn.mnemonic === "call_indirect" || insn.mnemonic === "return_call_indirect") &&
              insn.imm.kind === "call_indirect"
            ) {
              const tIdx = insn.imm.tableIndex;
              const expectedTypeIdx = insn.imm.typeIndex;
              const edgeKind: "call" | "tail_call" = insn.mnemonic === "return_call_indirect" ? "tail_call" : "call";
              const indKey = `${fromHead}:${String(tIdx)}:${String(expectedTypeIdx)}:${edgeKind}`;
              if (expandedIndirectKeys.has(indKey)) continue;
              expandedIndirectKeys.add(indKey);
              const candidates = tableTargets.get(tIdx);
              if (
                allTablesDynamicallyMutated ||
                unknownTables.has(tIdx) ||
                mod.types[expectedTypeIdx] === undefined ||
                candidates === undefined ||
                candidates.size === 0
              ) {
                pushExtractionViolation(
                  "dangling-call-target",
                  fromHead,
                  `${edgeKind} from '${fromHead}' has unresolvable indirect target on table #${String(tIdx)}`,
                );
              } else {
                for (const calleeIdx of candidates) {
                  if (graphBudgetExceeded) break;
                  if (calleeIdx < importedFuncCount) continue;
                  const localIdx = calleeIdx - importedFuncCount;
                  const calleeTypeIdx = mod.functions[localIdx];
                  if (calleeTypeIdx === undefined || !funcTypesEqual(expectedTypeIdx, calleeTypeIdx)) {
                    continue; // Wasm runtime traps on signature mismatch; impossible indirect edge
                  }
                  const toRanges = funcToRanges.get(calleeIdx);
                  if (toRanges === undefined || toRanges.length === 0) {
                    pushExtractionViolation(
                      "dangling-call-target",
                      fromHead,
                      `${edgeKind} from '${fromHead}' targets unmapped Wasm function #${String(calleeIdx)}`,
                    );
                  } else {
                    const toHead = toRanges[0]!;
                    if (toHead !== fromHead) {
                      pushEdge(fromHead, toHead, edgeKind);
                    }
                  }
                }
              }
            }
          }
        }

        // Resolve actual Wasm entry range(s) from `start`, all exported functions, all defined
        // functions reachable through exported Wasm tables (`exp.kind === "table"`, expanded at
        // most once per unique table index and charged to the target budget), and all defined
        // functions exposed via exported `funcref` globals (`exp.kind === "global"`).
        const entryFuncIndices: number[] = [];
        const seenEntryFuncs = new Set<number>();
        const expandedExportedTables = new Set<number>();
        const expandedExportedGlobals = new Set<number>();
        let exportedEntrySteps = 0;
        let unresolvableExportedTable: number | null = null;
        let unresolvableExportedGlobal: number | null = null;
        if (mod.start !== null && mod.start >= importedFuncCount) {
          seenEntryFuncs.add(mod.start);
          entryFuncIndices.push(mod.start);
        }
        for (let ei = 0; ei < mod.exports.length; ei++) {
          if (graphBudgetExceeded) break;
          const exp = mod.exports[ei]!;
          if (exp.kind === "func" && exp.index >= importedFuncCount && !seenEntryFuncs.has(exp.index)) {
            seenEntryFuncs.add(exp.index);
            entryFuncIndices.push(exp.index);
          } else if (exp.kind === "table") {
            const tIdx = exp.index;
            if (expandedExportedTables.has(tIdx)) continue;
            expandedExportedTables.add(tIdx);
            if (allTablesDynamicallyMutated || unknownTables.has(tIdx)) {
              unresolvableExportedTable = tIdx;
              break;
            }
            const tTargets = tableTargets.get(tIdx);
            if (tTargets !== undefined) {
              for (const fnIdx of tTargets) {
                exportedEntrySteps += 1;
                if (exportedEntrySteps > maxTableTargets) {
                  graphBudgetExceeded = true;
                  graphBudgetMessage = `checked-linking exported table targets exceeded budget (${String(maxTableTargets)})`;
                  break;
                }
                if (fnIdx >= importedFuncCount && !seenEntryFuncs.has(fnIdx)) {
                  seenEntryFuncs.add(fnIdx);
                  entryFuncIndices.push(fnIdx);
                }
              }
            }
          } else if (exp.kind === "global") {
            const gIdx = exp.index;
            if (expandedExportedGlobals.has(gIdx)) continue;
            expandedExportedGlobals.add(gIdx);
            if (gIdx < importedGlobalCount) {
              if (importedGlobalTypes[gIdx] === "funcref") {
                unresolvableExportedGlobal = gIdx;
                break;
              }
              continue;
            }
            const g = mod.globals[gIdx - importedGlobalCount];
            if (g === undefined) {
              unresolvableExportedGlobal = gIdx;
              break;
            }
            if (g.globalType.valType === "funcref") {
              if (g.globalType.mutable) {
                unresolvableExportedGlobal = gIdx;
                break;
              }
              for (let ii = 0; ii < g.init.length; ii++) {
                const insn = g.init[ii]!;
                if (insn.mnemonic === "ref.func" && insn.imm.kind === "u32") {
                  const fnIdx = insn.imm.value;
                  if (fnIdx >= importedFuncCount && !seenEntryFuncs.has(fnIdx)) {
                    seenEntryFuncs.add(fnIdx);
                    entryFuncIndices.push(fnIdx);
                  }
                } else if (insn.mnemonic === "ref.null" || insn.mnemonic === "end") {
                  // static null or terminator
                } else {
                  unresolvableExportedGlobal = gIdx;
                  break;
                }
              }
              if (unresolvableExportedGlobal !== null) break;
            }
          }
        }
        // Also include any defined function that can escape as a `funcref` result or callback
        // via `ref.func`, `global.get` of a `funcref` global, or `table.get` of a `funcref` table.
        if (!graphBudgetExceeded && unresolvableExportedTable === null && unresolvableExportedGlobal === null) {
          for (const fnIdx of escapingFuncRefs) {
            if (!chargeWasmLinkingWork()) break;
            exportedEntrySteps += 1;
            if (exportedEntrySteps > maxTableTargets) {
              graphBudgetExceeded = true;
              graphBudgetMessage = `checked-linking escaping funcref targets exceeded budget (${String(maxTableTargets)})`;
              break;
            }
            if (fnIdx >= importedFuncCount && !seenEntryFuncs.has(fnIdx)) {
              seenEntryFuncs.add(fnIdx);
              entryFuncIndices.push(fnIdx);
            }
          }
        }
        if (!graphBudgetExceeded && unresolvableExportedTable === null && unresolvableExportedGlobal === null) {
          for (const gIdx of readFuncrefGlobals) {
            if (!chargeWasmLinkingWork()) break;
            if (gIdx < importedGlobalCount) continue; // host-provided funcref
            const g = mod.globals[gIdx - importedGlobalCount];
            if (g === undefined) {
              unresolvableExportedGlobal = gIdx;
              break;
            }
            for (let ii = 0; ii < g.init.length; ii++) {
              if (!chargeWasmLinkingWork()) break;
              const insn = g.init[ii]!;
              if (insn.mnemonic === "ref.func" && insn.imm.kind === "u32") {
                const fnIdx = insn.imm.value;
                if (fnIdx >= importedFuncCount && !seenEntryFuncs.has(fnIdx)) {
                  seenEntryFuncs.add(fnIdx);
                  entryFuncIndices.push(fnIdx);
                }
              } else if (insn.mnemonic === "ref.null" || insn.mnemonic === "end") {
                // static null or terminator
              } else {
                unresolvableExportedGlobal = gIdx;
                break;
              }
            }
            if (unresolvableExportedGlobal !== null || graphBudgetExceeded) break;
          }
        }
        if (!graphBudgetExceeded && unresolvableExportedTable === null && unresolvableExportedGlobal === null) {
          for (const tIdx of readFuncrefTables) {
            if (!chargeWasmLinkingWork()) break;
            if (expandedExportedTables.has(tIdx)) continue;
            expandedExportedTables.add(tIdx);
            if (allTablesDynamicallyMutated || unknownTables.has(tIdx)) {
              unresolvableExportedTable = tIdx;
              break;
            }
            const tTargets = tableTargets.get(tIdx);
            if (tTargets !== undefined) {
              for (const fnIdx of tTargets) {
                if (!chargeWasmLinkingWork()) break;
                exportedEntrySteps += 1;
                if (exportedEntrySteps > maxTableTargets) {
                  graphBudgetExceeded = true;
                  graphBudgetMessage = `checked-linking table.get funcref targets exceeded budget (${String(maxTableTargets)})`;
                  break;
                }
                if (fnIdx >= importedFuncCount && !seenEntryFuncs.has(fnIdx)) {
                  seenEntryFuncs.add(fnIdx);
                  entryFuncIndices.push(fnIdx);
                }
              }
            }
            if (graphBudgetExceeded) break;
          }
        }
        const entryRanges: string[] = [];
        let unmappedEntryFunc: number | null = null;
        if (unresolvableExportedTable === null && unresolvableExportedGlobal === null) {
          for (let i = 0; i < entryFuncIndices.length; i++) {
            const fnIdx = entryFuncIndices[i]!;
            const rids = funcToRanges.get(fnIdx);
            if (rids === undefined || rids.length === 0) {
              unmappedEntryFunc = fnIdx;
              break;
            }
            const headRid = rids[0]!;
            if (entryRanges.indexOf(headRid) < 0) {
              entryRanges.push(headRid);
            }
          }
        }
        if (unresolvableExportedTable !== null) {
          pushExtractionViolation(
            "missing-entry-range",
            "",
            `exported Wasm table #${String(unresolvableExportedTable)} has unresolvable target set`,
          );
        } else if (unresolvableExportedGlobal !== null) {
          pushExtractionViolation(
            "missing-entry-range",
            "",
            `exported Wasm funcref global #${String(unresolvableExportedGlobal)} has unresolvable initializer`,
          );
        } else if (unmappedEntryFunc !== null) {
          pushExtractionViolation(
            "missing-entry-range",
            "",
            `exported/entry Wasm function #${String(unmappedEntryFunc)} is not covered by any project range`,
          );
        } else if (entryRanges.length === 1) {
          resolvedEntryRangeId = entryRanges[0]!;
        } else if (entryRanges.length > 1) {
          resolvedEntryRangeIds = entryRanges;
          resolvedEntryRangeId = entryRanges[0]!;
        } else if (mod.codes.length > 0) {
          const firstRids = funcToRanges.get(mod.codes[0]!.funcIndex);
          if (firstRids !== undefined && firstRids.length > 0) {
            resolvedEntryRangeId = firstRids[0]!;
          } else {
            pushExtractionViolation(
              "missing-entry-range",
              "",
              `initial Wasm function #${String(mod.codes[0]!.funcIndex)} is not covered by any project range`,
            );
          }
        } else {
          pushExtractionViolation("missing-entry-range", "", "Wasm module defines no functions for checked linking");
        }
      }
    } else {
      const arch = archById(project.file.target) ?? DEFAULT_ARCH;
      type RangeAddrInfo = {
        readonly range_id: string;
        readonly kind: string;
        readonly va: number;
        readonly file_offset: number;
        readonly used_length: number;
        readonly capacity: number;
      };
      const rangeInfos: RangeAddrInfo[] = [];
      for (let i = 0; i < project.file.ranges.length; i++) {
        const r = project.file.ranges[i]!;
        if (r.kind === "data") continue;
        const va =
          elfResult !== null && elfResult.elf.segments.length > 0
            ? codeVaForRange(elfResult.elf.segments, r.file_offset, r.used_length)
            : r.file_offset;
        if (va === null) {
          pushExtractionViolation(
            "dangling-call-target",
            r.range_id,
            `range '${r.range_id}' has no mappable executable virtual address`,
          );
          continue;
        }
        rangeInfos.push({
          range_id: r.range_id,
          kind: r.kind ?? "authored",
          va,
          file_offset: r.file_offset,
          used_length: r.used_length,
          capacity: r.capacity,
        });
      }
      const findRangeAtVa = (va: number): RangeAddrInfo | null => {
        for (let i = 0; i < rangeInfos.length; i++) {
          const ri = rangeInfos[i]!;
          if (va >= ri.va && va < ri.va + ri.capacity) {
            return ri;
          }
        }
        return null;
      };

      // Resolve actual entry range from ELF e_entry (or startup envelope handoff call).
      if (elfResult !== null && elfResult.elf.segments.length > 0) {
        const directEntry = findRangeAtVa(elfResult.elf.entry);
        if (directEntry !== null) {
          resolvedEntryRangeId = directEntry.range_id;
        } else if (
          elfResult.elf.envelope.bytes > 0 &&
          elfResult.elf.entry >= elfResult.elf.envelope.vaddr &&
          elfResult.elf.entry < elfResult.elf.envelope.vaddr + elfResult.elf.envelope.bytes &&
          elfResult.elf.envelope.file_offset >= 0 &&
          elfResult.elf.envelope.file_offset + elfResult.elf.envelope.bytes <= project.app.length
        ) {
          const envBytes: number[] = [];
          for (let b = 0; b < elfResult.elf.envelope.bytes; b++) {
            envBytes.push(project.app[elfResult.elf.envelope.file_offset + b]!);
          }
          const envDec = decodeSpanMemoized(decodeMemo, arch, elfResult.elf.envelope.file_offset, envBytes);
          if (envDec.ok) {
            for (let k = 0; k < envDec.insns.length; k++) {
              const insn = envDec.insns[k]!;
              if ((insn.branchKind === "call" || insn.branchKind === "jmp") && insn.branchTarget !== null) {
                const targetVa = elfResult.elf.envelope.vaddr + insn.branchTarget;
                const hit = findRangeAtVa(targetVa);
                if (hit !== null) {
                  resolvedEntryRangeId = hit.range_id;
                  break;
                }
              }
            }
          }
        }
      }

      // Extract cross-range call & tail-call edges across every executable range (fail closed on decode/indirect failure).
      for (let i = 0; i < rangeInfos.length; i++) {
        const src = rangeInfos[i]!;
        if (src.used_length <= 0 || src.file_offset < 0 || src.file_offset + src.used_length > project.app.length) {
          pushExtractionViolation(
            "dangling-call-target",
            src.range_id,
            `range '${src.range_id}' has out-of-bounds image slice`,
          );
          continue;
        }
        const bytes: number[] = [];
        for (let b = 0; b < src.used_length; b++) {
          bytes.push(project.app[src.file_offset + b]!);
        }
        const dec = decodeSpanMemoized(decodeMemo, arch, src.file_offset, bytes);
        if (!dec.ok) {
          pushExtractionViolation(
            "dangling-call-target",
            src.range_id,
            `range '${src.range_id}' failed instruction decode during checked linking`,
          );
          continue;
        }
        for (let k = 0; k < dec.insns.length; k++) {
          const insn = dec.insns[k]!;
          if (insn.opClass === "call_indirect") {
            pushExtractionViolation(
              "dangling-call-target",
              src.range_id,
              `range '${src.range_id}' contains unresolvable indirect call at +0x${insn.offset.toString(16)}`,
            );
            continue;
          }
          if (
            (insn.branchKind === "call" || insn.branchKind === "jmp" || insn.branchKind === "jcc") &&
            insn.branchTarget !== null
          ) {
            const targetVa = src.va + insn.branchTarget;
            if (targetVa >= src.va && targetVa < src.va + src.used_length) {
              continue; // intra-range control flow
            }
            const dst = findRangeAtVa(targetVa);
            const edgeKind: "call" | "tail_call" = insn.branchKind === "call" ? "call" : "tail_call";
            if (dst === null) {
              pushExtractionViolation(
                "dangling-call-target",
                src.range_id,
                `${edgeKind} from '${src.range_id}' targets unmapped virtual address 0x${targetVa.toString(16)}`,
              );
            } else {
              const srcWitnesses = rangeRecursionWitnesses.get(src.range_id);
              let matchedWitness: ProvedRecursionEdgeWitness | undefined = undefined;
              if (srcWitnesses !== undefined) {
                for (let wi = 0; wi < srcWitnesses.length; wi++) {
                  const w = srcWitnesses[wi]!;
                  if (w.targetRangeId === dst.range_id && w.kind === edgeKind) {
                    matchedWitness = w;
                    break;
                  }
                }
              }
              pushEdge(src.range_id, dst.range_id, edgeKind, matchedWitness);
            }
          }
        }
      }
    }

    const fallbackEntry = rangeSummaries.find((r) => r.kind === "authored") ?? rangeSummaries[0]!;
    const requireExplicitEntry =
      isWasmTarget(project.file.target) || (elfResult !== null && elfResult.elf.segments.length > 0);
    let finalEntryIds: readonly string[];
    if (resolvedEntryRangeIds !== null) {
      finalEntryIds = resolvedEntryRangeIds;
    } else if (resolvedEntryRangeId !== null) {
      finalEntryIds = [resolvedEntryRangeId];
    } else if (!requireExplicitEntry) {
      finalEntryIds = [fallbackEntry.range_id];
    } else {
      finalEntryIds = [];
      if (!extractionViolations.some((v) => v.code === "missing-entry-range")) {
        pushExtractionViolation(
          "missing-entry-range",
          "",
          elfResult !== null
            ? `ELF entry point 0x${elfResult.elf.entry.toString(16)} is not covered by any project range`
            : "image entry point is not covered by any project range",
        );
      }
    }
    const entryRangeId = finalEntryIds.length > 0 ? finalEntryIds[0]! : "";
    if (wasmLinkingBudgetExhausted) {
      return withProvedFields({
        ok: false,
        code: "wasm-verify-budget",
        message: graphBudgetMessage,
        project: project.dir,
        target: project.file.target,
        abi: project.file.abi,
        elf: elfResult,
        derived_syscalls: derivedSyscalls,
        ranges: rangeSummaries,
        cached_ranges: cachedCount,
        verified_ranges: verifiedCount,
        waived_ranges: waivedRangesCount,
        audit,
        lint: lintSummary,
      });
    }
    if (graphBudgetExceeded) {
      checkedLinking = {
        ok: false,
        violations: [
          {
            code: "linking-budget-exceeded",
            range_id: entryRangeId,
            message: graphBudgetMessage,
          },
        ],
        effective_image_axes: [],
        invalidated_axes: ALL_LINKING_AXES.slice(),
        per_range_effective_axes: {},
        sccs: [],
        per_range_worst_case_stack_bytes: {},
        worst_case_stack_bytes: null,
      };
    } else {
      checkedLinking = evaluateCheckedImageLinking({
        entry_range_id: entryRangeId,
        entry_range_ids: finalEntryIds,
        root_abi: project.file.abi,
        ranges: linkedRanges,
        edges,
        extraction_violations: extractionViolations,
        max_edges: maxGraphEdges,
        ...(options.maxLinkingStackBytes !== undefined ? { max_stack_bytes: options.maxLinkingStackBytes } : {}),
      });
    }
    if (options.requireCheckedLinking === true && !checkedLinking.ok) {
      const firstV = checkedLinking.violations[0];
      const topCode =
        firstV !== undefined && firstV.code === "linking-budget-exceeded"
          ? "linking-budget-exceeded"
          : "checked-linking-failed";
      return withProvedFields({
        ok: false,
        code: topCode,
        message: firstV !== undefined ? `${firstV.code}: ${firstV.message}` : "whole-image checked linking failed",
        project: project.dir,
        target: project.file.target,
        abi: project.file.abi,
        elf: elfResult,
        derived_syscalls: derivedSyscalls,
        ranges: rangeSummaries,
        cached_ranges: cachedCount,
        verified_ranges: verifiedCount,
        waived_ranges: waivedRangesCount,
        checked_linking: checkedLinking,
        audit,
        lint: lintSummary,
      });
    }
  }

  return withProvedFields({
    ok: true,
    code: hasWaivers ? "verified-with-waivers" : "verified",
    verdict: hasWaivers ? "verified_with_waivers" : "verified",
    message:
      (hasWaivers ? "project verified with waivers (" : "project verified (") +
      String(verifiedCount) + " verified, " +
      String(cachedCount) + " cached, " + String(audit.total_exceptions) + " exception(s))",
    project: project.dir,
    target: project.file.target,
    abi: project.file.abi,
    elf: elfResult,
    derived_syscalls: derivedSyscalls,
    ranges: rangeSummaries,
    cached_ranges: cachedCount,
    verified_ranges: verifiedCount,
    waived_ranges: waivedRangesCount,
    checked_linking: checkedLinking,
    audit,
    lint: lintSummary,
  });
}
