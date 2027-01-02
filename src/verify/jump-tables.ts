/**
 * Fail-closed constant jump-table certification.
 *
 * An indirect jump (`jmp reg64` or `jmp qword ptr [base + index*8 + disp]`) is accepted
 * only when it is backed by a constant table stored strictly inside a read-only (`PF_R`,
 * non-writable) region, its dispatch sequence (`lea base, [rip+disp]` -> table load ->
 * optional `add` -> `jmp`) is straight-line and unbypassed, every table entry 0..maxIndex
 * resolves to a decoded instruction boundary inside the same routine, and the full
 * dataflow analysis proves `0 <= index <= maxIndex` on every path reaching the load.
 *
 * Anything outside those invariants fails closed.
 */
import type { ArchDescriptor } from "../arch/descriptor.ts";
import { archNormalizeReg } from "../arch/descriptor.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import type { Cfg, Violation } from "./cfg.ts";
import { dominates } from "./cfg.ts";
import type { FlowState, RegVal } from "./domain.ts";
import { isInt, isPtr, regIndex } from "./domain.ts";
import type { SegmentFacts } from "./elf.ts";

export const MAX_JUMP_TABLE_ENTRIES = 8192;
const MAX_BOUND_SCAN_STEPS = 64;
const MAX_BASE_COPY_HOPS = 8;
const MAX_FLAG_SCAN_STEPS = 8;

export type RoDataRegion = {
  /** Base virtual address of this read-only constant region. */
  va: number;
  /** Immutable bytes starting at `va`. */
  bytes: readonly number[] | Uint8Array;
  /** Optional explicit base alignment guarantee (defaults to `gcd(4096, va)` when page-fixed). */
  align?: number;
};

export type RoDataSpan = {
  /** Base virtual address of this read-only constant span. */
  va: number;
  /** Length in bytes of this read-only constant span. */
  byteLength: number;
};

export type RoDataSpanContext = {
  /** Virtual address of byte offset 0 of the routine being verified. */
  codeVa: number;
  /** Read-only (non-writable) constant data spans available to the routine. */
  roSpans: readonly RoDataSpan[];
};

export type JumpTableContext = {
  /** Virtual address of byte offset 0 of the routine being verified. */
  codeVa: number;
  /** Read-only (non-writable) constant data regions available to the routine. */
  roRegions: readonly RoDataRegion[];
  /** True when the containing ELF image is static PIE (`ET_DYN`), where ASLR adds a load bias. */
  isPie?: boolean;
  /** When false, `codeVa`/`roRegions[].va` are synthetic relative VAs so alignment uses `reg.align`, not `gcd(4096, va)`. Defaults to true. */
  isPageFixedVa?: boolean;
};

export type JumpTableEncoding = "rel32s" | "rel32u" | "rel16u" | "rel8u" | "abs64";

export type CertifiedJumpTable = {
  leaIndex: number;
  baseDefIndex: number;
  loadIndex: number;
  loadOffset: number;
  addIndex: number | null;
  jmpIndex: number;
  jmpOffset: number;
  indexReg: string;
  baseReg: string;
  tableBaseReg: string;
  baseLeaIndex: number | null;
  offShift: 0 | 2;
  maxIndex: number;
  tableVa: number;
  tableBaseVa: number;
  roRegionIndex: number;
  tableBaseOffset: number;
  entryCount: number;
  entrySize: number;
  encoding: JumpTableEncoding;
  targetOffsets: number[];
  targetIndices: number[];
};

export type JumpTableDiscoveryResult =
  | {
      ok: true;
      tables: CertifiedJumpTable[];
      targetsByJmpIndex: Map<number, number[]>;
      certifiedLoadOffsets: Set<number>;
    }
  | { ok: false; violation: Violation };

function bad(code: string, insn: DecodedInsn, invariant: string, message: string): Violation {
  return {
    ok: false,
    code,
    offset: insn.offset,
    bytesHex: insn.bytesHex,
    violatedInvariant: invariant,
    message,
  };
}

/**
 * Extracts read-only, non-writable `PT_LOAD` segments from a verified ELF image for use
 * as constant jump-table backing regions.
 */
export function extractElfRoRegions(
  elfBytes: readonly number[] | Uint8Array,
  segments: readonly SegmentFacts[],
): RoDataRegion[] {
  const regions: RoDataRegion[] = [];
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i] as SegmentFacts;
    // PT_LOAD = 1, PF_R = 4, PF_W = 2, PF_X = 1. Must be readable, non-writable, and non-executable.
    if (seg.type !== 1) continue;
    if ((seg.flags & 4) === 0 || (seg.flags & 2) !== 0 || (seg.flags & 1) !== 0) continue;
    if (seg.file_size <= 0) continue;
    const end = seg.file_offset + seg.file_size;
    if (seg.file_offset < 0 || end > elfBytes.length) continue;
    const slice: number[] = [];
    for (let k = seg.file_offset; k < end; k++) {
      slice.push(elfBytes[k] as number);
    }
    regions.push({ va: seg.vaddr, bytes: slice });
  }
  return regions;
}

/**
 * Computes the virtual address of a code range at `fileOffset` inside an ELF's `PT_LOAD`
 * segments, or `null` when no loadable segment covers `[fileOffset, fileOffset + length)`.
 */
export function codeVaForRange(
  segments: readonly SegmentFacts[],
  fileOffset: number,
  length: number,
): number | null {
  for (let i = 0; i < segments.length; i++) {
    const seg = segments[i] as SegmentFacts;
    if (seg.type !== 1) continue;
    if (fileOffset >= seg.file_offset && fileOffset + length <= seg.file_offset + seg.file_size) {
      return seg.vaddr + (fileOffset - seg.file_offset);
    }
  }
  return null;
}

function readRoBytes(
  roRegions: readonly RoDataRegion[],
  va: number,
  byteLength: number,
): { regionIndex: number; region: RoDataRegion; start: number } | null {
  if (!Number.isSafeInteger(va) || byteLength <= 0) return null;
  for (let i = 0; i < roRegions.length; i++) {
    const r = roRegions[i] as RoDataRegion;
    if (va >= r.va && va + byteLength <= r.va + r.bytes.length) {
      return { regionIndex: i, region: r, start: va - r.va };
    }
  }
  return null;
}

function readU8(bytes: readonly number[] | Uint8Array, at: number): number {
  return bytes[at] as number;
}

function readU16LE(bytes: readonly number[] | Uint8Array, at: number): number {
  return (bytes[at] as number) | ((bytes[at + 1] as number) << 8);
}

function readU32LE(bytes: readonly number[] | Uint8Array, at: number): number {
  return (
    ((bytes[at] as number) |
      ((bytes[at + 1] as number) << 8) |
      ((bytes[at + 2] as number) << 16) |
      ((bytes[at + 3] as number) << 24)) >>>
    0
  );
}

function readI32LE(bytes: readonly number[] | Uint8Array, at: number): number {
  return (
    (bytes[at] as number) |
    ((bytes[at + 1] as number) << 8) |
    ((bytes[at + 2] as number) << 16) |
    ((bytes[at + 3] as number) << 24)
  );
}

function readU64LE(bytes: readonly number[] | Uint8Array, at: number): number | null {
  const lo = readU32LE(bytes, at);
  const hi = readU32LE(bytes, at + 4);
  if (hi > 0x001fffff) return null;
  return hi * 4294967296 + lo;
}

function writesReg(arch: ArchDescriptor, insn: DecodedInsn, reg: string): boolean {
  for (let i = 0; i < insn.writesRegs.length; i++) {
    if (archNormalizeReg(arch, insn.writesRegs[i] as string) === reg) return true;
  }
  return false;
}

function isFull64Def(insn: DecodedInsn): boolean {
  return insn.opWidth === 64 && insn.dstSubReg === "full64";
}

function isFullZeroExtDef(insn: DecodedInsn): boolean {
  return (
    (insn.opWidth === 64 && insn.dstSubReg === "full64") ||
    (insn.opWidth === 32 && insn.dstSubReg === "low32")
  );
}

function isSimpleRegCopy(arch: ArchDescriptor, insn: DecodedInsn, dst: string): string | null {
  if (
    (insn.opName === "mov" || insn.opName === "movzx" || (arch.id === "linux-aarch64" && insn.opName === "uxtb")) &&
    insn.memAccess.length === 0 &&
    insn.dstReg !== null &&
    insn.srcReg !== null &&
    isFullZeroExtDef(insn) &&
    archNormalizeReg(arch, insn.dstReg) === dst
  ) {
    if (insn.opName === "mov" && insn.srcSubReg !== insn.dstSubReg) {
      return null;
    }
    return archNormalizeReg(arch, insn.srcReg);
  }
  return null;
}

function matchCmpImm(arch: ArchDescriptor, insn: DecodedInsn, reg: string): number | null {
  const cmpReg = arch.id === "linux-aarch64" ? insn.srcReg : insn.dstReg;
  const cmpFullOrLow32 =
    arch.id === "linux-aarch64"
      ? (insn.opWidth === 64 && insn.srcSubReg === "full64") || (insn.opWidth === 32 && insn.srcSubReg === "low32")
      : isFullZeroExtDef(insn);
  if (
    insn.opName === "cmp" &&
    cmpReg !== null &&
    (arch.id === "linux-aarch64" ? insn.srcReg2 === null : insn.srcReg === null) &&
    insn.memAccess.length === 0 &&
    insn.immediate !== null &&
    cmpFullOrLow32 &&
    archNormalizeReg(arch, cmpReg) === reg
  ) {
    const imm = insn.immediateU32 !== null ? insn.immediateU32 : insn.immediate;
    if (imm >= 0) return imm;
  }
  return null;
}

function findFlagSettingCmpBackwards(
  arch: ArchDescriptor,
  insns: readonly DecodedInsn[],
  jccPos: number,
  reg: string,
): number | null {
  const minScan = Math.max(0, jccPos - MAX_FLAG_SCAN_STEPS);
  for (let p = jccPos - 1; p >= minScan; p--) {
    const prev = insns[p] as DecodedInsn;
    const imm = matchCmpImm(arch, prev, reg);
    if (imm !== null) return imm;
    if (
      prev.flagEffect !== "none" ||
      prev.opClass === "jcc" ||
      prev.opClass === "jmp" ||
      prev.opClass === "jmp_indirect" ||
      prev.opClass === "call" ||
      prev.opClass === "ret" ||
      writesReg(arch, prev, reg)
    ) {
      return null;
    }
  }
  return null;
}

/**
 * Iteratively finds the syntactic upper bound on `indexReg` from the nearest dominating
 * unsigned guard (`cmp idx, K; jae/ja/b.hs/b.hi` fallthrough, `cmp idx, K; jb/jbe/b.lo/b.ls`
 * taken-edge, `and idx, mask`, `shr`/`lsr` right shift, or AArch64 `ubfx`) preceding
 * `loadIndex`. Uses a bounded iterative scan (never recursive) and fails closed if the scan
 * budget is exceeded. The candidate bound is verified against the converged abstract flow
 * state after CFG construction (`verifyJumpTablesPostFlow`), which is the soundness gate.
 */
function findIndexUpperBound(
  arch: ArchDescriptor,
  insns: readonly DecodedInsn[],
  loadIndex: number,
  indexReg: string,
): number | null {
  let tracked = indexReg;
  let shiftDiv = 1;
  let pos = loadIndex - 1;
  let steps = 0;
  let implicitCap: number | null = null;
  let windowFloor = Math.max(0, loadIndex - 16);
  const loadInsn = insns[loadIndex] as DecodedInsn;
  const prefixTracked = new Map<number, { reg: string; shiftDiv: number }>();
  prefixTracked.set(loadInsn.offset, { reg: tracked, shiftDiv });

  const tightenCap = (rawMax: number): number | null => {
    const scaled = Math.floor(rawMax / shiftDiv);
    if (scaled >= 0 && scaled < MAX_JUMP_TABLE_ENTRIES) {
      if (implicitCap === null || scaled < implicitCap) {
        implicitCap = scaled;
      }
      return implicitCap;
    }
    return null;
  };

  while (pos >= windowFloor) {
    steps += 1;
    if (steps > MAX_BOUND_SCAN_STEPS) {
      // Fail closed if the register-copy/guard chain exceeds the fixed scan budget.
      return null;
    }
    const insn = insns[pos] as DecodedInsn;

    // Stop the straight-line prefix at unconditional control-flow barriers; a taken-edge
    // `jb`/`jbe`/`b.lo`/`b.ls` targeting this prefix is checked after the loop.
    if (insn.opClass === "ret" || insn.opClass === "jmp" || insn.opClass === "jmp_indirect") {
      break;
    }

    // Direct unsigned bitmask: `and idx, mask` (x86-64 2-op or AArch64 3-op `and idx, src, #mask`).
    if (
      insn.opName === "and" &&
      insn.dstReg !== null &&
      (arch.id === "linux-aarch64" ? insn.srcReg2 === null : insn.srcReg === null) &&
      insn.memAccess.length === 0 &&
      insn.immediate !== null &&
      isFullZeroExtDef(insn) &&
      archNormalizeReg(arch, insn.dstReg) === tracked
    ) {
      const mask = insn.immediateU32 !== null ? insn.immediateU32 : insn.immediate;
      if (mask >= 0) {
        const capped = tightenCap(mask);
        if (capped !== null) return capped;
      }
      return implicitCap;
    }

    // AArch64 unsigned bitfield extract: `ubfx idx, src, #lsb, #width` bounds result to `0..(2^width - 1)`.
    if (
      arch.id === "linux-aarch64" &&
      insn.opName === "ubfx" &&
      insn.dstReg !== null &&
      insn.srcReg !== null &&
      insn.memAccess.length === 0 &&
      isFullZeroExtDef(insn) &&
      archNormalizeReg(arch, insn.dstReg) === tracked &&
      insn.bitfieldWidth !== undefined &&
      insn.bitfieldWidth >= 1 &&
      insn.bitfieldWidth <= 31
    ) {
      const maxUbfx = Math.pow(2, insn.bitfieldWidth) - 1;
      const capped = tightenCap(maxUbfx);
      if (capped !== null) return capped;
      return implicitCap;
    }

    // Logical right shift by immediate: x86-64 `shr idx, #k` or AArch64 `lsr idx, src, #k`.
    const isX64Shr =
      arch.id === "linux-x86_64" &&
      insn.opName === "shr" &&
      insn.dstReg !== null &&
      insn.srcReg === null &&
      insn.memAccess.length === 0 &&
      insn.immediate !== null &&
      isFullZeroExtDef(insn) &&
      archNormalizeReg(arch, insn.dstReg) === tracked;
    const isArm64Lsr =
      arch.id === "linux-aarch64" &&
      insn.opName === "lsr" &&
      insn.dstReg !== null &&
      insn.srcReg !== null &&
      insn.srcReg2 === null &&
      insn.memAccess.length === 0 &&
      insn.immediate !== null &&
      isFullZeroExtDef(insn) &&
      archNormalizeReg(arch, insn.dstReg) === tracked;
    if (isX64Shr || isArm64Lsr) {
      const w = insn.opWidth === 32 ? 32 : 64;
      const rawK = insn.immediate as number;
      const k = w === 32 ? (rawK & 31) : (rawK & 63);
      if (k > 0) {
        if (w - k <= 31) {
          tightenCap(Math.pow(2, w - k) - 1);
        }
        const factor = Math.pow(2, k);
        if (shiftDiv * factor > 0x100000000) {
          break;
        }
        shiftDiv *= factor;
      }
      if (isArm64Lsr) {
        tracked = archNormalizeReg(arch, insn.srcReg as string);
      }
      prefixTracked.set(insn.offset, { reg: tracked, shiftDiv });
      windowFloor = Math.max(0, pos - 16);
      pos -= 1;
      continue;
    }

    // Fallthrough unsigned range check: `cmp idx, K` followed by `jae`/`ja` (x86-64) or `b.hs`/`b.hi` (AArch64).
    const isUnsignedGe = arch.id === "linux-aarch64" ? insn.condition === "hs" : insn.condition === "ae";
    const isUnsignedGt = arch.id === "linux-aarch64" ? insn.condition === "hi" : insn.condition === "a";
    if (insn.opClass === "jcc" && (isUnsignedGe || isUnsignedGt) && pos > 0) {
      const imm = findFlagSettingCmpBackwards(arch, insns, pos, tracked);
      if (imm !== null) {
        const rawMax = isUnsignedGe ? imm - 1 : imm;
        if (rawMax >= 0) {
          const capped = tightenCap(rawMax);
          if (capped !== null) return capped;
        }
      }
    }

    // Follow a full-width zero-extending register move backwards (`mov eax, edi`, `movzx eax, dil`, `uxtb w0, w1`).
    if (writesReg(arch, insn, tracked)) {
      const src = isSimpleRegCopy(arch, insn, tracked);
      if (src !== null) {
        if ((insn.opName === "movzx" && insn.srcWidth === 8) || (arch.id === "linux-aarch64" && insn.opName === "uxtb")) {
          // Zero-extending byte copy bounds the register to 0..255.
          tightenCap(255);
          windowFloor = Math.max(0, pos - 16);
        }
        tracked = src;
        prefixTracked.set(insn.offset, { reg: tracked, shiftDiv });
        pos -= 1;
        continue;
      }
      break;
    }

    prefixTracked.set(insn.offset, { reg: tracked, shiftDiv });
    pos -= 1;
  }

  // Taken-edge unsigned range check: `cmp idx, K; jb/jbe target` (x86-64) or `b.lo/b.ls target`
  // (AArch64) jumping into the straight-line prefix leading to `loadIndex`.
  let jbBound: number | null = null;
  for (let j = 0; j < insns.length; j++) {
    const br = insns[j] as DecodedInsn;
    if (br.opClass !== "jcc" || br.branchTarget === null) continue;
    const isUnsignedLt = arch.id === "linux-aarch64" ? br.condition === "lo" : br.condition === "b";
    const isUnsignedLe = arch.id === "linux-aarch64" ? br.condition === "ls" : br.condition === "be";
    if (!isUnsignedLt && !isUnsignedLe) continue;
    const entry = prefixTracked.get(br.branchTarget);
    if (entry === undefined) continue;
    const imm = findFlagSettingCmpBackwards(arch, insns, j, entry.reg);
    if (imm === null) continue;
    const rawMax = isUnsignedLt ? imm - 1 : imm;
    if (rawMax < 0) continue;
    const scaled = Math.floor(rawMax / entry.shiftDiv);
    if (scaled >= 0 && scaled < MAX_JUMP_TABLE_ENTRIES) {
      if (jbBound === null || scaled > jbBound) {
        jbBound = scaled;
      }
    }
  }
  if (jbBound !== null) {
    return implicitCap !== null && implicitCap < jbBound ? implicitCap : jbBound;
  }

  return implicitCap;
}

type MatchedDispatch = {
  leaIndex: number;
  baseDefIndex: number;
  loadIndex: number;
  addIndex: number | null;
  baseReg: string;
  tableBaseReg: string;
  baseLeaIndex: number | null;
  offShift: 0 | 2;
  indexReg: string;
  baseVa: number;
  tableBaseVa: number;
  tableVa: number;
  entrySize: number;
  encoding: JumpTableEncoding;
};

/**
 * Computes the AArch64 `adrp` page base `((pc & ~0xfff) + delta)` using safe floating-point
 * integer math (`Math.floor(va / 4096) * 4096`) instead of bitwise `& ~0xfff`, which
 * truncates virtual addresses >= 2 GiB to 32-bit signed integers in JavaScript.
 */
export function arm64AdrpPageVa(insnVa: number, immediate: number): number {
  return Math.floor(insnVa / 4096) * 4096 + immediate;
}

/**
 * True when `insn` is an AArch64 64-bit page-offset `add xBase, xBase, #imm12`
 * (`0 <= imm12 <= 0xfff`, no shift/extend modifier, same base and destination register).
 */
export function isArm64AdrpPageOffsetAdd(
  arch: ArchDescriptor,
  insn: DecodedInsn,
  baseReg: string,
): boolean {
  return (
    insn.opClass === "alu" &&
    insn.opName === "add" &&
    isFull64Def(insn) &&
    insn.dstReg !== null &&
    insn.srcReg !== null &&
    insn.srcReg2 === null &&
    insn.memAccess.length === 0 &&
    insn.operandModifier === false &&
    insn.immediate !== null &&
    insn.immediate >= 0 &&
    insn.immediate <= 0xfff &&
    archNormalizeReg(arch, insn.dstReg) === baseReg &&
    archNormalizeReg(arch, insn.srcReg) === baseReg
  );
}

/**
 * When `insn` is an AArch64 64-bit page-offset `add xDst, xSrc, #imm12`
 * (`0 <= imm12 <= 0xfff`, no shift/extend modifier, `dst === dstReg`), returns normalized `xSrc`.
 */
function matchArm64PageOffsetAdd(
  arch: ArchDescriptor,
  insn: DecodedInsn,
  dstReg: string,
): { srcReg: string; imm12: number } | null {
  if (
    insn.opClass === "alu" &&
    insn.opName === "add" &&
    isFull64Def(insn) &&
    insn.dstReg !== null &&
    insn.srcReg !== null &&
    insn.srcReg2 === null &&
    insn.memAccess.length === 0 &&
    insn.operandModifier === false &&
    insn.immediate !== null &&
    insn.immediate >= 0 &&
    insn.immediate <= 0xfff &&
    archNormalizeReg(arch, insn.dstReg) === dstReg
  ) {
    return { srcReg: archNormalizeReg(arch, insn.srcReg), imm12: insn.immediate };
  }
  return null;
}

export type Arm64RoDataTarget =
  | {
      ok: true;
      regionIndex: number;
      offset: number;
      defOffset: number;
      targetVa: number;
      pairedAddOffset: number | null;
    }
  | {
      ok: false;
      reason: "no-rodata" | "mid-pair-branch" | "outside-rodata" | "invalid-form";
      message: string;
    };

/**
 * Resolves a standalone AArch64 `adr` or `adrp [+ add #imm12]` instruction against verified
 * read-only spans (`ctx.roSpans`, either ELF `PT_LOAD` PF_R regions or a synthesized
 * standalone `contract.rodata` span). For adjacent `adrp + add`, requires single-entry
 * control flow (`cfg.pred[index + 1]` is strictly `[index]`) so no branch can jump onto
 * the `add` bypassing `adrp`. For non-adjacent `adrp` + `add #lo12` or `adrp` + `ldr [r, #lo12]`,
 * binds `r` to the 4 KiB page base (`offset = pageVa - span.va` in `(-4096, 0]` when mid-page);
 * `bounds.ts` still rejects any dereference with `offLo < 0`.
 */
export function findArm64RoDataTargetForSpans(
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  index: number,
  ctx: RoDataSpanContext | null,
  arch: ArchDescriptor,
  extraEntryIndices: ReadonlySet<number> | null = null,
): Arm64RoDataTarget {
  const insn = insns[index] as DecodedInsn;
  if (
    insn.opClass !== "adr" ||
    (insn.opName !== "adr" && insn.opName !== "adrp") ||
    insn.dstReg === null ||
    insn.dstReg === "x18" ||
    !isFull64Def(insn) ||
    insn.immediate === null
  ) {
    return {
      ok: false,
      reason: "invalid-form",
      message: `${insn.opName}: invalid PC-relative address formation`,
    };
  }
  if (ctx === null || ctx.roSpans.length === 0) {
    return {
      ok: false,
      reason: "no-rodata",
      message: `${insn.opName}: PC-relative address formation requires verified read-only regions`,
    };
  }

  const baseReg = archNormalizeReg(arch, insn.dstReg);
  let targetVa: number;
  let defOffset = insn.offset;
  let pairedAddOffset: number | null = null;

  if (insn.opName === "adr") {
    targetVa = ctx.codeVa + insn.offset + insn.immediate;
  } else {
    const pageVa = arm64AdrpPageVa(ctx.codeVa + insn.offset, insn.immediate);
    const next = index + 1 < insns.length ? (insns[index + 1] as DecodedInsn) : null;
    if (next !== null && isArm64AdrpPageOffsetAdd(arch, next, baseReg)) {
      const preds = cfg.pred[index + 1] as number[];
      if (
        preds.length !== 1 ||
        preds[0] !== index ||
        (extraEntryIndices !== null && extraEntryIndices.has(index + 1))
      ) {
        return {
          ok: false,
          reason: "mid-pair-branch",
          message: "control flow enters the middle of an adrp+add read-only address pair",
        };
      }
      targetVa = pageVa + (next.immediate as number);
      defOffset = next.offset;
      pairedAddOffset = next.offset;
    } else {
      targetVa = pageVa;
    }
  }

  for (let r = 0; r < ctx.roSpans.length; r++) {
    const span = ctx.roSpans[r] as RoDataSpan;
    if (targetVa >= span.va && targetVa <= span.va + span.byteLength) {
      return {
        ok: true,
        regionIndex: r,
        offset: targetVa - span.va,
        defOffset,
        targetVa,
        pairedAddOffset,
      };
    }
  }
  // AArch64 `adrp` computes a 4 KiB-aligned page base (`pageVa = span.va & ~0xfff`). When a
  // read-only region starts mid-page and the compiler emits `adrp r, page; ldr dst, [r, #lo12]`
  // or a non-adjacent `adrp r, page; ...; add r, r, #lo12`, `pageVa` lies on the same 4 KiB page
  // as `span.va` (negative offset in `(-4096, 0)`). Binding `r` to `ptrVal(pageVa - span.va)`
  // keeps every access below `span.va` fail-closed (`offset + disp < 0`) while allowing proven
  // in-bounds `[r, #lo12]` loads and delayed `add` offsets.
  if (insn.opName === "adrp" && pairedAddOffset === null) {
    for (let r = 0; r < ctx.roSpans.length; r++) {
      const span = ctx.roSpans[r] as RoDataSpan;
      const regionPageVa = Math.floor(span.va / 4096) * 4096;
      if (targetVa === regionPageVa && span.va > targetVa && span.va - targetVa < 4096) {
        return {
          ok: true,
          regionIndex: r,
          offset: targetVa - span.va,
          defOffset,
          targetVa,
          pairedAddOffset: null,
        };
      }
    }
  }
  return {
    ok: false,
    reason: "outside-rodata",
    message: `${insn.opName}: target address 0x${targetVa.toString(16)} leaves every verified read-only segment`,
  };
}

/**
 * Resolves a standalone AArch64 `adr` or `adrp [+ add #imm12]` instruction against verified
 * read-only regions (`jumpTableCtx.roRegions`).
 */
export function findArm64RoDataTarget(
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  index: number,
  ctx: JumpTableContext | null,
  arch: ArchDescriptor,
  extraEntryIndices: ReadonlySet<number> | null = null,
): Arm64RoDataTarget {
  if (ctx === null) {
    return findArm64RoDataTargetForSpans(insns, cfg, index, null, arch, extraEntryIndices);
  }
  const roSpans: RoDataSpan[] = [];
  for (let i = 0; i < ctx.roRegions.length; i++) {
    const reg = ctx.roRegions[i] as RoDataRegion;
    roSpans.push({ va: reg.va, byteLength: reg.bytes.length });
  }
  return findArm64RoDataTargetForSpans(
    insns,
    cfg,
    index,
    { codeVa: ctx.codeVa, roSpans },
    arch,
    extraEntryIndices,
  );
}

function isFull64RegCopy(arch: ArchDescriptor, insn: DecodedInsn, dst: string): string | null {
  if (
    insn.opName === "mov" &&
    insn.memAccess.length === 0 &&
    insn.dstReg !== null &&
    insn.srcReg !== null &&
    isFull64Def(insn) &&
    insn.srcSubReg === "full64" &&
    archNormalizeReg(arch, insn.dstReg) === dst
  ) {
    return archNormalizeReg(arch, insn.srcReg);
  }
  return null;
}

function findArm64AdrpBackwards(
  arch: ArchDescriptor,
  insns: readonly DecodedInsn[],
  beforeIndex: number,
  reg: string,
  codeVa: number,
): { adrpIndex: number; pageVa: number } | null {
  for (let i = beforeIndex - 1; i >= 0; i--) {
    const insn = insns[i] as DecodedInsn;
    if (
      insn.opClass === "adr" &&
      insn.opName === "adrp" &&
      insn.dstReg !== null &&
      isFull64Def(insn) &&
      archNormalizeReg(arch, insn.dstReg) === reg &&
      insn.immediate !== null
    ) {
      return { adrpIndex: i, pageVa: arm64AdrpPageVa(codeVa + insn.offset, insn.immediate) };
    }
    if (writesReg(arch, insn, reg)) {
      return null;
    }
  }
  return null;
}

function findArm64CodeAdrBackwards(
  arch: ArchDescriptor,
  insns: readonly DecodedInsn[],
  beforeIndex: number,
  reg: string,
  codeVa: number,
  byteLength: number,
): { adrIndex: number; va: number } | null {
  for (let i = beforeIndex - 1; i >= 0; i--) {
    const insn = insns[i] as DecodedInsn;
    if (
      insn.opClass === "adr" &&
      insn.opName === "adr" &&
      insn.dstReg !== null &&
      isFull64Def(insn) &&
      archNormalizeReg(arch, insn.dstReg) === reg &&
      insn.immediate !== null
    ) {
      const va = codeVa + insn.offset + insn.immediate;
      if (va >= codeVa && va <= codeVa + byteLength) {
        return { adrIndex: i, va };
      }
      return null;
    }
    if (writesReg(arch, insn, reg)) {
      return null;
    }
  }
  return null;
}

/**
 * Finds the defining PC-relative base address formation (`lea [rip+disp]` on x86-64;
 * `adr`, `adrp`, or adjacent/non-adjacent `adrp ... add #imm12` on AArch64) for `reg`
 * preceding `beforeIndex`, allowing hoisting across loops and branches. Real CFG dominance
 * and path-invariant `FlowState` rodata base-pointer equality are verified in
 * `verifyJumpTablesPostFlow`.
 */
function findRipLeaBackwards(
  arch: ArchDescriptor,
  insns: readonly DecodedInsn[],
  beforeIndex: number,
  reg: string,
  codeVa: number,
): { leaIndex: number; baseDefIndex: number; va: number } | null {
  let tracked = reg;
  let copyHops = 0;
  for (let i = beforeIndex - 1; i >= 0; i--) {
    const insn = insns[i] as DecodedInsn;
    if (arch.id === "linux-aarch64") {
      if (
        insn.opClass === "adr" &&
        insn.opName === "adr" &&
        insn.dstReg !== null &&
        isFull64Def(insn) &&
        archNormalizeReg(arch, insn.dstReg) === tracked &&
        insn.immediate !== null
      ) {
        return { leaIndex: i, baseDefIndex: i, va: codeVa + insn.offset + insn.immediate };
      }
      if (
        insn.opClass === "adr" &&
        insn.opName === "adrp" &&
        insn.dstReg !== null &&
        isFull64Def(insn) &&
        archNormalizeReg(arch, insn.dstReg) === tracked &&
        insn.immediate !== null
      ) {
        return { leaIndex: i, baseDefIndex: i, va: arm64AdrpPageVa(codeVa + insn.offset, insn.immediate) };
      }
      const addOff = matchArm64PageOffsetAdd(arch, insn, tracked);
      if (addOff !== null && i > 0) {
        const adrp = findArm64AdrpBackwards(arch, insns, i, addOff.srcReg, codeVa);
        if (adrp !== null) {
          // Record `leaIndex = adrp.adrpIndex` and `baseDefIndex = i` (the `add` instruction) so
          // `verifyJumpTablesPostFlow` checks `leaIndex dom baseDefIndex dom loadIndex` plus
          // `FlowState` rodata base-pointer equality (and single-entry for adjacent `adrp+add`).
          return {
            leaIndex: adrp.adrpIndex,
            baseDefIndex: i,
            va: adrp.pageVa + addOff.imm12,
          };
        }
        return null;
      }
    } else if (
      insn.opName === "lea" &&
      insn.dstReg !== null &&
      isFull64Def(insn) &&
      archNormalizeReg(arch, insn.dstReg) === tracked &&
      insn.memAccess.length === 1
    ) {
      const m = insn.memAccess[0]!;
      if (m.ripRelative && m.index === null) {
        return { leaIndex: i, baseDefIndex: i, va: codeVa + insn.offset + insn.length + m.disp };
      }
      return null;
    }
    if (writesReg(arch, insn, tracked)) {
      const copySrc = isFull64RegCopy(arch, insn, tracked);
      if (copySrc !== null && copyHops < MAX_BASE_COPY_HOPS) {
        copyHops += 1;
        tracked = copySrc;
        continue;
      }
      return null;
    }
  }
  return null;
}

function matchTableLoad(
  arch: ArchDescriptor,
  insns: readonly DecodedInsn[],
  loadIdx: number,
  dstReg: string,
  expectedBase: string | null,
  codeVa: number,
): {
  leaIndex: number;
  baseDefIndex: number;
  baseReg: string;
  indexReg: string;
  baseVa: number;
  tableVa: number;
  entrySize: number;
  encoding: JumpTableEncoding;
} | null {
  const insn = insns[loadIdx] as DecodedInsn;
  if (insn.memAccess.length !== 1) return null;
  const m = insn.memAccess[0]!;
  if (m.kind !== "read" || m.ripRelative || m.base === null || m.index === null) return null;
  if (m.indexSigned32 === true) return null;
  const baseReg = archNormalizeReg(arch, m.base);
  const indexReg = archNormalizeReg(arch, m.index);
  if (expectedBase !== null && baseReg !== expectedBase) return null;
  if (insn.dstReg === null || archNormalizeReg(arch, insn.dstReg) !== dstReg) return null;

  let encoding: JumpTableEncoding | null = null;
  let entrySize = 0;
  if (arch.id === "linux-aarch64") {
    if (insn.opName === "ldrsw" && isFull64Def(insn) && m.width === 4 && m.scale === 4) {
      encoding = "rel32s";
      entrySize = 4;
    } else if (insn.opName === "ldr" && insn.opWidth === 32 && insn.dstSubReg === "low32" && m.width === 4 && m.scale === 4) {
      encoding = "rel32u";
      entrySize = 4;
    } else if (insn.opName === "ldrh" && isFullZeroExtDef(insn) && m.width === 2 && m.scale === 2) {
      encoding = "rel16u";
      entrySize = 2;
    } else if (insn.opName === "ldrb" && isFullZeroExtDef(insn) && m.width === 1 && m.scale === 1) {
      encoding = "rel8u";
      entrySize = 1;
    } else if (insn.opName === "ldr" && isFull64Def(insn) && m.width === 8 && m.scale === 8) {
      encoding = "abs64";
      entrySize = 8;
    } else {
      return null;
    }
  } else if ((insn.opName === "movsx" || insn.opName === "movsxd") && isFull64Def(insn) && m.width === 4 && m.scale === 4) {
    encoding = "rel32s";
    entrySize = 4;
  } else if (insn.opName === "mov" && insn.opWidth === 32 && insn.dstSubReg === "low32" && m.width === 4 && m.scale === 4) {
    encoding = "rel32u";
    entrySize = 4;
  } else if (insn.opName === "movzx" && isFullZeroExtDef(insn) && m.width === 2 && m.scale === 2) {
    encoding = "rel16u";
    entrySize = 2;
  } else if (insn.opName === "movzx" && isFullZeroExtDef(insn) && m.width === 1 && m.scale === 1) {
    encoding = "rel8u";
    entrySize = 1;
  } else if (insn.opName === "mov" && isFull64Def(insn) && m.width === 8 && m.scale === 8) {
    encoding = "abs64";
    entrySize = 8;
  } else {
    return null;
  }

  const lea = findRipLeaBackwards(arch, insns, loadIdx, baseReg, codeVa);
  if (lea === null) return null;
  return {
    leaIndex: lea.leaIndex,
    baseDefIndex: lea.baseDefIndex,
    baseReg,
    indexReg,
    baseVa: lea.va,
    tableVa: lea.va + m.disp,
    entrySize,
    encoding,
  };
}

function parseArm64WordFromHex(bytesHex: string): number | null {
  const parts = bytesHex.trim().split(/\s+/);
  if (parts.length !== 4) return null;
  let word = 0;
  for (let i = 0; i < 4; i++) {
    const p = parts[i] as string;
    if (p.length !== 2) return null;
    const b = parseInt(p, 16);
    if (Number.isNaN(b) || b < 0 || b > 255) return null;
    word = (word | (b << (i * 8))) >>> 0;
  }
  return word;
}

function matchDispatch(
  arch: ArchDescriptor,
  insns: readonly DecodedInsn[],
  jmpIndex: number,
  codeVa: number,
  byteLength: number,
): MatchedDispatch | null {
  const jmpInsn = insns[jmpIndex] as DecodedInsn;

  // Form A: `jmp qword ptr [base + index*8 + disp]` (direct memory-indirect 64-bit table).
  if (jmpInsn.memAccess.length === 1) {
    const m = jmpInsn.memAccess[0]!;
    if (m.kind !== "read" || m.ripRelative || m.base === null || m.index === null || m.width !== 8 || m.scale !== 8) {
      return null;
    }
    const baseReg = archNormalizeReg(arch, m.base);
    const indexReg = archNormalizeReg(arch, m.index);
    const lea = findRipLeaBackwards(arch, insns, jmpIndex, baseReg, codeVa);
    if (lea === null) return null;
    return {
      leaIndex: lea.leaIndex,
      baseDefIndex: lea.baseDefIndex,
      loadIndex: jmpIndex,
      addIndex: null,
      baseReg,
      tableBaseReg: baseReg,
      baseLeaIndex: null,
      offShift: 0,
      indexReg,
      baseVa: lea.va,
      tableBaseVa: lea.va,
      tableVa: lea.va + m.disp,
      entrySize: 8,
      encoding: "abs64",
    };
  }

  // Form B & C: `jmp targetReg` (register indirect, full 64-bit target register).
  if (jmpInsn.srcReg === null || jmpInsn.opWidth !== 64 || (jmpInsn.srcSubReg !== null && jmpInsn.srcSubReg !== "full64")) {
    return null;
  }
  const targetReg = archNormalizeReg(arch, jmpInsn.srcReg);

  // Locate the defining instruction of `targetReg` inside the same straight-line block.
  const minScan = Math.max(0, jmpIndex - 8);
  for (let i = jmpIndex - 1; i >= minScan; i--) {
    const insn = insns[i] as DecodedInsn;
    if (insn.opClass === "call" || insn.opClass === "ret" || insn.opClass === "jmp" || insn.opClass === "jmp_indirect") {
      return null;
    }
    if (!writesReg(arch, insn, targetReg)) continue;

    // Form B: `mov targetReg, qword ptr [base + index*8 + disp]; jmp targetReg` (or arm64 `ldr xT, [xBase, xIdx, lsl #3]; br xT`)
    if (
      (insn.opName === "mov" || (arch.id === "linux-aarch64" && insn.opName === "ldr")) &&
      insn.opWidth === 64 &&
      insn.memAccess.length === 1
    ) {
      const m = matchTableLoad(arch, insns, i, targetReg, null, codeVa);
      if (m !== null && m.encoding === "abs64") {
        return {
          leaIndex: m.leaIndex,
          baseDefIndex: m.baseDefIndex,
          loadIndex: i,
          addIndex: null,
          baseReg: m.baseReg,
          tableBaseReg: m.baseReg,
          baseLeaIndex: null,
          offShift: 0,
          indexReg: m.indexReg,
          baseVa: m.baseVa,
          tableBaseVa: m.baseVa,
          tableVa: m.tableVa,
          entrySize: 8,
          encoding: "abs64",
        };
      }
      return null;
    }

    // Form C: `add targetReg, otherReg` (x86-64 2-op), AArch64 3-op `add Xd, Xn, Xm` or compact
    // `add Xd, Xn, Xm, lsl #2` (exact 64-bit shifted-register encoding, never xzr/sp), or
    // x86-64 `lea targetReg, [regA + regB]` where one summand is `baseReg` and the other is `offReg`.
    let regA: string | null = null;
    let regB: string | null = null;
    let offShift: 0 | 2 = 0;
    let symmetric = true;
    if (arch.id === "linux-aarch64") {
      const mod = insn.src2Modifier;
      const isUnshifted = mod === null || mod === undefined;
      const isLsl2 = mod !== null && mod !== undefined && mod.kind === "shift" && mod.shift === "lsl" && mod.amount === 2;
      if (
        insn.opName === "add" &&
        isFull64Def(insn) &&
        insn.dstReg !== null &&
        insn.srcReg !== null &&
        insn.srcReg2 !== null &&
        insn.srcSubReg === "full64" &&
        insn.memAccess.length === 0 &&
        (isUnshifted || isLsl2) &&
        insn.immediate === null &&
        insn.length === 4 &&
        archNormalizeReg(arch, insn.dstReg) === targetReg
      ) {
        const word = parseArm64WordFromHex(insn.bytesHex);
        if (word !== null) {
          const rd = word & 0x1f;
          const rn = (word >>> 5) & 0x1f;
          const rm = (word >>> 16) & 0x1f;
          const masked = (word & 0xffe0fc00) >>> 0;
          if (rd !== 31 && rn !== 31 && rm !== 31) {
            if (isUnshifted && masked === 0x8b000000) {
              regA = archNormalizeReg(arch, insn.srcReg);
              regB = archNormalizeReg(arch, insn.srcReg2);
              offShift = 0;
              symmetric = true;
            } else if (isLsl2 && masked === 0x8b000800) {
              // `add Xd, Xn, Xm, lsl #2`: non-symmetric — `Xn` MUST be base and `Xm` MUST be scaled offset.
              regA = archNormalizeReg(arch, insn.srcReg);
              regB = archNormalizeReg(arch, insn.srcReg2);
              offShift = 2;
              symmetric = false;
            }
          }
        }
      }
    } else if (
      insn.opName === "add" &&
      isFull64Def(insn) &&
      insn.dstReg !== null &&
      insn.srcReg !== null &&
      insn.srcSubReg === "full64" &&
      insn.memAccess.length === 0 &&
      archNormalizeReg(arch, insn.dstReg) === targetReg
    ) {
      regA = targetReg;
      regB = archNormalizeReg(arch, insn.srcReg);
    } else if (
      insn.opName === "lea" &&
      isFull64Def(insn) &&
      insn.dstReg !== null &&
      archNormalizeReg(arch, insn.dstReg) === targetReg &&
      insn.memAccess.length === 1
    ) {
      const lm = insn.memAccess[0]!;
      if (!lm.ripRelative && lm.base !== null && lm.index !== null && lm.scale === 1 && lm.disp === 0) {
        regA = archNormalizeReg(arch, lm.base);
        regB = archNormalizeReg(arch, lm.index);
      }
    }
    if (regA === null || regB === null || regA === regB) return null;

    // For symmetric adds try both `(base = regA, off = regB)` and `(base = regB, off = regA)`;
    // for AArch64 `add Xd, Xn, Xm, lsl #2` only `(base = Xn, off = Xm)` is valid.
    const pairs: readonly [string, string][] = symmetric
      ? [
          [regA, regB],
          [regB, regA],
        ]
      : [[regA, regB]];
    for (let p = 0; p < pairs.length; p++) {
      const baseCand = (pairs[p] as [string, string])[0];
      const offCand = (pairs[p] as [string, string])[1];
      // Find the defining load of `offCand` before `i`.
      let baseClobbered = false;
      const loadMin = Math.max(0, i - 8);
      for (let j = i - 1; j >= loadMin; j--) {
        const li = insns[j] as DecodedInsn;
        if (li.opClass === "call" || li.opClass === "ret" || li.opClass === "jmp" || li.opClass === "jmp_indirect") {
          break;
        }
        if (writesReg(arch, li, offCand)) {
          // 1. Same-base dispatch (`tableBaseReg === baseCand`): `baseCand` must stay intact between `j` and `i`.
          if (!baseClobbered) {
            const m = matchTableLoad(arch, insns, j, offCand, baseCand, codeVa);
            if (m !== null && m.encoding !== "abs64") {
              return {
                leaIndex: m.leaIndex,
                baseDefIndex: m.baseDefIndex,
                loadIndex: j,
                addIndex: i,
                baseReg: m.baseReg,
                tableBaseReg: m.baseReg,
                baseLeaIndex: null,
                offShift,
                indexReg: m.indexReg,
                baseVa: m.baseVa,
                tableBaseVa: m.baseVa,
                tableVa: m.tableVa,
                entrySize: m.entrySize,
                encoding: m.encoding,
              };
            }
          }
          // 2. AArch64 compact table with separate code-label base (`ldrb/ldrh/ldr/ldrsw` from `.rodata`
          //    table `tableBaseReg`, plus `adr baseCand, .Lbase` inside the routine, then `add xT, baseCand, offCand, lsl #2`).
          if (arch.id === "linux-aarch64") {
            const m = matchTableLoad(arch, insns, j, offCand, null, codeVa);
            if (m !== null && m.encoding !== "abs64" && m.baseReg !== baseCand) {
              const codeAdr = findArm64CodeAdrBackwards(arch, insns, i, baseCand, codeVa, byteLength);
              if (codeAdr !== null) {
                return {
                  leaIndex: m.leaIndex,
                  baseDefIndex: m.baseDefIndex,
                  loadIndex: j,
                  addIndex: i,
                  baseReg: baseCand,
                  tableBaseReg: m.baseReg,
                  baseLeaIndex: codeAdr.adrIndex,
                  offShift,
                  indexReg: m.indexReg,
                  baseVa: codeAdr.va,
                  tableBaseVa: m.baseVa,
                  tableVa: m.tableVa,
                  entrySize: m.entrySize,
                  encoding: m.encoding,
                };
              }
            }
          }
          break;
        }
        if (writesReg(arch, li, baseCand)) {
          baseClobbered = true;
        }
      }
    }
    return null;
  }

  return null;
}

/**
 * Phase A (pre-CFG): discovers every `jmp_indirect` instruction, verifies its backing
 * read-only constant table and decoded target boundaries, and returns CFG edges.
 */
export function discoverJumpTables(
  insns: readonly DecodedInsn[],
  indexOf: ReadonlyMap<number, number>,
  byteLength: number,
  ctx: JumpTableContext | null,
  arch: ArchDescriptor,
): JumpTableDiscoveryResult {
  const tables: CertifiedJumpTable[] = [];
  const targetsByJmpIndex = new Map<number, number[]>();
  const certifiedLoadOffsets = new Set<number>();

  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    if (insn.opClass !== "jmp_indirect") continue;

    if (ctx === null) {
      return {
        ok: false,
        violation: bad(
          "opcode-not-allowed",
          insn,
          "indirect jump",
          "indirect jump requires a verified read-only constant jump table",
        ),
      };
    }

    const matched = matchDispatch(arch, insns, i, ctx.codeVa, byteLength);
    if (matched === null) {
      return {
        ok: false,
        violation: bad(
          "unproven-indirect-jump",
          insn,
          "constant jump table",
          "indirect jump does not match a provable read-only constant jump-table dispatch",
        ),
      };
    }

    if (ctx.isPie === true && matched.encoding === "abs64") {
      return {
        ok: false,
        violation: bad(
          "unproven-indirect-jump",
          insn,
          "position-independent jump table",
          "absolute 64-bit jump tables are rejected in static PIE (ET_DYN) because runtime load bias relocates code addresses",
        ),
      };
    }

    const maxIndex = findIndexUpperBound(arch, insns, matched.loadIndex, matched.indexReg);
    if (maxIndex === null) {
      return {
        ok: false,
        violation: bad(
          "jump-table-unbounded",
          insns[matched.loadIndex] as DecodedInsn,
          "jump table index bound",
          "jump table index register " + matched.indexReg + " has no dominating unsigned upper bound",
        ),
      };
    }

    const entryCount = maxIndex + 1;
    const tableBytes = entryCount * matched.entrySize;
    const slice = readRoBytes(ctx.roRegions, matched.tableVa, tableBytes);
    if (slice === null) {
      return {
        ok: false,
        violation: bad(
          "jump-table-not-ro",
          insns[matched.loadIndex] as DecodedInsn,
          "read-only jump table",
          "jump table at 0x" +
            matched.tableVa.toString(16) +
            " (" +
            String(tableBytes) +
            " bytes) is not contained within a read-only constant region",
        ),
      };
    }

    const targetOffsets: number[] = [];
    const targetIndices: number[] = [];
    const uniqueIndices: number[] = [];
    const entryScale = matched.offShift === 2 ? 4 : 1;

    for (let k = 0; k < entryCount; k++) {
      const at = slice.start + k * matched.entrySize;
      let targetVa: number | null = null;
      if (matched.encoding === "rel32s") {
        targetVa = matched.baseVa + readI32LE(slice.region.bytes, at) * entryScale;
      } else if (matched.encoding === "rel32u") {
        targetVa = matched.baseVa + readU32LE(slice.region.bytes, at) * entryScale;
      } else if (matched.encoding === "rel16u") {
        targetVa = matched.baseVa + readU16LE(slice.region.bytes, at) * entryScale;
      } else if (matched.encoding === "rel8u") {
        targetVa = matched.baseVa + readU8(slice.region.bytes, at) * entryScale;
      } else {
        targetVa = readU64LE(slice.region.bytes, at);
      }

      if (targetVa === null) {
        return {
          ok: false,
          violation: bad(
            "edge-out-of-range",
            insn,
            "jump table target inside routine",
            "jump table entry " + String(k) + " holds an out-of-range 64-bit target",
          ),
        };
      }

      const targetOffset = targetVa - ctx.codeVa;
      if (targetOffset < 0 || targetOffset >= byteLength) {
        return {
          ok: false,
          violation: bad(
            "edge-out-of-range",
            insn,
            "jump table target inside routine",
            "jump table entry " +
              String(k) +
              " targets offset " +
              String(targetOffset) +
              ", outside the routine's " +
              String(byteLength) +
              " bytes",
          ),
        };
      }

      const targetIdx = indexOf.get(targetOffset);
      if (targetIdx === undefined) {
        return {
          ok: false,
          violation: bad(
            "entry-into-interior",
            insn,
            "jump table target on instruction boundary",
            "jump table entry " +
              String(k) +
              " targets offset " +
              String(targetOffset) +
              ", which is not an instruction start",
          ),
        };
      }

      targetOffsets.push(targetOffset);
      targetIndices.push(targetIdx);
      if (uniqueIndices.indexOf(targetIdx) < 0) {
        uniqueIndices.push(targetIdx);
      }
    }

    const loadInsn = insns[matched.loadIndex] as DecodedInsn;
    tables.push({
      leaIndex: matched.leaIndex,
      baseDefIndex: matched.baseDefIndex,
      loadIndex: matched.loadIndex,
      loadOffset: loadInsn.offset,
      addIndex: matched.addIndex,
      jmpIndex: i,
      jmpOffset: insn.offset,
      indexReg: matched.indexReg,
      baseReg: matched.baseReg,
      tableBaseReg: matched.tableBaseReg,
      baseLeaIndex: matched.baseLeaIndex,
      offShift: matched.offShift,
      maxIndex,
      tableVa: matched.tableVa,
      tableBaseVa: matched.tableBaseVa,
      roRegionIndex: slice.regionIndex,
      tableBaseOffset: matched.tableBaseVa - slice.region.va,
      entryCount,
      entrySize: matched.entrySize,
      encoding: matched.encoding,
      targetOffsets,
      targetIndices,
    });
    targetsByJmpIndex.set(i, uniqueIndices);
    certifiedLoadOffsets.add(loadInsn.offset);
  }

  return { ok: true, tables, targetsByJmpIndex, certifiedLoadOffsets };
}

/**
 * Computes reverse reachability to `target` in `cfg` without traversing `blocked` via a single
 * O(N) reverse-CFG BFS so any number of external entry indices can be tested in O(1) each.
 */
function reverseReachableWithout(cfg: Cfg, target: number, blocked: number): Uint8Array {
  const canReach = new Uint8Array(cfg.n);
  if (target === blocked || target < 0 || target >= cfg.n) return canReach;
  canReach[target] = 1;
  const q: number[] = [target];
  for (let qi = 0; qi < q.length; qi++) {
    const cur = q[qi] as number;
    const preds = cfg.pred[cur] as number[];
    for (let pi = 0; pi < preds.length; pi++) {
      const prev = preds[pi] as number;
      if (prev === blocked || canReach[prev] !== 0) continue;
      canReach[prev] = 1;
      q.push(prev);
    }
  }
  return canReach;
}

/**
 * Given `dominates(cfg, defIndex, useIndex)`, verifies that NO instruction strictly between
 * `defIndex` and `useIndex` on any reachable path (including loop back-edges) overwrites `reg`
 * or performs a call/syscall that could clobber it.
 */
function isRegUnclobberedBetween(
  arch: ArchDescriptor,
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  defIndex: number,
  useIndex: number,
  reg: string,
): boolean {
  const visited = new Uint8Array(cfg.n);
  const q: number[] = [];
  const startPreds = cfg.pred[useIndex] as number[];
  for (let i = 0; i < startPreds.length; i++) {
    const p = startPreds[i] as number;
    if (p !== defIndex && visited[p] === 0) {
      visited[p] = 1;
      q.push(p);
    }
  }
  for (let qi = 0; qi < q.length; qi++) {
    const cur = q[qi] as number;
    const curInsn = insns[cur] as DecodedInsn;
    if (
      writesReg(arch, curInsn, reg) ||
      curInsn.opClass === "call" ||
      curInsn.opClass === "call_indirect" ||
      curInsn.opClass === "syscall"
    ) {
      return false;
    }
    const preds = cfg.pred[cur] as number[];
    for (let pi = 0; pi < preds.length; pi++) {
      const prev = preds[pi] as number;
      if (prev === defIndex || visited[prev] !== 0) continue;
      visited[prev] = 1;
      q.push(prev);
    }
  }
  return true;
}

/**
 * Phase B (post-CFG and post-flow): verifies closed-world read-only CFI invariants for every
 * discovered jump table:
 * 1. Dominance (`lea` dominates `baseDef` dominates `load` dominates `jmp`, plus separate code
 *    `adr` dominates `add` when present) and single-entry dispatch tail `[load+1 .. jmp]`
 *    (plus adjacent `adrp+add`), while allowing `lea`/`adr`/`adrp+add` to be hoisted across
 *    loops and branches.
 * 2. Converged abstract flow state at `loadIndex` proves `tableBaseReg` holds the exact
 *    non-null read-only pointer `rodata#seg<R> + tableBaseOffset` across every path (and
 *    separate code `adr` base register is unclobbered on every path to `addIndex`).
 * 3. Converged abstract flow state at `loadIndex` proves `0 <= indexReg <= maxIndex` along
 *    every path reaching the jump table.
 */
/**
 * Verifies CFG-level jump-table post-flow invariants shared by both `verifyLeaf` and
 * `catalog/verify.ts`: dominance (`lea -> baseDef -> load -> jmp`, `baseLea -> add`),
 * single-entry dispatch tail `[load+1 .. jmp]` and adjacent `adrp+add`, extra-entry
 * anti-bypass, and unclobbered separate code-label `adr` base register.
 */
export function verifyJumpTableCfgPostFlow(
  t: CertifiedJumpTable,
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  arch: ArchDescriptor,
  extraEntryIndices: readonly number[] | null = null,
): Violation | null {
  const jmpInsn = insns[t.jmpIndex] as DecodedInsn;

  // 1. Dominance: `lea -> baseDef -> load -> jmp`, plus separate code `adr -> add` if present.
  if (
    (t.baseDefIndex !== t.leaIndex && !dominates(cfg, t.leaIndex, t.baseDefIndex)) ||
    !dominates(cfg, t.baseDefIndex, t.loadIndex) ||
    !dominates(cfg, t.loadIndex, t.jmpIndex) ||
    (t.baseLeaIndex !== null && t.addIndex !== null && !dominates(cfg, t.baseLeaIndex, t.addIndex))
  ) {
    return bad(
      "unproven-indirect-jump",
      jmpInsn,
      "constant jump table dominance",
      "jump table dispatch sequence can be bypassed on a control-flow path",
    );
  }

  // 2. Single-entry dispatch tail `[load+1 .. jmp]` (and adjacent `adrp+add` pair).
  if (t.baseDefIndex === t.leaIndex + 1) {
    const addPreds = cfg.pred[t.baseDefIndex] as number[];
    if (addPreds.length !== 1 || addPreds[0] !== t.leaIndex) {
      return bad(
        "unproven-indirect-jump",
        insns[t.baseDefIndex] as DecodedInsn,
        "constant jump table entry",
        "control flow enters the middle of a jump table dispatch sequence",
      );
    }
  }
  for (let k = t.loadIndex + 1; k <= t.jmpIndex; k++) {
    const preds = cfg.pred[k] as number[];
    if (preds.length !== 1 || preds[0] !== k - 1) {
      return bad(
        "unproven-indirect-jump",
        insns[k] as DecodedInsn,
        "constant jump table entry",
        "control flow enters the middle of a jump table dispatch sequence",
      );
    }
  }

  // 3. External/cross-span interior entries must not land inside dispatch tail/pair or bypass setup.
  if (extraEntryIndices !== null && extraEntryIndices.length > 0) {
    const canReachLoadWithoutLea = reverseReachableWithout(cfg, t.loadIndex, t.leaIndex);
    const canReachLoadWithoutBaseDef =
      t.baseDefIndex !== t.leaIndex ? reverseReachableWithout(cfg, t.loadIndex, t.baseDefIndex) : null;
    const canReachJmpWithoutLoad = reverseReachableWithout(cfg, t.jmpIndex, t.loadIndex);
    const canReachAddWithoutBaseLea =
      t.baseLeaIndex !== null && t.addIndex !== null
        ? reverseReachableWithout(cfg, t.addIndex, t.baseLeaIndex)
        : null;
    for (let ei = 0; ei < extraEntryIndices.length; ei++) {
      const entryIdx = extraEntryIndices[ei] as number;
      if (
        (entryIdx > t.loadIndex && entryIdx <= t.jmpIndex) ||
        (t.baseDefIndex === t.leaIndex + 1 && entryIdx === t.baseDefIndex)
      ) {
        return bad(
          "unproven-indirect-jump",
          insns[entryIdx] as DecodedInsn,
          "constant jump table entry",
          "external control flow enters the middle of a jump table dispatch sequence",
        );
      }
      if (
        canReachLoadWithoutLea[entryIdx] === 1 ||
        (canReachLoadWithoutBaseDef !== null && canReachLoadWithoutBaseDef[entryIdx] === 1) ||
        canReachJmpWithoutLoad[entryIdx] === 1 ||
        (canReachAddWithoutBaseLea !== null && canReachAddWithoutBaseLea[entryIdx] === 1)
      ) {
        return bad(
          "unproven-indirect-jump",
          jmpInsn,
          "constant jump table dominance",
          "external interior entry can reach jump table dispatch without passing through its setup",
        );
      }
    }
  }

  // 5. When a separate AArch64 code-label `adr` supplies the Form C add base, verify it is
  //    never clobbered on any path from `baseLeaIndex` to `addIndex`.
  if (
    t.baseLeaIndex !== null &&
    t.addIndex !== null &&
    !isRegUnclobberedBetween(arch, insns, cfg, t.baseLeaIndex, t.addIndex, t.baseReg)
  ) {
    return bad(
      "unproven-indirect-jump",
      jmpInsn,
      "constant jump table base",
      "jump table code base register " + t.baseReg + " may be modified between adr and dispatch add",
    );
  }

  return null;
}

export function verifyJumpTablesPostFlow(
  tables: readonly CertifiedJumpTable[],
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  states: readonly FlowState[],
  arch: ArchDescriptor,
  extraEntryIndices: readonly number[] | null = null,
): Violation | null {
  for (let i = 0; i < tables.length; i++) {
    const t = tables[i] as CertifiedJumpTable;
    const loadInsn = insns[t.loadIndex] as DecodedInsn;

    const cfgErr = verifyJumpTableCfgPostFlow(t, insns, cfg, arch, extraEntryIndices);
    if (cfgErr !== null) {
      return cfgErr;
    }

    // 4. Converged abstract flow state at `loadIndex` MUST prove `tableBaseReg` holds the exact
    //    verified read-only base pointer `rodata#seg<roRegionIndex> + tableBaseOffset`.
    const loadState = states[t.loadIndex] as FlowState;
    const baseRegIdx = regIndex(t.tableBaseReg, arch);
    const baseVal: RegVal = baseRegIdx >= 0 ? (loadState.regs[baseRegIdx] as RegVal) : { tag: "top" };
    const expectedRegionId = "rodata#seg" + String(t.roRegionIndex);
    if (
      !isPtr(baseVal) ||
      baseVal.nullable ||
      baseVal.bases !== undefined ||
      baseVal.base !== expectedRegionId ||
      baseVal.offLo !== t.tableBaseOffset ||
      baseVal.offHi !== t.tableBaseOffset
    ) {
      return bad(
        "unproven-indirect-jump",
        loadInsn,
        "constant jump table base",
        "jump table base register " +
          t.tableBaseReg +
          " is not proven to hold the exact read-only table base across all paths",
      );
    }

    // 6. Converged abstract flow state at `loadIndex` MUST prove `0 <= indexReg <= maxIndex`.
    const rIdx = regIndex(t.indexReg, arch);
    const idxVal: RegVal = rIdx >= 0 ? (loadState.regs[rIdx] as RegVal) : { tag: "top" };
    if (!isInt(idxVal) || idxVal.lo < 0 || idxVal.hi > t.maxIndex) {
      const detail = isInt(idxVal)
        ? "proven range [" + String(idxVal.lo) + ", " + String(idxVal.hi) + "]"
        : "unbounded (" + idxVal.tag + ")";
      return bad(
        "jump-table-unbounded",
        loadInsn,
        "jump table index bound",
        "index register " +
          t.indexReg +
          " has " +
          detail +
          " across all paths, exceeding table upper bound " +
          String(t.maxIndex),
      );
    }
  }
  return null;
}
