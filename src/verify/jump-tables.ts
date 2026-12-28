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
import { isInt, regIndex } from "./domain.ts";
import type { SegmentFacts } from "./elf.ts";

export const MAX_JUMP_TABLE_ENTRIES = 1024;
const MAX_BOUND_SCAN_STEPS = 64;

export type RoDataRegion = {
  /** Base virtual address of this read-only constant region. */
  va: number;
  /** Immutable bytes starting at `va`. */
  bytes: readonly number[] | Uint8Array;
};

export type JumpTableContext = {
  /** Virtual address of byte offset 0 of the routine being verified. */
  codeVa: number;
  /** Read-only (non-writable) constant data regions available to the routine. */
  roRegions: readonly RoDataRegion[];
  /** True when the containing ELF image is static PIE (`ET_DYN`), where ASLR adds a load bias. */
  isPie?: boolean;
};

export type JumpTableEncoding = "rel32s" | "rel32u" | "rel16u" | "rel8u" | "abs64";

export type CertifiedJumpTable = {
  leaIndex: number;
  loadIndex: number;
  loadOffset: number;
  jmpIndex: number;
  jmpOffset: number;
  indexReg: string;
  baseReg: string;
  maxIndex: number;
  tableVa: number;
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
): { region: RoDataRegion; start: number } | null {
  if (!Number.isSafeInteger(va) || byteLength <= 0) return null;
  for (let i = 0; i < roRegions.length; i++) {
    const r = roRegions[i] as RoDataRegion;
    if (va >= r.va && va + byteLength <= r.va + r.bytes.length) {
      return { region: r, start: va - r.va };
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

/**
 * Iteratively finds the syntactic upper bound on `indexReg` from the nearest dominating
 * unsigned guard (`cmp idx, K; jae/ja ...` or `and idx, mask`) preceding `loadIndex`.
 * Uses a bounded iterative scan (never recursive) and fails closed if the scan budget is
 * exceeded. The candidate bound is verified against the converged abstract flow state after
 * CFG construction so no path can bypass it.
 */
function findIndexUpperBound(
  arch: ArchDescriptor,
  insns: readonly DecodedInsn[],
  loadIndex: number,
  indexReg: string,
): number | null {
  let tracked = indexReg;
  let pos = loadIndex - 1;
  let steps = 0;
  let implicitCap: number | null = null;
  let windowFloor = Math.max(0, loadIndex - 16);

  while (pos >= windowFloor) {
    steps += 1;
    if (steps > MAX_BOUND_SCAN_STEPS) {
      // Fail closed if the register-copy/guard chain exceeds the fixed scan budget.
      return null;
    }
    const insn = insns[pos] as DecodedInsn;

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
      if (mask >= 0 && mask < MAX_JUMP_TABLE_ENTRIES) {
        return implicitCap !== null && implicitCap < mask ? implicitCap : mask;
      }
      return implicitCap;
    }

    // Unsigned range check: `cmp idx, K` (32-bit or 64-bit) followed by `jae`/`ja` (x86-64) or `b.hs`/`b.hi` (AArch64).
    const isUnsignedGe = arch.id === "linux-aarch64" ? insn.condition === "hs" : insn.condition === "ae";
    const isUnsignedGt = arch.id === "linux-aarch64" ? insn.condition === "hi" : insn.condition === "a";
    if (
      insn.opClass === "jcc" &&
      (isUnsignedGe || isUnsignedGt) &&
      pos > 0
    ) {
      const prev = insns[pos - 1] as DecodedInsn;
      const cmpReg = arch.id === "linux-aarch64" ? prev.srcReg : prev.dstReg;
      const cmpFullOrLow32 =
        arch.id === "linux-aarch64"
          ? (prev.opWidth === 64 && prev.srcSubReg === "full64") || (prev.opWidth === 32 && prev.srcSubReg === "low32")
          : isFullZeroExtDef(prev);
      if (
        prev.opName === "cmp" &&
        cmpReg !== null &&
        (arch.id === "linux-aarch64" ? prev.srcReg2 === null : prev.srcReg === null) &&
        prev.memAccess.length === 0 &&
        prev.immediate !== null &&
        cmpFullOrLow32 &&
        archNormalizeReg(arch, cmpReg) === tracked
      ) {
        const imm = prev.immediateU32 !== null ? prev.immediateU32 : prev.immediate;
        if (imm >= 0) {
          const maxIdx = isUnsignedGe ? imm - 1 : imm;
          if (maxIdx >= 0 && maxIdx < MAX_JUMP_TABLE_ENTRIES) {
            return implicitCap !== null && implicitCap < maxIdx ? implicitCap : maxIdx;
          }
        }
      }
    }

    // Follow a full-width zero-extending register move backwards (`mov eax, edi`, `movzx eax, dil`, `uxtb x0, w1`).
    if (writesReg(arch, insn, tracked)) {
      const src = isSimpleRegCopy(arch, insn, tracked);
      if (src !== null) {
        if ((insn.opName === "movzx" && insn.srcWidth === 8) || (arch.id === "linux-aarch64" && insn.opName === "uxtb")) {
          // Zero-extending byte copy bounds the register to 0..255.
          if (implicitCap === null || 255 < implicitCap) {
            implicitCap = 255;
          }
          windowFloor = Math.max(0, pos - 16);
        }
        tracked = src;
        pos -= 1;
        continue;
      }
      return implicitCap;
    }
    pos -= 1;
  }
  return implicitCap;
}

type MatchedDispatch = {
  leaIndex: number;
  loadIndex: number;
  baseReg: string;
  indexReg: string;
  baseVa: number;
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
 * read-only regions (`jumpTableCtx.roRegions`). For `adrp + add`, requires single-entry
 * control flow (`cfg.pred[index + 1]` is strictly `[index]`) so no branch can jump onto
 * the `add` bypassing `adrp`.
 */
export function findArm64RoDataTarget(
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  index: number,
  ctx: JumpTableContext | null,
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
  if (ctx === null || ctx.roRegions.length === 0) {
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

  for (let r = 0; r < ctx.roRegions.length; r++) {
    const region = ctx.roRegions[r] as RoDataRegion;
    if (targetVa >= region.va && targetVa <= region.va + region.bytes.length) {
      return {
        ok: true,
        regionIndex: r,
        offset: targetVa - region.va,
        defOffset,
        targetVa,
        pairedAddOffset,
      };
    }
  }
  // AArch64 `adrp` computes a 4 KiB-aligned page base (`pageVa = region.va & ~0xfff`). When a
  // read-only region starts mid-page and the compiler emits `adrp r, page; ldr dst, [r, #lo12]`
  // or a non-adjacent `adrp r, page; ...; add r, r, #lo12`, `pageVa` lies on the same 4 KiB page
  // as `region.va` (negative offset in `(-4096, 0)`). Binding `r` to `ptrVal(pageVa - region.va)`
  // keeps every access below `region.va` fail-closed (`offset + disp < 0`) while allowing proven
  // in-bounds `[r, #lo12]` loads and delayed `add` offsets.
  if (insn.opName === "adrp" && pairedAddOffset === null) {
    for (let r = 0; r < ctx.roRegions.length; r++) {
      const region = ctx.roRegions[r] as RoDataRegion;
      const regionPageVa = region.va - (region.va % 4096);
      if (targetVa === regionPageVa && region.va > targetVa && region.va - targetVa < 4096) {
        return {
          ok: true,
          regionIndex: r,
          offset: targetVa - region.va,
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

function findRipLeaBackwards(
  arch: ArchDescriptor,
  insns: readonly DecodedInsn[],
  beforeIndex: number,
  reg: string,
  codeVa: number,
): { leaIndex: number; baseDefIndex: number; va: number } | null {
  const minScan = Math.max(0, beforeIndex - 12);
  for (let i = beforeIndex - 1; i >= minScan; i--) {
    const insn = insns[i] as DecodedInsn;
    if (insn.opClass === "call" || insn.opClass === "ret" || insn.opClass === "jmp" || insn.opClass === "jmp_indirect") {
      return null;
    }
    if (arch.id === "linux-aarch64") {
      if (
        insn.opClass === "adr" &&
        insn.opName === "adr" &&
        insn.dstReg !== null &&
        isFull64Def(insn) &&
        archNormalizeReg(arch, insn.dstReg) === reg &&
        insn.immediate !== null
      ) {
        return { leaIndex: i, baseDefIndex: i, va: codeVa + insn.offset + insn.immediate };
      }
      if (
        insn.opClass === "adr" &&
        insn.opName === "adrp" &&
        insn.dstReg !== null &&
        isFull64Def(insn) &&
        archNormalizeReg(arch, insn.dstReg) === reg &&
        insn.immediate !== null
      ) {
        return { leaIndex: i, baseDefIndex: i, va: arm64AdrpPageVa(codeVa + insn.offset, insn.immediate) };
      }
      if (isArm64AdrpPageOffsetAdd(arch, insn, reg) && i > 0) {
        const prev = insns[i - 1] as DecodedInsn;
        if (
          prev.opClass === "adr" &&
          prev.opName === "adrp" &&
          prev.dstReg !== null &&
          isFull64Def(prev) &&
          archNormalizeReg(arch, prev.dstReg) === reg &&
          prev.immediate !== null
        ) {
          // Record `leaIndex = i - 1` (the `adrp` instruction) so `verifyJumpTablesPostFlow`
          // enforces dominance and single-entry linear control flow across `[adrp, add, ..., jmp]`,
          // while `baseDefIndex = i` marks where `reg` finishes being defined.
          return {
            leaIndex: i - 1,
            baseDefIndex: i,
            va: arm64AdrpPageVa(codeVa + prev.offset, prev.immediate) + (insn.immediate as number),
          };
        }
        return null;
      }
    } else if (
      insn.opName === "lea" &&
      insn.dstReg !== null &&
      isFull64Def(insn) &&
      archNormalizeReg(arch, insn.dstReg) === reg &&
      insn.memAccess.length === 1
    ) {
      const m = insn.memAccess[0]!;
      if (m.ripRelative && m.index === null) {
        return { leaIndex: i, baseDefIndex: i, va: codeVa + insn.offset + insn.length + m.disp };
      }
      return null;
    }
    if (writesReg(arch, insn, reg)) {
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
      loadIndex: jmpIndex,
      baseReg,
      indexReg,
      baseVa: lea.va,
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
          loadIndex: i,
          baseReg: m.baseReg,
          indexReg: m.indexReg,
          baseVa: m.baseVa,
          tableVa: m.tableVa,
          entrySize: 8,
          encoding: "abs64",
        };
      }
      return null;
    }

    // Form C: `add targetReg, otherReg` (x86-64 2-op), plain AArch64 3-op `add Xd, Xn, Xm`
    // (exact unshifted 64-bit register encoding, no shift/extend modifier, never xzr/sp), or
    // x86-64 `lea targetReg, [regA + regB]` where one summand is `baseReg` and the other is `offReg`.
    let regA: string | null = null;
    let regB: string | null = null;
    if (arch.id === "linux-aarch64") {
      if (
        insn.opName === "add" &&
        isFull64Def(insn) &&
        insn.dstReg !== null &&
        insn.srcReg !== null &&
        insn.srcReg2 !== null &&
        insn.srcSubReg === "full64" &&
        insn.memAccess.length === 0 &&
        (insn.src2Modifier === null || insn.src2Modifier === undefined) &&
        insn.immediate === null &&
        insn.length === 4 &&
        archNormalizeReg(arch, insn.dstReg) === targetReg
      ) {
        const word = parseArm64WordFromHex(insn.bytesHex);
        if (word !== null) {
          const rd = word & 0x1f;
          const rn = (word >>> 5) & 0x1f;
          const rm = (word >>> 16) & 0x1f;
          if (((word & 0xffe0fc00) >>> 0) === 0x8b000000 && rd !== 31 && rn !== 31 && rm !== 31) {
            regA = archNormalizeReg(arch, insn.srcReg);
            regB = archNormalizeReg(arch, insn.srcReg2);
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

    // Try both assignments: `(base = regA, off = regB)` and `(base = regB, off = regA)`.
    const pairs: readonly [string, string][] = [
      [regA, regB],
      [regB, regA],
    ];
    for (let p = 0; p < pairs.length; p++) {
      const baseCand = (pairs[p] as [string, string])[0];
      const offCand = (pairs[p] as [string, string])[1];
      // Find the defining load of `offCand` before `i`, making sure `baseCand` is not clobbered in between.
      let baseClobbered = false;
      const loadMin = Math.max(0, i - 8);
      for (let j = i - 1; j >= loadMin; j--) {
        const li = insns[j] as DecodedInsn;
        if (li.opClass === "call" || li.opClass === "ret" || li.opClass === "jmp" || li.opClass === "jmp_indirect") {
          break;
        }
        if (writesReg(arch, li, offCand)) {
          if (baseClobbered) break;
          const m = matchTableLoad(arch, insns, j, offCand, baseCand, codeVa);
          if (m !== null && m.encoding !== "abs64") {
            // Confirm `baseCand` was not overwritten between `m.baseDefIndex` and `i`.
            let intact = true;
            for (let k = m.baseDefIndex + 1; k < i; k++) {
              if (writesReg(arch, insns[k] as DecodedInsn, baseCand)) {
                intact = false;
                break;
              }
            }
            if (intact) {
              return {
                leaIndex: m.leaIndex,
                loadIndex: j,
                baseReg: m.baseReg,
                indexReg: m.indexReg,
                baseVa: m.baseVa,
                tableVa: m.tableVa,
                entrySize: m.entrySize,
                encoding: m.encoding,
              };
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

    const matched = matchDispatch(arch, insns, i, ctx.codeVa);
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

    for (let k = 0; k < entryCount; k++) {
      const at = slice.start + k * matched.entrySize;
      let targetVa: number | null = null;
      if (matched.encoding === "rel32s") {
        targetVa = matched.baseVa + readI32LE(slice.region.bytes, at);
      } else if (matched.encoding === "rel32u") {
        targetVa = matched.baseVa + readU32LE(slice.region.bytes, at);
      } else if (matched.encoding === "rel16u") {
        targetVa = matched.baseVa + readU16LE(slice.region.bytes, at);
      } else if (matched.encoding === "rel8u") {
        targetVa = matched.baseVa + readU8(slice.region.bytes, at);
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
      loadIndex: matched.loadIndex,
      loadOffset: loadInsn.offset,
      jmpIndex: i,
      jmpOffset: insn.offset,
      indexReg: matched.indexReg,
      baseReg: matched.baseReg,
      maxIndex,
      tableVa: matched.tableVa,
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
 * Phase B (post-CFG and post-flow): verifies that no path bypasses the dispatch setup
 * (`lea` dominates `load`, `load` dominates `jmp`, no intermediate jump targets) and that
 * the converged abstract state at `loadIndex` proves `0 <= indexReg <= maxIndex` along
 * EVERY path reaching the jump table.
 */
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
    const jmpInsn = insns[t.jmpIndex] as DecodedInsn;

    // 1. Dominance and single-entry dispatch sequence: no branch (internal or cross-span) may
    //    land inside `[lea+1 .. jmp]` or bypass `lea` / `load`.
    if (!dominates(cfg, t.leaIndex, t.loadIndex) || !dominates(cfg, t.loadIndex, t.jmpIndex)) {
      return bad(
        "unproven-indirect-jump",
        jmpInsn,
        "constant jump table dominance",
        "jump table dispatch sequence can be bypassed on a control-flow path",
      );
    }
    for (let k = t.leaIndex + 1; k <= t.jmpIndex; k++) {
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
    if (extraEntryIndices !== null && extraEntryIndices.length > 0) {
      const canReachLoadWithoutLea = reverseReachableWithout(cfg, t.loadIndex, t.leaIndex);
      const canReachJmpWithoutLoad = reverseReachableWithout(cfg, t.jmpIndex, t.loadIndex);
      for (let ei = 0; ei < extraEntryIndices.length; ei++) {
        const entryIdx = extraEntryIndices[ei] as number;
        if (entryIdx > t.leaIndex && entryIdx <= t.jmpIndex) {
          return bad(
            "unproven-indirect-jump",
            insns[entryIdx] as DecodedInsn,
            "constant jump table entry",
            "external control flow enters the middle of a jump table dispatch sequence",
          );
        }
        if (canReachLoadWithoutLea[entryIdx] === 1 || canReachJmpWithoutLoad[entryIdx] === 1) {
          return bad(
            "unproven-indirect-jump",
            jmpInsn,
            "constant jump table dominance",
            "external interior entry can reach jump table dispatch without passing through its setup",
          );
        }
      }
    }

    // 2. Converged abstract flow state at `loadIndex` MUST prove `0 <= indexReg <= maxIndex`.
    const loadState = states[t.loadIndex] as FlowState;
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
