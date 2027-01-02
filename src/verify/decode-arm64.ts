/**
 * A fail-closed decoder for AArch64 (A64 base + NEON/FP) instructions used by leaves.
 *
 * Every A64 instruction is a fixed 4-byte little-endian word. This module dispatches on
 * the ARMv8-A top-level `op0` (`bits[28:25]`) hierarchy, extracts structured instruction
 * facts (`DecodedInsn`), and fails closed on every reserved bit, unallocated encoding,
 * constrained-unpredictable register combination, or unaligned trailing byte.
 *
 * Decoding is separate from policy: `isa-arm64.ts` decides which decoded forms a given
 * profile accepts. Nothing in this file assembles or emits machine code.
 */
import { sliceHex } from "./bytes.ts";
import type {
  Arm64ExtendKind,
  Arm64OperandModifier,
  Arm64ShiftKind,
  BranchKind,
  DecodedInsn,
  DecodeFailure,
  DecodeResult,
  FlagEffect,
  MemAccess,
  SubRegKind,
} from "./decode-x64.ts";
import type { OperandWidth } from "./isa-profile.ts";
import { deriveArm64FormKeyFromDecoded } from "./isa-policy.ts";
import {
  ARM64_CONDITIONS,
  ARM64_TRAP_WORD,
  arm64GprName,
  arm64NormalizeReg,
  arm64VecName,
  arm64WidthOfReg,
  type Arm64VecPrefix,
} from "./isa-arm64.ts";

export type { DecodedInsn, DecodeFailure, DecodeResult, MemAccess };

type OneResult = DecodedInsn | DecodeFailure;

function fail(code: string, offset: number, bytes: readonly number[], message: string): DecodeFailure {
  return { ok: false, code, offset, bytesHex: sliceHex(bytes, offset, offset + 4), message };
}

/** Extracts bits `[hi:lo]` (inclusive, 0-indexed from LSB) as an unsigned integer. */
function bits(word: number, hi: number, lo: number): number {
  const width = hi - lo + 1;
  const mask = width === 32 ? 0xffffffff : ((1 << width) - 1) >>> 0;
  return ((word >>> lo) & mask) >>> 0;
}

/** Extracts a single bit `pos` as 0 or 1. */
function bit(word: number, pos: number): number {
  return (word >>> pos) & 1;
}

/** Sign-extends a `width`-bit unsigned value (width <= 31). */
function signExtend(value: number, width: number): number {
  const shift = 32 - width;
  return (value << shift) >> shift;
}

/** Reads one 32-bit little-endian instruction word at `offset`. */
export function readArm64Word(bytes: readonly number[], offset: number): number {
  const b0 = bytes[offset] as number;
  const b1 = bytes[offset + 1] as number;
  const b2 = bytes[offset + 2] as number;
  const b3 = bytes[offset + 3] as number;
  return (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0;
}

const ARM64_SHIFT_KINDS: readonly Arm64ShiftKind[] = ["lsl", "lsr", "asr", "ror"];

/** The extended-register `option` field, in encoding order. */
const ARM64_EXTEND_KINDS: readonly Arm64ExtendKind[] = [
  "uxtb", "uxth", "uxtw", "uxtx", "sxtb", "sxth", "sxtw", "sxtx",
];

/**
 * The modifier on `Rm` for a shifted-register form, or null for the identity (`lsl #0`).
 * The shift kind comes from bits[23:22], which past the add/sub forms is only ever `lsl`
 * or `lsr`; `ror` is the logical group's own encoding of the fourth kind.
 */
function shiftModifier(shiftField: number, imm6: number): Arm64OperandModifier | null {
  if (imm6 === 0) return null;
  return { kind: "shift", shift: ARM64_SHIFT_KINDS[shiftField] as Arm64ShiftKind, amount: imm6 };
}

/** The modifier on `Rm` for an extended-register form, or null when it is the identity. */
function extendModifier(option: number, imm3: number, identity: boolean): Arm64OperandModifier | null {
  if (identity) return null;
  return { kind: "extend", extend: ARM64_EXTEND_KINDS[option] as Arm64ExtendKind, amount: imm3 };
}

function subRegOfArm64(name: string | null, width: OperandWidth): SubRegKind | null {
  if (name === null || width === 128) return null;
  if (name.startsWith("v") || name.startsWith("q") || name.startsWith("d") || name.startsWith("s") || name.startsWith("h") || name.startsWith("b")) {
    return null;
  }
  if (width === 64) return "full64";
  if (width === 32) return "low32";
  if (width === 16) return "low16";
  return "low8";
}

function pushUnique(list: string[], reg: string): void {
  if (reg === "xzr" || reg === "wzr") {
    return;
  }
  const canon = arm64NormalizeReg(reg);
  if (list.indexOf(canon) < 0) {
    list.push(canon);
  }
}

function makeInsn(
  offset: number,
  bytes: readonly number[],
  opClass: string,
  opName: string,
  extras: Partial<DecodedInsn>,
): DecodedInsn {
  const insn: DecodedInsn = {
    offset,
    length: 4,
    bytesHex: sliceHex(bytes, offset, offset + 4),
    opClass,
    opName,
    opWidth: 64,
    srcWidth: 64,
    dstSubReg: null,
    srcSubReg: null,
    flagEffect: "none",
    immediateU32: null,
    immediateLo: null,
    immediateHi: null,
    condition: null,
    dstReg: null,
    srcReg: null,
    srcReg2: null,
    readsRegs: [],
    writesRegs: [],
    branchTarget: null,
    branchKind: null,
    memAccess: [],
    immediate: null,
    stackDelta: 0,
    terminates: false,
    conditional: false,
    lockPrefix: false,
    operandModifier: false,
    writeback: "none",
  };
  if (extras.opWidth !== undefined) insn.opWidth = extras.opWidth;
  if (extras.srcWidth !== undefined) insn.srcWidth = extras.srcWidth;
  if (extras.flagEffect !== undefined) insn.flagEffect = extras.flagEffect;
  if (extras.immediateU32 !== undefined) insn.immediateU32 = extras.immediateU32;
  if (extras.immediateLo !== undefined) insn.immediateLo = extras.immediateLo;
  if (extras.immediateHi !== undefined) insn.immediateHi = extras.immediateHi;
  if (extras.condition !== undefined) insn.condition = extras.condition;
  if (extras.dstReg !== undefined) insn.dstReg = extras.dstReg;
  if (extras.srcReg !== undefined) insn.srcReg = extras.srcReg;
  if (extras.srcReg2 !== undefined) insn.srcReg2 = extras.srcReg2;
  if (extras.srcReg3 !== undefined) insn.srcReg3 = extras.srcReg3;
  if (extras.branchTarget !== undefined) insn.branchTarget = extras.branchTarget;
  if (extras.branchKind !== undefined) insn.branchKind = extras.branchKind;
  if (extras.memAccess !== undefined) insn.memAccess = extras.memAccess;
  if (extras.immediate !== undefined) insn.immediate = extras.immediate;
  if (extras.stackDelta !== undefined) insn.stackDelta = extras.stackDelta;
  if (extras.terminates !== undefined) insn.terminates = extras.terminates;
  if (extras.conditional !== undefined) insn.conditional = extras.conditional;
  if (extras.operandModifier !== undefined) insn.operandModifier = extras.operandModifier;
  if (extras.src2Modifier !== undefined) insn.src2Modifier = extras.src2Modifier;
  if (extras.writeback !== undefined) insn.writeback = extras.writeback;
  if (extras.bitfieldLsb !== undefined) insn.bitfieldLsb = extras.bitfieldLsb;
  if (extras.bitfieldWidth !== undefined) insn.bitfieldWidth = extras.bitfieldWidth;
  if (extras.vecArrangements !== undefined) insn.vecArrangements = extras.vecArrangements;

  if (extras.readsRegs !== undefined) {
    const reads: string[] = [];
    for (let i = 0; i < extras.readsRegs.length; i++) {
      pushUnique(reads, extras.readsRegs[i] as string);
    }
    insn.readsRegs = reads;
  }
  if (extras.writesRegs !== undefined) {
    const writes: string[] = [];
    for (let i = 0; i < extras.writesRegs.length; i++) {
      pushUnique(writes, extras.writesRegs[i] as string);
    }
    insn.writesRegs = writes;
  }

  if (extras.opWidth === undefined) {
    if (insn.dstReg !== null) {
      insn.opWidth = arm64WidthOfReg(insn.dstReg);
    } else if (insn.memAccess.length > 0) {
      insn.opWidth = ((insn.memAccess[0] as MemAccess).width * 8) as OperandWidth;
    }
  }
  if (extras.srcWidth === undefined) {
    if (insn.srcReg !== null) {
      insn.srcWidth = arm64WidthOfReg(insn.srcReg);
    } else if (insn.memAccess.length > 0) {
      insn.srcWidth = ((insn.memAccess[0] as MemAccess).width * 8) as OperandWidth;
    }
  }
  insn.dstSubReg = subRegOfArm64(insn.dstReg, insn.opWidth);
  insn.srcSubReg = subRegOfArm64(insn.srcReg, insn.srcWidth);
  if (insn.memAccess.length > 0) {
    const withAlign: MemAccess[] = [];
    for (let i = 0; i < insn.memAccess.length; i++) {
      const m = insn.memAccess[i] as MemAccess;
      withAlign.push({
        kind: m.kind,
        base: m.base,
        index: m.index,
        scale: m.scale,
        disp: m.disp,
        width: m.width,
        ripRelative: m.ripRelative,
        indexSigned32: m.indexSigned32,
        requiredAlign: m.requiredAlign ?? 1,
      });
    }
    insn.memAccess = withAlign;
  }
  insn.formKey = deriveArm64FormKeyFromDecoded(insn);
  return insn;
}

/**
 * Decodes an ARMv8-A logical immediate `(N, imms, immr)` into an exact 64-bit pair
 * `{ lo, hi }` with no BigInt. Returns null when the bitmask encoding is UNDEFINED.
 */
export function decodeArm64Bitmask(
  nBit: number,
  imms: number,
  immr: number,
  is64: boolean,
): { lo: number; hi: number } | null {
  if (!is64 && nBit !== 0) {
    return null;
  }
  const combined = ((nBit << 6) | (~imms & 0x3f)) & 0x7f;
  let len = -1;
  for (let i = 6; i >= 0; i--) {
    if (((combined >>> i) & 1) !== 0) {
      len = i;
      break;
    }
  }
  if (len < 1) {
    return null;
  }
  const esize = 1 << len;
  const levels = esize - 1;
  const s = imms & levels;
  const r = immr & levels;
  if (s === levels) {
    return null;
  }
  const welemBits = s + 1;
  // Build the rotated element within [0, esize), then replicate across 64 (or 32) bits.
  let lo = 0;
  let hi = 0;
  const totalBits = is64 ? 64 : 32;
  for (let bitIdx = 0; bitIdx < totalBits; bitIdx++) {
    const laneBit = bitIdx & (esize - 1);
    // Right rotate of (welemBits ones at LSB) by r: bit `laneBit` came from `(laneBit + r) % esize`.
    const srcBit = (laneBit + r) & (esize - 1);
    if (srcBit < welemBits) {
      if (bitIdx < 32) {
        lo = (lo | (1 << bitIdx)) >>> 0;
      } else {
        hi = (hi | (1 << (bitIdx - 32))) >>> 0;
      }
    }
  }
  return { lo, hi };
}

function safeBitmaskNumber(mask: { lo: number; hi: number }, is64: boolean): number | null {
  if (!is64) {
    return mask.lo >>> 0;
  }
  // Exact IEEE-754 integer if upper 11 bits are zero (fits in 53 bits).
  if ((mask.hi >>> 21) === 0) {
    return mask.hi * 4294967296 + mask.lo;
  }
  // Signed 32-bit negative mask (such as -16 = 0xfffffffffffffff0 for alignment rounding).
  if (mask.hi === 0xffffffff && (mask.lo & 0x80000000) !== 0) {
    return mask.lo | 0;
  }
  return null;
}

/** Group 1: Data Processing — Immediate (`bits[28:26] === 0b100`). */
function decodeDataProcImm(word: number, offset: number, bytes: readonly number[]): OneResult {
  const op0 = bits(word, 25, 23);

  // PC-relative addressing: ADR / ADRP (op0 = 000 or 001).
  if (op0 === 0 || op0 === 1) {
    const isPage = bit(word, 31) === 1;
    const immlo = bits(word, 30, 29);
    const immhi = bits(word, 23, 5);
    const rd = bits(word, 4, 0);
    const raw = ((immhi << 2) | immlo) >>> 0;
    const signed = signExtend(raw, 21);
    const delta = isPage ? signed * 4096 : signed;
    const dst = arm64GprName(rd, true, false);
    return makeInsn(offset, bytes, "adr", isPage ? "adrp" : "adr", {
      dstReg: dst,
      writesRegs: [dst],
      immediate: delta,
      opWidth: 64,
    });
  }

  // Add/Subtract (immediate): op0 = 010. (op0 = 011 is MTE ADDG/SUBG, refused.)
  if (op0 === 2) {
    const sf = bit(word, 31) === 1;
    const op = bit(word, 30);
    const sBit = bit(word, 29);
    const sh = bit(word, 22);
    const imm12 = bits(word, 21, 10);
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);
    const imm = sh === 1 ? imm12 << 12 : imm12;
    const src = arm64GprName(rn, sf, true);
    const dst = arm64GprName(rd, sf, sBit === 0);
    const width: OperandWidth = sf ? 64 : 32;

    let stackDelta = 0;
    if (sf && sBit === 0 && rd === 31 && rn === 31) {
      stackDelta = op === 0 ? imm : -imm;
    }

    if (sBit === 1 && rd === 31) {
      return makeInsn(offset, bytes, "cmp", op === 1 ? "cmp" : "cmn", {
        srcReg: src,
        readsRegs: [src],
        immediate: imm,
        immediateU32: imm >>> 0,
        opWidth: width,
        srcWidth: width,
        flagEffect: op === 1 ? "cmp" : "clobber",
      });
    }
    if (op === 0 && sBit === 0 && sh === 0 && imm12 === 0 && (rd === 31 || rn === 31)) {
      return makeInsn(offset, bytes, "mov", "mov", {
        dstReg: dst,
        srcReg: src,
        readsRegs: [src],
        writesRegs: [dst],
        opWidth: width,
        srcWidth: width,
      });
    }
    const name = op === 0 ? (sBit === 1 ? "adds" : "add") : (sBit === 1 ? "subs" : "sub");
    const flagEffect: FlagEffect = sBit === 1 ? "zero_only" : "none";
    return makeInsn(offset, bytes, "alu", name, {
      dstReg: dst,
      srcReg: src,
      readsRegs: [src],
      writesRegs: [dst],
      immediate: imm,
      immediateU32: imm >>> 0,
      opWidth: width,
      srcWidth: width,
      stackDelta,
      flagEffect,
    });
  }

  // Logical (immediate): op0 = 100.
  if (op0 === 4) {
    const sf = bit(word, 31) === 1;
    const opc = bits(word, 30, 29);
    const nBit = bit(word, 22);
    const immr = bits(word, 21, 16);
    const imms = bits(word, 15, 10);
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);
    const mask = decodeArm64Bitmask(nBit, imms, immr, sf);
    if (mask === null) {
      return fail("undecodable", offset, bytes, "invalid AArch64 logical bitmask immediate");
    }
    const width: OperandWidth = sf ? 64 : 32;
    const src = arm64GprName(rn, sf, false);
    const dst = arm64GprName(rd, sf, opc !== 3);
    const immVal = safeBitmaskNumber(mask, sf);
    const immU32 = sf ? null : (mask.lo >>> 0);
    const immLo = mask.lo >>> 0;
    const immHi = sf ? (mask.hi >>> 0) : 0;

    if (opc === 3 && rd === 31) {
      return makeInsn(offset, bytes, "test", "tst", {
        srcReg: src,
        readsRegs: [src],
        immediate: immVal,
        immediateU32: immU32,
        immediateLo: immLo,
        immediateHi: immHi,
        opWidth: width,
        srcWidth: width,
        flagEffect: "test",
      });
    }
    if (opc === 1 && rn === 31) {
      return makeInsn(offset, bytes, "mov", "mov", {
        dstReg: dst,
        writesRegs: [dst],
        immediate: immVal,
        immediateU32: immU32,
        immediateLo: immLo,
        immediateHi: immHi,
        opWidth: width,
        srcWidth: width,
      });
    }
    const names = ["and", "orr", "eor", "ands"];
    const opName = names[opc] as string;
    return makeInsn(offset, bytes, "alu", opName, {
      dstReg: dst,
      srcReg: src,
      readsRegs: [src],
      writesRegs: [dst],
      immediate: immVal,
      immediateU32: immU32,
      immediateLo: immLo,
      immediateHi: immHi,
      opWidth: width,
      srcWidth: width,
      flagEffect: opc === 3 ? "zero_only" : "none",
    });
  }

  // Move wide (immediate): op0 = 101.
  if (op0 === 5) {
    const sf = bit(word, 31) === 1;
    const opc = bits(word, 30, 29);
    const hw = bits(word, 22, 21);
    const imm16 = bits(word, 20, 5);
    const rd = bits(word, 4, 0);
    if (opc === 1) {
      return fail("undecodable", offset, bytes, "unallocated move-wide opc=01");
    }
    if (!sf && hw >= 2) {
      return fail("undecodable", offset, bytes, "32-bit move-wide shift hw >= 2 is undefined");
    }
    const dst = arm64GprName(rd, sf, false);
    const width: OperandWidth = sf ? 64 : 32;
    const shift = hw * 16;
    const opName = opc === 0 ? "movn" : opc === 2 ? "movz" : "movk";
    let imm: number | null = null;
    let immLo: number | null = null;
    let immHi: number | null = null;
    if (opc === 2) {
      // Exact IEEE-754 safe integer: shift in {0, 16, 32} always fits (< 2^48);
      // for shift === 48, imm16 < 32 keeps imm16 * 2^48 < 2^53 (including imm16 === 0 -> 0).
      // Preserve the exact 64-bit bitvector unconditionally in `(immediateLo, immediateHi)`.
      imm = shift < 48 || imm16 < 32 ? imm16 * Math.pow(2, shift) : null;
      immLo = shift < 32 ? ((imm16 << shift) >>> 0) : 0;
      immHi = sf && shift >= 32 ? ((imm16 << (shift - 32)) >>> 0) : 0;
    } else if (opc === 0) {
      const rawLo = shift < 32 ? ((imm16 << shift) >>> 0) : 0;
      const rawHi = sf && shift >= 32 ? ((imm16 << (shift - 32)) >>> 0) : 0;
      immLo = (~rawLo) >>> 0;
      immHi = sf ? ((~rawHi) >>> 0) : 0;
      if (!sf) {
        imm = immLo;
      } else if (shift < 48 || imm16 < 32) {
        // Signed 64-bit two's-complement value of `~(imm16 << shift)` is `-(imm16 * 2^shift) - 1`
        // (exact safe integer for shift in {0, 16, 32} or shift === 48 with imm16 < 32; matches `movn` in `lift-arm64.ts`).
        imm = -(imm16 * Math.pow(2, shift)) - 1;
      } else {
        imm = null;
      }
    } else {
      imm = imm16;
    }
    const reads: string[] = opc === 3 ? [dst] : [];
    return makeInsn(offset, bytes, "mov", opName, {
      dstReg: dst,
      readsRegs: reads,
      writesRegs: [dst],
      immediate: imm,
      immediateU32: !sf && imm !== null ? (imm >>> 0) : null,
      immediateLo: immLo,
      immediateHi: immHi,
      opWidth: width,
      srcWidth: width,
      bitfieldLsb: opc === 3 ? shift : undefined,
      bitfieldWidth: opc === 3 ? 16 : undefined,
    });
  }

  // Bitfield: op0 = 110.
  if (op0 === 6) {
    const sf = bit(word, 31) === 1;
    const opc = bits(word, 30, 29);
    const nBit = bit(word, 22);
    const immr = bits(word, 21, 16);
    const imms = bits(word, 15, 10);
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);
    if (opc === 3) {
      return fail("undecodable", offset, bytes, "unallocated bitfield opc=11");
    }
    if ((sf ? 1 : 0) !== nBit) {
      return fail("undecodable", offset, bytes, "bitfield N bit must match sf");
    }
    const regBits = sf ? 64 : 32;
    if (!sf && (immr >= 32 || imms >= 32)) {
      return fail("undecodable", offset, bytes, "32-bit bitfield immr/imms >= 32 is undefined");
    }
    const dst = arm64GprName(rd, sf, false);
    const src = arm64GprName(rn, sf, false);
    const width: OperandWidth = sf ? 64 : 32;
    const reads: string[] = opc === 1 ? [dst, src] : [src];

    // Canonical aliases for shifts and zero/sign extensions.
    if (opc === 0) {
      // SBFM
      if (imms === regBits - 1) {
        return makeInsn(offset, bytes, "shift", "asr", {
          dstReg: dst,
          srcReg: src,
          readsRegs: [src],
          writesRegs: [dst],
          immediate: immr,
          opWidth: width,
          srcWidth: width,
        });
      }
      if (immr === 0 && (imms === 7 || imms === 15 || (sf && imms === 31))) {
        const extName = imms === 7 ? "sxtb" : imms === 15 ? "sxth" : "sxtw";
        const srcW = arm64GprName(rn, false, false);
        const srcWidth: OperandWidth = imms === 7 ? 8 : imms === 15 ? 16 : 32;
        return makeInsn(offset, bytes, "movsx", extName, {
          dstReg: dst,
          srcReg: srcW,
          readsRegs: [srcW],
          writesRegs: [dst],
          opWidth: width,
          srcWidth,
        });
      }
      const name = imms < immr ? "sbfiz" : "sbfx";
      const bfLsb = imms < immr ? regBits - immr : immr;
      const bfWidth = imms < immr ? imms + 1 : imms - immr + 1;
      return makeInsn(offset, bytes, "bitfield", name, {
        dstReg: dst,
        srcReg: src,
        readsRegs: [src],
        writesRegs: [dst],
        opWidth: width,
        srcWidth: width,
        bitfieldLsb: bfLsb,
        bitfieldWidth: bfWidth,
      });
    }
    if (opc === 2) {
      // UBFM
      if (imms === regBits - 1) {
        return makeInsn(offset, bytes, "shift", "lsr", {
          dstReg: dst,
          srcReg: src,
          readsRegs: [src],
          writesRegs: [dst],
          immediate: immr,
          opWidth: width,
          srcWidth: width,
        });
      }
      if (imms + 1 === immr) {
        return makeInsn(offset, bytes, "shift", "lsl", {
          dstReg: dst,
          srcReg: src,
          readsRegs: [src],
          writesRegs: [dst],
          immediate: regBits - immr,
          opWidth: width,
          srcWidth: width,
        });
      }
      if (!sf && immr === 0 && (imms === 7 || imms === 15)) {
        const extName = imms === 7 ? "uxtb" : "uxth";
        return makeInsn(offset, bytes, "movzx", extName, {
          dstReg: dst,
          srcReg: src,
          readsRegs: [src],
          writesRegs: [dst],
          opWidth: 32,
          srcWidth: imms === 7 ? 8 : 16,
        });
      }
      const name = imms < immr ? "ubfiz" : "ubfx";
      const bfLsb = imms < immr ? regBits - immr : immr;
      const bfWidth = imms < immr ? imms + 1 : imms - immr + 1;
      return makeInsn(offset, bytes, "bitfield", name, {
        dstReg: dst,
        srcReg: src,
        readsRegs: [src],
        writesRegs: [dst],
        opWidth: width,
        srcWidth: width,
        bitfieldLsb: bfLsb,
        bitfieldWidth: bfWidth,
      });
    }
    // BFM (opc === 1)
    const bfmName = rn === 31 && imms < immr ? "bfc" : imms < immr ? "bfi" : "bfxil";
    const bfLsb = imms < immr ? regBits - immr : immr;
    const bfWidth = imms < immr ? imms + 1 : imms - immr + 1;
    return makeInsn(offset, bytes, "bitfield", bfmName, {
      dstReg: dst,
      srcReg: bfmName === "bfc" ? null : src,
      readsRegs: bfmName === "bfc" ? [dst] : reads,
      writesRegs: [dst],
      opWidth: width,
      srcWidth: width,
      bitfieldLsb: bfLsb,
      bitfieldWidth: bfWidth,
    });
  }

  // Extract: op0 = 111.
  if (op0 === 7) {
    const sf = bit(word, 31) === 1;
    const op21 = bits(word, 30, 29);
    const nBit = bit(word, 22);
    const o0 = bit(word, 21);
    const rm = bits(word, 20, 16);
    const imms = bits(word, 15, 10);
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);
    if (op21 !== 0 || o0 !== 0 || (sf ? 1 : 0) !== nBit) {
      return fail("undecodable", offset, bytes, "invalid extract encoding");
    }
    if (!sf && imms >= 32) {
      return fail("undecodable", offset, bytes, "32-bit extr imms >= 32 is undefined");
    }
    const dst = arm64GprName(rd, sf, false);
    const src1 = arm64GprName(rn, sf, false);
    const src2 = arm64GprName(rm, sf, false);
    const width: OperandWidth = sf ? 64 : 32;
    if (rn === rm) {
      return makeInsn(offset, bytes, "rotate", "ror", {
        dstReg: dst,
        srcReg: src1,
        readsRegs: [src1],
        writesRegs: [dst],
        immediate: imms,
        opWidth: width,
        srcWidth: width,
      });
    }
    return makeInsn(offset, bytes, "bitfield", "extr", {
      dstReg: dst,
      srcReg: src1,
      srcReg2: src2,
      readsRegs: [src1, src2],
      writesRegs: [dst],
      immediate: imms,
      opWidth: width,
      srcWidth: width,
    });
  }

  return fail("undecodable", offset, bytes, `unallocated data-processing immediate op0=${op0}`);
}

/** Group 2: Branches, Exception Generation, and System Instructions (`bits[28:26] === 0b101`). */
function decodeBranchSystem(word: number, offset: number, bytes: readonly number[]): OneResult {
  const op0 = bits(word, 31, 29);

  // Unconditional branch (immediate): B (op0=000) / BL (op0=100).
  if (op0 === 0 || op0 === 4) {
    const isCall = op0 === 4;
    const imm26 = bits(word, 25, 0);
    const target = offset + signExtend(imm26, 26) * 4;
    const branchKind: BranchKind = isCall ? "call" : "jmp";
    return makeInsn(offset, bytes, isCall ? "call" : "jmp", isCall ? "bl" : "b", {
      branchTarget: target,
      branchKind,
      writesRegs: isCall ? ["x30"] : [],
      terminates: !isCall,
    });
  }

  // Compare and branch (immediate): CBZ / CBNZ (op0=001 or 101, bit 25 = 0).
  if ((op0 === 1 || op0 === 5) && bit(word, 25) === 0) {
    const sf = op0 === 5;
    const isNz = bit(word, 24) === 1;
    const imm19 = bits(word, 23, 5);
    const rt = bits(word, 4, 0);
    const reg = arm64GprName(rt, sf, false);
    const target = offset + signExtend(imm19, 19) * 4;
    return makeInsn(offset, bytes, "jcc", isNz ? "cbnz" : "cbz", {
      srcReg: reg,
      readsRegs: [reg],
      branchTarget: target,
      branchKind: "jcc",
      conditional: true,
      condition: isNz ? "ne" : "eq",
      opWidth: sf ? 64 : 32,
      srcWidth: sf ? 64 : 32,
    });
  }

  // Test and branch (immediate): TBZ / TBNZ (op0=001 or 101, bit 25 = 1).
  if ((op0 === 1 || op0 === 5) && bit(word, 25) === 1) {
    const b5 = op0 === 5 ? 1 : 0;
    const isNz = bit(word, 24) === 1;
    const b40 = bits(word, 23, 19);
    const bitNum = (b5 << 5) | b40;
    const imm14 = bits(word, 18, 5);
    const rt = bits(word, 4, 0);
    const is64 = b5 === 1;
    const reg = arm64GprName(rt, is64, false);
    const target = offset + signExtend(imm14, 14) * 4;
    return makeInsn(offset, bytes, "jcc", isNz ? "tbnz" : "tbz", {
      srcReg: reg,
      readsRegs: [reg],
      branchTarget: target,
      branchKind: "jcc",
      conditional: true,
      condition: isNz ? "ne" : "eq",
      immediate: bitNum,
      opWidth: is64 ? 64 : 32,
      srcWidth: is64 ? 64 : 32,
    });
  }

  // Conditional branch (immediate): B.<cond> (op0 = 010, bits[25:24] = 00).
  if (op0 === 2 && bits(word, 25, 24) === 0) {
    if (bit(word, 4) !== 0) {
      return fail("opcode-not-allowed", offset, bytes, "bc.cond (FEAT_HBC) is not allowed");
    }
    const imm19 = bits(word, 23, 5);
    const condIdx = bits(word, 3, 0);
    const cond = ARM64_CONDITIONS[condIdx] as string;
    const target = offset + signExtend(imm19, 19) * 4;
    return makeInsn(offset, bytes, "jcc", "b." + cond, {
      branchTarget: target,
      branchKind: "jcc",
      conditional: true,
      condition: cond,
    });
  }

  // Exception generation, System, and Unconditional branch (register): op0 = 110.
  if (op0 === 6) {
    const bit25 = bit(word, 25);
    const bit24 = bit(word, 24);

    // Exception generation: bits[25:24] = 00.
    if (bit25 === 0 && bit24 === 0) {
      const opc = bits(word, 23, 21);
      const imm16 = bits(word, 20, 5);
      const op2 = bits(word, 4, 2);
      const ll = bits(word, 1, 0);
      if (word === ARM64_TRAP_WORD) {
        return fail("opcode-not-allowed", offset, bytes, "brk #0 (0xd4200000) is trap padding, not code");
      }
      if (opc === 0 && op2 === 0 && ll === 1) {
        return makeInsn(offset, bytes, "syscall", "svc", {
          immediate: imm16,
          immediateU32: imm16,
        });
      }
      if (opc === 1 && op2 === 0 && ll === 0) {
        return fail("opcode-not-allowed", offset, bytes, "brk traps are not allowed in leaves");
      }
      if (opc === 2 && op2 === 0 && ll === 0) {
        return fail("opcode-not-allowed", offset, bytes, "hlt traps are not allowed in leaves");
      }
      if (opc === 0 && op2 === 0 && (ll === 2 || ll === 3)) {
        return fail("opcode-not-allowed", offset, bytes, `${ll === 2 ? "hvc" : "smc"} is not allowed`);
      }
      return fail("undecodable", offset, bytes, "unallocated exception-generation instruction");
    }

    // System instructions: bits[25:24] = 01.
    if (bit25 === 0 && bit24 === 1) {
      if (word === 0xd503201f) {
        return makeInsn(offset, bytes, "nop", "nop", {});
      }
      if (word === 0xd503203f) {
        return makeInsn(offset, bytes, "hint", "yield", {});
      }
      // ARMv8.5-A Branch Target Identification (BTI) HINT encodings.
      if (word === 0xd503241f) {
        return makeInsn(offset, bytes, "bti", "bti", {});
      }
      if (word === 0xd503245f) {
        return makeInsn(offset, bytes, "bti", "bti c", {});
      }
      if (word === 0xd503249f) {
        return makeInsn(offset, bytes, "bti", "bti j", {});
      }
      if (word === 0xd50324df) {
        return makeInsn(offset, bytes, "bti", "bti jc", {});
      }
      // ARMv8.3-A Pointer Authentication (PAC) HINT encodings (implicit x30/sp).
      if (word === 0xd503233f) {
        return makeInsn(offset, bytes, "pac", "paciasp", { readsRegs: ["x30", "sp"], writesRegs: ["x30"] });
      }
      if (word === 0xd50323bf) {
        return makeInsn(offset, bytes, "pac", "autiasp", { readsRegs: ["x30", "sp"], writesRegs: ["x30"] });
      }
      if (word === 0xd503237f) {
        return makeInsn(offset, bytes, "pac", "pacibsp", { readsRegs: ["x30", "sp"], writesRegs: ["x30"] });
      }
      if (word === 0xd50323ff) {
        return makeInsn(offset, bytes, "pac", "autibsp", { readsRegs: ["x30", "sp"], writesRegs: ["x30"] });
      }
      if (word === 0xd50320ff) {
        return makeInsn(offset, bytes, "pac", "xpaclri", { readsRegs: ["x30"], writesRegs: ["x30"] });
      }
      // Barriers: CLREX (op2=2), DSB/SSBB/PSSBB/DFB (op2=4), DMB (op2=5), ISB (op2=6)
      // — bits[31:12]=0xd5033, bits[4:0]=31.
      if (bits(word, 31, 12) === 0xd5033 && bits(word, 4, 0) === 31) {
        const crm = bits(word, 11, 8);
        const op2 = bits(word, 7, 5);
        if (op2 === 2) {
          return makeInsn(offset, bytes, "barrier", "clrex", {
            immediate: crm,
            immediateU32: crm,
          });
        }
        if (op2 === 4 || op2 === 5 || op2 === 6) {
          const opName =
            op2 === 4
              ? crm === 0
                ? "ssbb"
                : crm === 4
                  ? "pssbb"
                  : crm === 12
                    ? "dfb"
                    : "dsb"
              : op2 === 5
                ? "dmb"
                : "isb";
          return makeInsn(offset, bytes, "barrier", opName, {
            immediate: crm,
            immediateU32: crm,
          });
        }
      }
      // MRS Xt, <systemreg>: bits[31:20] = 0xd53 (L=1, op0 in {2,3}).
      if (bits(word, 31, 20) === 0xd53) {
        const rt = bits(word, 4, 0);
        const sysreg = bits(word, 19, 5);
        const dst = arm64GprName(rt, true, false);
        return makeInsn(offset, bytes, "sysreg", "mrs", {
          dstReg: dst,
          writesRegs: [dst],
          immediate: sysreg,
          immediateU32: sysreg,
          opWidth: 64,
          srcWidth: 64,
        });
      }
      if (bits(word, 23, 22) === 0) {
        return fail("opcode-not-allowed", offset, bytes, "system, barrier, and hint instructions are not allowed");
      }
      return fail("undecodable", offset, bytes, "unallocated system instruction");
    }

    // Unconditional branch (register): bits[25] = 1.
    if (bit25 === 1) {
      const opc = bits(word, 24, 21);
      const op2 = bits(word, 20, 16);
      const op3 = bits(word, 15, 10);
      const rn = bits(word, 9, 5);
      const op4 = bits(word, 4, 0);
      if (word === 0xd65f0bff) {
        return makeInsn(offset, bytes, "ret", "retaa", {
          srcReg: "x30",
          readsRegs: ["x30", "sp"],
          branchKind: "ret",
          terminates: true,
        });
      }
      if (word === 0xd65f0fff) {
        return makeInsn(offset, bytes, "ret", "retab", {
          srcReg: "x30",
          readsRegs: ["x30", "sp"],
          branchKind: "ret",
          terminates: true,
        });
      }
      if (opc === 2 && op2 === 31 && op3 === 0 && op4 === 0) {
        const reg = arm64GprName(rn, true, false);
        return makeInsn(offset, bytes, "ret", "ret", {
          srcReg: reg,
          readsRegs: [reg],
          branchKind: "ret",
          terminates: true,
        });
      }
      if (opc === 0 && op2 === 31 && op3 === 0 && op4 === 0) {
        const reg = arm64GprName(rn, true, false);
        return makeInsn(offset, bytes, "jmp_indirect", "br", {
          srcReg: reg,
          readsRegs: [reg],
          opWidth: 64,
          srcSubReg: "full64",
          branchKind: "jmp",
          terminates: true,
        });
      }
      if (opc === 1 && op2 === 31 && op3 === 0 && op4 === 0) {
        const reg = arm64GprName(rn, true, false);
        return makeInsn(offset, bytes, "call_indirect", "blr", {
          srcReg: reg,
          readsRegs: [reg],
          writesRegs: ["x30"],
          opWidth: 64,
          srcSubReg: "full64",
          branchKind: "call",
          branchTarget: null,
        });
      }
      if (opc === 4 || opc === 5) {
        return fail("opcode-not-allowed", offset, bytes, "privileged return instructions are not allowed");
      }
      return fail("undecodable", offset, bytes, "unallocated branch-register instruction");
    }
  }

  return fail("undecodable", offset, bytes, "unallocated branch/system instruction");
}

type LdStShape = {
  isLoad: boolean;
  opClass: string;
  opName: string;
  rtName: string;
  accessBytes: number;
  opWidth: OperandWidth;
};

/** Resolves `(size, V, opc)` for single-register load/store forms (unsigned imm, unscaled, pre/post, reg offset). */
function resolveSingleLdSt(
  size: number,
  vBit: number,
  opc: number,
  rt: number,
  unscaled: boolean,
): LdStShape | null {
  const u = unscaled ? "u" : "";
  if (vBit === 0) {
    if (size === 0) {
      if (opc === 0) return { isLoad: false, opClass: "mov", opName: `st${u}rb`, rtName: arm64GprName(rt, false, false), accessBytes: 1, opWidth: 8 };
      if (opc === 1) return { isLoad: true, opClass: "movzx", opName: `ld${u}rb`, rtName: arm64GprName(rt, false, false), accessBytes: 1, opWidth: 32 };
      if (opc === 2) return { isLoad: true, opClass: "movsx", opName: `ld${u}rsb`, rtName: arm64GprName(rt, true, false), accessBytes: 1, opWidth: 64 };
      return { isLoad: true, opClass: "movsx", opName: `ld${u}rsb`, rtName: arm64GprName(rt, false, false), accessBytes: 1, opWidth: 32 };
    }
    if (size === 1) {
      if (opc === 0) return { isLoad: false, opClass: "mov", opName: `st${u}rh`, rtName: arm64GprName(rt, false, false), accessBytes: 2, opWidth: 16 };
      if (opc === 1) return { isLoad: true, opClass: "movzx", opName: `ld${u}rh`, rtName: arm64GprName(rt, false, false), accessBytes: 2, opWidth: 32 };
      if (opc === 2) return { isLoad: true, opClass: "movsx", opName: `ld${u}rsh`, rtName: arm64GprName(rt, true, false), accessBytes: 2, opWidth: 64 };
      return { isLoad: true, opClass: "movsx", opName: `ld${u}rsh`, rtName: arm64GprName(rt, false, false), accessBytes: 2, opWidth: 32 };
    }
    if (size === 2) {
      if (opc === 0) return { isLoad: false, opClass: "mov", opName: `st${u}r`, rtName: arm64GprName(rt, false, false), accessBytes: 4, opWidth: 32 };
      if (opc === 1) return { isLoad: true, opClass: "mov", opName: `ld${u}r`, rtName: arm64GprName(rt, false, false), accessBytes: 4, opWidth: 32 };
      if (opc === 2) return { isLoad: true, opClass: "movsx", opName: `ld${u}rsw`, rtName: arm64GprName(rt, true, false), accessBytes: 4, opWidth: 64 };
      return null;
    }
    // size === 3
    if (opc === 0) return { isLoad: false, opClass: "mov", opName: `st${u}r`, rtName: arm64GprName(rt, true, false), accessBytes: 8, opWidth: 64 };
    if (opc === 1) return { isLoad: true, opClass: "mov", opName: `ld${u}r`, rtName: arm64GprName(rt, true, false), accessBytes: 8, opWidth: 64 };
    return null;
  }
  // SIMD/FP (vBit === 1)
  if (size === 0 && (opc === 2 || opc === 3)) {
    const isLoad = opc === 3;
    return {
      isLoad,
      opClass: "neon_mov",
      opName: isLoad ? `ld${u}r` : `st${u}r`,
      rtName: arm64VecName(rt, "q"),
      accessBytes: 16,
      opWidth: 128,
    };
  }
  if (opc === 0 || opc === 1) {
    const isLoad = opc === 1;
    const prefixes: readonly Arm64VecPrefix[] = ["b", "h", "s", "d"];
    const widths: readonly OperandWidth[] = [8, 16, 32, 64];
    const accessBytes = 1 << size;
    return {
      isLoad,
      opClass: "neon_mov",
      opName: isLoad ? `ld${u}r` : `st${u}r`,
      rtName: arm64VecName(rt, prefixes[size] as Arm64VecPrefix),
      accessBytes,
      opWidth: widths[size] as OperandWidth,
    };
  }
  return null;
}

/** Group 4: Loads and Stores (`bit 27 === 1 && bit 25 === 0`). */
function decodeLoadStore(word: number, offset: number, bytes: readonly number[]): OneResult {
  const op0 = bits(word, 31, 28);
  const op1 = bit(word, 26);
  const op2 = bits(word, 24, 23);

  // Advanced SIMD LD1..LD4 / ST1..ST4 multiple structures (1..4 registers, 8..64 bytes, base or post-index).
  // Encoding: [31]=0, [30]=Q, [29:24]=001100, [23]=R, [22]=L, [21]=0, ([20:16]=0 when R=0; Rm when R=1).
  if (bit(word, 31) === 0 && bits(word, 29, 24) === 0x0c && bit(word, 21) === 0) {
    const qBit = bit(word, 30);
    const isPost = bit(word, 23) === 1;
    const isLoad = bit(word, 22) === 1;
    const rm = bits(word, 20, 16);
    if (!isPost && rm !== 0) {
      return fail("undecodable", offset, bytes, "non-post-index ld1..4/st1..4 requires Rm=0");
    }
    const opcode = bits(word, 15, 12);
    let nregs = 0;
    let structNum = 1;
    if (opcode === 7) { nregs = 1; structNum = 1; }
    else if (opcode === 10) { nregs = 2; structNum = 1; }
    else if (opcode === 6) { nregs = 3; structNum = 1; }
    else if (opcode === 2) { nregs = 4; structNum = 1; }
    else if (opcode === 8) { nregs = 2; structNum = 2; }
    else if (opcode === 4) { nregs = 3; structNum = 3; }
    else if (opcode === 0) { nregs = 4; structNum = 4; }
    else {
      return fail("undecodable", offset, bytes, `unsupported SIMD structure opcode=${opcode}`);
    }
    const size = bits(word, 11, 10);
    if (size === 3 && qBit === 0 && structNum > 1) {
      return fail("undecodable", offset, bytes, `ld${structNum}/st${structNum} with size=3 requires Q=1`);
    }
    const rn = bits(word, 9, 5);
    const rt = bits(word, 4, 0);
    const baseReg = arm64GprName(rn, true, true);
    const bytesPerReg = qBit === 1 ? 16 : 8;
    const totalBytes = nregs * bytesPerReg;
    const reqAlign: 1 | 16 = rn === 31 ? 16 : 1;
    const reads: string[] = [baseReg];
    const writes: string[] = [];
    for (let i = 0; i < nregs; i++) {
      const vReg = arm64VecName((rt + i) & 31, "v");
      if (isLoad) writes.push(vReg);
      else reads.push(vReg);
    }
    let postDisp: number | null = null;
    let indexReg: string | null = null;
    if (isPost) {
      writes.push(baseReg);
      if (rm === 31) {
        postDisp = totalBytes;
      } else {
        indexReg = arm64GprName(rm, true, false);
        reads.push(indexReg);
      }
    }
    const firstVec = arm64VecName(rt, "v");
    const opName = (isLoad ? "ld" : "st") + String(structNum);
    return makeInsn(offset, bytes, "neon_mov", opName, {
      dstReg: isLoad ? firstVec : null,
      srcReg: isLoad ? baseReg : firstVec,
      srcReg2: indexReg,
      readsRegs: reads,
      writesRegs: writes,
      memAccess: [
        {
          kind: isLoad ? "read" : "write",
          base: baseReg,
          index: null,
          scale: 1,
          disp: 0,
          width: totalBytes,
          ripRelative: false,
          requiredAlign: reqAlign,
        },
      ],
      immediate: postDisp,
      writeback: isPost ? "post" : "none",
      stackDelta: rn === 31 && postDisp !== null ? postDisp : 0,
      opWidth: (bytesPerReg * 8) as OperandWidth,
      srcWidth: (bytesPerReg * 8) as OperandWidth,
    });
  }

  // Advanced SIMD LD1R..LD4R (load single structure and replicate to all lanes, base or post-index).
  // Encoding: [31]=0, [30]=Q, [29:24]=001101, [23]=post, [22]=1, [21]=R, [15:14]=11, [13]=opc, [12]=S=0.
  if (
    bit(word, 31) === 0 &&
    bits(word, 29, 24) === 0x0d &&
    bit(word, 22) === 1 &&
    bits(word, 15, 14) === 3 &&
    bit(word, 12) === 0
  ) {
    const qBit = bit(word, 30);
    const isPost = bit(word, 23) === 1;
    const rBit = bit(word, 21);
    const opcBit = bit(word, 13);
    const nregs = 1 + rBit + (opcBit === 1 ? 2 : 0);
    const rm = bits(word, 20, 16);
    if (!isPost && rm !== 0) {
      return fail("undecodable", offset, bytes, `non-post-index ld${nregs}r requires Rm=0`);
    }
    const size = bits(word, 11, 10);
    const elemBytes = 1 << size;
    const totalBytes = nregs * elemBytes;
    const rn = bits(word, 9, 5);
    const rt = bits(word, 4, 0);
    const baseReg = arm64GprName(rn, true, true);
    const dstVec = arm64VecName(rt, "v");
    const reqAlign: 1 | 16 = rn === 31 ? 16 : 1;
    const reads: string[] = [baseReg];
    const writes: string[] = [];
    for (let i = 0; i < nregs; i++) {
      writes.push(arm64VecName((rt + i) & 31, "v"));
    }
    let postDisp: number | null = null;
    let indexReg: string | null = null;
    if (isPost) {
      writes.push(baseReg);
      if (rm === 31) {
        postDisp = totalBytes;
      } else {
        indexReg = arm64GprName(rm, true, false);
        reads.push(indexReg);
      }
    }
    const vecBits: OperandWidth = qBit === 1 ? 128 : 64;
    return makeInsn(offset, bytes, "neon_mov", `ld${nregs}r`, {
      dstReg: dstVec,
      srcReg: baseReg,
      srcReg2: indexReg,
      readsRegs: reads,
      writesRegs: writes,
      memAccess: [
        {
          kind: "read",
          base: baseReg,
          index: null,
          scale: 1,
          disp: 0,
          width: totalBytes,
          ripRelative: false,
          requiredAlign: reqAlign,
        },
      ],
      immediate: postDisp,
      writeback: isPost ? "post" : "none",
      stackDelta: rn === 31 && postDisp !== null ? postDisp : 0,
      opWidth: vecBits,
      srcWidth: (elemBytes * 8) as OperandWidth,
    });
  }

  // Load register (literal): op0 in {0001, 0101, 1001, 1101}, bits[29:27] = 011, bits[25:24] = 00.
  if (bits(word, 29, 27) === 3 && bits(word, 25, 24) === 0) {
    const opc = bits(word, 31, 30);
    const vBit = op1;
    const imm19 = bits(word, 23, 5);
    const rt = bits(word, 4, 0);
    const targetDisp = offset + signExtend(imm19, 19) * 4;
    if (vBit === 0) {
      if (opc === 3) {
        // PRFM (literal): no-fault PC-relative cache prefetch hint; Rt encodes 5-bit prfop.
        return makeInsn(offset, bytes, "prefetch", "prfm", {
          readsRegs: [],
          writesRegs: [],
          memAccess: [],
          immediate: targetDisp,
          immediateU32: rt,
          opWidth: 64,
          srcWidth: 64,
        });
      }
      const is64 = opc !== 0;
      const rtName = arm64GprName(rt, is64, false);
      const width = opc === 1 ? 8 : 4;
      const opName = opc === 2 ? "ldrsw" : "ldr";
      return makeInsn(offset, bytes, "ldr_lit", opName, {
        dstReg: rtName,
        writesRegs: [rtName],
        memAccess: [{ kind: "read", base: null, index: null, scale: 1, disp: targetDisp, width, ripRelative: true }],
        opWidth: is64 ? 64 : 32,
        srcWidth: (width * 8) as OperandWidth,
      });
    }
    if (opc === 3) {
      return fail("undecodable", offset, bytes, "unallocated SIMD literal load opc=11");
    }
    const prefixes: readonly Arm64VecPrefix[] = ["s", "d", "q"];
    const accessBytes = opc === 0 ? 4 : opc === 1 ? 8 : 16;
    const rtName = arm64VecName(rt, prefixes[opc] as Arm64VecPrefix);
    return makeInsn(offset, bytes, "ldr_lit", "ldr", {
      dstReg: rtName,
      writesRegs: [rtName],
      memAccess: [{ kind: "read", base: null, index: null, scale: 1, disp: targetDisp, width: accessBytes, ripRelative: true }],
      opWidth: (accessBytes * 8) as OperandWidth,
      srcWidth: (accessBytes * 8) as OperandWidth,
    });
  }

  // Load/Store register pair: bits[29:27] = 101.
  if (bits(word, 29, 27) === 5) {
    const mode = bits(word, 25, 23);
    // Non-temporal (000), post-index (001), signed offset (010), pre-index (011).
    if (mode !== 0 && mode !== 1 && mode !== 2 && mode !== 3) {
      return fail("undecodable", offset, bytes, `unsupported load/store pair mode=${mode}`);
    }
    const nonTemporal = mode === 0;
    const opc = bits(word, 31, 30);
    const vBit = op1;
    const isLoad = bit(word, 22) === 1;
    const imm7 = bits(word, 21, 15);
    const rt2 = bits(word, 14, 10);
    const rn = bits(word, 9, 5);
    const rt = bits(word, 4, 0);
    const wback = mode === 1 || mode === 3;

    if (opc === 3) {
      return fail("undecodable", offset, bytes, "unallocated load/store pair opc=11");
    }
    if (vBit === 0 && opc === 1 && (nonTemporal || !isLoad)) {
      return fail("undecodable", offset, bytes, "unallocated load/store pair opc=01");
    }
    // ARMv8-A constrained unpredictable rules:
    // 1. Load pair with Rt === Rt2 is UNPREDICTABLE (both GPR and SIMD, including LDNP).
    // 2. GPR writeback pair with Rn != 31 and (Rt === Rn || Rt2 === Rn) is UNPREDICTABLE.
    if (isLoad && rt === rt2) {
      return fail("undecodable", offset, bytes, "ldp with identical target registers is unpredictable");
    }
    if (vBit === 0 && wback && rn !== 31 && (rt === rn || rt2 === rn)) {
      return fail("undecodable", offset, bytes, "writeback load/store pair transferring base register is unpredictable");
    }

    let accessBytes: number;
    let opWidth: OperandWidth;
    let rtName: string;
    let rt2Name: string;
    let opClass: string;
    let opName: string;

    if (vBit === 0) {
      accessBytes = opc === 2 ? 8 : 4;
      const is64 = opc !== 0;
      opWidth = is64 ? 64 : 32;
      rtName = arm64GprName(rt, is64, false);
      rt2Name = arm64GprName(rt2, is64, false);
      opClass = opc === 1 ? "movsx" : "mov";
      opName = nonTemporal ? (isLoad ? "ldnp" : "stnp") : opc === 1 ? "ldpsw" : isLoad ? "ldp" : "stp";
    } else {
      accessBytes = opc === 0 ? 4 : opc === 1 ? 8 : 16;
      opWidth = (accessBytes * 8) as OperandWidth;
      const prefix: Arm64VecPrefix = opc === 0 ? "s" : opc === 1 ? "d" : "q";
      rtName = arm64VecName(rt, prefix);
      rt2Name = arm64VecName(rt2, prefix);
      opClass = "neon_mov";
      opName = nonTemporal ? (isLoad ? "ldnp" : "stnp") : isLoad ? "ldp" : "stp";
    }

    const base = arm64GprName(rn, true, true);
    const immOffset = signExtend(imm7, 7) * accessBytes;
    const accessDisp = mode === 1 ? 0 : immOffset;
    const stackDelta = wback && rn === 31 ? immOffset : 0;
    const kind = isLoad ? "read" : "write";
    const mem: MemAccess[] = [
      { kind, base, index: null, scale: 1, disp: accessDisp, width: accessBytes, ripRelative: false },
      { kind, base, index: null, scale: 1, disp: accessDisp + accessBytes, width: accessBytes, ripRelative: false },
    ];
    const reads: string[] = isLoad ? [base] : [rtName, rt2Name, base];
    const writes: string[] = isLoad ? [rtName, rt2Name] : [];
    if (wback) {
      writes.push(base);
    }
    const writeback = mode === 1 ? "post" : mode === 3 ? "pre" : "none";
    return makeInsn(offset, bytes, opClass, opName, {
      dstReg: isLoad ? rtName : null,
      srcReg: isLoad ? null : rtName,
      srcReg2: rt2Name,
      readsRegs: reads,
      writesRegs: writes,
      memAccess: mem,
      immediate: immOffset,
      stackDelta,
      writeback,
      opWidth,
      srcWidth: (accessBytes * 8) as OperandWidth,
    });
  }

  // Load/Store single register: bits[29:27] = 111.
  if (bits(word, 29, 27) === 7) {
    const size = bits(word, 31, 30);
    const vBit = op1;
    const opc = bits(word, 23, 22);
    const rn = bits(word, 9, 5);
    const rt = bits(word, 4, 0);
    const base = arm64GprName(rn, true, true);

    // Unsigned immediate: bit 24 = 1.
    if (bit(word, 24) === 1) {
      // PRFM (unsigned immediate): size=11, V=0, opc=10; Rt encodes 5-bit prfop.
      if (size === 3 && vBit === 0 && opc === 2) {
        const imm12 = bits(word, 21, 10);
        const disp = imm12 * 8;
        return makeInsn(offset, bytes, "prefetch", "prfm", {
          srcReg: base,
          readsRegs: [base],
          writesRegs: [],
          memAccess: [],
          immediate: disp,
          immediateU32: rt,
          opWidth: 64,
          srcWidth: 64,
        });
      }
      const shape = resolveSingleLdSt(size, vBit, opc, rt, false);
      if (shape === null) {
        return fail("undecodable", offset, bytes, "unallocated unsigned-immediate load/store");
      }
      const imm12 = bits(word, 21, 10);
      const disp = imm12 * shape.accessBytes;
      const mem: MemAccess[] = [
        { kind: shape.isLoad ? "read" : "write", base, index: null, scale: 1, disp, width: shape.accessBytes, ripRelative: false },
      ];
      return makeInsn(offset, bytes, shape.opClass, shape.opName, {
        dstReg: shape.isLoad ? shape.rtName : null,
        srcReg: shape.isLoad ? null : shape.rtName,
        readsRegs: shape.isLoad ? [base] : [shape.rtName, base],
        writesRegs: shape.isLoad ? [shape.rtName] : [],
        memAccess: mem,
        immediate: disp,
        opWidth: shape.opWidth,
        srcWidth: (shape.accessBytes * 8) as OperandWidth,
      });
    }

    // Unscaled immediate, post-index, pre-index: bit 24 = 0, bit 21 = 0.
    if (bit(word, 24) === 0 && bit(word, 21) === 0) {
      const mode = bits(word, 11, 10);
      if (mode === 2) {
        return fail("opcode-not-allowed", offset, bytes, "unprivileged load/store (ldtr/sttr) is not allowed");
      }
      const unscaled = mode === 0;
      const wback = mode === 1 || mode === 3;
      // PRFUM (unscaled immediate): size=11, V=0, opc=10, mode=00 only (modes 01/11 unallocated).
      if (unscaled && size === 3 && vBit === 0 && opc === 2) {
        const simm9 = signExtend(bits(word, 20, 12), 9);
        return makeInsn(offset, bytes, "prefetch", "prfum", {
          srcReg: base,
          readsRegs: [base],
          writesRegs: [],
          memAccess: [],
          immediate: simm9,
          immediateU32: rt,
          opWidth: 64,
          srcWidth: 64,
        });
      }
      const shape = resolveSingleLdSt(size, vBit, opc, rt, unscaled);
      if (shape === null) {
        return fail("undecodable", offset, bytes, "unallocated immediate load/store");
      }
      // ARMv8-A constrained unpredictable: GPR writeback with Rt === Rn && Rn !== 31.
      if (vBit === 0 && wback && rn !== 31 && rt === rn) {
        return fail("undecodable", offset, bytes, "writeback load/store transferring base register is unpredictable");
      }
      const simm9 = signExtend(bits(word, 20, 12), 9);
      const accessDisp = mode === 1 ? 0 : simm9;
      const stackDelta = wback && rn === 31 ? simm9 : 0;
      const mem: MemAccess[] = [
        { kind: shape.isLoad ? "read" : "write", base, index: null, scale: 1, disp: accessDisp, width: shape.accessBytes, ripRelative: false },
      ];
      const reads: string[] = shape.isLoad ? [base] : [shape.rtName, base];
      const writes: string[] = shape.isLoad ? [shape.rtName] : [];
      if (wback) {
        writes.push(base);
      }
      const writeback = mode === 1 ? "post" : mode === 3 ? "pre" : "none";
      return makeInsn(offset, bytes, shape.opClass, shape.opName, {
        dstReg: shape.isLoad ? shape.rtName : null,
        srcReg: shape.isLoad ? null : shape.rtName,
        readsRegs: reads,
        writesRegs: writes,
        memAccess: mem,
        immediate: simm9,
        stackDelta,
        writeback,
        opWidth: shape.opWidth,
        srcWidth: (shape.accessBytes * 8) as OperandWidth,
      });
    }

    // Register offset: bit 24 = 0, bit 21 = 1, bits[11:10] = 10.
    if (bit(word, 24) === 0 && bit(word, 21) === 1 && bits(word, 11, 10) === 2) {
      // PRFM (register offset): size=11, V=0, opc=10; Rt[4:3] != 11 (Rt >= 24 is ARMv8.9 RPRFM).
      if (size === 3 && vBit === 0 && opc === 2) {
        if (rt >= 24) {
          return fail("undecodable", offset, bytes, "rprfm (prfm register with prfop >= 24) is not supported");
        }
        const rm = bits(word, 20, 16);
        const option = bits(word, 15, 13);
        if (option !== 2 && option !== 3 && option !== 6 && option !== 7) {
          return fail("undecodable", offset, bytes, `invalid prfm register-offset extend option=${option}`);
        }
        const indexIs64 = (option & 1) === 1;
        const indexReg = arm64GprName(rm, indexIs64, false);
        return makeInsn(offset, bytes, "prefetch", "prfm", {
          srcReg: base,
          srcReg2: indexReg,
          readsRegs: [base, indexReg],
          writesRegs: [],
          memAccess: [],
          immediateU32: rt,
          opWidth: 64,
          srcWidth: 64,
        });
      }
      const shape = resolveSingleLdSt(size, vBit, opc, rt, false);
      if (shape === null) {
        return fail("undecodable", offset, bytes, "unallocated register-offset load/store");
      }
      const rm = bits(word, 20, 16);
      const option = bits(word, 15, 13);
      const sFlag = bit(word, 12);
      if (option !== 2 && option !== 3 && option !== 6 && option !== 7) {
        return fail("undecodable", offset, bytes, `invalid register-offset extend option=${option}`);
      }
      const indexIs64 = (option & 1) === 1;
      const indexReg = arm64GprName(rm, indexIs64, false);
      const scale = sFlag === 1 ? shape.accessBytes : 1;
      const mem: MemAccess[] = [
        {
          kind: shape.isLoad ? "read" : "write",
          base,
          index: indexReg,
          scale,
          disp: 0,
          width: shape.accessBytes,
          ripRelative: false,
          indexSigned32: option === 6,
        },
      ];
      return makeInsn(offset, bytes, shape.opClass, shape.opName, {
        dstReg: shape.isLoad ? shape.rtName : null,
        srcReg: shape.isLoad ? null : shape.rtName,
        readsRegs: shape.isLoad ? [base, indexReg] : [shape.rtName, base, indexReg],
        writesRegs: shape.isLoad ? [shape.rtName] : [],
        memAccess: mem,
        opWidth: shape.opWidth,
        srcWidth: (shape.accessBytes * 8) as OperandWidth,
      });
    }
    // LSE atomic memory operations: V = 0, bit 24 = 0, bit 21 = 1, bits[11:10] = 00.
    if (vBit === 0 && bit(word, 24) === 0 && bit(word, 21) === 1 && bits(word, 11, 10) === 0) {
      const aBit = bit(word, 23);
      const rBit = bit(word, 22);
      const rs = bits(word, 20, 16);
      const o3 = bit(word, 15);
      const atomicOpc = bits(word, 14, 12);
      const accessBytes = 1 << size;
      const is64 = size === 3;
      const opWidth: OperandWidth = (accessBytes * 8) as OperandWidth;
      const sizeSuffix = size === 0 ? "b" : size === 1 ? "h" : "";
      const ordSuffix = aBit === 1 ? (rBit === 1 ? "al" : "a") : (rBit === 1 ? "l" : "");
      const rsName = arm64GprName(rs, is64, false);
      const rtName = arm64GprName(rt, is64, false);
      const mem: MemAccess[] = [
        { kind: "readwrite", base, index: null, scale: 1, disp: 0, width: accessBytes, ripRelative: false },
      ];
      if (o3 === 0) {
        const stAlias = rt === 31 && aBit === 0;
        const baseNames: readonly string[] = stAlias
          ? ["stadd", "stclr", "steor", "stset", "stsmax", "stsmin", "stumax", "stumin"]
          : ["ldadd", "ldclr", "ldeor", "ldset", "ldsmax", "ldsmin", "ldumax", "ldumin"];
        const opName = (baseNames[atomicOpc] as string) + ordSuffix + sizeSuffix;
        return makeInsn(offset, bytes, "atomic", opName, {
          dstReg: stAlias ? null : rtName,
          srcReg: rsName,
          readsRegs: [rsName, base],
          writesRegs: stAlias ? [] : [rtName],
          memAccess: mem,
          opWidth,
          srcWidth: opWidth,
        });
      }
      if (o3 === 1 && atomicOpc === 0) {
        const opName = "swp" + ordSuffix + sizeSuffix;
        return makeInsn(offset, bytes, "atomic", opName, {
          dstReg: rtName,
          srcReg: rsName,
          readsRegs: [rsName, base],
          writesRegs: [rtName],
          memAccess: mem,
          opWidth,
          srcWidth: opWidth,
        });
      }
      return fail("undecodable", offset, bytes, "unallocated LSE atomic memory operation");
    }
  }

  // Load/Store exclusive, Load-Acquire/Store-Release, and LSE CAS/CASP: bits[29:24] = 001000.
  if (bits(word, 29, 24) === 0x08) {
    const size = bits(word, 31, 30);
    const o2 = bit(word, 23);
    const lBit = bit(word, 22);
    const o1 = bit(word, 21);
    const rs = bits(word, 20, 16);
    const o0 = bit(word, 15);
    const rt2 = bits(word, 14, 10);
    const rn = bits(word, 9, 5);
    const rt = bits(word, 4, 0);
    const base = arm64GprName(rn, true, true);
    const accessBytes = 1 << size;
    const is64 = size === 3;
    const sizeSuffix = size === 0 ? "b" : size === 1 ? "h" : "";

    // Single-register exclusives: o2=0, o1=0, Rt2=31.
    if (o2 === 0 && o1 === 0) {
      if (rt2 !== 31) {
        return fail("undecodable", offset, bytes, "exclusive load/store with Rt2 != 31");
      }
      const rtName = arm64GprName(rt, is64, false);
      const opWidth: OperandWidth = (accessBytes * 8) as OperandWidth;
      if (lBit === 1) {
        if (rs !== 31) {
          return fail("undecodable", offset, bytes, "exclusive load with Rs != 31");
        }
        const opName = (o0 === 1 ? "ldaxr" : "ldxr") + sizeSuffix;
        return makeInsn(offset, bytes, "atomic", opName, {
          dstReg: rtName,
          readsRegs: [base],
          writesRegs: [rtName],
          memAccess: [{ kind: "read", base, index: null, scale: 1, disp: 0, width: accessBytes, ripRelative: false }],
          opWidth,
          srcWidth: opWidth,
        });
      }
      if (rs !== 31 && (rs === rt || rs === rn)) {
        return fail("undecodable", offset, bytes, "constrained unpredictable exclusive store (Rs overlaps Rt or Rn)");
      }
      const wsName = arm64GprName(rs, false, false);
      const opName = (o0 === 1 ? "stlxr" : "stxr") + sizeSuffix;
      return makeInsn(offset, bytes, "atomic", opName, {
        dstReg: wsName,
        srcReg: rtName,
        readsRegs: [rtName, base],
        writesRegs: [wsName],
        memAccess: [{ kind: "write", base, index: null, scale: 1, disp: 0, width: accessBytes, ripRelative: false }],
        opWidth,
        srcWidth: opWidth,
      });
    }

    // Pair exclusives (size=2,3) and LSE CASP (size=0,1): o2=0, o1=1.
    if (o2 === 0 && o1 === 1) {
      if (size === 0 || size === 1) {
        // LSE CASP: Rt2=31, Rs and Rt even.
        if (rt2 !== 31 || (rs & 1) !== 0 || (rt & 1) !== 0) {
          return fail("undecodable", offset, bytes, "invalid LSE casp encoding");
        }
        const pair64 = size === 1;
        const elemBytes = pair64 ? 8 : 4;
        const pairAlign: 8 | 16 = pair64 ? 16 : 8;
        const elemAlign: 4 | 8 = pair64 ? 8 : 4;
        const rsName = arm64GprName(rs, pair64, false);
        const rs2Name = arm64GprName(rs + 1, pair64, false);
        const rtName = arm64GprName(rt, pair64, false);
        const rt2Name = arm64GprName(rt + 1, pair64, false);
        const ordSuffix = lBit === 1 ? (o0 === 1 ? "al" : "a") : (o0 === 1 ? "l" : "");
        const src2 = rs === 30 ? rs2Name : rt2Name;
        return makeInsn(offset, bytes, "atomic", "casp" + ordSuffix, {
          dstReg: rsName,
          srcReg: rtName,
          srcReg2: src2,
          readsRegs: [rsName, rs2Name, rtName, rt2Name, base],
          writesRegs: [rsName, rs2Name],
          memAccess: [
            { kind: "readwrite", base, index: null, scale: 1, disp: 0, width: elemBytes, ripRelative: false, requiredAlign: pairAlign },
            { kind: "readwrite", base, index: null, scale: 1, disp: elemBytes, width: elemBytes, ripRelative: false, requiredAlign: elemAlign },
          ],
          opWidth: pair64 ? 64 : 32,
          srcWidth: pair64 ? 64 : 32,
        });
      }
      // Pair exclusives: LDXP/LDAXP/STXP/STLXP (size=2 or 3).
      // Architectural alignment is 2 * elemBytes (8 B for 32-bit pairs, 16 B for 64-bit pairs).
      const rtName = arm64GprName(rt, is64, false);
      const rt2Name = arm64GprName(rt2, is64, false);
      const opWidth: OperandWidth = is64 ? 64 : 32;
      const pairAlign: 8 | 16 = is64 ? 16 : 8;
      const elemAlign: 4 | 8 = is64 ? 8 : 4;
      if (lBit === 1) {
        if (rs !== 31 || rt === rt2) {
          return fail("undecodable", offset, bytes, "invalid pair exclusive load");
        }
        return makeInsn(offset, bytes, "atomic", o0 === 1 ? "ldaxp" : "ldxp", {
          dstReg: rtName,
          srcReg2: rt2Name,
          readsRegs: [base],
          writesRegs: [rtName, rt2Name],
          memAccess: [
            { kind: "read", base, index: null, scale: 1, disp: 0, width: accessBytes, ripRelative: false, requiredAlign: pairAlign },
            { kind: "read", base, index: null, scale: 1, disp: accessBytes, width: accessBytes, ripRelative: false, requiredAlign: elemAlign },
          ],
          opWidth,
          srcWidth: opWidth,
        });
      }
      if (rs !== 31 && (rs === rt || rs === rt2 || rs === rn)) {
        return fail(
          "undecodable",
          offset,
          bytes,
          "constrained unpredictable pair exclusive store (Rs overlaps Rt, Rt2, or Rn)",
        );
      }
      const wsName = arm64GprName(rs, false, false);
      return makeInsn(offset, bytes, "atomic", o0 === 1 ? "stlxp" : "stxp", {
        dstReg: wsName,
        srcReg: rtName,
        srcReg2: rt2Name,
        readsRegs: [rtName, rt2Name, base],
        writesRegs: [wsName],
        memAccess: [
          { kind: "write", base, index: null, scale: 1, disp: 0, width: accessBytes, ripRelative: false, requiredAlign: pairAlign },
          { kind: "write", base, index: null, scale: 1, disp: accessBytes, width: accessBytes, ripRelative: false, requiredAlign: elemAlign },
        ],
        opWidth,
        srcWidth: opWidth,
      });
    }

    // Load-Acquire / Store-Release: o2=1, o1=0, o0=1, Rs=31, Rt2=31.
    if (o2 === 1 && o1 === 0 && o0 === 1) {
      if (rs !== 31 || rt2 !== 31) {
        return fail("undecodable", offset, bytes, "ldar/stlr with Rs != 31 or Rt2 != 31");
      }
      const rtName = arm64GprName(rt, is64, false);
      const opWidth: OperandWidth = (accessBytes * 8) as OperandWidth;
      if (lBit === 1) {
        return makeInsn(offset, bytes, "atomic", "ldar" + sizeSuffix, {
          dstReg: rtName,
          readsRegs: [base],
          writesRegs: [rtName],
          memAccess: [{ kind: "read", base, index: null, scale: 1, disp: 0, width: accessBytes, ripRelative: false }],
          opWidth,
          srcWidth: opWidth,
        });
      }
      return makeInsn(offset, bytes, "atomic", "stlr" + sizeSuffix, {
        srcReg: rtName,
        readsRegs: [rtName, base],
        writesRegs: [],
        memAccess: [{ kind: "write", base, index: null, scale: 1, disp: 0, width: accessBytes, ripRelative: false }],
        opWidth,
        srcWidth: opWidth,
      });
    }

    // LSE Compare-and-Swap (CAS): o2=1, o1=1, Rt2=31.
    if (o2 === 1 && o1 === 1) {
      if (rt2 !== 31) {
        return fail("undecodable", offset, bytes, "LSE cas with Rt2 != 31");
      }
      const rsName = arm64GprName(rs, is64, false);
      const rtName = arm64GprName(rt, is64, false);
      const ordSuffix = lBit === 1 ? (o0 === 1 ? "al" : "a") : (o0 === 1 ? "l" : "");
      const opWidth: OperandWidth = (accessBytes * 8) as OperandWidth;
      return makeInsn(offset, bytes, "atomic", "cas" + ordSuffix + sizeSuffix, {
        dstReg: rsName,
        srcReg: rtName,
        readsRegs: [rsName, rtName, base],
        writesRegs: [rsName],
        memAccess: [{ kind: "readwrite", base, index: null, scale: 1, disp: 0, width: accessBytes, ripRelative: false }],
        opWidth,
        srcWidth: opWidth,
      });
    }

    return fail("undecodable", offset, bytes, "unallocated exclusive/ordered load/store instruction");
  }

  // Explicitly refuse any remaining load/store exclusive/atomic space.
  if ((op0 & 0x3) === 0 && op1 === 0 && (op2 === 0 || op2 === 1)) {
    return fail("opcode-not-allowed", offset, bytes, "load/store exclusive and atomic instructions are not allowed");
  }

  return fail("undecodable", offset, bytes, "unallocated load/store instruction");
}

/** Group 3: Data Processing — Register (`bits[27:25] === 0b101`). */
function decodeDataProcReg(word: number, offset: number, bytes: readonly number[]): OneResult {
  const sf = bit(word, 31) === 1;
  const width: OperandWidth = sf ? 64 : 32;
  const bit28 = bit(word, 28);
  const bit24 = bit(word, 24);

  // Logical (shifted register): bit28 = 0, bit24 = 0.
  if (bit28 === 0 && bit24 === 0) {
    const opc = bits(word, 30, 29);
    const shift = bits(word, 23, 22);
    const nBit = bit(word, 21);
    const rm = bits(word, 20, 16);
    const imm6 = bits(word, 15, 10);
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);
    if (!sf && imm6 >= 32) {
      return fail("undecodable", offset, bytes, "32-bit logical shifted register imm6 >= 32 is undefined");
    }
    const dst = arm64GprName(rd, sf, false);
    const src1 = arm64GprName(rn, sf, false);
    const src2 = arm64GprName(rm, sf, false);

    // Preferred aliases: mov (orr Xd, xzr, Xm, lsl #0), mvn (orn Xd, xzr, Xm), tst (ands xzr, Xn, Xm).
    if (opc === 1 && nBit === 0 && rn === 31 && shift === 0 && imm6 === 0) {
      return makeInsn(offset, bytes, "mov", "mov", {
        dstReg: dst,
        srcReg: src2,
        readsRegs: [src2],
        writesRegs: [dst],
        opWidth: width,
        srcWidth: width,
      });
    }
    if (opc === 1 && nBit === 1 && rn === 31) {
      return makeInsn(offset, bytes, "unary", "mvn", {
        dstReg: dst,
        srcReg: src2,
        readsRegs: [src2],
        writesRegs: [dst],
        opWidth: width,
        srcWidth: width,
        operandModifier: imm6 !== 0,
        src2Modifier: shiftModifier(shift, imm6),
      });
    }
    if (opc === 3 && nBit === 0 && rd === 31) {
      return makeInsn(offset, bytes, "test", "tst", {
        srcReg: src1,
        srcReg2: src2,
        readsRegs: [src1, src2],
        opWidth: width,
        srcWidth: width,
        flagEffect: imm6 === 0 ? "test" : "clobber",
        operandModifier: imm6 !== 0,
        src2Modifier: shiftModifier(shift, imm6),
      });
    }
    const table = [
      ["and", "bic"],
      ["orr", "orn"],
      ["eor", "eon"],
      ["ands", "bics"],
    ];
    const opName = (table[opc] as string[])[nBit] as string;
    const flagEffect: FlagEffect = opc === 3 ? "zero_only" : "none";
    return makeInsn(offset, bytes, "alu", opName, {
      dstReg: dst,
      srcReg: src1,
      srcReg2: src2,
      readsRegs: [src1, src2],
      writesRegs: [dst],
      opWidth: width,
      srcWidth: width,
      flagEffect,
      operandModifier: imm6 !== 0,
      src2Modifier: shiftModifier(shift, imm6),
    });
  }

  // Add/Subtract (shifted register): bit28 = 0, bit24 = 1, bit21 = 0.
  if (bit28 === 0 && bit24 === 1 && bit(word, 21) === 0) {
    const op = bit(word, 30);
    const sBit = bit(word, 29);
    const shift = bits(word, 23, 22);
    const rm = bits(word, 20, 16);
    const imm6 = bits(word, 15, 10);
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);
    if (shift === 3) {
      return fail("undecodable", offset, bytes, "add/sub shifted register shift=11 is undefined");
    }
    if (!sf && imm6 >= 32) {
      return fail("undecodable", offset, bytes, "32-bit add/sub shifted register imm6 >= 32 is undefined");
    }
    const dst = arm64GprName(rd, sf, false);
    const src1 = arm64GprName(rn, sf, false);
    const src2 = arm64GprName(rm, sf, false);
    const shifted = imm6 !== 0;

    if (sBit === 1 && rd === 31) {
      return makeInsn(offset, bytes, "cmp", op === 1 ? "cmp" : "cmn", {
        srcReg: src1,
        srcReg2: src2,
        readsRegs: [src1, src2],
        opWidth: width,
        srcWidth: width,
        flagEffect: op === 1 && !shifted ? "cmp" : "clobber",
        operandModifier: shifted,
        src2Modifier: shiftModifier(shift, imm6),
      });
    }
    if (op === 1 && rn === 31) {
      return makeInsn(offset, bytes, "unary", sBit === 1 ? "negs" : "neg", {
        dstReg: dst,
        srcReg: src2,
        readsRegs: [src2],
        writesRegs: [dst],
        opWidth: width,
        srcWidth: width,
        flagEffect: sBit === 1 ? "clobber" : "none",
        operandModifier: shifted,
        src2Modifier: shiftModifier(shift, imm6),
      });
    }
    const name = op === 0 ? (sBit === 1 ? "adds" : "add") : (sBit === 1 ? "subs" : "sub");
    return makeInsn(offset, bytes, "alu", name, {
      dstReg: dst,
      srcReg: src1,
      srcReg2: src2,
      readsRegs: [src1, src2],
      writesRegs: [dst],
      opWidth: width,
      srcWidth: width,
      flagEffect: sBit === 1 ? "zero_only" : "none",
      operandModifier: shifted,
      src2Modifier: shiftModifier(shift, imm6),
    });
  }

  // Add/Subtract (extended register): bit28 = 0, bit24 = 1, bit21 = 1.
  if (bit28 === 0 && bit24 === 1 && bit(word, 21) === 1) {
    if (bits(word, 23, 22) !== 0) {
      return fail("undecodable", offset, bytes, "add/sub extended register opt != 00 is undefined");
    }
    const op = bit(word, 30);
    const sBit = bit(word, 29);
    const rm = bits(word, 20, 16);
    const option = bits(word, 15, 13);
    const imm3 = bits(word, 12, 10);
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);
    if (imm3 > 4) {
      return fail("undecodable", offset, bytes, "add/sub extended register imm3 > 4 is undefined");
    }
    const rmIs64 = sf && (option === 3 || option === 7);
    const dst = arm64GprName(rd, sf, sBit === 0);
    const src1 = arm64GprName(rn, sf, true);
    const src2 = arm64GprName(rm, rmIs64, false);
    const identityExt = imm3 === 0 && ((sf && option === 3) || (!sf && option === 2));

    if (sBit === 1 && rd === 31) {
      return makeInsn(offset, bytes, "cmp", op === 1 ? "cmp" : "cmn", {
        srcReg: src1,
        srcReg2: src2,
        readsRegs: [src1, src2],
        opWidth: width,
        srcWidth: width,
        flagEffect: op === 1 && identityExt ? "cmp" : "clobber",
        operandModifier: !identityExt,
        src2Modifier: extendModifier(option, imm3, identityExt),
      });
    }
    const name = op === 0 ? (sBit === 1 ? "adds" : "add") : (sBit === 1 ? "subs" : "sub");
    return makeInsn(offset, bytes, "alu", name, {
      dstReg: dst,
      srcReg: src1,
      srcReg2: src2,
      readsRegs: [src1, src2],
      writesRegs: [dst],
      opWidth: width,
      srcWidth: width,
      flagEffect: sBit === 1 ? "zero_only" : "none",
      operandModifier: !identityExt,
      src2Modifier: extendModifier(option, imm3, identityExt),
    });
  }

  // bit28 === 1, bit24 === 0 subgroups.
  if (bit28 === 1 && bit24 === 0) {
    const sub = bits(word, 23, 21);

    // Add/Subtract (with carry): sub === 000.
    if (sub === 0) {
      if (bits(word, 15, 10) !== 0) {
        return fail("undecodable", offset, bytes, "adc/sbc opcode2 != 0 is undefined");
      }
      const op = bit(word, 30);
      const sBit = bit(word, 29);
      const rm = bits(word, 20, 16);
      const rn = bits(word, 9, 5);
      const rd = bits(word, 4, 0);
      const dst = arm64GprName(rd, sf, false);
      const src1 = arm64GprName(rn, sf, false);
      const src2 = arm64GprName(rm, sf, false);
      if (op === 1 && rn === 31) {
        return makeInsn(offset, bytes, "alu_carry", sBit === 1 ? "ngcs" : "ngc", {
          dstReg: dst,
          srcReg: src2,
          readsRegs: [src2],
          writesRegs: [dst],
          opWidth: width,
          srcWidth: width,
          flagEffect: sBit === 1 ? "clobber" : "none",
        });
      }
      const name = op === 0 ? (sBit === 1 ? "adcs" : "adc") : (sBit === 1 ? "sbcs" : "sbc");
      return makeInsn(offset, bytes, "alu_carry", name, {
        dstReg: dst,
        srcReg: src1,
        srcReg2: src2,
        readsRegs: [src1, src2],
        writesRegs: [dst],
        opWidth: width,
        srcWidth: width,
        flagEffect: sBit === 1 ? "clobber" : "none",
      });
    }

    // Conditional compare (register & immediate): sub === 010.
    if (sub === 2) {
      if (bit(word, 29) !== 1 || bit(word, 10) !== 0 || bit(word, 4) !== 0) {
        return fail("undecodable", offset, bytes, "invalid conditional compare encoding");
      }
      const op = bit(word, 30);
      const isImm = bit(word, 11) === 1;
      const condIdx = bits(word, 15, 12);
      const rn = bits(word, 9, 5);
      const src1 = arm64GprName(rn, sf, false);
      const name = op === 0 ? "ccmn" : "ccmp";
      const cond = ARM64_CONDITIONS[condIdx] as string;
      if (isImm) {
        const imm5 = bits(word, 20, 16);
        return makeInsn(offset, bytes, "cmp", name, {
          srcReg: src1,
          readsRegs: [src1],
          immediate: imm5,
          condition: cond,
          opWidth: width,
          srcWidth: width,
          flagEffect: "clobber",
        });
      }
      const rm = bits(word, 20, 16);
      const src2 = arm64GprName(rm, sf, false);
      return makeInsn(offset, bytes, "cmp", name, {
        srcReg: src1,
        srcReg2: src2,
        readsRegs: [src1, src2],
        condition: cond,
        opWidth: width,
        srcWidth: width,
        flagEffect: "clobber",
      });
    }

    // Conditional select: sub === 100.
    if (sub === 4) {
      if (bit(word, 29) !== 0 || bit(word, 11) !== 0) {
        return fail("undecodable", offset, bytes, "invalid conditional select encoding");
      }
      const op = bit(word, 30);
      const op2 = bit(word, 10);
      const rm = bits(word, 20, 16);
      const condIdx = bits(word, 15, 12);
      const rn = bits(word, 9, 5);
      const rd = bits(word, 4, 0);
      const dst = arm64GprName(rd, sf, false);
      const src1 = arm64GprName(rn, sf, false);
      const src2 = arm64GprName(rm, sf, false);
      const invertible = (condIdx & 0xe) !== 0xe;
      const cond = ARM64_CONDITIONS[condIdx] as string;
      const invCond = ARM64_CONDITIONS[condIdx ^ 1] as string;

      if (op === 0 && op2 === 1 && rn === 31 && rm === 31 && invertible) {
        return makeInsn(offset, bytes, "cmovcc", "cset", {
          dstReg: dst,
          writesRegs: [dst],
          condition: invCond,
          opWidth: width,
          srcWidth: width,
        });
      }
      if (op === 1 && op2 === 0 && rn === 31 && rm === 31 && invertible) {
        return makeInsn(offset, bytes, "cmovcc", "csetm", {
          dstReg: dst,
          writesRegs: [dst],
          condition: invCond,
          opWidth: width,
          srcWidth: width,
        });
      }
      if (rn === rm && rn !== 31 && invertible && !(op === 0 && op2 === 0)) {
        const aliasName = op === 0 ? "cinc" : op2 === 0 ? "cinv" : "cneg";
        return makeInsn(offset, bytes, "cmovcc", aliasName, {
          dstReg: dst,
          srcReg: src1,
          readsRegs: [src1],
          writesRegs: [dst],
          condition: invCond,
          opWidth: width,
          srcWidth: width,
        });
      }
      const name = op === 0 ? (op2 === 0 ? "csel" : "csinc") : (op2 === 0 ? "csinv" : "csneg");
      return makeInsn(offset, bytes, "cmovcc", name, {
        dstReg: dst,
        srcReg: src1,
        srcReg2: src2,
        readsRegs: [src1, src2],
        writesRegs: [dst],
        condition: cond,
        opWidth: width,
        srcWidth: width,
      });
    }

    // Data-processing (2 source) and (1 source): sub === 110.
    if (sub === 6) {
      if (bit(word, 29) !== 0) {
        return fail("undecodable", offset, bytes, "invalid data-processing 1/2-source S=1");
      }
      const is1Src = bit(word, 30) === 1;
      const opcode = bits(word, 15, 10);
      const rn = bits(word, 9, 5);
      const rd = bits(word, 4, 0);
      const dst = arm64GprName(rd, sf, false);
      const src1 = arm64GprName(rn, sf, false);

      if (!is1Src) {
        const rm = bits(word, 20, 16);
        // CRC32 / CRC32C (`FEAT_CRC32`): opcode = 010 C sz[1:0] (16..23).
        // `crc32{b,h,w}` / `crc32c{b,h,w}` require sf=0 (32-bit Wd, Wn, Wm);
        // `crc32x` / `crc32cx` require sf=1 (32-bit Wd, Wn; 64-bit Xm).
        if (opcode >= 16 && opcode <= 23) {
          const isCastagnoli = (opcode & 4) !== 0;
          const sz = opcode & 3;
          if (sz === 3 ? !sf : sf) {
            return fail("undecodable", offset, bytes, `invalid sf=${sf ? 1 : 0} for crc32 opcode=${opcode}`);
          }
          const suffix = sz === 0 ? "b" : sz === 1 ? "h" : sz === 2 ? "w" : "x";
          const crcName = (isCastagnoli ? "crc32c" : "crc32") + suffix;
          const crcDst = arm64GprName(rd, false, false);
          const crcSrc1 = arm64GprName(rn, false, false);
          const crcSrc2 = arm64GprName(rm, sz === 3, false);
          const crcSrcWidth: OperandWidth = sz === 0 ? 8 : sz === 1 ? 16 : sz === 2 ? 32 : 64;
          return makeInsn(offset, bytes, "crc32", crcName, {
            dstReg: crcDst,
            srcReg: crcSrc1,
            srcReg2: crcSrc2,
            readsRegs: [crcSrc1, crcSrc2],
            writesRegs: [crcDst],
            opWidth: 32,
            srcWidth: crcSrcWidth,
          });
        }
        const src2 = arm64GprName(rm, sf, false);
        let opClass = "";
        let opName = "";
        if (opcode === 2) { opClass = "div"; opName = "udiv"; }
        else if (opcode === 3) { opClass = "idiv"; opName = "sdiv"; }
        else if (opcode === 8) { opClass = "shift"; opName = "lsl"; }
        else if (opcode === 9) { opClass = "shift"; opName = "lsr"; }
        else if (opcode === 10) { opClass = "shift"; opName = "asr"; }
        else if (opcode === 11) { opClass = "rotate"; opName = "ror"; }
        else {
          return fail("undecodable", offset, bytes, `unallocated data-processing 2-source opcode=${opcode}`);
        }
        return makeInsn(offset, bytes, opClass, opName, {
          dstReg: dst,
          srcReg: src1,
          srcReg2: src2,
          readsRegs: [src1, src2],
          writesRegs: [dst],
          opWidth: width,
          srcWidth: width,
        });
      }

      // Data-processing (1 source): bits[20:16] MUST be 00000.
      if (bits(word, 20, 16) !== 0) {
        return fail("undecodable", offset, bytes, "data-processing 1-source opcode2 != 0");
      }
      let opClass = "";
      let opName = "";
      if (opcode === 0) { opClass = "bitops"; opName = "rbit"; }
      else if (opcode === 1) { opClass = "bswap"; opName = "rev16"; }
      else if (opcode === 2) { opClass = "bswap"; opName = sf ? "rev32" : "rev"; }
      else if (opcode === 3 && sf) { opClass = "bswap"; opName = "rev"; }
      else if (opcode === 4) { opClass = "bitscan"; opName = "clz"; }
      else if (opcode === 5) { opClass = "bitscan"; opName = "cls"; }
      else {
        return fail("undecodable", offset, bytes, `unallocated data-processing 1-source opcode=${opcode}`);
      }
      return makeInsn(offset, bytes, opClass, opName, {
        dstReg: dst,
        srcReg: src1,
        readsRegs: [src1],
        writesRegs: [dst],
        opWidth: width,
        srcWidth: width,
      });
    }
  }

  // Data-processing (3 source): bit28 = 1, bit24 = 1.
  if (bit28 === 1 && bit24 === 1) {
    if (bits(word, 30, 29) !== 0) {
      return fail("undecodable", offset, bytes, "data-processing 3-source op54 != 00");
    }
    const op31 = bits(word, 23, 21);
    const rm = bits(word, 20, 16);
    const o0 = bit(word, 15);
    const ra = bits(word, 14, 10);
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);

    if (op31 === 0) {
      const dst = arm64GprName(rd, sf, false);
      const src1 = arm64GprName(rn, sf, false);
      const src2 = arm64GprName(rm, sf, false);
      const acc = arm64GprName(ra, sf, false);
      const isAlias = ra === 31;
      const name = o0 === 0 ? (isAlias ? "mul" : "madd") : (isAlias ? "mneg" : "msub");
      const reads = isAlias ? [src1, src2] : [src1, src2, acc];
      return makeInsn(offset, bytes, "imul", name, {
        dstReg: dst,
        srcReg: src1,
        srcReg2: src2,
        srcReg3: isAlias ? null : acc,
        readsRegs: reads,
        writesRegs: [dst],
        opWidth: width,
        srcWidth: width,
      });
    }
    if (sf && (op31 === 1 || op31 === 5)) {
      const unsigned = op31 === 5;
      const dst = arm64GprName(rd, true, false);
      const src1 = arm64GprName(rn, false, false);
      const src2 = arm64GprName(rm, false, false);
      const acc = arm64GprName(ra, true, false);
      const isAlias = ra === 31;
      const prefix = unsigned ? "u" : "s";
      const name = o0 === 0 ? (isAlias ? prefix + "mull" : prefix + "maddl") : (isAlias ? prefix + "mnegl" : prefix + "msubl");
      const reads = isAlias ? [src1, src2] : [src1, src2, acc];
      return makeInsn(offset, bytes, unsigned ? "mul" : "imul", name, {
        dstReg: dst,
        srcReg: src1,
        srcReg2: src2,
        srcReg3: isAlias ? null : acc,
        readsRegs: reads,
        writesRegs: [dst],
        opWidth: 64,
        srcWidth: 32,
      });
    }
    if (sf && (op31 === 2 || op31 === 6) && o0 === 0 && ra === 31) {
      const unsigned = op31 === 6;
      const dst = arm64GprName(rd, true, false);
      const src1 = arm64GprName(rn, true, false);
      const src2 = arm64GprName(rm, true, false);
      return makeInsn(offset, bytes, unsigned ? "mul" : "imul", unsigned ? "umulh" : "smulh", {
        dstReg: dst,
        srcReg: src1,
        srcReg2: src2,
        readsRegs: [src1, src2],
        writesRegs: [dst],
        opWidth: 64,
        srcWidth: 64,
      });
    }
  }

  return fail("undecodable", offset, bytes, "unallocated data-processing register instruction");
}

/** Advanced SIMD three same (`bit 31 = 0, bits[28:24] = 01110, bit 21 = 1, bit 10 = 1`). */
function decodeNeonThreeSame(word: number, offset: number, bytes: readonly number[]): OneResult {
  const qBit = bit(word, 30);
  const uBit = bit(word, 29);
  const size = bits(word, 23, 22);
  const rm = bits(word, 20, 16);
  const opcode = bits(word, 15, 11);
  const rn = bits(word, 9, 5);
  const rd = bits(word, 4, 0);

  const dst = arm64VecName(rd, "v");
  const src1 = arm64VecName(rn, "v");
  const src2 = arm64VecName(rm, "v");
  const opWidth: OperandWidth = qBit === 1 ? 128 : 64;

  // Bitwise ops: opcode === 00011.
  if (opcode === 3) {
    if (uBit === 0) {
      if (size === 2 && rn === rm) {
        return makeInsn(offset, bytes, "neon_mov", "mov", {
          dstReg: dst,
          srcReg: src1,
          readsRegs: [src1],
          writesRegs: [dst],
          opWidth,
          srcWidth: opWidth,
        });
      }
      const names = ["and", "bic", "orr", "orn"];
      return makeInsn(offset, bytes, "neon_bitwise", names[size] as string, {
        dstReg: dst,
        srcReg: src1,
        srcReg2: src2,
        readsRegs: [src1, src2],
        writesRegs: [dst],
        opWidth,
        srcWidth: opWidth,
      });
    }
    const names = ["eor", "bsl", "bit", "bif"];
    const name = names[size] as string;
    const reads = size === 0 ? [src1, src2] : [dst, src1, src2];
    return makeInsn(offset, bytes, "neon_bitwise", name, {
      dstReg: dst,
      srcReg: src1,
      srcReg2: src2,
      readsRegs: reads,
      writesRegs: [dst],
      opWidth,
      srcWidth: opWidth,
    });
  }

  // Vector integer ops supporting size=0..3 (size=3 requires Q=1).
  const size3NeedsQ = !(size === 3 && qBit === 0);
  if (opcode === 16 && size3NeedsQ) {
    return makeInsn(offset, bytes, "neon_arith", uBit === 0 ? "add" : "sub", {
      dstReg: dst, srcReg: src1, srcReg2: src2, readsRegs: [src1, src2], writesRegs: [dst], opWidth, srcWidth: opWidth,
    });
  }
  if (opcode === 23 && uBit === 0 && size3NeedsQ) {
    return makeInsn(offset, bytes, "neon_pairwise", "addp", {
      dstReg: dst, srcReg: src1, srcReg2: src2, readsRegs: [src1, src2], writesRegs: [dst], opWidth, srcWidth: opWidth,
    });
  }
  if ((opcode === 1 || opcode === 5) && size3NeedsQ) {
    const name = opcode === 1 ? (uBit === 0 ? "sqadd" : "uqadd") : (uBit === 0 ? "sqsub" : "uqsub");
    return makeInsn(offset, bytes, "neon_arith", name, {
      dstReg: dst, srcReg: src1, srcReg2: src2, readsRegs: [src1, src2], writesRegs: [dst], opWidth, srcWidth: opWidth,
    });
  }
  if ((opcode === 6 || opcode === 7 || opcode === 17) && size3NeedsQ) {
    let name = "";
    if (opcode === 6) name = uBit === 0 ? "cmgt" : "cmhi";
    else if (opcode === 7) name = uBit === 0 ? "cmge" : "cmhs";
    else name = uBit === 0 ? "cmtst" : "cmeq";
    return makeInsn(offset, bytes, "neon_cmp", name, {
      dstReg: dst, srcReg: src1, srcReg2: src2, readsRegs: [src1, src2], writesRegs: [dst], opWidth, srcWidth: opWidth,
    });
  }
  if ((opcode === 8 || opcode === 9 || opcode === 10 || opcode === 11) && size3NeedsQ) {
    let name = "";
    if (opcode === 8) name = uBit === 0 ? "sshl" : "ushl";
    else if (opcode === 9) name = uBit === 0 ? "sqshl" : "uqshl";
    else if (opcode === 10) name = uBit === 0 ? "srshl" : "urshl";
    else name = uBit === 0 ? "sqrshl" : "uqrshl";
    return makeInsn(offset, bytes, "neon_shift", name, {
      dstReg: dst, srcReg: src1, srcReg2: src2, readsRegs: [src1, src2], writesRegs: [dst], opWidth, srcWidth: opWidth,
    });
  }

  // Vector integer ops supporting size=0..2 only (8/16/32-bit lanes).
  if (size !== 3) {
    if (opcode === 0 || opcode === 2 || opcode === 4) {
      let name = "";
      if (opcode === 0) name = uBit === 0 ? "shadd" : "uhadd";
      else if (opcode === 2) name = uBit === 0 ? "srhadd" : "urhadd";
      else name = uBit === 0 ? "shsub" : "uhsub";
      return makeInsn(offset, bytes, "neon_arith", name, {
        dstReg: dst, srcReg: src1, srcReg2: src2, readsRegs: [src1, src2], writesRegs: [dst], opWidth, srcWidth: opWidth,
      });
    }
    if (opcode === 19 && uBit === 0) {
      return makeInsn(offset, bytes, "neon_arith", "mul", {
        dstReg: dst, srcReg: src1, srcReg2: src2, readsRegs: [src1, src2], writesRegs: [dst], opWidth, srcWidth: opWidth,
      });
    }
    if (opcode === 19 && uBit === 1 && size === 0) {
      return makeInsn(offset, bytes, "neon_arith", "pmul", {
        dstReg: dst, srcReg: src1, srcReg2: src2, readsRegs: [src1, src2], writesRegs: [dst], opWidth, srcWidth: opWidth,
      });
    }
    if (opcode === 18) {
      return makeInsn(offset, bytes, "neon_arith", uBit === 0 ? "mla" : "mls", {
        dstReg: dst, srcReg: src1, srcReg2: src2, readsRegs: [dst, src1, src2], writesRegs: [dst], opWidth, srcWidth: opWidth,
      });
    }
    if (opcode === 15) {
      return makeInsn(offset, bytes, "neon_arith", uBit === 0 ? "saba" : "uaba", {
        dstReg: dst, srcReg: src1, srcReg2: src2, readsRegs: [dst, src1, src2], writesRegs: [dst], opWidth, srcWidth: opWidth,
      });
    }
    if (opcode === 12 || opcode === 13 || opcode === 14) {
      let name = "";
      if (opcode === 12) name = uBit === 0 ? "smax" : "umax";
      else if (opcode === 13) name = uBit === 0 ? "smin" : "umin";
      else name = uBit === 0 ? "sabd" : "uabd";
      return makeInsn(offset, bytes, "neon_arith", name, {
        dstReg: dst, srcReg: src1, srcReg2: src2, readsRegs: [src1, src2], writesRegs: [dst], opWidth, srcWidth: opWidth,
      });
    }
    if (opcode === 20 || opcode === 21) {
      const name = opcode === 20 ? (uBit === 0 ? "smaxp" : "umaxp") : (uBit === 0 ? "sminp" : "uminp");
      return makeInsn(offset, bytes, "neon_pairwise", name, {
        dstReg: dst, srcReg: src1, srcReg2: src2, readsRegs: [src1, src2], writesRegs: [dst], opWidth, srcWidth: opWidth,
      });
    }
    if (opcode === 22 && (size === 1 || size === 2)) {
      return makeInsn(offset, bytes, "neon_arith", uBit === 0 ? "sqdmulh" : "sqrdmulh", {
        dstReg: dst, srcReg: src1, srcReg2: src2, readsRegs: [src1, src2], writesRegs: [dst], opWidth, srcWidth: opWidth,
      });
    }
  }

  // Vector FP ops: sz = size & 1 (0 => F32, 1 => F64 with Q=1), hiSize = (size >> 1) & 1.
  const sz = size & 1;
  const hiSize = (size >>> 1) & 1;
  if (!(sz === 1 && qBit === 0)) {
    let opClass = "";
    let name = "";
    let readsDst = false;
    if (hiSize === 0 && uBit === 0) {
      if (opcode === 24) { opClass = "neon_fp_arith"; name = "fmaxnm"; }
      else if (opcode === 25) { opClass = "neon_fp_arith"; name = "fmla"; readsDst = true; }
      else if (opcode === 26) { opClass = "neon_fp_arith"; name = "fadd"; }
      else if (opcode === 27) { opClass = "neon_fp_arith"; name = "fmulx"; }
      else if (opcode === 28) { opClass = "neon_cmp"; name = "fcmeq"; }
      else if (opcode === 30) { opClass = "neon_fp_arith"; name = "fmax"; }
      else if (opcode === 31) { opClass = "neon_fp_arith"; name = "frecps"; }
    } else if (hiSize === 1 && uBit === 0) {
      if (opcode === 24) { opClass = "neon_fp_arith"; name = "fminnm"; }
      else if (opcode === 25) { opClass = "neon_fp_arith"; name = "fmls"; readsDst = true; }
      else if (opcode === 26) { opClass = "neon_fp_arith"; name = "fsub"; }
      else if (opcode === 30) { opClass = "neon_fp_arith"; name = "fmin"; }
      else if (opcode === 31) { opClass = "neon_fp_arith"; name = "frsqrts"; }
    } else if (hiSize === 0 && uBit === 1) {
      if (opcode === 24) { opClass = "neon_fp_arith"; name = "fmaxnmp"; }
      else if (opcode === 26) { opClass = "neon_fp_arith"; name = "faddp"; }
      else if (opcode === 27) { opClass = "neon_fp_arith"; name = "fmul"; }
      else if (opcode === 28) { opClass = "neon_cmp"; name = "fcmge"; }
      else if (opcode === 29) { opClass = "neon_cmp"; name = "facge"; }
      else if (opcode === 30) { opClass = "neon_fp_arith"; name = "fmaxp"; }
      else if (opcode === 31) { opClass = "neon_fp_arith"; name = "fdiv"; }
    } else if (hiSize === 1 && uBit === 1) {
      if (opcode === 24) { opClass = "neon_fp_arith"; name = "fminnmp"; }
      else if (opcode === 26) { opClass = "neon_fp_arith"; name = "fabd"; }
      else if (opcode === 28) { opClass = "neon_cmp"; name = "fcmgt"; }
      else if (opcode === 29) { opClass = "neon_cmp"; name = "facgt"; }
      else if (opcode === 30) { opClass = "neon_fp_arith"; name = "fminp"; }
    }
    if (name !== "") {
      return makeInsn(offset, bytes, opClass, name, {
        dstReg: dst,
        srcReg: src1,
        srcReg2: src2,
        readsRegs: readsDst ? [dst, src1, src2] : [src1, src2],
        writesRegs: [dst],
        opWidth,
        srcWidth: opWidth,
      });
    }
  }

  return fail("undecodable", offset, bytes, "unallocated Advanced SIMD three-same instruction");
}

/** Advanced SIMD three different (`bit 31 = 0, bits[28:24] = 01110, bit 21 = 1, bits[11:10] = 00`). */
function decodeNeonThreeDiff(word: number, offset: number, bytes: readonly number[]): OneResult {
  const qBit = bit(word, 30);
  const uBit = bit(word, 29);
  const size = bits(word, 23, 22);
  const rm = bits(word, 20, 16);
  const opcode = bits(word, 15, 12);
  const rn = bits(word, 9, 5);
  const rd = bits(word, 4, 0);

  if (size <= 2) {
    const dst = arm64VecName(rd, "v");
    const src1 = arm64VecName(rn, "v");
    const src2 = arm64VecName(rm, "v");
    const dstArr = size === 0 ? "8h" : size === 1 ? "4s" : "2d";
    const narrowArr =
      size === 0
        ? (qBit === 1 ? "16b" : "8b")
        : size === 1
          ? (qBit === 1 ? "8h" : "4h")
          : (qBit === 1 ? "4s" : "2s");

    // Narrowing high-half add/sub (`addhn`/`raddhn`/`subhn`/`rsubhn`): opcode 4 or 6.
    if (opcode === 4 || opcode === 6) {
      const name =
        opcode === 4
          ? (uBit === 0 ? (qBit === 1 ? "addhn2" : "addhn") : (qBit === 1 ? "raddhn2" : "raddhn"))
          : (uBit === 0 ? (qBit === 1 ? "subhn2" : "subhn") : (qBit === 1 ? "rsubhn2" : "rsubhn"));
      return makeInsn(offset, bytes, "neon_narrow", name, {
        dstReg: dst,
        srcReg: src1,
        srcReg2: src2,
        readsRegs: qBit === 1 ? [dst, src1, src2] : [src1, src2],
        writesRegs: [dst],
        opWidth: qBit === 1 ? 128 : 64,
        srcWidth: 128,
        vecArrangements: [narrowArr, dstArr, dstArr],
      });
    }

    let name = "";
    let readsDst = false;
    let isWideSrc1 = false;
    if (opcode === 0) {
      name = uBit === 0 ? (qBit === 1 ? "saddl2" : "saddl") : (qBit === 1 ? "uaddl2" : "uaddl");
    } else if (opcode === 1) {
      name = uBit === 0 ? (qBit === 1 ? "saddw2" : "saddw") : (qBit === 1 ? "uaddw2" : "uaddw");
      isWideSrc1 = true;
    } else if (opcode === 2) {
      name = uBit === 0 ? (qBit === 1 ? "ssubl2" : "ssubl") : (qBit === 1 ? "usubl2" : "usubl");
    } else if (opcode === 3) {
      name = uBit === 0 ? (qBit === 1 ? "ssubw2" : "ssubw") : (qBit === 1 ? "usubw2" : "usubw");
      isWideSrc1 = true;
    } else if (opcode === 5) {
      name = uBit === 0 ? (qBit === 1 ? "sabal2" : "sabal") : (qBit === 1 ? "uabal2" : "uabal");
      readsDst = true;
    } else if (opcode === 7) {
      name = uBit === 0 ? (qBit === 1 ? "sabdl2" : "sabdl") : (qBit === 1 ? "uabdl2" : "uabdl");
    } else if (opcode === 8) {
      name = uBit === 0 ? (qBit === 1 ? "smlal2" : "smlal") : (qBit === 1 ? "umlal2" : "umlal");
      readsDst = true;
    } else if (opcode === 9 && uBit === 0 && size >= 1) {
      name = qBit === 1 ? "sqdmlal2" : "sqdmlal";
      readsDst = true;
    } else if (opcode === 10) {
      name = uBit === 0 ? (qBit === 1 ? "smlsl2" : "smlsl") : (qBit === 1 ? "umlsl2" : "umlsl");
      readsDst = true;
    } else if (opcode === 11 && uBit === 0 && size >= 1) {
      name = qBit === 1 ? "sqdmlsl2" : "sqdmlsl";
      readsDst = true;
    } else if (opcode === 12) {
      name = uBit === 0 ? (qBit === 1 ? "smull2" : "smull") : (qBit === 1 ? "umull2" : "umull");
    } else if (opcode === 13 && uBit === 0 && size >= 1) {
      name = qBit === 1 ? "sqdmull2" : "sqdmull";
    } else if (opcode === 14 && uBit === 0 && size === 0) {
      name = qBit === 1 ? "pmull2" : "pmull";
    }
    if (name !== "") {
      const srcWidth: OperandWidth = isWideSrc1 || qBit === 1 ? 128 : 64;
      return makeInsn(offset, bytes, "neon_arith", name, {
        dstReg: dst,
        srcReg: src1,
        srcReg2: src2,
        readsRegs: readsDst ? [dst, src1, src2] : [src1, src2],
        writesRegs: [dst],
        opWidth: 128,
        srcWidth,
        vecArrangements: isWideSrc1 ? [dstArr, dstArr, narrowArr] : [dstArr, narrowArr, narrowArr],
      });
    }
  }

  // FEAT_PMULL 64x64->128 polynomial multiply (`pmull` / `pmull2`): U=0, size=11, opcode=1110.
  if (uBit === 0 && size === 3 && opcode === 14) {
    const dst = arm64VecName(rd, "v");
    const src1 = arm64VecName(rn, "v");
    const src2 = arm64VecName(rm, "v");
    const name = qBit === 1 ? "pmull2" : "pmull";
    const srcArr = qBit === 1 ? "2d" : "1d";
    return makeInsn(offset, bytes, "neon_crypto", name, {
      dstReg: dst,
      srcReg: src1,
      srcReg2: src2,
      readsRegs: [src1, src2],
      writesRegs: [dst],
      opWidth: 128,
      srcWidth: qBit === 1 ? 128 : 64,
      vecArrangements: ["1q", srcArr, srcArr],
    });
  }

  return fail("undecodable", offset, bytes, "unallocated Advanced SIMD three-different instruction");
}

/** Advanced SIMD copy (`bit 31 = 0, bits[28:21] = 01110000, bit 15 = 0, bit 10 = 1`). */
function decodeNeonCopy(word: number, offset: number, bytes: readonly number[]): OneResult {
  const qBit = bit(word, 30);
  const op = bit(word, 29);
  const imm5 = bits(word, 20, 16);
  const imm4 = bits(word, 14, 11);
  const rn = bits(word, 9, 5);
  const rd = bits(word, 4, 0);
  if (imm5 === 0) {
    return fail("undecodable", offset, bytes, "SIMD copy imm5=0 is undefined");
  }
  // Lowest set bit of imm5 selects lane size: bit0=>B(0), bit1=>H(1), bit2=>S(2), bit3=>D(3), bit4=>invalid.
  let lane = 0;
  while (((imm5 >>> lane) & 1) === 0 && lane < 5) {
    lane += 1;
  }
  if (lane > 3) {
    return fail("undecodable", offset, bytes, "SIMD copy imm5=10000 is undefined");
  }

  // INS (element): op = 1, Q = 1.
  if (op === 1) {
    if (qBit !== 1) {
      return fail("undecodable", offset, bytes, "SIMD INS element requires Q=1");
    }
    const dst = arm64VecName(rd, "v");
    const src = arm64VecName(rn, "v");
    return makeInsn(offset, bytes, "neon_mov", "mov", {
      dstReg: dst,
      srcReg: src,
      readsRegs: [dst, src],
      writesRegs: [dst],
      opWidth: 128,
      srcWidth: 128,
    });
  }

  // op === 0: DUP (element), DUP (general), SMOV, UMOV, INS (general).
  if (imm4 === 0) {
    // DUP (element): Q=0 forbids lane=3 (D).
    if (qBit === 0 && lane === 3) {
      return fail("undecodable", offset, bytes, "64-bit DUP element cannot use D lane");
    }
    const dst = arm64VecName(rd, "v");
    const src = arm64VecName(rn, "v");
    const width: OperandWidth = qBit === 1 ? 128 : 64;
    return makeInsn(offset, bytes, "neon_shuffle", "dup", {
      dstReg: dst,
      srcReg: src,
      readsRegs: [src],
      writesRegs: [dst],
      opWidth: width,
      srcWidth: width,
    });
  }
  if (imm4 === 1) {
    // DUP (general): imm5 must be exact power of 2 (1, 2, 4, or 8 with Q=1).
    if (imm5 !== (1 << lane) || (qBit === 0 && lane === 3)) {
      return fail("undecodable", offset, bytes, "invalid DUP general imm5/Q");
    }
    const dst = arm64VecName(rd, "v");
    const src = arm64GprName(rn, lane === 3, false);
    const width: OperandWidth = qBit === 1 ? 128 : 64;
    return makeInsn(offset, bytes, "neon_shuffle", "dup", {
      dstReg: dst,
      srcReg: src,
      readsRegs: [src],
      writesRegs: [dst],
      opWidth: width,
      srcWidth: lane === 3 ? 64 : 32,
    });
  }
  if (imm4 === 3) {
    // INS (general): Q must be 1.
    if (qBit !== 1) {
      return fail("undecodable", offset, bytes, "INS general requires Q=1");
    }
    const dst = arm64VecName(rd, "v");
    const src = arm64GprName(rn, lane === 3, false);
    return makeInsn(offset, bytes, "neon_mov", "mov", {
      dstReg: dst,
      srcReg: src,
      readsRegs: [dst, src],
      writesRegs: [dst],
      opWidth: 128,
      srcWidth: lane === 3 ? 64 : 32,
    });
  }
  if (imm4 === 5) {
    // SMOV: Q=0 allows B,H (lane 0,1); Q=1 allows B,H,S (lane 0,1,2).
    if ((qBit === 0 && lane >= 2) || (qBit === 1 && lane >= 3)) {
      return fail("undecodable", offset, bytes, "invalid SMOV lane for Q");
    }
    const dst = arm64GprName(rd, qBit === 1, false);
    const src = arm64VecName(rn, "v");
    return makeInsn(offset, bytes, "neon_mov", "smov", {
      dstReg: dst,
      srcReg: src,
      readsRegs: [src],
      writesRegs: [dst],
      opWidth: qBit === 1 ? 64 : 32,
      srcWidth: (8 << lane) as OperandWidth,
    });
  }
  if (imm4 === 7) {
    // UMOV: Q=0 allows B,H,S (lane 0,1,2); Q=1 allows D (lane 3) only.
    if ((qBit === 0 && lane === 3) || (qBit === 1 && lane !== 3)) {
      return fail("undecodable", offset, bytes, "invalid UMOV lane for Q");
    }
    const dst = arm64GprName(rd, qBit === 1, false);
    const src = arm64VecName(rn, "v");
    const name = lane >= 2 ? "mov" : "umov";
    return makeInsn(offset, bytes, "neon_mov", name, {
      dstReg: dst,
      srcReg: src,
      readsRegs: [src],
      writesRegs: [dst],
      opWidth: qBit === 1 ? 64 : 32,
      srcWidth: (8 << lane) as OperandWidth,
    });
  }

  return fail("undecodable", offset, bytes, "unallocated Advanced SIMD copy instruction");
}

/** Advanced SIMD two-register miscellaneous (`bit 31=0, bits[28:24]=01110, bits[21:17]=10000, bits[11:10]=10`). */
function decodeNeonTwoRegMisc(word: number, offset: number, bytes: readonly number[]): OneResult {
  const qBit = bit(word, 30);
  const uBit = bit(word, 29);
  const size = bits(word, 23, 22);
  const opcode = bits(word, 16, 12);
  const rn = bits(word, 9, 5);
  const rd = bits(word, 4, 0);

  const dst = arm64VecName(rd, "v");
  const src = arm64VecName(rn, "v");
  const opWidth: OperandWidth = qBit === 1 ? 128 : 64;

  // Byte/lane permutes and bitwise ops.
  if (uBit === 0 && opcode === 0 && size <= 2) {
    return makeInsn(offset, bytes, "neon_shuffle", "rev64", {
      dstReg: dst, srcReg: src, readsRegs: [src], writesRegs: [dst], opWidth, srcWidth: opWidth,
    });
  }
  if (uBit === 1 && opcode === 0 && size <= 1) {
    return makeInsn(offset, bytes, "neon_shuffle", "rev32", {
      dstReg: dst, srcReg: src, readsRegs: [src], writesRegs: [dst], opWidth, srcWidth: opWidth,
    });
  }
  if (uBit === 0 && opcode === 1 && size === 0) {
    return makeInsn(offset, bytes, "neon_shuffle", "rev16", {
      dstReg: dst, srcReg: src, readsRegs: [src], writesRegs: [dst], opWidth, srcWidth: opWidth,
    });
  }
  if (opcode === 5 && size === 0) {
    return makeInsn(offset, bytes, uBit === 0 ? "neon_arith" : "neon_bitwise", uBit === 0 ? "cnt" : "mvn", {
      dstReg: dst, srcReg: src, readsRegs: [src], writesRegs: [dst], opWidth, srcWidth: opWidth,
    });
  }
  if (uBit === 1 && opcode === 5 && size === 1) {
    return makeInsn(offset, bytes, "neon_bitwise", "rbit", {
      dstReg: dst, srcReg: src, readsRegs: [src], writesRegs: [dst], opWidth, srcWidth: opWidth,
    });
  }
  if (opcode === 4 && size <= 2) {
    return makeInsn(offset, bytes, "neon_arith", uBit === 0 ? "cls" : "clz", {
      dstReg: dst, srcReg: src, readsRegs: [src], writesRegs: [dst], opWidth, srcWidth: opWidth,
    });
  }
  // SADDLP / UADDLP (opcode=2) and SADALP / UADALP (opcode=6): size in 0..2 (size=3 is unallocated).
  if ((opcode === 2 || opcode === 6) && size <= 2) {
    const accumulate = opcode === 6;
    const name = accumulate
      ? (uBit === 0 ? "sadalp" : "uadalp")
      : (uBit === 0 ? "saddlp" : "uaddlp");
    return makeInsn(offset, bytes, "neon_pairwise", name, {
      dstReg: dst,
      srcReg: src,
      readsRegs: accumulate ? [dst, src] : [src],
      writesRegs: [dst],
      opWidth,
      srcWidth: opWidth,
    });
  }
  // XTN / XTN2 (U=0, opc=18), SQXTUN / SQXTUN2 (U=1, opc=18), SQXTN / SQXTN2 (U=0, opc=20), UQXTN / UQXTN2 (U=1, opc=20).
  if ((opcode === 18 || opcode === 20) && size <= 2) {
    let name: string;
    if (opcode === 18) {
      name = uBit === 0 ? (qBit === 1 ? "xtn2" : "xtn") : (qBit === 1 ? "sqxtun2" : "sqxtun");
    } else {
      name = uBit === 0 ? (qBit === 1 ? "sqxtn2" : "sqxtn") : (qBit === 1 ? "uqxtn2" : "uqxtn");
    }
    return makeInsn(offset, bytes, "neon_narrow", name, {
      dstReg: dst,
      srcReg: src,
      readsRegs: qBit === 1 ? [dst, src] : [src],
      writesRegs: [dst],
      opWidth,
      srcWidth: 128,
    });
  }
  // SHLL / SHLL2: U=1, opcode=10011 (19), size in 0..2 (shift left long by element size).
  if (uBit === 1 && opcode === 19 && size <= 2) {
    return makeInsn(offset, bytes, "neon_shift", qBit === 1 ? "shll2" : "shll", {
      dstReg: dst,
      srcReg: src,
      readsRegs: [src],
      writesRegs: [dst],
      immediate: 8 << size,
      opWidth: 128,
      srcWidth: qBit === 1 ? 128 : 64,
    });
  }

  // Integer abs / neg / sqabs / sqneg / suqadd / usqadd / compare-with-zero (size=3 requires Q=1).
  const size3Ok = !(size === 3 && qBit === 0);
  if (opcode === 3 && size3Ok) {
    return makeInsn(offset, bytes, "neon_arith", uBit === 0 ? "suqadd" : "usqadd", {
      dstReg: dst, srcReg: src, readsRegs: [dst, src], writesRegs: [dst], opWidth, srcWidth: opWidth,
    });
  }
  if (opcode === 7 && size3Ok) {
    return makeInsn(offset, bytes, "neon_arith", uBit === 0 ? "sqabs" : "sqneg", {
      dstReg: dst, srcReg: src, readsRegs: [src], writesRegs: [dst], opWidth, srcWidth: opWidth,
    });
  }
  if (opcode === 11 && size3Ok) {
    return makeInsn(offset, bytes, "neon_arith", uBit === 0 ? "abs" : "neg", {
      dstReg: dst, srcReg: src, readsRegs: [src], writesRegs: [dst], opWidth, srcWidth: opWidth,
    });
  }
  if ((opcode === 8 || opcode === 9 || opcode === 10) && size3Ok) {
    let name = "";
    if (opcode === 8) name = uBit === 0 ? "cmgt" : "cmge";
    else if (opcode === 9) name = uBit === 0 ? "cmeq" : "cmle";
    else if (uBit === 0) name = "cmlt";
    if (name !== "") {
      return makeInsn(offset, bytes, "neon_cmp", name, {
        dstReg: dst, srcReg: src, readsRegs: [src], writesRegs: [dst], opWidth, srcWidth: opWidth,
      });
    }
  }

  // Narrowing/widening FP conversions (`fcvtn`, `fcvtl`, `fcvtxn`, `bfcvtn`) allow sz=1 with Q=0 (.2s <-> .2d).
  const sz = size & 1;
  const hiSize = (size >>> 1) & 1;
  if (opcode === 23 && uBit === 0 && hiSize === 0) {
    // FCVTL / FCVTL2: sz=0 (4h/8h -> 4s), sz=1 (2s/4s -> 2d).
    return makeInsn(offset, bytes, "neon_cvt", qBit === 1 ? "fcvtl2" : "fcvtl", {
      dstReg: dst,
      srcReg: src,
      readsRegs: [src],
      writesRegs: [dst],
      opWidth: 128,
      srcWidth: qBit === 1 ? 128 : 64,
    });
  }
  if (opcode === 22 && uBit === 0 && hiSize === 0) {
    // FCVTN / FCVTN2: sz=0 (4s -> 4h/8h), sz=1 (2d -> 2s/4s).
    return makeInsn(offset, bytes, "neon_cvt", qBit === 1 ? "fcvtn2" : "fcvtn", {
      dstReg: dst,
      srcReg: src,
      readsRegs: qBit === 1 ? [dst, src] : [src],
      writesRegs: [dst],
      opWidth,
      srcWidth: 128,
    });
  }
  if (opcode === 22 && uBit === 1 && hiSize === 0 && sz === 1) {
    // FCVTXN / FCVTXN2: 2d -> 2s/4s.
    return makeInsn(offset, bytes, "neon_cvt", qBit === 1 ? "fcvtxn2" : "fcvtxn", {
      dstReg: dst,
      srcReg: src,
      readsRegs: qBit === 1 ? [dst, src] : [src],
      writesRegs: [dst],
      opWidth,
      srcWidth: 128,
    });
  }
  if (opcode === 22 && uBit === 0 && hiSize === 1 && sz === 0) {
    // FEAT_BF16 BFCVTN / BFCVTN2: 4s -> 4h/8h.
    return makeInsn(offset, bytes, "neon_cvt", qBit === 1 ? "bfcvtn2" : "bfcvtn", {
      dstReg: dst,
      srcReg: src,
      readsRegs: qBit === 1 ? [dst, src] : [src],
      writesRegs: [dst],
      opWidth,
      srcWidth: 128,
    });
  }

  // Floating-point two-reg misc: sz = size & 1 (0=>F32, 1=>F64 with Q=1), hiSize = (size >>> 1) & 1.
  if (!(sz === 1 && qBit === 0)) {
    let opClass = "";
    let name = "";
    if (hiSize === 1) {
      if (opcode === 12) { opClass = "neon_cmp"; name = uBit === 0 ? "fcmgt" : "fcmge"; }
      else if (opcode === 13) { opClass = "neon_cmp"; name = uBit === 0 ? "fcmeq" : "fcmle"; }
      else if (opcode === 14 && uBit === 0) { opClass = "neon_cmp"; name = "fcmlt"; }
      else if (opcode === 15) { opClass = "neon_fp_arith"; name = uBit === 0 ? "fabs" : "fneg"; }
      else if (opcode === 24 && uBit === 0) { opClass = "neon_fp_arith"; name = "frintp"; }
      else if (opcode === 25) { opClass = "neon_fp_arith"; name = uBit === 0 ? "frintz" : "frinti"; }
      else if (opcode === 26) { opClass = "neon_cvt"; name = uBit === 0 ? "fcvtps" : "fcvtpu"; }
      else if (opcode === 27) { opClass = "neon_cvt"; name = uBit === 0 ? "fcvtzs" : "fcvtzu"; }
      else if (opcode === 29) { opClass = "neon_fp_arith"; name = uBit === 0 ? "frecpe" : "frsqrte"; }
      else if (opcode === 31 && uBit === 1) { opClass = "neon_fp_arith"; name = "fsqrt"; }
    } else {
      if (opcode === 24) { opClass = "neon_fp_arith"; name = uBit === 0 ? "frintn" : "frinta"; }
      else if (opcode === 25) { opClass = "neon_fp_arith"; name = uBit === 0 ? "frintm" : "frintx"; }
      else if (opcode === 26) { opClass = "neon_cvt"; name = uBit === 0 ? "fcvtns" : "fcvtnu"; }
      else if (opcode === 27) { opClass = "neon_cvt"; name = uBit === 0 ? "fcvtms" : "fcvtmu"; }
      else if (opcode === 28) { opClass = "neon_cvt"; name = uBit === 0 ? "fcvtas" : "fcvtau"; }
      else if (opcode === 29) { opClass = "neon_cvt"; name = uBit === 0 ? "scvtf" : "ucvtf"; }
    }
    if (name !== "") {
      return makeInsn(offset, bytes, opClass, name, {
        dstReg: dst, srcReg: src, readsRegs: [src], writesRegs: [dst], opWidth, srcWidth: opWidth,
      });
    }
  }

  return fail("undecodable", offset, bytes, "unallocated Advanced SIMD two-register misc instruction");
}

/** Advanced SIMD across lanes (`bit 31=0, bits[28:24]=01110, bits[21:17]=11000, bits[11:10]=10`). */
function decodeNeonAcrossLanes(word: number, offset: number, bytes: readonly number[]): OneResult {
  const qBit = bit(word, 30);
  const uBit = bit(word, 29);
  const size = bits(word, 23, 22);
  const opcode = bits(word, 16, 12);
  const rn = bits(word, 9, 5);
  const rd = bits(word, 4, 0);
  const src = arm64VecName(rn, "v");
  const srcWidth: OperandWidth = qBit === 1 ? 128 : 64;

  // Integer across lanes: size in {0, 1, 2}, with size=2 requiring Q=1 (4s; 2s is undefined for int across lanes).
  const intValid = size === 0 || size === 1 || (size === 2 && qBit === 1);
  if (intValid) {
    if (opcode === 3) {
      const dstPrefix: Arm64VecPrefix = size === 0 ? "h" : size === 1 ? "s" : "d";
      const dst = arm64VecName(rd, dstPrefix);
      return makeInsn(offset, bytes, "neon_arith", uBit === 0 ? "saddlv" : "uaddlv", {
        dstReg: dst, srcReg: src, readsRegs: [src], writesRegs: [dst],
        opWidth: (16 << size) as OperandWidth, srcWidth,
      });
    }
    if (opcode === 10 || opcode === 26 || (opcode === 27 && uBit === 0)) {
      const dstPrefix: Arm64VecPrefix = size === 0 ? "b" : size === 1 ? "h" : "s";
      const dst = arm64VecName(rd, dstPrefix);
      let name = "";
      if (opcode === 10) name = uBit === 0 ? "smaxv" : "umaxv";
      else if (opcode === 26) name = uBit === 0 ? "sminv" : "uminv";
      else name = "addv";
      return makeInsn(offset, bytes, "neon_arith", name, {
        dstReg: dst, srcReg: src, readsRegs: [src], writesRegs: [dst],
        opWidth: (8 << size) as OperandWidth, srcWidth,
      });
    }
  }

  // Floating-point across lanes F32: Q=1, U=1, sz=0 (size bit 0 == 0, i.e. .4s -> sN).
  if (qBit === 1 && uBit === 1 && (size & 1) === 0) {
    const isMin = (size & 2) !== 0;
    let name = "";
    if (opcode === 12) name = isMin ? "fminnmv" : "fmaxnmv";
    else if (opcode === 15) name = isMin ? "fminv" : "fmaxv";
    if (name !== "") {
      const dst = arm64VecName(rd, "s");
      return makeInsn(offset, bytes, "neon_fp_arith", name, {
        dstReg: dst, srcReg: src, readsRegs: [src], writesRegs: [dst], opWidth: 32, srcWidth: 128,
      });
    }
  }

  // FEAT_FP16 across lanes: U=0, (size & 1) === 0 (.4h or .8h -> hN).
  if (uBit === 0 && (size & 1) === 0) {
    const isMin = (size & 2) !== 0;
    let name = "";
    if (opcode === 12) name = isMin ? "fminnmv" : "fmaxnmv";
    else if (opcode === 15) name = isMin ? "fminv" : "fmaxv";
    if (name !== "") {
      const dst = arm64VecName(rd, "h");
      const srcArr = qBit === 1 ? "8h" : "4h";
      return makeInsn(offset, bytes, "neon_fp_arith", name, {
        dstReg: dst, srcReg: src, readsRegs: [src], writesRegs: [dst], opWidth: 16, srcWidth,
        vecArrangements: ["h", srcArr],
      });
    }
  }

  return fail("undecodable", offset, bytes, "unallocated Advanced SIMD across-lanes instruction");
}

/** Advanced SIMD modified immediate (`bit 31=0, bits[28:19]=0111100000, bit 10=1`). */
function decodeNeonModImm(word: number, offset: number, bytes: readonly number[]): OneResult {
  const qBit = bit(word, 30);
  const op = bit(word, 29);
  const abc = bits(word, 18, 16);
  const cmode = bits(word, 15, 12);
  const o2 = bit(word, 11);
  const defgh = bits(word, 9, 5);
  const rd = bits(word, 4, 0);
  const imm8 = ((abc << 5) | defgh) & 0xff;
  const dst = arm64VecName(rd, "v");
  const opWidth: OperandWidth = qBit === 1 ? 128 : 64;

  // FEAT_FP16 FMOV vector immediate: op=0, cmode=15, o2=1.
  if (o2 === 1) {
    if (op === 0 && cmode === 15) {
      return makeInsn(offset, bytes, "neon_mov", "fmov", {
        dstReg: dst, writesRegs: [dst], opWidth, srcWidth: opWidth,
        vecArrangements: [qBit === 1 ? "8h" : "4h"],
      });
    }
    return fail("undecodable", offset, bytes, "Advanced SIMD modified immediate o2=1 requires op=0 and cmode=15");
  }

  // Check valid (op, cmode) combinations per ARMv8.0-A Table C4-103.
  if (op === 0) {
    if ((cmode & 1) === 0 && cmode <= 6) {
      // MOVI 32-bit shifted
      return makeInsn(offset, bytes, "neon_mov", "movi", {
        dstReg: dst, writesRegs: [dst], immediate: imm8, opWidth, srcWidth: opWidth,
      });
    }
    if ((cmode & 1) === 1 && cmode <= 7) {
      // ORR 32-bit shifted
      return makeInsn(offset, bytes, "neon_bitwise", "orr", {
        dstReg: dst, readsRegs: [dst], writesRegs: [dst], immediate: imm8, opWidth, srcWidth: opWidth,
      });
    }
    if (cmode === 8 || cmode === 10) {
      // MOVI 16-bit shifted
      return makeInsn(offset, bytes, "neon_mov", "movi", {
        dstReg: dst, writesRegs: [dst], immediate: imm8, opWidth, srcWidth: opWidth,
      });
    }
    if (cmode === 9 || cmode === 11) {
      // ORR 16-bit shifted
      return makeInsn(offset, bytes, "neon_bitwise", "orr", {
        dstReg: dst, readsRegs: [dst], writesRegs: [dst], immediate: imm8, opWidth, srcWidth: opWidth,
      });
    }
    if (cmode === 12 || cmode === 13 || cmode === 14) {
      // MOVI 32-bit shifting ones or 8-bit
      return makeInsn(offset, bytes, "neon_mov", "movi", {
        dstReg: dst, writesRegs: [dst], immediate: imm8, opWidth, srcWidth: opWidth,
      });
    }
    if (cmode === 15) {
      // FMOV 32-bit vector
      return makeInsn(offset, bytes, "neon_mov", "fmov", {
        dstReg: dst, writesRegs: [dst], opWidth, srcWidth: opWidth,
      });
    }
  } else {
    // op === 1
    if ((cmode & 1) === 0 && cmode <= 6) {
      return makeInsn(offset, bytes, "neon_mov", "mvni", {
        dstReg: dst, writesRegs: [dst], immediate: imm8, opWidth, srcWidth: opWidth,
      });
    }
    if ((cmode & 1) === 1 && cmode <= 7) {
      return makeInsn(offset, bytes, "neon_bitwise", "bic", {
        dstReg: dst, readsRegs: [dst], writesRegs: [dst], immediate: imm8, opWidth, srcWidth: opWidth,
      });
    }
    if (cmode === 8 || cmode === 10) {
      return makeInsn(offset, bytes, "neon_mov", "mvni", {
        dstReg: dst, writesRegs: [dst], immediate: imm8, opWidth, srcWidth: opWidth,
      });
    }
    if (cmode === 9 || cmode === 11) {
      return makeInsn(offset, bytes, "neon_bitwise", "bic", {
        dstReg: dst, readsRegs: [dst], writesRegs: [dst], immediate: imm8, opWidth, srcWidth: opWidth,
      });
    }
    if (cmode === 12 || cmode === 13) {
      return makeInsn(offset, bytes, "neon_mov", "mvni", {
        dstReg: dst, writesRegs: [dst], immediate: imm8, opWidth, srcWidth: opWidth,
      });
    }
    if (cmode === 14) {
      // MOVI 64-bit scalar (Q=0 -> dN) or 2d vector (Q=1 -> vN.2d)
      const reg = qBit === 1 ? dst : arm64VecName(rd, "d");
      return makeInsn(offset, bytes, "neon_mov", "movi", {
        dstReg: reg, writesRegs: [reg], opWidth, srcWidth: opWidth,
      });
    }
    if (cmode === 15 && qBit === 1) {
      // FMOV 64-bit 2d vector (Q=0 is UNDEFINED)
      return makeInsn(offset, bytes, "neon_mov", "fmov", {
        dstReg: dst, writesRegs: [dst], opWidth: 128, srcWidth: 128,
      });
    }
  }

  return fail("undecodable", offset, bytes, "unallocated Advanced SIMD modified immediate");
}

/** Advanced SIMD three same FP16 (`bit 31=0, bits[28:24]=01110, bits[22:21]=10, bits[15:14]=00, bit 10=1`). */
function decodeNeonThreeSameFp16(word: number, offset: number, bytes: readonly number[]): OneResult {
  const qBit = bit(word, 30);
  const uBit = bit(word, 29);
  const aBit = bit(word, 23);
  const rm = bits(word, 20, 16);
  const opcode = bits(word, 13, 11);
  const rn = bits(word, 9, 5);
  const rd = bits(word, 4, 0);
  const dst = arm64VecName(rd, "v");
  const src1 = arm64VecName(rn, "v");
  const src2 = arm64VecName(rm, "v");
  const opWidth: OperandWidth = qBit === 1 ? 128 : 64;
  const arr = qBit === 1 ? "8h" : "4h";

  let opClass = "";
  let name = "";
  let readsDst = false;
  if (aBit === 0 && uBit === 0) {
    if (opcode === 0) { opClass = "neon_fp_arith"; name = "fmaxnm"; }
    else if (opcode === 1) { opClass = "neon_fp_arith"; name = "fmla"; readsDst = true; }
    else if (opcode === 2) { opClass = "neon_fp_arith"; name = "fadd"; }
    else if (opcode === 3) { opClass = "neon_fp_arith"; name = "fmulx"; }
    else if (opcode === 4) { opClass = "neon_cmp"; name = "fcmeq"; }
    else if (opcode === 6) { opClass = "neon_fp_arith"; name = "fmax"; }
    else if (opcode === 7) { opClass = "neon_fp_arith"; name = "frecps"; }
  } else if (aBit === 1 && uBit === 0) {
    if (opcode === 0) { opClass = "neon_fp_arith"; name = "fminnm"; }
    else if (opcode === 1) { opClass = "neon_fp_arith"; name = "fmls"; readsDst = true; }
    else if (opcode === 2) { opClass = "neon_fp_arith"; name = "fsub"; }
    else if (opcode === 6) { opClass = "neon_fp_arith"; name = "fmin"; }
    else if (opcode === 7) { opClass = "neon_fp_arith"; name = "frsqrts"; }
  } else if (aBit === 0 && uBit === 1) {
    if (opcode === 0) { opClass = "neon_fp_arith"; name = "fmaxnmp"; }
    else if (opcode === 2) { opClass = "neon_fp_arith"; name = "faddp"; }
    else if (opcode === 3) { opClass = "neon_fp_arith"; name = "fmul"; }
    else if (opcode === 4) { opClass = "neon_cmp"; name = "fcmge"; }
    else if (opcode === 5) { opClass = "neon_cmp"; name = "facge"; }
    else if (opcode === 6) { opClass = "neon_fp_arith"; name = "fmaxp"; }
    else if (opcode === 7) { opClass = "neon_fp_arith"; name = "fdiv"; }
  } else {
    if (opcode === 0) { opClass = "neon_fp_arith"; name = "fminnmp"; }
    else if (opcode === 2) { opClass = "neon_fp_arith"; name = "fabd"; }
    else if (opcode === 4) { opClass = "neon_cmp"; name = "fcmgt"; }
    else if (opcode === 5) { opClass = "neon_cmp"; name = "facgt"; }
    else if (opcode === 6) { opClass = "neon_fp_arith"; name = "fminp"; }
  }
  if (name === "") {
    return fail("undecodable", offset, bytes, "unallocated Advanced SIMD three-same FP16 instruction");
  }
  return makeInsn(offset, bytes, opClass, name, {
    dstReg: dst,
    srcReg: src1,
    srcReg2: src2,
    readsRegs: readsDst ? [dst, src1, src2] : [src1, src2],
    writesRegs: [dst],
    opWidth,
    srcWidth: opWidth,
    vecArrangements: [arr, arr, arr],
  });
}

/** Advanced SIMD two-register miscellaneous FP16 (`bit 31=0, bits[28:24]=01110, bits[22:17]=111100, bits[11:10]=10`). */
function decodeNeonTwoRegMiscFp16(word: number, offset: number, bytes: readonly number[]): OneResult {
  const qBit = bit(word, 30);
  const uBit = bit(word, 29);
  const aBit = bit(word, 23);
  const opcode = bits(word, 16, 12);
  const rn = bits(word, 9, 5);
  const rd = bits(word, 4, 0);
  const dst = arm64VecName(rd, "v");
  const src = arm64VecName(rn, "v");
  const opWidth: OperandWidth = qBit === 1 ? 128 : 64;
  const arr = qBit === 1 ? "8h" : "4h";

  let opClass = "";
  let name = "";
  if (aBit === 1) {
    if (opcode === 12) { opClass = "neon_cmp"; name = uBit === 0 ? "fcmgt" : "fcmge"; }
    else if (opcode === 13) { opClass = "neon_cmp"; name = uBit === 0 ? "fcmeq" : "fcmle"; }
    else if (opcode === 14 && uBit === 0) { opClass = "neon_cmp"; name = "fcmlt"; }
    else if (opcode === 15) { opClass = "neon_fp_arith"; name = uBit === 0 ? "fabs" : "fneg"; }
    else if (opcode === 24 && uBit === 0) { opClass = "neon_fp_arith"; name = "frintp"; }
    else if (opcode === 25) { opClass = "neon_fp_arith"; name = uBit === 0 ? "frintz" : "frinti"; }
    else if (opcode === 26) { opClass = "neon_cvt"; name = uBit === 0 ? "fcvtps" : "fcvtpu"; }
    else if (opcode === 27) { opClass = "neon_cvt"; name = uBit === 0 ? "fcvtzs" : "fcvtzu"; }
    else if (opcode === 29) { opClass = "neon_fp_arith"; name = uBit === 0 ? "frecpe" : "frsqrte"; }
    else if (opcode === 31 && uBit === 1) { opClass = "neon_fp_arith"; name = "fsqrt"; }
  } else {
    if (opcode === 24) { opClass = "neon_fp_arith"; name = uBit === 0 ? "frintn" : "frinta"; }
    else if (opcode === 25) { opClass = "neon_fp_arith"; name = uBit === 0 ? "frintm" : "frintx"; }
    else if (opcode === 26) { opClass = "neon_cvt"; name = uBit === 0 ? "fcvtns" : "fcvtnu"; }
    else if (opcode === 27) { opClass = "neon_cvt"; name = uBit === 0 ? "fcvtms" : "fcvtmu"; }
    else if (opcode === 28) { opClass = "neon_cvt"; name = uBit === 0 ? "fcvtas" : "fcvtau"; }
    else if (opcode === 29) { opClass = "neon_cvt"; name = uBit === 0 ? "scvtf" : "ucvtf"; }
  }
  if (name === "") {
    return fail("undecodable", offset, bytes, "unallocated Advanced SIMD two-register misc FP16 instruction");
  }
  return makeInsn(offset, bytes, opClass, name, {
    dstReg: dst,
    srcReg: src,
    readsRegs: [src],
    writesRegs: [dst],
    opWidth,
    srcWidth: opWidth,
    vecArrangements: [arr, arr],
  });
}

/** Advanced SIMD vector by indexed element (`bit 31=0, bits[28:24]=01111, bit 10=0`). */
function decodeNeonIndexed(word: number, offset: number, bytes: readonly number[]): OneResult {
  const qBit = bit(word, 30);
  const uBit = bit(word, 29);
  const size = bits(word, 23, 22);
  const lBit = bit(word, 21);
  const mBit = bit(word, 20);
  const rmLow = bits(word, 19, 16);
  const opcode = bits(word, 15, 12);
  const hBit = bit(word, 11);
  const rn = bits(word, 9, 5);
  const rd = bits(word, 4, 0);

  const dst = arm64VecName(rd, "v");
  const src1 = arm64VecName(rn, "v");
  const opWidth: OperandWidth = qBit === 1 ? 128 : 64;

  // DotProd indexed (`sdot`/`udot`): size=2, opcode=14, Vm = M:Rm, index = H:L.
  if (size === 2 && opcode === 14) {
    const src2 = arm64VecName((mBit << 4) | rmLow, "v");
    const idx = (hBit << 1) | lBit;
    const dstArr = qBit === 1 ? "4s" : "2s";
    const srcArr = qBit === 1 ? "16b" : "8b";
    return makeInsn(offset, bytes, "neon_arith", uBit === 0 ? "sdot" : "udot", {
      dstReg: dst,
      srcReg: src1,
      srcReg2: src2,
      readsRegs: [dst, src1, src2],
      writesRegs: [dst],
      opWidth,
      srcWidth: opWidth,
      vecArrangements: [dstArr, srcArr, `4b[${idx}]`],
    });
  }

  // FEAT_I8MM / FEAT_BF16 indexed: U=0, opcode=15.
  if (uBit === 0 && opcode === 15) {
    if (size === 2 || size === 0) {
      // USDOT (size=2) / SUDOT (size=0) indexed: Vm = M:Rm, index = H:L.
      const src2 = arm64VecName((mBit << 4) | rmLow, "v");
      const idx = (hBit << 1) | lBit;
      const dstArr = qBit === 1 ? "4s" : "2s";
      const srcArr = qBit === 1 ? "16b" : "8b";
      return makeInsn(offset, bytes, "neon_arith", size === 2 ? "usdot" : "sudot", {
        dstReg: dst,
        srcReg: src1,
        srcReg2: src2,
        readsRegs: [dst, src1, src2],
        writesRegs: [dst],
        opWidth,
        srcWidth: opWidth,
        vecArrangements: [dstArr, srcArr, `4b[${idx}]`],
      });
    }
    if (size === 1) {
      // BFDOT indexed: Vm = M:Rm, index = H:L.
      const src2 = arm64VecName((mBit << 4) | rmLow, "v");
      const idx = (hBit << 1) | lBit;
      const dstArr = qBit === 1 ? "4s" : "2s";
      const srcArr = qBit === 1 ? "8h" : "4h";
      return makeInsn(offset, bytes, "neon_fp_arith", "bfdot", {
        dstReg: dst,
        srcReg: src1,
        srcReg2: src2,
        readsRegs: [dst, src1, src2],
        writesRegs: [dst],
        opWidth,
        srcWidth: opWidth,
        vecArrangements: [dstArr, srcArr, `2h[${idx}]`],
      });
    }
    // size === 3: BFMLALB (Q=0) / BFMLALT (Q=1) indexed: Vm = 0:Rm, index = H:L:M.
    const src2 = arm64VecName(rmLow, "v");
    const idx = (hBit << 2) | (lBit << 1) | mBit;
    return makeInsn(offset, bytes, "neon_fp_arith", qBit === 1 ? "bfmlalt" : "bfmlalb", {
      dstReg: dst,
      srcReg: src1,
      srcReg2: src2,
      readsRegs: [dst, src1, src2],
      writesRegs: [dst],
      opWidth: 128,
      srcWidth: 128,
      vecArrangements: ["4s", "8h", `h[${idx}]`],
    });
  }

  // Floating-point indexed (`fmla`/`fmls`/`fmul`/`fmulx`):
  //   FP16 (`size=0`): Vm = 0:Rm, index = H:L:M
  //   FP32 (`size=2`): Vm = M:Rm, index = H:L
  //   FP64 (`size=3`): requires Q=1 && L=0, Vm = M:Rm, index = H
  if ((opcode === 1 || opcode === 5 || opcode === 9) && (size === 0 || size === 2 || size === 3)) {
    let name = "";
    let readsDst = false;
    if (uBit === 0 && opcode === 1) { name = "fmla"; readsDst = true; }
    else if (uBit === 0 && opcode === 5) { name = "fmls"; readsDst = true; }
    else if (uBit === 0 && opcode === 9) { name = "fmul"; }
    else if (uBit === 1 && opcode === 9) { name = "fmulx"; }
    if (name !== "") {
      if (size === 3 && (qBit === 0 || lBit !== 0)) {
        return fail("undecodable", offset, bytes, "F64 indexed FP requires Q=1 and L=0");
      }
      const vmIdx = size === 0 ? rmLow : ((mBit << 4) | rmLow);
      const laneIdx = size === 0 ? ((hBit << 2) | (lBit << 1) | mBit) : size === 2 ? ((hBit << 1) | lBit) : hBit;
      const arr = size === 0 ? (qBit === 1 ? "8h" : "4h") : size === 2 ? (qBit === 1 ? "4s" : "2s") : "2d";
      const elemTag = size === 0 ? "h" : size === 2 ? "s" : "d";
      const src2 = arm64VecName(vmIdx, "v");
      return makeInsn(offset, bytes, "neon_fp_arith", name, {
        dstReg: dst,
        srcReg: src1,
        srcReg2: src2,
        readsRegs: readsDst ? [dst, src1, src2] : [src1, src2],
        writesRegs: [dst],
        opWidth,
        srcWidth: opWidth,
        vecArrangements: [arr, arr, `${elemTag}[${laneIdx}]`],
      });
    }
  }

  // Integer indexed (`size in {1, 2}`):
  //   size=1 (H): Vm = 0:Rm, index = H:L:M
  //   size=2 (S): Vm = M:Rm, index = H:L
  if (size === 1 || size === 2) {
    const vmIdx = size === 1 ? rmLow : ((mBit << 4) | rmLow);
    const laneIdx = size === 1 ? ((hBit << 2) | (lBit << 1) | mBit) : ((hBit << 1) | lBit);
    const elemTag = size === 1 ? "h" : "s";
    const src2 = arm64VecName(vmIdx, "v");

    // Same-width integer indexed (`mla`, `mls`, `mul`, `sqdmulh`, `sqrdmulh`).
    let sameName = "";
    let sameReadsDst = false;
    if (uBit === 1 && opcode === 0) { sameName = "mla"; sameReadsDst = true; }
    else if (uBit === 1 && opcode === 4) { sameName = "mls"; sameReadsDst = true; }
    else if (uBit === 0 && opcode === 8) { sameName = "mul"; }
    else if (uBit === 0 && opcode === 12) { sameName = "sqdmulh"; }
    else if (uBit === 0 && opcode === 13) { sameName = "sqrdmulh"; }
    if (sameName !== "") {
      const arr = size === 1 ? (qBit === 1 ? "8h" : "4h") : (qBit === 1 ? "4s" : "2s");
      return makeInsn(offset, bytes, "neon_arith", sameName, {
        dstReg: dst,
        srcReg: src1,
        srcReg2: src2,
        readsRegs: sameReadsDst ? [dst, src1, src2] : [src1, src2],
        writesRegs: [dst],
        opWidth,
        srcWidth: opWidth,
        vecArrangements: [arr, arr, `${elemTag}[${laneIdx}]`],
      });
    }

    // Widening integer indexed (`smlal`, `umlal`, `smlsl`, `umlsl`, `smull`, `umull`, `sqdmlal`, `sqdmlsl`, `sqdmull`).
    let longName = "";
    let longReadsDst = false;
    if (opcode === 2) {
      longName = uBit === 0 ? (qBit === 1 ? "smlal2" : "smlal") : (qBit === 1 ? "umlal2" : "umlal");
      longReadsDst = true;
    } else if (opcode === 3 && uBit === 0) {
      longName = qBit === 1 ? "sqdmlal2" : "sqdmlal";
      longReadsDst = true;
    } else if (opcode === 6) {
      longName = uBit === 0 ? (qBit === 1 ? "smlsl2" : "smlsl") : (qBit === 1 ? "umlsl2" : "umlsl");
      longReadsDst = true;
    } else if (opcode === 7 && uBit === 0) {
      longName = qBit === 1 ? "sqdmlsl2" : "sqdmlsl";
      longReadsDst = true;
    } else if (opcode === 10) {
      longName = uBit === 0 ? (qBit === 1 ? "smull2" : "smull") : (qBit === 1 ? "umull2" : "umull");
    } else if (opcode === 11 && uBit === 0) {
      longName = qBit === 1 ? "sqdmull2" : "sqdmull";
    }
    if (longName !== "") {
      const dstArr = size === 1 ? "4s" : "2d";
      const srcArr = size === 1 ? (qBit === 1 ? "8h" : "4h") : (qBit === 1 ? "4s" : "2s");
      return makeInsn(offset, bytes, "neon_arith", longName, {
        dstReg: dst,
        srcReg: src1,
        srcReg2: src2,
        readsRegs: longReadsDst ? [dst, src1, src2] : [src1, src2],
        writesRegs: [dst],
        opWidth: 128,
        srcWidth: qBit === 1 ? 128 : 64,
        vecArrangements: [dstArr, srcArr, `${elemTag}[${laneIdx}]`],
      });
    }
  }

  return fail("undecodable", offset, bytes, "unallocated Advanced SIMD indexed element instruction");
}

/** Group 5: Scalar Floating-Point and Advanced SIMD (NEON) (`bits[27:25] === 0b111`). */
function decodeSimdFp(word: number, offset: number, bytes: readonly number[]): OneResult {
  // Floating-point data-processing (3 source): bits[31:24] = 0001_1111.
  if (bits(word, 31, 24) === 0x1f) {
    const ftype = bits(word, 23, 22);
    if (ftype !== 0 && ftype !== 1 && ftype !== 3) {
      return fail("undecodable", offset, bytes, "FP 3-source supports half/single/double precision only");
    }
    const o1 = bit(word, 21);
    const rm = bits(word, 20, 16);
    const o0 = bit(word, 15);
    const ra = bits(word, 14, 10);
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);
    const prefix: Arm64VecPrefix = ftype === 0 ? "s" : ftype === 1 ? "d" : "h";
    const width: OperandWidth = ftype === 0 ? 32 : ftype === 1 ? 64 : 16;
    const dst = arm64VecName(rd, prefix);
    const src1 = arm64VecName(rn, prefix);
    const src2 = arm64VecName(rm, prefix);
    const acc = arm64VecName(ra, prefix);
    const name = o1 === 0 ? (o0 === 0 ? "fmadd" : "fmsub") : (o0 === 0 ? "fnmadd" : "fnmsub");
    return makeInsn(offset, bytes, "neon_fp_arith", name, {
      dstReg: dst,
      srcReg: src1,
      srcReg2: src2,
      readsRegs: [src1, src2, acc],
      writesRegs: [dst],
      opWidth: width,
      srcWidth: width,
    });
  }

  // Scalar Floating-Point (bits[30:24] === 001_1110, bit 21 === 1).
  if (bits(word, 30, 24) === 0x1e && bit(word, 21) === 1) {
    const sf = bit(word, 31) === 1;
    const ftype = bits(word, 23, 22);
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);

    // Conversion between FP and integer / FMOV GPR <-> FP: bits[15:10] === 0.
    if (bits(word, 15, 10) === 0) {
      const rmode = bits(word, 20, 19);
      const opcode = bits(word, 18, 16);

      // FMOV Xd, Vn.D[1] / FMOV Vd.D[1], Xn
      if (sf && ftype === 2 && rmode === 1 && (opcode === 6 || opcode === 7)) {
        const toGpr = opcode === 6;
        const dst = toGpr ? arm64GprName(rd, true, false) : arm64VecName(rd, "v");
        const src = toGpr ? arm64VecName(rn, "v") : arm64GprName(rn, true, false);
        return makeInsn(offset, bytes, "neon_mov", "fmov", {
          dstReg: dst,
          srcReg: src,
          readsRegs: toGpr ? [src] : [dst, src],
          writesRegs: [dst],
          opWidth: toGpr ? 64 : 128,
          srcWidth: toGpr ? 128 : 64,
        });
      }

      if (ftype !== 0 && ftype !== 1 && ftype !== 3) {
        return fail("undecodable", offset, bytes, "FP-int conversion supports half/single/double only");
      }
      const fpPrefix: Arm64VecPrefix = ftype === 0 ? "s" : ftype === 1 ? "d" : "h";
      const fpWidth: OperandWidth = ftype === 0 ? 32 : ftype === 1 ? 64 : 16;
      const gprWidth: OperandWidth = sf ? 64 : 32;

      // FMOV GPR <-> FP (rmode=00, opcode=6/7; ftype=3 allows both sf=0 and sf=1).
      if (rmode === 0 && (opcode === 6 || opcode === 7)) {
        if (ftype !== 3 && ((sf && ftype !== 1) || (!sf && ftype !== 0))) {
          return fail("undecodable", offset, bytes, "fmov GPR<->FP width mismatch");
        }
        const toGpr = opcode === 6;
        const dst = toGpr ? arm64GprName(rd, sf, false) : arm64VecName(rd, fpPrefix);
        const src = toGpr ? arm64VecName(rn, fpPrefix) : arm64GprName(rn, sf, false);
        return makeInsn(offset, bytes, "neon_mov", "fmov", {
          dstReg: dst,
          srcReg: src,
          readsRegs: [src],
          writesRegs: [dst],
          opWidth: toGpr ? gprWidth : fpWidth,
          srcWidth: toGpr ? fpWidth : gprWidth,
        });
      }

      // SCVTF / UCVTF (GPR -> FP): rmode=00, opcode=2/3.
      if (rmode === 0 && (opcode === 2 || opcode === 3)) {
        const dst = arm64VecName(rd, fpPrefix);
        const src = arm64GprName(rn, sf, false);
        return makeInsn(offset, bytes, "neon_cvt", opcode === 2 ? "scvtf" : "ucvtf", {
          dstReg: dst, srcReg: src, readsRegs: [src], writesRegs: [dst], opWidth: fpWidth, srcWidth: gprWidth,
        });
      }

      // FCVT*S / FCVT*U (FP -> GPR): opcode=0/1 (rmode=0..3 -> n/p/m/z) or rmode=0, opcode=4/5 (a).
      if (opcode === 0 || opcode === 1 || (rmode === 0 && (opcode === 4 || opcode === 5))) {
        let name: string;
        if (opcode === 4 || opcode === 5) {
          name = opcode === 4 ? "fcvtas" : "fcvtau";
        } else {
          const rmodeNames = ["n", "p", "m", "z"];
          name = "fcvt" + (rmodeNames[rmode] as string) + (opcode === 0 ? "s" : "u");
        }
        const dst = arm64GprName(rd, sf, false);
        const src = arm64VecName(rn, fpPrefix);
        return makeInsn(offset, bytes, "neon_cvt", name, {
          dstReg: dst, srcReg: src, readsRegs: [src], writesRegs: [dst], opWidth: gprWidth, srcWidth: fpWidth,
        });
      }

      return fail("undecodable", offset, bytes, "unallocated FP-integer conversion");
    }

    // All remaining scalar FP encodings require bit 31 === 0 and ftype in {0, 1, 3}.
    if (!sf && (ftype === 0 || ftype === 1 || ftype === 3)) {
      const fpPrefix: Arm64VecPrefix = ftype === 0 ? "s" : ftype === 1 ? "d" : "h";
      const fpWidth: OperandWidth = ftype === 0 ? 32 : ftype === 1 ? 64 : 16;
      const dst = arm64VecName(rd, fpPrefix);
      const src1 = arm64VecName(rn, fpPrefix);

      // FP 2-source: bits[11:10] === 10.
      if (bits(word, 11, 10) === 2) {
        const rm = bits(word, 20, 16);
        const opcode = bits(word, 15, 12);
        const names = ["fmul", "fdiv", "fadd", "fsub", "fmax", "fmin", "fmaxnm", "fminnm", "fnmul"];
        if (opcode >= names.length) {
          return fail("undecodable", offset, bytes, `unallocated FP 2-source opcode=${opcode}`);
        }
        const src2 = arm64VecName(rm, fpPrefix);
        return makeInsn(offset, bytes, "neon_fp_arith", names[opcode] as string, {
          dstReg: dst, srcReg: src1, srcReg2: src2, readsRegs: [src1, src2], writesRegs: [dst],
          opWidth: fpWidth, srcWidth: fpWidth,
        });
      }

      // FP conditional select: bits[11:10] === 11.
      if (bits(word, 11, 10) === 3) {
        const rm = bits(word, 20, 16);
        const condIdx = bits(word, 15, 12);
        const src2 = arm64VecName(rm, fpPrefix);
        return makeInsn(offset, bytes, "neon_cmovcc", "fcsel", {
          dstReg: dst, srcReg: src1, srcReg2: src2, readsRegs: [src1, src2], writesRegs: [dst],
          condition: ARM64_CONDITIONS[condIdx] as string, opWidth: fpWidth, srcWidth: fpWidth,
        });
      }

      // FP 1-source: bits[14:10] === 10000.
      if (bits(word, 14, 10) === 16) {
        const opcode = bits(word, 20, 15);
        if (opcode === 0) {
          return makeInsn(offset, bytes, "neon_mov", "fmov", {
            dstReg: dst, srcReg: src1, readsRegs: [src1], writesRegs: [dst], opWidth: fpWidth, srcWidth: fpWidth,
          });
        }
        // FCVT between H, S, and D (all ARMv8.0-A baseline):
        //   opcode=4 -> dst S (ftype 1=D or 3=H)
        //   opcode=5 -> dst D (ftype 0=S or 3=H)
        //   opcode=7 -> dst H (ftype 0=S or 1=D)
        if (opcode === 4 && (ftype === 1 || ftype === 3)) {
          const dstS = arm64VecName(rd, "s");
          return makeInsn(offset, bytes, "neon_cvt", "fcvt", {
            dstReg: dstS, srcReg: src1, readsRegs: [src1], writesRegs: [dstS], opWidth: 32, srcWidth: fpWidth,
          });
        }
        if (opcode === 5 && (ftype === 0 || ftype === 3)) {
          const dstD = arm64VecName(rd, "d");
          return makeInsn(offset, bytes, "neon_cvt", "fcvt", {
            dstReg: dstD, srcReg: src1, readsRegs: [src1], writesRegs: [dstD], opWidth: 64, srcWidth: fpWidth,
          });
        }
        if (opcode === 7 && (ftype === 0 || ftype === 1)) {
          const dstH = arm64VecName(rd, "h");
          return makeInsn(offset, bytes, "neon_cvt", "fcvt", {
            dstReg: dstH, srcReg: src1, readsRegs: [src1], writesRegs: [dstH], opWidth: 16, srcWidth: fpWidth,
          });
        }
        // FEAT_BF16 scalar BFCVT Hd, Sn: ftype=1, opcode=6.
        if (opcode === 6 && ftype === 1) {
          const dstH = arm64VecName(rd, "h");
          const srcS = arm64VecName(rn, "s");
          return makeInsn(offset, bytes, "neon_cvt", "bfcvt", {
            dstReg: dstH, srcReg: srcS, readsRegs: [srcS], writesRegs: [dstH], opWidth: 16, srcWidth: 32,
          });
        }
        let name = "";
        if (opcode === 1) name = "fabs";
        else if (opcode === 2) name = "fneg";
        else if (opcode === 3) name = "fsqrt";
        else if (opcode === 8) name = "frintn";
        else if (opcode === 9) name = "frintp";
        else if (opcode === 10) name = "frintm";
        else if (opcode === 11) name = "frintz";
        else if (opcode === 12) name = "frinta";
        else if (opcode === 14) name = "frintx";
        else if (opcode === 15) name = "frinti";
        if (name !== "") {
          return makeInsn(offset, bytes, "neon_fp_arith", name, {
            dstReg: dst, srcReg: src1, readsRegs: [src1], writesRegs: [dst], opWidth: fpWidth, srcWidth: fpWidth,
          });
        }
        return fail("undecodable", offset, bytes, `unallocated FP 1-source opcode=${opcode}`);
      }

      // FP compare: bits[15:10] === 001000, bits[2:0] === 000.
      if (bits(word, 15, 10) === 8 && bits(word, 2, 0) === 0) {
        const rm = bits(word, 20, 16);
        const opc = bits(word, 4, 3);
        const isZero = (opc & 1) === 1;
        if (isZero && rm !== 0) {
          return fail("undecodable", offset, bytes, "fcmp #0.0 requires Rm=0");
        }
        const name = (opc & 2) === 0 ? "fcmp" : "fcmpe";
        if (isZero) {
          return makeInsn(offset, bytes, "neon_cmp", name, {
            srcReg: src1, readsRegs: [src1], immediate: 0, opWidth: fpWidth, srcWidth: fpWidth, flagEffect: "cmp",
          });
        }
        const src2 = arm64VecName(rm, fpPrefix);
        return makeInsn(offset, bytes, "neon_cmp", name, {
          srcReg: src1, srcReg2: src2, readsRegs: [src1, src2], opWidth: fpWidth, srcWidth: fpWidth, flagEffect: "cmp",
        });
      }

      // FP immediate: bits[12:10] === 100, bits[9:5] === 00000.
      if (bits(word, 12, 10) === 4 && rn === 0) {
        return makeInsn(offset, bytes, "neon_mov", "fmov", {
          dstReg: dst, writesRegs: [dst], opWidth: fpWidth, srcWidth: fpWidth,
        });
      }
    }
  }

  // Advanced SIMD (NEON) vector forms require bit 31 === 0.
  if (bit(word, 31) === 0 && bits(word, 28, 24) === 0x0e) {
    // Three same: bit 21 = 1, bit 10 = 1.
    if (bit(word, 21) === 1 && bit(word, 10) === 1) {
      return decodeNeonThreeSame(word, offset, bytes);
    }
    // Three same FP16: bits[22:21] = 10, bits[15:14] = 00, bit 10 = 1.
    if (bits(word, 22, 21) === 2 && bits(word, 15, 14) === 0 && bit(word, 10) === 1) {
      return decodeNeonThreeSameFp16(word, offset, bytes);
    }
    // Three different: bit 21 = 1, bits[11:10] = 00.
    if (bit(word, 21) === 1 && bits(word, 11, 10) === 0) {
      return decodeNeonThreeDiff(word, offset, bytes);
    }
    // ARMv8.2-A DotProd vector (`sdot`/`udot`): bits[23:21] = 100 (size=2, bit21=0), bits[15:10] = 100101.
    if (bits(word, 23, 21) === 4 && bits(word, 15, 10) === 0x25) {
      const qBit = bit(word, 30);
      const uBit = bit(word, 29);
      const rm = bits(word, 20, 16);
      const rn = bits(word, 9, 5);
      const rd = bits(word, 4, 0);
      const dst = arm64VecName(rd, "v");
      const src1 = arm64VecName(rn, "v");
      const src2 = arm64VecName(rm, "v");
      const opWidth: OperandWidth = qBit === 1 ? 128 : 64;
      const dotDstArr = qBit === 1 ? "4s" : "2s";
      const dotSrcArr = qBit === 1 ? "16b" : "8b";
      return makeInsn(offset, bytes, "neon_arith", uBit === 0 ? "sdot" : "udot", {
        dstReg: dst,
        srcReg: src1,
        srcReg2: src2,
        readsRegs: [dst, src1, src2],
        writesRegs: [dst],
        opWidth,
        srcWidth: opWidth,
        vecArrangements: [dotDstArr, dotSrcArr, dotSrcArr],
      });
    }
    // FEAT_I8MM vector (`smmla`, `ummla`, `usmmla`, `usdot`): bits[23:21] = 100 (size=2, bit21=0).
    if (bits(word, 23, 21) === 4) {
      const qBit = bit(word, 30);
      const uBit = bit(word, 29);
      const rm = bits(word, 20, 16);
      const op6 = bits(word, 15, 10);
      const rn = bits(word, 9, 5);
      const rd = bits(word, 4, 0);
      const dst = arm64VecName(rd, "v");
      const src1 = arm64VecName(rn, "v");
      const src2 = arm64VecName(rm, "v");
      if (op6 === 0x27 && uBit === 0) {
        // USDOT vector (`0x0e809c00` / `0x4e809c00`).
        const opWidth: OperandWidth = qBit === 1 ? 128 : 64;
        const dstArr = qBit === 1 ? "4s" : "2s";
        const srcArr = qBit === 1 ? "16b" : "8b";
        return makeInsn(offset, bytes, "neon_arith", "usdot", {
          dstReg: dst,
          srcReg: src1,
          srcReg2: src2,
          readsRegs: [dst, src1, src2],
          writesRegs: [dst],
          opWidth,
          srcWidth: opWidth,
          vecArrangements: [dstArr, srcArr, srcArr],
        });
      }
      if (qBit === 1 && (op6 === 0x29 || (op6 === 0x2b && uBit === 0))) {
        // SMMLA (`U=0, op6=0x29`), UMMLA (`U=1, op6=0x29`), USMMLA (`U=0, op6=0x2b`).
        const name = op6 === 0x2b ? "usmmla" : (uBit === 0 ? "smmla" : "ummla");
        return makeInsn(offset, bytes, "neon_arith", name, {
          dstReg: dst,
          srcReg: src1,
          srcReg2: src2,
          readsRegs: [dst, src1, src2],
          writesRegs: [dst],
          opWidth: 128,
          srcWidth: 128,
          vecArrangements: ["4s", "16b", "16b"],
        });
      }
    }
    // FEAT_BF16 vector (`bfdot`, `bfmmla`, `bfmlalb`, `bfmlalt`): U=1, bit 21=0, bit 22=1.
    if (bit(word, 29) === 1 && bit(word, 22) === 1 && bit(word, 21) === 0) {
      const qBit = bit(word, 30);
      const aBit = bit(word, 23);
      const rm = bits(word, 20, 16);
      const op6 = bits(word, 15, 10);
      const rn = bits(word, 9, 5);
      const rd = bits(word, 4, 0);
      const dst = arm64VecName(rd, "v");
      const src1 = arm64VecName(rn, "v");
      const src2 = arm64VecName(rm, "v");
      if (aBit === 0 && op6 === 0x3f) {
        // BFDOT vector (`0x2e40fc00` / `0x6e40fc00`).
        const opWidth: OperandWidth = qBit === 1 ? 128 : 64;
        const dstArr = qBit === 1 ? "4s" : "2s";
        const srcArr = qBit === 1 ? "8h" : "4h";
        return makeInsn(offset, bytes, "neon_fp_arith", "bfdot", {
          dstReg: dst,
          srcReg: src1,
          srcReg2: src2,
          readsRegs: [dst, src1, src2],
          writesRegs: [dst],
          opWidth,
          srcWidth: opWidth,
          vecArrangements: [dstArr, srcArr, srcArr],
        });
      }
      if (aBit === 0 && qBit === 1 && op6 === 0x3b) {
        // BFMMLA vector (`0x6e40ec00`, Q=1 only).
        return makeInsn(offset, bytes, "neon_fp_arith", "bfmmla", {
          dstReg: dst,
          srcReg: src1,
          srcReg2: src2,
          readsRegs: [dst, src1, src2],
          writesRegs: [dst],
          opWidth: 128,
          srcWidth: 128,
          vecArrangements: ["4s", "8h", "8h"],
        });
      }
      if (aBit === 1 && op6 === 0x3f) {
        // BFMLALB (`Q=0`) / BFMLALT (`Q=1`) vector (`0x2ec0fc00` / `0x6ec0fc00`).
        return makeInsn(offset, bytes, "neon_fp_arith", qBit === 1 ? "bfmlalt" : "bfmlalb", {
          dstReg: dst,
          srcReg: src1,
          srcReg2: src2,
          readsRegs: [dst, src1, src2],
          writesRegs: [dst],
          opWidth: 128,
          srcWidth: 128,
          vecArrangements: ["4s", "8h", "8h"],
        });
      }
    }
    // Copy: bits[23:21] = 000, bit 15 = 0, bit 10 = 1.
    if (bits(word, 23, 21) === 0 && bit(word, 15) === 0 && bit(word, 10) === 1) {
      return decodeNeonCopy(word, offset, bytes);
    }
    // Permute (UZP/TRN/ZIP): bit 29 = 0, bit 21 = 0, bit 15 = 0, bits[11:10] = 10.
    if (bit(word, 29) === 0 && bit(word, 21) === 0 && bit(word, 15) === 0 && bits(word, 11, 10) === 2) {
      const qBit = bit(word, 30);
      const size = bits(word, 23, 22);
      const rm = bits(word, 20, 16);
      const opcode = bits(word, 14, 12);
      const rn = bits(word, 9, 5);
      const rd = bits(word, 4, 0);
      if (size === 3 && qBit === 0) {
        return fail("undecodable", offset, bytes, "64-bit SIMD permute cannot use D lane");
      }
      const names: readonly string[] = ["", "uzp1", "trn1", "zip1", "", "uzp2", "trn2", "zip2"];
      const name = names[opcode] as string;
      if (name === "") {
        return fail("undecodable", offset, bytes, `unallocated SIMD permute opcode=${opcode}`);
      }
      const dst = arm64VecName(rd, "v");
      const src1 = arm64VecName(rn, "v");
      const src2 = arm64VecName(rm, "v");
      const opWidth: OperandWidth = qBit === 1 ? 128 : 64;
      return makeInsn(offset, bytes, "neon_shuffle", name, {
        dstReg: dst, srcReg: src1, srcReg2: src2, readsRegs: [src1, src2], writesRegs: [dst], opWidth, srcWidth: opWidth,
      });
    }
    // EXT: bit 29 = 1, bits[23:21] = 000, bit 15 = 0, bit 10 = 0.
    if (bit(word, 29) === 1 && bits(word, 23, 21) === 0 && bit(word, 15) === 0 && bit(word, 10) === 0) {
      const qBit = bit(word, 30);
      const rm = bits(word, 20, 16);
      const imm4 = bits(word, 14, 11);
      const rn = bits(word, 9, 5);
      const rd = bits(word, 4, 0);
      if (qBit === 0 && imm4 >= 8) {
        return fail("undecodable", offset, bytes, "64-bit EXT imm4 >= 8 is undefined");
      }
      const dst = arm64VecName(rd, "v");
      const src1 = arm64VecName(rn, "v");
      const src2 = arm64VecName(rm, "v");
      const opWidth: OperandWidth = qBit === 1 ? 128 : 64;
      return makeInsn(offset, bytes, "neon_shuffle", "ext", {
        dstReg: dst, srcReg: src1, srcReg2: src2, readsRegs: [src1, src2], writesRegs: [dst],
        immediate: imm4, opWidth, srcWidth: opWidth,
      });
    }
    // TBL / TBX: bit 29 = 0, bits[23:21] = 000, bit 15 = 0, bits[11:10] = 00.
    if (bit(word, 29) === 0 && bits(word, 23, 21) === 0 && bit(word, 15) === 0 && bits(word, 11, 10) === 0) {
      const qBit = bit(word, 30);
      const rm = bits(word, 20, 16);
      const len = bits(word, 14, 13);
      const isTbx = bit(word, 12) === 1;
      const rn = bits(word, 9, 5);
      const rd = bits(word, 4, 0);
      const dst = arm64VecName(rd, "v");
      const src2 = arm64VecName(rm, "v");
      const reads: string[] = [];
      if (isTbx) reads.push(dst);
      for (let i = 0; i <= len; i++) {
        reads.push(arm64VecName((rn + i) & 31, "v"));
      }
      reads.push(src2);
      const opWidth: OperandWidth = qBit === 1 ? 128 : 64;
      return makeInsn(offset, bytes, "neon_shuffle", isTbx ? "tbx" : "tbl", {
        dstReg: dst, srcReg: arm64VecName(rn, "v"), srcReg2: src2, readsRegs: reads, writesRegs: [dst],
        opWidth, srcWidth: opWidth,
      });
    }
    // Cryptographic AES (`FEAT_AES`): 01001110 00101000 0 op[15:12] 10 Rn Rd (`aese`, `aesd`, `aesmc`, `aesimc`).
    if (
      bit(word, 30) === 1 &&
      bit(word, 29) === 0 &&
      bits(word, 23, 22) === 0 &&
      bits(word, 21, 17) === 0x14 &&
      bits(word, 11, 10) === 2
    ) {
      const op = bits(word, 16, 12);
      const rn = bits(word, 9, 5);
      const rd = bits(word, 4, 0);
      if (op >= 4 && op <= 7) {
        const dst = arm64VecName(rd, "v");
        const src = arm64VecName(rn, "v");
        const name = op === 4 ? "aese" : op === 5 ? "aesd" : op === 6 ? "aesmc" : "aesimc";
        const readsDst = op === 4 || op === 5;
        return makeInsn(offset, bytes, "neon_crypto", name, {
          dstReg: dst,
          srcReg: src,
          readsRegs: readsDst ? [dst, src] : [src],
          writesRegs: [dst],
          opWidth: 128,
          srcWidth: 128,
        });
      }
      return fail("undecodable", offset, bytes, `unallocated cryptographic AES opcode=${op}`);
    }
    // Two-register miscellaneous: bits[21:17] = 10000, bits[11:10] = 10.
    if (bits(word, 21, 17) === 0x10 && bits(word, 11, 10) === 2) {
      return decodeNeonTwoRegMisc(word, offset, bytes);
    }
    // Two-register miscellaneous FP16: bits[22:17] = 111100, bits[11:10] = 10.
    if (bits(word, 22, 17) === 0x3c && bits(word, 11, 10) === 2) {
      return decodeNeonTwoRegMiscFp16(word, offset, bytes);
    }
    // Across lanes: bits[21:17] = 11000, bits[11:10] = 10.
    if (bits(word, 21, 17) === 0x18 && bits(word, 11, 10) === 2) {
      return decodeNeonAcrossLanes(word, offset, bytes);
    }
  }

  // Cryptographic two-register SHA (`FEAT_SHA1` / `FEAT_SHA256`):
  // 01011110 00101000 0 op[15:12] 10 Rn Rd (`sha1h`, `sha1su1`, `sha256su0`).
  if (
    bit(word, 31) === 0 &&
    bit(word, 30) === 1 &&
    bit(word, 29) === 0 &&
    bits(word, 28, 24) === 0x1e &&
    bits(word, 23, 22) === 0 &&
    bits(word, 21, 17) === 0x14 &&
    bits(word, 11, 10) === 2
  ) {
    const op = bits(word, 16, 12);
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);
    if (op === 0) {
      const dst = arm64VecName(rd, "s");
      const src = arm64VecName(rn, "s");
      return makeInsn(offset, bytes, "neon_crypto", "sha1h", {
        dstReg: dst,
        srcReg: src,
        readsRegs: [src],
        writesRegs: [dst],
        opWidth: 32,
        srcWidth: 32,
      });
    }
    if (op === 1 || op === 2) {
      const dst = arm64VecName(rd, "v");
      const src = arm64VecName(rn, "v");
      return makeInsn(offset, bytes, "neon_crypto", op === 1 ? "sha1su1" : "sha256su0", {
        dstReg: dst,
        srcReg: src,
        readsRegs: [dst, src],
        writesRegs: [dst],
        opWidth: 128,
        srcWidth: 128,
      });
    }
    return fail("undecodable", offset, bytes, `unallocated cryptographic two-register SHA opcode=${op}`);
  }

  // Cryptographic three-register SHA (`FEAT_SHA1` / `FEAT_SHA256`):
  // 01011110 000 Rm[20:16] 0 op[14:12] 00 Rn Rd (`sha1c`, `sha1p`, `sha1m`, `sha1su0`, `sha256h`, `sha256h2`, `sha256su1`).
  if (
    bit(word, 31) === 0 &&
    bit(word, 30) === 1 &&
    bit(word, 29) === 0 &&
    bits(word, 28, 24) === 0x1e &&
    bits(word, 23, 21) === 0 &&
    bit(word, 15) === 0 &&
    bits(word, 11, 10) === 0
  ) {
    const op = bits(word, 14, 12);
    const rm = bits(word, 20, 16);
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);
    if (op <= 2) {
      const dst = arm64VecName(rd, "q");
      const src1 = arm64VecName(rn, "s");
      const src2 = arm64VecName(rm, "v");
      const name = op === 0 ? "sha1c" : op === 1 ? "sha1p" : "sha1m";
      return makeInsn(offset, bytes, "neon_crypto", name, {
        dstReg: dst,
        srcReg: src1,
        srcReg2: src2,
        readsRegs: [dst, src1, src2],
        writesRegs: [dst],
        opWidth: 128,
        srcWidth: 128,
      });
    }
    if (op === 3 || op === 6) {
      const dst = arm64VecName(rd, "v");
      const src1 = arm64VecName(rn, "v");
      const src2 = arm64VecName(rm, "v");
      return makeInsn(offset, bytes, "neon_crypto", op === 3 ? "sha1su0" : "sha256su1", {
        dstReg: dst,
        srcReg: src1,
        srcReg2: src2,
        readsRegs: [dst, src1, src2],
        writesRegs: [dst],
        opWidth: 128,
        srcWidth: 128,
      });
    }
    if (op === 4 || op === 5) {
      const dst = arm64VecName(rd, "q");
      const src1 = arm64VecName(rn, "q");
      const src2 = arm64VecName(rm, "v");
      return makeInsn(offset, bytes, "neon_crypto", op === 4 ? "sha256h" : "sha256h2", {
        dstReg: dst,
        srcReg: src1,
        srcReg2: src2,
        readsRegs: [dst, src1, src2],
        writesRegs: [dst],
        opWidth: 128,
        srcWidth: 128,
      });
    }
    return fail("undecodable", offset, bytes, `unallocated cryptographic three-register SHA opcode=${op}`);
  }

  // Advanced SIMD vector by indexed element: bit 31 = 0, bits[28:24] = 01111, bit 10 = 0.
  if (bit(word, 31) === 0 && bits(word, 28, 24) === 0x0f && bit(word, 10) === 0) {
    return decodeNeonIndexed(word, offset, bytes);
  }

  // Advanced SIMD scalar pairwise ADDP Dd, Vn.2D: 01011110 11110001 101110 Rn Rd.
  if (bits(word, 31, 10) === 0x17bc6e) {
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);
    const dst = arm64VecName(rd, "d");
    const src = arm64VecName(rn, "v");
    return makeInsn(offset, bytes, "neon_pairwise", "addp", {
      dstReg: dst,
      srcReg: src,
      readsRegs: [src],
      writesRegs: [dst],
      opWidth: 64,
      srcWidth: 128,
    });
  }

  // Advanced SIMD scalar pairwise FP (F32/F64: `0x7e300800`; FP16: `0x5e300800`):
  //   F32/F64: [31:24]=0x7e, [23]=isMin, [22]=sz, [21:17]=11000, [16:12]=opcode, [11:10]=10
  //   FP16:    [31:24]=0x5e, [23]=isMin, [22:17]=011000, [16:12]=opcode, [11:10]=10
  if (
    bit(word, 31) === 0 &&
    bit(word, 30) === 1 &&
    bits(word, 28, 24) === 0x1e &&
    bits(word, 21, 17) === 0x18 &&
    bits(word, 11, 10) === 2
  ) {
    const uBit = bit(word, 29);
    const isMin = bit(word, 23) === 1;
    const sz = bit(word, 22);
    const opcode = bits(word, 16, 12);
    if (uBit === 1 || (uBit === 0 && sz === 0)) {
      let name = "";
      if (opcode === 12) name = isMin ? "fminnmp" : "fmaxnmp";
      else if (opcode === 13 && !isMin) name = "faddp";
      else if (opcode === 15) name = isMin ? "fminp" : "fmaxp";
      if (name !== "") {
        const rn = bits(word, 9, 5);
        const rd = bits(word, 4, 0);
        const isFp16 = uBit === 0;
        const prefix: Arm64VecPrefix = isFp16 ? "h" : sz === 0 ? "s" : "d";
        const opWidth: OperandWidth = isFp16 ? 16 : sz === 0 ? 32 : 64;
        const srcWidth: OperandWidth = isFp16 ? 32 : sz === 0 ? 64 : 128;
        const dst = arm64VecName(rd, prefix);
        const src = arm64VecName(rn, "v");
        return makeInsn(offset, bytes, "neon_fp_arith", name, {
          dstReg: dst,
          srcReg: src,
          readsRegs: [src],
          writesRegs: [dst],
          opWidth,
          srcWidth,
          vecArrangements: isFp16 ? ["h", "2h"] : undefined,
        });
      }
    }
  }

  // Advanced SIMD scalar two-register miscellaneous FP16:
  // 0 1 U 11110 a 111100 opcode[4:0] 10 Rn Rd.
  if (
    bit(word, 31) === 0 &&
    bit(word, 30) === 1 &&
    bits(word, 28, 24) === 0x1e &&
    bits(word, 22, 17) === 0x3c &&
    bits(word, 11, 10) === 2
  ) {
    const uBit = bit(word, 29);
    const aBit = bit(word, 23);
    const opcode = bits(word, 16, 12);
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);
    const dst = arm64VecName(rd, "h");
    const src = arm64VecName(rn, "h");
    let opClass = "";
    let name = "";
    if (aBit === 0) {
      if (opcode === 26) { opClass = "neon_cvt"; name = uBit === 0 ? "fcvtns" : "fcvtnu"; }
      else if (opcode === 27) { opClass = "neon_cvt"; name = uBit === 0 ? "fcvtms" : "fcvtmu"; }
      else if (opcode === 28) { opClass = "neon_cvt"; name = uBit === 0 ? "fcvtas" : "fcvtau"; }
      else if (opcode === 29) { opClass = "neon_cvt"; name = uBit === 0 ? "scvtf" : "ucvtf"; }
    } else {
      if (opcode === 12) { opClass = "neon_cmp"; name = uBit === 0 ? "fcmgt" : "fcmge"; }
      else if (opcode === 13) { opClass = "neon_cmp"; name = uBit === 0 ? "fcmeq" : "fcmle"; }
      else if (opcode === 14 && uBit === 0) { opClass = "neon_cmp"; name = "fcmlt"; }
      else if (opcode === 26) { opClass = "neon_cvt"; name = uBit === 0 ? "fcvtps" : "fcvtpu"; }
      else if (opcode === 27) { opClass = "neon_cvt"; name = uBit === 0 ? "fcvtzs" : "fcvtzu"; }
      else if (opcode === 29) { opClass = "neon_fp_arith"; name = uBit === 0 ? "frecpe" : "frsqrte"; }
    }
    if (name !== "") {
      return makeInsn(offset, bytes, opClass, name, {
        dstReg: dst,
        srcReg: src,
        readsRegs: [src],
        writesRegs: [dst],
        opWidth: 16,
        srcWidth: 16,
      });
    }
  }

  // Advanced SIMD scalar three-same FP16 FRECPS / FRSQRTS (Hd, Hn, Hm):
  // 0 1 0 11110 a 10 Rm 00111 1 Rn Rd.
  if (
    bit(word, 31) === 0 &&
    bit(word, 30) === 1 &&
    bit(word, 29) === 0 &&
    bits(word, 28, 24) === 0x1e &&
    bits(word, 22, 21) === 2 &&
    bits(word, 15, 11) === 7 &&
    bit(word, 10) === 1
  ) {
    const aBit = bit(word, 23);
    const rm = bits(word, 20, 16);
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);
    const dst = arm64VecName(rd, "h");
    const src1 = arm64VecName(rn, "h");
    const src2 = arm64VecName(rm, "h");
    return makeInsn(offset, bytes, "neon_fp_arith", aBit === 0 ? "frecps" : "frsqrts", {
      dstReg: dst,
      srcReg: src1,
      srcReg2: src2,
      readsRegs: [src1, src2],
      writesRegs: [dst],
      opWidth: 16,
      srcWidth: 16,
    });
  }

  // Advanced SIMD scalar two-register miscellaneous SCVTF / UCVTF (Sd, Sn / Dd, Dn):
  // 0 1 U 11110 0 sz 10000 11101 10 Rn Rd.
  if (
    bit(word, 31) === 0 &&
    bit(word, 30) === 1 &&
    bits(word, 28, 24) === 0x1e &&
    bit(word, 23) === 0 &&
    bits(word, 21, 17) === 0x10 &&
    bits(word, 16, 12) === 29 &&
    bits(word, 11, 10) === 2
  ) {
    const uBit = bit(word, 29);
    const sz = bit(word, 22);
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);
    const prefix: Arm64VecPrefix = sz === 0 ? "s" : "d";
    const opWidth: OperandWidth = sz === 0 ? 32 : 64;
    const dst = arm64VecName(rd, prefix);
    const src = arm64VecName(rn, prefix);
    return makeInsn(offset, bytes, "neon_cvt", uBit === 0 ? "scvtf" : "ucvtf", {
      dstReg: dst,
      srcReg: src,
      readsRegs: [src],
      writesRegs: [dst],
      opWidth,
      srcWidth: opWidth,
    });
  }

  // Advanced SIMD scalar two-register miscellaneous FCVTZS / FCVTZU (Sd, Sn / Dd, Dn):
  // 0 1 U 11110 1 sz 10000 11011 10 Rn Rd.
  if (
    bit(word, 31) === 0 &&
    bit(word, 30) === 1 &&
    bits(word, 28, 24) === 0x1e &&
    bit(word, 23) === 1 &&
    bits(word, 21, 17) === 0x10 &&
    bits(word, 16, 12) === 27 &&
    bits(word, 11, 10) === 2
  ) {
    const uBit = bit(word, 29);
    const sz = bit(word, 22);
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);
    const prefix: Arm64VecPrefix = sz === 0 ? "s" : "d";
    const opWidth: OperandWidth = sz === 0 ? 32 : 64;
    const dst = arm64VecName(rd, prefix);
    const src = arm64VecName(rn, prefix);
    return makeInsn(offset, bytes, "neon_cvt", uBit === 0 ? "fcvtzs" : "fcvtzu", {
      dstReg: dst,
      srcReg: src,
      readsRegs: [src],
      writesRegs: [dst],
      opWidth,
      srcWidth: opWidth,
    });
  }

  // Advanced SIMD scalar two-register miscellaneous FRECPE / FRSQRTE (Sd, Sn / Dd, Dn):
  // 0 1 U 11110 1 sz 10000 11101 10 Rn Rd.
  if (
    bit(word, 31) === 0 &&
    bit(word, 30) === 1 &&
    bits(word, 28, 24) === 0x1e &&
    bit(word, 23) === 1 &&
    bits(word, 21, 17) === 0x10 &&
    bits(word, 16, 12) === 29 &&
    bits(word, 11, 10) === 2
  ) {
    const uBit = bit(word, 29);
    const sz = bit(word, 22);
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);
    const prefix: Arm64VecPrefix = sz === 0 ? "s" : "d";
    const opWidth: OperandWidth = sz === 0 ? 32 : 64;
    const dst = arm64VecName(rd, prefix);
    const src = arm64VecName(rn, prefix);
    return makeInsn(offset, bytes, "neon_fp_arith", uBit === 0 ? "frecpe" : "frsqrte", {
      dstReg: dst,
      srcReg: src,
      readsRegs: [src],
      writesRegs: [dst],
      opWidth,
      srcWidth: opWidth,
    });
  }

  // Advanced SIMD scalar three-same FRECPS / FRSQRTS (Sd, Sn, Sm / Dd, Dn, Dm):
  // 0 1 0 11110 hiSize sz 1 Rm 11111 1 Rn Rd.
  if (
    bit(word, 31) === 0 &&
    bit(word, 30) === 1 &&
    bit(word, 29) === 0 &&
    bits(word, 28, 24) === 0x1e &&
    bit(word, 21) === 1 &&
    bits(word, 15, 11) === 31 &&
    bit(word, 10) === 1
  ) {
    const hiSize = bit(word, 23);
    const sz = bit(word, 22);
    const rm = bits(word, 20, 16);
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);
    const prefix: Arm64VecPrefix = sz === 0 ? "s" : "d";
    const opWidth: OperandWidth = sz === 0 ? 32 : 64;
    const dst = arm64VecName(rd, prefix);
    const src1 = arm64VecName(rn, prefix);
    const src2 = arm64VecName(rm, prefix);
    return makeInsn(offset, bytes, "neon_fp_arith", hiSize === 0 ? "frecps" : "frsqrts", {
      dstReg: dst,
      srcReg: src1,
      srcReg2: src2,
      readsRegs: [src1, src2],
      writesRegs: [dst],
      opWidth,
      srcWidth: opWidth,
    });
  }

  // Advanced SIMD modified immediate & shift by immediate: bit 31 = 0, bits[28:23] = 011110, bit 10 = 1.
  if (bit(word, 31) === 0 && bits(word, 28, 23) === 0x1e && bit(word, 10) === 1) {
    const immh = bits(word, 22, 19);
    if (immh === 0) {
      return decodeNeonModImm(word, offset, bytes);
    }
    // Shift by immediate: immh != 0.
    const qBit = bit(word, 30);
    const uBit = bit(word, 29);
    const immb = bits(word, 18, 16);
    const opcode = bits(word, 15, 11);
    const rn = bits(word, 9, 5);
    const rd = bits(word, 4, 0);
    // Narrowing shift right by immediate: opcode in {16, 17, 18, 19}, immh in 1..7 (bit 3 must be 0).
    //   opc=16: U=0 -> shrn/shrn2,   U=1 -> sqshrun/sqshrun2
    //   opc=17: U=0 -> rshrn/rshrn2, U=1 -> sqrshrun/sqrshrun2
    //   opc=18: U=0 -> sqshrn/sqshrn2, U=1 -> uqshrn/uqshrn2
    //   opc=19: U=0 -> sqrshrn/sqrshrn2, U=1 -> uqrshrn/uqrshrn2
    if ((opcode === 16 || opcode === 17 || opcode === 18 || opcode === 19) && (immh & 8) === 0) {
      let esizeBits = 8;
      if ((immh & 4) !== 0) esizeBits = 32;
      else if ((immh & 2) !== 0) esizeBits = 16;
      const immhb = (immh << 3) | immb;
      const dst = arm64VecName(rd, "v");
      const src = arm64VecName(rn, "v");
      const opWidth: OperandWidth = qBit === 1 ? 128 : 64;
      let baseName: string;
      if (opcode === 16) baseName = uBit === 0 ? "shrn" : "sqshrun";
      else if (opcode === 17) baseName = uBit === 0 ? "rshrn" : "sqrshrun";
      else if (opcode === 18) baseName = uBit === 0 ? "sqshrn" : "uqshrn";
      else baseName = uBit === 0 ? "sqrshrn" : "uqrshrn";
      return makeInsn(offset, bytes, "neon_narrow", qBit === 1 ? baseName + "2" : baseName, {
        dstReg: dst,
        srcReg: src,
        readsRegs: qBit === 1 ? [dst, src] : [src],
        writesRegs: [dst],
        immediate: 2 * esizeBits - immhb,
        opWidth,
        srcWidth: 128,
      });
    }
    // SSHLL / SSHLL2 (U=0) and USHLL / USHLL2 (U=1): opcode=10100 (20), immh in 1..7 (bit 3 must be 0).
    // Canonical aliases SXTL / SXTL2 and UXTL / UXTL2 when shift === 0.
    if (opcode === 20 && (immh & 8) === 0) {
      let esizeBits = 8;
      if ((immh & 4) !== 0) esizeBits = 32;
      else if ((immh & 2) !== 0) esizeBits = 16;
      const immhb = (immh << 3) | immb;
      const shift = immhb - esizeBits;
      const dst = arm64VecName(rd, "v");
      const src = arm64VecName(rn, "v");
      let name: string;
      if (shift === 0) {
        name = uBit === 0 ? (qBit === 1 ? "sxtl2" : "sxtl") : (qBit === 1 ? "uxtl2" : "uxtl");
      } else {
        name = uBit === 0 ? (qBit === 1 ? "sshll2" : "sshll") : (qBit === 1 ? "ushll2" : "ushll");
      }
      return makeInsn(offset, bytes, "neon_shift", name, {
        dstReg: dst,
        srcReg: src,
        readsRegs: [src],
        writesRegs: [dst],
        immediate: shift > 0 ? shift : null,
        opWidth: 128,
        srcWidth: qBit === 1 ? 128 : 64,
      });
    }
    // immh = 1xxx requires Q = 1 (64-bit element vector 2d).
    if ((immh & 8) !== 0 && qBit === 0) {
      return fail("undecodable", offset, bytes, "64-bit SIMD shift by immediate requires Q=1");
    }
    let esizeBits = 8;
    if ((immh & 8) !== 0) esizeBits = 64;
    else if ((immh & 4) !== 0) esizeBits = 32;
    else if ((immh & 2) !== 0) esizeBits = 16;
    const immhb = (immh << 3) | immb;
    const dst = arm64VecName(rd, "v");
    const src = arm64VecName(rn, "v");
    const opWidth: OperandWidth = qBit === 1 ? 128 : 64;

    if (opcode === 10 && uBit === 0) {
      // SHL: shift = immhb - esizeBits
      return makeInsn(offset, bytes, "neon_shift", "shl", {
        dstReg: dst, srcReg: src, readsRegs: [src], writesRegs: [dst],
        immediate: immhb - esizeBits, opWidth, srcWidth: opWidth,
      });
    }
    if (opcode === 10 && uBit === 1) {
      // SLI: shift = immhb - esizeBits, preserves low bits of dst
      return makeInsn(offset, bytes, "neon_shift", "sli", {
        dstReg: dst, srcReg: src, readsRegs: [dst, src], writesRegs: [dst],
        immediate: immhb - esizeBits, opWidth, srcWidth: opWidth,
      });
    }
    if (opcode === 12 && uBit === 1) {
      // SQSHLU: shift = immhb - esizeBits
      return makeInsn(offset, bytes, "neon_shift", "sqshlu", {
        dstReg: dst, srcReg: src, readsRegs: [src], writesRegs: [dst],
        immediate: immhb - esizeBits, opWidth, srcWidth: opWidth,
      });
    }
    if (opcode === 14) {
      // SQSHL (U=0) / UQSHL (U=1): shift = immhb - esizeBits
      return makeInsn(offset, bytes, "neon_shift", uBit === 0 ? "sqshl" : "uqshl", {
        dstReg: dst, srcReg: src, readsRegs: [src], writesRegs: [dst],
        immediate: immhb - esizeBits, opWidth, srcWidth: opWidth,
      });
    }
    if (opcode === 8 && uBit === 1) {
      // SRI: shift = 2 * esizeBits - immhb, preserves high bits of dst
      return makeInsn(offset, bytes, "neon_shift", "sri", {
        dstReg: dst, srcReg: src, readsRegs: [dst, src], writesRegs: [dst],
        immediate: 2 * esizeBits - immhb, opWidth, srcWidth: opWidth,
      });
    }
    if (opcode === 6) {
      // SRSRA (U=0) / URSRA (U=1): shift = 2 * esizeBits - immhb, accumulates into dst
      return makeInsn(offset, bytes, "neon_shift", uBit === 0 ? "srsra" : "ursra", {
        dstReg: dst, srcReg: src, readsRegs: [dst, src], writesRegs: [dst],
        immediate: 2 * esizeBits - immhb, opWidth, srcWidth: opWidth,
      });
    }
    if (opcode === 4) {
      // SRSHR (U=0) / URSHR (U=1): shift = 2 * esizeBits - immhb
      return makeInsn(offset, bytes, "neon_shift", uBit === 0 ? "srshr" : "urshr", {
        dstReg: dst, srcReg: src, readsRegs: [src], writesRegs: [dst],
        immediate: 2 * esizeBits - immhb, opWidth, srcWidth: opWidth,
      });
    }
    if (opcode === 2) {
      // SSRA (U=0) / USRA (U=1): shift = 2 * esizeBits - immhb, accumulates into dst
      return makeInsn(offset, bytes, "neon_shift", uBit === 0 ? "ssra" : "usra", {
        dstReg: dst, srcReg: src, readsRegs: [dst, src], writesRegs: [dst],
        immediate: 2 * esizeBits - immhb, opWidth, srcWidth: opWidth,
      });
    }
    if (opcode === 0) {
      // SSHR (U=0) / USHR (U=1): shift = 2 * esizeBits - immhb
      return makeInsn(offset, bytes, "neon_shift", uBit === 0 ? "sshr" : "ushr", {
        dstReg: dst, srcReg: src, readsRegs: [src], writesRegs: [dst],
        immediate: 2 * esizeBits - immhb, opWidth, srcWidth: opWidth,
      });
    }
  }

  return fail("undecodable", offset, bytes, "unallocated SIMD/floating-point instruction");
}

/** Decodes a single 32-bit A64 instruction word at `offset`. */
export function decodeArm64Word(word: number, offset: number, bytes: readonly number[]): OneResult {
  const op0 = bits(word, 28, 25);

  // Reserved space (`op0 === 0000`): UDF is bits[31:16] === 0.
  if (op0 === 0) {
    if (bits(word, 31, 16) === 0) {
      return fail("opcode-not-allowed", offset, bytes, "udf is permanently undefined trap space");
    }
    return fail("undecodable", offset, bytes, "unallocated reserved encoding");
  }

  // Data Processing — Immediate (`100x`).
  if ((op0 & 0xe) === 0x8) {
    return decodeDataProcImm(word, offset, bytes);
  }

  // Branches, Exception Generation, and System (`101x`).
  if ((op0 & 0xe) === 0xa) {
    return decodeBranchSystem(word, offset, bytes);
  }

  // Loads and Stores (`x1x0`).
  if ((op0 & 0x5) === 0x4) {
    return decodeLoadStore(word, offset, bytes);
  }

  // Data Processing — Register (`x101`).
  if ((op0 & 0x7) === 0x5) {
    return decodeDataProcReg(word, offset, bytes);
  }

  // Data Processing — Scalar FP and Advanced SIMD (`x111`).
  if ((op0 & 0x7) === 0x7) {
    return decodeSimdFp(word, offset, bytes);
  }

  // SVE (`op0 === 0010`): exact `RDVL <Xd>, #<imm6>` (`0000 0100 1011 1111 0101 0 imm6[5:0] Rd[4:0]`).
  // Used by pinned SVE-gated startup envelopes to probe vector length; remains gated behind
  // `ARM64_FEAT_SVE` and `opClass: "sysreg"` so base leaf profiles refuse it fail-closed.
  if (op0 === 0x2 && ((word & 0xfffff800) >>> 0) === 0x04bf5000) {
    const rd = bits(word, 4, 0);
    const imm6 = signExtend(bits(word, 10, 5), 6);
    const dst = arm64GprName(rd, true, false);
    return makeInsn(offset, bytes, "sysreg", "rdvl", {
      dstReg: dst,
      writesRegs: [dst],
      immediate: imm6,
      opWidth: 64,
      srcWidth: 64,
      formKey: "sve:rdvl:imm",
    });
  }

  return fail("undecodable", offset, bytes, `unallocated A64 op0=${op0}`);
}

/**
 * Decodes a byte sequence as fixed 4-byte little-endian AArch64 instructions.
 * Fails closed on unaligned lengths, reserved bits, or unrecognized words.
 */
export function decodeArm64Leaf(bytes: readonly number[], maxInsns?: number): DecodeResult {
  if ((bytes.length & 3) !== 0) {
    const alignedOffset = bytes.length - (bytes.length & 3);
    return fail(
      "undecodable",
      alignedOffset,
      bytes,
      `AArch64 instructions are fixed 4-byte words; ${bytes.length} bytes is not 4-byte aligned`,
    );
  }
  const insns: DecodedInsn[] = [];
  for (let offset = 0; offset < bytes.length; offset += 4) {
    if (maxInsns !== undefined && insns.length >= maxInsns) {
      return fail(
        "instruction-budget-exceeded",
        offset,
        bytes,
        `instruction count exceeds ${String(maxInsns)}-instruction budget`,
      );
    }
    const word = readArm64Word(bytes, offset);
    const result = decodeArm64Word(word, offset, bytes);
    if ("ok" in result && result.ok === false) {
      return result;
    }
    insns.push(result as DecodedInsn);
  }
  return { ok: true, insns };
}

/** A 32-bit word a source wrote most-significant byte first, and the bytes memory holds. */
export type ByteReversedWord = {
  /** Byte offset of the word whose written and memory forms differ. */
  offset: number;
  /** The word as a source writing it would print it, such as `d503201f`. */
  word: string;
  /** The bytes in memory order, such as `1f 20 03 d5`. */
  bytesHex: string;
};

/**
 * Reads a candidate view of the bytes: one where every aligned 4-byte word is reversed.
 * A hex source that writes each instruction as a 32-bit word (`d503201f` for the bytes
 * `1f 20 03 d5` in memory) produces bytes that only decode after this reversal.
 *
 * Read-only lab equipment: it decodes the candidate and changes no byte. When the reversed
 * bytes decode as A64 it returns the word at `at`, aligned down to its 4-byte group, or the
 * first word whose written and memory forms differ when `at` names no word; otherwise null.
 * A word that reads the same both ways disqualifies the candidate: it says nothing about
 * which order the source wrote. The caller decides whether the bytes it already tried to
 * decode failed, so a source that decodes as written is never described this way.
 */
export function byteReversedWord(bytes: readonly number[], at: number = 0): ByteReversedWord | null {
  if (bytes.length === 0 || (bytes.length & 3) !== 0) {
    return null;
  }
  const reversed: number[] = [];
  let first = -1;
  let mirrored = 0;
  for (let offset = 0; offset < bytes.length; offset += 4) {
    const b0 = bytes[offset] as number;
    const b1 = bytes[offset + 1] as number;
    const b2 = bytes[offset + 2] as number;
    const b3 = bytes[offset + 3] as number;
    reversed.push(b3, b2, b1, b0);
    if (b0 === b3 && b1 === b2) {
      // A word that reads the same both ways is no evidence of a word-order mistake.
      mirrored += 1;
    } else if (first < 0) {
      first = offset;
    }
  }
  if (first < 0 || mirrored > 0) {
    return null;
  }
  const decoded = decodeArm64Leaf(reversed);
  if (decoded.ok === false) {
    return null;
  }
  // Describe the word the caller's failure landed on, aligned to its 4-byte group.
  const offset = at < 0 ? first : at - (at & 3);
  const bounded = offset + 4 <= bytes.length ? offset : first;
  const writtenHex = sliceHex(bytes, bounded, bounded + 4);
  const pairs = writtenHex.split(" ");
  return { offset: bounded, word: pairs.join(""), bytesHex: pairs.slice().reverse().join(" ") };
}

/** The refusal text for a source that reads as 32-bit words in the opposite byte order. */
export function wordOrderMessage(line: number, reversed: ByteReversedWord, declared: boolean): string {
  const where = line > 0 ? "line " + String(line) + ": " : "";
  if (declared) {
    return (
      where + 'the source declares "# word-order: le32", but its bytes decode as A64 only when ' +
      "each 4-byte word is reversed; write the words in memory order or remove the declaration"
    );
  }
  return (
    where + "this source reads as 32-bit words in the opposite byte order: the word " +
    reversed.word + " is the bytes " + reversed.bytesHex + " in memory, and those bytes decode " +
    "as A64 while the written order does not. Write each word's bytes in memory order, or add " +
    '"# word-order: le32" on a line of its own'
  );
}

