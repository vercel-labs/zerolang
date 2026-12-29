/**
 * Two-tier x86-64 lifter and decoder semantic-field cross-check (Step 2).
 *
 * `liftX64Insn` translates a `DecodedInsn` from `decode-x64.ts` into `LiftedInsn`:
 *   - `tier: "exact"` for core scalar integer, memory, stack, flag, and control-flow ops.
 *   - `tier: "havoc"` for unmodeled instructions (SSE/AVX float and vector ops, syscall,
 *     cpuid, widening mul/div, bit-scan, bit-test, atomic/lock, and string ops), emitting
 *     explicit `touch`, `havocReg`, `havocMem`, `havocFlags`, and `sideEffect` statements.
 *
 * `deriveDecodedSemantics` computes `DecodedInsn`'s semantic fields purely from the lifted
 * IR statements, and `assertLifterMatchesDecoder` asserts equality against `DecodedInsn`.
 */
import type {
  BranchKind,
  DecodedInsn,
  FlagEffect,
  MemAccess,
  OperandWidth,
  RegisterWidth,
  SubRegKind,
} from "../arch/insn.ts";
import { normalizeReg } from "./isa-profile.ts";
import {
  u64FromLoHi,
  u64FromSignedInt,
  type DerivedDecodedSemantics,
  type IrAddr,
  type IrBinOp,
  type IrExpr,
  type IrFlagSpec,
  type IrMaskExpr,
  type IrMaskWidth,
  type IrRegPlace,
  type IrStmt,
  type IrVecExpr,
  type IrVecLaneBits,
  type IrVecOp,
  type IrVecWidth,
  type LiftedInsn,
  type U64Word,
} from "./ir-x64.ts";

function isRegWidth(w: OperandWidth): w is RegisterWidth {
  return w === 8 || w === 16 || w === 32 || w === 64;
}

function defaultSubForWidth(w: OperandWidth): SubRegKind | null {
  if (w === 64) return "full64";
  if (w === 32) return "low32";
  if (w === 16) return "low16";
  if (w === 8) return "low8";
  return null;
}

function makePlace(rawReg: string, width: OperandWidth, sub: SubRegKind | null): IrRegPlace {
  return {
    reg: normalizeReg(rawReg),
    width,
    sub: sub !== null ? sub : defaultSubForWidth(width),
  };
}

function memToAddr(m: MemAccess, nextOffset: number): IrAddr {
  return {
    base: m.base !== null ? normalizeReg(m.base) : null,
    index: m.index !== null ? normalizeReg(m.index) : null,
    scale: m.scale,
    disp: m.disp,
    ripRelative: m.ripRelative,
    nextOffset,
  };
}

function addrToMem(addr: IrAddr, width: number, kind: MemAccess["kind"]): MemAccess {
  return {
    kind,
    base: addr.base,
    index: addr.index,
    scale: addr.scale,
    disp: addr.disp,
    width,
    ripRelative: addr.ripRelative,
  };
}

/** Parses the trailing 8 little-endian bytes of `bytesHex` (for `mov r64, imm64` when `immediate === null`). */
function parseTailImm64(bytesHex: string): U64Word | null {
  const parts = bytesHex.trim().split(" ");
  if (parts.length < 10) return null;
  let lo = 0;
  let hi = 0;
  for (let i = 0; i < 4; i++) {
    const bLo = parseInt(parts[parts.length - 8 + i] as string, 16);
    const bHi = parseInt(parts[parts.length - 4 + i] as string, 16);
    if (!Number.isInteger(bLo) || !Number.isInteger(bHi)) return null;
    lo = (lo | (bLo << (i * 8))) >>> 0;
    hi = (hi | (bHi << (i * 8))) >>> 0;
  }
  return u64FromLoHi(lo, hi);
}

function immExprFor(insn: DecodedInsn, width: RegisterWidth): IrExpr | null {
  if (insn.immediate !== null) {
    return { kind: "const", width, value: u64FromSignedInt(insn.immediate) };
  }
  if (insn.immediateU32 !== null) {
    return { kind: "const", width, value: u64FromLoHi(insn.immediateU32, 0) };
  }
  if (width === 64 && insn.opName === "mov" && insn.dstReg !== null && insn.srcReg === null && insn.memAccess.length === 0) {
    const w = parseTailImm64(insn.bytesHex);
    if (w !== null) return { kind: "const", width: 64, value: w };
  }
  return null;
}

function liftHavoc(insn: DecodedInsn, reason: string): LiftedInsn {
  const stmts: IrStmt[] = [];
  const memReads: MemAccess[] = [];
  const memWrites: MemAccess[] = [];
  for (let i = 0; i < insn.memAccess.length; i++) {
    const m = insn.memAccess[i] as MemAccess;
    if (m.kind === "read") memReads.push(m);
    else memWrites.push(m);
  }
  const reads: string[] = [];
  for (let i = 0; i < insn.readsRegs.length; i++) {
    const r = normalizeReg(insn.readsRegs[i] as string);
    if (reads.indexOf(r) < 0) reads.push(r);
  }
  if (reads.length > 0 || memReads.length > 0) {
    stmts.push({ kind: "touch", reads, memReads });
  }
  for (let i = 0; i < insn.writesRegs.length; i++) {
    const wReg = normalizeReg(insn.writesRegs[i] as string);
    const isDst = insn.dstReg !== null && normalizeReg(insn.dstReg) === wReg;
    const place: IrRegPlace = {
      reg: wReg,
      width: isDst ? insn.opWidth : 64,
      sub: isDst ? insn.dstSubReg : defaultSubForWidth(64),
    };
    stmts.push({ kind: "havocReg", place, reason });
  }
  for (let i = 0; i < memWrites.length; i++) {
    stmts.push({ kind: "havocMem", access: memWrites[i] as MemAccess, reason });
  }
  if (insn.flagEffect !== "none") {
    stmts.push({ kind: "havocFlags", effect: insn.flagEffect, reason });
  }
  if (insn.opClass === "syscall" || insn.opClass === "cpuid" || insn.opClass === "xgetbv") {
    stmts.push({ kind: "sideEffect", opName: insn.opName, reason });
  }
  return {
    offset: insn.offset,
    length: insn.length,
    bytesHex: insn.bytesHex,
    opClass: insn.opClass,
    opName: insn.opName,
    tier: "havoc",
    havocReasons: [reason],
    stmts,
    opWidth: insn.opWidth,
    srcWidth: insn.srcWidth,
    dstSubReg: insn.dstSubReg,
    srcSubReg: insn.srcSubReg,
  };
}

function makeExact(insn: DecodedInsn, stmts: IrStmt[]): LiftedInsn {
  return {
    offset: insn.offset,
    length: insn.length,
    bytesHex: insn.bytesHex,
    opClass: insn.opClass,
    opName: insn.opName,
    tier: "exact",
    havocReasons: [],
    stmts,
    opWidth: insn.opWidth,
    srcWidth: insn.srcWidth,
    dstSubReg: insn.dstSubReg,
    srcSubReg: insn.srcSubReg,
  };
}

/** Returns the first non-prefix opcode byte from space-separated `bytesHex`, or -1. */
function firstOpcodeByte(bytesHex: string): number {
  const parts = bytesHex.trim().split(" ");
  for (let i = 0; i < parts.length; i++) {
    const b = parseInt(parts[i] as string, 16);
    if (!Number.isInteger(b)) return -1;
    if (b === 0x66 || b === 0xf0 || b === 0xf2 || b === 0xf3 || (b >= 0x40 && b <= 0x4f)) continue;
    return b;
  }
  return -1;
}

/** Lifts one decoded x86-64 instruction into either `exact` or explicit `havoc` IR. */
type Sse2BinSpec = { op: IrVecOp; laneBits: IrVecLaneBits };

function sse2BinSpec(opName: string): Sse2BinSpec | null {
  switch (opName) {
    case "pand": return { op: "and", laneBits: 64 };
    case "pandn": return { op: "andn", laneBits: 64 };
    case "por": return { op: "or", laneBits: 64 };
    case "pxor": return { op: "xor", laneBits: 64 };
    case "paddb": return { op: "add", laneBits: 8 };
    case "paddw": return { op: "add", laneBits: 16 };
    case "paddd": return { op: "add", laneBits: 32 };
    case "paddq": return { op: "add", laneBits: 64 };
    case "psubb": return { op: "sub", laneBits: 8 };
    case "psubw": return { op: "sub", laneBits: 16 };
    case "psubd": return { op: "sub", laneBits: 32 };
    case "psubq": return { op: "sub", laneBits: 64 };
    case "paddusb": return { op: "addus", laneBits: 8 };
    case "paddusw": return { op: "addus", laneBits: 16 };
    case "psubusb": return { op: "subus", laneBits: 8 };
    case "psubusw": return { op: "subus", laneBits: 16 };
    case "paddsb": return { op: "adds", laneBits: 8 };
    case "paddsw": return { op: "adds", laneBits: 16 };
    case "psubsb": return { op: "subs", laneBits: 8 };
    case "psubsw": return { op: "subs", laneBits: 16 };
    case "pminub": return { op: "minu", laneBits: 8 };
    case "pmaxub": return { op: "maxu", laneBits: 8 };
    case "pminsw": return { op: "mins", laneBits: 16 };
    case "pmaxsw": return { op: "maxs", laneBits: 16 };
    case "pmullw": return { op: "mullw", laneBits: 16 };
    case "pmuludq": return { op: "muludq", laneBits: 32 };
    case "psadbw": return { op: "sadbw", laneBits: 8 };
    case "pcmpeqb": return { op: "cmpeq", laneBits: 8 };
    case "pcmpeqw": return { op: "cmpeq", laneBits: 16 };
    case "pcmpeqd": return { op: "cmpeq", laneBits: 32 };
    case "pcmpgtb": return { op: "cmpgt", laneBits: 8 };
    case "pcmpgtw": return { op: "cmpgt", laneBits: 16 };
    case "pcmpgtd": return { op: "cmpgt", laneBits: 32 };
    case "psllw": return { op: "shl_low64", laneBits: 16 };
    case "pslld": return { op: "shl_low64", laneBits: 32 };
    case "psllq": return { op: "shl_low64", laneBits: 64 };
    case "psrlw": return { op: "shr_low64", laneBits: 16 };
    case "psrld": return { op: "shr_low64", laneBits: 32 };
    case "psrlq": return { op: "shr_low64", laneBits: 64 };
    case "psraw": return { op: "sar_low64", laneBits: 16 };
    case "psrad": return { op: "sar_low64", laneBits: 32 };
    case "punpcklbw": return { op: "punpckl", laneBits: 8 };
    case "punpcklwd": return { op: "punpckl", laneBits: 16 };
    case "punpckldq": return { op: "punpckl", laneBits: 32 };
    case "punpcklqdq": return { op: "punpckl", laneBits: 64 };
    case "punpckhbw": return { op: "punpckh", laneBits: 8 };
    case "punpckhwd": return { op: "punpckh", laneBits: 16 };
    case "punpckhdq": return { op: "punpckh", laneBits: 32 };
    case "punpckhqdq": return { op: "punpckh", laneBits: 64 };
    case "packsswb": return { op: "packss", laneBits: 16 };
    case "packssdw": return { op: "packss", laneBits: 32 };
    case "packuswb": return { op: "packus", laneBits: 16 };
    case "packusdw": return { op: "packusdw", laneBits: 32 };
    case "pshufb": return { op: "pshufb", laneBits: 8 };
    case "pminsb": return { op: "mins", laneBits: 8 };
    case "pminsd": return { op: "mins", laneBits: 32 };
    case "pminuw": return { op: "minu", laneBits: 16 };
    case "pminud": return { op: "minu", laneBits: 32 };
    case "pmaxsb": return { op: "maxs", laneBits: 8 };
    case "pmaxsd": return { op: "maxs", laneBits: 32 };
    case "pmaxuw": return { op: "maxu", laneBits: 16 };
    case "pmaxud": return { op: "maxu", laneBits: 32 };
    case "pmulld": return { op: "mull", laneBits: 32 };
    case "pcmpeqq": return { op: "cmpeq", laneBits: 64 };
    case "pcmpgtq": return { op: "cmpgt", laneBits: 64 };
    default: return null;
  }
}

function sse2ImmSpec(opName: string): Sse2BinSpec | null {
  switch (opName) {
    case "psllw": return { op: "shl_imm", laneBits: 16 };
    case "pslld": return { op: "shl_imm", laneBits: 32 };
    case "psllq": return { op: "shl_imm", laneBits: 64 };
    case "psrlw": return { op: "shr_imm", laneBits: 16 };
    case "psrld": return { op: "shr_imm", laneBits: 32 };
    case "psrlq": return { op: "shr_imm", laneBits: 64 };
    case "psraw": return { op: "sar_imm", laneBits: 16 };
    case "psrad": return { op: "sar_imm", laneBits: 32 };
    case "pslldq": return { op: "shl_bytes", laneBits: 8 };
    case "psrldq": return { op: "shr_bytes", laneBits: 8 };
    case "pshufd": return { op: "pshufd", laneBits: 32 };
    case "pshuflw": return { op: "pshuflw", laneBits: 16 };
    case "pshufhw": return { op: "pshufhw", laneBits: 16 };
    default: return null;
  }
}

function isXmmName(reg: string | null): boolean {
  return reg !== null && reg.startsWith("xmm");
}

function isVecName(reg: string | null): boolean {
  return reg !== null && (reg.startsWith("xmm") || reg.startsWith("ymm") || reg.startsWith("zmm"));
}

function parseKmaskIdx(reg: string | null): number {
  if (reg === null || reg.length !== 2 || reg.charCodeAt(0) !== 107) return -1;
  const d = reg.charCodeAt(1) - 48;
  return d >= 0 && d <= 7 ? d : -1;
}

/** The 128/256/512-bit vector width a VEX/EVEX instruction names, or null for anything else. */
function vecWidthOf(w: OperandWidth): 128 | 256 | null {
  return w === 128 || w === 256 ? w : null;
}

function evexVecWidthOf(w: OperandWidth): IrVecWidth | null {
  return w === 128 || w === 256 || w === 512 ? w : null;
}

function kmaskWidthOf(opName: string): IrMaskWidth | null {
  const ch = opName.charAt(opName.length - 1);
  if (ch === "b") return 8;
  if (ch === "w") return 16;
  if (ch === "d") return 32;
  if (ch === "q") return 64;
  return null;
}

/** The lane width of the AVX2 integer forms this lifter models exactly. */
function avx2VecBinSpec(opName: string): Sse2BinSpec | null {
  switch (opName) {
    case "vpand": return { op: "and", laneBits: 64 };
    case "vpandn": return { op: "andn", laneBits: 64 };
    case "vpor": return { op: "or", laneBits: 64 };
    case "vpxor": return { op: "xor", laneBits: 64 };
    case "vpaddb": return { op: "add", laneBits: 8 };
    case "vpaddw": return { op: "add", laneBits: 16 };
    case "vpaddd": return { op: "add", laneBits: 32 };
    case "vpaddq": return { op: "add", laneBits: 64 };
    case "vpsubb": return { op: "sub", laneBits: 8 };
    case "vpsubw": return { op: "sub", laneBits: 16 };
    case "vpsubd": return { op: "sub", laneBits: 32 };
    case "vpsubq": return { op: "sub", laneBits: 64 };
    case "vpaddusb": return { op: "addus", laneBits: 8 };
    case "vpaddusw": return { op: "addus", laneBits: 16 };
    case "vpsubusb": return { op: "subus", laneBits: 8 };
    case "vpsubusw": return { op: "subus", laneBits: 16 };
    case "vpaddsb": return { op: "adds", laneBits: 8 };
    case "vpaddsw": return { op: "adds", laneBits: 16 };
    case "vpsubsb": return { op: "subs", laneBits: 8 };
    case "vpsubsw": return { op: "subs", laneBits: 16 };
    case "vpminub": return { op: "minu", laneBits: 8 };
    case "vpminuw": return { op: "minu", laneBits: 16 };
    case "vpminud": return { op: "minu", laneBits: 32 };
    case "vpminsb": return { op: "mins", laneBits: 8 };
    case "vpminsw": return { op: "mins", laneBits: 16 };
    case "vpminsd": return { op: "mins", laneBits: 32 };
    case "vpmaxub": return { op: "maxu", laneBits: 8 };
    case "vpmaxuw": return { op: "maxu", laneBits: 16 };
    case "vpmaxud": return { op: "maxu", laneBits: 32 };
    case "vpmaxsb": return { op: "maxs", laneBits: 8 };
    case "vpmaxsw": return { op: "maxs", laneBits: 16 };
    case "vpmaxsd": return { op: "maxs", laneBits: 32 };
    case "vpmullw": return { op: "mullw", laneBits: 16 };
    case "vpmulld": return { op: "mull", laneBits: 32 };
    case "vpmuludq": return { op: "muludq", laneBits: 64 };
    case "vpsadbw": return { op: "sadbw", laneBits: 8 };
    case "vpcmpeqb": return { op: "cmpeq", laneBits: 8 };
    case "vpcmpeqw": return { op: "cmpeq", laneBits: 16 };
    case "vpcmpeqd": return { op: "cmpeq", laneBits: 32 };
    case "vpcmpeqq": return { op: "cmpeq", laneBits: 64 };
    case "vpcmpgtb": return { op: "cmpgt", laneBits: 8 };
    case "vpcmpgtw": return { op: "cmpgt", laneBits: 16 };
    case "vpcmpgtd": return { op: "cmpgt", laneBits: 32 };
    case "vpcmpgtq": return { op: "cmpgt", laneBits: 64 };
    case "vpshufb": return { op: "pshufb", laneBits: 8 };
    case "vpunpcklbw": return { op: "punpckl", laneBits: 8 };
    case "vpunpcklwd": return { op: "punpckl", laneBits: 16 };
    case "vpunpckldq": return { op: "punpckl", laneBits: 32 };
    case "vpunpcklqdq": return { op: "punpckl", laneBits: 64 };
    case "vpunpckhbw": return { op: "punpckh", laneBits: 8 };
    case "vpunpckhwd": return { op: "punpckh", laneBits: 16 };
    case "vpunpckhdq": return { op: "punpckh", laneBits: 32 };
    case "vpunpckhqdq": return { op: "punpckh", laneBits: 64 };
    case "vpacksswb": return { op: "packss", laneBits: 16 };
    case "vpackuswb": return { op: "packus", laneBits: 16 };
    case "vpackssdw": return { op: "packss", laneBits: 32 };
    case "vpackusdw": return { op: "packusdw", laneBits: 32 };
    case "vpermd": return { op: "permd", laneBits: 32 };
    case "vpsllw": return { op: "shl_low64", laneBits: 16 };
    case "vpslld": return { op: "shl_low64", laneBits: 32 };
    case "vpsllq": return { op: "shl_low64", laneBits: 64 };
    case "vpsrlw": return { op: "shr_low64", laneBits: 16 };
    case "vpsrld": return { op: "shr_low64", laneBits: 32 };
    case "vpsrlq": return { op: "shr_low64", laneBits: 64 };
    case "vpsraw": return { op: "sar_low64", laneBits: 16 };
    case "vpsrad": return { op: "sar_low64", laneBits: 32 };
    case "vpsllvd": return { op: "sllv", laneBits: 32 };
    case "vpsllvq": return { op: "sllv", laneBits: 64 };
    case "vpsrlvd": return { op: "srlv", laneBits: 32 };
    case "vpsrlvq": return { op: "srlv", laneBits: 64 };
    case "vpsravd": return { op: "srav", laneBits: 32 };
    default: return null;
  }
}

/** The lane width of the VEX immediate shifts and shuffles this lifter models exactly. */
function avx2ImmSpec(opName: string): Sse2BinSpec | null {
  switch (opName) {
    case "vpsllw": return { op: "shl_imm", laneBits: 16 };
    case "vpslld": return { op: "shl_imm", laneBits: 32 };
    case "vpsllq": return { op: "shl_imm", laneBits: 64 };
    case "vpsrlw": return { op: "shr_imm", laneBits: 16 };
    case "vpsrld": return { op: "shr_imm", laneBits: 32 };
    case "vpsrlq": return { op: "shr_imm", laneBits: 64 };
    case "vpsraw": return { op: "sar_imm", laneBits: 16 };
    case "vpsrad": return { op: "sar_imm", laneBits: 32 };
    case "vpslldq": return { op: "shl_bytes", laneBits: 8 };
    case "vpsrldq": return { op: "shr_bytes", laneBits: 8 };
    case "vpshufd": return { op: "pshufd", laneBits: 32 };
    case "vpshuflw": return { op: "pshuflw", laneBits: 16 };
    case "vpshufhw": return { op: "pshufhw", laneBits: 16 };
    case "vpermq": return { op: "permq", laneBits: 64 };
    default: return null;
  }
}

function liftSse2OrBitscan(insn: DecodedInsn, nextOffset: number): LiftedInsn | null {
  const mem = insn.memAccess.length > 0 ? (insn.memAccess[0] as MemAccess) : null;

  // 16/32/64-bit `bsf`, `bsr`, `tzcnt`, and `lzcnt`
  if (
    insn.opClass === "bitscan" &&
    (insn.opName === "bsf" || insn.opName === "bsr" || insn.opName === "tzcnt" || insn.opName === "lzcnt") &&
    insn.dstReg !== null
  ) {
    if (insn.opWidth !== 16 && insn.opWidth !== 32 && insn.opWidth !== 64) return null;
    const bw: 16 | 32 | 64 = insn.opWidth;
    const dst = makePlace(insn.dstReg, bw, insn.dstSubReg);
    const src: IrExpr | null =
      insn.srcReg !== null && mem === null
        ? { kind: "reg", place: makePlace(insn.srcReg, bw, insn.srcSubReg) }
        : mem !== null && insn.srcReg === null
          ? { kind: "load", addr: memToAddr(mem, nextOffset), width: mem.width }
          : null;
    if (src === null) return null;
    const isCount = insn.opName === "tzcnt" || insn.opName === "lzcnt";
    if (isCount) {
      return makeExact(insn, [
        { kind: "let", id: 0, width: bw, expr: src },
        {
          kind: "writeReg",
          place: dst,
          value: {
            kind: "bitscan",
            dir: insn.opName,
            width: bw,
            x: { kind: "tmp", id: 0, width: bw },
            fallback: { kind: "const", width: bw, value: u64FromLoHi(bw, 0) },
          },
        },
        { kind: "setFlags", spec: { kind: "bitscan", op: insn.opName, width: bw, src: { kind: "tmp", id: 0, width: bw } } },
      ]);
    }
    return makeExact(insn, [
      { kind: "let", id: 0, width: bw, expr: src },
      { kind: "let", id: 1, width: bw, expr: { kind: "reg", place: dst } },
      {
        kind: "writeReg",
        place: dst,
        value: {
          kind: "bitscan",
          dir: insn.opName,
          width: bw,
          x: { kind: "tmp", id: 0, width: bw },
          fallback: { kind: "tmp", id: 1, width: bw },
        },
      },
      { kind: "setFlags", spec: { kind: "bitscan", op: insn.opName, width: bw, src: { kind: "tmp", id: 0, width: bw } } },
    ]);
  }

  // `pmovmskb r32, xmm`
  if (insn.opClass === "sse_bitmask" && insn.opName === "pmovmskb" && insn.dstReg !== null && isXmmName(insn.srcReg)) {
    const dst = makePlace(insn.dstReg, 32, "low32");
    return makeExact(insn, [
      {
        kind: "writeReg",
        place: dst,
        value: {
          kind: "vecMovemask",
          vec: { kind: "vecReg", reg: insn.srcReg as string, width: 128 },
          width: 128,
        },
      },
    ]);
  }

  // SSE2 integer moves (`movdqa`, `movdqu`, `movd`, `movq`) and SSE3 unaligned load (`lddqu`)
  if (
    insn.opClass === "sse_mov" &&
    (insn.opName === "movdqa" || insn.opName === "movdqu" || insn.opName === "movd" || insn.opName === "movq" || insn.opName === "lddqu")
  ) {
    const isMovd = insn.opName === "movd";
    const isMovq = insn.opName === "movq";
    const memBytes: 4 | 8 | 16 = isMovd ? 4 : isMovq ? 8 : 16;
    if (isXmmName(insn.dstReg)) {
      const dst = insn.dstReg as string;
      let val: IrVecExpr | null = null;
      if (mem !== null && mem.kind === "read") {
        val = { kind: "vecLoad", addr: memToAddr(mem, nextOffset), bytes: memBytes };
      } else if (isXmmName(insn.srcReg)) {
        if (isMovq) {
          val = {
            kind: "vecFromGpr",
            expr: { kind: "vecToGpr", vec: { kind: "vecReg", reg: insn.srcReg as string, width: 128 }, bits: 64 },
            bits: 64,
          };
        } else {
          val = { kind: "vecReg", reg: insn.srcReg as string, width: 128 };
        }
      } else if (insn.srcReg !== null && (isMovd || isMovq)) {
        const gprBits: 32 | 64 = isMovd ? 32 : 64;
        val = {
          kind: "vecFromGpr",
          expr: { kind: "reg", place: makePlace(insn.srcReg, gprBits, insn.srcSubReg) },
          bits: gprBits,
        };
      }
      if (val !== null) {
        return makeExact(insn, [{ kind: "writeVec", reg: dst, width: 128, preserveUpper128: true, value: val }]);
      }
    }
    if (mem !== null && mem.kind === "write" && isXmmName(insn.srcReg)) {
      return makeExact(insn, [
        {
          kind: "storeVec",
          addr: memToAddr(mem, nextOffset),
          bytes: memBytes,
          value: { kind: "vecReg", reg: insn.srcReg as string, width: 128 },
        },
      ]);
    }
    if (insn.dstReg !== null && !isXmmName(insn.dstReg) && isXmmName(insn.srcReg) && (isMovd || isMovq)) {
      const gprBits: 32 | 64 = isMovd ? 32 : 64;
      const dst = makePlace(insn.dstReg, gprBits, insn.dstSubReg);
      return makeExact(insn, [
        {
          kind: "writeReg",
          place: dst,
          value: {
            kind: "vecToGpr",
            vec: { kind: "vecReg", reg: insn.srcReg as string, width: 128 },
            bits: gprBits,
          },
        },
      ]);
    }
  }

  // Immediate SSE2 shifts and shuffles
  if ((insn.opClass === "sse_shift" || insn.opClass === "sse_shuffle") && insn.immediate !== null && isXmmName(insn.dstReg)) {
    const spec = sse2ImmSpec(insn.opName);
    if (spec !== null) {
      const dst = insn.dstReg as string;
      let srcVec: IrVecExpr | null = null;
      if (insn.opClass === "sse_shift") {
        srcVec = { kind: "vecReg", reg: dst, width: 128 };
      } else if (mem !== null && mem.kind === "read") {
        srcVec = { kind: "vecLoad", addr: memToAddr(mem, nextOffset), bytes: 16 };
      } else if (isXmmName(insn.srcReg)) {
        srcVec = { kind: "vecReg", reg: insn.srcReg as string, width: 128 };
      }
      if (srcVec !== null) {
        return makeExact(insn, [
          {
            kind: "writeVec",
            reg: dst,
            width: 128,
            preserveUpper128: true,
            value: {
              kind: "vecImmOp",
              op: spec.op,
              width: 128,
              laneBits: spec.laneBits,
              a: srcVec,
              imm: insn.immediate & 0xff,
            },
          },
        ]);
      }
    }
  }

  // SSSE3 `palignr xmm, xmm/m128, imm8`
  if (insn.opClass === "sse_shuffle" && insn.opName === "palignr" && insn.immediate !== null && isXmmName(insn.dstReg)) {
    const dst = insn.dstReg as string;
    const rhs: IrVecExpr | null =
      mem !== null && mem.kind === "read"
        ? { kind: "vecLoad", addr: memToAddr(mem, nextOffset), bytes: 16 }
        : isXmmName(insn.srcReg)
          ? { kind: "vecReg", reg: insn.srcReg as string, width: 128 }
          : null;
    if (rhs !== null) {
      return makeExact(insn, [
        {
          kind: "writeVec",
          reg: dst,
          width: 128,
          preserveUpper128: true,
          value: {
            kind: "vecBinImmOp",
            op: "palignr",
            width: 128,
            a: { kind: "vecReg", reg: dst, width: 128 },
            b: rhs,
            imm: insn.immediate & 0xff,
          },
        },
      ]);
    }
  }

  // SSE4.1 `ptest xmm, xmm/m128`: sets ZF/CF, clears OF/SF/AF/PF, leaves registers untouched.
  if (insn.opClass === "sse_cmp" && insn.opName === "ptest" && isXmmName(insn.dstReg)) {
    const dst = insn.dstReg as string;
    const rhs: IrVecExpr | null =
      mem !== null && mem.kind === "read"
        ? { kind: "vecLoad", addr: memToAddr(mem, nextOffset), bytes: 16 }
        : isXmmName(insn.srcReg)
          ? { kind: "vecReg", reg: insn.srcReg as string, width: 128 }
          : null;
    if (rhs !== null) {
      return makeExact(insn, [
        {
          kind: "setFlags",
          spec: {
            kind: "vptest",
            width: 128,
            a: { kind: "vecReg", reg: dst, width: 128 },
            b: rhs,
          },
        },
      ]);
    }
  }

  // SSE4.1 `pmovzxwd xmm, xmm/m64`
  if (insn.opClass === "sse_cvt" && insn.opName === "pmovzxwd" && isXmmName(insn.dstReg)) {
    const dst = insn.dstReg as string;
    const srcVec: IrVecExpr | null =
      mem !== null && mem.kind === "read"
        ? { kind: "vecLoad", addr: memToAddr(mem, nextOffset), bytes: 8 }
        : isXmmName(insn.srcReg)
          ? { kind: "vecReg", reg: insn.srcReg as string, width: 128 }
          : null;
    if (srcVec !== null) {
      return makeExact(insn, [
        {
          kind: "writeVec",
          reg: dst,
          width: 128,
          preserveUpper128: true,
          value: { kind: "vecZxwd", width: 128, a: srcVec },
        },
      ]);
    }
  }

  // Binary SSE2 integer operations: `op xmm, xmm/m128`
  if (
    (insn.opClass === "sse_bitwise" ||
      insn.opClass === "sse_arith" ||
      insn.opClass === "sse_cmp" ||
      insn.opClass === "sse_shift" ||
      insn.opClass === "sse_shuffle" ||
      insn.opClass === "sse_pack") &&
    insn.immediate === null &&
    isXmmName(insn.dstReg)
  ) {
    const spec = sse2BinSpec(insn.opName);
    if (spec !== null) {
      const dst = insn.dstReg as string;
      const rhs: IrVecExpr | null =
        mem !== null && mem.kind === "read"
          ? { kind: "vecLoad", addr: memToAddr(mem, nextOffset), bytes: 16 }
          : isXmmName(insn.srcReg)
            ? { kind: "vecReg", reg: insn.srcReg as string, width: 128 }
            : null;
      if (rhs !== null) {
        return makeExact(insn, [
          {
            kind: "writeVec",
            reg: dst,
            width: 128,
            preserveUpper128: true,
            value: {
              kind: "vecBinOp",
              op: spec.op,
              width: 128,
              laneBits: spec.laneBits,
              a: { kind: "vecReg", reg: dst, width: 128 },
              b: rhs,
            },
          },
        ]);
      }
    }
  }

  return null;
}

/**
 * Exact-tier AVX2 (VEX) integer lifting. A VEX.128 destination zeroes bits 255:128 of the
 * register, unlike the legacy SSE forms it mirrors, which preserve them; three-operand forms
 * take their first source from the `vvvv` field. Forms outside this set stay `havoc`.
 */
function liftAvx2(insn: DecodedInsn, nextOffset: number): LiftedInsn | null {
  const mem = insn.memAccess.length > 0 ? (insn.memAccess[0] as MemAccess) : null;

  // `vzeroupper`: bits 255:128 of every ymm register become zero; the low halves stay.
  if (insn.opClass === "avx_vzero" && insn.opName === "vzeroupper") {
    return makeExact(insn, [{ kind: "vzeroUpper" }]);
  }

  // `vpmovmskb r32, xmm|ymm`
  if (insn.opClass === "avx_bitmask" && insn.opName === "vpmovmskb" && insn.dstReg !== null && isVecName(insn.srcReg)) {
    const srcWidth = vecWidthOf(insn.srcWidth);
    if (srcWidth === null) return null;
    return makeExact(insn, [
      {
        kind: "writeReg",
        place: makePlace(insn.dstReg, 32, "low32"),
        value: {
          kind: "vecMovemask",
          vec: { kind: "vecReg", reg: insn.srcReg as string, width: srcWidth },
          width: srcWidth,
        },
      },
    ]);
  }

  // VEX moves that copy one 32- or 64-bit element through a vector register.
  if (insn.opClass === "avx_mov" && (insn.opName === "vmovd" || insn.opName === "vmovq")) {
    const gprBits: 32 | 64 = insn.opName === "vmovd" ? 32 : 64;
    const memBytes: 4 | 8 = gprBits === 32 ? 4 : 8;
    if (isXmmName(insn.dstReg)) {
      const dst = insn.dstReg as string;
      let val: IrVecExpr | null = null;
      if (mem !== null && mem.kind === "read") {
        val = { kind: "vecLoad", addr: memToAddr(mem, nextOffset), bytes: memBytes };
      } else if (insn.srcReg !== null && !isXmmName(insn.srcReg)) {
        val = {
          kind: "vecFromGpr",
          expr: { kind: "reg", place: makePlace(insn.srcReg, gprBits, insn.srcSubReg) },
          bits: gprBits,
        };
      }
      if (val !== null) {
        return makeExact(insn, [{ kind: "writeVec", reg: dst, width: 128, preserveUpper128: false, value: val }]);
      }
    }
    if (mem !== null && mem.kind === "write" && isXmmName(insn.srcReg)) {
      return makeExact(insn, [
        {
          kind: "storeVec",
          addr: memToAddr(mem, nextOffset),
          bytes: memBytes,
          value: { kind: "vecReg", reg: insn.srcReg as string, width: 128 },
        },
      ]);
    }
    if (insn.dstReg !== null && !isXmmName(insn.dstReg) && isXmmName(insn.srcReg)) {
      return makeExact(insn, [
        {
          kind: "writeReg",
          place: makePlace(insn.dstReg, gprBits, insn.dstSubReg),
          value: { kind: "vecToGpr", vec: { kind: "vecReg", reg: insn.srcReg as string, width: 128 }, bits: gprBits },
        },
      ]);
    }
    return null;
  }

  // `vmovdqa` / `vmovdqu`: 128- or 256-bit register and memory moves.
  if (insn.opClass === "avx_mov" && (insn.opName === "vmovdqa" || insn.opName === "vmovdqu")) {
    const width = vecWidthOf(insn.opWidth);
    if (width === null) return null;
    const memBytes: 16 | 32 = width === 128 ? 16 : 32;
    if (isVecName(insn.dstReg)) {
      const dst = insn.dstReg as string;
      let val: IrVecExpr | null = null;
      if (mem !== null && mem.kind === "read") {
        val = { kind: "vecLoad", addr: memToAddr(mem, nextOffset), bytes: memBytes };
      } else if (isVecName(insn.srcReg)) {
        val = { kind: "vecReg", reg: insn.srcReg as string, width };
      }
      if (val !== null) {
        return makeExact(insn, [{ kind: "writeVec", reg: dst, width, preserveUpper128: false, value: val }]);
      }
    }
    if (mem !== null && mem.kind === "write" && isVecName(insn.srcReg)) {
      return makeExact(insn, [
        {
          kind: "storeVec",
          addr: memToAddr(mem, nextOffset),
          bytes: memBytes,
          value: { kind: "vecReg", reg: insn.srcReg as string, width },
        },
      ]);
    }
    return null;
  }

  // BMI1 exact integer forms: `blsr`, `blsmsk`, `blsi`, and `andn` (32/64-bit).
  if (insn.opClass === "bmi" && insn.dstReg !== null && (insn.opWidth === 32 || insn.opWidth === 64)) {
    const bw: 32 | 64 = insn.opWidth;
    const dst = makePlace(insn.dstReg, bw, bw === 32 ? "low32" : "full64");
    if (insn.opName === "blsr" || insn.opName === "blsmsk" || insn.opName === "blsi") {
      const src: IrExpr | null =
        insn.srcReg !== null && mem === null
          ? { kind: "reg", place: makePlace(insn.srcReg, bw, bw === 32 ? "low32" : "full64") }
          : mem !== null && insn.srcReg === null
            ? { kind: "load", addr: memToAddr(mem, nextOffset), width: bw / 8 }
            : null;
      if (src === null) return null;
      const op: "blsr" | "blsmsk" | "blsi" = insn.opName;
      return makeExact(insn, [
        { kind: "let", id: 0, width: bw, expr: src },
        { kind: "let", id: 1, width: bw, expr: { kind: "bmiUnary", op, width: bw, x: { kind: "tmp", id: 0, width: bw } } },
        { kind: "writeReg", place: dst, value: { kind: "tmp", id: 1, width: bw } },
        { kind: "setFlags", spec: { kind: "bmiUnary", op, width: bw, src: { kind: "tmp", id: 0, width: bw }, result: { kind: "tmp", id: 1, width: bw } } },
      ]);
    }
    if (insn.opName === "andn" && insn.srcReg !== null) {
      const src1: IrExpr = { kind: "reg", place: makePlace(insn.srcReg, bw, bw === 32 ? "low32" : "full64") };
      const src2: IrExpr | null =
        insn.srcReg2 !== null && mem === null
          ? { kind: "reg", place: makePlace(insn.srcReg2, bw, bw === 32 ? "low32" : "full64") }
          : mem !== null && insn.srcReg2 === null
            ? { kind: "load", addr: memToAddr(mem, nextOffset), width: bw / 8 }
            : null;
      if (src2 === null) return null;
      return makeExact(insn, [
        {
          kind: "let",
          id: 0,
          width: bw,
          expr: { kind: "binop", op: "and", width: bw, a: { kind: "unop", op: "not", width: bw, x: src1 }, b: src2 },
        },
        { kind: "writeReg", place: dst, value: { kind: "tmp", id: 0, width: bw } },
        { kind: "setFlags", spec: { kind: "andn", width: bw, result: { kind: "tmp", id: 0, width: bw } } },
      ]);
    }
  }

  // `vptest xmm|ymm, xmm|ymm/m`
  if (insn.opClass === "avx_cmp" && insn.opName === "vptest" && isVecName(insn.srcReg)) {
    const width = vecWidthOf(insn.opWidth);
    if (width === null) return null;
    const rhs: IrVecExpr | null =
      mem !== null && mem.kind === "read"
        ? { kind: "vecLoad", addr: memToAddr(mem, nextOffset), bytes: width === 128 ? 16 : 32 }
        : isVecName(insn.srcReg2)
          ? { kind: "vecReg", reg: insn.srcReg2 as string, width }
          : null;
    if (rhs === null) return null;
    return makeExact(insn, [
      {
        kind: "setFlags",
        spec: { kind: "vptest", width, a: { kind: "vecReg", reg: insn.srcReg as string, width }, b: rhs },
      },
    ]);
  }

  // Three-operand AVX2 integer forms (bitwise, arith, cmp, shuffle, variable shifts, and xmm/m128 count shifts).
  if (
    (insn.opClass === "avx_bitwise" ||
      insn.opClass === "avx_arith" ||
      insn.opClass === "avx_cmp" ||
      insn.opClass === "avx_shuffle" ||
      insn.opClass === "avx_shift") &&
    insn.immediate === null &&
    isVecName(insn.dstReg) &&
    isVecName(insn.srcReg)
  ) {
    const width = vecWidthOf(insn.opWidth);
    const spec = avx2VecBinSpec(insn.opName);
    if (width === null || spec === null) return null;
    const isCnt128 = spec.op === "shl_low64" || spec.op === "shr_low64" || spec.op === "sar_low64";
    const rhsWidth: 128 | 256 = isCnt128 ? 128 : width;
    const rhs: IrVecExpr | null =
      mem !== null && mem.kind === "read"
        ? { kind: "vecLoad", addr: memToAddr(mem, nextOffset), bytes: rhsWidth === 128 ? 16 : 32 }
        : isVecName(insn.srcReg2)
          ? { kind: "vecReg", reg: insn.srcReg2 as string, width: rhsWidth }
          : null;
    if (rhs === null) return null;
    return makeExact(insn, [
      {
        kind: "writeVec",
        reg: insn.dstReg as string,
        width,
        preserveUpper128: false,
        value: {
          kind: "vecBinOp",
          op: spec.op,
          width,
          laneBits: spec.laneBits,
          a: { kind: "vecReg", reg: insn.srcReg as string, width },
          b: rhs,
        },
      },
    ]);
  }

  // Three-operand + imm8 AVX2 forms: `vpalignr`, `vperm2i128`, `vinserti128`.
  if (
    insn.opClass === "avx_shuffle" &&
    insn.immediate !== null &&
    isVecName(insn.dstReg) &&
    isVecName(insn.srcReg) &&
    (insn.opName === "vpalignr" || insn.opName === "vperm2i128" || insn.opName === "vinserti128")
  ) {
    const width = vecWidthOf(insn.opWidth);
    if (width === null) return null;
    const isInsert = insn.opName === "vinserti128";
    const rhsWidth: 128 | 256 = isInsert ? 128 : width;
    const rhs: IrVecExpr | null =
      mem !== null && mem.kind === "read"
        ? { kind: "vecLoad", addr: memToAddr(mem, nextOffset), bytes: rhsWidth === 128 ? 16 : 32 }
        : isVecName(insn.srcReg2)
          ? { kind: "vecReg", reg: insn.srcReg2 as string, width: rhsWidth }
          : null;
    if (rhs === null) return null;
    const binImmOp: "palignr" | "perm2i128" | "inserti128" =
      insn.opName === "vpalignr" ? "palignr" : insn.opName === "vperm2i128" ? "perm2i128" : "inserti128";
    return makeExact(insn, [
      {
        kind: "writeVec",
        reg: insn.dstReg as string,
        width,
        preserveUpper128: false,
        value: {
          kind: "vecBinImmOp",
          op: binImmOp,
          width,
          a: { kind: "vecReg", reg: insn.srcReg as string, width },
          b: rhs,
          imm: insn.immediate & 0xff,
        },
      },
    ]);
  }

  // Two-operand + imm8 AVX2 shuffles & shifts: `vpsll*/vpsrl*/vpsra*/vpshuf*/vpermq`.
  if (
    (insn.opClass === "avx_shift" || insn.opClass === "avx_shuffle") &&
    insn.immediate !== null &&
    isVecName(insn.dstReg)
  ) {
    const width = vecWidthOf(insn.opWidth);
    const spec = avx2ImmSpec(insn.opName);
    if (width === null || spec === null) return null;
    const src: IrVecExpr | null =
      mem !== null && mem.kind === "read"
        ? { kind: "vecLoad", addr: memToAddr(mem, nextOffset), bytes: width === 128 ? 16 : 32 }
        : isVecName(insn.srcReg)
          ? { kind: "vecReg", reg: insn.srcReg as string, width }
          : null;
    if (src === null) return null;
    return makeExact(insn, [
      {
        kind: "writeVec",
        reg: insn.dstReg as string,
        width,
        preserveUpper128: false,
        value: {
          kind: "vecImmOp",
          op: spec.op,
          width,
          laneBits: spec.laneBits,
          a: src,
          imm: insn.immediate & 0xff,
        },
      },
    ]);
  }

  // `vpbroadcastb/d/q` and `vbroadcasti128`
  if (insn.opClass === "avx_broadcast" && isVecName(insn.dstReg)) {
    const width = vecWidthOf(insn.opWidth);
    if (width === null) return null;
    const dst = insn.dstReg as string;
    if (insn.opName === "vbroadcasti128") {
      if (mem === null || mem.kind !== "read") return null;
      return makeExact(insn, [
        {
          kind: "writeVec",
          reg: dst,
          width,
          preserveUpper128: false,
          value: {
            kind: "vecBroadcast",
            width,
            laneBits: 128,
            a: { kind: "vecLoad", addr: memToAddr(mem, nextOffset), bytes: 16 },
          },
        },
      ]);
    }
    const laneBits: 8 | 16 | 32 | 64 | null =
      insn.opName === "vpbroadcastb"
        ? 8
        : insn.opName === "vpbroadcastw"
          ? 16
          : insn.opName === "vpbroadcastd"
            ? 32
            : insn.opName === "vpbroadcastq"
              ? 64
              : null;
    if (laneBits === null) return null;
    const elemBytes = laneBits / 8;
    let src: IrVecExpr | null = null;
    if (mem !== null && mem.kind === "read") {
      const load: IrExpr = { kind: "load", addr: memToAddr(mem, nextOffset), width: elemBytes };
      src = {
        kind: "vecFromGpr",
        expr: laneBits === 8 || laneBits === 16 ? { kind: "zext", fromWidth: laneBits, toWidth: 32, x: load } : load,
        bits: laneBits === 64 ? 64 : 32,
      };
    } else if (isVecName(insn.srcReg)) {
      src = { kind: "vecReg", reg: insn.srcReg as string, width: 128 };
    }
    if (src === null) return null;
    return makeExact(insn, [
      { kind: "writeVec", reg: dst, width, preserveUpper128: false, value: { kind: "vecBroadcast", width, laneBits, a: src } },
    ]);
  }

  // `vextracti128 xmm|m128, ymm, imm8`
  if (insn.opClass === "avx_extract" && insn.opName === "vextracti128" && isVecName(insn.srcReg) && insn.immediate !== null) {
    const high = (insn.immediate & 1) === 1;
    const src: IrVecExpr = {
      kind: "vecExtract128",
      a: { kind: "vecReg", reg: insn.srcReg as string, width: 256 },
      high,
    };
    if (isXmmName(insn.dstReg)) {
      return makeExact(insn, [
        { kind: "writeVec", reg: insn.dstReg as string, width: 128, preserveUpper128: false, value: src },
      ]);
    }
    if (mem !== null && mem.kind === "write") {
      return makeExact(insn, [{ kind: "storeVec", addr: memToAddr(mem, nextOffset), bytes: 16, value: src }]);
    }
  }

  return null;
}

function evexBinSpec(opName: string): { op: IrVecOp; laneBits: IrVecLaneBits } | null {
  switch (opName) {
    case "vpandd": return { op: "and", laneBits: 32 };
    case "vpandq": return { op: "and", laneBits: 64 };
    case "vpandnd": return { op: "andn", laneBits: 32 };
    case "vpandnq": return { op: "andn", laneBits: 64 };
    case "vpord": return { op: "or", laneBits: 32 };
    case "vporq": return { op: "or", laneBits: 64 };
    case "vpxord": return { op: "xor", laneBits: 32 };
    case "vpxorq": return { op: "xor", laneBits: 64 };
    case "vpaddb": return { op: "add", laneBits: 8 };
    case "vpaddq": return { op: "add", laneBits: 64 };
    case "vpsubb": return { op: "sub", laneBits: 8 };
    case "vpminub": return { op: "minu", laneBits: 8 };
    case "vpmaxub": return { op: "maxu", laneBits: 8 };
    case "vpmulld": return { op: "mull", laneBits: 32 };
    case "vpshufb": return { op: "pshufb", laneBits: 8 };
    case "vpsllvd": return { op: "shl_var", laneBits: 32 };
    default: return null;
  }
}

/**
 * Exact-tier AVX-512 (EVEX integer + VEX `kmask`) and BMI2 `bzhi` lifting.
 * `vpgatherdd` stays in the `havoc` tier (and is refused by all profiles).
 */
function liftAvx512OrBzhi(insn: DecodedInsn, nextOffset: number): LiftedInsn | null {
  const mem = insn.memAccess.length > 0 ? (insn.memAccess[0] as MemAccess) : null;

  // Exact 16/32/64-bit `popcnt r, r/m`: counts set bits, sets ZF = (src == 0), clears CF/SF/OF.
  if (insn.opClass === "popcnt" && insn.opName === "popcnt" && insn.dstReg !== null) {
    const w = insn.opWidth;
    if (w !== 16 && w !== 32 && w !== 64) return null;
    const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
    const srcExpr: IrExpr | null =
      mem !== null && mem.kind === "read"
        ? { kind: "load", width: (w / 8) as 2 | 4 | 8, addr: memToAddr(mem, nextOffset) }
        : insn.srcReg !== null
          ? { kind: "reg", place: makePlace(insn.srcReg, w, insn.srcSubReg) }
          : null;
    if (srcExpr === null) return null;
    return makeExact(insn, [
      { kind: "let", id: 0, width: w, expr: srcExpr },
      { kind: "writeReg", place: dst, value: { kind: "popcnt", width: w, x: { kind: "tmp", id: 0, width: w } } },
      { kind: "setFlags", spec: { kind: "popcnt", width: w, src: { kind: "tmp", id: 0, width: w } } },
    ]);
  }

  // Exact SSE4.2 `crc32 r32/r64, r/m8|16|32|64`: IEEE CRC-32C (Castagnoli), flags untouched,
  // zero-extends 32-bit CRC into 64-bit destination register.
  if (insn.opClass === "crc32" && insn.opName === "crc32" && insn.dstReg !== null) {
    const dw = insn.opWidth;
    const sw = insn.srcWidth;
    if ((dw !== 32 && dw !== 64) || (sw !== 8 && sw !== 16 && sw !== 32 && sw !== 64)) return null;
    const dst = makePlace(insn.dstReg, dw, insn.dstSubReg);
    const srcExpr: IrExpr | null =
      mem !== null && mem.kind === "read"
        ? { kind: "load", width: (sw / 8) as 1 | 2 | 4 | 8, addr: memToAddr(mem, nextOffset) }
        : insn.srcReg !== null
          ? { kind: "reg", place: makePlace(insn.srcReg, sw, insn.srcSubReg) }
          : null;
    if (srcExpr === null) return null;
    return makeExact(insn, [
      { kind: "let", id: 0, width: dw, expr: { kind: "reg", place: dst } },
      { kind: "let", id: 1, width: sw, expr: srcExpr },
      {
        kind: "writeReg",
        place: dst,
        value: {
          kind: "crc32",
          width: dw,
          srcWidth: sw,
          acc: { kind: "tmp", id: 0, width: dw },
          src: { kind: "tmp", id: 1, width: sw },
        },
      },
    ]);
  }

  // BMI2 `shlx r, r/m, r` (32/64-bit): logical left shift by `srcReg2 & (w - 1)`, flags untouched.
  if (insn.opClass === "bmi" && insn.opName === "shlx" && insn.dstReg !== null && insn.srcReg2 !== null) {
    if (insn.opWidth !== 32 && insn.opWidth !== 64) return null;
    const w: 32 | 64 = insn.opWidth;
    const dst = makePlace(insn.dstReg, w, w === 32 ? "low32" : "full64");
    const srcExpr: IrExpr | null =
      mem !== null && mem.kind === "read"
        ? { kind: "load", addr: memToAddr(mem, nextOffset), width: mem.width }
        : insn.srcReg !== null && mem === null
          ? { kind: "reg", place: makePlace(insn.srcReg, w, w === 32 ? "low32" : "full64") }
          : null;
    if (srcExpr === null) return null;
    const cntPlace = makePlace(insn.srcReg2, w, w === 32 ? "low32" : "full64");
    return makeExact(insn, [
      {
        kind: "writeReg",
        place: dst,
        value: { kind: "binop", op: "shl", width: w, a: srcExpr, b: { kind: "reg", place: cntPlace } },
      },
    ]);
  }

  // BMI2 `bzhi r, r/m, r` (32/64-bit): zeroes high bits starting at `index & 0xff`, sets CF/ZF/SF, clears OF.
  if (insn.opClass === "bmi" && insn.opName === "bzhi" && insn.dstReg !== null && insn.srcReg2 !== null) {
    if (insn.opWidth !== 32 && insn.opWidth !== 64) return null;
    const w: 32 | 64 = insn.opWidth;
    const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
    const srcExpr: IrExpr | null =
      mem !== null && mem.kind === "read"
        ? { kind: "load", addr: memToAddr(mem, nextOffset), width: mem.width }
        : insn.srcReg !== null
          ? { kind: "reg", place: makePlace(insn.srcReg, w, defaultSubForWidth(w)) }
          : null;
    if (srcExpr === null) return null;
    const idxExpr: IrExpr = { kind: "reg", place: makePlace(insn.srcReg2, w, defaultSubForWidth(w)) };
    const bzhiExpr: IrExpr = { kind: "bzhi", width: w, src: srcExpr, index: idxExpr };
    return makeExact(insn, [
      { kind: "let", id: 0, width: w, expr: srcExpr },
      { kind: "let", id: 1, width: w, expr: idxExpr },
      {
        kind: "let",
        id: 2,
        width: w,
        expr: {
          kind: "bzhi",
          width: w,
          src: { kind: "tmp", id: 0, width: w },
          index: { kind: "tmp", id: 1, width: w },
        },
      },
      { kind: "writeReg", place: dst, value: { kind: "tmp", id: 2, width: w } },
      {
        kind: "setFlags",
        spec: {
          kind: "bzhi",
          width: w,
          src: { kind: "tmp", id: 0, width: w },
          index: { kind: "tmp", id: 1, width: w },
          result: { kind: "tmp", id: 2, width: w },
        },
      },
    ]);
  }

  // VEX-encoded `kmask` instructions (`kmov*`, `kortest*`, `kor*`, `kand*`, `kandn*`, `kxor*`, `kxnor*`, `knot*`, `kshiftl*`, `kshiftr*`)
  if (insn.opClass === "kmask") {
    const bits = kmaskWidthOf(insn.opName);
    if (bits === null) return null;
    const memBytes = (bits / 8) as 1 | 2 | 4 | 8;

    // `kmov{b,w,d,q}`
    if (insn.opName.startsWith("kmov")) {
      // `kmov* m, k` (memory store)
      if (insn.dstReg === null && mem !== null && mem.kind === "write") {
        const srcK = parseKmaskIdx(insn.srcReg);
        if (srcK < 0) return null;
        return makeExact(insn, [
          { kind: "storeMask", addr: memToAddr(mem, nextOffset), bytes: memBytes, value: { kind: "maskReg", reg: srcK } },
        ]);
      }
      const dstK = parseKmaskIdx(insn.dstReg);
      // `kmov* k, k/m/r`
      if (dstK >= 0) {
        if (mem !== null && mem.kind === "read") {
          return makeExact(insn, [
            { kind: "writeMask", reg: dstK, value: { kind: "maskLoad", addr: memToAddr(mem, nextOffset), bytes: memBytes } },
          ]);
        }
        const srcK = parseKmaskIdx(insn.srcReg);
        if (srcK >= 0) {
          return makeExact(insn, [
            {
              kind: "writeMask",
              reg: dstK,
              value: { kind: "maskShift", dir: "shl", bits, a: { kind: "maskReg", reg: srcK }, imm: 0 },
            },
          ]);
        }
        if (insn.srcReg !== null && (insn.srcWidth === 32 || insn.srcWidth === 64)) {
          const gprW: 32 | 64 = insn.srcWidth;
          return makeExact(insn, [
            {
              kind: "writeMask",
              reg: dstK,
              value: {
                kind: "maskFromGpr",
                expr: { kind: "reg", place: makePlace(insn.srcReg, gprW, defaultSubForWidth(gprW)) },
                bits,
              },
            },
          ]);
        }
        return null;
      }
      // `kmov* r, k`
      const srcK = parseKmaskIdx(insn.srcReg);
      if (insn.dstReg !== null && srcK >= 0 && (insn.opWidth === 32 || insn.opWidth === 64)) {
        const gprW: 32 | 64 = insn.opWidth;
        const dst = makePlace(insn.dstReg, gprW, defaultSubForWidth(gprW));
        return makeExact(insn, [
          { kind: "writeReg", place: dst, value: { kind: "maskToGpr", mask: { kind: "maskReg", reg: srcK }, bits, gprWidth: gprW } },
        ]);
      }
      return null;
    }

    // `kortest{b,w,d,q} k1, k2`
    if (insn.opName.startsWith("kortest")) {
      const k1 = parseKmaskIdx(insn.dstReg);
      const k2 = parseKmaskIdx(insn.srcReg);
      if (k1 < 0 || k2 < 0) return null;
      return makeExact(insn, [
        { kind: "setFlags", spec: { kind: "kortest", bits, a: { kind: "maskReg", reg: k1 }, b: { kind: "maskReg", reg: k2 } } },
      ]);
    }

    // `knot{b,w,d,q} k1, k2`
    if (insn.opName.startsWith("knot")) {
      const dstK = parseKmaskIdx(insn.dstReg);
      const srcK = parseKmaskIdx(insn.srcReg);
      if (dstK < 0 || srcK < 0) return null;
      return makeExact(insn, [
        { kind: "writeMask", reg: dstK, value: { kind: "maskNot", bits, a: { kind: "maskReg", reg: srcK } } },
      ]);
    }

    // `kshiftl{b,w,d,q}` / `kshiftr{b,w,d,q}`
    if ((insn.opName.startsWith("kshiftl") || insn.opName.startsWith("kshiftr")) && insn.immediate !== null) {
      const dstK = parseKmaskIdx(insn.dstReg);
      const srcK = parseKmaskIdx(insn.srcReg);
      if (dstK < 0 || srcK < 0) return null;
      const dir: "shl" | "shr" = insn.opName.startsWith("kshiftl") ? "shl" : "shr";
      return makeExact(insn, [
        { kind: "writeMask", reg: dstK, value: { kind: "maskShift", dir, bits, a: { kind: "maskReg", reg: srcK }, imm: insn.immediate & 0xff } },
      ]);
    }

    // Binary kmask ops: `kor*`, `kand*`, `kandn*`, `kxor*`, `kxnor*`
    const dstK = parseKmaskIdx(insn.dstReg);
    const k1 = parseKmaskIdx(insn.srcReg);
    const k2 = parseKmaskIdx(insn.srcReg2);
    if (dstK >= 0 && k1 >= 0 && k2 >= 0) {
      let binOp: "or" | "and" | "andn" | "xor" | "xnor" | null = null;
      if (insn.opName.startsWith("kor")) binOp = "or";
      else if (insn.opName.startsWith("kandn")) binOp = "andn";
      else if (insn.opName.startsWith("kand")) binOp = "and";
      else if (insn.opName.startsWith("kxnor")) binOp = "xnor";
      else if (insn.opName.startsWith("kxor")) binOp = "xor";
      if (binOp !== null) {
        return makeExact(insn, [
          {
            kind: "writeMask",
            reg: dstK,
            value: { kind: "maskBinOp", op: binOp, bits, a: { kind: "maskReg", reg: k1 }, b: { kind: "maskReg", reg: k2 } },
          },
        ]);
      }
    }
    return null;
  }

  // EVEX integer instructions (`evex_gather`, `evex_cvt`, `evex_fp_arith` intentionally stay havoc)
  if (
    !insn.opClass.startsWith("evex_") ||
    insn.opClass === "evex_gather" ||
    insn.opClass === "evex_cvt" ||
    insn.opClass === "evex_fp_arith"
  ) {
    return null;
  }
  const maskReg = insn.evexMask !== undefined && insn.evexMask >= 1 && insn.evexMask <= 7 ? insn.evexMask : undefined;
  const zeroing = insn.evexZeroing === true ? true : undefined;

  // EVEX `vmovdqu8/32/64`, `vmovdqa64`, `vpmovzxwd`
  if (insn.opClass === "evex_mov") {
    const width = evexVecWidthOf(insn.opWidth);
    if (width === null) return null;
    const op = insn.opName;
    if (op === "vpmovzxwd" && isVecName(insn.dstReg)) {
      const srcBytes = (width === 512 ? 32 : width === 256 ? 16 : 8) as 8 | 16 | 32;
      const srcW: IrVecWidth = width === 512 ? 256 : 128;
      const src: IrVecExpr | null =
        mem !== null && mem.kind === "read"
          ? { kind: "vecLoad", addr: memToAddr(mem, nextOffset), bytes: srcBytes, maskReg, zeroing, elemBits: 16 }
          : isVecName(insn.srcReg)
            ? { kind: "vecReg", reg: insn.srcReg as string, width: srcW }
            : null;
      if (src === null) return null;
      return makeExact(insn, [
        {
          kind: "writeVec",
          reg: insn.dstReg as string,
          width,
          preserveUpper128: false,
          value: { kind: "vecZxwd", width, a: src },
          maskReg,
          zeroing,
          elemBits: 32,
        },
      ]);
    }
    if (op === "vmovdqu8" || op === "vmovdqu32" || op === "vmovdqu64" || op === "vmovdqa64") {
      const elemBits: 8 | 32 | 64 = op === "vmovdqu8" ? 8 : op === "vmovdqu32" ? 32 : 64;
      const bytes = (width / 8) as 16 | 32 | 64;
      if (isVecName(insn.dstReg) && isVecName(insn.srcReg) && mem === null) {
        return makeExact(insn, [
          {
            kind: "writeVec",
            reg: insn.dstReg as string,
            width,
            preserveUpper128: false,
            value: { kind: "vecReg", reg: insn.srcReg as string, width },
            maskReg,
            zeroing,
            elemBits,
          },
        ]);
      }
      if (isVecName(insn.dstReg) && mem !== null && mem.kind === "read") {
        return makeExact(insn, [
          {
            kind: "writeVec",
            reg: insn.dstReg as string,
            width,
            preserveUpper128: false,
            value: { kind: "vecLoad", addr: memToAddr(mem, nextOffset), bytes, maskReg, zeroing, elemBits },
            maskReg,
            zeroing,
            elemBits,
          },
        ]);
      }
      if (insn.dstReg === null && isVecName(insn.srcReg) && mem !== null && mem.kind === "write") {
        return makeExact(insn, [
          {
            kind: "storeVec",
            addr: memToAddr(mem, nextOffset),
            bytes,
            value: { kind: "vecReg", reg: insn.srcReg as string, width },
            maskReg,
            elemBits,
          },
        ]);
      }
    }
    return null;
  }

  // EVEX VNNI `vpdpbusd dst, src1, src2/m`: 4-way u8*s8 dot-product accumulate into 32-bit lanes of dst.
  if (insn.opClass === "evex_arith" && insn.opName === "vpdpbusd" && isVecName(insn.dstReg) && isVecName(insn.srcReg)) {
    const width = evexVecWidthOf(insn.opWidth);
    if (width === null) return null;
    const bytes = (width / 8) as 16 | 32 | 64;
    const rhs: IrVecExpr | null =
      mem !== null && mem.kind === "read"
        ? { kind: "vecLoad", addr: memToAddr(mem, nextOffset), bytes, maskReg, zeroing, elemBits: 32 }
        : isVecName(insn.srcReg2)
          ? { kind: "vecReg", reg: insn.srcReg2 as string, width }
          : null;
    if (rhs === null) return null;
    return makeExact(insn, [
      {
        kind: "writeVec",
        reg: insn.dstReg as string,
        width,
        preserveUpper128: false,
        value: {
          kind: "vecDpbusd",
          width,
          acc: { kind: "vecReg", reg: insn.dstReg as string, width },
          a: { kind: "vecReg", reg: insn.srcReg as string, width },
          b: rhs,
        },
        maskReg,
        zeroing,
        elemBits: 32,
      },
    ]);
  }

  // EVEX three-operand bitwise, arith, shuffle, variable shift
  if (
    (insn.opClass === "evex_bitwise" ||
      insn.opClass === "evex_arith" ||
      insn.opClass === "evex_shuffle" ||
      (insn.opClass === "evex_shift" && insn.immediate === null)) &&
    isVecName(insn.dstReg) &&
    isVecName(insn.srcReg)
  ) {
    const width = evexVecWidthOf(insn.opWidth);
    const spec = evexBinSpec(insn.opName);
    if (width === null || spec === null) return null;
    const bytes = (width / 8) as 16 | 32 | 64;
    const rhs: IrVecExpr | null =
      mem !== null && mem.kind === "read"
        ? { kind: "vecLoad", addr: memToAddr(mem, nextOffset), bytes, maskReg, zeroing, elemBits: spec.laneBits }
        : isVecName(insn.srcReg2)
          ? { kind: "vecReg", reg: insn.srcReg2 as string, width }
          : null;
    if (rhs === null) return null;
    return makeExact(insn, [
      {
        kind: "writeVec",
        reg: insn.dstReg as string,
        width,
        preserveUpper128: false,
        value: {
          kind: "vecBinOp",
          op: spec.op,
          width,
          laneBits: spec.laneBits,
          a: { kind: "vecReg", reg: insn.srcReg as string, width },
          b: rhs,
        },
        maskReg,
        zeroing,
        elemBits: spec.laneBits,
      },
    ]);
  }

  // EVEX immediate shifts (`vpsrlw`, `vpsrld`, `vpslld`)
  if (insn.opClass === "evex_shift" && insn.immediate !== null && isVecName(insn.dstReg) && isVecName(insn.srcReg)) {
    const width = evexVecWidthOf(insn.opWidth);
    if (width === null) return null;
    const shiftSpec: { op: IrVecOp; laneBits: 8 | 16 | 32 } | null =
      insn.opName === "vpsrlw"
        ? { op: "shr_imm", laneBits: 16 }
        : insn.opName === "vpsrld"
          ? { op: "shr_imm", laneBits: 32 }
          : insn.opName === "vpslld"
            ? { op: "shl_imm", laneBits: 32 }
            : insn.opName === "vpsrldq"
              ? { op: "shr_bytes", laneBits: 8 }
              : null;
    if (shiftSpec === null) return null;
    return makeExact(insn, [
      {
        kind: "writeVec",
        reg: insn.dstReg as string,
        width,
        preserveUpper128: false,
        value: {
          kind: "vecImmOp",
          op: shiftSpec.op,
          width,
          laneBits: shiftSpec.laneBits,
          a: { kind: "vecReg", reg: insn.srcReg as string, width },
          imm: insn.immediate & 0xff,
        },
        maskReg,
        zeroing,
        elemBits: shiftSpec.laneBits,
      },
    ]);
  }

  // EVEX broadcasts (`vpbroadcastb/d/q` from xmm/mem/gpr, `vbroadcasti32x4` from m128)
  if (insn.opClass === "evex_broadcast" && isVecName(insn.dstReg)) {
    const width = evexVecWidthOf(insn.opWidth);
    if (width === null) return null;
    const dst = insn.dstReg as string;
    if (insn.opName === "vbroadcasti32x4") {
      if (mem === null || mem.kind !== "read") return null;
      return makeExact(insn, [
        {
          kind: "writeVec",
          reg: dst,
          width,
          preserveUpper128: false,
          value: {
            kind: "vecBroadcast",
            width,
            laneBits: 128,
            a: {
              kind: "vecLoad",
              addr: memToAddr(mem, nextOffset),
              bytes: 16,
              maskReg,
              zeroing,
              elemBits: 32,
              broadcastMaskBits: maskReg !== undefined ? width / 32 : undefined,
            },
          },
          maskReg,
          zeroing,
          elemBits: 32,
        },
      ]);
    }
    const laneBits: 8 | 32 | 64 | null =
      insn.opName === "vpbroadcastb" ? 8 : insn.opName === "vpbroadcastd" ? 32 : insn.opName === "vpbroadcastq" ? 64 : null;
    if (laneBits === null) return null;
    const elemBytes = (laneBits / 8) as 1 | 4 | 8;
    if (mem !== null && mem.kind === "read") {
      const src: IrVecExpr = {
        kind: "vecLoad",
        addr: memToAddr(mem, nextOffset),
        bytes: elemBytes,
        maskReg,
        zeroing,
        elemBits: laneBits,
        broadcastMaskBits: maskReg !== undefined ? width / laneBits : undefined,
      };
      return makeExact(insn, [
        {
          kind: "writeVec",
          reg: dst,
          width,
          preserveUpper128: false,
          value: { kind: "vecBroadcast", width, laneBits, a: src },
          maskReg,
          zeroing,
          elemBits: laneBits,
        },
      ]);
    }
    if (isVecName(insn.srcReg)) {
      return makeExact(insn, [
        {
          kind: "writeVec",
          reg: dst,
          width,
          preserveUpper128: false,
          value: { kind: "vecBroadcast", width, laneBits, a: { kind: "vecReg", reg: insn.srcReg as string, width: 128 } },
          maskReg,
          zeroing,
          elemBits: laneBits,
        },
      ]);
    }
    if (insn.srcReg !== null && (insn.srcWidth === 32 || insn.srcWidth === 64)) {
      const gprW: 32 | 64 = insn.srcWidth;
      return makeExact(insn, [
        {
          kind: "writeVec",
          reg: dst,
          width,
          preserveUpper128: false,
          value: {
            kind: "vecBroadcastGpr",
            width,
            laneBits,
            val: { kind: "reg", place: makePlace(insn.srcReg, gprW, defaultSubForWidth(gprW)) },
          },
          maskReg,
          zeroing,
          elemBits: laneBits,
        },
      ]);
    }
    return null;
  }

  // EVEX compare-to-mask (`vpcmpeqb`, `vpcmpgtb`, `vpcmpb`, `vpcmpub`, `vptestmb`, `vptestnmb`, `vptestmd`, `vptestmq`)
  if (insn.opClass === "evex_cmp" && isVecName(insn.srcReg)) {
    const dstK = parseKmaskIdx(insn.dstReg);
    const width = evexVecWidthOf(insn.srcWidth);
    if (dstK < 0 || width === null) return null;
    const bytes = (width / 8) as 16 | 32 | 64;
    let cmpSpec: { op: "eq" | "gt" | "cmpb" | "cmpub" | "testm" | "testnm"; laneBits: 8 | 32 | 64 } | null = null;
    if (insn.opName === "vpcmpeqb") cmpSpec = { op: "eq", laneBits: 8 };
    else if (insn.opName === "vpcmpgtb") cmpSpec = { op: "gt", laneBits: 8 };
    else if (insn.opName === "vpcmpb") cmpSpec = { op: "cmpb", laneBits: 8 };
    else if (insn.opName === "vpcmpub") cmpSpec = { op: "cmpub", laneBits: 8 };
    else if (insn.opName === "vptestmb") cmpSpec = { op: "testm", laneBits: 8 };
    else if (insn.opName === "vptestnmb") cmpSpec = { op: "testnm", laneBits: 8 };
    else if (insn.opName === "vptestmd") cmpSpec = { op: "testm", laneBits: 32 };
    else if (insn.opName === "vptestmq") cmpSpec = { op: "testm", laneBits: 64 };
    if (cmpSpec === null) return null;
    const rhs: IrVecExpr | null =
      mem !== null && mem.kind === "read"
        ? { kind: "vecLoad", addr: memToAddr(mem, nextOffset), bytes, maskReg, elemBits: cmpSpec.laneBits }
        : isVecName(insn.srcReg2)
          ? { kind: "vecReg", reg: insn.srcReg2 as string, width }
          : null;
    if (rhs === null) return null;
    return makeExact(insn, [
      {
        kind: "writeMask",
        reg: dstK,
        value: {
          kind: "maskFromVecCmp",
          op: cmpSpec.op,
          width,
          laneBits: cmpSpec.laneBits,
          a: { kind: "vecReg", reg: insn.srcReg as string, width },
          b: rhs,
          imm: insn.immediate !== null ? insn.immediate & 7 : undefined,
          maskReg,
        },
      },
    ]);
  }

  // EVEX `vpmovb2m k, zmm/ymm/xmm`
  if (insn.opClass === "evex_movmask" && insn.opName === "vpmovb2m" && isVecName(insn.srcReg)) {
    const dstK = parseKmaskIdx(insn.dstReg);
    const width = evexVecWidthOf(insn.srcWidth);
    if (dstK < 0 || width === null) return null;
    return makeExact(insn, [
      {
        kind: "writeMask",
        reg: dstK,
        value: { kind: "maskFromVecMsb", width, a: { kind: "vecReg", reg: insn.srcReg as string, width } },
      },
    ]);
  }

  return null;
}

export function liftX64Insn(insn: DecodedInsn): LiftedInsn {
  const nextOffset = insn.offset + insn.length;

  // Locked atomic RMW instructions lift into explicit `havoc`.
  if (insn.lockPrefix) {
    return liftHavoc(insn, "lock-prefix");
  }
  // Segment-prefixed instructions (`fs:` / `gs:`) address thread-local or OS segment bases
  // outside the flat linear memory model; lift into explicit `havoc` fail-closed.
  if (insn.segPrefix !== undefined) {
    return liftHavoc(insn, `seg-prefix:${insn.segPrefix}`);
  }
  const sse2OrBitscan = liftSse2OrBitscan(insn, nextOffset);
  if (sse2OrBitscan !== null) {
    return sse2OrBitscan;
  }
  const avx2 = liftAvx2(insn, nextOffset);
  if (avx2 !== null) {
    return avx2;
  }
  const avx512OrBzhi = liftAvx512OrBzhi(insn, nextOffset);
  if (avx512OrBzhi !== null) {
    return avx512OrBzhi;
  }
  if (!isRegWidth(insn.opWidth) || !isRegWidth(insn.srcWidth)) {
    return liftHavoc(insn, `vector-width:${insn.opClass}/${insn.opName}`);
  }
  if (
    insn.opClass.startsWith("sse_") ||
    insn.opClass.startsWith("avx") ||
    insn.opClass.startsWith("evex") ||
    insn.opClass === "syscall" ||
    insn.opClass === "cpuid" ||
    insn.opClass === "xgetbv" ||
    insn.opClass === "bitscan" ||
    insn.opClass === "xadd" ||
    insn.opClass === "cmpxchg" ||
    (insn.opClass === "string" && !(insn.opName === "scasb" && insn.bytesHex.replace(/\s+/g, "").toLowerCase() === "f2ae"))
  ) {
    return liftHavoc(insn, `unmodeled:${insn.opClass}/${insn.opName}`);
  }

  const w: RegisterWidth = insn.opWidth;
  const sw: RegisterWidth = insn.srcWidth;
  const mem = insn.memAccess.length === 1 ? (insn.memAccess[0] as MemAccess) : null;

  // No-ops and CET landing pad
  if (insn.opClass === "nop" || insn.opClass === "pause" || insn.opClass === "cet_endbr") {
    return makeExact(insn, [{ kind: "nop" }]);
  }

  // String scan (`repne scasb`, `f2 ae`): exact-tier DF=0 byte scan.
  if (insn.opClass === "string" && insn.opName === "scasb" && insn.bytesHex.replace(/\s+/g, "").toLowerCase() === "f2ae") {
    return makeExact(insn, [{ kind: "repneScasb" }]);
  }

  // Flag bit instructions (`clc`, `stc`, `cld`, `std`)
  if (insn.opClass === "flags") {
    if (insn.opName === "clc") return makeExact(insn, [{ kind: "setFlags", spec: { kind: "setFlag", flag: "cf", value: false } }]);
    if (insn.opName === "stc") return makeExact(insn, [{ kind: "setFlags", spec: { kind: "setFlag", flag: "cf", value: true } }]);
    if (insn.opName === "cld") return makeExact(insn, [{ kind: "setFlags", spec: { kind: "setFlag", flag: "df", value: false } }]);
    if (insn.opName === "std") return makeExact(insn, [{ kind: "setFlags", spec: { kind: "setFlag", flag: "df", value: true } }]);
    return liftHavoc(insn, `unmodeled:flags/${insn.opName}`);
  }

  // Control flow: `ret`, `jmp`, `jcc`, `jmp_indirect`, `call`
  if (insn.opClass === "ret") {
    return makeExact(insn, [{ kind: "ret" }]);
  }
  if (insn.opClass === "jmp" && insn.branchTarget !== null) {
    return makeExact(insn, [{ kind: "branch", branchKind: "jmp", target: insn.branchTarget }]);
  }
  if (insn.opClass === "jcc" && insn.branchTarget !== null && insn.condition !== null) {
    return makeExact(insn, [
      { kind: "jcc", cc: insn.condition, target: insn.branchTarget, fallthrough: nextOffset },
    ]);
  }
  if (insn.opClass === "jmp_indirect") {
    if (insn.srcReg !== null && mem === null) {
      return makeExact(insn, [
        { kind: "branchIndirect", target: { kind: "reg", place: makePlace(insn.srcReg, 64, "full64") } },
      ]);
    }
    if (mem !== null && insn.srcReg === null) {
      return makeExact(insn, [
        { kind: "branchIndirect", target: { kind: "load", addr: memToAddr(mem, nextOffset), width: mem.width } },
      ]);
    }
    return liftHavoc(insn, "unmodeled:jmp_indirect");
  }
  if (insn.opClass === "call" && insn.branchTarget !== null) {
    return makeExact(insn, [{ kind: "call", target: insn.branchTarget, returnOffset: nextOffset }]);
  }

  // Stack `push` / `pop`
  if (insn.opClass === "push" && insn.readsRegs.length === 1 && mem !== null) {
    const srcReg = insn.readsRegs[0] as string;
    return makeExact(insn, [
      { kind: "push", value: { kind: "reg", place: makePlace(srcReg, 64, "full64") }, width: 8 },
    ]);
  }
  if (insn.opClass === "pop" && insn.dstReg !== null && mem !== null) {
    return makeExact(insn, [
      { kind: "pop", dst: makePlace(insn.dstReg, 64, "full64"), width: 8 },
    ]);
  }

  // `lea dst, [addr]` (64-bit effective address only; 0x67 addr32 overrides are not exact-lifted)
  if (insn.opClass === "lea" && insn.dstReg !== null && mem !== null && insn.addr32 !== true) {
    const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
    return makeExact(insn, [
      { kind: "writeReg", place: dst, value: { kind: "lea", addr: memToAddr(mem, nextOffset), width: w } },
    ]);
  }

  // `mov`
  if (insn.opClass === "mov") {
    if (insn.dstReg !== null && insn.srcReg !== null && mem === null) {
      const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
      const src = makePlace(insn.srcReg, sw, insn.srcSubReg);
      return makeExact(insn, [{ kind: "writeReg", place: dst, value: { kind: "reg", place: src } }]);
    }
    if (insn.dstReg !== null && insn.srcReg === null && mem !== null) {
      const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
      return makeExact(insn, [
        { kind: "writeReg", place: dst, value: { kind: "load", addr: memToAddr(mem, nextOffset), width: mem.width } },
      ]);
    }
    if (insn.dstReg === null && insn.srcReg !== null && mem !== null) {
      const src = makePlace(insn.srcReg, sw, insn.srcSubReg);
      return makeExact(insn, [
        { kind: "store", addr: memToAddr(mem, nextOffset), width: mem.width, value: { kind: "reg", place: src } },
      ]);
    }
    if (insn.dstReg !== null && insn.srcReg === null && mem === null) {
      const imm = immExprFor(insn, w);
      if (imm !== null) {
        const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
        return makeExact(insn, [{ kind: "writeReg", place: dst, value: imm }]);
      }
    }
    if (insn.dstReg === null && insn.srcReg === null && mem !== null) {
      const imm = immExprFor(insn, w);
      if (imm !== null) {
        return makeExact(insn, [{ kind: "store", addr: memToAddr(mem, nextOffset), width: mem.width, value: imm }]);
      }
    }
    return liftHavoc(insn, "unmodeled:mov");
  }

  // `movzx` / `movsx`
  if ((insn.opClass === "movzx" || insn.opClass === "movsx") && insn.dstReg !== null) {
    const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
    let srcExpr: IrExpr | null = null;
    if (insn.srcReg !== null && mem === null) {
      srcExpr = { kind: "reg", place: makePlace(insn.srcReg, sw, insn.srcSubReg) };
    } else if (mem !== null && insn.srcReg === null) {
      srcExpr = { kind: "load", addr: memToAddr(mem, nextOffset), width: mem.width };
    }
    if (srcExpr !== null) {
      const extExpr: IrExpr =
        insn.opClass === "movzx"
          ? { kind: "zext", fromWidth: sw, toWidth: w, x: srcExpr }
          : { kind: "sext", fromWidth: sw, toWidth: w, x: srcExpr };
      return makeExact(insn, [{ kind: "writeReg", place: dst, value: extExpr }]);
    }
    return liftHavoc(insn, `unmodeled:${insn.opClass}`);
  }

  // `bswap`
  if (insn.opClass === "bswap" && insn.dstReg !== null && (w === 32 || w === 64)) {
    const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
    return makeExact(insn, [
      { kind: "writeReg", place: dst, value: { kind: "unop", op: "bswap", width: w, x: { kind: "reg", place: dst } } },
    ]);
  }

  // `cwd` / `cdq` / `cqo`
  if (insn.opClass === "cdq" && (w === 16 || w === 32 || w === 64)) {
    const sub = defaultSubForWidth(w);
    const raxPlace = makePlace("rax", w, sub);
    const rdxPlace = makePlace("rdx", w, sub);
    const shiftAmt: IrExpr = { kind: "const", width: 8, value: u64FromLoHi(w - 1, 0) };
    return makeExact(insn, [
      {
        kind: "writeReg",
        place: rdxPlace,
        value: { kind: "binop", op: "sar", width: w, a: { kind: "reg", place: raxPlace }, b: shiftAmt },
      },
    ]);
  }

  // `setcc`
  if (insn.opClass === "setcc" && insn.condition !== null && w === 8) {
    const val: IrExpr = { kind: "cond", cc: insn.condition };
    if (insn.dstReg !== null && mem === null) {
      return makeExact(insn, [{ kind: "writeReg", place: makePlace(insn.dstReg, 8, insn.dstSubReg), value: val }]);
    }
    if (mem !== null && insn.dstReg === null) {
      return makeExact(insn, [{ kind: "store", addr: memToAddr(mem, nextOffset), width: mem.width, value: val }]);
    }
    return liftHavoc(insn, "unmodeled:setcc");
  }

  // `cmovcc`
  if (insn.opClass === "cmovcc" && insn.dstReg !== null && insn.condition !== null) {
    const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
    let srcExpr: IrExpr | null = null;
    if (insn.srcReg !== null && mem === null) {
      srcExpr = { kind: "reg", place: makePlace(insn.srcReg, sw, insn.srcSubReg) };
    } else if (mem !== null && insn.srcReg === null) {
      srcExpr = { kind: "load", addr: memToAddr(mem, nextOffset), width: mem.width };
    }
    if (srcExpr !== null) {
      // Architectural x86-64 rule: `cmovcc dst, [mem]` always reads the memory operand
      // unconditionally (faulting on an invalid address even when `cc` is false).
      return makeExact(insn, [
        { kind: "let", id: 0, width: w, expr: srcExpr },
        {
          kind: "writeReg",
          place: dst,
          value: {
            kind: "select",
            width: w,
            cc: insn.condition,
            ifTrue: { kind: "tmp", id: 0, width: w },
            ifFalse: { kind: "reg", place: dst },
          },
        },
      ]);
    }
    return liftHavoc(insn, "unmodeled:cmovcc");
  }

  // `xchg`
  if (insn.opClass === "xchg") {
    if (insn.dstReg !== null && insn.srcReg !== null && mem === null) {
      const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
      const src = makePlace(insn.srcReg, sw, insn.srcSubReg);
      return makeExact(insn, [
        { kind: "let", id: 0, width: w, expr: { kind: "reg", place: dst } },
        { kind: "let", id: 1, width: w, expr: { kind: "reg", place: src } },
        { kind: "writeReg", place: dst, value: { kind: "tmp", id: 1, width: w } },
        { kind: "writeReg", place: src, value: { kind: "tmp", id: 0, width: w } },
      ]);
    }
    if (insn.dstReg !== null && insn.srcReg === null && mem !== null) {
      const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
      const addr = memToAddr(mem, nextOffset);
      return makeExact(insn, [
        { kind: "let", id: 0, width: w, expr: { kind: "reg", place: dst } },
        { kind: "let", id: 1, width: w, expr: { kind: "load", addr, width: mem.width } },
        { kind: "writeReg", place: dst, value: { kind: "tmp", id: 1, width: w } },
        { kind: "store", addr, width: mem.width, value: { kind: "tmp", id: 0, width: w } },
      ]);
    }
    return liftHavoc(insn, "unmodeled:xchg");
  }

  // `cmp` / `test`
  if (insn.opClass === "cmp" || insn.opClass === "test") {
    let lhs: IrExpr | null = null;
    let rhs: IrExpr | null = null;
    if (insn.dstReg !== null && insn.srcReg !== null && mem === null) {
      lhs = { kind: "reg", place: makePlace(insn.dstReg, w, insn.dstSubReg) };
      rhs = { kind: "reg", place: makePlace(insn.srcReg, sw, insn.srcSubReg) };
    } else if (insn.dstReg !== null && insn.srcReg === null && mem !== null) {
      lhs = { kind: "reg", place: makePlace(insn.dstReg, w, insn.dstSubReg) };
      rhs = { kind: "load", addr: memToAddr(mem, nextOffset), width: mem.width };
    } else if (insn.dstReg === null && insn.srcReg !== null && mem !== null) {
      lhs = { kind: "load", addr: memToAddr(mem, nextOffset), width: mem.width };
      rhs = { kind: "reg", place: makePlace(insn.srcReg, sw, insn.srcSubReg) };
    } else if (insn.dstReg !== null && insn.srcReg === null && mem === null) {
      lhs = { kind: "reg", place: makePlace(insn.dstReg, w, insn.dstSubReg) };
      rhs = immExprFor(insn, w);
    } else if (insn.dstReg === null && insn.srcReg === null && mem !== null) {
      lhs = { kind: "load", addr: memToAddr(mem, nextOffset), width: mem.width };
      rhs = immExprFor(insn, w);
    }
    if (lhs !== null && rhs !== null) {
      const spec: IrFlagSpec =
        insn.opClass === "cmp"
          ? { kind: "cmp", width: w, lhs, rhs }
          : { kind: "test", width: w, lhs, rhs };
      return makeExact(insn, [{ kind: "setFlags", spec }]);
    }
    return liftHavoc(insn, `unmodeled:${insn.opClass}`);
  }

  // `alu`: `add`, `sub`, `and`, `or`, `xor`
  if (
    insn.opClass === "alu" &&
    (insn.opName === "add" || insn.opName === "sub" || insn.opName === "and" || insn.opName === "or" || insn.opName === "xor")
  ) {
    const aluOp = insn.opName;
    if (insn.dstReg !== null && mem === null) {
      const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
      const rhs: IrExpr | null =
        insn.srcReg !== null
          ? { kind: "reg", place: makePlace(insn.srcReg, sw, insn.srcSubReg) }
          : immExprFor(insn, w);
      if (rhs !== null) {
        const lhs: IrExpr = { kind: "reg", place: dst };
        return makeExact(insn, [
          { kind: "let", id: 0, width: w, expr: lhs },
          { kind: "let", id: 1, width: w, expr: rhs },
          { kind: "let", id: 2, width: w, expr: { kind: "binop", op: aluOp, width: w, a: { kind: "tmp", id: 0, width: w }, b: { kind: "tmp", id: 1, width: w } } },
          { kind: "writeReg", place: dst, value: { kind: "tmp", id: 2, width: w } },
          { kind: "setFlags", spec: { kind: "alu", op: aluOp, width: w, lhs: { kind: "tmp", id: 0, width: w }, rhs: { kind: "tmp", id: 1, width: w }, result: { kind: "tmp", id: 2, width: w } } },
        ]);
      }
    } else if (insn.dstReg !== null && mem !== null && insn.srcReg === null) {
      const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
      const addr = memToAddr(mem, nextOffset);
      return makeExact(insn, [
        { kind: "let", id: 0, width: w, expr: { kind: "reg", place: dst } },
        { kind: "let", id: 1, width: w, expr: { kind: "load", addr, width: mem.width } },
        { kind: "let", id: 2, width: w, expr: { kind: "binop", op: aluOp, width: w, a: { kind: "tmp", id: 0, width: w }, b: { kind: "tmp", id: 1, width: w } } },
        { kind: "writeReg", place: dst, value: { kind: "tmp", id: 2, width: w } },
        { kind: "setFlags", spec: { kind: "alu", op: aluOp, width: w, lhs: { kind: "tmp", id: 0, width: w }, rhs: { kind: "tmp", id: 1, width: w }, result: { kind: "tmp", id: 2, width: w } } },
      ]);
    } else if (insn.dstReg === null && mem !== null) {
      const addr = memToAddr(mem, nextOffset);
      const rhs: IrExpr | null =
        insn.srcReg !== null
          ? { kind: "reg", place: makePlace(insn.srcReg, sw, insn.srcSubReg) }
          : immExprFor(insn, w);
      if (rhs !== null) {
        return makeExact(insn, [
          { kind: "let", id: 0, width: w, expr: { kind: "load", addr, width: mem.width } },
          { kind: "let", id: 1, width: w, expr: rhs },
          { kind: "let", id: 2, width: w, expr: { kind: "binop", op: aluOp, width: w, a: { kind: "tmp", id: 0, width: w }, b: { kind: "tmp", id: 1, width: w } } },
          { kind: "store", addr, width: mem.width, value: { kind: "tmp", id: 2, width: w } },
          { kind: "setFlags", spec: { kind: "alu", op: aluOp, width: w, lhs: { kind: "tmp", id: 0, width: w }, rhs: { kind: "tmp", id: 1, width: w }, result: { kind: "tmp", id: 2, width: w } } },
        ]);
      }
    }
    return liftHavoc(insn, `unmodeled:alu/${insn.opName}`);
  }

  // `adc` / `sbb` (all 5 ALU operand forms: r,r / r,imm / r,m / m,r / m,imm)
  if (
    (insn.opClass === "adc" || insn.opClass === "sbb") &&
    (insn.opName === "adc" || insn.opName === "sbb")
  ) {
    const carryOp: "adc" | "sbb" = insn.opName;
    if (insn.dstReg !== null && mem === null) {
      const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
      const rhs: IrExpr | null =
        insn.srcReg !== null
          ? { kind: "reg", place: makePlace(insn.srcReg, sw, insn.srcSubReg) }
          : immExprFor(insn, w);
      if (rhs !== null) {
        return makeExact(insn, [
          { kind: "let", id: 0, width: w, expr: { kind: "reg", place: dst } },
          { kind: "let", id: 1, width: w, expr: rhs },
          { kind: "let", id: 2, width: w, expr: { kind: "binop", op: carryOp, width: w, a: { kind: "tmp", id: 0, width: w }, b: { kind: "tmp", id: 1, width: w } } },
          { kind: "writeReg", place: dst, value: { kind: "tmp", id: 2, width: w } },
          { kind: "setFlags", spec: { kind: "carryAlu", op: carryOp, width: w, lhs: { kind: "tmp", id: 0, width: w }, rhs: { kind: "tmp", id: 1, width: w }, result: { kind: "tmp", id: 2, width: w } } },
        ]);
      }
    } else if (insn.dstReg !== null && mem !== null && insn.srcReg === null) {
      const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
      const addr = memToAddr(mem, nextOffset);
      return makeExact(insn, [
        { kind: "let", id: 0, width: w, expr: { kind: "reg", place: dst } },
        { kind: "let", id: 1, width: w, expr: { kind: "load", addr, width: mem.width } },
        { kind: "let", id: 2, width: w, expr: { kind: "binop", op: carryOp, width: w, a: { kind: "tmp", id: 0, width: w }, b: { kind: "tmp", id: 1, width: w } } },
        { kind: "writeReg", place: dst, value: { kind: "tmp", id: 2, width: w } },
        { kind: "setFlags", spec: { kind: "carryAlu", op: carryOp, width: w, lhs: { kind: "tmp", id: 0, width: w }, rhs: { kind: "tmp", id: 1, width: w }, result: { kind: "tmp", id: 2, width: w } } },
      ]);
    } else if (insn.dstReg === null && mem !== null) {
      const addr = memToAddr(mem, nextOffset);
      const rhs: IrExpr | null =
        insn.srcReg !== null
          ? { kind: "reg", place: makePlace(insn.srcReg, sw, insn.srcSubReg) }
          : immExprFor(insn, w);
      if (rhs !== null) {
        return makeExact(insn, [
          { kind: "let", id: 0, width: w, expr: { kind: "load", addr, width: mem.width } },
          { kind: "let", id: 1, width: w, expr: rhs },
          { kind: "let", id: 2, width: w, expr: { kind: "binop", op: carryOp, width: w, a: { kind: "tmp", id: 0, width: w }, b: { kind: "tmp", id: 1, width: w } } },
          { kind: "store", addr, width: mem.width, value: { kind: "tmp", id: 2, width: w } },
          { kind: "setFlags", spec: { kind: "carryAlu", op: carryOp, width: w, lhs: { kind: "tmp", id: 0, width: w }, rhs: { kind: "tmp", id: 1, width: w }, result: { kind: "tmp", id: 2, width: w } } },
        ]);
      }
    }
    return liftHavoc(insn, `unmodeled:${insn.opClass}/${insn.opName}`);
  }

  // Register-only bit test/modify (`bt`, `bts`, `btr`, `btc` `r, r` and `r, imm8`).
  // Memory bit-test forms (`m, r` / `m, imm8`) stay unmodeled/havoc and permanently refused by policy.
  if (insn.opClass === "bittest") {
    if (
      mem === null &&
      insn.dstReg !== null &&
      (w === 16 || w === 32 || w === 64) &&
      (insn.opName === "bt" || insn.opName === "bts" || insn.opName === "btr" || insn.opName === "btc")
    ) {
      const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
      const bitExpr: IrExpr | null =
        insn.srcReg !== null
          ? { kind: "reg", place: makePlace(insn.srcReg, sw, insn.srcSubReg) }
          : insn.immediate !== null
            ? { kind: "const", width: w, value: u64FromLoHi(insn.immediate & 0xff, 0) }
            : null;
      if (bitExpr !== null) {
        const stmts: IrStmt[] = [
          { kind: "let", id: 0, width: w, expr: { kind: "reg", place: dst } },
          { kind: "let", id: 1, width: w, expr: bitExpr },
          { kind: "setFlags", spec: { kind: "bittest", width: w, src: { kind: "tmp", id: 0, width: w }, bit: { kind: "tmp", id: 1, width: w } } },
        ];
        if (insn.opName !== "bt") {
          stmts.push({
            kind: "writeReg",
            place: dst,
            value: { kind: "binop", op: insn.opName, width: w, a: { kind: "tmp", id: 0, width: w }, b: { kind: "tmp", id: 1, width: w } },
          });
        }
        return makeExact(insn, stmts);
      }
    }
    return liftHavoc(insn, `unmodeled:bittest/${insn.opName}`);
  }

  // `inc` / `dec`
  if (insn.opClass === "incdec" && (insn.opName === "inc" || insn.opName === "dec")) {
    const binOp: IrBinOp = insn.opName === "inc" ? "add" : "sub";
    const one: IrExpr = { kind: "const", width: w, value: u64FromLoHi(1, 0) };
    if (insn.dstReg !== null && mem === null) {
      const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
      return makeExact(insn, [
        { kind: "let", id: 0, width: w, expr: { kind: "reg", place: dst } },
        { kind: "let", id: 1, width: w, expr: { kind: "binop", op: binOp, width: w, a: { kind: "tmp", id: 0, width: w }, b: one } },
        { kind: "writeReg", place: dst, value: { kind: "tmp", id: 1, width: w } },
        { kind: "setFlags", spec: { kind: "incdec", op: insn.opName, width: w, before: { kind: "tmp", id: 0, width: w }, result: { kind: "tmp", id: 1, width: w } } },
      ]);
    }
    if (insn.dstReg === null && mem !== null) {
      const addr = memToAddr(mem, nextOffset);
      return makeExact(insn, [
        { kind: "let", id: 0, width: w, expr: { kind: "load", addr, width: mem.width } },
        { kind: "let", id: 1, width: w, expr: { kind: "binop", op: binOp, width: w, a: { kind: "tmp", id: 0, width: w }, b: one } },
        { kind: "store", addr, width: mem.width, value: { kind: "tmp", id: 1, width: w } },
        { kind: "setFlags", spec: { kind: "incdec", op: insn.opName, width: w, before: { kind: "tmp", id: 0, width: w }, result: { kind: "tmp", id: 1, width: w } } },
      ]);
    }
    return liftHavoc(insn, `unmodeled:incdec/${insn.opName}`);
  }

  // `cdq` / `cqo` / `cwd`: sign-extend `ax`/`eax`/`rax` into `dx`/`edx`/`rdx`, flags untouched.
  if (insn.opClass === "cdq" && (w === 16 || w === 32 || w === 64)) {
    const sub = w === 16 ? "low16" : w === 32 ? "low32" : "full64";
    const raxPlace = makePlace("rax", w, sub);
    const rdxPlace = makePlace("rdx", w, sub);
    return makeExact(insn, [
      {
        kind: "writeReg",
        place: rdxPlace,
        value: {
          kind: "binop",
          op: "sar",
          width: w,
          a: { kind: "reg", place: raxPlace },
          b: { kind: "const", width: w, value: u64FromLoHi(w - 1, 0) },
        },
      },
    ]);
  }

  // `div` (`div r/m64`): exact-tier 128-bit/64-bit unsigned division `rdx:rax / r/m64` -> `rax = q, rdx = r`.
  if (insn.opClass === "div" && insn.opName === "div" && w === 64) {
    const div64Expr: IrExpr | null =
      insn.srcReg !== null && mem === null
        ? { kind: "reg", place: makePlace(insn.srcReg, 64, "full64") }
        : insn.srcReg === null && mem !== null && mem.kind === "read"
          ? { kind: "load", addr: memToAddr(mem, nextOffset), width: mem.width }
          : null;
    if (div64Expr !== null) {
      return makeExact(insn, [{ kind: "divU64", divisor: div64Expr }]);
    }
  }

  // One-operand `mul` / `imul` (`F6 /4`, `F7 /4`, `F6 /5`, `F7 /5`, 8/16/32/64-bit, reg or mem).
  if (
    (insn.opClass === "mul" && insn.opName === "mul") ||
    (insn.opClass === "imul" && insn.opName === "imul" && insn.dstReg === null)
  ) {
    const rhsExpr: IrExpr | null =
      insn.srcReg !== null && mem === null
        ? { kind: "reg", place: makePlace(insn.srcReg, w, insn.srcSubReg) }
        : insn.srcReg === null && mem !== null && mem.kind === "read"
          ? { kind: "load", addr: memToAddr(mem, nextOffset), width: mem.width }
          : null;
    if (rhsExpr !== null) {
      return makeExact(insn, [{ kind: "mulWide", signed: insn.opName === "imul", width: w, rhs: rhsExpr }]);
    }
  }

  // `div` (non-`r64` reg and all mem forms) and `idiv` (all 8/16/32/64-bit reg and mem forms).
  if (
    (insn.opClass === "div" && insn.opName === "div") ||
    (insn.opClass === "idiv" && insn.opName === "idiv")
  ) {
    const divExpr: IrExpr | null =
      insn.srcReg !== null && mem === null
        ? { kind: "reg", place: makePlace(insn.srcReg, w, insn.srcSubReg) }
        : insn.srcReg === null && mem !== null && mem.kind === "read"
          ? { kind: "load", addr: memToAddr(mem, nextOffset), width: mem.width }
          : null;
    if (divExpr !== null) {
      return makeExact(insn, [{ kind: "divWide", signed: insn.opName === "idiv", width: w, divisor: divExpr }]);
    }
  }

  // `unary`: `neg`, `not` (exact); `mul`, `div`, `idiv`, 1-op `imul` (havoc)
  if (insn.opClass === "unary") {
    if (insn.opName === "not") {
      if (insn.dstReg !== null && mem === null) {
        const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
        return makeExact(insn, [
          { kind: "writeReg", place: dst, value: { kind: "unop", op: "not", width: w, x: { kind: "reg", place: dst } } },
        ]);
      }
      if (insn.dstReg === null && mem !== null) {
        const addr = memToAddr(mem, nextOffset);
        return makeExact(insn, [
          { kind: "let", id: 0, width: w, expr: { kind: "load", addr, width: mem.width } },
          { kind: "store", addr, width: mem.width, value: { kind: "unop", op: "not", width: w, x: { kind: "tmp", id: 0, width: w } } },
        ]);
      }
    }
    if (insn.opName === "neg") {
      const zero: IrExpr = { kind: "const", width: w, value: u64FromLoHi(0, 0) };
      if (insn.dstReg !== null && mem === null) {
        const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
        return makeExact(insn, [
          { kind: "let", id: 0, width: w, expr: { kind: "reg", place: dst } },
          { kind: "let", id: 1, width: w, expr: { kind: "unop", op: "neg", width: w, x: { kind: "tmp", id: 0, width: w } } },
          { kind: "writeReg", place: dst, value: { kind: "tmp", id: 1, width: w } },
          { kind: "setFlags", spec: { kind: "alu", op: "neg", width: w, lhs: zero, rhs: { kind: "tmp", id: 0, width: w }, result: { kind: "tmp", id: 1, width: w } } },
        ]);
      }
      if (insn.dstReg === null && mem !== null) {
        const addr = memToAddr(mem, nextOffset);
        return makeExact(insn, [
          { kind: "let", id: 0, width: w, expr: { kind: "load", addr, width: mem.width } },
          { kind: "let", id: 1, width: w, expr: { kind: "unop", op: "neg", width: w, x: { kind: "tmp", id: 0, width: w } } },
          { kind: "store", addr, width: mem.width, value: { kind: "tmp", id: 1, width: w } },
          { kind: "setFlags", spec: { kind: "alu", op: "neg", width: w, lhs: zero, rhs: { kind: "tmp", id: 0, width: w }, result: { kind: "tmp", id: 1, width: w } } },
        ]);
      }
    }
    return liftHavoc(insn, `unmodeled:unary/${insn.opName}`);
  }

  // `shift` / `rotate`: `shl`, `shr`, `sar`, `rol`, `ror`
  if (
    (insn.opClass === "shift" || insn.opClass === "rotate") &&
    (insn.opName === "shl" || insn.opName === "shr" || insn.opName === "sar" || insn.opName === "rol" || insn.opName === "ror")
  ) {
    const shOp = insn.opName;
    const opc = firstOpcodeByte(insn.bytesHex);
    const isClForm = opc === 0xd2 || opc === 0xd3;
    const countExpr: IrExpr | null =
      insn.immediate !== null
        ? { kind: "const", width: 8, value: u64FromLoHi(insn.immediate & 0xff, 0) }
        : isClForm
          ? { kind: "reg", place: makePlace("rcx", 8, "low8") }
          : opc === 0xd0 || opc === 0xd1
            ? { kind: "const", width: 8, value: u64FromLoHi(1, 0) }
            : null;
    if (countExpr !== null) {
      if (insn.dstReg !== null && mem === null) {
        const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
        return makeExact(insn, [
          { kind: "let", id: 0, width: w, expr: { kind: "reg", place: dst } },
          { kind: "let", id: 1, width: 8, expr: countExpr },
          { kind: "let", id: 2, width: w, expr: { kind: "binop", op: shOp, width: w, a: { kind: "tmp", id: 0, width: w }, b: { kind: "tmp", id: 1, width: 8 } } },
          { kind: "writeReg", place: dst, value: { kind: "tmp", id: 2, width: w } },
          { kind: "setFlags", spec: { kind: "shift", op: shOp, width: w, before: { kind: "tmp", id: 0, width: w }, count: { kind: "tmp", id: 1, width: 8 }, result: { kind: "tmp", id: 2, width: w } } },
        ]);
      }
      if (insn.dstReg === null && mem !== null) {
        const addr = memToAddr(mem, nextOffset);
        return makeExact(insn, [
          { kind: "let", id: 0, width: w, expr: { kind: "load", addr, width: mem.width } },
          { kind: "let", id: 1, width: 8, expr: countExpr },
          { kind: "let", id: 2, width: w, expr: { kind: "binop", op: shOp, width: w, a: { kind: "tmp", id: 0, width: w }, b: { kind: "tmp", id: 1, width: 8 } } },
          { kind: "store", addr, width: mem.width, value: { kind: "tmp", id: 2, width: w } },
          { kind: "setFlags", spec: { kind: "shift", op: shOp, width: w, before: { kind: "tmp", id: 0, width: w }, count: { kind: "tmp", id: 1, width: 8 }, result: { kind: "tmp", id: 2, width: w } } },
        ]);
      }
    }
    return liftHavoc(insn, `unmodeled:shift/${insn.opName}`);
  }

  // `imul` (2-operand and 3-operand exact; 1-operand widening falls through to havoc)
  if (insn.opClass === "imul" && insn.dstReg !== null) {
    const dst = makePlace(insn.dstReg, w, insn.dstSubReg);
    let lhs: IrExpr | null = null;
    let rhs: IrExpr | null = null;
    if (insn.immediate !== null) {
      // 3-operand `imul dst, src/mem, imm`
      lhs =
        insn.srcReg !== null && mem === null
          ? { kind: "reg", place: makePlace(insn.srcReg, sw, insn.srcSubReg) }
          : mem !== null && insn.srcReg === null
            ? { kind: "load", addr: memToAddr(mem, nextOffset), width: mem.width }
            : null;
      rhs = immExprFor(insn, w);
    } else {
      // 2-operand `imul dst, src/mem`
      lhs = { kind: "reg", place: dst };
      rhs =
        insn.srcReg !== null && mem === null
          ? { kind: "reg", place: makePlace(insn.srcReg, sw, insn.srcSubReg) }
          : mem !== null && insn.srcReg === null
            ? { kind: "load", addr: memToAddr(mem, nextOffset), width: mem.width }
            : null;
    }
    if (lhs !== null && rhs !== null) {
      return makeExact(insn, [
        { kind: "let", id: 0, width: w, expr: lhs },
        { kind: "let", id: 1, width: w, expr: rhs },
        { kind: "let", id: 2, width: w, expr: { kind: "binop", op: "imul", width: w, a: { kind: "tmp", id: 0, width: w }, b: { kind: "tmp", id: 1, width: w } } },
        { kind: "writeReg", place: dst, value: { kind: "tmp", id: 2, width: w } },
        { kind: "setFlags", spec: { kind: "imul", width: w, lhs: { kind: "tmp", id: 0, width: w }, rhs: { kind: "tmp", id: 1, width: w }, result: { kind: "tmp", id: 2, width: w } } },
      ]);
    }
  }

  return liftHavoc(insn, `unmodeled:${insn.opClass}/${insn.opName}`);
}

export function liftX64Insns(insns: readonly DecodedInsn[]): LiftedInsn[] {
  const out: LiftedInsn[] = [];
  for (let i = 0; i < insns.length; i++) {
    out.push(liftX64Insn(insns[i] as DecodedInsn));
  }
  return out;
}

function addUnique(list: string[], item: string): void {
  if (list.indexOf(item) < 0) list.push(item);
}

function sameMemLocation(a: MemAccess, b: MemAccess): boolean {
  return (
    a.base === b.base &&
    a.index === b.index &&
    a.scale === b.scale &&
    a.disp === b.disp &&
    a.width === b.width &&
    a.ripRelative === b.ripRelative
  );
}

function recordMemAccess(list: MemAccess[], access: MemAccess): void {
  for (let i = 0; i < list.length; i++) {
    const cur = list[i] as MemAccess;
    if (sameMemLocation(cur, access)) {
      if (cur.kind !== access.kind) {
        list[i] = { ...cur, kind: "readwrite" };
      }
      return;
    }
  }
  list.push(access);
}

function collectAddrReads(addr: IrAddr, reads: string[]): void {
  if (addr.base !== null && !addr.ripRelative && addr.base !== "rip") {
    addUnique(reads, addr.base);
  }
  if (addr.index !== null) {
    addUnique(reads, addr.index);
  }
}

function collectVecExprSemantics(expr: IrVecExpr, reads: string[], mems: MemAccess[], leaWidthBytes: number): void {
  switch (expr.kind) {
    case "vecReg":
      addUnique(reads, expr.reg);
      return;
    case "vecLoad":
      collectAddrReads(expr.addr, reads);
      recordMemAccess(mems, addrToMem(expr.addr, expr.bytes, "read"));
      return;
    case "vecFromGpr":
      collectExprSemantics(expr.expr, reads, mems, leaWidthBytes);
      return;
    case "vecBinOp":
      collectVecExprSemantics(expr.a, reads, mems, leaWidthBytes);
      collectVecExprSemantics(expr.b, reads, mems, leaWidthBytes);
      return;
    case "vecImmOp":
      collectVecExprSemantics(expr.a, reads, mems, leaWidthBytes);
      return;
    case "vecBinImmOp":
      collectVecExprSemantics(expr.a, reads, mems, leaWidthBytes);
      collectVecExprSemantics(expr.b, reads, mems, leaWidthBytes);
      return;
    case "vecBroadcast":
    case "vecZxwd":
    case "vecExtract128":
      collectVecExprSemantics(expr.a, reads, mems, leaWidthBytes);
      return;
    case "vecDpbusd":
      collectVecExprSemantics(expr.acc, reads, mems, leaWidthBytes);
      collectVecExprSemantics(expr.a, reads, mems, leaWidthBytes);
      collectVecExprSemantics(expr.b, reads, mems, leaWidthBytes);
      return;
    case "vecBroadcastGpr":
      collectExprSemantics(expr.val, reads, mems, leaWidthBytes);
      return;
  }
}

function collectMaskExprSemantics(expr: IrMaskExpr, reads: string[], mems: MemAccess[], leaWidthBytes: number): void {
  switch (expr.kind) {
    case "maskReg":
      addUnique(reads, "k" + String(expr.reg));
      return;
    case "maskLoad":
      collectAddrReads(expr.addr, reads);
      recordMemAccess(mems, addrToMem(expr.addr, expr.bytes, "read"));
      return;
    case "maskFromGpr":
      collectExprSemantics(expr.expr, reads, mems, leaWidthBytes);
      return;
    case "maskBinOp":
      collectMaskExprSemantics(expr.a, reads, mems, leaWidthBytes);
      collectMaskExprSemantics(expr.b, reads, mems, leaWidthBytes);
      return;
    case "maskNot":
    case "maskShift":
      collectMaskExprSemantics(expr.a, reads, mems, leaWidthBytes);
      return;
    case "maskFromVecCmp":
      collectVecExprSemantics(expr.a, reads, mems, leaWidthBytes);
      collectVecExprSemantics(expr.b, reads, mems, leaWidthBytes);
      if (expr.maskReg !== undefined && expr.maskReg >= 1 && expr.maskReg <= 7) {
        addUnique(reads, "k" + String(expr.maskReg));
      }
      return;
    case "maskFromVecMsb":
      collectVecExprSemantics(expr.a, reads, mems, leaWidthBytes);
      return;
  }
}

function collectExprSemantics(expr: IrExpr, reads: string[], mems: MemAccess[], leaWidthBytes: number): void {
  switch (expr.kind) {
    case "const":
    case "tmp":
    case "cond":
      return;
    case "reg":
      addUnique(reads, expr.place.reg);
      return;
    case "load":
      collectAddrReads(expr.addr, reads);
      recordMemAccess(mems, addrToMem(expr.addr, expr.width, "read"));
      return;
    case "lea":
      collectAddrReads(expr.addr, reads);
      recordMemAccess(mems, addrToMem(expr.addr, leaWidthBytes, "read"));
      return;
    case "unop":
      collectExprSemantics(expr.x, reads, mems, leaWidthBytes);
      return;
    case "binop":
      collectExprSemantics(expr.a, reads, mems, leaWidthBytes);
      collectExprSemantics(expr.b, reads, mems, leaWidthBytes);
      return;
    case "zext":
    case "sext":
      collectExprSemantics(expr.x, reads, mems, leaWidthBytes);
      return;
    case "select":
      collectExprSemantics(expr.ifTrue, reads, mems, leaWidthBytes);
      collectExprSemantics(expr.ifFalse, reads, mems, leaWidthBytes);
      return;
    case "vecToGpr":
    case "vecMovemask":
      collectVecExprSemantics(expr.vec, reads, mems, leaWidthBytes);
      return;
    case "maskToGpr":
      collectMaskExprSemantics(expr.mask, reads, mems, leaWidthBytes);
      return;
    case "bzhi":
      collectExprSemantics(expr.src, reads, mems, leaWidthBytes);
      collectExprSemantics(expr.index, reads, mems, leaWidthBytes);
      return;
    case "popcnt":
      collectExprSemantics(expr.x, reads, mems, leaWidthBytes);
      return;
    case "crc32":
      collectExprSemantics(expr.acc, reads, mems, leaWidthBytes);
      collectExprSemantics(expr.src, reads, mems, leaWidthBytes);
      return;
    case "bitscan":
      collectExprSemantics(expr.x, reads, mems, leaWidthBytes);
      collectExprSemantics(expr.fallback, reads, mems, leaWidthBytes);
      return;
    case "bmiUnary":
      collectExprSemantics(expr.x, reads, mems, leaWidthBytes);
      return;
  }
}

function flagEffectOfSpec(spec: IrFlagSpec): FlagEffect {
  switch (spec.kind) {
    case "none": return "none";
    case "cmp": return "cmp";
    case "test": return "test";
    case "incdec": return "zero_only";
    case "bitscan":
      return spec.op === "tzcnt" || spec.op === "lzcnt" ? "clobber" : "zero_only";
    case "alu":
      return spec.op === "and" || spec.op === "or" || spec.op === "xor" ? "zero_only" : "clobber";
    case "shift":
    case "imul":
    case "bmiUnary":
    case "andn":
    case "vptest":
    case "kortest":
    case "bzhi":
    case "popcnt":
    case "carryAlu":
    case "bittest":
    case "setFlag":
      return "clobber";
  }
}

function mergeFlagEffect(a: FlagEffect, b: FlagEffect): FlagEffect {
  if (a === "none") return b;
  if (b === "none") return a;
  if (a === b) return a;
  return "clobber";
}

/**
 * Derives `DecodedInsn`'s semantic summary fields purely from the lifted IR statements.
 * Used by `assertLifterMatchesDecoder` to prove the lifter and decoder stay in exact agreement.
 */
export function deriveDecodedSemantics(lifted: LiftedInsn): DerivedDecodedSemantics {
  const readsRegs: string[] = [];
  const writesRegs: string[] = [];
  const memAccess: MemAccess[] = [];
  let flagEffect: FlagEffect = "none";
  let stackDelta = 0;
  let terminates = false;
  let conditional = false;
  let branchKind: BranchKind | null = null;
  let branchTarget: number | null = null;
  let condition: string | null = null;

  const leaWidthBytes = lifted.opWidth === 16 ? 2 : lifted.opWidth === 32 ? 4 : 8;

  for (let i = 0; i < lifted.stmts.length; i++) {
    const stmt = lifted.stmts[i] as IrStmt;
    switch (stmt.kind) {
      case "let":
        collectExprSemantics(stmt.expr, readsRegs, memAccess, leaWidthBytes);
        break;
      case "writeReg":
        collectExprSemantics(stmt.value, readsRegs, memAccess, leaWidthBytes);
        if (stmt.value.kind === "cond" || stmt.value.kind === "select") {
          condition = stmt.value.cc;
        }
        addUnique(writesRegs, stmt.place.reg);
        break;
      case "writeVec":
        collectVecExprSemantics(stmt.value, readsRegs, memAccess, leaWidthBytes);
        if (stmt.maskReg !== undefined && stmt.maskReg >= 1 && stmt.maskReg <= 7) {
          addUnique(readsRegs, "k" + String(stmt.maskReg));
          if (stmt.zeroing !== true) {
            addUnique(readsRegs, stmt.reg);
          }
        }
        addUnique(writesRegs, stmt.reg);
        break;
      case "writeMask":
        collectMaskExprSemantics(stmt.value, readsRegs, memAccess, leaWidthBytes);
        addUnique(writesRegs, "k" + String(stmt.reg));
        break;
      case "vzeroUpper":
        for (let v = 0; v < 16; v++) {
          addUnique(writesRegs, "ymm" + String(v));
        }
        break;
      case "store":
        collectAddrReads(stmt.addr, readsRegs);
        collectExprSemantics(stmt.value, readsRegs, memAccess, leaWidthBytes);
        if (stmt.value.kind === "cond") {
          condition = stmt.value.cc;
        }
        recordMemAccess(memAccess, addrToMem(stmt.addr, stmt.width, "write"));
        break;
      case "storeVec":
        collectAddrReads(stmt.addr, readsRegs);
        collectVecExprSemantics(stmt.value, readsRegs, memAccess, leaWidthBytes);
        if (stmt.maskReg !== undefined && stmt.maskReg >= 1 && stmt.maskReg <= 7) {
          addUnique(readsRegs, "k" + String(stmt.maskReg));
        }
        recordMemAccess(memAccess, addrToMem(stmt.addr, stmt.bytes, "write"));
        break;
      case "storeMask":
        collectAddrReads(stmt.addr, readsRegs);
        collectMaskExprSemantics(stmt.value, readsRegs, memAccess, leaWidthBytes);
        recordMemAccess(memAccess, addrToMem(stmt.addr, stmt.bytes, "write"));
        break;
      case "setFlags":
        if (stmt.spec.kind === "cmp" || stmt.spec.kind === "test") {
          collectExprSemantics(stmt.spec.lhs, readsRegs, memAccess, leaWidthBytes);
          collectExprSemantics(stmt.spec.rhs, readsRegs, memAccess, leaWidthBytes);
        } else if (stmt.spec.kind === "alu" || stmt.spec.kind === "imul" || stmt.spec.kind === "carryAlu") {
          collectExprSemantics(stmt.spec.lhs, readsRegs, memAccess, leaWidthBytes);
          collectExprSemantics(stmt.spec.rhs, readsRegs, memAccess, leaWidthBytes);
          collectExprSemantics(stmt.spec.result, readsRegs, memAccess, leaWidthBytes);
        } else if (stmt.spec.kind === "bittest") {
          collectExprSemantics(stmt.spec.src, readsRegs, memAccess, leaWidthBytes);
          collectExprSemantics(stmt.spec.bit, readsRegs, memAccess, leaWidthBytes);
        } else if (stmt.spec.kind === "incdec") {
          collectExprSemantics(stmt.spec.before, readsRegs, memAccess, leaWidthBytes);
          collectExprSemantics(stmt.spec.result, readsRegs, memAccess, leaWidthBytes);
        } else if (stmt.spec.kind === "shift") {
          collectExprSemantics(stmt.spec.before, readsRegs, memAccess, leaWidthBytes);
          collectExprSemantics(stmt.spec.count, readsRegs, memAccess, leaWidthBytes);
          collectExprSemantics(stmt.spec.result, readsRegs, memAccess, leaWidthBytes);
        } else if (stmt.spec.kind === "bitscan" || stmt.spec.kind === "popcnt") {
          collectExprSemantics(stmt.spec.src, readsRegs, memAccess, leaWidthBytes);
        } else if (stmt.spec.kind === "bmiUnary") {
          collectExprSemantics(stmt.spec.src, readsRegs, memAccess, leaWidthBytes);
          collectExprSemantics(stmt.spec.result, readsRegs, memAccess, leaWidthBytes);
        } else if (stmt.spec.kind === "andn") {
          collectExprSemantics(stmt.spec.result, readsRegs, memAccess, leaWidthBytes);
        } else if (stmt.spec.kind === "vptest") {
          collectVecExprSemantics(stmt.spec.a, readsRegs, memAccess, leaWidthBytes);
          collectVecExprSemantics(stmt.spec.b, readsRegs, memAccess, leaWidthBytes);
        } else if (stmt.spec.kind === "kortest") {
          collectMaskExprSemantics(stmt.spec.a, readsRegs, memAccess, leaWidthBytes);
          collectMaskExprSemantics(stmt.spec.b, readsRegs, memAccess, leaWidthBytes);
        } else if (stmt.spec.kind === "bzhi") {
          collectExprSemantics(stmt.spec.src, readsRegs, memAccess, leaWidthBytes);
          collectExprSemantics(stmt.spec.index, readsRegs, memAccess, leaWidthBytes);
          collectExprSemantics(stmt.spec.result, readsRegs, memAccess, leaWidthBytes);
        }
        flagEffect = mergeFlagEffect(flagEffect, flagEffectOfSpec(stmt.spec));
        break;
      case "push":
        collectExprSemantics(stmt.value, readsRegs, memAccess, leaWidthBytes);
        stackDelta -= stmt.width;
        recordMemAccess(memAccess, {
          kind: "write",
          base: "rsp",
          index: null,
          scale: 1,
          disp: -stmt.width,
          width: stmt.width,
          ripRelative: false,
        });
        break;
      case "pop":
        addUnique(writesRegs, stmt.dst.reg);
        stackDelta += stmt.width;
        recordMemAccess(memAccess, {
          kind: "read",
          base: "rsp",
          index: null,
          scale: 1,
          disp: 0,
          width: stmt.width,
          ripRelative: false,
        });
        break;
      case "branch":
        branchKind = stmt.branchKind;
        branchTarget = stmt.target;
        terminates = true;
        break;
      case "branchIndirect":
        collectExprSemantics(stmt.target, readsRegs, memAccess, leaWidthBytes);
        branchKind = "jmp";
        branchTarget = null;
        terminates = true;
        break;
      case "jcc":
        branchKind = "jcc";
        branchTarget = stmt.target;
        condition = stmt.cc;
        conditional = true;
        break;
      case "call":
        branchKind = "call";
        branchTarget = stmt.target;
        flagEffect = mergeFlagEffect(flagEffect, "clobber");
        break;
      case "ret":
        terminates = true;
        break;
      case "repneScasb":
        addUnique(readsRegs, "rdi");
        addUnique(readsRegs, "rcx");
        addUnique(readsRegs, "rax");
        addUnique(writesRegs, "rdi");
        addUnique(writesRegs, "rcx");
        flagEffect = mergeFlagEffect(flagEffect, "clobber");
        break;
      case "divU64":
        collectExprSemantics(stmt.divisor, readsRegs, memAccess, leaWidthBytes);
        addUnique(readsRegs, "rax");
        addUnique(readsRegs, "rdx");
        addUnique(writesRegs, "rax");
        addUnique(writesRegs, "rdx");
        flagEffect = mergeFlagEffect(flagEffect, "clobber");
        break;
      case "mulWide":
        collectExprSemantics(stmt.rhs, readsRegs, memAccess, leaWidthBytes);
        addUnique(readsRegs, "rax");
        addUnique(writesRegs, "rax");
        if (stmt.width !== 8) {
          addUnique(writesRegs, "rdx");
        }
        flagEffect = mergeFlagEffect(flagEffect, "clobber");
        break;
      case "divWide":
        collectExprSemantics(stmt.divisor, readsRegs, memAccess, leaWidthBytes);
        addUnique(readsRegs, "rax");
        addUnique(writesRegs, "rax");
        if (stmt.width !== 8) {
          addUnique(readsRegs, "rdx");
          addUnique(writesRegs, "rdx");
        }
        flagEffect = mergeFlagEffect(flagEffect, "clobber");
        break;
      case "nop":
        break;
      case "touch":
        for (let k = 0; k < stmt.reads.length; k++) {
          addUnique(readsRegs, stmt.reads[k] as string);
        }
        for (let k = 0; k < stmt.memReads.length; k++) {
          recordMemAccess(memAccess, stmt.memReads[k] as MemAccess);
        }
        break;
      case "havocReg":
        addUnique(writesRegs, stmt.place.reg);
        break;
      case "havocMem":
        recordMemAccess(memAccess, stmt.access);
        break;
      case "havocFlags":
        flagEffect = mergeFlagEffect(flagEffect, stmt.effect);
        break;
      case "sideEffect":
        break;
    }
  }

  return {
    readsRegs,
    writesRegs,
    memAccess,
    flagEffect,
    stackDelta,
    terminates,
    conditional,
    branchKind,
    branchTarget,
    condition,
    opWidth: lifted.opWidth,
    srcWidth: lifted.srcWidth,
    dstSubReg: lifted.dstSubReg,
    srcSubReg: lifted.srcSubReg,
  };
}

function canonicalSet(regs: readonly string[]): string[] {
  const out: string[] = [];
  for (let i = 0; i < regs.length; i++) {
    const c = normalizeReg(regs[i] as string);
    if (out.indexOf(c) < 0) out.push(c);
  }
  out.sort();
  return out;
}

function equalStringLists(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function memAccessEqual(a: MemAccess, b: MemAccess): boolean {
  return (
    a.kind === b.kind &&
    a.base === b.base &&
    a.index === b.index &&
    a.scale === b.scale &&
    a.disp === b.disp &&
    a.width === b.width &&
    a.ripRelative === b.ripRelative
  );
}

/**
 * Asserts exact semantic-field equality between `deriveDecodedSemantics(lifted)` and `insn`.
 * Returns every mismatch found (empty / `ok: true` when identical).
 */
export function assertLifterMatchesDecoder(
  insn: DecodedInsn,
  lifted: LiftedInsn,
): { ok: true } | { ok: false; mismatches: string[] } {
  const derived = deriveDecodedSemantics(lifted);
  const mismatches: string[] = [];

  const decReads = canonicalSet(insn.readsRegs);
  const irReads = canonicalSet(derived.readsRegs);
  if (!equalStringLists(decReads, irReads)) {
    mismatches.push(`readsRegs: decoder=[${decReads.join(",")}] vs ir=[${irReads.join(",")}]`);
  }

  const decWrites = canonicalSet(insn.writesRegs);
  const irWrites = canonicalSet(derived.writesRegs);
  if (!equalStringLists(decWrites, irWrites)) {
    mismatches.push(`writesRegs: decoder=[${decWrites.join(",")}] vs ir=[${irWrites.join(",")}]`);
  }

  if (insn.memAccess.length !== derived.memAccess.length) {
    mismatches.push(
      `memAccess.length: decoder=${String(insn.memAccess.length)} vs ir=${String(derived.memAccess.length)}`,
    );
  } else {
    for (let i = 0; i < insn.memAccess.length; i++) {
      const dm = insn.memAccess[i] as MemAccess;
      const im = derived.memAccess[i] as MemAccess;
      if (!memAccessEqual(dm, im)) {
        mismatches.push(`memAccess[${String(i)}]: decoder=${JSON.stringify(dm)} vs ir=${JSON.stringify(im)}`);
      }
    }
  }

  if (insn.flagEffect !== derived.flagEffect) {
    mismatches.push(`flagEffect: decoder=${insn.flagEffect} vs ir=${derived.flagEffect}`);
  }
  if (insn.stackDelta !== derived.stackDelta) {
    mismatches.push(`stackDelta: decoder=${String(insn.stackDelta)} vs ir=${String(derived.stackDelta)}`);
  }
  if (insn.terminates !== derived.terminates) {
    mismatches.push(`terminates: decoder=${String(insn.terminates)} vs ir=${String(derived.terminates)}`);
  }
  if (insn.conditional !== derived.conditional) {
    mismatches.push(`conditional: decoder=${String(insn.conditional)} vs ir=${String(derived.conditional)}`);
  }
  if (insn.branchKind !== derived.branchKind) {
    mismatches.push(`branchKind: decoder=${String(insn.branchKind)} vs ir=${String(derived.branchKind)}`);
  }
  if (insn.branchTarget !== derived.branchTarget) {
    mismatches.push(`branchTarget: decoder=${String(insn.branchTarget)} vs ir=${String(derived.branchTarget)}`);
  }
  if (insn.condition !== derived.condition) {
    mismatches.push(`condition: decoder=${String(insn.condition)} vs ir=${String(derived.condition)}`);
  }
  if (insn.opWidth !== derived.opWidth) {
    mismatches.push(`opWidth: decoder=${String(insn.opWidth)} vs ir=${String(derived.opWidth)}`);
  }
  if (insn.srcWidth !== derived.srcWidth) {
    mismatches.push(`srcWidth: decoder=${String(insn.srcWidth)} vs ir=${String(derived.srcWidth)}`);
  }
  if (insn.dstSubReg !== derived.dstSubReg) {
    mismatches.push(`dstSubReg: decoder=${String(insn.dstSubReg)} vs ir=${String(derived.dstSubReg)}`);
  }
  if (insn.srcSubReg !== derived.srcSubReg) {
    mismatches.push(`srcSubReg: decoder=${String(insn.srcSubReg)} vs ir=${String(derived.srcSubReg)}`);
  }

  return mismatches.length === 0 ? { ok: true } : { ok: false, mismatches };
}

/** Lifts an instruction stream and fails closed on any semantic-field disagreement with `decodeLeaf`. */
export function liftAndCheckX64(
  insns: readonly DecodedInsn[],
):
  | { ok: true; lifted: LiftedInsn[] }
  | { ok: false; offset: number; opName: string; mismatches: string[] } {
  const lifted: LiftedInsn[] = [];
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    const item = liftX64Insn(insn);
    const checked = assertLifterMatchesDecoder(insn, item);
    if (!checked.ok) {
      return { ok: false, offset: insn.offset, opName: insn.opName, mismatches: checked.mismatches };
    }
    lifted.push(item);
  }
  return { ok: true, lifted };
}

/**
 * Exhaustive list of every `exact`-tier x86-64 instruction form produced by `liftX64Insn`.
 * Step 3 (model vs real CPU) verifies every single form ID against real hardware so no
 * modeled form can be left untested.
 */
export const EXACT_X64_FORM_IDS: readonly string[] = [
  "nop",
  "pause",
  "cet_endbr",
  "flags/clc",
  "flags/stc",
  "flags/cld",
  "flags/std",
  "mov/r8_r8",
  "mov/h8_h8",
  "mov/r16_r16",
  "mov/r32_r32",
  "mov/r64_r64",
  "mov/r8_m8",
  "mov/r16_m16",
  "mov/r32_m32",
  "mov/r64_m64",
  "mov/m8_r8",
  "mov/m16_r16",
  "mov/m32_r32",
  "mov/m64_r64",
  "mov/r8_imm",
  "mov/h8_imm",
  "mov/r16_imm",
  "mov/r32_imm",
  "mov/r64_imm",
  "mov/m8_imm",
  "mov/m16_imm",
  "mov/m32_imm",
  "mov/m64_imm",
  "movzx/r_r8",
  "movzx/r_r16",
  "movzx/r_m8",
  "movzx/r_m16",
  "movsx/r_r8",
  "movsx/r_r16",
  "movsx/r_r32",
  "movsx/r_m8",
  "movsx/r_m16",
  "movsx/r_m32",
  "lea/r32_m",
  "lea/r64_m",
  "xchg/r8_r8",
  "xchg/r16_r16",
  "xchg/r32_r32",
  "xchg/r64_r64",
  "bswap/r32",
  "bswap/r64",
  "cdq/cwd",
  "cdq/cdq",
  "cdq/cqo",
  "alu/add_r8_r8",
  "alu/add_r16_r16",
  "alu/add_r32_r32",
  "alu/add_r64_r64",
  "alu/add_r_imm",
  "alu/add_r_m",
  "alu/add_m_r",
  "alu/add_m_imm",
  "alu/sub_r8_r8",
  "alu/sub_r16_r16",
  "alu/sub_r32_r32",
  "alu/sub_r64_r64",
  "alu/sub_r_imm",
  "alu/sub_r_m",
  "alu/sub_m_r",
  "alu/sub_m_imm",
  "alu/and_r8_r8",
  "alu/and_r16_r16",
  "alu/and_r32_r32",
  "alu/and_r64_r64",
  "alu/and_r_imm",
  "alu/and_r_m",
  "alu/and_m_r",
  "alu/and_m_imm",
  "alu/or_r8_r8",
  "alu/or_r16_r16",
  "alu/or_r32_r32",
  "alu/or_r64_r64",
  "alu/or_r_imm",
  "alu/or_r_m",
  "alu/or_m_r",
  "alu/or_m_imm",
  "alu/xor_r8_r8",
  "alu/xor_r16_r16",
  "alu/xor_r32_r32",
  "alu/xor_r64_r64",
  "alu/xor_r_imm",
  "alu/xor_r_m",
  "alu/xor_m_r",
  "alu/xor_m_imm",
  "cmp/r8_r8",
  "cmp/r16_r16",
  "cmp/r32_r32",
  "cmp/r64_r64",
  "cmp/r_imm",
  "cmp/r_m",
  "cmp/m_r",
  "cmp/m_imm",
  "test/r8_r8",
  "test/r16_r16",
  "test/r32_r32",
  "test/r64_r64",
  "test/r_imm",
  "test/m_r",
  "test/m_imm",
  "incdec/inc_r8",
  "incdec/inc_h8",
  "incdec/inc_r16",
  "incdec/inc_r32",
  "incdec/inc_r64",
  "incdec/inc_m",
  "incdec/dec_r8",
  "incdec/dec_r16",
  "incdec/dec_r32",
  "incdec/dec_r64",
  "incdec/dec_m",
  "unary/neg_r8",
  "unary/neg_r16",
  "unary/neg_r32",
  "unary/neg_r64",
  "unary/neg_m",
  "unary/not_r8",
  "unary/not_r16",
  "unary/not_r32",
  "unary/not_r64",
  "unary/not_m",
  "shift/shl_r8_cl",
  "shift/shl_r16_cl",
  "shift/shl_r32_cl",
  "shift/shl_r64_cl",
  "shift/shl_r_imm",
  "shift/shl_m_imm",
  "shift/shr_r8_cl",
  "shift/shr_r16_cl",
  "shift/shr_r32_cl",
  "shift/shr_r64_cl",
  "shift/shr_r_imm",
  "shift/shr_m_imm",
  "shift/sar_r8_cl",
  "shift/sar_r16_cl",
  "shift/sar_r32_cl",
  "shift/sar_r64_cl",
  "shift/sar_r_imm",
  "shift/sar_m_imm",
  "rotate/rol_r8_cl",
  "rotate/rol_r16_cl",
  "rotate/rol_r32_cl",
  "rotate/rol_r64_cl",
  "rotate/rol_r_imm",
  "rotate/rol_r_1",
  "rotate/rol_m_imm",
  "rotate/ror_r8_cl",
  "rotate/ror_r16_cl",
  "rotate/ror_r32_cl",
  "rotate/ror_r64_cl",
  "rotate/ror_r_imm",
  "rotate/ror_r_1",
  "rotate/ror_m_imm",
  "imul/2op_r16_r16",
  "imul/2op_r32_r32",
  "imul/2op_r64_r64",
  "imul/2op_r_m",
  "imul/3op_r16_r16_imm",
  "imul/3op_r32_r32_imm",
  "imul/3op_r64_r64_imm",
  "imul/3op_r_m_imm",
  "div/div_r8",
  "div/div_r16",
  "div/div_r32",
  "div/div_r64",
  "div/div_m",
  "idiv/idiv_r8",
  "idiv/idiv_r16",
  "idiv/idiv_r32",
  "idiv/idiv_r64",
  "idiv/idiv_m",
  "cmovcc/r16_r16",
  "cmovcc/r32_r32",
  "cmovcc/r64_r64",
  "cmovcc/r_m",
  "setcc/r8",
  "setcc/m8",
  "push/r64",
  "pop/r64",
  "jmp/rel",
  "jcc/rel",
  "jmp_indirect/r64",
  "jmp_indirect/m64",
  "call/rel",
  "ret",
  // Scalar bitscan (x86-64-v1)
  "bitscan/bsf_r16_r16",
  "bitscan/bsf_r32_r32",
  "bitscan/bsf_r64_r64",
  "bitscan/bsf_r64_m64",
  "bitscan/bsr_r16_r16",
  "bitscan/bsr_r32_r32",
  "bitscan/bsr_r64_r64",
  "bitscan/bsr_r64_m64",
  // BMI1 + LZCNT (x86-64-v3)
  "bitscan/tzcnt_r16_r16",
  "bitscan/tzcnt_r32_r32",
  "bitscan/tzcnt_r64_r64",
  "bitscan/tzcnt_r64_m64",
  "bitscan/lzcnt_r16_r16",
  "bitscan/lzcnt_r32_r32",
  "bitscan/lzcnt_r64_r64",
  "bitscan/lzcnt_r64_m64",
  "bmi/blsr_r32_r32",
  "bmi/blsr_r64_r64",
  "bmi/blsr_r64_m64",
  "bmi/blsi_r32_r32",
  "bmi/blsi_r64_r64",
  "bmi/blsmsk_r32_r32",
  "bmi/blsmsk_r64_r64",
  "bmi/andn_r32_r32_r32",
  "bmi/andn_r64_r64_r64",
  "bmi/andn_r64_r64_m64",
  // SSE2 integer moves and bridges
  "sse2/movdqa_xmm_xmm",
  "sse2/movdqa_xmm_m128",
  "sse2/movdqa_m128_xmm",
  "sse2/movdqu_xmm_xmm",
  "sse2/movdqu_xmm_m128",
  "sse2/movdqu_m128_xmm",
  "sse2/movd_xmm_r32",
  "sse2/movd_xmm_m32",
  "sse2/movd_r32_xmm",
  "sse2/movd_m32_xmm",
  "sse2/movq_xmm_r64",
  "sse2/movq_r64_xmm",
  "sse2/movq_xmm_xmm",
  "sse2/movq_xmm_m64",
  "sse2/movq_m64_xmm",
  "sse2/pmovmskb_r32_xmm",
  // SSE2 integer bitwise
  "sse2/pand_xmm_xmm",
  "sse2/pand_xmm_m128",
  "sse2/pandn_xmm_xmm",
  "sse2/por_xmm_xmm",
  "sse2/pxor_xmm_xmm",
  // SSE2 integer arithmetic
  "sse2/paddb_xmm_xmm",
  "sse2/paddw_xmm_xmm",
  "sse2/paddd_xmm_xmm",
  "sse2/paddd_xmm_m128",
  "sse2/paddq_xmm_xmm",
  "sse2/psubb_xmm_xmm",
  "sse2/psubw_xmm_xmm",
  "sse2/psubd_xmm_xmm",
  "sse2/psubq_xmm_xmm",
  "sse2/paddusb_xmm_xmm",
  "sse2/paddusw_xmm_xmm",
  "sse2/psubusb_xmm_xmm",
  "sse2/psubusw_xmm_xmm",
  "sse2/paddsb_xmm_xmm",
  "sse2/paddsw_xmm_xmm",
  "sse2/psubsb_xmm_xmm",
  "sse2/psubsw_xmm_xmm",
  "sse2/pminub_xmm_xmm",
  "sse2/pmaxub_xmm_xmm",
  "sse2/pminsw_xmm_xmm",
  "sse2/pmaxsw_xmm_xmm",
  "sse2/pmullw_xmm_xmm",
  "sse2/pmuludq_xmm_xmm",
  "sse2/psadbw_xmm_xmm",
  // SSE2 integer compares
  "sse2/pcmpeqb_xmm_xmm",
  "sse2/pcmpeqb_xmm_m128",
  "sse2/pcmpeqw_xmm_xmm",
  "sse2/pcmpeqd_xmm_xmm",
  "sse2/pcmpgtb_xmm_xmm",
  "sse2/pcmpgtw_xmm_xmm",
  "sse2/pcmpgtd_xmm_xmm",
  // SSE2 integer shifts (immediate + reg/mem count)
  "sse2/psllw_xmm_imm",
  "sse2/pslld_xmm_imm",
  "sse2/psllq_xmm_imm",
  "sse2/psrlw_xmm_imm",
  "sse2/psrld_xmm_imm",
  "sse2/psrlq_xmm_imm",
  "sse2/psraw_xmm_imm",
  "sse2/psrad_xmm_imm",
  "sse2/pslldq_xmm_imm",
  "sse2/psrldq_xmm_imm",
  "sse2/psllw_xmm_xmm",
  "sse2/pslld_xmm_xmm",
  "sse2/psllq_xmm_xmm",
  "sse2/psrlw_xmm_xmm",
  "sse2/psrld_xmm_xmm",
  "sse2/psrlq_xmm_xmm",
  "sse2/psraw_xmm_xmm",
  "sse2/psrad_xmm_xmm",
  // SSE2 integer shuffles, unpacks, packs
  "sse2/pshufd_xmm_xmm_imm",
  "sse2/pshuflw_xmm_xmm_imm",
  "sse2/pshufhw_xmm_xmm_imm",
  "sse2/punpcklbw_xmm_xmm",
  "sse2/punpckhbw_xmm_xmm",
  "sse2/punpcklwd_xmm_xmm",
  "sse2/punpckhwd_xmm_xmm",
  "sse2/punpckldq_xmm_xmm",
  "sse2/punpckhdq_xmm_xmm",
  "sse2/punpcklqdq_xmm_xmm",
  "sse2/punpckhqdq_xmm_xmm",
  "sse2/packsswb_xmm_xmm",
  "sse2/packuswb_xmm_xmm",
  "sse2/packssdw_xmm_xmm",
  // AVX2 three-operand integer forms, 128- and 256-bit
  "avx2/vpand_ymm_ymm_ymm",
  "avx2/vpand_ymm_ymm_m256",
  "avx2/vpand_xmm_xmm_xmm",
  "avx2/vpand_xmm_xmm_m128",
  "avx2/vpandn_ymm_ymm_ymm",
  "avx2/vpandn_ymm_ymm_m256",
  "avx2/vpandn_xmm_xmm_xmm",
  "avx2/vpandn_xmm_xmm_m128",
  "avx2/vpor_ymm_ymm_ymm",
  "avx2/vpor_ymm_ymm_m256",
  "avx2/vpor_xmm_xmm_xmm",
  "avx2/vpor_xmm_xmm_m128",
  "avx2/vpxor_ymm_ymm_ymm",
  "avx2/vpxor_ymm_ymm_m256",
  "avx2/vpxor_xmm_xmm_xmm",
  "avx2/vpxor_xmm_xmm_m128",
  "avx2/vpcmpeqb_ymm_ymm_ymm",
  "avx2/vpcmpeqb_ymm_ymm_m256",
  "avx2/vpcmpeqb_xmm_xmm_xmm",
  "avx2/vpcmpeqb_xmm_xmm_m128",
  "avx2/vpcmpgtb_ymm_ymm_ymm",
  "avx2/vpcmpgtb_ymm_ymm_m256",
  "avx2/vpcmpgtb_xmm_xmm_xmm",
  "avx2/vpcmpgtb_xmm_xmm_m128",
  "avx2/vpaddb_ymm_ymm_ymm",
  "avx2/vpaddb_ymm_ymm_m256",
  "avx2/vpaddb_xmm_xmm_xmm",
  "avx2/vpaddb_xmm_xmm_m128",
  "avx2/vpaddq_ymm_ymm_ymm",
  "avx2/vpaddq_ymm_ymm_m256",
  "avx2/vpaddq_xmm_xmm_xmm",
  "avx2/vpaddq_xmm_xmm_m128",
  "avx2/vpsubb_ymm_ymm_ymm",
  "avx2/vpsubb_ymm_ymm_m256",
  "avx2/vpsubb_xmm_xmm_xmm",
  "avx2/vpsubb_xmm_xmm_m128",
  "avx2/vpminub_ymm_ymm_ymm",
  "avx2/vpminub_ymm_ymm_m256",
  "avx2/vpminub_xmm_xmm_xmm",
  "avx2/vpminub_xmm_xmm_m128",
  "avx2/vpmaxub_ymm_ymm_ymm",
  "avx2/vpmaxub_ymm_ymm_m256",
  "avx2/vpmaxub_xmm_xmm_xmm",
  "avx2/vpmaxub_xmm_xmm_m128",
  "avx2/vpsadbw_ymm_ymm_ymm",
  "avx2/vpsadbw_ymm_ymm_m256",
  "avx2/vpsadbw_xmm_xmm_xmm",
  "avx2/vpsadbw_xmm_xmm_m128",
  // AVX2 immediate shifts
  "avx2/vpsrlw_ymm_ymm_imm",
  "avx2/vpsrlw_xmm_xmm_imm",
  "avx2/vpsrldq_ymm_ymm_imm",
  "avx2/vpsrldq_xmm_xmm_imm",
  // AVX2 bitmask extraction
  "avx2/vpmovmskb_r32_ymm",
  "avx2/vpmovmskb_r32_xmm",
  // AVX2 aligned/unaligned moves
  "avx2/vmovdqa_ymm_ymm",
  "avx2/vmovdqa_ymm_m256",
  "avx2/vmovdqa_m256_ymm",
  "avx2/vmovdqa_xmm_xmm",
  "avx2/vmovdqa_xmm_m128",
  "avx2/vmovdqa_m128_xmm",
  "avx2/vmovdqu_ymm_ymm",
  "avx2/vmovdqu_ymm_m256",
  "avx2/vmovdqu_m256_ymm",
  "avx2/vmovdqu_xmm_xmm",
  "avx2/vmovdqu_xmm_m128",
  "avx2/vmovdqu_m128_xmm",
  // AVX2 element moves through a vector register
  "avx2/vmovd_xmm_r32",
  "avx2/vmovd_r32_xmm",
  "avx2/vmovd_xmm_m32",
  "avx2/vmovd_m32_xmm",
  "avx2/vmovq_xmm_r64",
  "avx2/vmovq_r64_xmm",
  "avx2/vmovq_xmm_m64",
  "avx2/vmovq_m64_xmm",
  // AVX2 broadcasts
  "avx2/vpbroadcastb_ymm_xmm",
  "avx2/vpbroadcastb_ymm_m8",
  "avx2/vpbroadcastb_xmm_xmm",
  "avx2/vpbroadcastb_xmm_m8",
  "avx2/vpbroadcastd_ymm_xmm",
  "avx2/vpbroadcastd_ymm_m32",
  "avx2/vpbroadcastd_xmm_xmm",
  "avx2/vpbroadcastd_xmm_m32",
  "avx2/vpbroadcastq_ymm_xmm",
  "avx2/vpbroadcastq_ymm_m64",
  "avx2/vpbroadcastq_xmm_xmm",
  "avx2/vpbroadcastq_xmm_m64",
  "avx2/vbroadcasti128_ymm_m128",
  // AVX2 128-bit lane extraction and upper-lane zeroing
  "avx2/vextracti128_xmm_ymm_imm",
  "avx2/vextracti128_m128_ymm_imm",
  "avx2/vzeroupper",
  // Phase 4 AVX2 extended integer, shuffle, permute, shift, broadcast, and vptest forms
  "avx2/vpaddw_ymm_ymm_ymm",
  "avx2/vpaddd_ymm_ymm_ymm",
  "avx2/vpsubw_ymm_ymm_ymm",
  "avx2/vpsubd_ymm_ymm_ymm",
  "avx2/vpsubq_ymm_ymm_ymm",
  "avx2/vpaddusb_ymm_ymm_ymm",
  "avx2/vpaddusw_ymm_ymm_ymm",
  "avx2/vpsubusb_ymm_ymm_ymm",
  "avx2/vpsubusw_ymm_ymm_ymm",
  "avx2/vpaddsb_ymm_ymm_ymm",
  "avx2/vpaddsw_ymm_ymm_ymm",
  "avx2/vpsubsb_ymm_ymm_ymm",
  "avx2/vpsubsw_ymm_ymm_ymm",
  "avx2/vpminuw_ymm_ymm_ymm",
  "avx2/vpminud_ymm_ymm_ymm",
  "avx2/vpminsb_ymm_ymm_ymm",
  "avx2/vpminsw_ymm_ymm_ymm",
  "avx2/vpminsd_ymm_ymm_ymm",
  "avx2/vpmaxuw_ymm_ymm_ymm",
  "avx2/vpmaxud_ymm_ymm_ymm",
  "avx2/vpmaxsb_ymm_ymm_ymm",
  "avx2/vpmaxsw_ymm_ymm_ymm",
  "avx2/vpmaxsd_ymm_ymm_ymm",
  "avx2/vpmullw_ymm_ymm_ymm",
  "avx2/vpmulld_ymm_ymm_ymm",
  "avx2/vpmuludq_ymm_ymm_ymm",
  "avx2/vpcmpeqw_ymm_ymm_ymm",
  "avx2/vpcmpeqd_ymm_ymm_ymm",
  "avx2/vpcmpeqq_ymm_ymm_ymm",
  "avx2/vpcmpgtw_ymm_ymm_ymm",
  "avx2/vpcmpgtd_ymm_ymm_ymm",
  "avx2/vpcmpgtq_ymm_ymm_ymm",
  "avx2/vptest_xmm_xmm",
  "avx2/vptest_ymm_ymm",
  "avx2/vptest_ymm_m256",
  "avx2/vpshufb_xmm_xmm_xmm",
  "avx2/vpshufb_ymm_ymm_ymm",
  "avx2/vpshufb_ymm_ymm_m256",
  "avx2/vpshufd_ymm_ymm_imm",
  "avx2/vpshuflw_ymm_ymm_imm",
  "avx2/vpshufhw_ymm_ymm_imm",
  "avx2/vpalignr_ymm_ymm_ymm_imm",
  "avx2/vpunpcklbw_ymm_ymm_ymm",
  "avx2/vpunpckhbw_ymm_ymm_ymm",
  "avx2/vpunpcklwd_ymm_ymm_ymm",
  "avx2/vpunpckhwd_ymm_ymm_ymm",
  "avx2/vpunpckldq_ymm_ymm_ymm",
  "avx2/vpunpckhdq_ymm_ymm_ymm",
  "avx2/vpunpcklqdq_ymm_ymm_ymm",
  "avx2/vpunpckhqdq_ymm_ymm_ymm",
  "avx2/vpacksswb_ymm_ymm_ymm",
  "avx2/vpackuswb_ymm_ymm_ymm",
  "avx2/vpackssdw_ymm_ymm_ymm",
  "avx2/vpackusdw_ymm_ymm_ymm",
  "avx2/vpermq_ymm_ymm_imm",
  "avx2/vpermd_ymm_ymm_ymm",
  "avx2/vperm2i128_ymm_ymm_ymm_imm",
  "avx2/vinserti128_ymm_ymm_xmm_imm",
  "avx2/vinserti128_ymm_ymm_m128_imm",
  "avx2/vpbroadcastw_ymm_xmm",
  "avx2/vpbroadcastw_ymm_m16",
  "avx2/vpsllw_ymm_ymm_imm",
  "avx2/vpslld_ymm_ymm_imm",
  "avx2/vpsllq_ymm_ymm_imm",
  "avx2/vpsrld_ymm_ymm_imm",
  "avx2/vpsrlq_ymm_ymm_imm",
  "avx2/vpsraw_ymm_ymm_imm",
  "avx2/vpsrad_ymm_ymm_imm",
  "avx2/vpslldq_ymm_ymm_imm",
  "avx2/vpsllw_ymm_ymm_xmm",
  "avx2/vpslld_ymm_ymm_xmm",
  "avx2/vpsllq_ymm_ymm_xmm",
  "avx2/vpsrlw_ymm_ymm_xmm",
  "avx2/vpsrld_ymm_ymm_xmm",
  "avx2/vpsrlq_ymm_ymm_xmm",
  "avx2/vpsraw_ymm_ymm_xmm",
  "avx2/vpsrad_ymm_ymm_xmm",
  "avx2/vpsllvd_ymm_ymm_ymm",
  "avx2/vpsllvq_ymm_ymm_ymm",
  "avx2/vpsrlvd_ymm_ymm_ymm",
  "avx2/vpsrlvq_ymm_ymm_ymm",
  "avx2/vpsravd_ymm_ymm_ymm",
  // BMI2 tail-mask helper (`bzhi`) and `popcnt`
  "bmi/bzhi_r32",
  "bmi/bzhi_r64",
  "popcnt/r16",
  "popcnt/r32",
  "popcnt/r64",
  // AVX-512 VEX kmask forms (`k0`..`k7`)
  "avx512/kmovb",
  "avx512/kmovw",
  "avx512/kmovd",
  "avx512/kmovq",
  "avx512/kortestb",
  "avx512/kortestw",
  "avx512/kortestd",
  "avx512/kortestq",
  "avx512/korq",
  "avx512/kandq",
  "avx512/kandnq",
  "avx512/kxorq",
  "avx512/kxnorq",
  "avx512/knotq",
  "avx512/kshiftlq",
  "avx512/kshiftrq",
  // AVX-512 EVEX integer forms (128/256/512-bit, unmasked/merging/zeroing)
  "avx512/vmovdqu8_load",
  "avx512/vmovdqu8_store",
  "avx512/vmovdqu32_load",
  "avx512/vmovdqu32_store",
  "avx512/vmovdqu64_load",
  "avx512/vmovdqu64_store",
  "avx512/vmovdqa64_load",
  "avx512/vmovdqa64_store",
  "avx512/vpmovzxwd",
  "avx512/vpandd",
  "avx512/vpandq",
  "avx512/vpandnd",
  "avx512/vpandnq",
  "avx512/vpord",
  "avx512/vporq",
  "avx512/vpxord",
  "avx512/vpxorq",
  "avx512/vpaddb",
  "avx512/vpaddq",
  "avx512/vpsubb",
  "avx512/vpminub",
  "avx512/vpmaxub",
  "avx512/vpmulld",
  "avx512/vpdpbusd",
  "avx512/vpshufb",
  "avx512/vpsrlw",
  "avx512/vpsrld",
  "avx512/vpslld",
  "avx512/vpsrldq",
  "avx512/vpsllvd",
  "avx512/vpbroadcastb",
  "avx512/vpbroadcastd",
  "avx512/vpbroadcastq",
  "avx512/vbroadcasti32x4",
  "avx512/vpcmpeqb",
  "avx512/vpcmpgtb",
  "avx512/vpcmpb",
  "avx512/vpcmpub",
  "avx512/vptestmb",
  "avx512/vptestnmb",
  "avx512/vptestmd",
  "avx512/vptestmq",
  "avx512/vpmovb2m",
];

/** Classifies any `exact`-tier decoded/lifted instruction into its canonical form ID in `EXACT_X64_FORM_IDS`. */
export function classifyExactFormId(insn: DecodedInsn, lifted: LiftedInsn): string | null {
  if (lifted.tier !== "exact") return null;
  const w = insn.opWidth;
  const sw = insn.srcWidth;
  const hasMem = insn.memAccess.length > 0;
  const hasDst = insn.dstReg !== null;
  const hasSrc = insn.srcReg !== null;

  if (insn.opClass === "nop" || insn.opClass === "pause" || insn.opClass === "cet_endbr") return insn.opClass;
  if (insn.opClass === "flags") return `flags/${insn.opName}`;
  if (insn.opClass === "ret") return "ret";
  if (insn.opClass === "jmp") return "jmp/rel";
  if (insn.opClass === "jcc") return "jcc/rel";
  if (insn.opClass === "call") return "call/rel";
  if (insn.opClass === "jmp_indirect") return hasMem ? "jmp_indirect/m64" : "jmp_indirect/r64";
  if (insn.opClass === "push") return "push/r64";
  if (insn.opClass === "pop") return "pop/r64";
  if (insn.opClass === "bswap") return `bswap/r${String(w)}`;
  if (insn.opClass === "cdq") return `cdq/${insn.opName}`;
  if (insn.opClass === "lea") return `lea/r${String(w)}_m`;
  if (insn.opClass === "setcc") return hasMem ? "setcc/m8" : "setcc/r8";
  if (insn.opClass === "cmovcc") return hasMem ? "cmovcc/r_m" : `cmovcc/r${String(w)}_r${String(w)}`;
  if (insn.opClass === "xchg") return hasMem ? "xchg/r64_m64" : `xchg/r${String(w)}_r${String(w)}`;
  if (insn.opClass === "movzx" || insn.opClass === "movsx") {
    return `${insn.opClass}/r_${hasMem ? "m" : "r"}${String(sw)}`;
  }
  if (insn.opClass === "mov") {
    if (hasDst && hasSrc && !hasMem) {
      if (w === 8 && (insn.dstSubReg === "high8" || insn.srcSubReg === "high8")) return "mov/h8_h8";
      return `mov/r${String(w)}_r${String(w)}`;
    }
    if (hasDst && !hasSrc && hasMem) return `mov/r${String(w)}_m${String(w)}`;
    if (!hasDst && hasSrc && hasMem) return `mov/m${String(w)}_r${String(w)}`;
    if (hasDst && !hasSrc && !hasMem) {
      if (w === 8 && insn.dstSubReg === "high8") return "mov/h8_imm";
      return `mov/r${String(w)}_imm`;
    }
    return `mov/m${String(w)}_imm`;
  }
  if (insn.opClass === "alu" || insn.opClass === "adc" || insn.opClass === "sbb") {
    if (hasDst && hasSrc && !hasMem) return `${insn.opClass}/${insn.opName}_r${String(w)}_r${String(w)}`;
    if (hasDst && !hasSrc && !hasMem) return `${insn.opClass}/${insn.opName}_r_imm`;
    if (hasDst && hasMem) return `${insn.opClass}/${insn.opName}_r_m`;
    if (!hasDst && hasSrc && hasMem) return `${insn.opClass}/${insn.opName}_m_r`;
    return `${insn.opClass}/${insn.opName}_m_imm`;
  }
  if (insn.opClass === "bittest") {
    if (hasMem) return `bittest/${insn.opName}_m`;
    if (hasSrc) return `bittest/${insn.opName}_r${String(w)}_r${String(w)}`;
    return `bittest/${insn.opName}_r${String(w)}_imm`;
  }
  if (insn.opClass === "cmp") {
    if (hasDst && hasSrc && !hasMem) return `cmp/r${String(w)}_r${String(w)}`;
    if (hasDst && !hasSrc && !hasMem) return "cmp/r_imm";
    if (hasDst && hasMem) return "cmp/r_m";
    if (!hasDst && hasSrc && hasMem) return "cmp/m_r";
    return "cmp/m_imm";
  }
  if (insn.opClass === "test") {
    if (hasDst && hasSrc && !hasMem) return `test/r${String(w)}_r${String(w)}`;
    if (hasDst && !hasSrc && !hasMem) return "test/r_imm";
    if (!hasDst && hasSrc && hasMem) return "test/m_r";
    return "test/m_imm";
  }
  if (insn.opClass === "incdec") {
    if (hasMem) return `incdec/${insn.opName}_m`;
    if (insn.opName === "inc" && w === 8 && insn.dstSubReg === "high8") return "incdec/inc_h8";
    return `incdec/${insn.opName}_r${String(w)}`;
  }
  if (insn.opClass === "unary") {
    if (hasMem) return `unary/${insn.opName}_m`;
    return `unary/${insn.opName}_r${String(w)}`;
  }
  if (insn.opClass === "shift" || insn.opClass === "rotate") {
    const opc = firstOpcodeByte(insn.bytesHex);
    const isCl = opc === 0xd2 || opc === 0xd3;
    const isOne = opc === 0xd0 || opc === 0xd1;
    if (hasMem) return `${insn.opClass}/${insn.opName}_m_imm`;
    if (isCl) return `${insn.opClass}/${insn.opName}_r${String(w)}_cl`;
    if (insn.opClass === "rotate" && isOne) return `rotate/${insn.opName}_r_1`;
    return `${insn.opClass}/${insn.opName}_r_imm`;
  }
  if (insn.opClass === "imul") {
    if (insn.immediate !== null) {
      return hasMem ? "imul/3op_r_m_imm" : `imul/3op_r${String(w)}_r${String(w)}_imm`;
    }
    return hasMem ? "imul/2op_r_m" : `imul/2op_r${String(w)}_r${String(w)}`;
  }
  if (insn.opClass === "div" || insn.opClass === "idiv") {
    return hasMem ? `${insn.opClass}/${insn.opName}_m` : `${insn.opClass}/${insn.opName}_r${String(w)}`;
  }
  if (
    insn.opClass === "bitscan" &&
    (insn.opName === "bsf" || insn.opName === "bsr" || insn.opName === "tzcnt" || insn.opName === "lzcnt")
  ) {
    return hasMem ? `bitscan/${insn.opName}_r64_m64` : `bitscan/${insn.opName}_r${String(w)}_r${String(w)}`;
  }
  if (insn.opClass === "sse_bitmask" && insn.opName === "pmovmskb") {
    return "sse2/pmovmskb_r32_xmm";
  }
  if (insn.opClass === "sse_mov") {
    const op = insn.opName;
    if (op === "movdqa" || op === "movdqu") {
      if (hasMem) return (insn.memAccess[0] as MemAccess).kind === "write" ? `sse2/${op}_m128_xmm` : `sse2/${op}_xmm_m128`;
      return `sse2/${op}_xmm_xmm`;
    }
    if (op === "movd") {
      if (hasMem) return (insn.memAccess[0] as MemAccess).kind === "write" ? "sse2/movd_m32_xmm" : "sse2/movd_xmm_m32";
      return isXmmName(insn.dstReg) ? "sse2/movd_xmm_r32" : "sse2/movd_r32_xmm";
    }
    if (op === "movq") {
      if (hasMem) return (insn.memAccess[0] as MemAccess).kind === "write" ? "sse2/movq_m64_xmm" : "sse2/movq_xmm_m64";
      if (isXmmName(insn.dstReg) && isXmmName(insn.srcReg)) return "sse2/movq_xmm_xmm";
      return isXmmName(insn.dstReg) ? "sse2/movq_xmm_r64" : "sse2/movq_r64_xmm";
    }
  }
  if (insn.opClass === "sse_shift") {
    if (insn.immediate !== null) return `sse2/${insn.opName}_xmm_imm`;
    return `sse2/${insn.opName}_xmm_xmm`;
  }
  if (insn.opClass === "sse_shuffle" && insn.immediate !== null) {
    return `sse2/${insn.opName}_xmm_xmm_imm`;
  }
  if (
    insn.opClass === "sse_bitwise" ||
    insn.opClass === "sse_arith" ||
    insn.opClass === "sse_cmp" ||
    insn.opClass === "sse_shuffle" ||
    insn.opClass === "sse_pack"
  ) {
    if (hasMem && (insn.opName === "pand" || insn.opName === "paddd" || insn.opName === "pcmpeqb")) {
      return `sse2/${insn.opName}_xmm_m128`;
    }
    return `sse2/${insn.opName}_xmm_xmm`;
  }
  if (insn.opClass === "avx_vzero") {
    return "avx2/vzeroupper";
  }
  if (insn.opClass === "avx_bitmask" && insn.opName === "vpmovmskb") {
    return "avx2/vpmovmskb_r32_" + (insn.srcWidth === 256 ? "ymm" : "xmm");
  }
  if (insn.opClass === "avx_mov") {
    const op = insn.opName;
    if (op === "vmovdqa" || op === "vmovdqu") {
      const vw = insn.opWidth === 256 ? "ymm" : "xmm";
      const mw = insn.opWidth === 256 ? "m256" : "m128";
      if (hasMem) {
        return (insn.memAccess[0] as MemAccess).kind === "write" ? `avx2/${op}_${mw}_${vw}` : `avx2/${op}_${vw}_${mw}`;
      }
      return `avx2/${op}_${vw}_${vw}`;
    }
    if (op === "vmovd" || op === "vmovq") {
      const gpr = op === "vmovd" ? "r32" : "r64";
      const memw = op === "vmovd" ? "m32" : "m64";
      if (hasMem) {
        return (insn.memAccess[0] as MemAccess).kind === "write"
          ? `avx2/${op}_${memw}_xmm`
          : `avx2/${op}_xmm_${memw}`;
      }
      if (isXmmName(insn.dstReg) && isXmmName(insn.srcReg)) {
        return null;
      }
      return isXmmName(insn.dstReg) ? `avx2/${op}_xmm_${gpr}` : `avx2/${op}_${gpr}_xmm`;
    }
  }
  if (insn.opClass === "bmi") {
    const rw = insn.opWidth === 64 ? "r64" : "r32";
    const mw = insn.opWidth === 64 ? "m64" : "m32";
    if (insn.opName === "andn") {
      return `bmi/andn_${rw}_${rw}_${hasMem ? mw : rw}`;
    }
    if (insn.opName === "blsr" || insn.opName === "blsi" || insn.opName === "blsmsk") {
      return `bmi/${insn.opName}_${rw}_${hasMem ? mw : rw}`;
    }
  }
  if (insn.opClass === "avx_cmp" && insn.opName === "vptest") {
    const vw = insn.opWidth === 256 ? "ymm" : "xmm";
    const mw = insn.opWidth === 256 ? "m256" : "m128";
    return `avx2/vptest_${vw}_${hasMem ? mw : vw}`;
  }
  if (insn.opClass === "avx_bitwise" || insn.opClass === "avx_arith" || insn.opClass === "avx_cmp") {
    const vw = insn.opWidth === 256 ? "ymm" : "xmm";
    const mw = insn.opWidth === 256 ? "m256" : "m128";
    return `avx2/${insn.opName}_${vw}_${vw}_${hasMem ? mw : vw}`;
  }
  if (insn.opClass === "avx_shuffle") {
    const vw = insn.opWidth === 256 ? "ymm" : "xmm";
    const mw = insn.opWidth === 256 ? "m256" : "m128";
    if (insn.opName === "vinserti128") {
      return `avx2/vinserti128_ymm_ymm_${hasMem ? "m128" : "xmm"}_imm`;
    }
    if (insn.opName === "vpalignr" || insn.opName === "vperm2i128") {
      return `avx2/${insn.opName}_${vw}_${vw}_${hasMem ? mw : vw}_imm`;
    }
    if (insn.immediate !== null) {
      return `avx2/${insn.opName}_${vw}_${hasMem ? mw : vw}_imm`;
    }
    return `avx2/${insn.opName}_${vw}_${vw}_${hasMem ? mw : vw}`;
  }
  if (insn.opClass === "avx_shift") {
    const vw = insn.opWidth === 256 ? "ymm" : "xmm";
    const mw = insn.opWidth === 256 ? "m256" : "m128";
    if (insn.immediate !== null) {
      return `avx2/${insn.opName}_${vw}_${vw}_imm`;
    }
    if (insn.opName === "vpsllvd" || insn.opName === "vpsllvq" || insn.opName === "vpsrlvd" || insn.opName === "vpsrlvq" || insn.opName === "vpsravd") {
      return `avx2/${insn.opName}_${vw}_${vw}_${hasMem ? mw : vw}`;
    }
    return `avx2/${insn.opName}_${vw}_${vw}_${hasMem ? "m128" : "xmm"}`;
  }
  if (insn.opClass === "avx_broadcast") {
    if (insn.opName === "vbroadcasti128") {
      return "avx2/vbroadcasti128_ymm_m128";
    }
    const vw = insn.opWidth === 256 ? "ymm" : "xmm";
    const memw =
      insn.opName === "vpbroadcastb" ? "m8" : insn.opName === "vpbroadcastw" ? "m16" : insn.opName === "vpbroadcastd" ? "m32" : "m64";
    return hasMem ? `avx2/${insn.opName}_${vw}_${memw}` : `avx2/${insn.opName}_${vw}_xmm`;
  }
  if (insn.opClass === "avx_extract") {
    return `avx2/${insn.opName}_${isXmmName(insn.dstReg) ? "xmm" : "m128"}_ymm_imm`;
  }
  if (insn.opClass === "popcnt" && insn.opName === "popcnt") {
    return `popcnt/r${String(w)}`;
  }
  if (insn.opClass === "crc32" && insn.opName === "crc32") {
    return `sse4/crc32_r${String(w)}_${hasMem ? "m" : "r"}${String(insn.srcWidth)}`;
  }
  if (insn.opClass === "bmi" && insn.opName === "bzhi") {
    return `bmi/bzhi_r${String(w)}`;
  }
  if (insn.opClass === "kmask") {
    const op = insn.opName;
    if (op.startsWith("kmov") || op.startsWith("kortest")) return `avx512/${op}`;
    const stem = op.slice(0, op.length - 1);
    return `avx512/${stem}q`;
  }
  if (insn.opClass === "evex_mov") {
    if (insn.opName === "vpmovzxwd") return "avx512/vpmovzxwd";
    const isStore = hasMem && (insn.memAccess[0] as MemAccess).kind === "write";
    return `avx512/${insn.opName}_${isStore ? "store" : "load"}`;
  }
  if (
    insn.opClass === "evex_bitwise" ||
    insn.opClass === "evex_arith" ||
    insn.opClass === "evex_shuffle" ||
    insn.opClass === "evex_shift" ||
    insn.opClass === "evex_broadcast" ||
    insn.opClass === "evex_cmp" ||
    insn.opClass === "evex_movmask"
  ) {
    return `avx512/${insn.opName}`;
  }
  return null;
}
