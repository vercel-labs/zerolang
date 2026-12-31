/**
 * Concrete bit-accurate evaluator for the two-tier AArch64 IR (`src/verify/ir-arm64.ts`).
 *
 * Refuses `havoc`-tier instructions fail-closed (`code: "ir-havoc-refused"`), matching the
 * soundness contract: static verifiers accept `havoc`, while concrete evaluation, SMT
 * proving, and emulation refuse it.
 *
 * Implemented independently of `src/arm64/emu/` using pure 32-bit unsigned lo/hi words
 * (`U64Word`, zero `BigInt`) so Node 24 and `scriptc --strict` match and so differential
 * checks against the legacy emulator (`src/arm64/emu/cpu.ts`) catch real discrepancies.
 */
import type { Arm64ExtendKind, Arm64ShiftKind } from "../arch/insn.ts";
import { addU64, mulU64, subU64 } from "./eval-x64-ir.ts";
import { arm64GprIndex, arm64NormalizeReg } from "./isa-arm64.ts";
import { u64FromLoHi, u64FromSignedInt, u64Zero, type U64Word } from "./ir-x64.ts";
import {
  requireArm64TierForConsumer,
  type Arm64Addr,
  type Arm64Expr,
  type Arm64FlagSpec,
  type Arm64RegPlace,
  type Arm64Stmt,
  type Arm64VecExpr,
  type Arm64Width,
  type LiftedArm64Insn,
} from "./ir-arm64.ts";

export type Arm64Flags = {
  n: boolean;
  z: boolean;
  c: boolean;
  v: boolean;
};

export type Arm64ConcreteState = {
  /** 32 64-bit GPRs: `x0..x30` (indices 0..30) and `sp` (index 31). */
  regs: U64Word[];
  /** 32 128-bit NEON registers `v0..v31`, stored as 4 little-endian u32 words per register (128 words). */
  v: Uint32Array;
  flags: Arm64Flags;
  /** Flat linear memory window mapped at `[memBase, memBase + mem.length)`. */
  mem: Uint8Array;
  memBase: U64Word;
  /** Instruction byte offset (`pc` relative to code base 0). */
  pc: number;
  /** True once `ret` executes. */
  halted: boolean;
  /** Return address target captured when `ret` executes. */
  retTarget: U64Word | null;
};

export type Arm64EvalStepResult =
  | { ok: true; state: Arm64ConcreteState }
  | { ok: false; code: "ir-havoc-refused" | "ir-eval-fault" | "ir-step-limit"; message: string };

export function createArm64ConcreteState(
  memBytes: number = 4096,
  memBase: U64Word = u64FromLoHi(0x10000, 0),
): Arm64ConcreteState {
  const regs: U64Word[] = [];
  for (let i = 0; i < 32; i++) regs.push(u64Zero());
  const spOff = Math.max(0, (memBytes - 16) & ~15);
  regs[31] = addU64(memBase, u64FromLoHi(spOff, 0));
  return {
    regs,
    v: new Uint32Array(128),
    flags: { n: false, z: false, c: false, v: false },
    mem: new Uint8Array(memBytes),
    memBase: { lo: memBase.lo >>> 0, hi: memBase.hi >>> 0 },
    pc: 0,
    halted: false,
    retTarget: null,
  };
}

export function cloneArm64ConcreteState(s: Arm64ConcreteState): Arm64ConcreteState {
  const regs: U64Word[] = [];
  for (let i = 0; i < s.regs.length; i++) {
    const r = s.regs[i] as U64Word;
    regs.push({ lo: r.lo >>> 0, hi: r.hi >>> 0 });
  }
  const v = new Uint32Array(128);
  v.set(s.v);
  const mem = new Uint8Array(s.mem.length);
  mem.set(s.mem);
  return {
    regs,
    v,
    flags: { ...s.flags },
    mem,
    memBase: { lo: s.memBase.lo, hi: s.memBase.hi },
    pc: s.pc,
    halted: s.halted,
    retTarget: s.retTarget !== null ? { lo: s.retTarget.lo, hi: s.retTarget.hi } : null,
  };
}

function maskW(v: U64Word, width: Arm64Width): U64Word {
  return width === 32 ? { lo: v.lo >>> 0, hi: 0 } : { lo: v.lo >>> 0, hi: v.hi >>> 0 };
}

function signBitW(v: U64Word, width: Arm64Width): boolean {
  return width === 32 ? ((v.lo >>> 31) & 1) !== 0 : ((v.hi >>> 31) & 1) !== 0;
}

function isZeroW(v: U64Word, width: Arm64Width): boolean {
  return width === 32 ? (v.lo >>> 0) === 0 : (v.lo >>> 0) === 0 && (v.hi >>> 0) === 0;
}

function notW(v: U64Word, width: Arm64Width): U64Word {
  return width === 32 ? { lo: (~v.lo) >>> 0, hi: 0 } : { lo: (~v.lo) >>> 0, hi: (~v.hi) >>> 0 };
}

function addWithCarryW(
  a: U64Word,
  b: U64Word,
  carryIn: number,
  width: Arm64Width,
): { res: U64Word; n: boolean; z: boolean; c: boolean; v: boolean } {
  if (width === 32) {
    const ua = a.lo >>> 0;
    const ub = b.lo >>> 0;
    const sum = ua + ub + carryIn;
    const lo = sum >>> 0;
    const c = sum >= 4294967296;
    const sA = (ua >>> 31) & 1;
    const sB = (ub >>> 31) & 1;
    const sR = (lo >>> 31) & 1;
    const v = sA === sB && sR !== sA;
    return { res: { lo, hi: 0 }, n: sR !== 0, z: lo === 0, c, v };
  }
  const loSum = (a.lo >>> 0) + (b.lo >>> 0) + carryIn;
  const lo = loSum >>> 0;
  const cMid = loSum >= 4294967296 ? 1 : 0;
  const hiSum = (a.hi >>> 0) + (b.hi >>> 0) + cMid;
  const hi = hiSum >>> 0;
  const c = hiSum >= 4294967296;
  const sA = (a.hi >>> 31) & 1;
  const sB = (b.hi >>> 31) & 1;
  const sR = (hi >>> 31) & 1;
  const v = sA === sB && sR !== sA;
  return { res: { lo, hi }, n: sR !== 0, z: lo === 0 && hi === 0, c, v };
}

function lslW(v: U64Word, shift: number, width: Arm64Width): U64Word {
  const c = width === 32 ? shift & 31 : shift & 63;
  if (c === 0) return maskW(v, width);
  if (width === 32) return { lo: (v.lo << c) >>> 0, hi: 0 };
  if (c >= 32) return { lo: 0, hi: (v.lo << (c - 32)) >>> 0 };
  return { lo: (v.lo << c) >>> 0, hi: ((v.hi << c) | (v.lo >>> (32 - c))) >>> 0 };
}

function lsrW(v: U64Word, shift: number, width: Arm64Width): U64Word {
  const c = width === 32 ? shift & 31 : shift & 63;
  const m = maskW(v, width);
  if (c === 0) return m;
  if (width === 32) return { lo: m.lo >>> c, hi: 0 };
  if (c >= 32) return { lo: m.hi >>> (c - 32), hi: 0 };
  return { lo: ((m.lo >>> c) | (m.hi << (32 - c))) >>> 0, hi: m.hi >>> c };
}

function asrW(v: U64Word, shift: number, width: Arm64Width): U64Word {
  const c = width === 32 ? shift & 31 : shift & 63;
  if (c === 0) return maskW(v, width);
  if (width === 32) return { lo: ((v.lo | 0) >> c) >>> 0, hi: 0 };
  const neg = ((v.hi >>> 31) & 1) !== 0;
  if (c >= 32) return { lo: ((v.hi | 0) >> (c - 32)) >>> 0, hi: neg ? 0xffffffff : 0 };
  return { lo: ((v.lo >>> c) | (v.hi << (32 - c))) >>> 0, hi: ((v.hi | 0) >> c) >>> 0 };
}

function rorW(v: U64Word, shift: number, width: Arm64Width): U64Word {
  const c = width === 32 ? shift & 31 : shift & 63;
  const m = maskW(v, width);
  if (c === 0) return m;
  const right = lsrW(m, c, width);
  const left = lslW(m, width - c, width);
  return maskW({ lo: (left.lo | right.lo) >>> 0, hi: (left.hi | right.hi) >>> 0 }, width);
}

function shiftByKind(v: U64Word, shift: Arm64ShiftKind, amount: number, width: Arm64Width): U64Word {
  if (shift === "lsl") return lslW(v, amount, width);
  if (shift === "lsr") return lsrW(v, amount, width);
  if (shift === "asr") return asrW(v, amount, width);
  return rorW(v, amount, width);
}

function signExtendBits(v: U64Word, fromWidth: 8 | 16 | 32, toWidth: Arm64Width): U64Word {
  if (fromWidth === 8) {
    const b = (v.lo & 0xff) << 24 >> 24;
    return toWidth === 32 ? { lo: b >>> 0, hi: 0 } : { lo: b >>> 0, hi: b < 0 ? 0xffffffff : 0 };
  }
  if (fromWidth === 16) {
    const h = (v.lo & 0xffff) << 16 >> 16;
    return toWidth === 32 ? { lo: h >>> 0, hi: 0 } : { lo: h >>> 0, hi: h < 0 ? 0xffffffff : 0 };
  }
  const w = v.lo | 0;
  return toWidth === 32 ? { lo: w >>> 0, hi: 0 } : { lo: w >>> 0, hi: w < 0 ? 0xffffffff : 0 };
}

function applyExtendKind(v: U64Word, extend: Arm64ExtendKind, amount: number, width: Arm64Width): U64Word {
  let ext: U64Word;
  switch (extend) {
    case "uxtb": ext = { lo: v.lo & 0xff, hi: 0 }; break;
    case "uxth": ext = { lo: v.lo & 0xffff, hi: 0 }; break;
    case "uxtw": ext = { lo: v.lo >>> 0, hi: 0 }; break;
    case "uxtx": ext = maskW(v, width); break;
    case "sxtb": ext = signExtendBits(v, 8, width); break;
    case "sxth": ext = signExtendBits(v, 16, width); break;
    case "sxtw": ext = signExtendBits(v, 32, width); break;
    case "sxtx": ext = maskW(v, width); break;
  }
  return amount === 0 ? ext : lslW(ext, amount, width);
}

function clz32(x: number): number {
  return Math.clz32(x >>> 0);
}

function clzW(v: U64Word, width: Arm64Width): U64Word {
  if (width === 32) return { lo: clz32(v.lo), hi: 0 };
  if (v.hi !== 0) return { lo: clz32(v.hi), hi: 0 };
  return { lo: 32 + clz32(v.lo), hi: 0 };
}

function clsW(v: U64Word, width: Arm64Width): U64Word {
  if (width === 32) {
    const x = v.lo >>> 0;
    const inv = ((x >>> 31) & 1) !== 0 ? (~x) >>> 0 : x;
    return { lo: Math.max(0, clz32(inv) - 1), hi: 0 };
  }
  const neg = ((v.hi >>> 31) & 1) !== 0;
  const hi = neg ? (~v.hi) >>> 0 : v.hi >>> 0;
  const lo = neg ? (~v.lo) >>> 0 : v.lo >>> 0;
  const c = hi !== 0 ? clz32(hi) : 32 + clz32(lo);
  return { lo: Math.max(0, c - 1), hi: 0 };
}

function rbit32Num(x: number): number {
  let v = x >>> 0;
  v = (((v & 0xaaaaaaaa) >>> 1) | ((v & 0x55555555) << 1)) >>> 0;
  v = (((v & 0xcccccccc) >>> 2) | ((v & 0x33333333) << 2)) >>> 0;
  v = (((v & 0xf0f0f0f0) >>> 4) | ((v & 0x0f0f0f0f) << 4)) >>> 0;
  v = (((v & 0xff00ff00) >>> 8) | ((v & 0x00ff00ff) << 8)) >>> 0;
  return ((v >>> 16) | (v << 16)) >>> 0;
}

function bswap32Num(x: number): number {
  return (((x & 0xff) << 24) | ((x & 0xff00) << 8) | ((x >>> 8) & 0xff00) | ((x >>> 24) & 0xff)) >>> 0;
}

function rev16Num(x: number): number {
  return ((((x & 0x00ff00ff) << 8) | ((x >>> 8) & 0x00ff00ff)) >>> 0);
}

/** Exact unsigned 64x64 -> upper 64-bit product (`umulh`) using 16-bit limbs (zero BigInt). */
function umulhU64(a: U64Word, b: U64Word): U64Word {
  const a0 = a.lo & 0xffff;
  const a1 = (a.lo >>> 16) & 0xffff;
  const a2 = a.hi & 0xffff;
  const a3 = (a.hi >>> 16) & 0xffff;
  const b0 = b.lo & 0xffff;
  const b1 = (b.lo >>> 16) & 0xffff;
  const b2 = b.hi & 0xffff;
  const b3 = (b.hi >>> 16) & 0xffff;

  const s0 = a0 * b0;
  const s1 = Math.floor(s0 / 65536) + a0 * b1 + a1 * b0;
  const s2 = Math.floor(s1 / 65536) + a0 * b2 + a1 * b1 + a2 * b0;
  const s3 = Math.floor(s2 / 65536) + a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0;
  const s4 = Math.floor(s3 / 65536) + a1 * b3 + a2 * b2 + a3 * b1;
  const p4 = s4 % 65536;
  const s5 = Math.floor(s4 / 65536) + a2 * b3 + a3 * b2;
  const p5 = s5 % 65536;
  const s6 = Math.floor(s5 / 65536) + a3 * b3;
  const p6 = s6 % 65536;
  const p7 = Math.floor(s6 / 65536) % 65536;
  return { lo: (p4 | (p5 << 16)) >>> 0, hi: (p6 | (p7 << 16)) >>> 0 };
}

/** Exact signed 64x64 -> upper 64-bit product (`smulh`): `umulh(a,b) - (a<0 ? b : 0) - (b<0 ? a : 0)`. */
function smulhU64(a: U64Word, b: U64Word): U64Word {
  let hi = umulhU64(a, b);
  if (((a.hi >>> 31) & 1) !== 0) hi = subU64(hi, b);
  if (((b.hi >>> 31) & 1) !== 0) hi = subU64(hi, a);
  return hi;
}

function u64Ge(a: U64Word, b: U64Word): boolean {
  if (a.hi !== b.hi) return (a.hi >>> 0) > (b.hi >>> 0);
  return (a.lo >>> 0) >= (b.lo >>> 0);
}

/** Exact unsigned 64-bit division (`udiv`): division by zero returns 0 per ARMv8-A. */
function udivU64(n: U64Word, d: U64Word): U64Word {
  if (d.lo === 0 && d.hi === 0) return u64Zero();
  let qLo = 0;
  let qHi = 0;
  let r: U64Word = u64Zero();
  for (let i = 63; i >= 0; i--) {
    const bit = i >= 32 ? ((n.hi >>> (i - 32)) & 1) : ((n.lo >>> i) & 1);
    r = { lo: ((r.lo << 1) | bit) >>> 0, hi: ((r.hi << 1) | (r.lo >>> 31)) >>> 0 };
    if (u64Ge(r, d)) {
      r = subU64(r, d);
      if (i >= 32) qHi = (qHi | (1 << (i - 32))) >>> 0;
      else qLo = (qLo | (1 << i)) >>> 0;
    }
  }
  return { lo: qLo, hi: qHi };
}

/** Exact signed 64-bit division (`sdiv`): div-by-0 -> 0, INT64_MIN / -1 -> INT64_MIN per ARMv8-A. */
function sdivU64(a: U64Word, b: U64Word): U64Word {
  if (b.lo === 0 && b.hi === 0) return u64Zero();
  if (a.hi === 0x80000000 && a.lo === 0 && b.hi === 0xffffffff && b.lo === 0xffffffff) {
    return { lo: 0, hi: 0x80000000 };
  }
  const negA = ((a.hi >>> 31) & 1) !== 0;
  const negB = ((b.hi >>> 31) & 1) !== 0;
  const absA = negA ? subU64(u64Zero(), a) : a;
  const absB = negB ? subU64(u64Zero(), b) : b;
  const q = udivU64(absA, absB);
  return negA !== negB ? subU64(u64Zero(), q) : q;
}

function udivW(a: U64Word, b: U64Word, width: Arm64Width): U64Word {
  if (width === 32) {
    const d = b.lo >>> 0;
    if (d === 0) return u64Zero();
    return { lo: Math.floor((a.lo >>> 0) / d) >>> 0, hi: 0 };
  }
  return udivU64(a, b);
}

function sdivW(a: U64Word, b: U64Word, width: Arm64Width): U64Word {
  if (width === 32) {
    const sa = a.lo | 0;
    const sb = b.lo | 0;
    if (sb === 0) return u64Zero();
    if (sa === -2147483648 && sb === -1) return { lo: 0x80000000, hi: 0 };
    return { lo: Math.trunc(sa / sb) >>> 0, hi: 0 };
  }
  return sdivU64(a, b);
}

function lowMaskW(bitsCount: number, width: Arm64Width): U64Word {
  if (bitsCount <= 0) return u64Zero();
  if (bitsCount >= width) return width === 32 ? { lo: 0xffffffff, hi: 0 } : { lo: 0xffffffff, hi: 0xffffffff };
  if (bitsCount <= 32) {
    const lo = bitsCount === 32 ? 0xffffffff : (((1 << bitsCount) - 1) >>> 0);
    return { lo, hi: 0 };
  }
  const hiBits = bitsCount - 32;
  const hi = hiBits === 32 ? 0xffffffff : (((1 << hiBits) - 1) >>> 0);
  return { lo: 0xffffffff, hi };
}

function evalBitfield(
  op: "ubfm" | "sbfm" | "bfm",
  width: Arm64Width,
  immr: number,
  imms: number,
  src: U64Word,
  dst: U64Word,
): U64Word {
  // Architectural A64 bitfield definition (ARMv8-A `BitfieldMove`):
  const s = maskW(src, width);
  const d = maskW(dst, width);
  const rot = rorW(s, immr, width);
  const diff = imms - immr;
  const dmask = lowMaskW(imms + 1, width);
  const wmask =
    diff >= 0
      ? lowMaskW(diff + 1, width)
      : rorW(lowMaskW(width + diff + 1, width), immr, width);
  // Wait: exact ARMv8-A `DecodeBitMasks(N, imms, immr, immediate=false)`:
  // - If `imms >= immr`: extracts `imms - immr + 1` bits starting at `immr`, placed at bit 0.
  // - If `imms < immr`: extracts `imms + 1` bits starting at bit 0, placed at bit `width - immr`.
  const extractLen = imms >= immr ? imms - immr + 1 : imms + 1;
  if (op === "ubfm") {
    if (imms >= immr) {
      const shifted = lsrW(s, immr, width);
      const m = lowMaskW(extractLen, width);
      return { lo: (shifted.lo & m.lo) >>> 0, hi: (shifted.hi & m.hi) >>> 0 };
    }
    const m = lowMaskW(extractLen, width);
    const low = { lo: (s.lo & m.lo) >>> 0, hi: (s.hi & m.hi) >>> 0 };
    return lslW(low, width - immr, width);
  }
  if (op === "sbfm") {
    const signBitPos = imms;
    const isNeg =
      signBitPos < 32
        ? (((s.lo >>> signBitPos) & 1) !== 0)
        : (((s.hi >>> (signBitPos - 32)) & 1) !== 0);
    if (imms >= immr) {
      const shifted = lsrW(s, immr, width);
      const m = lowMaskW(extractLen, width);
      const kept = { lo: (shifted.lo & m.lo) >>> 0, hi: (shifted.hi & m.hi) >>> 0 };
      if (!isNeg) return kept;
      const top = notW(m, width);
      return { lo: (kept.lo | top.lo) >>> 0, hi: (kept.hi | top.hi) >>> 0 };
    }
    const m = lowMaskW(extractLen, width);
    const low = { lo: (s.lo & m.lo) >>> 0, hi: (s.hi & m.hi) >>> 0 };
    const placed = lslW(low, width - immr, width);
    if (!isNeg) return placed;
    const fill = notW(lowMaskW(width - immr + extractLen, width), width);
    return { lo: (placed.lo | fill.lo) >>> 0, hi: (placed.hi | fill.hi) >>> 0 };
  }
  // `bfm`: keeps `dst` outside the destination field, inserts `rot` inside!
  void dmask;
  void wmask;
  const fieldMask =
    imms >= immr
      ? lowMaskW(extractLen, width)
      : lslW(lowMaskW(extractLen, width), width - immr, width);
  const invField = notW(fieldMask, width);
  return {
    lo: (((d.lo & invField.lo) | (rot.lo & fieldMask.lo)) >>> 0),
    hi: width === 32 ? 0 : (((d.hi & invField.hi) | (rot.hi & fieldMask.hi)) >>> 0),
  };
}

export function evalArm64Condition(cc: string, f: Arm64Flags): boolean {
  switch (cc) {
    case "eq": return f.z;
    case "ne": return !f.z;
    case "cs":
    case "hs": return f.c;
    case "cc":
    case "lo": return !f.c;
    case "mi": return f.n;
    case "pl": return !f.n;
    case "vs": return f.v;
    case "vc": return !f.v;
    case "hi": return f.c && !f.z;
    case "ls": return !f.c || f.z;
    case "ge": return f.n === f.v;
    case "lt": return f.n !== f.v;
    case "gt": return !f.z && f.n === f.v;
    case "le": return f.z || f.n !== f.v;
    case "al":
    case "nv": return true;
    default: return false;
  }
}

export function readArm64RegPlace(state: Arm64ConcreteState, place: Arm64RegPlace): U64Word | null {
  const norm = arm64NormalizeReg(place.reg);
  if (norm === "xzr") return u64Zero();
  const idx = arm64GprIndex(norm);
  if (idx < 0 || idx >= state.regs.length) return null;
  const v = state.regs[idx] as U64Word;
  return place.width === 32 ? { lo: v.lo >>> 0, hi: 0 } : { lo: v.lo >>> 0, hi: v.hi >>> 0 };
}

export function writeArm64RegPlace(state: Arm64ConcreteState, place: Arm64RegPlace, val: U64Word): boolean {
  const norm = arm64NormalizeReg(place.reg);
  if (norm === "xzr") return true;
  const idx = arm64GprIndex(norm);
  if (idx < 0 || idx >= state.regs.length) return false;
  // Architectural AArch64 rule: 32-bit writes (`w0..w30`) zero-extend to 64 bits.
  state.regs[idx] = place.width === 32 ? { lo: val.lo >>> 0, hi: 0 } : { lo: val.lo >>> 0, hi: val.hi >>> 0 };
  return true;
}

function evalArm64Addr(state: Arm64ConcreteState, addr: Arm64Addr): U64Word | null {
  if (addr.pcRelative) {
    return addU64(u64FromSignedInt(addr.pcOffset), u64FromSignedInt(addr.disp));
  }
  const bIdx = arm64GprIndex(addr.base);
  if (bIdx < 0) return null;
  let acc = addU64(state.regs[bIdx] as U64Word, u64FromSignedInt(addr.disp));
  if (addr.index !== null) {
    const normIdx = arm64NormalizeReg(addr.index);
    let rawIdx: U64Word;
    if (normIdx === "xzr") {
      rawIdx = u64Zero();
    } else {
      const iIdx = arm64GprIndex(normIdx);
      if (iIdx < 0) return null;
      rawIdx = state.regs[iIdx] as U64Word;
    }
    const ext = addr.indexExtend !== null ? applyExtendKind(rawIdx, addr.indexExtend, 0, 64) : rawIdx;
    const shiftAmt = addr.scale === 1 ? 0 : addr.scale === 2 ? 1 : addr.scale === 4 ? 2 : addr.scale === 8 ? 3 : 4;
    acc = addU64(acc, lslW(ext, shiftAmt, 64));
  }
  return acc;
}

function loadArm64Mem(state: Arm64ConcreteState, effAddr: U64Word, width: number, signed: boolean, resultWidth: Arm64Width): U64Word | null {
  if (width !== 1 && width !== 2 && width !== 4 && width !== 8) return null;
  const diff = subU64(effAddr, state.memBase);
  if (diff.hi !== 0 || diff.lo + width > state.mem.length) return null;
  const off = diff.lo >>> 0;
  let lo = 0;
  let hi = 0;
  const loBytes = width < 4 ? width : 4;
  for (let i = 0; i < loBytes; i++) lo = (lo | ((state.mem[off + i] as number) << (i * 8))) >>> 0;
  if (width === 8) {
    for (let i = 0; i < 4; i++) hi = (hi | ((state.mem[off + 4 + i] as number) << (i * 8))) >>> 0;
    return { lo, hi };
  }
  if (!signed) return { lo, hi: 0 };
  return signExtendBits({ lo, hi: 0 }, (width * 8) as 8 | 16 | 32, resultWidth);
}

function storeArm64Mem(state: Arm64ConcreteState, effAddr: U64Word, width: number, val: U64Word): boolean {
  if (width !== 1 && width !== 2 && width !== 4 && width !== 8) return false;
  const diff = subU64(effAddr, state.memBase);
  if (diff.hi !== 0 || diff.lo + width > state.mem.length) return false;
  const off = diff.lo >>> 0;
  const loBytes = width < 4 ? width : 4;
  for (let i = 0; i < loBytes; i++) state.mem[off + i] = (val.lo >>> (i * 8)) & 0xff;
  if (width === 8) {
    for (let i = 0; i < 4; i++) state.mem[off + 4 + i] = (val.hi >>> (i * 8)) & 0xff;
  }
  return true;
}

type Vec128 = Uint8Array;

function vecFromReg(state: Arm64ConcreteState, reg: number): Vec128 {
  const out = new Uint8Array(16);
  const base = (reg & 31) * 4;
  for (let w = 0; w < 4; w++) {
    const word = state.v[base + w] as number;
    out[w * 4] = word & 0xff;
    out[w * 4 + 1] = (word >>> 8) & 0xff;
    out[w * 4 + 2] = (word >>> 16) & 0xff;
    out[w * 4 + 3] = (word >>> 24) & 0xff;
  }
  return out;
}

function writeVecToReg(state: Arm64ConcreteState, reg: number, vec: Vec128): void {
  const base = (reg & 31) * 4;
  for (let w = 0; w < 4; w++) {
    state.v[base + w] =
      ((vec[w * 4] as number) |
        ((vec[w * 4 + 1] as number) << 8) |
        ((vec[w * 4 + 2] as number) << 16) |
        ((vec[w * 4 + 3] as number) << 24)) >>> 0;
  }
}

function vecReadLaneU32(vec: Vec128, lane: number, size: 0 | 1 | 2): number {
  const b = lane << size;
  if (size === 0) return vec[b] as number;
  if (size === 1) return (vec[b] as number) | ((vec[b + 1] as number) << 8);
  return (
    ((vec[b] as number) |
      ((vec[b + 1] as number) << 8) |
      ((vec[b + 2] as number) << 16) |
      ((vec[b + 3] as number) << 24)) >>> 0
  );
}

function vecWriteLaneU32(vec: Vec128, lane: number, size: 0 | 1 | 2, val: number): void {
  const b = lane << size;
  vec[b] = val & 0xff;
  if (size >= 1) vec[b + 1] = (val >>> 8) & 0xff;
  if (size >= 2) {
    vec[b + 2] = (val >>> 16) & 0xff;
    vec[b + 3] = (val >>> 24) & 0xff;
  }
}

function vecReadLaneU64(vec: Vec128, lane: number): U64Word {
  const b = lane * 8;
  const lo =
    ((vec[b] as number) |
      ((vec[b + 1] as number) << 8) |
      ((vec[b + 2] as number) << 16) |
      ((vec[b + 3] as number) << 24)) >>> 0;
  const hi =
    ((vec[b + 4] as number) |
      ((vec[b + 5] as number) << 8) |
      ((vec[b + 6] as number) << 16) |
      ((vec[b + 7] as number) << 24)) >>> 0;
  return { lo, hi };
}

function vecWriteLaneU64(vec: Vec128, lane: number, v: U64Word): void {
  const b = lane * 8;
  vec[b] = v.lo & 0xff;
  vec[b + 1] = (v.lo >>> 8) & 0xff;
  vec[b + 2] = (v.lo >>> 16) & 0xff;
  vec[b + 3] = (v.lo >>> 24) & 0xff;
  vec[b + 4] = v.hi & 0xff;
  vec[b + 5] = (v.hi >>> 8) & 0xff;
  vec[b + 6] = (v.hi >>> 16) & 0xff;
  vec[b + 7] = (v.hi >>> 24) & 0xff;
}

function signExtLane32(val: number, size: 0 | 1 | 2): number {
  if (size === 0) return (val << 24) >> 24;
  if (size === 1) return (val << 16) >> 16;
  return val | 0;
}

function popcnt8(b: number): number {
  let x = b & 0xff;
  x = x - ((x >>> 1) & 0x55);
  x = (x & 0x33) + ((x >>> 2) & 0x33);
  return (x + (x >>> 4)) & 0x0f;
}

function u64CmpUnsigned(a: U64Word, b: U64Word): number {
  if (a.hi !== b.hi) return a.hi > b.hi ? 1 : -1;
  if (a.lo !== b.lo) return a.lo > b.lo ? 1 : -1;
  return 0;
}

function u64CmpSigned(a: U64Word, b: U64Word): number {
  const aS = a.hi | 0;
  const bS = b.hi | 0;
  if (aS !== bS) return aS > bS ? 1 : -1;
  if (a.lo !== b.lo) return a.lo > b.lo ? 1 : -1;
  return 0;
}

function u64SaturatingAddUnsigned(a: U64Word, b: U64Word): U64Word {
  const sum = addU64(a, b);
  if (u64CmpUnsigned(sum, a) < 0) return { lo: 0xffffffff, hi: 0xffffffff };
  return sum;
}

function u64SaturatingSubUnsigned(a: U64Word, b: U64Word): U64Word {
  if (u64CmpUnsigned(a, b) < 0) return { lo: 0, hi: 0 };
  return subU64(a, b);
}

function u64SaturatingAddSigned(a: U64Word, b: U64Word): U64Word {
  const sum = addU64(a, b);
  const sA = (a.hi >>> 31) & 1;
  const sB = (b.hi >>> 31) & 1;
  const sR = (sum.hi >>> 31) & 1;
  if (sA === sB && sR !== sA) {
    return sA === 0 ? { lo: 0xffffffff, hi: 0x7fffffff } : { lo: 0, hi: 0x80000000 };
  }
  return sum;
}

function u64SaturatingSubSigned(a: U64Word, b: U64Word): U64Word {
  const diff = subU64(a, b);
  const sA = (a.hi >>> 31) & 1;
  const sB = (b.hi >>> 31) & 1;
  const sR = (diff.hi >>> 31) & 1;
  if (sA !== sB && sR !== sA) {
    return sA === 0 ? { lo: 0xffffffff, hi: 0x7fffffff } : { lo: 0, hi: 0x80000000 };
  }
  return diff;
}

function u64Shl(v: U64Word, sh: number): U64Word {
  if (sh === 0) return { lo: v.lo >>> 0, hi: v.hi >>> 0 };
  if (sh >= 64) return { lo: 0, hi: 0 };
  if (sh < 32) {
    return { lo: (v.lo << sh) >>> 0, hi: ((v.hi << sh) | (v.lo >>> (32 - sh))) >>> 0 };
  }
  return { lo: 0, hi: (v.lo << (sh - 32)) >>> 0 };
}

function u64Shr(v: U64Word, sh: number, signed: boolean): U64Word {
  if (sh === 0) return { lo: v.lo >>> 0, hi: v.hi >>> 0 };
  if (sh >= 64) {
    const fill = signed && (v.hi & 0x80000000) !== 0 ? 0xffffffff : 0;
    return { lo: fill, hi: fill };
  }
  if (sh < 32) {
    return {
      lo: ((v.lo >>> sh) | (v.hi << (32 - sh))) >>> 0,
      hi: signed ? ((v.hi | 0) >> sh) >>> 0 : (v.hi >>> sh),
    };
  }
  const k = sh - 32;
  const fill = signed && (v.hi & 0x80000000) !== 0 ? 0xffffffff : 0;
  return { lo: signed ? ((v.hi | 0) >> k) >>> 0 : (v.hi >>> k), hi: fill };
}

function evalArm64VecMemOffset(state: Arm64ConcreteState, addr: Arm64Addr, bytes: number, requiredAlign?: 1 | 16): number | null {
  const ea = evalArm64Addr(state, addr);
  if (ea === null) return null;
  if (requiredAlign === 16) {
    if (addr.base === "sp") {
      // ARMv8-A SP alignment check tests the SP base register itself, not `SP + disp`.
      const spWord = state.regs[31];
      if (spWord === undefined || (spWord.lo & 15) !== 0) return null;
    } else if ((ea.lo & 15) !== 0) {
      return null;
    }
  }
  const diff = subU64(ea, state.memBase);
  if (diff.hi !== 0 || diff.lo + bytes > state.mem.length) return null;
  return diff.lo >>> 0;
}

function evalArm64VecExpr(state: Arm64ConcreteState, tmps: Map<number, U64Word>, expr: Arm64VecExpr): Vec128 | null {
  const out = new Uint8Array(16);
  switch (expr.kind) {
    case "readVec":
      return vecFromReg(state, expr.reg);
    case "vecLit128": {
      const ws = [expr.w0, expr.w1, expr.w2, expr.w3];
      for (let w = 0; w < 4; w++) {
        const word = ws[w] as number;
        out[w * 4] = word & 0xff;
        out[w * 4 + 1] = (word >>> 8) & 0xff;
        out[w * 4 + 2] = (word >>> 16) & 0xff;
        out[w * 4 + 3] = (word >>> 24) & 0xff;
      }
      return out;
    }
    case "vecLoad": {
      const off = evalArm64VecMemOffset(state, expr.addr, expr.bytes, expr.requiredAlign);
      if (off === null) return null;
      for (let i = 0; i < expr.bytes; i++) out[i] = state.mem[off + i] as number;
      return out;
    }
    case "vecLd1r": {
      const off = evalArm64VecMemOffset(state, expr.addr, expr.elemBytes, expr.requiredAlign);
      if (off === null) return null;
      const total = expr.q === 1 ? 16 : 8;
      for (let i = 0; i < total; i++) out[i] = state.mem[off + (i % expr.elemBytes)] as number;
      return out;
    }
    case "vecFromGpr": {
      const v = evalArm64Expr(state, tmps, expr.val);
      if (v === null) return null;
      for (let i = 0; i < 4; i++) out[i] = (v.lo >>> (i * 8)) & 0xff;
      if (expr.bytes === 8) {
        for (let i = 0; i < 4; i++) out[4 + i] = (v.hi >>> (i * 8)) & 0xff;
      }
      return out;
    }
    case "vecSetHi64": {
      const dst = evalArm64VecExpr(state, tmps, expr.dst);
      const hi = evalArm64Expr(state, tmps, expr.hi64);
      if (dst === null || hi === null) return null;
      out.set(dst);
      vecWriteLaneU64(out, 1, hi);
      return out;
    }
    case "vecBitwise": {
      const a = evalArm64VecExpr(state, tmps, expr.a);
      const b = expr.b !== undefined ? evalArm64VecExpr(state, tmps, expr.b) : null;
      const c = expr.c !== undefined ? evalArm64VecExpr(state, tmps, expr.c) : null;
      if (a === null) return null;
      const total = expr.q === 1 ? 16 : 8;
      for (let i = 0; i < total; i++) {
        const av = a[i] as number;
        const bv = b !== null ? (b[i] as number) : 0;
        const cv = c !== null ? (c[i] as number) : 0;
        let r = 0;
        if (expr.op === "and") r = av & bv;
        else if (expr.op === "bic") r = av & ~bv;
        else if (expr.op === "orr") r = av | bv;
        else if (expr.op === "orn") r = av | ~bv;
        else if (expr.op === "eor") r = av ^ bv;
        else if (expr.op === "mvn") r = ~av;
        else if (expr.op === "bsl") r = (av & cv) | (bv & ~cv);
        else if (expr.op === "bit") r = (av & bv) | (cv & ~bv);
        else r = (av & ~bv) | (cv & bv); // bif
        out[i] = r & 0xff;
      }
      return out;
    }
    case "vecScalarAddp": {
      const a = evalArm64VecExpr(state, tmps, expr.a);
      if (a === null) return null;
      const sum = addU64(vecReadLaneU64(a, 0), vecReadLaneU64(a, 1));
      vecWriteLaneU64(out, 0, sum);
      return out;
    }
    case "vecPairwiseLong": {
      const a = evalArm64VecExpr(state, tmps, expr.a);
      if (a === null) return null;
      const dst = expr.dst !== undefined ? evalArm64VecExpr(state, tmps, expr.dst) : null;
      if (expr.dst !== undefined && dst === null) return null;
      const signed = expr.op === "saddlp" || expr.op === "sadalp";
      const total = expr.q === 1 ? 16 : 8;
      if (expr.size === 2) {
        const dstLanes = expr.q === 1 ? 2 : 1;
        for (let i = 0; i < dstLanes; i++) {
          const e0 = vecReadLaneU32(a, i * 2, 2);
          const e1 = vecReadLaneU32(a, i * 2 + 1, 2);
          const hi0 = signed && (e0 & 0x80000000) !== 0 ? 0xffffffff : 0;
          const hi1 = signed && (e1 & 0x80000000) !== 0 ? 0xffffffff : 0;
          let sum = addU64({ lo: e0, hi: hi0 }, { lo: e1, hi: hi1 });
          if (dst !== null) {
            sum = addU64(vecReadLaneU64(dst, i), sum);
          }
          vecWriteLaneU64(out, i, sum);
        }
        return out;
      }
      const srcSz = expr.size;
      const dstSz = (srcSz + 1) as 1 | 2;
      const dstLanes = total >>> dstSz;
      for (let i = 0; i < dstLanes; i++) {
        const raw0 = vecReadLaneU32(a, i * 2, srcSz);
        const raw1 = vecReadLaneU32(a, i * 2 + 1, srcSz);
        const e0 = signed ? signExtLane32(raw0, srcSz) : raw0;
        const e1 = signed ? signExtLane32(raw1, srcSz) : raw1;
        let sum = (e0 + e1) | 0;
        if (dst !== null) {
          const old = vecReadLaneU32(dst, i, dstSz);
          sum = (old + sum) >>> 0;
        } else {
          sum = sum >>> 0;
        }
        vecWriteLaneU32(out, i, dstSz, sum);
      }
      return out;
    }
    case "vecArith": {
      const a = evalArm64VecExpr(state, tmps, expr.a);
      const b = expr.b !== undefined ? evalArm64VecExpr(state, tmps, expr.b) : null;
      const c = expr.c !== undefined ? evalArm64VecExpr(state, tmps, expr.c) : null;
      if (a === null) return null;
      const total = expr.q === 1 ? 16 : 8;
      if (expr.size === 3) {
        const lanes = expr.q === 1 ? 2 : 1;
        if (expr.op === "addp") {
          if (b === null || expr.q === 0) return null;
          vecWriteLaneU64(out, 0, addU64(vecReadLaneU64(a, 0), vecReadLaneU64(a, 1)));
          vecWriteLaneU64(out, 1, addU64(vecReadLaneU64(b, 0), vecReadLaneU64(b, 1)));
          return out;
        }
        for (let i = 0; i < lanes; i++) {
          const av = vecReadLaneU64(a, i);
          const bv = b !== null ? vecReadLaneU64(b, i) : u64Zero();
          let rv = u64Zero();
          if (expr.op === "add") rv = addU64(av, bv);
          else if (expr.op === "sub") rv = subU64(av, bv);
          else if (expr.op === "neg") rv = subU64(u64Zero(), av);
          else if (expr.op === "abs") rv = (av.hi & 0x80000000) !== 0 ? subU64(u64Zero(), av) : av;
          else if (expr.op === "sqadd") rv = u64SaturatingAddSigned(av, bv);
          else if (expr.op === "uqadd") rv = u64SaturatingAddUnsigned(av, bv);
          else if (expr.op === "sqsub") rv = u64SaturatingSubSigned(av, bv);
          else if (expr.op === "uqsub") rv = u64SaturatingSubUnsigned(av, bv);
          vecWriteLaneU64(out, i, rv);
        }
        return out;
      }
      const sz = expr.size;
      const lanes = total >>> sz;
      if (expr.op === "addp") {
        if (b === null) return null;
        const half = lanes >>> 1;
        for (let i = 0; i < half; i++) {
          vecWriteLaneU32(out, i, sz, (vecReadLaneU32(a, i * 2, sz) + vecReadLaneU32(a, i * 2 + 1, sz)) >>> 0);
          vecWriteLaneU32(out, half + i, sz, (vecReadLaneU32(b, i * 2, sz) + vecReadLaneU32(b, i * 2 + 1, sz)) >>> 0);
        }
        return out;
      }
      const uMax = sz === 0 ? 0xff : sz === 1 ? 0xffff : 0xffffffff;
      const sMax = sz === 0 ? 127 : sz === 1 ? 32767 : 2147483647;
      const sMin = sz === 0 ? -128 : sz === 1 ? -32768 : -2147483648;
      for (let i = 0; i < lanes; i++) {
        const av = vecReadLaneU32(a, i, sz);
        const bv = b !== null ? vecReadLaneU32(b, i, sz) : 0;
        const cv = c !== null ? vecReadLaneU32(c, i, sz) : 0;
        let rv = 0;
        if (expr.op === "add") rv = (av + bv) >>> 0;
        else if (expr.op === "sub") rv = (av - bv) >>> 0;
        else if (expr.op === "mul") rv = Math.imul(av, bv) >>> 0;
        else if (expr.op === "mla") rv = (cv + Math.imul(av, bv)) >>> 0;
        else if (expr.op === "mls") rv = (cv - Math.imul(av, bv)) >>> 0;
        else if (expr.op === "neg") rv = (-av) >>> 0;
        else if (expr.op === "abs") {
          const sv = signExtLane32(av, sz);
          rv = (sv < 0 ? -sv : sv) >>> 0;
        } else if (expr.op === "cnt") rv = popcnt8(av);
        else if (expr.op === "uqadd") rv = av + bv > uMax ? uMax : (av + bv) >>> 0;
        else if (expr.op === "uqsub") rv = av < bv ? 0 : (av - bv) >>> 0;
        else if (expr.op === "sqadd") {
          const s = signExtLane32(av, sz) + signExtLane32(bv, sz);
          rv = (s < sMin ? sMin : s > sMax ? sMax : s) >>> 0;
        } else if (expr.op === "sqsub") {
          const s = signExtLane32(av, sz) - signExtLane32(bv, sz);
          rv = (s < sMin ? sMin : s > sMax ? sMax : s) >>> 0;
        } else if (expr.op === "smax") rv = signExtLane32(av, sz) >= signExtLane32(bv, sz) ? av : bv;
        else if (expr.op === "smin") rv = signExtLane32(av, sz) <= signExtLane32(bv, sz) ? av : bv;
        else if (expr.op === "umax") rv = av >= bv ? av : bv;
        else if (expr.op === "umin") rv = av <= bv ? av : bv;
        else if (expr.op === "sabd") rv = Math.abs(signExtLane32(av, sz) - signExtLane32(bv, sz)) >>> 0;
        else if (expr.op === "uabd") rv = (av >= bv ? av - bv : bv - av) >>> 0;
        vecWriteLaneU32(out, i, sz, rv);
      }
      return out;
    }
    case "vecAcross": {
      const a = evalArm64VecExpr(state, tmps, expr.a);
      if (a === null) return null;
      const total = expr.q === 1 ? 16 : 8;
      const lanes = total >>> expr.size;
      if (expr.op === "addv") {
        let sum = 0;
        for (let i = 0; i < lanes; i++) sum = (sum + vecReadLaneU32(a, i, expr.size)) >>> 0;
        vecWriteLaneU32(out, 0, expr.size, sum);
        return out;
      }
      if (expr.op === "saddlv" || expr.op === "uaddlv") {
        const signed = expr.op === "saddlv";
        if (expr.size === 2) {
          let sum = u64Zero();
          for (let i = 0; i < lanes; i++) {
            const lv = vecReadLaneU32(a, i, 2);
            const hi = signed && (lv & 0x80000000) !== 0 ? 0xffffffff : 0;
            sum = addU64(sum, { lo: lv, hi });
          }
          vecWriteLaneU64(out, 0, sum);
          return out;
        }
        let sum = 0;
        for (let i = 0; i < lanes; i++) {
          const lv = vecReadLaneU32(a, i, expr.size);
          sum = (sum + (signed ? signExtLane32(lv, expr.size) : lv)) | 0;
        }
        vecWriteLaneU32(out, 0, (expr.size + 1) as 1 | 2, sum >>> 0);
        return out;
      }
      const isMin = expr.op === "sminv" || expr.op === "uminv";
      const isSigned = expr.op === "smaxv" || expr.op === "sminv";
      let best = vecReadLaneU32(a, 0, expr.size);
      let bestS = signExtLane32(best, expr.size);
      for (let i = 1; i < lanes; i++) {
        const cur = vecReadLaneU32(a, i, expr.size);
        if (isSigned) {
          const cs = signExtLane32(cur, expr.size);
          if (isMin ? cs < bestS : cs > bestS) { best = cur; bestS = cs; }
        } else {
          if (isMin ? cur < best : cur > best) best = cur;
        }
      }
      vecWriteLaneU32(out, 0, expr.size, best);
      return out;
    }
    case "vecCmp": {
      const a = evalArm64VecExpr(state, tmps, expr.a);
      const b = expr.b !== undefined ? evalArm64VecExpr(state, tmps, expr.b) : null;
      if (a === null) return null;
      const total = expr.q === 1 ? 16 : 8;
      if (expr.size === 3) {
        const lanes = expr.q === 1 ? 2 : 1;
        for (let i = 0; i < lanes; i++) {
          const av = vecReadLaneU64(a, i);
          const bv = b !== null ? vecReadLaneU64(b, i) : u64Zero();
          let cond = false;
          if (expr.op === "cmeq") cond = av.lo === bv.lo && av.hi === bv.hi;
          else if (expr.op === "cmtst") cond = ((av.lo & bv.lo) | (av.hi & bv.hi)) !== 0;
          else if (expr.op === "cmgt") cond = u64CmpSigned(av, bv) > 0;
          else if (expr.op === "cmge") cond = u64CmpSigned(av, bv) >= 0;
          else if (expr.op === "cmlt") cond = u64CmpSigned(av, bv) < 0;
          else if (expr.op === "cmle") cond = u64CmpSigned(av, bv) <= 0;
          else if (expr.op === "cmhi") cond = u64CmpUnsigned(av, bv) > 0;
          else if (expr.op === "cmhs") cond = u64CmpUnsigned(av, bv) >= 0;
          vecWriteLaneU64(out, i, cond ? { lo: 0xffffffff, hi: 0xffffffff } : u64Zero());
        }
        return out;
      }
      const sz = expr.size;
      const lanes = total >>> sz;
      for (let i = 0; i < lanes; i++) {
        const av = vecReadLaneU32(a, i, sz);
        const bv = b !== null ? vecReadLaneU32(b, i, sz) : 0;
        let cond = false;
        if (expr.op === "cmeq") cond = av === bv;
        else if (expr.op === "cmtst") cond = (av & bv) !== 0;
        else if (expr.op === "cmgt") cond = signExtLane32(av, sz) > signExtLane32(bv, sz);
        else if (expr.op === "cmge") cond = signExtLane32(av, sz) >= signExtLane32(bv, sz);
        else if (expr.op === "cmlt") cond = signExtLane32(av, sz) < signExtLane32(bv, sz);
        else if (expr.op === "cmle") cond = signExtLane32(av, sz) <= signExtLane32(bv, sz);
        else if (expr.op === "cmhi") cond = av > bv;
        else if (expr.op === "cmhs") cond = av >= bv;
        vecWriteLaneU32(out, i, sz, cond ? 0xffffffff : 0);
      }
      return out;
    }
    case "vecDupGpr": {
      const src = evalArm64Expr(state, tmps, expr.src);
      if (src === null) return null;
      const total = expr.q === 1 ? 16 : 8;
      if (expr.size === 3) {
        const lanes = expr.q === 1 ? 2 : 1;
        for (let i = 0; i < lanes; i++) vecWriteLaneU64(out, i, src);
        return out;
      }
      const lanes = total >>> expr.size;
      for (let i = 0; i < lanes; i++) vecWriteLaneU32(out, i, expr.size, src.lo);
      return out;
    }
    case "vecDupElem": {
      const src = evalArm64VecExpr(state, tmps, expr.src);
      if (src === null) return null;
      const total = expr.q === 1 ? 16 : 8;
      const elemBytes = 1 << expr.size;
      const srcOff = expr.srcIdx * elemBytes;
      for (let i = 0; i < total; i += elemBytes) {
        for (let b = 0; b < elemBytes; b++) out[i + b] = src[srcOff + b] as number;
      }
      return out;
    }
    case "vecInsGpr": {
      const dst = evalArm64VecExpr(state, tmps, expr.dst);
      const src = evalArm64Expr(state, tmps, expr.src);
      if (dst === null || src === null) return null;
      out.set(dst);
      if (expr.size === 3) vecWriteLaneU64(out, expr.dstIdx, src);
      else vecWriteLaneU32(out, expr.dstIdx, expr.size, src.lo);
      return out;
    }
    case "vecInsElem": {
      const dst = evalArm64VecExpr(state, tmps, expr.dst);
      const src = evalArm64VecExpr(state, tmps, expr.src);
      if (dst === null || src === null) return null;
      out.set(dst);
      const elemBytes = 1 << expr.size;
      for (let b = 0; b < elemBytes; b++) {
        out[expr.dstIdx * elemBytes + b] = src[expr.srcIdx * elemBytes + b] as number;
      }
      return out;
    }
    case "vecPerm": {
      const a = evalArm64VecExpr(state, tmps, expr.a);
      const b = evalArm64VecExpr(state, tmps, expr.b);
      if (a === null || b === null) return null;
      const total = expr.q === 1 ? 16 : 8;
      const elemBytes = 1 << expr.size;
      const lanes = total >>> expr.size;
      const half = lanes >>> 1;
      const copyElem = (src: Vec128, sIdx: number, dIdx: number): void => {
        for (let k = 0; k < elemBytes; k++) out[dIdx * elemBytes + k] = src[sIdx * elemBytes + k] as number;
      };
      if (expr.op === "uzp1" || expr.op === "uzp2") {
        const part = expr.op === "uzp2" ? 1 : 0;
        for (let i = 0; i < half; i++) {
          copyElem(a, i * 2 + part, i);
          copyElem(b, i * 2 + part, half + i);
        }
      } else if (expr.op === "zip1" || expr.op === "zip2") {
        const base = expr.op === "zip2" ? half : 0;
        for (let i = 0; i < half; i++) {
          copyElem(a, base + i, i * 2);
          copyElem(b, base + i, i * 2 + 1);
        }
      } else {
        const part = expr.op === "trn2" ? 1 : 0;
        for (let i = 0; i < half; i++) {
          copyElem(a, i * 2 + part, i * 2);
          copyElem(b, i * 2 + part, i * 2 + 1);
        }
      }
      return out;
    }
    case "vecExt": {
      const a = evalArm64VecExpr(state, tmps, expr.a);
      const b = evalArm64VecExpr(state, tmps, expr.b);
      if (a === null || b === null) return null;
      const total = expr.q === 1 ? 16 : 8;
      for (let i = 0; i < total; i++) {
        const p = expr.imm4 + i;
        out[i] = p < total ? (a[p] as number) : (b[p - total] as number);
      }
      return out;
    }
    case "vecTbl": {
      const idxVec = evalArm64VecExpr(state, tmps, expr.idx);
      const fb = expr.fallback !== undefined ? evalArm64VecExpr(state, tmps, expr.fallback) : null;
      if (idxVec === null) return null;
      const table = new Uint8Array(expr.len * 16);
      for (let t = 0; t < expr.len; t++) {
        const tv = vecFromReg(state, (expr.baseReg + t) & 31);
        table.set(tv, t * 16);
      }
      const total = expr.q === 1 ? 16 : 8;
      for (let i = 0; i < total; i++) {
        const idx = idxVec[i] as number;
        out[i] = idx < expr.len * 16 ? (table[idx] as number) : fb !== null ? (fb[i] as number) : 0;
      }
      return out;
    }
    case "vecRev": {
      const a = evalArm64VecExpr(state, tmps, expr.a);
      if (a === null) return null;
      const total = expr.q === 1 ? 16 : 8;
      const containerBytes = expr.op === "rev64" ? 8 : expr.op === "rev32" ? 4 : 2;
      const elemBytes = 1 << expr.size;
      const perBlk = containerBytes / elemBytes;
      for (let blk = 0; blk < total; blk += containerBytes) {
        for (let i = 0; i < perBlk; i++) {
          const src = blk + (perBlk - 1 - i) * elemBytes;
          const dst = blk + i * elemBytes;
          for (let k = 0; k < elemBytes; k++) out[dst + k] = a[src + k] as number;
        }
      }
      return out;
    }
    case "vecShiftImm": {
      const a = evalArm64VecExpr(state, tmps, expr.a);
      const dst = expr.dst !== undefined ? evalArm64VecExpr(state, tmps, expr.dst) : null;
      if (a === null) return null;
      const total = expr.q === 1 ? 16 : 8;
      const sh = expr.shift;
      if (expr.size === 3) {
        const lanes = expr.q === 1 ? 2 : 1;
        for (let i = 0; i < lanes; i++) {
          const av = vecReadLaneU64(a, i);
          const dv = dst !== null ? vecReadLaneU64(dst, i) : u64Zero();
          let rv = u64Zero();
          if (expr.op === "shl") rv = u64Shl(av, sh);
          else if (expr.op === "sshr") rv = u64Shr(av, sh, true);
          else if (expr.op === "ushr") rv = u64Shr(av, sh, false);
          else if (expr.op === "ssra") rv = addU64(dv, u64Shr(av, sh, true));
          else if (expr.op === "usra") rv = addU64(dv, u64Shr(av, sh, false));
          else if (expr.op === "sli") {
            const shifted = u64Shl(av, sh);
            const keepMask = sh === 0 ? u64Zero() : subU64(u64Shl({ lo: 1, hi: 0 }, sh), { lo: 1, hi: 0 });
            rv = { lo: ((dv.lo & keepMask.lo) | shifted.lo) >>> 0, hi: ((dv.hi & keepMask.hi) | shifted.hi) >>> 0 };
          } else {
            // sri
            const shifted = u64Shr(av, sh, false);
            const insMask = sh >= 64 ? u64Zero() : u64Shr({ lo: 0xffffffff, hi: 0xffffffff }, sh, false);
            rv = { lo: ((dv.lo & ~insMask.lo) | shifted.lo) >>> 0, hi: ((dv.hi & ~insMask.hi) | shifted.hi) >>> 0 };
          }
          vecWriteLaneU64(out, i, rv);
        }
        return out;
      }
      const sz = expr.size;
      const elemBits = 8 << sz;
      const laneMask = sz === 0 ? 0xff : sz === 1 ? 0xffff : 0xffffffff;
      const lanes = total >>> sz;
      for (let i = 0; i < lanes; i++) {
        const av = vecReadLaneU32(a, i, sz);
        const dv = dst !== null ? vecReadLaneU32(dst, i, sz) : 0;
        let rv = 0;
        if (expr.op === "shl") rv = (av << sh) >>> 0;
        else if (expr.op === "ushr") rv = sh >= elemBits ? 0 : (av >>> sh);
        else if (expr.op === "sshr") rv = sh >= elemBits ? (signExtLane32(av, sz) < 0 ? 0xffffffff : 0) : ((signExtLane32(av, sz) >> sh) >>> 0);
        else if (expr.op === "usra") rv = (dv + (sh >= elemBits ? 0 : (av >>> sh))) >>> 0;
        else if (expr.op === "ssra") {
          const s = sh >= elemBits ? (signExtLane32(av, sz) < 0 ? -1 : 0) : (signExtLane32(av, sz) >> sh);
          rv = (dv + s) >>> 0;
        } else if (expr.op === "sli") {
          const keep = sh === 0 ? 0 : (((1 << sh) - 1) >>> 0);
          rv = ((dv & keep) | (av << sh)) >>> 0;
        } else {
          // sri
          const insMask = sh >= elemBits ? 0 : (laneMask >>> sh);
          const keep = (~insMask) & laneMask;
          const shifted = sh >= elemBits ? 0 : (av >>> sh);
          rv = ((dv & keep) | shifted) >>> 0;
        }
        vecWriteLaneU32(out, i, sz, rv);
      }
      return out;
    }
    case "vecNarrow": {
      const a = evalArm64VecExpr(state, tmps, expr.a);
      const dst = expr.dst !== undefined ? evalArm64VecExpr(state, tmps, expr.dst) : null;
      if (a === null) return null;
      if (expr.q === 1 && dst !== null) out.set(dst);
      const dstElemBytes = 1 << expr.dstSize;
      const nLanes = 8 / dstElemBytes;
      const dstBase = expr.q === 1 ? 8 : 0;
      const sh = expr.op === "shrn" ? expr.shift : 0;
      for (let i = 0; i < nLanes; i++) {
        let narrowed = 0;
        if (expr.dstSize === 2) {
          const s64 = vecReadLaneU64(a, i);
          narrowed = u64Shr(s64, sh, false).lo;
        } else {
          const sv = vecReadLaneU32(a, i, (expr.dstSize + 1) as 1 | 2);
          narrowed = (sv >>> sh) >>> 0;
        }
        for (let b = 0; b < dstElemBytes; b++) {
          out[dstBase + i * dstElemBytes + b] = (narrowed >>> (b * 8)) & 0xff;
        }
      }
      return out;
    }
    case "vecWidenShift": {
      const a = evalArm64VecExpr(state, tmps, expr.a);
      if (a === null) return null;
      const srcElemBytes = 1 << expr.srcSize;
      const nLanes = 8 / srcElemBytes;
      const baseLane = expr.q === 1 ? nLanes : 0;
      const sh = expr.shift;
      if (expr.srcSize === 2) {
        for (let i = 0; i < nLanes; i++) {
          const av = vecReadLaneU32(a, baseLane + i, 2);
          if (expr.op === "shll") {
            vecWriteLaneU64(out, i, { lo: 0, hi: av });
          } else {
            const hi = expr.op === "sshll" && (av & 0x80000000) !== 0 ? 0xffffffff : 0;
            vecWriteLaneU64(out, i, u64Shl({ lo: av, hi }, sh));
          }
        }
        return out;
      }
      const dstSize = (expr.srcSize + 1) as 1 | 2;
      for (let i = 0; i < nLanes; i++) {
        const raw = vecReadLaneU32(a, baseLane + i, expr.srcSize);
        const ext = expr.op === "sshll" ? signExtLane32(raw, expr.srcSize) : raw;
        vecWriteLaneU32(out, i, dstSize, (ext << sh) >>> 0);
      }
      return out;
    }
    case "vecWidenAdd": {
      const a = evalArm64VecExpr(state, tmps, expr.a);
      const b = evalArm64VecExpr(state, tmps, expr.b);
      if (a === null || b === null) return null;
      const signed = expr.op === "saddl" || expr.op === "saddw";
      const wideA = expr.op === "saddw" || expr.op === "uaddw";
      const srcElemBytes = 1 << expr.srcSize;
      const nLanes = 8 / srcElemBytes;
      const baseLane = expr.q === 1 ? nLanes : 0;
      if (expr.srcSize === 2) {
        for (let i = 0; i < nLanes; i++) {
          let a64: U64Word;
          if (wideA) {
            a64 = vecReadLaneU64(a, i);
          } else {
            const al = vecReadLaneU32(a, baseLane + i, 2);
            a64 = { lo: al, hi: signed && (al & 0x80000000) !== 0 ? 0xffffffff : 0 };
          }
          const bl = vecReadLaneU32(b, baseLane + i, 2);
          const b64: U64Word = { lo: bl, hi: signed && (bl & 0x80000000) !== 0 ? 0xffffffff : 0 };
          vecWriteLaneU64(out, i, addU64(a64, b64));
        }
        return out;
      }
      const dstSize = (expr.srcSize + 1) as 1 | 2;
      for (let i = 0; i < nLanes; i++) {
        const va = wideA
          ? vecReadLaneU32(a, i, dstSize)
          : signed
            ? signExtLane32(vecReadLaneU32(a, baseLane + i, expr.srcSize), expr.srcSize)
            : vecReadLaneU32(a, baseLane + i, expr.srcSize);
        const rawB = vecReadLaneU32(b, baseLane + i, expr.srcSize);
        const vb = signed ? signExtLane32(rawB, expr.srcSize) : rawB;
        vecWriteLaneU32(out, i, dstSize, (va + vb) >>> 0);
      }
      return out;
    }
    case "vecWidenMul": {
      const a = evalArm64VecExpr(state, tmps, expr.a);
      const b = evalArm64VecExpr(state, tmps, expr.b);
      const acc = expr.acc !== undefined ? evalArm64VecExpr(state, tmps, expr.acc) : null;
      if (a === null || b === null) return null;
      if ((expr.op === "smlal" || expr.op === "umlal" || expr.op === "smlsl" || expr.op === "umlsl") && acc === null) {
        return null;
      }
      const signed = expr.op === "smull" || expr.op === "smlal" || expr.op === "smlsl";
      const isAdd = expr.op === "smlal" || expr.op === "umlal";
      const isSub = expr.op === "smlsl" || expr.op === "umlsl";
      const srcElemBytes = 1 << expr.srcSize;
      const nLanes = 8 / srcElemBytes;
      const baseLane = expr.q === 1 ? nLanes : 0;
      if (expr.srcSize === 2) {
        for (let i = 0; i < nLanes; i++) {
          const al = vecReadLaneU32(a, baseLane + i, 2);
          const bl = vecReadLaneU32(b, baseLane + i, 2);
          const a64: U64Word = { lo: al, hi: signed && (al & 0x80000000) !== 0 ? 0xffffffff : 0 };
          const b64: U64Word = { lo: bl, hi: signed && (bl & 0x80000000) !== 0 ? 0xffffffff : 0 };
          let res = mulU64(a64, b64);
          if (isAdd || isSub) {
            const d64 = vecReadLaneU64(acc as Vec128, i);
            res = isAdd ? addU64(d64, res) : subU64(d64, res);
          }
          vecWriteLaneU64(out, i, res);
        }
        return out;
      }
      const dstSize = (expr.srcSize + 1) as 1 | 2;
      for (let i = 0; i < nLanes; i++) {
        const rawA = vecReadLaneU32(a, baseLane + i, expr.srcSize);
        const rawB = vecReadLaneU32(b, baseLane + i, expr.srcSize);
        const va = signed ? signExtLane32(rawA, expr.srcSize) : rawA;
        const vb = signed ? signExtLane32(rawB, expr.srcSize) : rawB;
        let res = Math.imul(va, vb) >>> 0;
        if (isAdd || isSub) {
          const vd = vecReadLaneU32(acc as Vec128, i, dstSize);
          res = isAdd ? ((vd + res) >>> 0) : ((vd - res) >>> 0);
        }
        vecWriteLaneU32(out, i, dstSize, res);
      }
      return out;
    }
    case "vecDot": {
      const acc = evalArm64VecExpr(state, tmps, expr.acc);
      const a = evalArm64VecExpr(state, tmps, expr.a);
      const b = evalArm64VecExpr(state, tmps, expr.b);
      if (acc === null || a === null || b === null) return null;
      const lanes = expr.q === 1 ? 4 : 2;
      for (let i = 0; i < lanes; i++) {
        let sum = vecReadLaneU32(acc, i, 2);
        for (let k = 0; k < 4; k++) {
          const rawA = vecReadLaneU32(a, i * 4 + k, 0);
          const rawB = vecReadLaneU32(b, i * 4 + k, 0);
          const va = expr.signed ? signExtLane32(rawA, 0) : rawA;
          const vb = expr.signed ? signExtLane32(rawB, 0) : rawB;
          sum = (sum + Math.imul(va, vb)) >>> 0;
        }
        vecWriteLaneU32(out, i, 2, sum);
      }
      return out;
    }
  }
}

function evalArm64Expr(state: Arm64ConcreteState, tmps: Map<number, U64Word>, expr: Arm64Expr): U64Word | null {
  switch (expr.kind) {
    case "const":
      return maskW(expr.value, expr.width);
    case "reg":
      return readArm64RegPlace(state, expr.place);
    case "tmp":
      return tmps.get(expr.id) ?? null;
    case "load": {
      const ea = evalArm64Addr(state, expr.addr);
      if (ea === null) return null;
      return loadArm64Mem(state, ea, expr.width, expr.signed, expr.resultWidth);
    }
    case "vecExtractGpr": {
      const src = evalArm64VecExpr(state, tmps, expr.src);
      if (src === null) return null;
      if (expr.size === 3) {
        return maskW(vecReadLaneU64(src, expr.idx), expr.width);
      }
      const raw = vecReadLaneU32(src, expr.idx, expr.size);
      if (!expr.signed) return maskW({ lo: raw, hi: 0 }, expr.width);
      return signExtendBits({ lo: raw, hi: 0 }, (8 << expr.size) as 8 | 16 | 32, expr.width);
    }
    case "pcAddr": {
      const base = expr.pageAlign ? (expr.pcOffset & ~4095) : expr.pcOffset;
      return addU64(u64FromSignedInt(base), u64FromSignedInt(expr.disp));
    }
    case "unop": {
      const x = evalArm64Expr(state, tmps, expr.x);
      if (x === null) return null;
      switch (expr.op) {
        case "not": return notW(x, expr.width);
        case "neg": return maskW(subU64(u64Zero(), x), expr.width);
        case "clz": return clzW(x, expr.width);
        case "cls": return clsW(x, expr.width);
        case "rbit":
          return expr.width === 32
            ? { lo: rbit32Num(x.lo), hi: 0 }
            : { lo: rbit32Num(x.hi), hi: rbit32Num(x.lo) };
        case "rev":
          return expr.width === 32
            ? { lo: bswap32Num(x.lo), hi: 0 }
            : { lo: bswap32Num(x.hi), hi: bswap32Num(x.lo) };
        case "rev32":
          return { lo: bswap32Num(x.lo), hi: bswap32Num(x.hi) };
        case "rev16":
          return expr.width === 32
            ? { lo: rev16Num(x.lo), hi: 0 }
            : { lo: rev16Num(x.lo), hi: rev16Num(x.hi) };
      }
      return null;
    }
    case "binop": {
      const a = evalArm64Expr(state, tmps, expr.a);
      const b = evalArm64Expr(state, tmps, expr.b);
      if (a === null || b === null) return null;
      const cin = state.flags.c ? 1 : 0;
      switch (expr.op) {
        case "add": return maskW(addU64(a, b), expr.width);
        case "sub": return maskW(subU64(a, b), expr.width);
        case "adc": return addWithCarryW(a, b, cin, expr.width).res;
        case "sbc": return addWithCarryW(a, notW(b, expr.width), cin, expr.width).res;
        case "and": return maskW({ lo: (a.lo & b.lo) >>> 0, hi: (a.hi & b.hi) >>> 0 }, expr.width);
        case "bic": return maskW({ lo: (a.lo & ~b.lo) >>> 0, hi: (a.hi & ~b.hi) >>> 0 }, expr.width);
        case "orr": return maskW({ lo: (a.lo | b.lo) >>> 0, hi: (a.hi | b.hi) >>> 0 }, expr.width);
        case "orn": return maskW({ lo: (a.lo | ~b.lo) >>> 0, hi: (a.hi | ~b.hi) >>> 0 }, expr.width);
        case "eor": return maskW({ lo: (a.lo ^ b.lo) >>> 0, hi: (a.hi ^ b.hi) >>> 0 }, expr.width);
        case "eon": return maskW({ lo: (a.lo ^ ~b.lo) >>> 0, hi: (a.hi ^ ~b.hi) >>> 0 }, expr.width);
        case "lsl": return lslW(a, b.lo, expr.width);
        case "lsr": return lsrW(a, b.lo, expr.width);
        case "asr": return asrW(a, b.lo, expr.width);
        case "ror": return rorW(a, b.lo, expr.width);
        case "mul": return maskW(mulU64(a, b), expr.width);
        case "udiv": return udivW(a, b, expr.width);
        case "sdiv": return sdivW(a, b, expr.width);
        case "umulh": return umulhU64(a, b);
        case "smulh": return smulhU64(a, b);
      }
      return null;
    }
    case "madd": {
      const m1 = evalArm64Expr(state, tmps, expr.mul1);
      const m2 = evalArm64Expr(state, tmps, expr.mul2);
      const acc = evalArm64Expr(state, tmps, expr.acc);
      if (m1 === null || m2 === null || acc === null) return null;
      const prod = mulU64(m1, m2);
      return maskW(expr.negate ? subU64(acc, prod) : addU64(acc, prod), expr.width);
    }
    case "mulLong": {
      const m1 = evalArm64Expr(state, tmps, expr.mul1);
      const m2 = evalArm64Expr(state, tmps, expr.mul2);
      const acc = evalArm64Expr(state, tmps, expr.acc);
      if (m1 === null || m2 === null || acc === null) return null;
      const e1 = expr.signed ? signExtendBits(m1, 32, 64) : { lo: m1.lo >>> 0, hi: 0 };
      const e2 = expr.signed ? signExtendBits(m2, 32, 64) : { lo: m2.lo >>> 0, hi: 0 };
      const prod = mulU64(e1, e2);
      return expr.negate ? subU64(acc, prod) : addU64(acc, prod);
    }
    case "shiftMod": {
      const x = evalArm64Expr(state, tmps, expr.x);
      return x === null ? null : shiftByKind(x, expr.shift, expr.amount, expr.width);
    }
    case "extMod": {
      const x = evalArm64Expr(state, tmps, expr.x);
      return x === null ? null : applyExtendKind(x, expr.extend, expr.amount, expr.width);
    }
    case "zext": {
      const x = evalArm64Expr(state, tmps, expr.x);
      if (x === null) return null;
      const mask = expr.fromWidth === 8 ? 0xff : expr.fromWidth === 16 ? 0xffff : 0xffffffff;
      return { lo: (x.lo & mask) >>> 0, hi: 0 };
    }
    case "sext": {
      const x = evalArm64Expr(state, tmps, expr.x);
      return x === null ? null : signExtendBits(x, expr.fromWidth, expr.toWidth);
    }
    case "bitfield": {
      const s = evalArm64Expr(state, tmps, expr.src);
      const d = evalArm64Expr(state, tmps, expr.dst);
      return s === null || d === null ? null : evalBitfield(expr.op, expr.width, expr.immr, expr.imms, s, d);
    }
    case "extr": {
      const hi = evalArm64Expr(state, tmps, expr.hi);
      const lo = evalArm64Expr(state, tmps, expr.lo);
      if (hi === null || lo === null) return null;
      if (expr.lsb === 0) return maskW(lo, expr.width);
      const p1 = lsrW(lo, expr.lsb, expr.width);
      const p2 = lslW(hi, expr.width - expr.lsb, expr.width);
      return maskW({ lo: (p1.lo | p2.lo) >>> 0, hi: (p1.hi | p2.hi) >>> 0 }, expr.width);
    }
    case "movk": {
      const old = evalArm64Expr(state, tmps, expr.old);
      if (old === null) return null;
      let lo = old.lo >>> 0;
      let hi = expr.width === 64 ? (old.hi >>> 0) : 0;
      if (expr.shift < 32) {
        const mask = (~(0xffff << expr.shift)) >>> 0;
        lo = ((lo & mask) | ((expr.imm16 & 0xffff) << expr.shift)) >>> 0;
      } else {
        const sh = expr.shift - 32;
        const mask = (~(0xffff << sh)) >>> 0;
        hi = ((hi & mask) | ((expr.imm16 & 0xffff) << sh)) >>> 0;
      }
      return { lo, hi };
    }
    case "csel": {
      if (evalArm64Condition(expr.cc, state.flags)) {
        const t = evalArm64Expr(state, tmps, expr.ifTrue);
        return t === null ? null : maskW(t, expr.width);
      }
      const f = evalArm64Expr(state, tmps, expr.ifFalse);
      if (f === null) return null;
      if (expr.op === "csel") return maskW(f, expr.width);
      if (expr.op === "csinc") return maskW(addU64(f, u64FromLoHi(1, 0)), expr.width);
      if (expr.op === "csinv") return notW(f, expr.width);
      return maskW(subU64(u64Zero(), f), expr.width);
    }
  }
}

function applyArm64Flags(state: Arm64ConcreteState, tmps: Map<number, U64Word>, spec: Arm64FlagSpec): boolean {
  if (spec.kind === "none") return true;
  if (spec.kind === "logic") {
    const r = evalArm64Expr(state, tmps, spec.result);
    if (r === null) return false;
    state.flags = { n: signBitW(r, spec.width), z: isZeroW(r, spec.width), c: false, v: false };
    return true;
  }
  if (spec.kind === "ccmp") {
    if (!evalArm64Condition(spec.cc, state.flags)) {
      state.flags = {
        n: ((spec.nzcvImm >>> 3) & 1) !== 0,
        z: ((spec.nzcvImm >>> 2) & 1) !== 0,
        c: ((spec.nzcvImm >>> 1) & 1) !== 0,
        v: (spec.nzcvImm & 1) !== 0,
      };
      return true;
    }
    const l = evalArm64Expr(state, tmps, spec.lhs);
    const r = evalArm64Expr(state, tmps, spec.rhs);
    if (l === null || r === null) return false;
    const out =
      spec.op === "ccmn"
        ? addWithCarryW(l, r, 0, spec.width)
        : addWithCarryW(l, notW(r, spec.width), 1, spec.width);
    state.flags = { n: out.n, z: out.z, c: out.c, v: out.v };
    return true;
  }
  const l = evalArm64Expr(state, tmps, spec.lhs);
  const r = evalArm64Expr(state, tmps, spec.rhs);
  if (l === null || r === null) return false;
  const cin = state.flags.c ? 1 : 0;
  const out =
    spec.kind === "add"
      ? addWithCarryW(l, r, 0, spec.width)
      : spec.kind === "sub"
        ? addWithCarryW(l, notW(r, spec.width), 1, spec.width)
        : spec.kind === "adc"
          ? addWithCarryW(l, r, cin, spec.width)
          : addWithCarryW(l, notW(r, spec.width), cin, spec.width);
  state.flags = { n: out.n, z: out.z, c: out.c, v: out.v };
  return true;
}

/**
 * Evaluates a single lifted AArch64 instruction on concrete state.
 * Fails closed with `ir-havoc-refused` on any `havoc`-tier instruction.
 */
export function evalArm64Ir(lifted: LiftedArm64Insn, state: Arm64ConcreteState): Arm64EvalStepResult {
  const tierCheck = requireArm64TierForConsumer(lifted, "eval");
  if (!tierCheck.ok) return tierCheck;

  const next = cloneArm64ConcreteState(state);
  const tmps = new Map<number, U64Word>();
  let nextPc = lifted.offset + lifted.length;

  for (let i = 0; i < lifted.stmts.length; i++) {
    const stmt = lifted.stmts[i] as Arm64Stmt;
    switch (stmt.kind) {
      case "let": {
        const v = evalArm64Expr(next, tmps, stmt.expr);
        if (v === null) return { ok: false, code: "ir-eval-fault", message: `failed to eval tmp${String(stmt.id)} at offset ${String(lifted.offset)}` };
        tmps.set(stmt.id, maskW(v, stmt.width));
        break;
      }
      case "writeReg": {
        const v = evalArm64Expr(next, tmps, stmt.value);
        if (v === null || !writeArm64RegPlace(next, stmt.place, v)) {
          return { ok: false, code: "ir-eval-fault", message: `failed to write ${stmt.place.reg} at offset ${String(lifted.offset)}` };
        }
        break;
      }
      case "store": {
        const ea = evalArm64Addr(next, stmt.addr);
        const v = evalArm64Expr(next, tmps, stmt.value);
        if (ea === null || v === null || !storeArm64Mem(next, ea, stmt.width, v)) {
          return { ok: false, code: "ir-eval-fault", message: `out-of-bounds store (${String(stmt.width)}B) at offset ${String(lifted.offset)}` };
        }
        break;
      }
      case "writeVec": {
        const vec = evalArm64VecExpr(next, tmps, stmt.value);
        if (vec === null) {
          return { ok: false, code: "ir-eval-fault", message: `failed to eval writeVec v${String(stmt.reg)} at offset ${String(lifted.offset)}` };
        }
        writeVecToReg(next, stmt.reg, vec);
        break;
      }
      case "storeVec": {
        const off = evalArm64VecMemOffset(next, stmt.addr, stmt.bytes, stmt.requiredAlign);
        const vec = evalArm64VecExpr(next, tmps, stmt.value);
        if (off === null || vec === null) {
          return { ok: false, code: "ir-eval-fault", message: `out-of-bounds storeVec (${String(stmt.bytes)}B) at offset ${String(lifted.offset)}` };
        }
        for (let b = 0; b < stmt.bytes; b++) next.mem[off + b] = vec[b] as number;
        break;
      }
      case "loadVecMulti": {
        const total = stmt.nregs * stmt.bytesPerReg;
        const off = evalArm64VecMemOffset(next, stmt.addr, total, stmt.requiredAlign);
        if (off === null) {
          return { ok: false, code: "ir-eval-fault", message: `out-of-bounds loadVecMulti (${String(total)}B) at offset ${String(lifted.offset)}` };
        }
        for (let r = 0; r < stmt.nregs; r++) {
          const vec = new Uint8Array(16);
          for (let b = 0; b < stmt.bytesPerReg; b++) vec[b] = next.mem[off + r * stmt.bytesPerReg + b] as number;
          writeVecToReg(next, (stmt.baseReg + r) & 31, vec);
        }
        break;
      }
      case "storeVecMulti": {
        const total = stmt.nregs * stmt.bytesPerReg;
        const off = evalArm64VecMemOffset(next, stmt.addr, total, stmt.requiredAlign);
        if (off === null) {
          return { ok: false, code: "ir-eval-fault", message: `out-of-bounds storeVecMulti (${String(total)}B) at offset ${String(lifted.offset)}` };
        }
        for (let r = 0; r < stmt.nregs; r++) {
          const vec = vecFromReg(next, (stmt.baseReg + r) & 31);
          for (let b = 0; b < stmt.bytesPerReg; b++) next.mem[off + r * stmt.bytesPerReg + b] = vec[b] as number;
        }
        break;
      }
      case "setFlags": {
        if (!applyArm64Flags(next, tmps, stmt.spec)) {
          return { ok: false, code: "ir-eval-fault", message: `failed to update flags at offset ${String(lifted.offset)}` };
        }
        break;
      }
      case "branch":
        nextPc = stmt.target;
        break;
      case "branchIndirect": {
        const targetWord = readArm64RegPlace(next, stmt.reg);
        if (targetWord === null) {
          return { ok: false, code: "ir-eval-fault", message: `failed to read branch target at offset ${String(lifted.offset)}` };
        }
        nextPc = targetWord.hi * 4294967296 + targetWord.lo;
        break;
      }
      case "branchCond":
        nextPc = evalArm64Condition(stmt.cc, next.flags) ? stmt.target : stmt.fallthrough;
        break;
      case "branchZero": {
        const v = readArm64RegPlace(next, stmt.reg);
        if (v === null) return { ok: false, code: "ir-eval-fault", message: `bad reg ${stmt.reg.reg} in cbz/cbnz` };
        const zero = isZeroW(v, stmt.width);
        nextPc = (stmt.nonZero ? !zero : zero) ? stmt.target : stmt.fallthrough;
        break;
      }
      case "branchBit": {
        const v = readArm64RegPlace(next, stmt.reg);
        if (v === null) return { ok: false, code: "ir-eval-fault", message: `bad reg ${stmt.reg.reg} in tbz/tbnz` };
        const bitVal = stmt.bit < 32 ? ((v.lo >>> stmt.bit) & 1) : ((v.hi >>> (stmt.bit - 32)) & 1);
        nextPc = (stmt.nonZero ? bitVal !== 0 : bitVal === 0) ? stmt.target : stmt.fallthrough;
        break;
      }
      case "call":
        next.regs[30] = u64FromSignedInt(stmt.returnOffset);
        nextPc = stmt.target;
        break;
      case "ret": {
        const tgt = readArm64RegPlace(next, stmt.reg);
        next.retTarget = tgt;
        next.halted = true;
        break;
      }
      case "nop":
        break;
      case "touch":
      case "havocReg":
      case "havocMem":
      case "havocFlags":
      case "sideEffect":
        return { ok: false, code: "ir-havoc-refused", message: `eval refuses havoc statement ${stmt.kind}` };
    }
  }

  next.pc = nextPc;
  return { ok: true, state: next };
}

/** Executes a lifted AArch64 routine from `state.pc` until `ret` or `maxSteps`. */
export function evalArm64Program(
  lifted: readonly LiftedArm64Insn[],
  initial: Arm64ConcreteState,
  maxSteps: number = 10000,
): Arm64EvalStepResult & { steps?: number } {
  const byOffset = new Map<number, LiftedArm64Insn>();
  for (let i = 0; i < lifted.length; i++) {
    const insn = lifted[i] as LiftedArm64Insn;
    byOffset.set(insn.offset, insn);
  }
  let cur = cloneArm64ConcreteState(initial);
  for (let step = 0; step < maxSteps; step++) {
    if (cur.halted) return { ok: true, state: cur, steps: step };
    const insn = byOffset.get(cur.pc);
    if (insn === undefined) {
      return { ok: false, code: "ir-eval-fault", message: `pc ${String(cur.pc)} does not match any lifted instruction offset` };
    }
    const stepped = evalArm64Ir(insn, cur);
    if (!stepped.ok) return stepped;
    cur = stepped.state;
  }
  if (cur.halted) return { ok: true, state: cur, steps: maxSteps };
  return { ok: false, code: "ir-step-limit", message: `concrete arm64 IR evaluation exceeded ${String(maxSteps)} steps` };
}
