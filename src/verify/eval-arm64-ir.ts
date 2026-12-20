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
  const mem = new Uint8Array(s.mem.length);
  mem.set(s.mem);
  return {
    regs,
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
    const shiftAmt = addr.scale === 1 ? 0 : addr.scale === 2 ? 1 : addr.scale === 4 ? 2 : 3;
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
      case "setFlags": {
        if (!applyArm64Flags(next, tmps, stmt.spec)) {
          return { ok: false, code: "ir-eval-fault", message: `failed to update flags at offset ${String(lifted.offset)}` };
        }
        break;
      }
      case "branch":
        nextPc = stmt.target;
        break;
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
