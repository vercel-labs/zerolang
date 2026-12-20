/**
 * Concrete bit-accurate evaluator for the two-tier x86-64 IR (`src/verify/ir-x64.ts`).
 *
 * Refuses `havoc`-tier instructions fail-closed (`code: "ir-havoc-refused"`), matching the
 * soundness contract: static verifiers accept `havoc`, while concrete evaluation, SMT
 * proving, and emulation refuse it.
 *
 * Uses pure 32-bit unsigned lo/hi arithmetic (`U64Word`) with zero `BigInt` so Node 24
 * and `scriptc --strict` produce identical results.
 */
import type { RegisterWidth, SubRegKind } from "../arch/insn.ts";
import { gprIndex } from "./isa-profile.ts";
import {
  requireTierForConsumer,
  u64FromLoHi,
  u64FromSignedInt,
  u64MaskWidth,
  u64Zero,
  type IrAddr,
  type IrExpr,
  type IrFlagSpec,
  type IrRegPlace,
  type IrStmt,
  type LiftedInsn,
  type U64Word,
} from "./ir-x64.ts";

export type X64Flags = {
  cf: boolean;
  zf: boolean;
  sf: boolean;
  of: boolean;
  pf: boolean;
  df: boolean;
};

export type X64ConcreteState = {
  /** 16 64-bit GPRs in canonical order (`rax`..`r15`). */
  regs: U64Word[];
  flags: X64Flags;
  /** Flat linear memory window mapped at `[memBase, memBase + mem.length)`. */
  mem: Uint8Array;
  memBase: U64Word;
  /** Instruction byte offset (`rip` relative to code base 0). */
  rip: number;
  /** True once `ret` executes. */
  halted: boolean;
  /** Concrete target address when `jmp_indirect` executes. */
  indirectTarget: U64Word | null;
};

export type EvalStepResult =
  | { ok: true; state: X64ConcreteState }
  | { ok: false; code: "ir-havoc-refused" | "ir-eval-fault" | "ir-step-limit"; message: string };

export function createConcreteState(
  memBytes: number = 4096,
  memBase: U64Word = u64FromLoHi(0x10000, 0),
): X64ConcreteState {
  const regs: U64Word[] = [];
  for (let i = 0; i < 16; i++) regs.push(u64Zero());
  // Default `rsp` to top of the linear memory window (aligned down to 16 bytes).
  const rspOffset = Math.max(0, (memBytes - 16) & ~15);
  regs[gprIndex("rsp")] = addU64(memBase, u64FromLoHi(rspOffset, 0));
  return {
    regs,
    flags: { cf: false, zf: false, sf: false, of: false, pf: false, df: false },
    mem: new Uint8Array(memBytes),
    memBase: { lo: memBase.lo >>> 0, hi: memBase.hi >>> 0 },
    rip: 0,
    halted: false,
    indirectTarget: null,
  };
}

export function cloneConcreteState(s: X64ConcreteState): X64ConcreteState {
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
    rip: s.rip,
    halted: s.halted,
    indirectTarget: s.indirectTarget !== null ? { lo: s.indirectTarget.lo, hi: s.indirectTarget.hi } : null,
  };
}

export function addU64(a: U64Word, b: U64Word): U64Word {
  const loSum = (a.lo >>> 0) + (b.lo >>> 0);
  const lo = loSum >>> 0;
  const carry = loSum >= 4294967296 ? 1 : 0;
  const hi = ((a.hi >>> 0) + (b.hi >>> 0) + carry) >>> 0;
  return { lo, hi };
}

export function subU64(a: U64Word, b: U64Word): U64Word {
  const aLo = a.lo >>> 0;
  const bLo = b.lo >>> 0;
  const borrow = aLo < bLo ? 1 : 0;
  const lo = (aLo - bLo) >>> 0;
  const hi = ((a.hi >>> 0) - (b.hi >>> 0) - borrow) >>> 0;
  return { lo, hi };
}

/** Exact 64-bit low half of `a * b` using 16-bit limbs (zero BigInt, zero float64 precision loss). */
export function mulU64(a: U64Word, b: U64Word): U64Word {
  const a0 = a.lo & 0xffff;
  const a1 = (a.lo >>> 16) & 0xffff;
  const a2 = a.hi & 0xffff;
  const a3 = (a.hi >>> 16) & 0xffff;
  const b0 = b.lo & 0xffff;
  const b1 = (b.lo >>> 16) & 0xffff;
  const b2 = b.hi & 0xffff;
  const b3 = (b.hi >>> 16) & 0xffff;

  // Use Math.floor(c / 65536) and c % 65536 rather than `>>> 16` / `& 0xffff`,
  // because limb sums like `a0*b2 + a1*b1 + a2*b0` can exceed 2^32 (up to ~1.7e10 < 2^53).
  const s0 = a0 * b0;
  const c0 = s0 % 65536;
  const s1 = Math.floor(s0 / 65536) + a0 * b1 + a1 * b0;
  const c1 = s1 % 65536;
  const s2 = Math.floor(s1 / 65536) + a0 * b2 + a1 * b1 + a2 * b0;
  const c2 = s2 % 65536;
  const s3 = Math.floor(s2 / 65536) + a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0;
  const c3 = s3 % 65536;

  const lo = (c0 | (c1 << 16)) >>> 0;
  const hi = (c2 | (c3 << 16)) >>> 0;
  return { lo, hi };
}

function parityEven8(v: number): boolean {
  let x = v & 0xff;
  x ^= x >>> 4;
  x ^= x >>> 2;
  x ^= x >>> 1;
  return (x & 1) === 0;
}

function signBit(v: U64Word, width: RegisterWidth): boolean {
  if (width === 8) return ((v.lo >>> 7) & 1) !== 0;
  if (width === 16) return ((v.lo >>> 15) & 1) !== 0;
  if (width === 32) return ((v.lo >>> 31) & 1) !== 0;
  return ((v.hi >>> 31) & 1) !== 0;
}

function isZeroWidth(v: U64Word, width: RegisterWidth): boolean {
  const m = u64MaskWidth(v, width);
  return m.lo === 0 && m.hi === 0;
}

function signExtend(v: U64Word, fromWidth: RegisterWidth, toWidth: RegisterWidth): U64Word {
  const masked = u64MaskWidth(v, fromWidth);
  if (!signBit(masked, fromWidth)) {
    return u64MaskWidth(masked, toWidth);
  }
  let lo = masked.lo;
  let hi = masked.hi;
  if (fromWidth === 8) {
    lo = (lo | 0xffffff00) >>> 0;
    hi = 0xffffffff;
  } else if (fromWidth === 16) {
    lo = (lo | 0xffff0000) >>> 0;
    hi = 0xffffffff;
  } else if (fromWidth === 32) {
    hi = 0xffffffff;
  }
  return u64MaskWidth({ lo, hi }, toWidth);
}

function shlWidth(v: U64Word, count: number, width: RegisterWidth): U64Word {
  const c = width === 64 ? count & 63 : count & 31;
  if (c === 0) return u64MaskWidth(v, width);
  if (width < 64) {
    if (c >= width) return u64Zero();
    return u64MaskWidth({ lo: (v.lo << c) >>> 0, hi: 0 }, width);
  }
  if (c >= 32) {
    return { lo: 0, hi: (v.lo << (c - 32)) >>> 0 };
  }
  const hi = ((v.hi << c) | (v.lo >>> (32 - c))) >>> 0;
  const lo = (v.lo << c) >>> 0;
  return { lo, hi };
}

function shrWidth(v: U64Word, count: number, width: RegisterWidth): U64Word {
  const c = width === 64 ? count & 63 : count & 31;
  const m = u64MaskWidth(v, width);
  if (c === 0) return m;
  if (width < 64) {
    if (c >= width) return u64Zero();
    return { lo: m.lo >>> c, hi: 0 };
  }
  if (c >= 32) {
    return { lo: m.hi >>> (c - 32), hi: 0 };
  }
  const lo = ((m.lo >>> c) | (m.hi << (32 - c))) >>> 0;
  const hi = m.hi >>> c;
  return { lo, hi };
}

function sarWidth(v: U64Word, count: number, width: RegisterWidth): U64Word {
  const c = width === 64 ? count & 63 : count & 31;
  const neg = signBit(v, width);
  if (c === 0) return u64MaskWidth(v, width);
  if (width < 64) {
    const ext = signExtend(v, width, 32);
    const shifted = c >= 32 ? (neg ? 0xffffffff : 0) : ((ext.lo | 0) >> c) >>> 0;
    return u64MaskWidth({ lo: shifted, hi: 0 }, width);
  }
  if (c >= 32) {
    const lo = ((v.hi | 0) >> (c - 32)) >>> 0;
    const hi = neg ? 0xffffffff : 0;
    return { lo, hi };
  }
  const lo = ((v.lo >>> c) | (v.hi << (32 - c))) >>> 0;
  const hi = ((v.hi | 0) >> c) >>> 0;
  return { lo, hi };
}

function rolWidth(v: U64Word, count: number, width: RegisterWidth): U64Word {
  const c = (width === 64 ? count & 63 : count & 31) % width;
  const m = u64MaskWidth(v, width);
  if (c === 0) return m;
  const left = shlWidth(m, c, width);
  const right = shrWidth(m, width - c, width);
  return u64MaskWidth({ lo: (left.lo | right.lo) >>> 0, hi: (left.hi | right.hi) >>> 0 }, width);
}

function rorWidth(v: U64Word, count: number, width: RegisterWidth): U64Word {
  const c = (width === 64 ? count & 63 : count & 31) % width;
  const m = u64MaskWidth(v, width);
  if (c === 0) return m;
  const right = shrWidth(m, c, width);
  const left = shlWidth(m, width - c, width);
  return u64MaskWidth({ lo: (left.lo | right.lo) >>> 0, hi: (left.hi | right.hi) >>> 0 }, width);
}

function bswap32(x: number): number {
  return (((x & 0xff) << 24) | ((x & 0xff00) << 8) | ((x >>> 8) & 0xff00) | ((x >>> 24) & 0xff)) >>> 0;
}

function bswapWidth(v: U64Word, width: RegisterWidth): U64Word {
  if (width === 32) return { lo: bswap32(v.lo), hi: 0 };
  if (width === 64) return { lo: bswap32(v.hi), hi: bswap32(v.lo) };
  return u64MaskWidth(v, width);
}

export function evalCondition(cc: string, f: X64Flags): boolean {
  switch (cc) {
    case "o": return f.of;
    case "no": return !f.of;
    case "b":
    case "c":
    case "nae": return f.cf;
    case "ae":
    case "nb":
    case "nc": return !f.cf;
    case "e":
    case "z": return f.zf;
    case "ne":
    case "nz": return !f.zf;
    case "be":
    case "na": return f.cf || f.zf;
    case "a":
    case "nbe": return !f.cf && !f.zf;
    case "s": return f.sf;
    case "ns": return !f.sf;
    case "p":
    case "pe": return f.pf;
    case "np":
    case "po": return !f.pf;
    case "l":
    case "nge": return f.sf !== f.of;
    case "ge":
    case "nl": return f.sf === f.of;
    case "le":
    case "ng": return f.zf || f.sf !== f.of;
    case "g":
    case "nle": return !f.zf && f.sf === f.of;
    default: return false;
  }
}

export function readRegPlace(state: X64ConcreteState, place: IrRegPlace): U64Word | null {
  const idx = gprIndex(place.reg);
  if (idx < 0 || idx >= state.regs.length) return null;
  const full = state.regs[idx] as U64Word;
  const sub: SubRegKind = place.sub ?? "full64";
  if (sub === "full64") return { lo: full.lo >>> 0, hi: full.hi >>> 0 };
  if (sub === "low32") return { lo: full.lo >>> 0, hi: 0 };
  if (sub === "low16") return { lo: full.lo & 0xffff, hi: 0 };
  if (sub === "low8") return { lo: full.lo & 0xff, hi: 0 };
  return { lo: (full.lo >>> 8) & 0xff, hi: 0 };
}

export function writeRegPlace(state: X64ConcreteState, place: IrRegPlace, value: U64Word): boolean {
  const idx = gprIndex(place.reg);
  if (idx < 0 || idx >= state.regs.length) return false;
  const old = state.regs[idx] as U64Word;
  const sub: SubRegKind = place.sub ?? "full64";
  if (sub === "full64") {
    state.regs[idx] = { lo: value.lo >>> 0, hi: value.hi >>> 0 };
    return true;
  }
  if (sub === "low32") {
    // Architectural x86-64 rule: 32-bit GPR writes zero-extend to 64 bits.
    state.regs[idx] = { lo: value.lo >>> 0, hi: 0 };
    return true;
  }
  if (sub === "low16") {
    state.regs[idx] = { lo: ((old.lo & 0xffff0000) | (value.lo & 0xffff)) >>> 0, hi: old.hi >>> 0 };
    return true;
  }
  if (sub === "low8") {
    state.regs[idx] = { lo: ((old.lo & 0xffffff00) | (value.lo & 0xff)) >>> 0, hi: old.hi >>> 0 };
    return true;
  }
  // high8 (`ah`, `ch`, `dh`, `bh`): replaces bits [15:8], preserves bits [63:16] and [7:0].
  state.regs[idx] = { lo: ((old.lo & 0xffff00ff) | ((value.lo & 0xff) << 8)) >>> 0, hi: old.hi >>> 0 };
  return true;
}

function evalAddr(state: X64ConcreteState, addr: IrAddr): U64Word | null {
  if (addr.ripRelative) {
    return addU64(u64FromSignedInt(addr.nextOffset), u64FromSignedInt(addr.disp));
  }
  let acc = u64FromSignedInt(addr.disp);
  if (addr.base !== null) {
    const bIdx = gprIndex(addr.base);
    if (bIdx < 0) return null;
    acc = addU64(acc, state.regs[bIdx] as U64Word);
  }
  if (addr.index !== null) {
    const iIdx = gprIndex(addr.index);
    if (iIdx < 0) return null;
    const scaled = mulU64(state.regs[iIdx] as U64Word, u64FromLoHi(addr.scale, 0));
    acc = addU64(acc, scaled);
  }
  return acc;
}

function memOffsetInWindow(state: X64ConcreteState, effAddr: U64Word, width: number): number | null {
  const diff = subU64(effAddr, state.memBase);
  if (diff.hi !== 0) return null;
  const off = diff.lo >>> 0;
  if (off + width > state.mem.length) return null;
  return off;
}

function loadMemWord(state: X64ConcreteState, effAddr: U64Word, width: number): U64Word | null {
  if (width !== 1 && width !== 2 && width !== 4 && width !== 8) return null;
  const off = memOffsetInWindow(state, effAddr, width);
  if (off === null) return null;
  let lo = 0;
  let hi = 0;
  const loBytes = width < 4 ? width : 4;
  for (let i = 0; i < loBytes; i++) {
    lo = (lo | ((state.mem[off + i] as number) << (i * 8))) >>> 0;
  }
  if (width === 8) {
    for (let i = 0; i < 4; i++) {
      hi = (hi | ((state.mem[off + 4 + i] as number) << (i * 8))) >>> 0;
    }
  }
  return { lo, hi };
}

function storeMemWord(state: X64ConcreteState, effAddr: U64Word, width: number, val: U64Word): boolean {
  if (width !== 1 && width !== 2 && width !== 4 && width !== 8) return false;
  const off = memOffsetInWindow(state, effAddr, width);
  if (off === null) return false;
  const loBytes = width < 4 ? width : 4;
  for (let i = 0; i < loBytes; i++) {
    state.mem[off + i] = (val.lo >>> (i * 8)) & 0xff;
  }
  if (width === 8) {
    for (let i = 0; i < 4; i++) {
      state.mem[off + 4 + i] = (val.hi >>> (i * 8)) & 0xff;
    }
  }
  return true;
}

function evalExpr(state: X64ConcreteState, tmps: Map<number, U64Word>, expr: IrExpr): U64Word | null {
  switch (expr.kind) {
    case "const":
      return u64MaskWidth(expr.value, expr.width);
    case "reg":
      return readRegPlace(state, expr.place);
    case "tmp":
      return tmps.get(expr.id) ?? null;
    case "load": {
      const ea = evalAddr(state, expr.addr);
      if (ea === null) return null;
      return loadMemWord(state, ea, expr.width);
    }
    case "lea": {
      const ea = evalAddr(state, expr.addr);
      if (ea === null) return null;
      return u64MaskWidth(ea, expr.width);
    }
    case "unop": {
      const x = evalExpr(state, tmps, expr.x);
      if (x === null) return null;
      if (expr.op === "not") return u64MaskWidth({ lo: (~x.lo) >>> 0, hi: (~x.hi) >>> 0 }, expr.width);
      if (expr.op === "neg") return u64MaskWidth(subU64(u64Zero(), x), expr.width);
      return bswapWidth(x, expr.width);
    }
    case "binop": {
      const a = evalExpr(state, tmps, expr.a);
      const b = evalExpr(state, tmps, expr.b);
      if (a === null || b === null) return null;
      switch (expr.op) {
        case "add": return u64MaskWidth(addU64(a, b), expr.width);
        case "sub": return u64MaskWidth(subU64(a, b), expr.width);
        case "and": return u64MaskWidth({ lo: (a.lo & b.lo) >>> 0, hi: (a.hi & b.hi) >>> 0 }, expr.width);
        case "or": return u64MaskWidth({ lo: (a.lo | b.lo) >>> 0, hi: (a.hi | b.hi) >>> 0 }, expr.width);
        case "xor": return u64MaskWidth({ lo: (a.lo ^ b.lo) >>> 0, hi: (a.hi ^ b.hi) >>> 0 }, expr.width);
        case "shl": return shlWidth(a, b.lo, expr.width);
        case "shr": return shrWidth(a, b.lo, expr.width);
        case "sar": return sarWidth(a, b.lo, expr.width);
        case "rol": return rolWidth(a, b.lo, expr.width);
        case "ror": return rorWidth(a, b.lo, expr.width);
        case "imul": return u64MaskWidth(mulU64(a, b), expr.width);
      }
      return null;
    }
    case "zext": {
      const x = evalExpr(state, tmps, expr.x);
      if (x === null) return null;
      return u64MaskWidth(u64MaskWidth(x, expr.fromWidth), expr.toWidth);
    }
    case "sext": {
      const x = evalExpr(state, tmps, expr.x);
      if (x === null) return null;
      return signExtend(x, expr.fromWidth, expr.toWidth);
    }
    case "cond":
      return u64FromLoHi(evalCondition(expr.cc, state.flags) ? 1 : 0, 0);
    case "select": {
      const chosen = evalCondition(expr.cc, state.flags) ? expr.ifTrue : expr.ifFalse;
      const v = evalExpr(state, tmps, chosen);
      return v === null ? null : u64MaskWidth(v, expr.width);
    }
  }
}

function unsignedLess(a: U64Word, b: U64Word, width: RegisterWidth): boolean {
  const ma = u64MaskWidth(a, width);
  const mb = u64MaskWidth(b, width);
  if (ma.hi !== mb.hi) return (ma.hi >>> 0) < (mb.hi >>> 0);
  return (ma.lo >>> 0) < (mb.lo >>> 0);
}

function applyFlags(state: X64ConcreteState, tmps: Map<number, U64Word>, spec: IrFlagSpec): boolean {
  if (spec.kind === "none") return true;
  if (spec.kind === "setFlag") {
    if (spec.flag === "cf") state.flags.cf = spec.value;
    else state.flags.df = spec.value;
    return true;
  }
  if (spec.kind === "cmp") {
    const l = evalExpr(state, tmps, spec.lhs);
    const r = evalExpr(state, tmps, spec.rhs);
    if (l === null || r === null) return false;
    const res = u64MaskWidth(subU64(l, r), spec.width);
    const sL = signBit(l, spec.width);
    const sR = signBit(r, spec.width);
    const sRes = signBit(res, spec.width);
    state.flags.cf = unsignedLess(l, r, spec.width);
    state.flags.zf = isZeroWidth(res, spec.width);
    state.flags.sf = sRes;
    state.flags.of = sL !== sR && sRes !== sL;
    state.flags.pf = parityEven8(res.lo);
    return true;
  }
  if (spec.kind === "test") {
    const l = evalExpr(state, tmps, spec.lhs);
    const r = evalExpr(state, tmps, spec.rhs);
    if (l === null || r === null) return false;
    const res = u64MaskWidth({ lo: (l.lo & r.lo) >>> 0, hi: (l.hi & r.hi) >>> 0 }, spec.width);
    state.flags.cf = false;
    state.flags.of = false;
    state.flags.zf = isZeroWidth(res, spec.width);
    state.flags.sf = signBit(res, spec.width);
    state.flags.pf = parityEven8(res.lo);
    return true;
  }
  if (spec.kind === "alu") {
    const l = evalExpr(state, tmps, spec.lhs);
    const r = evalExpr(state, tmps, spec.rhs);
    const res = evalExpr(state, tmps, spec.result);
    if (l === null || r === null || res === null) return false;
    const mRes = u64MaskWidth(res, spec.width);
    const sL = signBit(l, spec.width);
    const sR = signBit(r, spec.width);
    const sRes = signBit(mRes, spec.width);
    if (spec.op === "add") {
      state.flags.cf = unsignedLess(mRes, l, spec.width);
      state.flags.of = sL === sR && sRes !== sL;
    } else if (spec.op === "sub") {
      state.flags.cf = unsignedLess(l, r, spec.width);
      state.flags.of = sL !== sR && sRes !== sL;
    } else if (spec.op === "neg") {
      state.flags.cf = !isZeroWidth(r, spec.width);
      state.flags.of = sR && sRes;
    } else {
      state.flags.cf = false;
      state.flags.of = false;
    }
    state.flags.zf = isZeroWidth(mRes, spec.width);
    state.flags.sf = sRes;
    state.flags.pf = parityEven8(mRes.lo);
    return true;
  }
  if (spec.kind === "incdec") {
    const before = evalExpr(state, tmps, spec.before);
    const res = evalExpr(state, tmps, spec.result);
    if (before === null || res === null) return false;
    const mRes = u64MaskWidth(res, spec.width);
    const sB = signBit(before, spec.width);
    const sR = signBit(mRes, spec.width);
    // `inc`/`dec` preserve CF on x86-64.
    state.flags.zf = isZeroWidth(mRes, spec.width);
    state.flags.sf = sR;
    state.flags.of = spec.op === "inc" ? (!sB && sR) : (sB && !sR);
    state.flags.pf = parityEven8(mRes.lo);
    return true;
  }
  if (spec.kind === "shift") {
    const before = evalExpr(state, tmps, spec.before);
    const countVal = evalExpr(state, tmps, spec.count);
    const res = evalExpr(state, tmps, spec.result);
    if (before === null || countVal === null || res === null) return false;
    const c = spec.width === 64 ? countVal.lo & 63 : countVal.lo & 31;
    if (c === 0) return true;
    const mRes = u64MaskWidth(res, spec.width);
    if (spec.op === "shl") {
      const lastOut = shrWidth(before, spec.width - c, spec.width);
      state.flags.cf = (lastOut.lo & 1) !== 0;
      if (c === 1) state.flags.of = signBit(mRes, spec.width) !== state.flags.cf;
      state.flags.zf = isZeroWidth(mRes, spec.width);
      state.flags.sf = signBit(mRes, spec.width);
      state.flags.pf = parityEven8(mRes.lo);
    } else if (spec.op === "shr" || spec.op === "sar") {
      // For `sar`, counts >= width still shift out copies of the original sign bit.
      const lastOut =
        spec.op === "sar"
          ? sarWidth(before, c - 1, spec.width)
          : shrWidth(before, c - 1, spec.width);
      state.flags.cf = (lastOut.lo & 1) !== 0;
      if (c === 1) state.flags.of = spec.op === "shr" ? signBit(before, spec.width) : false;
      state.flags.zf = isZeroWidth(mRes, spec.width);
      state.flags.sf = signBit(mRes, spec.width);
      state.flags.pf = parityEven8(mRes.lo);
    } else if (spec.op === "rol") {
      state.flags.cf = (mRes.lo & 1) !== 0;
      if (c === 1) state.flags.of = signBit(mRes, spec.width) !== state.flags.cf;
    } else {
      state.flags.cf = signBit(mRes, spec.width);
      if (c === 1) {
        const secondMsb = shrWidth(mRes, spec.width - 2, spec.width);
        state.flags.of = signBit(mRes, spec.width) !== ((secondMsb.lo & 1) !== 0);
      }
    }
    return true;
  }
  if (spec.kind === "imul") {
    const l = evalExpr(state, tmps, spec.lhs);
    const r = evalExpr(state, tmps, spec.rhs);
    const res = evalExpr(state, tmps, spec.result);
    if (l === null || r === null || res === null) return false;
    // Exact signed overflow test for widths 16/32 (and conservative exact-match check for 64).
    const mRes = u64MaskWidth(res, spec.width);
    let overflow = false;
    if (spec.width === 16 || spec.width === 32) {
      const sl = signExtend(l, spec.width, 64);
      const sr = signExtend(r, spec.width, 64);
      const prod64 = mulU64(sl, sr);
      const extRes = signExtend(mRes, spec.width, 64);
      overflow = prod64.lo !== extRes.lo || prod64.hi !== extRes.hi;
    } else {
      // Exact 64x64 signed overflow check via high 64-bit signed product:
      // split signed 64-bit operands into sign + unsigned magnitude.
      const negL = signBit(l, 64);
      const negR = signBit(r, 64);
      const magL = negL ? subU64(u64Zero(), l) : l;
      const magR = negR ? subU64(u64Zero(), r) : r;
      const a0 = magL.lo & 0xffff;
      const a1 = (magL.lo >>> 16) & 0xffff;
      const a2 = magL.hi & 0xffff;
      const a3 = (magL.hi >>> 16) & 0xffff;
      const b0 = magR.lo & 0xffff;
      const b1 = (magR.lo >>> 16) & 0xffff;
      const b2 = magR.hi & 0xffff;
      const b3 = (magR.hi >>> 16) & 0xffff;
      const s0 = a0 * b0;
      const p0 = s0 % 65536;
      const s1 = Math.floor(s0 / 65536) + a0 * b1 + a1 * b0;
      const p1 = s1 % 65536;
      const s2 = Math.floor(s1 / 65536) + a0 * b2 + a1 * b1 + a2 * b0;
      const p2 = s2 % 65536;
      const s3 = Math.floor(s2 / 65536) + a0 * b3 + a1 * b2 + a2 * b1 + a3 * b0;
      const p3 = s3 % 65536;
      const s4 = Math.floor(s3 / 65536) + a1 * b3 + a2 * b2 + a3 * b1;
      const p4 = s4 % 65536;
      const s5 = Math.floor(s4 / 65536) + a2 * b3 + a3 * b2;
      const p5 = s5 % 65536;
      const s6 = Math.floor(s5 / 65536) + a3 * b3;
      const p6 = s6 % 65536;
      const p7 = Math.floor(s6 / 65536);
      const hiNonZero = (p4 | p5 | p6 | p7) !== 0;
      const loNeg = (p3 & 0x8000) !== 0;
      const negProd = negL !== negR;
      const isMinI64 = negProd && p3 === 0x8000 && p2 === 0 && p1 === 0 && p0 === 0 && !hiNonZero;
      overflow = hiNonZero || (loNeg && !isMinI64);
    }
    state.flags.cf = overflow;
    state.flags.of = overflow;
    return true;
  }
  return false;
}

/**
 * Evaluates a single lifted x86-64 instruction on concrete state.
 * Fails closed with `ir-havoc-refused` on any `havoc`-tier instruction.
 */
export function evalX64Ir(lifted: LiftedInsn, state: X64ConcreteState): EvalStepResult {
  const tierCheck = requireTierForConsumer(lifted, "eval");
  if (!tierCheck.ok) return tierCheck;

  const next = cloneConcreteState(state);
  const tmps = new Map<number, U64Word>();
  let nextRip = lifted.offset + lifted.length;
  const rspIdx = gprIndex("rsp");

  for (let i = 0; i < lifted.stmts.length; i++) {
    const stmt = lifted.stmts[i] as IrStmt;
    switch (stmt.kind) {
      case "let": {
        const v = evalExpr(next, tmps, stmt.expr);
        if (v === null) return { ok: false, code: "ir-eval-fault", message: `failed to evaluate let tmp${String(stmt.id)} at offset ${String(lifted.offset)}` };
        tmps.set(stmt.id, u64MaskWidth(v, stmt.width));
        break;
      }
      case "writeReg": {
        const v = evalExpr(next, tmps, stmt.value);
        if (v === null || !writeRegPlace(next, stmt.place, v)) {
          return { ok: false, code: "ir-eval-fault", message: `failed to write register ${stmt.place.reg} at offset ${String(lifted.offset)}` };
        }
        break;
      }
      case "store": {
        const ea = evalAddr(next, stmt.addr);
        const v = evalExpr(next, tmps, stmt.value);
        if (ea === null || v === null || !storeMemWord(next, ea, stmt.width, v)) {
          return { ok: false, code: "ir-eval-fault", message: `out-of-bounds memory store (${String(stmt.width)} B) at offset ${String(lifted.offset)}` };
        }
        break;
      }
      case "setFlags": {
        if (!applyFlags(next, tmps, stmt.spec)) {
          return { ok: false, code: "ir-eval-fault", message: `failed to update flags at offset ${String(lifted.offset)}` };
        }
        break;
      }
      case "push": {
        const v = evalExpr(next, tmps, stmt.value);
        const newRsp = subU64(next.regs[rspIdx] as U64Word, u64FromLoHi(stmt.width, 0));
        if (v === null || !storeMemWord(next, newRsp, stmt.width, v)) {
          return { ok: false, code: "ir-eval-fault", message: `stack overflow on push at offset ${String(lifted.offset)}` };
        }
        next.regs[rspIdx] = newRsp;
        break;
      }
      case "pop": {
        const curRsp = next.regs[rspIdx] as U64Word;
        const loaded = loadMemWord(next, curRsp, stmt.width);
        if (loaded === null) {
          return { ok: false, code: "ir-eval-fault", message: `stack fault on pop at offset ${String(lifted.offset)}` };
        }
        // Architectural x86-64 rule: `rsp` increments before writing `dst`, so `pop rsp`
        // leaves `rsp` holding the popped stack value rather than `old_rsp + 8`.
        next.regs[rspIdx] = addU64(curRsp, u64FromLoHi(stmt.width, 0));
        if (!writeRegPlace(next, stmt.dst, loaded)) {
          return { ok: false, code: "ir-eval-fault", message: `stack fault on pop at offset ${String(lifted.offset)}` };
        }
        break;
      }
      case "branch":
        nextRip = stmt.target;
        break;
      case "branchIndirect": {
        const tgt = evalExpr(next, tmps, stmt.target);
        if (tgt === null) return { ok: false, code: "ir-eval-fault", message: `indirect branch fault at offset ${String(lifted.offset)}` };
        next.indirectTarget = tgt;
        nextRip = tgt.hi === 0 ? tgt.lo : -1;
        break;
      }
      case "jcc":
        nextRip = evalCondition(stmt.cc, next.flags) ? stmt.target : stmt.fallthrough;
        break;
      case "call": {
        const newRsp = subU64(next.regs[rspIdx] as U64Word, u64FromLoHi(8, 0));
        if (!storeMemWord(next, newRsp, 8, u64FromSignedInt(stmt.returnOffset))) {
          return { ok: false, code: "ir-eval-fault", message: `stack overflow on call at offset ${String(lifted.offset)}` };
        }
        next.regs[rspIdx] = newRsp;
        nextRip = stmt.target;
        break;
      }
      case "ret":
        next.halted = true;
        break;
      case "nop":
        break;
      case "touch":
      case "havocReg":
      case "havocMem":
      case "havocFlags":
      case "sideEffect":
        return { ok: false, code: "ir-havoc-refused", message: `eval refuses havoc statement ${stmt.kind} at offset ${String(lifted.offset)}` };
    }
  }

  next.rip = nextRip;
  return { ok: true, state: next };
}

/**
 * Executes a lifted x86-64 routine from `state.rip` until `ret` or `maxSteps`.
 * Refuses any reachable `havoc`-tier instruction fail-closed.
 */
export function evalX64Program(
  lifted: readonly LiftedInsn[],
  initial: X64ConcreteState,
  maxSteps: number = 10000,
): EvalStepResult & { steps?: number } {
  const byOffset = new Map<number, LiftedInsn>();
  for (let i = 0; i < lifted.length; i++) {
    const insn = lifted[i] as LiftedInsn;
    byOffset.set(insn.offset, insn);
  }
  let cur = cloneConcreteState(initial);
  for (let step = 0; step < maxSteps; step++) {
    if (cur.halted) return { ok: true, state: cur, steps: step };
    const insn = byOffset.get(cur.rip);
    if (insn === undefined) {
      return { ok: false, code: "ir-eval-fault", message: `rip ${String(cur.rip)} does not match any lifted instruction offset` };
    }
    const stepped = evalX64Ir(insn, cur);
    if (!stepped.ok) return stepped;
    cur = stepped.state;
  }
  if (cur.halted) return { ok: true, state: cur, steps: maxSteps };
  return { ok: false, code: "ir-step-limit", message: `concrete IR evaluation exceeded ${String(maxSteps)} steps` };
}
