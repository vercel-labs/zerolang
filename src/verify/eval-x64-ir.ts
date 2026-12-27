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
  type IrMaskExpr,
  type IrMaskWidth,
  type IrRegPlace,
  type IrStmt,
  type IrVecExpr,
  type IrVecWidth,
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
  /** 16 256-bit vector registers (`ymm0`..`ymm15`), 8 × unsigned 32-bit LE words each (`16 * 8 = 128`). */
  ymm: Uint32Array;
  /** Optional 32 512-bit vector registers (`zmm0`..`zmm31`), 16 × unsigned 32-bit LE words each (`32 * 16 = 512`). */
  zmm?: Uint32Array;
  /** Optional 8 64-bit AVX-512 opmask registers (`k0`..`k7`). */
  k?: U64Word[];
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

function createZeroKregs(): U64Word[] {
  const k: U64Word[] = [];
  for (let i = 0; i < 8; i++) k.push(u64Zero());
  return k;
}

function ensureZmmAndK(s: X64ConcreteState): { zmm: Uint32Array; k: U64Word[] } {
  let zmm = s.zmm;
  if (zmm === undefined) {
    zmm = new Uint32Array(32 * 16);
    for (let r = 0; r < 16; r++) {
      for (let w = 0; w < 8; w++) zmm[r * 16 + w] = s.ymm[r * 8 + w] as number;
    }
    s.zmm = zmm;
  } else {
    // Callers that only mutated `ymm[0..127]` stay synchronized when `zmm` was previously untouched;
    // when callers directly populate `zmm`, they set both or pass `zmm`.
  }
  let k = s.k;
  if (k === undefined) {
    k = createZeroKregs();
    s.k = k;
  }
  return { zmm, k };
}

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
    ymm: new Uint32Array(16 * 8),
    zmm: new Uint32Array(32 * 16),
    k: createZeroKregs(),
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
  const ymm = new Uint32Array(16 * 8);
  ymm.set(s.ymm);
  const zmm = new Uint32Array(32 * 16);
  if (s.zmm !== undefined) {
    zmm.set(s.zmm);
    // Preserve low-256 writes from callers that only populated `s.ymm` without touching `s.zmm`.
    let zmmAnyNonZero = false;
    for (let i = 0; i < 512; i++) {
      if (s.zmm[i] !== 0) {
        zmmAnyNonZero = true;
        break;
      }
    }
    if (!zmmAnyNonZero) {
      for (let r = 0; r < 16; r++) {
        for (let w = 0; w < 8; w++) zmm[r * 16 + w] = ymm[r * 8 + w] as number;
      }
    }
  } else {
    for (let r = 0; r < 16; r++) {
      for (let w = 0; w < 8; w++) zmm[r * 16 + w] = ymm[r * 8 + w] as number;
    }
  }
  const k: U64Word[] = [];
  for (let i = 0; i < 8; i++) {
    const src = s.k !== undefined && i < s.k.length ? (s.k[i] as U64Word) : u64Zero();
    k.push({ lo: src.lo >>> 0, hi: src.hi >>> 0 });
  }
  const mem = new Uint8Array(s.mem.length);
  mem.set(s.mem);
  return {
    regs,
    ymm,
    zmm,
    k,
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
        case "adc": {
          const cin: U64Word = { lo: state.flags.cf ? 1 : 0, hi: 0 };
          return u64MaskWidth(addU64(addU64(a, b), cin), expr.width);
        }
        case "sbb": {
          const cin: U64Word = { lo: state.flags.cf ? 1 : 0, hi: 0 };
          return u64MaskWidth(subU64(subU64(a, b), cin), expr.width);
        }
        case "and": return u64MaskWidth({ lo: (a.lo & b.lo) >>> 0, hi: (a.hi & b.hi) >>> 0 }, expr.width);
        case "or": return u64MaskWidth({ lo: (a.lo | b.lo) >>> 0, hi: (a.hi | b.hi) >>> 0 }, expr.width);
        case "xor": return u64MaskWidth({ lo: (a.lo ^ b.lo) >>> 0, hi: (a.hi ^ b.hi) >>> 0 }, expr.width);
        case "bts":
        case "btr":
        case "btc": {
          const k = (b.lo >>> 0) & (expr.width - 1);
          const bitLo = k < 32 ? (1 << k) >>> 0 : 0;
          const bitHi = k >= 32 ? (1 << (k - 32)) >>> 0 : 0;
          if (expr.op === "bts") return u64MaskWidth({ lo: (a.lo | bitLo) >>> 0, hi: (a.hi | bitHi) >>> 0 }, expr.width);
          if (expr.op === "btr") return u64MaskWidth({ lo: (a.lo & ~bitLo) >>> 0, hi: (a.hi & ~bitHi) >>> 0 }, expr.width);
          return u64MaskWidth({ lo: (a.lo ^ bitLo) >>> 0, hi: (a.hi ^ bitHi) >>> 0 }, expr.width);
        }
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
    case "vecToGpr": {
      const vec = evalVecExpr(state, tmps, expr.vec);
      if (vec === null) return null;
      return expr.bits === 32 ? u64FromLoHi(vec[0]!, 0) : u64FromLoHi(vec[0]!, vec[1]!);
    }
    case "vecMovemask": {
      const vec = evalVecExpr(state, tmps, expr.vec);
      if (vec === null) return null;
      const bytes = expr.width === 256 ? 32 : 16;
      let mask = 0;
      for (let i = 0; i < bytes; i++) {
        const b = vecByte(vec, i);
        if ((b & 0x80) !== 0) mask = (mask | (1 << i)) >>> 0;
      }
      return u64FromLoHi(mask, 0);
    }
    case "maskToGpr": {
      const m = evalMaskExpr(state, tmps, expr.mask);
      if (m === null) return null;
      const masked = maskWordToBits(m, expr.bits);
      return u64MaskWidth(masked, expr.gprWidth);
    }
    case "bzhi": {
      const src = evalExpr(state, tmps, expr.src);
      const idx = evalExpr(state, tmps, expr.index);
      if (src === null || idx === null) return null;
      return evalBzhi(src, idx.lo & 0xff, expr.width);
    }
    case "popcnt": {
      const v = evalExpr(state, tmps, expr.x);
      if (v === null) return null;
      const pop32 = (u: number): number => {
        let x = u >>> 0;
        x = x - ((x >>> 1) & 0x55555555);
        x = (x & 0x33333333) + ((x >>> 2) & 0x33333333);
        return Math.imul((x + (x >>> 4)) & 0x0f0f0f0f, 0x01010101) >>> 24;
      };
      if (expr.width === 16) return u64FromLoHi(pop32(v.lo & 0xffff), 0);
      if (expr.width === 32) return u64FromLoHi(pop32(v.lo), 0);
      return u64FromLoHi(pop32(v.lo) + pop32(v.hi), 0);
    }
    case "crc32": {
      const acc = evalExpr(state, tmps, expr.acc);
      const src = evalExpr(state, tmps, expr.src);
      if (acc === null || src === null) return null;
      // IEEE CRC-32C (Castagnoli, reflected polynomial 0x82f63b78). Bits [63:32] are zeroed.
      let crc = acc.lo >>> 0;
      for (let i = 0; i < expr.srcWidth; i++) {
        const bit = i < 32 ? ((src.lo >>> i) & 1) : ((src.hi >>> (i - 32)) & 1);
        const lsb = (crc ^ bit) & 1;
        crc = ((crc >>> 1) ^ (lsb !== 0 ? 0x82f63b78 : 0)) >>> 0;
      }
      return u64FromLoHi(crc, 0);
    }
    case "bitscan": {
      const x = evalExpr(state, tmps, expr.x);
      const fb = evalExpr(state, tmps, expr.fallback);
      if (x === null || fb === null) return null;
      const mx = u64MaskWidth(x, expr.width);
      if (isZeroWidth(mx, expr.width)) {
        return expr.dir === "tzcnt" || expr.dir === "lzcnt"
          ? u64FromLoHi(expr.width, 0)
          : u64MaskWidth(fb, expr.width);
      }
      const idx =
        expr.dir === "bsf" || expr.dir === "tzcnt"
          ? bsfWidth(mx, expr.width)
          : expr.dir === "lzcnt"
            ? expr.width - 1 - bsrWidth(mx, expr.width)
            : bsrWidth(mx, expr.width);
      return u64FromLoHi(idx, 0);
    }
    case "bmiUnary": {
      const x = evalExpr(state, tmps, expr.x);
      if (x === null) return null;
      const mx = u64MaskWidth(x, expr.width);
      if (expr.op === "blsr") {
        const xm1 = u64MaskWidth(subU64(mx, u64FromLoHi(1, 0)), expr.width);
        return u64MaskWidth({ lo: (mx.lo & xm1.lo) >>> 0, hi: (mx.hi & xm1.hi) >>> 0 }, expr.width);
      }
      if (expr.op === "blsmsk") {
        const xm1 = u64MaskWidth(subU64(mx, u64FromLoHi(1, 0)), expr.width);
        return u64MaskWidth({ lo: (mx.lo ^ xm1.lo) >>> 0, hi: (mx.hi ^ xm1.hi) >>> 0 }, expr.width);
      }
      const negX = u64MaskWidth(subU64(u64Zero(), mx), expr.width);
      return u64MaskWidth({ lo: (mx.lo & negX.lo) >>> 0, hi: (mx.hi & negX.hi) >>> 0 }, expr.width);
    }
  }
}

function bsfWidth(x: U64Word, width: 16 | 32 | 64): number {
  for (let i = 0; i < width; i++) {
    const bit = i < 32 ? (x.lo >>> i) & 1 : (x.hi >>> (i - 32)) & 1;
    if (bit !== 0) return i;
  }
  return 0;
}

function bsrWidth(x: U64Word, width: 16 | 32 | 64): number {
  for (let i = width - 1; i >= 0; i--) {
    const bit = i < 32 ? (x.lo >>> i) & 1 : (x.hi >>> (i - 32)) & 1;
    if (bit !== 0) return i;
  }
  return 0;
}

function evalBzhi(src: U64Word, indexByte: number, width: 32 | 64): U64Word {
  const m = u64MaskWidth(src, width);
  if (indexByte >= width) return m;
  if (indexByte === 0) return u64Zero();
  if (width === 32) {
    const keep = ((1 << indexByte) - 1) >>> 0;
    return { lo: (m.lo & keep) >>> 0, hi: 0 };
  }
  if (indexByte < 32) {
    const keepLo = ((1 << indexByte) - 1) >>> 0;
    return { lo: (m.lo & keepLo) >>> 0, hi: 0 };
  }
  if (indexByte === 32) return { lo: m.lo >>> 0, hi: 0 };
  const keepHi = ((1 << (indexByte - 32)) - 1) >>> 0;
  return { lo: m.lo >>> 0, hi: (m.hi & keepHi) >>> 0 };
}

function maskBitOf(m: U64Word, i: number): boolean {
  if (i < 32) return ((m.lo >>> i) & 1) !== 0;
  if (i < 64) return ((m.hi >>> (i - 32)) & 1) !== 0;
  return false;
}

function maskWordToBits(m: U64Word, bits: IrMaskWidth): U64Word {
  if (bits === 8) return { lo: m.lo & 0xff, hi: 0 };
  if (bits === 16) return { lo: m.lo & 0xffff, hi: 0 };
  if (bits === 32) return { lo: m.lo >>> 0, hi: 0 };
  return { lo: m.lo >>> 0, hi: m.hi >>> 0 };
}

function maskAllOnes(bits: IrMaskWidth): U64Word {
  if (bits === 8) return { lo: 0xff, hi: 0 };
  if (bits === 16) return { lo: 0xffff, hi: 0 };
  if (bits === 32) return { lo: 0xffffffff, hi: 0 };
  return { lo: 0xffffffff, hi: 0xffffffff };
}

function vecWordCount(w: IrVecWidth): number {
  return w === 512 ? 16 : w === 256 ? 8 : 4;
}

function vecRegIndex(name: string): number {
  if (!name.startsWith("xmm") && !name.startsWith("ymm") && !name.startsWith("zmm")) return -1;
  const n = Number.parseInt(name.slice(3), 10);
  return Number.isInteger(n) && n >= 0 && n < 32 ? n : -1;
}

function vecByte(w: Uint32Array, idx: number): number {
  return ((w[idx >> 2]! >>> ((idx & 3) * 8)) & 0xff) >>> 0;
}

function setVecByte(w: Uint32Array, idx: number, val: number): void {
  const wi = idx >> 2;
  const sh = (idx & 3) * 8;
  w[wi] = ((w[wi]! & ~(0xff << sh)) | ((val & 0xff) << sh)) >>> 0;
}

function vecU16(w: Uint32Array, idx: number): number {
  return ((w[idx >> 1]! >>> ((idx & 1) * 16)) & 0xffff) >>> 0;
}

function setVecU16(w: Uint32Array, idx: number, val: number): void {
  const wi = idx >> 1;
  const sh = (idx & 1) * 16;
  w[wi] = ((w[wi]! & ~(0xffff << sh)) | ((val & 0xffff) << sh)) >>> 0;
}

function s8(b: number): number {
  return (b & 0x80) !== 0 ? (b & 0xff) - 256 : b & 0xff;
}

function s16(u: number): number {
  return (u & 0x8000) !== 0 ? (u & 0xffff) - 65536 : u & 0xffff;
}

function s32(u: number): number {
  return u | 0;
}

function mulU32xU32To64(a: number, b: number): U64Word {
  const a0 = a & 0xffff;
  const a1 = (a >>> 16) & 0xffff;
  const b0 = b & 0xffff;
  const b1 = (b >>> 16) & 0xffff;
  const p00 = a0 * b0;
  const p01 = a0 * b1;
  const p10 = a1 * b0;
  const p11 = a1 * b1;
  const mid = (p00 >>> 16) + (p01 & 0xffff) + (p10 & 0xffff);
  const lo = ((p00 & 0xffff) | ((mid & 0xffff) << 16)) >>> 0;
  const hi = (p11 + (p01 >>> 16) + (p10 >>> 16) + (mid >>> 16)) >>> 0;
  return { lo, hi };
}

function loadMemVec(
  state: X64ConcreteState,
  addr: U64Word,
  bytes: 1 | 4 | 8 | 16 | 32 | 64,
  maskReg?: number,
  elemBits?: 8 | 16 | 32 | 64,
  broadcastMaskBits?: number,
): Uint32Array | null {
  const out = new Uint32Array(16);
  if (maskReg !== undefined && maskReg >= 1 && maskReg <= 7) {
    const { k } = ensureZmmAndK(state);
    const mv = k[maskReg] as U64Word;
    if (broadcastMaskBits !== undefined) {
      const elemBytes = (elemBits ?? 8) / 8;
      const srcLanes = bytes / elemBytes;
      for (let lane = 0; lane < srcLanes; lane++) {
        let laneOn = false;
        for (let i = lane; i < broadcastMaskBits; i += srcLanes) {
          if (maskBitOf(mv, i)) {
            laneOn = true;
            break;
          }
        }
        if (!laneOn) continue;
        const laneAddr = addU64(addr, u64FromLoHi(lane * elemBytes, 0));
        const off = memOffsetInWindow(state, laneAddr, elemBytes);
        if (off === null) return null;
        for (let b = 0; b < elemBytes; b++) {
          setVecByte(out, lane * elemBytes + b, state.mem[off + b] as number);
        }
      }
      return out;
    }
    const elemBytes = (elemBits ?? 8) / 8;
    const nLanes = bytes / elemBytes;
    for (let lane = 0; lane < nLanes; lane++) {
      if (!maskBitOf(mv, lane)) continue;
      const laneAddr = addU64(addr, u64FromLoHi(lane * elemBytes, 0));
      const off = memOffsetInWindow(state, laneAddr, elemBytes);
      if (off === null) return null;
      for (let b = 0; b < elemBytes; b++) {
        setVecByte(out, lane * elemBytes + b, state.mem[off + b] as number);
      }
    }
    return out;
  }
  const off = memOffsetInWindow(state, addr, bytes);
  if (off === null) return null;
  for (let i = 0; i < bytes; i++) {
    setVecByte(out, i, state.mem[off + i] as number);
  }
  return out;
}

function storeMemVec(
  state: X64ConcreteState,
  addr: U64Word,
  bytes: 4 | 8 | 16 | 32 | 64,
  vec: Uint32Array,
  maskReg?: number,
  elemBits?: 8 | 16 | 32 | 64,
): boolean {
  if (maskReg !== undefined && maskReg >= 1 && maskReg <= 7) {
    const { k } = ensureZmmAndK(state);
    const mv = k[maskReg] as U64Word;
    const elemBytes = (elemBits ?? 8) / 8;
    const nLanes = bytes / elemBytes;
    // Validate all active lanes before mutating any memory byte (atomic fault semantics).
    for (let lane = 0; lane < nLanes; lane++) {
      if (!maskBitOf(mv, lane)) continue;
      const laneAddr = addU64(addr, u64FromLoHi(lane * elemBytes, 0));
      if (memOffsetInWindow(state, laneAddr, elemBytes) === null) return false;
    }
    for (let lane = 0; lane < nLanes; lane++) {
      if (!maskBitOf(mv, lane)) continue;
      const laneAddr = addU64(addr, u64FromLoHi(lane * elemBytes, 0));
      const off = memOffsetInWindow(state, laneAddr, elemBytes)!;
      for (let b = 0; b < elemBytes; b++) {
        state.mem[off + b] = vecByte(vec, lane * elemBytes + b);
      }
    }
    return true;
  }
  const off = memOffsetInWindow(state, addr, bytes);
  if (off === null) return false;
  for (let i = 0; i < bytes; i++) {
    state.mem[off + i] = vecByte(vec, i);
  }
  return true;
}

function evalVecShift(
  dir: "shl" | "shr" | "sar",
  laneBits: 16 | 32 | 64,
  words: number,
  a: Uint32Array,
  cntLo: number,
  cntHi: number,
): Uint32Array {
  const out = new Uint32Array(16);
  const sat = cntHi !== 0 || cntLo >= laneBits;
  const c = sat ? laneBits : cntLo;
  if (laneBits === 16) {
    const nLanes = words * 2;
    for (let i = 0; i < nLanes; i++) {
      const v = vecU16(a, i);
      let r = 0;
      if (dir === "shl") r = sat ? 0 : (v << c) & 0xffff;
      else if (dir === "shr") r = sat ? 0 : (v >>> c) & 0xffff;
      else r = sat ? (s16(v) < 0 ? 0xffff : 0) : (s16(v) >> c) & 0xffff;
      setVecU16(out, i, r);
    }
  } else if (laneBits === 32) {
    for (let i = 0; i < words; i++) {
      const v = a[i]! >>> 0;
      let r = 0;
      if (dir === "shl") r = sat ? 0 : (v << c) >>> 0;
      else if (dir === "shr") r = sat ? 0 : (v >>> c) >>> 0;
      else r = sat ? ((v & 0x80000000) !== 0 ? 0xffffffff : 0) : ((v | 0) >> c) >>> 0;
      out[i] = r;
    }
  } else {
    const nLanes = words >> 1;
    for (let i = 0; i < nLanes; i++) {
      const lo = a[i * 2]! >>> 0;
      const hi = a[i * 2 + 1]! >>> 0;
      let rLo = 0;
      let rHi = 0;
      if (!sat) {
        if (c === 0) {
          rLo = lo;
          rHi = hi;
        } else if (dir === "shl") {
          if (c < 32) {
            rLo = (lo << c) >>> 0;
            rHi = ((hi << c) | (lo >>> (32 - c))) >>> 0;
          } else {
            rLo = 0;
            rHi = (lo << (c - 32)) >>> 0;
          }
        } else {
          if (c < 32) {
            rLo = ((lo >>> c) | (hi << (32 - c))) >>> 0;
            rHi = (hi >>> c) >>> 0;
          } else {
            rLo = (hi >>> (c - 32)) >>> 0;
            rHi = 0;
          }
        }
      }
      out[i * 2] = rLo;
      out[i * 2 + 1] = rHi;
    }
  }
  return out;
}

function evalVecExpr(state: X64ConcreteState, tmps: Map<number, U64Word>, expr: IrVecExpr): Uint32Array | null {
  switch (expr.kind) {
    case "vecReg": {
      const idx = vecRegIndex(expr.reg);
      if (idx < 0) return null;
      const { zmm } = ensureZmmAndK(state);
      const out = new Uint32Array(16);
      const base = idx * 16;
      const words = vecWordCount(expr.width);
      for (let i = 0; i < words; i++) out[i] = zmm[base + i]!;
      return out;
    }
    case "vecLoad": {
      const ea = evalAddr(state, expr.addr);
      if (ea === null) return null;
      return loadMemVec(state, ea, expr.bytes, expr.maskReg, expr.elemBits, expr.broadcastMaskBits);
    }
    case "vecFromGpr": {
      const v = evalExpr(state, tmps, expr.expr);
      if (v === null) return null;
      const out = new Uint32Array(16);
      out[0] = v.lo >>> 0;
      if (expr.bits === 64) out[1] = v.hi >>> 0;
      return out;
    }
    case "vecImmOp": {
      const a = evalVecExpr(state, tmps, expr.a);
      if (a === null) return null;
      const words = vecWordCount(expr.width);
      const imm = expr.imm & 0xff;
      if (expr.op === "shl_imm") return evalVecShift("shl", expr.laneBits as 16 | 32 | 64, words, a, imm, 0);
      if (expr.op === "shr_imm") return evalVecShift("shr", expr.laneBits as 16 | 32 | 64, words, a, imm, 0);
      if (expr.op === "sar_imm") return evalVecShift("sar", expr.laneBits as 16 | 32 | 64, words, a, imm, 0);
      const out = new Uint32Array(16);
      if (expr.op === "shl_bytes" || expr.op === "shr_bytes") {
        const lanes = words / 4;
        for (let lane = 0; lane < lanes; lane++) {
          const byteBase = lane * 16;
          if (imm >= 16) continue;
          for (let i = 0; i < 16; i++) {
            const srcIdx = expr.op === "shl_bytes" ? i - imm : i + imm;
            if (srcIdx >= 0 && srcIdx < 16) {
              setVecByte(out, byteBase + i, vecByte(a, byteBase + srcIdx));
            }
          }
        }
        return out;
      }
      if (expr.op === "pshufd") {
        const lanes = words / 4;
        for (let lane = 0; lane < lanes; lane++) {
          const wBase = lane * 4;
          for (let i = 0; i < 4; i++) {
            const sel = (imm >>> (i * 2)) & 3;
            out[wBase + i] = a[wBase + sel]!;
          }
        }
        return out;
      }
      if (expr.op === "pshuflw") {
        const lanes = words / 4;
        for (let lane = 0; lane < lanes; lane++) {
          const uBase = lane * 8;
          for (let i = 0; i < 4; i++) {
            const sel = (imm >>> (i * 2)) & 3;
            setVecU16(out, uBase + i, vecU16(a, uBase + sel));
          }
          for (let i = 4; i < 8; i++) {
            setVecU16(out, uBase + i, vecU16(a, uBase + i));
          }
        }
        return out;
      }
      if (expr.op === "pshufhw") {
        const lanes = words / 4;
        for (let lane = 0; lane < lanes; lane++) {
          const uBase = lane * 8;
          for (let i = 0; i < 4; i++) {
            setVecU16(out, uBase + i, vecU16(a, uBase + i));
          }
          for (let i = 0; i < 4; i++) {
            const sel = (imm >>> (i * 2)) & 3;
            setVecU16(out, uBase + 4 + i, vecU16(a, uBase + 4 + sel));
          }
        }
        return out;
      }
      if (expr.op === "permq") {
        for (let i = 0; i < 4; i++) {
          const sel = (imm >>> (i * 2)) & 3;
          out[i * 2] = a[sel * 2]!;
          out[i * 2 + 1] = a[sel * 2 + 1]!;
        }
        return out;
      }
      return null;
    }
    case "vecBinImmOp": {
      const a = evalVecExpr(state, tmps, expr.a);
      const b = evalVecExpr(state, tmps, expr.b);
      if (a === null || b === null) return null;
      const out = new Uint32Array(8);
      const imm = expr.imm & 0xff;
      if (expr.op === "palignr") {
        const lanes128 = expr.width === 256 ? 2 : 1;
        for (let lane = 0; lane < lanes128; lane++) {
          const base = lane * 16;
          for (let i = 0; i < 16; i++) {
            const idx = i + imm;
            if (idx < 16) {
              setVecByte(out, base + i, vecByte(b, base + idx));
            } else if (idx < 32) {
              setVecByte(out, base + i, vecByte(a, base + (idx - 16)));
            }
          }
        }
        return out;
      }
      if (expr.op === "perm2i128") {
        const pickHalf = (sel: number, dstOff: number): void => {
          if ((sel & 8) !== 0) return;
          const src = (sel & 2) === 0 ? a : b;
          const srcOff = (sel & 1) === 0 ? 0 : 4;
          for (let i = 0; i < 4; i++) out[dstOff + i] = src[srcOff + i]!;
        };
        pickHalf(imm & 0x0f, 0);
        pickHalf((imm >>> 4) & 0x0f, 4);
        return out;
      }
      if (expr.op === "inserti128") {
        for (let i = 0; i < 8; i++) out[i] = a[i]!;
        const dstOff = (imm & 1) === 0 ? 0 : 4;
        for (let i = 0; i < 4; i++) out[dstOff + i] = b[i]!;
        return out;
      }
      return null;
    }
    case "vecBroadcast": {
      const a = evalVecExpr(state, tmps, expr.a);
      if (a === null) return null;
      const words = vecWordCount(expr.width);
      const out = new Uint32Array(16);
      if (expr.laneBits === 128) {
        for (let i = 0; i < words; i++) out[i] = a[i & 3]!;
        return out;
      }
      if (expr.laneBits === 8) {
        const b = vecByte(a, 0);
        for (let i = 0; i < words * 4; i++) setVecByte(out, i, b);
        return out;
      }
      if (expr.laneBits === 16) {
        const u = vecU16(a, 0);
        for (let i = 0; i < words * 2; i++) setVecU16(out, i, u);
        return out;
      }
      if (expr.laneBits === 32) {
        const u = a[0]!;
        for (let i = 0; i < words; i++) out[i] = u;
        return out;
      }
      const lo = a[0]!;
      const hi = a[1]!;
      for (let i = 0; i < words; i += 2) {
        out[i] = lo;
        out[i + 1] = hi;
      }
      return out;
    }
    case "vecBroadcastGpr": {
      const v = evalExpr(state, tmps, expr.val);
      if (v === null) return null;
      const words = vecWordCount(expr.width);
      const out = new Uint32Array(16);
      if (expr.laneBits === 8) {
        const b = v.lo & 0xff;
        const w = (b | (b << 8) | (b << 16) | (b << 24)) >>> 0;
        for (let i = 0; i < words; i++) out[i] = w;
        return out;
      }
      if (expr.laneBits === 32) {
        const w = v.lo >>> 0;
        for (let i = 0; i < words; i++) out[i] = w;
        return out;
      }
      for (let i = 0; i < words; i += 2) {
        out[i] = v.lo >>> 0;
        out[i + 1] = v.hi >>> 0;
      }
      return out;
    }
    case "vecZxwd": {
      const a = evalVecExpr(state, tmps, expr.a);
      if (a === null) return null;
      const words = vecWordCount(expr.width);
      const out = new Uint32Array(16);
      for (let i = 0; i < words; i++) {
        out[i] = vecU16(a, i);
      }
      return out;
    }
    case "vecDpbusd": {
      const acc = evalVecExpr(state, tmps, expr.acc);
      const a = evalVecExpr(state, tmps, expr.a);
      const b = evalVecExpr(state, tmps, expr.b);
      if (acc === null || a === null || b === null) return null;
      const words = vecWordCount(expr.width);
      const out = new Uint32Array(16);
      for (let i = 0; i < words; i++) {
        let sum = acc[i]! | 0;
        const base = i * 4;
        for (let k = 0; k < 4; k++) {
          const u = vecByte(a, base + k);
          const s = (vecByte(b, base + k) << 24) >> 24;
          sum = (sum + u * s) | 0;
        }
        out[i] = sum >>> 0;
      }
      return out;
    }
    case "vecExtract128": {
      const a = evalVecExpr(state, tmps, expr.a);
      if (a === null) return null;
      const out = new Uint32Array(16);
      const base = expr.high ? 4 : 0;
      for (let i = 0; i < 4; i++) out[i] = a[base + i]!;
      return out;
    }
    case "vecBinOp": {
      const a = evalVecExpr(state, tmps, expr.a);
      const b = evalVecExpr(state, tmps, expr.b);
      if (a === null || b === null) return null;
      const words = vecWordCount(expr.width);
      const bytes = words * 4;
      const out = new Uint32Array(16);
      switch (expr.op) {
        case "and":
          for (let i = 0; i < words; i++) out[i] = (a[i]! & b[i]!) >>> 0;
          return out;
        case "andn":
          for (let i = 0; i < words; i++) out[i] = ((~a[i]!) & b[i]!) >>> 0;
          return out;
        case "or":
          for (let i = 0; i < words; i++) out[i] = (a[i]! | b[i]!) >>> 0;
          return out;
        case "xor":
          for (let i = 0; i < words; i++) out[i] = (a[i]! ^ b[i]!) >>> 0;
          return out;
        case "shl_low64":
          return evalVecShift("shl", expr.laneBits as 16 | 32 | 64, words, a, b[0]!, b[1]!);
        case "shr_low64":
          return evalVecShift("shr", expr.laneBits as 16 | 32 | 64, words, a, b[0]!, b[1]!);
        case "sar_low64":
          return evalVecShift("sar", expr.laneBits as 16 | 32 | 64, words, a, b[0]!, b[1]!);
        case "add":
        case "sub": {
          const isAdd = expr.op === "add";
          if (expr.laneBits === 8) {
            for (let i = 0; i < bytes; i++) {
              const av = vecByte(a, i);
              const bv = vecByte(b, i);
              setVecByte(out, i, isAdd ? av + bv : av - bv);
            }
          } else if (expr.laneBits === 16) {
            for (let i = 0; i < words * 2; i++) {
              const av = vecU16(a, i);
              const bv = vecU16(b, i);
              setVecU16(out, i, isAdd ? av + bv : av - bv);
            }
          } else if (expr.laneBits === 32) {
            for (let i = 0; i < words; i++) {
              out[i] = isAdd ? (a[i]! + b[i]!) >>> 0 : (a[i]! - b[i]!) >>> 0;
            }
          } else {
            for (let i = 0; i < words >> 1; i++) {
              const aw = u64FromLoHi(a[i * 2]!, a[i * 2 + 1]!);
              const bw = u64FromLoHi(b[i * 2]!, b[i * 2 + 1]!);
              const rw = isAdd ? addU64(aw, bw) : subU64(aw, bw);
              out[i * 2] = rw.lo;
              out[i * 2 + 1] = rw.hi;
            }
          }
          return out;
        }
        case "addus":
        case "subus": {
          const isAdd = expr.op === "addus";
          if (expr.laneBits === 8) {
            for (let i = 0; i < bytes; i++) {
              const av = vecByte(a, i);
              const bv = vecByte(b, i);
              const r = isAdd ? Math.min(255, av + bv) : Math.max(0, av - bv);
              setVecByte(out, i, r);
            }
          } else {
            for (let i = 0; i < words * 2; i++) {
              const av = vecU16(a, i);
              const bv = vecU16(b, i);
              const r = isAdd ? Math.min(65535, av + bv) : Math.max(0, av - bv);
              setVecU16(out, i, r);
            }
          }
          return out;
        }
        case "adds":
        case "subs": {
          const isAdd = expr.op === "adds";
          if (expr.laneBits === 8) {
            for (let i = 0; i < bytes; i++) {
              const r = isAdd ? s8(vecByte(a, i)) + s8(vecByte(b, i)) : s8(vecByte(a, i)) - s8(vecByte(b, i));
              const clamped = r < -128 ? -128 : r > 127 ? 127 : r;
              setVecByte(out, i, clamped & 0xff);
            }
          } else {
            for (let i = 0; i < words * 2; i++) {
              const r = isAdd ? s16(vecU16(a, i)) + s16(vecU16(b, i)) : s16(vecU16(a, i)) - s16(vecU16(b, i));
              const clamped = r < -32768 ? -32768 : r > 32767 ? 32767 : r;
              setVecU16(out, i, clamped & 0xffff);
            }
          }
          return out;
        }
        case "minu":
        case "maxu": {
          const isMin = expr.op === "minu";
          if (expr.laneBits === 8) {
            for (let i = 0; i < bytes; i++) {
              const av = vecByte(a, i);
              const bv = vecByte(b, i);
              setVecByte(out, i, isMin ? (av < bv ? av : bv) : (av > bv ? av : bv));
            }
          } else if (expr.laneBits === 16) {
            for (let i = 0; i < words * 2; i++) {
              const av = vecU16(a, i);
              const bv = vecU16(b, i);
              setVecU16(out, i, isMin ? (av < bv ? av : bv) : (av > bv ? av : bv));
            }
          } else {
            for (let i = 0; i < words; i++) {
              const av = a[i]! >>> 0;
              const bv = b[i]! >>> 0;
              out[i] = isMin ? (av < bv ? av : bv) : (av > bv ? av : bv);
            }
          }
          return out;
        }
        case "mins":
        case "maxs": {
          const isMin = expr.op === "mins";
          if (expr.laneBits === 8) {
            for (let i = 0; i < bytes; i++) {
              const av = s8(vecByte(a, i));
              const bv = s8(vecByte(b, i));
              const chosen = isMin ? (av < bv ? av : bv) : (av > bv ? av : bv);
              setVecByte(out, i, chosen & 0xff);
            }
          } else if (expr.laneBits === 16) {
            for (let i = 0; i < words * 2; i++) {
              const av = s16(vecU16(a, i));
              const bv = s16(vecU16(b, i));
              const chosen = isMin ? (av < bv ? av : bv) : (av > bv ? av : bv);
              setVecU16(out, i, chosen & 0xffff);
            }
          } else {
            for (let i = 0; i < words; i++) {
              const av = s32(a[i]!);
              const bv = s32(b[i]!);
              const chosen = isMin ? (av < bv ? av : bv) : (av > bv ? av : bv);
              out[i] = chosen >>> 0;
            }
          }
          return out;
        }
        case "mullw": {
          for (let i = 0; i < words * 2; i++) {
            const r = (s16(vecU16(a, i)) * s16(vecU16(b, i))) & 0xffff;
            setVecU16(out, i, r);
          }
          return out;
        }
        case "mull": {
          for (let i = 0; i < words; i++) {
            out[i] = Math.imul(a[i]!, b[i]!) >>> 0;
          }
          return out;
        }
        case "muludq": {
          for (let i = 0; i < words >> 1; i++) {
            const prod = mulU32xU32To64(a[i * 2]!, b[i * 2]!);
            out[i * 2] = prod.lo;
            out[i * 2 + 1] = prod.hi;
          }
          return out;
        }
        case "mull": {
          for (let i = 0; i < words; i++) {
            out[i] = Math.imul(a[i]!, b[i]!) >>> 0;
          }
          return out;
        }
        case "pshufb": {
          const lanes128 = words / 4;
          for (let lane = 0; lane < lanes128; lane++) {
            const base = lane * 16;
            for (let i = 0; i < 16; i++) {
              const ctrl = vecByte(b, base + i);
              setVecByte(out, base + i, (ctrl & 0x80) !== 0 ? 0 : vecByte(a, base + (ctrl & 0x0f)));
            }
          }
          return out;
        }
        case "shl_var": {
          for (let i = 0; i < words; i++) {
            const cnt = b[i]! >>> 0;
            out[i] = cnt >= 32 ? 0 : ((a[i]! << cnt) >>> 0);
          }
          return out;
        }
        case "sadbw": {
          for (let half = 0; half < bytes / 8; half++) {
            let sum = 0;
            for (let i = 0; i < 8; i++) {
              const av = vecByte(a, half * 8 + i);
              const bv = vecByte(b, half * 8 + i);
              sum += av >= bv ? av - bv : bv - av;
            }
            setVecU16(out, half * 4, sum & 0xffff);
          }
          return out;
        }
        case "cmpeq":
        case "cmpgt": {
          const isEq = expr.op === "cmpeq";
          if (expr.laneBits === 8) {
            for (let i = 0; i < bytes; i++) {
              const av = vecByte(a, i);
              const bv = vecByte(b, i);
              const hit = isEq ? av === bv : s8(av) > s8(bv);
              setVecByte(out, i, hit ? 0xff : 0);
            }
          } else if (expr.laneBits === 16) {
            for (let i = 0; i < words * 2; i++) {
              const av = vecU16(a, i);
              const bv = vecU16(b, i);
              const hit = isEq ? av === bv : s16(av) > s16(bv);
              setVecU16(out, i, hit ? 0xffff : 0);
            }
          } else if (expr.laneBits === 32) {
            for (let i = 0; i < words; i++) {
              const av = a[i]! >>> 0;
              const bv = b[i]! >>> 0;
              const hit = isEq ? av === bv : s32(av) > s32(bv);
              out[i] = hit ? 0xffffffff : 0;
            }
          } else {
            for (let i = 0; i < words >> 1; i++) {
              const aLo = a[i * 2]! >>> 0;
              const aHi = a[i * 2 + 1]! >>> 0;
              const bLo = b[i * 2]! >>> 0;
              const bHi = b[i * 2 + 1]! >>> 0;
              let hit: boolean;
              if (isEq) {
                hit = aLo === bLo && aHi === bHi;
              } else {
                const aS = (aHi ^ 0x80000000) >>> 0;
                const bS = (bHi ^ 0x80000000) >>> 0;
                hit = aS > bS || (aS === bS && aLo > bLo);
              }
              out[i * 2] = hit ? 0xffffffff : 0;
              out[i * 2 + 1] = hit ? 0xffffffff : 0;
            }
          }
          return out;
        }
        case "pshufb": {
          const lanes128 = words / 4;
          for (let lane = 0; lane < lanes128; lane++) {
            const base = lane * 16;
            for (let i = 0; i < 16; i++) {
              const ctrl = vecByte(b, base + i);
              if ((ctrl & 0x80) !== 0) {
                setVecByte(out, base + i, 0);
              } else {
                setVecByte(out, base + i, vecByte(a, base + (ctrl & 0x0f)));
              }
            }
          }
          return out;
        }
        case "permd": {
          for (let i = 0; i < 8; i++) {
            const idx = a[i]! & 7;
            out[i] = b[idx]!;
          }
          return out;
        }
        case "packusdw": {
          const lanes128 = words / 4;
          for (let lane = 0; lane < lanes128; lane++) {
            const uBase = lane * 8;
            const wBase = lane * 4;
            for (let i = 0; i < 4; i++) {
              const av = s32(a[wBase + i]!);
              const bv = s32(b[wBase + i]!);
              const ra = av < 0 ? 0 : av > 65535 ? 65535 : av;
              const rb = bv < 0 ? 0 : bv > 65535 ? 65535 : bv;
              setVecU16(out, uBase + i, ra);
              setVecU16(out, uBase + 4 + i, rb);
            }
          }
          return out;
        }
        case "sllv":
        case "srlv":
        case "srav": {
          if (expr.laneBits === 32) {
            for (let i = 0; i < words; i++) {
              const av = a[i]! >>> 0;
              const cnt = b[i]! >>> 0;
              if (expr.op === "sllv") {
                out[i] = cnt >= 32 ? 0 : (av << cnt) >>> 0;
              } else if (expr.op === "srlv") {
                out[i] = cnt >= 32 ? 0 : av >>> cnt;
              } else {
                out[i] = cnt >= 32 ? ((av & 0x80000000) !== 0 ? 0xffffffff : 0) : ((av | 0) >> cnt) >>> 0;
              }
            }
          } else {
            for (let i = 0; i < words >> 1; i++) {
              const lo = a[i * 2]! >>> 0;
              const hi = a[i * 2 + 1]! >>> 0;
              const cLo = b[i * 2]! >>> 0;
              const cHi = b[i * 2 + 1]! >>> 0;
              if (cHi !== 0 || cLo >= 64) {
                out[i * 2] = 0;
                out[i * 2 + 1] = 0;
              } else if (cLo === 0) {
                out[i * 2] = lo;
                out[i * 2 + 1] = hi;
              } else if (expr.op === "sllv") {
                if (cLo < 32) {
                  out[i * 2] = (lo << cLo) >>> 0;
                  out[i * 2 + 1] = ((hi << cLo) | (lo >>> (32 - cLo))) >>> 0;
                } else {
                  out[i * 2] = 0;
                  out[i * 2 + 1] = (lo << (cLo - 32)) >>> 0;
                }
              } else {
                if (cLo < 32) {
                  out[i * 2] = ((lo >>> cLo) | (hi << (32 - cLo))) >>> 0;
                  out[i * 2 + 1] = hi >>> cLo;
                } else {
                  out[i * 2] = hi >>> (cLo - 32);
                  out[i * 2 + 1] = 0;
                }
              }
            }
          }
          return out;
        }
        case "punpckl":
        case "punpckh": {
          const isHigh = expr.op === "punpckh";
          const lanes128 = words / 4;
          for (let lane = 0; lane < lanes128; lane++) {
            if (expr.laneBits === 8) {
              const bBase = lane * 16;
              const srcOff = isHigh ? 8 : 0;
              for (let i = 0; i < 8; i++) {
                setVecByte(out, bBase + i * 2, vecByte(a, bBase + srcOff + i));
                setVecByte(out, bBase + i * 2 + 1, vecByte(b, bBase + srcOff + i));
              }
            } else if (expr.laneBits === 16) {
              const uBase = lane * 8;
              const srcOff = isHigh ? 4 : 0;
              for (let i = 0; i < 4; i++) {
                setVecU16(out, uBase + i * 2, vecU16(a, uBase + srcOff + i));
                setVecU16(out, uBase + i * 2 + 1, vecU16(b, uBase + srcOff + i));
              }
            } else if (expr.laneBits === 32) {
              const wBase = lane * 4;
              const srcOff = isHigh ? 2 : 0;
              for (let i = 0; i < 2; i++) {
                out[wBase + i * 2] = a[wBase + srcOff + i]!;
                out[wBase + i * 2 + 1] = b[wBase + srcOff + i]!;
              }
            } else {
              const wBase = lane * 4;
              const srcOff = isHigh ? 2 : 0;
              out[wBase] = a[wBase + srcOff]!;
              out[wBase + 1] = a[wBase + srcOff + 1]!;
              out[wBase + 2] = b[wBase + srcOff]!;
              out[wBase + 3] = b[wBase + srcOff + 1]!;
            }
          }
          return out;
        }
        case "packss":
        case "packus": {
          const isUnsigned = expr.op === "packus";
          const lanes128 = words / 4;
          for (let lane = 0; lane < lanes128; lane++) {
            if (expr.laneBits === 16) {
              // 16-bit signed -> 8-bit signed (packsswb) or 8-bit unsigned (packuswb)
              const bBase = lane * 16;
              const uBase = lane * 8;
              for (let i = 0; i < 8; i++) {
                const av = s16(vecU16(a, uBase + i));
                const bv = s16(vecU16(b, uBase + i));
                const ra = isUnsigned
                  ? (av < 0 ? 0 : av > 255 ? 255 : av)
                  : (av < -128 ? -128 : av > 127 ? 127 : av) & 0xff;
                const rb = isUnsigned
                  ? (bv < 0 ? 0 : bv > 255 ? 255 : bv)
                  : (bv < -128 ? -128 : bv > 127 ? 127 : bv) & 0xff;
                setVecByte(out, bBase + i, ra);
                setVecByte(out, bBase + 8 + i, rb);
              }
            } else {
              // 32-bit signed -> 16-bit signed (packssdw)
              const uBase = lane * 8;
              const wBase = lane * 4;
              for (let i = 0; i < 4; i++) {
                const av = s32(a[wBase + i]!);
                const bv = s32(b[wBase + i]!);
                const ra = (av < -32768 ? -32768 : av > 32767 ? 32767 : av) & 0xffff;
                const rb = (bv < -32768 ? -32768 : bv > 32767 ? 32767 : bv) & 0xffff;
                setVecU16(out, uBase + i, ra);
                setVecU16(out, uBase + 4 + i, rb);
              }
            }
          }
          return out;
        }
        default:
          return null;
      }
    }
  }
}

function evalCmpImm8Pred(imm: number, a: number, b: number, signed: boolean): boolean {
  const av = signed ? s8(a) : (a & 0xff);
  const bv = signed ? s8(b) : (b & 0xff);
  switch (imm & 7) {
    case 0: return av === bv;
    case 1: return av < bv;
    case 2: return av <= bv;
    case 3: return false;
    case 4: return av !== bv;
    case 5: return av >= bv;
    case 6: return av > bv;
    default: return true;
  }
}

function evalMaskExpr(state: X64ConcreteState, tmps: Map<number, U64Word>, expr: IrMaskExpr): U64Word | null {
  switch (expr.kind) {
    case "maskReg": {
      const { k } = ensureZmmAndK(state);
      const v = k[expr.reg & 7] as U64Word;
      return { lo: v.lo >>> 0, hi: v.hi >>> 0 };
    }
    case "maskLoad": {
      const ea = evalAddr(state, expr.addr);
      if (ea === null) return null;
      return loadMemWord(state, ea, expr.bytes);
    }
    case "maskFromGpr": {
      const v = evalExpr(state, tmps, expr.expr);
      if (v === null) return null;
      return maskWordToBits(v, expr.bits);
    }
    case "maskBinOp": {
      const a = evalMaskExpr(state, tmps, expr.a);
      const b = evalMaskExpr(state, tmps, expr.b);
      if (a === null || b === null) return null;
      let r: U64Word;
      if (expr.op === "or") r = { lo: (a.lo | b.lo) >>> 0, hi: (a.hi | b.hi) >>> 0 };
      else if (expr.op === "and") r = { lo: (a.lo & b.lo) >>> 0, hi: (a.hi & b.hi) >>> 0 };
      else if (expr.op === "andn") r = { lo: ((~a.lo) & b.lo) >>> 0, hi: ((~a.hi) & b.hi) >>> 0 };
      else if (expr.op === "xor") r = { lo: (a.lo ^ b.lo) >>> 0, hi: (a.hi ^ b.hi) >>> 0 };
      else r = { lo: (~(a.lo ^ b.lo)) >>> 0, hi: (~(a.hi ^ b.hi)) >>> 0 };
      return maskWordToBits(r, expr.bits);
    }
    case "maskNot": {
      const a = evalMaskExpr(state, tmps, expr.a);
      if (a === null) return null;
      return maskWordToBits({ lo: (~a.lo) >>> 0, hi: (~a.hi) >>> 0 }, expr.bits);
    }
    case "maskShift": {
      const a = evalMaskExpr(state, tmps, expr.a);
      if (a === null) return null;
      const ma = maskWordToBits(a, expr.bits);
      const sh = expr.imm & 0xff;
      if (sh === 0) return ma;
      if (sh >= expr.bits) return u64Zero();
      if (expr.dir === "shl") {
        let r: U64Word;
        if (sh < 32) {
          r = { lo: (ma.lo << sh) >>> 0, hi: ((ma.hi << sh) | (ma.lo >>> (32 - sh))) >>> 0 };
        } else {
          r = { lo: 0, hi: (ma.lo << (sh - 32)) >>> 0 };
        }
        return maskWordToBits(r, expr.bits);
      }
      let r: U64Word;
      if (sh < 32) {
        r = { lo: ((ma.lo >>> sh) | (ma.hi << (32 - sh))) >>> 0, hi: (ma.hi >>> sh) >>> 0 };
      } else {
        r = { lo: (ma.hi >>> (sh - 32)) >>> 0, hi: 0 };
      }
      return maskWordToBits(r, expr.bits);
    }
    case "maskFromVecCmp": {
      const a = evalVecExpr(state, tmps, expr.a);
      const b = evalVecExpr(state, tmps, expr.b);
      if (a === null || b === null) return null;
      const hasMask = expr.maskReg !== undefined && expr.maskReg >= 1 && expr.maskReg <= 7;
      const { k } = ensureZmmAndK(state);
      const mv = hasMask ? (k[expr.maskReg as number] as U64Word) : null;
      const nLanes = expr.width / expr.laneBits;
      let lo = 0;
      let hi = 0;
      for (let i = 0; i < nLanes; i++) {
        if (mv !== null && !maskBitOf(mv, i)) continue;
        let hit = false;
        if (expr.laneBits === 8) {
          const av = vecByte(a, i);
          const bv = vecByte(b, i);
          if (expr.op === "eq") hit = av === bv;
          else if (expr.op === "gt") hit = s8(av) > s8(bv);
          else if (expr.op === "cmpb") hit = evalCmpImm8Pred(expr.imm ?? 0, av, bv, true);
          else if (expr.op === "cmpub") hit = evalCmpImm8Pred(expr.imm ?? 0, av, bv, false);
          else if (expr.op === "testm") hit = (av & bv) !== 0;
          else hit = (av & bv) === 0;
        } else if (expr.laneBits === 32) {
          const av = a[i]! >>> 0;
          const bv = b[i]! >>> 0;
          hit = expr.op === "testm" ? (av & bv) !== 0 : (av & bv) === 0;
        } else {
          const aLo = a[i * 2]! >>> 0;
          const aHi = a[i * 2 + 1]! >>> 0;
          const bLo = b[i * 2]! >>> 0;
          const bHi = b[i * 2 + 1]! >>> 0;
          const anySet = ((aLo & bLo) | (aHi & bHi)) !== 0;
          hit = expr.op === "testm" ? anySet : !anySet;
        }
        if (hit) {
          if (i < 32) lo = (lo | (1 << i)) >>> 0;
          else hi = (hi | (1 << (i - 32))) >>> 0;
        }
      }
      return { lo, hi };
    }
    case "maskFromVecMsb": {
      const a = evalVecExpr(state, tmps, expr.a);
      if (a === null) return null;
      const bytes = expr.width / 8;
      let lo = 0;
      let hi = 0;
      for (let i = 0; i < bytes; i++) {
        if ((vecByte(a, i) & 0x80) !== 0) {
          if (i < 32) lo = (lo | (1 << i)) >>> 0;
          else hi = (hi | (1 << (i - 32))) >>> 0;
        }
      }
      return { lo, hi };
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
  if (spec.kind === "carryAlu") {
    const l = evalExpr(state, tmps, spec.lhs);
    const r = evalExpr(state, tmps, spec.rhs);
    const res = evalExpr(state, tmps, spec.result);
    if (l === null || r === null || res === null) return false;
    const cin = state.flags.cf ? 1 : 0;
    const mL = u64MaskWidth(l, spec.width);
    const mR = u64MaskWidth(r, spec.width);
    const mRes = u64MaskWidth(res, spec.width);
    const sL = signBit(mL, spec.width);
    const sR = signBit(mR, spec.width);
    const sRes = signBit(mRes, spec.width);
    if (spec.op === "adc") {
      const sum1 = u64MaskWidth(addU64(mL, mR), spec.width);
      const c1 = unsignedLess(sum1, mL, spec.width);
      const c2 = cin !== 0 && unsignedLess(mRes, sum1, spec.width);
      state.flags.cf = c1 || c2;
      state.flags.of = sL === sR && sRes !== sL;
    } else {
      const d1 = u64MaskWidth(subU64(mL, mR), spec.width);
      const b1 = unsignedLess(mL, mR, spec.width);
      const b2 = cin !== 0 && unsignedLess(d1, { lo: 1, hi: 0 }, spec.width);
      state.flags.cf = b1 || b2;
      state.flags.of = sL !== sR && sRes !== sL;
    }
    state.flags.zf = isZeroWidth(mRes, spec.width);
    state.flags.sf = sRes;
    state.flags.pf = parityEven8(mRes.lo);
    return true;
  }
  if (spec.kind === "bittest") {
    const src = evalExpr(state, tmps, spec.src);
    const bit = evalExpr(state, tmps, spec.bit);
    if (src === null || bit === null) return false;
    const k = (bit.lo >>> 0) & (spec.width - 1);
    const bitVal = k < 32 ? ((src.lo >>> k) & 1) : ((src.hi >>> (k - 32)) & 1);
    state.flags.cf = bitVal !== 0;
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
  if (spec.kind === "bitscan") {
    const s = evalExpr(state, tmps, spec.src);
    if (s === null) return false;
    const ms = u64MaskWidth(s, spec.width);
    const zero = isZeroWidth(ms, spec.width);
    if (spec.op === "tzcnt" || spec.op === "lzcnt") {
      state.flags.cf = zero;
      if (zero) {
        state.flags.zf = false;
      } else {
        const cnt = spec.op === "tzcnt" ? bsfWidth(ms, spec.width) : spec.width - 1 - bsrWidth(ms, spec.width);
        state.flags.zf = cnt === 0;
      }
      return true;
    }
    state.flags.zf = zero;
    return true;
  }
  if (spec.kind === "bmiUnary") {
    const s = evalExpr(state, tmps, spec.src);
    const r = evalExpr(state, tmps, spec.result);
    if (s === null || r === null) return false;
    const ms = u64MaskWidth(s, spec.width);
    const mr = u64MaskWidth(r, spec.width);
    const srcZero = isZeroWidth(ms, spec.width);
    state.flags.zf = spec.op === "blsmsk" ? false : isZeroWidth(mr, spec.width);
    state.flags.sf = signBit(mr, spec.width);
    state.flags.cf = spec.op === "blsi" ? !srcZero : srcZero;
    state.flags.of = false;
    return true;
  }
  if (spec.kind === "andn") {
    const r = evalExpr(state, tmps, spec.result);
    if (r === null) return false;
    const mr = u64MaskWidth(r, spec.width);
    state.flags.zf = isZeroWidth(mr, spec.width);
    state.flags.sf = signBit(mr, spec.width);
    state.flags.cf = false;
    state.flags.of = false;
    return true;
  }
  if (spec.kind === "vptest") {
    const a = evalVecExpr(state, tmps, spec.a);
    const b = evalVecExpr(state, tmps, spec.b);
    if (a === null || b === null) return false;
    const words = spec.width === 256 ? 8 : 4;
    let andOr = 0;
    let andnOr = 0;
    for (let i = 0; i < words; i++) {
      andOr = (andOr | (a[i]! & b[i]!)) >>> 0;
      andnOr = (andnOr | ((~a[i]!) & b[i]!)) >>> 0;
    }
    state.flags.zf = andOr === 0;
    state.flags.cf = andnOr === 0;
    state.flags.of = false;
    state.flags.sf = false;
    state.flags.pf = false;
    return true;
  }
  if (spec.kind === "kortest") {
    const a = evalMaskExpr(state, tmps, spec.a);
    const b = evalMaskExpr(state, tmps, spec.b);
    if (a === null || b === null) return false;
    const orVal = maskWordToBits({ lo: (a.lo | b.lo) >>> 0, hi: (a.hi | b.hi) >>> 0 }, spec.bits);
    const ones = maskAllOnes(spec.bits);
    state.flags.zf = orVal.lo === 0 && orVal.hi === 0;
    state.flags.cf = orVal.lo === ones.lo && orVal.hi === ones.hi;
    state.flags.of = false;
    state.flags.sf = false;
    state.flags.pf = false;
    return true;
  }
  if (spec.kind === "bzhi") {
    const idx = evalExpr(state, tmps, spec.index);
    const res = evalExpr(state, tmps, spec.result);
    if (idx === null || res === null) return false;
    const mRes = u64MaskWidth(res, spec.width);
    state.flags.cf = (idx.lo & 0xff) >= spec.width;
    state.flags.zf = isZeroWidth(mRes, spec.width);
    state.flags.sf = signBit(mRes, spec.width);
    state.flags.of = false;
    return true;
  }
  if (spec.kind === "popcnt") {
    const s = evalExpr(state, tmps, spec.src);
    if (s === null) return false;
    state.flags.zf = isZeroWidth(u64MaskWidth(s, spec.width), spec.width);
    state.flags.cf = false;
    state.flags.sf = false;
    state.flags.of = false;
    state.flags.pf = false;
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
      case "writeVec": {
        const v = evalVecExpr(next, tmps, stmt.value);
        const idx = vecRegIndex(stmt.reg);
        if (v === null || idx < 0) {
          return { ok: false, code: "ir-eval-fault", message: `failed to write vector register ${stmt.reg} at offset ${String(lifted.offset)}` };
        }
        const { zmm, k: kregs } = ensureZmmAndK(next);
        const base = idx * 16;
        const words = vecWordCount(stmt.width);
        const hasMask = stmt.maskReg !== undefined && stmt.maskReg >= 1 && stmt.maskReg <= 7;
        if (hasMask) {
          const mv = kregs[stmt.maskReg as number] as U64Word;
          const elemBits = stmt.elemBits ?? 8;
          const elemBytes = elemBits / 8;
          const nLanes = stmt.width / elemBits;
          const merged = new Uint32Array(16);
          if (stmt.zeroing !== true) {
            for (let w = 0; w < words; w++) merged[w] = zmm[base + w]!;
          }
          for (let lane = 0; lane < nLanes; lane++) {
            if (!maskBitOf(mv, lane)) continue;
            for (let b = 0; b < elemBytes; b++) {
              setVecByte(merged, lane * elemBytes + b, vecByte(v, lane * elemBytes + b));
            }
          }
          for (let w = 0; w < words; w++) zmm[base + w] = merged[w]!;
          for (let w = words; w < 16; w++) zmm[base + w] = 0;
        } else {
          for (let w = 0; w < words; w++) zmm[base + w] = v[w]!;
          if (stmt.width === 128 && !stmt.preserveUpper128) {
            for (let w = 4; w < 16; w++) zmm[base + w] = 0;
          } else if (stmt.width === 256) {
            for (let w = 8; w < 16; w++) zmm[base + w] = 0;
          }
        }
        if (idx < 16) {
          for (let w = 0; w < 8; w++) next.ymm[idx * 8 + w] = zmm[base + w]!;
        }
        break;
      }
      case "writeMask": {
        const mv = evalMaskExpr(next, tmps, stmt.value);
        if (mv === null) {
          return { ok: false, code: "ir-eval-fault", message: `failed to write opmask k${String(stmt.reg)} at offset ${String(lifted.offset)}` };
        }
        const { k: kregs } = ensureZmmAndK(next);
        kregs[stmt.reg & 7] = { lo: mv.lo >>> 0, hi: mv.hi >>> 0 };
        break;
      }
      case "vzeroUpper": {
        // Intel SDM Vol. 2C: `vzeroupper` zeroes bits 511:128 of zmm0..zmm15 ONLY; zmm16..zmm31 are untouched!
        const { zmm } = ensureZmmAndK(next);
        for (let r = 0; r < 16; r++) {
          const zBase = r * 16;
          for (let w = 4; w < 16; w++) zmm[zBase + w] = 0;
          const yBase = r * 8;
          for (let w = 4; w < 8; w++) next.ymm[yBase + w] = 0;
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
      case "storeVec": {
        const ea = evalAddr(next, stmt.addr);
        const v = evalVecExpr(next, tmps, stmt.value);
        if (ea === null || v === null || !storeMemVec(next, ea, stmt.bytes, v, stmt.maskReg, stmt.elemBits)) {
          return { ok: false, code: "ir-eval-fault", message: `out-of-bounds vector memory store (${String(stmt.bytes)} B) at offset ${String(lifted.offset)}` };
        }
        break;
      }
      case "storeMask": {
        const ea = evalAddr(next, stmt.addr);
        const mv = evalMaskExpr(next, tmps, stmt.value);
        if (ea === null || mv === null || !storeMemWord(next, ea, stmt.bytes, mv)) {
          return { ok: false, code: "ir-eval-fault", message: `out-of-bounds opmask memory store (${String(stmt.bytes)} B) at offset ${String(lifted.offset)}` };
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
      case "repneScasb": {
        const rdiIdx = gprIndex("rdi");
        const rcxIdx = gprIndex("rcx");
        const raxIdx = gprIndex("rax");
        const al = (next.regs[raxIdx] as U64Word).lo & 0xff;
        let curRdi = next.regs[rdiIdx] as U64Word;
        let curRcx = next.regs[rcxIdx] as U64Word;
        let iters = 0;
        while ((curRcx.lo !== 0 || curRcx.hi !== 0) && iters < 65536) {
          const byteWord = loadMemWord(next, curRdi, 1);
          if (byteWord === null) {
            return { ok: false, code: "ir-eval-fault", message: `out-of-bounds read in repne scasb at offset ${String(lifted.offset)}` };
          }
          const b = byteWord.lo & 0xff;
          const diff = (al - b) & 0xff;
          next.flags.zf = diff === 0;
          next.flags.cf = al < b;
          next.flags.sf = (diff & 0x80) !== 0;
          next.flags.of = (((al ^ b) & (al ^ diff)) & 0x80) !== 0;
          next.flags.pf = parityEven8(diff);
          curRdi = next.flags.df ? subU64(curRdi, u64FromLoHi(1, 0)) : addU64(curRdi, u64FromLoHi(1, 0));
          curRcx = subU64(curRcx, u64FromLoHi(1, 0));
          iters += 1;
          if (diff === 0) break;
        }
        if ((curRcx.lo !== 0 || curRcx.hi !== 0) && !next.flags.zf) {
          return { ok: false, code: "ir-eval-fault", message: `repne scasb exceeded 65536 concrete iterations at offset ${String(lifted.offset)}` };
        }
        next.regs[rdiIdx] = curRdi;
        next.regs[rcxIdx] = curRcx;
        break;
      }
      case "divU64": {
        const d = evalExpr(next, tmps, stmt.divisor);
        if (d === null) {
          return { ok: false, code: "ir-eval-fault", message: `unmodeled divU64 divisor at offset ${String(lifted.offset)}` };
        }
        if (d.lo === 0 && d.hi === 0) {
          return { ok: false, code: "ir-eval-fault", message: `division by zero in divU64 at offset ${String(lifted.offset)}` };
        }
        const raxIdx = gprIndex("rax");
        const rdxIdx = gprIndex("rdx");
        const hiW = next.regs[rdxIdx] as U64Word;
        const loW = next.regs[raxIdx] as U64Word;
        // Check quotient overflow (`rdx >= divisor` => `#DE`).
        const rdxGeD = hiW.hi > d.hi || (hiW.hi === d.hi && hiW.lo >= d.lo);
        if (rdxGeD) {
          return { ok: false, code: "ir-eval-fault", message: `quotient overflow in divU64 at offset ${String(lifted.offset)}` };
        }
        // Binary long division of 128-bit `hiW:loW` by 64-bit `d` (zero BigInt).
        let remLo = hiW.lo >>> 0;
        let remHi = hiW.hi >>> 0;
        let qLo = 0;
        let qHi = 0;
        const dLo = d.lo >>> 0;
        const dHi = d.hi >>> 0;
        for (let bit = 63; bit >= 0; bit--) {
          const carry = (remHi >>> 31) & 1;
          const inBit = bit >= 32 ? ((loW.hi >>> (bit - 32)) & 1) : ((loW.lo >>> bit) & 1);
          remHi = (((remHi << 1) | (remLo >>> 31)) >>> 0);
          remLo = (((remLo << 1) | inBit) >>> 0);
          const ge = carry !== 0 || remHi > dHi || (remHi === dHi && remLo >= dLo);
          if (ge) {
            const borrow = remLo < dLo ? 1 : 0;
            remLo = (remLo - dLo) >>> 0;
            remHi = (remHi - dHi - borrow) >>> 0;
            if (bit >= 32) qHi = (qHi | (1 << (bit - 32))) >>> 0;
            else qLo = (qLo | (1 << bit)) >>> 0;
          }
        }
        next.regs[raxIdx] = u64FromLoHi(qLo, qHi);
        next.regs[rdxIdx] = u64FromLoHi(remLo, remHi);
        break;
      }
      case "mulWide": {
        const rhsVal = evalExpr(next, tmps, stmt.rhs);
        if (rhsVal === null) {
          return { ok: false, code: "ir-eval-fault", message: `unmodeled mulWide operand at offset ${String(lifted.offset)}` };
        }
        const raxIdx = gprIndex("rax");
        const rdxIdx = gprIndex("rdx");
        const raxCur = next.regs[raxIdx] as U64Word;
        const rdxCur = next.regs[rdxIdx] as U64Word;
        const w = stmt.width;
        const mul64x64 = (a: U64Word, b: U64Word): { lo: U64Word; hi: U64Word } => {
          const al = [a.lo & 0xffff, (a.lo >>> 16) & 0xffff, a.hi & 0xffff, (a.hi >>> 16) & 0xffff];
          const bl = [b.lo & 0xffff, (b.lo >>> 16) & 0xffff, b.hi & 0xffff, (b.hi >>> 16) & 0xffff];
          const p = [0, 0, 0, 0, 0, 0, 0, 0];
          for (let i = 0; i < 4; i++) {
            let carry = 0;
            for (let j = 0; j < 4; j++) {
              const sum = (p[i + j] as number) + (al[i] as number) * (bl[j] as number) + carry;
              p[i + j] = sum & 0xffff;
              carry = Math.floor(sum / 65536);
            }
            p[i + 4] = (p[i + 4] as number) + carry;
          }
          return {
            lo: u64FromLoHi(((p[0] as number) | ((p[1] as number) << 16)) >>> 0, ((p[2] as number) | ((p[3] as number) << 16)) >>> 0),
            hi: u64FromLoHi(((p[4] as number) | ((p[5] as number) << 16)) >>> 0, ((p[6] as number) | ((p[7] as number) << 16)) >>> 0),
          };
        };
        let ofCf = false;
        if (w === 8) {
          const a = stmt.signed ? (((raxCur.lo & 0xff) << 24) >> 24) : (raxCur.lo & 0xff);
          const b = stmt.signed ? (((rhsVal.lo & 0xff) << 24) >> 24) : (rhsVal.lo & 0xff);
          const prod = a * b;
          const prod16 = prod & 0xffff;
          next.regs[raxIdx] = u64FromLoHi(((raxCur.lo & 0xffff0000) | prod16) >>> 0, raxCur.hi);
          ofCf = stmt.signed ? (((prod16 << 24) >> 24) !== ((prod16 << 16) >> 16)) : ((prod16 >>> 8) !== 0);
        } else if (w === 16) {
          const a = stmt.signed ? (((raxCur.lo & 0xffff) << 16) >> 16) : (raxCur.lo & 0xffff);
          const b = stmt.signed ? (((rhsVal.lo & 0xffff) << 16) >> 16) : (rhsVal.lo & 0xffff);
          const prod = a * b;
          const lo16 = prod & 0xffff;
          const hi16 = (prod >>> 16) & 0xffff;
          next.regs[raxIdx] = u64FromLoHi(((raxCur.lo & 0xffff0000) | lo16) >>> 0, raxCur.hi);
          next.regs[rdxIdx] = u64FromLoHi(((rdxCur.lo & 0xffff0000) | hi16) >>> 0, rdxCur.hi);
          ofCf = stmt.signed ? (((lo16 << 16) >> 16) !== (prod | 0)) : (hi16 !== 0);
        } else if (w === 32) {
          const aLo = raxCur.lo >>> 0;
          const bLo = rhsVal.lo >>> 0;
          const aExt = stmt.signed ? u64FromLoHi(aLo, (aLo & 0x80000000) !== 0 ? 0xffffffff : 0) : u64FromLoHi(aLo, 0);
          const bExt = stmt.signed ? u64FromLoHi(bLo, (bLo & 0x80000000) !== 0 ? 0xffffffff : 0) : u64FromLoHi(bLo, 0);
          const full = mul64x64(aExt, bExt);
          const lo32 = full.lo.lo >>> 0;
          const hi32 = full.lo.hi >>> 0;
          next.regs[raxIdx] = u64FromLoHi(lo32, 0);
          next.regs[rdxIdx] = u64FromLoHi(hi32, 0);
          const expectedHi = stmt.signed && (lo32 & 0x80000000) !== 0 ? 0xffffffff : 0;
          ofCf = hi32 !== expectedHi;
        } else {
          const full = mul64x64(raxCur, rhsVal);
          let hi = full.hi;
          if (stmt.signed) {
            if ((raxCur.hi & 0x80000000) !== 0) hi = subU64(hi, rhsVal);
            if ((rhsVal.hi & 0x80000000) !== 0) hi = subU64(hi, raxCur);
          }
          next.regs[raxIdx] = full.lo;
          next.regs[rdxIdx] = hi;
          const loNeg = stmt.signed && (full.lo.hi & 0x80000000) !== 0;
          ofCf = loNeg ? (hi.lo !== 0xffffffff || hi.hi !== 0xffffffff) : (hi.lo !== 0 || hi.hi !== 0);
        }
        next.flags.cf = ofCf;
        next.flags.of = ofCf;
        break;
      }
      case "divWide": {
        const d = evalExpr(next, tmps, stmt.divisor);
        if (d === null) {
          return { ok: false, code: "ir-eval-fault", message: `unmodeled divWide divisor at offset ${String(lifted.offset)}` };
        }
        const raxIdx = gprIndex("rax");
        const rdxIdx = gprIndex("rdx");
        const raxCur = next.regs[raxIdx] as U64Word;
        const rdxCur = next.regs[rdxIdx] as U64Word;
        const w = stmt.width;
        const neg64 = (v: U64Word): U64Word => {
          const invLo = (~v.lo) >>> 0;
          const invHi = (~v.hi) >>> 0;
          const lo = (invLo + 1) >>> 0;
          const carry = lo === 0 ? 1 : 0;
          return u64FromLoHi(lo, (invHi + carry) >>> 0);
        };
        if (w === 8) {
          const denByte = d.lo & 0xff;
          if (denByte === 0) {
            return { ok: false, code: "ir-eval-fault", message: `division by zero in divWide(8) at offset ${String(lifted.offset)}` };
          }
          if (!stmt.signed) {
            const num = raxCur.lo & 0xffff;
            const q = Math.floor(num / denByte);
            const r = num % denByte;
            if (q > 0xff) {
              return { ok: false, code: "ir-eval-fault", message: `quotient overflow in divWide(8) at offset ${String(lifted.offset)}` };
            }
            next.regs[raxIdx] = u64FromLoHi(((raxCur.lo & 0xffff0000) | ((r & 0xff) << 8) | (q & 0xff)) >>> 0, raxCur.hi);
          } else {
            const num = ((raxCur.lo & 0xffff) << 16) >> 16;
            const den = (denByte << 24) >> 24;
            const q = Math.trunc(num / den);
            const r = num - q * den;
            if (q < -128 || q > 127) {
              return { ok: false, code: "ir-eval-fault", message: `quotient overflow in idiv(8) at offset ${String(lifted.offset)}` };
            }
            next.regs[raxIdx] = u64FromLoHi(((raxCur.lo & 0xffff0000) | ((r & 0xff) << 8) | (q & 0xff)) >>> 0, raxCur.hi);
          }
        } else if (w === 16) {
          const denWord = d.lo & 0xffff;
          if (denWord === 0) {
            return { ok: false, code: "ir-eval-fault", message: `division by zero in divWide(16) at offset ${String(lifted.offset)}` };
          }
          if (!stmt.signed) {
            const num = (rdxCur.lo & 0xffff) * 65536 + (raxCur.lo & 0xffff);
            const q = Math.floor(num / denWord);
            const r = num % denWord;
            if (q > 0xffff) {
              return { ok: false, code: "ir-eval-fault", message: `quotient overflow in divWide(16) at offset ${String(lifted.offset)}` };
            }
            next.regs[raxIdx] = u64FromLoHi(((raxCur.lo & 0xffff0000) | (q & 0xffff)) >>> 0, raxCur.hi);
            next.regs[rdxIdx] = u64FromLoHi(((rdxCur.lo & 0xffff0000) | (r & 0xffff)) >>> 0, rdxCur.hi);
          } else {
            const num = ((rdxCur.lo & 0xffff) << 16) | (raxCur.lo & 0xffff);
            const den = (denWord << 16) >> 16;
            const q = Math.trunc(num / den);
            const r = num - q * den;
            if (q < -32768 || q > 32767) {
              return { ok: false, code: "ir-eval-fault", message: `quotient overflow in idiv(16) at offset ${String(lifted.offset)}` };
            }
            next.regs[raxIdx] = u64FromLoHi(((raxCur.lo & 0xffff0000) | (q & 0xffff)) >>> 0, raxCur.hi);
            next.regs[rdxIdx] = u64FromLoHi(((rdxCur.lo & 0xffff0000) | (r & 0xffff)) >>> 0, rdxCur.hi);
          }
        } else if (w === 32) {
          const den32 = d.lo >>> 0;
          if (den32 === 0) {
            return { ok: false, code: "ir-eval-fault", message: `division by zero in divWide(32) at offset ${String(lifted.offset)}` };
          }
          const hi32 = rdxCur.lo >>> 0;
          const lo32 = raxCur.lo >>> 0;
          const numNeg = stmt.signed && (hi32 & 0x80000000) !== 0;
          const denNeg = stmt.signed && (den32 & 0x80000000) !== 0;
          const absNum = numNeg ? neg64(u64FromLoHi(lo32, hi32)) : u64FromLoHi(lo32, hi32);
          const absDen = denNeg ? ((-den32) >>> 0) : den32;
          if (absNum.hi >= absDen) {
            return { ok: false, code: "ir-eval-fault", message: `quotient overflow in divWide(32) at offset ${String(lifted.offset)}` };
          }
          let rem = absNum.hi >>> 0;
          let qAbs = 0;
          for (let bit = 31; bit >= 0; bit--) {
            const carry = (rem >>> 31) & 1;
            const inBit = (absNum.lo >>> bit) & 1;
            rem = (((rem << 1) | inBit) >>> 0);
            if (carry !== 0 || rem >= absDen) {
              rem = (rem - absDen) >>> 0;
              qAbs = (qAbs | (1 << bit)) >>> 0;
            }
          }
          if (stmt.signed) {
            const qNeg = numNeg !== denNeg;
            if (qNeg ? qAbs > 0x80000000 : qAbs > 0x7fffffff) {
              return { ok: false, code: "ir-eval-fault", message: `quotient overflow in idiv(32) at offset ${String(lifted.offset)}` };
            }
            const qSigned = qNeg ? ((-qAbs) >>> 0) : qAbs;
            const rSigned = numNeg ? ((-rem) >>> 0) : rem;
            next.regs[raxIdx] = u64FromLoHi(qSigned, 0);
            next.regs[rdxIdx] = u64FromLoHi(rSigned, 0);
          } else {
            next.regs[raxIdx] = u64FromLoHi(qAbs, 0);
            next.regs[rdxIdx] = u64FromLoHi(rem, 0);
          }
        } else {
          if (d.lo === 0 && d.hi === 0) {
            return { ok: false, code: "ir-eval-fault", message: `division by zero in divWide(64) at offset ${String(lifted.offset)}` };
          }
          const numNeg = stmt.signed && (rdxCur.hi & 0x80000000) !== 0;
          const denNeg = stmt.signed && (d.hi & 0x80000000) !== 0;
          let absLo = raxCur;
          let absHi = rdxCur;
          if (numNeg) {
            const invLo = u64FromLoHi((~raxCur.lo) >>> 0, (~raxCur.hi) >>> 0);
            const invHi = u64FromLoHi((~rdxCur.lo) >>> 0, (~rdxCur.hi) >>> 0);
            const lo0 = (invLo.lo + 1) >>> 0;
            const c0 = lo0 === 0 ? 1 : 0;
            const lo1 = (invLo.hi + c0) >>> 0;
            const c1 = c0 !== 0 && lo1 === 0 ? 1 : 0;
            const hi0 = (invHi.lo + c1) >>> 0;
            const c2 = c1 !== 0 && hi0 === 0 ? 1 : 0;
            const hi1 = (invHi.hi + c2) >>> 0;
            absLo = u64FromLoHi(lo0, lo1);
            absHi = u64FromLoHi(hi0, hi1);
          }
          const absD = denNeg ? neg64(d) : d;
          if (absHi.hi > absD.hi || (absHi.hi === absD.hi && absHi.lo >= absD.lo)) {
            return { ok: false, code: "ir-eval-fault", message: `quotient overflow in divWide(64) at offset ${String(lifted.offset)}` };
          }
          let remLo = absHi.lo >>> 0;
          let remHi = absHi.hi >>> 0;
          let qLo = 0;
          let qHi = 0;
          const dLo = absD.lo >>> 0;
          const dHi = absD.hi >>> 0;
          for (let bit = 63; bit >= 0; bit--) {
            const carry = (remHi >>> 31) & 1;
            const inBit = bit >= 32 ? ((absLo.hi >>> (bit - 32)) & 1) : ((absLo.lo >>> bit) & 1);
            remHi = (((remHi << 1) | (remLo >>> 31)) >>> 0);
            remLo = (((remLo << 1) | inBit) >>> 0);
            const ge = carry !== 0 || remHi > dHi || (remHi === dHi && remLo >= dLo);
            if (ge) {
              const borrow = remLo < dLo ? 1 : 0;
              remLo = (remLo - dLo) >>> 0;
              remHi = (remHi - dHi - borrow) >>> 0;
              if (bit >= 32) qHi = (qHi | (1 << (bit - 32))) >>> 0;
              else qLo = (qLo | (1 << bit)) >>> 0;
            }
          }
          const qAbsWord = u64FromLoHi(qLo, qHi);
          const rAbsWord = u64FromLoHi(remLo, remHi);
          if (stmt.signed) {
            const qNeg = numNeg !== denNeg;
            const tooBig = qNeg
              ? (qAbsWord.hi > 0x80000000 || (qAbsWord.hi === 0x80000000 && qAbsWord.lo !== 0))
              : (qAbsWord.hi >= 0x80000000);
            if (tooBig) {
              return { ok: false, code: "ir-eval-fault", message: `quotient overflow in idiv(64) at offset ${String(lifted.offset)}` };
            }
            next.regs[raxIdx] = qNeg ? neg64(qAbsWord) : qAbsWord;
            next.regs[rdxIdx] = numNeg ? neg64(rAbsWord) : rAbsWord;
          } else {
            next.regs[raxIdx] = qAbsWord;
            next.regs[rdxIdx] = rAbsWord;
          }
        }
        break;
      }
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
