/**
 * Shared WebAssembly abstract domain, `tnum` (tristate known-bits) arithmetic,
 * scalar/SIMD transfer functions, comparison refinement, and `strictKernel`
 * division-safety predicates.
 *
 * Designed for zero-`BigInt`, `scriptc --strict`-clean reuse across
 * `src/wasm/verify-leaf.ts`, `src/wasm/ownership.ts`, and future verifier passes.
 *
 * Accepted precedents:
 *   - `tnum` bitwise known-bits & alignment preservation across joins:
 *     Linux eBPF verifier (`kernel/bpf/tnum.c`; Vishwanathan et al.,
 *     "Sound, Precise, and Fast Abstract Interpretation with Tristate Numbers", CGO 2022).
 *   - Unsigned interval `div_u` / `rem_u` / `or` / `xor` / `extend*_s` transfers:
 *     LLVM `ConstantRange` (`llvm/lib/IR/ConstantRange.cpp`),
 *     Warren (*Hacker's Delight*, Ch. 4), and Cousot & Cousot (1977).
 *   - Difference-bound `len - i` tracking:
 *     Difference-Bound Matrices / Octagon domain (Miné, 2006).
 *   - Condition-refined `select`:
 *     LLVM `LazyValueInfo` / GCC VRP / V8 TurboFan `Typer::TypeSelect`.
 *   - `strictKernel` non-trapping `div`/`rem` admission:
 *     W3C WebAssembly Core Specification 2.0/3.0 §4.3.2 & LLVM `isSafeToSpeculativelyExecute`.
 *   - Exact SIMD `bitmask` / `extract_lane_u` / `any_true` / `all_true` ranges:
 *     W3C WebAssembly Core Specification 2.0/3.0 SIMD instruction definitions.
 */

export const WASM_U32_MAX = 0xffffffff;
export const WASM_I32_MAX = 0x7fffffff;
export const WASM_I32_MIN = -0x80000000;
/** Largest exact unsigned 64-bit integer representable without loss in IEEE-754 number (`2^53 - 1`). */
export const WASM_SAFE_U64_MAX = Number.MAX_SAFE_INTEGER;
export const WASM_SAFE_U64_MAX_HI32 = 0x001fffff;
export const WASM_MAX_STEP_MAGNITUDE = 4096;

export type AlignMod = 1 | 2 | 4 | 8 | 16;

export type WasmStructAccess = "read" | "read_write";

/**
 * 32-bit tristate number (Linux eBPF `tnum`, Vishwanathan et al. CGO 2022).
 * Invariant: `(v & m) === 0`, with `v` and `m` unsigned 32-bit integers.
 * Concrete membership: `x in gamma(v, m)` iff `((x & ~m) >>> 0) === v`.
 */
export type Tnum32 = {
  readonly v: number;
  readonly m: number;
};

/**
 * 64-bit tristate number split into two unsigned 32-bit halves (zero `BigInt`).
 * Invariant: `(vLo & mLo) === 0` and `(vHi & mHi) === 0`.
 */
export type Tnum64 = {
  readonly vLo: number;
  readonly mLo: number;
  readonly vHi: number;
  readonly mHi: number;
};

export const TNUM32_TOP: Tnum32 = { v: 0, m: 0xffffffff };
export const TNUM64_TOP: Tnum64 = { vLo: 0, mLo: 0xffffffff, vHi: 0, mHi: 0xffffffff };

export function gcd16(n: number): AlignMod {
  const m = n & 15;
  if (m === 0) return 16;
  if ((m & 7) === 0) return 8;
  if ((m & 3) === 0) return 4;
  if ((m & 1) === 0) return 2;
  return 1;
}

export function minAlign(a: AlignMod, b: AlignMod): AlignMod {
  return a < b ? a : b;
}

export function maxAlign(a: AlignMod, b: AlignMod): AlignMod {
  return a > b ? a : b;
}

export function mulAlign(a: AlignMod, b: AlignMod): AlignMod {
  const p = a * b;
  if (p >= 16) return 16;
  if (p >= 8) return 8;
  if (p === 4) return 4;
  if (p === 2) return 2;
  return 1;
}

export function shlAlign(a: AlignMod, shift: number): AlignMod {
  if (shift >= 4) return 16;
  if (shift === 3) return mulAlign(a, 8);
  if (shift === 2) return mulAlign(a, 4);
  if (shift === 1) return mulAlign(a, 2);
  return a;
}

export function tnumTop32(): Tnum32 {
  return TNUM32_TOP;
}

export function tnumConst32(u32: number): Tnum32 {
  return { v: u32 >>> 0, m: 0 };
}

export function tnumFromAlign32(align: AlignMod): Tnum32 {
  if (align <= 1) return TNUM32_TOP;
  return { v: 0, m: (~(align - 1)) >>> 0 };
}

/** Sound `tnum` over-approximation of unsigned 32-bit interval `[lo, hi]` (common leading prefix). */
export function tnumFromRange32(lo: number, hi: number): Tnum32 {
  const uLo = lo >>> 0;
  const uHi = hi >>> 0;
  if (uLo >= uHi) return { v: uLo, m: 0 };
  const diff = (uLo ^ uHi) >>> 0;
  const chi = 32 - Math.clz32(diff);
  const mask = chi >= 32 ? 0xffffffff : (((1 << chi) - 1) >>> 0);
  return { v: (uLo & ~mask) >>> 0, m: mask };
}

export function tnumAlignMod32(t: Tnum32): AlignMod {
  const bits = (t.v | t.m) >>> 0;
  if ((bits & 15) === 0) return 16;
  if ((bits & 7) === 0) return 8;
  if ((bits & 3) === 0) return 4;
  if ((bits & 1) === 0) return 2;
  return 1;
}

export function tnumMin32(t: Tnum32): number {
  return t.v >>> 0;
}

export function tnumMax32(t: Tnum32): number {
  return (t.v | t.m) >>> 0;
}

export function tnumContains32(t: Tnum32, u32: number): boolean {
  return (((u32 >>> 0) & ~t.m) >>> 0) === (t.v >>> 0);
}

/** Linux eBPF `tnum_union` (join): bits known and equal stay known; all others become unknown. */
export function tnumJoin32(a: Tnum32, b: Tnum32): Tnum32 {
  const mu = (a.m | b.m | (a.v ^ b.v)) >>> 0;
  return { v: (a.v & ~mu) >>> 0, m: mu };
}

/** Sound meet of two `tnum32` values. On contradiction (empty concrete set), returns `a`. */
export function tnumIntersect32(a: Tnum32, b: Tnum32): Tnum32 {
  if ((((a.v ^ b.v) & ~(a.m | b.m)) >>> 0) !== 0) {
    return a;
  }
  const m = (a.m & b.m) >>> 0;
  const v = ((a.v | b.v) & ~m) >>> 0;
  return { v, m };
}

/** Refines low `log2(align)` bits of `t` to `residue (mod align)` (`align in {2, 4, 8, 16}`). */
export function tnumRefineLowBits32(t: Tnum32, residue: number, align: AlignMod): Tnum32 {
  if (align <= 1) return t;
  const lowMask = (align - 1) >>> 0;
  const fact: Tnum32 = { v: (residue & lowMask) >>> 0, m: (~lowMask) >>> 0 };
  return tnumIntersect32(t, fact);
}

/** Linux `kernel/bpf/tnum.c` `tnum_add` for unsigned 32-bit values (modulo 2^32). */
export function tnumAdd32(a: Tnum32, b: Tnum32): Tnum32 {
  const sm = (a.m + b.m) >>> 0;
  const sv = (a.v + b.v) >>> 0;
  const sigma = (sm + sv) >>> 0;
  const chi = (sigma ^ sv) >>> 0;
  const mu = (chi | a.m | b.m) >>> 0;
  return { v: (sv & ~mu) >>> 0, m: mu };
}

/** Linux `kernel/bpf/tnum.c` `tnum_sub` for unsigned 32-bit values (modulo 2^32). */
export function tnumSub32(a: Tnum32, b: Tnum32): Tnum32 {
  const dv = (a.v - b.v) >>> 0;
  const alpha = (dv + a.m) >>> 0;
  const beta = (dv - b.m) >>> 0;
  const chi = (alpha ^ beta) >>> 0;
  const mu = (chi | a.m | b.m) >>> 0;
  return { v: (dv & ~mu) >>> 0, m: mu };
}

/** Linux `kernel/bpf/tnum.c` `tnum_and` for unsigned 32-bit values. */
export function tnumAnd32(a: Tnum32, b: Tnum32): Tnum32 {
  const alpha = (a.v | a.m) >>> 0;
  const beta = (b.v | b.m) >>> 0;
  const v = (a.v & b.v) >>> 0;
  return { v, m: (alpha & beta & ~v) >>> 0 };
}

/** Linux `kernel/bpf/tnum.c` `tnum_or` for unsigned 32-bit values. */
export function tnumOr32(a: Tnum32, b: Tnum32): Tnum32 {
  const v = (a.v | b.v) >>> 0;
  const mu = (a.m | b.m) >>> 0;
  return { v, m: (mu & ~v) >>> 0 };
}

/** Linux `kernel/bpf/tnum.c` `tnum_xor` for unsigned 32-bit values. */
export function tnumXor32(a: Tnum32, b: Tnum32): Tnum32 {
  const v = (a.v ^ b.v) >>> 0;
  const mu = (a.m | b.m) >>> 0;
  return { v: (v & ~mu) >>> 0, m: mu };
}

export function tnumLshift32(a: Tnum32, shift: number): Tnum32 {
  const s = shift & 31;
  return { v: (a.v << s) >>> 0, m: (a.m << s) >>> 0 };
}

export function tnumRshift32(a: Tnum32, shift: number): Tnum32 {
  const s = shift & 31;
  return { v: a.v >>> s, m: a.m >>> s };
}

export function tnumArshift32(a: Tnum32, shift: number): Tnum32 {
  const s = shift & 31;
  return { v: ((a.v | 0) >> s) >>> 0, m: ((a.m | 0) >> s) >>> 0 };
}

/** Linux `kernel/bpf/tnum.c` `tnum_mul` for unsigned 32-bit values (modulo 2^32). */
export function tnumMul32(a: Tnum32, b: Tnum32): Tnum32 {
  const accV = Math.imul(a.v, b.v) >>> 0;
  let accM: Tnum32 = { v: 0, m: 0 };
  let av = a.v >>> 0;
  let am = a.m >>> 0;
  let bv = b.v >>> 0;
  let bm = b.m >>> 0;
  while (av !== 0 || am !== 0) {
    if ((av & 1) !== 0) {
      accM = tnumAdd32(accM, { v: 0, m: bm });
    } else if ((am & 1) !== 0) {
      accM = tnumAdd32(accM, { v: 0, m: (bv | bm) >>> 0 });
    }
    av >>>= 1;
    am >>>= 1;
    bv = (bv << 1) >>> 0;
    bm = (bm << 1) >>> 0;
  }
  return tnumAdd32({ v: accV, m: 0 }, accM);
}

// ---------------------------------------------------------------------------
// 64-bit `tnum` helpers (split 32-bit halves, zero `BigInt`)
// ---------------------------------------------------------------------------

function add64Parts(aLo: number, aHi: number, bLo: number, bHi: number): { lo: number; hi: number } {
  const loSum = (aLo >>> 0) + (bLo >>> 0);
  const carry = loSum >= 0x100000000 ? 1 : 0;
  return { lo: loSum >>> 0, hi: ((aHi >>> 0) + (bHi >>> 0) + carry) >>> 0 };
}

function sub64Parts(aLo: number, aHi: number, bLo: number, bHi: number): { lo: number; hi: number } {
  const uALo = aLo >>> 0;
  const uBLo = bLo >>> 0;
  const borrow = uALo < uBLo ? 1 : 0;
  return { lo: (uALo - uBLo) >>> 0, hi: ((aHi >>> 0) - (bHi >>> 0) - borrow) >>> 0 };
}

function mul64Parts(aLo: number, aHi: number, bLo: number, bHi: number): { lo: number; hi: number } {
  const uALo = aLo >>> 0;
  const uBLo = bLo >>> 0;
  const a0 = uALo & 0xffff;
  const a1 = uALo >>> 16;
  const b0 = uBLo & 0xffff;
  const b1 = uBLo >>> 16;
  const p00 = a0 * b0;
  const p01 = a0 * b1;
  const p10 = a1 * b0;
  const p11 = a1 * b1;
  const mid = (p00 >>> 16) + (p01 & 0xffff) + (p10 & 0xffff);
  const lo = (((mid & 0xffff) << 16) | (p00 & 0xffff)) >>> 0;
  const hi = (p11 + (p01 >>> 16) + (p10 >>> 16) + (mid >>> 16) + Math.imul(uALo, bHi >>> 0) + Math.imul(aHi >>> 0, uBLo)) >>> 0;
  return { lo, hi };
}

export function tnumTop64(): Tnum64 {
  return TNUM64_TOP;
}

export function tnumConst64Parts(lo: number, hi: number): Tnum64 {
  return { vLo: lo >>> 0, mLo: 0, vHi: hi >>> 0, mHi: 0 };
}

export function tnumConst64(val: number): Tnum64 {
  if (!Number.isSafeInteger(val) || val < 0 || val > WASM_SAFE_U64_MAX) return TNUM64_TOP;
  return {
    vLo: (val % 0x100000000) >>> 0,
    mLo: 0,
    vHi: Math.floor(val / 0x100000000) >>> 0,
    mHi: 0,
  };
}

export function tnumFromAlign64(align: AlignMod): Tnum64 {
  if (align <= 1) return TNUM64_TOP;
  return { vLo: 0, mLo: (~(align - 1)) >>> 0, vHi: 0, mHi: 0xffffffff };
}

export function tnumFromRange64(lo: number, hi: number): Tnum64 {
  if (!Number.isSafeInteger(lo) || !Number.isSafeInteger(hi) || lo < 0 || hi < lo || hi > WASM_SAFE_U64_MAX) {
    return TNUM64_TOP;
  }
  const loLo = (lo % 0x100000000) >>> 0;
  const loHi = Math.floor(lo / 0x100000000) >>> 0;
  const hiLo = (hi % 0x100000000) >>> 0;
  const hiHi = Math.floor(hi / 0x100000000) >>> 0;
  if (loHi === hiHi) {
    const low = tnumFromRange32(loLo, hiLo);
    return { vLo: low.v, mLo: low.m, vHi: loHi, mHi: 0 };
  }
  const high = tnumFromRange32(loHi, hiHi);
  return { vLo: 0, mLo: 0xffffffff, vHi: high.v, mHi: high.m };
}

export function tnumAlignMod64(t: Tnum64): AlignMod {
  return tnumAlignMod32({ v: t.vLo, m: t.mLo });
}

export function tnumMin64(t: Tnum64): number | null {
  if (t.vHi > WASM_SAFE_U64_MAX_HI32) return null;
  return t.vHi * 0x100000000 + t.vLo;
}

export function tnumMax64(t: Tnum64): number | null {
  const maxHi = (t.vHi | t.mHi) >>> 0;
  if (maxHi > WASM_SAFE_U64_MAX_HI32) return null;
  const maxLo = (t.vLo | t.mLo) >>> 0;
  return maxHi * 0x100000000 + maxLo;
}

export function tnumContains64Parts(t: Tnum64, lo: number, hi: number): boolean {
  return (((lo >>> 0) & ~t.mLo) >>> 0) === (t.vLo >>> 0) && (((hi >>> 0) & ~t.mHi) >>> 0) === (t.vHi >>> 0);
}

export function tnumJoin64(a: Tnum64, b: Tnum64): Tnum64 {
  const lo = tnumJoin32({ v: a.vLo, m: a.mLo }, { v: b.vLo, m: b.mLo });
  const hi = tnumJoin32({ v: a.vHi, m: a.mHi }, { v: b.vHi, m: b.mHi });
  return { vLo: lo.v, mLo: lo.m, vHi: hi.v, mHi: hi.m };
}

export function tnumIntersect64(a: Tnum64, b: Tnum64): Tnum64 {
  const conflictLo = (((a.vLo ^ b.vLo) & ~(a.mLo | b.mLo)) >>> 0) !== 0;
  const conflictHi = (((a.vHi ^ b.vHi) & ~(a.mHi | b.mHi)) >>> 0) !== 0;
  if (conflictLo || conflictHi) return a;
  const mLo = (a.mLo & b.mLo) >>> 0;
  const vLo = ((a.vLo | b.vLo) & ~mLo) >>> 0;
  const mHi = (a.mHi & b.mHi) >>> 0;
  const vHi = ((a.vHi | b.vHi) & ~mHi) >>> 0;
  return { vLo, mLo, vHi, mHi };
}

export function tnumRefineLowBits64(t: Tnum64, residue: number, align: AlignMod): Tnum64 {
  if (align <= 1) return t;
  const lowMask = (align - 1) >>> 0;
  const fact: Tnum64 = { vLo: (residue & lowMask) >>> 0, mLo: (~lowMask) >>> 0, vHi: 0, mHi: 0xffffffff };
  return tnumIntersect64(t, fact);
}

export function tnumAdd64(a: Tnum64, b: Tnum64): Tnum64 {
  const sm = add64Parts(a.mLo, a.mHi, b.mLo, b.mHi);
  const sv = add64Parts(a.vLo, a.vHi, b.vLo, b.vHi);
  const sigma = add64Parts(sm.lo, sm.hi, sv.lo, sv.hi);
  const chiLo = (sigma.lo ^ sv.lo) >>> 0;
  const chiHi = (sigma.hi ^ sv.hi) >>> 0;
  const muLo = (chiLo | a.mLo | b.mLo) >>> 0;
  const muHi = (chiHi | a.mHi | b.mHi) >>> 0;
  return { vLo: (sv.lo & ~muLo) >>> 0, mLo: muLo, vHi: (sv.hi & ~muHi) >>> 0, mHi: muHi };
}

export function tnumSub64(a: Tnum64, b: Tnum64): Tnum64 {
  const dv = sub64Parts(a.vLo, a.vHi, b.vLo, b.vHi);
  const alpha = add64Parts(dv.lo, dv.hi, a.mLo, a.mHi);
  const beta = sub64Parts(dv.lo, dv.hi, b.mLo, b.mHi);
  const chiLo = (alpha.lo ^ beta.lo) >>> 0;
  const chiHi = (alpha.hi ^ beta.hi) >>> 0;
  const muLo = (chiLo | a.mLo | b.mLo) >>> 0;
  const muHi = (chiHi | a.mHi | b.mHi) >>> 0;
  return { vLo: (dv.lo & ~muLo) >>> 0, mLo: muLo, vHi: (dv.hi & ~muHi) >>> 0, mHi: muHi };
}

export function tnumAnd64(a: Tnum64, b: Tnum64): Tnum64 {
  const lo = tnumAnd32({ v: a.vLo, m: a.mLo }, { v: b.vLo, m: b.mLo });
  const hi = tnumAnd32({ v: a.vHi, m: a.mHi }, { v: b.vHi, m: b.mHi });
  return { vLo: lo.v, mLo: lo.m, vHi: hi.v, mHi: hi.m };
}

export function tnumOr64(a: Tnum64, b: Tnum64): Tnum64 {
  const lo = tnumOr32({ v: a.vLo, m: a.mLo }, { v: b.vLo, m: b.mLo });
  const hi = tnumOr32({ v: a.vHi, m: a.mHi }, { v: b.vHi, m: b.mHi });
  return { vLo: lo.v, mLo: lo.m, vHi: hi.v, mHi: hi.m };
}

export function tnumXor64(a: Tnum64, b: Tnum64): Tnum64 {
  const lo = tnumXor32({ v: a.vLo, m: a.mLo }, { v: b.vLo, m: b.mLo });
  const hi = tnumXor32({ v: a.vHi, m: a.mHi }, { v: b.vHi, m: b.mHi });
  return { vLo: lo.v, mLo: lo.m, vHi: hi.v, mHi: hi.m };
}

export function tnumLshift64(a: Tnum64, shift: number): Tnum64 {
  const s = shift & 63;
  if (s === 0) return a;
  if (s < 32) {
    return {
      vLo: (a.vLo << s) >>> 0,
      mLo: (a.mLo << s) >>> 0,
      vHi: ((a.vHi << s) | (a.vLo >>> (32 - s))) >>> 0,
      mHi: ((a.mHi << s) | (a.mLo >>> (32 - s))) >>> 0,
    };
  }
  const r = s - 32;
  return {
    vLo: 0,
    mLo: 0,
    vHi: (a.vLo << r) >>> 0,
    mHi: (a.mLo << r) >>> 0,
  };
}

export function tnumRshift64(a: Tnum64, shift: number): Tnum64 {
  const s = shift & 63;
  if (s === 0) return a;
  if (s < 32) {
    return {
      vLo: ((a.vLo >>> s) | (a.vHi << (32 - s))) >>> 0,
      mLo: ((a.mLo >>> s) | (a.mHi << (32 - s))) >>> 0,
      vHi: a.vHi >>> s,
      mHi: a.mHi >>> s,
    };
  }
  const r = s - 32;
  return {
    vLo: a.vHi >>> r,
    mLo: a.mHi >>> r,
    vHi: 0,
    mHi: 0,
  };
}

export function tnumArshift64(a: Tnum64, shift: number): Tnum64 {
  const s = shift & 63;
  if (s === 0) return a;
  if (s < 32) {
    return {
      vLo: ((a.vLo >>> s) | (a.vHi << (32 - s))) >>> 0,
      mLo: ((a.mLo >>> s) | (a.mHi << (32 - s))) >>> 0,
      vHi: ((a.vHi | 0) >> s) >>> 0,
      mHi: ((a.mHi | 0) >> s) >>> 0,
    };
  }
  const r = s - 32;
  return {
    vLo: ((a.vHi | 0) >> r) >>> 0,
    mLo: ((a.mHi | 0) >> r) >>> 0,
    vHi: ((a.vHi | 0) >> 31) >>> 0,
    mHi: ((a.mHi | 0) >> 31) >>> 0,
  };
}

export function tnumMul64(a: Tnum64, b: Tnum64): Tnum64 {
  const prod = mul64Parts(a.vLo, a.vHi, b.vLo, b.vHi);
  let accM: Tnum64 = { vLo: 0, mLo: 0, vHi: 0, mHi: 0 };
  let avLo = a.vLo >>> 0;
  let avHi = a.vHi >>> 0;
  let amLo = a.mLo >>> 0;
  let amHi = a.mHi >>> 0;
  let bvLo = b.vLo >>> 0;
  let bvHi = b.vHi >>> 0;
  let bmLo = b.mLo >>> 0;
  let bmHi = b.mHi >>> 0;
  for (let bit = 0; bit < 64 && (avLo !== 0 || avHi !== 0 || amLo !== 0 || amHi !== 0); bit++) {
    if ((avLo & 1) !== 0) {
      accM = tnumAdd64(accM, { vLo: 0, mLo: bmLo, vHi: 0, mHi: bmHi });
    } else if ((amLo & 1) !== 0) {
      accM = tnumAdd64(accM, { vLo: 0, mLo: (bvLo | bmLo) >>> 0, vHi: 0, mHi: (bvHi | bmHi) >>> 0 });
    }
    avLo = ((avLo >>> 1) | ((avHi & 1) << 31)) >>> 0;
    avHi >>>= 1;
    amLo = ((amLo >>> 1) | ((amHi & 1) << 31)) >>> 0;
    amHi >>>= 1;
    bvHi = ((bvHi << 1) | (bvLo >>> 31)) >>> 0;
    bvLo = (bvLo << 1) >>> 0;
    bmHi = ((bmHi << 1) | (bmLo >>> 31)) >>> 0;
    bmLo = (bmLo << 1) >>> 0;
  }
  return tnumAdd64({ vLo: prod.lo, mLo: 0, vHi: prod.hi, mHi: 0 }, accM);
}

// ---------------------------------------------------------------------------
// Abstract Value, Relational Facts, and Comparison Metadata
// ---------------------------------------------------------------------------

export type AlignMaskMeta = {
  localIdx: number;
  localVersion: number;
  localOffset: number;
  align: 2 | 4 | 8 | 16;
};

export type AlignGuardMeta = {
  localIdx: number;
  localVersion: number;
  localOffset: number;
  align: 2 | 4 | 8 | 16;
  eqZero: boolean;
};

export type AlignFact = {
  version: number;
  offset: number;
  align: 2 | 4 | 8 | 16;
};

export type SumMeta = {
  aLocal: number;
  aVer: number;
  bLocal: number;
  bVer: number;
  noWrap: boolean;
};

export type SubFromMeta = {
  bound: number;
  subLocal: number;
  subVer: number;
};

export type SubDiffMeta = {
  aLocal: number;
  aVer: number;
  minSub: number;
};

/** Exact difference-bound provenance `value <= entry_len - (local[subLocal]@subVer + subOffset)`. */
export type SubFromLenMeta = {
  subLocal: number;
  subVer: number;
  subOffset: number;
  /** Buffer IDs whose entry length `L_k` was the minuend (defaults to `[0]` when omitted). */
  lenBufIds?: readonly number[];
};

/** Exact pointer offset provenance `ptr_offset === local[offLocal]@offVer + offConst`. */
export type PtrOffMeta = {
  offLocal: number;
  offVer: number;
  offConst: number;
};

export type AndSrcMeta = {
  srcLocal: number;
  srcVer: number;
};

export type SumUpperFact = {
  a: number;
  b: number;
  verA: number;
  verB: number;
  bound: number;
  /** True when this fact represents `ptr_offset(a) + b <= len` (with `bound` holding `len.hi`). */
  boundIsLen?: boolean;
  /** Buffer index whose length bounds this `boundIsLen` fact (defaults to 0 when omitted). */
  boundBufId?: number;
};

export type DiffUpperFact = {
  a: number;
  b: number;
  verA: number;
  verB: number;
  bound: number;
};

export type RelState = {
  sumUpper: Map<string, SumUpperFact>;
  diffUpper: Map<string, DiffUpperFact>;
};

export const MAX_REL_FACTS = 64;
export const MAX_COMPOUND_CMPS = 8;

export type CmpMeta = {
  /** Normalized comparison opcode in `0x45..0x4f` (`eqz`, `eq`, `ne`, `lt_s`, `lt_u`, `gt_s`, `gt_u`, `le_s`, `le_u`, `ge_s`, `ge_u`). */
  op: number;
  /** Operand width of the compared values (`32` for `i32.*`, `64` for `i64.*`). */
  width: 32 | 64;
  lhsLocal: number;
  rhsLocal: number;
  lhsVersion: number;
  rhsVersion: number;
  lenVersion: number;
  rhsConst: number | null;
  rhsIsLen: boolean;
  lhsConst: number | null;
  lhsIsLen: boolean;
  lhsOffset: number;
  rhsOffset: number;
  /** Buffer IDs associated with `lhs` when `lhsIsLen === true` (defaults to `[0]`). */
  lhsLenBufIds?: readonly number[];
  /** Buffer IDs associated with `rhs` when `rhsIsLen === true` (defaults to `[0]`). */
  rhsLenBufIds?: readonly number[];
  /** Snapshot of `localVersions[lenLocalByBuf[k]]` per buffer ID at comparison time. */
  lenVersions?: readonly number[];
  alignGuard?: AlignGuardMeta | null;
  lhsSumMeta?: SumMeta | null;
  rhsSumMeta?: SumMeta | null;
  lhsSubFromMeta?: SubFromMeta | null;
  rhsSubFromMeta?: SubFromMeta | null;
};

/** Metadata attached to the result value of `memory.grow` for flow-sensitive `prev != -1` page credit. */
export type GrowResultMeta = {
  readonly memIdx: number;
  readonly prevMinPages: number;
  readonly newMinPages: number;
  readonly maxPages: number;
  readonly deltaLo: number;
  readonly width: 32 | 64;
};

/** Guard metadata attached to an `i32` comparison proving a `memory.grow` result succeeded (`prev != -1`). */
export type GrowGuardMeta = {
  readonly memIdx: number;
  readonly prevMinPages: number;
  readonly newMinPages: number;
  readonly maxPages: number;
  readonly deltaLo: number;
  readonly onTrue: boolean;
  readonly width: 32 | 64;
  readonly srcLocal: number;
  readonly srcVersion: number;
};

export type AbsVal = {
  kind: "ptr" | "len" | "int" | "ref" | "struct_ptr" | "top";
  width: 32 | 64;
  lo: number;
  hi: number;
  maxMinusLen: number | null;
  /** Multi-buffer provenance: pointer's buffer ID (`0, 1, ...`, defaults to `0` for `kind === "ptr"`). */
  bufId?: number;
  /** Multi-buffer provenance: buffer IDs served by a `kind === "len"` parameter (defaults to `[0]`). */
  lenBufIds?: readonly number[];
  /** Entry parameter index for an un-reassigned `kind === "len"` parameter slot (cleared on any `local.set`/`local.tee`). */
  entryLenParam?: number;
  /** Multi-buffer relative upper bounds `val - L_k` indexed by `bufId` (`index 0` mirrors `maxMinusLen`). */
  maxMinusLenByBuf?: readonly (number | null)[];
  localIdx: number;
  localVersion: number;
  localOffset: number;
  alignMod: AlignMod;
  alignMask: AlignMaskMeta | null;
  cmp: CmpMeta | null;
  tnum32?: Tnum32;
  tnum64?: Tnum64;
  compoundOp?: "and" | "or";
  compoundCmps?: readonly CmpMeta[];
  /** True when every operand of the compound `and`/`or` contributed complete comparison terms. */
  compoundComplete?: boolean;
  sumMeta?: SumMeta | null;
  subFromMeta?: SubFromMeta | null;
  subDiffMeta?: SubDiffMeta | null;
  subFromLenMeta?: SubFromLenMeta | null;
  ptrOffMeta?: PtrOffMeta | null;
  andSrcMeta?: AndSrcMeta | null;
  growMeta?: GrowResultMeta | null;
  growGuard?: GrowGuardMeta | null;
  structName?: string;
  structSize?: number;
  structAccess?: WasmStructAccess;
};

const DEFAULT_BUF_IDS: readonly number[] = [0];

/** Returns the buffer IDs represented by a `kind === "len"` value (defaults to `[0]`). */
export function getLenBufIds(v: AbsVal): readonly number[] {
  if (v.lenBufIds !== undefined && v.lenBufIds.length > 0) return v.lenBufIds;
  return DEFAULT_BUF_IDS;
}

/**
 * Returns true iff `v` still holds the un-reassigned entry length parameter `paramIdx`
 * for buffer `bufId`. Fails closed once `paramIdx` is reassigned (even to another buffer's length).
 */
export function isEntryLenParamForBuf(
  v: AbsVal | undefined,
  paramIdx: number,
  bufId: number,
): boolean {
  if (v === undefined || v.kind !== "len" || paramIdx < 0) return false;
  if (v.entryLenParam !== paramIdx) return false;
  return getLenBufIds(v).indexOf(bufId) >= 0;
}

/** Returns the proven upper bound on `v - L_{bufId}` for buffer `bufId`, or `null` if unknown. */
export function getMaxMinusLenForBuf(v: AbsVal, bufId: number): number | null {
  if (v.kind === "ptr") {
    return (v.bufId ?? 0) === bufId ? v.maxMinusLen : null;
  }
  if (v.maxMinusLenByBuf !== undefined) {
    const m = v.maxMinusLenByBuf[bufId];
    if (m !== undefined && m !== null) return m;
  }
  if (v.kind === "len") {
    const ids = getLenBufIds(v);
    if (ids.indexOf(bufId) >= 0) return 0;
    return null;
  }
  return bufId === 0 ? v.maxMinusLen : null;
}

/** Returns the number of tracked buffer slots in `v.maxMinusLenByBuf` / `v.lenBufIds` / `v.maxMinusLen`. */
function maxBufLenOf(v: AbsVal): number {
  let n = v.maxMinusLenByBuf !== undefined ? v.maxMinusLenByBuf.length : 0;
  if (v.kind === "len") {
    const ids = getLenBufIds(v);
    for (let i = 0; i < ids.length; i++) {
      const id = ids[i] as number;
      if (id + 1 > n) n = id + 1;
    }
  } else if (v.kind === "ptr") {
    const id = v.bufId ?? 0;
    if (v.maxMinusLen !== null && id + 1 > n) n = id + 1;
  } else if (v.maxMinusLen !== null && n < 1) {
    n = 1;
  }
  return n;
}

/** Compacts a per-buffer bound array: returns `undefined` if all entries are null (or only slot 0 is non-null). */
function normalizeMaxMinusLenMap(arr: readonly (number | null)[] | undefined): (number | null)[] | undefined {
  if (arr === undefined || arr.length === 0) return undefined;
  let lastNonNull = -1;
  for (let i = 0; i < arr.length; i++) {
    if (arr[i] !== null && arr[i] !== undefined) lastNonNull = i;
  }
  if (lastNonNull < 0) return undefined;
  const out: (number | null)[] = [];
  for (let i = 0; i <= lastNonNull; i++) {
    const m = arr[i];
    out.push(m !== undefined ? m : null);
  }
  return out;
}

/** Attaches a per-buffer `maxMinusLenByBuf` map to `v` and keeps `v.maxMinusLen` synchronized with buffer 0. */
export function withMaxMinusLenByBuf(v: AbsVal, map: readonly (number | null)[] | undefined): AbsVal {
  if (map === undefined) {
    return v;
  }
  const norm = normalizeMaxMinusLenMap(map);
  if (norm === undefined) {
    if (v.kind !== "ptr" && v.kind !== "len") {
      v.maxMinusLen = null;
    }
    delete v.maxMinusLenByBuf;
    return v;
  }
  if (v.kind === "ptr") {
    const id = v.bufId ?? 0;
    const m = norm[id];
    v.maxMinusLen = m !== undefined ? m : null;
    return v;
  }
  v.maxMinusLen = norm[0] !== undefined ? norm[0] : null;
  if (norm.length > 1) {
    v.maxMinusLenByBuf = norm;
  } else {
    delete v.maxMinusLenByBuf;
  }
  return v;
}

/** Returns true if `v` carries any relative bound against any buffer length. */
export function hasAnyMaxMinusLen(v: AbsVal): boolean {
  if (v.maxMinusLen !== null) return true;
  if (v.maxMinusLenByBuf !== undefined) {
    for (let i = 0; i < v.maxMinusLenByBuf.length; i++) {
      if (v.maxMinusLenByBuf[i] !== null) return true;
    }
  }
  return v.kind === "len";
}

/** Copies all per-buffer relative bounds from `v` (returning `undefined` if none). */
export function copyMaxMinusLenByBuf(v: AbsVal): (number | null)[] | undefined {
  const n = maxBufLenOf(v);
  if (n === 0) return undefined;
  const out: (number | null)[] = [];
  for (let k = 0; k < n; k++) {
    out.push(getMaxMinusLenForBuf(v, k));
  }
  return normalizeMaxMinusLenMap(out);
}

/** Shifts every tracked per-buffer relative bound on `v` by `delta` (for `+ const` / `- const`). */
export function shiftMaxMinusLenByBuf(v: AbsVal, delta: number): (number | null)[] | undefined {
  const n = maxBufLenOf(v);
  if (n === 0) return undefined;
  const out: (number | null)[] = [];
  for (let k = 0; k < n; k++) {
    const m = getMaxMinusLenForBuf(v, k);
    if (m !== null && Number.isSafeInteger(m + delta)) {
      out.push(m + delta);
    } else {
      out.push(null);
    }
  }
  return normalizeMaxMinusLenMap(out);
}

/** Pointwise join of per-buffer relative bounds (`max` when both operands hold a bound for buffer `k`). */
export function joinMaxMinusLenByBuf(a: AbsVal, b: AbsVal): (number | null)[] | undefined {
  const na = maxBufLenOf(a);
  const nb = maxBufLenOf(b);
  const n = na < nb ? na : nb;
  if (n === 0) return undefined;
  const out: (number | null)[] = [];
  for (let k = 0; k < n; k++) {
    const ma = getMaxMinusLenForBuf(a, k);
    const mb = getMaxMinusLenForBuf(b, k);
    if (ma !== null && mb !== null) {
      out.push(ma > mb ? ma : mb);
    } else {
      out.push(null);
    }
  }
  return normalizeMaxMinusLenMap(out);
}

/** Pointwise minimum of per-buffer relative bounds (for `a & b <= min(a, b)` and `a % b <= min(a, b - 1)`). */
export function minMaxMinusLenByBuf(
  a: AbsVal | null,
  b: AbsVal | null,
  bShift: number = 0,
): (number | null)[] | undefined {
  const na = a !== null ? maxBufLenOf(a) : 0;
  const nb = b !== null ? maxBufLenOf(b) : 0;
  const n = na > nb ? na : nb;
  if (n === 0) return undefined;
  const out: (number | null)[] = [];
  for (let k = 0; k < n; k++) {
    const ma = a !== null ? getMaxMinusLenForBuf(a, k) : null;
    const rawMb = b !== null ? getMaxMinusLenForBuf(b, k) : null;
    const mb = rawMb !== null && Number.isSafeInteger(rawMb + bShift) ? rawMb + bShift : null;
    if (ma !== null && mb !== null) {
      out.push(ma < mb ? ma : mb);
    } else if (ma !== null) {
      out.push(ma);
    } else {
      out.push(mb);
    }
  }
  return normalizeMaxMinusLenMap(out);
}

/** Tightens buffer `bufId`'s entry in `cur` to `min(existing, bound)`. */
export function setMaxMinusLenForBuf(
  cur: readonly (number | null)[] | undefined,
  bufId: number,
  bound: number,
): (number | null)[] {
  const len = cur !== undefined && cur.length > bufId + 1 ? cur.length : bufId + 1;
  const out: (number | null)[] = [];
  for (let k = 0; k < len; k++) {
    const prev = cur !== undefined && k < cur.length ? (cur[k] ?? null) : null;
    out.push(prev);
  }
  const existing = out[bufId] ?? null;
  out[bufId] = existing === null || bound < existing ? bound : existing;
  return out;
}

function sameBufIdList(a: readonly number[], b: readonly number[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export function absTnum32(v: AbsVal): Tnum32 {
  if (v.tnum32 !== undefined) return v.tnum32;
  if (v.kind === "int" || v.kind === "len") {
    return tnumIntersect32(tnumFromRange32(v.lo, v.hi), tnumFromAlign32(v.alignMod));
  }
  return tnumFromAlign32(v.alignMod);
}

export function absTnum64(v: AbsVal): Tnum64 {
  if (v.tnum64 !== undefined) return v.tnum64;
  if (v.kind === "int" || v.kind === "len") {
    return tnumIntersect64(tnumFromRange64(v.lo, v.hi), tnumFromAlign64(v.alignMod));
  }
  return tnumFromAlign64(v.alignMod);
}

export function makeTop(
  width: 32 | 64 = 32,
  alignMod: AlignMod = 1,
  tnum32?: Tnum32,
  tnum64?: Tnum64,
): AbsVal {
  if (width === 64) {
    const t = tnum64 !== undefined ? tnumIntersect64(tnum64, tnumFromAlign64(alignMod)) : tnumFromAlign64(alignMod);
    const effAlign = maxAlign(alignMod, tnumAlignMod64(t));
    return {
      kind: "top",
      width: 64,
      lo: 0,
      hi: WASM_SAFE_U64_MAX,
      maxMinusLen: null,
      localIdx: -1,
      localVersion: -1,
      localOffset: 0,
      alignMod: effAlign,
      alignMask: null,
      cmp: null,
      tnum64: t,
    };
  }
  const t = tnum32 !== undefined ? tnumIntersect32(tnum32, tnumFromAlign32(alignMod)) : tnumFromAlign32(alignMod);
  const effAlign = maxAlign(alignMod, tnumAlignMod32(t));
  return {
    kind: "top",
    width: 32,
    lo: 0,
    hi: WASM_U32_MAX,
    maxMinusLen: null,
    localIdx: -1,
    localVersion: -1,
    localOffset: 0,
    alignMod: effAlign,
    alignMask: null,
    cmp: null,
    tnum32: t,
  };
}

export function makeRef(localIdx = -1, localVersion = -1): AbsVal {
  return {
    kind: "ref",
    width: 32,
    lo: 0,
    hi: WASM_U32_MAX,
    maxMinusLen: null,
    localIdx,
    localVersion,
    localOffset: 0,
    alignMod: 1,
    alignMask: null,
    cmp: null,
  };
}

export function makeInt(
  lo: number,
  hi: number,
  maxMinusLen: number | null = null,
  localIdx = -1,
  localOffset = 0,
  localVersion = -1,
  alignMod: AlignMod = 1,
  tnum32?: Tnum32,
): AbsVal {
  const clo = lo < 0 ? 0 : lo > WASM_U32_MAX ? WASM_U32_MAX : lo;
  const chi = hi < clo ? clo : hi > WASM_U32_MAX ? WASM_U32_MAX : hi;
  const rangeT = tnumFromRange32(clo, chi);
  const withAlignT = tnumIntersect32(rangeT, tnumFromAlign32(alignMod));
  const effT = tnum32 !== undefined ? tnumIntersect32(withAlignT, tnum32) : withAlignT;
  const effAlign: AlignMod = clo === chi ? gcd16(clo >>> 0) : maxAlign(alignMod, tnumAlignMod32(effT));
  return {
    kind: "int",
    width: 32,
    lo: clo,
    hi: chi,
    maxMinusLen,
    localIdx,
    localVersion,
    localOffset,
    alignMod: effAlign,
    alignMask: null,
    cmp: null,
    tnum32: effT,
  };
}

export function makeInt64(
  lo: number,
  hi: number,
  maxMinusLen: number | null = null,
  localIdx = -1,
  localOffset = 0,
  localVersion = -1,
  alignMod: AlignMod = 1,
  tnum64?: Tnum64,
): AbsVal {
  // Never clamp an i64 upper bound downward: any bound outside exact safe integers becomes `top`.
  if (!Number.isSafeInteger(lo) || !Number.isSafeInteger(hi) || lo < 0 || hi < lo || hi > WASM_SAFE_U64_MAX) {
    return makeTop(64, alignMod, undefined, tnum64);
  }
  const rangeT = tnumFromRange64(lo, hi);
  const withAlignT = tnumIntersect64(rangeT, tnumFromAlign64(alignMod));
  const effT = tnum64 !== undefined ? tnumIntersect64(withAlignT, tnum64) : withAlignT;
  const effAlign: AlignMod = lo === hi ? gcd16(lo % 16) : maxAlign(alignMod, tnumAlignMod64(effT));
  return {
    kind: "int",
    width: 64,
    lo,
    hi,
    maxMinusLen,
    localIdx,
    localVersion,
    localOffset,
    alignMod: effAlign,
    alignMask: null,
    cmp: null,
    tnum64: effT,
  };
}

export function makeIntW(
  width: 32 | 64,
  lo: number,
  hi: number,
  maxMinusLen: number | null = null,
  localIdx = -1,
  localOffset = 0,
  localVersion = -1,
  alignMod: AlignMod = 1,
  tnum32?: Tnum32,
  tnum64?: Tnum64,
): AbsVal {
  return width === 64
    ? makeInt64(lo, hi, maxMinusLen, localIdx, localOffset, localVersion, alignMod, tnum64)
    : makeInt(lo, hi, maxMinusLen, localIdx, localOffset, localVersion, alignMod, tnum32);
}

export function makeConst(u32: number): AbsVal {
  const v = u32 >>> 0;
  return {
    kind: "int",
    width: 32,
    lo: v,
    hi: v,
    maxMinusLen: null,
    localIdx: -1,
    localVersion: -1,
    localOffset: 0,
    alignMod: gcd16(v),
    alignMask: null,
    cmp: null,
    tnum32: { v, m: 0 },
  };
}

export function makeConst64(val: number): AbsVal {
  if (!Number.isSafeInteger(val) || val < 0 || val > WASM_SAFE_U64_MAX) {
    return makeTop(64);
  }
  return {
    kind: "int",
    width: 64,
    lo: val,
    hi: val,
    maxMinusLen: null,
    localIdx: -1,
    localVersion: -1,
    localOffset: 0,
    alignMod: gcd16(val % 16),
    alignMask: null,
    cmp: null,
    tnum64: tnumConst64(val),
  };
}

export function makePtr(
  offLo: number,
  offHi: number,
  maxOffMinusLen: number | null,
  localIdx = -1,
  localVersion = -1,
  width: 32 | 64 = 32,
  alignMod: AlignMod = 1,
  tnum32?: Tnum32,
  tnum64?: Tnum64,
  bufId = 0,
): AbsVal {
  if (width === 64 && (!Number.isSafeInteger(offLo) || !Number.isSafeInteger(offHi) || offLo < 0 || offHi < offLo || offHi > WASM_SAFE_U64_MAX)) {
    return makeTop(64, alignMod, undefined, tnum64);
  }
  if (width === 64) {
    const t = tnum64 !== undefined ? tnumIntersect64(tnum64, tnumFromAlign64(alignMod)) : tnumFromAlign64(alignMod);
    const out: AbsVal = {
      kind: "ptr",
      width: 64,
      lo: offLo < 0 ? 0 : offLo,
      hi: offHi < 0 ? 0 : offHi,
      maxMinusLen: maxOffMinusLen,
      localIdx,
      localVersion,
      localOffset: 0,
      alignMod: maxAlign(alignMod, tnumAlignMod64(t)),
      alignMask: null,
      cmp: null,
      tnum64: t,
    };
    if (bufId !== 0) out.bufId = bufId;
    return out;
  }
  const t = tnum32 !== undefined ? tnumIntersect32(tnum32, tnumFromAlign32(alignMod)) : tnumFromAlign32(alignMod);
  const out: AbsVal = {
    kind: "ptr",
    width: 32,
    lo: offLo < 0 ? 0 : offLo,
    hi: offHi < 0 ? 0 : offHi,
    maxMinusLen: maxOffMinusLen,
    localIdx,
    localVersion,
    localOffset: 0,
    alignMod: maxAlign(alignMod, tnumAlignMod32(t)),
    alignMask: null,
    cmp: null,
    tnum32: t,
  };
  if (bufId !== 0) out.bufId = bufId;
  return out;
}

export function makeLen(
  lo: number,
  hi: number,
  localIdx = -1,
  localVersion = -1,
  width: 32 | 64 = 32,
  alignMod: AlignMod = 1,
  tnum32?: Tnum32,
  tnum64?: Tnum64,
  lenBufIds?: readonly number[],
  extraMaxMinusLenByBuf?: readonly (number | null)[],
  entryLenParam: number = localIdx,
): AbsVal {
  if (width === 64 && (!Number.isSafeInteger(lo) || !Number.isSafeInteger(hi) || lo < 0 || hi < lo || hi > WASM_SAFE_U64_MAX)) {
    return makeTop(64, alignMod, undefined, tnum64);
  }
  const clo = lo < 0 ? 0 : lo;
  const chi = hi < clo ? clo : hi;
  const ids = lenBufIds !== undefined && lenBufIds.length > 0 ? lenBufIds : DEFAULT_BUF_IDS;
  let relMap: (number | null)[] | undefined =
    extraMaxMinusLenByBuf !== undefined ? extraMaxMinusLenByBuf.slice() : undefined;
  for (let i = 0; i < ids.length; i++) {
    relMap = setMaxMinusLenForBuf(relMap, ids[i] as number, 0);
  }
  const normMap = normalizeMaxMinusLenMap(relMap);
  const rel0 = normMap !== undefined && normMap[0] !== undefined ? normMap[0] : null;
  if (width === 64) {
    const rangeT = tnumFromRange64(clo, chi);
    const withAlignT = tnumIntersect64(rangeT, tnumFromAlign64(alignMod));
    const effT = tnum64 !== undefined ? tnumIntersect64(withAlignT, tnum64) : withAlignT;
    const effAlign: AlignMod = clo === chi ? gcd16(clo % 16) : maxAlign(alignMod, tnumAlignMod64(effT));
    const out: AbsVal = {
      kind: "len",
      width: 64,
      lo: clo,
      hi: chi,
      maxMinusLen: rel0,
      localIdx,
      localVersion,
      localOffset: 0,
      alignMod: effAlign,
      alignMask: null,
      cmp: null,
      tnum64: effT,
    };
    if (ids.length !== 1 || ids[0] !== 0) out.lenBufIds = ids;
    if (entryLenParam >= 0) out.entryLenParam = entryLenParam;
    if (normMap !== undefined && normMap.length > 1) out.maxMinusLenByBuf = normMap;
    return out;
  }
  const rangeT = tnumFromRange32(clo, chi);
  const withAlignT = tnumIntersect32(rangeT, tnumFromAlign32(alignMod));
  const effT = tnum32 !== undefined ? tnumIntersect32(withAlignT, tnum32) : withAlignT;
  const effAlign: AlignMod = clo === chi ? gcd16(clo >>> 0) : maxAlign(alignMod, tnumAlignMod32(effT));
  const out: AbsVal = {
    kind: "len",
    width: 32,
    lo: clo,
    hi: chi,
    maxMinusLen: rel0,
    localIdx,
    localVersion,
    localOffset: 0,
    alignMod: effAlign,
    alignMask: null,
    cmp: null,
    tnum32: effT,
  };
  if (ids.length !== 1 || ids[0] !== 0) out.lenBufIds = ids;
  if (entryLenParam >= 0) out.entryLenParam = entryLenParam;
  if (normMap !== undefined && normMap.length > 1) out.maxMinusLenByBuf = normMap;
  return out;
}

export function makeStructPtr(
  structName: string,
  structSize: number,
  structAccess: WasmStructAccess,
  offLo: number,
  offHi: number,
  localIdx = -1,
  localVersion = -1,
  width: 32 | 64 = 32,
  alignMod: AlignMod = 1,
  tnum32?: Tnum32,
  tnum64?: Tnum64,
): AbsVal {
  if (
    !Number.isSafeInteger(offLo) ||
    !Number.isSafeInteger(offHi) ||
    offLo < 0 ||
    offHi < offLo ||
    offHi > structSize ||
    (width === 64 && offHi > WASM_SAFE_U64_MAX)
  ) {
    return makeTop(width, alignMod, tnum32, tnum64);
  }
  if (width === 64) {
    const t = tnum64 !== undefined ? tnumIntersect64(tnum64, tnumFromAlign64(alignMod)) : tnumFromAlign64(alignMod);
    return {
      kind: "struct_ptr",
      width: 64,
      lo: offLo,
      hi: offHi,
      maxMinusLen: null,
      localIdx,
      localVersion,
      localOffset: 0,
      alignMod: maxAlign(alignMod, tnumAlignMod64(t)),
      alignMask: null,
      cmp: null,
      tnum64: t,
      structName,
      structSize,
      structAccess,
    };
  }
  const t = tnum32 !== undefined ? tnumIntersect32(tnum32, tnumFromAlign32(alignMod)) : tnumFromAlign32(alignMod);
  return {
    kind: "struct_ptr",
    width: 32,
    lo: offLo,
    hi: offHi,
    maxMinusLen: null,
    localIdx,
    localVersion,
    localOffset: 0,
    alignMod: maxAlign(alignMod, tnumAlignMod32(t)),
    alignMask: null,
    cmp: null,
    tnum32: t,
    structName,
    structSize,
    structAccess,
  };
}

export function withAlign(v: AbsVal, alignMod: AlignMod, alignMask: AlignMaskMeta | null = null): AbsVal {
  v.alignMod = maxAlign(v.alignMod, alignMod);
  if (v.width === 64) {
    v.tnum64 = tnumIntersect64(absTnum64(v), tnumFromAlign64(v.alignMod));
  } else {
    v.tnum32 = tnumIntersect32(absTnum32(v), tnumFromAlign32(v.alignMod));
  }
  v.alignMask = alignMask;
  return v;
}

export function cloneAbs(v: AbsVal): AbsVal {
  const out: AbsVal = {
    kind: v.kind,
    width: v.width,
    lo: v.lo,
    hi: v.hi,
    maxMinusLen: v.maxMinusLen,
    localIdx: v.localIdx,
    localVersion: v.localVersion,
    localOffset: v.localOffset,
    alignMod: v.alignMod,
    alignMask: v.alignMask,
    cmp: v.cmp,
  };
  if (v.bufId !== undefined) out.bufId = v.bufId;
  if (v.lenBufIds !== undefined) out.lenBufIds = v.lenBufIds;
  if (v.entryLenParam !== undefined) out.entryLenParam = v.entryLenParam;
  if (v.maxMinusLenByBuf !== undefined) out.maxMinusLenByBuf = v.maxMinusLenByBuf.slice();
  if (v.tnum32 !== undefined) out.tnum32 = v.tnum32;
  if (v.tnum64 !== undefined) out.tnum64 = v.tnum64;
  if (v.compoundOp !== undefined && v.compoundCmps !== undefined) {
    out.compoundOp = v.compoundOp;
    out.compoundCmps = v.compoundCmps;
    if (v.compoundComplete !== undefined) out.compoundComplete = v.compoundComplete;
  }
  if (v.sumMeta !== undefined) out.sumMeta = v.sumMeta;
  if (v.subFromMeta !== undefined) out.subFromMeta = v.subFromMeta;
  if (v.subDiffMeta !== undefined) out.subDiffMeta = v.subDiffMeta;
  if (v.subFromLenMeta !== undefined) out.subFromLenMeta = v.subFromLenMeta;
  if (v.ptrOffMeta !== undefined) out.ptrOffMeta = v.ptrOffMeta;
  if (v.andSrcMeta !== undefined) out.andSrcMeta = v.andSrcMeta;
  if (v.growMeta !== undefined) out.growMeta = v.growMeta;
  if (v.growGuard !== undefined) out.growGuard = v.growGuard;
  if (v.kind === "struct_ptr") {
    out.structName = v.structName;
    out.structSize = v.structSize;
    out.structAccess = v.structAccess;
  }
  return out;
}

function joinGrowMeta(a: GrowResultMeta | null | undefined, b: GrowResultMeta | null | undefined): GrowResultMeta | null {
  if (a === undefined || a === null || b === undefined || b === null) return null;
  if (a.memIdx !== b.memIdx || a.width !== b.width) return null;
  const newMinPages = a.newMinPages < b.newMinPages ? a.newMinPages : b.newMinPages;
  const prevMinPages = a.prevMinPages < b.prevMinPages ? a.prevMinPages : b.prevMinPages;
  const maxPages = a.maxPages < b.maxPages ? a.maxPages : b.maxPages;
  const deltaLo = a.deltaLo < b.deltaLo ? a.deltaLo : b.deltaLo;
  return {
    memIdx: a.memIdx,
    prevMinPages,
    newMinPages,
    maxPages,
    deltaLo,
    width: a.width,
  };
}

export function joinAbs(a: AbsVal, b: AbsVal): AbsVal {
  if (a.kind === "ref" && b.kind === "ref") {
    return makeRef(a.localIdx === b.localIdx ? a.localIdx : -1);
  }
  if (a.kind === "ref" || b.kind === "ref") {
    return makeRef();
  }
  const width: 32 | 64 = a.width === 64 || b.width === 64 ? 64 : 32;
  const sameWidth = a.width === b.width;
  const joinedT32 = sameWidth && width === 32 ? tnumJoin32(absTnum32(a), absTnum32(b)) : undefined;
  const joinedT64 = sameWidth && width === 64 ? tnumJoin64(absTnum64(a), absTnum64(b)) : undefined;
  const baseAlign = sameWidth ? minAlign(a.alignMod, b.alignMod) : 1;
  const tnumAlign =
    joinedT32 !== undefined
      ? tnumAlignMod32(joinedT32)
      : joinedT64 !== undefined
        ? tnumAlignMod64(joinedT64)
        : 1;
  const joinedAlign = maxAlign(baseAlign, tnumAlign);
  if (a.kind === "top" || b.kind === "top" || !sameWidth) {
    const out = makeTop(width, joinedAlign, joinedT32, joinedT64);
    const gm = joinGrowMeta(a.growMeta, b.growMeta);
    if (gm !== null) out.growMeta = gm;
    return out;
  }
  if (a.kind === "struct_ptr" && b.kind === "struct_ptr") {
    if (
      a.structName !== undefined &&
      a.structName === b.structName &&
      a.structSize !== undefined &&
      a.structSize === b.structSize &&
      a.structAccess !== undefined &&
      a.structAccess === b.structAccess
    ) {
      return makeStructPtr(
        a.structName,
        a.structSize,
        a.structAccess,
        a.lo < b.lo ? a.lo : b.lo,
        a.hi > b.hi ? a.hi : b.hi,
        a.localIdx === b.localIdx ? a.localIdx : -1,
        -1,
        width,
        joinedAlign,
        joinedT32,
        joinedT64,
      );
    }
    return makeTop(width, joinedAlign, joinedT32, joinedT64);
  }
  if (a.kind === "ptr" && b.kind === "ptr") {
    const aBuf = a.bufId ?? 0;
    const bBuf = b.bufId ?? 0;
    if (aBuf !== bBuf) {
      return makeTop(width, joinedAlign, joinedT32, joinedT64);
    }
    const maxMinusLen =
      a.maxMinusLen !== null && b.maxMinusLen !== null
        ? (a.maxMinusLen > b.maxMinusLen ? a.maxMinusLen : b.maxMinusLen)
        : null;
    return makePtr(
      a.lo < b.lo ? a.lo : b.lo,
      a.hi > b.hi ? a.hi : b.hi,
      maxMinusLen,
      a.localIdx === b.localIdx ? a.localIdx : -1,
      -1,
      width,
      joinedAlign,
      joinedT32,
      joinedT64,
      aBuf,
    );
  }
  const joinedRelMap = joinMaxMinusLenByBuf(a, b);
  const maxMinusLen = joinedRelMap !== undefined && joinedRelMap[0] !== undefined ? joinedRelMap[0] : null;
  if (a.kind === "len" && b.kind === "len") {
    const aIds = getLenBufIds(a);
    const bIds = getLenBufIds(b);
    if (sameBufIdList(aIds, bIds)) {
      const joinedEntryLen =
        a.entryLenParam !== undefined && a.entryLenParam === b.entryLenParam
          ? a.entryLenParam
          : -1;
      return makeLen(
        a.lo < b.lo ? a.lo : b.lo,
        a.hi > b.hi ? a.hi : b.hi,
        a.localIdx === b.localIdx ? a.localIdx : -1,
        -1,
        width,
        joinedAlign,
        joinedT32,
        joinedT64,
        aIds,
        joinedRelMap,
        joinedEntryLen,
      );
    }
  }
  if ((a.kind === "int" || a.kind === "len") && (b.kind === "int" || b.kind === "len")) {
    return withMaxMinusLenByBuf(
      makeIntW(
        width,
        a.lo < b.lo ? a.lo : b.lo,
        a.hi > b.hi ? a.hi : b.hi,
        maxMinusLen,
        -1,
        0,
        -1,
        joinedAlign,
        joinedT32,
        joinedT64,
      ),
      joinedRelMap,
    );
  }
  return makeTop(width, joinedAlign, joinedT32, joinedT64);
}

// ---------------------------------------------------------------------------
// Relational State (SumUpper / DiffUpper)
// ---------------------------------------------------------------------------

export function makeRelState(): RelState {
  return { sumUpper: new Map<string, SumUpperFact>(), diffUpper: new Map<string, DiffUpperFact>() };
}

function sumKey(a: number, b: number): string {
  return a < b ? `${String(a)}:${String(b)}` : `${String(b)}:${String(a)}`;
}

function diffKey(a: number, b: number): string {
  return `${String(a)}:${String(b)}`;
}

export function isSumFactFresh(f: SumUpperFact, localVersions: readonly number[]): boolean {
  return f.verA === localVersions[f.a] && f.verB === localVersions[f.b];
}

export function isDiffFactFresh(f: DiffUpperFact, localVersions: readonly number[]): boolean {
  return f.verA === localVersions[f.a] && f.verB === localVersions[f.b];
}

export function cloneRelState(
  rel: RelState,
  sourceVersions: readonly number[],
  remapVersions: readonly number[] | null = null,
): RelState {
  const out = makeRelState();
  rel.sumUpper.forEach((f, k) => {
    if (!isSumFactFresh(f, sourceVersions)) return;
    const cloned: SumUpperFact = {
      a: f.a,
      b: f.b,
      verA: remapVersions !== null ? (remapVersions[f.a] as number) : f.verA,
      verB: remapVersions !== null ? (remapVersions[f.b] as number) : f.verB,
      bound: f.bound,
    };
    if (f.boundIsLen === true) {
      cloned.boundIsLen = true;
      cloned.boundBufId = f.boundBufId ?? 0;
    }
    out.sumUpper.set(k, cloned);
  });
  rel.diffUpper.forEach((f, k) => {
    if (!isDiffFactFresh(f, sourceVersions)) return;
    out.diffUpper.set(k, {
      a: f.a,
      b: f.b,
      verA: remapVersions !== null ? (remapVersions[f.a] as number) : f.verA,
      verB: remapVersions !== null ? (remapVersions[f.b] as number) : f.verB,
      bound: f.bound,
    });
  });
  return out;
}

export function joinRelState(a: RelState, b: RelState): RelState {
  const out = makeRelState();
  a.sumUpper.forEach((fa, k) => {
    const fb = b.sumUpper.get(k);
    if (fb !== undefined) {
      const joined: SumUpperFact = {
        a: fa.a,
        b: fa.b,
        verA: -1,
        verB: -1,
        bound: fa.bound > fb.bound ? fa.bound : fb.bound,
      };
      if (fa.boundIsLen === true && fb.boundIsLen === true && (fa.boundBufId ?? 0) === (fb.boundBufId ?? 0)) {
        joined.boundIsLen = true;
        joined.boundBufId = fa.boundBufId ?? 0;
      }
      out.sumUpper.set(k, joined);
    }
  });
  a.diffUpper.forEach((fa, k) => {
    const fb = b.diffUpper.get(k);
    if (fb !== undefined) {
      out.diffUpper.set(k, {
        a: fa.a,
        b: fa.b,
        verA: -1,
        verB: -1,
        bound: fa.bound > fb.bound ? fa.bound : fb.bound,
      });
    }
  });
  return out;
}

function pruneStaleRel(rel: RelState, localVersions: readonly number[]): void {
  const deadSum: string[] = [];
  rel.sumUpper.forEach((f, k) => {
    if (!isSumFactFresh(f, localVersions)) deadSum.push(k);
  });
  for (let i = 0; i < deadSum.length; i++) rel.sumUpper.delete(deadSum[i]!);
  const deadDiff: string[] = [];
  rel.diffUpper.forEach((f, k) => {
    if (!isDiffFactFresh(f, localVersions)) deadDiff.push(k);
  });
  for (let i = 0; i < deadDiff.length; i++) rel.diffUpper.delete(deadDiff[i]!);
}

export function addSumUpperFact(
  rel: RelState,
  a: number,
  b: number,
  bound: number,
  localVersions: readonly number[],
  locals: AbsVal[] | null,
  propagate: boolean = true,
  boundIsLen: boolean = false,
  boundBufId: number = 0,
): void {
  if (a < 0 || b < 0 || a === b || !Number.isSafeInteger(bound) || bound < 0 || bound > WASM_SAFE_U64_MAX) return;
  if (!boundIsLen && bound > WASM_U32_MAX) return;
  const loIdx = a < b ? a : b;
  const hiIdx = a < b ? b : a;
  const k = sumKey(loIdx, hiIdx);
  const verA = localVersions[loIdx] as number;
  const verB = localVersions[hiIdx] as number;
  const existing = rel.sumUpper.get(k);
  let improved = false;
  if (existing !== undefined && isSumFactFresh(existing, localVersions)) {
    const sameBufLen =
      boundIsLen && existing.boundIsLen === true && (existing.boundBufId ?? 0) === boundBufId;
    if (bound < existing.bound || (boundIsLen && existing.boundIsLen !== true)) {
      if (!boundIsLen || existing.boundIsLen !== true || sameBufLen) {
        const nextFact: SumUpperFact = {
          a: loIdx,
          b: hiIdx,
          verA,
          verB,
          bound: bound < existing.bound ? bound : existing.bound,
        };
        if (boundIsLen) {
          nextFact.boundIsLen = true;
          nextFact.boundBufId = boundBufId;
        } else if (existing.boundIsLen === true) {
          nextFact.boundIsLen = true;
          nextFact.boundBufId = existing.boundBufId ?? 0;
        }
        rel.sumUpper.set(k, nextFact);
        improved = true;
      }
    }
  } else {
    if (rel.sumUpper.size >= MAX_REL_FACTS) {
      pruneStaleRel(rel, localVersions);
    }
    if (rel.sumUpper.size < MAX_REL_FACTS) {
      const nextFact: SumUpperFact = {
        a: loIdx,
        b: hiIdx,
        verA,
        verB,
        bound,
      };
      if (boundIsLen) {
        nextFact.boundIsLen = true;
        nextFact.boundBufId = boundBufId;
      }
      rel.sumUpper.set(k, nextFact);
      improved = true;
    }
  }
  if (locals !== null && !boundIsLen) {
    const refineOne = (idx: number, otherIdx: number): void => {
      const cur = locals[idx];
      const oth = locals[otherIdx];
      if (cur === undefined || cur.width !== 32) return;
      const otherLo = oth !== undefined && (oth.kind === "int" || oth.kind === "len") ? oth.lo : 0;
      const tight = bound - otherLo;
      if (tight < 0) return;
      if (cur.kind === "top") {
        locals[idx] = makeInt(0, tight, null, idx, 0, cur.localVersion, cur.alignMod, cur.tnum32);
      } else if (cur.kind === "int" && tight < cur.hi) {
        locals[idx] = withMaxMinusLenByBuf(
          makeInt(cur.lo, tight, cur.maxMinusLen, idx, 0, cur.localVersion, cur.alignMod, cur.tnum32),
          cur.maxMinusLenByBuf,
        );
      } else if (cur.kind === "len" && tight < cur.hi) {
        locals[idx] = makeLen(
          cur.lo,
          tight,
          idx,
          cur.localVersion,
          32,
          cur.alignMod,
          cur.tnum32,
          undefined,
          cur.lenBufIds,
          cur.maxMinusLenByBuf,
          cur.entryLenParam ?? -1,
        );
      }
    };
    refineOne(loIdx, hiIdx);
    refineOne(hiIdx, loIdx);
  }
  if (propagate && improved) {
    // 1-step propagation: (x - a <= d <= 0) && (a + b <= bound) => x + b <= bound + d.
    const derivedSums: { x: number; y: number; m: number }[] = [];
    rel.diffUpper.forEach((df) => {
      if (!isDiffFactFresh(df, localVersions) || df.bound > 0) return;
      if (df.b === loIdx && df.a !== hiIdx) {
        const nm = bound + df.bound;
        if (nm >= 0 && nm <= WASM_U32_MAX) derivedSums.push({ x: df.a, y: hiIdx, m: nm });
      } else if (df.b === hiIdx && df.a !== loIdx) {
        const nm = bound + df.bound;
        if (nm >= 0 && nm <= WASM_U32_MAX) derivedSums.push({ x: df.a, y: loIdx, m: nm });
      }
    });
    for (let i = 0; i < derivedSums.length; i++) {
      const ds = derivedSums[i]!;
      addSumUpperFact(rel, ds.x, ds.y, ds.m, localVersions, locals, false);
    }
  }
}

export function addDiffUpperFact(
  rel: RelState,
  a: number,
  b: number,
  bound: number,
  localVersions: readonly number[],
  propagate: boolean = true,
): void {
  if (a < 0 || b < 0 || a === b || !Number.isSafeInteger(bound)) return;
  const k = diffKey(a, b);
  const verA = localVersions[a] as number;
  const verB = localVersions[b] as number;
  const existing = rel.diffUpper.get(k);
  if (existing !== undefined && isDiffFactFresh(existing, localVersions)) {
    if (bound >= existing.bound) return;
    rel.diffUpper.set(k, { a, b, verA, verB, bound });
  } else {
    if (rel.diffUpper.size >= MAX_REL_FACTS) {
      pruneStaleRel(rel, localVersions);
    }
    if (rel.diffUpper.size < MAX_REL_FACTS) {
      rel.diffUpper.set(k, { a, b, verA, verB, bound });
    }
  }
  if (!propagate) return;
  const derivedDiffs: { x: number; y: number; d: number }[] = [];
  rel.diffUpper.forEach((f) => {
    if (!isDiffFactFresh(f, localVersions)) return;
    if (f.a === b && f.b !== a) {
      const nd = bound + f.bound;
      if (Number.isSafeInteger(nd)) derivedDiffs.push({ x: a, y: f.b, d: nd });
    } else if (f.b === a && f.a !== b) {
      const nd = f.bound + bound;
      if (Number.isSafeInteger(nd)) derivedDiffs.push({ x: f.a, y: b, d: nd });
    }
  });
  for (let i = 0; i < derivedDiffs.length; i++) {
    const dd = derivedDiffs[i]!;
    addDiffUpperFact(rel, dd.x, dd.y, dd.d, localVersions, false);
  }
  if (bound <= 0) {
    const derivedSums: { x: number; y: number; m: number }[] = [];
    rel.sumUpper.forEach((sf) => {
      if (!isSumFactFresh(sf, localVersions)) return;
      if (sf.a === b && sf.b !== a) {
        const nm = sf.bound + bound;
        if (nm >= 0 && nm <= WASM_U32_MAX) derivedSums.push({ x: a, y: sf.b, m: nm });
      } else if (sf.b === b && sf.a !== a) {
        const nm = sf.bound + bound;
        if (nm >= 0 && nm <= WASM_U32_MAX) derivedSums.push({ x: a, y: sf.a, m: nm });
      }
    });
    for (let i = 0; i < derivedSums.length; i++) {
      const ds = derivedSums[i]!;
      addSumUpperFact(rel, ds.x, ds.y, ds.m, localVersions, null);
    }
  }
}

export function getDiffUpper(rel: RelState | null, a: number, b: number, localVersions: readonly number[]): number | null {
  if (rel === null || a < 0 || b < 0) return null;
  if (a === b) return 0;
  const f = rel.diffUpper.get(diffKey(a, b));
  if (f === undefined || !isDiffFactFresh(f, localVersions)) return null;
  return f.bound;
}

export function getSumUpper(rel: RelState | null, a: number, b: number, localVersions: readonly number[]): number | null {
  if (rel === null || a < 0 || b < 0 || a === b) return null;
  const f = rel.sumUpper.get(sumKey(a, b));
  if (f === undefined || f.boundIsLen === true || !isSumFactFresh(f, localVersions)) return null;
  return f.bound;
}

export function tightenLocalsFromSumUpper(
  rel: RelState,
  locals: AbsVal[],
  localVersions: readonly number[],
  onlyInvolving: number = -1,
): void {
  rel.sumUpper.forEach((f) => {
    if (!isSumFactFresh(f, localVersions)) return;
    if (onlyInvolving >= 0 && f.a !== onlyInvolving && f.b !== onlyInvolving) return;
    const va = locals[f.a];
    const vb = locals[f.b];
    if (va === undefined || vb === undefined || va.width !== vb.width) return;
    if (f.boundIsLen === true) {
      const fBufId = f.boundBufId ?? 0;
      const tightenPtrFromOther = (pIdx: number, pv: AbsVal, ov: AbsVal): void => {
        if (pv.kind !== "ptr" || (ov.kind !== "int" && ov.kind !== "len")) return;
        const pBuf = pv.bufId ?? 0;
        if (pBuf !== fBufId) return;
        const tightHi = f.bound >= ov.lo ? f.bound - ov.lo : 0;
        const tightRel = -ov.lo;
        const nextHi = tightHi < pv.hi ? tightHi : pv.hi;
        const nextRel = pv.maxMinusLen === null || tightRel < pv.maxMinusLen ? tightRel : pv.maxMinusLen;
        if (nextHi !== pv.hi || nextRel !== pv.maxMinusLen) {
          const nextLo = pv.lo <= nextHi ? pv.lo : nextHi;
          locals[pIdx] = makePtr(nextLo, nextHi, nextRel, pIdx, pv.localVersion, pv.width, pv.alignMod, pv.tnum32, pv.tnum64, pBuf);
        }
      };
      tightenPtrFromOther(f.a, va, vb);
      tightenPtrFromOther(f.b, vb, va);
      return;
    }
    if (va.width === 32 && vb.width === 32) {
      if (vb.kind === "int" || vb.kind === "len") {
        const tightA = f.bound - vb.lo;
        if (tightA >= 0) {
          if (va.kind === "top") {
            locals[f.a] = makeInt(0, tightA, null, f.a, 0, va.localVersion, va.alignMod, va.tnum32);
          } else if (va.kind === "int" && tightA < va.hi) {
            locals[f.a] = withMaxMinusLenByBuf(
              makeInt(va.lo, tightA, va.maxMinusLen, f.a, 0, va.localVersion, va.alignMod, va.tnum32),
              va.maxMinusLenByBuf,
            );
          } else if (va.kind === "len" && tightA < va.hi) {
            locals[f.a] = makeLen(
              va.lo,
              tightA,
              f.a,
              va.localVersion,
              32,
              va.alignMod,
              va.tnum32,
              undefined,
              va.lenBufIds,
              va.maxMinusLenByBuf,
              va.entryLenParam ?? -1,
            );
          }
        }
      }
      const va2 = locals[f.a]!;
      if (va2.kind === "int" || va2.kind === "len") {
        const tightB = f.bound - va2.lo;
        if (tightB >= 0) {
          if (vb.kind === "top") {
            locals[f.b] = makeInt(0, tightB, null, f.b, 0, vb.localVersion, vb.alignMod, vb.tnum32);
          } else if (vb.kind === "int" && tightB < vb.hi) {
            locals[f.b] = withMaxMinusLenByBuf(
              makeInt(vb.lo, tightB, vb.maxMinusLen, f.b, 0, vb.localVersion, vb.alignMod, vb.tnum32),
              vb.maxMinusLenByBuf,
            );
          } else if (vb.kind === "len" && tightB < vb.hi) {
            locals[f.b] = makeLen(
              vb.lo,
              tightB,
              f.b,
              vb.localVersion,
              32,
              vb.alignMod,
              vb.tnum32,
              undefined,
              vb.lenBufIds,
              vb.maxMinusLenByBuf,
              vb.entryLenParam ?? -1,
            );
          }
        }
      }
    }
  });
}

export function tightenLocalsFromDiffUpper(
  rel: RelState,
  locals: AbsVal[],
  localVersions: readonly number[],
  onlyB: number = -1,
): void {
  rel.diffUpper.forEach((f) => {
    if (!isDiffFactFresh(f, localVersions)) return;
    if (onlyB >= 0 && f.b !== onlyB) return;
    const va = locals[f.a];
    const vb = locals[f.b];
    if (va === undefined || vb === undefined || va.width !== vb.width) return;
    if (vb.kind !== "int" && vb.kind !== "len") return;
    const maxB = va.width === 64 ? WASM_SAFE_U64_MAX : WASM_U32_MAX;
    const tightHi = vb.hi + f.bound;
    const tightRel = vb.maxMinusLen !== null ? vb.maxMinusLen + f.bound : null;
    if (tightHi < 0 || tightHi > maxB) return;
    if (va.kind === "ptr") {
      const pBuf = va.bufId ?? 0;
      const vbRel = getMaxMinusLenForBuf(vb, pBuf);
      const ptrTightRel = vbRel !== null ? vbRel + f.bound : null;
      const nextHi = tightHi < va.hi ? tightHi : va.hi;
      const nextRel =
        ptrTightRel !== null && (va.maxMinusLen === null || ptrTightRel < va.maxMinusLen) ? ptrTightRel : va.maxMinusLen;
      if (nextHi !== va.hi || nextRel !== va.maxMinusLen) {
        const nextLo = va.lo <= nextHi ? va.lo : nextHi;
        locals[f.a] = makePtr(nextLo, nextHi, nextRel, f.a, va.localVersion, va.width, va.alignMod, va.tnum32, va.tnum64, pBuf);
      }
    } else if (va.kind === "int") {
      const mergedMap = minMaxMinusLenByBuf(va, vb, f.bound);
      const nextHi = tightHi < va.hi ? tightHi : va.hi;
      const nextRel = mergedMap !== undefined ? (mergedMap[0] ?? null) : (tightRel !== null && (va.maxMinusLen === null || tightRel < va.maxMinusLen) ? tightRel : va.maxMinusLen);
      if (nextHi !== va.hi || nextRel !== va.maxMinusLen || mergedMap !== undefined) {
        const nextLo = va.lo <= nextHi ? va.lo : nextHi;
        locals[f.a] = withMaxMinusLenByBuf(
          makeIntW(va.width, nextLo, nextHi, nextRel, f.a, 0, va.localVersion, va.alignMod, va.tnum32, va.tnum64),
          mergedMap,
        );
      }
    } else if (va.kind === "top" && va.width === 32) {
      const shiftedMap = shiftMaxMinusLenByBuf(vb, f.bound);
      const topRel0 = shiftedMap !== undefined ? (shiftedMap[0] ?? null) : tightRel;
      locals[f.a] = withMaxMinusLenByBuf(
        makeInt(0, tightHi, topRel0, f.a, 0, va.localVersion, va.alignMod, va.tnum32),
        shiftedMap,
      );
    }
  });
}

// ---------------------------------------------------------------------------
// Scalar Transfer Functions (i32 & i64)
// ---------------------------------------------------------------------------

export function evalI32Add(
  a: AbsVal,
  b: AbsVal,
  maxInputBytes: number,
  rel: RelState | null = null,
  localVersions: readonly number[] | null = null,
): AbsVal {
  const t = tnumAdd32(absTnum32(a), absTnum32(b));
  const al = maxAlign(minAlign(a.alignMod, b.alignMod), tnumAlignMod32(t));
  if (a.kind === "int" && b.kind === "int" && a.lo === a.hi && b.lo === b.hi) {
    return makeConst((a.lo + b.lo) >>> 0);
  }
  if (a.kind === "struct_ptr" && (b.kind === "int" || b.kind === "len")) {
    const sSize = a.structSize ?? 0;
    if (a.structName === undefined || a.structAccess === undefined || a.hi + b.hi > WASM_U32_MAX || a.hi + b.hi > sSize) {
      return makeTop(32, al, t);
    }
    return makeStructPtr(a.structName, sSize, a.structAccess, a.lo + b.lo, a.hi + b.hi, -1, -1, 32, al, t);
  }
  if ((a.kind === "int" || a.kind === "len") && b.kind === "struct_ptr") {
    return evalI32Add(b, a, maxInputBytes, rel, localVersions);
  }
  if (a.kind === "ptr" && (b.kind === "int" || b.kind === "len")) {
    let ptrLocalIdx = -1;
    let ptrLocalVersion = -1;
    let ptrLocalOffset = 0;
    if (a.localIdx >= 0 && b.kind === "int" && b.lo === b.hi && b.lo <= WASM_MAX_STEP_MAGNITUDE) {
      ptrLocalIdx = a.localIdx;
      ptrLocalVersion = a.localVersion;
      ptrLocalOffset = a.localOffset + b.lo;
    }
    if (a.hi + b.hi > WASM_U32_MAX) {
      const top = makeTop(32, al, t);
      top.localIdx = ptrLocalIdx;
      top.localVersion = ptrLocalVersion;
      top.localOffset = ptrLocalOffset;
      return top;
    }
    const bufId = a.bufId ?? 0;
    const bRel = getMaxMinusLenForBuf(b, bufId);
    let newMaxMinusLen: number | null = null;
    if (a.lo === 0 && a.hi === 0 && bRel !== null) {
      newMaxMinusLen = bRel;
    } else if (a.maxMinusLen !== null && b.kind === "int" && b.lo === b.hi && b.lo <= maxInputBytes) {
      newMaxMinusLen = a.maxMinusLen + b.lo;
    }
    const out = makePtr(a.lo + b.lo, a.hi + b.hi, newMaxMinusLen, ptrLocalIdx, ptrLocalVersion, 32, al, t, undefined, bufId);
    out.localOffset = ptrLocalOffset;
    const bFresh = b.localIdx >= 0 && (localVersions === null || b.localVersion === localVersions[b.localIdx]);
    if (a.lo === 0 && a.hi === 0 && bFresh && b.localOffset >= 0) {
      out.ptrOffMeta = { offLocal: b.localIdx, offVer: b.localVersion, offConst: b.localOffset };
    } else if (a.ptrOffMeta !== undefined && a.ptrOffMeta !== null && b.kind === "int" && b.lo === b.hi) {
      out.ptrOffMeta = {
        offLocal: a.ptrOffMeta.offLocal,
        offVer: a.ptrOffMeta.offVer,
        offConst: a.ptrOffMeta.offConst + b.lo,
      };
    }
    return out;
  }
  if ((a.kind === "int" || a.kind === "len") && b.kind === "ptr") {
    return evalI32Add(b, a, maxInputBytes, rel, localVersions);
  }

  let sumMeta: SumMeta | null = null;
  if (
    a.localIdx >= 0 &&
    a.localOffset === 0 &&
    b.localIdx >= 0 &&
    b.localOffset === 0 &&
    a.localIdx !== b.localIdx &&
    (localVersions === null || (a.localVersion === localVersions[a.localIdx] && b.localVersion === localVersions[b.localIdx]))
  ) {
    const noWrap =
      (a.kind === "int" || a.kind === "len") &&
      (b.kind === "int" || b.kind === "len") &&
      a.hi + b.hi <= WASM_U32_MAX;
    sumMeta = {
      aLocal: a.localIdx,
      aVer: a.localVersion,
      bLocal: b.localIdx,
      bVer: b.localVersion,
      noWrap,
    };
  }

  let relHi: number | null = null;
  if (rel !== null && localVersions !== null) {
    const tryRelPair = (base: AbsVal, idx: AbsVal): void => {
      if (
        base.localIdx < 0 ||
        base.localOffset !== 0 ||
        idx.localIdx < 0 ||
        idx.localOffset < 0 ||
        base.localVersion !== localVersions[base.localIdx] ||
        idx.localVersion !== localVersions[idx.localIdx]
      ) {
        return;
      }
      if (idx.localOffset === 0 && base.localIdx !== idx.localIdx) {
        const direct = getSumUpper(rel, base.localIdx, idx.localIdx, localVersions);
        if (direct !== null && (relHi === null || direct < relHi)) {
          relHi = direct;
        }
      }
      rel.sumUpper.forEach((sf) => {
        if (!isSumFactFresh(sf, localVersions) || sf.boundIsLen === true) return;
        let boundLocal = -1;
        if (sf.a === base.localIdx) boundLocal = sf.b;
        else if (sf.b === base.localIdx) boundLocal = sf.a;
        else return;
        const d = getDiffUpper(rel, idx.localIdx, boundLocal, localVersions);
        if (d !== null && d + idx.localOffset <= 0) {
          const cand = sf.bound + d + idx.localOffset;
          if (cand >= 0 && cand <= WASM_U32_MAX && (relHi === null || cand < relHi)) {
            relHi = cand;
          }
        }
      });
    };
    tryRelPair(a, b);
    tryRelPair(b, a);
  }

  let localIdx = -1;
  let localVersion = -1;
  let localOffset = 0;
  if (a.localIdx >= 0 && b.kind === "int" && b.lo === b.hi && b.lo <= WASM_MAX_STEP_MAGNITUDE) {
    localIdx = a.localIdx;
    localVersion = a.localVersion;
    localOffset = a.localOffset + b.lo;
  } else if (b.localIdx >= 0 && a.kind === "int" && a.lo === a.hi && a.lo <= WASM_MAX_STEP_MAGNITUDE) {
    localIdx = b.localIdx;
    localVersion = b.localVersion;
    localOffset = b.localOffset + a.lo;
  }

  if ((a.kind === "int" || a.kind === "len") && (b.kind === "int" || b.kind === "len")) {
    const rawHi = a.hi + b.hi;
    const effHi = relHi !== null && relHi < rawHi ? relHi : rawHi;
    if (effHi > WASM_U32_MAX) {
      const top = makeTop(32, al, t);
      top.localIdx = localIdx;
      top.localVersion = localVersion;
      top.localOffset = localOffset;
      if (sumMeta !== null) top.sumMeta = sumMeta;
      return top;
    }
    let relMap: (number | null)[] | undefined = undefined;
    if (b.lo === b.hi) {
      relMap = shiftMaxMinusLenByBuf(a, b.lo);
    } else if (a.lo === a.hi) {
      relMap = shiftMaxMinusLenByBuf(b, a.lo);
    }
    const maxMinusLen = relMap !== undefined && relMap[0] !== undefined ? relMap[0] : null;
    const loSum = a.lo + b.lo <= effHi ? a.lo + b.lo : 0;
    const out = withMaxMinusLenByBuf(
      makeInt(loSum, effHi, maxMinusLen, localIdx, localOffset, localVersion, al, t),
      relMap,
    );
    if (sumMeta !== null) {
      out.sumMeta = {
        aLocal: sumMeta.aLocal,
        aVer: sumMeta.aVer,
        bLocal: sumMeta.bLocal,
        bVer: sumMeta.bVer,
        noWrap: true,
      };
    }
    return out;
  }
  if (relHi !== null && relHi <= WASM_U32_MAX) {
    const out = makeInt(0, relHi, null, localIdx, localOffset, localVersion, al, t);
    if (sumMeta !== null) {
      out.sumMeta = {
        aLocal: sumMeta.aLocal,
        aVer: sumMeta.aVer,
        bLocal: sumMeta.bLocal,
        bVer: sumMeta.bVer,
        noWrap: true,
      };
    }
    return out;
  }
  const top = makeTop(32, al, t);
  top.localIdx = localIdx;
  top.localVersion = localVersion;
  top.localOffset = localOffset;
  if (sumMeta !== null) top.sumMeta = sumMeta;
  return top;
}

export function evalI32Sub(
  a: AbsVal,
  b: AbsVal,
  rel: RelState | null = null,
  localVersions: readonly number[] | null = null,
): AbsVal {
  const t = tnumSub32(absTnum32(a), absTnum32(b));
  const al = maxAlign(minAlign(a.alignMod, b.alignMod), tnumAlignMod32(t));
  if (a.kind === "int" && b.kind === "int" && a.lo === a.hi && b.lo === b.hi) {
    return makeConst((a.lo - b.lo) >>> 0);
  }
  const aFreshLocal =
    a.localIdx >= 0 && a.localOffset === 0 && (localVersions === null || a.localVersion === localVersions[a.localIdx]);
  const bFreshLocal =
    b.localIdx >= 0 && b.localOffset === 0 && (localVersions === null || b.localVersion === localVersions[b.localIdx]);
  const bFreshAnyOffset =
    b.localIdx >= 0 && b.localOffset >= 0 && (localVersions === null || b.localVersion === localVersions[b.localIdx]);

  // Single-base pointer difference (same buffer ID only) and non-underflowing pointer retreat.
  if (a.kind === "ptr" && b.kind === "ptr" && (a.bufId ?? 0) === (b.bufId ?? 0) && a.lo >= b.hi) {
    const lo = a.lo - b.hi;
    const hi = a.hi - b.lo;
    const bufId = a.bufId ?? 0;
    const nextRel =
      a.maxMinusLen !== null && Number.isSafeInteger(a.maxMinusLen - b.lo) ? a.maxMinusLen - b.lo : null;
    const relMap = nextRel !== null ? setMaxMinusLenForBuf(undefined, bufId, nextRel) : undefined;
    return withMaxMinusLenByBuf(makeInt(lo, hi, bufId === 0 ? nextRel : null, -1, 0, -1, al, t), relMap);
  }
  if (a.kind === "ptr" && (b.kind === "int" || b.kind === "len") && a.lo >= b.hi) {
    const bufId = a.bufId ?? 0;
    const nextRel =
      a.maxMinusLen !== null && Number.isSafeInteger(a.maxMinusLen - b.lo) ? a.maxMinusLen - b.lo : null;
    return makePtr(a.lo - b.hi, a.hi - b.lo, nextRel, -1, -1, 32, al, t, undefined, bufId);
  }
  if ((a.kind === "int" || a.kind === "len") && (b.kind === "int" || b.kind === "len") && a.lo >= b.hi) {
    const lo = a.lo - b.hi;
    const hi = a.hi - b.lo;
    let relMap = shiftMaxMinusLenByBuf(a, -b.lo);
    if (a.kind === "len") {
      const aIds = getLenBufIds(a);
      for (let i = 0; i < aIds.length; i++) {
        relMap = setMaxMinusLenForBuf(relMap, aIds[i] as number, -b.lo);
      }
    }
    const maxMinusLen = relMap !== undefined && relMap[0] !== undefined ? relMap[0] : null;
    const out = withMaxMinusLenByBuf(makeInt(lo, hi, maxMinusLen, -1, 0, -1, al, t), relMap);
    if (bFreshLocal) {
      out.subFromMeta = { bound: a.hi, subLocal: b.localIdx, subVer: b.localVersion };
    }
    if (a.kind === "len" && bFreshAnyOffset) {
      out.subFromLenMeta = {
        subLocal: b.localIdx,
        subVer: b.localVersion,
        subOffset: b.localOffset,
        lenBufIds: getLenBufIds(a),
      };
    }
    if (aFreshLocal) {
      out.subDiffMeta = { aLocal: a.localIdx, aVer: a.localVersion, minSub: b.lo };
    }
    return out;
  }

  // Difference-bound `len - i` when `i.maxMinusLen[k] <= 0` for any buffer `k` of `len` (Miné 2006 DBM):
  // Since `a.kind === "len"` holds exact entry length `L_k` and `b <= L_k + bRel <= L_k`,
  // `a - b >= -bRel >= 0` cannot underflow, `a - b <= a.hi - b.lo`, and `(a - b) - L_k <= -b.lo`.
  if (a.kind === "len" && (b.kind === "int" || b.kind === "len")) {
    const aIds = getLenBufIds(a);
    let bestBRel: number | null = null;
    for (let i = 0; i < aIds.length; i++) {
      const r = getMaxMinusLenForBuf(b, aIds[i] as number);
      if (r !== null && r <= 0 && (bestBRel === null || r < bestBRel)) {
        bestBRel = r;
      }
    }
    if (bestBRel !== null) {
      const lo = bestBRel === 0 ? 0 : -bestBRel;
      const rawHi = a.hi >= b.lo ? a.hi - b.lo : 0;
      const hi = rawHi >= lo ? rawHi : lo;
      let relMap: (number | null)[] | undefined = undefined;
      for (let i = 0; i < aIds.length; i++) {
        relMap = setMaxMinusLenForBuf(relMap, aIds[i] as number, -b.lo);
      }
      const maxMinusLen = relMap !== undefined && relMap[0] !== undefined ? relMap[0] : null;
      const out = withMaxMinusLenByBuf(makeInt(lo, hi, maxMinusLen, -1, 0, -1, al, t), relMap);
      if (bFreshLocal) {
        out.subFromMeta = { bound: a.hi, subLocal: b.localIdx, subVer: b.localVersion };
      }
      if (bFreshAnyOffset) {
        out.subFromLenMeta = {
          subLocal: b.localIdx,
          subVer: b.localVersion,
          subOffset: b.localOffset,
          lenBufIds: aIds,
        };
      }
      if (aFreshLocal) {
        out.subDiffMeta = { aLocal: a.localIdx, aVer: a.localVersion, minSub: b.lo };
      }
      return out;
    }
  }

  // Relational non-underflowing subtraction: when `b <= a + d` with `d <= 0`, `a - b >= -d >= 0` cannot underflow.
  if (rel !== null && localVersions !== null && aFreshLocal && bFreshLocal && a.kind !== "ptr" && b.kind !== "ptr") {
    const d = getDiffUpper(rel, b.localIdx, a.localIdx, localVersions);
    if (d !== null && d <= 0) {
      const lo = d === 0 ? 0 : -d;
      const bLo = b.kind === "int" || b.kind === "len" ? b.lo : 0;
      const aHi = a.kind === "int" || a.kind === "len" ? a.hi : WASM_U32_MAX;
      const hi = aHi >= bLo ? (aHi - bLo >= lo ? aHi - bLo : lo) : WASM_U32_MAX;
      let relMap: (number | null)[] | undefined = undefined;
      if (a.kind === "len") {
        const aIds = getLenBufIds(a);
        for (let i = 0; i < aIds.length; i++) {
          relMap = setMaxMinusLenForBuf(relMap, aIds[i] as number, -bLo);
        }
      } else if (a.kind === "int") {
        relMap = shiftMaxMinusLenByBuf(a, -bLo);
      }
      const maxMinusLen = relMap !== undefined && relMap[0] !== undefined ? relMap[0] : null;
      const out = withMaxMinusLenByBuf(makeInt(lo, hi, maxMinusLen, -1, 0, -1, al, t), relMap);
      if (a.kind === "int" || a.kind === "len") {
        out.subFromMeta = { bound: a.hi, subLocal: b.localIdx, subVer: b.localVersion };
      }
      if (a.kind === "len") {
        out.subFromLenMeta = {
          subLocal: b.localIdx,
          subVer: b.localVersion,
          subOffset: 0,
          lenBufIds: getLenBufIds(a),
        };
      }
      out.subDiffMeta = { aLocal: a.localIdx, aVer: a.localVersion, minSub: bLo };
      return out;
    }
  }
  return makeTop(32, al, t);
}

export function evalI32And(a: AbsVal, b: AbsVal): AbsVal {
  if (a.kind === "int" && b.kind === "int" && a.lo === a.hi && b.lo === b.hi) {
    return makeConst((a.lo & b.lo) >>> 0);
  }
  const t = tnumAnd32(absTnum32(a), absTnum32(b));
  const al = maxAlign(maxAlign(a.alignMod, b.alignMod), tnumAlignMod32(t));
  let maskMeta: AlignMaskMeta | null = null;
  if (a.localIdx >= 0 && b.kind === "int" && b.lo === b.hi && (b.lo === 1 || b.lo === 3 || b.lo === 7 || b.lo === 15)) {
    maskMeta = {
      localIdx: a.localIdx,
      localVersion: a.localVersion,
      localOffset: a.localOffset,
      align: (b.lo + 1) as 2 | 4 | 8 | 16,
    };
  } else if (b.localIdx >= 0 && a.kind === "int" && a.lo === a.hi && (a.lo === 1 || a.lo === 3 || a.lo === 7 || a.lo === 15)) {
    maskMeta = {
      localIdx: b.localIdx,
      localVersion: b.localVersion,
      localOffset: b.localOffset,
      align: (a.lo + 1) as 2 | 4 | 8 | 16,
    };
  }
  let hi = tnumMax32(t);
  const aInt = a.kind === "int" || a.kind === "len";
  const bInt = b.kind === "int" || b.kind === "len";
  if (aInt && a.hi < hi) hi = a.hi;
  if (bInt && b.hi < hi) hi = b.hi;
  const relMap = minMaxMinusLenByBuf(aInt ? a : null, bInt ? b : null);
  const maxMinusLen = relMap !== undefined && relMap[0] !== undefined ? relMap[0] : null;
  const tLo = tnumMin32(t);
  const lo = tLo <= hi ? tLo : 0;
  let andSrcMeta: AndSrcMeta | null = null;
  if (a.localIdx >= 0 && a.localOffset === 0) {
    andSrcMeta = { srcLocal: a.localIdx, srcVer: a.localVersion };
  } else if (b.localIdx >= 0 && b.localOffset === 0) {
    andSrcMeta = { srcLocal: b.localIdx, srcVer: b.localVersion };
  }
  const out =
    hi < WASM_U32_MAX || lo > 0
      ? withAlign(withMaxMinusLenByBuf(makeInt(lo, hi, maxMinusLen, -1, 0, -1, al, t), relMap), al, maskMeta)
      : withAlign(makeTop(32, al, t), al, maskMeta);
  if (andSrcMeta !== null) out.andSrcMeta = andSrcMeta;
  return out;
}

/** Exact `tnum_or` + unsigned interval transfer for `i32.or` (Linux eBPF `tnum_or`, Warren Ch. 4). */
export function evalI32Or(a: AbsVal, b: AbsVal): AbsVal {
  if (a.kind === "int" && b.kind === "int" && a.lo === a.hi && b.lo === b.hi) {
    return makeConst((a.lo | b.lo) >>> 0);
  }
  const t = tnumOr32(absTnum32(a), absTnum32(b));
  const al = maxAlign(minAlign(a.alignMod, b.alignMod), tnumAlignMod32(t));
  let hi = tnumMax32(t);
  if ((a.kind === "int" || a.kind === "len") && (b.kind === "int" || b.kind === "len")) {
    const sumHi = a.hi + b.hi;
    if (sumHi <= WASM_U32_MAX && sumHi < hi) hi = sumHi;
  }
  const aLo = a.kind === "int" || a.kind === "len" ? a.lo : 0;
  const bLo = b.kind === "int" || b.kind === "len" ? b.lo : 0;
  const tLo = tnumMin32(t);
  let lo = aLo > bLo ? aLo : bLo;
  if (tLo > lo) lo = tLo;
  if (lo > hi) lo = tLo <= hi ? tLo : 0;
  if (lo === 0 && hi === WASM_U32_MAX) {
    return makeTop(32, al, t);
  }
  return makeInt(lo, hi, null, -1, 0, -1, al, t);
}

/** Exact `tnum_xor` + unsigned interval transfer for `i32.xor` (Linux eBPF `tnum_xor`, Warren Ch. 4). */
export function evalI32Xor(a: AbsVal, b: AbsVal): AbsVal {
  if (a.kind === "int" && b.kind === "int" && a.lo === a.hi && b.lo === b.hi) {
    return makeConst((a.lo ^ b.lo) >>> 0);
  }
  const t = tnumXor32(absTnum32(a), absTnum32(b));
  const al = maxAlign(minAlign(a.alignMod, b.alignMod), tnumAlignMod32(t));
  let hi = tnumMax32(t);
  if ((a.kind === "int" || a.kind === "len") && (b.kind === "int" || b.kind === "len")) {
    const sumHi = a.hi + b.hi;
    if (sumHi <= WASM_U32_MAX && sumHi < hi) hi = sumHi;
  }
  const tLo = tnumMin32(t);
  const lo = tLo <= hi ? tLo : 0;
  if (lo === 0 && hi === WASM_U32_MAX) {
    return makeTop(32, al, t);
  }
  return makeInt(lo, hi, null, -1, 0, -1, al, t);
}

/** Exact unsigned `i32.div_u` interval + power-of-two `tnum` transfer (LLVM `ConstantRange::udiv`). */
export function evalI32DivU(a: AbsVal, b: AbsVal): AbsVal {
  const bBounded = b.kind === "int" || b.kind === "len";
  if (bBounded && b.hi === 0) return makeTop(32);
  if (a.kind === "int" && b.kind === "int" && a.lo === a.hi && b.lo === b.hi && b.lo >= 1) {
    return makeConst(Math.floor((a.lo >>> 0) / (b.lo >>> 0)));
  }
  const aBounded = a.kind === "int" || a.kind === "len";
  const aLo = aBounded ? a.lo : 0;
  const aHi = aBounded ? a.hi : WASM_U32_MAX;
  const effBLo = bBounded && b.lo >= 1 ? b.lo : 1;
  const effBHi = bBounded ? b.hi : WASM_U32_MAX;
  const lo = Math.floor(aLo / effBHi);
  const hi = Math.floor(aHi / effBLo);
  const relMap = aBounded ? copyMaxMinusLenByBuf(a) : undefined;
  const maxMinusLen = relMap !== undefined && relMap[0] !== undefined ? relMap[0] : null;
  let t: Tnum32 | undefined = undefined;
  if (b.kind === "int" && b.lo === b.hi && b.lo >= 1 && ((b.lo & (b.lo - 1)) === 0)) {
    const shift = 31 - Math.clz32(b.lo >>> 0);
    t = tnumRshift32(absTnum32(a), shift);
  }
  if (lo === 0 && hi === WASM_U32_MAX && relMap === undefined && t === undefined) {
    return makeTop(32);
  }
  return withMaxMinusLenByBuf(
    makeInt(lo, hi, maxMinusLen, -1, 0, -1, t !== undefined ? tnumAlignMod32(t) : 1, t),
    relMap,
  );
}

/** Exact unsigned `i32.rem_u` interval + alignment transfer (LLVM `ConstantRange::urem`, Linux eBPF `scalar_min_max_mod`). */
export function evalI32RemU(a: AbsVal, b: AbsVal): AbsVal {
  const bBounded = b.kind === "int" || b.kind === "len";
  if (bBounded && b.hi === 0) return makeTop(32);
  if (a.kind === "int" && b.kind === "int" && a.lo === a.hi && b.lo === b.hi && b.lo >= 1) {
    return makeConst((a.lo >>> 0) % (b.lo >>> 0));
  }
  const aBounded = a.kind === "int" || a.kind === "len";
  const al = minAlign(a.alignMod, b.alignMod);
  // If `a < b` is guaranteed (`a.hi < b.lo` and `b.lo >= 1`), `a % b === a`.
  if (aBounded && bBounded && b.lo >= 1 && a.hi < b.lo) {
    const relMap = copyMaxMinusLenByBuf(a);
    return withMaxMinusLenByBuf(makeInt(a.lo, a.hi, a.maxMinusLen, -1, 0, -1, a.alignMod, absTnum32(a)), relMap);
  }
  let hi = WASM_U32_MAX;
  if (aBounded && a.hi < hi) hi = a.hi;
  if (bBounded && b.hi >= 1 && b.hi - 1 < hi) hi = b.hi - 1;
  const relMap = minMaxMinusLenByBuf(aBounded ? a : null, bBounded && b.hi >= 1 ? b : null, -1);
  const maxMinusLen = relMap !== undefined && relMap[0] !== undefined ? relMap[0] : null;
  let t: Tnum32 | undefined = undefined;
  if (b.kind === "int" && b.lo === b.hi && b.lo >= 1 && ((b.lo & (b.lo - 1)) === 0)) {
    t = tnumAnd32(absTnum32(a), tnumConst32((b.lo - 1) >>> 0));
  }
  const effAl = t !== undefined ? maxAlign(al, tnumAlignMod32(t)) : al;
  const lo = t !== undefined && tnumMin32(t) <= hi ? tnumMin32(t) : 0;
  if (lo === 0 && hi === WASM_U32_MAX && relMap === undefined && t === undefined) {
    return makeTop(32, effAl);
  }
  return withMaxMinusLenByBuf(makeInt(lo, hi, maxMinusLen, -1, 0, -1, effAl, t), relMap);
}

/** Sound `i32.div_s` transfer (folds constants and delegates proven non-negative operands to `evalI32DivU`). */
export function evalI32DivS(a: AbsVal, b: AbsVal): AbsVal {
  if (a.kind === "int" && b.kind === "int" && a.lo === a.hi && b.lo === b.hi) {
    const ai = a.lo | 0;
    const bi = b.lo | 0;
    if (bi === 0 || (ai === WASM_I32_MIN && bi === -1)) return makeTop(32);
    return makeConst(Math.trunc(ai / bi) >>> 0);
  }
  if (
    (a.kind === "int" || a.kind === "len") &&
    (b.kind === "int" || b.kind === "len") &&
    a.hi <= WASM_I32_MAX &&
    b.hi <= WASM_I32_MAX &&
    b.hi >= 1
  ) {
    return evalI32DivU(a, b);
  }
  return makeTop(32);
}

/** Sound `i32.rem_s` transfer (folds constants and delegates proven non-negative operands to `evalI32RemU`). */
export function evalI32RemS(a: AbsVal, b: AbsVal): AbsVal {
  if (a.kind === "int" && b.kind === "int" && a.lo === a.hi && b.lo === b.hi) {
    const ai = a.lo | 0;
    const bi = b.lo | 0;
    if (bi === 0) return makeTop(32);
    return makeConst((ai % bi) >>> 0);
  }
  if (
    (a.kind === "int" || a.kind === "len") &&
    (b.kind === "int" || b.kind === "len") &&
    a.hi <= WASM_I32_MAX &&
    b.hi <= WASM_I32_MAX &&
    b.hi >= 1
  ) {
    return evalI32RemU(a, b);
  }
  return makeTop(32);
}

export function evalI32ShrU(a: AbsVal, b: AbsVal): AbsVal {
  if (a.kind === "int" && b.kind === "int" && a.lo === a.hi && b.lo === b.hi) {
    return makeConst(a.lo >>> (b.lo & 31));
  }
  if (b.kind === "int" && b.lo === b.hi) {
    const shift = b.lo & 31;
    const t = tnumRshift32(absTnum32(a), shift);
    const al = tnumAlignMod32(t);
    if (a.kind === "int" || a.kind === "len") {
      return withMaxMinusLenByBuf(
        makeInt(a.lo >>> shift, a.hi >>> shift, a.maxMinusLen, -1, 0, -1, al, t),
        copyMaxMinusLenByBuf(a),
      );
    }
    if (shift > 0) {
      return makeInt(tnumMin32(t), tnumMax32(t), null, -1, 0, -1, al, t);
    }
    return makeTop(32, al, t);
  }
  return makeTop(32);
}

export function evalI32ShrS(a: AbsVal, b: AbsVal): AbsVal {
  if (a.kind === "int" && b.kind === "int" && a.lo === a.hi && b.lo === b.hi) {
    return makeConst(((a.lo | 0) >> (b.lo & 31)) >>> 0);
  }
  if (b.kind === "int" && b.lo === b.hi) {
    const shift = b.lo & 31;
    const t = tnumArshift32(absTnum32(a), shift);
    const al = tnumAlignMod32(t);
    if ((a.kind === "int" || a.kind === "len") && a.hi <= WASM_I32_MAX) {
      return withMaxMinusLenByBuf(
        makeInt(a.lo >>> shift, a.hi >>> shift, a.maxMinusLen, -1, 0, -1, al, t),
        copyMaxMinusLenByBuf(a),
      );
    }
    const lo = tnumMin32(t);
    const hi = tnumMax32(t);
    if (lo > 0 || hi < WASM_U32_MAX) {
      return makeInt(lo, hi, null, -1, 0, -1, al, t);
    }
    return makeTop(32, al, t);
  }
  return makeTop(32);
}

export function evalI32Shl(a: AbsVal, b: AbsVal): AbsVal {
  if (a.kind === "int" && b.kind === "int" && a.lo === a.hi && b.lo === b.hi) {
    return makeConst((a.lo << (b.lo & 31)) >>> 0);
  }
  if (b.kind === "int" && b.lo === b.hi) {
    const shift = b.lo & 31;
    const t = tnumLshift32(absTnum32(a), shift);
    const al = maxAlign(shlAlign(a.alignMod, shift), tnumAlignMod32(t));
    if (a.kind === "int" || a.kind === "len") {
      const mult = Math.pow(2, shift);
      if (a.hi * mult > WASM_U32_MAX) return makeTop(32, al, t);
      return makeInt(a.lo * mult, a.hi * mult, null, -1, 0, -1, al, t);
    }
    return makeTop(32, al, t);
  }
  if ((b.kind === "int" || b.kind === "len") && b.lo >= 1 && b.hi < 32) {
    const al = shlAlign(a.alignMod, b.lo);
    return makeTop(32, al);
  }
  return makeTop(32, 1);
}

export function evalI32Mul(a: AbsVal, b: AbsVal): AbsVal {
  const t = tnumMul32(absTnum32(a), absTnum32(b));
  const al = maxAlign(mulAlign(a.alignMod, b.alignMod), tnumAlignMod32(t));
  if (a.kind === "int" && b.kind === "int" && a.lo === a.hi && b.lo === b.hi) {
    return makeConst(Math.imul(a.lo, b.lo) >>> 0);
  }
  if ((a.kind === "int" || a.kind === "len") && (b.kind === "int" || b.kind === "len")) {
    if (a.hi * b.hi > WASM_U32_MAX) return makeTop(32, al, t);
    return makeInt(a.lo * b.lo, a.hi * b.hi, null, -1, 0, -1, al, t);
  }
  return makeTop(32, al, t);
}

/** Sound `i32.extend8_s` / `i32.extend16_s` transfer (LLVM `computeKnownBits` / `ConstantRange::signExtend`). */
export function evalI32ExtendS(v: AbsVal, bits: 8 | 16): AbsVal {
  const signBit = bits === 8 ? 0x80 : 0x8000;
  const lowMask = (signBit - 1) >>> 0;
  const highMask = (~lowMask) >>> 0;
  if (v.kind === "int" && v.lo === v.hi) {
    const shift = 32 - bits;
    return makeConst(((v.lo << shift) >> shift) >>> 0);
  }
  const t = absTnum32(v);
  const vLow = (t.v & lowMask) >>> 0;
  const mLow = (t.m & lowMask) >>> 0;
  if ((t.m & signBit) === 0 && (t.v & signBit) === 0) {
    // Sign bit proven 0: zero-extends bits 0..(bits-2).
    const tOut: Tnum32 = { v: vLow, m: mLow };
    const al = maxAlign(v.alignMod, tnumAlignMod32(tOut));
    if ((v.kind === "int" || v.kind === "len") && v.hi <= lowMask) {
      return withMaxMinusLenByBuf(
        makeInt(v.lo, v.hi, v.maxMinusLen, -1, 0, -1, al, tOut),
        copyMaxMinusLenByBuf(v),
      );
    }
    return makeInt(tnumMin32(tOut), tnumMax32(tOut), null, -1, 0, -1, al, tOut);
  }
  if ((t.m & signBit) === 0 && (t.v & signBit) !== 0) {
    // Sign bit proven 1: upper bits all 1.
    const tOut: Tnum32 = { v: (highMask | vLow) >>> 0, m: mLow };
    const al = maxAlign(v.alignMod, tnumAlignMod32(tOut));
    return makeInt(tnumMin32(tOut), tnumMax32(tOut), null, -1, 0, -1, al, tOut);
  }
  const tOut: Tnum32 = { v: vLow, m: (highMask | mLow) >>> 0 };
  const al = maxAlign(v.alignMod, tnumAlignMod32(tOut));
  return makeTop(32, al, tOut);
}

// ---------------------------------------------------------------------------
// 64-bit Scalar Transfer Functions
// ---------------------------------------------------------------------------

export function evalI64Add(
  a: AbsVal,
  b: AbsVal,
  maxInputBytes: number,
  localVersions: readonly number[] | null = null,
): AbsVal {
  const ta = absTnum64(a);
  const tb = absTnum64(b);
  const t = tnumAdd64(ta, tb);
  const al = maxAlign(minAlign(a.alignMod, b.alignMod), tnumAlignMod64(t));
  if (ta.mLo === 0 && ta.mHi === 0 && tb.mLo === 0 && tb.mHi === 0 && t.mLo === 0 && t.mHi === 0) {
    const carry = ta.vLo + tb.vLo >= 4294967296 ? 1 : 0;
    const wrapped = ta.vHi + tb.vHi + carry >= 4294967296;
    if (!wrapped && t.vHi <= WASM_SAFE_U64_MAX_HI32) {
      return makeConst64(t.vHi * 4294967296 + t.vLo);
    }
    return makeTop(64, al, undefined, t);
  }
  if (a.kind === "int" && b.kind === "int" && a.lo === a.hi && b.lo === b.hi) {
    if (a.lo <= WASM_SAFE_U64_MAX - b.lo) {
      return makeConst64(a.lo + b.lo);
    }
    return makeTop(64, al, undefined, t);
  }
  if (a.kind === "struct_ptr" && (b.kind === "int" || b.kind === "len")) {
    const sSize = a.structSize ?? 0;
    if (
      a.structName === undefined ||
      a.structAccess === undefined ||
      a.hi > WASM_SAFE_U64_MAX - b.hi ||
      a.hi + b.hi > sSize
    ) {
      return makeTop(64, al, undefined, t);
    }
    return makeStructPtr(a.structName, sSize, a.structAccess, a.lo + b.lo, a.hi + b.hi, -1, -1, 64, al, undefined, t);
  }
  if ((a.kind === "int" || a.kind === "len") && b.kind === "struct_ptr") {
    return evalI64Add(b, a, maxInputBytes);
  }
  if (a.kind === "ptr" && (b.kind === "int" || b.kind === "len")) {
    let ptrLocalIdx = -1;
    let ptrLocalVersion = -1;
    let ptrLocalOffset = 0;
    if (a.localIdx >= 0 && b.kind === "int" && b.lo === b.hi && b.lo <= WASM_MAX_STEP_MAGNITUDE) {
      ptrLocalIdx = a.localIdx;
      ptrLocalVersion = a.localVersion;
      ptrLocalOffset = a.localOffset + b.lo;
    }
    if (a.hi > WASM_SAFE_U64_MAX - b.hi) {
      const top = makeTop(64, al, undefined, t);
      top.localIdx = ptrLocalIdx;
      top.localVersion = ptrLocalVersion;
      top.localOffset = ptrLocalOffset;
      return top;
    }
    const bufId = a.bufId ?? 0;
    const bRel = getMaxMinusLenForBuf(b, bufId);
    let newMaxMinusLen: number | null = null;
    if (a.lo === 0 && a.hi === 0 && bRel !== null) {
      newMaxMinusLen = bRel;
    } else if (a.maxMinusLen !== null && b.kind === "int" && b.lo === b.hi && b.lo <= maxInputBytes) {
      newMaxMinusLen = a.maxMinusLen + b.lo;
    }
    const out = makePtr(a.lo + b.lo, a.hi + b.hi, newMaxMinusLen, ptrLocalIdx, ptrLocalVersion, 64, al, undefined, t, bufId);
    out.localOffset = ptrLocalOffset;
    const bFresh = b.localIdx >= 0 && (localVersions === null || b.localVersion === localVersions[b.localIdx]);
    if (a.lo === 0 && a.hi === 0 && bFresh && b.localOffset >= 0) {
      out.ptrOffMeta = { offLocal: b.localIdx, offVer: b.localVersion, offConst: b.localOffset };
    } else if (a.ptrOffMeta !== undefined && a.ptrOffMeta !== null && b.kind === "int" && b.lo === b.hi) {
      out.ptrOffMeta = {
        offLocal: a.ptrOffMeta.offLocal,
        offVer: a.ptrOffMeta.offVer,
        offConst: a.ptrOffMeta.offConst + b.lo,
      };
    }
    return out;
  }
  if ((a.kind === "int" || a.kind === "len") && b.kind === "ptr") {
    return evalI64Add(b, a, maxInputBytes, localVersions);
  }
  if ((a.kind === "int" || a.kind === "len") && (b.kind === "int" || b.kind === "len")) {
    let localIdx = -1;
    let localVersion = -1;
    let localOffset = 0;
    if (a.localIdx >= 0 && b.kind === "int" && b.lo === b.hi && b.lo <= WASM_MAX_STEP_MAGNITUDE) {
      localIdx = a.localIdx;
      localVersion = a.localVersion;
      localOffset = a.localOffset + b.lo;
    } else if (b.localIdx >= 0 && a.kind === "int" && a.lo === a.hi && a.lo <= WASM_MAX_STEP_MAGNITUDE) {
      localIdx = b.localIdx;
      localVersion = b.localVersion;
      localOffset = b.localOffset + a.lo;
    }
    if (a.hi > WASM_SAFE_U64_MAX - b.hi) {
      const top = makeTop(64, al, undefined, t);
      top.localIdx = localIdx;
      top.localVersion = localVersion;
      top.localOffset = localOffset;
      return top;
    }
    let relMap: (number | null)[] | undefined = undefined;
    if (b.lo === b.hi) {
      relMap = shiftMaxMinusLenByBuf(a, b.lo);
    } else if (a.lo === a.hi) {
      relMap = shiftMaxMinusLenByBuf(b, a.lo);
    }
    const maxMinusLen = relMap !== undefined && relMap[0] !== undefined ? relMap[0] : null;
    return withMaxMinusLenByBuf(
      makeInt64(a.lo + b.lo, a.hi + b.hi, maxMinusLen, localIdx, localOffset, localVersion, al, t),
      relMap,
    );
  }
  if (a.kind === "top" && a.localIdx >= 0 && b.kind === "int" && b.lo === b.hi && b.lo <= WASM_MAX_STEP_MAGNITUDE) {
    const top = makeTop(64, al, undefined, t);
    top.localIdx = a.localIdx;
    top.localVersion = a.localVersion;
    top.localOffset = a.localOffset + b.lo;
    return top;
  }
  if (b.kind === "top" && b.localIdx >= 0 && a.kind === "int" && a.lo === a.hi && a.lo <= WASM_MAX_STEP_MAGNITUDE) {
    const top = makeTop(64, al, undefined, t);
    top.localIdx = b.localIdx;
    top.localVersion = b.localVersion;
    top.localOffset = b.localOffset + a.lo;
    return top;
  }
  return makeTop(64, al, undefined, t);
}

export function evalI64Sub(
  a: AbsVal,
  b: AbsVal,
  localVersions: readonly number[] | null = null,
): AbsVal {
  const ta = absTnum64(a);
  const tb = absTnum64(b);
  const t = tnumSub64(ta, tb);
  const al = maxAlign(minAlign(a.alignMod, b.alignMod), tnumAlignMod64(t));
  if (ta.mLo === 0 && ta.mHi === 0 && tb.mLo === 0 && tb.mHi === 0 && t.mLo === 0 && t.mHi === 0) {
    const underflowed = ta.vHi < tb.vHi || (ta.vHi === tb.vHi && ta.vLo < tb.vLo);
    if (!underflowed && t.vHi <= WASM_SAFE_U64_MAX_HI32) {
      return makeConst64(t.vHi * 4294967296 + t.vLo);
    }
    return makeTop(64, al, undefined, t);
  }
  const bFreshAnyOffset =
    b.localIdx >= 0 && b.localOffset >= 0 && (localVersions === null || b.localVersion === localVersions[b.localIdx]);
  if (a.kind === "ptr" && b.kind === "ptr" && (a.bufId ?? 0) === (b.bufId ?? 0) && a.lo >= b.hi) {
    const lo = a.lo - b.hi;
    const hi = a.hi - b.lo;
    const bufId = a.bufId ?? 0;
    const nextRel =
      a.maxMinusLen !== null && Number.isSafeInteger(a.maxMinusLen - b.lo) ? a.maxMinusLen - b.lo : null;
    const relMap = nextRel !== null ? setMaxMinusLenForBuf(undefined, bufId, nextRel) : undefined;
    return withMaxMinusLenByBuf(makeInt64(lo, hi, bufId === 0 ? nextRel : null, -1, 0, -1, al, t), relMap);
  }
  if (a.kind === "ptr" && (b.kind === "int" || b.kind === "len") && a.lo >= b.hi) {
    const bufId = a.bufId ?? 0;
    const nextRel =
      a.maxMinusLen !== null && Number.isSafeInteger(a.maxMinusLen - b.lo) ? a.maxMinusLen - b.lo : null;
    return makePtr(a.lo - b.hi, a.hi - b.lo, nextRel, -1, -1, 64, al, undefined, t, bufId);
  }
  if ((a.kind === "int" || a.kind === "len") && (b.kind === "int" || b.kind === "len")) {
    if (a.lo >= b.hi) {
      const lo = a.lo - b.hi;
      const hi = a.hi - b.lo;
      let relMap = shiftMaxMinusLenByBuf(a, -b.lo);
      if (a.kind === "len") {
        const aIds = getLenBufIds(a);
        for (let i = 0; i < aIds.length; i++) {
          relMap = setMaxMinusLenForBuf(relMap, aIds[i] as number, -b.lo);
        }
      }
      const maxMinusLen = relMap !== undefined && relMap[0] !== undefined ? relMap[0] : null;
      const out = withMaxMinusLenByBuf(makeInt64(lo, hi, maxMinusLen, -1, 0, -1, al, t), relMap);
      if (a.kind === "len" && bFreshAnyOffset) {
        out.subFromLenMeta = {
          subLocal: b.localIdx,
          subVer: b.localVersion,
          subOffset: b.localOffset,
          lenBufIds: getLenBufIds(a),
        };
      }
      return out;
    }
    if (a.kind === "len") {
      const aIds = getLenBufIds(a);
      let bestBRel: number | null = null;
      for (let i = 0; i < aIds.length; i++) {
        const r = getMaxMinusLenForBuf(b, aIds[i] as number);
        if (r !== null && r <= 0 && (bestBRel === null || r < bestBRel)) {
          bestBRel = r;
        }
      }
      if (bestBRel !== null) {
        const lo = bestBRel === 0 ? 0 : -bestBRel;
        const rawHi = a.hi >= b.lo ? a.hi - b.lo : 0;
        const hi = rawHi >= lo ? rawHi : lo;
        let relMap: (number | null)[] | undefined = undefined;
        for (let i = 0; i < aIds.length; i++) {
          relMap = setMaxMinusLenForBuf(relMap, aIds[i] as number, -b.lo);
        }
        const maxMinusLen = relMap !== undefined && relMap[0] !== undefined ? relMap[0] : null;
        const out = withMaxMinusLenByBuf(makeInt64(lo, hi, maxMinusLen, -1, 0, -1, al, t), relMap);
        if (bFreshAnyOffset) {
          out.subFromLenMeta = {
            subLocal: b.localIdx,
            subVer: b.localVersion,
            subOffset: b.localOffset,
            lenBufIds: aIds,
          };
        }
        return out;
      }
    }
  }
  return makeTop(64, al, undefined, t);
}

export function evalI64And(a: AbsVal, b: AbsVal): AbsVal {
  if (a.kind === "int" && b.kind === "int" && a.lo === a.hi && b.lo === b.hi) {
    const aLo = a.lo % 0x100000000;
    const aHi = Math.floor(a.lo / 0x100000000);
    const bLo = b.lo % 0x100000000;
    const bHi = Math.floor(b.lo / 0x100000000);
    const rLo = (aLo & bLo) >>> 0;
    const rHi = (aHi & bHi) >>> 0;
    return makeConst64(rHi * 0x100000000 + rLo);
  }
  const t = tnumAnd64(absTnum64(a), absTnum64(b));
  const al = maxAlign(maxAlign(a.alignMod, b.alignMod), tnumAlignMod64(t));
  let maskMeta: AlignMaskMeta | null = null;
  if (a.localIdx >= 0 && b.kind === "int" && b.lo === b.hi && (b.lo === 1 || b.lo === 3 || b.lo === 7 || b.lo === 15)) {
    maskMeta = {
      localIdx: a.localIdx,
      localVersion: a.localVersion,
      localOffset: a.localOffset,
      align: (b.lo + 1) as 2 | 4 | 8 | 16,
    };
  } else if (b.localIdx >= 0 && a.kind === "int" && a.lo === a.hi && (a.lo === 1 || a.lo === 3 || a.lo === 7 || a.lo === 15)) {
    maskMeta = {
      localIdx: b.localIdx,
      localVersion: b.localVersion,
      localOffset: b.localOffset,
      align: (a.lo + 1) as 2 | 4 | 8 | 16,
    };
  }
  let hi = tnumMax64(t) ?? Infinity;
  const aInt = a.kind === "int" || a.kind === "len";
  const bInt = b.kind === "int" || b.kind === "len";
  if (aInt && a.hi < hi) hi = a.hi;
  if (bInt && b.hi < hi) hi = b.hi;
  const relMap = minMaxMinusLenByBuf(aInt ? a : null, bInt ? b : null);
  const maxMinusLen = relMap !== undefined && relMap[0] !== undefined ? relMap[0] : null;
  const tLo = tnumMin64(t) ?? 0;
  const lo = tLo <= hi ? tLo : 0;
  if (Number.isSafeInteger(hi) && hi <= WASM_SAFE_U64_MAX) {
    return withAlign(withMaxMinusLenByBuf(makeInt64(lo, hi, maxMinusLen, -1, 0, -1, al, t), relMap), al, maskMeta);
  }
  return withAlign(makeTop(64, al, undefined, t), al, maskMeta);
}

export function evalI64Or(a: AbsVal, b: AbsVal): AbsVal {
  const t = tnumOr64(absTnum64(a), absTnum64(b));
  const al = maxAlign(minAlign(a.alignMod, b.alignMod), tnumAlignMod64(t));
  let hi = tnumMax64(t) ?? Infinity;
  if ((a.kind === "int" || a.kind === "len") && (b.kind === "int" || b.kind === "len")) {
    if (a.hi <= WASM_SAFE_U64_MAX - b.hi) {
      const sumHi = a.hi + b.hi;
      if (sumHi < hi) hi = sumHi;
    }
  }
  if (Number.isSafeInteger(hi) && hi <= WASM_SAFE_U64_MAX) {
    const aLo = a.kind === "int" || a.kind === "len" ? a.lo : 0;
    const bLo = b.kind === "int" || b.kind === "len" ? b.lo : 0;
    const tLo = tnumMin64(t) ?? 0;
    let lo = aLo > bLo ? aLo : bLo;
    if (tLo > lo) lo = tLo;
    if (lo > hi) lo = tLo <= hi ? tLo : 0;
    return makeInt64(lo, hi, null, -1, 0, -1, al, t);
  }
  return makeTop(64, al, undefined, t);
}

export function evalI64Xor(a: AbsVal, b: AbsVal): AbsVal {
  const t = tnumXor64(absTnum64(a), absTnum64(b));
  const al = maxAlign(minAlign(a.alignMod, b.alignMod), tnumAlignMod64(t));
  let hi = tnumMax64(t) ?? Infinity;
  if ((a.kind === "int" || a.kind === "len") && (b.kind === "int" || b.kind === "len")) {
    if (a.hi <= WASM_SAFE_U64_MAX - b.hi) {
      const sumHi = a.hi + b.hi;
      if (sumHi < hi) hi = sumHi;
    }
  }
  if (Number.isSafeInteger(hi) && hi <= WASM_SAFE_U64_MAX) {
    const tLo = tnumMin64(t) ?? 0;
    const lo = tLo <= hi ? tLo : 0;
    return makeInt64(lo, hi, null, -1, 0, -1, al, t);
  }
  return makeTop(64, al, undefined, t);
}

export function evalI64DivU(a: AbsVal, b: AbsVal): AbsVal {
  const bBounded = b.kind === "int" || b.kind === "len";
  if (bBounded && b.hi === 0) return makeTop(64);
  if (a.kind === "int" && b.kind === "int" && a.lo === a.hi && b.lo === b.hi && b.lo >= 1) {
    return makeConst64(Math.floor(a.lo / b.lo));
  }
  if (a.kind !== "int" && a.kind !== "len") return makeTop(64);
  const effBLo = bBounded && b.lo >= 1 ? b.lo : 1;
  const lo = bBounded ? Math.floor(a.lo / b.hi) : 0;
  const hi = Math.floor(a.hi / effBLo);
  return withMaxMinusLenByBuf(makeInt64(lo, hi, a.maxMinusLen, -1, 0, -1, 1), copyMaxMinusLenByBuf(a));
}

export function evalI64RemU(a: AbsVal, b: AbsVal): AbsVal {
  const bBounded = b.kind === "int" || b.kind === "len";
  if (bBounded && b.hi === 0) return makeTop(64);
  if (a.kind === "int" && b.kind === "int" && a.lo === a.hi && b.lo === b.hi && b.lo >= 1) {
    return makeConst64(a.lo % b.lo);
  }
  const aBounded = a.kind === "int" || a.kind === "len";
  const al = minAlign(a.alignMod, b.alignMod);
  if (aBounded && bBounded && b.lo >= 1 && a.hi < b.lo) {
    return withMaxMinusLenByBuf(
      makeInt64(a.lo, a.hi, a.maxMinusLen, -1, 0, -1, a.alignMod, absTnum64(a)),
      copyMaxMinusLenByBuf(a),
    );
  }
  let hi = Infinity;
  if (aBounded && a.hi < hi) hi = a.hi;
  if (bBounded && b.hi >= 1 && b.hi - 1 < hi) hi = b.hi - 1;
  const relMap = minMaxMinusLenByBuf(aBounded ? a : null, bBounded && b.hi >= 1 ? b : null, -1);
  const maxMinusLen = relMap !== undefined && relMap[0] !== undefined ? relMap[0] : null;
  if (Number.isSafeInteger(hi) && hi <= WASM_SAFE_U64_MAX) {
    return withMaxMinusLenByBuf(makeInt64(0, hi, maxMinusLen, -1, 0, -1, al), relMap);
  }
  return makeTop(64, al);
}

export function evalI64DivS(a: AbsVal, b: AbsVal): AbsVal {
  if ((a.kind === "int" || a.kind === "len") && (b.kind === "int" || b.kind === "len") && b.hi >= 1) {
    return evalI64DivU(a, b);
  }
  return makeTop(64);
}

export function evalI64RemS(a: AbsVal, b: AbsVal): AbsVal {
  if ((a.kind === "int" || a.kind === "len") && (b.kind === "int" || b.kind === "len") && b.hi >= 1) {
    return evalI64RemU(a, b);
  }
  return makeTop(64);
}

export function evalI64ShrU(a: AbsVal, b: AbsVal): AbsVal {
  const bt = absTnum64(b);
  const shiftKnown = (b.kind === "int" && b.lo === b.hi) || (bt.mLo === 0 && bt.mHi === 0);
  if (shiftKnown) {
    const shift = b.kind === "int" && b.lo === b.hi ? b.lo % 64 : bt.vLo & 63;
    const t = tnumRshift64(absTnum64(a), shift);
    const al = tnumAlignMod64(t);
    if (t.mLo === 0 && t.mHi === 0) {
      if (t.vHi <= WASM_SAFE_U64_MAX_HI32) {
        return makeConst64(t.vHi * 4294967296 + t.vLo);
      }
      return makeTop(64, al, undefined, t);
    }
    if (a.kind === "int" || a.kind === "len") {
      if (shift >= 53) return makeConst64(0);
      const div = Math.pow(2, shift);
      return withMaxMinusLenByBuf(
        makeInt64(Math.floor(a.lo / div), Math.floor(a.hi / div), a.maxMinusLen, -1, 0, -1, al, t),
        copyMaxMinusLenByBuf(a),
      );
    }
    const maxV = tnumMax64(t);
    if (maxV !== null) {
      return makeInt64(tnumMin64(t) ?? 0, maxV, null, -1, 0, -1, al, t);
    }
    return makeTop(64, al, undefined, t);
  }
  return makeTop(64);
}

export function evalI64ShrS(a: AbsVal, b: AbsVal): AbsVal {
  if (b.kind === "int" && b.lo === b.hi) {
    const shift = b.lo % 64;
    const t = tnumArshift64(absTnum64(a), shift);
    const al = tnumAlignMod64(t);
    if (a.kind === "int" || a.kind === "len") {
      // Every tracked `int`/`len` in i64 has `hi <= 2^53 - 1 < 2^63`, so sign bit is 0.
      if (shift >= 53) return makeConst64(0);
      const div = Math.pow(2, shift);
      return withMaxMinusLenByBuf(
        makeInt64(Math.floor(a.lo / div), Math.floor(a.hi / div), a.maxMinusLen, -1, 0, -1, al, t),
        copyMaxMinusLenByBuf(a),
      );
    }
    return makeTop(64, al, undefined, t);
  }
  return makeTop(64);
}

export function evalI64Shl(a: AbsVal, b: AbsVal): AbsVal {
  const bt = absTnum64(b);
  const shiftKnown = (b.kind === "int" && b.lo === b.hi) || (bt.mLo === 0 && bt.mHi === 0);
  if (shiftKnown) {
    const shift = b.kind === "int" && b.lo === b.hi ? b.lo % 64 : bt.vLo & 63;
    const ta = absTnum64(a);
    const t = tnumLshift64(ta, shift);
    const al = maxAlign(shlAlign(a.alignMod, shift), tnumAlignMod64(t));
    if (ta.mLo === 0 && ta.mHi === 0 && t.mLo === 0 && t.mHi === 0) {
      const shiftedOut =
        shift === 0
          ? false
          : shift >= 32
            ? ta.vHi !== 0 || (shift > 32 && (ta.vLo >>> (64 - shift)) !== 0)
            : (ta.vHi >>> (32 - shift)) !== 0;
      if (!shiftedOut && t.vHi <= WASM_SAFE_U64_MAX_HI32) {
        return makeConst64(t.vHi * 4294967296 + t.vLo);
      }
      return makeTop(64, al, undefined, t);
    }
    if (a.kind === "int" || a.kind === "len") {
      if (a.hi === 0) return makeConst64(0);
      if (shift >= 53) return makeTop(64, al, undefined, t);
      const mult = Math.pow(2, shift);
      if (a.hi > Math.floor(WASM_SAFE_U64_MAX / mult)) return makeTop(64, al, undefined, t);
      return makeInt64(a.lo * mult, a.hi * mult, null, -1, 0, -1, al, t);
    }
    return makeTop(64, al, undefined, t);
  }
  if ((b.kind === "int" || b.kind === "len") && b.lo >= 1 && b.hi < 64) {
    return makeTop(64, shlAlign(a.alignMod, b.lo));
  }
  return makeTop(64, 1);
}

export function evalI64Mul(a: AbsVal, b: AbsVal): AbsVal {
  const t = tnumMul64(absTnum64(a), absTnum64(b));
  const al = maxAlign(mulAlign(a.alignMod, b.alignMod), tnumAlignMod64(t));
  if ((a.kind === "int" || a.kind === "len") && (b.kind === "int" || b.kind === "len")) {
    if (a.hi === 0 || b.hi === 0) return makeConst64(0);
    if (a.hi > Math.floor(WASM_SAFE_U64_MAX / b.hi)) return makeTop(64, al, undefined, t);
    const prodHi = a.hi * b.hi;
    if (!Number.isSafeInteger(prodHi) || prodHi > WASM_SAFE_U64_MAX) return makeTop(64, al, undefined, t);
    return makeInt64(a.lo * b.lo, prodHi, null, -1, 0, -1, al, t);
  }
  return makeTop(64, al, undefined, t);
}

export function evalI32WrapI64(v: AbsVal): AbsVal {
  const t64 = absTnum64(v);
  const t32: Tnum32 = { v: t64.vLo, m: t64.mLo };
  const al = maxAlign(v.alignMod, tnumAlignMod32(t32));
  if ((v.kind === "int" || v.kind === "len") && v.hi <= WASM_U32_MAX) {
    return makeInt(v.lo, v.hi, null, -1, 0, -1, al, t32);
  }
  const lo = tnumMin32(t32);
  const hi = tnumMax32(t32);
  if (lo > 0 || hi < WASM_U32_MAX) {
    return makeInt(lo, hi, null, -1, 0, -1, al, t32);
  }
  return makeTop(32, al, t32);
}

export function evalI64ExtendI32U(v: AbsVal): AbsVal {
  const t32 = absTnum32(v);
  const t64: Tnum64 = { vLo: t32.v, mLo: t32.m, vHi: 0, mHi: 0 };
  const al = maxAlign(v.alignMod, tnumAlignMod64(t64));
  if (v.kind === "int" || v.kind === "len") {
    return makeInt64(v.lo, v.hi, null, -1, 0, -1, al, t64);
  }
  return makeInt64(tnumMin32(t32), tnumMax32(t32), null, -1, 0, -1, al, t64);
}

export function evalI64ExtendI32S(v: AbsVal): AbsVal {
  const t32 = absTnum32(v);
  const signBit = 0x80000000;
  if ((t32.m & signBit) === 0 && (t32.v & signBit) === 0) {
    const t64: Tnum64 = { vLo: t32.v, mLo: t32.m, vHi: 0, mHi: 0 };
    const al = maxAlign(v.alignMod, tnumAlignMod64(t64));
    if ((v.kind === "int" || v.kind === "len") && v.hi <= WASM_I32_MAX) {
      return makeInt64(v.lo, v.hi, null, -1, 0, -1, al, t64);
    }
    return makeInt64(tnumMin32(t32), tnumMax32(t32), null, -1, 0, -1, al, t64);
  }
  const t64: Tnum64 =
    (t32.m & signBit) === 0
      ? { vLo: t32.v, mLo: t32.m, vHi: 0xffffffff, mHi: 0 }
      : { vLo: t32.v, mLo: t32.m, vHi: 0, mHi: 0xffffffff };
  return makeTop(64, maxAlign(v.alignMod, tnumAlignMod64(t64)), undefined, t64);
}

export function evalI64ExtendS(v: AbsVal, bits: 8 | 16 | 32): AbsVal {
  const t64 = absTnum64(v);
  const signBit = bits === 8 ? 0x80 : bits === 16 ? 0x8000 : 0x80000000;
  const lowMask = (signBit - 1) >>> 0;
  const highLoMask = (~lowMask) >>> 0;
  const vLow = (t64.vLo & lowMask) >>> 0;
  const mLow = (t64.mLo & lowMask) >>> 0;
  if ((t64.mLo & signBit) === 0 && (t64.vLo & signBit) === 0) {
    const tOut: Tnum64 = { vLo: vLow, mLo: mLow, vHi: 0, mHi: 0 };
    const al = maxAlign(v.alignMod, tnumAlignMod64(tOut));
    if ((v.kind === "int" || v.kind === "len") && v.hi <= lowMask) {
      return makeInt64(v.lo, v.hi, v.maxMinusLen, -1, 0, -1, al, tOut);
    }
    return makeInt64(vLow, (vLow | mLow) >>> 0, null, -1, 0, -1, al, tOut);
  }
  if ((t64.mLo & signBit) === 0 && (t64.vLo & signBit) !== 0) {
    const tOut: Tnum64 = { vLo: (highLoMask | vLow) >>> 0, mLo: mLow, vHi: 0xffffffff, mHi: 0 };
    return makeTop(64, maxAlign(v.alignMod, tnumAlignMod64(tOut)), undefined, tOut);
  }
  const tOut: Tnum64 = { vLo: vLow, mLo: (highLoMask | mLow) >>> 0, vHi: 0, mHi: 0xffffffff };
  return makeTop(64, maxAlign(v.alignMod, tnumAlignMod64(tOut)), undefined, tOut);
}

// ---------------------------------------------------------------------------
// `strictKernel` Non-Trapping Division / Remainder Predicates
// Precedent: W3C WebAssembly Core Spec §4.3.2 & LLVM `isSafeToSpeculativelyExecute`
// ---------------------------------------------------------------------------

export function isProvenNonZero32(v: AbsVal): boolean {
  if ((v.kind === "int" || v.kind === "len") && v.lo >= 1) return true;
  return absTnum32(v).v !== 0;
}

export function isProvenNonZero64(v: AbsVal): boolean {
  if ((v.kind === "int" || v.kind === "len") && v.lo >= 1) return true;
  const t = absTnum64(v);
  return t.vLo !== 0 || t.vHi !== 0;
}

export function isDivU32NonTrapping(rhs: AbsVal): boolean {
  return isProvenNonZero32(rhs);
}

export function isDivU64NonTrapping(rhs: AbsVal): boolean {
  return isProvenNonZero64(rhs);
}

/**
 * Proves `i32.div_s` / `i32.rem_s` cannot trap:
 * `rhs !== 0` AND (`lhs !== INT32_MIN (0x80000000)` OR `rhs !== -1 (0xffffffff)`).
 */
export function isDivS32NonTrapping(lhs: AbsVal, rhs: AbsVal): boolean {
  if (!isProvenNonZero32(rhs)) return false;
  const rhsNotNeg1 =
    ((rhs.kind === "int" || rhs.kind === "len") && rhs.hi < WASM_U32_MAX) ||
    !tnumContains32(absTnum32(rhs), 0xffffffff);
  if (rhsNotNeg1) return true;
  const lhsNotIntMin =
    ((lhs.kind === "int" || lhs.kind === "len") && (lhs.hi < 0x80000000 || lhs.lo > 0x80000000)) ||
    !tnumContains32(absTnum32(lhs), 0x80000000);
  return lhsNotIntMin;
}

/**
 * Proves `i64.div_s` / `i64.rem_s` cannot trap:
 * `rhs !== 0` AND (`lhs !== INT64_MIN (0x80000000_00000000)` OR `rhs !== -1 (0xffffffff_ffffffff)`).
 */
export function isDivS64NonTrapping(lhs: AbsVal, rhs: AbsVal): boolean {
  if (!isProvenNonZero64(rhs)) return false;
  // Every tracked `int`/`len` in i64 has `hi <= 2^53 - 1 < 2^63 < 2^64 - 1`.
  const rhsNotNeg1 =
    rhs.kind === "int" ||
    rhs.kind === "len" ||
    !tnumContains64Parts(absTnum64(rhs), 0xffffffff, 0xffffffff);
  if (rhsNotNeg1) return true;
  const lhsNotIntMin =
    lhs.kind === "int" ||
    lhs.kind === "len" ||
    !tnumContains64Parts(absTnum64(lhs), 0x00000000, 0x80000000);
  return lhsNotIntMin;
}

// ---------------------------------------------------------------------------
// SIMD Hardware Bit-Width Ranges (W3C WebAssembly Core Spec 2.0/3.0)
// ---------------------------------------------------------------------------

/** Returns exact hardware bit-width `AbsVal` for `0xfd` sub-opcodes producing `i32`. */
export function evalSimdI32Range(subOpcode: number): AbsVal {
  // Lane extractions: i8x16.extract_lane_u (0x16 = 22), i16x8.extract_lane_u (0x19 = 25).
  // Signed extractions (21, 24) and 32-bit extract (27) stay `top` in unsigned u32 domain.
  if (subOpcode === 22) return makeInt(0, 0xff);
  if (subOpcode === 25) return makeInt(0, 0xffff);
  // Boolean reductions: v128.any_true (83), i8x16/i16x8/i32x4/i64x2.all_true (99, 131, 163, 195).
  if (subOpcode === 83 || subOpcode === 99 || subOpcode === 131 || subOpcode === 163 || subOpcode === 195) {
    return makeInt(0, 1);
  }
  // Bitmasks: i8x16 (100 -> 16-bit), i16x8 (132 -> 8-bit), i32x4 (164 -> 4-bit), i64x2 (196 -> 2-bit).
  if (subOpcode === 100) return makeInt(0, 0xffff);
  if (subOpcode === 132) return makeInt(0, 0xff);
  if (subOpcode === 164) return makeInt(0, 0xf);
  if (subOpcode === 196) return makeInt(0, 0x3);
  return makeTop(32);
}

// ---------------------------------------------------------------------------
// Comparison Refinement & Condition-Refined `select`
// ---------------------------------------------------------------------------

export function negateCmpOp(op: number): number {
  if (op === 0x46) return 0x47;
  if (op === 0x47) return 0x46;
  if (op === 0x48) return 0x4e;
  if (op === 0x4e) return 0x48;
  if (op === 0x49) return 0x4f;
  if (op === 0x4f) return 0x49;
  if (op === 0x4a) return 0x4c;
  if (op === 0x4c) return 0x4a;
  if (op === 0x4b) return 0x4d;
  if (op === 0x4d) return 0x4b;
  return op;
}

export function cmpStillFresh(
  cmp: CmpMeta,
  localVersions: readonly number[] | null,
  lenLocalIdx: number = -1,
  lenLocalByBuf: readonly number[] | null = null,
): boolean {
  if (localVersions === null) return true;
  if (cmp.lhsLocal >= 0 && cmp.lhsVersion >= 0 && localVersions[cmp.lhsLocal] !== cmp.lhsVersion) {
    return false;
  }
  if (cmp.rhsLocal >= 0 && cmp.rhsVersion >= 0 && localVersions[cmp.rhsLocal] !== cmp.rhsVersion) {
    return false;
  }
  if (cmp.lhsIsLen || cmp.rhsIsLen) {
    if (lenLocalByBuf !== null && cmp.lenVersions !== undefined) {
      const checkBufIds = (ids: readonly number[] | undefined): boolean => {
        const list = ids !== undefined && ids.length > 0 ? ids : DEFAULT_BUF_IDS;
        for (let i = 0; i < list.length; i++) {
          const bid = list[i] as number;
          const ll = lenLocalByBuf[bid];
          const lv = cmp.lenVersions![bid];
          if (ll !== undefined && ll >= 0 && lv !== undefined && lv >= 0 && localVersions[ll] !== lv) {
            return false;
          }
        }
        return true;
      };
      if (cmp.lhsIsLen && !checkBufIds(cmp.lhsLenBufIds)) return false;
      if (cmp.rhsIsLen && !checkBufIds(cmp.rhsLenBufIds)) return false;
    } else if (lenLocalIdx >= 0 && cmp.lenVersion >= 0 && localVersions[lenLocalIdx] !== cmp.lenVersion) {
      return false;
    }
  }
  if (
    cmp.alignGuard !== undefined &&
    cmp.alignGuard !== null &&
    localVersions[cmp.alignGuard.localIdx] !== cmp.alignGuard.localVersion
  ) {
    return false;
  }
  return true;
}

export function refineLocalsFromCmp(
  locals: AbsVal[],
  cmp: CmpMeta,
  truth: boolean,
  lenLocalIdx: number,
  maxInputBytes: number,
  localVersions: readonly number[] | null = null,
  certifiedLoopLhsWrapSafe: boolean = false,
  alignFactsOut: Map<number, AlignFact> | null = null,
  currentVersionsForFacts: readonly number[] | null = null,
  relOut: RelState | null = null,
  ptrMaxMemBytes: number = -1,
  lenLocalByBuf: readonly number[] | null = null,
  maxLenByBuf: readonly number[] | null = null,
): void {
  const factVersions = currentVersionsForFacts ?? localVersions;
  if (cmp.alignGuard !== undefined && cmp.alignGuard !== null) {
    const g = cmp.alignGuard;
    if (
      truth === g.eqZero &&
      g.localIdx >= 0 &&
      g.localIdx < locals.length &&
      (localVersions === null || g.localVersion === localVersions[g.localIdx])
    ) {
      const cur = locals[g.localIdx]!;
      // Record exact modular residue `x === (-localOffset) mod align` directly into `tnum`
      // so alignment survives control-flow joins, local copies, and subsequent offset arithmetic.
      const residue = ((-g.localOffset) & (g.align - 1)) >>> 0;
      if (cur.width === 64) {
        const refined = tnumRefineLowBits64(absTnum64(cur), residue, g.align);
        cur.tnum64 = refined;
        cur.alignMod = maxAlign(cur.alignMod, tnumAlignMod64(refined));
      } else {
        const refined = tnumRefineLowBits32(absTnum32(cur), residue, g.align);
        cur.tnum32 = refined;
        cur.alignMod = maxAlign(cur.alignMod, tnumAlignMod32(refined));
      }
      if ((g.localOffset & (g.align - 1)) === 0) {
        cur.alignMod = maxAlign(cur.alignMod, g.align);
      } else if (alignFactsOut !== null) {
        const ver =
          currentVersionsForFacts !== null
            ? (currentVersionsForFacts[g.localIdx] as number)
            : g.localVersion;
        alignFactsOut.set(g.localIdx, { version: ver, offset: g.localOffset, align: g.align });
      }
    }
  }
  if (!cmpStillFresh(cmp, localVersions, lenLocalIdx, lenLocalByBuf)) return;
  const w: 32 | 64 = cmp.width;
  const maxBound = w === 64 ? WASM_SAFE_U64_MAX : WASM_U32_MAX;
  const signedMax = w === 64 ? WASM_SAFE_U64_MAX : WASM_I32_MAX;
  const lenHiForBuf = (bufId: number): number => {
    const ll = lenLocalByBuf !== null ? (lenLocalByBuf[bufId] ?? -1) : (bufId === 0 ? lenLocalIdx : -1);
    if (ll >= 0 && isEntryLenParamForBuf(locals[ll], ll, bufId)) {
      return locals[ll]!.hi;
    }
    if (maxLenByBuf !== null && maxLenByBuf[bufId] !== undefined) {
      return maxLenByBuf[bufId] as number;
    }
    return maxInputBytes;
  };

  const preserveMeta = (dst: AbsVal, src: AbsVal): AbsVal => {
    if (src.sumMeta !== undefined) dst.sumMeta = src.sumMeta;
    return dst;
  };

  if (cmp.op === 0x45 && cmp.lhsLocal >= 0 && cmp.lhsLocal < locals.length) {
    const cur = locals[cmp.lhsLocal]!;
    if (truth) {
      if (cur.kind === "len") {
        locals[cmp.lhsLocal] = makeLen(
          0,
          0,
          cmp.lhsLocal,
          cur.localVersion,
          w,
          cur.alignMod,
          cur.tnum32,
          cur.tnum64,
          cur.lenBufIds,
          cur.maxMinusLenByBuf,
          cur.entryLenParam ?? -1,
        );
      } else {
        locals[cmp.lhsLocal] = preserveMeta(
          withMaxMinusLenByBuf(
            makeIntW(w, 0, 0, cur.maxMinusLen, cmp.lhsLocal, 0, cur.localVersion, cur.alignMod, cur.tnum32, cur.tnum64),
            cur.maxMinusLenByBuf,
          ),
          cur,
        );
      }
    } else {
      const nextLo = cur.lo < 1 ? 1 : cur.lo;
      if (cur.kind === "len") {
        locals[cmp.lhsLocal] = makeLen(
          nextLo,
          cur.hi,
          cmp.lhsLocal,
          cur.localVersion,
          w,
          cur.alignMod,
          cur.tnum32,
          cur.tnum64,
          cur.lenBufIds,
          cur.maxMinusLenByBuf,
          cur.entryLenParam ?? -1,
        );
      } else if (cur.kind === "int") {
        locals[cmp.lhsLocal] = preserveMeta(
          withMaxMinusLenByBuf(
            makeIntW(w, nextLo, cur.hi, cur.maxMinusLen, cmp.lhsLocal, 0, cur.localVersion, cur.alignMod, cur.tnum32, cur.tnum64),
            cur.maxMinusLenByBuf,
          ),
          cur,
        );
      } else if (cur.kind === "top" && w === 32) {
        locals[cmp.lhsLocal] = preserveMeta(
          makeInt(1, WASM_U32_MAX, null, cmp.lhsLocal, 0, cur.localVersion, cur.alignMod, cur.tnum32),
          cur,
        );
      }
      if (relOut !== null && factVersions !== null && w === 32) {
        tightenLocalsFromSumUpper(relOut, locals, factVersions, cmp.lhsLocal);
      }
      if (cmp.lhsIsLen) {
        const ids = cmp.lhsLenBufIds !== undefined && cmp.lhsLenBufIds.length > 0 ? cmp.lhsLenBufIds : DEFAULT_BUF_IDS;
        for (let idx = 0; idx < locals.length; idx++) {
          const lv = locals[idx]!;
          if (lv.kind === "int" && lv.width === w && lv.hi === 0) {
            let nextMap = copyMaxMinusLenByBuf(lv);
            let changed = false;
            for (let bi = 0; bi < ids.length; bi++) {
              const bid = ids[bi] as number;
              const prev = getMaxMinusLenForBuf(lv, bid);
              if (prev === null || prev > -1) {
                nextMap = setMaxMinusLenForBuf(nextMap, bid, -1);
                changed = true;
              }
            }
            if (changed) {
              const rel0 = nextMap !== undefined && nextMap[0] !== undefined ? nextMap[0] : null;
              locals[idx] = withMaxMinusLenByBuf(
                makeIntW(w, lv.lo, lv.hi, rel0, idx, 0, lv.localVersion, lv.alignMod, lv.tnum32, lv.tnum64),
                nextMap,
              );
            }
          } else if (lv.kind === "ptr" && lv.width === w && lv.hi === 0) {
            const pBuf = lv.bufId ?? 0;
            if (ids.indexOf(pBuf) >= 0 && (lv.maxMinusLen === null || lv.maxMinusLen > -1)) {
              locals[idx] = makePtr(lv.lo, lv.hi, -1, idx, lv.localVersion, w, lv.alignMod, lv.tnum32, lv.tnum64, pBuf);
            }
          }
        }
      }
    }
    return;
  }

  const op = truth ? cmp.op : negateCmpOp(cmp.op);

  const checkSumMetaFresh = (sm: SumMeta | null | undefined): SumMeta | null => {
    if (sm === undefined || sm === null) return null;
    if (localVersions !== null) {
      if (localVersions[sm.aLocal] !== sm.aVer || localVersions[sm.bLocal] !== sm.bVer) return null;
    }
    return sm;
  };

  const ptrSideNoWrap = (pv: AbsVal, off: number, allowLoopWrapSafe: boolean): boolean => {
    if (ptrMaxMemBytes < 0 || off < 0 || ptrMaxMemBytes > maxBound - off) return false;
    if (allowLoopWrapSafe) return true;
    if (pv.maxMinusLen !== null && pv.maxMinusLen <= 0) return true;
    return pv.hi <= maxBound - ptrMaxMemBytes - off;
  };

  const applyUpper = (
    lIdx: number,
    lOff: number,
    rConst: number | null,
    rIsLen: boolean,
    rLenBufIds: readonly number[] | undefined,
    rLocal: number,
    rOff: number,
    strict: boolean,
    recordDiff: boolean = false,
  ): void => {
    if (lIdx < 0 || lIdx >= locals.length) return;
    const cur = locals[lIdx]!;
    if (cur.kind === "ptr") {
      if (rLocal < 0 || rLocal >= locals.length) return;
      const rv = locals[rLocal]!;
      if (rv.kind !== "ptr" || rv.width !== w) return;
      const pBuf = cur.bufId ?? 0;
      if (pBuf !== (rv.bufId ?? 0)) return;
      if (!ptrSideNoWrap(cur, lOff, certifiedLoopLhsWrapSafe) || !ptrSideNoWrap(rv, rOff, false)) return;
      const slack = strict ? 1 : 0;
      const newHi = rv.hi + rOff - lOff - slack;
      let effHi = cur.hi;
      if (newHi >= 0 && newHi <= maxBound && newHi < effHi) effHi = newHi;
      let effRel = cur.maxMinusLen;
      if (rv.maxMinusLen !== null) {
        const rel = rv.maxMinusLen + rOff - lOff - slack;
        if (effRel === null || rel < effRel) effRel = rel;
      }
      const effLo = cur.lo <= effHi ? cur.lo : effHi;
      locals[lIdx] = makePtr(effLo, effHi, effRel, lIdx, cur.localVersion, w, cur.alignMod, cur.tnum32, cur.tnum64, pBuf);
      return;
    }
    const fromTop = cur.kind === "top";
    if (cur.kind !== "int" && cur.kind !== "len" && !(fromTop && (lOff === 0 || certifiedLoopLhsWrapSafe))) return;
    if (!certifiedLoopLhsWrapSafe && ((lOff > 0 && cur.hi > maxBound - lOff) || (lOff < 0 && cur.lo + lOff < 0))) return;
    let constSlack = strict ? 1 : 0;
    let localSlack = strict ? 1 : 0;
    if (strict && lOff === 0 && rOff === 0 && cur.alignMod >= 2) {
      if (rConst !== null) {
        constSlack = minAlign(cur.alignMod, gcd16(rConst % 16));
      }
      if (rLocal >= 0 && rLocal < locals.length) {
        localSlack = minAlign(cur.alignMod, locals[rLocal]!.alignMod);
      }
    }
    let newHi = fromTop ? Infinity : cur.hi;
    let newRelMap = copyMaxMinusLenByBuf(cur);

    if (rConst !== null) {
      const bound = rConst - lOff - constSlack;
      if (bound >= 0 && bound <= maxBound && bound < newHi) newHi = bound;
    }
    let rWrapsLocal = false;
    if (rIsLen) {
      const slack = rLocal >= 0 ? localSlack : (strict ? 1 : 0);
      const ids = rLenBufIds !== undefined && rLenBufIds.length > 0 ? rLenBufIds : DEFAULT_BUF_IDS;
      for (let bi = 0; bi < ids.length; bi++) {
        const bid = ids[bi] as number;
        const bLenHi = lenHiForBuf(bid);
        if (rOff >= 0 && bLenHi <= maxBound - rOff) {
          const rel = rOff - lOff - slack;
          newRelMap = setMaxMinusLenForBuf(newRelMap, bid, rel);
          const bound = bLenHi + rOff - lOff - slack;
          if (bound >= 0 && bound <= maxBound && bound < newHi) newHi = bound;
        }
      }
    }
    if (rLocal >= 0 && rLocal < locals.length) {
      const rv = locals[rLocal]!;
      if (rv.kind === "int" || rv.kind === "len") {
        rWrapsLocal = (rOff > 0 && rv.hi > maxBound - rOff) || (rOff < 0 && rv.lo + rOff < 0);
        if (!rWrapsLocal) {
          const rvBufCount = maxBufLenOf(rv);
          for (let bid = 0; bid < rvBufCount; bid++) {
            const rvRel = getMaxMinusLenForBuf(rv, bid);
            if (rvRel !== null) {
              const rel = rvRel + rOff - lOff - localSlack;
              newRelMap = setMaxMinusLenForBuf(newRelMap, bid, rel);
            }
          }
          const bound = rv.hi + rOff - lOff - localSlack;
          if (bound >= 0 && bound <= maxBound && bound < newHi) newHi = bound;
        }
      } else if (!rIsLen) {
        rWrapsLocal = rOff !== 0;
      }
    }
    if (
      recordDiff &&
      w === 32 &&
      relOut !== null &&
      factVersions !== null &&
      rLocal >= 0 &&
      rLocal !== lIdx &&
      !rWrapsLocal
    ) {
      addDiffUpperFact(relOut, lIdx, rLocal, rOff - lOff - localSlack, factVersions);
    }
    const normRel = normalizeMaxMinusLenMap(newRelMap);
    if (fromTop && (!Number.isFinite(newHi) || newHi > maxBound) && normRel === undefined) return;
    if (!Number.isFinite(newHi) || newHi > maxBound) return;
    const rel0 = normRel !== undefined && normRel[0] !== undefined ? normRel[0] : null;
    if (cur.kind === "len") {
      locals[lIdx] = makeLen(
        cur.lo,
        newHi,
        lIdx,
        cur.localVersion,
        w,
        cur.alignMod,
        cur.tnum32,
        cur.tnum64,
        cur.lenBufIds,
        normRel,
        cur.entryLenParam ?? -1,
      );
    } else {
      locals[lIdx] = preserveMeta(
        withMaxMinusLenByBuf(
          makeIntW(w, cur.lo, newHi, rel0, lIdx, 0, cur.localVersion, cur.alignMod, cur.tnum32, cur.tnum64),
          normRel,
        ),
        cur,
      );
    }
    if (relOut !== null && factVersions !== null) {
      tightenLocalsFromDiffUpper(relOut, locals, factVersions, lIdx);
    }
  };

  const applyLower = (
    lIdx: number,
    lOff: number,
    rConst: number | null,
    strict: boolean,
    rLocal: number = -1,
    rOff: number = 0,
  ): void => {
    if (lIdx < 0 || lIdx >= locals.length) return;
    const cur = locals[lIdx]!;
    if (cur.kind === "ptr") {
      if (rLocal < 0 || rLocal >= locals.length) return;
      const rv = locals[rLocal]!;
      if (rv.kind !== "ptr" || rv.width !== w) return;
      const pBuf = cur.bufId ?? 0;
      if (pBuf !== (rv.bufId ?? 0)) return;
      if (!ptrSideNoWrap(cur, lOff, certifiedLoopLhsWrapSafe) || !ptrSideNoWrap(rv, rOff, false)) return;
      const bound = rv.lo + rOff - lOff + (strict ? 1 : 0);
      if (bound > cur.lo && bound <= cur.hi) {
        locals[lIdx] = makePtr(bound, cur.hi, cur.maxMinusLen, lIdx, cur.localVersion, w, cur.alignMod, cur.tnum32, cur.tnum64, pBuf);
      }
      return;
    }
    if (rConst === null) return;
    if (cur.kind !== "int" && cur.kind !== "len") {
      if (w === 32 && cur.kind === "top" && lOff === 0) {
        const bound = rConst + (strict ? 1 : 0);
        if (bound >= 1 && bound <= WASM_U32_MAX) {
          locals[lIdx] = preserveMeta(
            makeInt(bound, WASM_U32_MAX, null, lIdx, 0, cur.localVersion, cur.alignMod, cur.tnum32),
            cur,
          );
          if (relOut !== null && factVersions !== null) {
            tightenLocalsFromSumUpper(relOut, locals, factVersions, lIdx);
          }
        }
      }
      return;
    }
    if ((lOff > 0 && cur.hi > maxBound - lOff) || (lOff < 0 && cur.lo + lOff < 0)) return;
    const bound = rConst - lOff + (strict ? 1 : 0);
    const nextLo = bound > cur.lo ? bound : cur.lo;
    if (cur.kind === "len") {
      locals[lIdx] = makeLen(
        nextLo,
        cur.hi,
        lIdx,
        cur.localVersion,
        w,
        cur.alignMod,
        cur.tnum32,
        cur.tnum64,
        cur.lenBufIds,
        cur.maxMinusLenByBuf,
        cur.entryLenParam ?? -1,
      );
    } else {
      locals[lIdx] = preserveMeta(
        withMaxMinusLenByBuf(
          makeIntW(w, nextLo, cur.hi, cur.maxMinusLen, lIdx, 0, cur.localVersion, cur.alignMod, cur.tnum32, cur.tnum64),
          cur.maxMinusLenByBuf,
        ),
        cur,
      );
    }
    if (relOut !== null && factVersions !== null && nextLo > cur.lo) {
      tightenLocalsFromSumUpper(relOut, locals, factVersions, lIdx);
    }
  };

  const applyUnsignedGeCheck = (
    hiSideLocal: number,
    hiSideOff: number,
    loSideLocal: number,
    loSideOff: number,
  ): void => {
    if (w !== 32) return;
    if (hiSideLocal >= 0 && hiSideLocal === loSideLocal && hiSideOff > 0 && loSideOff === 0) {
      const cur = locals[hiSideLocal]!;
      const maxNoWrap = WASM_U32_MAX - hiSideOff;
      if (maxNoWrap >= 0) {
        if (cur.kind === "top") {
          locals[hiSideLocal] = preserveMeta(
            makeInt(0, maxNoWrap, null, hiSideLocal, 0, cur.localVersion, cur.alignMod, cur.tnum32),
            cur,
          );
        } else if (cur.kind === "int" && maxNoWrap < cur.hi) {
          locals[hiSideLocal] = preserveMeta(
            withMaxMinusLenByBuf(
              makeInt(cur.lo, maxNoWrap, cur.maxMinusLen, hiSideLocal, 0, cur.localVersion, cur.alignMod, cur.tnum32),
              cur.maxMinusLenByBuf,
            ),
            cur,
          );
        }
      }
      return;
    }
    if (hiSideLocal >= 0 && hiSideOff === 0 && loSideLocal >= 0 && loSideOff === 0) {
      const curHi = locals[hiSideLocal];
      const sm = checkSumMetaFresh(curHi?.sumMeta);
      if (sm !== null && (loSideLocal === sm.aLocal || loSideLocal === sm.bLocal)) {
        curHi!.sumMeta = {
          aLocal: sm.aLocal,
          aVer: sm.aVer,
          bLocal: sm.bLocal,
          bVer: sm.bVer,
          noWrap: true,
        };
        if (relOut !== null && factVersions !== null && curHi!.kind === "int" && curHi!.hi < WASM_U32_MAX) {
          addSumUpperFact(relOut, sm.aLocal, sm.bLocal, curHi!.hi, factVersions, locals);
        }
      }
    }
  };

  const applyRelationalSumUpper = (
    lLocal: number,
    lOff: number,
    lSumMeta: SumMeta | null | undefined,
    rConst: number | null,
    rLocal: number,
    rOff: number,
    rSubFrom: SubFromMeta | null | undefined,
    strict: boolean,
  ): void => {
    if (w !== 32 || relOut === null || factVersions === null) return;
    const slack = strict ? 1 : 0;
    const sm =
      (lLocal >= 0 && lOff === 0 ? checkSumMetaFresh(locals[lLocal]?.sumMeta) : null) ??
      checkSumMetaFresh(lSumMeta);
    if (sm !== null && sm.noWrap) {
      let rhsHi: number | null = null;
      if (rConst !== null) {
        rhsHi = rConst;
      } else if (rLocal >= 0 && rLocal < locals.length) {
        const rv = locals[rLocal]!;
        if ((rv.kind === "int" || rv.kind === "len") && rOff >= 0 && rv.hi <= WASM_U32_MAX - rOff) {
          rhsHi = rv.hi + rOff;
        }
      }
      if (rhsHi !== null) {
        const bound = rhsHi - lOff - slack;
        if (bound >= 0 && bound <= WASM_U32_MAX) {
          addSumUpperFact(relOut, sm.aLocal, sm.bLocal, bound, factVersions, locals);
        }
      }
    }
    if (
      lLocal >= 0 &&
      lOff === 0 &&
      rSubFrom !== undefined &&
      rSubFrom !== null &&
      (localVersions === null || localVersions[rSubFrom.subLocal] === rSubFrom.subVer)
    ) {
      const bound = rSubFrom.bound - slack;
      if (bound >= 0 && bound <= WASM_U32_MAX) {
        addSumUpperFact(relOut, lLocal, rSubFrom.subLocal, bound, factVersions, locals);
      }
    }
  };

  const markNonNegative = (lIdx: number, lOff: number): void => {
    if (w === 64 || lIdx < 0 || lIdx >= locals.length || lOff !== 0) return;
    const cur = locals[lIdx]!;
    if (cur.kind === "top") {
      locals[lIdx] = makeInt(0, WASM_I32_MAX, null, lIdx, 0, cur.localVersion, cur.alignMod, cur.tnum32);
    } else if (cur.kind === "int" && cur.hi > WASM_I32_MAX) {
      locals[lIdx] = withMaxMinusLenByBuf(
        makeInt(cur.lo, WASM_I32_MAX, cur.maxMinusLen, lIdx, 0, cur.localVersion, cur.alignMod, cur.tnum32),
        cur.maxMinusLenByBuf,
      );
    }
  };

  const isProvenNonNegative = (lIdx: number, lOff: number): boolean => {
    if (lIdx < 0 || lIdx >= locals.length) return false;
    const cur = locals[lIdx]!;
    if (cur.kind !== "int" && cur.kind !== "len") return false;
    if (lOff < 0 && cur.lo + lOff < 0) return false;
    return cur.hi <= signedMax - (lOff > 0 ? lOff : 0);
  };

  const rhsLenFitsSigned = (ids: readonly number[] | undefined, rOff: number): boolean => {
    if (rOff < 0) return false;
    const list = ids !== undefined && ids.length > 0 ? ids : DEFAULT_BUF_IDS;
    for (let i = 0; i < list.length; i++) {
      if (lenHiForBuf(list[i] as number) <= signedMax - rOff) return true;
    }
    return false;
  };

  if (op === 0x49) {
    applyUnsignedGeCheck(cmp.rhsLocal, cmp.rhsOffset, cmp.lhsLocal, cmp.lhsOffset);
    applyUpper(cmp.lhsLocal, cmp.lhsOffset, cmp.rhsConst, cmp.rhsIsLen, cmp.rhsLenBufIds, cmp.rhsLocal, cmp.rhsOffset, true, true);
    applyLower(cmp.rhsLocal, cmp.rhsOffset, cmp.lhsConst, true, cmp.lhsLocal, cmp.lhsOffset);
    applyRelationalSumUpper(cmp.lhsLocal, cmp.lhsOffset, cmp.lhsSumMeta, cmp.rhsConst, cmp.rhsLocal, cmp.rhsOffset, cmp.rhsSubFromMeta, true);
  } else if (op === 0x4d) {
    applyUnsignedGeCheck(cmp.rhsLocal, cmp.rhsOffset, cmp.lhsLocal, cmp.lhsOffset);
    applyUpper(cmp.lhsLocal, cmp.lhsOffset, cmp.rhsConst, cmp.rhsIsLen, cmp.rhsLenBufIds, cmp.rhsLocal, cmp.rhsOffset, false, true);
    applyLower(cmp.rhsLocal, cmp.rhsOffset, cmp.lhsConst, false, cmp.lhsLocal, cmp.lhsOffset);
    applyRelationalSumUpper(cmp.lhsLocal, cmp.lhsOffset, cmp.lhsSumMeta, cmp.rhsConst, cmp.rhsLocal, cmp.rhsOffset, cmp.rhsSubFromMeta, false);
  } else if (op === 0x4b) {
    applyUnsignedGeCheck(cmp.lhsLocal, cmp.lhsOffset, cmp.rhsLocal, cmp.rhsOffset);
    applyUpper(cmp.rhsLocal, cmp.rhsOffset, cmp.lhsConst, cmp.lhsIsLen, cmp.lhsLenBufIds, cmp.lhsLocal, cmp.lhsOffset, true, true);
    applyLower(cmp.lhsLocal, cmp.lhsOffset, cmp.rhsConst, true, cmp.rhsLocal, cmp.rhsOffset);
    applyRelationalSumUpper(cmp.rhsLocal, cmp.rhsOffset, cmp.rhsSumMeta, cmp.lhsConst, cmp.lhsLocal, cmp.lhsOffset, cmp.lhsSubFromMeta, true);
  } else if (op === 0x4f) {
    applyUnsignedGeCheck(cmp.lhsLocal, cmp.lhsOffset, cmp.rhsLocal, cmp.rhsOffset);
    applyUpper(cmp.rhsLocal, cmp.rhsOffset, cmp.lhsConst, cmp.lhsIsLen, cmp.lhsLenBufIds, cmp.lhsLocal, cmp.lhsOffset, false, true);
    applyLower(cmp.lhsLocal, cmp.lhsOffset, cmp.rhsConst, false, cmp.rhsLocal, cmp.rhsOffset);
    applyRelationalSumUpper(cmp.rhsLocal, cmp.rhsOffset, cmp.rhsSumMeta, cmp.lhsConst, cmp.lhsLocal, cmp.lhsOffset, cmp.lhsSubFromMeta, false);
  } else if (op === 0x46) {
    applyUpper(cmp.lhsLocal, cmp.lhsOffset, cmp.rhsConst, cmp.rhsIsLen, cmp.rhsLenBufIds, cmp.rhsLocal, cmp.rhsOffset, false, true);
    applyLower(cmp.lhsLocal, cmp.lhsOffset, cmp.rhsConst, false, cmp.rhsLocal, cmp.rhsOffset);
    applyUpper(cmp.rhsLocal, cmp.rhsOffset, cmp.lhsConst, cmp.lhsIsLen, cmp.lhsLenBufIds, cmp.lhsLocal, cmp.lhsOffset, false, true);
    applyLower(cmp.rhsLocal, cmp.rhsOffset, cmp.lhsConst, false, cmp.lhsLocal, cmp.lhsOffset);
  } else if (op === 0x47) {
    if (cmp.rhsConst === 0) applyLower(cmp.lhsLocal, cmp.lhsOffset, 0, true);
    if (cmp.lhsConst === 0) applyLower(cmp.rhsLocal, cmp.rhsOffset, 0, true);
    if (w === 32 && cmp.rhsConst === WASM_U32_MAX && cmp.lhsOffset === 0) {
      applyUpper(cmp.lhsLocal, 0, WASM_U32_MAX, false, undefined, -1, 0, true);
    }
    if (w === 32 && cmp.lhsConst === WASM_U32_MAX && cmp.rhsOffset === 0) {
      applyUpper(cmp.rhsLocal, 0, WASM_U32_MAX, false, undefined, -1, 0, true);
    }
  } else if (op === 0x48) {
    // Signed `lhs <s rhs`: ONLY implies unsigned `lhs <u rhs` when `lhs` is ALREADY proven non-negative!
    if (isProvenNonNegative(cmp.lhsLocal, cmp.lhsOffset)) {
      if (cmp.rhsConst !== null && cmp.rhsConst <= signedMax) {
        applyUpper(cmp.lhsLocal, cmp.lhsOffset, cmp.rhsConst, false, undefined, -1, 0, true);
      } else if (cmp.rhsIsLen && rhsLenFitsSigned(cmp.rhsLenBufIds, cmp.rhsOffset)) {
        applyUpper(cmp.lhsLocal, cmp.lhsOffset, null, true, cmp.rhsLenBufIds, cmp.rhsLocal, cmp.rhsOffset, true);
      }
    }
    if (cmp.lhsConst !== null && cmp.lhsConst <= signedMax) {
      markNonNegative(cmp.rhsLocal, cmp.rhsOffset);
      applyLower(cmp.rhsLocal, cmp.rhsOffset, cmp.lhsConst, true);
    }
  } else if (op === 0x4c) {
    // Signed `lhs <=s rhs`: ONLY implies unsigned `lhs <=u rhs` when `lhs` is ALREADY proven non-negative!
    if (isProvenNonNegative(cmp.lhsLocal, cmp.lhsOffset)) {
      if (cmp.rhsConst !== null && cmp.rhsConst <= signedMax) {
        applyUpper(cmp.lhsLocal, cmp.lhsOffset, cmp.rhsConst, false, undefined, -1, 0, false);
      } else if (cmp.rhsIsLen && rhsLenFitsSigned(cmp.rhsLenBufIds, cmp.rhsOffset)) {
        applyUpper(cmp.lhsLocal, cmp.lhsOffset, null, true, cmp.rhsLenBufIds, cmp.rhsLocal, cmp.rhsOffset, false);
      }
    }
    if (cmp.lhsConst !== null && cmp.lhsConst <= signedMax) {
      markNonNegative(cmp.rhsLocal, cmp.rhsOffset);
      applyLower(cmp.rhsLocal, cmp.rhsOffset, cmp.lhsConst, false);
    }
  } else if (op === 0x4a) {
    // Signed `lhs >s rhs`: when `rhs` is non-negative constant (or -1 = 0xffffffff on i32), `lhs` is non-negative!
    if (cmp.rhsConst !== null && (cmp.rhsConst <= signedMax || (w === 32 && cmp.rhsConst === WASM_U32_MAX))) {
      markNonNegative(cmp.lhsLocal, cmp.lhsOffset);
      if (cmp.rhsConst <= signedMax) {
        applyLower(cmp.lhsLocal, cmp.lhsOffset, cmp.rhsConst, true);
      }
    }
  } else if (op === 0x4e) {
    // Signed `lhs >=s rhs`: when `rhs` is non-negative constant (`0 <= rhs <= signedMax`), `lhs` is non-negative!
    if (cmp.rhsConst !== null && cmp.rhsConst <= signedMax) {
      markNonNegative(cmp.lhsLocal, cmp.lhsOffset);
      applyLower(cmp.lhsLocal, cmp.lhsOffset, cmp.rhsConst, false);
    }
  }
}

/**
 * Condition-refined `select(v1, v2, cond)` transfer (LLVM `LazyValueInfo`, GCC VRP, V8 `TypeSelect`).
 * Refines `v1` under `cond != 0` and `v2` under `cond == 0` without mutating `locals`, then joins.
 */
export function evalSelectWithCond(
  v1: AbsVal,
  v2: AbsVal,
  condVal: AbsVal,
  locals: readonly AbsVal[],
  localVersions: readonly number[],
  lenLocalIdx: number,
  maxInputBytes: number,
  lenLocalByBuf: readonly number[] | null = null,
  maxLenByBuf: readonly number[] | null = null,
): AbsVal {
  // Constant condition: select the guaranteed arm directly.
  if (condVal.kind === "int" && condVal.lo >= 1) {
    return cloneAbs(v1);
  }
  if (condVal.kind === "int" && condVal.lo === 0 && condVal.hi === 0) {
    return cloneAbs(v2);
  }

  let freshCmp: CmpMeta | null =
    condVal.cmp !== null && cmpStillFresh(condVal.cmp, localVersions, lenLocalIdx, lenLocalByBuf) ? condVal.cmp : null;
  let freshCompoundOp: "and" | "or" | null = null;
  let freshCompoundCmps: readonly CmpMeta[] | null = null;
  if (condVal.compoundOp !== undefined && condVal.compoundCmps !== undefined) {
    const list: CmpMeta[] = [];
    for (let ci = 0; ci < condVal.compoundCmps.length; ci++) {
      const c = condVal.compoundCmps[ci]!;
      if (cmpStillFresh(c, localVersions, lenLocalIdx, lenLocalByBuf)) list.push(c);
    }
    if (list.length > 0) {
      freshCompoundOp = condVal.compoundOp;
      freshCompoundCmps = list;
    }
  }
  if (
    freshCmp === null &&
    condVal.localIdx >= 0 &&
    condVal.localOffset === 0 &&
    condVal.localVersion === localVersions[condVal.localIdx]
  ) {
    let snapLenVers: number[] | undefined = undefined;
    if (lenLocalByBuf !== null && lenLocalByBuf.length > 0) {
      snapLenVers = [];
      for (let bi = 0; bi < lenLocalByBuf.length; bi++) {
        const ll = lenLocalByBuf[bi] as number;
        snapLenVers.push(ll >= 0 ? (localVersions[ll] as number) : -1);
      }
    }
    freshCmp = {
      op: 0x47,
      width: 32,
      lhsLocal: condVal.localIdx,
      rhsLocal: -1,
      lhsVersion: condVal.localVersion,
      rhsVersion: -1,
      lenVersion: lenLocalIdx >= 0 ? (localVersions[lenLocalIdx] as number) : -1,
      lhsConst: null,
      rhsConst: 0,
      lhsIsLen: condVal.kind === "len",
      rhsIsLen: false,
      lhsOffset: 0,
      rhsOffset: 0,
    };
    if (condVal.kind === "len") freshCmp.lhsLenBufIds = getLenBufIds(condVal);
    if (snapLenVers !== undefined) freshCmp.lenVersions = snapLenVers;
  }

  if (freshCmp === null && freshCompoundCmps === null) {
    return joinAbs(v1, v2);
  }

  const refineOperand = (val: AbsVal, truth: boolean): AbsVal => {
    if (val.localIdx < 0 || val.localIdx >= locals.length) return val;
    if (val.localVersion !== localVersions[val.localIdx]) return val;
    const armLocals = locals.map(cloneAbs);
    if (freshCmp !== null) {
      refineLocalsFromCmp(
        armLocals,
        freshCmp,
        truth,
        lenLocalIdx,
        maxInputBytes,
        localVersions,
        false,
        null,
        localVersions,
        null,
        -1,
        lenLocalByBuf,
        maxLenByBuf,
      );
    }
    if (freshCompoundCmps !== null && ((truth && freshCompoundOp === "and") || (!truth && freshCompoundOp === "or"))) {
      for (let ci = 0; ci < freshCompoundCmps.length; ci++) {
        refineLocalsFromCmp(
          armLocals,
          freshCompoundCmps[ci]!,
          truth,
          lenLocalIdx,
          maxInputBytes,
          localVersions,
          false,
          null,
          localVersions,
          null,
          -1,
          lenLocalByBuf,
          maxLenByBuf,
        );
      }
    }
    const refBase = armLocals[val.localIdx]!;
    if (val.localOffset === 0) {
      if ((val.kind === "ptr" || val.kind === "struct_ptr") && refBase.kind !== val.kind) {
        return val;
      }
      return refBase;
    }
    if (val.localOffset > 0 && (refBase.kind === "int" || refBase.kind === "len")) {
      return val.width === 64
        ? evalI64Add(refBase, makeConst64(val.localOffset), maxInputBytes, localVersions)
        : evalI32Add(refBase, makeConst(val.localOffset), maxInputBytes, null, localVersions);
    }
    return val;
  };

  const r1 = refineOperand(v1, true);
  const r2 = refineOperand(v2, false);
  return joinAbs(r1, r2);
}
