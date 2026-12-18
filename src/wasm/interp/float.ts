/**
 * Exact IEEE-754 binary32 (`f32`) and binary64 (`f64`) semantics for WebAssembly.
 *
 * `f32` travels as an unsigned 32-bit bit pattern (`u32`). `f64` travels as two
 * unsigned 32-bit words `(lo, hi)` (written into `F64_OUT` for functions returning
 * an `f64`). Bitwise operations never pass through a JS `number`, so signaling NaNs
 * and custom NaN payloads survive bit-for-bit identically in Node and `scriptc --strict`.
 */
import { I64_OK, I64_OUT, I64_TRAP_OVERFLOW, i64Neg } from "./i64.ts";

export const F32_CANON_NAN: number = 0x7fc00000;
export const F64_CANON_NAN_LO: number = 0x00000000;
export const F64_CANON_NAN_HI: number = 0x7ff80000;

export const FLOAT_OK: number = I64_OK;
export const FLOAT_TRAP_INVALID_CONV: number = 3;
export const FLOAT_TRAP_OVERFLOW: number = I64_TRAP_OVERFLOW;

/** Shared scratch output `[lo, hi]` for functions returning an `f64` bit pattern. */
export const F64_OUT: Uint32Array = new Uint32Array(2);

/** Shared scratch output for trapping `i32` truncations. */
export const I32_OUT: Uint32Array = new Uint32Array(1);

const SCRATCH_AB: ArrayBuffer = new ArrayBuffer(16);
const SCRATCH_U32: Uint32Array = new Uint32Array(SCRATCH_AB);
const SCRATCH_F32: Float32Array = new Float32Array(SCRATCH_AB);
const SCRATCH_F64: Float64Array = new Float64Array(SCRATCH_AB);

export function isF32Nan(bits: number): boolean {
  return ((bits & 0x7fffffff) >>> 0) > 0x7f800000;
}

export function isF64Nan(lo: number, hi: number): boolean {
  const absHi = (hi & 0x7fffffff) >>> 0;
  return absHi > 0x7ff00000 || (absHi === 0x7ff00000 && (lo >>> 0) !== 0);
}

export function f32BitsToNum(bits: number): number {
  SCRATCH_U32[0] = bits >>> 0;
  return SCRATCH_F32[0] as number;
}

export function numToF32Bits(x: number): number {
  SCRATCH_F32[0] = Math.fround(x);
  return SCRATCH_U32[0] as number;
}

export function f64BitsToNum(lo: number, hi: number): number {
  SCRATCH_U32[0] = lo >>> 0;
  SCRATCH_U32[1] = hi >>> 0;
  return SCRATCH_F64[0] as number;
}

export function numToF64Bits(x: number): void {
  SCRATCH_F64[0] = x;
  F64_OUT[0] = SCRATCH_U32[0] as number;
  F64_OUT[1] = SCRATCH_U32[1] as number;
}

function f32NanFrom1(a: number): number {
  if (((a & 0x7fffffff) >>> 0) === F32_CANON_NAN) return F32_CANON_NAN;
  return (a | 0x00400000) >>> 0;
}

function f32NanFrom2(a: number, b: number): number {
  if (isF32Nan(a)) return f32NanFrom1(a);
  if (isF32Nan(b)) return f32NanFrom1(b);
  return F32_CANON_NAN;
}

function f64NanFrom1(lo: number, hi: number): void {
  if (((hi & 0x7fffffff) >>> 0) === F64_CANON_NAN_HI && (lo >>> 0) === 0) {
    F64_OUT[0] = F64_CANON_NAN_LO;
    F64_OUT[1] = F64_CANON_NAN_HI;
    return;
  }
  F64_OUT[0] = lo >>> 0;
  F64_OUT[1] = ((hi | 0x00080000) >>> 0);
}

function f64NanFrom2(aLo: number, aHi: number, bLo: number, bHi: number): void {
  if (isF64Nan(aLo, aHi)) {
    f64NanFrom1(aLo, aHi);
    return;
  }
  if (isF64Nan(bLo, bHi)) {
    f64NanFrom1(bLo, bHi);
    return;
  }
  F64_OUT[0] = F64_CANON_NAN_LO;
  F64_OUT[1] = F64_CANON_NAN_HI;
}

function nearestFloat(x: number): number {
  if (!Number.isFinite(x) || x === 0) return x;
  const t = Math.trunc(x);
  const diff = Math.abs(x - t);
  if (diff > 0.5) return x > 0 ? t + 1 : t - 1;
  if (diff < 0.5) return t;
  // Tie: round to even integer.
  if (t % 2 === 0) return t;
  return x > 0 ? t + 1 : t - 1;
}

// ---------------------------------------------------------------------------
// f32 bitwise & unary operations
// ---------------------------------------------------------------------------

export function f32Abs(a: number): number {
  return (a & 0x7fffffff) >>> 0;
}

export function f32Neg(a: number): number {
  return (a ^ 0x80000000) >>> 0;
}

export function f32Copysign(a: number, b: number): number {
  return ((a & 0x7fffffff) | (b & 0x80000000)) >>> 0;
}

export function f32Ceil(a: number): number {
  if (isF32Nan(a)) return f32NanFrom1(a);
  return numToF32Bits(Math.ceil(f32BitsToNum(a)));
}

export function f32Floor(a: number): number {
  if (isF32Nan(a)) return f32NanFrom1(a);
  return numToF32Bits(Math.floor(f32BitsToNum(a)));
}

export function f32Trunc(a: number): number {
  if (isF32Nan(a)) return f32NanFrom1(a);
  return numToF32Bits(Math.trunc(f32BitsToNum(a)));
}

export function f32Nearest(a: number): number {
  if (isF32Nan(a)) return f32NanFrom1(a);
  return numToF32Bits(nearestFloat(f32BitsToNum(a)));
}

export function f32Sqrt(a: number): number {
  if (isF32Nan(a)) return f32NanFrom1(a);
  const res = Math.sqrt(f32BitsToNum(a));
  if (Number.isNaN(res)) return F32_CANON_NAN;
  return numToF32Bits(res);
}

// ---------------------------------------------------------------------------
// f32 binary operations
// ---------------------------------------------------------------------------

export function f32Add(a: number, b: number): number {
  if (isF32Nan(a) || isF32Nan(b)) return f32NanFrom2(a, b);
  const res = Math.fround(f32BitsToNum(a) + f32BitsToNum(b));
  if (Number.isNaN(res)) return F32_CANON_NAN;
  return numToF32Bits(res);
}

export function f32Sub(a: number, b: number): number {
  if (isF32Nan(a) || isF32Nan(b)) return f32NanFrom2(a, b);
  const res = Math.fround(f32BitsToNum(a) - f32BitsToNum(b));
  if (Number.isNaN(res)) return F32_CANON_NAN;
  return numToF32Bits(res);
}

export function f32Mul(a: number, b: number): number {
  if (isF32Nan(a) || isF32Nan(b)) return f32NanFrom2(a, b);
  const res = Math.fround(f32BitsToNum(a) * f32BitsToNum(b));
  if (Number.isNaN(res)) return F32_CANON_NAN;
  return numToF32Bits(res);
}

export function f32Div(a: number, b: number): number {
  if (isF32Nan(a) || isF32Nan(b)) return f32NanFrom2(a, b);
  const res = Math.fround(f32BitsToNum(a) / f32BitsToNum(b));
  if (Number.isNaN(res)) return F32_CANON_NAN;
  return numToF32Bits(res);
}

export function f32Min(a: number, b: number): number {
  if (isF32Nan(a) || isF32Nan(b)) return f32NanFrom2(a, b);
  const fa = f32BitsToNum(a);
  const fb = f32BitsToNum(b);
  if (fa === 0 && fb === 0) {
    return ((a | b) & 0x80000000) !== 0 ? 0x80000000 : 0x00000000;
  }
  return fa < fb ? (a >>> 0) : (b >>> 0);
}

export function f32Max(a: number, b: number): number {
  if (isF32Nan(a) || isF32Nan(b)) return f32NanFrom2(a, b);
  const fa = f32BitsToNum(a);
  const fb = f32BitsToNum(b);
  if (fa === 0 && fb === 0) {
    return ((a & b) & 0x80000000) !== 0 ? 0x80000000 : 0x00000000;
  }
  return fa > fb ? (a >>> 0) : (b >>> 0);
}

/** SIMD pseudo-min: `b < a ? b : a` (exact bit pattern preserved, including NaN). */
export function f32Pmin(a: number, b: number): number {
  return f32BitsToNum(b) < f32BitsToNum(a) ? (b >>> 0) : (a >>> 0);
}

/** SIMD pseudo-max: `a < b ? b : a` (exact bit pattern preserved, including NaN). */
export function f32Pmax(a: number, b: number): number {
  return f32BitsToNum(a) < f32BitsToNum(b) ? (b >>> 0) : (a >>> 0);
}

// ---------------------------------------------------------------------------
// f32 comparisons
// ---------------------------------------------------------------------------

export function f32Eq(a: number, b: number): number {
  return f32BitsToNum(a) === f32BitsToNum(b) ? 1 : 0;
}

export function f32Ne(a: number, b: number): number {
  return f32BitsToNum(a) !== f32BitsToNum(b) ? 1 : 0;
}

export function f32Lt(a: number, b: number): number {
  return f32BitsToNum(a) < f32BitsToNum(b) ? 1 : 0;
}

export function f32Gt(a: number, b: number): number {
  return f32BitsToNum(a) > f32BitsToNum(b) ? 1 : 0;
}

export function f32Le(a: number, b: number): number {
  return f32BitsToNum(a) <= f32BitsToNum(b) ? 1 : 0;
}

export function f32Ge(a: number, b: number): number {
  return f32BitsToNum(a) >= f32BitsToNum(b) ? 1 : 0;
}

// ---------------------------------------------------------------------------
// f64 bitwise & unary operations
// ---------------------------------------------------------------------------

export function f64Abs(lo: number, hi: number): void {
  F64_OUT[0] = lo >>> 0;
  F64_OUT[1] = (hi & 0x7fffffff) >>> 0;
}

export function f64Neg(lo: number, hi: number): void {
  F64_OUT[0] = lo >>> 0;
  F64_OUT[1] = (hi ^ 0x80000000) >>> 0;
}

export function f64Copysign(aLo: number, aHi: number, bHi: number): void {
  F64_OUT[0] = aLo >>> 0;
  F64_OUT[1] = ((aHi & 0x7fffffff) | (bHi & 0x80000000)) >>> 0;
}

export function f64Ceil(lo: number, hi: number): void {
  if (isF64Nan(lo, hi)) {
    f64NanFrom1(lo, hi);
    return;
  }
  numToF64Bits(Math.ceil(f64BitsToNum(lo, hi)));
}

export function f64Floor(lo: number, hi: number): void {
  if (isF64Nan(lo, hi)) {
    f64NanFrom1(lo, hi);
    return;
  }
  numToF64Bits(Math.floor(f64BitsToNum(lo, hi)));
}

export function f64Trunc(lo: number, hi: number): void {
  if (isF64Nan(lo, hi)) {
    f64NanFrom1(lo, hi);
    return;
  }
  numToF64Bits(Math.trunc(f64BitsToNum(lo, hi)));
}

export function f64Nearest(lo: number, hi: number): void {
  if (isF64Nan(lo, hi)) {
    f64NanFrom1(lo, hi);
    return;
  }
  numToF64Bits(nearestFloat(f64BitsToNum(lo, hi)));
}

export function f64Sqrt(lo: number, hi: number): void {
  if (isF64Nan(lo, hi)) {
    f64NanFrom1(lo, hi);
    return;
  }
  const res = Math.sqrt(f64BitsToNum(lo, hi));
  if (Number.isNaN(res)) {
    F64_OUT[0] = F64_CANON_NAN_LO;
    F64_OUT[1] = F64_CANON_NAN_HI;
    return;
  }
  numToF64Bits(res);
}

// ---------------------------------------------------------------------------
// f64 binary operations
// ---------------------------------------------------------------------------

export function f64Add(aLo: number, aHi: number, bLo: number, bHi: number): void {
  if (isF64Nan(aLo, aHi) || isF64Nan(bLo, bHi)) {
    f64NanFrom2(aLo, aHi, bLo, bHi);
    return;
  }
  const res = f64BitsToNum(aLo, aHi) + f64BitsToNum(bLo, bHi);
  if (Number.isNaN(res)) {
    F64_OUT[0] = F64_CANON_NAN_LO;
    F64_OUT[1] = F64_CANON_NAN_HI;
    return;
  }
  numToF64Bits(res);
}

export function f64Sub(aLo: number, aHi: number, bLo: number, bHi: number): void {
  if (isF64Nan(aLo, aHi) || isF64Nan(bLo, bHi)) {
    f64NanFrom2(aLo, aHi, bLo, bHi);
    return;
  }
  const res = f64BitsToNum(aLo, aHi) - f64BitsToNum(bLo, bHi);
  if (Number.isNaN(res)) {
    F64_OUT[0] = F64_CANON_NAN_LO;
    F64_OUT[1] = F64_CANON_NAN_HI;
    return;
  }
  numToF64Bits(res);
}

export function f64Mul(aLo: number, aHi: number, bLo: number, bHi: number): void {
  if (isF64Nan(aLo, aHi) || isF64Nan(bLo, bHi)) {
    f64NanFrom2(aLo, aHi, bLo, bHi);
    return;
  }
  const res = f64BitsToNum(aLo, aHi) * f64BitsToNum(bLo, bHi);
  if (Number.isNaN(res)) {
    F64_OUT[0] = F64_CANON_NAN_LO;
    F64_OUT[1] = F64_CANON_NAN_HI;
    return;
  }
  numToF64Bits(res);
}

export function f64Div(aLo: number, aHi: number, bLo: number, bHi: number): void {
  if (isF64Nan(aLo, aHi) || isF64Nan(bLo, bHi)) {
    f64NanFrom2(aLo, aHi, bLo, bHi);
    return;
  }
  const res = f64BitsToNum(aLo, aHi) / f64BitsToNum(bLo, bHi);
  if (Number.isNaN(res)) {
    F64_OUT[0] = F64_CANON_NAN_LO;
    F64_OUT[1] = F64_CANON_NAN_HI;
    return;
  }
  numToF64Bits(res);
}

export function f64Min(aLo: number, aHi: number, bLo: number, bHi: number): void {
  if (isF64Nan(aLo, aHi) || isF64Nan(bLo, bHi)) {
    f64NanFrom2(aLo, aHi, bLo, bHi);
    return;
  }
  const fa = f64BitsToNum(aLo, aHi);
  const fb = f64BitsToNum(bLo, bHi);
  if (fa === 0 && fb === 0) {
    F64_OUT[0] = 0;
    F64_OUT[1] = ((aHi | bHi) & 0x80000000) !== 0 ? 0x80000000 : 0x00000000;
    return;
  }
  if (fa < fb) {
    F64_OUT[0] = aLo >>> 0;
    F64_OUT[1] = aHi >>> 0;
  } else {
    F64_OUT[0] = bLo >>> 0;
    F64_OUT[1] = bHi >>> 0;
  }
}

export function f64Max(aLo: number, aHi: number, bLo: number, bHi: number): void {
  if (isF64Nan(aLo, aHi) || isF64Nan(bLo, bHi)) {
    f64NanFrom2(aLo, aHi, bLo, bHi);
    return;
  }
  const fa = f64BitsToNum(aLo, aHi);
  const fb = f64BitsToNum(bLo, bHi);
  if (fa === 0 && fb === 0) {
    F64_OUT[0] = 0;
    F64_OUT[1] = ((aHi & bHi) & 0x80000000) !== 0 ? 0x80000000 : 0x00000000;
    return;
  }
  if (fa > fb) {
    F64_OUT[0] = aLo >>> 0;
    F64_OUT[1] = aHi >>> 0;
  } else {
    F64_OUT[0] = bLo >>> 0;
    F64_OUT[1] = bHi >>> 0;
  }
}

export function f64Pmin(aLo: number, aHi: number, bLo: number, bHi: number): void {
  if (f64BitsToNum(bLo, bHi) < f64BitsToNum(aLo, aHi)) {
    F64_OUT[0] = bLo >>> 0;
    F64_OUT[1] = bHi >>> 0;
  } else {
    F64_OUT[0] = aLo >>> 0;
    F64_OUT[1] = aHi >>> 0;
  }
}

export function f64Pmax(aLo: number, aHi: number, bLo: number, bHi: number): void {
  if (f64BitsToNum(aLo, aHi) < f64BitsToNum(bLo, bHi)) {
    F64_OUT[0] = bLo >>> 0;
    F64_OUT[1] = bHi >>> 0;
  } else {
    F64_OUT[0] = aLo >>> 0;
    F64_OUT[1] = aHi >>> 0;
  }
}

// ---------------------------------------------------------------------------
// f64 comparisons
// ---------------------------------------------------------------------------

export function f64Eq(aLo: number, aHi: number, bLo: number, bHi: number): number {
  return f64BitsToNum(aLo, aHi) === f64BitsToNum(bLo, bHi) ? 1 : 0;
}

export function f64Ne(aLo: number, aHi: number, bLo: number, bHi: number): number {
  return f64BitsToNum(aLo, aHi) !== f64BitsToNum(bLo, bHi) ? 1 : 0;
}

export function f64Lt(aLo: number, aHi: number, bLo: number, bHi: number): number {
  return f64BitsToNum(aLo, aHi) < f64BitsToNum(bLo, bHi) ? 1 : 0;
}

export function f64Gt(aLo: number, aHi: number, bLo: number, bHi: number): number {
  return f64BitsToNum(aLo, aHi) > f64BitsToNum(bLo, bHi) ? 1 : 0;
}

export function f64Le(aLo: number, aHi: number, bLo: number, bHi: number): number {
  return f64BitsToNum(aLo, aHi) <= f64BitsToNum(bLo, bHi) ? 1 : 0;
}

export function f64Ge(aLo: number, aHi: number, bLo: number, bHi: number): number {
  return f64BitsToNum(aLo, aHi) >= f64BitsToNum(bLo, bHi) ? 1 : 0;
}

// ---------------------------------------------------------------------------
// Promote / Demote
// ---------------------------------------------------------------------------

export function f64PromoteF32(bits: number): void {
  if (isF32Nan(bits)) {
    if (((bits & 0x7fffffff) >>> 0) === F32_CANON_NAN) {
      F64_OUT[0] = F64_CANON_NAN_LO;
      F64_OUT[1] = F64_CANON_NAN_HI;
      return;
    }
    const sign = bits & 0x80000000;
    const payload = (bits & 0x007fffff) | 0x00400000;
    F64_OUT[1] = (sign | 0x7ff00000 | (payload >>> 3)) >>> 0;
    F64_OUT[0] = ((payload & 0x7) << 29) >>> 0;
    return;
  }
  numToF64Bits(f32BitsToNum(bits));
}

export function f32DemoteF64(lo: number, hi: number): number {
  if (isF64Nan(lo, hi)) {
    if (((hi & 0x7fffffff) >>> 0) === F64_CANON_NAN_HI && (lo >>> 0) === 0) {
      return F32_CANON_NAN;
    }
    const sign = hi & 0x80000000;
    const top23 = (((hi & 0x000fffff) << 3) | ((lo >>> 29) & 0x7)) | 0x00400000;
    return (sign | 0x7f800000 | (top23 & 0x007fffff)) >>> 0;
  }
  return numToF32Bits(f64BitsToNum(lo, hi));
}

// ---------------------------------------------------------------------------
// Integer -> Float conversions (exact, no double rounding for 64-bit integers)
// ---------------------------------------------------------------------------

export function f32ConvertI32S(n: number): number {
  return numToF32Bits(n | 0);
}

export function f32ConvertI32U(n: number): number {
  return numToF32Bits(n >>> 0);
}

export function f64ConvertI32S(n: number): void {
  numToF64Bits(n | 0);
}

export function f64ConvertI32U(n: number): void {
  numToF64Bits(n >>> 0);
}

function u64ToF32Bits(lo: number, hi: number, signMask: number): number {
  const l = lo >>> 0;
  const h = hi >>> 0;
  if (h === 0 && l === 0) return signMask;

  let msb = h !== 0 ? 63 - Math.clz32(h) : 31 - Math.clz32(l);
  if (msb <= 23) {
    const bits = numToF32Bits(l);
    return (bits | signMask) >>> 0;
  }

  const s = msb - 23; // 1..40
  let sig: number;
  if (s >= 32) {
    sig = h >>> (s - 32);
  } else {
    sig = ((h << (32 - s)) | (l >>> s)) >>> 0;
  }

  const rPos = s - 1; // 0..39
  const roundBit = rPos >= 32 ? ((h >>> (rPos - 32)) & 1) : ((l >>> rPos) & 1);
  let sticky = false;
  if (rPos === 0) {
    sticky = false;
  } else if (rPos < 32) {
    sticky = (l & ((1 << rPos) - 1)) !== 0;
  } else if (rPos === 32) {
    sticky = l !== 0;
  } else {
    sticky = l !== 0 || (h & ((1 << (rPos - 32)) - 1)) !== 0;
  }

  if (roundBit !== 0 && (sticky || (sig & 1) !== 0)) {
    sig += 1;
    if (sig === 0x01000000) {
      sig = 0x00800000;
      msb += 1;
    }
  }
  return (signMask | ((msb + 127) << 23) | (sig & 0x007fffff)) >>> 0;
}

export function f32ConvertI64U(lo: number, hi: number): number {
  return u64ToF32Bits(lo, hi, 0);
}

export function f32ConvertI64S(lo: number, hi: number): number {
  if ((hi & 0x80000000) !== 0) {
    i64Neg(lo, hi);
    return u64ToF32Bits(I64_OUT[0] as number, I64_OUT[1] as number, 0x80000000);
  }
  return u64ToF32Bits(lo, hi, 0);
}

function u64ToF64Bits(lo: number, hi: number, signMask: number): void {
  const l = lo >>> 0;
  const h = hi >>> 0;
  if (h === 0 && l === 0) {
    F64_OUT[0] = 0;
    F64_OUT[1] = signMask;
    return;
  }

  let msb = h !== 0 ? 63 - Math.clz32(h) : 31 - Math.clz32(l);
  if (msb <= 52) {
    numToF64Bits(h * 4294967296 + l);
    F64_OUT[1] = ((F64_OUT[1] as number) | signMask) >>> 0;
    return;
  }

  const s = msb - 52; // 1..11
  let topHi = h >>> s;
  let topLo = ((h << (32 - s)) | (l >>> s)) >>> 0;

  const rPos = s - 1; // 0..10
  const roundBit = (l >>> rPos) & 1;
  const sticky = rPos > 0 && (l & ((1 << rPos) - 1)) !== 0;

  if (roundBit !== 0 && (sticky || (topLo & 1) !== 0)) {
    topLo = (topLo + 1) >>> 0;
    if (topLo === 0) {
      topHi += 1;
      if (topHi === 0x00200000) {
        topHi = 0x00100000;
        msb += 1;
      }
    }
  }

  F64_OUT[0] = topLo >>> 0;
  F64_OUT[1] = (signMask | ((msb + 1023) << 20) | (topHi & 0x000fffff)) >>> 0;
}

export function f64ConvertI64U(lo: number, hi: number): void {
  u64ToF64Bits(lo, hi, 0);
}

export function f64ConvertI64S(lo: number, hi: number): void {
  if ((hi & 0x80000000) !== 0) {
    i64Neg(lo, hi);
    u64ToF64Bits(I64_OUT[0] as number, I64_OUT[1] as number, 0x80000000);
    return;
  }
  u64ToF64Bits(lo, hi, 0);
}

// ---------------------------------------------------------------------------
// Float -> Integer truncations (trapping and saturating)
// ---------------------------------------------------------------------------

export function i32TruncF32S(bits: number): number {
  if (isF32Nan(bits)) return FLOAT_TRAP_INVALID_CONV;
  const x = f32BitsToNum(bits);
  if (x < -2147483648 || x >= 2147483648) return FLOAT_TRAP_OVERFLOW;
  I32_OUT[0] = (Math.trunc(x) | 0) >>> 0;
  return FLOAT_OK;
}

export function i32TruncF32U(bits: number): number {
  if (isF32Nan(bits)) return FLOAT_TRAP_INVALID_CONV;
  const x = f32BitsToNum(bits);
  if (x <= -1 || x >= 4294967296) return FLOAT_TRAP_OVERFLOW;
  I32_OUT[0] = Math.trunc(x) >>> 0;
  return FLOAT_OK;
}

export function i32TruncF64S(lo: number, hi: number): number {
  if (isF64Nan(lo, hi)) return FLOAT_TRAP_INVALID_CONV;
  const x = Math.trunc(f64BitsToNum(lo, hi));
  if (x < -2147483648 || x > 2147483647) return FLOAT_TRAP_OVERFLOW;
  I32_OUT[0] = (x | 0) >>> 0;
  return FLOAT_OK;
}

export function i32TruncF64U(lo: number, hi: number): number {
  if (isF64Nan(lo, hi)) return FLOAT_TRAP_INVALID_CONV;
  const x = Math.trunc(f64BitsToNum(lo, hi));
  if (x < 0 || x > 4294967295) return FLOAT_TRAP_OVERFLOW;
  I32_OUT[0] = x >>> 0;
  return FLOAT_OK;
}

export function i32TruncSatF32S(bits: number): number {
  if (isF32Nan(bits)) return 0;
  const x = f32BitsToNum(bits);
  if (x <= -2147483648) return 0x80000000;
  if (x >= 2147483648) return 0x7fffffff;
  return (Math.trunc(x) | 0) >>> 0;
}

export function i32TruncSatF32U(bits: number): number {
  if (isF32Nan(bits)) return 0;
  const x = f32BitsToNum(bits);
  if (x <= 0) return 0;
  if (x >= 4294967296) return 0xffffffff;
  return Math.trunc(x) >>> 0;
}

export function i32TruncSatF64S(lo: number, hi: number): number {
  if (isF64Nan(lo, hi)) return 0;
  const x = Math.trunc(f64BitsToNum(lo, hi));
  if (x <= -2147483648) return 0x80000000;
  if (x >= 2147483647) return 0x7fffffff;
  return (x | 0) >>> 0;
}

export function i32TruncSatF64U(lo: number, hi: number): number {
  if (isF64Nan(lo, hi)) return 0;
  const x = Math.trunc(f64BitsToNum(lo, hi));
  if (x <= 0) return 0;
  if (x >= 4294967295) return 0xffffffff;
  return x >>> 0;
}

/** Extract exact unsigned 64-bit integer magnitude from an f64 with `0 <= exp <= 63`. */
function extractU64MagFromF64(lo: number, hi: number, exp: number): void {
  const mLo = lo >>> 0;
  const mHi = ((hi & 0x000fffff) | 0x00100000) >>> 0; // 53-bit significand
  const shift = exp - 52;
  if (shift === 0) {
    I64_OUT[0] = mLo;
    I64_OUT[1] = mHi;
  } else if (shift > 0) {
    // shift in 1..11
    I64_OUT[1] = ((mHi << shift) | (mLo >>> (32 - shift))) >>> 0;
    I64_OUT[0] = (mLo << shift) >>> 0;
  } else {
    const r = -shift; // 1..52
    if (r < 32) {
      I64_OUT[0] = ((mLo >>> r) | (mHi << (32 - r))) >>> 0;
      I64_OUT[1] = mHi >>> r;
    } else if (r === 32) {
      I64_OUT[0] = mHi;
      I64_OUT[1] = 0;
    } else {
      I64_OUT[0] = mHi >>> (r - 32);
      I64_OUT[1] = 0;
    }
  }
}

export function i64TruncF64S(lo: number, hi: number): number {
  if (isF64Nan(lo, hi)) return FLOAT_TRAP_INVALID_CONV;
  const sign = (hi >>> 31) & 1;
  const exp = ((hi >>> 20) & 0x7ff) - 1023;
  if (exp < 0) {
    I64_OUT[0] = 0;
    I64_OUT[1] = 0;
    return FLOAT_OK;
  }
  if (sign === 0) {
    if (exp >= 63) return FLOAT_TRAP_OVERFLOW;
    extractU64MagFromF64(lo, hi, exp);
    return FLOAT_OK;
  }
  // Negative: valid up to and including exact -2^63.
  if (exp === 63 && (hi & 0x000fffff) === 0 && (lo >>> 0) === 0) {
    I64_OUT[0] = 0x00000000;
    I64_OUT[1] = 0x80000000;
    return FLOAT_OK;
  }
  if (exp >= 63) return FLOAT_TRAP_OVERFLOW;
  extractU64MagFromF64(lo, hi, exp);
  i64Neg(I64_OUT[0] as number, I64_OUT[1] as number);
  return FLOAT_OK;
}

export function i64TruncF64U(lo: number, hi: number): number {
  if (isF64Nan(lo, hi)) return FLOAT_TRAP_INVALID_CONV;
  const sign = (hi >>> 31) & 1;
  const exp = ((hi >>> 20) & 0x7ff) - 1023;
  if (exp < 0) {
    I64_OUT[0] = 0;
    I64_OUT[1] = 0;
    return FLOAT_OK;
  }
  if (sign !== 0 || exp >= 64) return FLOAT_TRAP_OVERFLOW;
  extractU64MagFromF64(lo, hi, exp);
  return FLOAT_OK;
}

export function i64TruncF32S(bits: number): number {
  if (isF32Nan(bits)) return FLOAT_TRAP_INVALID_CONV;
  f64PromoteF32(bits);
  return i64TruncF64S(F64_OUT[0] as number, F64_OUT[1] as number);
}

export function i64TruncF32U(bits: number): number {
  if (isF32Nan(bits)) return FLOAT_TRAP_INVALID_CONV;
  f64PromoteF32(bits);
  return i64TruncF64U(F64_OUT[0] as number, F64_OUT[1] as number);
}

export function i64TruncSatF64S(lo: number, hi: number): void {
  if (isF64Nan(lo, hi)) {
    I64_OUT[0] = 0;
    I64_OUT[1] = 0;
    return;
  }
  const sign = (hi >>> 31) & 1;
  const exp = ((hi >>> 20) & 0x7ff) - 1023;
  if (exp < 0) {
    I64_OUT[0] = 0;
    I64_OUT[1] = 0;
    return;
  }
  if (sign === 0) {
    if (exp >= 63) {
      I64_OUT[0] = 0xffffffff;
      I64_OUT[1] = 0x7fffffff;
      return;
    }
    extractU64MagFromF64(lo, hi, exp);
    return;
  }
  if (exp >= 63) {
    I64_OUT[0] = 0x00000000;
    I64_OUT[1] = 0x80000000;
    return;
  }
  extractU64MagFromF64(lo, hi, exp);
  i64Neg(I64_OUT[0] as number, I64_OUT[1] as number);
}

export function i64TruncSatF64U(lo: number, hi: number): void {
  if (isF64Nan(lo, hi)) {
    I64_OUT[0] = 0;
    I64_OUT[1] = 0;
    return;
  }
  const sign = (hi >>> 31) & 1;
  const exp = ((hi >>> 20) & 0x7ff) - 1023;
  if (exp < 0 || sign !== 0) {
    I64_OUT[0] = 0;
    I64_OUT[1] = 0;
    return;
  }
  if (exp >= 64) {
    I64_OUT[0] = 0xffffffff;
    I64_OUT[1] = 0xffffffff;
    return;
  }
  extractU64MagFromF64(lo, hi, exp);
}

export function i64TruncSatF32S(bits: number): void {
  if (isF32Nan(bits)) {
    I64_OUT[0] = 0;
    I64_OUT[1] = 0;
    return;
  }
  f64PromoteF32(bits);
  i64TruncSatF64S(F64_OUT[0] as number, F64_OUT[1] as number);
}

export function i64TruncSatF32U(bits: number): void {
  if (isF32Nan(bits)) {
    I64_OUT[0] = 0;
    I64_OUT[1] = 0;
    return;
  }
  f64PromoteF32(bits);
  i64TruncSatF64U(F64_OUT[0] as number, F64_OUT[1] as number);
}
