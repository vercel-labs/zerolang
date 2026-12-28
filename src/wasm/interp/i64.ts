/**
 * Exact 64-bit integer arithmetic over `(lo, hi)` unsigned 32-bit pairs.
 *
 * Uses only 32-bit integer arithmetic and typed arrays (no BigInt), so Node and
 * `scriptc --strict` compile to tight native code with identical semantics.
 */

/** Shared scratch output pair `[lo, hi]` written by 64-bit arithmetic helpers. */
export const I64_OUT: Uint32Array = new Uint32Array(2);

/** Shared scratch output quad `[lo0, lo1, hi0, hi1]` written by 128-bit wide-arithmetic helpers. */
export const I128_OUT: Uint32Array = new Uint32Array(4);

/** Scratch 16-bit limb buffer for exact 64×64 -> 128-bit multiplication (zero heap allocation). */
const MUL128_LIMBS: Uint32Array = new Uint32Array(8);

/** Status codes returned by trapping 64-bit division/remainder helpers. */
export const I64_OK: number = 0;
export const I64_TRAP_DIV_ZERO: number = 1;
export const I64_TRAP_OVERFLOW: number = 2;

export function popcnt32(x: number): number {
  let v = x >>> 0;
  v = v - ((v >>> 1) & 0x55555555);
  v = (v & 0x33333333) + ((v >>> 2) & 0x33333333);
  return (Math.imul((v + (v >>> 4)) & 0x0f0f0f0f, 0x01010101) >>> 24);
}

export function ctz32(x: number): number {
  const v = x >>> 0;
  if (v === 0) return 32;
  return 31 - Math.clz32((v & -v) >>> 0);
}

export function rotl32(x: number, k: number): number {
  const s = k & 31;
  if (s === 0) return x >>> 0;
  return ((x << s) | (x >>> (32 - s))) >>> 0;
}

export function rotr32(x: number, k: number): number {
  const s = k & 31;
  if (s === 0) return x >>> 0;
  return ((x >>> s) | (x << (32 - s))) >>> 0;
}

export function i64Add(aLo: number, aHi: number, bLo: number, bHi: number): void {
  const lo = (aLo >>> 0) + (bLo >>> 0);
  const carry = lo >= 0x100000000 ? 1 : 0;
  I64_OUT[0] = lo >>> 0;
  I64_OUT[1] = ((aHi >>> 0) + (bHi >>> 0) + carry) >>> 0;
}

export function i64Sub(aLo: number, aHi: number, bLo: number, bHi: number): void {
  const al = aLo >>> 0;
  const bl = bLo >>> 0;
  const borrow = al < bl ? 1 : 0;
  I64_OUT[0] = (al - bl) >>> 0;
  I64_OUT[1] = ((aHi >>> 0) - (bHi >>> 0) - borrow) >>> 0;
}

export function i64Neg(lo: number, hi: number): void {
  const l = lo >>> 0;
  const h = hi >>> 0;
  const negLo = (~l + 1) >>> 0;
  const carry = negLo === 0 && l === 0 ? 1 : 0;
  I64_OUT[0] = negLo;
  I64_OUT[1] = (~h + carry) >>> 0;
}

/** Exact 64×64 -> low 64-bit multiplication via four 16-bit limbs. */
export function i64Mul(aLo: number, aHi: number, bLo: number, bHi: number): void {
  const a0 = aLo & 0xffff;
  const a1 = (aLo >>> 16) & 0xffff;
  const a2 = aHi & 0xffff;
  const a3 = (aHi >>> 16) & 0xffff;

  const b0 = bLo & 0xffff;
  const b1 = (bLo >>> 16) & 0xffff;
  const b2 = bHi & 0xffff;
  const b3 = (bHi >>> 16) & 0xffff;

  let c0 = a0 * b0;
  let c1 = (c0 >>> 16) + a1 * b0;
  let c2 = c1 >>> 16;
  c1 = (c1 & 0xffff) + a0 * b1;
  c2 += c1 >>> 16;
  c2 += a2 * b0;
  let c3 = c2 >>> 16;
  c2 = (c2 & 0xffff) + a1 * b1;
  c3 += c2 >>> 16;
  c2 = (c2 & 0xffff) + a0 * b2;
  c3 += c2 >>> 16;
  c3 += a3 * b0 + a2 * b1 + a1 * b2 + a0 * b3;

  I64_OUT[0] = ((c0 & 0xffff) | ((c1 & 0xffff) << 16)) >>> 0;
  I64_OUT[1] = ((c2 & 0xffff) | ((c3 & 0xffff) << 16)) >>> 0;
}

/**
 * Exact 128-bit wrapping addition: `(a0:a1:a2:a3) + (b0:b1:b2:b3) mod 2^128`.
 * Each argument is a 32-bit unsigned limb from LSB (`0`) to MSB (`3`).
 * Writes `[resLo0, resLo1, resHi0, resHi1]` into `I128_OUT`.
 */
export function i64Add128(
  a0: number,
  a1: number,
  a2: number,
  a3: number,
  b0: number,
  b1: number,
  b2: number,
  b3: number,
): void {
  const s0 = (a0 >>> 0) + (b0 >>> 0);
  const c0 = s0 >= 0x100000000 ? 1 : 0;
  const s1 = (a1 >>> 0) + (b1 >>> 0) + c0;
  const c1 = s1 >= 0x100000000 ? 1 : 0;
  const s2 = (a2 >>> 0) + (b2 >>> 0) + c1;
  const c2 = s2 >= 0x100000000 ? 1 : 0;
  const s3 = (a3 >>> 0) + (b3 >>> 0) + c2;
  I128_OUT[0] = s0 >>> 0;
  I128_OUT[1] = s1 >>> 0;
  I128_OUT[2] = s2 >>> 0;
  I128_OUT[3] = s3 >>> 0;
}

/**
 * Exact 128-bit wrapping subtraction: `(a0:a1:a2:a3) - (b0:b1:b2:b3) mod 2^128`.
 * Each argument is a 32-bit unsigned limb from LSB (`0`) to MSB (`3`).
 * Writes `[resLo0, resLo1, resHi0, resHi1]` into `I128_OUT`.
 */
export function i64Sub128(
  a0: number,
  a1: number,
  a2: number,
  a3: number,
  b0: number,
  b1: number,
  b2: number,
  b3: number,
): void {
  const d0 = (a0 >>> 0) - (b0 >>> 0);
  const br0 = d0 < 0 ? 1 : 0;
  const r0 = br0 !== 0 ? d0 + 0x100000000 : d0;
  const d1 = (a1 >>> 0) - (b1 >>> 0) - br0;
  const br1 = d1 < 0 ? 1 : 0;
  const r1 = br1 !== 0 ? d1 + 0x100000000 : d1;
  const d2 = (a2 >>> 0) - (b2 >>> 0) - br1;
  const br2 = d2 < 0 ? 1 : 0;
  const r2 = br2 !== 0 ? d2 + 0x100000000 : d2;
  const d3 = (a3 >>> 0) - (b3 >>> 0) - br2;
  const r3 = d3 < 0 ? d3 + 0x100000000 : d3;
  I128_OUT[0] = r0 >>> 0;
  I128_OUT[1] = r1 >>> 0;
  I128_OUT[2] = r2 >>> 0;
  I128_OUT[3] = r3 >>> 0;
}

/**
 * Exact unsigned 64×64 -> 128-bit multiplication via four 16-bit limbs.
 * Every intermediate `r[i+j] + ai*bj + carry <= 0xffff + 0xfffe0001 + 0xffff = 0xffffffff`,
 * fitting strictly within unsigned 32-bit integers with zero rounding or BigInt.
 * Writes `[lo0, lo1, hi0, hi1]` into `I128_OUT`.
 */
export function i64MulWideU(aLo: number, aHi: number, bLo: number, bHi: number): void {
  const a0 = aLo & 0xffff;
  const a1 = (aLo >>> 16) & 0xffff;
  const a2 = aHi & 0xffff;
  const a3 = (aHi >>> 16) & 0xffff;

  const b0 = bLo & 0xffff;
  const b1 = (bLo >>> 16) & 0xffff;
  const b2 = bHi & 0xffff;
  const b3 = (bHi >>> 16) & 0xffff;

  const r = MUL128_LIMBS;
  r[0] = 0; r[1] = 0; r[2] = 0; r[3] = 0;
  r[4] = 0; r[5] = 0; r[6] = 0; r[7] = 0;

  // Row 0 (a0 * b[0..3])
  let t = a0 * b0;
  r[0] = t & 0xffff;
  let c = t >>> 16;
  t = a0 * b1 + c;
  r[1] = t & 0xffff;
  c = t >>> 16;
  t = a0 * b2 + c;
  r[2] = t & 0xffff;
  c = t >>> 16;
  t = a0 * b3 + c;
  r[3] = t & 0xffff;
  r[4] = t >>> 16;

  // Row 1 (a1 * b[0..3])
  t = (r[1] as number) + a1 * b0;
  r[1] = t & 0xffff;
  c = t >>> 16;
  t = (r[2] as number) + a1 * b1 + c;
  r[2] = t & 0xffff;
  c = t >>> 16;
  t = (r[3] as number) + a1 * b2 + c;
  r[3] = t & 0xffff;
  c = t >>> 16;
  t = (r[4] as number) + a1 * b3 + c;
  r[4] = t & 0xffff;
  r[5] = t >>> 16;

  // Row 2 (a2 * b[0..3])
  t = (r[2] as number) + a2 * b0;
  r[2] = t & 0xffff;
  c = t >>> 16;
  t = (r[3] as number) + a2 * b1 + c;
  r[3] = t & 0xffff;
  c = t >>> 16;
  t = (r[4] as number) + a2 * b2 + c;
  r[4] = t & 0xffff;
  c = t >>> 16;
  t = (r[5] as number) + a2 * b3 + c;
  r[5] = t & 0xffff;
  r[6] = t >>> 16;

  // Row 3 (a3 * b[0..3])
  t = (r[3] as number) + a3 * b0;
  r[3] = t & 0xffff;
  c = t >>> 16;
  t = (r[4] as number) + a3 * b1 + c;
  r[4] = t & 0xffff;
  c = t >>> 16;
  t = (r[5] as number) + a3 * b2 + c;
  r[5] = t & 0xffff;
  c = t >>> 16;
  t = (r[6] as number) + a3 * b3 + c;
  r[6] = t & 0xffff;
  r[7] = t >>> 16;

  I128_OUT[0] = ((r[0] as number) | ((r[1] as number) << 16)) >>> 0;
  I128_OUT[1] = ((r[2] as number) | ((r[3] as number) << 16)) >>> 0;
  I128_OUT[2] = ((r[4] as number) | ((r[5] as number) << 16)) >>> 0;
  I128_OUT[3] = ((r[6] as number) | ((r[7] as number) << 16)) >>> 0;
}

/**
 * Exact signed 64×64 -> 128-bit multiplication via two's-complement adjustment of the
 * unsigned 128-bit product:
 *   lo_s = lo_u
 *   hi_s = (hi_u - (a < 0 ? b : 0) - (b < 0 ? a : 0)) mod 2^64.
 * Writes `[lo0, lo1, hi0, hi1]` into `I128_OUT`.
 */
export function i64MulWideS(aLo: number, aHi: number, bLo: number, bHi: number): void {
  const al = aLo >>> 0;
  const ah = aHi >>> 0;
  const bl = bLo >>> 0;
  const bh = bHi >>> 0;
  i64MulWideU(al, ah, bl, bh);
  let hiLo = I128_OUT[2] as number;
  let hiHi = I128_OUT[3] as number;
  if ((ah & 0x80000000) !== 0) {
    const d0 = hiLo - bl;
    const br0 = d0 < 0 ? 1 : 0;
    hiLo = (br0 !== 0 ? d0 + 0x100000000 : d0) >>> 0;
    const d1 = hiHi - bh - br0;
    hiHi = (d1 < 0 ? d1 + 0x100000000 : d1) >>> 0;
  }
  if ((bh & 0x80000000) !== 0) {
    const d0 = hiLo - al;
    const br0 = d0 < 0 ? 1 : 0;
    hiLo = (br0 !== 0 ? d0 + 0x100000000 : d0) >>> 0;
    const d1 = hiHi - ah - br0;
    hiHi = (d1 < 0 ? d1 + 0x100000000 : d1) >>> 0;
  }
  I128_OUT[2] = hiLo;
  I128_OUT[3] = hiHi;
}

export function i64LtU(aLo: number, aHi: number, bLo: number, bHi: number): number {
  const ah = aHi >>> 0;
  const bh = bHi >>> 0;
  if (ah !== bh) return ah < bh ? 1 : 0;
  return (aLo >>> 0) < (bLo >>> 0) ? 1 : 0;
}

export function i64GtU(aLo: number, aHi: number, bLo: number, bHi: number): number {
  return i64LtU(bLo, bHi, aLo, aHi);
}

export function i64LeU(aLo: number, aHi: number, bLo: number, bHi: number): number {
  return i64LtU(bLo, bHi, aLo, aHi) ^ 1;
}

export function i64GeU(aLo: number, aHi: number, bLo: number, bHi: number): number {
  return i64LtU(aLo, aHi, bLo, bHi) ^ 1;
}

export function i64LtS(aLo: number, aHi: number, bLo: number, bHi: number): number {
  const ah = aHi | 0;
  const bh = bHi | 0;
  if (ah !== bh) return ah < bh ? 1 : 0;
  return (aLo >>> 0) < (bLo >>> 0) ? 1 : 0;
}

export function i64GtS(aLo: number, aHi: number, bLo: number, bHi: number): number {
  return i64LtS(bLo, bHi, aLo, aHi);
}

export function i64LeS(aLo: number, aHi: number, bLo: number, bHi: number): number {
  return i64LtS(bLo, bHi, aLo, aHi) ^ 1;
}

export function i64GeS(aLo: number, aHi: number, bLo: number, bHi: number): number {
  return i64LtS(aLo, aHi, bLo, bHi) ^ 1;
}

export function i64Shl(aLo: number, aHi: number, shift: number): void {
  const k = shift & 63;
  const lo = aLo >>> 0;
  const hi = aHi >>> 0;
  if (k === 0) {
    I64_OUT[0] = lo;
    I64_OUT[1] = hi;
  } else if (k < 32) {
    I64_OUT[0] = (lo << k) >>> 0;
    I64_OUT[1] = ((hi << k) | (lo >>> (32 - k))) >>> 0;
  } else if (k === 32) {
    I64_OUT[0] = 0;
    I64_OUT[1] = lo;
  } else {
    I64_OUT[0] = 0;
    I64_OUT[1] = (lo << (k - 32)) >>> 0;
  }
}

export function i64ShrU(aLo: number, aHi: number, shift: number): void {
  const k = shift & 63;
  const lo = aLo >>> 0;
  const hi = aHi >>> 0;
  if (k === 0) {
    I64_OUT[0] = lo;
    I64_OUT[1] = hi;
  } else if (k < 32) {
    I64_OUT[0] = ((lo >>> k) | (hi << (32 - k))) >>> 0;
    I64_OUT[1] = hi >>> k;
  } else if (k === 32) {
    I64_OUT[0] = hi;
    I64_OUT[1] = 0;
  } else {
    I64_OUT[0] = hi >>> (k - 32);
    I64_OUT[1] = 0;
  }
}

export function i64ShrS(aLo: number, aHi: number, shift: number): void {
  const k = shift & 63;
  const lo = aLo >>> 0;
  const hi = aHi | 0;
  if (k === 0) {
    I64_OUT[0] = lo;
    I64_OUT[1] = hi >>> 0;
  } else if (k < 32) {
    I64_OUT[0] = ((lo >>> k) | (hi << (32 - k))) >>> 0;
    I64_OUT[1] = (hi >> k) >>> 0;
  } else if (k === 32) {
    I64_OUT[0] = hi >>> 0;
    I64_OUT[1] = (hi >> 31) >>> 0;
  } else {
    I64_OUT[0] = (hi >> (k - 32)) >>> 0;
    I64_OUT[1] = (hi >> 31) >>> 0;
  }
}

export function i64Rotl(aLo: number, aHi: number, shift: number): void {
  const k = shift & 63;
  const lo = aLo >>> 0;
  const hi = aHi >>> 0;
  if (k === 0) {
    I64_OUT[0] = lo;
    I64_OUT[1] = hi;
  } else if (k < 32) {
    I64_OUT[0] = ((lo << k) | (hi >>> (32 - k))) >>> 0;
    I64_OUT[1] = ((hi << k) | (lo >>> (32 - k))) >>> 0;
  } else if (k === 32) {
    I64_OUT[0] = hi;
    I64_OUT[1] = lo;
  } else {
    const s = k - 32;
    I64_OUT[0] = ((hi << s) | (lo >>> (32 - s))) >>> 0;
    I64_OUT[1] = ((lo << s) | (hi >>> (32 - s))) >>> 0;
  }
}

export function i64Rotr(aLo: number, aHi: number, shift: number): void {
  const k = shift & 63;
  if (k === 0) {
    I64_OUT[0] = aLo >>> 0;
    I64_OUT[1] = aHi >>> 0;
    return;
  }
  i64Rotl(aLo, aHi, 64 - k);
}

export function i64Clz(aLo: number, aHi: number): number {
  const hi = aHi >>> 0;
  if (hi !== 0) return Math.clz32(hi);
  return 32 + Math.clz32(aLo >>> 0);
}

export function i64Ctz(aLo: number, aHi: number): number {
  const lo = aLo >>> 0;
  if (lo !== 0) return ctz32(lo);
  return 32 + ctz32(aHi >>> 0);
}

export function i64Popcnt(aLo: number, aHi: number): number {
  return popcnt32(aLo) + popcnt32(aHi);
}

/**
 * Core unsigned 64-bit divmod. Writes quotient into `(I64_OUT[0], I64_OUT[1])`
 * when `wantRem === 0`, or remainder when `wantRem === 1`.
 */
function udivrem64(aLo: number, aHi: number, bLo: number, bHi: number, wantRem: number): number {
  const al = aLo >>> 0;
  const ah = aHi >>> 0;
  const bl = bLo >>> 0;
  const bh = bHi >>> 0;
  if (bl === 0 && bh === 0) return I64_TRAP_DIV_ZERO;

  // Fast path: both fit in 32-bit unsigned integers.
  if (ah === 0 && bh === 0) {
    if (wantRem === 0) {
      I64_OUT[0] = Math.floor(al / bl) >>> 0;
      I64_OUT[1] = 0;
    } else {
      I64_OUT[0] = (al % bl) >>> 0;
      I64_OUT[1] = 0;
    }
    return I64_OK;
  }

  // Binary long division: 64 iterations, exact for all u64 inputs.
  let qLo = 0;
  let qHi = 0;
  let rLo = 0;
  let rHi = 0;

  for (let bit = 63; bit >= 0; bit--) {
    // r = (r << 1) | ((a >> bit) & 1)
    const aBit = bit >= 32 ? ((ah >>> (bit - 32)) & 1) : ((al >>> bit) & 1);
    rHi = ((rHi << 1) | (rLo >>> 31)) >>> 0;
    rLo = ((rLo << 1) | aBit) >>> 0;

    // if (r >= b) { r -= b; q |= (1 << bit); }
    const ge = rHi > bh || (rHi === bh && rLo >= bl);
    if (ge) {
      const borrow = rLo < bl ? 1 : 0;
      rLo = (rLo - bl) >>> 0;
      rHi = (rHi - bh - borrow) >>> 0;
      if (bit >= 32) {
        qHi = (qHi | (1 << (bit - 32))) >>> 0;
      } else {
        qLo = (qLo | (1 << bit)) >>> 0;
      }
    }
  }

  if (wantRem === 0) {
    I64_OUT[0] = qLo;
    I64_OUT[1] = qHi;
  } else {
    I64_OUT[0] = rLo;
    I64_OUT[1] = rHi;
  }
  return I64_OK;
}

export function i64DivU(aLo: number, aHi: number, bLo: number, bHi: number): number {
  return udivrem64(aLo, aHi, bLo, bHi, 0);
}

export function i64RemU(aLo: number, aHi: number, bLo: number, bHi: number): number {
  return udivrem64(aLo, aHi, bLo, bHi, 1);
}

export function i64DivS(aLo: number, aHi: number, bLo: number, bHi: number): number {
  const al = aLo >>> 0;
  const ah = aHi >>> 0;
  const bl = bLo >>> 0;
  const bh = bHi >>> 0;
  if (bl === 0 && bh === 0) return I64_TRAP_DIV_ZERO;
  // INT64_MIN / -1 overflows.
  if (al === 0 && ah === 0x80000000 && bl === 0xffffffff && bh === 0xffffffff) {
    return I64_TRAP_OVERFLOW;
  }

  const negA = (ah & 0x80000000) !== 0;
  const negB = (bh & 0x80000000) !== 0;
  let absALo = al;
  let absAHi = ah;
  if (negA) {
    i64Neg(al, ah);
    absALo = I64_OUT[0] as number;
    absAHi = I64_OUT[1] as number;
  }
  let absBLo = bl;
  let absBHi = bh;
  if (negB) {
    i64Neg(bl, bh);
    absBLo = I64_OUT[0] as number;
    absBHi = I64_OUT[1] as number;
  }

  udivrem64(absALo, absAHi, absBLo, absBHi, 0);
  if (negA !== negB) {
    i64Neg(I64_OUT[0] as number, I64_OUT[1] as number);
  }
  return I64_OK;
}

export function i64RemS(aLo: number, aHi: number, bLo: number, bHi: number): number {
  const al = aLo >>> 0;
  const ah = aHi >>> 0;
  const bl = bLo >>> 0;
  const bh = bHi >>> 0;
  if (bl === 0 && bh === 0) return I64_TRAP_DIV_ZERO;
  // Per WebAssembly spec, INT64_MIN % -1 === 0 (does not trap).
  if (al === 0 && ah === 0x80000000 && bl === 0xffffffff && bh === 0xffffffff) {
    I64_OUT[0] = 0;
    I64_OUT[1] = 0;
    return I64_OK;
  }

  const negA = (ah & 0x80000000) !== 0;
  const negB = (bh & 0x80000000) !== 0;
  let absALo = al;
  let absAHi = ah;
  if (negA) {
    i64Neg(al, ah);
    absALo = I64_OUT[0] as number;
    absAHi = I64_OUT[1] as number;
  }
  let absBLo = bl;
  let absBHi = bh;
  if (negB) {
    i64Neg(bl, bh);
    absBLo = I64_OUT[0] as number;
    absBHi = I64_OUT[1] as number;
  }

  udivrem64(absALo, absAHi, absBLo, absBHi, 1);
  if (negA) {
    i64Neg(I64_OUT[0] as number, I64_OUT[1] as number);
  }
  return I64_OK;
}

/** Format unsigned 64-bit `(lo, hi)` as a decimal string without BigInt. */
export function u64ToDecimal(lo: number, hi: number): string {
  let l = lo >>> 0;
  let h = hi >>> 0;
  if (h === 0) return l.toString(10);
  const digits: string[] = [];
  while (h !== 0 || l !== 0) {
    // Divide (h, l) by 10.
    const qh = Math.floor(h / 10);
    const remH = h - qh * 10;
    const mid = remH * 0x100000000 + l;
    const ql = Math.floor(mid / 10);
    const rem = mid - ql * 10;
    digits.push(String.fromCharCode(48 + rem));
    h = qh >>> 0;
    l = ql >>> 0;
  }
  digits.reverse();
  return digits.join("");
}

/** Format signed 64-bit `(lo, hi)` as a decimal string without BigInt. */
export function i64ToDecimal(lo: number, hi: number): string {
  const l = lo >>> 0;
  const h = hi >>> 0;
  if ((h & 0x80000000) === 0) return u64ToDecimal(l, h);
  i64Neg(l, h);
  return "-" + u64ToDecimal(I64_OUT[0] as number, I64_OUT[1] as number);
}

/** Parse a signed or unsigned decimal or `0x` hex 64-bit integer string into `I64_OUT`. */
export function parseI64Text(text: string): boolean {
  const trimmed = text.trim();
  if (trimmed.length === 0) return false;
  let neg = false;
  let idx = 0;
  if (trimmed.charCodeAt(0) === 45) {
    neg = true;
    idx = 1;
  } else if (trimmed.charCodeAt(0) === 43) {
    idx = 1;
  }
  if (idx >= trimmed.length) return false;

  let lo = 0;
  let hi = 0;
  if (
    idx + 2 <= trimmed.length &&
    trimmed.charCodeAt(idx) === 48 &&
    (trimmed.charCodeAt(idx + 1) === 120 || trimmed.charCodeAt(idx + 1) === 88)
  ) {
    idx += 2;
    if (idx >= trimmed.length) return false;
    for (let i = idx; i < trimmed.length; i++) {
      const ch = trimmed.charCodeAt(i);
      let d = -1;
      if (ch >= 48 && ch <= 57) d = ch - 48;
      else if (ch >= 97 && ch <= 102) d = ch - 87;
      else if (ch >= 65 && ch <= 70) d = ch - 55;
      else return false;
      hi = ((hi << 4) | (lo >>> 28)) >>> 0;
      lo = ((lo << 4) | d) >>> 0;
    }
  } else {
    for (let i = idx; i < trimmed.length; i++) {
      const ch = trimmed.charCodeAt(i);
      if (ch < 48 || ch > 57) return false;
      const d = ch - 48;
      // (hi, lo) = (hi, lo) * 10 + d
      const newLo = lo * 10 + d;
      const carry = Math.floor(newLo / 0x100000000);
      lo = (newLo - carry * 0x100000000) >>> 0;
      hi = (hi * 10 + carry) >>> 0;
    }
  }

  if (neg) {
    i64Neg(lo, hi);
  } else {
    I64_OUT[0] = lo >>> 0;
    I64_OUT[1] = hi >>> 0;
  }
  return true;
}
