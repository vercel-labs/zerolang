/**
 * Pure-TypeScript, zero-BigInt, bit-exact single-round IEEE-754 binary32 (`f32`) and
 * binary64 (`f64`) arithmetic and fused multiply-add (FMA) engine (`P4.3a`).
 *
 * Designed for 100% static compilation under `scriptc --strict` and exact bit-for-bit parity
 * with Node 24:
 *  - Operates exclusively on exact unsigned 32-bit `(lo, hi)` bit patterns (`f32` uses `lo`,
 *    `hi = 0`; `f64` uses `(lo, hi)`).
 *  - Never uses JavaScript floating-point `a * b + c` (which double-rounds and breaks
 *    catastrophic cancellation and halfway ties); FMA, add, sub, mul, div, and sqrt compute
 *    exact multi-limb significands with exact sticky bits and perform ONE single IEEE-754
 *    rounding step across all 4 rounding modes (`RNE`, `RTZ`, `RTP`, `RTN`).
 */

export type FpSort = "f32" | "f64";
export type FpRoundingMode = "RNE" | "RTZ" | "RTP" | "RTN";

export type FpBits = {
  readonly lo: number;
  readonly hi: number;
};

// Canonical quiet NaN bit patterns (conservative canonical qNaN for concrete eval).
export const F32_QNAN: FpBits = { lo: 0x7fc00000, hi: 0 };
export const F64_QNAN: FpBits = { lo: 0x00000000, hi: 0x7ff80000 };
export const F32_POS_ZERO: FpBits = { lo: 0x00000000, hi: 0 };
export const F32_NEG_ZERO: FpBits = { lo: 0x80000000, hi: 0 };
export const F64_POS_ZERO: FpBits = { lo: 0x00000000, hi: 0x00000000 };
export const F64_NEG_ZERO: FpBits = { lo: 0x00000000, hi: 0x80000000 };

// Scratch typed arrays for decimal<->IEEE bit conversion only (never used for FMA/arithmetic!).
const SCRATCH_BUF = new ArrayBuffer(8);
const SCRATCH_U32 = new Uint32Array(SCRATCH_BUF);
const SCRATCH_F32 = new Float32Array(SCRATCH_BUF);
const SCRATCH_F64 = new Float64Array(SCRATCH_BUF);

/** Converts a finite JS number to IEEE-754 binary32 bits (for parsing decimal literals). */
export function f32BitsFromNumber(x: number): FpBits {
  SCRATCH_F32[0] = x;
  return { lo: (SCRATCH_U32[0] as number) >>> 0, hi: 0 };
}

/** Converts a finite JS number to IEEE-754 binary64 bits (for parsing decimal literals). */
export function f64BitsFromNumber(x: number): FpBits {
  SCRATCH_F64[0] = x;
  return { lo: (SCRATCH_U32[0] as number) >>> 0, hi: (SCRATCH_U32[1] as number) >>> 0 };
}

/** Converts IEEE-754 binary32 bits to JS number (for display/debugging only). */
export function f32BitsToNumber(b: FpBits): number {
  SCRATCH_U32[0] = b.lo >>> 0;
  return SCRATCH_F32[0] as number;
}

/** Converts IEEE-754 binary64 bits to JS number (for display/debugging only). */
export function f64BitsToNumber(b: FpBits): number {
  SCRATCH_U32[0] = b.lo >>> 0;
  SCRATCH_U32[1] = b.hi >>> 0;
  return SCRATCH_F64[0] as number;
}

// ============================================================================
// Exact unsigned big-natural helper using base-2^24 limbs (zero BigInt!).
// Every limb is in [0, 0xffffff] so limb*limb <= 2^48 < 2^53 (exact IEEE double!).
// ============================================================================
const LIMB_BITS = 24;
const LIMB_BASE = 16_777_216; // 2^24
const LIMB_MASK = 0xffffff;

function natNormalize(a: number[]): number[] {
  while (a.length > 0 && (a[a.length - 1] as number) === 0) a.pop();
  return a;
}

function natFromU64(lo: number, hi: number): number[] {
  const l = lo >>> 0;
  const h = hi >>> 0;
  const w0 = l & LIMB_MASK;
  const w1 = ((l >>> 24) | ((h & 0xffff) << 8)) & LIMB_MASK;
  const w2 = (h >>> 16) & LIMB_MASK;
  return natNormalize([w0, w1, w2]);
}

function natToU64(a: readonly number[]): FpBits {
  const w0 = a.length > 0 ? (a[0] as number) : 0;
  const w1 = a.length > 1 ? (a[1] as number) : 0;
  const w2 = a.length > 2 ? (a[2] as number) : 0;
  const lo = ((w0 | ((w1 & 0xff) << 24)) >>> 0);
  const hi = (((w1 >>> 8) | ((w2 & 0xffff) << 16)) >>> 0);
  return { lo, hi };
}

function natBitLength(a: readonly number[]): number {
  if (a.length === 0) return 0;
  const top = a[a.length - 1] as number;
  return (a.length - 1) * LIMB_BITS + (32 - Math.clz32(top));
}

function natCmp(a: readonly number[], b: readonly number[]): number {
  if (a.length !== b.length) return a.length < b.length ? -1 : 1;
  for (let i = a.length - 1; i >= 0; i--) {
    const ai = a[i] as number;
    const bi = b[i] as number;
    if (ai !== bi) return ai < bi ? -1 : 1;
  }
  return 0;
}

function natAdd(a: readonly number[], b: readonly number[]): number[] {
  const n = a.length > b.length ? a.length : b.length;
  const out: number[] = [];
  let carry = 0;
  for (let i = 0; i < n; i++) {
    const sum = (i < a.length ? (a[i] as number) : 0) + (i < b.length ? (b[i] as number) : 0) + carry;
    out.push(sum & LIMB_MASK);
    carry = sum >>> LIMB_BITS;
  }
  if (carry > 0) out.push(carry);
  return natNormalize(out);
}

/** Precondition: a >= b. */
function natSub(a: readonly number[], b: readonly number[]): number[] {
  const out: number[] = [];
  let borrow = 0;
  for (let i = 0; i < a.length; i++) {
    let diff = (a[i] as number) - (i < b.length ? (b[i] as number) : 0) - borrow;
    if (diff < 0) {
      diff += LIMB_BASE;
      borrow = 1;
    } else {
      borrow = 0;
    }
    out.push(diff);
  }
  return natNormalize(out);
}

function natMul(a: readonly number[], b: readonly number[]): number[] {
  if (a.length === 0 || b.length === 0) return [];
  const out: number[] = new Array<number>(a.length + b.length).fill(0);
  for (let i = 0; i < a.length; i++) {
    const ai = a[i] as number;
    if (ai === 0) continue;
    let carry = 0;
    for (let j = 0; j < b.length; j++) {
      const prod = ai * (b[j] as number) + (out[i + j] as number) + carry;
      out[i + j] = prod % LIMB_BASE;
      carry = Math.floor(prod / LIMB_BASE);
    }
    out[i + b.length] = (out[i + b.length] as number) + carry;
  }
  return natNormalize(out);
}

function natShl(a: readonly number[], bits: number): number[] {
  if (a.length === 0 || bits <= 0) return a.slice();
  const limbShift = Math.floor(bits / LIMB_BITS);
  const bitShift = bits % LIMB_BITS;
  const out: number[] = new Array<number>(limbShift).fill(0);
  let carry = 0;
  for (let i = 0; i < a.length; i++) {
    const v = a[i] as number;
    if (bitShift === 0) {
      out.push(v);
    } else {
      const shifted = ((v << bitShift) | carry) & LIMB_MASK;
      out.push(shifted);
      carry = v >>> (LIMB_BITS - bitShift);
    }
  }
  if (carry > 0) out.push(carry);
  return natNormalize(out);
}

function natGetBit(a: readonly number[], bitIndex: number): number {
  if (bitIndex < 0) return 0;
  const li = Math.floor(bitIndex / LIMB_BITS);
  if (li >= a.length) return 0;
  return ((a[li] as number) >>> (bitIndex % LIMB_BITS)) & 1;
}

function natHasLowBits(a: readonly number[], count: number): boolean {
  if (count <= 0 || a.length === 0) return false;
  const fullLimbs = Math.floor(count / LIMB_BITS);
  const remBits = count % LIMB_BITS;
  const lim = fullLimbs < a.length ? fullLimbs : a.length;
  for (let i = 0; i < lim; i++) {
    if ((a[i] as number) !== 0) return true;
  }
  if (remBits > 0 && fullLimbs < a.length) {
    const mask = (1 << remBits) - 1;
    if (((a[fullLimbs] as number) & mask) !== 0) return true;
  }
  return false;
}

/** Shifts right by `shift` bits, returning quotient and whether any shifted-out bit was 1. */
function natShrSticky(a: readonly number[], shift: number): { q: number[]; sticky: boolean } {
  if (shift <= 0) return { q: a.slice(), sticky: false };
  const totalBits = natBitLength(a);
  if (shift >= totalBits) return { q: [], sticky: a.length > 0 };
  const sticky = natHasLowBits(a, shift);
  const limbShift = Math.floor(shift / LIMB_BITS);
  const bitShift = shift % LIMB_BITS;
  const out: number[] = [];
  for (let i = limbShift; i < a.length; i++) {
    const lo = (a[i] as number) >>> bitShift;
    const hi = bitShift > 0 && i + 1 < a.length ? ((a[i + 1] as number) << (LIMB_BITS - bitShift)) & LIMB_MASK : 0;
    out.push(lo | hi);
  }
  return { q: natNormalize(out), sticky };
}

function natAddOne(a: readonly number[]): number[] {
  return natAdd(a, [1]);
}

// ============================================================================
// IEEE-754 Format Parameters & Unpack / Exact Single-Round Pack
// ============================================================================
type FpFormat = {
  readonly sort: FpSort;
  readonly expBits: number;
  readonly fracBits: number; // without implicit bit (23 or 52)
  readonly prec: number;     // with implicit bit (24 or 53)
  readonly bias: number;     // 127 or 1023
  readonly maxExp: number;   // 255 or 2047
  readonly minNormalUnbiased: number; // -126 or -1022
};

const FMT_F32: FpFormat = {
  sort: "f32",
  expBits: 8,
  fracBits: 23,
  prec: 24,
  bias: 127,
  maxExp: 255,
  minNormalUnbiased: -126,
};

const FMT_F64: FpFormat = {
  sort: "f64",
  expBits: 11,
  fracBits: 52,
  prec: 53,
  bias: 1023,
  maxExp: 2047,
  minNormalUnbiased: -1022,
};

function formatFor(sort: FpSort): FpFormat {
  return sort === "f32" ? FMT_F32 : FMT_F64;
}

type UnpackedFp = {
  readonly kind: "nan" | "inf" | "zero" | "finite";
  readonly sign: 0 | 1;
  /** Unbiased exponent of the LSB of `sig` (i.e. value = (-1)^sign * sig * 2^exp2). */
  readonly exp2: number;
  /** Exact unsigned integer significand (`sig > 0` iff `kind === "finite"`). */
  readonly sig: number[];
};

function unpackFp(sort: FpSort, bits: FpBits): UnpackedFp {
  if (sort === "f32") {
    const raw = bits.lo >>> 0;
    const sign: 0 | 1 = (raw >>> 31) !== 0 ? 1 : 0;
    const expField = (raw >>> 23) & 0xff;
    const frac = raw & 0x7fffff;
    if (expField === 0xff) {
      return frac !== 0
        ? { kind: "nan", sign, exp2: 0, sig: [] }
        : { kind: "inf", sign, exp2: 0, sig: [] };
    }
    if (expField === 0) {
      if (frac === 0) return { kind: "zero", sign, exp2: 0, sig: [] };
      // Subnormal: frac * 2^(-126 - 23) = frac * 2^-149
      return { kind: "finite", sign, exp2: -149, sig: natFromU64(frac, 0) };
    }
    // Normal: (2^23 + frac) * 2^(expField - 127 - 23)
    return { kind: "finite", sign, exp2: expField - 150, sig: natFromU64(0x800000 | frac, 0) };
  }
  const lo = bits.lo >>> 0;
  const hi = bits.hi >>> 0;
  const sign: 0 | 1 = (hi >>> 31) !== 0 ? 1 : 0;
  const expField = (hi >>> 20) & 0x7ff;
  const fracHi = hi & 0xfffff;
  if (expField === 0x7ff) {
    return fracHi !== 0 || lo !== 0
      ? { kind: "nan", sign, exp2: 0, sig: [] }
      : { kind: "inf", sign, exp2: 0, sig: [] };
  }
  if (expField === 0) {
    if (fracHi === 0 && lo === 0) return { kind: "zero", sign, exp2: 0, sig: [] };
    // Subnormal: frac * 2^(-1022 - 52) = frac * 2^-1074
    return { kind: "finite", sign, exp2: -1074, sig: natFromU64(lo, fracHi) };
  }
  // Normal: (2^52 + frac) * 2^(expField - 1023 - 52)
  return { kind: "finite", sign, exp2: expField - 1075, sig: natFromU64(lo, 0x100000 | fracHi) };
}

function packZero(sort: FpSort, sign: 0 | 1): FpBits {
  if (sort === "f32") return sign === 1 ? F32_NEG_ZERO : F32_POS_ZERO;
  return sign === 1 ? F64_NEG_ZERO : F64_POS_ZERO;
}

function packInf(sort: FpSort, sign: 0 | 1): FpBits {
  if (sort === "f32") return { lo: ((sign << 31) | 0x7f800000) >>> 0, hi: 0 };
  return { lo: 0, hi: ((sign << 31) | 0x7ff00000) >>> 0 };
}

function packMaxFinite(sort: FpSort, sign: 0 | 1): FpBits {
  if (sort === "f32") return { lo: ((sign << 31) | 0x7f7fffff) >>> 0, hi: 0 };
  return { lo: 0xffffffff, hi: ((sign << 31) | 0x7fefffff) >>> 0 };
}

function packQNaN(sort: FpSort): FpBits {
  return sort === "f32" ? F32_QNAN : F64_QNAN;
}

function shouldRoundUp(
  sign: 0 | 1,
  lsb: number,
  roundBit: number,
  sticky: boolean,
  rm: FpRoundingMode,
): boolean {
  const inexact = roundBit !== 0 || sticky;
  if (!inexact) return false;
  switch (rm) {
    case "RNE":
      return roundBit === 1 && (sticky || lsb === 1);
    case "RTZ":
      return false;
    case "RTP":
      return sign === 0;
    case "RTN":
      return sign === 1;
  }
}

/**
 * Rounds an exact non-zero real value `(-1)^sign * sig * 2^exp2` (with optional extra
 * `extraSticky` below LSB of `sig`) into IEEE-754 `sort` with ONE single rounding step.
 */
function roundAndPack(
  sort: FpSort,
  sign: 0 | 1,
  sig: readonly number[],
  exp2: number,
  extraSticky: boolean,
  rm: FpRoundingMode,
): FpBits {
  if (sig.length === 0) {
    if (!extraSticky) return packZero(sort, sign);
    // Tiny non-zero value strictly smaller than 2^(minSubnormal - 1)
    if ((rm === "RTP" && sign === 0) || (rm === "RTN" && sign === 1)) {
      return sort === "f32" ? { lo: ((sign << 31) | 1) >>> 0, hi: 0 } : { lo: 1, hi: (sign << 31) >>> 0 };
    }
    return packZero(sort, sign);
  }
  const fmt = formatFor(sort);
  const bl = natBitLength(sig);
  // Scientific exponent of MSB: value = (1.xxx) * 2^unbiasedExp
  let unbiasedExp = exp2 + bl - 1;
  let shiftRight: number;
  let isSubnormal = false;

  if (unbiasedExp < fmt.minNormalUnbiased) {
    // Subnormal: target LSB exponent is `minNormalUnbiased - fracBits` (-149 for f32, -1074 for f64)
    isSubnormal = true;
    const subLsbExp = fmt.minNormalUnbiased - fmt.fracBits;
    shiftRight = subLsbExp - exp2;
  } else {
    // Normal: keep exactly `fmt.prec` bits (MSB at bit `prec - 1`)
    shiftRight = bl - fmt.prec;
  }

  let kept: number[];
  let roundBit = 0;
  let sticky = extraSticky;

  if (shiftRight > 0) {
    roundBit = natGetBit(sig, shiftRight - 1);
    const lowSticky = natHasLowBits(sig, shiftRight - 1);
    sticky = sticky || lowSticky;
    const shifted = natShrSticky(sig, shiftRight);
    kept = shifted.q;
  } else if (shiftRight < 0) {
    kept = natShl(sig, -shiftRight);
    // extraSticky stays below bit 0 -> roundBit = 0, sticky = extraSticky
  } else {
    kept = sig.slice();
  }

  const lsb = natGetBit(kept, 0);
  if (shouldRoundUp(sign, lsb, roundBit, sticky, rm)) {
    kept = natAddOne(kept);
    if (isSubnormal) {
      // Check if rounding carried a subnormal up to the smallest normal (`2^fracBits`).
      if (natBitLength(kept) > fmt.fracBits) {
        isSubnormal = false;
        unbiasedExp = fmt.minNormalUnbiased;
      }
    } else if (natBitLength(kept) > fmt.prec) {
      // Carry out of top bit: shift right by 1 and increment exponent
      kept = natShrSticky(kept, 1).q;
      unbiasedExp += 1;
    }
  }

  if (isSubnormal) {
    if (kept.length === 0) return packZero(sort, sign);
    const u = natToU64(kept);
    if (sort === "f32") return { lo: ((sign << 31) | (u.lo & 0x7fffff)) >>> 0, hi: 0 };
    return { lo: u.lo >>> 0, hi: ((sign << 31) | (u.hi & 0xfffff)) >>> 0 };
  }

  const biasedExp = unbiasedExp + fmt.bias;
  if (biasedExp >= fmt.maxExp) {
    // IEEE-754 overflow rule: RTZ always gives MAX_FINITE; RTP gives +Inf/-MAX; RTN gives -Inf/+MAX; RNE gives ±Inf.
    if (rm === "RTZ" || (rm === "RTP" && sign === 1) || (rm === "RTN" && sign === 0)) {
      return packMaxFinite(sort, sign);
    }
    return packInf(sort, sign);
  }

  const u = natToU64(kept);
  if (sort === "f32") {
    return { lo: ((sign << 31) | ((biasedExp & 0xff) << 23) | (u.lo & 0x7fffff)) >>> 0, hi: 0 };
  }
  return {
    lo: u.lo >>> 0,
    hi: ((sign << 31) | ((biasedExp & 0x7ff) << 20) | (u.hi & 0xfffff)) >>> 0,
  };
}

// ============================================================================
// Exact Single-Round Operations (FMA, Add, Sub, Mul, Div, Sqrt, Min/Max, Preds)
// ============================================================================

/** Exact signed-magnitude addition of two exact finite terms `(-1)^s1 * m1 * 2^e1 + (-1)^s2 * m2 * 2^e2`. */
function addExactFinite(
  sort: FpSort,
  s1: 0 | 1,
  m1: readonly number[],
  e1: number,
  s2: 0 | 1,
  m2: readonly number[],
  e2: number,
  rm: FpRoundingMode,
): FpBits {
  const fmt = formatFor(sort);
  // Order so term A has the higher MSB exponent
  const top1 = e1 + natBitLength(m1) - 1;
  const top2 = e2 + natBitLength(m2) - 1;
  let aSign = s1;
  let aMag: readonly number[] = m1;
  let aExp = e1;
  let bSign = s2;
  let bMag: readonly number[] = m2;
  let bExp = e2;
  if (top2 > top1) {
    aSign = s2; aMag = m2; aExp = e2;
    bSign = s1; bMag = m1; bExp = e1;
  }

  // If B's MSB is more than `prec + 4` bits below A's LSB (and A's MSB is far enough above),
  // collapse B completely into a single sticky bit to prevent unbounded shifts!
  const aBl = natBitLength(aMag);
  const bBl = natBitLength(bMag);
  const guardMargin = fmt.prec + 6;
  const aMsb = aExp + aBl - 1;
  const bMsb = bExp + bBl - 1;
  if (aMsb - bMsb > guardMargin + aBl) {
    if (aSign === bSign) {
      return roundAndPack(sort, aSign, aMag, aExp, true, rm);
    }
    // Subtracting a tiny epsilon (< 1 ULP below A's LSB): represent as (A << 2) - 1 with sticky=true
    const shifted = natSub(natShl(aMag, 2), [1]);
    return roundAndPack(sort, aSign, shifted, aExp - 2, true, rm);
  }

  // Align LSB exponents
  let commonExp: number;
  let aAligned: number[];
  let bAligned: number[];
  let extraSticky = false;
  if (aExp >= bExp) {
    const diff = aExp - bExp;
    if (diff <= 512) {
      commonExp = bExp;
      aAligned = natShl(aMag, diff);
      bAligned = bMag.slice();
    } else {
      // Shift B right with sticky so total shift stays small while keeping >= prec+6 bits of precision below A
      const targetExp = aExp - (fmt.prec + 8);
      const bShiftRight = targetExp - bExp;
      const bShr = natShrSticky(bMag, bShiftRight);
      commonExp = targetExp;
      aAligned = natShl(aMag, fmt.prec + 8);
      bAligned = bShr.q;
      extraSticky = bShr.sticky;
    }
  } else {
    const diff = bExp - aExp;
    if (diff <= 512) {
      commonExp = aExp;
      aAligned = aMag.slice();
      bAligned = natShl(bMag, diff);
    } else {
      // Impossible since topA >= topB and bBl <= 128, but guard anyway
      commonExp = aExp;
      aAligned = aMag.slice();
      bAligned = natShl(bMag, diff);
    }
  }

  if (aSign === bSign) {
    const sum = natAdd(aAligned, bAligned);
    return roundAndPack(sort, aSign, sum, commonExp, extraSticky, rm);
  }

  const cmp = natCmp(aAligned, bAligned);
  if (cmp === 0 && !extraSticky) {
    // IEEE-754 §6.3 exact cancellation: +0.0 except RTN gives -0.0
    return packZero(sort, rm === "RTN" ? 1 : 0);
  }
  if (cmp > 0 || (cmp === 0 && extraSticky)) {
    // Result is aAligned - (bAligned + eps): if extraSticky, subtract 1 from (diff << 1) with sticky
    if (!extraSticky) {
      const diff = natSub(aAligned, bAligned);
      return roundAndPack(sort, aSign, diff, commonExp, false, rm);
    }
    const diff2 = natSub(natShl(natSub(aAligned, bAligned), 1), [1]);
    return roundAndPack(sort, aSign, diff2, commonExp - 1, true, rm);
  }
  // bAligned > aAligned (and extraSticky adds to bAligned's magnitude)
  const diff = natSub(bAligned, aAligned);
  return roundAndPack(sort, bSign, diff, commonExp, extraSticky, rm);
}

/** Exact single-round IEEE-754 Fused Multiply-Add: `round(a * b + c, rm)`. */
export function fpFma(
  sort: FpSort,
  aBits: FpBits,
  bBits: FpBits,
  cBits: FpBits,
  rm: FpRoundingMode = "RNE",
): FpBits {
  const a = unpackFp(sort, aBits);
  const b = unpackFp(sort, bBits);
  const c = unpackFp(sort, cBits);
  const prodSign: 0 | 1 = (a.sign ^ b.sign) as 0 | 1;

  if (a.kind === "nan" || b.kind === "nan" || c.kind === "nan") return packQNaN(sort);
  if ((a.kind === "inf" && b.kind === "zero") || (a.kind === "zero" && b.kind === "inf")) {
    return packQNaN(sort);
  }
  if (a.kind === "inf" || b.kind === "inf") {
    if (c.kind === "inf" && c.sign !== prodSign) return packQNaN(sort);
    return packInf(sort, prodSign);
  }
  if (c.kind === "inf") {
    return packInf(sort, c.sign);
  }
  if (a.kind === "zero" || b.kind === "zero") {
    if (c.kind === "zero") {
      if (prodSign === c.sign) return packZero(sort, prodSign);
      return packZero(sort, rm === "RTN" ? 1 : 0);
    }
    return cBits;
  }
  // Both a and b are finite non-zero -> exact product `prodSig * 2^prodExp`
  const prodSig = natMul(a.sig, b.sig);
  const prodExp = a.exp2 + b.exp2;
  if (c.kind === "zero") {
    return roundAndPack(sort, prodSign, prodSig, prodExp, false, rm);
  }
  return addExactFinite(sort, prodSign, prodSig, prodExp, c.sign, c.sig, c.exp2, rm);
}

export function fpAdd(sort: FpSort, aBits: FpBits, bBits: FpBits, rm: FpRoundingMode = "RNE"): FpBits {
  const a = unpackFp(sort, aBits);
  const b = unpackFp(sort, bBits);
  if (a.kind === "nan" || b.kind === "nan") return packQNaN(sort);
  if (a.kind === "inf" && b.kind === "inf") {
    return a.sign === b.sign ? packInf(sort, a.sign) : packQNaN(sort);
  }
  if (a.kind === "inf") return packInf(sort, a.sign);
  if (b.kind === "inf") return packInf(sort, b.sign);
  if (a.kind === "zero" && b.kind === "zero") {
    if (a.sign === b.sign) return packZero(sort, a.sign);
    return packZero(sort, rm === "RTN" ? 1 : 0);
  }
  if (a.kind === "zero") return bBits;
  if (b.kind === "zero") return aBits;
  return addExactFinite(sort, a.sign, a.sig, a.exp2, b.sign, b.sig, b.exp2, rm);
}

export function fpNeg(sort: FpSort, aBits: FpBits): FpBits {
  if (sort === "f32") return { lo: (aBits.lo ^ 0x80000000) >>> 0, hi: 0 };
  return { lo: aBits.lo >>> 0, hi: (aBits.hi ^ 0x80000000) >>> 0 };
}

export function fpAbs(sort: FpSort, aBits: FpBits): FpBits {
  if (sort === "f32") return { lo: (aBits.lo & 0x7fffffff) >>> 0, hi: 0 };
  return { lo: aBits.lo >>> 0, hi: (aBits.hi & 0x7fffffff) >>> 0 };
}

export function fpSub(sort: FpSort, aBits: FpBits, bBits: FpBits, rm: FpRoundingMode = "RNE"): FpBits {
  return fpAdd(sort, aBits, fpNeg(sort, bBits), rm);
}

export function fpMul(sort: FpSort, aBits: FpBits, bBits: FpBits, rm: FpRoundingMode = "RNE"): FpBits {
  const a = unpackFp(sort, aBits);
  const b = unpackFp(sort, bBits);
  const sign: 0 | 1 = (a.sign ^ b.sign) as 0 | 1;
  if (a.kind === "nan" || b.kind === "nan") return packQNaN(sort);
  if ((a.kind === "inf" && b.kind === "zero") || (a.kind === "zero" && b.kind === "inf")) return packQNaN(sort);
  if (a.kind === "inf" || b.kind === "inf") return packInf(sort, sign);
  if (a.kind === "zero" || b.kind === "zero") return packZero(sort, sign);
  const prod = natMul(a.sig, b.sig);
  return roundAndPack(sort, sign, prod, a.exp2 + b.exp2, false, rm);
}

/** Exact single-round IEEE-754 division using restoring binary long division on exact limbs. */
export function fpDiv(sort: FpSort, aBits: FpBits, bBits: FpBits, rm: FpRoundingMode = "RNE"): FpBits {
  const a = unpackFp(sort, aBits);
  const b = unpackFp(sort, bBits);
  const sign: 0 | 1 = (a.sign ^ b.sign) as 0 | 1;
  if (a.kind === "nan" || b.kind === "nan") return packQNaN(sort);
  if ((a.kind === "inf" && b.kind === "inf") || (a.kind === "zero" && b.kind === "zero")) return packQNaN(sort);
  if (a.kind === "inf" || b.kind === "zero") return packInf(sort, sign);
  if (a.kind === "zero" || b.kind === "inf") return packZero(sort, sign);

  const fmt = formatFor(sort);
  // Normalize a.sig and b.sig to exact bit lengths so `q` has `prec + 2` bits.
  const aBl = natBitLength(a.sig);
  const bBl = natBitLength(b.sig);
  const targetBits = fmt.prec + 2;
  // Scale numerator so quotient has at least `targetBits` bits
  const shift = targetBits + bBl - aBl;
  let rem = shift >= 0 ? natShl(a.sig, shift) : a.sig.slice();
  const denom = shift < 0 ? natShl(b.sig, -shift) : b.sig.slice();
  let qBits = natBitLength(rem) - natBitLength(denom);
  if (qBits < 0) qBits = 0;

  let q: number[] = [];
  for (let bit = qBits; bit >= 0; bit--) {
    const shiftedDen = natShl(denom, bit);
    if (natCmp(rem, shiftedDen) >= 0) {
      rem = natSub(rem, shiftedDen);
      q = natAdd(q, natShl([1], bit));
    }
  }
  const qExp = a.exp2 - b.exp2 - shift;
  return roundAndPack(sort, sign, q, qExp, rem.length > 0, rm);
}

/** Exact single-round IEEE-754 square root using exact integer binary square root. */
export function fpSqrt(sort: FpSort, aBits: FpBits, rm: FpRoundingMode = "RNE"): FpBits {
  const a = unpackFp(sort, aBits);
  if (a.kind === "nan") return packQNaN(sort);
  if (a.kind === "zero") return packZero(sort, a.sign);
  if (a.sign === 1) return packQNaN(sort);
  if (a.kind === "inf") return packInf(sort, 0);

  const fmt = formatFor(sort);
  // Make exponent even and scale significand so integer sqrt has at least `prec + 2` bits
  const targetBits = fmt.prec + 2;
  const aBl = natBitLength(a.sig);
  let shift = 2 * targetBits - aBl;
  if (shift < 0) shift = 0;
  if (((a.exp2 - shift) & 1) !== 0) shift += 1;
  const rad = natShl(a.sig, shift);
  const resExp = (a.exp2 - shift) >> 1;

  // Binary restoring integer square root: find largest integer `q` with `q^2 <= rad`
  const halfBits = Math.floor((natBitLength(rad) + 1) / 2);
  let q: number[] = [];
  for (let bit = halfBits; bit >= 0; bit--) {
    const cand = natAdd(q, natShl([1], bit));
    if (natCmp(natMul(cand, cand), rad) <= 0) {
      q = cand;
    }
  }
  const rem = natSub(rad, natMul(q, q));
  return roundAndPack(sort, 0, q, resExp, rem.length > 0, rm);
}

export function fpPred(
  sort: FpSort,
  aBits: FpBits,
  pred: "is_nan" | "is_inf" | "is_zero" | "is_normal" | "is_subnormal" | "is_finite",
): boolean {
  const u = unpackFp(sort, aBits);
  if (pred === "is_nan") return u.kind === "nan";
  if (pred === "is_inf") return u.kind === "inf";
  if (pred === "is_zero") return u.kind === "zero";
  if (pred === "is_finite") return u.kind === "zero" || u.kind === "finite";
  if (u.kind !== "finite") return false;
  if (sort === "f32") {
    const expField = (aBits.lo >>> 23) & 0xff;
    return pred === "is_subnormal" ? expField === 0 : expField > 0 && expField < 0xff;
  }
  const expField = (aBits.hi >>> 20) & 0x7ff;
  return pred === "is_subnormal" ? expField === 0 : expField > 0 && expField < 0x7ff;
}

export function fpBitEq(sort: FpSort, a: FpBits, b: FpBits): boolean {
  if (sort === "f32") return (a.lo >>> 0) === (b.lo >>> 0);
  return (a.lo >>> 0) === (b.lo >>> 0) && (a.hi >>> 0) === (b.hi >>> 0);
}

/** Exact IEEE-754 numeric ordering comparison (returns `null` if either operand is NaN). */
function fpCompareNumeric(sort: FpSort, aBits: FpBits, bBits: FpBits): -1 | 0 | 1 | null {
  const a = unpackFp(sort, aBits);
  const b = unpackFp(sort, bBits);
  if (a.kind === "nan" || b.kind === "nan") return null;
  if (a.kind === "zero" && b.kind === "zero") return 0;
  if (a.sign !== b.sign) return a.sign === 1 ? -1 : 1;
  // Same sign: compare magnitude, then flip if negative
  let magCmp = 0;
  if (a.kind === "inf" && b.kind === "inf") magCmp = 0;
  else if (a.kind === "inf") magCmp = 1;
  else if (b.kind === "inf") magCmp = -1;
  else if (a.kind === "zero") magCmp = -1;
  else if (b.kind === "zero") magCmp = 1;
  else {
    // Compare bit patterns lexicographically (monotonic for IEEE-754 positive magnitudes!)
    if (sort === "f32") {
      const am = (aBits.lo & 0x7fffffff) >>> 0;
      const bm = (bBits.lo & 0x7fffffff) >>> 0;
      magCmp = am < bm ? -1 : am > bm ? 1 : 0;
    } else {
      const ah = (aBits.hi & 0x7fffffff) >>> 0;
      const bh = (bBits.hi & 0x7fffffff) >>> 0;
      if (ah !== bh) magCmp = ah < bh ? -1 : 1;
      else {
        const al = aBits.lo >>> 0;
        const bl = bBits.lo >>> 0;
        magCmp = al < bl ? -1 : al > bl ? 1 : 0;
      }
    }
  }
  return a.sign === 1 ? ((-magCmp) as -1 | 0 | 1) : (magCmp as -1 | 0 | 1);
}

export function fpCmp(
  sort: FpSort,
  aBits: FpBits,
  bBits: FpBits,
  op: "fp_eq" | "fp_lt" | "fp_le" | "fp_gt" | "fp_ge" | "fp_bit_eq",
): boolean {
  if (op === "fp_bit_eq") return fpBitEq(sort, aBits, bBits);
  const c = fpCompareNumeric(sort, aBits, bBits);
  if (c === null) return false;
  switch (op) {
    case "fp_eq": return c === 0;
    case "fp_lt": return c < 0;
    case "fp_le": return c <= 0;
    case "fp_gt": return c > 0;
    case "fp_ge": return c >= 0;
  }
}

export function fpMin(sort: FpSort, aBits: FpBits, bBits: FpBits): FpBits {
  const a = unpackFp(sort, aBits);
  const b = unpackFp(sort, bBits);
  if (a.kind === "nan" || b.kind === "nan") return packQNaN(sort);
  if (a.kind === "zero" && b.kind === "zero") {
    return a.sign === 1 || b.sign === 1 ? packZero(sort, 1) : packZero(sort, 0);
  }
  const c = fpCompareNumeric(sort, aBits, bBits);
  return c !== null && c <= 0 ? aBits : bBits;
}

export function fpMax(sort: FpSort, aBits: FpBits, bBits: FpBits): FpBits {
  const a = unpackFp(sort, aBits);
  const b = unpackFp(sort, bBits);
  if (a.kind === "nan" || b.kind === "nan") return packQNaN(sort);
  if (a.kind === "zero" && b.kind === "zero") {
    return a.sign === 0 || b.sign === 0 ? packZero(sort, 0) : packZero(sort, 1);
  }
  const c = fpCompareNumeric(sort, aBits, bBits);
  return c !== null && c >= 0 ? aBits : bBits;
}

/** Converts between `f32` and `f64` with exact single IEEE-754 rounding. */
export function fpConvertSort(
  from: FpSort,
  to: FpSort,
  bits: FpBits,
  rm: FpRoundingMode = "RNE",
): FpBits {
  if (from === to) return bits;
  const u = unpackFp(from, bits);
  if (u.kind === "nan") return packQNaN(to);
  if (u.kind === "inf") return packInf(to, u.sign);
  if (u.kind === "zero") return packZero(to, u.sign);
  return roundAndPack(to, u.sign, u.sig, u.exp2, false, rm);
}
