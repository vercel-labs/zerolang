/**
 * AArch64 Scalar Floating-Point and Advanced SIMD (NEON) instruction execution.
 *
 * Covers the scalar f32/f64 and 64/128-bit NEON vector instructions decoded by
 * `src/verify/decode-arm64.ts` and allowed by `zerolang-neon-arm64-v1`.
 */
import {
  F64_OUT,
  f32BitsToNum,
  f64BitsToNum,
  isF32Nan,
  isF64Nan,
  numToF32Bits,
  numToF64Bits,
} from "../../wasm/interp/float.ts";
import { I64_OUT, i64Add, i64Mul, i64Sub, i64ToDecimal, popcnt32 } from "../../wasm/interp/i64.ts";
import { FLAG_C, FLAG_N, FLAG_V, FLAG_Z, evalCond, rev16_32, rev32_32 } from "./arith.ts";
import { BUS_ADRALN, EmuMemory, SIGBUS } from "./memory.ts";
import { Arm64Cpu, FPCR_FZ, SIGILL, STEP_FAULT, STEP_ILL, STEP_OK } from "./state.ts";

function fzF32Bits(cpu: Arm64Cpu, bits: number): number {
  const u: number = bits >>> 0;
  if ((cpu.fpcr & FPCR_FZ) !== 0 && (u & 0x7f800000) === 0 && (u & 0x007fffff) !== 0) {
    return (u & 0x80000000) >>> 0;
  }
  return u;
}

function f32In(cpu: Arm64Cpu, bits: number): number {
  return f32BitsToNum(fzF32Bits(cpu, bits));
}

function f32Out(cpu: Arm64Cpu, val: number): number {
  return fzF32Bits(cpu, numToF32Bits(val));
}

function f64In(cpu: Arm64Cpu, lo: number, hi: number): number {
  const uLo: number = lo >>> 0;
  const uHi: number = hi >>> 0;
  if ((cpu.fpcr & FPCR_FZ) !== 0 && (uHi & 0x7ff00000) === 0 && ((uHi & 0x000fffff) !== 0 || uLo !== 0)) {
    return f64BitsToNum(0, (uHi & 0x80000000) >>> 0);
  }
  return f64BitsToNum(uLo, uHi);
}

function f64Out(cpu: Arm64Cpu, val: number): void {
  numToF64Bits(val);
  if ((cpu.fpcr & FPCR_FZ) !== 0) {
    const uLo: number = (F64_OUT[0] as number) >>> 0;
    const uHi: number = (F64_OUT[1] as number) >>> 0;
    if ((uHi & 0x7ff00000) === 0 && ((uHi & 0x000fffff) !== 0 || uLo !== 0)) {
      F64_OUT[0] = 0;
      F64_OUT[1] = (uHi & 0x80000000) >>> 0;
    }
  }
}

const VEC_BYTES_A: Uint8Array = new Uint8Array(16);
const VEC_BYTES_B: Uint8Array = new Uint8Array(16);
const VEC_BYTES_R: Uint8Array = new Uint8Array(16);

// Scratch limb buffers (16-bit unsigned limbs, little-endian) for exact IEEE-754 FMA.
const FMA_LIMBS_P: Uint32Array = new Uint32Array(8);
const FMA_LIMBS_X: Uint32Array = new Uint32Array(20);
const FMA_LIMBS_Y: Uint32Array = new Uint32Array(20);
const FMA_LIMBS_OUT: Uint32Array = new Uint32Array(20);
const FMA_UNPACK_A: Int32Array = new Int32Array(6); // [sign, exp, l0, l1, l2, l3]
const FMA_UNPACK_B: Int32Array = new Int32Array(6);
const FMA_UNPACK_C: Int32Array = new Int32Array(6);

function f64SignBit(x: number): number {
  numToF64Bits(x);
  return ((F64_OUT[1] as number) >>> 31) & 1;
}

function fmaUnpack(x: number, out: Int32Array): void {
  numToF64Bits(x);
  const lo: number = (F64_OUT[0] as number) >>> 0;
  const hi: number = (F64_OUT[1] as number) >>> 0;
  const sign: number = (hi >>> 31) & 1;
  const rawExp: number = (hi >>> 20) & 0x7ff;
  const sigLo: number = lo;
  const sigHi: number = rawExp === 0 ? (hi & 0x000fffff) : ((hi & 0x000fffff) | 0x00100000);
  const exp: number = rawExp === 0 ? -1074 : rawExp - 1023 - 52;
  out[0] = sign;
  out[1] = exp;
  out[2] = sigLo & 0xffff;
  out[3] = (sigLo >>> 16) & 0xffff;
  out[4] = sigHi & 0xffff;
  out[5] = (sigHi >>> 16) & 0xffff;
}

function limbMsb(limbs: Uint32Array, count: number): number {
  for (let i = count - 1; i >= 0; i--) {
    const w: number = limbs[i] as number;
    if (w !== 0) {
      return i * 16 + (31 - Math.clz32(w));
    }
  }
  return -1;
}

function limbLsb(limbs: Uint32Array, count: number): number {
  for (let i = 0; i < count; i++) {
    const w: number = limbs[i] as number;
    if (w !== 0) {
      let b = 0;
      let t = w;
      while ((t & 1) === 0) {
        t >>>= 1;
        b += 1;
      }
      return i * 16 + b;
    }
  }
  return -1;
}

function setShiftedLimbs(dst: Uint32Array, src: Uint32Array, srcCount: number, bitShift: number): void {
  dst.fill(0);
  if (bitShift < 0) {
    const r: number = -bitShift;
    const wordShift: number = r >>> 4;
    const intraShift: number = r & 15;
    for (let k = 0; k < dst.length; k++) {
      const si: number = k + wordShift;
      if (si >= srcCount) break;
      const lo: number = (src[si] as number) >>> intraShift;
      const hi: number =
        intraShift !== 0 && si + 1 < srcCount
          ? ((src[si + 1] as number) << (16 - intraShift)) & 0xffff
          : 0;
      dst[k] = (lo | hi) & 0xffff;
    }
    return;
  }
  const wordShift: number = bitShift >>> 4;
  const intraShift: number = bitShift & 15;
  let carry = 0;
  for (let i = 0; i < srcCount; i++) {
    const idx: number = i + wordShift;
    const v: number = ((src[i] as number) << intraShift) | carry;
    if (idx < dst.length) {
      dst[idx] = v & 0xffff;
    }
    carry = v >>> 16;
  }
  const endIdx: number = srcCount + wordShift;
  if (carry !== 0 && endIdx < dst.length) {
    dst[endIdx] = carry & 0xffff;
  }
}

function limbsCmp(a: Uint32Array, b: Uint32Array, count: number): number {
  for (let i = count - 1; i >= 0; i--) {
    const av: number = a[i] as number;
    const bv: number = b[i] as number;
    if (av !== bv) return av > bv ? 1 : -1;
  }
  return 0;
}

function exactFma(
  a: number,
  b: number,
  c: number,
  prec: number,
  minQuantum: number,
  maxMsbExp: number,
): number {
  if (Number.isNaN(a) || Number.isNaN(b) || Number.isNaN(c)) {
    return NaN;
  }
  const aZero: boolean = a === 0;
  const bZero: boolean = b === 0;
  const aFin: boolean = Number.isFinite(a);
  const bFin: boolean = Number.isFinite(b);
  const cFin: boolean = Number.isFinite(c);
  if ((aZero && !bFin) || (bZero && !aFin)) {
    return NaN;
  }
  const pSign: number = f64SignBit(a) ^ f64SignBit(b);
  if (!aFin || !bFin) {
    if (!cFin && f64SignBit(c) !== pSign) {
      return NaN;
    }
    return pSign !== 0 ? -Infinity : Infinity;
  }
  if (!cFin) {
    return c;
  }
  if (aZero || bZero) {
    if (c === 0) {
      return pSign === f64SignBit(c) ? c : 0;
    }
    return c;
  }
  if (c === 0) {
    return a * b;
  }

  fmaUnpack(a, FMA_UNPACK_A);
  fmaUnpack(b, FMA_UNPACK_B);
  fmaUnpack(c, FMA_UNPACK_C);

  // Exact product P = A * B into 8 x 16-bit limbs (<= 106 bits).
  FMA_LIMBS_P.fill(0);
  for (let i = 0; i < 4; i++) {
    const ai: number = FMA_UNPACK_A[2 + i] as number;
    if (ai === 0) continue;
    let carry = 0;
    for (let j = 0; j < 4; j++) {
      const bj: number = FMA_UNPACK_B[2 + j] as number;
      const cur: number = (FMA_LIMBS_P[i + j] as number) + ai * bj + carry;
      FMA_LIMBS_P[i + j] = cur & 0xffff;
      carry = Math.floor(cur / 65536);
    }
    FMA_LIMBS_P[i + 4] = (FMA_LIMBS_P[i + 4] as number) + carry;
  }
  const pBase: number = (FMA_UNPACK_A[1] as number) + (FMA_UNPACK_B[1] as number);
  const pMsbRel: number = limbMsb(FMA_LIMBS_P, 8);
  const pLsbRel: number = limbLsb(FMA_LIMBS_P, 8);
  const pMax: number = pBase + pMsbRel;
  const pMin: number = pBase + pLsbRel;

  const cSign: number = FMA_UNPACK_C[0] as number;
  const cBase: number = FMA_UNPACK_C[1] as number;
  FMA_LIMBS_Y.fill(0);
  for (let i = 0; i < 4; i++) {
    FMA_LIMBS_Y[i] = FMA_UNPACK_C[2 + i] as number;
  }
  const cMsbRel: number = limbMsb(FMA_LIMBS_Y, 4);
  const cLsbRel: number = limbLsb(FMA_LIMBS_Y, 4);
  const cMax: number = cBase + cMsbRel;
  const cMin: number = cBase + cLsbRel;

  // Choose X as the operand with strictly larger MSB (ties go to P).
  let xSign: number;
  let xMin: number;
  let xMax: number;
  let ySign: number;
  let yMin: number;
  let yMax: number;
  let xBase: number;
  let yBase: number;
  if (pMax >= cMax) {
    xSign = pSign;
    xMin = pMin;
    xMax = pMax;
    xBase = pBase;
    ySign = cSign;
    yMin = cMin;
    yMax = cMax;
    yBase = cBase;
    FMA_LIMBS_X.fill(0);
    for (let i = 0; i < 8; i++) FMA_LIMBS_X[i] = FMA_LIMBS_P[i] as number;
  } else {
    xSign = cSign;
    xMin = cMin;
    xMax = cMax;
    xBase = cBase;
    ySign = pSign;
    yMin = pMin;
    yMax = pMax;
    yBase = pBase;
    FMA_LIMBS_X.fill(0);
    for (let i = 0; i < 4; i++) FMA_LIMBS_X[i] = FMA_LIMBS_Y[i] as number;
    FMA_LIMBS_Y.fill(0);
    for (let i = 0; i < 8; i++) FMA_LIMBS_Y[i] = FMA_LIMBS_P[i] as number;
  }

  const qX: number = xMax - prec + 1 > minQuantum ? xMax - prec + 1 : minQuantum;
  const gapThreshold: number = xMin < qX - 2 ? xMin : qX - 2;

  let resSign: number = xSign;
  let outExp: number;
  let stickyDir = 0;

  if (yMax < gapThreshold) {
    // Non-overlapping tail: |Y| < 2^min(xMin, qX - 2) cannot cross any halfway boundary.
    FMA_LIMBS_OUT.fill(0);
    for (let i = 0; i < 8; i++) FMA_LIMBS_OUT[i] = FMA_LIMBS_X[i] as number;
    outExp = xBase;
    stickyDir = xSign === ySign ? 1 : -1;
  } else {
    outExp = xMin < yMin ? xMin : yMin;
    const xShift: number = xBase - outExp;
    const yShift: number = yBase - outExp;
    // Copy sources into temporary shifted buffers cleanly.
    const tmpP: Uint32Array = new Uint32Array(20);
    const tmpC: Uint32Array = new Uint32Array(20);
    for (let i = 0; i < 8; i++) tmpP[i] = FMA_LIMBS_X[i] as number;
    for (let i = 0; i < 8; i++) tmpC[i] = FMA_LIMBS_Y[i] as number;
    setShiftedLimbs(FMA_LIMBS_X, tmpP, 8, xShift);
    setShiftedLimbs(FMA_LIMBS_Y, tmpC, 8, yShift);
    FMA_LIMBS_OUT.fill(0);
    if (xSign === ySign) {
      let carry = 0;
      for (let i = 0; i < 20; i++) {
        const s: number = (FMA_LIMBS_X[i] as number) + (FMA_LIMBS_Y[i] as number) + carry;
        FMA_LIMBS_OUT[i] = s & 0xffff;
        carry = s >>> 16;
      }
      resSign = xSign;
    } else {
      const cmp: number = limbsCmp(FMA_LIMBS_X, FMA_LIMBS_Y, 20);
      if (cmp === 0) {
        return 0; // Exact cancellation rounds to +0 under round-to-nearest-even.
      }
      const big: Uint32Array = cmp > 0 ? FMA_LIMBS_X : FMA_LIMBS_Y;
      const small: Uint32Array = cmp > 0 ? FMA_LIMBS_Y : FMA_LIMBS_X;
      resSign = cmp > 0 ? xSign : ySign;
      let borrow = 0;
      for (let i = 0; i < 20; i++) {
        const d: number = (big[i] as number) - (small[i] as number) - borrow;
        if (d < 0) {
          FMA_LIMBS_OUT[i] = (d + 65536) & 0xffff;
          borrow = 1;
        } else {
          FMA_LIMBS_OUT[i] = d & 0xffff;
          borrow = 0;
        }
      }
    }
  }

  const rMsbRel: number = limbMsb(FMA_LIMBS_OUT, 20);
  if (rMsbRel < 0) return 0;
  const rMsb: number = outExp + rMsbRel;
  let q: number = rMsb - prec + 1 > minQuantum ? rMsb - prec + 1 : minQuantum;
  let shift: number = q - outExp;

  // Helper to read one bit from FMA_LIMBS_OUT at relative index `bit`.
  let truncLo = 0;
  let truncHi = 0;
  const readBit = (bit: number): number => {
    if (bit < 0) return 0;
    const w: number = bit >>> 4;
    if (w >= 20) return 0;
    return ((FMA_LIMBS_OUT[w] as number) >>> (bit & 15)) & 1;
  };
  const extractTrunc = (s: number): void => {
    truncLo = 0;
    truncHi = 0;
    for (let k = 0; k < prec; k++) {
      if (readBit(s + k) !== 0) {
        if (k < 32) {
          truncLo = (truncLo | (1 << k)) >>> 0;
        } else {
          truncHi = (truncHi | (1 << (k - 32))) >>> 0;
        }
      }
    }
  };

  if (shift <= 0) {
    // Exact representable value at or below quantum q (or tail below minQuantum - 2).
    if (shift < 0) {
      // Shift left by -shift (only happens when exact product lands on subnormal boundary).
      extractTrunc(shift);
    } else {
      extractTrunc(0);
    }
    if (stickyDir > 0) {
      // Strictly above exact value, but wait: |Y| < 2^(qX - 2) < 0.5 ULP so never rounds up here.
    }
  } else {
    extractTrunc(shift);
    const guard: number = readBit(shift - 1);
    let belowGuard = 0;
    for (let k = 0; k < shift - 1; k++) {
      if (readBit(k) !== 0) {
        belowGuard = 1;
        break;
      }
    }
    let roundUp = false;
    if (stickyDir === 0) {
      if (guard !== 0 && (belowGuard !== 0 || (truncLo & 1) !== 0)) {
        roundUp = true;
      }
    } else if (stickyDir > 0) {
      if (guard !== 0) {
        roundUp = true;
      }
    } else {
      if (guard !== 0 && belowGuard !== 0) {
        roundUp = true;
      }
    }
    if (roundUp) {
      if (truncLo === 0xffffffff) {
        truncLo = 0;
        truncHi = (truncHi + 1) >>> 0;
      } else {
        truncLo = (truncLo + 1) >>> 0;
      }
      // Check carry out of `prec` bits (e.g. 1.111... -> 10.000...). Subnormal-to-normal
      // promotion only sets bit `prec - 1`, so `ovBit` (`1 << prec`) always signals a carry
      // out of a normal binade (including the lowest normal binade where `q === minQuantum`).
      const ovBit: number = prec < 32 ? ((truncLo >>> prec) & 1) : ((truncHi >>> (prec - 32)) & 1);
      if (ovBit !== 0) {
        const newLo: number = ((truncLo >>> 1) | ((truncHi & 1) << 31)) >>> 0;
        const newHi: number = truncHi >>> 1;
        truncLo = newLo;
        truncHi = newHi;
        q += 1;
      }
    }
  }

  if (truncLo === 0 && truncHi === 0) {
    return resSign !== 0 ? -0 : 0;
  }
  const topExp: number = q + prec - 1;
  if (topExp > maxMsbExp) {
    return resSign !== 0 ? -Infinity : Infinity;
  }

  if (prec === 53) {
    const isSub: boolean = q === minQuantum && (truncHi & 0x00100000) === 0;
    const rawExp: number = isSub ? 0 : q + 52 + 1023;
    const hiBits: number = ((resSign << 31) | (rawExp << 20) | (truncHi & 0x000fffff)) >>> 0;
    return f64BitsToNum(truncLo >>> 0, hiBits);
  }
  const mag: number = (truncHi * 4294967296 + truncLo) * Math.pow(2, q);
  return resSign !== 0 ? -mag : mag;
}

function fma32(a: number, b: number, c: number): number {
  return exactFma(a, b, c, 24, -149, 127);
}

function fma64(a: number, b: number, c: number): number {
  return exactFma(a, b, c, 53, -1074, 1023);
}

function readVecBytes(v: Uint32Array, reg: number, out: Uint8Array): void {
  const base: number = (reg & 31) * 4;
  for (let w = 0; w < 4; w++) {
    const word: number = v[base + w] as number;
    out[w * 4] = word & 0xff;
    out[w * 4 + 1] = (word >>> 8) & 0xff;
    out[w * 4 + 2] = (word >>> 16) & 0xff;
    out[w * 4 + 3] = (word >>> 24) & 0xff;
  }
}

function writeVecBytes(v: Uint32Array, reg: number, src: Uint8Array, q: number): void {
  const base: number = (reg & 31) * 4;
  const words: number = q !== 0 ? 4 : 2;
  for (let w = 0; w < words; w++) {
    v[base + w] =
      ((src[w * 4] as number) |
        ((src[w * 4 + 1] as number) << 8) |
        ((src[w * 4 + 2] as number) << 16) |
        ((src[w * 4 + 3] as number) << 24)) >>>
      0;
  }
  if (q === 0) {
    v[base + 2] = 0;
    v[base + 3] = 0;
  }
}

function setScalarS(cpu: Arm64Cpu, reg: number, bits: number): void {
  const base: number = (reg & 31) * 4;
  cpu.v[base] = bits >>> 0;
  cpu.v[base + 1] = 0;
  cpu.v[base + 2] = 0;
  cpu.v[base + 3] = 0;
}

function setScalarD(cpu: Arm64Cpu, reg: number, lo: number, hi: number): void {
  const base: number = (reg & 31) * 4;
  cpu.v[base] = lo >>> 0;
  cpu.v[base + 1] = hi >>> 0;
  cpu.v[base + 2] = 0;
  cpu.v[base + 3] = 0;
}

/** Decodes AArch64 8-bit floating-point immediate into f32 or f64 bits. */
function expandFpImm32(imm8: number): number {
  const sign: number = (imm8 >>> 7) & 1;
  const b6: number = (imm8 >>> 6) & 1;
  const exp: number = ((b6 ^ 1) << 7) | (b6 !== 0 ? 0x7c : 0x00) | ((imm8 >>> 4) & 3);
  const frac: number = (imm8 & 0xf) << 19;
  return ((sign << 31) | ((exp & 0xff) << 23) | frac) >>> 0;
}

function expandFpImm64(imm8: number): void {
  const sign: number = (imm8 >>> 7) & 1;
  const b6: number = (imm8 >>> 6) & 1;
  const exp: number = ((b6 ^ 1) << 10) | (b6 !== 0 ? 0x3fc : 0x00) | ((imm8 >>> 4) & 3);
  const fracHi: number = (imm8 & 0xf) << 16;
  F64_OUT[0] = 0;
  F64_OUT[1] = ((sign << 31) | ((exp & 0x7ff) << 20) | fracHi) >>> 0;
}

/** Converts a JS double to saturating signed/unsigned 32-bit or 64-bit integer (AArch64 FCVTZ*). */
function fcvtToInt(val: number, is64: boolean, unsigned: boolean): void {
  if (Number.isNaN(val)) {
    I64_OUT[0] = 0;
    I64_OUT[1] = 0;
    return;
  }
  const t: number = Math.trunc(val);
  if (!is64) {
    if (unsigned) {
      if (t <= 0) { I64_OUT[0] = 0; I64_OUT[1] = 0; return; }
      if (t >= 4294967295) { I64_OUT[0] = 0xffffffff; I64_OUT[1] = 0; return; }
      I64_OUT[0] = t >>> 0;
      I64_OUT[1] = 0;
      return;
    }
    if (t <= -2147483648) { I64_OUT[0] = 0x80000000; I64_OUT[1] = 0; return; }
    if (t >= 2147483647) { I64_OUT[0] = 0x7fffffff; I64_OUT[1] = 0; return; }
    I64_OUT[0] = (t | 0) >>> 0;
    I64_OUT[1] = 0;
    return;
  }
  if (unsigned) {
    if (t <= 0) { I64_OUT[0] = 0; I64_OUT[1] = 0; return; }
    if (t >= 18446744073709551616) { I64_OUT[0] = 0xffffffff; I64_OUT[1] = 0xffffffff; return; }
    const hi: number = Math.floor(t / 4294967296) >>> 0;
    const lo: number = (t - hi * 4294967296) >>> 0;
    I64_OUT[0] = lo;
    I64_OUT[1] = hi;
    return;
  }
  if (t <= -9223372036854775808) { I64_OUT[0] = 0; I64_OUT[1] = 0x80000000; return; }
  if (t >= 9223372036854775808) { I64_OUT[0] = 0xffffffff; I64_OUT[1] = 0x7fffffff; return; }
  if (t >= 0) {
    const hi: number = Math.floor(t / 4294967296) >>> 0;
    const lo: number = (t - hi * 4294967296) >>> 0;
    I64_OUT[0] = lo;
    I64_OUT[1] = hi;
  } else {
    const pos: number = -t;
    const hi: number = Math.floor(pos / 4294967296) >>> 0;
    const lo: number = (pos - hi * 4294967296) >>> 0;
    const negLo: number = (~lo + 1) >>> 0;
    const carry: number = negLo === 0 && lo === 0 ? 1 : 0;
    I64_OUT[0] = negLo;
    I64_OUT[1] = (~hi + carry) >>> 0;
  }
}

function intToDouble(lo: number, hi: number, is64: boolean, unsigned: boolean): number {
  if (!is64) {
    return unsigned ? (lo >>> 0) : (lo | 0);
  }
  if (unsigned) {
    return (hi >>> 0) * 4294967296 + (lo >>> 0);
  }
  return Number(i64ToDecimal(lo, hi));
}

function readLane(bytes: Uint8Array, lane: number, size: number): number {
  const off: number = lane * (1 << size);
  if (size === 0) return bytes[off] as number;
  if (size === 1) return ((bytes[off] as number) | ((bytes[off + 1] as number) << 8)) >>> 0;
  return (
    ((bytes[off] as number) |
      ((bytes[off + 1] as number) << 8) |
      ((bytes[off + 2] as number) << 16) |
      ((bytes[off + 3] as number) << 24)) >>>
    0
  );
}

function writeLane(bytes: Uint8Array, lane: number, size: number, val: number): void {
  const off: number = lane * (1 << size);
  bytes[off] = val & 0xff;
  if (size >= 1) bytes[off + 1] = (val >>> 8) & 0xff;
  if (size >= 2) {
    bytes[off + 2] = (val >>> 16) & 0xff;
    bytes[off + 3] = (val >>> 24) & 0xff;
  }
}

function signExtLane(val: number, size: number): number {
  if (size === 0) return (val << 24) >> 24;
  if (size === 1) return (val << 16) >> 16;
  return val | 0;
}

function ill(cpu: Arm64Cpu): number {
  cpu.faultSignal = SIGILL;
  cpu.faultCode = 1;
  cpu.faultAddr = cpu.getPc();
  return STEP_ILL;
}

/** Executes AArch64 Advanced SIMD `ld1`/`st1` structure load/store instructions. */
export function execSimdLoadStore(word: number, cpu: Arm64Cpu, mem: EmuMemory): number {
  // Multiple structures: [31]0 [30]Q [29:24]001100 [23]R [22]L [21]0 ...
  // Non-post-index (R=0) requires [21:16]=000000; post-index (R=1) requires [21]=0. Bit 22 (L) is 0 for ST1, 1 for LD1.
  if (((word & 0xbfbf0000) >>> 0) === 0x0c000000 || ((word & 0xbfa00000) >>> 0) === 0x0c800000) {
    const q: number = (word >>> 30) & 1;
    const isLoad: boolean = ((word >>> 22) & 1) !== 0;
    const isPost: boolean = ((word >>> 23) & 1) !== 0;
    const opcode: number = (word >>> 12) & 0xf;
    const rn: number = (word >>> 5) & 31;
    const rt: number = word & 31;
    const rm: number = (word >>> 16) & 31;
    // Support ld1/st1 1..4 registers (opcode 7=1reg, 10=2reg, 6=3reg, 2=4reg).
    let nregs: number = 0;
    if (opcode === 7) nregs = 1;
    else if (opcode === 10) nregs = 2;
    else if (opcode === 6) nregs = 3;
    else if (opcode === 2) nregs = 4;
    else return ill(cpu);

    const baseAddr: number = cpu.getRegAddr(rn, true);
    if (rn === 31 && (baseAddr & 15) !== 0) {
      cpu.faultSignal = SIGBUS;
      cpu.faultCode = BUS_ADRALN;
      cpu.faultAddr = baseAddr;
      return STEP_FAULT;
    }
    const bytesPerReg: number = q !== 0 ? 16 : 8;
    let cursor: number = baseAddr;
    for (let r = 0; r < nregs; r++) {
      const regIdx: number = (rt + r) & 31;
      if (isLoad) {
        for (let b = 0; b < bytesPerReg; b++) {
          const byte: number = mem.readU8(cursor + b);
          if (byte < 0) {
            const f = mem.lastFault!;
            cpu.faultSignal = f.signal;
            cpu.faultCode = f.code;
            cpu.faultAddr = f.addr;
            return STEP_FAULT;
          }
          VEC_BYTES_R[b] = byte;
        }
        writeVecBytes(cpu.v, regIdx, VEC_BYTES_R, q);
      } else {
        readVecBytes(cpu.v, regIdx, VEC_BYTES_A);
        for (let b = 0; b < bytesPerReg; b++) {
          if (!mem.writeU8(cursor + b, VEC_BYTES_A[b] as number)) {
            const f = mem.lastFault!;
            cpu.faultSignal = f.signal;
            cpu.faultCode = f.code;
            cpu.faultAddr = f.addr;
            return STEP_FAULT;
          }
        }
      }
      cursor += bytesPerReg;
    }
    if (isPost) {
      const delta: number = rm === 31 ? nregs * bytesPerReg : cpu.getRegAddr(rm, false);
      cpu.setRegAddr(rn, baseAddr + delta, true);
    }
    return STEP_OK;
  }
  // Single structure replicate LD1R: [31]=0, [30]=Q, [29:24]=001101, [23]=R, [22]=1, [21]=0, [15:12]=1100
  if (((word & 0xbf60f000) >>> 0) === 0x0d40c000) {
    const q: number = (word >>> 30) & 1;
    const isPost: boolean = ((word >>> 23) & 1) !== 0;
    const rm: number = (word >>> 16) & 31;
    if (!isPost && rm !== 0) return ill(cpu);
    const size: number = (word >>> 10) & 3;
    const rn: number = (word >>> 5) & 31;
    const rt: number = word & 31;
    const baseAddr: number = cpu.getRegAddr(rn, true);
    if (rn === 31 && (baseAddr & 15) !== 0) {
      cpu.faultSignal = SIGBUS;
      cpu.faultCode = BUS_ADRALN;
      cpu.faultAddr = baseAddr;
      return STEP_FAULT;
    }
    const elemBytes: number = 1 << size;
    const totalBytes: number = q !== 0 ? 16 : 8;
    for (let b = 0; b < elemBytes; b++) {
      const byte: number = mem.readU8(baseAddr + b);
      if (byte < 0) {
        const f = mem.lastFault!;
        cpu.faultSignal = f.signal;
        cpu.faultCode = f.code;
        cpu.faultAddr = f.addr;
        return STEP_FAULT;
      }
      VEC_BYTES_A[b] = byte;
    }
    for (let i = 0; i < totalBytes; i++) {
      VEC_BYTES_R[i] = VEC_BYTES_A[i % elemBytes] as number;
    }
    writeVecBytes(cpu.v, rt, VEC_BYTES_R, q);
    if (isPost) {
      const delta: number = rm === 31 ? elemBytes : cpu.getRegAddr(rm, false);
      cpu.setRegAddr(rn, baseAddr + delta, true);
    }
    return STEP_OK;
  }
  return ill(cpu);
}

/** Executes AArch64 Scalar FP and Advanced SIMD instructions (`(word >>> 25) & 7 === 7`). */
export function execSimdFp(word: number, cpu: Arm64Cpu): number {
  const op0: number = (word >>> 28) & 0xf;

  // ---- Scalar FP (bit 30 === 0, bit 28 === 1, bits 27:25 === 111: 0x1e/0x1f/0x9e) ----
  if ((word & 0x5e000000) === 0x1e000000) {
    const sf: number = (word >>> 31) & 1;
    const ftype: number = (word >>> 22) & 3; // 0 = f32 (S), 1 = f64 (D)
    const rn: number = (word >>> 5) & 31;
    const rd: number = word & 31;
    const rm: number = (word >>> 16) & 31;

    // Conversion between FP and integer / FMOV GPR<->FP: [21]=1, [15:10]=000000
    if ((word & 0x7f20fc00) === 0x1e200000) {
      const rmode: number = (word >>> 19) & 3;
      const opcode: number = (word >>> 16) & 7;
      const is64: boolean = sf === 1;

      // SCVTF / UCVTF (int -> fp): rmode=0, opcode=2 (signed) or 3 (unsigned)
      if (rmode === 0 && (opcode === 2 || opcode === 3)) {
        const val: number = intToDouble(cpu.getRegLo(rn, false), cpu.getRegHi(rn, false), is64, opcode === 3);
        if (ftype === 0) {
          setScalarS(cpu, rd, numToF32Bits(val));
          return STEP_OK;
        }
        if (ftype === 1) {
          numToF64Bits(val);
          setScalarD(cpu, rd, F64_OUT[0] as number, F64_OUT[1] as number);
          return STEP_OK;
        }
        return ill(cpu);
      }

      // FCVTZS / FCVTZU (fp -> int, round toward zero): rmode=3, opcode=0 (signed) or 1 (unsigned)
      if (rmode === 3 && (opcode === 0 || opcode === 1)) {
        let fval: number;
        if (ftype === 0) {
          fval = f32BitsToNum(cpu.v[rn * 4] as number);
        } else if (ftype === 1) {
          fval = f64BitsToNum(cpu.v[rn * 4] as number, cpu.v[rn * 4 + 1] as number);
        } else {
          return ill(cpu);
        }
        fcvtToInt(fval, is64, opcode === 1);
        cpu.setReg(rd, I64_OUT[0] as number, I64_OUT[1] as number, is64, false);
        return STEP_OK;
      }

      // FMOV GPR <-> FP: rmode=0, opcode=6 (FP->GPR) or 7 (GPR->FP)
      if (rmode === 0 && opcode === 6) {
        if (ftype === 0 && !is64) {
          cpu.setReg(rd, cpu.v[rn * 4] as number, 0, false, false);
          return STEP_OK;
        }
        if (ftype === 1 && is64) {
          cpu.setReg(rd, cpu.v[rn * 4] as number, cpu.v[rn * 4 + 1] as number, true, false);
          return STEP_OK;
        }
        return ill(cpu);
      }
      if (rmode === 0 && opcode === 7) {
        if (ftype === 0 && !is64) {
          setScalarS(cpu, rd, cpu.getRegLo(rn, false));
          return STEP_OK;
        }
        if (ftype === 1 && is64) {
          setScalarD(cpu, rd, cpu.getRegLo(rn, false), cpu.getRegHi(rn, false));
          return STEP_OK;
        }
        return ill(cpu);
      }
      // FMOV top half of 128-bit Vn <-> Xd: rmode=1, ftype=2, sf=1, opcode=6 or 7
      if (rmode === 1 && ftype === 2 && is64) {
        if (opcode === 6) {
          cpu.setReg(rd, cpu.v[rn * 4 + 2] as number, cpu.v[rn * 4 + 3] as number, true, false);
          return STEP_OK;
        }
        if (opcode === 7) {
          cpu.v[rd * 4 + 2] = cpu.getRegLo(rn, false);
          cpu.v[rd * 4 + 3] = cpu.getRegHi(rn, false);
          return STEP_OK;
        }
      }
      return ill(cpu);
    }

    // Scalar FP data-processing (1 source): [31:24]=00011110, [21]=1, [14:10]=10000
    if (((word & 0xff207c00) >>> 0) === 0x1e204000) {
      const opc: number = (word >>> 15) & 0x3f;
      if (ftype === 0) {
        const aBits: number = cpu.v[rn * 4] as number;
        if (opc === 0) { setScalarS(cpu, rd, aBits); return STEP_OK; } // FMOV
        if (opc === 1) { setScalarS(cpu, rd, (aBits & 0x7fffffff) >>> 0); return STEP_OK; } // FABS
        if (opc === 2) { setScalarS(cpu, rd, (aBits ^ 0x80000000) >>> 0); return STEP_OK; } // FNEG
        if (opc === 3) { setScalarS(cpu, rd, f32Out(cpu, Math.sqrt(f32In(cpu, aBits)))); return STEP_OK; } // FSQRT
        if (opc === 5) { // FCVT Dd, Sn
          f64Out(cpu, f32In(cpu, aBits));
          setScalarD(cpu, rd, F64_OUT[0] as number, F64_OUT[1] as number);
          return STEP_OK;
        }
        const aNum: number = f32In(cpu, aBits);
        if (opc === 9) { setScalarS(cpu, rd, f32Out(cpu, Math.ceil(aNum))); return STEP_OK; } // FRINTP
        if (opc === 10) { setScalarS(cpu, rd, f32Out(cpu, Math.floor(aNum))); return STEP_OK; } // FRINTM
        if (opc === 11) { setScalarS(cpu, rd, f32Out(cpu, Math.trunc(aNum))); return STEP_OK; } // FRINTZ
        return ill(cpu);
      }
      if (ftype === 1) {
        const aLo: number = cpu.v[rn * 4] as number;
        const aHi: number = cpu.v[rn * 4 + 1] as number;
        if (opc === 0) { setScalarD(cpu, rd, aLo, aHi); return STEP_OK; } // FMOV
        if (opc === 1) { setScalarD(cpu, rd, aLo, (aHi & 0x7fffffff) >>> 0); return STEP_OK; } // FABS
        if (opc === 2) { setScalarD(cpu, rd, aLo, (aHi ^ 0x80000000) >>> 0); return STEP_OK; } // FNEG
        if (opc === 3) { f64Out(cpu, Math.sqrt(f64In(cpu, aLo, aHi))); setScalarD(cpu, rd, F64_OUT[0] as number, F64_OUT[1] as number); return STEP_OK; }
        if (opc === 4) { setScalarS(cpu, rd, f32Out(cpu, f64In(cpu, aLo, aHi))); return STEP_OK; } // FCVT Sd, Dn
        const aNum: number = f64In(cpu, aLo, aHi);
        if (opc === 9) { f64Out(cpu, Math.ceil(aNum)); setScalarD(cpu, rd, F64_OUT[0] as number, F64_OUT[1] as number); return STEP_OK; }
        if (opc === 10) { f64Out(cpu, Math.floor(aNum)); setScalarD(cpu, rd, F64_OUT[0] as number, F64_OUT[1] as number); return STEP_OK; }
        if (opc === 11) { f64Out(cpu, Math.trunc(aNum)); setScalarD(cpu, rd, F64_OUT[0] as number, F64_OUT[1] as number); return STEP_OK; }
        return ill(cpu);
      }
      return ill(cpu);
    }

    // Scalar FP compare: [31:24]=00011110, [21]=1, [15:10]=001000
    if (((word & 0xff20fc00) >>> 0) === 0x1e202000) {
      const opc2: number = word & 0x1f;
      const cmpZero: boolean = (opc2 & 0x08) !== 0;
      let a: number;
      let b: number;
      let nan: boolean;
      if (ftype === 0) {
        const aBits: number = cpu.v[rn * 4] as number;
        const bBits: number = cmpZero ? 0 : (cpu.v[rm * 4] as number);
        nan = isF32Nan(aBits) || isF32Nan(bBits);
        a = f32In(cpu, aBits);
        b = f32In(cpu, bBits);
      } else if (ftype === 1) {
        const aLo: number = cpu.v[rn * 4] as number;
        const aHi: number = cpu.v[rn * 4 + 1] as number;
        const bLo: number = cmpZero ? 0 : (cpu.v[rm * 4] as number);
        const bHi: number = cmpZero ? 0 : (cpu.v[rm * 4 + 1] as number);
        nan = isF64Nan(aLo, aHi) || isF64Nan(bLo, bHi);
        a = f64In(cpu, aLo, aHi);
        b = f64In(cpu, bLo, bHi);
      } else {
        return ill(cpu);
      }
      if (nan) {
        cpu.nzcv = (FLAG_C | FLAG_V) >>> 0;
      } else if (a === b) {
        cpu.nzcv = (FLAG_Z | FLAG_C) >>> 0;
      } else if (a < b) {
        cpu.nzcv = FLAG_N >>> 0;
      } else {
        cpu.nzcv = FLAG_C >>> 0;
      }
      return STEP_OK;
    }

    // Scalar FP immediate (FMOV): [31:24]=00011110, [21]=1, [12:10]=100, [9:5]=00000
    if (((word & 0xff201fe0) >>> 0) === 0x1e201000) {
      const imm8: number = (word >>> 13) & 0xff;
      if (ftype === 0) {
        setScalarS(cpu, rd, expandFpImm32(imm8));
        return STEP_OK;
      }
      if (ftype === 1) {
        expandFpImm64(imm8);
        setScalarD(cpu, rd, F64_OUT[0] as number, F64_OUT[1] as number);
        return STEP_OK;
      }
      return ill(cpu);
    }

    // Scalar FP conditional select (FCSEL): [31:24]=00011110, [21]=1, [11:10]=11
    if (((word & 0xff200c00) >>> 0) === 0x1e200c00) {
      const cond: number = (word >>> 12) & 0xf;
      const src: number = evalCond(cond, cpu.nzcv) ? rn : rm;
      if (ftype === 0) {
        setScalarS(cpu, rd, cpu.v[src * 4] as number);
        return STEP_OK;
      }
      if (ftype === 1) {
        setScalarD(cpu, rd, cpu.v[src * 4] as number, cpu.v[src * 4 + 1] as number);
        return STEP_OK;
      }
      return ill(cpu);
    }

    // Scalar FP data-processing (2 source): [31:24]=00011110, [21]=1, [11:10]=10
    if (((word & 0xff200c00) >>> 0) === 0x1e200800) {
      const opcode: number = (word >>> 12) & 0xf;
      if (ftype === 0) {
        const a: number = f32In(cpu, cpu.v[rn * 4] as number);
        const b: number = f32In(cpu, cpu.v[rm * 4] as number);
        let r: number;
        if (opcode === 0) r = a * b;
        else if (opcode === 1) r = a / b;
        else if (opcode === 2) r = a + b;
        else if (opcode === 3) r = a - b;
        else if (opcode === 4) r = Math.max(a, b);
        else if (opcode === 5) r = Math.min(a, b);
        else if (opcode === 6) r = Number.isNaN(a) ? b : (Number.isNaN(b) ? a : Math.max(a, b));
        else if (opcode === 7) r = Number.isNaN(a) ? b : (Number.isNaN(b) ? a : Math.min(a, b));
        else if (opcode === 8) r = -(a * b);
        else return ill(cpu);
        setScalarS(cpu, rd, f32Out(cpu, r));
        return STEP_OK;
      }
      if (ftype === 1) {
        const a: number = f64In(cpu, cpu.v[rn * 4] as number, cpu.v[rn * 4 + 1] as number);
        const b: number = f64In(cpu, cpu.v[rm * 4] as number, cpu.v[rm * 4 + 1] as number);
        let r: number;
        if (opcode === 0) r = a * b;
        else if (opcode === 1) r = a / b;
        else if (opcode === 2) r = a + b;
        else if (opcode === 3) r = a - b;
        else if (opcode === 4) r = Math.max(a, b);
        else if (opcode === 5) r = Math.min(a, b);
        else if (opcode === 6) r = Number.isNaN(a) ? b : (Number.isNaN(b) ? a : Math.max(a, b));
        else if (opcode === 7) r = Number.isNaN(a) ? b : (Number.isNaN(b) ? a : Math.min(a, b));
        else if (opcode === 8) r = -(a * b);
        else return ill(cpu);
        f64Out(cpu, r);
        setScalarD(cpu, rd, F64_OUT[0] as number, F64_OUT[1] as number);
        return STEP_OK;
      }
      return ill(cpu);
    }

    // Scalar FP data-processing (3 source): FMADD/FMSUB/FNMADD/FNMSUB
    if (((word & 0xff000000) >>> 0) === 0x1f000000) {
      const o1: number = (word >>> 21) & 1;
      const o0: number = (word >>> 15) & 1;
      const ra: number = (word >>> 10) & 31;
      if (ftype === 0) {
        const a: number = f32In(cpu, cpu.v[rn * 4] as number);
        const b: number = f32In(cpu, cpu.v[rm * 4] as number);
        const c: number = f32In(cpu, cpu.v[ra * 4] as number);
        let r: number;
        if (o1 === 0 && o0 === 0) r = fma32(a, b, c);
        else if (o1 === 0 && o0 === 1) r = fma32(-a, b, c);
        else if (o1 === 1 && o0 === 0) r = fma32(-a, b, -c);
        else r = fma32(a, b, -c);
        setScalarS(cpu, rd, f32Out(cpu, r));
        return STEP_OK;
      }
      if (ftype === 1) {
        const a: number = f64In(cpu, cpu.v[rn * 4] as number, cpu.v[rn * 4 + 1] as number);
        const b: number = f64In(cpu, cpu.v[rm * 4] as number, cpu.v[rm * 4 + 1] as number);
        const c: number = f64In(cpu, cpu.v[ra * 4] as number, cpu.v[ra * 4 + 1] as number);
        let r: number;
        if (o1 === 0 && o0 === 0) r = fma64(a, b, c);
        else if (o1 === 0 && o0 === 1) r = fma64(-a, b, c);
        else if (o1 === 1 && o0 === 0) r = fma64(-a, b, -c);
        else r = fma64(a, b, -c);
        f64Out(cpu, r);
        setScalarD(cpu, rd, F64_OUT[0] as number, F64_OUT[1] as number);
        return STEP_OK;
      }
      return ill(cpu);
    }
  }

  // ---- Advanced SIMD (NEON) ----
  const q: number = (word >>> 30) & 1;
  const u: number = (word >>> 29) & 1;
  const rn: number = (word >>> 5) & 31;
  const rd: number = word & 31;
  const rm: number = (word >>> 16) & 31;
  const size: number = (word >>> 22) & 3;
  const totalBytes: number = q !== 0 ? 16 : 8;

  // Scalar ADDP Dd, Vn.2D: 0101 1110 1111 0001 1011 10 Rn Rd
  if (((word & 0xfffffc00) >>> 0) === 0x5ef1b800) {
    const lo0: number = cpu.v[rn * 4] as number;
    const hi0: number = cpu.v[rn * 4 + 1] as number;
    const lo1: number = cpu.v[rn * 4 + 2] as number;
    const hi1: number = cpu.v[rn * 4 + 3] as number;
    i64Add(lo0, hi0, lo1, hi1);
    setScalarD(cpu, rd, I64_OUT[0] as number, I64_OUT[1] as number);
    return STEP_OK;
  }

  // NEON copy (DUP general/element, INS, UMOV, SMOV): [28:21]=01110000, [15]=0, [10]=1
  if (((word & 0x9fe08400) >>> 0) === 0x0e000400) {
    const imm5: number = (word >>> 16) & 0x1f;
    const imm4: number = (word >>> 11) & 0xf;
    if (imm5 === 0) return ill(cpu);
    const lsb: number = 31 - Math.clz32(imm5 & -imm5);
    const laneSize: number = lsb; // 0=b, 1=h, 2=s, 3=d
    const laneIdx: number = imm5 >>> (lsb + 1);
    const op: number = u;

    if (op === 0 && imm4 === 0) {
      // DUP Vd.T, Vn.Ts[index]
      readVecBytes(cpu.v, rn, VEC_BYTES_A);
      const elemBytes: number = 1 << laneSize;
      const srcOff: number = laneIdx * elemBytes;
      for (let off = 0; off < totalBytes; off += elemBytes) {
        for (let b = 0; b < elemBytes; b++) {
          VEC_BYTES_R[off + b] = VEC_BYTES_A[srcOff + b] as number;
        }
      }
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
      return STEP_OK;
    }
    if (op === 0 && imm4 === 1) {
      // DUP Vd.T, Rn
      const gLo: number = cpu.getRegLo(rn, false);
      const gHi: number = cpu.getRegHi(rn, false);
      const elemBytes: number = 1 << laneSize;
      for (let off = 0; off < totalBytes; off += elemBytes) {
        if (laneSize === 3) {
          for (let b = 0; b < 4; b++) VEC_BYTES_R[off + b] = (gLo >>> (b * 8)) & 0xff;
          for (let b = 0; b < 4; b++) VEC_BYTES_R[off + 4 + b] = (gHi >>> (b * 8)) & 0xff;
        } else {
          for (let b = 0; b < elemBytes; b++) VEC_BYTES_R[off + b] = (gLo >>> (b * 8)) & 0xff;
        }
      }
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
      return STEP_OK;
    }
    if (op === 0 && imm4 === 3 && q === 1) {
      // INS Vd.Ts[index], Rn
      readVecBytes(cpu.v, rd, VEC_BYTES_R);
      const elemBytes: number = 1 << laneSize;
      const dstOff: number = laneIdx * elemBytes;
      const gLo: number = cpu.getRegLo(rn, false);
      const gHi: number = cpu.getRegHi(rn, false);
      if (laneSize === 3) {
        for (let b = 0; b < 4; b++) VEC_BYTES_R[dstOff + b] = (gLo >>> (b * 8)) & 0xff;
        for (let b = 0; b < 4; b++) VEC_BYTES_R[dstOff + 4 + b] = (gHi >>> (b * 8)) & 0xff;
      } else {
        for (let b = 0; b < elemBytes; b++) VEC_BYTES_R[dstOff + b] = (gLo >>> (b * 8)) & 0xff;
      }
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, 1);
      return STEP_OK;
    }
    if (op === 0 && (imm4 === 5 || imm4 === 7)) {
      // SMOV (imm4=5) / UMOV (imm4=7) Rd, Vn.Ts[index]
      readVecBytes(cpu.v, rn, VEC_BYTES_A);
      const is64: boolean = q === 1;
      if (laneSize === 3) {
        const off: number = laneIdx * 8;
        const lo: number =
          ((VEC_BYTES_A[off] as number) |
            ((VEC_BYTES_A[off + 1] as number) << 8) |
            ((VEC_BYTES_A[off + 2] as number) << 16) |
            ((VEC_BYTES_A[off + 3] as number) << 24)) >>> 0;
        const hi: number =
          ((VEC_BYTES_A[off + 4] as number) |
            ((VEC_BYTES_A[off + 5] as number) << 8) |
            ((VEC_BYTES_A[off + 6] as number) << 16) |
            ((VEC_BYTES_A[off + 7] as number) << 24)) >>> 0;
        cpu.setReg(rd, lo, hi, true, false);
        return STEP_OK;
      }
      const raw: number = readLane(VEC_BYTES_A, laneIdx, laneSize);
      if (imm4 === 7) {
        cpu.setReg(rd, raw, 0, is64, false);
      } else {
        const s: number = signExtLane(raw, laneSize);
        cpu.setReg(rd, s >>> 0, s < 0 ? 0xffffffff : 0, is64, false);
      }
      return STEP_OK;
    }
    if (op === 1 && q === 1) {
      // INS Vd.Ts[dstIndex], Vn.Ts[srcIndex]
      const srcIdx: number = imm4 >>> lsb;
      readVecBytes(cpu.v, rd, VEC_BYTES_R);
      readVecBytes(cpu.v, rn, VEC_BYTES_A);
      const elemBytes: number = 1 << laneSize;
      for (let b = 0; b < elemBytes; b++) {
        VEC_BYTES_R[laneIdx * elemBytes + b] = VEC_BYTES_A[srcIdx * elemBytes + b] as number;
      }
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, 1);
      return STEP_OK;
    }
    return ill(cpu);
  }

  // NEON modified immediate (MOVI / MVNI / ORR / BIC / FMOV): [28:19]=0111100000, [10]=1
  if (((word & 0x9ff80400) >>> 0) === 0x0f000400) {
    const cmode: number = (word >>> 12) & 0xf;
    const o2: number = (word >>> 11) & 1;
    const abc: number = (word >>> 16) & 7;
    const defgh: number = (word >>> 5) & 0x1f;
    const imm8: number = (abc << 5) | defgh;
    const op: number = u;

    if (cmode === 0xe && op === 0 && o2 === 0) {
      // MOVI Vd.8B/16B, #imm8
      for (let i = 0; i < totalBytes; i++) VEC_BYTES_R[i] = imm8;
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
      return STEP_OK;
    }
    if (cmode === 0xe && op === 1 && o2 === 0) {
      // MOVI Vd.2D (each bit of imm8 expanded to 8 bits)
      for (let b = 0; b < 8; b++) {
        const byte: number = ((imm8 >>> b) & 1) !== 0 ? 0xff : 0x00;
        VEC_BYTES_R[b] = byte;
        VEC_BYTES_R[b + 8] = byte;
      }
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
      return STEP_OK;
    }
    if ((cmode & 0x9) === 0x0 && o2 === 0) {
      // MOVI / MVNI 32-bit shifted
      const shift: number = ((cmode >>> 1) & 3) * 8;
      let val: number = (imm8 << shift) >>> 0;
      if (op === 1) val = (~val) >>> 0;
      const lanes: number = totalBytes >>> 2;
      for (let i = 0; i < lanes; i++) writeLane(VEC_BYTES_R, i, 2, val);
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
      return STEP_OK;
    }
    if (cmode === 0xf && o2 === 0) {
      // FMOV Vd.2S/4S/2D, #imm8
      if (op === 0) {
        const bits: number = expandFpImm32(imm8);
        const lanes: number = totalBytes >>> 2;
        for (let i = 0; i < lanes; i++) writeLane(VEC_BYTES_R, i, 2, bits);
        writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
        return STEP_OK;
      }
      if (op === 1 && q === 1) {
        expandFpImm64(imm8);
        cpu.v[rd * 4] = F64_OUT[0] as number;
        cpu.v[rd * 4 + 1] = F64_OUT[1] as number;
        cpu.v[rd * 4 + 2] = F64_OUT[0] as number;
        cpu.v[rd * 4 + 3] = F64_OUT[1] as number;
        return STEP_OK;
      }
    }
    return ill(cpu);
  }

  // NEON EXT: [31]=0, [29:21]=001110000, [15]=0, [10:10]=0
  if (((word & 0xbfe08400) >>> 0) === 0x2e000000) {
    const imm4: number = (word >>> 11) & 0xf;
    readVecBytes(cpu.v, rn, VEC_BYTES_A);
    readVecBytes(cpu.v, rm, VEC_BYTES_B);
    for (let i = 0; i < totalBytes; i++) {
      const idx: number = i + imm4;
      VEC_BYTES_R[i] = idx < totalBytes ? (VEC_BYTES_A[idx] as number) : (VEC_BYTES_B[idx - totalBytes] as number);
    }
    writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
    return STEP_OK;
  }

  // NEON permute (UZP1, TRN1, ZIP1, UZP2, TRN2, ZIP2): [29:21]=001110000, [15]=0, [11:10]=10
  if (((word & 0xbf208c00) >>> 0) === 0x0e000800) {
    const opc: number = (word >>> 12) & 7;
    const elemBytes: number = 1 << size;
    const lanes: number = totalBytes / elemBytes;
    readVecBytes(cpu.v, rn, VEC_BYTES_A);
    readVecBytes(cpu.v, rm, VEC_BYTES_B);
    const half: number = lanes >>> 1;
    if (opc === 1 || opc === 5) {
      // UZP1 (1) / UZP2 (5)
      const parity: number = opc === 1 ? 0 : 1;
      for (let i = 0; i < half; i++) {
        const src: number = (i * 2 + parity) * elemBytes;
        for (let b = 0; b < elemBytes; b++) {
          VEC_BYTES_R[i * elemBytes + b] = VEC_BYTES_A[src + b] as number;
          VEC_BYTES_R[(half + i) * elemBytes + b] = VEC_BYTES_B[src + b] as number;
        }
      }
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
      return STEP_OK;
    }
    if (opc === 3 || opc === 7) {
      // ZIP1 (3) / ZIP2 (7)
      const start: number = opc === 3 ? 0 : half;
      for (let i = 0; i < half; i++) {
        const src: number = (start + i) * elemBytes;
        for (let b = 0; b < elemBytes; b++) {
          VEC_BYTES_R[(i * 2) * elemBytes + b] = VEC_BYTES_A[src + b] as number;
          VEC_BYTES_R[(i * 2 + 1) * elemBytes + b] = VEC_BYTES_B[src + b] as number;
        }
      }
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
      return STEP_OK;
    }
    if (opc === 2 || opc === 6) {
      // TRN1 (2) / TRN2 (6)
      const parity: number = opc === 2 ? 0 : 1;
      for (let i = 0; i < half; i++) {
        const src: number = (i * 2 + parity) * elemBytes;
        for (let b = 0; b < elemBytes; b++) {
          VEC_BYTES_R[(i * 2) * elemBytes + b] = VEC_BYTES_A[src + b] as number;
          VEC_BYTES_R[(i * 2 + 1) * elemBytes + b] = VEC_BYTES_B[src + b] as number;
        }
      }
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
      return STEP_OK;
    }
    return ill(cpu);
  }

  // NEON TBL (1..4 source registers): [29:21]=001110000, [15]=0, [11:10]=00
  if (((word & 0xbfe08c00) >>> 0) === 0x0e000000) {
    const len: number = ((word >>> 13) & 3) + 1;
    const isTbx: boolean = ((word >>> 12) & 1) !== 0;
    const table = new Uint8Array(len * 16);
    for (let t = 0; t < len; t++) {
      readVecBytes(cpu.v, (rn + t) & 31, VEC_BYTES_A);
      for (let b = 0; b < 16; b++) table[t * 16 + b] = VEC_BYTES_A[b] as number;
    }
    readVecBytes(cpu.v, rm, VEC_BYTES_B);
    if (isTbx) readVecBytes(cpu.v, rd, VEC_BYTES_R);
    else VEC_BYTES_R.fill(0);
    for (let i = 0; i < totalBytes; i++) {
      const idx: number = VEC_BYTES_B[i] as number;
      if (idx < len * 16) VEC_BYTES_R[i] = table[idx] as number;
    }
    writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
    return STEP_OK;
  }

  // NEON across-lanes (SADDLV, UADDLV, ADDV, SMAXV, UMAXV, SMINV, UMINV): [28:24]=01110, [21:17]=11000, [11:10]=10
  if (((word & 0x9f3e0c00) >>> 0) === 0x0e300800) {
    const opcode: number = (word >>> 12) & 0x1f;
    const intValid: boolean = size === 0 || size === 1 || (size === 2 && q === 1);
    if (!intValid) return ill(cpu);
    readVecBytes(cpu.v, rn, VEC_BYTES_A);
    const lanes: number = totalBytes >>> size;
    if (opcode === 0x03) {
      // SADDLV (u=0) / UADDLV (u=1)
      if (size === 2) {
        let sumLo: number = 0;
        let sumHi: number = 0;
        for (let i = 0; i < lanes; i++) {
          const laneVal: number = readLane(VEC_BYTES_A, i, 2);
          const laneHi: number = u === 0 && (laneVal & 0x80000000) !== 0 ? 0xffffffff : 0;
          i64Add(sumLo, sumHi, laneVal, laneHi);
          sumLo = I64_OUT[0] as number;
          sumHi = I64_OUT[1] as number;
        }
        setScalarD(cpu, rd, sumLo, sumHi);
        return STEP_OK;
      }
      let sum: number = 0;
      for (let i = 0; i < lanes; i++) {
        const v: number = readLane(VEC_BYTES_A, i, size);
        sum = (sum + (u === 0 ? signExtLane(v, size) : v)) | 0;
      }
      const mask: number = size === 0 ? 0xffff : 0xffffffff;
      setScalarS(cpu, rd, (sum & mask) >>> 0);
      return STEP_OK;
    }
    if (opcode === 0x1b && u === 0) {
      // ADDV
      let sum: number = 0;
      for (let i = 0; i < lanes; i++) sum = (sum + readLane(VEC_BYTES_A, i, size)) >>> 0;
      const mask: number = size === 0 ? 0xff : (size === 1 ? 0xffff : 0xffffffff);
      setScalarS(cpu, rd, (sum & mask) >>> 0);
      return STEP_OK;
    }
    if (opcode === 0x0a || opcode === 0x1a) {
      // SMAXV (u=0,op=0x0a), UMAXV (u=1,op=0x0a), SMINV (u=0,op=0x1a), UMINV (u=1,op=0x1a)
      const isMin: boolean = opcode === 0x1a;
      let best: number = readLane(VEC_BYTES_A, 0, size);
      let bestSigned: number = signExtLane(best, size);
      for (let i = 1; i < lanes; i++) {
        const cur: number = readLane(VEC_BYTES_A, i, size);
        if (u === 1) {
          if (isMin ? cur < best : cur > best) best = cur;
        } else {
          const cs: number = signExtLane(cur, size);
          if (isMin ? cs < bestSigned : cs > bestSigned) { best = cur; bestSigned = cs; }
        }
      }
      setScalarS(cpu, rd, best);
      return STEP_OK;
    }
    return ill(cpu);
  }

  // NEON two-reg misc: [28:24]=01110, [21:17]=10000, [11:10]=10
  if (((word & 0x9f3e0c00) >>> 0) === 0x0e200800) {
    const opcode: number = (word >>> 12) & 0x1f;
    readVecBytes(cpu.v, rn, VEC_BYTES_A);
    const lanes: number = totalBytes >>> size;
    // NOT / MVN (u=1, size=0, opcode=5)
    if (u === 1 && size === 0 && opcode === 5) {
      for (let i = 0; i < totalBytes; i++) VEC_BYTES_R[i] = (~(VEC_BYTES_A[i] as number)) & 0xff;
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
      return STEP_OK;
    }
    // CNT (u=0, size=0, opcode=5)
    if (u === 0 && size === 0 && opcode === 5) {
      for (let i = 0; i < totalBytes; i++) VEC_BYTES_R[i] = popcnt32(VEC_BYTES_A[i] as number);
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
      return STEP_OK;
    }
    // SADDLP (u=0,op=2), UADDLP (u=1,op=2), SADALP (u=0,op=6), UADALP (u=1,op=6), size in 0..2
    if ((opcode === 2 || opcode === 6) && size <= 2) {
      const accumulate: boolean = opcode === 6;
      if (accumulate) readVecBytes(cpu.v, rd, VEC_BYTES_B);
      const dstSize: number = size + 1;
      const dstLanes: number = totalBytes >>> dstSize;
      if (size === 2) {
        for (let i = 0; i < dstLanes; i++) {
          const e0: number = readLane(VEC_BYTES_A, i * 2, 2);
          const e1: number = readLane(VEC_BYTES_A, i * 2 + 1, 2);
          const hi0: number = u === 0 && (e0 & 0x80000000) !== 0 ? 0xffffffff : 0;
          const hi1: number = u === 0 && (e1 & 0x80000000) !== 0 ? 0xffffffff : 0;
          i64Add(e0, hi0, e1, hi1);
          let sumLo: number = I64_OUT[0] as number;
          let sumHi: number = I64_OUT[1] as number;
          if (accumulate) {
            const accLo: number = readLane(VEC_BYTES_B, i * 2, 2);
            const accHi: number = readLane(VEC_BYTES_B, i * 2 + 1, 2);
            i64Add(accLo, accHi, sumLo, sumHi);
            sumLo = I64_OUT[0] as number;
            sumHi = I64_OUT[1] as number;
          }
          writeLane(VEC_BYTES_R, i * 2, 2, sumLo);
          writeLane(VEC_BYTES_R, i * 2 + 1, 2, sumHi);
        }
        writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
        return STEP_OK;
      }
      for (let i = 0; i < dstLanes; i++) {
        const raw0: number = readLane(VEC_BYTES_A, i * 2, size);
        const raw1: number = readLane(VEC_BYTES_A, i * 2 + 1, size);
        const e0: number = u === 0 ? signExtLane(raw0, size) : raw0;
        const e1: number = u === 0 ? signExtLane(raw1, size) : raw1;
        let sum: number = (e0 + e1) | 0;
        if (accumulate) {
          const old: number = readLane(VEC_BYTES_B, i, dstSize);
          sum = (old + sum) >>> 0;
        } else {
          sum = sum >>> 0;
        }
        writeLane(VEC_BYTES_R, i, dstSize, sum);
      }
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
      return STEP_OK;
    }
    // XTN / XTN2 (u=0, opcode=0x12, size in 0..2)
    if (u === 0 && opcode === 0x12 && size <= 2) {
      const dstElemBytes: number = 1 << size;
      const srcElemBytes: number = dstElemBytes * 2;
      const nLanes: number = 8 / dstElemBytes;
      if (q === 1) readVecBytes(cpu.v, rd, VEC_BYTES_R);
      else VEC_BYTES_R.fill(0);
      const dstBase: number = q === 1 ? 8 : 0;
      for (let i = 0; i < nLanes; i++) {
        for (let b = 0; b < dstElemBytes; b++) {
          VEC_BYTES_R[dstBase + i * dstElemBytes + b] = VEC_BYTES_A[i * srcElemBytes + b] as number;
        }
      }
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, 1);
      return STEP_OK;
    }
    // SHLL / SHLL2 (u=1, opcode=0x13, size in 0..2): shift left long by element size
    if (u === 1 && opcode === 0x13 && size <= 2) {
      const srcElemBytes: number = 1 << size;
      const nLanes: number = 8 / srcElemBytes;
      const baseLane: number = q === 1 ? nLanes : 0;
      if (size === 2) {
        for (let i = 0; i < nLanes; i++) {
          const av: number = readLane(VEC_BYTES_A, baseLane + i, 2);
          writeLane(VEC_BYTES_R, i * 2, 2, 0);
          writeLane(VEC_BYTES_R, i * 2 + 1, 2, av);
        }
      } else {
        const dstSize: number = size + 1;
        const shift: number = 8 << size;
        for (let i = 0; i < nLanes; i++) {
          const av: number = readLane(VEC_BYTES_A, baseLane + i, size);
          writeLane(VEC_BYTES_R, i, dstSize, (av << shift) >>> 0);
        }
      }
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, 1);
      return STEP_OK;
    }
    // REV64 (u=0, opcode=0), REV32 (u=1, opcode=0), REV16 (u=0, opcode=1)
    if (opcode === 0 && u === 0) {
      const elemBytes: number = 1 << size;
      const per64: number = 8 / elemBytes;
      for (let blk = 0; blk < totalBytes; blk += 8) {
        for (let i = 0; i < per64; i++) {
          for (let b = 0; b < elemBytes; b++) {
            VEC_BYTES_R[blk + i * elemBytes + b] = VEC_BYTES_A[blk + (per64 - 1 - i) * elemBytes + b] as number;
          }
        }
      }
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
      return STEP_OK;
    }
    if (opcode === 0 && u === 1) {
      for (let w = 0; w < (totalBytes >>> 2); w++) {
        const val: number = readLane(VEC_BYTES_A, w, 2);
        writeLane(VEC_BYTES_R, w, 2, size === 0 ? rev32_32(val) : (((val << 16) | (val >>> 16)) >>> 0));
      }
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
      return STEP_OK;
    }
    if (opcode === 1 && u === 0 && size === 0) {
      for (let w = 0; w < (totalBytes >>> 2); w++) {
        writeLane(VEC_BYTES_R, w, 2, rev16_32(readLane(VEC_BYTES_A, w, 2)));
      }
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
      return STEP_OK;
    }
    // ABS (u=0, op=0xb) / NEG (u=1, op=0xb)
    if (opcode === 0x0b && size <= 2) {
      for (let i = 0; i < lanes; i++) {
        const s: number = signExtLane(readLane(VEC_BYTES_A, i, size), size);
        const r: number = u === 0 ? (s < 0 ? (-s) >>> 0 : s >>> 0) : (-s) >>> 0;
        writeLane(VEC_BYTES_R, i, size, r);
      }
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
      return STEP_OK;
    }
    // Compare with zero: CMGT (u=0,op=8), CMGE (u=1,op=8), CMEQ (u=0,op=9), CMLE (u=1,op=9), CMLT (u=0,op=10)
    if ((opcode === 8 || opcode === 9 || opcode === 10) && size <= 2) {
      for (let i = 0; i < lanes; i++) {
        const s: number = signExtLane(readLane(VEC_BYTES_A, i, size), size);
        let cond: boolean = false;
        if (opcode === 8 && u === 0) cond = s > 0;
        else if (opcode === 8 && u === 1) cond = s >= 0;
        else if (opcode === 9 && u === 0) cond = s === 0;
        else if (opcode === 9 && u === 1) cond = s <= 0;
        else if (opcode === 10 && u === 0) cond = s < 0;
        writeLane(VEC_BYTES_R, i, size, cond ? 0xffffffff : 0);
      }
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
      return STEP_OK;
    }
    // Vector FABS (u=0,sz=2,op=0xf), FNEG (u=1,sz=2,op=0xf), FSQRT (u=1,sz=2,op=0x1f), SCVTF/UCVTF (sz=0/1,op=0x1d), FCVTZS/FCVTZU (sz=2/3,op=0x1b)
    if ((size === 2 || size === 3) && (opcode === 0x0f || opcode === 0x1f)) {
      const isF64: boolean = size === 3;
      const wCount: number = totalBytes >>> 2;
      if (!isF64) {
        for (let i = 0; i < wCount; i++) {
          const bits: number = cpu.v[rn * 4 + i] as number;
          let r: number;
          if (opcode === 0x0f && u === 0) r = (bits & 0x7fffffff) >>> 0;
          else if (opcode === 0x0f && u === 1) r = (bits ^ 0x80000000) >>> 0;
          else r = f32Out(cpu, Math.sqrt(f32In(cpu, bits)));
          cpu.v[rd * 4 + i] = r;
        }
        if (q === 0) { cpu.v[rd * 4 + 2] = 0; cpu.v[rd * 4 + 3] = 0; }
        return STEP_OK;
      }
    }
    if (opcode === 0x1d && size === 0) {
      // SCVTF / UCVTF Vd.2S/4S, Vn.2S/4S
      const wCount: number = totalBytes >>> 2;
      for (let i = 0; i < wCount; i++) {
        const raw: number = cpu.v[rn * 4 + i] as number;
        const val: number = u === 0 ? (raw | 0) : (raw >>> 0);
        cpu.v[rd * 4 + i] = numToF32Bits(val);
      }
      if (q === 0) { cpu.v[rd * 4 + 2] = 0; cpu.v[rd * 4 + 3] = 0; }
      return STEP_OK;
    }
    if (opcode === 0x1b && size === 2) {
      // FCVTZS / FCVTZU Vd.2S/4S, Vn.2S/4S
      const wCount: number = totalBytes >>> 2;
      for (let i = 0; i < wCount; i++) {
        const val: number = f32BitsToNum(cpu.v[rn * 4 + i] as number);
        fcvtToInt(val, false, u === 1);
        cpu.v[rd * 4 + i] = I64_OUT[0] as number;
      }
      if (q === 0) { cpu.v[rd * 4 + 2] = 0; cpu.v[rd * 4 + 3] = 0; }
      return STEP_OK;
    }
    return ill(cpu);
  }

  // NEON shift by immediate: [28:23]=011110, [10]=1
  if (((word & 0x9f800400) >>> 0) === 0x0f000400) {
    const immh: number = (word >>> 19) & 0xf;
    const immb: number = (word >>> 16) & 7;
    const opcode: number = (word >>> 11) & 0x1f;
    if (immh !== 0) {
      const elemSize: number = 31 - Math.clz32(immh); // 0=b, 1=h, 2=s, 3=d
      const elemBits: number = 8 << elemSize;
      const immhb: number = (immh << 3) | immb;
      readVecBytes(cpu.v, rn, VEC_BYTES_A);
      if (opcode === 0x10 && u === 0 && (immh & 8) === 0) {
        // SHRN / SHRN2: narrows 2*esize -> esize by right shift
        const srcSize: number = elemSize + 1;
        const dstElemBytes: number = 1 << elemSize;
        const nLanes: number = 8 / dstElemBytes;
        const shift: number = 2 * elemBits - immhb;
        if (q === 1) readVecBytes(cpu.v, rd, VEC_BYTES_R);
        else VEC_BYTES_R.fill(0);
        const dstBase: number = q === 1 ? 8 : 0;
        for (let i = 0; i < nLanes; i++) {
          let narrowed: number;
          if (srcSize === 3) {
            const lo: number = cpu.v[rn * 4 + i * 2] as number;
            const hi: number = cpu.v[rn * 4 + i * 2 + 1] as number;
            if (shift < 32) narrowed = ((lo >>> shift) | (hi << (32 - shift))) >>> 0;
            else narrowed = (hi >>> (shift - 32)) >>> 0;
          } else {
            narrowed = (readLane(VEC_BYTES_A, i, srcSize) >>> shift) >>> 0;
          }
          for (let b = 0; b < dstElemBytes; b++) {
            VEC_BYTES_R[dstBase + i * dstElemBytes + b] = (narrowed >>> (b * 8)) & 0xff;
          }
        }
        writeVecBytes(cpu.v, rd, VEC_BYTES_R, 1);
        return STEP_OK;
      }
      if (opcode === 0x14 && (immh & 8) === 0) {
        // SSHLL / SSHLL2 / SXTL / SXTL2 (u=0) and USHLL / USHLL2 / UXTL / UXTL2 (u=1)
        const srcElemBytes: number = 1 << elemSize;
        const nLanes: number = 8 / srcElemBytes;
        const baseLane: number = q === 1 ? nLanes : 0;
        const shift: number = immhb - elemBits;
        if (elemSize === 2) {
          for (let i = 0; i < nLanes; i++) {
            const av: number = readLane(VEC_BYTES_A, baseLane + i, 2);
            const aHi: number = u === 0 && (av & 0x80000000) !== 0 ? 0xffffffff : 0;
            const rLo: number = shift === 0 ? av : ((av << shift) >>> 0);
            const rHi: number = shift === 0 ? aHi : (((aHi << shift) | (av >>> (32 - shift))) >>> 0);
            writeLane(VEC_BYTES_R, i * 2, 2, rLo);
            writeLane(VEC_BYTES_R, i * 2 + 1, 2, rHi);
          }
        } else {
          const dstSize: number = elemSize + 1;
          for (let i = 0; i < nLanes; i++) {
            const raw: number = readLane(VEC_BYTES_A, baseLane + i, elemSize);
            const ext: number = u === 0 ? signExtLane(raw, elemSize) : raw;
            writeLane(VEC_BYTES_R, i, dstSize, (ext << shift) >>> 0);
          }
        }
        writeVecBytes(cpu.v, rd, VEC_BYTES_R, 1);
        return STEP_OK;
      }
      if (opcode === 0x0a && u === 1) {
        // SLI: shift left and insert into Vd
        const shift: number = immhb - elemBits;
        if (elemSize === 3) {
          for (let lane = 0; lane < (q !== 0 ? 2 : 1); lane++) {
            const aLo: number = cpu.v[rn * 4 + lane * 2] as number;
            const aHi: number = cpu.v[rn * 4 + lane * 2 + 1] as number;
            const dLo: number = cpu.v[rd * 4 + lane * 2] as number;
            const dHi: number = cpu.v[rd * 4 + lane * 2 + 1] as number;
            let rLo: number;
            let rHi: number;
            if (shift === 0) {
              rLo = aLo;
              rHi = aHi;
            } else if (shift < 32) {
              const keepLoMask: number = ((1 << shift) - 1) >>> 0;
              rLo = ((dLo & keepLoMask) | (aLo << shift)) >>> 0;
              rHi = ((aHi << shift) | (aLo >>> (32 - shift))) >>> 0;
            } else {
              const k: number = shift - 32;
              const keepHiMask: number = k === 0 ? 0 : (((1 << k) - 1) >>> 0);
              rLo = dLo;
              rHi = ((dHi & keepHiMask) | (aLo << k)) >>> 0;
            }
            cpu.v[rd * 4 + lane * 2] = rLo;
            cpu.v[rd * 4 + lane * 2 + 1] = rHi;
          }
          if (q === 0) { cpu.v[rd * 4 + 2] = 0; cpu.v[rd * 4 + 3] = 0; }
          return STEP_OK;
        }
        readVecBytes(cpu.v, rd, VEC_BYTES_B);
        const lanes: number = totalBytes >>> elemSize;
        const keepMask: number = shift === 0 ? 0 : (((1 << shift) - 1) >>> 0);
        for (let i = 0; i < lanes; i++) {
          const av: number = readLane(VEC_BYTES_A, i, elemSize);
          const dv: number = readLane(VEC_BYTES_B, i, elemSize);
          writeLane(VEC_BYTES_R, i, elemSize, ((dv & keepMask) | (av << shift)) >>> 0);
        }
        writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
        return STEP_OK;
      }
      if (opcode === 0x08 && u === 1) {
        // SRI: shift right and insert into Vd
        const shift: number = elemBits * 2 - immhb;
        if (elemSize === 3) {
          for (let lane = 0; lane < (q !== 0 ? 2 : 1); lane++) {
            const aLo: number = cpu.v[rn * 4 + lane * 2] as number;
            const aHi: number = cpu.v[rn * 4 + lane * 2 + 1] as number;
            const dLo: number = cpu.v[rd * 4 + lane * 2] as number;
            const dHi: number = cpu.v[rd * 4 + lane * 2 + 1] as number;
            let rLo: number;
            let rHi: number;
            if (shift >= 64) {
              rLo = dLo;
              rHi = dHi;
            } else if (shift < 32) {
              const keepHiMask: number = (~((1 << (32 - shift)) - 1)) >>> 0;
              rLo = ((aLo >>> shift) | (aHi << (32 - shift))) >>> 0;
              rHi = ((dHi & keepHiMask) | (aHi >>> shift)) >>> 0;
            } else {
              const k: number = shift - 32;
              const keepLoMask: number = k === 0 ? 0 : (~((1 << (32 - k)) - 1)) >>> 0;
              rLo = ((dLo & keepLoMask) | (aHi >>> k)) >>> 0;
              rHi = dHi;
            }
            cpu.v[rd * 4 + lane * 2] = rLo;
            cpu.v[rd * 4 + lane * 2 + 1] = rHi;
          }
          if (q === 0) { cpu.v[rd * 4 + 2] = 0; cpu.v[rd * 4 + 3] = 0; }
          return STEP_OK;
        }
        readVecBytes(cpu.v, rd, VEC_BYTES_B);
        const lanes: number = totalBytes >>> elemSize;
        const laneMask: number = elemSize === 0 ? 0xff : elemSize === 1 ? 0xffff : 0xffffffff;
        const insMask: number = shift >= elemBits ? 0 : (laneMask >>> shift);
        const keepMask: number = (~insMask) & laneMask;
        for (let i = 0; i < lanes; i++) {
          const av: number = readLane(VEC_BYTES_A, i, elemSize);
          const dv: number = readLane(VEC_BYTES_B, i, elemSize);
          const shifted: number = shift >= elemBits ? 0 : (av >>> shift);
          writeLane(VEC_BYTES_R, i, elemSize, ((dv & keepMask) | shifted) >>> 0);
        }
        writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
        return STEP_OK;
      }
      if (opcode === 0x02) {
        // SSRA (u=0) / USRA (u=1): shift right and accumulate into Vd
        const shift: number = elemBits * 2 - immhb;
        if (elemSize === 3) {
          for (let lane = 0; lane < (q !== 0 ? 2 : 1); lane++) {
            const lo: number = cpu.v[rn * 4 + lane * 2] as number;
            const hi: number = cpu.v[rn * 4 + lane * 2 + 1] as number;
            let sLo: number;
            let sHi: number;
            if (shift >= 64) {
              const fill: number = u === 0 && (hi & 0x80000000) !== 0 ? 0xffffffff : 0;
              sLo = fill; sHi = fill;
            } else if (shift < 32) {
              sLo = ((lo >>> shift) | (hi << (32 - shift))) >>> 0;
              sHi = u === 0 ? ((hi | 0) >> shift) >>> 0 : (hi >>> shift);
            } else {
              const k: number = shift - 32;
              sLo = u === 0 ? ((hi | 0) >> k) >>> 0 : (hi >>> k);
              sHi = u === 0 && (hi & 0x80000000) !== 0 ? 0xffffffff : 0;
            }
            i64Add(cpu.v[rd * 4 + lane * 2] as number, cpu.v[rd * 4 + lane * 2 + 1] as number, sLo, sHi);
            cpu.v[rd * 4 + lane * 2] = I64_OUT[0] as number;
            cpu.v[rd * 4 + lane * 2 + 1] = I64_OUT[1] as number;
          }
          if (q === 0) { cpu.v[rd * 4 + 2] = 0; cpu.v[rd * 4 + 3] = 0; }
          return STEP_OK;
        }
        readVecBytes(cpu.v, rd, VEC_BYTES_B);
        const lanes: number = totalBytes >>> elemSize;
        for (let i = 0; i < lanes; i++) {
          const av: number = readLane(VEC_BYTES_A, i, elemSize);
          const dv: number = readLane(VEC_BYTES_B, i, elemSize);
          let sh: number;
          if (shift >= elemBits) {
            sh = u === 0 && signExtLane(av, elemSize) < 0 ? 0xffffffff : 0;
          } else {
            sh = u === 0 ? ((signExtLane(av, elemSize) >> shift) >>> 0) : (av >>> shift);
          }
          writeLane(VEC_BYTES_R, i, elemSize, (dv + sh) >>> 0);
        }
        writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
        return STEP_OK;
      }
      if (opcode === 0x0a && u === 0) {
        // SHL
        const shift: number = immhb - elemBits;
        if (elemSize === 3) {
          for (let lane = 0; lane < (q !== 0 ? 2 : 1); lane++) {
            const lo: number = cpu.v[rn * 4 + lane * 2] as number;
            const hi: number = cpu.v[rn * 4 + lane * 2 + 1] as number;
            let rLo: number;
            let rHi: number;
            if (shift === 0) { rLo = lo; rHi = hi; }
            else if (shift < 32) { rLo = (lo << shift) >>> 0; rHi = ((hi << shift) | (lo >>> (32 - shift))) >>> 0; }
            else { rLo = 0; rHi = (lo << (shift - 32)) >>> 0; }
            cpu.v[rd * 4 + lane * 2] = rLo;
            cpu.v[rd * 4 + lane * 2 + 1] = rHi;
          }
          if (q === 0) { cpu.v[rd * 4 + 2] = 0; cpu.v[rd * 4 + 3] = 0; }
          return STEP_OK;
        }
        const lanes: number = totalBytes >>> elemSize;
        for (let i = 0; i < lanes; i++) {
          writeLane(VEC_BYTES_R, i, elemSize, (readLane(VEC_BYTES_A, i, elemSize) << shift) >>> 0);
        }
        writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
        return STEP_OK;
      }
      if (opcode === 0x00) {
        // SSHR (u=0) / USHR (u=1)
        const shift: number = elemBits * 2 - immhb;
        if (elemSize === 3) {
          for (let lane = 0; lane < (q !== 0 ? 2 : 1); lane++) {
            const lo: number = cpu.v[rn * 4 + lane * 2] as number;
            const hi: number = cpu.v[rn * 4 + lane * 2 + 1] as number;
            let rLo: number;
            let rHi: number;
            if (shift >= 64) {
              const fill: number = u === 0 && (hi & 0x80000000) !== 0 ? 0xffffffff : 0;
              rLo = fill; rHi = fill;
            } else if (shift < 32) {
              rLo = ((lo >>> shift) | (hi << (32 - shift))) >>> 0;
              rHi = u === 0 ? ((hi | 0) >> shift) >>> 0 : (hi >>> shift);
            } else {
              const k: number = shift - 32;
              rLo = u === 0 ? ((hi | 0) >> k) >>> 0 : (hi >>> k);
              rHi = u === 0 && (hi & 0x80000000) !== 0 ? 0xffffffff : 0;
            }
            cpu.v[rd * 4 + lane * 2] = rLo;
            cpu.v[rd * 4 + lane * 2 + 1] = rHi;
          }
          if (q === 0) { cpu.v[rd * 4 + 2] = 0; cpu.v[rd * 4 + 3] = 0; }
          return STEP_OK;
        }
        const lanes: number = totalBytes >>> elemSize;
        for (let i = 0; i < lanes; i++) {
          const v: number = readLane(VEC_BYTES_A, i, elemSize);
          let r: number;
          if (shift >= elemBits) {
            r = u === 0 && signExtLane(v, elemSize) < 0 ? 0xffffffff : 0;
          } else {
            r = u === 0 ? ((signExtLane(v, elemSize) >> shift) >>> 0) : (v >>> shift);
          }
          writeLane(VEC_BYTES_R, i, elemSize, r);
        }
        writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
        return STEP_OK;
      }
    }
  }

  // NEON three different: [28:24]=01110, [21]=1, [11:10]=00
  if (((word & 0x9f200c00) >>> 0) === 0x0e200000) {
    const opcode: number = (word >>> 12) & 0xf;
    if ((opcode === 0 || opcode === 1) && size <= 2) {
      readVecBytes(cpu.v, rn, VEC_BYTES_A);
      readVecBytes(cpu.v, rm, VEC_BYTES_B);
      const signed: boolean = u === 0;
      const wideA: boolean = opcode === 1;
      const srcElemBytes: number = 1 << size;
      const nLanes: number = 8 / srcElemBytes;
      const baseLane: number = q === 1 ? nLanes : 0;
      if (size === 2) {
        for (let i = 0; i < nLanes; i++) {
          let aLo: number;
          let aHi: number;
          if (wideA) {
            aLo = readLane(VEC_BYTES_A, i * 2, 2);
            aHi = readLane(VEC_BYTES_A, i * 2 + 1, 2);
          } else {
            aLo = readLane(VEC_BYTES_A, baseLane + i, 2);
            aHi = signed && (aLo & 0x80000000) !== 0 ? 0xffffffff : 0;
          }
          const bLo: number = readLane(VEC_BYTES_B, baseLane + i, 2);
          const bHi: number = signed && (bLo & 0x80000000) !== 0 ? 0xffffffff : 0;
          i64Add(aLo, aHi, bLo, bHi);
          writeLane(VEC_BYTES_R, i * 2, 2, I64_OUT[0] as number);
          writeLane(VEC_BYTES_R, i * 2 + 1, 2, I64_OUT[1] as number);
        }
      } else {
        const dstSize: number = size + 1;
        for (let i = 0; i < nLanes; i++) {
          const va: number = wideA
            ? readLane(VEC_BYTES_A, i, dstSize)
            : signed
              ? signExtLane(readLane(VEC_BYTES_A, baseLane + i, size), size)
              : readLane(VEC_BYTES_A, baseLane + i, size);
          const rawB: number = readLane(VEC_BYTES_B, baseLane + i, size);
          const vb: number = signed ? signExtLane(rawB, size) : rawB;
          writeLane(VEC_BYTES_R, i, dstSize, (va + vb) >>> 0);
        }
      }
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, 1);
      return STEP_OK;
    }
    if ((opcode === 8 || opcode === 10 || opcode === 12) && size <= 2) {
      readVecBytes(cpu.v, rn, VEC_BYTES_A);
      readVecBytes(cpu.v, rm, VEC_BYTES_B);
      const isAdd: boolean = opcode === 8;
      const isSub: boolean = opcode === 10;
      if (isAdd || isSub) readVecBytes(cpu.v, rd, VEC_BYTES_R);
      const signed: boolean = u === 0;
      const srcElemBytes: number = 1 << size;
      const nLanes: number = 8 / srcElemBytes;
      const baseLane: number = q === 1 ? nLanes : 0;
      if (size === 2) {
        for (let i = 0; i < nLanes; i++) {
          const aLo: number = readLane(VEC_BYTES_A, baseLane + i, 2);
          const aHi: number = signed && (aLo & 0x80000000) !== 0 ? 0xffffffff : 0;
          const bLo: number = readLane(VEC_BYTES_B, baseLane + i, 2);
          const bHi: number = signed && (bLo & 0x80000000) !== 0 ? 0xffffffff : 0;
          i64Mul(aLo, aHi, bLo, bHi);
          let rLo: number = I64_OUT[0] as number;
          let rHi: number = I64_OUT[1] as number;
          if (isAdd || isSub) {
            const accLo: number = readLane(VEC_BYTES_R, i * 2, 2);
            const accHi: number = readLane(VEC_BYTES_R, i * 2 + 1, 2);
            if (isAdd) i64Add(accLo, accHi, rLo, rHi);
            else i64Sub(accLo, accHi, rLo, rHi);
            rLo = I64_OUT[0] as number;
            rHi = I64_OUT[1] as number;
          }
          writeLane(VEC_BYTES_R, i * 2, 2, rLo);
          writeLane(VEC_BYTES_R, i * 2 + 1, 2, rHi);
        }
      } else {
        const dstSize: number = size + 1;
        for (let i = 0; i < nLanes; i++) {
          const rawA: number = readLane(VEC_BYTES_A, baseLane + i, size);
          const rawB: number = readLane(VEC_BYTES_B, baseLane + i, size);
          const va: number = signed ? signExtLane(rawA, size) : rawA;
          const vb: number = signed ? signExtLane(rawB, size) : rawB;
          let res: number = Math.imul(va, vb) >>> 0;
          if (isAdd || isSub) {
            const acc: number = readLane(VEC_BYTES_R, i, dstSize);
            res = isAdd ? ((acc + res) >>> 0) : ((acc - res) >>> 0);
          }
          writeLane(VEC_BYTES_R, i, dstSize, res);
        }
      }
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, 1);
      return STEP_OK;
    }
    return ill(cpu);
  }

  // ARMv8.2-A DotProd vector (`sdot`/`udot`): [31]=0, [28:24]=01110, [23:22]=10, [21]=0, [15:10]=100101
  if (((word & 0x9fe0fc00) >>> 0) === 0x0e809400) {
    readVecBytes(cpu.v, rn, VEC_BYTES_A);
    readVecBytes(cpu.v, rm, VEC_BYTES_B);
    readVecBytes(cpu.v, rd, VEC_BYTES_R);
    const lanes: number = q !== 0 ? 4 : 2;
    const signed: boolean = u === 0;
    for (let i = 0; i < lanes; i++) {
      let sum: number = readLane(VEC_BYTES_R, i, 2);
      for (let k = 0; k < 4; k++) {
        const rawA: number = VEC_BYTES_A[i * 4 + k] as number;
        const rawB: number = VEC_BYTES_B[i * 4 + k] as number;
        const va: number = signed ? ((rawA << 24) >> 24) : rawA;
        const vb: number = signed ? ((rawB << 24) >> 24) : rawB;
        sum = (sum + Math.imul(va, vb)) >>> 0;
      }
      writeLane(VEC_BYTES_R, i, 2, sum);
    }
    writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
    return STEP_OK;
  }

  // NEON three same: [28:24]=01110, [21]=1, [10]=1
  if (((word & 0x9f200400) >>> 0) === 0x0e200400) {
    const opcode: number = (word >>> 11) & 0x1f;
    const wCount: number = q !== 0 ? 4 : 2;

    // Bitwise ops (opcode === 0x03): AND, BIC, ORR, ORN, EOR, BSL, BIT, BIF
    if (opcode === 0x03) {
      for (let w = 0; w < wCount; w++) {
        const a: number = cpu.v[rn * 4 + w] as number;
        const b: number = cpu.v[rm * 4 + w] as number;
        const d: number = cpu.v[rd * 4 + w] as number;
        let r: number;
        if (u === 0 && size === 0) r = (a & b) >>> 0; // AND
        else if (u === 0 && size === 1) r = (a & ~b) >>> 0; // BIC
        else if (u === 0 && size === 2) r = (a | b) >>> 0; // ORR / MOV
        else if (u === 0 && size === 3) r = (a | ~b) >>> 0; // ORN
        else if (u === 1 && size === 0) r = (a ^ b) >>> 0; // EOR
        else if (u === 1 && size === 1) r = ((a & d) | (b & ~d)) >>> 0; // BSL
        else if (u === 1 && size === 2) r = ((a & b) | (d & ~b)) >>> 0; // BIT
        else r = ((a & ~b) | (d & b)) >>> 0; // BIF
        cpu.v[rd * 4 + w] = r;
      }
      if (q === 0) { cpu.v[rd * 4 + 2] = 0; cpu.v[rd * 4 + 3] = 0; }
      return STEP_OK;
    }

    // Integer ADDP (u=0,op=0x17)
    if (opcode === 0x17 && u === 0) {
      if (size === 3) {
        if (q === 0) return ill(cpu);
        i64Add(cpu.v[rn * 4] as number, cpu.v[rn * 4 + 1] as number, cpu.v[rn * 4 + 2] as number, cpu.v[rn * 4 + 3] as number);
        const lo0 = I64_OUT[0] as number;
        const hi0 = I64_OUT[1] as number;
        i64Add(cpu.v[rm * 4] as number, cpu.v[rm * 4 + 1] as number, cpu.v[rm * 4 + 2] as number, cpu.v[rm * 4 + 3] as number);
        cpu.v[rd * 4] = lo0;
        cpu.v[rd * 4 + 1] = hi0;
        cpu.v[rd * 4 + 2] = I64_OUT[0] as number;
        cpu.v[rd * 4 + 3] = I64_OUT[1] as number;
        return STEP_OK;
      }
      readVecBytes(cpu.v, rn, VEC_BYTES_A);
      readVecBytes(cpu.v, rm, VEC_BYTES_B);
      const lanes: number = totalBytes >>> size;
      const half: number = lanes >>> 1;
      for (let i = 0; i < half; i++) {
        const a0: number = readLane(VEC_BYTES_A, i * 2, size);
        const a1: number = readLane(VEC_BYTES_A, i * 2 + 1, size);
        writeLane(VEC_BYTES_R, i, size, (a0 + a1) >>> 0);
        const b0: number = readLane(VEC_BYTES_B, i * 2, size);
        const b1: number = readLane(VEC_BYTES_B, i * 2 + 1, size);
        writeLane(VEC_BYTES_R, half + i, size, (b0 + b1) >>> 0);
      }
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
      return STEP_OK;
    }

    // Saturating add/sub: SQADD (u=0,op=1), UQADD (u=1,op=1), SQSUB (u=0,op=5), UQSUB (u=1,op=5)
    if ((opcode === 0x01 || opcode === 0x05) && size <= 2) {
      readVecBytes(cpu.v, rn, VEC_BYTES_A);
      readVecBytes(cpu.v, rm, VEC_BYTES_B);
      const lanes: number = totalBytes >>> size;
      const isSub: boolean = opcode === 0x05;
      const uMax: number = size === 0 ? 0xff : size === 1 ? 0xffff : 0xffffffff;
      const sMax: number = size === 0 ? 127 : size === 1 ? 32767 : 2147483647;
      const sMin: number = size === 0 ? -128 : size === 1 ? -32768 : -2147483648;
      for (let i = 0; i < lanes; i++) {
        const a: number = readLane(VEC_BYTES_A, i, size);
        const b: number = readLane(VEC_BYTES_B, i, size);
        let res: number;
        if (u === 1) {
          const sum = isSub ? a - b : a + b;
          res = sum < 0 ? 0 : sum > uMax ? uMax : sum;
        } else {
          const sum = isSub ? signExtLane(a, size) - signExtLane(b, size) : signExtLane(a, size) + signExtLane(b, size);
          const clamped = sum < sMin ? sMin : sum > sMax ? sMax : sum;
          res = clamped >>> 0;
        }
        writeLane(VEC_BYTES_R, i, size, res);
      }
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
      return STEP_OK;
    }

    // Absolute difference: SABD (u=0,op=0x0e), UABD (u=1,op=0x0e)
    if (opcode === 0x0e && size <= 2) {
      readVecBytes(cpu.v, rn, VEC_BYTES_A);
      readVecBytes(cpu.v, rm, VEC_BYTES_B);
      const lanes: number = totalBytes >>> size;
      for (let i = 0; i < lanes; i++) {
        const a: number = readLane(VEC_BYTES_A, i, size);
        const b: number = readLane(VEC_BYTES_B, i, size);
        const diff = u === 1
          ? (a >= b ? a - b : b - a)
          : Math.abs(signExtLane(a, size) - signExtLane(b, size));
        writeLane(VEC_BYTES_R, i, size, diff >>> 0);
      }
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
      return STEP_OK;
    }

    // Integer ADD (u=0,op=0x10) / SUB (u=1,op=0x10)
    if (opcode === 0x10) {
      if (size === 3) {
        const dLanes: number = q !== 0 ? 2 : 1;
        for (let i = 0; i < dLanes; i++) {
          const aLo: number = cpu.v[rn * 4 + i * 2] as number;
          const aHi: number = cpu.v[rn * 4 + i * 2 + 1] as number;
          const bLo: number = cpu.v[rm * 4 + i * 2] as number;
          const bHi: number = cpu.v[rm * 4 + i * 2 + 1] as number;
          if (u === 0) i64Add(aLo, aHi, bLo, bHi);
          else i64Sub(aLo, aHi, bLo, bHi);
          cpu.v[rd * 4 + i * 2] = I64_OUT[0] as number;
          cpu.v[rd * 4 + i * 2 + 1] = I64_OUT[1] as number;
        }
        if (q === 0) { cpu.v[rd * 4 + 2] = 0; cpu.v[rd * 4 + 3] = 0; }
        return STEP_OK;
      }
      readVecBytes(cpu.v, rn, VEC_BYTES_A);
      readVecBytes(cpu.v, rm, VEC_BYTES_B);
      const lanes: number = totalBytes >>> size;
      for (let i = 0; i < lanes; i++) {
        const a: number = readLane(VEC_BYTES_A, i, size);
        const b: number = readLane(VEC_BYTES_B, i, size);
        writeLane(VEC_BYTES_R, i, size, u === 0 ? ((a + b) >>> 0) : ((a - b) >>> 0));
      }
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
      return STEP_OK;
    }

    // Integer MUL (u=0,op=0x13), MLA (u=0,op=0x12), MLS (u=1,op=0x12)
    if ((opcode === 0x13 && u === 0) || opcode === 0x12) {
      readVecBytes(cpu.v, rn, VEC_BYTES_A);
      readVecBytes(cpu.v, rm, VEC_BYTES_B);
      readVecBytes(cpu.v, rd, VEC_BYTES_R);
      const lanes: number = totalBytes >>> size;
      for (let i = 0; i < lanes; i++) {
        const prod: number = Math.imul(readLane(VEC_BYTES_A, i, size), readLane(VEC_BYTES_B, i, size)) >>> 0;
        let res: number = prod;
        if (opcode === 0x12) {
          const acc: number = readLane(VEC_BYTES_R, i, size);
          res = u === 0 ? ((acc + prod) >>> 0) : ((acc - prod) >>> 0);
        }
        writeLane(VEC_BYTES_R, i, size, res);
      }
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
      return STEP_OK;
    }

    // Integer comparisons: CMGT(u=0,op=6), CMHI(u=1,op=6), CMGE(u=0,op=7), CMHS(u=1,op=7), CMEQ(u=1,op=0x11), CMTST(u=0,op=0x11)
    if ((opcode === 6 || opcode === 7 || opcode === 0x11) && (size <= 2 || q === 1)) {
      if (size === 3) {
        for (let i = 0; i < 2; i++) {
          const aLo: number = cpu.v[rn * 4 + i * 2] as number;
          const aHi: number = cpu.v[rn * 4 + i * 2 + 1] as number;
          const bLo: number = cpu.v[rm * 4 + i * 2] as number;
          const bHi: number = cpu.v[rm * 4 + i * 2 + 1] as number;
          let cond: boolean = false;
          if (opcode === 0x11) {
            cond = u === 1 ? (aLo === bLo && aHi === bHi) : (((aLo & bLo) | (aHi & bHi)) !== 0);
          } else if (u === 1) {
            const gt = aHi !== bHi ? aHi > bHi : aLo > bLo;
            const eq = aHi === bHi && aLo === bLo;
            cond = opcode === 6 ? gt : (gt || eq);
          } else {
            const aS = aHi | 0;
            const bS = bHi | 0;
            const gt = aS !== bS ? aS > bS : aLo > bLo;
            const eq = aHi === bHi && aLo === bLo;
            cond = opcode === 6 ? gt : (gt || eq);
          }
          const mask: number = cond ? 0xffffffff : 0;
          cpu.v[rd * 4 + i * 2] = mask;
          cpu.v[rd * 4 + i * 2 + 1] = mask;
        }
        return STEP_OK;
      }
      readVecBytes(cpu.v, rn, VEC_BYTES_A);
      readVecBytes(cpu.v, rm, VEC_BYTES_B);
      const lanes: number = totalBytes >>> size;
      for (let i = 0; i < lanes; i++) {
        const a: number = readLane(VEC_BYTES_A, i, size);
        const b: number = readLane(VEC_BYTES_B, i, size);
        let cond: boolean = false;
        if (opcode === 6) cond = u === 0 ? (signExtLane(a, size) > signExtLane(b, size)) : (a > b);
        else if (opcode === 7) cond = u === 0 ? (signExtLane(a, size) >= signExtLane(b, size)) : (a >= b);
        else cond = u === 1 ? (a === b) : ((a & b) !== 0);
        writeLane(VEC_BYTES_R, i, size, cond ? 0xffffffff : 0);
      }
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
      return STEP_OK;
    }

    // Integer SMAX/UMAX (op=0x0c), SMIN/UMIN (op=0x0d)
    if ((opcode === 0x0c || opcode === 0x0d) && size <= 2) {
      readVecBytes(cpu.v, rn, VEC_BYTES_A);
      readVecBytes(cpu.v, rm, VEC_BYTES_B);
      const lanes: number = totalBytes >>> size;
      const isMin: boolean = opcode === 0x0d;
      for (let i = 0; i < lanes; i++) {
        const a: number = readLane(VEC_BYTES_A, i, size);
        const b: number = readLane(VEC_BYTES_B, i, size);
        let pickA: boolean;
        if (u === 1) pickA = isMin ? a <= b : a >= b;
        else {
          const sa: number = signExtLane(a, size);
          const sb: number = signExtLane(b, size);
          pickA = isMin ? sa <= sb : sa >= sb;
        }
        writeLane(VEC_BYTES_R, i, size, pickA ? a : b);
      }
      writeVecBytes(cpu.v, rd, VEC_BYTES_R, q);
      return STEP_OK;
    }

    // Vector FP (size bit 1 = 0 -> f32 when size&1=0, f64 when size&1=1)
    // FADD (u=0,sz=0/1,op=0x1a), FSUB (u=0,sz=2/3,op=0x1a), FMUL (u=1,sz=0/1,op=0x1b), FDIV (u=1,sz=0/1,op=0x1f),
    // FMAX (u=0,sz=0/1,op=0x1e), FMIN (u=0,sz=2/3,op=0x1e), FMLA (u=0,sz=0/1,op=0x19), FMLS (u=0,sz=2/3,op=0x19),
    // FCMEQ (u=0,sz=0/1,op=0x1c), FCMGE (u=1,sz=0/1,op=0x1c), FCMGT (u=1,sz=2/3,op=0x1c)
    if (opcode === 0x19 || opcode === 0x1a || opcode === 0x1b || opcode === 0x1c || opcode === 0x1e || opcode === 0x1f) {
      const isF64: boolean = (size & 1) !== 0;
      const hiBit: number = (size >>> 1) & 1;
      if (!isF64) {
        for (let i = 0; i < wCount; i++) {
          const a: number = f32In(cpu, cpu.v[rn * 4 + i] as number);
          const b: number = f32In(cpu, cpu.v[rm * 4 + i] as number);
          if (opcode === 0x1c) {
            let cond: boolean = false;
            if (u === 0 && hiBit === 0) cond = a === b;
            else if (u === 1 && hiBit === 0) cond = a >= b;
            else if (u === 1 && hiBit === 1) cond = a > b;
            cpu.v[rd * 4 + i] = cond ? 0xffffffff : 0;
            continue;
          }
          let r: number;
          if (opcode === 0x1a && u === 0 && hiBit === 0) r = a + b;
          else if (opcode === 0x1a && u === 0 && hiBit === 1) r = a - b;
          else if (opcode === 0x1b && u === 1 && hiBit === 0) r = a * b;
          else if (opcode === 0x1f && u === 1 && hiBit === 0) r = a / b;
          else if (opcode === 0x1e && u === 0 && hiBit === 0) r = Math.max(a, b);
          else if (opcode === 0x1e && u === 0 && hiBit === 1) r = Math.min(a, b);
          else if (opcode === 0x19 && u === 0 && hiBit === 0) r = fma32(a, b, f32In(cpu, cpu.v[rd * 4 + i] as number));
          else if (opcode === 0x19 && u === 0 && hiBit === 1) r = fma32(-a, b, f32In(cpu, cpu.v[rd * 4 + i] as number));
          else return ill(cpu);
          cpu.v[rd * 4 + i] = f32Out(cpu, r);
        }
        if (q === 0) { cpu.v[rd * 4 + 2] = 0; cpu.v[rd * 4 + 3] = 0; }
        return STEP_OK;
      }
      if (isF64 && q === 1) {
        for (let i = 0; i < 2; i++) {
          const a: number = f64In(cpu, cpu.v[rn * 4 + i * 2] as number, cpu.v[rn * 4 + i * 2 + 1] as number);
          const b: number = f64In(cpu, cpu.v[rm * 4 + i * 2] as number, cpu.v[rm * 4 + i * 2 + 1] as number);
          if (opcode === 0x1c) {
            let cond: boolean = false;
            if (u === 0 && hiBit === 0) cond = a === b;
            else if (u === 1 && hiBit === 0) cond = a >= b;
            else if (u === 1 && hiBit === 1) cond = a > b;
            cpu.v[rd * 4 + i * 2] = cond ? 0xffffffff : 0;
            cpu.v[rd * 4 + i * 2 + 1] = cond ? 0xffffffff : 0;
            continue;
          }
          let r: number;
          if (opcode === 0x1a && u === 0 && hiBit === 0) r = a + b;
          else if (opcode === 0x1a && u === 0 && hiBit === 1) r = a - b;
          else if (opcode === 0x1b && u === 1 && hiBit === 0) r = a * b;
          else if (opcode === 0x1f && u === 1 && hiBit === 0) r = a / b;
          else if (opcode === 0x1e && u === 0 && hiBit === 0) r = Math.max(a, b);
          else if (opcode === 0x1e && u === 0 && hiBit === 1) r = Math.min(a, b);
          else if (opcode === 0x19 && u === 0 && hiBit === 0) r = fma64(a, b, f64In(cpu, cpu.v[rd * 4 + i * 2] as number, cpu.v[rd * 4 + i * 2 + 1] as number));
          else if (opcode === 0x19 && u === 0 && hiBit === 1) r = fma64(-a, b, f64In(cpu, cpu.v[rd * 4 + i * 2] as number, cpu.v[rd * 4 + i * 2 + 1] as number));
          else return ill(cpu);
          f64Out(cpu, r);
          cpu.v[rd * 4 + i * 2] = F64_OUT[0] as number;
          cpu.v[rd * 4 + i * 2 + 1] = F64_OUT[1] as number;
        }
        return STEP_OK;
      }
    }
  }

  void op0;
  return ill(cpu);
}
