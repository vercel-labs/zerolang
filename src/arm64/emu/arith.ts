/**
 * AArch64 32-bit and 64-bit arithmetic, flag computation, and bit manipulation helpers.
 *
 * Uses only unsigned 32-bit `(lo, hi)` pairs and typed arrays (no BigInt) so Node and
 * `scriptc --strict` compile to identical native operations.
 */
import { I64_OUT, i64Clz, i64DivS, i64DivU, i64Mul, i64Neg, i64Shl, i64ShrS, i64ShrU, i64ToDecimal, popcnt32 } from "../../wasm/interp/i64.ts";

/** NZCV flag bit masks in AArch64 PSTATE. */
export const FLAG_N: number = 0x80000000;
export const FLAG_Z: number = 0x40000000;
export const FLAG_C: number = 0x20000000;
export const FLAG_V: number = 0x10000000;

/** Scratch output for flag-setting and 64-bit operations: `[lo, hi, nzcv]`. */
export const ARITH_OUT: Uint32Array = new Uint32Array(3);

/** Formats an unsigned 64-bit `(lo, hi)` pair as `"0x%llx"` (lowercase, no leading zeros). */
export function formatHex64(lo: number, hi: number): string {
  const l: number = lo >>> 0;
  const h: number = hi >>> 0;
  if (h === 0) {
    return "0x" + l.toString(16);
  }
  return "0x" + h.toString(16) + l.toString(16).padStart(8, "0");
}

/** Formats a safe integer address as `"0x%llx"`. */
export function formatAddr(addr: number): string {
  const lo: number = addr >>> 0;
  const hi: number = Math.floor(addr / 4294967296) >>> 0;
  return formatHex64(lo, hi);
}

/** Converts `(lo, hi)` to a non-negative JS safe integer, or `-1` if above 53 bits. */
export function u64ToAddr(lo: number, hi: number): number {
  const h: number = hi >>> 0;
  if (h > 0x1fffff) return -1;
  return h * 4294967296 + (lo >>> 0);
}

/** Splits a safe integer into `(lo, hi)` in `ARITH_OUT[0..1]`. */
export function addrToU64(addr: number): void {
  if (addr >= 0) {
    ARITH_OUT[0] = addr >>> 0;
    ARITH_OUT[1] = Math.floor(addr / 4294967296) >>> 0;
  } else {
    const pos: number = -addr;
    const pLo: number = pos >>> 0;
    const pHi: number = Math.floor(pos / 4294967296) >>> 0;
    i64Neg(pLo, pHi);
    ARITH_OUT[0] = I64_OUT[0] as number;
    ARITH_OUT[1] = I64_OUT[1] as number;
  }
}

/** Evaluates an AArch64 4-bit condition code (`0..15`) against `nzcv`. */
export function evalCond(cond: number, nzcv: number): boolean {
  const n: boolean = (nzcv & FLAG_N) !== 0;
  const z: boolean = (nzcv & FLAG_Z) !== 0;
  const c: boolean = (nzcv & FLAG_C) !== 0;
  const v: boolean = (nzcv & FLAG_V) !== 0;
  let result: boolean;
  switch (cond & 0xe) {
    case 0x0: result = z; break;
    case 0x2: result = c; break;
    case 0x4: result = n; break;
    case 0x6: result = v; break;
    case 0x8: result = c && !z; break;
    case 0xa: result = n === v; break;
    case 0xc: result = !z && n === v; break;
    default: result = true; break;
  }
  if ((cond & 1) !== 0 && (cond & 0xe) !== 0xe) {
    return !result;
  }
  return result;
}

/** AArch64 `AddWithCarry` for 32-bit operands; writes `[resLo, 0, nzcv]` into `ARITH_OUT`. */
export function addWithCarry32(a: number, b: number, carryIn: number): void {
  const ua: number = a >>> 0;
  const ub: number = b >>> 0;
  const cin: number = carryIn !== 0 ? 1 : 0;
  const unsignedSum: number = ua + ub + cin;
  const res: number = unsignedSum >>> 0;
  const sa: number = ua | 0;
  const sb: number = ub | 0;
  const signedSum: number = sa + sb + cin;
  const carryOut: boolean = unsignedSum >= 0x100000000;
  const overflow: boolean = (res | 0) !== signedSum;
  let nzcv: number = 0;
  if ((res & 0x80000000) !== 0) nzcv |= FLAG_N;
  if (res === 0) nzcv |= FLAG_Z;
  if (carryOut) nzcv |= FLAG_C;
  if (overflow) nzcv |= FLAG_V;
  ARITH_OUT[0] = res;
  ARITH_OUT[1] = 0;
  ARITH_OUT[2] = nzcv >>> 0;
}

/** AArch64 `AddWithCarry` for 64-bit operands; writes `[resLo, resHi, nzcv]` into `ARITH_OUT`. */
export function addWithCarry64(
  aLo: number,
  aHi: number,
  bLo: number,
  bHi: number,
  carryIn: number,
): void {
  const al: number = aLo >>> 0;
  const ah: number = aHi >>> 0;
  const bl: number = bLo >>> 0;
  const bh: number = bHi >>> 0;
  const cin: number = carryIn !== 0 ? 1 : 0;
  const sumLo: number = al + bl + cin;
  const carryMid: number = sumLo >= 0x100000000 ? 1 : 0;
  const resLo: number = sumLo >>> 0;
  const sumHi: number = ah + bh + carryMid;
  const carryOut: boolean = sumHi >= 0x100000000;
  const resHi: number = sumHi >>> 0;
  const signA: number = ah & 0x80000000;
  const signB: number = bh & 0x80000000;
  const signR: number = resHi & 0x80000000;
  const overflow: boolean = signA === signB && signR !== signA;
  let nzcv: number = 0;
  if (signR !== 0) nzcv |= FLAG_N;
  if (resLo === 0 && resHi === 0) nzcv |= FLAG_Z;
  if (carryOut) nzcv |= FLAG_C;
  if (overflow) nzcv |= FLAG_V;
  ARITH_OUT[0] = resLo;
  ARITH_OUT[1] = resHi;
  ARITH_OUT[2] = nzcv >>> 0;
}

/** Computes NZCV for logical flag-setting ops (`ANDS`, `BICS`): N and Z set, C=0, V=0. */
export function logicalFlags(lo: number, hi: number, is64: boolean): number {
  let nzcv: number = 0;
  if (is64) {
    if ((hi & 0x80000000) !== 0) nzcv |= FLAG_N;
    if ((lo >>> 0) === 0 && (hi >>> 0) === 0) nzcv |= FLAG_Z;
  } else {
    if ((lo & 0x80000000) !== 0) nzcv |= FLAG_N;
    if ((lo >>> 0) === 0) nzcv |= FLAG_Z;
  }
  return nzcv >>> 0;
}

/** Sign-extends an integer of `bits` width (`<= 32`) into a JS signed 32-bit number. */
export function signExtend32(val: number, bits: number): number {
  const shift: number = 32 - bits;
  return (val << shift) >> shift;
}

/** Shifts a 32-bit value by `shiftType` (`0=LSL, 1=LSR, 2=ASR, 3=ROR`) and `amount & 31`. */
export function shift32(val: number, shiftType: number, amount: number): number {
  const v: number = val >>> 0;
  const s: number = amount & 31;
  if (s === 0) return v;
  if (shiftType === 0) return (v << s) >>> 0;
  if (shiftType === 1) return v >>> s;
  if (shiftType === 2) return ((v | 0) >> s) >>> 0;
  return ((v >>> s) | (v << (32 - s))) >>> 0;
}

/** Shifts a 64-bit value by `shiftType` (`0=LSL, 1=LSR, 2=ASR, 3=ROR`) and `amount & 63` into `ARITH_OUT`. */
export function shift64(lo: number, hi: number, shiftType: number, amount: number): void {
  const s: number = amount & 63;
  if (s === 0) {
    ARITH_OUT[0] = lo >>> 0;
    ARITH_OUT[1] = hi >>> 0;
    return;
  }
  if (shiftType === 0) {
    i64Shl(lo, hi, s);
    ARITH_OUT[0] = I64_OUT[0] as number;
    ARITH_OUT[1] = I64_OUT[1] as number;
    return;
  }
  if (shiftType === 1) {
    i64ShrU(lo, hi, s);
    ARITH_OUT[0] = I64_OUT[0] as number;
    ARITH_OUT[1] = I64_OUT[1] as number;
    return;
  }
  if (shiftType === 2) {
    i64ShrS(lo, hi, s);
    ARITH_OUT[0] = I64_OUT[0] as number;
    ARITH_OUT[1] = I64_OUT[1] as number;
    return;
  }
  // ROR 64
  if (s === 32) {
    ARITH_OUT[0] = hi >>> 0;
    ARITH_OUT[1] = lo >>> 0;
    return;
  }
  const l: number = lo >>> 0;
  const h: number = hi >>> 0;
  if (s < 32) {
    ARITH_OUT[0] = ((l >>> s) | (h << (32 - s))) >>> 0;
    ARITH_OUT[1] = ((h >>> s) | (l << (32 - s))) >>> 0;
  } else {
    const k: number = s - 32;
    ARITH_OUT[0] = ((h >>> k) | (l << (32 - k))) >>> 0;
    ARITH_OUT[1] = ((l >>> k) | (h << (32 - k))) >>> 0;
  }
}

/** Extends a register value according to AArch64 `option` (0..7) and shifts left by `imm3` (0..4) into `ARITH_OUT`. */
export function extendReg(lo: number, hi: number, option: number, shift: number, is64: boolean): void {
  let rLo: number = lo >>> 0;
  let rHi: number = hi >>> 0;
  switch (option & 7) {
    case 0: // UXTB
      rLo = rLo & 0xff;
      rHi = 0;
      break;
    case 1: // UXTH
      rLo = rLo & 0xffff;
      rHi = 0;
      break;
    case 2: // UXTW
      rHi = 0;
      break;
    case 3: // UXTX
      break;
    case 4: { // SXTB
      const s: number = (rLo << 24) >> 24;
      rLo = s >>> 0;
      rHi = s < 0 ? 0xffffffff : 0;
      break;
    }
    case 5: { // SXTH
      const s: number = (rLo << 16) >> 16;
      rLo = s >>> 0;
      rHi = s < 0 ? 0xffffffff : 0;
      break;
    }
    case 6: { // SXTW
      const s: number = rLo | 0;
      rLo = s >>> 0;
      rHi = s < 0 ? 0xffffffff : 0;
      break;
    }
    case 7: // SXTX
      break;
  }
  const s: number = shift & 7;
  if (s !== 0) {
    i64Shl(rLo, rHi, s);
    rLo = I64_OUT[0] as number;
    rHi = I64_OUT[1] as number;
  }
  if (!is64) {
    rHi = 0;
  }
  ARITH_OUT[0] = rLo >>> 0;
  ARITH_OUT[1] = rHi >>> 0;
}

/** Unsigned 64x64 -> high 64 bits (`UMULH`), written into `ARITH_OUT[0..1]`. */
export function umulh64(aLo: number, aHi: number, bLo: number, bHi: number): void {
  const a0: number = aLo & 0xffff;
  const a1: number = (aLo >>> 16) & 0xffff;
  const a2: number = aHi & 0xffff;
  const a3: number = (aHi >>> 16) & 0xffff;
  const b0: number = bLo & 0xffff;
  const b1: number = (bLo >>> 16) & 0xffff;
  const b2: number = bHi & 0xffff;
  const b3: number = (bHi >>> 16) & 0xffff;

  // Full 8-limb (16-bit) product p0..p7.
  const p = new Uint32Array(8);
  const aArr = [a0, a1, a2, a3];
  const bArr = [b0, b1, b2, b3];
  for (let i = 0; i < 4; i++) {
    let carry: number = 0;
    const ai: number = aArr[i] as number;
    for (let j = 0; j < 4; j++) {
      const idx: number = i + j;
      const sum: number = (p[idx] as number) + ai * (bArr[j] as number) + carry;
      p[idx] = sum & 0xffff;
      carry = sum >>> 16;
    }
    p[i + 4] = ((p[i + 4] as number) + carry) >>> 0;
  }
  ARITH_OUT[0] = ((p[4] as number) | ((p[5] as number) << 16)) >>> 0;
  ARITH_OUT[1] = ((p[6] as number) | ((p[7] as number) << 16)) >>> 0;
}

/** Signed 64x64 -> high 64 bits (`SMULH`), written into `ARITH_OUT[0..1]`. */
export function smulh64(aLo: number, aHi: number, bLo: number, bHi: number): void {
  umulh64(aLo, aHi, bLo, bHi);
  let hiLo: number = ARITH_OUT[0] as number;
  let hiHi: number = ARITH_OUT[1] as number;
  if ((aHi & 0x80000000) !== 0) {
    // Subtract b from high 64 bits.
    addWithCarry64(hiLo, hiHi, (~bLo) >>> 0, (~bHi) >>> 0, 1);
    hiLo = ARITH_OUT[0] as number;
    hiHi = ARITH_OUT[1] as number;
  }
  if ((bHi & 0x80000000) !== 0) {
    // Subtract a from high 64 bits.
    addWithCarry64(hiLo, hiHi, (~aLo) >>> 0, (~aHi) >>> 0, 1);
    hiLo = ARITH_OUT[0] as number;
    hiHi = ARITH_OUT[1] as number;
  }
  ARITH_OUT[0] = hiLo >>> 0;
  ARITH_OUT[1] = hiHi >>> 0;
}

/** AArch64 `UDIV` (returns 0 on divide-by-zero without trapping). */
export function arm64Udiv(aLo: number, aHi: number, bLo: number, bHi: number, is64: boolean): void {
  if (!is64) {
    const ua: number = aLo >>> 0;
    const ub: number = bLo >>> 0;
    ARITH_OUT[0] = ub === 0 ? 0 : Math.floor(ua / ub) >>> 0;
    ARITH_OUT[1] = 0;
    return;
  }
  if ((bLo >>> 0) === 0 && (bHi >>> 0) === 0) {
    ARITH_OUT[0] = 0;
    ARITH_OUT[1] = 0;
    return;
  }
  i64DivU(aLo, aHi, bLo, bHi);
  ARITH_OUT[0] = I64_OUT[0] as number;
  ARITH_OUT[1] = I64_OUT[1] as number;
}

/** AArch64 `SDIV` (returns 0 on divide-by-zero and INT_MIN on INT_MIN / -1 without trapping). */
export function arm64Sdiv(aLo: number, aHi: number, bLo: number, bHi: number, is64: boolean): void {
  if (!is64) {
    const sa: number = aLo | 0;
    const sb: number = bLo | 0;
    if (sb === 0) {
      ARITH_OUT[0] = 0;
      ARITH_OUT[1] = 0;
      return;
    }
    if (sa === -2147483648 && sb === -1) {
      ARITH_OUT[0] = 0x80000000;
      ARITH_OUT[1] = 0;
      return;
    }
    ARITH_OUT[0] = (Math.trunc(sa / sb) | 0) >>> 0;
    ARITH_OUT[1] = 0;
    return;
  }
  const bl: number = bLo >>> 0;
  const bh: number = bHi >>> 0;
  if (bl === 0 && bh === 0) {
    ARITH_OUT[0] = 0;
    ARITH_OUT[1] = 0;
    return;
  }
  if ((aLo >>> 0) === 0 && (aHi >>> 0) === 0x80000000 && bl === 0xffffffff && bh === 0xffffffff) {
    ARITH_OUT[0] = 0;
    ARITH_OUT[1] = 0x80000000;
    return;
  }
  i64DivS(aLo, aHi, bl, bh);
  ARITH_OUT[0] = I64_OUT[0] as number;
  ARITH_OUT[1] = I64_OUT[1] as number;
}

/** Reverses the bits in a 32-bit unsigned integer. */
export function rbit32(x: number): number {
  let v: number = x >>> 0;
  v = (((v & 0x55555555) << 1) | ((v >>> 1) & 0x55555555)) >>> 0;
  v = (((v & 0x33333333) << 2) | ((v >>> 2) & 0x33333333)) >>> 0;
  v = (((v & 0x0f0f0f0f) << 4) | ((v >>> 4) & 0x0f0f0f0f)) >>> 0;
  v = (((v & 0x00ff00ff) << 8) | ((v >>> 8) & 0x00ff00ff)) >>> 0;
  return ((v << 16) | (v >>> 16)) >>> 0;
}

/** Reverses bytes within each 16-bit halfword of a 32-bit word. */
export function rev16_32(x: number): number {
  const v: number = x >>> 0;
  return (((v & 0x00ff00ff) << 8) | ((v >>> 8) & 0x00ff00ff)) >>> 0;
}

/** Reverses the 4 bytes of a 32-bit word. */
export function rev32_32(x: number): number {
  const v: number = x >>> 0;
  return (((v & 0x000000ff) << 24) | ((v & 0x0000ff00) << 8) | ((v >>> 8) & 0x0000ff00) | ((v >>> 24) & 0x000000ff)) >>> 0;
}

/** Counts leading sign bits (excluding the sign bit itself) in a 32-bit word. */
export function cls32(x: number): number {
  const v: number = x >>> 0;
  const shifted: number = ((v << 1) ^ ((v | 0) >> 31)) >>> 0;
  const masked: number = ((v ^ (v << 1)) >>> 0);
  if (masked === 0) return 31;
  void shifted;
  return Math.clz32(masked);
}

/** Counts leading sign bits (excluding the sign bit itself) in a 64-bit value. */
export function cls64(lo: number, hi: number): number {
  const l: number = lo >>> 0;
  const h: number = hi >>> 0;
  const sign: number = (h & 0x80000000) !== 0 ? 0xffffffff : 0;
  const xh: number = (h ^ sign) >>> 0;
  const xl: number = (l ^ sign) >>> 0;
  const clz: number = i64Clz(xl, xh);
  return clz === 0 ? 0 : clz - 1;
}

/**
 * Decodes an AArch64 logical bitmask immediate `(N, immr, imms)` into `ARITH_OUT[0..1]`
 * (and `wmask`/`tmask` for bitfield ops). Returns false on reserved/invalid encodings.
 */
export function decodeBitmasks(
  nBit: number,
  imms: number,
  immr: number,
  is64: boolean,
  immediate: boolean,
  outWmask: Uint32Array,
  outTmask: Uint32Array,
): boolean {
  if (!is64 && nBit !== 0) return false;
  const combined: number = (nBit << 6) | ((~imms) & 0x3f);
  if (combined === 0) return false;
  const len: number = 31 - Math.clz32(combined);
  if (len < 1) return false;
  const levels: number = (1 << len) - 1;
  const s: number = imms & levels;
  if (immediate && s === levels) return false;
  const r: number = immr & levels;
  const diff: number = (s - r) & levels;
  const esize: number = 1 << len;
  const d: number = diff & levels;

  // Build esize-bit patterns for welem (s+1 ones rotated right by r) and telem (d+1 ones).
  let wLo: number = 0;
  let wHi: number = 0;
  let tLo: number = 0;
  let tHi: number = 0;

  if (esize === 64) {
    // s+1 ones in 64 bits
    const ones: number = s + 1;
    let baseLo: number;
    let baseHi: number;
    if (ones < 32) {
      baseLo = ((1 << ones) - 1) >>> 0;
      baseHi = 0;
    } else if (ones === 32) {
      baseLo = 0xffffffff;
      baseHi = 0;
    } else {
      baseLo = 0xffffffff;
      baseHi = ones === 64 ? 0xffffffff : (((1 << (ones - 32)) - 1) >>> 0);
    }
    shift64(baseLo, baseHi, 3, r);
    wLo = ARITH_OUT[0] as number;
    wHi = ARITH_OUT[1] as number;

    const tOnes: number = d + 1;
    if (tOnes < 32) {
      tLo = ((1 << tOnes) - 1) >>> 0;
      tHi = 0;
    } else if (tOnes === 32) {
      tLo = 0xffffffff;
      tHi = 0;
    } else {
      tLo = 0xffffffff;
      tHi = tOnes === 64 ? 0xffffffff : (((1 << (tOnes - 32)) - 1) >>> 0);
    }
  } else {
    const maskE: number = esize === 32 ? 0xffffffff : (((1 << esize) - 1) >>> 0);
    const wOnes: number = s + 1;
    const welem: number = wOnes === 32 ? 0xffffffff : (((1 << wOnes) - 1) >>> 0);
    const rot: number = r % esize;
    const wRot: number = rot === 0 ? welem : ((((welem >>> rot) | (welem << (esize - rot))) & maskE) >>> 0);
    const tOnes: number = d + 1;
    const telem: number = tOnes === 32 ? 0xffffffff : (((1 << tOnes) - 1) >>> 0);

    // Replicate esize-bit pattern across 32 bits, and across 64 bits if is64.
    let repW: number = 0;
    let repT: number = 0;
    for (let pos = 0; pos < 32; pos += esize) {
      repW = (repW | (wRot << pos)) >>> 0;
      repT = (repT | (telem << pos)) >>> 0;
    }
    wLo = repW;
    wHi = is64 ? repW : 0;
    tLo = repT;
    tHi = is64 ? repT : 0;
  }

  outWmask[0] = wLo >>> 0;
  outWmask[1] = wHi >>> 0;
  outTmask[0] = tLo >>> 0;
  outTmask[1] = tHi >>> 0;
  return true;
}

export { i64Mul, i64Clz, i64ToDecimal, popcnt32, I64_OUT };
