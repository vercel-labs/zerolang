/**
 * Regression tests for IEEE 754 single-rounding fused multiply-add in the
 * built-in AArch64 emulator (`fmadd`, `fmsub`, `fnmadd`, `fnmsub`, `fmla`, `fmls`).
 * Covers issue #1323.
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import { execSimdFp } from "../src/arm64/emu/simd.ts";
import { Arm64Cpu } from "../src/arm64/emu/state.ts";

const AB = new ArrayBuffer(8);
const U32 = new Uint32Array(AB);
const F32 = new Float32Array(AB);
const F64 = new Float64Array(AB);

function f64ToHex(val: number): string {
  F64[0] = val;
  return (
    "0x" +
    ((U32[1] ?? 0) >>> 0).toString(16).padStart(8, "0") +
    ((U32[0] ?? 0) >>> 0).toString(16).padStart(8, "0")
  );
}

function setD(cpu: Arm64Cpu, reg: number, lo: number, hi: number): void {
  const base = reg * 4;
  cpu.v[base] = lo >>> 0;
  cpu.v[base + 1] = hi >>> 0;
  cpu.v[base + 2] = 0;
  cpu.v[base + 3] = 0;
}

function setDNum(cpu: Arm64Cpu, reg: number, val: number): void {
  F64[0] = val;
  setD(cpu, reg, U32[0] ?? 0, U32[1] ?? 0);
}

function getDHex(cpu: Arm64Cpu, reg: number): string {
  const base = reg * 4;
  return (
    "0x" +
    ((cpu.v[base + 1] ?? 0) >>> 0).toString(16).padStart(8, "0") +
    ((cpu.v[base] ?? 0) >>> 0).toString(16).padStart(8, "0")
  );
}

function f32Bits(val: number): number {
  F32[0] = val;
  return (U32[0] ?? 0) >>> 0;
}

function bitLength(n: bigint): number {
  if (n === 0n) return 0;
  return n.toString(2).length;
}

/** Exact BigInt oracle for IEEE 754 round-to-nearest-even `a * b + c`. */
function oracleFma(a: number, b: number, c: number, isF32: boolean): string {
  if (Number.isNaN(a) || Number.isNaN(b) || Number.isNaN(c)) return "NaN";
  const unpack = (v: number): { sign: number; mant: bigint; exp: number; zero: boolean; inf: boolean } => {
    F64[0] = v;
    const lo = BigInt((U32[0] ?? 0) >>> 0);
    const hi = (U32[1] ?? 0) >>> 0;
    const sign = (hi >>> 31) & 1;
    const rawExp = (hi >>> 20) & 0x7ff;
    const frac = (BigInt(hi & 0x000fffff) << 32n) | lo;
    if (rawExp === 0x7ff) return { sign, mant: 0n, exp: 0, zero: false, inf: true };
    if (rawExp === 0 && frac === 0n) return { sign, mant: 0n, exp: 0, zero: true, inf: false };
    if (rawExp === 0) return { sign, mant: frac, exp: -1074, zero: false, inf: false };
    return { sign, mant: (1n << 52n) | frac, exp: rawExp - 1075, zero: false, inf: false };
  };
  const ua = unpack(a);
  const ub = unpack(b);
  const uc = unpack(c);
  const pSign = ua.sign ^ ub.sign;
  if ((ua.zero && ub.inf) || (ub.zero && ua.inf)) return "NaN";
  if (ua.inf || ub.inf) {
    if (uc.inf && uc.sign !== pSign) return "NaN";
    const r = pSign ? -Infinity : Infinity;
    return isF32 ? "0x" + f32Bits(r).toString(16).padStart(8, "0") : f64ToHex(r);
  }
  if (uc.inf) {
    return isF32 ? "0x" + f32Bits(c).toString(16).padStart(8, "0") : f64ToHex(c);
  }
  if (ua.zero || ub.zero) {
    const r = (pSign ? -0 : 0) + c;
    return isF32 ? "0x" + f32Bits(r).toString(16).padStart(8, "0") : f64ToHex(r);
  }
  const pMant = ua.mant * ub.mant;
  const pExp = ua.exp + ub.exp;
  const baseExp = uc.zero ? pExp : Math.min(pExp, uc.exp);
  const pVal = (pSign ? -1n : 1n) * (pMant << BigInt(pExp - baseExp));
  const cVal = uc.zero ? 0n : (uc.sign ? -1n : 1n) * (uc.mant << BigInt(uc.exp - baseExp));
  const sum = pVal + cVal;
  if (sum === 0n) {
    return isF32 ? "0x00000000" : "0x0000000000000000";
  }
  const rSign = sum < 0n ? 1 : 0;
  const mag = sum < 0n ? -sum : sum;
  const prec = isF32 ? 24 : 53;
  const minSubExp = isF32 ? -149 : -1074;
  const maxExp = isF32 ? 127 : 1023;
  const bias = isF32 ? 127 : 1023;
  const msb = bitLength(mag) - 1;
  const minShift = minSubExp - baseExp;
  const shift = Math.max(msb - (prec - 1), minShift);
  let sig: bigint;
  if (shift >= 0) {
    const sBig = BigInt(shift);
    sig = mag >> sBig;
    const rem = mag & ((1n << sBig) - 1n);
    const half = shift > 0 ? 1n << (sBig - 1n) : 0n;
    if (shift > 0 && (rem > half || (rem === half && (sig & 1n) === 1n))) {
      sig += 1n;
    }
  } else {
    sig = mag << BigInt(-shift);
  }
  if (isF32) {
    const signMask = rSign ? 0x80000000 : 0;
    if (sig === 0n) return "0x" + signMask.toString(16).padStart(8, "0");
    if (shift === minShift) {
      return "0x" + ((signMask | Number(sig & 0x00ffffffn)) >>> 0).toString(16).padStart(8, "0");
    }
    let exp = baseExp + shift + 23;
    if (sig === (1n << 24n)) {
      sig >>= 1n;
      exp += 1;
    }
    if (exp > maxExp) return "0x" + ((signMask | 0x7f800000) >>> 0).toString(16).padStart(8, "0");
    const bits = (signMask | ((exp + bias) << 23) | Number(sig & 0x007fffffn)) >>> 0;
    return "0x" + bits.toString(16).padStart(8, "0");
  }
  const signHi = rSign ? 0x80000000 : 0;
  if (sig === 0n) return "0x" + (signHi >>> 0).toString(16).padStart(8, "0") + "00000000";
  if (shift === minShift) {
    const lo = Number(sig & 0xffffffffn) >>> 0;
    const hi = (signHi | Number((sig >> 32n) & 0x001fffffn)) >>> 0;
    return "0x" + hi.toString(16).padStart(8, "0") + lo.toString(16).padStart(8, "0");
  }
  let exp = baseExp + shift + 52;
  if (sig === (1n << 53n)) {
    sig >>= 1n;
    exp += 1;
  }
  if (exp > maxExp) return "0x" + ((signHi | 0x7ff00000) >>> 0).toString(16).padStart(8, "0") + "00000000";
  const lo = Number(sig & 0xffffffffn) >>> 0;
  const hi = (signHi | ((exp + bias) << 20) | Number((sig >> 32n) & 0x000fffffn)) >>> 0;
  return "0x" + hi.toString(16).padStart(8, "0") + lo.toString(16).padStart(8, "0");
}

test("issue #1323: scalar fmadd rounds once and fnmadd preserves +0.0 on exact cancellation", () => {
  const cpu = new Arm64Cpu();
  // x = 1 + 2^-30 = 0x3ff0000000400000, c = -1.0
  setD(cpu, 1, 0x00400000, 0x3ff00000);
  setD(cpu, 2, 0x00400000, 0x3ff00000);
  setD(cpu, 3, 0x00000000, 0xbff00000);
  // fmadd d0, d1, d2, d3 -> 0x1f420c20
  execSimdFp(0x1f420c20, cpu);
  assert.equal(getDHex(cpu, 0), "0x3e20000000200000");

  // fnmadd d0, d1, d2, d3: -(1 * 1) - (-1) = +0.0 -> 0x0000000000000000
  setDNum(cpu, 1, 1.0);
  setDNum(cpu, 2, 1.0);
  setDNum(cpu, 3, -1.0);
  execSimdFp(0x1f620c20, cpu);
  assert.equal(getDHex(cpu, 0), "0x0000000000000000");
});

test("scalar fmadd/fmsub/fnmadd/fnmsub match BigInt IEEE 754 oracle on f64 edge cases and random inputs", () => {
  const cpu = new Arm64Cpu();
  const cases: Array<[number, number, number]> = [
    [1 + 2 ** -30, 1 + 2 ** -30, -1],
    [1 + 2 ** -52, 1 + 2 ** -52, -1],
    [1e300, 1e10, -1e308],
    [1e-300, 1e-20, 1e-320],
    [1e-300, 1e-30, -1e-320],
    [0, 1, -0],
    [-0, 1, -0],
    [-0, -0, -0],
    [0, -0, -0],
    [1, -1, 1],
    [1, 1, -1],
    [2 ** -1074, 0.5, 2 ** -1074],
    [Number.MAX_VALUE, 1.5, -Number.MAX_VALUE],
    [Number.MIN_VALUE, 1.0, 0.0],
    [Infinity, 1, -Infinity],
    [0, Infinity, 1],
    [1, Infinity, 5],
    [-1, Infinity, -5],
  ];
  // Deterministic LCG random doubles between -9 and 9.
  let seed = 0x12345678;
  const rand = (): number => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return ((seed / 0x100000000) * 18) - 9;
  };
  for (let i = 0; i < 400; i++) {
    cases.push([rand(), rand(), rand()]);
  }

  for (const [a, b, c] of cases) {
    setDNum(cpu, 1, a);
    setDNum(cpu, 2, b);
    setDNum(cpu, 3, c);

    // fmadd d0, d1, d2, d3
    execSimdFp(0x1f420c20, cpu);
    const expAdd = oracleFma(a, b, c, false);
    if (expAdd === "NaN") assert.ok(Number.isNaN(f64FromCpu(cpu, 0)));
    else assert.equal(getDHex(cpu, 0), expAdd, `fmadd(${a}, ${b}, ${c})`);

    // fmsub d0, d1, d2, d3
    execSimdFp(0x1f428c20, cpu);
    const expSub = oracleFma(-a, b, c, false);
    if (expSub === "NaN") assert.ok(Number.isNaN(f64FromCpu(cpu, 0)));
    else assert.equal(getDHex(cpu, 0), expSub, `fmsub(${a}, ${b}, ${c})`);

    // fnmadd d0, d1, d2, d3
    execSimdFp(0x1f620c20, cpu);
    const expNmadd = oracleFma(-a, b, -c, false);
    if (expNmadd === "NaN") assert.ok(Number.isNaN(f64FromCpu(cpu, 0)));
    else assert.equal(getDHex(cpu, 0), expNmadd, `fnmadd(${a}, ${b}, ${c})`);

    // fnmsub d0, d1, d2, d3
    execSimdFp(0x1f628c20, cpu);
    const expNmsub = oracleFma(a, b, -c, false);
    if (expNmsub === "NaN") assert.ok(Number.isNaN(f64FromCpu(cpu, 0)));
    else assert.equal(getDHex(cpu, 0), expNmsub, `fnmsub(${a}, ${b}, ${c})`);
  }
});

function f64FromCpu(cpu: Arm64Cpu, reg: number): number {
  U32[0] = (cpu.v[reg * 4] ?? 0) >>> 0;
  U32[1] = (cpu.v[reg * 4 + 1] ?? 0) >>> 0;
  return F64[0] ?? Number.NaN;
}

test("scalar f32 fmadd/fmsub/fnmadd/fnmsub and NEON fmla/fmls round once", () => {
  const cpu = new Arm64Cpu();
  // f32 case where double rounding would differ: x = 1 + 2^-12, x*x - 1 = 2^-11 + 2^-24 (exact in f32)
  // Better: x = 1 + 2^-13 = 1.0001220703125 -> x*x - 1 = 2^-12 + 2^-26
  const x = Math.fround(1 + 2 ** -13);
  const c = -1.0;

  // Scalar f32 fmadd s0, s1, s2, s3 -> 0x1f020c20
  cpu.v[4] = f32Bits(x);
  cpu.v[8] = f32Bits(x);
  cpu.v[12] = f32Bits(c);
  execSimdFp(0x1f020c20, cpu);
  assert.equal("0x" + ((cpu.v[0] ?? 0) >>> 0).toString(16).padStart(8, "0"), oracleFma(x, x, c, true));

  // NEON fmla v0.2d, v1.2d, v2.2d -> 0x4e62cc20
  setD(cpu, 0, 0x00000000, 0xbff00000);
  setD(cpu, 1, 0x00400000, 0x3ff00000);
  setD(cpu, 2, 0x00400000, 0x3ff00000);
  execSimdFp(0x4e62cc20, cpu);
  assert.equal(getDHex(cpu, 0), "0x3e20000000200000");

  // NEON fmls v0.2d, v1.2d, v2.2d -> 0x4ee2cc20 (1 - (1+2^-30)^2)
  setDNum(cpu, 0, 1.0);
  setD(cpu, 1, 0x00400000, 0x3ff00000);
  setD(cpu, 2, 0x00400000, 0x3ff00000);
  execSimdFp(0x4ee2cc20, cpu);
  assert.equal(getDHex(cpu, 0), oracleFma(-(1 + 2 ** -30), 1 + 2 ** -30, 1.0, false));
});

test("fmadd preserves noncanonical NaN sign and payload and quiets signaling NaN", () => {
  const cpu = new Arm64Cpu();
  // Negative quiet NaN with payload 0x12345
  setD(cpu, 1, 0x00012345, 0xfff80000);
  setDNum(cpu, 2, 1.0);
  setDNum(cpu, 3, 2.0);
  execSimdFp(0x1f420c20, cpu);
  assert.equal(getDHex(cpu, 0), "0xfff8000000012345");

  // Positive signaling NaN with payload 0x12345 must be quieted (bit 51 set).
  setD(cpu, 1, 0x00012345, 0x7ff00000);
  execSimdFp(0x1f420c20, cpu);
  assert.equal(getDHex(cpu, 0), "0x7ff8000000012345");
});
