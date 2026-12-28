/**
 * Tests for IEEE-754 single-rounding FMA in the built-in AArch64 emulator (#1323):
 * scalar `fmadd`/`fmsub`/`fnmadd`/`fnmsub` (f32 & f64) and NEON `fmla`/`fmls` (.4S/.2D).
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import { runArm64LeafEmu } from "../src/arm64/emu/runner.ts";
import { F64_OUT, numToF32Bits, numToF64Bits } from "../src/wasm/interp/float.ts";

function u32le(words: readonly number[]): number[] {
  const out: number[] = [];
  for (const w of words) {
    const u = w >>> 0;
    out.push(u & 0xff, (u >>> 8) & 0xff, (u >>> 16) & 0xff, (u >>> 24) & 0xff);
  }
  return out;
}

function hexToBytes(hex: string): number[] {
  return hex
    .trim()
    .split(/\s+/)
    .map((h) => parseInt(h, 16));
}

function hex64(lo: number, hi: number): string {
  return "0x" + (hi >>> 0).toString(16).padStart(8, "0") + (lo >>> 0).toString(16).padStart(8, "0");
}

const EMU_LIMITS = {
  timeoutMs: 5000,
  cpuMs: 5000,
  rssBytes: 64 * 1024 * 1024,
  stdoutCap: 4096,
  stderrCap: 4096,
};

function runRaxHex(code: readonly number[]): string {
  return runF64Hex(code, [0]);
}

function runF64Hex(code: readonly number[], input?: readonly number[]): string {
  const res = runArm64LeafEmu({
    code: Uint8Array.from(code),
    stdin: Uint8Array.from(input ?? [0]),
    limits: EMU_LIMITS,
    trace: false,
    maxSteps: 1000,
    requireNamespaces: false,
    verified: false,
  });
  assert.equal(res.run !== null && res.run.ok && res.run.outcome === "returned", true, JSON.stringify(res));
  const v = BigInt.asUintN(64, BigInt(res.run!.resultDec));
  return "0x" + v.toString(16).padStart(16, "0");
}

function f64Hex(val: number): string {
  numToF64Bits(val);
  return hex64(F64_OUT[0] as number, F64_OUT[1] as number);
}

function f32Hex(val: number): string {
  const u = numToF32Bits(val) >>> 0;
  return "0x" + u.toString(16).padStart(16, "0");
}

// Encoding helpers for AArch64 scalar FP 3-source and NEON 3-same.
function scalarFma(ftype: 0 | 1, o1: 0 | 1, o0: 0 | 1, rm: number, ra: number, rn: number, rd: number): number {
  return (0x1f000000 | (ftype << 22) | (o1 << 21) | (rm << 16) | (o0 << 15) | (ra << 10) | (rn << 5) | rd) >>> 0;
}

function neonFma(q: 0 | 1, isF64: boolean, isSub: boolean, rm: number, rn: number, rd: number): number {
  const sz = (isSub ? 2 : 0) | (isF64 ? 1 : 0);
  // 0 Q 0 01110 sz 1 Rm 11001 1 Rn Rd (opcode = 0x19)
  return (0x0e20cc00 | (q << 30) | (sz << 22) | (rm << 16) | (rn << 5) | rd) >>> 0;
}

// Helper: load 64-bit immediate bytes from input buffer (x0 = ptr) via ldr d0/d1/d2, [x0, #off].
function ldrD(rt: number, immBytes: number): number {
  return (0xfd400000 | ((immBytes >>> 3) << 10) | (0 << 5) | rt) >>> 0;
}

function ldrS(rt: number, immBytes: number): number {
  return (0xbd400000 | ((immBytes >>> 2) << 10) | (0 << 5) | rt) >>> 0;
}

function ldrQ(rt: number, immBytes: number): number {
  return (0x3dc00000 | ((immBytes >>> 4) << 10) | (0 << 5) | rt) >>> 0;
}

function fmovXFromD(rd: number, rn: number): number {
  return (0x9e660000 | (rn << 5) | rd) >>> 0;
}

function fmovWFromS(rd: number, rn: number): number {
  return (0x1e260000 | (rn << 5) | rd) >>> 0;
}

function packF64s(vals: readonly number[]): number[] {
  const out: number[] = [];
  for (const v of vals) {
    numToF64Bits(v);
    out.push(...u32le([F64_OUT[0] as number, F64_OUT[1] as number]));
  }
  return out;
}

function packF32s(vals: readonly number[]): number[] {
  return u32le(vals.map((v) => numToF32Bits(v)));
}

test("exact reproduction of #1323 M3 Pro cases (fmadd x*x-1 and fnmadd zero sign)", () => {
  // # x = 1 + 2^-30; x * x - 1
  const case1 = hexToBytes("09 fe e7 d2 09 08 a0 f2 21 01 67 9e 03 10 7e 1e 20 0c 41 1f 00 00 66 9e c0 03 5f d6");
  assert.equal(runRaxHex(case1), "0x3e20000000200000");

  // # fnmadd: -(1 * 1) - (-1) = +0 (NOT -0)
  const case2 = hexToBytes("01 10 6e 1e 03 10 7e 1e 20 0c 61 1f 00 00 66 9e c0 03 5f d6");
  assert.equal(runRaxHex(case2), "0x0000000000000000");
});

test("scalar f64 fmadd/fmsub/fnmadd/fnmsub round once across cancellation, tails, overflow, ties, and signed zeros", () => {
  const runFma64 = (o1: 0 | 1, o0: 0 | 1, a: number, b: number, c: number): string => {
    const code = u32le([
      ldrD(1, 0),
      ldrD(2, 8),
      ldrD(3, 16),
      scalarFma(1, o1, o0, 2, 3, 1, 0),
      fmovXFromD(0, 0),
      0xd65f03c0, // ret
    ]);
    return runF64Hex(code, packF64s([a, b, c]));
  };

  // Cancellation: exact lower product bits preserved.
  const x = 1 + Math.pow(2, -30);
  assert.equal(runFma64(0, 0, x, x, -1), "0x3e20000000200000");
  assert.equal(runFma64(0, 1, x, x, 1), "0xbe20000000200000");

  // Intermediate overflow cancelled by finite addend (1e308 * 2 + (-1e308) == 1e308, NOT Inf).
  assert.equal(runFma64(0, 0, 1e308, 2, -1e308), f64Hex(1e308));
  assert.equal(runFma64(0, 0, 1e308, 2, -1.5e308), f64Hex(0.5e308));

  // Non-overlapping tails & exact halfway boundary at 2^100 - 2^46.
  const p100 = Math.pow(2, 100);
  assert.equal(runFma64(0, 0, p100, 1, Math.pow(2, -100)), f64Hex(p100));
  assert.equal(runFma64(0, 0, p100, 1, -Math.pow(2, -100)), f64Hex(p100));
  // Exact halfway tie in binade 99: 2^100 - 2^46 rounds to EVEN (2^100).
  assert.equal(runFma64(0, 0, p100, 1, -Math.pow(2, 46)), f64Hex(p100));
  // Just below halfway: 2^100 - (2^46 + 2^0) rounds DOWN to 2^100 - 2^47.
  assert.equal(runFma64(0, 0, p100, 1, -(Math.pow(2, 46) + 1)), f64Hex(p100 - Math.pow(2, 47)));

  // Exact product rounding into subnormal range: 2^-1022 * (1 + 2^-52) * 2^-52 + 0.
  assert.equal(runFma64(0, 0, Math.pow(2, -1022), 1 + Math.pow(2, -52), -Math.pow(2, -1022)), "0x0000000000000001");

  // Carry out of the lowest normal binade (q === minQuantum === -1074):
  // (2^-1021 - 2^-1074) + (2^-1074 * 0.5) rounds UP (tie-to-even) to 2^-1021 (0x0020000000000000).
  const maxLowNorm = Math.pow(2, -1021) - Number.MIN_VALUE;
  assert.equal(runFma64(0, 0, Number.MIN_VALUE, 0.5, maxLowNorm), f64Hex(Math.pow(2, -1021)));
  assert.equal(runFma64(0, 0, Number.MIN_VALUE, 0.5, maxLowNorm), "0x0020000000000000");

  // Subnormal-to-smallest-normal promotion: (2^-1022 - 2^-1074) + 2^-1075 rounds UP to 2^-1022.
  const maxSub = Math.pow(2, -1022) - Number.MIN_VALUE;
  assert.equal(runFma64(0, 0, Number.MIN_VALUE, 0.5, maxSub), "0x0010000000000000");

  // Signed zero behavior across all 4 scalar instructions.
  assert.equal(runFma64(1, 0, 1, 1, -1), "0x0000000000000000"); // fnmadd: -(1*1)-(-1) = +0
  assert.equal(runFma64(1, 1, 1, 1, 1), "0x0000000000000000");  // fnmsub: (1*1)-1 = +0
  assert.equal(runFma64(0, 0, 0, 1, -0), "0x0000000000000000"); // fmadd: +0 + (-0) = +0
  assert.equal(runFma64(0, 0, -0, 1, -0), "0x8000000000000000");// fmadd: -0 + (-0) = -0
  assert.equal(runFma64(1, 0, 0, 1, 0), "0x8000000000000000");  // fnmadd: -(0*1)-0 = -0
});

test("scalar f32 fmadd/fmsub/fnmadd/fnmsub and NEON fmla/fmls (.4S/.2D) round once", () => {
  const runFma32 = (o1: 0 | 1, o0: 0 | 1, a: number, b: number, c: number): string => {
    const code = u32le([
      ldrS(1, 0),
      ldrS(2, 4),
      ldrS(3, 8),
      scalarFma(0, o1, o0, 2, 3, 1, 0),
      fmovWFromS(0, 0),
      0xd65f03c0,
    ]);
    return runF64Hex(code, packF32s([a, b, c]));
  };

  // f32 exact cancellation: (1 + 2^-15)^2 - 1 = 2^-14 + 2^-30.
  const x32 = Math.fround(1 + Math.pow(2, -15));
  assert.equal(runFma32(0, 0, x32, x32, -1), f32Hex(Math.fround(Math.pow(2, -14) + Math.pow(2, -30))));
  assert.equal(runFma32(1, 0, 1, 1, -1), "0x0000000000000000");

  // f32 intermediate overflow cancelled cleanly: 3e38 * 2 - 3e38 == 3e38 (exact f32).
  const big32 = Math.fround(3e38);
  assert.equal(runFma32(0, 0, big32, 2, -big32), f32Hex(big32));

  // f32 carry out of the lowest normal binade: (2^-125 - 2^-149) + 2^-150 -> 2^-125.
  const minSub32 = Math.pow(2, -149);
  const maxLowNorm32 = Math.fround(Math.pow(2, -125) - minSub32);
  assert.equal(runFma32(0, 0, minSub32, 0.5, maxLowNorm32), f32Hex(Math.pow(2, -125)));

  // NEON FMLA.2D / FMLS.2D
  const x = 1 + Math.pow(2, -30);
  const code2dAdd = u32le([
    ldrQ(0, 0),
    ldrQ(1, 16),
    ldrQ(2, 32),
    neonFma(1, true, false, 2, 1, 0),
    fmovXFromD(0, 0),
    0xd65f03c0,
  ]);
  assert.equal(runF64Hex(code2dAdd, packF64s([-1, 0, x, 0, x, 0])), "0x3e20000000200000");

  const code2dSub = u32le([
    ldrQ(0, 0),
    ldrQ(1, 16),
    ldrQ(2, 32),
    neonFma(1, true, true, 2, 1, 0),
    fmovXFromD(0, 0),
    0xd65f03c0,
  ]);
  assert.equal(runF64Hex(code2dSub, packF64s([1, 0, x, 0, x, 0])), "0xbe20000000200000");

  // NEON FMLA.4S
  const code4sAdd = u32le([
    ldrQ(0, 0),
    ldrQ(1, 16),
    ldrQ(2, 32),
    neonFma(1, false, false, 2, 1, 0),
    fmovWFromS(0, 0),
    0xd65f03c0,
  ]);
  assert.equal(
    runF64Hex(code4sAdd, packF32s([-1, 0, 0, 0, x32, 0, 0, 0, x32, 0, 0, 0])),
    f32Hex(Math.fround(Math.pow(2, -14) + Math.pow(2, -30))),
  );
});

// Exact BigInt IEEE-754 RNE reference oracle for fuzz verification.
function bigIntFma64Oracle(a: number, b: number, c: number): string {
  const unpack = (v: number): { s: number; m: bigint; e: number } => {
    numToF64Bits(v);
    const lo = BigInt((F64_OUT[0] as number) >>> 0);
    const hi = BigInt((F64_OUT[1] as number) >>> 0);
    const s = Number((hi >> 31n) & 1n);
    const rawE = Number((hi >> 20n) & 0x7ffn);
    const frac = ((hi & 0xfffffn) << 32n) | lo;
    if (rawE === 0) return { s, m: frac, e: -1074 };
    return { s, m: (1n << 52n) | frac, e: rawE - 1023 - 52 };
  };
  if (Number.isNaN(a) || Number.isNaN(b) || Number.isNaN(c)) return "0x7ff8000000000000";
  const ua = unpack(a);
  const ub = unpack(b);
  const uc = unpack(c);
  const pm = ua.m * ub.m;
  const pe = ua.e + ub.e;
  const ps = ua.s ^ ub.s;
  if (pm === 0n && uc.m === 0n) {
    return ps === uc.s && ps === 1 ? "0x8000000000000000" : "0x0000000000000000";
  }
  const pVal = ps ? -pm : pm;
  const cVal = uc.s ? -uc.m : uc.m;
  const base = Math.min(pm === 0n ? uc.e : pe, uc.m === 0n ? pe : uc.e);
  const sum =
    (pm === 0n ? 0n : pVal << BigInt(pe - base)) +
    (uc.m === 0n ? 0n : cVal << BigInt(uc.e - base));
  if (sum === 0n) return "0x0000000000000000";
  const resSign = sum < 0n ? 1n : 0n;
  let mag = sum < 0n ? -sum : sum;
  const bitLen = mag.toString(2).length;
  const msbExp = base + bitLen - 1;
  let q = Math.max(-1074, msbExp - 52);
  let shift = q - base;
  if (shift > 0) {
    const sh = BigInt(shift);
    const trunc = mag >> sh;
    const rem = mag & ((1n << sh) - 1n);
    const half = 1n << (sh - 1n);
    const roundUp = rem > half || (rem === half && (trunc & 1n) === 1n);
    mag = roundUp ? trunc + 1n : trunc;
    if (mag >= 1n << 53n) {
      mag >>= 1n;
      q += 1;
    }
  } else if (shift < 0) {
    mag <<= BigInt(-shift);
  }
  if (mag === 0n) return resSign === 1n ? "0x8000000000000000" : "0x0000000000000000";
  if (q + 52 > 1023) return resSign === 1n ? "0xfff0000000000000" : "0x7ff0000000000000";
  const isSub = q === -1074 && mag < 1n << 52n;
  const rawExp = isSub ? 0n : BigInt(q + 52 + 1023);
  const bits = (resSign << 63n) | (rawExp << 52n) | (mag & ((1n << 52n) - 1n));
  return "0x" + bits.toString(16).padStart(16, "0");
}

test("fmadd f64 matches exact BigInt IEEE-754 RNE oracle across 400 seeded inputs", () => {
  const code = u32le([
    ldrD(1, 0),
    ldrD(2, 8),
    ldrD(3, 16),
    scalarFma(1, 0, 0, 2, 3, 1, 0),
    fmovXFromD(0, 0),
    0xd65f03c0,
  ]);
  let seed = 0x1323cafe;
  const nextRand = (): number => {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    return seed / 4294967296;
  };
  const randVal = (): number => {
    const kind = Math.floor(nextRand() * 10);
    if (kind === 0) return (nextRand() - 0.5) * 18; // [-9, 9] like #1323
    if (kind === 1) return (nextRand() < 0.5 ? 1 : -1) * (1 + Math.pow(2, -Math.floor(nextRand() * 52)));
    if (kind === 2) return (nextRand() < 0.5 ? 1 : -1) * Math.pow(2, Math.floor(nextRand() * 120) - 60);
    if (kind === 3) return (nextRand() < 0.5 ? 1 : -1) * Number.MIN_VALUE * (1 + Math.floor(nextRand() * 16));
    if (kind === 4) return (nextRand() < 0.5 ? 1 : -1) * Math.pow(2, -1022) * (1 + nextRand());
    if (kind === 5) return (nextRand() < 0.5 ? 1 : -1) * (1 + nextRand() * 100) * Math.pow(2, 500);
    if (kind === 6) return nextRand() < 0.5 ? 0 : -0;
    return (nextRand() - 0.5) * 1000 * Math.pow(2, Math.floor(nextRand() * 40) - 20);
  };
  for (let i = 0; i < 400; i++) {
    const a = randVal();
    const b = randVal();
    const c = randVal();
    const got = runF64Hex(code, packF64s([a, b, c]));
    const want = bigIntFma64Oracle(a, b, c);
    assert.equal(got, want, `case ${i}: fmadd(${a}, ${b}, ${c})`);
  }
});
