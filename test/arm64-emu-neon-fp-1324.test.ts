/**
 * Regression tests for AArch64 NEON/FP instructions reported as SIGILL in #1324:
 *   - 2-reg misc `.2D`: ABS, NEG, CMGT/CMGE/CMEQ/CMLE/CMLT #0, FABS, FNEG, FSQRT, SCVTF, UCVTF
 *   - 2-reg misc FP cmp #0 (`.2S`, `.4S`, `.2D`): FCMGT, FCMGE, FCMEQ, FCMLE, FCMLT
 *   - 3-same `.2D` saturating add/sub: SQADD, UQADD, SQSUB, UQSUB
 *   - 3-same FP (`.4S`, `.2D`): FMAXNM, FMINNM, FABD, FACGE, FACGT, FMULX
 *   - Across-lanes (`.4S`): FMAXV, FMINV, FMAXNMV, FMINNMV
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import { execSimdFp } from "../src/arm64/emu/simd.ts";
import { Arm64Cpu, STEP_OK } from "../src/arm64/emu/state.ts";
import { decodeArm64Word } from "../src/verify/decode-arm64.ts";
import { f32BitsToNum, f64BitsToNum, F64_OUT, numToF32Bits, numToF64Bits } from "../src/wasm/interp/float.ts";

function u32Bytes(w: number): number[] {
  return [w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff];
}

function encTwoRegMisc(q: number, u: number, size: number, opcode: number, rn: number, rd: number): number {
  return (((q & 1) << 30) | ((u & 1) << 29) | 0x0e200800 | ((size & 3) << 22) | ((opcode & 0x1f) << 12) | ((rn & 31) << 5) | (rd & 31)) >>> 0;
}

function encThreeSame(q: number, u: number, size: number, rm: number, opcode: number, rn: number, rd: number): number {
  return (((q & 1) << 30) | ((u & 1) << 29) | 0x0e200400 | ((size & 3) << 22) | ((rm & 31) << 16) | ((opcode & 0x1f) << 11) | ((rn & 31) << 5) | (rd & 31)) >>> 0;
}

function encAcrossLanes(q: number, u: number, size: number, opcode: number, rn: number, rd: number): number {
  return (((q & 1) << 30) | ((u & 1) << 29) | 0x0e300800 | ((size & 3) << 22) | ((opcode & 0x1f) << 12) | ((rn & 31) << 5) | (rd & 31)) >>> 0;
}

function setD(cpu: Arm64Cpu, reg: number, lane: number, val: number): void {
  numToF64Bits(val);
  cpu.v[reg * 4 + lane * 2] = F64_OUT[0] as number;
  cpu.v[reg * 4 + lane * 2 + 1] = F64_OUT[1] as number;
}

function getD(cpu: Arm64Cpu, reg: number, lane: number): number {
  return f64BitsToNum(cpu.v[reg * 4 + lane * 2] as number, cpu.v[reg * 4 + lane * 2 + 1] as number);
}

function checkRun(cpu: Arm64Cpu, word: number, expectedName: string): void {
  const dec = decodeArm64Word(word, 0, u32Bytes(word));
  assert.equal("ok" in dec && dec.ok === false, false, `decode failed for 0x${word.toString(16)}`);
  if (!("ok" in dec)) {
    assert.equal(dec.opName, expectedName, `expected ${expectedName}, got ${dec.opName}`);
  }
  assert.equal(execSimdFp(word, cpu), STEP_OK, `execSimdFp failed for ${expectedName} (0x${word.toString(16)})`);
}

test("arm64-emu handles 2-reg misc .2D integer/FP, scvtf/ucvtf.2d, and FP cmp #0 (#1324)", () => {
  const cpu = new Arm64Cpu();

  // ABS.2D / NEG.2D
  cpu.v[0] = 0xfffffffb; cpu.v[1] = 0xffffffff; // -5
  cpu.v[2] = 0x00000000; cpu.v[3] = 0x80000000; // INT64_MIN
  checkRun(cpu, encTwoRegMisc(1, 0, 3, 0x0b, 0, 1), "abs");
  assert.equal(cpu.v[4], 5); assert.equal(cpu.v[5], 0);
  assert.equal(cpu.v[6], 0); assert.equal(cpu.v[7], 0x80000000); // wraps per ARMv8 spec

  checkRun(cpu, encTwoRegMisc(1, 1, 3, 0x0b, 0, 2), "neg");
  assert.equal(cpu.v[8], 5); assert.equal(cpu.v[9], 0);

  // CMGT/CMGE/CMEQ/CMLE/CMLT #0 (.2D)
  cpu.v[0] = 0xffffffff; cpu.v[1] = 0xffffffff; // -1
  cpu.v[2] = 0; cpu.v[3] = 0;                   // 0
  checkRun(cpu, encTwoRegMisc(1, 0, 3, 8, 0, 3), "cmgt");
  assert.equal(cpu.v[12], 0); assert.equal(cpu.v[14], 0);
  checkRun(cpu, encTwoRegMisc(1, 1, 3, 9, 0, 3), "cmle");
  assert.equal(cpu.v[12], 0xffffffff); assert.equal(cpu.v[14], 0xffffffff);
  checkRun(cpu, encTwoRegMisc(1, 0, 3, 10, 0, 3), "cmlt");
  assert.equal(cpu.v[12], 0xffffffff); assert.equal(cpu.v[14], 0);

  // FABS.2D / FNEG.2D / FSQRT.2D
  setD(cpu, 0, 0, -3.5);
  setD(cpu, 0, 1, 9.0);
  checkRun(cpu, encTwoRegMisc(1, 0, 3, 0x0f, 0, 4), "fabs");
  assert.equal(getD(cpu, 4, 0), 3.5);
  assert.equal(getD(cpu, 4, 1), 9.0);
  checkRun(cpu, encTwoRegMisc(1, 1, 3, 0x0f, 0, 5), "fneg");
  assert.equal(getD(cpu, 5, 0), 3.5);
  assert.equal(getD(cpu, 5, 1), -9.0);
  checkRun(cpu, encTwoRegMisc(1, 1, 3, 0x1f, 4, 6), "fsqrt");
  assert.equal(getD(cpu, 6, 1), 3.0);

  // SCVTF.2D / UCVTF.2D
  cpu.v[0] = 0xfffffff6; cpu.v[1] = 0xffffffff; // -10 / 2^64-10
  cpu.v[2] = 42; cpu.v[3] = 0;
  checkRun(cpu, encTwoRegMisc(1, 0, 1, 0x1d, 0, 7), "scvtf");
  assert.equal(getD(cpu, 7, 0), -10.0);
  assert.equal(getD(cpu, 7, 1), 42.0);
  checkRun(cpu, encTwoRegMisc(1, 1, 1, 0x1d, 0, 8), "ucvtf");
  assert.equal(getD(cpu, 8, 0), 18446744073709551606.0);
  assert.equal(getD(cpu, 8, 1), 42.0);

  // FCMLE / FCMLT / FCMEQ / FCMGE / FCMGT #0 (.2S, .4S, .2D)
  cpu.v[0] = numToF32Bits(-1.5);
  cpu.v[1] = numToF32Bits(0.0);
  cpu.v[2] = numToF32Bits(2.5);
  cpu.v[3] = numToF32Bits(Number.NaN);
  checkRun(cpu, encTwoRegMisc(1, 1, 2, 0x0d, 0, 9), "fcmle");
  assert.deepEqual([cpu.v[36], cpu.v[37], cpu.v[38], cpu.v[39]], [0xffffffff, 0xffffffff, 0, 0]);
  checkRun(cpu, encTwoRegMisc(0, 0, 2, 0x0e, 0, 10), "fcmlt");
  assert.deepEqual([cpu.v[40], cpu.v[41], cpu.v[42], cpu.v[43]], [0xffffffff, 0, 0, 0]);
  setD(cpu, 0, 0, 0.0);
  setD(cpu, 0, 1, -4.0);
  checkRun(cpu, encTwoRegMisc(1, 1, 3, 0x0d, 0, 11), "fcmle");
  assert.equal(cpu.v[44], 0xffffffff);
  assert.equal(cpu.v[46], 0xffffffff);
});

test("arm64-emu handles 3-same .2D saturating ops, FP fmaxnm/fminnm/fabd/facge/facgt/fmulx, and across-lanes (#1324)", () => {
  const cpu = new Arm64Cpu();

  // SQADD.2D / UQADD.2D / SQSUB.2D / UQSUB.2D
  cpu.v[0] = 0xffffffff; cpu.v[1] = 0x7fffffff; // INT64_MAX
  cpu.v[2] = 0x00000000; cpu.v[3] = 0x80000000; // INT64_MIN
  cpu.v[4] = 1; cpu.v[5] = 0;
  cpu.v[6] = 0xffffffff; cpu.v[7] = 0xffffffff; // -1 / UINT64_MAX
  checkRun(cpu, encThreeSame(1, 0, 3, 1, 0x01, 0, 2), "sqadd");
  assert.equal(cpu.v[8], 0xffffffff); assert.equal(cpu.v[9], 0x7fffffff);
  assert.equal(cpu.v[10], 0); assert.equal(cpu.v[11], 0x80000000);
  checkRun(cpu, encThreeSame(1, 1, 3, 1, 0x01, 0, 3), "uqadd");
  assert.equal(cpu.v[12], 0); assert.equal(cpu.v[13], 0x80000000);
  assert.equal(cpu.v[14], 0xffffffff); assert.equal(cpu.v[15], 0xffffffff);
  checkRun(cpu, encThreeSame(1, 0, 3, 1, 0x05, 0, 4), "sqsub");
  assert.equal(cpu.v[16], 0xfffffffe); assert.equal(cpu.v[17], 0x7fffffff);
  assert.equal(cpu.v[18], 1); assert.equal(cpu.v[19], 0x80000000);
  checkRun(cpu, encThreeSame(1, 1, 3, 1, 0x05, 0, 5), "uqsub");
  assert.equal(cpu.v[20], 0xfffffffe); assert.equal(cpu.v[21], 0x7fffffff);
  assert.equal(cpu.v[22], 0); assert.equal(cpu.v[23], 0);

  // FABD / FACGE / FACGT / FMAXNM / FMINNM / FMULX (.2D)
  setD(cpu, 0, 0, -5.0); setD(cpu, 0, 1, Number.NaN);
  setD(cpu, 1, 0, 3.0);  setD(cpu, 1, 1, 7.0);
  checkRun(cpu, encThreeSame(1, 1, 3, 1, 0x1a, 0, 6), "fabd");
  assert.equal(getD(cpu, 6, 0), 8.0);
  assert.ok(Number.isNaN(getD(cpu, 6, 1)));
  checkRun(cpu, encThreeSame(1, 1, 1, 1, 0x1d, 0, 7), "facge");
  assert.equal(cpu.v[28], 0xffffffff); assert.equal(cpu.v[30], 0);
  checkRun(cpu, encThreeSame(1, 1, 3, 1, 0x1d, 0, 8), "facgt");
  assert.equal(cpu.v[32], 0xffffffff); assert.equal(cpu.v[34], 0);
  checkRun(cpu, encThreeSame(1, 0, 1, 1, 0x18, 0, 9), "fmaxnm");
  assert.equal(getD(cpu, 9, 0), 3.0);
  assert.equal(getD(cpu, 9, 1), 7.0);
  checkRun(cpu, encThreeSame(1, 0, 3, 1, 0x18, 0, 10), "fminnm");
  assert.equal(getD(cpu, 10, 0), -5.0);
  assert.equal(getD(cpu, 10, 1), 7.0);

  // FMULX.2D: 0.0 * -Infinity === -2.0 per ARMv8 spec
  setD(cpu, 0, 0, 0.0);
  setD(cpu, 1, 0, -Infinity);
  setD(cpu, 0, 1, 2.5);
  setD(cpu, 1, 1, -4.0);
  checkRun(cpu, encThreeSame(1, 0, 1, 1, 0x1b, 0, 11), "fmulx");
  assert.equal(getD(cpu, 11, 0), -2.0);
  assert.equal(getD(cpu, 11, 1), -10.0);

  // Across lanes: FMAXV.4S, FMINV.4S, FMAXNMV.4S, FMINNMV.4S
  cpu.v[0] = numToF32Bits(-2.0);
  cpu.v[1] = numToF32Bits(5.5);
  cpu.v[2] = numToF32Bits(Number.NaN);
  cpu.v[3] = numToF32Bits(1.25);
  checkRun(cpu, encAcrossLanes(1, 1, 0, 0x0c, 0, 12), "fmaxnmv");
  assert.equal(f32BitsToNum(cpu.v[48] as number), 5.5);
  checkRun(cpu, encAcrossLanes(1, 1, 2, 0x0c, 0, 13), "fminnmv");
  assert.equal(f32BitsToNum(cpu.v[52] as number), -2.0);
  checkRun(cpu, encAcrossLanes(1, 1, 0, 0x0f, 0, 14), "fmaxv");
  assert.ok(Number.isNaN(f32BitsToNum(cpu.v[56] as number)));
  cpu.v[2] = numToF32Bits(-9.0);
  checkRun(cpu, encAcrossLanes(1, 1, 2, 0x0f, 0, 15), "fminv");
  assert.equal(f32BitsToNum(cpu.v[60] as number), -9.0);
});
