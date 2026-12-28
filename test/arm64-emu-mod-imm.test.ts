/**
 * Regression tests for NEON modified immediate encodings in the built-in
 * AArch64 emulator (`movi`/`mvni` 16-bit & MSL, `orr`/`bic` 16-bit & 32-bit).
 * Addresses the NEON modified immediate forms reported in issue #1324.
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import { execSimdFp } from "../src/arm64/emu/simd.ts";
import { Arm64Cpu, STEP_OK } from "../src/arm64/emu/state.ts";

function modImm(q: number, op: number, cmode: number, imm8: number, rd: number): number {
  const abc = (imm8 >>> 5) & 7;
  const defgh = imm8 & 0x1f;
  return (
    ((q & 1) << 30) |
    ((op & 1) << 29) |
    0x0f000400 |
    (abc << 16) |
    ((cmode & 0xf) << 12) |
    (defgh << 5) |
    (rd & 31)
  ) >>> 0;
}

test("issue #1324: movi v7.8h, #0x27 (0x4f0184e7) executes without SIGILL", () => {
  const cpu = new Arm64Cpu();
  const status = execSimdFp(0x4f0184e7, cpu);
  assert.equal(status, STEP_OK);
  assert.equal(cpu.v[7 * 4], 0x00270027);
  assert.equal(cpu.v[7 * 4 + 1], 0x00270027);
  assert.equal(cpu.v[7 * 4 + 2], 0x00270027);
  assert.equal(cpu.v[7 * 4 + 3], 0x00270027);
});

test("NEON modified immediate: movi/mvni 16-bit shifted (4H/8H, LSL #0 and #8)", () => {
  const cpu = new Arm64Cpu();
  // movi v0.4h, #0xab, lsl #8 -> clears upper 64 bits
  cpu.v[2] = 0xdeadbeef;
  cpu.v[3] = 0xcafebabe;
  assert.equal(execSimdFp(modImm(0, 0, 0xa, 0xab, 0), cpu), STEP_OK);
  assert.equal(cpu.v[0], 0xab00ab00);
  assert.equal(cpu.v[1], 0xab00ab00);
  assert.equal(cpu.v[2], 0);
  assert.equal(cpu.v[3], 0);

  // mvni v1.8h, #0x12, lsl #8 -> ~0x1200 = 0xedff
  assert.equal(execSimdFp(modImm(1, 1, 0xa, 0x12, 1), cpu), STEP_OK);
  assert.equal(cpu.v[4], 0xedffedff);
  assert.equal(cpu.v[5], 0xedffedff);
  assert.equal(cpu.v[6], 0xedffedff);
  assert.equal(cpu.v[7], 0xedffedff);

  // mvni v2.4h, #0x0f -> ~0x000f = 0xfff0
  assert.equal(execSimdFp(modImm(0, 1, 0x8, 0x0f, 2), cpu), STEP_OK);
  assert.equal(cpu.v[8], 0xfff0fff0);
  assert.equal(cpu.v[9], 0xfff0fff0);
  assert.equal(cpu.v[10], 0);
  assert.equal(cpu.v[11], 0);
});

test("NEON modified immediate: movi/mvni 32-bit MSL #8 and #16 (2S/4S)", () => {
  const cpu = new Arm64Cpu();
  // movi v0.2s, #0x34, msl #8 -> 0x000034ff
  assert.equal(execSimdFp(modImm(0, 0, 0xc, 0x34, 0), cpu), STEP_OK);
  assert.equal(cpu.v[0], 0x000034ff);
  assert.equal(cpu.v[1], 0x000034ff);
  assert.equal(cpu.v[2], 0);
  assert.equal(cpu.v[3], 0);

  // movi v1.4s, #0xab, msl #16 -> 0x00abffff
  assert.equal(execSimdFp(modImm(1, 0, 0xd, 0xab, 1), cpu), STEP_OK);
  assert.equal(cpu.v[4], 0x00abffff);
  assert.equal(cpu.v[7], 0x00abffff);

  // mvni v2.4s, #0x01, msl #16 -> ~0x0001ffff = 0xfffe0000
  assert.equal(execSimdFp(modImm(1, 1, 0xd, 0x01, 2), cpu), STEP_OK);
  assert.equal(cpu.v[8], 0xfffe0000);
  assert.equal(cpu.v[11], 0xfffe0000);

  // mvni v3.2s, #0x10, msl #8 -> ~0x000010ff = 0xffffef00
  assert.equal(execSimdFp(modImm(0, 1, 0xc, 0x10, 3), cpu), STEP_OK);
  assert.equal(cpu.v[12], 0xffffef00);
  assert.equal(cpu.v[13], 0xffffef00);
});

test("NEON modified immediate: orr/bic 16-bit (4H/8H) and 32-bit (2S/4S)", () => {
  const cpu = new Arm64Cpu();
  // Seed v0 with 0x11223344 in every 32-bit lane
  cpu.v[0] = 0x11223344;
  cpu.v[1] = 0x11223344;
  cpu.v[2] = 0x11223344;
  cpu.v[3] = 0x11223344;

  // orr v0.4s, #0x0f, lsl #16 -> 0x112f3344
  assert.equal(execSimdFp(modImm(1, 0, 0x5, 0x0f, 0), cpu), STEP_OK);
  assert.equal(cpu.v[0], 0x112f3344);
  assert.equal(cpu.v[3], 0x112f3344);

  // bic v0.2s, #0x33, lsl #0 -> 0x112f3300 (low 64 bits), clears high 64 bits
  assert.equal(execSimdFp(modImm(0, 1, 0x1, 0x33, 0), cpu), STEP_OK);
  assert.equal(cpu.v[0], 0x112f3344 & ~0x33);
  assert.equal(cpu.v[1], 0x112f3344 & ~0x33);
  assert.equal(cpu.v[2], 0);
  assert.equal(cpu.v[3], 0);

  // Seed v4 with 0x00ff00ff in 4 halfwords (low 64 bits) and high 64 bits
  cpu.v[16] = 0x00001010;
  cpu.v[17] = 0x00001010;
  cpu.v[18] = 0x00001010;
  cpu.v[19] = 0x00001010;

  // orr v4.8h, #0xaa, lsl #8 -> each 16-bit lane |= 0xaa00
  assert.equal(execSimdFp(modImm(1, 0, 0xb, 0xaa, 4), cpu), STEP_OK);
  assert.equal(cpu.v[16], 0xaa00ba10);
  assert.equal(cpu.v[19], 0xaa00ba10);

  // bic v4.4h, #0x10 -> each 16-bit lane &= ~0x0010, clears upper 64 bits
  assert.equal(execSimdFp(modImm(0, 1, 0x9, 0x10, 4), cpu), STEP_OK);
  assert.equal(cpu.v[16], 0xaa00ba00);
  assert.equal(cpu.v[17], 0xaa00ba00);
  assert.equal(cpu.v[18], 0);
  assert.equal(cpu.v[19], 0);
});
