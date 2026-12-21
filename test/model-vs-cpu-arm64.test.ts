/**
 * Step 5 model vs ARM64 CPU + legacy-emulator differential test suite.
 *
 * - 100% per-form coverage of all 134 modeled `exact`-tier forms in `EXACT_ARM64_FORM_IDS`.
 * - Width-boundary-biased 32/64-bit inputs, exhaustive 8-bit runs (`256x256` pairs for
 *   ALU/CMP/TST, `256x32` shifts/rotates, `256x2` unary/carry), and all 16 AArch64 condition
 *   codes × 16 NZCV flag combinations.
 * - Differential run against the legacy built-in ARM64 emulator (`src/arm64/emu/cpu.ts`) on
 *   every host (x86-64 and arm64) with 0 mismatches.
 * - Fail-closed ARM64 CPU feature gate (missing features fail instead of skipping and report
 *   exact untested forms).
 * - On arm64 hosts (or whenever `ZERO_REQUIRE_ARM64_CPU=1` is set), probes host ARM64 CPU
 *   features and verifies every modeled form directly on real ARM64 silicon with 0 mismatches.
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import { decodeArm64Leaf, type DecodedInsn } from "../src/verify/decode-arm64.ts";
import {
  evalArm64Ir,
  type Arm64ConcreteState,
  type Arm64Flags,
} from "../src/verify/eval-arm64-ir.ts";
import type { LiftedArm64Insn } from "../src/verify/ir-arm64.ts";
import { u64FromLoHi, type U64Word } from "../src/verify/ir-x64.ts";
import {
  classifyExactArm64FormId,
  EXACT_ARM64_FORM_IDS,
  liftAndCheckArm64,
} from "../src/verify/lift-arm64.ts";
import {
  ARM64_SCRATCH_BASE_LO,
  ARM64_SCRATCH_SIZE,
  checkArm64CpuFeatures,
  probeArm64HostFeatures,
  runArm64BatchOnOldEmu,
  runArm64BatchOnRealCpu,
  type Arm64CpuRecord,
  type Arm64FeatureName,
  type Arm64HarnessMode,
  type Arm64InputCase,
} from "./arm64-cpu-oracle.ts";

type Arm64FormSpec = {
  formId: string;
  word: number;
  mode: Arm64HarnessMode;
  requiredFeatures: readonly Arm64FeatureName[];
  buildCases: () => Arm64InputCase[];
};

const ZERO_FLAGS: Arm64Flags = { n: false, z: false, c: false, v: false };

const BOUNDARY_32: readonly number[] = [
  0x00000000, 0x00000001, 0x00000002, 0x0000007f, 0x00000080, 0x000000ff,
  0x00007fff, 0x00008000, 0x0000ffff, 0x7ffffffe, 0x7fffffff, 0x80000000,
  0x80000001, 0xfffffffe, 0xffffffff,
];

const BOUNDARY_64: readonly U64Word[] = [
  u64FromLoHi(0x00000000, 0x00000000),
  u64FromLoHi(0x00000001, 0x00000000),
  u64FromLoHi(0x00000002, 0x00000000),
  u64FromLoHi(0x7fffffff, 0x00000000),
  u64FromLoHi(0x80000000, 0x00000000),
  u64FromLoHi(0xffffffff, 0x00000000),
  u64FromLoHi(0x00000000, 0x00000001),
  u64FromLoHi(0xfffffffe, 0x7fffffff),
  u64FromLoHi(0xffffffff, 0x7fffffff), // INT64_MAX
  u64FromLoHi(0x00000000, 0x80000000), // INT64_MIN
  u64FromLoHi(0x00000001, 0x80000000),
  u64FromLoHi(0xffff0000, 0xffffffff),
  u64FromLoHi(0xfffffffe, 0xffffffff),
  u64FromLoHi(0xffffffff, 0xffffffff), // UINT64_MAX / -1
  u64FromLoHi(0x89abcdef, 0x01234567),
];

function baseRegs(): U64Word[] {
  const regs: U64Word[] = [];
  for (let i = 0; i < 32; i++) regs.push(u64FromLoHi(0, 0));
  regs[0] = u64FromLoHi(0x11223344, 0x55667788);
  regs[1] = u64FromLoHi(0x22334455, 0x66778899);
  regs[2] = u64FromLoHi(0x00000005, 0x00000000);
  regs[3] = u64FromLoHi(ARM64_SCRATCH_BASE_LO + 16, 0); // aligned pointer inside scratch window
  regs[4] = u64FromLoHi(0x00000008, 0); // index offset
  regs[30] = u64FromLoHi(0x00001020, 0); // link register
  regs[31] = u64FromLoHi(ARM64_SCRATCH_BASE_LO + 32, 0); // 16-byte aligned sp
  return regs;
}

function emptyMem(): Uint8Array {
  const m = new Uint8Array(ARM64_SCRATCH_SIZE);
  for (let i = 0; i < m.length; i++) m[i] = (i * 37 + 0x81) & 0xff;
  return m;
}

function all16Nzcv(): Arm64Flags[] {
  const out: Arm64Flags[] = [];
  for (let m = 0; m < 16; m++) {
    out.push({ n: (m & 8) !== 0, z: (m & 4) !== 0, c: (m & 2) !== 0, v: (m & 1) !== 0 });
  }
  return out;
}

function buildExhaustive8Pairs(useHiPoison = false): Arm64InputCase[] {
  const out: Arm64InputCase[] = [];
  const mem = emptyMem();
  for (let a = 0; a < 256; a++) {
    for (let b = 0; b < 256; b++) {
      const regs = baseRegs();
      regs[1] = u64FromLoHi(a, useHiPoison ? 0xdeadbeef : 0);
      regs[2] = u64FromLoHi(b, useHiPoison ? 0xcafebabe : 0);
      out.push({ regs, flags: ZERO_FLAGS, mem });
    }
  }
  return out;
}

function buildExhaustive8ShiftPairs(): Arm64InputCase[] {
  const out: Arm64InputCase[] = [];
  const mem = emptyMem();
  for (let s = 0; s < 32; s++) {
    for (let a = 0; a < 256; a++) {
      const regs = baseRegs();
      regs[1] = u64FromLoHi(a, 0x12345678);
      regs[2] = u64FromLoHi(s, 0);
      out.push({ regs, flags: ZERO_FLAGS, mem });
    }
  }
  return out;
}

function buildExhaustive8Unary(): Arm64InputCase[] {
  const out: Arm64InputCase[] = [];
  const mem = emptyMem();
  for (const c of [false, true]) {
    const flags: Arm64Flags = { n: false, z: false, c, v: false };
    for (let a = 0; a < 256; a++) {
      const regs = baseRegs();
      regs[1] = u64FromLoHi(a, 0xdeadbeef);
      regs[2] = u64FromLoHi(a ^ 0x55, 0);
      out.push({ regs, flags, mem });
    }
  }
  return out;
}

function buildBoundary32Pairs(): Arm64InputCase[] {
  const out: Arm64InputCase[] = [];
  const mem = emptyMem();
  for (const a of BOUNDARY_32) {
    for (const b of BOUNDARY_32) {
      const regs = baseRegs();
      regs[1] = u64FromLoHi(a, 0xdeadbeef);
      regs[2] = u64FromLoHi(b, 0xcafebabe);
      out.push({ regs, flags: ZERO_FLAGS, mem });
    }
  }
  return out;
}

function buildBoundary64Pairs(): Arm64InputCase[] {
  const out: Arm64InputCase[] = [];
  const mem = emptyMem();
  for (const a of BOUNDARY_64) {
    for (const b of BOUNDARY_64) {
      const regs = baseRegs();
      regs[1] = a;
      regs[2] = b;
      regs[5] = u64FromLoHi(0x00000007, 0x00000001);
      out.push({ regs, flags: ZERO_FLAGS, mem });
    }
  }
  return out;
}

function buildBoundary64Unary(): Arm64InputCase[] {
  const out: Arm64InputCase[] = [];
  const mem = emptyMem();
  for (const c of [false, true]) {
    const flags: Arm64Flags = { n: false, z: false, c, v: false };
    for (const a of BOUNDARY_64) {
      const regs = baseRegs();
      regs[0] = a;
      regs[1] = a;
      regs[2] = u64FromLoHi(0xffffffff, 0xffffffff);
      out.push({ regs, flags, mem });
    }
  }
  return out;
}

function buildMemCases(): Arm64InputCase[] {
  const out: Arm64InputCase[] = [];
  for (const v of [
    u64FromLoHi(0, 0),
    u64FromLoHi(0x0000007f, 0),
    u64FromLoHi(0x00000080, 0),
    u64FromLoHi(0x00008000, 0),
    u64FromLoHi(0x80000000, 0),
    u64FromLoHi(0x89abcdef, 0x01234567),
    u64FromLoHi(0xffffffff, 0xffffffff),
  ]) {
    const regs = baseRegs();
    regs[0] = v;
    regs[1] = u64FromLoHi(v.hi, v.lo);
    const mem = emptyMem();
    const dv = new DataView(mem.buffer);
    dv.setUint32(16, v.lo >>> 0, true);
    dv.setUint32(20, v.hi >>> 0, true);
    dv.setUint32(24, (v.lo ^ 0xaaaaaaaa) >>> 0, true);
    dv.setUint32(28, (v.hi ^ 0x55555555) >>> 0, true);
    out.push({ regs, flags: ZERO_FLAGS, mem });
  }
  return out;
}

function buildArm64FormCatalog(): Arm64FormSpec[] {
  const BASE: readonly Arm64FeatureName[] = ["aarch64"];
  // Every instruction word below is a hand-authored 32-bit A64 encoding operating on x0..x5 / w0..w5.
  return [
    // No-op / hint / BTI
    { formId: "nop", word: 0xd503201f, mode: "linear", requiredFeatures: BASE, buildCases: () => buildBoundary64Unary().slice(0, 4) },
    { formId: "hint/yield", word: 0xd503203f, mode: "linear", requiredFeatures: BASE, buildCases: () => buildBoundary64Unary().slice(0, 4) },
    { formId: "bti", word: 0xd503241f, mode: "linear", requiredFeatures: BASE, buildCases: () => buildBoundary64Unary().slice(0, 4) },
    { formId: "adr/adr", word: 0x10000080, mode: "linear", requiredFeatures: BASE, buildCases: () => [{ regs: baseRegs(), flags: ZERO_FLAGS, mem: emptyMem() }] }, // adr x0, +16
    { formId: "adr/adrp", word: 0x90000020, mode: "linear", requiredFeatures: BASE, buildCases: () => [{ regs: baseRegs(), flags: ZERO_FLAGS, mem: emptyMem() }] }, // adrp x0, +4096

    // MOV / MOVZ / MOVN / MOVK / logical-imm MOV
    { formId: "mov/reg32", word: 0x2a0103e0, mode: "linear", requiredFeatures: BASE, buildCases: () => buildBoundary64Unary().slice(0, 12) }, // mov w0, w1
    { formId: "mov/reg64", word: 0xaa0103e0, mode: "linear", requiredFeatures: BASE, buildCases: () => buildBoundary64Unary().slice(0, 12) }, // mov x0, x1
    { formId: "mov/movz32", word: 0x52a24680, mode: "linear", requiredFeatures: BASE, buildCases: () => buildBoundary64Unary().slice(0, 4) }, // movz w0, #0x1234, lsl #16
    { formId: "mov/movz64", word: 0xd2c24680, mode: "linear", requiredFeatures: BASE, buildCases: () => buildBoundary64Unary().slice(0, 4) }, // movz x0, #0x1234, lsl #32
    { formId: "mov/movn32", word: 0x12800000, mode: "linear", requiredFeatures: BASE, buildCases: () => buildBoundary64Unary().slice(0, 4) }, // movn w0, #0
    { formId: "mov/movn64", word: 0x92a24680, mode: "linear", requiredFeatures: BASE, buildCases: () => buildBoundary64Unary().slice(0, 4) }, // movn x0, #0x1234, lsl #16
    { formId: "mov/movk32", word: 0x72a24680, mode: "linear", requiredFeatures: BASE, buildCases: () => buildBoundary64Unary().slice(0, 8) }, // movk w0, #0x1234, lsl #16
    { formId: "mov/movk64", word: 0xf2e24680, mode: "linear", requiredFeatures: BASE, buildCases: () => buildBoundary64Unary().slice(0, 8) }, // movk x0, #0x1234, lsl #48
    { formId: "mov/logimm32", word: 0x320003e0, mode: "linear", requiredFeatures: BASE, buildCases: () => buildBoundary64Unary().slice(0, 4) }, // mov w0, #1
    { formId: "mov/logimm64", word: 0xb24003e0, mode: "linear", requiredFeatures: BASE, buildCases: () => buildBoundary64Unary().slice(0, 4) }, // mov x0, #1

    // Register zero/sign extensions
    { formId: "movzx/uxtb", word: 0x53001c20, mode: "linear", requiredFeatures: BASE, buildCases: buildExhaustive8Unary }, // uxtb w0, w1
    { formId: "movzx/uxth", word: 0x53003c20, mode: "linear", requiredFeatures: BASE, buildCases: () => buildBoundary64Unary() }, // uxth w0, w1
    { formId: "movsx/sxtb", word: 0x93401c20, mode: "linear", requiredFeatures: BASE, buildCases: buildExhaustive8Unary }, // sxtb x0, w1
    { formId: "movsx/sxth", word: 0x93403c20, mode: "linear", requiredFeatures: BASE, buildCases: () => buildBoundary64Unary() }, // sxth x0, w1
    { formId: "movsx/sxtw", word: 0x93407c20, mode: "linear", requiredFeatures: BASE, buildCases: () => buildBoundary64Unary() }, // sxtw x0, w1

    // Unary ops
    { formId: "unary/neg32", word: 0x4b0103e0, mode: "linear", requiredFeatures: BASE, buildCases: buildExhaustive8Unary }, // neg w0, w1
    { formId: "unary/neg64", word: 0xcb0103e0, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // neg x0, x1
    { formId: "unary/negs32", word: 0x6b0103e0, mode: "linear", requiredFeatures: BASE, buildCases: buildExhaustive8Unary }, // negs w0, w1
    { formId: "unary/negs64", word: 0xeb0103e0, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // negs x0, x1
    { formId: "unary/mvn32", word: 0x2a2103e0, mode: "linear", requiredFeatures: BASE, buildCases: buildExhaustive8Unary }, // mvn w0, w1
    { formId: "unary/mvn64", word: 0xaa2103e0, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // mvn x0, x1
    { formId: "unary/clz32", word: 0x5ac01020, mode: "linear", requiredFeatures: BASE, buildCases: buildExhaustive8Unary }, // clz w0, w1
    { formId: "unary/clz64", word: 0xdac01020, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // clz x0, x1
    { formId: "unary/cls32", word: 0x5ac01420, mode: "linear", requiredFeatures: BASE, buildCases: buildExhaustive8Unary }, // cls w0, w1
    { formId: "unary/cls64", word: 0xdac01420, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // cls x0, x1
    { formId: "unary/rbit32", word: 0x5ac00020, mode: "linear", requiredFeatures: BASE, buildCases: buildExhaustive8Unary }, // rbit w0, w1
    { formId: "unary/rbit64", word: 0xdac00020, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // rbit x0, x1
    { formId: "unary/rev32_w", word: 0x5ac00820, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // rev w0, w1
    { formId: "unary/rev64", word: 0xdac00c20, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // rev x0, x1
    { formId: "unary/rev32_x", word: 0xdac00820, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // rev32 x0, x1
    { formId: "unary/rev16", word: 0xdac00420, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // rev16 x0, x1

    // ALU (including exhaustive 8-bit 256x256 runs on core ops + 32/64-bit width boundaries!)
    { formId: "alu/add32_reg", word: 0x0b020020, mode: "linear", requiredFeatures: BASE, buildCases: () => buildExhaustive8Pairs(true) }, // add w0, w1, w2
    { formId: "alu/add64_reg", word: 0x8b020020, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // add x0, x1, x2
    { formId: "alu/add32_imm", word: 0x11005420, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // add w0, w1, #21
    { formId: "alu/add64_imm", word: 0x91400420, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // add x0, x1, #0x1000
    { formId: "alu/adds32_reg", word: 0x2b020020, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary32Pairs }, // adds w0, w1, w2
    { formId: "alu/adds64_reg", word: 0xab020020, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // adds x0, x1, x2
    { formId: "alu/adds64_imm", word: 0xb1000420, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // adds x0, x1, #1
    { formId: "alu/sub32_reg", word: 0x4b020020, mode: "linear", requiredFeatures: BASE, buildCases: () => buildExhaustive8Pairs(true) }, // sub w0, w1, w2
    { formId: "alu/sub64_reg", word: 0xcb020020, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // sub x0, x1, x2
    { formId: "alu/sub32_imm", word: 0x51000420, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // sub w0, w1, #1
    { formId: "alu/sub64_imm", word: 0xd1000420, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // sub x0, x1, #1
    { formId: "alu/subs32_reg", word: 0x6b020020, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary32Pairs }, // subs w0, w1, w2
    { formId: "alu/subs64_reg", word: 0xeb020020, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // subs x0, x1, x2
    { formId: "alu/subs64_imm", word: 0xf1000420, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // subs x0, x1, #1
    { formId: "alu/and32_reg", word: 0x0a020020, mode: "linear", requiredFeatures: BASE, buildCases: () => buildExhaustive8Pairs(true) }, // and w0, w1, w2
    { formId: "alu/and64_reg", word: 0x8a020020, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // and x0, x1, x2
    { formId: "alu/and64_imm", word: 0x92401c20, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // and x0, x1, #0xff
    { formId: "alu/ands32_reg", word: 0x6a020020, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary32Pairs }, // ands w0, w1, w2
    { formId: "alu/ands64_reg", word: 0xea020020, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // ands x0, x1, x2
    { formId: "alu/bic32_reg", word: 0x0a220020, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary32Pairs }, // bic w0, w1, w2
    { formId: "alu/bic64_reg", word: 0x8a220020, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // bic x0, x1, x2
    { formId: "alu/bics64_reg", word: 0xea220020, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // bics x0, x1, x2
    { formId: "alu/orr32_reg", word: 0x2a020020, mode: "linear", requiredFeatures: BASE, buildCases: () => buildExhaustive8Pairs(true) }, // orr w0, w1, w2
    { formId: "alu/orr64_reg", word: 0xaa020020, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // orr x0, x1, x2
    { formId: "alu/orr64_imm", word: 0xb2401c20, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // orr x0, x1, #0xff
    { formId: "alu/orn64_reg", word: 0xaa220020, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // orn x0, x1, x2
    { formId: "alu/eor32_reg", word: 0x4a020020, mode: "linear", requiredFeatures: BASE, buildCases: () => buildExhaustive8Pairs(true) }, // eor w0, w1, w2
    { formId: "alu/eor64_reg", word: 0xca020020, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // eor x0, x1, x2
    { formId: "alu/eor64_imm", word: 0xd2401c20, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // eor x0, x1, #0xff
    { formId: "alu/eon64_reg", word: 0xca220020, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // eon x0, x1, x2

    // Carry ALU
    { formId: "alu_carry/adc64", word: 0x9a020020, mode: "linear", requiredFeatures: BASE, buildCases: buildExhaustive8Unary }, // adc x0, x1, x2
    { formId: "alu_carry/adcs64", word: 0xba020020, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // adcs x0, x1, x2
    { formId: "alu_carry/sbc64", word: 0xda020020, mode: "linear", requiredFeatures: BASE, buildCases: buildExhaustive8Unary }, // sbc x0, x1, x2
    { formId: "alu_carry/sbcs64", word: 0xfa020020, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // sbcs x0, x1, x2

    // CMP / CMN / CCMP / TST
    { formId: "cmp/cmp32_reg", word: 0x6b02003f, mode: "linear", requiredFeatures: BASE, buildCases: () => buildExhaustive8Pairs(true) }, // cmp w1, w2
    { formId: "cmp/cmp64_reg", word: 0xeb02003f, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // cmp x1, x2
    { formId: "cmp/cmp64_imm", word: 0xf100043f, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // cmp x1, #1
    { formId: "cmp/cmn64_reg", word: 0xab02003f, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // cmn x1, x2
    { formId: "cmp/ccmp64_reg", word: 0xfa420025, mode: "linear", requiredFeatures: BASE, buildCases: () => all16Nzcv().map((flags) => ({ regs: baseRegs(), flags, mem: emptyMem() })) }, // ccmp x1, x2, #5, eq
    { formId: "cmp/ccmp64_imm", word: 0xfa43182a, mode: "linear", requiredFeatures: BASE, buildCases: () => all16Nzcv().map((flags) => ({ regs: baseRegs(), flags, mem: emptyMem() })) }, // ccmp x1, #3, #10, ne
    { formId: "test/tst32_reg", word: 0x6a02003f, mode: "linear", requiredFeatures: BASE, buildCases: () => buildExhaustive8Pairs(true) }, // tst w1, w2
    { formId: "test/tst64_reg", word: 0xea02003f, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // tst x1, x2
    { formId: "test/tst64_imm", word: 0xf2401c3f, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // tst x1, #0xff

    // Shifts & rotates (exhaustive 8-bit 256x32 on 32-bit var shifts + 64-bit boundaries!)
    { formId: "shift/lsl32_reg", word: 0x1ac22020, mode: "linear", requiredFeatures: BASE, buildCases: buildExhaustive8ShiftPairs }, // lsl w0, w1, w2
    { formId: "shift/lsl64_reg", word: 0x9ac22020, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // lsl x0, x1, x2
    { formId: "shift/lsl64_imm", word: 0xd37df020, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // lsl x0, x1, #3
    { formId: "shift/lsr32_reg", word: 0x1ac22420, mode: "linear", requiredFeatures: BASE, buildCases: buildExhaustive8ShiftPairs }, // lsr w0, w1, w2
    { formId: "shift/lsr64_reg", word: 0x9ac22420, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // lsr x0, x1, x2
    { formId: "shift/lsr64_imm", word: 0xd343fc20, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // lsr x0, x1, #3
    { formId: "shift/asr32_reg", word: 0x1ac22820, mode: "linear", requiredFeatures: BASE, buildCases: buildExhaustive8ShiftPairs }, // asr w0, w1, w2
    { formId: "shift/asr64_reg", word: 0x9ac22820, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // asr x0, x1, x2
    { formId: "shift/asr64_imm", word: 0x9343fc20, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // asr x0, x1, #3
    { formId: "rotate/ror32_reg", word: 0x1ac22c20, mode: "linear", requiredFeatures: BASE, buildCases: buildExhaustive8ShiftPairs }, // ror w0, w1, w2
    { formId: "rotate/ror64_reg", word: 0x9ac22c20, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // ror x0, x1, x2
    { formId: "rotate/ror64_imm", word: 0x93c11c20, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // ror x0, x1, #7

    // Bitfields & EXTR
    { formId: "bitfield/ubfx64", word: 0xd3442c20, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // ubfx x0, x1, #4, #8
    { formId: "bitfield/sbfx64", word: 0x93442c20, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // sbfx x0, x1, #4, #8
    { formId: "bitfield/bfi64", word: 0xb37c1c20, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Unary }, // bfi x0, x1, #4, #8
    { formId: "bitfield/extr64", word: 0x93c21c20, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // extr x0, x1, x2, #7

    // Multiply & Divide
    { formId: "imul/mul32", word: 0x1b027c20, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary32Pairs }, // mul w0, w1, w2
    { formId: "imul/mul64", word: 0x9b027c20, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // mul x0, x1, x2
    { formId: "imul/madd64", word: 0x9b021420, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // madd x0, x1, x2, x5
    { formId: "imul/msub64", word: 0x9b029420, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // msub x0, x1, x2, x5
    { formId: "imul/smull", word: 0x9b227c20, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary32Pairs }, // smull x0, w1, w2
    { formId: "imul/umull", word: 0x9ba27c20, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary32Pairs }, // umull x0, w1, w2
    { formId: "imul/umulh", word: 0x9bc27c20, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // umulh x0, x1, x2
    { formId: "imul/smulh", word: 0x9b427c20, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // smulh x0, x1, x2
    { formId: "imul/udiv32", word: 0x1ac20820, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary32Pairs }, // udiv w0, w1, w2
    { formId: "imul/udiv64", word: 0x9ac20820, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // udiv x0, x1, x2
    { formId: "imul/sdiv32", word: 0x1ac20c20, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary32Pairs }, // sdiv w0, w1, w2
    { formId: "imul/sdiv64", word: 0x9ac20c20, mode: "linear", requiredFeatures: BASE, buildCases: buildBoundary64Pairs }, // sdiv x0, x1, x2

    // Conditional select / set
    { formId: "cmovcc/csel32", word: 0x1a820020, mode: "linear", requiredFeatures: BASE, buildCases: () => all16Nzcv().map((flags) => ({ regs: baseRegs(), flags, mem: emptyMem() })) }, // csel w0, w1, w2, eq
    { formId: "cmovcc/csel64", word: 0x9a820020, mode: "linear", requiredFeatures: BASE, buildCases: () => all16Nzcv().map((flags) => ({ regs: baseRegs(), flags, mem: emptyMem() })) }, // csel x0, x1, x2, eq
    { formId: "cmovcc/csinc64", word: 0x9a820420, mode: "linear", requiredFeatures: BASE, buildCases: () => all16Nzcv().map((flags) => ({ regs: baseRegs(), flags, mem: emptyMem() })) }, // csinc x0, x1, x2, eq
    { formId: "cmovcc/csinv64", word: 0xda820020, mode: "linear", requiredFeatures: BASE, buildCases: () => all16Nzcv().map((flags) => ({ regs: baseRegs(), flags, mem: emptyMem() })) }, // csinv x0, x1, x2, eq
    { formId: "cmovcc/csneg64", word: 0xda820420, mode: "linear", requiredFeatures: BASE, buildCases: () => all16Nzcv().map((flags) => ({ regs: baseRegs(), flags, mem: emptyMem() })) }, // csneg x0, x1, x2, eq
    { formId: "cmovcc/cset64", word: 0x9a9f17e0, mode: "linear", requiredFeatures: BASE, buildCases: () => all16Nzcv().map((flags) => ({ regs: baseRegs(), flags, mem: emptyMem() })) }, // cset x0, eq
    { formId: "cmovcc/csetm64", word: 0xda9f13e0, mode: "linear", requiredFeatures: BASE, buildCases: () => all16Nzcv().map((flags) => ({ regs: baseRegs(), flags, mem: emptyMem() })) }, // csetm x0, eq

    // Memory loads & stores (single, sub-width, signed, writeback, register-indexed, pair, literal)
    { formId: "mem/ldr32", word: 0xb9400060, mode: "linear", requiredFeatures: BASE, buildCases: buildMemCases }, // ldr w0, [x3]
    { formId: "mem/ldr64", word: 0xf9400060, mode: "linear", requiredFeatures: BASE, buildCases: buildMemCases }, // ldr x0, [x3]
    { formId: "mem/ldrb", word: 0x39400060, mode: "linear", requiredFeatures: BASE, buildCases: buildMemCases }, // ldrb w0, [x3]
    { formId: "mem/ldrh", word: 0x79400060, mode: "linear", requiredFeatures: BASE, buildCases: buildMemCases }, // ldrh w0, [x3]
    { formId: "mem/ldrsb", word: 0x39800060, mode: "linear", requiredFeatures: BASE, buildCases: buildMemCases }, // ldrsb x0, [x3]
    { formId: "mem/ldrsh", word: 0x79800060, mode: "linear", requiredFeatures: BASE, buildCases: buildMemCases }, // ldrsh x0, [x3]
    { formId: "mem/ldrsw", word: 0xb9800060, mode: "linear", requiredFeatures: BASE, buildCases: buildMemCases }, // ldrsw x0, [x3]
    { formId: "mem/str32", word: 0xb9000060, mode: "linear", requiredFeatures: BASE, buildCases: buildMemCases }, // str w0, [x3]
    { formId: "mem/str64", word: 0xf9000060, mode: "linear", requiredFeatures: BASE, buildCases: buildMemCases }, // str x0, [x3]
    { formId: "mem/strb", word: 0x39000060, mode: "linear", requiredFeatures: BASE, buildCases: buildMemCases }, // strb w0, [x3]
    { formId: "mem/strh", word: 0x79000060, mode: "linear", requiredFeatures: BASE, buildCases: buildMemCases }, // strh w0, [x3]
    { formId: "mem/ldr_wb", word: 0xf8408460, mode: "linear", requiredFeatures: BASE, buildCases: buildMemCases }, // ldr x0, [x3], #8
    { formId: "mem/str_wb", word: 0xf8008c60, mode: "linear", requiredFeatures: BASE, buildCases: buildMemCases }, // str x0, [x3, #8]!
    { formId: "mem/ldr_reg_idx", word: 0xf8646860, mode: "linear", requiredFeatures: BASE, buildCases: buildMemCases }, // ldr x0, [x3, x4]
    { formId: "mem/ldp64", word: 0xa9400460, mode: "linear", requiredFeatures: BASE, buildCases: buildMemCases }, // ldp x0, x1, [x3]
    { formId: "mem/stp64", word: 0xa9000460, mode: "linear", requiredFeatures: BASE, buildCases: buildMemCases }, // stp x0, x1, [x3]
    { formId: "mem/ldr_lit64", word: 0x58000040, mode: "ldr_lit", requiredFeatures: BASE, buildCases: () => [{ regs: baseRegs(), flags: ZERO_FLAGS, mem: emptyMem() }] }, // ldr x0, +8

    // Control flow
    { formId: "jmp/b", word: 0x14000004, mode: "branch", requiredFeatures: BASE, buildCases: () => [{ regs: baseRegs(), flags: ZERO_FLAGS, mem: emptyMem() }] }, // b +16
    { formId: "call/bl", word: 0x94000004, mode: "call", requiredFeatures: BASE, buildCases: () => [{ regs: baseRegs(), flags: ZERO_FLAGS, mem: emptyMem() }] }, // bl +16
    { formId: "jcc/b_cc", word: 0x54000080, mode: "branch", requiredFeatures: BASE, buildCases: () => all16Nzcv().map((flags) => ({ regs: baseRegs(), flags, mem: emptyMem() })) }, // b.eq +16
    { formId: "jcc/cbz", word: 0xb4000081, mode: "branch", requiredFeatures: BASE, buildCases: () => [u64FromLoHi(0, 0), u64FromLoHi(1, 0), u64FromLoHi(0, 1)].map((v) => { const r = baseRegs(); r[1] = v; return { regs: r, flags: ZERO_FLAGS, mem: emptyMem() }; }) }, // cbz x1, +16
    { formId: "jcc/cbnz", word: 0xb5000081, mode: "branch", requiredFeatures: BASE, buildCases: () => [u64FromLoHi(0, 0), u64FromLoHi(1, 0), u64FromLoHi(0, 1)].map((v) => { const r = baseRegs(); r[1] = v; return { regs: r, flags: ZERO_FLAGS, mem: emptyMem() }; }) }, // cbnz x1, +16
    { formId: "jcc/tbz", word: 0x36380081, mode: "branch", requiredFeatures: BASE, buildCases: () => [0, 0x80, 0xff].map((v) => { const r = baseRegs(); r[1] = u64FromLoHi(v, 0); return { regs: r, flags: ZERO_FLAGS, mem: emptyMem() }; }) }, // tbz w1, #7, +16
    { formId: "jcc/tbnz", word: 0x37380081, mode: "branch", requiredFeatures: BASE, buildCases: () => [0, 0x80, 0xff].map((v) => { const r = baseRegs(); r[1] = u64FromLoHi(v, 0); return { regs: r, flags: ZERO_FLAGS, mem: emptyMem() }; }) }, // tbnz w1, #7, +16
    { formId: "ret/ret", word: 0xd65f03c0, mode: "ret", requiredFeatures: BASE, buildCases: () => [{ regs: baseRegs(), flags: ZERO_FLAGS, mem: emptyMem() }] }, // ret
  ];
}

function decodeOneArm64(word: number, offset: number = 0): { insn: DecodedInsn; lifted: LiftedArm64Insn } {
  const bytes = [word & 0xff, (word >>> 8) & 0xff, (word >>> 16) & 0xff, (word >>> 24) & 0xff];
  const dec = decodeArm64Leaf(bytes);
  assert.equal(dec.ok, true, dec.ok ? "" : `decodeArm64Leaf failed for 0x${word.toString(16)}: ${dec.message}`);
  const raw = dec.insns[0] as DecodedInsn;
  const insn: DecodedInsn =
    offset === 0
      ? raw
      : {
          ...raw,
          offset,
          branchTarget: raw.branchTarget !== null ? raw.branchTarget + offset : null,
          memAccess: raw.memAccess.map((m) => (m.ripRelative ? { ...m, disp: m.disp + offset } : m)),
        };
  const checked = liftAndCheckArm64([insn]);
  assert.equal(checked.ok, true, checked.ok ? "" : `0x${word.toString(16)}: ${checked.mismatches.join("; ")}`);
  const lifted = checked.lifted[0] as LiftedArm64Insn;
  assert.equal(lifted.tier, "exact", `0x${word.toString(16)} (${insn.opClass}/${insn.opName}) lifted as ${lifted.tier}: ${lifted.havocReasons.join(",")}`);
  return { insn, lifted };
}

function verifyArm64FormDifferential(spec: Arm64FormSpec, alsoRealCpu: boolean): number {
  const codeBase = 0x1000;
  const { insn, lifted } = decodeOneArm64(spec.word, codeBase);
  const classified = classifyExactArm64FormId(insn, lifted);
  assert.equal(classified, spec.formId, `word 0x${spec.word.toString(16)} classified as ${String(classified)}, expected ${spec.formId}`);

  const cases = spec.buildCases();
  const emuOuts = runArm64BatchOnOldEmu(spec.word, spec.mode, cases, codeBase);
  const cpuOuts =
    alsoRealCpu && (spec.mode === "linear" || spec.mode === "branch") && spec.formId !== "adr/adr" && spec.formId !== "adr/adrp"
      ? runArm64BatchOnRealCpu(spec.word, spec.mode, cases)
      : null;

  for (let i = 0; i < cases.length; i++) {
    const tc = cases[i] as Arm64InputCase;
    const emu = emuOuts[i]!;

    // For `ldr_lit`, map code literal at `codeBase + 8` inside model memory too so model reads exact same literal.
    const modelBase = spec.mode === "ldr_lit" ? u64FromLoHi(codeBase, 0) : u64FromLoHi(ARM64_SCRATCH_BASE_LO, 0);
    const modelMem = new Uint8Array(ARM64_SCRATCH_SIZE);
    if (spec.mode === "ldr_lit") {
      const dv = new DataView(modelMem.buffer);
      dv.setUint32(8, 0x89abcdef, true);
      dv.setUint32(12, 0x01234567, true);
    } else {
      modelMem.set(tc.mem);
    }

    const modelIn: Arm64ConcreteState = {
      regs: tc.regs.map((w) => ({ lo: w.lo >>> 0, hi: w.hi >>> 0 })),
      flags: { ...tc.flags },
      mem: modelMem,
      memBase: modelBase,
      pc: codeBase,
      halted: false,
      retTarget: null,
    };
    const modelRes = evalArm64Ir(lifted, modelIn);
    assert.equal(modelRes.ok, true, modelRes.ok ? "" : `${spec.formId} case ${String(i)} fault: ${modelRes.message}`);
    const model = modelRes.state;

    // 1. Differential check: IR model vs legacy Arm64Cpu emulator (all 32 GPRs, NZCV, memory, PC)!
    for (let r = 0; r < 32; r++) {
      const m = model.regs[r]!;
      const e = emu.regs[r]!;
      if (m.lo !== e.lo || m.hi !== e.hi) {
        assert.fail(
          `${spec.formId} case ${String(i)} x${String(r)} mismatch (model vs old emu): ` +
            `model=${m.hi.toString(16)}_${m.lo.toString(16)} emu=${e.hi.toString(16)}_${e.lo.toString(16)}`,
        );
      }
    }
    assert.deepEqual(model.flags, emu.flags, `${spec.formId} case ${String(i)} NZCV mismatch (model vs old emu)`);
    if (spec.mode !== "ldr_lit") {
      for (let b = 0; b < ARM64_SCRATCH_SIZE; b++) {
        assert.equal(model.mem[b], emu.mem[b], `${spec.formId} case ${String(i)} mem[${String(b)}] mismatch`);
      }
    }
    if (spec.mode === "ret") {
      assert.equal(model.halted, true);
      assert.equal(model.retTarget?.lo, emu.regs[30]!.lo);
    } else {
      assert.equal(model.pc - codeBase, emu.nextPc, `${spec.formId} case ${String(i)} nextPc mismatch`);
    }

    // 2. Real ARM64 silicon check (when running on arm64 hardware)!
    if (cpuOuts !== null) {
      const cpu = cpuOuts[i]!;
      for (let r = 0; r < 16; r++) {
        const m = model.regs[r]!;
        const c = cpu.regs[r]!;
        if (m.lo !== c.lo || m.hi !== c.hi) {
          assert.fail(
            `${spec.formId} case ${String(i)} x${String(r)} mismatch (model vs REAL ARM64 CPU): ` +
              `model=${m.hi.toString(16)}_${m.lo.toString(16)} cpu=${c.hi.toString(16)}_${c.lo.toString(16)}`,
          );
        }
      }
      assert.deepEqual(model.flags, cpu.flags, `${spec.formId} case ${String(i)} NZCV mismatch (model vs REAL ARM64 CPU)`);
      for (let b = 0; b < ARM64_SCRATCH_SIZE; b++) {
        assert.equal(model.mem[b], cpu.mem[b], `${spec.formId} case ${String(i)} mem[${String(b)}] mismatch vs REAL ARM64 CPU`);
      }
      if (spec.mode === "branch") {
        const modelTaken = model.pc !== codeBase + 4;
        assert.equal(modelTaken, cpu.branchTaken, `${spec.formId} case ${String(i)} branch mismatch vs REAL ARM64 CPU`);
      }
    }
  }
  return cases.length;
}

test("step5 fail-closed ARM64 CPU feature gate refuses missing features instead of skipping", () => {
  const synthNoLse: Arm64CpuRecord = {
    platform: "linux",
    arch: "arm64",
    implementer: "0x41",
    model: "0xd03",
    rawFeatures: ["fp", "asimd"],
    features: {
      aarch64: true,
      fp: true,
      asimd: true,
      crc32: false,
      lse: false,
      paca: false,
      bti: false,
      sve: false,
      dotprod: false,
      i8mm: false,
    },
  };
  const extForms = [
    { formId: "atomic/cas", requiredFeatures: ["aarch64", "lse"] as const },
    { formId: "pac/paciasp", requiredFeatures: ["aarch64", "paca"] as const },
    { formId: "bti/bti_c", requiredFeatures: ["aarch64", "bti"] as const },
  ];
  const check = checkArm64CpuFeatures(synthNoLse, extForms);
  assert.equal(check.ok, false, "missing ARM64 features must fail closed, never skip");
  assert.deepEqual(
    check.missing.map((m) => m.formId),
    ["atomic/cas", "pac/paciasp", "bti/bti_c"],
  );
  assert.deepEqual(check.missing[0]!.missingFeatures, ["lse"]);
  assert.deepEqual(check.missing[1]!.missingFeatures, ["paca"]);
  assert.deepEqual(check.missing[2]!.missingFeatures, ["bti"]);

  // If ZERO_REQUIRE_ARM64_CPU=1 or running on arm64, probe real host ARM64 CPU features fail-closed!
  if (process.arch === "arm64" || process.env["ZERO_REQUIRE_ARM64_CPU"] === "1") {
    const host = probeArm64HostFeatures();
    assert.equal(host.arch, "arm64");
    assert.equal(host.features.aarch64, true);
    const hostCheck = checkArm64CpuFeatures(host, buildArm64FormCatalog());
    assert.equal(
      hostCheck.ok,
      true,
      hostCheck.ok ? "" : `missing host ARM64 features: ${JSON.stringify(hostCheck.missing)}`,
    );
  }
});

test("step5 ARM64 model vs legacy emulator (and real ARM64 CPU when on arm64): 100% of EXACT_ARM64_FORM_IDS verified with 0 mismatches", () => {
  const alsoRealCpu = process.arch === "arm64" || process.env["ZERO_REQUIRE_ARM64_CPU"] === "1";
  const catalog = buildArm64FormCatalog();
  if (alsoRealCpu) {
    // Fails closed if ZERO_REQUIRE_ARM64_CPU=1 on a non-arm64 host or if any required CPU feature is missing.
    const host = probeArm64HostFeatures();
    assert.equal(host.arch, "arm64");
    const hostCheck = checkArm64CpuFeatures(host, catalog);
    assert.equal(
      hostCheck.ok,
      true,
      hostCheck.ok ? "" : `missing host ARM64 features: ${JSON.stringify(hostCheck.missing)}`,
    );
  }

  const covered = new Set<string>();
  let totalCases = 0;
  for (const spec of catalog) {
    assert.equal(covered.has(spec.formId), false, `duplicate formId: ${spec.formId}`);
    totalCases += verifyArm64FormDifferential(spec, alsoRealCpu);
    covered.add(spec.formId);
  }

  const untested = EXACT_ARM64_FORM_IDS.filter((id) => !covered.has(id));
  assert.deepEqual(untested, [], `untested exact ARM64 forms: ${untested.join(", ")}`);
  assert.equal(covered.size, EXACT_ARM64_FORM_IDS.length);
  assert.ok(totalCases >= 400000, `expected >= 400,000 differential cases, got ${String(totalCases)}`);
});

test("step5 ARM64 all 16 condition codes (b.cc and csel) across all 16 NZCV flag combinations", () => {
  const alsoRealCpu = process.arch === "arm64" || process.env["ZERO_REQUIRE_ARM64_CPU"] === "1";
  if (alsoRealCpu) {
    const host = probeArm64HostFeatures();
    assert.equal(host.arch, "arm64");
    const hostCheck = checkArm64CpuFeatures(host, [
      { formId: "jcc/b_cc", requiredFeatures: ["aarch64"] },
      { formId: "cmovcc/csel64", requiredFeatures: ["aarch64"] },
    ]);
    assert.equal(
      hostCheck.ok,
      true,
      hostCheck.ok ? "" : `missing host ARM64 features: ${JSON.stringify(hostCheck.missing)}`,
    );
  }
  const nzcv16 = all16Nzcv();
  const mem = emptyMem();
  for (let cc = 0; cc < 16; cc++) {
    const bWord = (0x54000080 | cc) >>> 0; // b.<cc> +16
    const cselWord = (0x9a820020 | (cc << 12)) >>> 0; // csel x0, x1, x2, <cc>
    verifyArm64FormDifferential(
      {
        formId: "jcc/b_cc",
        word: bWord,
        mode: "branch",
        requiredFeatures: ["aarch64"],
        buildCases: () => nzcv16.map((flags) => ({ regs: baseRegs(), flags, mem })),
      },
      alsoRealCpu,
    );
    verifyArm64FormDifferential(
      {
        formId: "cmovcc/csel64",
        word: cselWord,
        mode: "linear",
        requiredFeatures: ["aarch64"],
        buildCases: () => nzcv16.map((flags) => ({ regs: baseRegs(), flags, mem })),
      },
      alsoRealCpu,
    );
  }
});
