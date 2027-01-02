/**
 * Tests for the AArch64 (A64 base + NEON/FP) dual decoders, cross-check, and leaf/NEON
 * ABI profiles (`zerolang-leaf-arm64-v1`, `zerolang-neon-arm64-v1`).
 *
 * Every decoder group has matching positive and negative fixtures. The two independent
 * in-process decoders (`decode-arm64.ts` and `oracle-arm64.ts`) are fuzzed across
 * 250,000 32-bit words and must agree on every accept/reject verdict, opcode class, and
 * register operand. When Python Capstone is installed, an additional reference test
 * checks our positive fixtures and a fuzz sample against Capstone (test-only; Capstone
 * is never imported or shipped under `src/`).
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";

import {
  classOfArm64Mnemonic,
  compareArm64OperandRegisters,
  compareWithArm64Oracle,
  crossCheckArm64,
} from "../src/verify/cross-check-arm64.ts";
import {
  decodeArm64Bitmask,
  decodeArm64Leaf,
  type DecodedInsn,
} from "../src/verify/decode-arm64.ts";
import { liftArm64Insn } from "../src/verify/lift-arm64.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import {
  ARM64_FORBIDDEN_REGS,
  ARM64_TRAP_BYTES,
  ARM64_TRAP_WORD,
  LEAF_ARM64_PROFILE,
  NEON_ARM64_PROFILE,
  arm64LeafProfileVerdict,
  arm64NeonProfileVerdict,
  arm64ProfileById,
  arm64ProfileVerdictFor,
} from "../src/verify/isa-arm64.ts";
import {
  ORACLE_ARM64_NAME,
  decodeArm64WithOracle,
} from "../src/verify/oracle-arm64.ts";

function wordToBytes(word: number): number[] {
  const u = word >>> 0;
  return [u & 0xff, (u >>> 8) & 0xff, (u >>> 16) & 0xff, (u >>> 24) & 0xff];
}

function wordsToBytes(words: readonly number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < words.length; i++) {
    const u = (words[i] as number) >>> 0;
    out.push(u & 0xff, (u >>> 8) & 0xff, (u >>> 16) & 0xff, (u >>> 24) & 0xff);
  }
  return out;
}

function decodeValid(word: number): DecodedInsn {
  const bytes = wordToBytes(word);
  const res = decodeArm64Leaf(bytes);
  assert.equal(res.ok, true, `expected decodeArm64Leaf to accept 0x${(word >>> 0).toString(16).padStart(8, "0")}: ${res.ok === false ? res.message : ""}`);
  const checked = crossCheckArm64(bytes, res.insns);
  assert.equal(checked.ok, true, `expected crossCheckArm64 to agree on 0x${(word >>> 0).toString(16).padStart(8, "0")}: ${checked.ok === false ? checked.message : ""}`);
  assert.equal(res.insns.length, 1);
  return res.insns[0] as DecodedInsn;
}

function expectRejected(word: number, expectedCode?: string): void {
  const bytes = wordToBytes(word);
  const d1 = decodeArm64Leaf(bytes);
  const d2 = decodeArm64WithOracle(bytes);
  assert.equal(d1.ok, false, `expected decodeArm64Leaf to reject 0x${(word >>> 0).toString(16).padStart(8, "0")}`);
  assert.equal(d2.ok, false, `expected decodeArm64WithOracle to reject 0x${(word >>> 0).toString(16).padStart(8, "0")}`);
  if (expectedCode !== undefined && d1.ok === false) {
    assert.equal(d1.code, expectedCode, `expected code ${expectedCode} for 0x${(word >>> 0).toString(16).padStart(8, "0")}, got ${d1.code}`);
  }
}

type PositiveFixture = {
  group: string;
  label: string;
  word: number;
  opClass: string;
  opName: string;
};

type NegativeFixture = {
  group: string;
  label: string;
  word: number;
  code?: string;
};

// Hand-authored AArch64 fixtures: one or more positive and negative cases per decoder group.
const POSITIVE_FIXTURES: readonly PositiveFixture[] = [
  // Group 1: Data Processing — Immediate
  { group: "dp-imm:adr", label: "adr x0, +0x10", word: 0x10000080, opClass: "adr", opName: "adr" },
  { group: "dp-imm:adr", label: "adrp x1, +0x1000", word: 0xb0000001, opClass: "adr", opName: "adrp" },
  { group: "dp-imm:addsub", label: "add x0, x1, #0x10", word: 0x91004020, opClass: "alu", opName: "add" },
  { group: "dp-imm:addsub", label: "sub sp, sp, #0x10", word: 0xd10043ff, opClass: "alu", opName: "sub" },
  { group: "dp-imm:addsub", label: "add sp, sp, #0x10", word: 0x910043ff, opClass: "alu", opName: "add" },
  { group: "dp-imm:addsub", label: "mov x0, sp", word: 0x910003e0, opClass: "mov", opName: "mov" },
  { group: "dp-imm:addsub", label: "cmp x0, #0x0a", word: 0xf100281f, opClass: "cmp", opName: "cmp" },
  { group: "dp-imm:addsub", label: "cmn w2, #0x1", word: 0x3100045f, opClass: "cmp", opName: "cmn" },
  { group: "dp-imm:logical", label: "and x0, x1, #0xff", word: 0x92401c20, opClass: "alu", opName: "and" },
  { group: "dp-imm:logical", label: "orr w0, w1, #0x1", word: 0x32000020, opClass: "alu", opName: "orr" },
  { group: "dp-imm:logical", label: "mov x0, #0xff", word: 0xb2401fe0, opClass: "mov", opName: "mov" },
  { group: "dp-imm:logical", label: "eor x2, x3, #0x0f", word: 0xd2400c62, opClass: "alu", opName: "eor" },
  { group: "dp-imm:logical", label: "tst x0, #0x7", word: 0xf240081f, opClass: "test", opName: "tst" },
  { group: "dp-imm:movwide", label: "movz x0, #0x2a", word: 0xd2800540, opClass: "mov", opName: "movz" },
  { group: "dp-imm:movwide", label: "movn w1, #0x0", word: 0x12800001, opClass: "mov", opName: "movn" },
  { group: "dp-imm:movwide", label: "movk x0, #0x1234, lsl #16", word: 0xf2a24680, opClass: "mov", opName: "movk" },
  { group: "dp-imm:bitfield", label: "lsl x0, x1, #3", word: 0xd37df020, opClass: "shift", opName: "lsl" },
  { group: "dp-imm:bitfield", label: "lsr x0, x1, #4", word: 0xd344fc20, opClass: "shift", opName: "lsr" },
  { group: "dp-imm:bitfield", label: "asr w0, w1, #2", word: 0x13027c20, opClass: "shift", opName: "asr" },
  { group: "dp-imm:bitfield", label: "uxtb w0, w1", word: 0x53001c20, opClass: "movzx", opName: "uxtb" },
  { group: "dp-imm:bitfield", label: "uxth w0, w1", word: 0x53003c20, opClass: "movzx", opName: "uxth" },
  { group: "dp-imm:bitfield", label: "sxtb x0, w1", word: 0x93401c20, opClass: "movsx", opName: "sxtb" },
  { group: "dp-imm:bitfield", label: "sxth x0, w1", word: 0x93403c20, opClass: "movsx", opName: "sxth" },
  { group: "dp-imm:bitfield", label: "sxtw x0, w1", word: 0x93407c20, opClass: "movsx", opName: "sxtw" },
  { group: "dp-imm:bitfield", label: "ubfx x0, x1, #4, #8", word: 0xd3442c20, opClass: "bitfield", opName: "ubfx" },
  { group: "dp-imm:bitfield", label: "bfi x0, x1, #4, #8", word: 0xb37c1c20, opClass: "bitfield", opName: "bfi" },
  { group: "dp-imm:extract", label: "ror x0, x1, #8", word: 0x93c12020, opClass: "rotate", opName: "ror" },
  { group: "dp-imm:extract", label: "extr x0, x1, x2, #8", word: 0x93c22020, opClass: "bitfield", opName: "extr" },

  // Group 2: Branches, Exception Generation, System
  { group: "branch:uncond", label: "b +0x10", word: 0x14000004, opClass: "jmp", opName: "b" },
  { group: "branch:uncond", label: "bl -0x8", word: 0x97fffffe, opClass: "call", opName: "bl" },
  { group: "branch:cond", label: "b.eq +0x14", word: 0x540000a0, opClass: "jcc", opName: "b.eq" },
  { group: "branch:cond", label: "b.lo -0x10", word: 0x54ffff83, opClass: "jcc", opName: "b.lo" },
  { group: "branch:cbz", label: "cbz x1, +0x18", word: 0xb40000c1, opClass: "jcc", opName: "cbz" },
  { group: "branch:cbz", label: "cbnz w2, -0x8", word: 0x35ffffc2, opClass: "jcc", opName: "cbnz" },
  { group: "branch:tbz", label: "tbz x0, #63, +0x8", word: 0xb6f80040, opClass: "jcc", opName: "tbz" },
  { group: "branch:tbz", label: "tbnz w1, #0, -0x4", word: 0x3707ffe1, opClass: "jcc", opName: "tbnz" },
  { group: "branch:ret", label: "ret", word: 0xd65f03c0, opClass: "ret", opName: "ret" },
  { group: "branch:ret", label: "ret x16", word: 0xd65f0200, opClass: "ret", opName: "ret" },
  { group: "branch:svc", label: "svc #0", word: 0xd4000001, opClass: "syscall", opName: "svc" },
  { group: "branch:sys", label: "nop", word: 0xd503201f, opClass: "nop", opName: "nop" },
  { group: "branch:sys", label: "yield", word: 0xd503203f, opClass: "hint", opName: "yield" },
  { group: "branch:barrier", label: "dmb sy", word: 0xd5033fbf, opClass: "barrier", opName: "dmb" },
  { group: "branch:barrier", label: "dmb ish", word: 0xd5033bbf, opClass: "barrier", opName: "dmb" },
  { group: "branch:barrier", label: "dsb ish", word: 0xd5033b9f, opClass: "barrier", opName: "dsb" },
  { group: "branch:barrier", label: "ssbb", word: 0xd503309f, opClass: "barrier", opName: "ssbb" },
  { group: "branch:barrier", label: "pssbb", word: 0xd503349f, opClass: "barrier", opName: "pssbb" },
  { group: "branch:barrier", label: "dfb", word: 0xd5033c9f, opClass: "barrier", opName: "dfb" },
  { group: "branch:barrier", label: "isb", word: 0xd5033fdf, opClass: "barrier", opName: "isb" },
  { group: "branch:barrier", label: "clrex", word: 0xd5033f5f, opClass: "barrier", opName: "clrex" },
  { group: "branch:barrier", label: "clrex #7", word: 0xd503375f, opClass: "barrier", opName: "clrex" },
  { group: "branch:sysreg", label: "mrs x0, nzcv", word: 0xd53b4200, opClass: "sysreg", opName: "mrs" },
  { group: "branch:sysreg", label: "mrs x1, tpidr_el0", word: 0xd53bd041, opClass: "sysreg", opName: "mrs" },
  { group: "branch:sysreg", label: "mrs x2, cntvct_el0", word: 0xd53be042, opClass: "sysreg", opName: "mrs" },
  { group: "branch:sysreg", label: "mrs x0, s3_3_c0_c0_7", word: 0xd53b00e0, opClass: "sysreg", opName: "mrs" },

  // Group 3: Data Processing — Register
  { group: "dp-reg:logical", label: "and x0, x1, x2", word: 0x8a020020, opClass: "alu", opName: "and" },
  { group: "dp-reg:logical", label: "bic w0, w1, w2", word: 0x0a220020, opClass: "alu", opName: "bic" },
  { group: "dp-reg:logical", label: "mov x0, x1", word: 0xaa0103e0, opClass: "mov", opName: "mov" },
  { group: "dp-reg:logical", label: "mvn x0, x1", word: 0xaa2103e0, opClass: "unary", opName: "mvn" },
  { group: "dp-reg:logical", label: "eor x0, x1, x2, lsr #4", word: 0xca421020, opClass: "alu", opName: "eor" },
  { group: "dp-reg:logical", label: "tst x0, x1", word: 0xea01001f, opClass: "test", opName: "tst" },
  { group: "dp-reg:addsub-shift", label: "add x0, x1, x2, lsl #3", word: 0x8b020c20, opClass: "alu", opName: "add" },
  { group: "dp-reg:addsub-shift", label: "sub w0, w1, w2", word: 0x4b020020, opClass: "alu", opName: "sub" },
  { group: "dp-reg:addsub-shift", label: "neg x0, x1", word: 0xcb0103e0, opClass: "unary", opName: "neg" },
  { group: "dp-reg:addsub-shift", label: "cmp x0, x1", word: 0xeb01001f, opClass: "cmp", opName: "cmp" },
  { group: "dp-reg:addsub-ext", label: "add x0, sp, w1, uxtw #2", word: 0x8b214be0, opClass: "alu", opName: "add" },
  { group: "dp-reg:addsub-ext", label: "cmp sp, x1, uxtx", word: 0xeb2163ff, opClass: "cmp", opName: "cmp" },
  { group: "dp-reg:carry", label: "adc x0, x1, x2", word: 0x9a020020, opClass: "alu_carry", opName: "adc" },
  { group: "dp-reg:carry", label: "sbc x0, x1, x2", word: 0xda020020, opClass: "alu_carry", opName: "sbc" },
  { group: "dp-reg:ccmp", label: "ccmp x0, x1, #0, ne", word: 0xfa411000, opClass: "cmp", opName: "ccmp" },
  { group: "dp-reg:ccmp", label: "ccmn w0, #5, #4, eq", word: 0x3a450804, opClass: "cmp", opName: "ccmn" },
  { group: "dp-reg:csel", label: "csel x0, x1, x2, lt", word: 0x9a82b020, opClass: "cmovcc", opName: "csel" },
  { group: "dp-reg:csel", label: "cset x0, eq", word: 0x9a9f17e0, opClass: "cmovcc", opName: "cset" },
  { group: "dp-reg:csel", label: "cinc x0, x1, ne", word: 0x9a810420, opClass: "cmovcc", opName: "cinc" },
  { group: "dp-reg:csel", label: "cneg x0, x1, mi", word: 0xda815420, opClass: "cmovcc", opName: "cneg" },
  { group: "dp-reg:dp2src", label: "udiv x0, x1, x2", word: 0x9ac20820, opClass: "div", opName: "udiv" },
  { group: "dp-reg:dp2src", label: "sdiv w0, w1, w2", word: 0x1ac20c20, opClass: "idiv", opName: "sdiv" },
  { group: "dp-reg:dp2src", label: "lsl x0, x1, x2", word: 0x9ac22020, opClass: "shift", opName: "lsl" },
  { group: "dp-reg:dp2src", label: "lsr x0, x1, x2", word: 0x9ac22420, opClass: "shift", opName: "lsr" },
  { group: "dp-reg:dp2src", label: "asr x0, x1, x2", word: 0x9ac22820, opClass: "shift", opName: "asr" },
  { group: "dp-reg:dp2src", label: "ror x0, x1, x2", word: 0x9ac22c20, opClass: "rotate", opName: "ror" },
  { group: "dp-reg:dp1src", label: "rbit x0, x1", word: 0xdac00020, opClass: "bitops", opName: "rbit" },
  { group: "dp-reg:dp1src", label: "rev16 w0, w1", word: 0x5ac00420, opClass: "bswap", opName: "rev16" },
  { group: "dp-reg:dp1src", label: "rev32 x0, x1", word: 0xdac00820, opClass: "bswap", opName: "rev32" },
  { group: "dp-reg:dp1src", label: "rev x0, x1", word: 0xdac00c20, opClass: "bswap", opName: "rev" },
  { group: "dp-reg:dp1src", label: "clz x0, x1", word: 0xdac01020, opClass: "bitscan", opName: "clz" },
  { group: "dp-reg:dp1src", label: "cls w0, w1", word: 0x5ac01420, opClass: "bitscan", opName: "cls" },
  { group: "dp-reg:dp3src", label: "mul x0, x1, x2", word: 0x9b027c20, opClass: "imul", opName: "mul" },
  { group: "dp-reg:dp3src", label: "madd x0, x1, x2, x3", word: 0x9b020c20, opClass: "imul", opName: "madd" },
  { group: "dp-reg:dp3src", label: "msub x0, x1, x2, x3", word: 0x9b028c20, opClass: "imul", opName: "msub" },
  { group: "dp-reg:dp3src", label: "smull x0, w1, w2", word: 0x9b227c20, opClass: "imul", opName: "smull" },
  { group: "dp-reg:dp3src", label: "smulh x0, x1, x2", word: 0x9b427c20, opClass: "imul", opName: "smulh" },
  { group: "dp-reg:dp3src", label: "umull x0, w1, w2", word: 0x9ba27c20, opClass: "mul", opName: "umull" },
  { group: "dp-reg:dp3src", label: "umulh x0, x1, x2", word: 0x9bc27c20, opClass: "mul", opName: "umulh" },

  // Group 4: Loads and Stores
  { group: "ldst:literal", label: "ldr x0, +0x10", word: 0x58000080, opClass: "ldr_lit", opName: "ldr" },
  { group: "ldst:literal", label: "ldr q0, +0x10", word: 0x9c000080, opClass: "ldr_lit", opName: "ldr" },
  { group: "ldst:literal", label: "prfm pldl1keep, +0x8", word: 0xd8000040, opClass: "prefetch", opName: "prfm" },
  { group: "ldst:pair", label: "stp x29, x30, [sp, #-16]!", word: 0xa9bf7bfd, opClass: "mov", opName: "stp" },
  { group: "ldst:pair", label: "ldp x29, x30, [sp], #16", word: 0xa8c17bfd, opClass: "mov", opName: "ldp" },
  { group: "ldst:pair", label: "ldpsw x0, x1, [x2, #8]", word: 0x69410440, opClass: "movsx", opName: "ldpsw" },
  { group: "ldst:pair", label: "stp q0, q1, [x2]", word: 0xad000440, opClass: "neon_mov", opName: "stp" },
  { group: "ldst:pair", label: "stnp x1, x2, [x0]", word: 0xa8000801, opClass: "mov", opName: "stnp" },
  { group: "ldst:pair", label: "ldnp x1, x2, [x0]", word: 0xa8400801, opClass: "mov", opName: "ldnp" },
  { group: "ldst:pair", label: "stnp w1, w2, [x0, #8]", word: 0x28010801, opClass: "mov", opName: "stnp" },
  { group: "ldst:pair", label: "ldnp w1, w2, [x0, #8]", word: 0x28410801, opClass: "mov", opName: "ldnp" },
  { group: "ldst:pair", label: "stnp q0, q1, [x0]", word: 0xac000400, opClass: "neon_mov", opName: "stnp" },
  { group: "ldst:pair", label: "ldnp q0, q1, [x0]", word: 0xac400400, opClass: "neon_mov", opName: "ldnp" },
  { group: "ldst:uimm", label: "ldrb w2, [x0, #1]", word: 0x39400402, opClass: "movzx", opName: "ldrb" },
  { group: "ldst:uimm", label: "strb w2, [x0, #1]", word: 0x39000402, opClass: "mov", opName: "strb" },
  { group: "ldst:uimm", label: "ldrsb x2, [x0]", word: 0x39800002, opClass: "movsx", opName: "ldrsb" },
  { group: "ldst:uimm", label: "ldrh w2, [x0, #2]", word: 0x79400402, opClass: "movzx", opName: "ldrh" },
  { group: "ldst:uimm", label: "ldr x2, [x0, #8]", word: 0xf9400402, opClass: "mov", opName: "ldr" },
  { group: "ldst:uimm", label: "str x2, [sp, #16]", word: 0xf9000be2, opClass: "mov", opName: "str" },
  { group: "ldst:uimm", label: "ldr q0, [x0, #16]", word: 0x3dc00400, opClass: "neon_mov", opName: "ldr" },
  { group: "ldst:uimm", label: "str s0, [x0, #4]", word: 0xbd000400, opClass: "neon_mov", opName: "str" },
  { group: "ldst:uimm", label: "prfm pldl1keep, [x0, #256]", word: 0xf9808000, opClass: "prefetch", opName: "prfm" },
  { group: "ldst:imm9", label: "ldur x0, [x1, #-8]", word: 0xf85f8020, opClass: "mov", opName: "ldur" },
  { group: "ldst:imm9", label: "str x0, [sp, #-16]!", word: 0xf81f0fe0, opClass: "mov", opName: "str" },
  { group: "ldst:imm9", label: "ldr x0, [sp], #16", word: 0xf84107e0, opClass: "mov", opName: "ldr" },
  { group: "ldst:imm9", label: "ldr q0, [x0], #16", word: 0x3cc10400, opClass: "neon_mov", opName: "ldr" },
  { group: "ldst:imm9", label: "prfum pldl1keep, [x0, #-64]", word: 0xf89c0000, opClass: "prefetch", opName: "prfum" },
  { group: "ldst:regoff", label: "ldrb w2, [x0, x3]", word: 0x38636802, opClass: "movzx", opName: "ldrb" },
  { group: "ldst:regoff", label: "ldr x2, [x0, x3, lsl #3]", word: 0xf8637802, opClass: "mov", opName: "ldr" },
  { group: "ldst:regoff", label: "ldr q0, [x0, x3]", word: 0x3ce36800, opClass: "neon_mov", opName: "ldr" },
  { group: "ldst:regoff", label: "prfm pldl1keep, [x0, x1]", word: 0xf8a16800, opClass: "prefetch", opName: "prfm" },

  // Group 5: Scalar FP & Advanced SIMD (NEON)
  { group: "fp:3src", label: "fmadd s0, s1, s2, s3", word: 0x1f020c20, opClass: "neon_fp_arith", opName: "fmadd" },
  { group: "fp:3src", label: "fnmsub d0, d1, d2, d3", word: 0x1f628c20, opClass: "neon_fp_arith", opName: "fnmsub" },
  { group: "fp:2src", label: "fadd s0, s1, s2", word: 0x1e222820, opClass: "neon_fp_arith", opName: "fadd" },
  { group: "fp:2src", label: "fmul d0, d1, d2", word: 0x1e620820, opClass: "neon_fp_arith", opName: "fmul" },
  { group: "fp:2src", label: "fdiv s0, s1, s2", word: 0x1e221820, opClass: "neon_fp_arith", opName: "fdiv" },
  { group: "fp:1src", label: "fmov s0, s1", word: 0x1e204020, opClass: "neon_mov", opName: "fmov" },
  { group: "fp:1src", label: "fsqrt s0, s1", word: 0x1e21c020, opClass: "neon_fp_arith", opName: "fsqrt" },
  { group: "fp:1src", label: "fcvt d0, s1", word: 0x1e22c020, opClass: "neon_cvt", opName: "fcvt" },
  { group: "fp:1src", label: "fcvt s0, d1", word: 0x1e624020, opClass: "neon_cvt", opName: "fcvt" },
  { group: "fp:1src", label: "frintz s0, s1", word: 0x1e25c020, opClass: "neon_fp_arith", opName: "frintz" },
  { group: "fp:cmp", label: "fcmp s0, s1", word: 0x1e212000, opClass: "neon_cmp", opName: "fcmp" },
  { group: "fp:cmp", label: "fcmp d0, #0.0", word: 0x1e602008, opClass: "neon_cmp", opName: "fcmp" },
  { group: "fp:csel", label: "fcsel s0, s1, s2, lt", word: 0x1e22bc20, opClass: "neon_cmovcc", opName: "fcsel" },
  { group: "fp:cvt", label: "scvtf s0, w1", word: 0x1e220020, opClass: "neon_cvt", opName: "scvtf" },
  { group: "fp:cvt", label: "fcvtzs x0, d1", word: 0x9e780020, opClass: "neon_cvt", opName: "fcvtzs" },
  { group: "fp:cvt", label: "fmov x0, d1", word: 0x9e660020, opClass: "neon_mov", opName: "fmov" },
  { group: "fp:cvt", label: "fmov d0, x1", word: 0x9e670020, opClass: "neon_mov", opName: "fmov" },
  { group: "fp:cvt", label: "fmov x0, v1.d[1]", word: 0x9eae0020, opClass: "neon_mov", opName: "fmov" },
  { group: "fp:imm", label: "fmov s0, #1.0", word: 0x1e2e1000, opClass: "neon_mov", opName: "fmov" },
  { group: "neon:3same", label: "and v0.16b, v1.16b, v2.16b", word: 0x4e221c20, opClass: "neon_bitwise", opName: "and" },
  { group: "neon:3same", label: "mov v0.16b, v1.16b", word: 0x4ea11c20, opClass: "neon_mov", opName: "mov" },
  { group: "neon:3same", label: "eor v0.16b, v1.16b, v2.16b", word: 0x6e221c20, opClass: "neon_bitwise", opName: "eor" },
  { group: "neon:3same", label: "bsl v0.16b, v1.16b, v2.16b", word: 0x6e621c20, opClass: "neon_bitwise", opName: "bsl" },
  { group: "neon:3same", label: "add v0.4s, v1.4s, v2.4s", word: 0x4ea28420, opClass: "neon_arith", opName: "add" },
  { group: "neon:3same", label: "sub v0.2d, v1.2d, v2.2d", word: 0x6ee28420, opClass: "neon_arith", opName: "sub" },
  { group: "neon:3same", label: "mul v0.4s, v1.4s, v2.4s", word: 0x4ea29c20, opClass: "neon_arith", opName: "mul" },
  { group: "neon:3same", label: "cmeq v0.16b, v1.16b, v2.16b", word: 0x6e228c20, opClass: "neon_cmp", opName: "cmeq" },
  { group: "neon:3same", label: "fadd v0.4s, v1.4s, v2.4s", word: 0x4e22d420, opClass: "neon_fp_arith", opName: "fadd" },
  { group: "neon:3same", label: "fsub v0.4s, v1.4s, v2.4s", word: 0x4ea2d420, opClass: "neon_fp_arith", opName: "fsub" },
  { group: "neon:3same", label: "fmul v0.4s, v1.4s, v2.4s", word: 0x6e22dc20, opClass: "neon_fp_arith", opName: "fmul" },
  { group: "neon:3same", label: "fmax v0.4s, v1.4s, v2.4s", word: 0x4e22f420, opClass: "neon_fp_arith", opName: "fmax" },
  { group: "neon:3same", label: "fmin v0.4s, v1.4s, v2.4s", word: 0x4ea2f420, opClass: "neon_fp_arith", opName: "fmin" },
  { group: "neon:3same", label: "frecps v0.4s, v1.4s, v2.4s", word: 0x4e22fc20, opClass: "neon_fp_arith", opName: "frecps" },
  { group: "neon:3same", label: "frsqrts v0.4s, v1.4s, v2.4s", word: 0x4ea2fc20, opClass: "neon_fp_arith", opName: "frsqrts" },
  { group: "neon:copy", label: "dup v0.16b, w1", word: 0x4e010c20, opClass: "neon_shuffle", opName: "dup" },
  { group: "neon:copy", label: "dup v0.4s, v1.s[0]", word: 0x4e040420, opClass: "neon_shuffle", opName: "dup" },
  { group: "neon:copy", label: "umov w0, v1.b[0]", word: 0x0e013c20, opClass: "neon_mov", opName: "umov" },
  { group: "neon:copy", label: "mov x0, v1.d[1]", word: 0x4e183c20, opClass: "neon_mov", opName: "mov" },
  { group: "neon:copy", label: "smov x0, v1.b[0]", word: 0x4e012c20, opClass: "neon_mov", opName: "smov" },
  { group: "neon:copy", label: "mov v0.b[0], w1", word: 0x4e011c20, opClass: "neon_mov", opName: "mov" },
  { group: "neon:copy", label: "mov v0.b[1], v2.b[0]", word: 0x6e030440, opClass: "neon_mov", opName: "mov" },
  { group: "neon:perm", label: "zip1 v0.16b, v1.16b, v2.16b", word: 0x4e023820, opClass: "neon_shuffle", opName: "zip1" },
  { group: "neon:perm", label: "uzp2 v0.4s, v1.4s, v2.4s", word: 0x4e825820, opClass: "neon_shuffle", opName: "uzp2" },
  { group: "neon:perm", label: "trn1 v0.2d, v1.2d, v2.2d", word: 0x4ec22820, opClass: "neon_shuffle", opName: "trn1" },
  { group: "neon:ext", label: "ext v0.16b, v1.16b, v2.16b, #4", word: 0x6e022020, opClass: "neon_shuffle", opName: "ext" },
  { group: "neon:tbl", label: "tbl v0.16b, {v1.16b}, v2.16b", word: 0x4e020020, opClass: "neon_shuffle", opName: "tbl" },
  { group: "neon:tbl", label: "tbx v0.16b, {v1.16b, v2.16b}, v3.16b", word: 0x4e033020, opClass: "neon_shuffle", opName: "tbx" },
  { group: "neon:2misc", label: "mvn v0.16b, v1.16b", word: 0x6e205820, opClass: "neon_bitwise", opName: "mvn" },
  { group: "neon:2misc", label: "rev64 v0.16b, v1.16b", word: 0x4e200820, opClass: "neon_shuffle", opName: "rev64" },
  { group: "neon:2misc", label: "cnt v0.16b, v1.16b", word: 0x4e205820, opClass: "neon_arith", opName: "cnt" },
  { group: "neon:2misc", label: "fsqrt v0.4s, v1.4s", word: 0x6ea1f820, opClass: "neon_fp_arith", opName: "fsqrt" },
  { group: "neon:2misc", label: "scvtf v0.4s, v1.4s", word: 0x4e21d820, opClass: "neon_cvt", opName: "scvtf" },
  { group: "neon:2misc", label: "cmeq v0.16b, v1.16b, #0", word: 0x4e209820, opClass: "neon_cmp", opName: "cmeq" },
  { group: "neon:across", label: "addv b0, v1.16b", word: 0x4e31b820, opClass: "neon_arith", opName: "addv" },
  { group: "neon:across", label: "uaddlv h0, v1.16b", word: 0x6e303820, opClass: "neon_arith", opName: "uaddlv" },
  { group: "neon:across", label: "fmaxv s0, v1.4s", word: 0x6e30f820, opClass: "neon_fp_arith", opName: "fmaxv" },
  { group: "neon:modimm", label: "movi v0.16b, #0x0a", word: 0x4f00e540, opClass: "neon_mov", opName: "movi" },
  { group: "neon:modimm", label: "movi d0, #0", word: 0x2f00e400, opClass: "neon_mov", opName: "movi" },
  { group: "neon:modimm", label: "mvni v0.4s, #1", word: 0x6f000420, opClass: "neon_mov", opName: "mvni" },
  { group: "neon:modimm", label: "orr v0.4s, #1", word: 0x4f001420, opClass: "neon_bitwise", opName: "orr" },
  { group: "neon:modimm", label: "fmov v0.4s, #1.0", word: 0x4f03f600, opClass: "neon_mov", opName: "fmov" },
  { group: "neon:shimm", label: "shl v0.16b, v1.16b, #3", word: 0x4f0b5420, opClass: "neon_shift", opName: "shl" },
  { group: "neon:shimm", label: "sli v0.16b, v1.16b, #3", word: 0x6f0b5420, opClass: "neon_shift", opName: "sli" },
  { group: "neon:shimm", label: "sri v0.16b, v1.16b, #3", word: 0x6f0d4420, opClass: "neon_shift", opName: "sri" },
  { group: "neon:shimm", label: "ssra v0.4s, v1.4s, #2", word: 0x4f3e1420, opClass: "neon_shift", opName: "ssra" },
  { group: "neon:shimm", label: "usra v0.4s, v1.4s, #2", word: 0x6f3e1420, opClass: "neon_shift", opName: "usra" },
  { group: "neon:shimm", label: "sshr v0.16b, v1.16b, #3", word: 0x4f0d0420, opClass: "neon_shift", opName: "sshr" },
  { group: "neon:shimm", label: "ushr v0.4s, v1.4s, #1", word: 0x6f3f0420, opClass: "neon_shift", opName: "ushr" },
  { group: "neon:narrow", label: "shrn v0.8b, v1.8h, #4", word: 0x0f0c8420, opClass: "neon_narrow", opName: "shrn" },
  { group: "neon:narrow", label: "shrn2 v0.16b, v1.8h, #4", word: 0x4f0c8420, opClass: "neon_narrow", opName: "shrn2" },
  { group: "neon:narrow", label: "shrn v0.4h, v1.4s, #8", word: 0x0f188420, opClass: "neon_narrow", opName: "shrn" },
  { group: "neon:narrow", label: "shrn2 v0.4s, v1.2d, #16", word: 0x4f308420, opClass: "neon_narrow", opName: "shrn2" },
  { group: "neon:narrow", label: "xtn v0.8b, v1.8h", word: 0x0e212820, opClass: "neon_narrow", opName: "xtn" },
  { group: "neon:narrow", label: "xtn2 v0.16b, v1.8h", word: 0x4e212820, opClass: "neon_narrow", opName: "xtn2" },
  { group: "neon:ldst", label: "ld1 {v0.16b}, [x0]", word: 0x4c407000, opClass: "neon_mov", opName: "ld1" },
  { group: "neon:ldst", label: "ld1 {v0.16b, v1.16b}, [x0], #32", word: 0x4cdfa000, opClass: "neon_mov", opName: "ld1" },
  { group: "neon:ldst", label: "ld1 {v0.16b, v1.16b, v2.16b, v3.16b}, [x0], #64", word: 0x4cdf2000, opClass: "neon_mov", opName: "ld1" },
  { group: "neon:ldst", label: "st1 {v0.16b, v1.16b}, [x0], x2", word: 0x4c82a000, opClass: "neon_mov", opName: "st1" },
  { group: "neon:ldst", label: "ld1r {v0.16b}, [x0]", word: 0x4d40c000, opClass: "neon_mov", opName: "ld1r" },
  { group: "neon:ldst", label: "ld1r {v0.4s}, [x0], #4", word: 0x4ddfc800, opClass: "neon_mov", opName: "ld1r" },
  { group: "neon:pairwise", label: "addp v0.16b, v1.16b, v2.16b", word: 0x4e22bc20, opClass: "neon_pairwise", opName: "addp" },
  { group: "neon:pairwise", label: "addp v0.8b, v1.8b, v2.8b", word: 0x0e22bc20, opClass: "neon_pairwise", opName: "addp" },
  { group: "neon:pairwise", label: "addp v0.2d, v1.2d, v2.2d", word: 0x4ee2bc20, opClass: "neon_pairwise", opName: "addp" },
  { group: "neon:pairwise", label: "addp d0, v1.2d", word: 0x5ef1b820, opClass: "neon_pairwise", opName: "addp" },
  { group: "neon:pairwise", label: "saddlp v0.4h, v1.8b", word: 0x0e202820, opClass: "neon_pairwise", opName: "saddlp" },
  { group: "neon:pairwise", label: "saddlp v0.8h, v1.16b", word: 0x4e202820, opClass: "neon_pairwise", opName: "saddlp" },
  { group: "neon:pairwise", label: "saddlp v0.2s, v1.4h", word: 0x0e602820, opClass: "neon_pairwise", opName: "saddlp" },
  { group: "neon:pairwise", label: "saddlp v0.4s, v1.8h", word: 0x4e602820, opClass: "neon_pairwise", opName: "saddlp" },
  { group: "neon:pairwise", label: "saddlp v0.1d, v1.2s", word: 0x0ea02820, opClass: "neon_pairwise", opName: "saddlp" },
  { group: "neon:pairwise", label: "saddlp v0.2d, v1.4s", word: 0x4ea02820, opClass: "neon_pairwise", opName: "saddlp" },
  { group: "neon:pairwise", label: "uaddlp v0.4h, v1.8b", word: 0x2e202820, opClass: "neon_pairwise", opName: "uaddlp" },
  { group: "neon:pairwise", label: "uaddlp v0.8h, v1.16b", word: 0x6e202820, opClass: "neon_pairwise", opName: "uaddlp" },
  { group: "neon:pairwise", label: "uaddlp v0.2s, v1.4h", word: 0x2e602820, opClass: "neon_pairwise", opName: "uaddlp" },
  { group: "neon:pairwise", label: "uaddlp v0.4s, v1.8h", word: 0x6e602820, opClass: "neon_pairwise", opName: "uaddlp" },
  { group: "neon:pairwise", label: "uaddlp v0.1d, v1.2s", word: 0x2ea02820, opClass: "neon_pairwise", opName: "uaddlp" },
  { group: "neon:pairwise", label: "uaddlp v0.2d, v1.4s", word: 0x6ea02820, opClass: "neon_pairwise", opName: "uaddlp" },
  { group: "neon:pairwise", label: "sadalp v0.4h, v1.8b", word: 0x0e206820, opClass: "neon_pairwise", opName: "sadalp" },
  { group: "neon:pairwise", label: "sadalp v0.8h, v1.16b", word: 0x4e206820, opClass: "neon_pairwise", opName: "sadalp" },
  { group: "neon:pairwise", label: "sadalp v0.2s, v1.4h", word: 0x0e606820, opClass: "neon_pairwise", opName: "sadalp" },
  { group: "neon:pairwise", label: "sadalp v0.4s, v1.8h", word: 0x4e606820, opClass: "neon_pairwise", opName: "sadalp" },
  { group: "neon:pairwise", label: "sadalp v0.1d, v1.2s", word: 0x0ea06820, opClass: "neon_pairwise", opName: "sadalp" },
  { group: "neon:pairwise", label: "sadalp v0.2d, v1.4s", word: 0x4ea06820, opClass: "neon_pairwise", opName: "sadalp" },
  { group: "neon:pairwise", label: "uadalp v0.4h, v1.8b", word: 0x2e206820, opClass: "neon_pairwise", opName: "uadalp" },
  { group: "neon:pairwise", label: "uadalp v0.8h, v1.16b", word: 0x6e206820, opClass: "neon_pairwise", opName: "uadalp" },
  { group: "neon:pairwise", label: "uadalp v0.2s, v1.4h", word: 0x2e606820, opClass: "neon_pairwise", opName: "uadalp" },
  { group: "neon:pairwise", label: "uadalp v0.4s, v1.8h", word: 0x6e606820, opClass: "neon_pairwise", opName: "uadalp" },
  { group: "neon:pairwise", label: "uadalp v0.1d, v1.2s", word: 0x2ea06820, opClass: "neon_pairwise", opName: "uadalp" },
  { group: "neon:pairwise", label: "uadalp v0.2d, v1.4s", word: 0x6ea06820, opClass: "neon_pairwise", opName: "uadalp" },
  // Advanced SIMD scalar reciprocal estimate and step (FRECPE/FRSQRTE/FRECPS/FRSQRTS)
  { group: "neon:scalar", label: "frecpe s0, s1", word: 0x5ea1d820, opClass: "neon_fp_arith", opName: "frecpe" },
  { group: "neon:scalar", label: "frecpe d0, d1", word: 0x5ee1d820, opClass: "neon_fp_arith", opName: "frecpe" },
  { group: "neon:scalar", label: "frsqrte s0, s1", word: 0x7ea1d820, opClass: "neon_fp_arith", opName: "frsqrte" },
  { group: "neon:scalar", label: "frsqrte d0, d1", word: 0x7ee1d820, opClass: "neon_fp_arith", opName: "frsqrte" },
  { group: "neon:scalar", label: "frecps s2, s0, s1", word: 0x5e21fc02, opClass: "neon_fp_arith", opName: "frecps" },
  { group: "neon:scalar", label: "frecps d2, d0, d1", word: 0x5e61fc02, opClass: "neon_fp_arith", opName: "frecps" },
  { group: "neon:scalar", label: "frsqrts s2, s0, s1", word: 0x5ea1fc02, opClass: "neon_fp_arith", opName: "frsqrts" },
  { group: "neon:scalar", label: "frsqrts d2, d0, d1", word: 0x5ee1fc02, opClass: "neon_fp_arith", opName: "frsqrts" },
  // Exclusives, load-acquire / store-release, and LSE atomics (decode-only; refused by leaf/NEON profiles)
  { group: "ldst:atomic", label: "ldxr x0, [x1]", word: 0xc85f7c20, opClass: "atomic", opName: "ldxr" },
  { group: "ldst:atomic", label: "ldaxr x0, [x1]", word: 0xc85ffc20, opClass: "atomic", opName: "ldaxr" },
  { group: "ldst:atomic", label: "ldaxrb w0, [x1]", word: 0x085ffc20, opClass: "atomic", opName: "ldaxrb" },
  { group: "ldst:atomic", label: "stlxr w2, x0, [x1]", word: 0xc802fc20, opClass: "atomic", opName: "stlxr" },
  { group: "ldst:atomic", label: "stlxrh w2, w0, [x1]", word: 0x4802fc20, opClass: "atomic", opName: "stlxrh" },
  { group: "ldst:atomic", label: "ldaxp x0, x1, [x2]", word: 0xc87f8440, opClass: "atomic", opName: "ldaxp" },
  { group: "ldst:atomic", label: "stlxp w3, x0, x1, [x2]", word: 0xc8238440, opClass: "atomic", opName: "stlxp" },
  { group: "ldst:atomic", label: "ldar x0, [x1]", word: 0xc8dffc20, opClass: "atomic", opName: "ldar" },
  { group: "ldst:atomic", label: "ldarb w0, [x1]", word: 0x08dffc20, opClass: "atomic", opName: "ldarb" },
  { group: "ldst:atomic", label: "stlr w0, [x1]", word: 0x889ffc20, opClass: "atomic", opName: "stlr" },
  { group: "ldst:atomic", label: "stlrh w0, [x1]", word: 0x489ffc20, opClass: "atomic", opName: "stlrh" },
  { group: "ldst:atomic", label: "cas w0, w1, [x2]", word: 0x88a07c41, opClass: "atomic", opName: "cas" },
  { group: "ldst:atomic", label: "casal x0, x1, [x2]", word: 0xc8e0fc41, opClass: "atomic", opName: "casal" },
  { group: "ldst:atomic", label: "casalb w0, w1, [x2]", word: 0x08e0fc41, opClass: "atomic", opName: "casalb" },
  { group: "ldst:atomic", label: "caspal x0, x1, x2, x3, [x4]", word: 0x4860fc82, opClass: "atomic", opName: "caspal" },
  { group: "ldst:atomic", label: "swpal x0, x1, [x2]", word: 0xf8e08041, opClass: "atomic", opName: "swpal" },
  { group: "ldst:atomic", label: "ldaddal x0, x1, [x2]", word: 0xf8e00041, opClass: "atomic", opName: "ldaddal" },
  { group: "ldst:atomic", label: "stadd x0, [x2]", word: 0xf820005f, opClass: "atomic", opName: "stadd" },
  { group: "ldst:atomic", label: "staddl x0, [x2]", word: 0xf860005f, opClass: "atomic", opName: "staddl" },
  { group: "ldst:atomic", label: "ldaddal x0, xzr, [x2]", word: 0xf8e0005f, opClass: "atomic", opName: "ldaddal" },
  { group: "ldst:atomic", label: "ldclr x0, x1, [x2]", word: 0xf8201041, opClass: "atomic", opName: "ldclr" },
  { group: "ldst:atomic", label: "ldeor x0, x1, [x2]", word: 0xf8202041, opClass: "atomic", opName: "ldeor" },
  { group: "ldst:atomic", label: "ldset x0, x1, [x2]", word: 0xf8203041, opClass: "atomic", opName: "ldset" },
  { group: "ldst:atomic", label: "ldsmax x0, x1, [x2]", word: 0xf8204041, opClass: "atomic", opName: "ldsmax" },
  { group: "ldst:atomic", label: "ldumin x0, x1, [x2]", word: 0xf8207041, opClass: "atomic", opName: "ldumin" },

  // NEON widening shifts and three-different widening adds
  { group: "neon:widen", label: "uxtl v0.8h, v1.8b", word: 0x2f08a420, opClass: "neon_shift", opName: "uxtl" },
  { group: "neon:widen", label: "uxtl2 v0.8h, v1.16b", word: 0x6f08a420, opClass: "neon_shift", opName: "uxtl2" },
  { group: "neon:widen", label: "uxtl v0.4s, v1.4h", word: 0x2f10a420, opClass: "neon_shift", opName: "uxtl" },
  { group: "neon:widen", label: "uxtl2 v0.2d, v1.4s", word: 0x6f20a420, opClass: "neon_shift", opName: "uxtl2" },
  { group: "neon:widen", label: "sxtl v0.8h, v1.8b", word: 0x0f08a420, opClass: "neon_shift", opName: "sxtl" },
  { group: "neon:widen", label: "sxtl2 v0.4s, v1.8h", word: 0x4f10a420, opClass: "neon_shift", opName: "sxtl2" },
  { group: "neon:widen", label: "sxtl v0.2d, v1.2s", word: 0x0f20a420, opClass: "neon_shift", opName: "sxtl" },
  { group: "neon:widen", label: "ushll v0.8h, v1.8b, #3", word: 0x2f0ba420, opClass: "neon_shift", opName: "ushll" },
  { group: "neon:widen", label: "ushll2 v0.4s, v1.8h, #5", word: 0x6f15a420, opClass: "neon_shift", opName: "ushll2" },
  { group: "neon:widen", label: "ushll v0.2d, v1.2s, #31", word: 0x2f3fa420, opClass: "neon_shift", opName: "ushll" },
  { group: "neon:widen", label: "sshll v0.4s, v1.4h, #9", word: 0x0f19a420, opClass: "neon_shift", opName: "sshll" },
  { group: "neon:widen", label: "sshll2 v0.2d, v1.4s, #31", word: 0x4f3fa420, opClass: "neon_shift", opName: "sshll2" },
  { group: "neon:widen", label: "shll v0.8h, v1.8b, #8", word: 0x2e213820, opClass: "neon_shift", opName: "shll" },
  { group: "neon:widen", label: "shll2 v0.4s, v1.8h, #16", word: 0x6e613820, opClass: "neon_shift", opName: "shll2" },
  { group: "neon:widen", label: "shll v0.2d, v1.2s, #32", word: 0x2ea13820, opClass: "neon_shift", opName: "shll" },
  { group: "neon:widen", label: "shll2 v0.2d, v1.4s, #32", word: 0x6ea13820, opClass: "neon_shift", opName: "shll2" },
  { group: "neon:widen", label: "saddl v0.8h, v1.8b, v2.8b", word: 0x0e220020, opClass: "neon_arith", opName: "saddl" },
  { group: "neon:widen", label: "saddl2 v0.4s, v1.8h, v2.8h", word: 0x4e620020, opClass: "neon_arith", opName: "saddl2" },
  { group: "neon:widen", label: "saddl v0.2d, v1.2s, v2.2s", word: 0x0ea20020, opClass: "neon_arith", opName: "saddl" },
  { group: "neon:widen", label: "uaddl v0.8h, v1.8b, v2.8b", word: 0x2e220020, opClass: "neon_arith", opName: "uaddl" },
  { group: "neon:widen", label: "uaddl2 v0.2d, v1.4s, v2.4s", word: 0x6ea20020, opClass: "neon_arith", opName: "uaddl2" },
  { group: "neon:widen", label: "saddw v0.8h, v1.8h, v2.8b", word: 0x0e221020, opClass: "neon_arith", opName: "saddw" },
  { group: "neon:widen", label: "saddw2 v0.4s, v1.4s, v2.8h", word: 0x4e621020, opClass: "neon_arith", opName: "saddw2" },
  { group: "neon:widen", label: "uaddw v0.2d, v1.2d, v2.2s", word: 0x2ea21020, opClass: "neon_arith", opName: "uaddw" },
  { group: "neon:widen", label: "uaddw2 v0.2d, v1.2d, v2.4s", word: 0x6ea21020, opClass: "neon_arith", opName: "uaddw2" },
  { group: "neon:widen", label: "smull v0.8h, v1.8b, v2.8b", word: 0x0e22c020, opClass: "neon_arith", opName: "smull" },
  { group: "neon:widen", label: "smull2 v0.4s, v1.8h, v2.8h", word: 0x4e62c020, opClass: "neon_arith", opName: "smull2" },
  { group: "neon:widen", label: "umull v0.2d, v1.2s, v2.2s", word: 0x2ea2c020, opClass: "neon_arith", opName: "umull" },
  { group: "neon:widen", label: "umull2 v0.2d, v1.4s, v2.4s", word: 0x6ea2c020, opClass: "neon_arith", opName: "umull2" },
  { group: "neon:widen", label: "smlal v0.8h, v1.8b, v2.8b", word: 0x0e228020, opClass: "neon_arith", opName: "smlal" },
  { group: "neon:widen", label: "smlal2 v0.4s, v1.8h, v2.8h", word: 0x4e628020, opClass: "neon_arith", opName: "smlal2" },
  { group: "neon:widen", label: "umlal v0.2d, v1.2s, v2.2s", word: 0x2ea28020, opClass: "neon_arith", opName: "umlal" },
  { group: "neon:widen", label: "umlal2 v0.2d, v1.4s, v2.4s", word: 0x6ea28020, opClass: "neon_arith", opName: "umlal2" },
  { group: "neon:widen", label: "smlsl v0.8h, v1.8b, v2.8b", word: 0x0e22a020, opClass: "neon_arith", opName: "smlsl" },
  { group: "neon:widen", label: "smlsl2 v0.4s, v1.8h, v2.8h", word: 0x4e62a020, opClass: "neon_arith", opName: "smlsl2" },
  { group: "neon:widen", label: "umlsl v0.2d, v1.2s, v2.2s", word: 0x2ea2a020, opClass: "neon_arith", opName: "umlsl" },
  { group: "neon:widen", label: "umlsl2 v0.2d, v1.4s, v2.4s", word: 0x6ea2a020, opClass: "neon_arith", opName: "umlsl2" },
  { group: "neon:dotprod", label: "sdot v0.2s, v1.8b, v2.8b", word: 0x0e829420, opClass: "neon_arith", opName: "sdot" },
  { group: "neon:dotprod", label: "sdot v0.4s, v1.16b, v2.16b", word: 0x4e829420, opClass: "neon_arith", opName: "sdot" },
  { group: "neon:dotprod", label: "udot v0.2s, v1.8b, v2.8b", word: 0x2e829420, opClass: "neon_arith", opName: "udot" },
  { group: "neon:dotprod", label: "udot v0.4s, v1.16b, v2.16b", word: 0x6e829420, opClass: "neon_arith", opName: "udot" },
];

const NEGATIVE_FIXTURES: readonly NegativeFixture[] = [
  // Group 0: Reserved / UDF
  { group: "reserved", label: "udf #0 (all zeros)", word: 0x00000000, code: "opcode-not-allowed" },
  { group: "reserved", label: "udf #0xffff", word: 0x0000ffff, code: "opcode-not-allowed" },
  { group: "reserved", label: "unallocated op0=0", word: 0x00010000, code: "undecodable" },

  // Group 1: Data Processing — Immediate
  { group: "dp-imm:addsub", label: "MTE addg (op0_dp=011)", word: 0x91800000, code: "undecodable" },
  { group: "dp-imm:logical", label: "32-bit logical imm with N=1", word: 0x12400000, code: "undecodable" },
  { group: "dp-imm:logical", label: "logical imm all-ones imms=63", word: 0x9240fc00, code: "undecodable" },
  { group: "dp-imm:logical", label: "logical imm N=0 imms=63", word: 0x9200fc00, code: "undecodable" },
  { group: "dp-imm:movwide", label: "mov-wide unallocated opc=01", word: 0xb2800000, code: "undecodable" },
  { group: "dp-imm:movwide", label: "32-bit movz hw=2", word: 0x52c00000, code: "undecodable" },
  { group: "dp-imm:bitfield", label: "bitfield opc=11", word: 0xf3400000, code: "undecodable" },
  { group: "dp-imm:bitfield", label: "bitfield N != sf", word: 0xd3000000, code: "undecodable" },
  { group: "dp-imm:bitfield", label: "32-bit bitfield immr=32", word: 0x53200000, code: "undecodable" },
  { group: "dp-imm:extract", label: "extr N != sf", word: 0x93800000, code: "undecodable" },
  { group: "dp-imm:extract", label: "32-bit extr imms=32", word: 0x13808000, code: "undecodable" },

  // Group 2: Branches, Exception Generation, System
  { group: "branch:cond", label: "bc.cond (bit 4 = 1)", word: 0x54000010, code: "opcode-not-allowed" },
  { group: "branch:reg", label: "blraa x0, x1 (authenticated indirect call)", word: 0xd73f0801, code: "undecodable" },
  { group: "branch:reg", label: "eret (privileged)", word: 0xd69f03e0, code: "opcode-not-allowed" },
  { group: "branch:exc", label: "brk #0 trap padding", word: ARM64_TRAP_WORD, code: "opcode-not-allowed" },
  { group: "branch:exc", label: "brk #1 trap", word: 0xd4200020, code: "opcode-not-allowed" },
  { group: "branch:exc", label: "hlt #0", word: 0xd4400000, code: "opcode-not-allowed" },
  { group: "branch:exc", label: "hvc #0", word: 0xd4000002, code: "opcode-not-allowed" },
  { group: "branch:exc", label: "smc #0", word: 0xd4000003, code: "opcode-not-allowed" },
  { group: "branch:sys", label: "wfe hint (unsupported)", word: 0xd503205f, code: "opcode-not-allowed" },
  { group: "branch:sys", label: "msr nzcv, x0 (write sysreg refused)", word: 0xd51b4200, code: "opcode-not-allowed" },
  { group: "branch:sys", label: "barrier op2=3 unallocated", word: 0xd5033f7f, code: "opcode-not-allowed" },

  // Group 3: Data Processing — Register
  { group: "dp-reg:logical", label: "32-bit logical shift imm6=32", word: 0x0a008000, code: "undecodable" },
  { group: "dp-reg:addsub-shift", label: "add shifted reg shift=11", word: 0x8bc00000, code: "undecodable" },
  { group: "dp-reg:addsub-shift", label: "32-bit add shifted reg imm6=32", word: 0x0b008000, code: "undecodable" },
  { group: "dp-reg:addsub-ext", label: "add extended reg imm3=5", word: 0x8b201400, code: "undecodable" },
  { group: "dp-reg:addsub-ext", label: "add extended reg opt=01", word: 0x8b600000, code: "undecodable" },
  { group: "dp-reg:carry", label: "adc opcode2 != 0", word: 0x9a000400, code: "undecodable" },
  { group: "dp-reg:ccmp", label: "ccmp bit4=1", word: 0xfa411010, code: "undecodable" },
  { group: "dp-reg:csel", label: "csel bit11=1", word: 0x9a82b820, code: "undecodable" },
  { group: "dp-reg:dp2src", label: "dp2src unallocated opcode=0", word: 0x9ac20020, code: "undecodable" },
  { group: "dp-reg:dp1src", label: "32-bit rev opcode=3", word: 0x5ac00c20, code: "undecodable" },
  { group: "dp-reg:dp3src", label: "smulh with Ra=0", word: 0x9b420020, code: "undecodable" },
  { group: "dp-reg:dp3src", label: "32-bit smaddl", word: 0x1b220020, code: "undecodable" },

  // Group 4: Loads and Stores
  { group: "ldst:literal", label: "SIMD literal opc=3", word: 0xdc000000, code: "undecodable" },
  { group: "ldst:pair", label: "ldp x0, x0, [x1] identical targets", word: 0xa9400020, code: "undecodable" },
  { group: "ldst:pair", label: "ldp x0, x1, [x0], #16 writeback collision", word: 0xa8c10400, code: "undecodable" },
  { group: "ldst:pair", label: "stp x0, x1, [x0], #16 writeback collision", word: 0xa8810400, code: "undecodable" },
  { group: "ldst:pair", label: "ldnp x0, x0, [x2, #16] identical targets", word: 0xa8410040, code: "undecodable" },
  { group: "ldst:pair", label: "ldnp unallocated GPR opc=01", word: 0x68410440, code: "undecodable" },
  { group: "ldst:pair", label: "stnp unallocated GPR opc=01", word: 0x68010440, code: "undecodable" },
  { group: "ldst:uimm", label: "SIMD uimm size=1 opc=2", word: 0x7d800000, code: "undecodable" },
  { group: "ldst:imm9", label: "prfm post-index mode=01 unallocated", word: 0xf8800400, code: "undecodable" },
  { group: "ldst:imm9", label: "prfm pre-index mode=11 unallocated", word: 0xf8800c00, code: "undecodable" },
  { group: "ldst:imm9", label: "ldtr unprivileged load", word: 0xf8400800, code: "opcode-not-allowed" },
  { group: "ldst:imm9", label: "ldr x0, [x0], #8 writeback collision", word: 0xf8408400, code: "undecodable" },
  { group: "ldst:regoff", label: "ldr reg-offset invalid option=000", word: 0xf8620800, code: "undecodable" },
  { group: "ldst:regoff", label: "rprfm (prfm register rt=24 unsupported)", word: 0xf8a14818, code: "undecodable" },
  { group: "ldst:excl", label: "ldxr with Rs != 31", word: 0xc85e7c20, code: "undecodable" },
  { group: "ldst:excl", label: "ldxr with Rt2 != 31", word: 0xc85f7820, code: "undecodable" },
  { group: "ldst:excl", label: "ldar with Rs != 31", word: 0xc8defc20, code: "undecodable" },
  { group: "ldst:excl", label: "ldaxp identical targets", word: 0xc87f8040, code: "undecodable" },
  { group: "ldst:atomic", label: "casp odd Rs", word: 0x48217c40, code: "undecodable" },
  { group: "ldst:atomic", label: "casp odd Rt", word: 0x48207c41, code: "undecodable" },
  { group: "ldst:atomic", label: "LSE o3=1 unallocated opc=1", word: 0xf8209041, code: "undecodable" },
  { group: "neon:narrow", label: "shrn immh=8 (64-bit unallocated)", word: 0x0f408420, code: "undecodable" },
  { group: "neon:pairwise", label: "addp 64-bit D lane (size=3, Q=0)", word: 0x0ee2bc20, code: "undecodable" },
  { group: "neon:pairwise", label: "saddlp reserved size=3, Q=0", word: 0x0ee02820, code: "undecodable" },
  { group: "neon:pairwise", label: "saddlp reserved size=3, Q=1", word: 0x4ee02820, code: "undecodable" },
  { group: "neon:pairwise", label: "uaddlp reserved size=3, Q=0", word: 0x2ee02820, code: "undecodable" },
  { group: "neon:pairwise", label: "uaddlp reserved size=3, Q=1", word: 0x6ee02820, code: "undecodable" },
  { group: "neon:pairwise", label: "sadalp reserved size=3, Q=0", word: 0x0ee06820, code: "undecodable" },
  { group: "neon:pairwise", label: "sadalp reserved size=3, Q=1", word: 0x4ee06820, code: "undecodable" },
  { group: "neon:pairwise", label: "uadalp reserved size=3, Q=0", word: 0x2ee06820, code: "undecodable" },
  { group: "neon:pairwise", label: "uadalp reserved size=3, Q=1", word: 0x6ee06820, code: "undecodable" },

  // Group 5: Scalar FP & Advanced SIMD (NEON)
  { group: "fp:3src", label: "fp3src ftype=10", word: 0x1f800000, code: "undecodable" },
  { group: "fp:2src", label: "fp2src unallocated opcode=9", word: 0x1e229820, code: "undecodable" },
  { group: "fp:1src", label: "fcvt s->s (opcode=4, ftype=0)", word: 0x1e224020, code: "undecodable" },
  { group: "fp:cmp", label: "fcmp #0.0 with Rm=1", word: 0x1e212008, code: "undecodable" },
  { group: "fp:csel", label: "fcsel ftype=11", word: 0x1ee2bc20, code: "undecodable" },
  { group: "fp:cvt", label: "fmov x0, s1 width mismatch", word: 0x9e260020, code: "undecodable" },
  { group: "fp:imm", label: "fp_imm Rn != 0", word: 0x1e2e1020, code: "undecodable" },
  { group: "neon:3same", label: "add v0.1d (size=3, Q=0)", word: 0x0ee28420, code: "undecodable" },
  { group: "neon:3same", label: "mul v0.2d (size=3)", word: 0x4ee29c20, code: "undecodable" },
  { group: "neon:3same", label: "fmlal FP16 ext (U=0, opcode=29)", word: 0x4e22ec20, code: "undecodable" },
  { group: "neon:copy", label: "dup imm5=0", word: 0x4e000c20, code: "undecodable" },
  { group: "neon:copy", label: "64-bit dup elem D lane", word: 0x0e080420, code: "undecodable" },
  { group: "neon:copy", label: "ins general with Q=0", word: 0x0e011c20, code: "undecodable" },
  { group: "neon:perm", label: "permute opcode=0", word: 0x4e020820, code: "undecodable" },
  { group: "neon:perm", label: "64-bit permute D lane", word: 0x0ec22820, code: "undecodable" },
  { group: "neon:ext", label: "64-bit ext imm4=8", word: 0x2e024020, code: "undecodable" },
  { group: "neon:2misc", label: "64-bit abs D lane", word: 0x0ee0b820, code: "undecodable" },
  { group: "neon:across", label: "64-bit addv 2s", word: 0x0eb1b820, code: "undecodable" },
  { group: "neon:across", label: "64-bit saddlv 2s", word: 0x0eb03820, code: "undecodable" },
  { group: "neon:across", label: "saddlv reserved size=3", word: 0x4ef03820, code: "undecodable" },
  { group: "neon:across", label: "64-bit uaddlv 2s", word: 0x2eb03820, code: "undecodable" },
  { group: "neon:across", label: "uaddlv reserved size=3", word: 0x6ef03820, code: "undecodable" },
  { group: "neon:modimm", label: "modimm o2 bit=1 (bit 11)", word: 0x4f00ec00, code: "undecodable" },
  { group: "neon:modimm", label: "fmov 64-bit modimm Q=0", word: 0x2f00f400, code: "undecodable" },
  { group: "neon:shimm", label: "64-bit shl 1d (immh=8, Q=0)", word: 0x0f475420, code: "undecodable" },
  { group: "neon:shimm", label: "shimm unallocated opcode=15", word: 0x4f0b7c20, code: "undecodable" },
  { group: "neon:scalar", label: "scalar frecps with U=1 (unallocated)", word: 0x7e21fc02, code: "undecodable" },
  { group: "neon:scalar", label: "scalar two-reg misc hiSize=0 opcode=31 (unallocated)", word: 0x5e21f820, code: "undecodable" },
  { group: "neon:widen", label: "sshll immh=8 (64-bit unallocated)", word: 0x0f40a420, code: "undecodable" },
  { group: "neon:widen", label: "ushll2 immh=8 (64-bit unallocated)", word: 0x6f40a420, code: "undecodable" },
  { group: "neon:widen", label: "shll reserved size=3, Q=0", word: 0x2ee13820, code: "undecodable" },
  { group: "neon:widen", label: "shll2 reserved size=3, Q=1", word: 0x6ee13820, code: "undecodable" },
  { group: "neon:widen", label: "two-reg misc U=0 opcode=19 unallocated", word: 0x0e213820, code: "undecodable" },
  { group: "neon:widen", label: "saddl reserved size=3, Q=0", word: 0x0ee20020, code: "undecodable" },
  { group: "neon:widen", label: "uaddl2 reserved size=3, Q=1", word: 0x6ee20020, code: "undecodable" },
  { group: "neon:widen", label: "saddw reserved size=3, Q=0", word: 0x0ee21020, code: "undecodable" },
  { group: "neon:widen", label: "uaddw2 reserved size=3, Q=1", word: 0x6ee21020, code: "undecodable" },
  { group: "neon:widen", label: "three-diff unallocated opcode=15", word: 0x0e22f020, code: "undecodable" },
  { group: "neon:widen", label: "three-diff valid but unsupported ssubl", word: 0x0e222020, code: "undecodable" },
  { group: "neon:widen", label: "smull reserved size=3, Q=0", word: 0x0ee2c020, code: "undecodable" },
  { group: "neon:widen", label: "umull2 reserved size=3, Q=1", word: 0x6ee2c020, code: "undecodable" },
  { group: "neon:widen", label: "smlal reserved size=3, Q=0", word: 0x0ee28020, code: "undecodable" },
  { group: "neon:widen", label: "umlal2 reserved size=3, Q=1", word: 0x6ee28020, code: "undecodable" },
  { group: "neon:widen", label: "smlsl reserved size=3, Q=0", word: 0x0ee2a020, code: "undecodable" },
  { group: "neon:widen", label: "umlsl2 reserved size=3, Q=1", word: 0x6ee2a020, code: "undecodable" },
  { group: "neon:dotprod", label: "sdot invalid size=0", word: 0x0e029420, code: "undecodable" },
  { group: "neon:dotprod", label: "sdot invalid size=1", word: 0x4e429420, code: "undecodable" },
  { group: "neon:dotprod", label: "udot invalid size=3", word: 0x6ec29420, code: "undecodable" },
  { group: "neon:dotprod", label: "sdot wrong opcode bit10=0", word: 0x4e829020, code: "undecodable" },
];

test("zerolang-leaf-arm64-v1 and zerolang-neon-arm64-v1 ABI constants match specification", () => {
  assert.equal(LEAF_ARM64_PROFILE.id, "zerolang-leaf-arm64-v1");
  assert.equal(LEAF_ARM64_PROFILE.target, "linux-aarch64");
  assert.equal(LEAF_ARM64_PROFILE.trapWord, 0xd4200000);
  assert.deepEqual(LEAF_ARM64_PROFILE.trapBytes, [0x00, 0x00, 0x20, 0xd4]);
  assert.deepEqual(ARM64_TRAP_BYTES, [0x00, 0x00, 0x20, 0xd4]);
  assert.equal(LEAF_ARM64_PROFILE.inputPointerReg, "x0");
  assert.equal(LEAF_ARM64_PROFILE.inputLengthReg, "x1");
  assert.equal(LEAF_ARM64_PROFILE.resultReg, "x0");
  assert.equal(LEAF_ARM64_PROFILE.redZoneBytes, 0);
  assert.deepEqual(LEAF_ARM64_PROFILE.forbiddenRegs, ["x18"]);
  assert.deepEqual(ARM64_FORBIDDEN_REGS, ["x18"]);
  assert.equal(LEAF_ARM64_PROFILE.maxLeafBytes, 256);

  assert.equal(NEON_ARM64_PROFILE.id, "zerolang-neon-arm64-v1");
  assert.equal(NEON_ARM64_PROFILE.maxLeafBytes, 4096);
  assert.equal(NEON_ARM64_PROFILE.redZoneBytes, 0);
  assert.equal(NEON_ARM64_PROFILE.trapWord, 0xd4200000);
  assert.deepEqual(NEON_ARM64_PROFILE.forbiddenRegs, ["x18"]);

  assert.equal(arm64ProfileById("zerolang-leaf-arm64-v1"), LEAF_ARM64_PROFILE);
  assert.equal(arm64ProfileById("zerolang-neon-arm64-v1"), NEON_ARM64_PROFILE);
  assert.equal(arm64ProfileById("unknown-arm64"), null);
});

test("both decoders enforce fixed 4-byte word framing", () => {
  const empty1 = decodeArm64Leaf([]);
  const empty2 = decodeArm64WithOracle([]);
  assert.equal(empty1.ok, true);
  assert.equal(empty2.ok, true);
  if (empty1.ok && empty2.ok) {
    assert.equal(empty1.insns.length, 0);
    assert.equal(empty2.insns.length, 0);
  }
  for (const badLen of [1, 2, 3, 5, 6, 7]) {
    const bytes = new Array<number>(badLen).fill(0x1f);
    const r1 = decodeArm64Leaf(bytes);
    const r2 = decodeArm64WithOracle(bytes);
    assert.equal(r1.ok, false, `decodeArm64Leaf should fail on ${badLen} bytes`);
    assert.equal(r2.ok, false, `decodeArm64WithOracle should fail on ${badLen} bytes`);
  }
});

test("positive fixtures decode and cross-check across every A64 base and NEON group", () => {
  for (const fx of POSITIVE_FIXTURES) {
    const insn = decodeValid(fx.word);
    assert.equal(insn.length, 4, `${fx.label}: fixed 4-byte length`);
    assert.equal(insn.opClass, fx.opClass, `${fx.group} (${fx.label}): opClass`);
    assert.equal(insn.opName, fx.opName, `${fx.group} (${fx.label}): opName`);
  }
});

test("negative fixtures fail closed in both decoders across every A64 base and NEON group", () => {
  for (const fx of NEGATIVE_FIXTURES) {
    expectRejected(fx.word, fx.code);
  }
});

test("movz and movn with shift 48 decode exact safe integers and preserve (immediateLo, immediateHi) above 2^53 - 1", () => {
  // movz x2, #0, lsl #48 -> immediate 0
  const movzZero = decodeValid(0xd2e00002);
  assert.equal(movzZero.opName, "movz");
  assert.equal(movzZero.immediate, 0);
  assert.equal(movzZero.immediateLo, 0);
  assert.equal(movzZero.immediateHi, 0);

  // movz x2, #1, lsl #48 -> immediate 2^48
  const movzOne = decodeValid(0xd2e00022);
  assert.equal(movzOne.opName, "movz");
  assert.equal(movzOne.immediate, 281474976710656);
  assert.equal(movzOne.immediateLo, 0);
  assert.equal(movzOne.immediateHi, 0x00010000);

  // movz x2, #31, lsl #48 -> immediate 31 * 2^48 (exact safe integer < 2^53)
  const movz31 = decodeValid(0xd2e003e2);
  assert.equal(movz31.opName, "movz");
  assert.equal(movz31.immediate, 31 * 281474976710656);
  assert.equal(Number.isSafeInteger(movz31.immediate), true);
  assert.equal(movz31.immediateLo, 0);
  assert.equal(movz31.immediateHi, 0x001f0000);

  // movz x2, #32, lsl #48 -> 2^53 exceeds MAX_SAFE_INTEGER, stays null, but (lo, hi) is exact
  const movz32 = decodeValid(0xd2e00402);
  assert.equal(movz32.opName, "movz");
  assert.equal(movz32.immediate, null);
  assert.equal(movz32.immediateLo, 0);
  assert.equal(movz32.immediateHi, 0x00200000);

  // movz x2, #0xffff, lsl #48 -> immediate null, (lo, hi) = (0, 0xffff0000)
  const movzMax = decodeValid(0xd2ffffe2);
  assert.equal(movzMax.opName, "movz");
  assert.equal(movzMax.immediate, null);
  assert.equal(movzMax.immediateLo, 0);
  assert.equal(movzMax.immediateHi, 0xffff0000);

  // movn x2, #0, lsl #48 -> immediate -1, (lo, hi) = (0xffffffff, 0xffffffff)
  const movnZero = decodeValid(0x92e00002);
  assert.equal(movnZero.opName, "movn");
  assert.equal(movnZero.immediate, -1);
  assert.equal(movnZero.immediateLo, 0xffffffff);
  assert.equal(movnZero.immediateHi, 0xffffffff);

  // movn x2, #32, lsl #48 -> exceeds safe integer range, immediate null, (lo, hi) = (0xffffffff, 0xffdfffff)
  const movn32 = decodeValid(0x92e00402);
  assert.equal(movn32.opName, "movn");
  assert.equal(movn32.immediate, null);
  assert.equal(movn32.immediateLo, 0xffffffff);
  assert.equal(movn32.immediateHi, 0xffdfffff);

  // 32-bit movz/movn zero-extend high 32 bits
  const movz32Bit = decodeValid(0x52b579a2); // movz w2, #0xabcd, lsl #16
  assert.equal(movz32Bit.immediateLo, 0xabcd0000);
  assert.equal(movz32Bit.immediateHi, 0);
  const movn32Bit = decodeValid(0x12b579a2); // movn w2, #0xabcd, lsl #16
  assert.equal(movn32Bit.immediateLo, 0x5432ffff);
  assert.equal(movn32Bit.immediateHi, 0);

  // movk inserts a 16-bit lane rather than a full 64-bit constant, so (lo, hi) stay null
  const movk48 = decodeValid(0xf2e24682); // movk x2, #0x1234, lsl #48
  assert.equal(movk48.opName, "movk");
  assert.equal(movk48.immediate, 0x1234);
  assert.equal(movk48.immediateLo, null);
  assert.equal(movk48.immediateHi, null);

  // Three-different diagnostics distinguish unsupported ARMv8.0 ops from unallocated encodings.
  const unsupported = decodeArm64Leaf(wordToBytes(0x0e222020)); // ssubl v0.8h, v1.8b, v2.8b
  assert.equal(unsupported.ok, false);
  if (!unsupported.ok) {
    assert.match(unsupported.message, /not supported/);
  }
  const unalloc = decodeArm64Leaf(wordToBytes(0x0ee20020)); // saddl size=3
  assert.equal(unalloc.ok, false);
  if (!unalloc.ok) {
    assert.match(unalloc.message, /unallocated/);
  }
});

test("the oracle prints bitfield aliases as lsb and width, never the raw immr and imms", () => {
  // Every word below was assembled from the text beside it with the AArch64 assembler, so
  // the expected operands and the encoding are checked against each other: `bfi x0, x1, #4,
  // #8` encodes immr 60, imms 7, while `ubfx x0, x1, #4, #8` encodes immr 4, imms 11 and
  // spans immr..imms. A left-shifting alias places the field at `(-immr) mod size`.
  const cases = [
    { word: 0x93780c20, mnemonic: "sbfiz", operands: "x0, x1, #8, #4" },
    { word: 0x93443c20, mnemonic: "sbfx", operands: "x0, x1, #4, #12" },
    { word: 0x93442c20, mnemonic: "sbfx", operands: "x0, x1, #4, #8" },
    { word: 0xd3780c20, mnemonic: "ubfiz", operands: "x0, x1, #8, #4" },
    { word: 0xd3443c20, mnemonic: "ubfx", operands: "x0, x1, #4, #12" },
    { word: 0xd3442c20, mnemonic: "ubfx", operands: "x0, x1, #4, #8" },
    { word: 0x53082c20, mnemonic: "ubfx", operands: "w0, w1, #8, #4" },
    { word: 0xb37c1c20, mnemonic: "bfi", operands: "x0, x1, #4, #8" },
    { word: 0x331c1c20, mnemonic: "bfi", operands: "w0, w1, #4, #8" },
    { word: 0xb37c1fe0, mnemonic: "bfc", operands: "x0, #4, #8" },
    { word: 0xb3443c20, mnemonic: "bfxil", operands: "x0, x1, #4, #12" },
    { word: 0xb3442c20, mnemonic: "bfxil", operands: "x0, x1, #4, #8" },
  ];
  for (const one of cases) {
    const res = decodeArm64WithOracle(wordsToBytes([one.word]));
    assert.equal(res.ok, true, `0x${one.word.toString(16)}: oracle decode failed`);
    const insn = res.insns[0];
    assert.equal(insn?.mnemonic, one.mnemonic, `0x${one.word.toString(16)}: mnemonic`);
    assert.equal(insn?.operands, one.operands, `0x${one.word.toString(16)}: operands`);
  }
});

test("stack delta, branch targets, and x18 / policy refusals behave as specified", () => {
  // Stack pointer adjustments and callee-save pair prologue/epilogue.
  assert.equal(decodeValid(0xd10043ff).stackDelta, -16); // sub sp, sp, #16
  assert.equal(decodeValid(0x910043ff).stackDelta, 16);  // add sp, sp, #16
  assert.equal(decodeValid(0xa9bf7bfd).stackDelta, -16); // stp x29, x30, [sp, #-16]!
  assert.equal(decodeValid(0xa8c17bfd).stackDelta, 16);  // ldp x29, x30, [sp], #16
  assert.equal(decodeValid(0xf81f0fe0).stackDelta, -16); // str x0, [sp, #-16]!
  assert.equal(decodeValid(0xf84107e0).stackDelta, 16);  // ldr x0, [sp], #16

  // Branch target arithmetic at non-zero offsets.
  const branchSeq = wordsToBytes([
    0xd503201f, // 0x00: nop
    0x14000002, // 0x04: b +8 -> 0x0c
    0x54ffffe0, // 0x08: b.eq -4 -> 0x04
    0xd65f03c0, // 0x0c: ret
  ]);
  const seqDec = decodeArm64Leaf(branchSeq);
  assert.equal(seqDec.ok, true);
  if (seqDec.ok) {
    assert.equal(seqDec.insns[1]?.branchTarget, 0x0c);
    assert.equal(seqDec.insns[2]?.branchTarget, 0x04);
    const checked = crossCheckArm64(branchSeq, seqDec.insns);
    assert.equal(checked.ok, true);
    if (checked.ok) {
      assert.equal(checked.oracle, ORACLE_ARM64_NAME);
      assert.equal(checked.checked, 4);
    }
  }

  // Platform register x18 / w18 is decoded as valid A64, then refused by BOTH profiles.
  const x18Cases: readonly number[] = [
    0x91000252, // add x18, x18, #0 (dst + src)
    0xaa1203e0, // mov x0, x18 (src)
    0xaa0003f2, // mov x18, x0 (dst)
    0x2a1203e0, // mov w0, w18 (32-bit read)
    0xf9400240, // ldr x0, [x18] (memory base)
    0xf8626a40, // ldr x0, [x18, x2] (memory base)
    0xf8726800, // ldr x0, [x0, x18] (memory index)
  ];
  for (const word of x18Cases) {
    const insn = decodeValid(word);
    const vLeaf = arm64LeafProfileVerdict(insn);
    const vNeon = arm64NeonProfileVerdict(insn);
    assert.equal(vLeaf.ok, false, `leaf profile must refuse x18 word 0x${word.toString(16)}`);
    assert.equal(vNeon.ok, false, `NEON profile must refuse x18 word 0x${word.toString(16)}`);
    if (vLeaf.ok === false) assert.match(vLeaf.message, /x18/);
    if (vNeon.ok === false) assert.match(vNeon.message, /x18/);
  }

  // svc, adr, adrp, ret x16, ret xzr, barriers, yield, mrs, atomics, and decode-only NEON
  // shrn/shrn2/addp are decoded then refused fail-closed by BOTH leaf and NEON profiles.
  const decodeOnlyRefused: readonly number[] = [
    0xd4000001, // svc #0
    0x10000080, // adr x0, +0x10
    0xb0000001, // adrp x1, +0x1000
    0xd61f0000, // br x0
    0xd65f0200, // ret x16
    0xd65f03e0, // ret xzr
    0xd503203f, // yield
    0xd5033fbf, // dmb sy
    0xd5033b9f, // dsb ish
    0xd5033fdf, // isb
    0xd53bd041, // mrs x1, tpidr_el0
    0xc85ffc20, // ldaxr x0, [x1]
    0xc802fc20, // stlxr w2, x0, [x1]
    0xc8dffc20, // ldar x0, [x1]
    0xc89ffc20, // stlr x0, [x1]
    0xc8e0fc41, // casal x0, x1, [x2]
    0x4860fc82, // caspal x0, x1, x2, x3, [x4]
    0xf8e08041, // swpal x0, x1, [x2]
    0xf8e00041, // ldaddal x0, x1, [x2]
    0xf820005f, // stadd x0, [x2]
  ];
  for (const word of decodeOnlyRefused) {
    const insn = decodeValid(word);
    assert.equal(arm64LeafProfileVerdict(insn).ok, false, `leaf profile must refuse 0x${word.toString(16)} (${insn.opName})`);
    assert.equal(arm64NeonProfileVerdict(insn).ok, false, `NEON profile must refuse 0x${word.toString(16)} (${insn.opName})`);
  }
  const neonAdmitted = [
    0x0f0c8420, // shrn v0.8b, v1.8h, #4
    0x4f0c8420, // shrn2 v0.16b, v1.8h, #4
    0x0e212820, // xtn v0.8b, v1.8h
    0x4e212820, // xtn2 v0.16b, v1.8h
    0x4e22bc20, // addp v0.16b, v1.16b, v2.16b
    0x5ef1b820, // addp d0, v1.2d
    0x0e202820, // saddlp v0.4h, v1.8b
    0x4ea02820, // saddlp v0.2d, v1.4s
    0x2e202820, // uaddlp v0.4h, v1.8b
    0x6ea02820, // uaddlp v0.2d, v1.4s
    0x0e206820, // sadalp v0.4h, v1.8b
    0x4ea06820, // sadalp v0.2d, v1.4s
    0x2e206820, // uadalp v0.4h, v1.8b
    0x6ea06820, // uadalp v0.2d, v1.4s
    0x6f0b5420, // sli v0.16b, v1.16b, #3
    0x6f0d4420, // sri v0.16b, v1.16b, #3
    0x4f3e1420, // ssra v0.4s, v1.4s, #2
    0x6f3e1420, // usra v0.4s, v1.4s, #2
    0x4c407000, // ld1 {v0.16b}, [x0]
    0x4cdf2000, // ld1 {v0.16b, v1.16b, v2.16b, v3.16b}, [x0], #64
    0x4c82a000, // st1 {v0.16b, v1.16b}, [x0], x2
    0x4d40c000, // ld1r {v0.16b}, [x0]
  ];
  for (const word of neonAdmitted) {
    const insn = decodeValid(word);
    assert.equal(arm64LeafProfileVerdict(insn).ok, false, `leaf profile must refuse 0x${word.toString(16)} (${insn.opName})`);
    assert.equal(arm64NeonProfileVerdict(insn).ok, true, `NEON profile must admit 0x${word.toString(16)} (${insn.opName})`);
  }

  // `ret xzr` reads no register, so it must not fall back to x30: it would return to
  // address zero. Both profiles name the register in the refusal.
  const retXzr = arm64LeafProfileVerdict(decodeValid(0xd65f03e0));
  assert.equal(retXzr.ok, false);
  if (retXzr.ok === false) assert.match(retXzr.message, /xzr/);
  assert.equal(arm64LeafProfileVerdict(decodeValid(0xd65f03c0)).ok, true);

  // NEON instructions are refused by zerolang-leaf-arm64-v1 and accepted by zerolang-neon-arm64-v1.
  const neonAdd = decodeValid(0x4ea28420); // add v0.4s, v1.4s, v2.4s
  assert.equal(arm64ProfileVerdictFor("zerolang-leaf-arm64-v1", neonAdd).ok, false);
  assert.equal(arm64ProfileVerdictFor("zerolang-neon-arm64-v1", neonAdd).ok, true);
  assert.equal(arm64ProfileVerdictFor("bogus-profile", neonAdd).ok, false);
});

test("cross-check detects swapped Rd/Rn/Rm and vector arrangement/width mismatches on widening NEON and DotProd", () => {
  const smullBytes = wordsToBytes([0x0e22c020]); // smull v0.8h, v1.8b, v2.8b
  const smullDec = decodeArm64Leaf(smullBytes);
  assert.equal(smullDec.ok, true);
  if (smullDec.ok) {
    assert.equal(crossCheckArm64(smullBytes, smullDec.insns).ok, true);
    const base = smullDec.insns[0]!;
    // Swapped Rd/Rn (same unordered register set {v0,v1,v2}, wrong order) -> decoder-disagreement.
    const swapped = crossCheckArm64(smullBytes, [{ ...base, dstReg: "v1", srcReg: "v0", writesRegs: ["v1"], readsRegs: ["v0", "v2"] }]);
    assert.equal(swapped.ok, false);
    if (!swapped.ok) assert.equal(swapped.code, "decoder-disagreement");
    // Wrong widening lane arrangement (4s/4h instead of 8h/8b) -> decoder-disagreement.
    const badArr = crossCheckArm64(smullBytes, [{ ...base, vecArrangements: ["4s", "4h", "4h"] }]);
    assert.equal(badArr.ok, false);
    if (!badArr.ok) assert.equal(badArr.code, "decoder-disagreement");
  }

  const sdotBytes = wordsToBytes([0x4e829420]); // sdot v0.4s, v1.16b, v2.16b
  const sdotDec = decodeArm64Leaf(sdotBytes);
  assert.equal(sdotDec.ok, true);
  if (sdotDec.ok) {
    assert.equal(crossCheckArm64(sdotBytes, sdotDec.insns).ok, true);
    const base = sdotDec.insns[0]!;
    // Swapped Rn/Rm on sdot -> decoder-disagreement.
    const swapped = crossCheckArm64(sdotBytes, [{ ...base, srcReg: "v2", srcReg2: "v1" }]);
    assert.equal(swapped.ok, false);
    if (!swapped.ok) assert.equal(swapped.code, "decoder-disagreement");
    // Wrong .2s arrangement on .4s sdot -> decoder-disagreement.
    const badLane = crossCheckArm64(sdotBytes, [{ ...base, vecArrangements: ["2s", "8b", "8b"] }]);
    assert.equal(badLane.ok, false);
    if (!badLane.ok) assert.equal(badLane.code, "decoder-disagreement");
    // Wrong opWidth (64 instead of 128) on .4s sdot -> decoder-disagreement.
    const badWidth = crossCheckArm64(sdotBytes, [{ ...base, opWidth: 64, srcWidth: 64 }]);
    assert.equal(badWidth.ok, false);
    if (!badWidth.ok) assert.equal(badWidth.code, "decoder-disagreement");
  }
});

test("realistic scalar and NEON leaf sequences decode, cross-check, and satisfy profile policies", () => {
  // Scalar leaf counting 0x0a bytes in (x0 = buf, x1 = len), returning count in x0:
  //   0x00: mov x2, x0           (aa0003e2)
  //   0x04: mov x0, #0           (d2800000)
  //   0x08: cbz x1, +0x1c (->24) (b40000e1)
  //   0x0c: ldrb w3, [x2], #1    (38401443)
  //   0x10: cmp w3, #0x0a        (7100287f)
  //   0x14: cset x4, eq          (9a9f17e4)
  //   0x18: add x0, x0, x4       (8b040000)
  //   0x1c: subs x1, x1, #1      (f1000421)
  //   0x20: b.ne -0x14 (->0x0c)  (54ffff61)
  //   0x24: ret                  (d65f03c0)
  const scalarLeaf = wordsToBytes([
    0xaa0003e2, 0xd2800000, 0xb40000e1, 0x38401443, 0x7100287f,
    0x9a9f17e4, 0x8b040000, 0xf1000421, 0x54ffff61, 0xd65f03c0,
  ]);
  const sDec = decodeArm64Leaf(scalarLeaf);
  assert.equal(sDec.ok, true);
  if (sDec.ok) {
    assert.equal(sDec.insns.length, 10);
    assert.equal(sDec.insns[2]?.branchTarget, 0x24);
    assert.equal(sDec.insns[8]?.branchTarget, 0x0c);
    assert.equal(crossCheckArm64(scalarLeaf, sDec.insns).ok, true);
    for (const insn of sDec.insns) {
      const verdict = arm64LeafProfileVerdict(insn);
      assert.equal(verdict.ok, true, `${insn.opName}: ${verdict.ok === false ? verdict.message : ""}`);
    }
  }

  // NEON sequence: movi v1.16b, #0x0a; ldr q0, [x0]; cmeq v0.16b, v0.16b, v1.16b;
  //                addv b0, v0.16b; umov w0, v0.b[0]; ret
  const neonLeaf = wordsToBytes([
    0x4f00e541, 0x3dc00000, 0x6e218c00, 0x4e31b800, 0x0e013c00, 0xd65f03c0,
  ]);
  const nDec = decodeArm64Leaf(neonLeaf);
  assert.equal(nDec.ok, true);
  if (nDec.ok) {
    assert.equal(crossCheckArm64(neonLeaf, nDec.insns).ok, true);
    for (const insn of nDec.insns) {
      assert.equal(arm64NeonProfileVerdict(insn).ok, true, `${insn.opName} should pass NEON profile`);
    }
    assert.equal(arm64LeafProfileVerdict(nDec.insns[0] as DecodedInsn).ok, false);
  }
});

test("cross-check catches disagreements in count, offset, length, class, and operand registers", () => {
  const addInsn = decodeValid(0x8b020020); // add x0, x1, x2
  const hex = addInsn.bytesHex;

  assert.equal(compareWithArm64Oracle([addInsn], []).length, 1);
  assert.equal(compareWithArm64Oracle([addInsn], [])[0]?.field, "count");

  const badOffset = compareWithArm64Oracle([addInsn], [
    { offset: 4, length: 4, bytesHex: hex, mnemonic: "add", operands: "x0, x1, x2" },
  ]);
  assert.equal(badOffset[0]?.field, "offset");

  const badLength = compareWithArm64Oracle([addInsn], [
    { offset: 0, length: 2, bytesHex: hex, mnemonic: "add", operands: "x0, x1, x2" },
  ]);
  assert.equal(badLength[0]?.field, "length");

  // Scalar add vs NEON add must disagree on class!
  const badClass = compareWithArm64Oracle([addInsn], [
    { offset: 0, length: 4, bytesHex: hex, mnemonic: "add", operands: "v0.4s, v1.4s, v2.4s" },
  ]);
  assert.equal(badClass[0]?.field, "class");

  // Wrong register identity.
  const badReg = compareWithArm64Oracle([addInsn], [
    { offset: 0, length: 4, bytesHex: hex, mnemonic: "add", operands: "x0, x1, x3" },
  ]);
  assert.equal(badReg[0]?.field, "operands");

  // Wrong register width (w2 vs x2).
  const badWidth = compareWithArm64Oracle([addInsn], [
    { offset: 0, length: 4, bytesHex: hex, mnemonic: "add", operands: "x0, x1, w2" },
  ]);
  assert.equal(badWidth[0]?.field, "operands");

  // sp vs xzr distinction.
  const addSp = decodeValid(0x910043ff); // add sp, sp, #0x10
  const spVsZr = compareWithArm64Oracle([addSp], [
    { offset: 0, length: 4, bytesHex: addSp.bytesHex, mnemonic: "add", operands: "xzr, xzr, #0x10" },
  ]);
  assert.equal(spVsZr[0]?.field, "operands");
});

test("logical bitmask decoder agrees across all 16,384 (sf, N, immr, imms) encodings", () => {
  let validCount = 0;
  let invalidCount = 0;
  for (let sf = 0; sf <= 1; sf++) {
    for (let n = 0; n <= 1; n++) {
      for (let immr = 0; immr < 64; immr++) {
        for (let imms = 0; imms < 64; imms++) {
          const word =
            ((sf << 31) | (0x24 << 23) | (n << 22) | (immr << 16) | (imms << 10) | (1 << 5) | 0) >>> 0;
          const bytes = wordToBytes(word);
          const d1 = decodeArm64Leaf(bytes);
          const d2 = decodeArm64WithOracle(bytes);
          const mask = decodeArm64Bitmask(n, imms, immr, sf === 1);
          assert.equal(d1.ok, d2.ok);
          assert.equal(d1.ok, mask !== null);
          if (d1.ok && d2.ok && mask !== null) {
            validCount += 1;
            assert.equal(d1.insns[0]?.immediateLo, mask.lo >>> 0);
            assert.equal(d1.insns[0]?.immediateHi, sf === 1 ? (mask.hi >>> 0) : 0);
            const hex1 =
              sf === 0 || mask.hi === 0
                ? "0x" + (mask.lo >>> 0).toString(16)
                : "0x" + (mask.hi >>> 0).toString(16) + (mask.lo >>> 0).toString(16).padStart(8, "0");
            const oracleImm = (d2.insns[0]?.operands.split("#")[1] ?? "").trim();
            assert.equal(oracleImm, hex1);
          } else {
            invalidCount += 1;
          }
        }
      }
    }
  }
  assert.equal(validCount, 11328);
  assert.equal(invalidCount, 5056);
});

test("64-bit AArch64 logical immediates above 2^53 - 1 preserve (immediateLo, immediateHi) and lift exactly", () => {
  const cases: { word: number; opName: string; lo: number; hi: number }[] = [
    { word: 0x9200f020, opName: "and", lo: 0x55555555, hi: 0x55555555 },
    { word: 0xb200f020, opName: "orr", lo: 0x55555555, hi: 0x55555555 },
    { word: 0xb200f3e0, opName: "mov", lo: 0x55555555, hi: 0x55555555 },
    { word: 0xd200f020, opName: "eor", lo: 0x55555555, hi: 0x55555555 },
    { word: 0xf200f020, opName: "ands", lo: 0x55555555, hi: 0x55555555 },
    { word: 0xf200f03f, opName: "tst", lo: 0x55555555, hi: 0x55555555 },
    { word: 0xb24103e0, opName: "mov", lo: 0x00000000, hi: 0x80000000 },
  ];
  for (const c of cases) {
    const insn = decodeValid(c.word);
    assert.equal(insn.opName, c.opName);
    assert.equal(insn.immediate, null);
    assert.equal(insn.immediateLo, c.lo);
    assert.equal(insn.immediateHi, c.hi);
    const lifted = liftArm64Insn(insn);
    assert.equal(lifted.tier, "exact");
    // Verify the lifted IR carries the exact 64-bit constant `(lo, hi)`.
    const json = JSON.stringify(lifted.stmts);
    assert.ok(json.includes(`"lo":${c.lo},"hi":${c.hi}`), `${c.opName}: expected exact (${c.lo}, ${c.hi}) in ${json}`);
  }
});

test("the two independent AArch64 decoders agree on 250,000 fuzzed 32-bit words", () => {
  // Deterministic xorshift32 PRNG.
  let state = 0x5eed1234 >>> 0;
  const nextU32 = (): number => {
    state = (state ^ ((state << 13) >>> 0)) >>> 0;
    state = (state ^ (state >>> 17)) >>> 0;
    state = (state ^ ((state << 5) >>> 0)) >>> 0;
    return state >>> 0;
  };

  // Structured masks covering every A64 base + NEON/FP family so the fuzz run exercises
  // both deep random noise and dense valid/near-valid encodings across every decoder group.
  const structuredMasks: readonly [number, number][] = [
    [0xfffffc1f, 0xd65f0000], [0xffe0001f, 0xd4000001], [0x7c000000, 0x14000000],
    [0xfffff01f, 0xd503301f], [0xfff00000, 0xd5300000],
    [0xff000010, 0x54000000], [0x7e000000, 0x34000000], [0x7e000000, 0x36000000],
    [0x1f000000, 0x10000000], [0x1f800000, 0x11000000], [0x1f800000, 0x12000000],
    [0x1f800000, 0x12800000], [0x1f800000, 0x13000000], [0x1f800000, 0x13800000],
    [0x3f000000, 0x08000000], [0x3f200c00, 0x38200000],
    [0x3b000000, 0x18000000], [0x3a000000, 0x28000000], [0x3b000000, 0x39000000],
    [0x3b200000, 0x38000000], [0x3b200c00, 0x38200800],
    [0x1f000000, 0x0a000000], [0x1f200000, 0x0b000000], [0x1fe00000, 0x0b200000],
    [0x1fe0fc00, 0x1a000000], [0x3fe00410, 0x3a400000], [0x3fe00800, 0x1a800000],
    [0x7fe00000, 0x1ac00000], [0x7fff0000, 0x5ac00000], [0x7f000000, 0x1b000000],
    [0xff000000, 0x1f000000], [0x7f20fc00, 0x1e200000], [0xff200c00, 0x1e200800],
    [0xff200c00, 0x1e200c00], [0xff207c00, 0x1e204000], [0xff20fc07, 0x1e202000],
    [0xff201fe0, 0x1e201000],
    [0x9f200400, 0x0e200400], [0x9fe08400, 0x0e000400], [0xbf208c00, 0x0e000800],
    [0xbfe08400, 0x2e000000], [0xbfe08c00, 0x0e000000], [0x9f3e0c00, 0x0e200800],
    [0x9f3e0c00, 0x0e300800], [0x9ff80c00, 0x0f000400], [0x9f800400, 0x0f000400],
    [0xfffffc00, 0x5ef1b800],
  ];

  const TOTAL = 250_000;
  let accepted = 0;
  let rejected = 0;
  const classesSeen = new Set<string>();

  for (let i = 0; i < TOTAL; i++) {
    let word = nextU32();
    // 150,000 structured words + 100,000 uniform random 32-bit words.
    if (i < 150_000) {
      const pair = structuredMasks[i % structuredMasks.length] as [number, number];
      word = ((word & ~pair[0]) | pair[1]) >>> 0;
    }
    const bytes = wordToBytes(word);
    const d1 = decodeArm64Leaf(bytes);
    const d2 = decodeArm64WithOracle(bytes);
    assert.equal(
      d1.ok,
      d2.ok,
      `accept/reject mismatch on case ${i} word 0x${word.toString(16).padStart(8, "0")}: ` +
        `d1=${d1.ok ? d1.insns[0]?.opName : d1.message}, d2=${d2.ok ? d2.insns[0]?.mnemonic : d2.message}`,
    );
    if (d1.ok) {
      accepted += 1;
      classesSeen.add((d1.insns[0] as DecodedInsn).opClass);
      const checked = crossCheckArm64(bytes, d1.insns);
      assert.equal(
        checked.ok,
        true,
        `crossCheckArm64 mismatch on case ${i} word 0x${word.toString(16).padStart(8, "0")}: ` +
          `${checked.ok === false ? checked.message : ""}`,
      );
    } else {
      rejected += 1;
    }
  }

  assert.equal(accepted + rejected, TOTAL);
  assert.equal(accepted > 50_000, true, `expected > 50,000 accepted fuzzed words, got ${accepted}`);
  assert.equal(rejected > 50_000, true, `expected > 50,000 rejected fuzzed words, got ${rejected}`);
  assert.equal(classesSeen.size >= 30, true, `expected >= 30 opcode classes hit, got ${classesSeen.size}`);
});

function capstoneAvailable(): boolean {
  const probe = spawnSync("python3", ["-c", "import capstone"], { encoding: "utf8" });
  return probe.status === 0;
}

const CAPSTONE_SKIP = capstoneAvailable() ? false : "python3-capstone is not installed";

test(
  "Capstone reference agrees on all positive fixtures and a 10,000-word fuzz sample",
  { skip: CAPSTONE_SKIP },
  () => {
    const items: { word: number; insn: DecodedInsn }[] = [];
    for (const fx of POSITIVE_FIXTURES) {
      items.push({ word: fx.word, insn: decodeValid(fx.word) });
    }

    let state = 0x13579bdf >>> 0;
    const nextU32 = (): number => {
      state = (state ^ ((state << 13) >>> 0)) >>> 0;
      state = (state ^ (state >>> 17)) >>> 0;
      state = (state ^ ((state << 5) >>> 0)) >>> 0;
      return state >>> 0;
    };
    while (items.length < POSITIVE_FIXTURES.length + 10_000) {
      const word = nextU32();
      const bytes = wordToBytes(word);
      const dec = decodeArm64Leaf(bytes);
      if (dec.ok) {
        items.push({ word, insn: dec.insns[0] as DecodedInsn });
      }
    }

    const py = [
      "import sys, struct, json",
      "from capstone import Cs, CS_ARCH_ARM64, CS_MODE_ARM",
      "md = Cs(CS_ARCH_ARM64, CS_MODE_ARM)",
      "words = json.loads(sys.stdin.read())",
      "out = []",
      "for w in words:",
      "    insns = list(md.disasm(struct.pack('<I', w), 0))",
      "    out.append(None if not insns else [insns[0].mnemonic, insns[0].op_str])",
      "print(json.dumps(out))",
    ].join("\n");

    const run = spawnSync("python3", ["-c", py], {
      input: JSON.stringify(items.map((x) => x.word >>> 0)),
      encoding: "utf8",
      maxBuffer: 32 * 1024 * 1024,
    });
    assert.equal(run.status, 0, run.stderr);
    const results = JSON.parse(run.stdout) as ([string, string] | null)[];
    assert.equal(results.length, items.length);

    for (let i = 0; i < items.length; i++) {
      const item = items[i] as { word: number; insn: DecodedInsn };
      const cs = results[i] as [string, string] | null;
      const hexWord = (item.word >>> 0).toString(16).padStart(8, "0");
      assert.notEqual(cs, null, `Capstone rejected 0x${hexWord} (${item.insn.opClass}/${item.insn.opName})`);
      if (cs !== null) {
        const [mnem, ops] = cs;
        assert.equal(
          classOfArm64Mnemonic(mnem, ops),
          item.insn.opClass,
          `class mismatch vs Capstone on 0x${hexWord}: ours=${item.insn.opClass}/${item.insn.opName}, cs=${mnem} ${ops}`,
        );
        const regErr = compareArm64OperandRegisters(item.insn, {
          offset: 0,
          length: 4,
          bytesHex: item.insn.bytesHex,
          mnemonic: mnem,
          operands: ops,
        });
        assert.equal(
          regErr,
          null,
          `register mismatch vs Capstone on 0x${hexWord}: ${regErr} (cs: ${mnem} ${ops})`,
        );
      }
    }
  },
);

test("AArch64 blr decodes cleanly with primary+oracle parity while strict verifier profiles keep refusing it fail-closed", () => {
  // blr x0 (0xd63f0000), blr x16 (0xd63f0200), ret (0xd65f03c0)
  const seq = wordsToBytes([0xd63f0000, 0xd63f0200, 0xd65f03c0]);
  const dec = decodeArm64Leaf(seq);
  assert.equal(dec.ok, true, dec.ok ? "" : dec.message);
  if (dec.ok) {
    assert.deepEqual(
      dec.insns.map((i) => `${i.opClass}:${i.opName}:${i.srcReg ?? ""}`),
      ["call_indirect:blr:x0", "call_indirect:blr:x16", "ret:ret:x30"],
    );
    assert.deepEqual(dec.insns[0]!.writesRegs, ["x30"]);
    assert.equal(dec.insns[0]!.branchKind, "call");
    assert.equal(dec.insns[0]!.branchTarget, null);
    const cc = crossCheckArm64(seq, dec.insns);
    assert.equal(cc.ok, true, cc.ok ? "" : JSON.stringify(cc.disagreements));
  }
  const v = verifyLeaf(seq, LEAF_ARM64_PROFILE);
  assert.equal(v.ok, false, "strict AArch64 leaf profile must continue refusing blr fail-closed");
  if (!v.ok) {
    assert.equal(v.code, "opcode-not-allowed");
  }
  const vn = verifyLeaf(seq, NEON_ARM64_PROFILE);
  assert.equal(vn.ok, false, "AArch64 NEON profile must continue refusing blr fail-closed");
  if (!vn.ok) {
    assert.equal(vn.code, "opcode-not-allowed");
  }
});

test("AArch64 scalar Advanced SIMD scvtf/ucvtf/fcvtzs/fcvtzu decode with dual-decoder parity while leaf profile refuses them", () => {
  // scvtf s0, s1 (0x5e21d820), scvtf d0, d0 (0x5e61d800),
  // ucvtf s2, s3 (0x7e21d862), ucvtf d4, d5 (0x7e61d8a4),
  // fcvtzs s6, s7 (0x5ea1b8e6), fcvtzs d8, d9 (0x5ee1b928),
  // fcvtzu s10, s11 (0x7ea1b96a), fcvtzu d12, d13 (0x7ee1b9ac), ret (0xd65f03c0)
  const seq = wordsToBytes([
    0x5e21d820,
    0x5e61d800,
    0x7e21d862,
    0x7e61d8a4,
    0x5ea1b8e6,
    0x5ee1b928,
    0x7ea1b96a,
    0x7ee1b9ac,
    0xd65f03c0,
  ]);
  const dec = decodeArm64Leaf(seq);
  assert.equal(dec.ok, true, dec.ok ? "" : dec.message);
  if (dec.ok) {
    assert.deepEqual(
      dec.insns.map((i) => `${i.opClass}:${i.opName}:${i.dstReg ?? ""}:${i.srcReg ?? ""}`),
      [
        "neon_cvt:scvtf:s0:s1",
        "neon_cvt:scvtf:d0:d0",
        "neon_cvt:ucvtf:s2:s3",
        "neon_cvt:ucvtf:d4:d5",
        "neon_cvt:fcvtzs:s6:s7",
        "neon_cvt:fcvtzs:d8:d9",
        "neon_cvt:fcvtzu:s10:s11",
        "neon_cvt:fcvtzu:d12:d13",
        "ret:ret::x30",
      ],
    );
    const cc = crossCheckArm64(seq, dec.insns);
    assert.equal(cc.ok, true, cc.ok ? "" : JSON.stringify(cc.disagreements));
  }
  const v = verifyLeaf(seq, LEAF_ARM64_PROFILE);
  assert.equal(v.ok, false, "strict AArch64 leaf profile must refuse scalar neon_cvt fail-closed");
  if (!v.ok) {
    assert.equal(v.code, "opcode-not-allowed");
  }
});

test("AArch64 SVE rdvl decodes with dual-decoder parity while base leaf profile and non-rdvl SVE words fail closed", () => {
  // Positive: rdvl x17, #1; rdvl xzr, #-1; rdvl x0, #-32; rdvl x30, #31; ret
  const seq = wordsToBytes([
    0x04bf5031,
    0x04bf57ff,
    0x04bf5400,
    0x04bf53fe,
    0xd65f03c0,
  ]);
  const dec = decodeArm64Leaf(seq);
  assert.equal(dec.ok, true, dec.ok ? "" : dec.message);
  if (dec.ok) {
    assert.deepEqual(
      dec.insns.map((i) => `${i.opClass}:${i.opName}:${i.dstReg ?? ""}:${String(i.immediate ?? "")}`),
      [
        "sysreg:rdvl:x17:1",
        "sysreg:rdvl:xzr:-1",
        "sysreg:rdvl:x0:-32",
        "sysreg:rdvl:x30:31",
        "ret:ret::",
      ],
    );
    const cc = crossCheckArm64(seq, dec.insns);
    assert.equal(cc.ok, true, cc.ok ? "" : JSON.stringify(cc.disagreements));
  }

  // Negative 1: strict base leaf profile MUST keep refusing SVE `rdvl` fail-closed.
  const v = verifyLeaf(seq, LEAF_ARM64_PROFILE);
  assert.equal(v.ok, false, "strict AArch64 leaf profile must refuse SVE rdvl fail-closed");
  if (!v.ok) {
    assert.equal(v.code, "opcode-not-allowed");
  }

  // Negative 2: adjacent non-rdvl SVE words in op0=2 MUST fail closed in both primary and oracle decoders.
  for (const badWord of [0x04bf5831, 0x04bf4031, 0x04e0e000]) {
    const b = wordsToBytes([badWord]);
    assert.equal(decodeArm64Leaf(b).ok, false, `expected primary decoder to refuse 0x${badWord.toString(16)}`);
    assert.equal(decodeArm64WithOracle(b).ok, false, `expected oracle decoder to refuse 0x${badWord.toString(16)}`);
  }
});
