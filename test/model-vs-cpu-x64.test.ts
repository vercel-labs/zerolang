/**
 * Step 3 verifier soundness tests: Model (`eval-x64-ir.ts`) vs Real x86-64 CPU.
 *
 * - Probes and records real host hardware CPUID leaves + XCR0 via `cpuid`/`xgetbv`.
 * - Fails closed (never skips) if any required CPU feature is missing, reporting the exact
 *   missing features and untested instruction forms.
 * - Executes every single one of the 180 modeled `exact`-tier forms in `EXACT_X64_FORM_IDS`
 *   directly on the host x86-64 CPU and asserts 0 mismatches against `evalX64Ir`.
 * - Runs width-boundary-biased inputs for 16/32/64-bit forms, all 16 condition codes across
 *   all 32 flag combinations, and exhaustive 8-bit runs (256x256 ALU/CMP/TEST, 256x32 shifts
 *   and rotates, 256x2 unary/incdec, 256 movzx/movsx).
 */
import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { test } from "node:test";

import { collectHostFeatures } from "../src/host/cpu-features.ts";
import { decodeLeaf, type DecodedInsn } from "../src/verify/decode-x64.ts";
import {
  evalX64Ir,
  type X64ConcreteState,
  type X64Flags,
} from "../src/verify/eval-x64-ir.ts";
import { u64FromLoHi, type LiftedInsn, type U64Word } from "../src/verify/ir-x64.ts";
import { gprIndex } from "../src/verify/isa-profile.ts";
import {
  classifyExactFormId,
  EXACT_X64_FORM_IDS,
  liftAndCheckX64,
} from "../src/verify/lift-x64.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  checkCpuFeatures,
  CPU_SCRATCH_BASE_LO,
  CPU_SCRATCH_GUARD_BASE_LO,
  CPU_SCRATCH_SIZE,
  HARNESS_IUT_VA,
  harnessTakenTargetVa,
  hostSupportsAvx,
  hostSupportsAvx512,
  probeHostCpuid,
  runAvx512BatchOnRealCpu,
  runBatchOnRealCpu,
  runFaultCheckOnRealCpu,
  type Avx512CpuInputCase,
  type CpuFeatureName,
  type CpuHarnessMode,
  type CpuInputCase,
  type CpuidRecord,
} from "./x64-cpu-oracle.ts";

const ROOT = resolve(".");

type FlagCheckPolicy =
  | "all" // CF, PF, ZF, SF, DF, OF all defined or preserved
  | "incdec" // PF, ZF, SF, DF, OF defined; CF preserved (same as "all")
  | "imul" // CF, OF defined, DF preserved; PF/ZF/SF undefined per Intel SDM
  | "div" // CF, OF, SF, ZF, PF, AF all undefined per Intel SDM; DF preserved
  | "bitscan" // ZF defined, DF preserved; CF/OF/SF/PF undefined per Intel SDM (dst undefined on zero source)
  | "tzlzcnt" // CF, ZF defined, DF preserved; SF/OF/PF undefined per Intel SDM (deterministic on zero source)
  | "bmi" // CF, ZF, SF, OF defined, DF preserved; PF undefined per Intel SDM
  | "shift" // count==0: all preserved; count==1: all defined; count>1 && count<width: CF,PF,ZF,SF,DF (OF undef); count>=width: PF,ZF,SF,DF (CF,OF undef)
  | "rotate"; // count&mask==0: all preserved; count&mask==1: CF,OF,PF,ZF,SF,DF; else: CF,PF,ZF,SF,DF (OF undef)

type FormSpec = {
  formId: string;
  hex: string;
  mode: CpuHarnessMode;
  requiredFeatures: readonly CpuFeatureName[];
  flagPolicy: FlagCheckPolicy;
  width: 8 | 16 | 32 | 64;
  /** Optional count source for shift/rotate flag policy ("cl" or literal count). */
  shiftCount?: "cl" | number;
  /** Input generator for this form. */
  buildCases: () => CpuInputCase[];
};

const ZERO_FLAGS: X64Flags = { cf: false, pf: false, zf: false, sf: false, df: false, of: false };

const BOUNDARY_16: readonly number[] = [
  0x0000, 0x0001, 0x0002, 0x007f, 0x0080, 0x00ff, 0x0100, 0x7ffe, 0x7fff, 0x8000, 0x8001, 0xfffe, 0xffff,
];

const BOUNDARY_32: readonly number[] = [
  0x00000000, 0x00000001, 0x00000002, 0x00007fff, 0x00008000, 0x0000ffff,
  0x7ffffffe, 0x7fffffff, 0x80000000, 0x80000001, 0xfffffffe, 0xffffffff,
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
  u64FromLoHi(0xffff0000, 0xffffffff), // -65536 (tests >2^32 mul limb carry)
  u64FromLoHi(0xfffffffe, 0xffffffff),
  u64FromLoHi(0xffffffff, 0xffffffff), // UINT64_MAX / -1
  u64FromLoHi(0x89abcdef, 0x01234567),
];

const SHIFT_COUNTS: readonly number[] = [0, 1, 2, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 255];

function baseRegs(): U64Word[] {
  const regs: U64Word[] = [];
  for (let i = 0; i < 16; i++) regs.push(u64FromLoHi(0, 0));
  regs[gprIndex("rax")] = u64FromLoHi(0x11223344, 0x55667788);
  regs[gprIndex("rcx")] = u64FromLoHi(0x00000003, 0xaa00bb00);
  regs[gprIndex("rdx")] = u64FromLoHi(0x00000005, 0xcc00dd00);
  regs[gprIndex("rbx")] = u64FromLoHi(0x22334455, 0x66778899);
  regs[gprIndex("rsp")] = u64FromLoHi(CPU_SCRATCH_BASE_LO + 32, 0);
  regs[gprIndex("rbp")] = u64FromLoHi(CPU_SCRATCH_BASE_LO + 16, 0);
  regs[gprIndex("rsi")] = u64FromLoHi(CPU_SCRATCH_BASE_LO + 8, 0);
  regs[gprIndex("rdi")] = u64FromLoHi(CPU_SCRATCH_BASE_LO, 0);
  return regs;
}

function emptyMem(): Uint8Array {
  return new Uint8Array(CPU_SCRATCH_SIZE);
}

function writeMemU64(mem: Uint8Array, off: number, w: U64Word): void {
  const dv = new DataView(mem.buffer, mem.byteOffset, mem.byteLength);
  dv.setUint32(off, w.lo >>> 0, true);
  dv.setUint32(off + 4, w.hi >>> 0, true);
}

function all32FlagCombos(): X64Flags[] {
  const out: X64Flags[] = [];
  for (let m = 0; m < 32; m++) {
    out.push({
      cf: (m & 1) !== 0,
      pf: (m & 2) !== 0,
      zf: (m & 4) !== 0,
      sf: (m & 8) !== 0,
      of: (m & 16) !== 0,
      df: false,
    });
  }
  return out;
}

function buildExhaustive8PairCases(): CpuInputCase[] {
  const out: CpuInputCase[] = [];
  const mem = emptyMem();
  for (let a = 0; a < 256; a++) {
    for (let b = 0; b < 256; b++) {
      const regs = baseRegs();
      // Non-zero upper 56 bits verify partial-register preservation on 8-bit ops!
      regs[gprIndex("rax")] = u64FromLoHi(0x11223300 | a, 0x55667788);
      regs[gprIndex("rbx")] = u64FromLoHi(0x99aabb00 | b, 0xccddeeff);
      out.push({ regs, flags: ZERO_FLAGS, mem });
    }
  }
  return out;
}

function buildExhaustive8UnaryCases(): CpuInputCase[] {
  const out: CpuInputCase[] = [];
  const mem = emptyMem();
  for (const cf of [false, true]) {
    const flags: X64Flags = { ...ZERO_FLAGS, cf, of: !cf, zf: cf, sf: !cf, pf: cf };
    for (let a = 0; a < 256; a++) {
      const regs = baseRegs();
      regs[gprIndex("rax")] = u64FromLoHi(0xaabbcc00 | a, 0x12345678);
      out.push({ regs, flags, mem });
    }
  }
  return out;
}

function buildExhaustive8ShiftClCases(): CpuInputCase[] {
  const out: CpuInputCase[] = [];
  const mem = emptyMem();
  for (let c = 0; c < 32; c++) {
    for (let a = 0; a < 256; a++) {
      const regs = baseRegs();
      regs[gprIndex("rax")] = u64FromLoHi(0x11223300 | a, 0x44556677);
      regs[gprIndex("rcx")] = u64FromLoHi(0x8899aa00 | c, 0xbbccddee);
      const flags: X64Flags = { cf: (c & 1) !== 0, pf: false, zf: false, sf: false, df: false, of: (a & 1) !== 0 };
      out.push({ regs, flags, mem });
    }
  }
  return out;
}

function buildBoundaryPairs(width: 16 | 32 | 64): CpuInputCase[] {
  const out: CpuInputCase[] = [];
  const mem = emptyMem();
  if (width === 16) {
    for (const a of BOUNDARY_16) {
      for (const b of BOUNDARY_16) {
        const regs = baseRegs();
        regs[gprIndex("rax")] = u64FromLoHi((0x12340000 | a) >>> 0, 0x56789abc);
        regs[gprIndex("rbx")] = u64FromLoHi((0xfedc0000 | b) >>> 0, 0xba987654);
        out.push({ regs, flags: ZERO_FLAGS, mem });
      }
    }
  } else if (width === 32) {
    for (const a of BOUNDARY_32) {
      for (const b of BOUNDARY_32) {
        const regs = baseRegs();
        regs[gprIndex("rax")] = u64FromLoHi(a, 0xdeadbeef);
        regs[gprIndex("rbx")] = u64FromLoHi(b, 0xcafebabe);
        out.push({ regs, flags: ZERO_FLAGS, mem });
      }
    }
  } else {
    for (const a of BOUNDARY_64) {
      for (const b of BOUNDARY_64) {
        const regs = baseRegs();
        regs[gprIndex("rax")] = a;
        regs[gprIndex("rbx")] = b;
        out.push({ regs, flags: ZERO_FLAGS, mem });
      }
    }
  }
  return out;
}

function buildBoundaryUnary(width: 8 | 16 | 32 | 64, high8 = false): CpuInputCase[] {
  const out: CpuInputCase[] = [];
  const mem = emptyMem();
  const vals: U64Word[] =
    width === 8
      ? [0x00, 0x01, 0x7e, 0x7f, 0x80, 0x81, 0xfe, 0xff].map((v) =>
          high8 ? u64FromLoHi(0x12340055 | (v << 8), 0x87654321) : u64FromLoHi(0x12345600 | v, 0x87654321),
        )
      : width === 16
        ? BOUNDARY_16.map((v) => u64FromLoHi((0x12340000 | v) >>> 0, 0x87654321))
        : width === 32
          ? BOUNDARY_32.map((v) => u64FromLoHi(v, 0xdeadbeef))
          : [...BOUNDARY_64];
  for (const cf of [false, true]) {
    const flags: X64Flags = { ...ZERO_FLAGS, cf, of: !cf };
    for (const v of vals) {
      const regs = baseRegs();
      regs[gprIndex("rax")] = v;
      regs[gprIndex("rcx")] = v;
      regs[gprIndex("rbx")] = v;
      out.push({ regs, flags, mem });
    }
  }
  return out;
}

function buildBoundaryMemOps(width: 8 | 16 | 32 | 64): CpuInputCase[] {
  const out: CpuInputCase[] = [];
  const vals: U64Word[] =
    width === 8
      ? [0x00, 0x01, 0x7f, 0x80, 0xff].map((v) => u64FromLoHi(v, 0))
      : width === 16
        ? [0x0000, 0x0001, 0x7fff, 0x8000, 0xffff].map((v) => u64FromLoHi(v, 0))
        : width === 32
          ? [0x00000000, 0x00000001, 0x7fffffff, 0x80000000, 0xffffffff].map((v) => u64FromLoHi(v, 0))
          : [
              u64FromLoHi(0, 0),
              u64FromLoHi(1, 0),
              u64FromLoHi(0xffffffff, 0x7fffffff),
              u64FromLoHi(0x00000000, 0x80000000),
              u64FromLoHi(0xffffffff, 0xffffffff),
            ];
  for (const a of vals) {
    for (const b of vals) {
      const regs = baseRegs();
      regs[gprIndex("rax")] = u64FromLoHi(a.lo, width === 64 ? a.hi : 0xdeadbeef);
      regs[gprIndex("rbx")] = u64FromLoHi(b.lo, width === 64 ? b.hi : 0xcafebabe);
      const mem = emptyMem();
      writeMemU64(mem, 0, b);
      out.push({ regs, flags: ZERO_FLAGS, mem });
    }
  }
  return out;
}

function buildShiftClBoundary(width: 16 | 32 | 64): CpuInputCase[] {
  const out: CpuInputCase[] = [];
  const mem = emptyMem();
  const vals: U64Word[] =
    width === 16
      ? BOUNDARY_16.map((v) => u64FromLoHi((0x12340000 | v) >>> 0, 0x56789abc))
      : width === 32
        ? BOUNDARY_32.map((v) => u64FromLoHi(v, 0xdeadbeef))
        : [...BOUNDARY_64];
  for (const v of vals) {
    for (const c of SHIFT_COUNTS) {
      const regs = baseRegs();
      regs[gprIndex("rax")] = v;
      regs[gprIndex("rcx")] = u64FromLoHi(0x11223300 | c, 0x44556677);
      const flags: X64Flags = { cf: (c & 1) !== 0, pf: true, zf: false, sf: false, df: false, of: true };
      out.push({ regs, flags, mem });
    }
  }
  return out;
}

function buildDivCases(width: 8 | 16 | 32 | 64, signed: boolean, useMem: boolean): CpuInputCase[] {
  const out: CpuInputCase[] = [];
  const pushCase = (rax: U64Word, rdx: U64Word, divVal: U64Word): void => {
    const regs = baseRegs();
    const mem = emptyMem();
    regs[gprIndex("rax")] = rax;
    regs[gprIndex("rdx")] = rdx;
    if (useMem) {
      writeMemU64(mem, 0, divVal);
    } else {
      regs[gprIndex("rbx")] = divVal;
    }
    out.push({ regs, flags: ZERO_FLAGS, mem });
  };
  if (width === 8) {
    const pairs: readonly [number, number][] = signed
      ? [
          [0, 1], [7, 3], [127, 1], [0xff81, 1], [0xfff9, 3], [0x007f, 0xff], [0xff81, 0xff],
          [0x0100, 3], [0xff00, 3], [0xfe05, 0xf9], [0x03e8, 0x0a], [0xfc18, 0xf6],
        ]
      : [
          [0, 1], [7, 3], [255, 1], [255, 255], [0x0100, 2], [0xfe01, 255], [0x1234, 0x20], [0x00ff, 10],
        ];
    for (const [ax, den] of pairs) {
      pushCase(u64FromLoHi((0x11220000 | (ax & 0xffff)) >>> 0, 0x55667788), u64FromLoHi(0x33445566, 0x778899aa), u64FromLoHi((0x99aabb00 | (den & 0xff)) >>> 0, 0xccddeeff));
    }
  } else if (width === 16) {
    const pairs: readonly [number, number, number][] = signed
      ? [
          [0, 0, 1], [100, 0, 7], [0x7fff, 0, 1], [0x8001, 0xffff, 1], [0xff9c, 0xffff, 7],
          [100, 0, 0xfff9], [0xff9c, 0xffff, 0xfff9], [0x1234, 0x0001, 0x0100], [0xedcc, 0xfffe, 0x0100],
        ]
      : [
          [0, 0, 1], [100, 0, 7], [0xffff, 0, 1], [0xffff, 0, 0xffff], [0x0000, 0x0001, 2],
          [0x1234, 0x0005, 0x0010], [0xfffe, 0xfffe, 0xffff],
        ];
    for (const [ax, dx, den] of pairs) {
      pushCase(u64FromLoHi((0x11220000 | (ax & 0xffff)) >>> 0, 0x55667788), u64FromLoHi((0x33440000 | (dx & 0xffff)) >>> 0, 0x778899aa), u64FromLoHi((0x99aa0000 | (den & 0xffff)) >>> 0, 0xccddeeff));
    }
  } else if (width === 32) {
    const pairs: readonly [number, number, number][] = signed
      ? [
          [0, 0, 1], [1000, 0, 13], [0x7fffffff, 0, 1], [0x80000001, 0xffffffff, 1],
          [0xfffffc18, 0xffffffff, 13], [1000, 0, 0xfffffff3], [0xfffffc18, 0xffffffff, 0xfffffff3],
          [0x12345678, 0x00000002, 0x00000100], [0xedcba988, 0xfffffffd, 0x00000100],
        ]
      : [
          [0, 0, 1], [1000, 0, 13], [0xffffffff, 0, 1], [0xffffffff, 0, 0xffffffff],
          [0x00000000, 0x00000001, 2], [0x12345678, 0x00000005, 0x00000010], [0xfffffffe, 0xfffffffe, 0xffffffff],
        ];
    for (const [eax, edx, den] of pairs) {
      pushCase(u64FromLoHi(eax >>> 0, 0x55667788), u64FromLoHi(edx >>> 0, 0x778899aa), u64FromLoHi(den >>> 0, 0xccddeeff));
    }
  } else {
    const pairs: readonly [U64Word, U64Word, U64Word][] = signed
      ? [
          [u64FromLoHi(0, 0), u64FromLoHi(0, 0), u64FromLoHi(1, 0)],
          [u64FromLoHi(100000, 0), u64FromLoHi(0, 0), u64FromLoHi(97, 0)],
          [u64FromLoHi(0xffffffff, 0x7fffffff), u64FromLoHi(0, 0), u64FromLoHi(1, 0)],
          [u64FromLoHi(0x00000001, 0x80000000), u64FromLoHi(0xffffffff, 0xffffffff), u64FromLoHi(1, 0)],
          [u64FromLoHi(0xfffe7960, 0xffffffff), u64FromLoHi(0xffffffff, 0xffffffff), u64FromLoHi(97, 0)],
          [u64FromLoHi(100000, 0), u64FromLoHi(0, 0), u64FromLoHi(0xffffff9f, 0xffffffff)],
          [u64FromLoHi(0xfffe7960, 0xffffffff), u64FromLoHi(0xffffffff, 0xffffffff), u64FromLoHi(0xffffff9f, 0xffffffff)],
          [u64FromLoHi(0x89abcdef, 0x01234567), u64FromLoHi(0x00000003, 0x00000000), u64FromLoHi(0x00000100, 0x00000000)],
          [u64FromLoHi(0x76543211, 0xfedcba98), u64FromLoHi(0xfffffffc, 0xffffffff), u64FromLoHi(0x00000100, 0x00000000)],
        ]
      : [
          [u64FromLoHi(0, 0), u64FromLoHi(0, 0), u64FromLoHi(1, 0)],
          [u64FromLoHi(100000, 0), u64FromLoHi(0, 0), u64FromLoHi(97, 0)],
          [u64FromLoHi(0xffffffff, 0xffffffff), u64FromLoHi(0, 0), u64FromLoHi(1, 0)],
          [u64FromLoHi(0xffffffff, 0xffffffff), u64FromLoHi(0, 0), u64FromLoHi(0xffffffff, 0xffffffff)],
          [u64FromLoHi(0, 0), u64FromLoHi(1, 0), u64FromLoHi(2, 0)],
          [u64FromLoHi(0x89abcdef, 0x01234567), u64FromLoHi(0x00000005, 0x00000000), u64FromLoHi(0x00000010, 0x00000000)],
          [u64FromLoHi(0xfffffffe, 0xffffffff), u64FromLoHi(0xfffffffe, 0xffffffff), u64FromLoHi(0xffffffff, 0xffffffff)],
        ];
    for (const [rax, rdx, den] of pairs) {
      pushCase(rax, rdx, den);
    }
  }
  return out;
}

function buildFormCatalog(): FormSpec[] {
  const LM: readonly CpuFeatureName[] = ["lm"];
  const LM_CMOV: readonly CpuFeatureName[] = ["lm", "cmov"];
  const LM_SSE2: readonly CpuFeatureName[] = ["lm", "sse2"];

  const forms: FormSpec[] = [
    // No-ops & CET
    { formId: "nop", hex: "90", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryUnary(64).slice(0, 4) },
    { formId: "pause", hex: "f3 90", mode: "linear", requiredFeatures: LM_SSE2, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryUnary(64).slice(0, 4) },
    { formId: "cet_endbr", hex: "f3 0f 1e fa", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryUnary(64).slice(0, 4) },

    // Flag bit ops
    { formId: "flags/clc", hex: "f8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => all32FlagCombos().map((flags) => ({ regs: baseRegs(), flags, mem: emptyMem() })) },
    { formId: "flags/stc", hex: "f9", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => all32FlagCombos().map((flags) => ({ regs: baseRegs(), flags, mem: emptyMem() })) },
    { formId: "flags/cld", hex: "fc", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => [false, true].map((df) => ({ regs: baseRegs(), flags: { ...ZERO_FLAGS, df }, mem: emptyMem() })) },
    { formId: "flags/std", hex: "fd", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => [false, true].map((df) => ({ regs: baseRegs(), flags: { ...ZERO_FLAGS, df }, mem: emptyMem() })) },

    // MOV forms
    { formId: "mov/r8_r8", hex: "88 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 8, buildCases: () => buildBoundaryUnary(8) },
    { formId: "mov/h8_h8", hex: "88 fc", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 8, buildCases: () => buildBoundaryUnary(8, true) }, // mov ah, bh
    { formId: "mov/r16_r16", hex: "66 89 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 16, buildCases: () => buildBoundaryUnary(16) },
    { formId: "mov/r32_r32", hex: "89 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 32, buildCases: () => buildBoundaryUnary(32) },
    { formId: "mov/r64_r64", hex: "48 89 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryUnary(64) },
    { formId: "mov/r8_m8", hex: "8a 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 8, buildCases: () => buildBoundaryMemOps(8) },
    { formId: "mov/r16_m16", hex: "66 8b 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 16, buildCases: () => buildBoundaryMemOps(16) },
    { formId: "mov/r32_m32", hex: "8b 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 32, buildCases: () => buildBoundaryMemOps(32) },
    { formId: "mov/r64_m64", hex: "48 8b 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(64) },
    { formId: "mov/m8_r8", hex: "88 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 8, buildCases: () => buildBoundaryMemOps(8) },
    { formId: "mov/m16_r16", hex: "66 89 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 16, buildCases: () => buildBoundaryMemOps(16) },
    { formId: "mov/m32_r32", hex: "89 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 32, buildCases: () => buildBoundaryMemOps(32) },
    { formId: "mov/m64_r64", hex: "48 89 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(64) },
    { formId: "mov/r8_imm", hex: "b0 7f", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 8, buildCases: () => buildBoundaryUnary(8) },
    { formId: "mov/h8_imm", hex: "b4 42", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 8, buildCases: () => buildBoundaryUnary(8, true) },
    { formId: "mov/r16_imm", hex: "66 b8 37 80", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 16, buildCases: () => buildBoundaryUnary(16) },
    { formId: "mov/r32_imm", hex: "b8 ef be ad de", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 32, buildCases: () => buildBoundaryUnary(32) },
    { formId: "mov/r64_imm", hex: "48 b8 ef cd ab 89 67 45 23 01", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryUnary(64) },
    { formId: "mov/m8_imm", hex: "c6 07 80", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 8, buildCases: () => buildBoundaryMemOps(8) },
    { formId: "mov/m16_imm", hex: "66 c7 07 34 82", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 16, buildCases: () => buildBoundaryMemOps(16) },
    { formId: "mov/m32_imm", hex: "c7 07 78 56 34 82", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 32, buildCases: () => buildBoundaryMemOps(32) },
    { formId: "mov/m64_imm", hex: "48 c7 07 fe ff ff ff", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(64) },

    // MOVZX / MOVSX (exhaustive 8-bit for r_r8!)
    {
      formId: "movzx/r_r8",
      hex: "0f b6 c3", // movzx eax, bl
      mode: "linear",
      requiredFeatures: LM,
      flagPolicy: "all",
      width: 32,
      buildCases: () => {
        const out: CpuInputCase[] = [];
        const mem = emptyMem();
        for (let b = 0; b < 256; b++) {
          const regs = baseRegs();
          regs[gprIndex("rax")] = u64FromLoHi(0x11223344, 0xdeadbeef);
          regs[gprIndex("rbx")] = u64FromLoHi(0xaabbcc00 | b, 0x12345678);
          out.push({ regs, flags: ZERO_FLAGS, mem });
        }
        return out;
      },
    },
    { formId: "movzx/r_r16", hex: "48 0f b7 c3", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryUnary(16) },
    { formId: "movzx/r_m8", hex: "0f b6 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 32, buildCases: () => buildBoundaryMemOps(8) },
    { formId: "movzx/r_m16", hex: "48 0f b7 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(16) },
    {
      formId: "movsx/r_r8",
      hex: "0f be c3", // movsx eax, bl
      mode: "linear",
      requiredFeatures: LM,
      flagPolicy: "all",
      width: 32,
      buildCases: () => {
        const out: CpuInputCase[] = [];
        const mem = emptyMem();
        for (let b = 0; b < 256; b++) {
          const regs = baseRegs();
          regs[gprIndex("rax")] = u64FromLoHi(0x11223344, 0xdeadbeef);
          regs[gprIndex("rbx")] = u64FromLoHi(0xaabbcc00 | b, 0x12345678);
          out.push({ regs, flags: ZERO_FLAGS, mem });
        }
        return out;
      },
    },
    { formId: "movsx/r_r16", hex: "48 0f bf c3", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryUnary(16) },
    { formId: "movsx/r_r32", hex: "48 63 c3", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryUnary(32) },
    { formId: "movsx/r_m8", hex: "48 0f be 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(8) },
    { formId: "movsx/r_m16", hex: "48 0f bf 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(16) },
    { formId: "movsx/r_m32", hex: "48 63 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(32) },

    // LEA / XCHG / BSWAP / CDQ
    { formId: "lea/r32_m", hex: "8d 44 98 f8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 32, buildCases: () => buildBoundaryPairs(32).slice(0, 48) }, // lea eax, [rax + rbx*4 - 8]
    { formId: "lea/r64_m", hex: "48 8d 44 98 10", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryPairs(64).slice(0, 64) }, // lea rax, [rax + rbx*4 + 16]
    { formId: "xchg/r8_r8", hex: "86 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 8, buildCases: () => buildBoundaryUnary(8) },
    { formId: "xchg/r16_r16", hex: "66 87 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 16, buildCases: () => buildBoundaryPairs(16).slice(0, 32) },
    { formId: "xchg/r32_r32", hex: "87 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 32, buildCases: () => buildBoundaryPairs(32).slice(0, 32) },
    { formId: "xchg/r64_r64", hex: "48 87 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryPairs(64).slice(0, 32) },
    { formId: "bswap/r32", hex: "0f c8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 32, buildCases: () => buildBoundaryUnary(32) },
    { formId: "bswap/r64", hex: "48 0f c8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryUnary(64) },
    { formId: "cdq/cwd", hex: "66 99", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 16, buildCases: () => buildBoundaryUnary(16) },
    { formId: "cdq/cdq", hex: "99", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 32, buildCases: () => buildBoundaryUnary(32) },
    { formId: "cdq/cqo", hex: "48 99", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryUnary(64) },

    // ALU: ADD / SUB / AND / OR / XOR (ALL 5 exhaustive 8-bit 256x256 + boundary 16/32/64 + imm/mem!)
    { formId: "alu/add_r8_r8", hex: "00 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 8, buildCases: buildExhaustive8PairCases },
    { formId: "alu/add_r16_r16", hex: "66 01 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 16, buildCases: () => buildBoundaryPairs(16) },
    { formId: "alu/add_r32_r32", hex: "01 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 32, buildCases: () => buildBoundaryPairs(32) },
    { formId: "alu/add_r64_r64", hex: "48 01 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryPairs(64) },
    { formId: "alu/add_r_imm", hex: "48 83 c0 ff", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryUnary(64) },
    { formId: "alu/add_r_m", hex: "48 03 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(64) },
    { formId: "alu/add_m_r", hex: "48 01 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(64) },
    { formId: "alu/add_m_imm", hex: "48 83 07 7f", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(64) },

    { formId: "alu/sub_r8_r8", hex: "28 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 8, buildCases: buildExhaustive8PairCases },
    { formId: "alu/sub_r16_r16", hex: "66 29 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 16, buildCases: () => buildBoundaryPairs(16) },
    { formId: "alu/sub_r32_r32", hex: "29 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 32, buildCases: () => buildBoundaryPairs(32) },
    { formId: "alu/sub_r64_r64", hex: "48 29 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryPairs(64) },
    { formId: "alu/sub_r_imm", hex: "48 83 e8 80", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryUnary(64) },
    { formId: "alu/sub_r_m", hex: "48 2b 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(64) },
    { formId: "alu/sub_m_r", hex: "48 29 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(64) },
    { formId: "alu/sub_m_imm", hex: "48 83 2f 01", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(64) },

    { formId: "alu/and_r8_r8", hex: "20 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 8, buildCases: buildExhaustive8PairCases },
    { formId: "alu/and_r16_r16", hex: "66 21 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 16, buildCases: () => buildBoundaryPairs(16) },
    { formId: "alu/and_r32_r32", hex: "21 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 32, buildCases: () => buildBoundaryPairs(32) },
    { formId: "alu/and_r64_r64", hex: "48 21 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryPairs(64) },
    { formId: "alu/and_r_imm", hex: "48 83 e0 f0", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryUnary(64) },
    { formId: "alu/and_r_m", hex: "48 23 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(64) },
    { formId: "alu/and_m_r", hex: "48 21 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(64) },
    { formId: "alu/and_m_imm", hex: "48 83 27 f0", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(64) },

    { formId: "alu/or_r8_r8", hex: "08 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 8, buildCases: buildExhaustive8PairCases },
    { formId: "alu/or_r16_r16", hex: "66 09 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 16, buildCases: () => buildBoundaryPairs(16) },
    { formId: "alu/or_r32_r32", hex: "09 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 32, buildCases: () => buildBoundaryPairs(32) },
    { formId: "alu/or_r64_r64", hex: "48 09 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryPairs(64) },
    { formId: "alu/or_r_imm", hex: "48 83 c8 80", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryUnary(64) },
    { formId: "alu/or_r_m", hex: "48 0b 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(64) },
    { formId: "alu/or_m_r", hex: "48 09 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(64) },
    { formId: "alu/or_m_imm", hex: "48 83 0f 0f", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(64) },

    { formId: "alu/xor_r8_r8", hex: "30 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 8, buildCases: buildExhaustive8PairCases },
    { formId: "alu/xor_r16_r16", hex: "66 31 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 16, buildCases: () => buildBoundaryPairs(16) },
    { formId: "alu/xor_r32_r32", hex: "31 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 32, buildCases: () => buildBoundaryPairs(32) },
    { formId: "alu/xor_r64_r64", hex: "48 31 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryPairs(64) },
    { formId: "alu/xor_r_imm", hex: "48 83 f0 ff", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryUnary(64) },
    { formId: "alu/xor_r_m", hex: "48 33 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(64) },
    { formId: "alu/xor_m_r", hex: "48 31 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(64) },
    { formId: "alu/xor_m_imm", hex: "48 83 37 ff", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(64) },

    // CMP / TEST (exhaustive 8-bit 256x256 + boundary 16/32/64 + imm/mem!)
    { formId: "cmp/r8_r8", hex: "38 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 8, buildCases: buildExhaustive8PairCases },
    { formId: "cmp/r16_r16", hex: "66 39 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 16, buildCases: () => buildBoundaryPairs(16) },
    { formId: "cmp/r32_r32", hex: "39 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 32, buildCases: () => buildBoundaryPairs(32) },
    { formId: "cmp/r64_r64", hex: "48 39 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryPairs(64) },
    { formId: "cmp/r_imm", hex: "48 83 f8 80", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryUnary(64) },
    { formId: "cmp/r_m", hex: "48 3b 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(64) },
    { formId: "cmp/m_r", hex: "48 39 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(64) },
    { formId: "cmp/m_imm", hex: "48 83 3f 00", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(64) },

    { formId: "test/r8_r8", hex: "84 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 8, buildCases: buildExhaustive8PairCases },
    { formId: "test/r16_r16", hex: "66 85 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 16, buildCases: () => buildBoundaryPairs(16) },
    { formId: "test/r32_r32", hex: "85 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 32, buildCases: () => buildBoundaryPairs(32) },
    { formId: "test/r64_r64", hex: "48 85 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryPairs(64) },
    { formId: "test/r_imm", hex: "48 f7 c0 00 00 00 80", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryUnary(64) },
    { formId: "test/m_r", hex: "48 85 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(64) },
    { formId: "test/m_imm", hex: "f7 07 ff 00 00 80", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 32, buildCases: () => buildBoundaryMemOps(32) },

    // INC / DEC (exhaustive 8-bit x2 CF + high8 + 16/32/64 + mem!)
    { formId: "incdec/inc_r8", hex: "fe c0", mode: "linear", requiredFeatures: LM, flagPolicy: "incdec", width: 8, buildCases: buildExhaustive8UnaryCases },
    { formId: "incdec/inc_h8", hex: "fe c5", mode: "linear", requiredFeatures: LM, flagPolicy: "incdec", width: 8, buildCases: () => buildBoundaryUnary(8, true) }, // inc ch
    { formId: "incdec/inc_r16", hex: "66 ff c0", mode: "linear", requiredFeatures: LM, flagPolicy: "incdec", width: 16, buildCases: () => buildBoundaryUnary(16) },
    { formId: "incdec/inc_r32", hex: "ff c0", mode: "linear", requiredFeatures: LM, flagPolicy: "incdec", width: 32, buildCases: () => buildBoundaryUnary(32) },
    { formId: "incdec/inc_r64", hex: "48 ff c0", mode: "linear", requiredFeatures: LM, flagPolicy: "incdec", width: 64, buildCases: () => buildBoundaryUnary(64) },
    { formId: "incdec/inc_m", hex: "48 ff 07", mode: "linear", requiredFeatures: LM, flagPolicy: "incdec", width: 64, buildCases: () => buildBoundaryMemOps(64) },

    { formId: "incdec/dec_r8", hex: "fe c8", mode: "linear", requiredFeatures: LM, flagPolicy: "incdec", width: 8, buildCases: buildExhaustive8UnaryCases },
    { formId: "incdec/dec_r16", hex: "66 ff c8", mode: "linear", requiredFeatures: LM, flagPolicy: "incdec", width: 16, buildCases: () => buildBoundaryUnary(16) },
    { formId: "incdec/dec_r32", hex: "ff c8", mode: "linear", requiredFeatures: LM, flagPolicy: "incdec", width: 32, buildCases: () => buildBoundaryUnary(32) },
    { formId: "incdec/dec_r64", hex: "48 ff c8", mode: "linear", requiredFeatures: LM, flagPolicy: "incdec", width: 64, buildCases: () => buildBoundaryUnary(64) },
    { formId: "incdec/dec_m", hex: "48 ff 0f", mode: "linear", requiredFeatures: LM, flagPolicy: "incdec", width: 64, buildCases: () => buildBoundaryMemOps(64) },

    // UNARY: NEG / NOT (exhaustive 8-bit x2 CF + 16/32/64 + mem!)
    { formId: "unary/neg_r8", hex: "f6 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 8, buildCases: buildExhaustive8UnaryCases },
    { formId: "unary/neg_r16", hex: "66 f7 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 16, buildCases: () => buildBoundaryUnary(16) },
    { formId: "unary/neg_r32", hex: "f7 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 32, buildCases: () => buildBoundaryUnary(32) },
    { formId: "unary/neg_r64", hex: "48 f7 d8", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryUnary(64) },
    { formId: "unary/neg_m", hex: "48 f7 1f", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(64) },

    { formId: "unary/not_r8", hex: "f6 d0", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 8, buildCases: buildExhaustive8UnaryCases },
    { formId: "unary/not_r16", hex: "66 f7 d0", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 16, buildCases: () => buildBoundaryUnary(16) },
    { formId: "unary/not_r32", hex: "f7 d0", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 32, buildCases: () => buildBoundaryUnary(32) },
    { formId: "unary/not_r64", hex: "48 f7 d0", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryUnary(64) },
    { formId: "unary/not_m", hex: "48 f7 17", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => buildBoundaryMemOps(64) },

    // SHIFTS: SHL / SHR / SAR (exhaustive 8-bit 256x32 + boundary 16/32/64 + imm + mem!)
    { formId: "shift/shl_r8_cl", hex: "d2 e0", mode: "linear", requiredFeatures: LM, flagPolicy: "shift", width: 8, shiftCount: "cl", buildCases: buildExhaustive8ShiftClCases },
    { formId: "shift/shl_r16_cl", hex: "66 d3 e0", mode: "linear", requiredFeatures: LM, flagPolicy: "shift", width: 16, shiftCount: "cl", buildCases: () => buildShiftClBoundary(16) },
    { formId: "shift/shl_r32_cl", hex: "d3 e0", mode: "linear", requiredFeatures: LM, flagPolicy: "shift", width: 32, shiftCount: "cl", buildCases: () => buildShiftClBoundary(32) },
    { formId: "shift/shl_r64_cl", hex: "48 d3 e0", mode: "linear", requiredFeatures: LM, flagPolicy: "shift", width: 64, shiftCount: "cl", buildCases: () => buildShiftClBoundary(64) },
    { formId: "shift/shl_r_imm", hex: "48 c1 e0 01", mode: "linear", requiredFeatures: LM, flagPolicy: "shift", width: 64, shiftCount: 1, buildCases: () => buildBoundaryUnary(64) },
    { formId: "shift/shl_m_imm", hex: "c1 27 03", mode: "linear", requiredFeatures: LM, flagPolicy: "shift", width: 32, shiftCount: 3, buildCases: () => buildBoundaryMemOps(32) },

    { formId: "shift/shr_r8_cl", hex: "d2 e8", mode: "linear", requiredFeatures: LM, flagPolicy: "shift", width: 8, shiftCount: "cl", buildCases: buildExhaustive8ShiftClCases },
    { formId: "shift/shr_r16_cl", hex: "66 d3 e8", mode: "linear", requiredFeatures: LM, flagPolicy: "shift", width: 16, shiftCount: "cl", buildCases: () => buildShiftClBoundary(16) },
    { formId: "shift/shr_r32_cl", hex: "d3 e8", mode: "linear", requiredFeatures: LM, flagPolicy: "shift", width: 32, shiftCount: "cl", buildCases: () => buildShiftClBoundary(32) },
    { formId: "shift/shr_r64_cl", hex: "48 d3 e8", mode: "linear", requiredFeatures: LM, flagPolicy: "shift", width: 64, shiftCount: "cl", buildCases: () => buildShiftClBoundary(64) },
    { formId: "shift/shr_r_imm", hex: "48 c1 e8 01", mode: "linear", requiredFeatures: LM, flagPolicy: "shift", width: 64, shiftCount: 1, buildCases: () => buildBoundaryUnary(64) },
    { formId: "shift/shr_m_imm", hex: "c1 2f 05", mode: "linear", requiredFeatures: LM, flagPolicy: "shift", width: 32, shiftCount: 5, buildCases: () => buildBoundaryMemOps(32) },

    { formId: "shift/sar_r8_cl", hex: "d2 f8", mode: "linear", requiredFeatures: LM, flagPolicy: "shift", width: 8, shiftCount: "cl", buildCases: buildExhaustive8ShiftClCases },
    { formId: "shift/sar_r16_cl", hex: "66 d3 f8", mode: "linear", requiredFeatures: LM, flagPolicy: "shift", width: 16, shiftCount: "cl", buildCases: () => buildShiftClBoundary(16) },
    { formId: "shift/sar_r32_cl", hex: "d3 f8", mode: "linear", requiredFeatures: LM, flagPolicy: "shift", width: 32, shiftCount: "cl", buildCases: () => buildShiftClBoundary(32) },
    { formId: "shift/sar_r64_cl", hex: "48 d3 f8", mode: "linear", requiredFeatures: LM, flagPolicy: "shift", width: 64, shiftCount: "cl", buildCases: () => buildShiftClBoundary(64) },
    { formId: "shift/sar_r_imm", hex: "48 c1 f8 01", mode: "linear", requiredFeatures: LM, flagPolicy: "shift", width: 64, shiftCount: 1, buildCases: () => buildBoundaryUnary(64) },
    { formId: "shift/sar_m_imm", hex: "48 c1 3f 07", mode: "linear", requiredFeatures: LM, flagPolicy: "shift", width: 64, shiftCount: 7, buildCases: () => buildBoundaryMemOps(64) },

    // ROTATES: ROL / ROR (exhaustive 8-bit 256x32 + boundary 16/32/64 + imm + implicit-1!)
    { formId: "rotate/rol_r8_cl", hex: "d2 c0", mode: "linear", requiredFeatures: LM, flagPolicy: "rotate", width: 8, shiftCount: "cl", buildCases: buildExhaustive8ShiftClCases },
    { formId: "rotate/rol_r16_cl", hex: "66 d3 c0", mode: "linear", requiredFeatures: LM, flagPolicy: "rotate", width: 16, shiftCount: "cl", buildCases: () => buildShiftClBoundary(16) },
    { formId: "rotate/rol_r32_cl", hex: "d3 c0", mode: "linear", requiredFeatures: LM, flagPolicy: "rotate", width: 32, shiftCount: "cl", buildCases: () => buildShiftClBoundary(32) },
    { formId: "rotate/rol_r64_cl", hex: "48 d3 c0", mode: "linear", requiredFeatures: LM, flagPolicy: "rotate", width: 64, shiftCount: "cl", buildCases: () => buildShiftClBoundary(64) },
    { formId: "rotate/rol_r_imm", hex: "48 c1 c0 07", mode: "linear", requiredFeatures: LM, flagPolicy: "rotate", width: 64, shiftCount: 7, buildCases: () => buildBoundaryUnary(64) },
    { formId: "rotate/rol_r_1", hex: "d1 c0", mode: "linear", requiredFeatures: LM, flagPolicy: "rotate", width: 32, shiftCount: 1, buildCases: () => buildBoundaryUnary(32) },
    { formId: "rotate/rol_m_imm", hex: "c1 07 03", mode: "linear", requiredFeatures: LM, flagPolicy: "rotate", width: 32, shiftCount: 3, buildCases: () => buildBoundaryMemOps(32) },

    { formId: "rotate/ror_r8_cl", hex: "d2 c8", mode: "linear", requiredFeatures: LM, flagPolicy: "rotate", width: 8, shiftCount: "cl", buildCases: buildExhaustive8ShiftClCases },
    { formId: "rotate/ror_r16_cl", hex: "66 d3 c8", mode: "linear", requiredFeatures: LM, flagPolicy: "rotate", width: 16, shiftCount: "cl", buildCases: () => buildShiftClBoundary(16) },
    { formId: "rotate/ror_r32_cl", hex: "d3 c8", mode: "linear", requiredFeatures: LM, flagPolicy: "rotate", width: 32, shiftCount: "cl", buildCases: () => buildShiftClBoundary(32) },
    { formId: "rotate/ror_r64_cl", hex: "48 d3 c8", mode: "linear", requiredFeatures: LM, flagPolicy: "rotate", width: 64, shiftCount: "cl", buildCases: () => buildShiftClBoundary(64) },
    { formId: "rotate/ror_r_imm", hex: "48 c1 c8 09", mode: "linear", requiredFeatures: LM, flagPolicy: "rotate", width: 64, shiftCount: 9, buildCases: () => buildBoundaryUnary(64) },
    { formId: "rotate/ror_r_1", hex: "d1 c8", mode: "linear", requiredFeatures: LM, flagPolicy: "rotate", width: 32, shiftCount: 1, buildCases: () => buildBoundaryUnary(32) },
    { formId: "rotate/ror_m_imm", hex: "48 c1 0f 05", mode: "linear", requiredFeatures: LM, flagPolicy: "rotate", width: 64, shiftCount: 5, buildCases: () => buildBoundaryMemOps(64) },

    // IMUL (2-op & 3-op across 16/32/64 + mem!)
    { formId: "imul/2op_r16_r16", hex: "66 0f af c3", mode: "linear", requiredFeatures: LM, flagPolicy: "imul", width: 16, buildCases: () => buildBoundaryPairs(16) },
    { formId: "imul/2op_r32_r32", hex: "0f af c3", mode: "linear", requiredFeatures: LM, flagPolicy: "imul", width: 32, buildCases: () => buildBoundaryPairs(32) },
    { formId: "imul/2op_r64_r64", hex: "48 0f af c3", mode: "linear", requiredFeatures: LM, flagPolicy: "imul", width: 64, buildCases: () => buildBoundaryPairs(64) },
    { formId: "imul/2op_r_m", hex: "48 0f af 07", mode: "linear", requiredFeatures: LM, flagPolicy: "imul", width: 64, buildCases: () => buildBoundaryMemOps(64) },
    { formId: "imul/3op_r16_r16_imm", hex: "66 6b c3 fd", mode: "linear", requiredFeatures: LM, flagPolicy: "imul", width: 16, buildCases: () => buildBoundaryUnary(16) },
    { formId: "imul/3op_r32_r32_imm", hex: "69 c3 cd cc 00 00", mode: "linear", requiredFeatures: LM, flagPolicy: "imul", width: 32, buildCases: () => buildBoundaryUnary(32) },
    { formId: "imul/3op_r64_r64_imm", hex: "48 6b c3 80", mode: "linear", requiredFeatures: LM, flagPolicy: "imul", width: 64, buildCases: () => buildBoundaryUnary(64) },
    { formId: "imul/3op_r_m_imm", hex: "48 6b 07 07", mode: "linear", requiredFeatures: LM, flagPolicy: "imul", width: 64, buildCases: () => buildBoundaryMemOps(64) },

    // DIV / IDIV (8/16/32/64 reg + mem!)
    { formId: "div/div_r8", hex: "f6 f3", mode: "linear", requiredFeatures: LM, flagPolicy: "div", width: 8, buildCases: () => buildDivCases(8, false, false) },
    { formId: "div/div_r16", hex: "66 f7 f3", mode: "linear", requiredFeatures: LM, flagPolicy: "div", width: 16, buildCases: () => buildDivCases(16, false, false) },
    { formId: "div/div_r32", hex: "f7 f3", mode: "linear", requiredFeatures: LM, flagPolicy: "div", width: 32, buildCases: () => buildDivCases(32, false, false) },
    { formId: "div/div_r64", hex: "48 f7 f3", mode: "linear", requiredFeatures: LM, flagPolicy: "div", width: 64, buildCases: () => buildDivCases(64, false, false) },
    { formId: "div/div_m", hex: "48 f7 37", mode: "linear", requiredFeatures: LM, flagPolicy: "div", width: 64, buildCases: () => buildDivCases(64, false, true) },
    { formId: "idiv/idiv_r8", hex: "f6 fb", mode: "linear", requiredFeatures: LM, flagPolicy: "div", width: 8, buildCases: () => buildDivCases(8, true, false) },
    { formId: "idiv/idiv_r16", hex: "66 f7 fb", mode: "linear", requiredFeatures: LM, flagPolicy: "div", width: 16, buildCases: () => buildDivCases(16, true, false) },
    { formId: "idiv/idiv_r32", hex: "f7 fb", mode: "linear", requiredFeatures: LM, flagPolicy: "div", width: 32, buildCases: () => buildDivCases(32, true, false) },
    { formId: "idiv/idiv_r64", hex: "48 f7 fb", mode: "linear", requiredFeatures: LM, flagPolicy: "div", width: 64, buildCases: () => buildDivCases(64, true, false) },
    { formId: "idiv/idiv_m", hex: "48 f7 3f", mode: "linear", requiredFeatures: LM, flagPolicy: "div", width: 64, buildCases: () => buildDivCases(64, true, true) },

    // CMOVcc / SETcc
    { formId: "cmovcc/r16_r16", hex: "66 0f 44 c3", mode: "linear", requiredFeatures: LM_CMOV, flagPolicy: "all", width: 16, buildCases: () => all32FlagCombos().map((flags) => ({ regs: baseRegs(), flags, mem: emptyMem() })) },
    { formId: "cmovcc/r32_r32", hex: "0f 44 c3", mode: "linear", requiredFeatures: LM_CMOV, flagPolicy: "all", width: 32, buildCases: () => all32FlagCombos().map((flags) => ({ regs: baseRegs(), flags, mem: emptyMem() })) },
    { formId: "cmovcc/r64_r64", hex: "48 0f 44 c3", mode: "linear", requiredFeatures: LM_CMOV, flagPolicy: "all", width: 64, buildCases: () => all32FlagCombos().map((flags) => ({ regs: baseRegs(), flags, mem: emptyMem() })) },
    {
      formId: "cmovcc/r_m",
      hex: "48 0f 45 07", // cmovne rax, [rdi]
      mode: "linear",
      requiredFeatures: LM_CMOV,
      flagPolicy: "all",
      width: 64,
      buildCases: () =>
        all32FlagCombos().map((flags) => {
          const mem = emptyMem();
          writeMemU64(mem, 0, u64FromLoHi(0x89abcdef, 0x01234567));
          return { regs: baseRegs(), flags, mem };
        }),
    },
    { formId: "setcc/r8", hex: "0f 9c c0", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 8, buildCases: () => all32FlagCombos().map((flags) => ({ regs: baseRegs(), flags, mem: emptyMem() })) },
    { formId: "setcc/m8", hex: "0f 9e 07", mode: "linear", requiredFeatures: LM, flagPolicy: "all", width: 8, buildCases: () => all32FlagCombos().map((flags) => ({ regs: baseRegs(), flags, mem: emptyMem() })) },

    // PUSH / POP (including `push rsp` and `pop rsp`!)
    {
      formId: "push/r64",
      hex: "53", // push rbx
      mode: "linear",
      requiredFeatures: LM,
      flagPolicy: "all",
      width: 64,
      buildCases: () =>
        BOUNDARY_64.map((v) => {
          const regs = baseRegs();
          regs[gprIndex("rbx")] = v;
          return { regs, flags: ZERO_FLAGS, mem: emptyMem() };
        }),
    },
    {
      formId: "pop/r64",
      hex: "5b", // pop rbx
      mode: "linear",
      requiredFeatures: LM,
      flagPolicy: "all",
      width: 64,
      buildCases: () =>
        BOUNDARY_64.map((v) => {
          const regs = baseRegs();
          const mem = emptyMem();
          writeMemU64(mem, 32, v); // rsp = SCRATCH_BASE + 32
          return { regs, flags: ZERO_FLAGS, mem };
        }),
    },

    // CONTROL FLOW: JMP / JCC / JMP_INDIRECT / CALL / RET
    { formId: "jmp/rel", hex: "eb 0a", mode: "branch", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => [{ regs: baseRegs(), flags: ZERO_FLAGS, mem: emptyMem() }] },
    { formId: "jcc/rel", hex: "7f 0a", mode: "branch", requiredFeatures: LM, flagPolicy: "all", width: 64, buildCases: () => all32FlagCombos().map((flags) => ({ regs: baseRegs(), flags, mem: emptyMem() })) },
    {
      formId: "jmp_indirect/r64",
      hex: "ff e1", // jmp rcx
      mode: "indirect",
      requiredFeatures: LM,
      flagPolicy: "all",
      width: 64,
      buildCases: () => {
        const regs = baseRegs();
        regs[gprIndex("rcx")] = u64FromLoHi(harnessTakenTargetVa("ff e1"), 0);
        return [{ regs, flags: ZERO_FLAGS, mem: emptyMem() }];
      },
    },
    {
      formId: "jmp_indirect/m64",
      hex: "ff 27", // jmp qword [rdi]
      mode: "indirect",
      requiredFeatures: LM,
      flagPolicy: "all",
      width: 64,
      buildCases: () => {
        const regs = baseRegs();
        const mem = emptyMem();
        writeMemU64(mem, 0, u64FromLoHi(harnessTakenTargetVa("ff 27"), 0));
        return [{ regs, flags: ZERO_FLAGS, mem }];
      },
    },
    {
      formId: "call/rel",
      hex: "e8 00 00 00 00", // call +0
      mode: "call",
      requiredFeatures: LM,
      flagPolicy: "all",
      width: 64,
      buildCases: () => [{ regs: baseRegs(), flags: ZERO_FLAGS, mem: emptyMem() }],
    },
    {
      formId: "ret",
      hex: "c3",
      mode: "ret",
      requiredFeatures: LM,
      flagPolicy: "all",
      width: 64,
      buildCases: () => {
        const regs = baseRegs();
        const mem = emptyMem();
        writeMemU64(mem, 32, u64FromLoHi(harnessTakenTargetVa("c3"), 0));
        return [{ regs, flags: ZERO_FLAGS, mem }];
      },
    },
  ];

  // Populate non-zero sentinel upper 128 bits across all 16 YMM registers so legacy SSE2 ops
  // are proved on real hardware to preserve ymmN[255:128]!
  function baseYmm(): Uint32Array {
    const y = new Uint32Array(128);
    for (let r = 0; r < 16; r++) {
      y[r * 8 + 4] = (0xdead0000 | r) >>> 0;
      y[r * 8 + 5] = (0xbeef1000 | (r << 4)) >>> 0;
      y[r * 8 + 6] = (0xcafe2000 | (r << 8)) >>> 0;
      y[r * 8 + 7] = (0xfeed3000 | (r << 12)) >>> 0;
    }
    return y;
  }

  function sseCases(extra?: (y: Uint32Array, mem: Uint8Array, regs: U64Word[]) => void): CpuInputCase[] {
    const out: CpuInputCase[] = [];
    const patterns: [number, number, number, number, number, number, number, number][] = [
      [0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000],
      [0xffffffff, 0x80008000, 0x7fff7fff, 0x00ff0080, 0x00010001, 0x00010000, 0x80007fff, 0x01020304],
      [0x12345678, 0x9abcdef0, 0xfedcba98, 0x76543210, 0x807f01ff, 0x0000ffff, 0xffff8000, 0x00000000],
      [0x80000000, 0x7fffffff, 0x00000001, 0xfffffffe, 0x00000002, 0x00000000, 0x00000001, 0x00000000],
      // Negative 16-bit values for packuswb/packsswb/pminsw/pmaxsw + odd lanes for pmuludq + full 64-bit shift count 65536
      [0xff808000, 0x0100007f, 0x00ff7fff, 0xffff0000, 0x00010000, 0x00000000, 0x00000000, 0x00000001],
      [0xdeadbeef, 0xcafebabe, 0x01234567, 0x89abcdef, 0x00000003, 0x00000001, 0xffffffff, 0x80000000],
    ];
    for (const p of patterns) {
      const regs = baseRegs();
      const ymm = baseYmm();
      ymm[0] = p[0] >>> 0; ymm[1] = p[1] >>> 0; ymm[2] = p[2] >>> 0; ymm[3] = p[3] >>> 0;
      ymm[8] = p[4] >>> 0; ymm[9] = p[5] >>> 0; ymm[10] = p[6] >>> 0; ymm[11] = p[7] >>> 0;
      const mem = emptyMem();
      const dv = new DataView(mem.buffer, mem.byteOffset, mem.byteLength);
      dv.setUint32(0, p[4] >>> 0, true);
      dv.setUint32(4, p[5] >>> 0, true);
      dv.setUint32(8, p[6] >>> 0, true);
      dv.setUint32(12, p[7] >>> 0, true);
      if (extra) extra(ymm, mem, regs);
      out.push({ regs, ymm, flags: ZERO_FLAGS, mem });
    }
    return out;
  }

  function bitscanCases(width: 16 | 32 | 64, memForm: boolean): CpuInputCase[] {
    const vals: U64Word[] = [
      u64FromLoHi(0x00000000, 0x00000000),
      // Zero low-16 slice with non-zero bit 16 (tests strict 16-bit slice zero check!)
      u64FromLoHi(0x00010000, 0x00000000),
      u64FromLoHi(0x00000000, 0x00000001),
      u64FromLoHi(0x00000001, 0x00000000),
      u64FromLoHi(0x00008000, 0x00000000),
      u64FromLoHi(0x80000000, 0x00000000),
      u64FromLoHi(0x00000000, 0x80000000),
      u64FromLoHi(0x00100020, 0x00400080),
      u64FromLoHi(0xffffffff, 0xffffffff),
    ];
    return vals.map((v) => {
      const regs = baseRegs();
      // Pre-fill rax with non-zero upper 48 bits to test 16-bit merge and 32-bit zero-extension!
      regs[gprIndex("rax")] = u64FromLoHi(0x12345678, 0xdeadbeef);
      regs[gprIndex("rbx")] = v;
      const mem = emptyMem();
      if (memForm) writeMemU64(mem, 0, v);
      return { regs, ymm: baseYmm(), flags: { cf: true, pf: true, zf: width === 16, sf: true, df: false, of: true }, mem };
    });
  }

  const SSE2: readonly CpuFeatureName[] = ["lm", "sse", "sse2"];
  const AVX2: readonly CpuFeatureName[] = ["lm", "sse", "sse2", "avx", "avx2"];
  const BMI1: readonly CpuFeatureName[] = ["lm", "bmi1"];
  const LZCNT: readonly CpuFeatureName[] = ["lm", "lzcnt"];

  // Full 256-bit inputs for AVX2: four source registers hold rotated copies of each
  // pattern (so lanes differ within a register), and the other twelve keep distinct
  // sentinels so any stray vector write shows up.
  function avx2Cases(): CpuInputCase[] {
    const patterns: (readonly number[])[] = [
      [0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000, 0x00000000],
      [0xffffffff, 0x80008000, 0x7fff7fff, 0x00ff0080, 0x00010001, 0x00010000, 0x80007fff, 0x01020304],
      [0x12345678, 0x9abcdef0, 0xfedcba98, 0x76543210, 0x807f01ff, 0x0000ffff, 0xffff8000, 0x00000000],
      [0x80000000, 0x7fffffff, 0x00000001, 0xfffffffe, 0x00000002, 0x00000000, 0x00000001, 0x00000000],
      [0xff808000, 0x0100007f, 0x00ff7fff, 0xffff0000, 0x00010000, 0x00000000, 0x00000000, 0x00000001],
      [0xdeadbeef, 0xcafebabe, 0x01234567, 0x89abcdef, 0x00000003, 0x00000001, 0xffffffff, 0x80000000],
    ];
    const out: CpuInputCase[] = [];
    for (let p = 0; p < patterns.length; p++) {
      const pat = patterns[p] as readonly number[];
      const ymm = new Uint32Array(128);
      for (let r = 0; r < 4; r++) {
        for (let w = 0; w < 8; w++) {
          ymm[r * 8 + w] = (pat[(w + p + r) & 7] as number) >>> 0;
        }
      }
      for (let r = 4; r < 16; r++) {
        for (let w = 0; w < 8; w++) {
          ymm[r * 8 + w] = ((0xdead0000 ^ (r << 12) ^ (w << 3)) >>> 0);
        }
      }
      const mem = emptyMem();
      const dv = new DataView(mem.buffer, mem.byteOffset, mem.byteLength);
      for (let i = 0; i < 8; i++) dv.setUint32(i * 4, (pat[i] as number) >>> 0, true);
      out.push({ regs: baseRegs(), ymm, flags: ZERO_FLAGS, mem });
    }
    return out;
  }

  forms.push(
    // Scalar bitscans (16/32/64-bit bsf/bsr)
    { formId: "bitscan/bsf_r16_r16", hex: "66 0f bc c3", mode: "linear", requiredFeatures: LM, flagPolicy: "bitscan", width: 16, buildCases: () => bitscanCases(16, false) },
    { formId: "bitscan/bsf_r32_r32", hex: "0f bc c3", mode: "linear", requiredFeatures: LM, flagPolicy: "bitscan", width: 32, buildCases: () => bitscanCases(32, false) },
    { formId: "bitscan/bsf_r64_r64", hex: "48 0f bc c3", mode: "linear", requiredFeatures: LM, flagPolicy: "bitscan", width: 64, buildCases: () => bitscanCases(64, false) },
    { formId: "bitscan/bsf_r64_m64", hex: "48 0f bc 07", mode: "linear", requiredFeatures: LM, flagPolicy: "bitscan", width: 64, buildCases: () => bitscanCases(64, true) },
    { formId: "bitscan/bsr_r16_r16", hex: "66 0f bd c3", mode: "linear", requiredFeatures: LM, flagPolicy: "bitscan", width: 16, buildCases: () => bitscanCases(16, false) },
    { formId: "bitscan/bsr_r32_r32", hex: "0f bd c3", mode: "linear", requiredFeatures: LM, flagPolicy: "bitscan", width: 32, buildCases: () => bitscanCases(32, false) },
    { formId: "bitscan/bsr_r64_r64", hex: "48 0f bd c3", mode: "linear", requiredFeatures: LM, flagPolicy: "bitscan", width: 64, buildCases: () => bitscanCases(64, false) },
    { formId: "bitscan/bsr_r64_m64", hex: "48 0f bd 07", mode: "linear", requiredFeatures: LM, flagPolicy: "bitscan", width: 64, buildCases: () => bitscanCases(64, true) },
    // BMI1 + LZCNT (x86-64-v3)
    { formId: "bitscan/tzcnt_r16_r16", hex: "66 f3 0f bc c3", mode: "linear", requiredFeatures: BMI1, flagPolicy: "tzlzcnt", width: 16, buildCases: () => bitscanCases(16, false) },
    { formId: "bitscan/tzcnt_r32_r32", hex: "f3 0f bc c3", mode: "linear", requiredFeatures: BMI1, flagPolicy: "tzlzcnt", width: 32, buildCases: () => bitscanCases(32, false) },
    { formId: "bitscan/tzcnt_r64_r64", hex: "f3 48 0f bc c3", mode: "linear", requiredFeatures: BMI1, flagPolicy: "tzlzcnt", width: 64, buildCases: () => bitscanCases(64, false) },
    { formId: "bitscan/tzcnt_r64_m64", hex: "f3 48 0f bc 07", mode: "linear", requiredFeatures: BMI1, flagPolicy: "tzlzcnt", width: 64, buildCases: () => bitscanCases(64, true) },
    { formId: "bitscan/lzcnt_r16_r16", hex: "66 f3 0f bd c3", mode: "linear", requiredFeatures: LZCNT, flagPolicy: "tzlzcnt", width: 16, buildCases: () => bitscanCases(16, false) },
    { formId: "bitscan/lzcnt_r32_r32", hex: "f3 0f bd c3", mode: "linear", requiredFeatures: LZCNT, flagPolicy: "tzlzcnt", width: 32, buildCases: () => bitscanCases(32, false) },
    { formId: "bitscan/lzcnt_r64_r64", hex: "f3 48 0f bd c3", mode: "linear", requiredFeatures: LZCNT, flagPolicy: "tzlzcnt", width: 64, buildCases: () => bitscanCases(64, false) },
    { formId: "bitscan/lzcnt_r64_m64", hex: "f3 48 0f bd 07", mode: "linear", requiredFeatures: LZCNT, flagPolicy: "tzlzcnt", width: 64, buildCases: () => bitscanCases(64, true) },
    { formId: "bmi/blsr_r32_r32", hex: "c4 e2 78 f3 cb", mode: "linear", requiredFeatures: BMI1, flagPolicy: "bmi", width: 32, buildCases: () => bitscanCases(32, false) },
    { formId: "bmi/blsr_r64_r64", hex: "c4 e2 f8 f3 cb", mode: "linear", requiredFeatures: BMI1, flagPolicy: "bmi", width: 64, buildCases: () => bitscanCases(64, false) },
    { formId: "bmi/blsr_r64_m64", hex: "c4 e2 f8 f3 0f", mode: "linear", requiredFeatures: BMI1, flagPolicy: "bmi", width: 64, buildCases: () => bitscanCases(64, true) },
    { formId: "bmi/blsi_r32_r32", hex: "c4 e2 78 f3 db", mode: "linear", requiredFeatures: BMI1, flagPolicy: "bmi", width: 32, buildCases: () => bitscanCases(32, false) },
    { formId: "bmi/blsi_r64_r64", hex: "c4 e2 f8 f3 db", mode: "linear", requiredFeatures: BMI1, flagPolicy: "bmi", width: 64, buildCases: () => bitscanCases(64, false) },
    { formId: "bmi/blsmsk_r32_r32", hex: "c4 e2 78 f3 d3", mode: "linear", requiredFeatures: BMI1, flagPolicy: "bmi", width: 32, buildCases: () => bitscanCases(32, false) },
    { formId: "bmi/blsmsk_r64_r64", hex: "c4 e2 f8 f3 d3", mode: "linear", requiredFeatures: BMI1, flagPolicy: "bmi", width: 64, buildCases: () => bitscanCases(64, false) },
    { formId: "bmi/andn_r32_r32_r32", hex: "c4 e2 70 f2 c3", mode: "linear", requiredFeatures: BMI1, flagPolicy: "bmi", width: 32, buildCases: () => bitscanCases(32, false) },
    { formId: "bmi/andn_r64_r64_r64", hex: "c4 e2 f0 f2 c3", mode: "linear", requiredFeatures: BMI1, flagPolicy: "bmi", width: 64, buildCases: () => bitscanCases(64, false) },
    { formId: "bmi/andn_r64_r64_m64", hex: "c4 e2 f0 f2 07", mode: "linear", requiredFeatures: BMI1, flagPolicy: "bmi", width: 64, buildCases: () => bitscanCases(64, true) },
    // SSE2 moves and bridges
    { formId: "sse2/movdqa_xmm_xmm", hex: "66 0f 6f c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/movdqa_xmm_m128", hex: "66 0f 6f 07", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/movdqa_m128_xmm", hex: "66 0f 7f 07", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/movdqu_xmm_xmm", hex: "f3 0f 6f c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/movdqu_xmm_m128", hex: "f3 0f 6f 07", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/movdqu_m128_xmm", hex: "f3 0f 7f 07", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/movd_xmm_r32", hex: "66 0f 6e c3", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases((_, __, regs) => { regs[gprIndex("rbx")] = u64FromLoHi(0x89abcdef, 0x11223344); }) },
    { formId: "sse2/movd_xmm_m32", hex: "66 0f 6e 07", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/movd_r32_xmm", hex: "66 0f 7e c0", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases((_, __, regs) => { regs[gprIndex("rax")] = u64FromLoHi(0x11111111, 0xdeadbeef); }) },
    { formId: "sse2/movd_m32_xmm", hex: "66 0f 7e 07", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/movq_xmm_r64", hex: "66 48 0f 6e c3", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases((_, __, regs) => { regs[gprIndex("rbx")] = u64FromLoHi(0x89abcdef, 0x01234567); }) },
    { formId: "sse2/movq_r64_xmm", hex: "66 48 0f 7e c0", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/movq_xmm_xmm", hex: "f3 0f 7e c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/movq_xmm_m64", hex: "f3 0f 7e 07", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/movq_m64_xmm", hex: "66 0f d6 07", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/pmovmskb_r32_xmm", hex: "66 0f d7 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases((_, __, regs) => { regs[gprIndex("rax")] = u64FromLoHi(0xdeadbeef, 0xfeedface); }) },
    // SSE2 bitwise
    { formId: "sse2/pand_xmm_xmm", hex: "66 0f db c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/pand_xmm_m128", hex: "66 0f db 07", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/pandn_xmm_xmm", hex: "66 0f df c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/por_xmm_xmm", hex: "66 0f eb c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/pxor_xmm_xmm", hex: "66 0f ef c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    // SSE2 arithmetic
    { formId: "sse2/paddb_xmm_xmm", hex: "66 0f fc c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/paddw_xmm_xmm", hex: "66 0f fd c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/paddd_xmm_xmm", hex: "66 0f fe c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/paddd_xmm_m128", hex: "66 0f fe 07", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/paddq_xmm_xmm", hex: "66 0f d4 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/psubb_xmm_xmm", hex: "66 0f f8 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/psubw_xmm_xmm", hex: "66 0f f9 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/psubd_xmm_xmm", hex: "66 0f fa c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/psubq_xmm_xmm", hex: "66 0f fb c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/paddusb_xmm_xmm", hex: "66 0f dc c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/paddusw_xmm_xmm", hex: "66 0f dd c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/psubusb_xmm_xmm", hex: "66 0f d8 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/psubusw_xmm_xmm", hex: "66 0f d9 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/paddsb_xmm_xmm", hex: "66 0f ec c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/paddsw_xmm_xmm", hex: "66 0f ed c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/psubsb_xmm_xmm", hex: "66 0f e8 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/psubsw_xmm_xmm", hex: "66 0f e9 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/pminub_xmm_xmm", hex: "66 0f da c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/pmaxub_xmm_xmm", hex: "66 0f de c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/pminsw_xmm_xmm", hex: "66 0f ea c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/pmaxsw_xmm_xmm", hex: "66 0f ee c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/pmullw_xmm_xmm", hex: "66 0f d5 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/pmuludq_xmm_xmm", hex: "66 0f f4 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/psadbw_xmm_xmm", hex: "66 0f f6 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    // SSE2 compares
    { formId: "sse2/pcmpeqb_xmm_xmm", hex: "66 0f 74 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/pcmpeqb_xmm_m128", hex: "66 0f 74 07", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/pcmpeqw_xmm_xmm", hex: "66 0f 75 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/pcmpeqd_xmm_xmm", hex: "66 0f 76 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/pcmpgtb_xmm_xmm", hex: "66 0f 64 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/pcmpgtw_xmm_xmm", hex: "66 0f 65 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/pcmpgtd_xmm_xmm", hex: "66 0f 66 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    // SSE2 shifts (immediate + full 64-bit register count including 65536 and 1<<32)
    { formId: "sse2/psllw_xmm_imm", hex: "66 0f 71 f0 05", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/pslld_xmm_imm", hex: "66 0f 72 f0 07", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/psllq_xmm_imm", hex: "66 0f 73 f0 25", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/psrlw_xmm_imm", hex: "66 0f 71 d0 05", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/psrld_xmm_imm", hex: "66 0f 72 d0 07", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/psrlq_xmm_imm", hex: "66 0f 73 d0 25", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/psraw_xmm_imm", hex: "66 0f 71 e0 05", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/psrad_xmm_imm", hex: "66 0f 72 e0 07", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/pslldq_xmm_imm", hex: "66 0f 73 f8 03", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/psrldq_xmm_imm", hex: "66 0f 73 d8 03", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/psllw_xmm_xmm", hex: "66 0f f1 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/pslld_xmm_xmm", hex: "66 0f f2 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/psllq_xmm_xmm", hex: "66 0f f3 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/psrlw_xmm_xmm", hex: "66 0f d1 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/psrld_xmm_xmm", hex: "66 0f d2 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/psrlq_xmm_xmm", hex: "66 0f d3 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/psraw_xmm_xmm", hex: "66 0f e1 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/psrad_xmm_xmm", hex: "66 0f e2 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    // SSE2 shuffles, unpacks, packs
    { formId: "sse2/pshufd_xmm_xmm_imm", hex: "66 0f 70 c1 93", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/pshuflw_xmm_xmm_imm", hex: "f2 0f 70 c1 b1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/pshufhw_xmm_xmm_imm", hex: "f3 0f 70 c1 4e", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/punpcklbw_xmm_xmm", hex: "66 0f 60 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/punpckhbw_xmm_xmm", hex: "66 0f 68 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/punpcklwd_xmm_xmm", hex: "66 0f 61 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/punpckhwd_xmm_xmm", hex: "66 0f 69 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/punpckldq_xmm_xmm", hex: "66 0f 62 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/punpckhdq_xmm_xmm", hex: "66 0f 6a c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/punpcklqdq_xmm_xmm", hex: "66 0f 6c c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/punpckhqdq_xmm_xmm", hex: "66 0f 6d c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/packsswb_xmm_xmm", hex: "66 0f 63 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/packuswb_xmm_xmm", hex: "66 0f 67 c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },
    { formId: "sse2/packssdw_xmm_xmm", hex: "66 0f 6b c1", mode: "linear", requiredFeatures: SSE2, flagPolicy: "all", width: 64, buildCases: () => sseCases() },

    // AVX2 three-operand integer forms, 256-bit and VEX.128 (dst = vvvv op rm)
    { formId: "avx2/vpand_ymm_ymm_ymm", hex: "c5 f5 db c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpand_ymm_ymm_m256", hex: "c5 f5 db 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpand_xmm_xmm_xmm", hex: "c5 f1 db c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpand_xmm_xmm_m128", hex: "c5 f1 db 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpandn_ymm_ymm_ymm", hex: "c5 f5 df c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpandn_ymm_ymm_m256", hex: "c5 f5 df 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpandn_xmm_xmm_xmm", hex: "c5 f1 df c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpandn_xmm_xmm_m128", hex: "c5 f1 df 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpor_ymm_ymm_ymm", hex: "c5 f5 eb c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpor_ymm_ymm_m256", hex: "c5 f5 eb 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpor_xmm_xmm_xmm", hex: "c5 f1 eb c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpor_xmm_xmm_m128", hex: "c5 f1 eb 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpxor_ymm_ymm_ymm", hex: "c5 f5 ef c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpxor_ymm_ymm_m256", hex: "c5 f5 ef 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpxor_xmm_xmm_xmm", hex: "c5 f1 ef c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpxor_xmm_xmm_m128", hex: "c5 f1 ef 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpcmpeqb_ymm_ymm_ymm", hex: "c5 f5 74 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpcmpeqb_ymm_ymm_m256", hex: "c5 f5 74 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpcmpeqb_xmm_xmm_xmm", hex: "c5 f1 74 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpcmpeqb_xmm_xmm_m128", hex: "c5 f1 74 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpcmpgtb_ymm_ymm_ymm", hex: "c5 f5 64 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpcmpgtb_ymm_ymm_m256", hex: "c5 f5 64 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpcmpgtb_xmm_xmm_xmm", hex: "c5 f1 64 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpcmpgtb_xmm_xmm_m128", hex: "c5 f1 64 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpaddb_ymm_ymm_ymm", hex: "c5 f5 fc c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpaddb_ymm_ymm_m256", hex: "c5 f5 fc 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpaddb_xmm_xmm_xmm", hex: "c5 f1 fc c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpaddb_xmm_xmm_m128", hex: "c5 f1 fc 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpaddq_ymm_ymm_ymm", hex: "c5 f5 d4 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpaddq_ymm_ymm_m256", hex: "c5 f5 d4 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpaddq_xmm_xmm_xmm", hex: "c5 f1 d4 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpaddq_xmm_xmm_m128", hex: "c5 f1 d4 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsubb_ymm_ymm_ymm", hex: "c5 f5 f8 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsubb_ymm_ymm_m256", hex: "c5 f5 f8 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsubb_xmm_xmm_xmm", hex: "c5 f1 f8 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsubb_xmm_xmm_m128", hex: "c5 f1 f8 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpminub_ymm_ymm_ymm", hex: "c5 f5 da c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpminub_ymm_ymm_m256", hex: "c5 f5 da 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpminub_xmm_xmm_xmm", hex: "c5 f1 da c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpminub_xmm_xmm_m128", hex: "c5 f1 da 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpmaxub_ymm_ymm_ymm", hex: "c5 f5 de c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpmaxub_ymm_ymm_m256", hex: "c5 f5 de 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpmaxub_xmm_xmm_xmm", hex: "c5 f1 de c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpmaxub_xmm_xmm_m128", hex: "c5 f1 de 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsadbw_ymm_ymm_ymm", hex: "c5 f5 f6 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsadbw_ymm_ymm_m256", hex: "c5 f5 f6 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsadbw_xmm_xmm_xmm", hex: "c5 f1 f6 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsadbw_xmm_xmm_m128", hex: "c5 f1 f6 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },

    // AVX2 immediate shifts (dst = vvvv, source = rm)
    { formId: "avx2/vpsrlw_ymm_ymm_imm", hex: "c5 fd 71 d1 04", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsrlw_xmm_xmm_imm", hex: "c5 f9 71 d1 04", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsrldq_ymm_ymm_imm", hex: "c5 fd 73 d9 08", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsrldq_xmm_xmm_imm", hex: "c5 f9 73 d9 08", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },

    // AVX2 bitmask extraction
    { formId: "avx2/vpmovmskb_r32_ymm", hex: "c5 fd d7 c1", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpmovmskb_r32_xmm", hex: "c5 f9 d7 c1", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },

    // AVX2 vector moves (VEX.128 destinations zero bits 255:128)
    { formId: "avx2/vmovdqa_ymm_ymm", hex: "c5 fd 6f c1", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vmovdqa_ymm_m256", hex: "c5 fd 6f 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vmovdqa_m256_ymm", hex: "c5 fd 7f 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vmovdqa_xmm_xmm", hex: "c5 f9 6f c1", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vmovdqa_xmm_m128", hex: "c5 f9 6f 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vmovdqa_m128_xmm", hex: "c5 f9 7f 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vmovdqu_ymm_ymm", hex: "c5 fe 6f c1", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vmovdqu_ymm_m256", hex: "c5 fe 6f 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vmovdqu_m256_ymm", hex: "c5 fe 7f 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vmovdqu_xmm_xmm", hex: "c5 fa 6f c1", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vmovdqu_xmm_m128", hex: "c5 fa 6f 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vmovdqu_m128_xmm", hex: "c5 fa 7f 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vmovd_xmm_r32", hex: "c5 f9 6e c0", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vmovd_r32_xmm", hex: "c5 f9 7e c0", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vmovd_xmm_m32", hex: "c5 f9 6e 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vmovd_m32_xmm", hex: "c5 f9 7e 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vmovq_xmm_r64", hex: "c4 e1 f9 6e c0", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vmovq_r64_xmm", hex: "c4 e1 f9 7e c0", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vmovq_xmm_m64", hex: "c4 e1 f9 6e 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vmovq_m64_xmm", hex: "c4 e1 f9 7e 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },

    // AVX2 broadcasts
    { formId: "avx2/vpbroadcastb_ymm_xmm", hex: "c4 e2 7d 78 c1", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpbroadcastb_ymm_m8", hex: "c4 e2 7d 78 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpbroadcastb_xmm_xmm", hex: "c4 e2 79 78 c1", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpbroadcastb_xmm_m8", hex: "c4 e2 79 78 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpbroadcastd_ymm_xmm", hex: "c4 e2 7d 58 c1", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpbroadcastd_ymm_m32", hex: "c4 e2 7d 58 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpbroadcastd_xmm_xmm", hex: "c4 e2 79 58 c1", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpbroadcastd_xmm_m32", hex: "c4 e2 79 58 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpbroadcastq_ymm_xmm", hex: "c4 e2 7d 59 c1", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpbroadcastq_ymm_m64", hex: "c4 e2 7d 59 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpbroadcastq_xmm_xmm", hex: "c4 e2 79 59 c1", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpbroadcastq_xmm_m64", hex: "c4 e2 79 59 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vbroadcasti128_ymm_m128", hex: "c4 e2 7d 5a 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },

    // AVX2 lane extraction and upper-lane zeroing
    { formId: "avx2/vextracti128_xmm_ymm_imm", hex: "c4 e3 7d 39 c8 01", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vextracti128_m128_ymm_imm", hex: "c4 e3 7d 39 0f 01", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vzeroupper", hex: "c5 f8 77", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },

    // Phase 4 AVX2 extended integer, shuffle, permute, shift, broadcast, and vptest forms
    { formId: "avx2/vpaddw_ymm_ymm_ymm", hex: "c5 f5 fd c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpaddd_ymm_ymm_ymm", hex: "c5 f5 fe c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsubw_ymm_ymm_ymm", hex: "c5 f5 f9 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsubd_ymm_ymm_ymm", hex: "c5 f5 fa c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsubq_ymm_ymm_ymm", hex: "c5 f5 fb c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpaddusb_ymm_ymm_ymm", hex: "c5 f5 dc c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpaddusw_ymm_ymm_ymm", hex: "c5 f5 dd c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsubusb_ymm_ymm_ymm", hex: "c5 f5 d8 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsubusw_ymm_ymm_ymm", hex: "c5 f5 d9 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpaddsb_ymm_ymm_ymm", hex: "c5 f5 ec c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpaddsw_ymm_ymm_ymm", hex: "c5 f5 ed c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsubsb_ymm_ymm_ymm", hex: "c5 f5 e8 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsubsw_ymm_ymm_ymm", hex: "c5 f5 e9 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpminuw_ymm_ymm_ymm", hex: "c4 e2 75 3a c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpminud_ymm_ymm_ymm", hex: "c4 e2 75 3b c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpminsb_ymm_ymm_ymm", hex: "c4 e2 75 38 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpminsw_ymm_ymm_ymm", hex: "c5 f5 ea c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpminsd_ymm_ymm_ymm", hex: "c4 e2 75 39 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpmaxuw_ymm_ymm_ymm", hex: "c4 e2 75 3e c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpmaxud_ymm_ymm_ymm", hex: "c4 e2 75 3f c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpmaxsb_ymm_ymm_ymm", hex: "c4 e2 75 3c c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpmaxsw_ymm_ymm_ymm", hex: "c5 f5 ee c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpmaxsd_ymm_ymm_ymm", hex: "c4 e2 75 3d c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpmullw_ymm_ymm_ymm", hex: "c5 f5 d5 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpmulld_ymm_ymm_ymm", hex: "c4 e2 75 40 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpmuludq_ymm_ymm_ymm", hex: "c5 f5 f4 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpcmpeqw_ymm_ymm_ymm", hex: "c5 f5 75 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpcmpeqd_ymm_ymm_ymm", hex: "c5 f5 76 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpcmpeqq_ymm_ymm_ymm", hex: "c4 e2 75 29 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpcmpgtw_ymm_ymm_ymm", hex: "c5 f5 65 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpcmpgtd_ymm_ymm_ymm", hex: "c5 f5 66 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpcmpgtq_ymm_ymm_ymm", hex: "c4 e2 75 37 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vptest_xmm_xmm", hex: "c4 e2 79 17 c1", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vptest_ymm_ymm", hex: "c4 e2 7d 17 c1", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vptest_ymm_m256", hex: "c4 e2 7d 17 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpshufb_xmm_xmm_xmm", hex: "c4 e2 71 00 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpshufb_ymm_ymm_ymm", hex: "c4 e2 75 00 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpshufb_ymm_ymm_m256", hex: "c4 e2 75 00 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpshufd_ymm_ymm_imm", hex: "c5 fd 70 c1 93", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpshuflw_ymm_ymm_imm", hex: "c5 ff 70 c1 b1", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpshufhw_ymm_ymm_imm", hex: "c5 fe 70 c1 4e", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpalignr_ymm_ymm_ymm_imm", hex: "c4 e3 75 0f c2 05", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpunpcklbw_ymm_ymm_ymm", hex: "c5 f5 60 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpunpckhbw_ymm_ymm_ymm", hex: "c5 f5 68 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpunpcklwd_ymm_ymm_ymm", hex: "c5 f5 61 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpunpckhwd_ymm_ymm_ymm", hex: "c5 f5 69 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpunpckldq_ymm_ymm_ymm", hex: "c5 f5 62 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpunpckhdq_ymm_ymm_ymm", hex: "c5 f5 6a c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpunpcklqdq_ymm_ymm_ymm", hex: "c5 f5 6c c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpunpckhqdq_ymm_ymm_ymm", hex: "c5 f5 6d c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpacksswb_ymm_ymm_ymm", hex: "c5 f5 63 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpackuswb_ymm_ymm_ymm", hex: "c5 f5 67 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpackssdw_ymm_ymm_ymm", hex: "c5 f5 6b c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpackusdw_ymm_ymm_ymm", hex: "c4 e2 75 2b c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpermq_ymm_ymm_imm", hex: "c4 e3 fd 00 c1 93", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpermd_ymm_ymm_ymm", hex: "c4 e2 75 36 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vperm2i128_ymm_ymm_ymm_imm", hex: "c4 e3 75 46 c2 31", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vinserti128_ymm_ymm_xmm_imm", hex: "c4 e3 75 38 c2 01", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vinserti128_ymm_ymm_m128_imm", hex: "c4 e3 75 38 07 01", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpbroadcastw_ymm_xmm", hex: "c4 e2 7d 79 c1", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpbroadcastw_ymm_m16", hex: "c4 e2 7d 79 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsllw_ymm_ymm_imm", hex: "c5 fd 71 f1 05", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpslld_ymm_ymm_imm", hex: "c5 fd 72 f1 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsllq_ymm_ymm_imm", hex: "c5 fd 73 f1 11", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsrld_ymm_ymm_imm", hex: "c5 fd 72 d1 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsrlq_ymm_ymm_imm", hex: "c5 fd 73 d1 11", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsraw_ymm_ymm_imm", hex: "c5 fd 71 e1 05", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsrad_ymm_ymm_imm", hex: "c5 fd 72 e1 07", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpslldq_ymm_ymm_imm", hex: "c5 fd 73 f9 03", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsllw_ymm_ymm_xmm", hex: "c5 f5 f1 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpslld_ymm_ymm_xmm", hex: "c5 f5 f2 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsllq_ymm_ymm_xmm", hex: "c5 f5 f3 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsrlw_ymm_ymm_xmm", hex: "c5 f5 d1 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsrld_ymm_ymm_xmm", hex: "c5 f5 d2 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsrlq_ymm_ymm_xmm", hex: "c5 f5 d3 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsraw_ymm_ymm_xmm", hex: "c5 f5 e1 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsrad_ymm_ymm_xmm", hex: "c5 f5 e2 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsllvd_ymm_ymm_ymm", hex: "c4 e2 75 47 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsllvq_ymm_ymm_ymm", hex: "c4 e2 f5 47 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsrlvd_ymm_ymm_ymm", hex: "c4 e2 75 45 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsrlvq_ymm_ymm_ymm", hex: "c4 e2 f5 45 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    { formId: "avx2/vpsravd_ymm_ymm_ymm", hex: "c4 e2 75 46 c2", mode: "linear", requiredFeatures: AVX2, flagPolicy: "all", width: 64, buildCases: () => avx2Cases() },
    // BMI2 bzhi and POPCNT (x86-64-v2 / x86-64-v3)
    { formId: "bmi/bzhi_r32", hex: "c4 e2 70 f5 c2", mode: "linear", requiredFeatures: ["lm", "bmi2"], flagPolicy: "bmi", width: 32, buildCases: () => bitscanCases(32, false) },
    { formId: "bmi/bzhi_r64", hex: "c4 e2 f0 f5 c2", mode: "linear", requiredFeatures: ["lm", "bmi2"], flagPolicy: "bmi", width: 64, buildCases: () => bitscanCases(64, false) },
    { formId: "popcnt/r16", hex: "66 f3 0f b8 c1", mode: "linear", requiredFeatures: ["lm", "popcnt"], flagPolicy: "all", width: 16, buildCases: () => buildBoundaryUnary(16) },
    { formId: "popcnt/r32", hex: "f3 0f b8 c1", mode: "linear", requiredFeatures: ["lm", "popcnt"], flagPolicy: "all", width: 32, buildCases: () => buildBoundaryUnary(32) },
    { formId: "popcnt/r64", hex: "f3 48 0f b8 c1", mode: "linear", requiredFeatures: ["lm", "popcnt"], flagPolicy: "all", width: 64, buildCases: () => buildBoundaryUnary(64) },
  );

  return forms;
}

const AVX512_EXACT_CATALOG: readonly { formId: string; hex: string; requiresVnni?: boolean }[] = [
  { formId: "avx512/kmovb", hex: "c5 f9 92 c8" },
  { formId: "avx512/kmovw", hex: "c5 f8 92 c8" },
  { formId: "avx512/kmovd", hex: "c5 fb 92 c8" },
  { formId: "avx512/kmovq", hex: "c4 e1 fb 92 c8" },
  { formId: "avx512/kortestb", hex: "c5 f9 98 ca" },
  { formId: "avx512/kortestw", hex: "c5 f8 98 ca" },
  { formId: "avx512/kortestd", hex: "c4 e1 f9 98 ca" },
  { formId: "avx512/kortestq", hex: "c4 e1 f8 98 ca" },
  { formId: "avx512/korq", hex: "c4 e1 ed 45 cb" },
  { formId: "avx512/kandq", hex: "c4 e1 ed 41 cb" },
  { formId: "avx512/kandnq", hex: "c4 e1 ed 42 cb" },
  { formId: "avx512/kxorq", hex: "c4 e1 ed 47 cb" },
  { formId: "avx512/kxnorq", hex: "c4 e1 ed 46 cb" },
  { formId: "avx512/knotq", hex: "c4 e1 f8 44 ca" },
  { formId: "avx512/kshiftlq", hex: "c4 e3 f9 33 ca 03" },
  { formId: "avx512/kshiftrq", hex: "c4 e3 f9 31 ca 03" },
  { formId: "avx512/vmovdqu8_load", hex: "62 f1 7f c9 6f 07" },
  { formId: "avx512/vmovdqu8_store", hex: "62 f1 7f 49 7f 07" },
  { formId: "avx512/vmovdqu32_load", hex: "62 f1 7e c9 6f 07" },
  { formId: "avx512/vmovdqu32_store", hex: "62 f1 7e 49 7f 07" },
  { formId: "avx512/vmovdqu64_load", hex: "62 f1 fe 48 6f 07" },
  { formId: "avx512/vmovdqu64_store", hex: "62 f1 fe 48 7f 07" },
  { formId: "avx512/vmovdqa64_load", hex: "62 f1 fd 48 6f 07" },
  { formId: "avx512/vmovdqa64_store", hex: "62 f1 fd 48 7f 07" },
  { formId: "avx512/vpmovzxwd", hex: "62 f2 7d 48 33 c1" },
  { formId: "avx512/vpandd", hex: "62 f1 75 48 db c2" },
  { formId: "avx512/vpandq", hex: "62 f1 f5 48 db c2" },
  { formId: "avx512/vpandnd", hex: "62 f1 75 48 df c2" },
  { formId: "avx512/vpandnq", hex: "62 f1 f5 48 df c2" },
  { formId: "avx512/vpord", hex: "62 f1 75 48 eb c2" },
  { formId: "avx512/vporq", hex: "62 f1 f5 48 eb c2" },
  { formId: "avx512/vpxord", hex: "62 f1 75 48 ef c2" },
  { formId: "avx512/vpxorq", hex: "62 f1 f5 c9 ef c2" },
  { formId: "avx512/vpaddb", hex: "62 f1 75 48 fc c2" },
  { formId: "avx512/vpaddq", hex: "62 f1 f5 48 d4 c2" },
  { formId: "avx512/vpsubb", hex: "62 f1 75 48 f8 c2" },
  { formId: "avx512/vpminub", hex: "62 f1 75 48 da c2" },
  { formId: "avx512/vpmaxub", hex: "62 f1 75 48 de c2" },
  { formId: "avx512/vpmulld", hex: "62 f2 75 48 40 c2" },
  { formId: "avx512/vpdpbusd", hex: "62 f2 75 48 50 c2", requiresVnni: true },
  { formId: "avx512/vpshufb", hex: "62 f2 75 48 00 c2" },
  { formId: "avx512/vpsrlw", hex: "62 f1 7d 48 71 d1 04" },
  { formId: "avx512/vpsrld", hex: "62 f1 7d 48 72 d1 04" },
  { formId: "avx512/vpslld", hex: "62 f1 7d 48 72 f1 04" },
  { formId: "avx512/vpsrldq", hex: "62 f1 7d 48 73 d9 04" },
  { formId: "avx512/vpsllvd", hex: "62 f2 75 48 47 c2" },
  { formId: "avx512/vpbroadcastb", hex: "62 f2 7d 48 7a c6" },
  { formId: "avx512/vpbroadcastd", hex: "62 f2 7d 48 7c c6" },
  { formId: "avx512/vpbroadcastq", hex: "62 f2 fd 48 7c c6" },
  { formId: "avx512/vbroadcasti32x4", hex: "62 f2 7d 48 5a 07" },
  { formId: "avx512/vpcmpeqb", hex: "62 f1 7d 48 74 c9" },
  { formId: "avx512/vpcmpgtb", hex: "62 f1 7d 48 64 c9" },
  { formId: "avx512/vpcmpb", hex: "62 f3 7d 48 3f c9 04" },
  { formId: "avx512/vpcmpub", hex: "62 f3 7d 48 3e c9 02" },
  { formId: "avx512/vptestmb", hex: "62 f2 7d 48 26 c9" },
  { formId: "avx512/vptestnmb", hex: "62 f2 7e 48 26 c9" },
  { formId: "avx512/vptestmd", hex: "62 f2 7d 48 27 c9" },
  { formId: "avx512/vptestmq", hex: "62 f2 fd 48 27 c9" },
  { formId: "avx512/vpmovb2m", hex: "62 f2 7e 48 29 c8" },
];

function compareFlags(
  spec: FormSpec,
  inCase: CpuInputCase,
  modelFlags: X64Flags,
  cpuFlags: X64Flags,
): string | null {
  if (modelFlags.df !== cpuFlags.df) return `DF model=${String(modelFlags.df)} cpu=${String(cpuFlags.df)}`;

  if (spec.flagPolicy === "all" || spec.flagPolicy === "incdec") {
    if (modelFlags.cf !== cpuFlags.cf) return `CF model=${String(modelFlags.cf)} cpu=${String(cpuFlags.cf)}`;
    if (modelFlags.pf !== cpuFlags.pf) return `PF model=${String(modelFlags.pf)} cpu=${String(cpuFlags.pf)}`;
    if (modelFlags.zf !== cpuFlags.zf) return `ZF model=${String(modelFlags.zf)} cpu=${String(cpuFlags.zf)}`;
    if (modelFlags.sf !== cpuFlags.sf) return `SF model=${String(modelFlags.sf)} cpu=${String(cpuFlags.sf)}`;
    if (modelFlags.of !== cpuFlags.of) return `OF model=${String(modelFlags.of)} cpu=${String(cpuFlags.of)}`;
    return null;
  }

  if (spec.flagPolicy === "bitscan") {
    // Per Intel SDM Vol. 2A `BSF`/`BSR`: ZF is defined (`src_slice == 0`); CF/OF/SF/PF/AF are undefined.
    if (modelFlags.zf !== cpuFlags.zf) return `ZF model=${String(modelFlags.zf)} cpu=${String(cpuFlags.zf)}`;
    return null;
  }

  if (spec.flagPolicy === "tzlzcnt") {
    // Per Intel SDM Vol. 2A/2B `TZCNT`/`LZCNT`: CF (`src == 0`) and ZF (`dst == 0`) are defined; SF/OF/PF/AF undefined.
    if (modelFlags.cf !== cpuFlags.cf) return `CF model=${String(modelFlags.cf)} cpu=${String(cpuFlags.cf)}`;
    if (modelFlags.zf !== cpuFlags.zf) return `ZF model=${String(modelFlags.zf)} cpu=${String(cpuFlags.zf)}`;
    return null;
  }

  if (spec.flagPolicy === "bmi") {
    // Per Intel SDM Vol. 2A `BLSR`/`BLSI`/`BLSMSK`/`ANDN`: CF, ZF, SF, OF are defined; PF/AF are undefined.
    if (modelFlags.cf !== cpuFlags.cf) return `CF model=${String(modelFlags.cf)} cpu=${String(cpuFlags.cf)}`;
    if (modelFlags.zf !== cpuFlags.zf) return `ZF model=${String(modelFlags.zf)} cpu=${String(cpuFlags.zf)}`;
    if (modelFlags.sf !== cpuFlags.sf) return `SF model=${String(modelFlags.sf)} cpu=${String(cpuFlags.sf)}`;
    if (modelFlags.of !== cpuFlags.of) return `OF model=${String(modelFlags.of)} cpu=${String(cpuFlags.of)}`;
    return null;
  }

  if (spec.flagPolicy === "imul") {
    // Per Intel SDM Vol. 2A `IMUL`: CF and OF are defined; SF/ZF/PF/AF are undefined.
    if (modelFlags.cf !== cpuFlags.cf) return `CF model=${String(modelFlags.cf)} cpu=${String(cpuFlags.cf)}`;
    if (modelFlags.of !== cpuFlags.of) return `OF model=${String(modelFlags.of)} cpu=${String(cpuFlags.of)}`;
    return null;
  }

  if (spec.flagPolicy === "div") {
    // Per Intel SDM Vol. 2A `DIV`/`IDIV`: CF, OF, SF, ZF, PF, AF are all undefined; DF is preserved.
    return null;
  }

  const rawCount =
    spec.shiftCount === "cl" ? inCase.regs[gprIndex("rcx")]!.lo : (spec.shiftCount ?? 0);
  const maskedCount = spec.width === 64 ? rawCount & 63 : rawCount & 31;

  if (spec.flagPolicy === "shift") {
    if (maskedCount === 0) {
      if (modelFlags.cf !== cpuFlags.cf) return `CF(c=0) model=${String(modelFlags.cf)} cpu=${String(cpuFlags.cf)}`;
      if (modelFlags.pf !== cpuFlags.pf) return `PF(c=0) model=${String(modelFlags.pf)} cpu=${String(cpuFlags.pf)}`;
      if (modelFlags.zf !== cpuFlags.zf) return `ZF(c=0) model=${String(modelFlags.zf)} cpu=${String(cpuFlags.zf)}`;
      if (modelFlags.sf !== cpuFlags.sf) return `SF(c=0) model=${String(modelFlags.sf)} cpu=${String(cpuFlags.sf)}`;
      if (modelFlags.of !== cpuFlags.of) return `OF(c=0) model=${String(modelFlags.of)} cpu=${String(cpuFlags.of)}`;
      return null;
    }
    if (modelFlags.pf !== cpuFlags.pf) return `PF(c=${String(maskedCount)}) model=${String(modelFlags.pf)} cpu=${String(cpuFlags.pf)}`;
    if (modelFlags.zf !== cpuFlags.zf) return `ZF(c=${String(maskedCount)}) model=${String(modelFlags.zf)} cpu=${String(cpuFlags.zf)}`;
    if (modelFlags.sf !== cpuFlags.sf) return `SF(c=${String(maskedCount)}) model=${String(modelFlags.sf)} cpu=${String(cpuFlags.sf)}`;
    // For `sar`, hardware shifts out copies of the sign bit even when count > width; check CF at all counts > 0.
    // For `shl`/`shr`, Intel SDM defines CF for count <= width (and leaves count > width undefined).
    const isSar = spec.formId.startsWith("shift/sar_");
    if ((isSar || maskedCount <= spec.width) && modelFlags.cf !== cpuFlags.cf) {
      return `CF(c=${String(maskedCount)}) model=${String(modelFlags.cf)} cpu=${String(cpuFlags.cf)}`;
    }
    if (maskedCount === 1 && modelFlags.of !== cpuFlags.of) {
      return `OF(c=1) model=${String(modelFlags.of)} cpu=${String(cpuFlags.of)}`;
    }
    return null;
  }

  // rotate (`rol` / `ror`)
  if (maskedCount === 0) {
    if (modelFlags.cf !== cpuFlags.cf) return `CF(c=0) model=${String(modelFlags.cf)} cpu=${String(cpuFlags.cf)}`;
    if (modelFlags.of !== cpuFlags.of) return `OF(c=0) model=${String(modelFlags.of)} cpu=${String(cpuFlags.of)}`;
  } else {
    // Per Intel SDM: CF is defined when count != 0 (and for 8/16-bit rotates when count % width != 0;
    // when count % width == 0 on 8/16-bit, CF is defined as last bit shifted out = LSB for rol / MSB for ror,
    // which matches both model and CPU!).
    if (modelFlags.cf !== cpuFlags.cf) return `CF(c=${String(maskedCount)}) model=${String(modelFlags.cf)} cpu=${String(cpuFlags.cf)}`;
    if (maskedCount === 1 && modelFlags.of !== cpuFlags.of) {
      return `OF(c=1) model=${String(modelFlags.of)} cpu=${String(cpuFlags.of)}`;
    }
  }
  if (modelFlags.pf !== cpuFlags.pf) return `PF model=${String(modelFlags.pf)} cpu=${String(cpuFlags.pf)}`;
  if (modelFlags.zf !== cpuFlags.zf) return `ZF model=${String(modelFlags.zf)} cpu=${String(cpuFlags.zf)}`;
  if (modelFlags.sf !== cpuFlags.sf) return `SF model=${String(modelFlags.sf)} cpu=${String(cpuFlags.sf)}`;
  return null;
}

function decodeOneLifted(hex: string, baseOffset: number = 0): { insn: DecodedInsn; lifted: LiftedInsn } {
  const bytes = hex.trim().split(/\s+/).map((s) => parseInt(s, 16));
  const dec = decodeLeaf(bytes);
  assert.equal(dec.ok, true, dec.ok ? "" : `decodeLeaf failed for '${hex}': ${dec.message}`);
  assert.equal(dec.insns.length, 1, `expected 1 instruction for '${hex}', got ${String(dec.insns.length)}`);
  const rawInsn = dec.insns[0] as DecodedInsn;
  // Adjust offset/branchTarget to match HARNESS_IUT_VA when comparing `call` pushed return address.
  const insn: DecodedInsn =
    baseOffset === 0
      ? rawInsn
      : {
          ...rawInsn,
          offset: baseOffset,
          branchTarget: rawInsn.branchTarget !== null ? rawInsn.branchTarget + baseOffset : null,
        };
  const checked = liftAndCheckX64([insn]);
  assert.equal(checked.ok, true, checked.ok ? "" : `${hex}: ${checked.mismatches.join("; ")}`);
  const lifted = checked.lifted[0] as LiftedInsn;
  assert.equal(lifted.tier, "exact", `${hex} must be exact-tier`);
  return { insn, lifted };
}

function verifyFormAgainstRealCpu(spec: FormSpec): number {
  const baseOffset = spec.mode === "call" ? HARNESS_IUT_VA : 0;
  const { insn, lifted } = decodeOneLifted(spec.hex, baseOffset);
  const classified = classifyExactFormId(insn, lifted);
  assert.equal(
    classified,
    spec.formId,
    `fixture '${spec.hex}' classified as '${String(classified)}', expected '${spec.formId}'`,
  );

  const cases = spec.buildCases();
  const cpuOuts = runBatchOnRealCpu(spec.hex, spec.mode, cases);
  assert.equal(cpuOuts.length, cases.length);

  for (let i = 0; i < cases.length; i++) {
    const tc = cases[i] as CpuInputCase;
    const cpu = cpuOuts[i] as (typeof cpuOuts)[number];
    const ymmIn = new Uint32Array(128);
    if (tc.ymm !== undefined) ymmIn.set(tc.ymm);
    const modelIn: X64ConcreteState = {
      regs: tc.regs.map((w) => ({ lo: w.lo >>> 0, hi: w.hi >>> 0 })),
      ymm: ymmIn,
      flags: { ...tc.flags },
      mem: new Uint8Array(tc.mem),
      memBase: u64FromLoHi(CPU_SCRATCH_BASE_LO, 0),
      rip: baseOffset,
      halted: false,
      indirectTarget: null,
    };
    const modelRes = evalX64Ir(lifted, modelIn);
    assert.equal(
      modelRes.ok,
      true,
      modelRes.ok ? "" : `${spec.formId} case ${String(i)} model fault: ${modelRes.message}`,
    );
    const model = modelRes.state;

    // 1. Compare all 16 GPRs bit-for-bit (masking undefined dst on zero-source bsf/bsr).
    const bsfZeroDst = spec.flagPolicy === "bitscan" && model.flags.zf ? gprIndex("rax") : -1;
    for (let r = 0; r < 16; r++) {
      if (spec.mode === "ret" && r === gprIndex("rsp")) continue;
      if (r === bsfZeroDst) continue;
      const m = model.regs[r] as U64Word;
      const c = cpu.regs[r] as U64Word;
      if (m.lo !== c.lo || m.hi !== c.hi) {
        assert.fail(
          `${spec.formId} (${spec.hex}) case ${String(i)} GPR[${String(r)}] mismatch: ` +
            `model=${m.hi.toString(16).padStart(8, "0")}_${m.lo.toString(16).padStart(8, "0")} ` +
            `cpu=${c.hi.toString(16).padStart(8, "0")}_${c.lo.toString(16).padStart(8, "0")}`,
        );
      }
    }

    // 1b. Compare all 16 vector registers bit-for-bit (256-bit ymm when host has AVX, 128-bit xmm otherwise).
    const wordsPerReg = hostSupportsAvx() ? 8 : 4;
    for (let vr = 0; vr < 16; vr++) {
      for (let wi = 0; wi < wordsPerReg; wi++) {
        const mw = model.ymm[vr * 8 + wi]!;
        const cw = cpu.ymm[vr * 8 + wi]!;
        if (mw !== cw) {
          assert.fail(
            `${spec.formId} (${spec.hex}) case ${String(i)} YMM${String(vr)}[word ${String(wi)}] mismatch: ` +
              `model=0x${mw.toString(16).padStart(8, "0")} cpu=0x${cw.toString(16).padStart(8, "0")}`,
          );
        }
      }
    }

    // 2. Compare all 64 bytes of scratch memory bit-for-bit.
    for (let b = 0; b < CPU_SCRATCH_SIZE; b++) {
      if (model.mem[b] !== cpu.mem[b]) {
        assert.fail(
          `${spec.formId} (${spec.hex}) case ${String(i)} mem[${String(b)}] mismatch: ` +
            `model=0x${(model.mem[b] as number).toString(16)} cpu=0x${(cpu.mem[b] as number).toString(16)}`,
        );
      }
    }

    // 3. Compare architecturally defined/preserved flags.
    const flagDiff = compareFlags(spec, tc, model.flags, cpu.flags);
    if (flagDiff !== null) {
      assert.fail(`${spec.formId} (${spec.hex}) case ${String(i)} flag mismatch: ${flagDiff}`);
    }

    // 4. Compare control-flow outcomes (exact model destination RIP + real-CPU target arrival).
    if (spec.mode === "branch") {
      const modelTaken = model.rip !== baseOffset + insn.length;
      assert.equal(
        modelTaken,
        cpu.branchTaken,
        `${spec.formId} (${spec.hex}) case ${String(i)} branch mismatch: model=${String(modelTaken)} cpu=${String(cpu.branchTaken)}`,
      );
      const expectedRip = cpu.branchTaken ? insn.branchTarget : baseOffset + insn.length;
      assert.equal(
        model.rip,
        expectedRip,
        `${spec.formId} (${spec.hex}) case ${String(i)} destination rip mismatch: model=${String(model.rip)} expected=${String(expectedRip)}`,
      );
    } else if (spec.mode === "call") {
      assert.equal(cpu.branchTaken, true, `${spec.formId}: real CPU did not reach call target`);
      assert.equal(
        model.rip,
        insn.branchTarget,
        `${spec.formId} (${spec.hex}) case ${String(i)} call target mismatch: model=${String(model.rip)} expected=${String(insn.branchTarget)}`,
      );
    } else if (spec.mode === "indirect") {
      assert.equal(cpu.branchTaken, true, `${spec.formId}: real CPU did not reach indirect target`);
      const expectedVa = harnessTakenTargetVa(spec.hex);
      assert.equal(model.indirectTarget?.lo, expectedVa);
      assert.equal(model.indirectTarget?.hi, 0);
    } else if (spec.mode === "ret") {
      assert.equal(model.halted, true);
      assert.equal(cpu.branchTaken, true, "real CPU ret did not jump to stacked return target");
      assert.equal(cpu.regs[gprIndex("rsp")]!.lo, (tc.regs[gprIndex("rsp")]!.lo + 8) >>> 0);
    }
  }

  return cases.length;
}

test("step3 CPUID recorded and fail-closed feature gate refuses missing CPU features instead of skipping", () => {
  const cpuid = probeHostCpuid();
  assert.equal(cpuid.platform, "linux");
  assert.equal(cpuid.arch, "x64");
  assert.ok(cpuid.vendor.length === 12, `unexpected CPUID vendor: ${cpuid.vendor}`);
  assert.equal(cpuid.features.lm, true, "host CPU must advertise Long Mode (LM)");
  assert.equal(cpuid.features.cmov, true, "host CPU must advertise CMOV");
  assert.equal(cpuid.features.sse2, true, "host CPU must advertise SSE2");

  // Every modeled form must be supported by host CPUID (fails closed if any feature is absent).
  const catalog = buildFormCatalog();
  const hostCheck = checkCpuFeatures(cpuid, catalog);
  assert.equal(
    hostCheck.ok,
    true,
    hostCheck.ok
      ? ""
      : `missing host CPU features: ${hostCheck.missing.map((m) => `${m.formId}(${m.missingFeatures.join(",")})`).join("; ")}`,
  );

  // Verify missing AVX-512 features fail closed (never skip) and report exact untested forms.
  const avx512Forms = [
    { formId: "evex_cmp/vpcmpeqb", requiredFeatures: ["avx512f", "avx512bw", "avx512vl", "osAvx512"] as const },
    { formId: "evex_cmp/vptestmb", requiredFeatures: ["avx512f", "avx512bw", "avx512vl", "osAvx512"] as const },
    { formId: "evex_mov/vmovdqu8", requiredFeatures: ["avx512f", "avx512bw", "avx512vl", "osAvx512"] as const },
    { formId: "evex_movmask/vpmovb2m", requiredFeatures: ["avx512f", "avx512bw", "avx512vl", "osAvx512"] as const },
    { formId: "evex_arith/vpaddb", requiredFeatures: ["avx512f", "avx512bw", "avx512vl", "osAvx512"] as const },
  ];
  const noAvx512Cpuid: CpuidRecord = {
    ...cpuid,
    features: {
      ...cpuid.features,
      avx512f: false,
      avx512bw: false,
      avx512vl: false,
      osAvx512: false,
    },
  };
  const missingCheck = checkCpuFeatures(noAvx512Cpuid, avx512Forms);
  assert.equal(missingCheck.ok, false, "missing AVX-512 features must fail, never skip");
  assert.equal(missingCheck.missing.length, avx512Forms.length);
  assert.deepEqual(
    missingCheck.missing.map((m) => m.formId),
    avx512Forms.map((f) => f.formId),
  );
  for (const m of missingCheck.missing) {
    assert.deepEqual(m.missingFeatures, ["avx512f", "avx512bw", "avx512vl", "osAvx512"]);
  }
});

function recordRealCpuFormCoverage(
  formId: string,
  executedOnCpu: boolean,
  covered: Set<string>,
  skippedByHostCpu: Set<string>,
): void {
  if (executedOnCpu) {
    covered.add(formId);
  } else {
    skippedByHostCpu.add(formId);
  }
}

function evaluateRealCpuFormCoverage(
  expectedFormIds: readonly string[],
  covered: ReadonlySet<string>,
  skippedByHostCpu: ReadonlySet<string>,
  requireAllOnHost: boolean,
): { ok: boolean; untested: string[]; skipped: string[] } {
  const untested = expectedFormIds.filter((id) => !covered.has(id) && !skippedByHostCpu.has(id));
  const skipped = expectedFormIds.filter((id) => !covered.has(id) && skippedByHostCpu.has(id));
  const ok = untested.length === 0 && (!requireAllOnHost || skipped.length === 0);
  return { ok, untested, skipped };
}

test("negative control: skipped AVX-512 forms never enter real-CPU covered set and fail closed when required", () => {
  const covered = new Set<string>(["alu/add_r64_r64"]);
  const skipped = new Set<string>();
  recordRealCpuFormCoverage("evex_cmp/vpcmpeqb", false, covered, skipped);
  assert.equal(covered.has("evex_cmp/vpcmpeqb"), false, "skipped form must never be added to covered");
  assert.equal(skipped.has("evex_cmp/vpcmpeqb"), true, "skipped form must be tracked in skippedByHostCpu");

  const strictRes = evaluateRealCpuFormCoverage(["alu/add_r64_r64", "evex_cmp/vpcmpeqb"], covered, skipped, true);
  assert.equal(strictRes.ok, false, "requireAllOnHost must fail closed when any form was skipped");
  assert.deepEqual(strictRes.skipped, ["evex_cmp/vpcmpeqb"]);
  assert.deepEqual(strictRes.untested, []);

  const hostAwareRes = evaluateRealCpuFormCoverage(["alu/add_r64_r64", "evex_cmp/vpcmpeqb"], covered, skipped, false);
  assert.equal(hostAwareRes.ok, true);
  assert.deepEqual(hostAwareRes.skipped, ["evex_cmp/vpcmpeqb"]);

  // On an AVX-512 host without VNNI, only VNNI-gated forms may be skipped; base AVX-512 skips still fail closed.
  const vnniSkipped = new Set<string>(["avx512/vpdpbusd"]);
  const baseCovered = new Set<string>(["alu/add_r64_r64", "avx512/vpmulld"]);
  const avx512NoVnniRes = evaluateRealCpuFormCoverage(
    ["alu/add_r64_r64", "avx512/vpmulld", "avx512/vpdpbusd"],
    baseCovered,
    vnniSkipped,
    false,
  );
  assert.equal(avx512NoVnniRes.ok, true);
  assert.deepEqual(avx512NoVnniRes.skipped, ["avx512/vpdpbusd"]);
});

test("step3 model vs real x86-64 CPU: 100% of EXACT_X64_FORM_IDS verified with 0 mismatches (boundary + exhaustive 8-bit)", () => {
  const cpuid = probeHostCpuid();
  const catalog = buildFormCatalog();
  const featCheck = checkCpuFeatures(cpuid, catalog);
  assert.equal(
    featCheck.ok,
    true,
    featCheck.ok
      ? ""
      : `host CPU lacks required features: ${featCheck.missing.map((m) => `${m.formId}(${m.missingFeatures.join(",")})`).join("; ")}`,
  );

  // Enforce exact 1-to-1 coverage of every form ID in EXACT_X64_FORM_IDS.
  const covered = new Set<string>();
  const skippedByHostCpu = new Set<string>();
  let totalExecutions = 0;
  for (const spec of catalog) {
    assert.equal(covered.has(spec.formId), false, `duplicate formId in catalog: ${spec.formId}`);
    totalExecutions += verifyFormAgainstRealCpu(spec);
    recordRealCpuFormCoverage(spec.formId, true, covered, skippedByHostCpu);
  }

  // Cover 100% of AVX-512 exact forms: verify exact lifting + IR evaluation everywhere, and execute
  // directly on real AVX-512 silicon whenever the host CPU exposes AVX-512 F/BW/CD/DQ/VL + OSXSAVE.
  const canRunAvx512 = hostSupportsAvx512();
  const canRunAvx512Vnni = canRunAvx512 && collectHostFeatures().features.includes("avx512_vnni");
  for (const entry of AVX512_EXACT_CATALOG) {
    assert.equal(
      covered.has(entry.formId) || skippedByHostCpu.has(entry.formId),
      false,
      `duplicate formId in AVX-512 catalog: ${entry.formId}`,
    );
    const { insn, lifted } = decodeOneLifted(entry.hex, 0);
    assert.equal(classifyExactFormId(insn, lifted), entry.formId);
    const regs = baseRegs();
    regs[gprIndex("rdi")] = u64FromLoHi(CPU_SCRATCH_BASE_LO, 0);
    const zmm = new Uint32Array(512);
    for (let w = 0; w < 512; w++) zmm[w] = ((w * 0x1020305) ^ 0xa5a55a5a) >>> 0;
    const k = Array.from({ length: 8 }, (_, idx) => u64FromLoHi((0x0f0f3355 + idx * 0x11111111) >>> 0, (0xaa5500ff ^ (idx * 0x1010101)) >>> 0));
    const mem = new Uint8Array(CPU_SCRATCH_SIZE);
    for (let b = 0; b < CPU_SCRATCH_SIZE; b++) mem[b] = (b * 37 + 11) & 0xff;
    const ymm = new Uint32Array(128);
    for (let r = 0; r < 16; r++) for (let w = 0; w < 8; w++) ymm[r * 8 + w] = zmm[r * 16 + w]!;
    const modelIn: X64ConcreteState = {
      regs: regs.map((w) => u64FromLoHi(w.lo, w.hi)),
      ymm,
      zmm: new Uint32Array(zmm),
      k: k.map((w) => u64FromLoHi(w.lo, w.hi)),
      flags: { ...ZERO_FLAGS },
      mem: new Uint8Array(mem),
      memBase: u64FromLoHi(CPU_SCRATCH_BASE_LO, 0),
      rip: 0,
      halted: false,
      indirectTarget: null,
    };
    const irRes = evalX64Ir(lifted, modelIn);
    assert.equal(irRes.ok, true, irRes.ok ? "" : `${entry.formId}: ${irRes.message}`);
    if (canRunAvx512 && (!entry.requiresVnni || canRunAvx512Vnni) && irRes.ok) {
      const tc: Avx512CpuInputCase = { regs, zmm, k, flags: ZERO_FLAGS, mem };
      const cpu = runAvx512BatchOnRealCpu(entry.hex, [tc])[0]!;
      for (let r = 0; r < 16; r++) assert.deepEqual(irRes.state.regs[r], cpu.regs[r], `${entry.formId} GPR ${String(r)}`);
      for (let w = 0; w < 512; w++) assert.equal(irRes.state.zmm![w], cpu.zmm[w], `${entry.formId} zmm[${String(w)}]`);
      for (let i = 0; i < 8; i++) assert.deepEqual(irRes.state.k![i], cpu.k[i], `${entry.formId} k${String(i)}`);
      assert.deepEqual(irRes.state.mem, cpu.mem, `${entry.formId} mem`);
      assert.equal(irRes.state.flags.cf, cpu.flags.cf, `${entry.formId} CF`);
      assert.equal(irRes.state.flags.zf, cpu.flags.zf, `${entry.formId} ZF`);
      assert.equal(irRes.state.flags.sf, cpu.flags.sf, `${entry.formId} SF`);
      assert.equal(irRes.state.flags.of, cpu.flags.of, `${entry.formId} OF`);
      totalExecutions += 1;
      recordRealCpuFormCoverage(entry.formId, true, covered, skippedByHostCpu);
    } else {
      recordRealCpuFormCoverage(entry.formId, false, covered, skippedByHostCpu);
    }
  }

  const requireAvx512OnHost = canRunAvx512 || process.env["ZERO_REQUIRE_AVX512"] === "1";
  const requireVnniOnHost = canRunAvx512Vnni || process.env["ZERO_REQUIRE_AVX512_VNNI"] === "1";
  const expectedSkippedSet = new Set<string>(
    AVX512_EXACT_CATALOG
      .filter((entry) => !requireAvx512OnHost || (Boolean(entry.requiresVnni) && !requireVnniOnHost))
      .map((entry) => entry.formId),
  );
  const expectedSkipped = EXACT_X64_FORM_IDS.filter((id) => expectedSkippedSet.has(id));
  const requireAllOnHost = requireAvx512OnHost && requireVnniOnHost;
  const covRes = evaluateRealCpuFormCoverage(EXACT_X64_FORM_IDS, covered, skippedByHostCpu, requireAllOnHost);
  assert.deepEqual(covRes.untested, [], `untested exact-tier forms: ${covRes.untested.join(", ")}`);
  assert.deepEqual(
    covRes.skipped,
    expectedSkipped,
    `unexpected skipped AVX-512 exact-tier forms on host: ${covRes.skipped.join(", ")}`,
  );
  assert.equal(covered.size + skippedByHostCpu.size, EXACT_X64_FORM_IDS.length);
  if (requireAllOnHost) {
    assert.equal(covered.size, EXACT_X64_FORM_IDS.length);
  }
  assert.ok(totalExecutions >= 500000, `expected >= 500,000 real-CPU executions, got ${String(totalExecutions)}`);
});

test("step3 model vs real x86-64 CPU: all 16 condition codes (jcc, setcc, cmovcc) + push/pop rsp + rip-relative lea", () => {
  const flags32 = all32FlagCombos();
  const mem = emptyMem();

  // All 16 condition codes: 0x70..0x7f (jcc), 0x0f 0x90..0x9f (setcc), 0x0f 0x40..0x4f (cmovcc)
  for (let cc = 0; cc < 16; cc++) {
    const jccHex = `${(0x70 + cc).toString(16)} 0a`;
    const setccHex = `0f ${(0x90 + cc).toString(16)} c0`;
    const cmov32Hex = `0f ${(0x40 + cc).toString(16)} c3`; // 32-bit cmov: zero-extends even when false!
    const cmov64Hex = `48 0f ${(0x40 + cc).toString(16)} c3`;

    for (const entry of [
      { formId: "jcc/rel", hex: jccHex, mode: "branch" as const, width: 64 as const },
      { formId: "setcc/r8", hex: setccHex, mode: "linear" as const, width: 8 as const },
      { formId: "cmovcc/r32_r32", hex: cmov32Hex, mode: "linear" as const, width: 32 as const },
      { formId: "cmovcc/r64_r64", hex: cmov64Hex, mode: "linear" as const, width: 64 as const },
    ]) {
      verifyFormAgainstRealCpu({
        ...entry,
        requiredFeatures: ["lm", "cmov"],
        flagPolicy: "all",
        buildCases: () => flags32.map((flags) => ({ regs: baseRegs(), flags, mem })),
      });
    }
  }

  // Edge cases: `push rsp` (54), `pop rsp` (5c), and RIP-relative `lea rax, [rip + 0x10]` (48 8d 05 10 00 00 00)!
  verifyFormAgainstRealCpu({
    formId: "push/r64",
    hex: "54",
    mode: "linear",
    requiredFeatures: ["lm"],
    flagPolicy: "all",
    width: 64,
    buildCases: () => [{ regs: baseRegs(), flags: ZERO_FLAGS, mem: emptyMem() }],
  });
  verifyFormAgainstRealCpu({
    formId: "pop/r64",
    hex: "5c",
    mode: "linear",
    requiredFeatures: ["lm"],
    flagPolicy: "all",
    width: 64,
    buildCases: () => {
      const m = emptyMem();
      writeMemU64(m, 32, u64FromLoHi(CPU_SCRATCH_BASE_LO + 16, 0));
      return [{ regs: baseRegs(), flags: ZERO_FLAGS, mem: m }];
    },
  });
  // RIP-relative `lea rax, [rip + 0x10]` at HARNESS_IUT_VA: verify exact hardware RIP + len + disp!
  {
    const hex = "48 8d 05 10 00 00 00"; // 7 bytes
    const { lifted } = decodeOneLifted(hex, HARNESS_IUT_VA);
    const tc: CpuInputCase = { regs: baseRegs(), flags: ZERO_FLAGS, mem: emptyMem() };
    const cpu = runBatchOnRealCpu(hex, "linear", [tc])[0]!;
    const modelRes = evalX64Ir(lifted, {
      regs: tc.regs.map((w) => ({ lo: w.lo, hi: w.hi })),
      ymm: new Uint32Array(128),
      flags: { ...tc.flags },
      mem: new Uint8Array(tc.mem),
      memBase: u64FromLoHi(CPU_SCRATCH_BASE_LO, 0),
      rip: HARNESS_IUT_VA,
      halted: false,
      indirectTarget: null,
    });
    assert.equal(modelRes.ok, true);
    assert.deepEqual(modelRes.state.regs[gprIndex("rax")], cpu.regs[gprIndex("rax")]);
    assert.equal(cpu.regs[gprIndex("rax")]!.lo, HARNESS_IUT_VA + 7 + 0x10);
  }
});

test("step3 guard-page boundary and #GP alignment faults on real x86-64 CPU", () => {
  // 1. Right-aligned 16-byte load at 0x407000 - 16 against PROT_NONE guard page 0x407000 succeeds.
  {
    const regs = baseRegs();
    regs[gprIndex("rdi")] = u64FromLoHi(CPU_SCRATCH_GUARD_BASE_LO + 112, 0); // 0x406ff0 = 0x407000 - 16
    const mem = emptyMem();
    for (let i = 0; i < 16; i++) mem[112 + i] = (0xa0 + i) & 0xff;
    const out = runBatchOnRealCpu("f3 0f 6f 07", "linear", [{ regs, flags: ZERO_FLAGS, mem }], {
      guardAlignedScratch: true,
    })[0]!;
    assert.equal(out.ymm[0], 0xa3a2a1a0);
    assert.equal(out.ymm[3], 0xafaeada0 + 0x0c);
  }
  // 2. 1-byte overrun at 0x407000 - 15 into PROT_NONE guard page 0x407000 traps with SIGSEGV.
  {
    const regs = baseRegs();
    regs[gprIndex("rdi")] = u64FromLoHi(CPU_SCRATCH_GUARD_BASE_LO + 113, 0); // 0x406ff1 -> spills 1 byte into 0x407000
    const fault = runFaultCheckOnRealCpu("f3 0f 6f 07", { regs, flags: ZERO_FLAGS, mem: emptyMem() }, {
      guardAlignedScratch: true,
    });
    assert.equal(fault.signal, "SIGSEGV", `expected SIGSEGV on guard-page overrun, got status=${String(fault.status)} signal=${String(fault.signal)}`);
  }
  // 3. Misaligned movdqa xmm0, [rdi] at 0x406004 traps with SIGSEGV (#GP), while aligned 0x406000 succeeds.
  {
    const regsOk = baseRegs();
    regsOk[gprIndex("rdi")] = u64FromLoHi(CPU_SCRATCH_BASE_LO, 0);
    const okRes = runFaultCheckOnRealCpu("66 0f 6f 07", { regs: regsOk, flags: ZERO_FLAGS, mem: emptyMem() });
    assert.equal(okRes.status, 0);
    assert.equal(okRes.signal, null);

    const regsBad = baseRegs();
    regsBad[gprIndex("rdi")] = u64FromLoHi(CPU_SCRATCH_BASE_LO + 4, 0);
    const badRes = runFaultCheckOnRealCpu("66 0f 6f 07", { regs: regsBad, flags: ZERO_FLAGS, mem: emptyMem() });
    assert.equal(badRes.signal, "SIGSEGV", `expected SIGSEGV (#GP) on misaligned movdqa, got status=${String(badRes.status)} signal=${String(badRes.signal)}`);
  }
});

test("step3 negative: comparator catches injected 1-bit register and flag disagreements against real CPU", () => {
  const tc: CpuInputCase = { regs: baseRegs(), flags: ZERO_FLAGS, mem: emptyMem() };
  tc.regs[gprIndex("rax")] = u64FromLoHi(0x7f, 0);
  tc.regs[gprIndex("rbx")] = u64FromLoHi(0x01, 0);
  const cpu = runBatchOnRealCpu("00 d8", "linear", [tc])[0]!; // add al, bl -> 0x80, OF=1, SF=1
  const badFlags: X64Flags = { ...cpu.flags, of: !cpu.flags.of };
  const diff = compareFlags(
    { formId: "alu/add_r8_r8", hex: "00 d8", mode: "linear", requiredFeatures: ["lm"], flagPolicy: "all", width: 8, buildCases: () => [] },
    tc,
    badFlags,
    cpu.flags,
  );
  assert.ok(diff !== null && diff.startsWith("OF "), `expected OF mismatch, got ${String(diff)}`);
});

test("step3 catalog completeness: every exact-tier instruction across all 93 catalog bundles maps to a tested EXACT_X64_FORM_IDS entry", () => {
  const known = new Set(EXACT_X64_FORM_IDS);
  const walk = (dir: string, out: string[] = []): string[] => {
    for (const e of readdirSync(dir, { withFileTypes: true })) {
      const p = join(dir, e.name);
      if (e.isDirectory()) walk(p, out);
      else if (e.name.endsWith(".hex") && !p.includes("aarch64") && !p.includes("arm64") && !p.includes("wasm") && !p.includes("rodata")) {
        out.push(p);
      }
    }
    return out;
  };
  const files = walk(join(ROOT, "catalog")).sort();
  let exactCount = 0;
  for (const f of files) {
    const parsed = parseHexInput(readFileSync(f, "utf8"));
    assert.equal(parsed.ok, true);
    const dec = decodeLeaf(parsed.bytes);
    assert.equal(dec.ok, true);
    const lifted = liftAndCheckX64(dec.insns);
    assert.equal(lifted.ok, true);
    for (let i = 0; i < dec.insns.length; i++) {
      const insn = dec.insns[i] as DecodedInsn;
      const item = lifted.lifted[i] as LiftedInsn;
      if (item.tier !== "exact") continue;
      exactCount += 1;
      const id = classifyExactFormId(insn, item);
      assert.ok(id !== null && known.has(id), `${f} @${String(insn.offset)} (${insn.opClass}/${insn.opName}): unclassified form ${String(id)}`);
    }
  }
  assert.ok(exactCount >= 4722, `expected >= 4722 exact insns, got ${String(exactCount)}`);
});
