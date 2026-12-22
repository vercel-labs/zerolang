/**
 * Real x86-64 CPU hardware oracle for Step 3 (Model vs Real CPU).
 *
 * Executes hand-authored x86-64 instruction bytes directly on the host Linux x86-64 CPU
 * inside a strictly W^X static ELF64 harness (`0x401000` RX code, `0x402000` RW data).
 * Also probes and records real hardware CPUID leaves + XCR0 via `cpuid` / `xgetbv`,
 * and enforces fail-closed CPU feature checks (missing CPU features fail instead of skipping).
 */
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import type { U64Word } from "../src/verify/ir-x64.ts";
import { u64FromLoHi } from "../src/verify/ir-x64.ts";
import type { X64Flags } from "../src/verify/eval-x64-ir.ts";
import { CODE_OFFSET, CODE_VA, DATA_VA, elfImage, elfMultiPageImage } from "./elf-fixture.ts";

/** Disjoint multi-page layout (Section 7.1):
 *   0x401000 (RX):        code (prologue, IUT, epilogue)
 *   0x402000 (RW):        input record (800 B: 128B regs + 8B rflags + 128B mem + 24B meta + 512B ymm @ +0x120)
 *   0x403000 (PROT_NONE): guard page
 *   0x404000 (RW):        output record (800 B) + metadata (out_meta @ +0x400, host_rsp @ +0x408)
 *   0x405000 (PROT_NONE): guard page
 *   0x406000 (RW):        4 KiB guest scratch page (default base 0x406000; guard-boundary base 0x406f80)
 *   0x407000 (PROT_NONE): guard page
 */
export const IN_PAGE_VA = DATA_VA; // 0x402000
export const GUARD1_VA = 0x403000;
export const OUT_PAGE_VA = 0x404000;
export const GUARD2_VA = 0x405000;
export const SCRATCH_PAGE_VA = 0x406000;
export const GUARD3_VA = 0x407000;

export const CPU_SCRATCH_BASE_LO = SCRATCH_PAGE_VA; // 0x406000
export const CPU_SCRATCH_GUARD_BASE_LO = GUARD3_VA - 128; // 0x406f80 (right-aligned against 0x407000 PROT_NONE!)
export const CPU_SCRATCH_SIZE = 128;
const RECORD_BYTES = 0x320; // 800 bytes: 128B regs + 8B rflags + 128B mem + 24B pad/meta + 512B ymm (32B-aligned @ +0x120)

export type CpuFeatureName =
  | "lm"
  | "cmov"
  | "sse"
  | "sse2"
  | "sse3"
  | "ssse3"
  | "sse4_1"
  | "sse4_2"
  | "popcnt"
  | "osxsave"
  | "avx"
  | "avx2"
  | "bmi1"
  | "bmi2"
  | "lzcnt"
  | "avx512f"
  | "avx512dq"
  | "avx512ifma"
  | "avx512cd"
  | "avx512bw"
  | "avx512vl"
  | "avx512vbmi"
  | "avx512_vbmi2"
  | "avx512_vnni"
  | "avx512_bitalg"
  | "avx512_vpopcntdq"
  | "osAvx"
  | "osAvx512"
  | "cet_ibt";

export type CpuidLeaf = {
  eax: number;
  ebx: number;
  ecx: number;
  edx: number;
};

export type CpuidRecord = {
  platform: string;
  arch: string;
  vendor: string;
  family: number;
  model: number;
  stepping: number;
  leaves: {
    leaf0: CpuidLeaf;
    leaf1: CpuidLeaf;
    leaf7_0: CpuidLeaf;
    leaf80000000: CpuidLeaf;
    leaf80000001: CpuidLeaf;
  };
  xcr0: U64Word;
  features: Record<CpuFeatureName, boolean>;
};

export type CpuHarnessMode = "linear" | "branch" | "call" | "indirect" | "ret";

export type CpuInputCase = {
  /** 16 GPRs in canonical `gprIndex` order: rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8..r15. */
  regs: U64Word[];
  /** Optional 16 × 256-bit vector registers (`128` u32 LE words); defaults to all zeros. */
  ymm?: Uint32Array;
  flags: X64Flags;
  /** Initial up to 128 bytes of guest scratch memory mapped at `scratchBase`. */
  mem: Uint8Array;
};

export type CpuOutputCase = {
  regs: U64Word[];
  /** Post-instruction 16 × 256-bit vector registers (`128` u32 LE words; upper 128 valid when host supports AVX). */
  ymm: Uint32Array;
  flags: X64Flags;
  rawRflags: number;
  mem: Uint8Array;
  branchTaken: boolean;
};

/** Hand-authored static x86-64 ELF probe executing CPUID leaves 0, 1, 7/0, 0x80000000, 0x80000001 and XGETBV(0). */
const CPUID_PROBE_CODE_HEX = [
  "49 c7 c4 00 20 40 00", // mov r12, 0x402000
  // leaf 0
  "31 c0 31 c9 0f a2",
  "41 89 04 24 41 89 5c 24 04 41 89 4c 24 08 41 89 54 24 0c",
  // leaf 1
  "b8 01 00 00 00 31 c9 0f a2",
  "41 89 44 24 10 41 89 5c 24 14 41 89 4c 24 18 41 89 54 24 1c",
  // leaf 7, subleaf 0
  "b8 07 00 00 00 31 c9 0f a2",
  "41 89 44 24 20 41 89 5c 24 24 41 89 4c 24 28 41 89 54 24 2c",
  // leaf 0x80000000
  "b8 00 00 00 80 31 c9 0f a2",
  "41 89 44 24 30 41 89 5c 24 34 41 89 4c 24 38 41 89 54 24 3c",
  // leaf 0x80000001
  "b8 01 00 00 80 31 c9 0f a2",
  "41 89 44 24 40 41 89 5c 24 44 41 89 4c 24 48 41 89 54 24 4c",
  // if (leaf1.ecx & (1 << 27)) xgetbv(0)
  "41 f7 44 24 18 00 00 00 08",
  "74 0f",
  "31 c9 0f 01 d0",
  "41 89 44 24 50 41 89 54 24 54",
  // sys_write(1, 0x402000, 88)
  "b8 01 00 00 00 bf 01 00 00 00 4c 89 e6 ba 58 00 00 00 0f 05",
  // sys_exit_group(0)
  "b8 e7 00 00 00 31 ff 0f 05",
].join(" ");

function bit(word: number, n: number): boolean {
  return ((word >>> n) & 1) !== 0;
}

/** Executes real hardware CPUID + XGETBV(0) on the host Linux x86-64 CPU and records all leaves and features. */
export function probeHostCpuid(): CpuidRecord {
  if (process.platform !== "linux" || process.arch !== "x64") {
    throw new Error(`real x86-64 CPU oracle requires linux/x64, got ${process.platform}/${process.arch}`);
  }
  const dir = mkdtempSync(join(tmpdir(), "zl-cpuid-"));
  try {
    const bin = join(dir, "cpuid-probe");
    const elf = elfImage({ codeHex: CPUID_PROBE_CODE_HEX, dataHex: "00".repeat(96), dataWrite: true });
    writeFileSync(bin, elf);
    chmodSync(bin, 0o755);
    const out = execFileSync(bin);
    if (out.length !== 88) {
      throw new Error(`cpuid probe returned ${String(out.length)} bytes, expected 88`);
    }
    const dv = new DataView(out.buffer, out.byteOffset, out.byteLength);
    const leaf = (off: number): CpuidLeaf => ({
      eax: dv.getUint32(off, true),
      ebx: dv.getUint32(off + 4, true),
      ecx: dv.getUint32(off + 8, true),
      edx: dv.getUint32(off + 12, true),
    });
    const leaf0 = leaf(0);
    const leaf1 = leaf(16);
    const leaf7_0 = leaf(32);
    const leaf80000000 = leaf(48);
    const leaf80000001 = leaf(64);
    const xcr0 = u64FromLoHi(dv.getUint32(80, true), dv.getUint32(84, true));

    const vendor = Buffer.from([
      ...out.subarray(4, 8),
      ...out.subarray(12, 16),
      ...out.subarray(8, 12),
    ]).toString("ascii");

    const baseFamily = (leaf1.eax >>> 8) & 0xf;
    const extFamily = (leaf1.eax >>> 20) & 0xff;
    const baseModel = (leaf1.eax >>> 4) & 0xf;
    const extModel = (leaf1.eax >>> 16) & 0xf;
    const family = baseFamily === 0xf ? baseFamily + extFamily : baseFamily;
    const model = baseFamily === 0x6 || baseFamily === 0xf ? (extModel << 4) | baseModel : baseModel;
    const stepping = leaf1.eax & 0xf;

    const hasLeaf7 = (leaf0.eax >>> 0) >= 7;
    const hasExt1 = (leaf80000000.eax >>> 0) >= 0x80000001;
    const osxsave = bit(leaf1.ecx, 27);
    const osAvx = osxsave && (xcr0.lo & 0x6) === 0x6;
    const osAvx512 = osxsave && (xcr0.lo & 0xe6) === 0xe6;

    const features: Record<CpuFeatureName, boolean> = {
      lm: hasExt1 && bit(leaf80000001.edx, 29),
      cmov: bit(leaf1.edx, 15),
      sse: bit(leaf1.edx, 25),
      sse2: bit(leaf1.edx, 26),
      sse3: bit(leaf1.ecx, 0),
      ssse3: bit(leaf1.ecx, 9),
      sse4_1: bit(leaf1.ecx, 19),
      sse4_2: bit(leaf1.ecx, 20),
      popcnt: bit(leaf1.ecx, 23),
      osxsave,
      avx: osAvx && bit(leaf1.ecx, 28),
      avx2: osAvx && hasLeaf7 && bit(leaf7_0.ebx, 5),
      bmi1: hasLeaf7 && bit(leaf7_0.ebx, 3),
      bmi2: hasLeaf7 && bit(leaf7_0.ebx, 8),
      lzcnt: hasExt1 && bit(leaf80000001.ecx, 5),
      avx512f: osAvx512 && hasLeaf7 && bit(leaf7_0.ebx, 16),
      avx512dq: osAvx512 && hasLeaf7 && bit(leaf7_0.ebx, 17),
      avx512ifma: osAvx512 && hasLeaf7 && bit(leaf7_0.ebx, 21),
      avx512cd: osAvx512 && hasLeaf7 && bit(leaf7_0.ebx, 28),
      avx512bw: osAvx512 && hasLeaf7 && bit(leaf7_0.ebx, 30),
      avx512vl: osAvx512 && hasLeaf7 && bit(leaf7_0.ebx, 31),
      avx512vbmi: osAvx512 && hasLeaf7 && bit(leaf7_0.ecx, 1),
      avx512_vbmi2: osAvx512 && hasLeaf7 && bit(leaf7_0.ecx, 6),
      avx512_vnni: osAvx512 && hasLeaf7 && bit(leaf7_0.ecx, 11),
      avx512_bitalg: osAvx512 && hasLeaf7 && bit(leaf7_0.ecx, 12),
      avx512_vpopcntdq: osAvx512 && hasLeaf7 && bit(leaf7_0.ecx, 14),
      osAvx,
      osAvx512,
      cet_ibt: hasLeaf7 && bit(leaf7_0.edx, 20),
    };

    return {
      platform: process.platform,
      arch: process.arch,
      vendor,
      family,
      model,
      stepping,
      leaves: { leaf0, leaf1, leaf7_0, leaf80000000, leaf80000001 },
      xcr0,
      features,
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

export type FeatureRequirement = {
  formId: string;
  requiredFeatures: readonly CpuFeatureName[];
};

export type FeatureCheckResult =
  | { ok: true }
  | { ok: false; missing: { formId: string; missingFeatures: CpuFeatureName[] }[] };

/**
 * Fail-closed CPU feature gate: returns `ok: false` listing every form whose required
 * CPUID feature is absent on `cpuid`. Callers must fail instead of skipping.
 */
export function checkCpuFeatures(
  cpuid: CpuidRecord,
  forms: readonly FeatureRequirement[],
): FeatureCheckResult {
  const missing: { formId: string; missingFeatures: CpuFeatureName[] }[] = [];
  for (let i = 0; i < forms.length; i++) {
    const f = forms[i] as FeatureRequirement;
    const absent: CpuFeatureName[] = [];
    for (let k = 0; k < f.requiredFeatures.length; k++) {
      const feat = f.requiredFeatures[k] as CpuFeatureName;
      if (!cpuid.features[feat]) absent.push(feat);
    }
    if (absent.length > 0) {
      missing.push({ formId: f.formId, missingFeatures: absent });
    }
  }
  return missing.length === 0 ? { ok: true } : { ok: false, missing };
}

const VEC_LOAD_AVX_HEX = [
  "c4 c1 7d 6f 84 24 20 01 00 00", // vmovdqa ymm0,  [r12 + 0x120]
  "c4 c1 7d 6f 8c 24 40 01 00 00", // vmovdqa ymm1,  [r12 + 0x140]
  "c4 c1 7d 6f 94 24 60 01 00 00", // vmovdqa ymm2,  [r12 + 0x160]
  "c4 c1 7d 6f 9c 24 80 01 00 00", // vmovdqa ymm3,  [r12 + 0x180]
  "c4 c1 7d 6f a4 24 a0 01 00 00", // vmovdqa ymm4,  [r12 + 0x1a0]
  "c4 c1 7d 6f ac 24 c0 01 00 00", // vmovdqa ymm5,  [r12 + 0x1c0]
  "c4 c1 7d 6f b4 24 e0 01 00 00", // vmovdqa ymm6,  [r12 + 0x1e0]
  "c4 c1 7d 6f bc 24 00 02 00 00", // vmovdqa ymm7,  [r12 + 0x200]
  "c4 41 7d 6f 84 24 20 02 00 00", // vmovdqa ymm8,  [r12 + 0x220]
  "c4 41 7d 6f 8c 24 40 02 00 00", // vmovdqa ymm9,  [r12 + 0x240]
  "c4 41 7d 6f 94 24 60 02 00 00", // vmovdqa ymm10, [r12 + 0x260]
  "c4 41 7d 6f 9c 24 80 02 00 00", // vmovdqa ymm11, [r12 + 0x280]
  "c4 41 7d 6f a4 24 a0 02 00 00", // vmovdqa ymm12, [r12 + 0x2a0]
  "c4 41 7d 6f ac 24 c0 02 00 00", // vmovdqa ymm13, [r12 + 0x2c0]
  "c4 41 7d 6f b4 24 e0 02 00 00", // vmovdqa ymm14, [r12 + 0x2e0]
  "c4 41 7d 6f bc 24 00 03 00 00", // vmovdqa ymm15, [r12 + 0x300]
].join(" ");

const VEC_STORE_AVX_HEX = [
  "c4 c1 7d 7f 84 24 20 01 00 00", // vmovdqa [r12 + 0x120], ymm0
  "c4 c1 7d 7f 8c 24 40 01 00 00", // vmovdqa [r12 + 0x140], ymm1
  "c4 c1 7d 7f 94 24 60 01 00 00", // vmovdqa [r12 + 0x160], ymm2
  "c4 c1 7d 7f 9c 24 80 01 00 00", // vmovdqa [r12 + 0x180], ymm3
  "c4 c1 7d 7f a4 24 a0 01 00 00", // vmovdqa [r12 + 0x1a0], ymm4
  "c4 c1 7d 7f ac 24 c0 01 00 00", // vmovdqa [r12 + 0x1c0], ymm5
  "c4 c1 7d 7f b4 24 e0 01 00 00", // vmovdqa [r12 + 0x1e0], ymm6
  "c4 c1 7d 7f bc 24 00 02 00 00", // vmovdqa [r12 + 0x200], ymm7
  "c4 41 7d 7f 84 24 20 02 00 00", // vmovdqa [r12 + 0x220], ymm8
  "c4 41 7d 7f 8c 24 40 02 00 00", // vmovdqa [r12 + 0x240], ymm9
  "c4 41 7d 7f 94 24 60 02 00 00", // vmovdqa [r12 + 0x260], ymm10
  "c4 41 7d 7f 9c 24 80 02 00 00", // vmovdqa [r12 + 0x280], ymm11
  "c4 41 7d 7f a4 24 a0 02 00 00", // vmovdqa [r12 + 0x2a0], ymm12
  "c4 41 7d 7f ac 24 c0 02 00 00", // vmovdqa [r12 + 0x2c0], ymm13
  "c4 41 7d 7f b4 24 e0 02 00 00", // vmovdqa [r12 + 0x2e0], ymm14
  "c4 41 7d 7f bc 24 00 03 00 00", // vmovdqa [r12 + 0x300], ymm15
].join(" ");

const VEC_LOAD_SSE_HEX = [
  "66 41 0f 6f 84 24 20 01 00 00", // movdqa xmm0,  [r12 + 0x120]
  "66 41 0f 6f 8c 24 40 01 00 00", // movdqa xmm1,  [r12 + 0x140]
  "66 41 0f 6f 94 24 60 01 00 00", // movdqa xmm2,  [r12 + 0x160]
  "66 41 0f 6f 9c 24 80 01 00 00", // movdqa xmm3,  [r12 + 0x180]
  "66 41 0f 6f a4 24 a0 01 00 00", // movdqa xmm4,  [r12 + 0x1a0]
  "66 41 0f 6f ac 24 c0 01 00 00", // movdqa xmm5,  [r12 + 0x1c0]
  "66 41 0f 6f b4 24 e0 01 00 00", // movdqa xmm6,  [r12 + 0x1e0]
  "66 41 0f 6f bc 24 00 02 00 00", // movdqa xmm7,  [r12 + 0x200]
  "66 45 0f 6f 84 24 20 02 00 00", // movdqa xmm8,  [r12 + 0x220]
  "66 45 0f 6f 8c 24 40 02 00 00", // movdqa xmm9,  [r12 + 0x240]
  "66 45 0f 6f 94 24 60 02 00 00", // movdqa xmm10, [r12 + 0x260]
  "66 45 0f 6f 9c 24 80 02 00 00", // movdqa xmm11, [r12 + 0x280]
  "66 45 0f 6f a4 24 a0 02 00 00", // movdqa xmm12, [r12 + 0x2a0]
  "66 45 0f 6f ac 24 c0 02 00 00", // movdqa xmm13, [r12 + 0x2c0]
  "66 45 0f 6f b4 24 e0 02 00 00", // movdqa xmm14, [r12 + 0x2e0]
  "66 45 0f 6f bc 24 00 03 00 00", // movdqa xmm15, [r12 + 0x300]
].join(" ");

const VEC_STORE_SSE_HEX = [
  "66 41 0f 7f 84 24 20 01 00 00", // movdqa [r12 + 0x120], xmm0
  "66 41 0f 7f 8c 24 40 01 00 00", // movdqa [r12 + 0x140], xmm1
  "66 41 0f 7f 94 24 60 01 00 00", // movdqa [r12 + 0x160], xmm2
  "66 41 0f 7f 9c 24 80 01 00 00", // movdqa [r12 + 0x180], xmm3
  "66 41 0f 7f a4 24 a0 01 00 00", // movdqa [r12 + 0x1a0], xmm4
  "66 41 0f 7f ac 24 c0 01 00 00", // movdqa [r12 + 0x1c0], xmm5
  "66 41 0f 7f b4 24 e0 01 00 00", // movdqa [r12 + 0x1e0], xmm6
  "66 41 0f 7f bc 24 00 02 00 00", // movdqa [r12 + 0x200], xmm7
  "66 45 0f 7f 84 24 20 02 00 00", // movdqa [r12 + 0x220], xmm8
  "66 45 0f 7f 8c 24 40 02 00 00", // movdqa [r12 + 0x240], xmm9
  "66 45 0f 7f 94 24 60 02 00 00", // movdqa [r12 + 0x260], xmm10
  "66 45 0f 7f 9c 24 80 02 00 00", // movdqa [r12 + 0x280], xmm11
  "66 45 0f 7f a4 24 a0 02 00 00", // movdqa [r12 + 0x2a0], xmm12
  "66 45 0f 7f ac 24 c0 02 00 00", // movdqa [r12 + 0x2c0], xmm13
  "66 45 0f 7f b4 24 e0 02 00 00", // movdqa [r12 + 0x2e0], xmm14
  "66 45 0f 7f bc 24 00 03 00 00", // movdqa [r12 + 0x300], xmm15
].join(" ");

function buildPrologueHex(useAvx: boolean, guardAlignedScratch: boolean): string {
  const scratchMovEdi = guardAlignedScratch ? "bf 80 6f 40 00" : "bf 00 60 40 00";
  return [
    // 0x00: read_start: r12 = 0x402000 (IN_PAGE_VA), r13 = 0
    "49 c7 c4 00 20 40 00", // 7:  mov r12, 0x402000
    "45 31 ed", // 3:  xor r13d, r13d
    // 0x0a: read_loop: sys_read(0, r12+r13, 800-r13)
    "31 c0", // 2:  xor eax, eax (sys_read = 0)
    "31 ff", // 2:  xor edi, edi (fd = 0)
    "4b 8d 34 2c", // 4:  lea rsi, [r12 + r13]
    "ba 20 03 00 00", // 5:  mov edx, 0x320 (800)
    "4c 29 ea", // 3:  sub rdx, r13
    "0f 05", // 2:  syscall
    "48 85 c0", // 3:  test rax, rax
    "7f 10", // 2:  jg +16 (to read_more at 0x31)
    // 0x21: EOF or error: if r13 == 0 exit(0) else exit(1)
    "45 85 ed", // 3:  test r13d, r13d
    "0f 95 c0", // 3:  setne al
    "0f b6 f8", // 3:  movzx edi, al
    "b8 e7 00 00 00", // 5:  mov eax, 231 (sys_exit_group)
    "0f 05", // 2:  syscall
    // 0x31: read_more:
    "49 01 c5", // 3:  add r13, rax
    "49 81 fd 20 03 00 00", // 7:  cmp r13, 0x320 (800)
    "72 cd", // 2:  jb -51 (back to 0x0a)
    // Clear out_meta at 0x404108
    "48 c7 04 25 08 41 40 00 00 00 00 00", // 12: mov qword [0x404108], 0
    // Copy 128 bytes in_mem (0x402088) -> guest scratch (0x406000 or 0x406f80)
    "fc", // 1:  cld
    scratchMovEdi, // 5:  mov edi, scratchBase
    "be 88 20 40 00", // 5:  mov esi, 0x402088
    "b9 10 00 00 00", // 5:  mov ecx, 16 (16 * 8 = 128 bytes)
    "f3 48 a5", // 3:  rep movsq
    // Save host rsp -> [0x404408]
    "48 89 24 25 08 44 40 00", // 8:  mov [0x404408], rsp
    // Load all 16 vector registers from [r12 + 0x120..0x31f] (r12 is still 0x402000!)
    useAvx ? VEC_LOAD_AVX_HEX : VEC_LOAD_SSE_HEX,
    // Load guest RFLAGS from [0x402080]
    "ff 34 25 80 20 40 00", // 7:  push qword [0x402080]
    "9d", // 1:  popfq
    // Load all 16 GPRs (rsp LAST) without touching flags:
    "48 8b 04 25 00 20 40 00", // mov rax, [0x402000]
    "48 8b 0c 25 08 20 40 00", // mov rcx, [0x402008]
    "48 8b 14 25 10 20 40 00", // mov rdx, [0x402010]
    "48 8b 1c 25 18 20 40 00", // mov rbx, [0x402018]
    "48 8b 2c 25 28 20 40 00", // mov rbp, [0x402028]
    "48 8b 34 25 30 20 40 00", // mov rsi, [0x402030]
    "48 8b 3c 25 38 20 40 00", // mov rdi, [0x402038]
    "4c 8b 04 25 40 20 40 00", // mov r8,  [0x402040]
    "4c 8b 0c 25 48 20 40 00", // mov r9,  [0x402048]
    "4c 8b 14 25 50 20 40 00", // mov r10, [0x402050]
    "4c 8b 1c 25 58 20 40 00", // mov r11, [0x402058]
    "4c 8b 24 25 60 20 40 00", // mov r12, [0x402060]
    "4c 8b 2c 25 68 20 40 00", // mov r13, [0x402068]
    "4c 8b 34 25 70 20 40 00", // mov r14, [0x402070]
    "4c 8b 3c 25 78 20 40 00", // mov r15, [0x402078]
    "48 8b 24 25 20 20 40 00", // mov rsp, [0x402020]
  ].join(" ");
}

function buildEpilogueHex(useAvx: boolean, guardAlignedScratch: boolean): string {
  const scratchMovEsi = guardAlignedScratch ? "be 80 6f 40 00" : "be 00 60 40 00";
  return [
    // Store all 16 GPRs -> 0x404000..0x40407f without touching ANY flag:
    "48 89 04 25 00 40 40 00", // mov [0x404000], rax
    "48 89 0c 25 08 40 40 00", // mov [0x404008], rcx
    "48 89 14 25 10 40 40 00", // mov [0x404010], rdx
    "48 89 1c 25 18 40 40 00", // mov [0x404018], rbx
    "48 89 24 25 20 40 40 00", // mov [0x404020], rsp
    "48 89 2c 25 28 40 40 00", // mov [0x404028], rbp
    "48 89 34 25 30 40 40 00", // mov [0x404030], rsi
    "48 89 3c 25 38 40 40 00", // mov [0x404038], rdi
    "4c 89 04 25 40 40 40 00", // mov [0x404040], r8
    "4c 89 0c 25 48 40 40 00", // mov [0x404048], r9
    "4c 89 14 25 50 40 40 00", // mov [0x404050], r10
    "4c 89 1c 25 58 40 40 00", // mov [0x404058], r11
    "4c 89 24 25 60 40 40 00", // mov [0x404060], r12
    "4c 89 2c 25 68 40 40 00", // mov [0x404068], r13
    "4c 89 34 25 70 40 40 00", // mov [0x404070], r14
    "4c 89 3c 25 78 40 40 00", // mov [0x404078], r15
    // Restore host rsp (touches zero flags)
    "48 8b 24 25 08 44 40 00", // mov rsp, [0x404408]
    // Capture exact post-IUT RFLAGS into [0x404080], then clear DF
    "9c", // pushfq
    "8f 04 25 80 40 40 00", // pop qword [0x404080]
    "fc", // cld
    // Store all 16 vector registers -> [r12 + 0x120..0x31f] where r12 = 0x404000
    "49 c7 c4 00 40 40 00", // mov r12, 0x404000
    useAvx ? VEC_STORE_AVX_HEX : VEC_STORE_SSE_HEX,
    // Copy 128 bytes guest scratch -> out_mem (0x404088)
    "bf 88 40 40 00", // mov edi, 0x404088
    scratchMovEsi, // mov esi, scratchBase
    "b9 10 00 00 00", // mov ecx, 16
    "f3 48 a5", // rep movsq
    // Write 800 bytes from 0x404000 to fd 1 (r12 is already 0x404000)
    "45 31 ed", // xor r13d, r13d
    // write_loop:
    "b8 01 00 00 00", // mov eax, 1 (sys_write)
    "bf 01 00 00 00", // mov edi, 1 (fd = 1)
    "4b 8d 34 2c", // lea rsi, [r12 + r13]
    "ba 20 03 00 00", // mov edx, 0x320 (800)
    "4c 29 ea", // sub rdx, r13
    "0f 05", // syscall
    "48 85 c0", // test rax, rax
    "7f 0c", // jg +12
    "b8 e7 00 00 00 bf 02 00 00 00 0f 05", // exit_group(2) (12 bytes)
    "49 01 c5", // add r13, rax
    "49 81 fd 20 03 00 00", // cmp r13, 0x320 (800)
    "72 cb", // jb -53
  ].join(" ");
}

/** Absolute indirect jump back to loop start `0x401000` (position-independent of IUT length!). */
const HARNESS_LOOP_BACK_HEX = "b8 00 10 40 00 ff e0"; // mov eax, 0x401000; jmp rax

/** 10-byte not-taken stub (`mov byte [0x404108], 0; jmp +8`) + 8-byte taken stub (`mov byte [0x404108], 1`). */
const BRANCH_STUBS_HEX = "c6 04 25 08 41 40 00 00 eb 08 c6 04 25 08 41 40 00 01";
/** 8-byte taken stub for `call rel32` (`call +0` lands directly on this stub). */
const CALL_STUB_HEX = "c6 04 25 08 41 40 00 01";

function hexByteLength(hex: string): number {
  const clean = hex.replace(/\s+/g, "");
  return clean.length / 2;
}

function parseHexBytes(hex: string): number[] {
  const clean = hex.replace(/\s+/g, "");
  const out: number[] = [];
  for (let i = 0; i < clean.length; i += 2) out.push(parseInt(clean.slice(i, i + 2), 16));
  return out;
}

let cachedHostAvx: boolean | null = null;
export function hostSupportsAvx(): boolean {
  if (cachedHostAvx === null) {
    cachedHostAvx = probeHostCpuid().features.avx;
  }
  return cachedHostAvx;
}

/** Exact virtual address where the IUT begins in the harness (`0x401000 + prologue length`). */
export const HARNESS_IUT_VA = CODE_VA + hexByteLength(buildPrologueHex(true, false));

/** Computes the exact virtual address of the taken stub for `indirect` / `ret` modes. */
export function harnessTakenTargetVa(iutHex: string): number {
  return HARNESS_IUT_VA + hexByteLength(iutHex) + 10;
}

function buildDisjointHarnessElf(iutHex: string, mode: CpuHarnessMode, guardAlignedScratch: boolean): Uint8Array {
  const useAvx = hostSupportsAvx();
  const middleHex =
    mode === "linear"
      ? iutHex
      : mode === "call"
        ? `${iutHex} ${CALL_STUB_HEX}`
        : `${iutHex} ${BRANCH_STUBS_HEX}`;
  const codeBytes = parseHexBytes(
    `${buildPrologueHex(useAvx, guardAlignedScratch)} ${middleHex} ${buildEpilogueHex(useAvx, guardAlignedScratch)} ${HARNESS_LOOP_BACK_HEX}`,
  );
  return elfMultiPageImage(CODE_VA, [
    { flags: 5, vaddr: CODE_VA, fileOffset: CODE_OFFSET, bytes: codeBytes, memorySize: 0x1000 },
    { flags: 6, vaddr: IN_PAGE_VA, fileOffset: 0, memorySize: 0x1000 },
    // 0x403000 left unmapped (4 KiB guard gap)
    { flags: 6, vaddr: OUT_PAGE_VA, fileOffset: 0, memorySize: 0x1000 },
    // 0x405000 left unmapped (4 KiB guard gap)
    { flags: 6, vaddr: SCRATCH_PAGE_VA, fileOffset: 0, memorySize: 0x1000 },
    // 0x407000 left unmapped (4 KiB guard gap directly after scratch page)
  ]);
}

function encodeInputRecords(cases: readonly CpuInputCase[]): Buffer {
  const inputBuf = Buffer.alloc(cases.length * RECORD_BYTES);
  const inDv = new DataView(inputBuf.buffer, inputBuf.byteOffset, inputBuf.byteLength);
  for (let c = 0; c < cases.length; c++) {
    const tc = cases[c] as CpuInputCase;
    const base = c * RECORD_BYTES;
    for (let r = 0; r < 16; r++) {
      const w = tc.regs[r] as U64Word;
      inDv.setUint32(base + r * 8, w.lo >>> 0, true);
      inDv.setUint32(base + r * 8 + 4, w.hi >>> 0, true);
    }
    inDv.setUint32(base + 0x80, packFlagsToRflags(tc.flags), true);
    inDv.setUint32(base + 0x84, 0, true);
    inputBuf.set(tc.mem.subarray(0, Math.min(tc.mem.length, CPU_SCRATCH_SIZE)), base + 0x88);
    if (tc.ymm !== undefined) {
      for (let w = 0; w < 128; w++) {
        inDv.setUint32(base + 0x120 + w * 4, tc.ymm[w]! >>> 0, true);
      }
    }
  }
  return inputBuf;
}

function packFlagsToRflags(f: X64Flags): number {
  let r = 0x202; // bit 1 reserved=1, bit 9 IF=1
  if (f.cf) r |= 1 << 0;
  if (f.pf) r |= 1 << 2;
  if (f.zf) r |= 1 << 6;
  if (f.sf) r |= 1 << 7;
  if (f.df) r |= 1 << 10;
  if (f.of) r |= 1 << 11;
  return r >>> 0;
}

function unpackRflagsToFlags(r: number): X64Flags {
  return {
    cf: (r & (1 << 0)) !== 0,
    pf: (r & (1 << 2)) !== 0,
    zf: (r & (1 << 6)) !== 0,
    sf: (r & (1 << 7)) !== 0,
    df: (r & (1 << 10)) !== 0,
    of: (r & (1 << 11)) !== 0,
  };
}

/**
 * Executes a batch of concrete input states through a single hand-authored x86-64 instruction
 * directly on the host Linux x86-64 CPU in the disjoint multi-page guard-page harness.
 */
export function runBatchOnRealCpu(
  iutHex: string,
  mode: CpuHarnessMode,
  cases: readonly CpuInputCase[],
  opts: { guardAlignedScratch?: boolean } = {},
): CpuOutputCase[] {
  if (cases.length === 0) return [];
  const elf = buildDisjointHarnessElf(iutHex, mode, opts.guardAlignedScratch === true);
  const inputBuf = encodeInputRecords(cases);

  const dir = mkdtempSync(join(tmpdir(), "zl-cpu-"));
  try {
    const bin = join(dir, "runner");
    writeFileSync(bin, elf);
    chmodSync(bin, 0o755);
    const out = execFileSync(bin, {
      input: inputBuf,
      maxBuffer: Math.max(16 * 1024 * 1024, cases.length * RECORD_BYTES + 4096),
    });
    if (out.length !== cases.length * RECORD_BYTES) {
      throw new Error(
        `real CPU runner returned ${String(out.length)} bytes for ${String(cases.length)} cases (expected ${String(cases.length * RECORD_BYTES)})`,
      );
    }
    const outDv = new DataView(out.buffer, out.byteOffset, out.byteLength);
    const results: CpuOutputCase[] = [];
    for (let c = 0; c < cases.length; c++) {
      const base = c * RECORD_BYTES;
      const regs: U64Word[] = [];
      for (let r = 0; r < 16; r++) {
        regs.push(
          u64FromLoHi(outDv.getUint32(base + r * 8, true), outDv.getUint32(base + r * 8 + 4, true)),
        );
      }
      const rawRflags = outDv.getUint32(base + 0x80, true);
      const mem = new Uint8Array(CPU_SCRATCH_SIZE);
      mem.set(out.subarray(base + 0x88, base + 0x88 + CPU_SCRATCH_SIZE));
      const branchTaken = out[base + 0x108] !== 0;
      const ymm = new Uint32Array(128);
      for (let w = 0; w < 128; w++) {
        ymm[w] = outDv.getUint32(base + 0x120 + w * 4, true);
      }
      results.push({
        regs,
        ymm,
        flags: unpackRflagsToFlags(rawRflags),
        rawRflags,
        mem,
        branchTaken,
      });
    }
    return results;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/**
 * Runs a single concrete input case on the real CPU and returns its exit status / terminating
 * signal (e.g. `SIGSEGV` for `#GP` unaligned `movdqa` or `PROT_NONE` guard-page overrun).
 */
export function runFaultCheckOnRealCpu(
  iutHex: string,
  tc: CpuInputCase,
  opts: { guardAlignedScratch?: boolean } = {},
): { status: number | null; signal: NodeJS.Signals | null } {
  const elf = buildDisjointHarnessElf(iutHex, "linear", opts.guardAlignedScratch === true);
  const inputBuf = encodeInputRecords([tc]);
  const dir = mkdtempSync(join(tmpdir(), "zl-cpu-fault-"));
  try {
    const bin = join(dir, "runner");
    writeFileSync(bin, elf);
    chmodSync(bin, 0o755);
    const res = spawnSync(bin, { input: inputBuf });
    return { status: res.status, signal: res.signal };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

export type Avx512CpuInputCase = {
  /** 16 GPRs in canonical `gprIndex` order: rax, rcx, rdx, rbx, rsp, rbp, rsi, rdi, r8..r15. */
  regs: U64Word[];
  /** Optional 32 × 512-bit vector registers (`512` u32 LE words); defaults to all zeros. */
  zmm?: Uint32Array;
  /** Optional 8 × 64-bit opmask registers (`k0`..`k7`); defaults to all zeros. */
  k?: U64Word[];
  flags: X64Flags;
  /** Initial up to 128 bytes of guest scratch memory mapped at `scratchBase`. */
  mem: Uint8Array;
};

export type Avx512CpuOutputCase = {
  regs: U64Word[];
  /** Post-instruction 32 × 512-bit vector registers (`512` u32 LE words). */
  zmm: Uint32Array;
  /** Post-instruction 8 × 64-bit opmask registers (`k0`..`k7`). */
  k: U64Word[];
  flags: X64Flags;
  rawRflags: number;
  mem: Uint8Array;
};

const AVX512_RECORD_BYTES = 0x980; // 2432 bytes: 128B regs + 8B rflags + 128B mem + 24B pad + 64B k0..k7 @ +0x120 + 32B pad + 2048B zmm0..zmm31 @ +0x180

function le32Hex(v: number): string {
  return [
    (v & 0xff).toString(16).padStart(2, "0"),
    ((v >>> 8) & 0xff).toString(16).padStart(2, "0"),
    ((v >>> 16) & 0xff).toString(16).padStart(2, "0"),
    ((v >>> 24) & 0xff).toString(16).padStart(2, "0"),
  ].join(" ");
}

function buildAvx512LoadSaveHex(isStore: boolean): string {
  const parts: string[] = [];
  // Load/store k0..k7 at [r12 + 0x120 + i*8] via `kmovq kN, [r12+disp32]` / `kmovq [r12+disp32], kN`
  // VEX.L0.0F.W1 90/91: c4 c1 f8 <op> <modrm> 24 <disp32> (R=1, X=1, B=0 -> r12; vvvv=1111; W=1)
  const kOp = isStore ? "91" : "90";
  for (let i = 0; i < 8; i++) {
    const modrm = (0x84 | (i << 3)).toString(16).padStart(2, "0");
    parts.push(`c4 c1 f8 ${kOp} ${modrm} 24 ${le32Hex(0x120 + i * 8)}`);
  }
  // Load/store zmm0..zmm31 at [r12 + 0x180 + i*64] via `vmovdqu64 zmmN, [r12+disp32]` / `vmovdqu64 [r12+disp32], zmmN`
  // EVEX.512.F3.0F.W1 6F/7F: 62 <p0> fe 48 <op> <modrm> 24 <disp32>
  const zOp = isStore ? "7f" : "6f";
  for (let i = 0; i < 32; i++) {
    const p0 = (((i & 8) === 0 ? 0x80 : 0) | 0x40 | ((i & 16) === 0 ? 0x10 : 0) | 0x01).toString(16).padStart(2, "0");
    const modrm = (0x84 | ((i & 7) << 3)).toString(16).padStart(2, "0");
    parts.push(`62 ${p0} fe 48 ${zOp} ${modrm} 24 ${le32Hex(0x180 + i * 64)}`);
  }
  return parts.join(" ");
}

const AVX512_LOAD_STATE_HEX = buildAvx512LoadSaveHex(false);
const AVX512_STORE_STATE_HEX = buildAvx512LoadSaveHex(true);

function buildAvx512PrologueHex(guardAlignedScratch: boolean): string {
  const scratchMovEdi = guardAlignedScratch ? "bf 80 6f 40 00" : "bf 00 60 40 00";
  return [
    "49 c7 c4 00 20 40 00", // mov r12, 0x402000
    "45 31 ed", // xor r13d, r13d
    // 0x0a: read_loop: sys_read(0, r12+r13, 0x980-r13)
    "31 c0",
    "31 ff",
    "4b 8d 34 2c",
    "ba 80 09 00 00", // mov edx, 0x980 (2432)
    "4c 29 ea",
    "0f 05",
    "48 85 c0",
    "7f 10",
    "45 85 ed",
    "0f 95 c0",
    "0f b6 f8",
    "b8 e7 00 00 00",
    "0f 05",
    "49 01 c5",
    "49 81 fd 80 09 00 00", // cmp r13, 0x980
    "72 cd",
    // Copy 128 bytes in_mem (0x402088) -> guest scratch
    "fc",
    scratchMovEdi,
    "be 88 20 40 00",
    "b9 10 00 00 00",
    "f3 48 a5",
    // Save host rsp -> [0x404f08]
    "48 89 24 25 08 4f 40 00",
    // Load k0..k7 and zmm0..zmm31 from r12 (0x402000)
    AVX512_LOAD_STATE_HEX,
    // Load guest RFLAGS from [0x402080]
    "ff 34 25 80 20 40 00",
    "9d",
    // Load all 16 GPRs (rsp LAST) without touching flags:
    "48 8b 04 25 00 20 40 00",
    "48 8b 0c 25 08 20 40 00",
    "48 8b 14 25 10 20 40 00",
    "48 8b 1c 25 18 20 40 00",
    "48 8b 2c 25 28 20 40 00",
    "48 8b 34 25 30 20 40 00",
    "48 8b 3c 25 38 20 40 00",
    "4c 8b 04 25 40 20 40 00",
    "4c 8b 0c 25 48 20 40 00",
    "4c 8b 14 25 50 20 40 00",
    "4c 8b 1c 25 58 20 40 00",
    "4c 8b 24 25 60 20 40 00",
    "4c 8b 2c 25 68 20 40 00",
    "4c 8b 34 25 70 20 40 00",
    "4c 8b 3c 25 78 20 40 00",
    "48 8b 24 25 20 20 40 00",
  ].join(" ");
}

function buildAvx512EpilogueHex(guardAlignedScratch: boolean): string {
  const scratchMovEsi = guardAlignedScratch ? "be 80 6f 40 00" : "be 00 60 40 00";
  return [
    "48 89 04 25 00 40 40 00",
    "48 89 0c 25 08 40 40 00",
    "48 89 14 25 10 40 40 00",
    "48 89 1c 25 18 40 40 00",
    "48 89 24 25 20 40 40 00",
    "48 89 2c 25 28 40 40 00",
    "48 89 34 25 30 40 40 00",
    "48 89 3c 25 38 40 40 00",
    "4c 89 04 25 40 40 40 00",
    "4c 89 0c 25 48 40 40 00",
    "4c 89 14 25 50 40 40 00",
    "4c 89 1c 25 58 40 40 00",
    "4c 89 24 25 60 40 40 00",
    "4c 89 2c 25 68 40 40 00",
    "4c 89 34 25 70 40 40 00",
    "4c 89 3c 25 78 40 40 00",
    "48 8b 24 25 08 4f 40 00",
    "9c",
    "8f 04 25 80 40 40 00",
    "fc",
    "49 c7 c4 00 40 40 00",
    AVX512_STORE_STATE_HEX,
    "bf 88 40 40 00",
    scratchMovEsi,
    "b9 10 00 00 00",
    "f3 48 a5",
    "45 31 ed",
    "b8 01 00 00 00",
    "bf 01 00 00 00",
    "4b 8d 34 2c",
    "ba 80 09 00 00",
    "4c 29 ea",
    "0f 05",
    "48 85 c0",
    "7f 0c",
    "b8 e7 00 00 00 bf 02 00 00 00 0f 05",
    "49 01 c5",
    "49 81 fd 80 09 00 00",
    "72 cb",
  ].join(" ");
}

let cachedHostAvx512: boolean | null = null;
export function hostSupportsAvx512(): boolean {
  if (cachedHostAvx512 === null) {
    const f = probeHostCpuid().features;
    cachedHostAvx512 = f.osAvx512 && f.avx512f && f.avx512bw && f.avx512dq && f.avx512cd && f.avx512vl;
  }
  return cachedHostAvx512;
}

function buildAvx512HarnessElf(iutHex: string, guardAlignedScratch: boolean): Uint8Array {
  const codeBytes = parseHexBytes(
    `${buildAvx512PrologueHex(guardAlignedScratch)} ${iutHex} ${buildAvx512EpilogueHex(guardAlignedScratch)} ${HARNESS_LOOP_BACK_HEX}`,
  );
  return elfMultiPageImage(CODE_VA, [
    { flags: 5, vaddr: CODE_VA, fileOffset: CODE_OFFSET, bytes: codeBytes, memorySize: 0x1000 },
    { flags: 6, vaddr: IN_PAGE_VA, fileOffset: 0, memorySize: 0x1000 },
    { flags: 6, vaddr: OUT_PAGE_VA, fileOffset: 0, memorySize: 0x1000 },
    { flags: 6, vaddr: SCRATCH_PAGE_VA, fileOffset: 0, memorySize: 0x1000 },
  ]);
}

function encodeAvx512InputRecords(cases: readonly Avx512CpuInputCase[]): Buffer {
  const inputBuf = Buffer.alloc(cases.length * AVX512_RECORD_BYTES);
  const inDv = new DataView(inputBuf.buffer, inputBuf.byteOffset, inputBuf.byteLength);
  for (let c = 0; c < cases.length; c++) {
    const tc = cases[c] as Avx512CpuInputCase;
    const base = c * AVX512_RECORD_BYTES;
    for (let r = 0; r < 16; r++) {
      const w = tc.regs[r] as U64Word;
      inDv.setUint32(base + r * 8, w.lo >>> 0, true);
      inDv.setUint32(base + r * 8 + 4, w.hi >>> 0, true);
    }
    inDv.setUint32(base + 0x80, packFlagsToRflags(tc.flags), true);
    inDv.setUint32(base + 0x84, 0, true);
    inputBuf.set(tc.mem.subarray(0, Math.min(tc.mem.length, CPU_SCRATCH_SIZE)), base + 0x88);
    if (tc.k !== undefined) {
      for (let i = 0; i < 8; i++) {
        const kw = tc.k[i] ?? { lo: 0, hi: 0 };
        inDv.setUint32(base + 0x120 + i * 8, kw.lo >>> 0, true);
        inDv.setUint32(base + 0x120 + i * 8 + 4, kw.hi >>> 0, true);
      }
    }
    if (tc.zmm !== undefined) {
      for (let w = 0; w < 512; w++) {
        inDv.setUint32(base + 0x180 + w * 4, tc.zmm[w]! >>> 0, true);
      }
    }
  }
  return inputBuf;
}

/**
 * Executes a batch of concrete AVX-512 input states (16 GPRs, RFLAGS, 8 opmasks k0..k7,
 * 32 × 512-bit ZMM registers, and 128B scratch) directly on the host AVX-512 x86-64 CPU.
 */
export function runAvx512BatchOnRealCpu(
  iutHex: string,
  cases: readonly Avx512CpuInputCase[],
  opts: { guardAlignedScratch?: boolean } = {},
): Avx512CpuOutputCase[] {
  if (cases.length === 0) return [];
  const elf = buildAvx512HarnessElf(iutHex, opts.guardAlignedScratch === true);
  const inputBuf = encodeAvx512InputRecords(cases);
  const dir = mkdtempSync(join(tmpdir(), "zl-avx512-cpu-"));
  try {
    const bin = join(dir, "runner");
    writeFileSync(bin, elf);
    chmodSync(bin, 0o755);
    const out = execFileSync(bin, {
      input: inputBuf,
      maxBuffer: Math.max(16 * 1024 * 1024, cases.length * AVX512_RECORD_BYTES + 4096),
    });
    if (out.length !== cases.length * AVX512_RECORD_BYTES) {
      throw new Error(
        `AVX-512 CPU runner returned ${String(out.length)} bytes for ${String(cases.length)} cases (expected ${String(cases.length * AVX512_RECORD_BYTES)})`,
      );
    }
    const outDv = new DataView(out.buffer, out.byteOffset, out.byteLength);
    const results: Avx512CpuOutputCase[] = [];
    for (let c = 0; c < cases.length; c++) {
      const base = c * AVX512_RECORD_BYTES;
      const regs: U64Word[] = [];
      for (let r = 0; r < 16; r++) {
        regs.push(u64FromLoHi(outDv.getUint32(base + r * 8, true), outDv.getUint32(base + r * 8 + 4, true)));
      }
      const rawRflags = outDv.getUint32(base + 0x80, true);
      const mem = new Uint8Array(CPU_SCRATCH_SIZE);
      mem.set(out.subarray(base + 0x88, base + 0x88 + CPU_SCRATCH_SIZE));
      const k: U64Word[] = [];
      for (let i = 0; i < 8; i++) {
        k.push(u64FromLoHi(outDv.getUint32(base + 0x120 + i * 8, true), outDv.getUint32(base + 0x120 + i * 8 + 4, true)));
      }
      const zmm = new Uint32Array(512);
      for (let w = 0; w < 512; w++) {
        zmm[w] = outDv.getUint32(base + 0x180 + w * 4, true);
      }
      results.push({ regs, zmm, k, flags: unpackRflagsToFlags(rawRflags), rawRflags, mem });
    }
    return results;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/**
 * Runs a single concrete AVX-512 case on the real CPU and returns its exit status / terminating
 * signal (e.g. `SIGSEGV` for unmasked guard-page overrun or `#GP` unaligned `vmovdqa64`, vs
 * exit status `0` when masked fault suppression disables every out-of-bounds lane).
 */
export function runAvx512FaultCheckOnRealCpu(
  iutHex: string,
  tc: Avx512CpuInputCase,
  opts: { guardAlignedScratch?: boolean } = {},
): { status: number | null; signal: NodeJS.Signals | null } {
  const elf = buildAvx512HarnessElf(iutHex, opts.guardAlignedScratch === true);
  const inputBuf = encodeAvx512InputRecords([tc]);
  const dir = mkdtempSync(join(tmpdir(), "zl-avx512-fault-"));
  try {
    const bin = join(dir, "runner");
    writeFileSync(bin, elf);
    chmodSync(bin, 0o755);
    const res = spawnSync(bin, { input: inputBuf });
    return { status: res.status, signal: res.signal };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
