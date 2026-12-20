/**
 * Real x86-64 CPU hardware oracle for Step 3 (Model vs Real CPU).
 *
 * Executes hand-authored x86-64 instruction bytes directly on the host Linux x86-64 CPU
 * inside a strictly W^X static ELF64 harness (`0x401000` RX code, `0x402000` RW data).
 * Also probes and records real hardware CPUID leaves + XCR0 via `cpuid` / `xgetbv`,
 * and enforces fail-closed CPU feature checks (missing CPU features fail instead of skipping).
 */
import { execFileSync } from "node:child_process";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import type { U64Word } from "../src/verify/ir-x64.ts";
import { u64FromLoHi } from "../src/verify/ir-x64.ts";
import type { X64Flags } from "../src/verify/eval-x64-ir.ts";
import { CODE_VA, DATA_VA, elfImage } from "./elf-fixture.ts";

export const CPU_SCRATCH_BASE_LO = DATA_VA + 0x200; // 0x402200
export const CPU_SCRATCH_SIZE = 64;
const RECORD_BYTES = 208; // 16*8 regs + 8 rflags + 64 mem + 8 meta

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
  flags: X64Flags;
  /** Initial 64 bytes of guest scratch memory mapped at `0x402200..0x40223f`. */
  mem: Uint8Array;
};

export type CpuOutputCase = {
  regs: U64Word[];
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

/**
 * Hand-written fixed-address x86-64 batched harness prologue (runs at `0x401000`).
 *
 * Exact byte length:
 *   read loop + copy in_mem -> 0x402200 + save host rsp + load RFLAGS + load all 16 GPRs
 *   (loads `rsp` LAST via `mov reg, [abs32]`, touching zero flags and zero other regs).
 */
const HARNESS_PROLOGUE_HEX = [
  // 0x00: read_start: r12 = 0x402000, r13 = 0
  "49 c7 c4 00 20 40 00", // 7:  mov r12, 0x402000
  "45 31 ed", // 3:  xor r13d, r13d
  // 0x0a: read_loop: sys_read(0, r12+r13, 208-r13)
  "31 c0", // 2:  xor eax, eax (sys_read = 0)
  "31 ff", // 2:  xor edi, edi (fd = 0)
  "4b 8d 34 2c", // 4:  lea rsi, [r12 + r13]
  "ba d0 00 00 00", // 5:  mov edx, 208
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
  // Wait: 3+3+3+5+2 = 16 bytes -> jg target should be +16 = 0x10! Fixed below.
  // 0x31: read_more:
  "49 01 c5", // 3:  add r13, rax
  "49 81 fd d0 00 00 00", // 7:  cmp r13, 208
  "72 cd", // 2:  jb -51 (0x3d - 0x33 = 0x0a! Checked below!)
  // Clear out_meta at 0x4021c8
  "48 c7 04 25 c8 21 40 00 00 00 00 00", // 12: mov qword [0x4021c8], 0
  // Copy 64 bytes in_mem (0x402088) -> guest scratch (0x402200)
  "fc", // 1:  cld
  "bf 00 22 40 00", // 5:  mov edi, 0x402200
  "be 88 20 40 00", // 5:  mov esi, 0x402088
  "b9 08 00 00 00", // 5:  mov ecx, 8
  "f3 48 a5", // 3:  rep movsq
  // Save host rsp -> [0x4021f0]
  "48 89 24 25 f0 21 40 00", // 8:  mov [0x4021f0], rsp
  // Load guest RFLAGS from [0x402080]
  "ff 34 25 80 20 40 00", // 7:  push qword [0x402080]
  "9d", // 1:  popfq
  // Load all 16 GPRs (rax, rcx, rdx, rbx, rbp, rsi, rdi, r8..r15, rsp LAST) without touching flags:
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
]
  .join(" ")
  .replace("7f 11", "7f 10");

/**
 * Hand-written fixed-address x86-64 batched harness epilogue.
 * Captures all 16 GPRs, restores host rsp, captures exact RFLAGS, clears DF,
 * copies 64 bytes of guest scratch memory, writes the 208-byte output record to stdout,
 * and jumps back to `0x401000`.
 */
const HARNESS_EPILOGUE_PREFIX_HEX = [
  // Store all 16 GPRs -> 0x402100..0x40217f without touching ANY flag:
  "48 89 04 25 00 21 40 00", // mov [0x402100], rax
  "48 89 0c 25 08 21 40 00", // mov [0x402108], rcx
  "48 89 14 25 10 21 40 00", // mov [0x402110], rdx
  "48 89 1c 25 18 21 40 00", // mov [0x402118], rbx
  "48 89 24 25 20 21 40 00", // mov [0x402120], rsp
  "48 89 2c 25 28 21 40 00", // mov [0x402128], rbp
  "48 89 34 25 30 21 40 00", // mov [0x402130], rsi
  "48 89 3c 25 38 21 40 00", // mov [0x402138], rdi
  "4c 89 04 25 40 21 40 00", // mov [0x402140], r8
  "4c 89 0c 25 48 21 40 00", // mov [0x402148], r9
  "4c 89 14 25 50 21 40 00", // mov [0x402150], r10
  "4c 89 1c 25 58 21 40 00", // mov [0x402158], r11
  "4c 89 24 25 60 21 40 00", // mov [0x402160], r12
  "4c 89 2c 25 68 21 40 00", // mov [0x402168], r13
  "4c 89 34 25 70 21 40 00", // mov [0x402170], r14
  "4c 89 3c 25 78 21 40 00", // mov [0x402178], r15
  // Restore host rsp (touches zero flags)
  "48 8b 24 25 f0 21 40 00", // mov rsp, [0x4021f0]
  // Capture exact post-IUT RFLAGS into [0x402180], then clear DF for host string copy
  "9c", // pushfq
  "8f 04 25 80 21 40 00", // pop qword [0x402180]
  "fc", // cld
  // Copy 64 bytes guest scratch (0x402200) -> out_mem (0x402188)
  "bf 88 21 40 00", // mov edi, 0x402188
  "be 00 22 40 00", // mov esi, 0x402200
  "b9 08 00 00 00", // mov ecx, 8
  "f3 48 a5", // rep movsq
  // Write 208 bytes from 0x402100 to fd 1 (looping on short writes)
  "49 c7 c4 00 21 40 00", // mov r12, 0x402100
  "45 31 ed", // xor r13d, r13d
  // write_loop:
  "b8 01 00 00 00", // mov eax, 1 (sys_write)
  "bf 01 00 00 00", // mov edi, 1 (fd = 1)
  "4b 8d 34 2c", // lea rsi, [r12 + r13]
  "ba d0 00 00 00", // mov edx, 208
  "4c 29 ea", // sub rdx, r13
  "0f 05", // syscall
  "48 85 c0", // test rax, rax
  "7f 0c", // jg +12
  "b8 e7 00 00 00 bf 02 00 00 00 0f 05", // exit_group(2) (12 bytes)
  "49 01 c5", // add r13, rax
  "49 81 fd d0 00 00 00", // cmp r13, 208
  "72 cd", // jb -51 (back to write_loop: 5+5+4+5+3+2+3+2+12+3+7+2 = 53 -> -53 = 0xcb! Fixed below.)
]
  .join(" ")
  .replace("72 cd", "72 cb");

/** Absolute indirect jump back to loop start `0x401000` (position-independent of IUT length!). */
const HARNESS_LOOP_BACK_HEX = "b8 00 10 40 00 ff e0"; // mov eax, 0x401000; jmp rax

/** 10-byte not-taken stub (`mov byte [0x4021c8], 0; jmp +8`) + 8-byte taken stub (`mov byte [0x4021c8], 1`). */
const BRANCH_STUBS_HEX = "c6 04 25 c8 21 40 00 00 eb 08 c6 04 25 c8 21 40 00 01";
/** 8-byte taken stub for `call rel32` (`call +0` lands directly on this stub). */
const CALL_STUB_HEX = "c6 04 25 c8 21 40 00 01";

function hexByteLength(hex: string): number {
  const clean = hex.replace(/\s+/g, "");
  return clean.length / 2;
}

/** Exact virtual address where the IUT begins in the harness (`0x401000 + prologue length`). */
export const HARNESS_IUT_VA = CODE_VA + hexByteLength(HARNESS_PROLOGUE_HEX);

/** Computes the exact virtual address of the taken stub for `indirect` / `ret` modes. */
export function harnessTakenTargetVa(iutHex: string): number {
  return HARNESS_IUT_VA + hexByteLength(iutHex) + 10;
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
 * directly on the host Linux x86-64 CPU and returns every post-instruction state.
 */
export function runBatchOnRealCpu(
  iutHex: string,
  mode: CpuHarnessMode,
  cases: readonly CpuInputCase[],
): CpuOutputCase[] {
  if (cases.length === 0) return [];
  const middleHex =
    mode === "linear"
      ? iutHex
      : mode === "call"
        ? `${iutHex} ${CALL_STUB_HEX}`
        : `${iutHex} ${BRANCH_STUBS_HEX}`;

  const codeHex = `${HARNESS_PROLOGUE_HEX} ${middleHex} ${HARNESS_EPILOGUE_PREFIX_HEX} ${HARNESS_LOOP_BACK_HEX}`;
  // Data page needs 0x240 bytes (576 bytes, covering 0x402000..0x40223f).
  const elf = elfImage({ codeHex, dataHex: "00".repeat(0x240), dataWrite: true });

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
    inputBuf.set(tc.mem.subarray(0, CPU_SCRATCH_SIZE), base + 0x88);
  }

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
      const branchTaken = out[base + 0xc8] !== 0;
      results.push({
        regs,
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
