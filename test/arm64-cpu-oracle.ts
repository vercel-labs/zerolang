/**
 * ARM64 (AArch64) hardware & legacy-emulator oracle for Step 5.
 *
 * Provides:
 *   1. `probeArm64HostFeatures`: probes and records real host ARM64 CPU features and ID info
 *      (Linux `/proc/cpuinfo` or macOS `sysctl`).
 *   2. `checkArm64CpuFeatures`: fail-closed CPU feature gate (missing features fail with exact
 *      untested form IDs instead of skipping).
 *   3. `runArm64BatchOnOldEmu`: executes batches of concrete states through the legacy built-in
 *      ARM64 emulator (`src/arm64/emu/cpu.ts`) for full differential verification on any host.
 *   4. `runArm64BatchOnRealCpu`: executes hand-authored A64 instruction words directly on real
 *      ARM64 hardware (Linux `arm64` via W^X static AArch64 ELF64; macOS `arm64` via tiny C harness).
 */
import { execFileSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { stepCpu } from "../src/arm64/emu/cpu.ts";
import { EmuMemory, PERM_R, PERM_W, PERM_X } from "../src/arm64/emu/memory.ts";
import { Arm64Cpu, STEP_OK } from "../src/arm64/emu/state.ts";
import type { Arm64Flags } from "../src/verify/eval-arm64-ir.ts";
import { u64FromLoHi, type U64Word } from "../src/verify/ir-x64.ts";

export const ARM64_CODE_VA = 0x401000;
export const ARM64_DATA_VA = 0x402000;
export const ARM64_SCRATCH_BASE_LO = ARM64_DATA_VA + 0x200; // 0x402200
export const ARM64_SCRATCH_SIZE = 64;

export type Arm64FeatureName =
  | "aarch64"
  | "fp"
  | "asimd"
  | "crc32"
  | "lse"
  | "paca"
  | "bti"
  | "sve"
  | "dotprod"
  | "i8mm";

export type Arm64CpuRecord = {
  platform: string;
  arch: string;
  implementer: string;
  model: string;
  rawFeatures: string[];
  features: Record<Arm64FeatureName, boolean>;
};

export type Arm64HarnessMode = "linear" | "branch" | "call" | "ret" | "ldr_lit";

export type Arm64InputCase = {
  /** 32 GPRs: `x0..x30` (0..30) and `sp` (31). */
  regs: U64Word[];
  flags: Arm64Flags;
  /** 64 bytes of scratch memory mapped at `ARM64_SCRATCH_BASE_LO`. */
  mem: Uint8Array;
};

export type Arm64OutputCase = {
  regs: U64Word[];
  flags: Arm64Flags;
  mem: Uint8Array;
  branchTaken: boolean;
  nextPc: number;
};

export type Arm64FeatureRequirement = {
  formId: string;
  requiredFeatures: readonly Arm64FeatureName[];
};

export type Arm64FeatureCheckResult =
  | { ok: true }
  | { ok: false; missing: { formId: string; missingFeatures: Arm64FeatureName[] }[] };

/** Fail-closed ARM64 CPU feature gate: fails and enumerates every untested form if any feature is absent. */
export function checkArm64CpuFeatures(
  record: Arm64CpuRecord,
  forms: readonly Arm64FeatureRequirement[],
): Arm64FeatureCheckResult {
  const missing: { formId: string; missingFeatures: Arm64FeatureName[] }[] = [];
  for (let i = 0; i < forms.length; i++) {
    const f = forms[i] as Arm64FeatureRequirement;
    const absent: Arm64FeatureName[] = [];
    for (let k = 0; k < f.requiredFeatures.length; k++) {
      const feat = f.requiredFeatures[k] as Arm64FeatureName;
      if (!record.features[feat]) absent.push(feat);
    }
    if (absent.length > 0) missing.push({ formId: f.formId, missingFeatures: absent });
  }
  return missing.length === 0 ? { ok: true } : { ok: false, missing };
}

/** Probes and records host ARM64 CPU identity and feature flags (fails closed on non-arm64 hosts). */
export function probeArm64HostFeatures(): Arm64CpuRecord {
  if (process.arch !== "arm64") {
    throw new Error(`real arm64 CPU probe requires arm64 host, got ${process.platform}/${process.arch}`);
  }
  const features: Record<Arm64FeatureName, boolean> = {
    aarch64: true,
    fp: false,
    asimd: false,
    crc32: false,
    lse: false,
    paca: false,
    bti: false,
    sve: false,
    dotprod: false,
    i8mm: false,
  };
  let implementer = "unknown";
  let model = "unknown";
  let rawFeatures: string[] = [];

  if (process.platform === "linux") {
    const text = readFileSync("/proc/cpuinfo", "utf8");
    const lines = text.split("\n");
    for (const ln of lines) {
      const idx = ln.indexOf(":");
      if (idx < 0) continue;
      const key = ln.slice(0, idx).trim();
      const val = ln.slice(idx + 1).trim();
      if (key === "CPU implementer" && implementer === "unknown") implementer = val;
      if (key === "CPU part" && model === "unknown") model = val;
      if (key === "Features" && rawFeatures.length === 0) {
        rawFeatures = val.split(/\s+/).filter((s) => s.length > 0);
      }
    }
    const set = new Set(rawFeatures);
    features.fp = set.has("fp");
    features.asimd = set.has("asimd");
    features.crc32 = set.has("crc32");
    features.lse = set.has("atomics");
    features.paca = set.has("paca");
    features.bti = set.has("bti");
    features.sve = set.has("sve");
    features.dotprod = set.has("asimddp");
    features.i8mm = set.has("i8mm");
  } else if (process.platform === "darwin") {
    const sysctlNum = (name: string): number => {
      try {
        return parseInt(execFileSync("sysctl", ["-n", name], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim(), 10) || 0;
      } catch {
        return 0;
      }
    };
    try {
      model = execFileSync("sysctl", ["-n", "machdep.cpu.brand_string"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
    } catch {
      model = "Apple Silicon";
    }
    implementer = "Apple";
    features.fp = sysctlNum("hw.optional.floatingpoint") === 1;
    features.asimd = sysctlNum("hw.optional.AdvSIMD") === 1 || sysctlNum("hw.optional.neon") === 1;
    features.crc32 = sysctlNum("hw.optional.armv8_crc32") === 1;
    features.lse = sysctlNum("hw.optional.arm.FEAT_LSE") === 1 || sysctlNum("hw.optional.armv8_1_atomics") === 1;
    features.paca = sysctlNum("hw.optional.arm.FEAT_PAuth") === 1;
    features.bti = sysctlNum("hw.optional.arm.FEAT_BTI") === 1;
    features.sve = sysctlNum("hw.optional.arm.FEAT_SVE") === 1;
    features.dotprod = sysctlNum("hw.optional.arm.FEAT_DotProd") === 1;
    features.i8mm = sysctlNum("hw.optional.arm.FEAT_I8MM") === 1;
    rawFeatures = (Object.keys(features) as Arm64FeatureName[]).filter((k) => features[k]);
  }

  return {
    platform: process.platform,
    arch: process.arch,
    implementer,
    model,
    rawFeatures,
    features,
  };
}

function packNzcv(f: Arm64Flags): number {
  return (
    ((f.n ? 1 : 0) << 31) |
    ((f.z ? 1 : 0) << 30) |
    ((f.c ? 1 : 0) << 29) |
    ((f.v ? 1 : 0) << 28)
  ) >>> 0;
}

function unpackNzcv(nzcv: number): Arm64Flags {
  return {
    n: ((nzcv >>> 31) & 1) !== 0,
    z: ((nzcv >>> 30) & 1) !== 0,
    c: ((nzcv >>> 29) & 1) !== 0,
    v: ((nzcv >>> 28) & 1) !== 0,
  };
}

/**
 * Runs a batch of concrete inputs for one 32-bit A64 instruction word through the legacy
 * built-in ARM64 emulator (`src/arm64/emu/cpu.ts`) for differential verification.
 */
export function runArm64BatchOnOldEmu(
  insnWord: number,
  mode: Arm64HarnessMode,
  cases: readonly Arm64InputCase[],
  codeBase: number = 0x1000,
): Arm64OutputCase[] {
  const out: Arm64OutputCase[] = [];
  const codeBytes = new Uint8Array(64);
  const cdv = new DataView(codeBytes.buffer);
  cdv.setUint32(0, insnWord >>> 0, true);
  // Put deterministic 8-byte literal constant at offset +8 for `ldr_lit` (`ldr x0, +8`)
  cdv.setUint32(8, 0x89abcdef, true);
  cdv.setUint32(12, 0x01234567, true);

  const mem = new EmuMemory(1024 * 1024);
  mem.mapPages(codeBase, 0x1000, PERM_R | PERM_X);
  mem.loadBytes(codeBase, codeBytes);
  mem.mapPages(ARM64_SCRATCH_BASE_LO & ~4095, 0x1000, PERM_R | PERM_W);

  for (let i = 0; i < cases.length; i++) {
    const tc = cases[i] as Arm64InputCase;
    const cpu = new Arm64Cpu();
    mem.loadBytes(ARM64_SCRATCH_BASE_LO, tc.mem);

    for (let r = 0; r < 32; r++) {
      const w = tc.regs[r] as U64Word;
      cpu.xLo[r] = w.lo >>> 0;
      cpu.xHi[r] = w.hi >>> 0;
    }
    cpu.nzcv = packNzcv(tc.flags);
    cpu.setPc(codeBase);

    const status = stepCpu(cpu, mem);
    if (status !== STEP_OK) {
      throw new Error(
        `legacy Arm64Cpu step failed (status=${String(status)}, sig=${String(cpu.faultSignal)}, addr=0x${cpu.faultAddr.toString(16)}) on word 0x${insnWord.toString(16)}`,
      );
    }

    const regs: U64Word[] = [];
    for (let r = 0; r < 32; r++) {
      regs.push(u64FromLoHi(cpu.xLo[r] as number, cpu.xHi[r] as number));
    }
    const outMem = new Uint8Array(ARM64_SCRATCH_SIZE);
    for (let b = 0; b < ARM64_SCRATCH_SIZE; b++) {
      outMem[b] = mem.readU8(ARM64_SCRATCH_BASE_LO + b);
    }
    const nextPc = cpu.getPc() - codeBase;
    const branchTaken = mode === "branch" || mode === "call" || mode === "ret" ? nextPc !== 4 : false;
    out.push({
      regs,
      flags: unpackNzcv(cpu.nzcv),
      mem: outMem,
      branchTaken,
      nextPc,
    });
  }
  return out;
}

/** Builds a strictly W^X static Linux AArch64 ELF64 executable (`CODE_VA = 0x401000` RX, `DATA_VA = 0x402000` RW). */
export function buildArm64LinuxStaticElf(codeWords: readonly number[], dataBytes: number = 0x500): Uint8Array {
  const codeOff = 0x1000;
  const dataOff = 0x2000;
  const codeLen = codeWords.length * 4;
  const out = new Uint8Array(Math.max(dataOff + dataBytes, codeOff + codeLen));
  const dv = new DataView(out.buffer);
  const w16 = (at: number, v: number) => dv.setUint16(at, v & 0xffff, true);
  const w32 = (at: number, v: number) => dv.setUint32(at, v >>> 0, true);
  const w64 = (at: number, v: number) => {
    dv.setUint32(at, v >>> 0, true);
    dv.setUint32(at + 4, Math.floor(v / 4294967296) >>> 0, true);
  };
  // ELF64 header (e_machine = 183 = EM_AARCH64)
  out[0] = 0x7f; out[1] = 0x45; out[2] = 0x4c; out[3] = 0x46;
  out[4] = 2; out[5] = 1; out[6] = 1; out[7] = 0;
  w16(16, 2); // ET_EXEC
  w16(18, 183); // EM_AARCH64
  w32(20, 1); // EV_CURRENT
  w64(24, ARM64_CODE_VA); // e_entry
  w64(32, 64); // e_phoff
  w64(40, 0); // e_shoff
  w32(48, 0); // e_flags
  w16(52, 64); // e_ehsize
  w16(54, 56); // e_phentsize
  w16(56, 3); // e_phnum
  w16(58, 0); w16(60, 0); w16(62, 0);

  const phdr = (idx: number, flags: number, off: number, va: number, fsz: number, msz: number) => {
    const at = 64 + idx * 56;
    w32(at, 1); // PT_LOAD
    w32(at + 4, flags);
    w64(at + 8, off);
    w64(at + 16, va);
    w64(at + 24, va);
    w64(at + 32, fsz);
    w64(at + 40, msz);
    w64(at + 48, 0x1000);
  };
  phdr(0, 4, 0, 0x400000, 0x200, 0x200); // R
  phdr(1, 5, codeOff, ARM64_CODE_VA, codeLen, codeLen); // R-X
  phdr(2, 6, dataOff, ARM64_DATA_VA, dataBytes, dataBytes); // RW-

  for (let i = 0; i < codeWords.length; i++) {
    w32(codeOff + i * 4, codeWords[i] as number);
  }
  return out;
}

/** Assembles the hand-authored A64 Linux batched runner word sequence around one 32-bit `insnWord`. */
export function buildArm64LinuxRunnerWords(insnWord: number, mode: Arm64HarnessMode): number[] {
  const words: number[] = [
    // Setup base pointers: x19 = 0x402000 (in), x20 = 0x402300 (out), x21 = 0x402200 (scratch)
    0xd2840013, // 0: movz x19, #0x2000
    0xf2a00813, // 1: movk x19, #0x40, lsl #16
    0x910c0274, // 2: add x20, x19, #0x300
    0x91080275, // 3: add x21, x19, #0x200
    // 4 (loop_start): read 328-byte input record from fd 0
    0xd2800016, // 4: movz x22, #0
    // 5 (read_loop):
    0xd2800000, // 5: movz x0, #0
    0x8b160261, // 6: add x1, x19, x22
    0xd2802902, // 7: movz x2, #328
    0xcb160042, // 8: sub x2, x2, x22
    0xd28007e8, // 9: movz x8, #63 (sys_read)
    0xd4000001, // 10: svc #0
    0xf100001f, // 11: cmp x0, #0
    0x540000ac, // 12: b.gt +20 (to word 17)
    0xf10002df, // 13: cmp x22, #0
    0x9a9f07e0, // 14: cset x0, ne (encodes cond=eq=0, inverted)
    0xd2800bc8, // 15: movz x8, #94 (sys_exit_group)
    0xd4000001, // 16: svc #0
    0x8b0002d6, // 17: add x22, x22, x0
    0xf10522df, // 18: cmp x22, #328
    0x54fffe43, // 19: b.lo -56 (back to word 5: 5 - 19 = -14 words = -56 bytes)
    // Copy 64B in_mem (x19 + 0x108) -> scratch (x21)
    0x91042277, // 20: add x23, x19, #0x108
    0xa94006e0, 0xa90006a0, // ldp/stp 0
    0xa94106e0, 0xa90106a0, // ldp/stp 16
    0xa94206e0, 0xa90206a0, // ldp/stp 32
    0xa94306e0, 0xa90306a0, // ldp/stp 48
    // Clear out_meta [x20 + 0x104] = 0
    0xb901069f, // str wzr, [x20, #0x104]
    // Load NZCV from [x19 + 0x100]
    0xb9410260, // ldr w0, [x19, #0x100]
    0xd51b4200, // msr nzcv, x0
    // Load x0..x15 from [x19, #0..112]
    0xa9400660, 0xa9410e62, 0xa9421664, 0xa9431e66,
    0xa9442668, 0xa9452e6a, 0xa946366c, 0xa9473e6e,
  ];
  if (mode === "branch") {
    words.push(
      insnWord >>> 0,
      0x52800010, // mov w16, #0
      0xb9010690, // str w16, [x20, #0x104]
      0x14000003, // b +12
      0x52800030, // mov w16, #1
      0xb9010690, // str w16, [x20, #0x104]
    );
  } else {
    words.push(insnWord >>> 0);
  }
  words.push(
    // Capture NZCV immediately before touching any flag
    0xd53b4210, // mrs x16, nzcv
    0xb9010290, // str w16, [x20, #0x100]
    // Store x0..x15 -> [x20, #0..112]
    0xa9000680, 0xa9010e82, 0xa9021684, 0xa9031e86,
    0xa9042688, 0xa9052e8a, 0xa906368c, 0xa9073e8e,
    // Copy 64B scratch (x21) -> out_mem (x20 + 0x108)
    0x91042297, // add x23, x20, #0x108
    0xa94006a0, 0xa90006e0,
    0xa94106a0, 0xa90106e0,
    0xa94206a0, 0xa90206e0,
    0xa94306a0, 0xa90306e0,
    // Write 328B output record from x20 to fd 1
    0xd2800016, // movz x22, #0
    // write_loop (offset = words.length):
    0xd2800020, // movz x0, #1 (fd 1)
    0x8b160281, // add x1, x20, x22
    0xd2802902, // movz x2, #328
    0xcb160042, // sub x2, x2, x22
    0xd2800808, // movz x8, #64 (sys_write)
    0xd4000001, // svc #0
    0xf100001f, // cmp x0, #0
    0x5400008c, // b.gt +16 (+4 words)
    0xd2800040, // movz x0, #2
    0xd2800bc8, // movz x8, #94 (sys_exit_group)
    0xd4000001, // svc #0
    0x8b0002d6, // add x22, x22, x0
    0xf10522df, // cmp x22, #328
    0x54fffe63, // b.lo -52 (-13 words back to write_loop)
  );
  // Unconditional branch back to word 4 (`loop_start`)
  const backWords = 4 - words.length;
  words.push((0x14000000 | (backWords & 0x03ffffff)) >>> 0);
  return words;
}

/**
 * Executes a batch of concrete inputs for one 32-bit A64 instruction word directly on real
 * ARM64 hardware:
 *   - Linux `arm64`: zero-compiler W^X static AArch64 ELF64 binary (`e_machine = EM_AARCH64`).
 *   - macOS `arm64`: tiny `clang`-compiled `MAP_JIT` harness.
 * Fails closed on non-arm64 hosts.
 */
export function runArm64BatchOnRealCpu(
  insnWord: number,
  mode: Arm64HarnessMode,
  cases: readonly Arm64InputCase[],
): Arm64OutputCase[] {
  if (process.arch !== "arm64") {
    throw new Error(`runArm64BatchOnRealCpu requires arm64 host, got ${process.platform}/${process.arch}`);
  }
  if (cases.length === 0) return [];
  const recSize = 32 * 8 + 8 + 64; // 328 bytes
  const inBuf = Buffer.alloc(cases.length * recSize);
  const idv = new DataView(inBuf.buffer, inBuf.byteOffset, inBuf.byteLength);
  for (let i = 0; i < cases.length; i++) {
    const tc = cases[i] as Arm64InputCase;
    const base = i * recSize;
    for (let r = 0; r < 32; r++) {
      const w = tc.regs[r] as U64Word;
      idv.setUint32(base + r * 8, w.lo >>> 0, true);
      idv.setUint32(base + r * 8 + 4, w.hi >>> 0, true);
    }
    idv.setUint32(base + 256, packNzcv(tc.flags), true);
    idv.setUint32(base + 260, 0, true);
    inBuf.set(tc.mem.subarray(0, 64), base + 264);
  }

  const dir = mkdtempSync(join(tmpdir(), "zl-arm64-cpu-"));
  try {
    const bin = join(dir, "harness");
    if (process.platform === "linux") {
      const words = buildArm64LinuxRunnerWords(insnWord, mode);
      writeFileSync(bin, buildArm64LinuxStaticElf(words));
      chmodSync(bin, 0o755);
    } else {
      const cSrc = join(dir, "harness.c");
      const modeNum = mode === "linear" ? 0 : mode === "branch" ? 1 : mode === "call" ? 2 : mode === "ret" ? 3 : 4;
      const code = `#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <libkern/OSCacheControl.h>
#include <pthread.h>

typedef struct {
  uint64_t x[32];
  uint32_t nzcv;
  uint32_t meta;
  uint8_t mem[64];
} Rec;

static Rec g_in, g_out;
static uint8_t g_scratch[64] __attribute__((aligned(64)));

int main(void) {
  const uint32_t insn = 0x${insnWord.toString(16)}u;
  const int mode = ${String(modeNum)};
  size_t ps = 16384;
  uint32_t *page = mmap(NULL, ps, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANON | MAP_JIT, -1, 0);
  if (page == MAP_FAILED) return 2;
  pthread_jit_write_protect_np(0);
  uint32_t *p = page;
  *p++ = 0xa9bd7bfd;
  *p++ = 0xa90153f3;
  *p++ = 0xa9025bf5;
  *p++ = 0xaa0003f3;
  *p++ = 0xaa0203f4;
  *p++ = 0xaa0303f5;
  *p++ = 0xaa0503f6;
  *p++ = 0xb9400020;
  *p++ = 0xd51b4200;
  *p++ = 0xa9400660; *p++ = 0xa9410e62; *p++ = 0xa9421664; *p++ = 0xa9431e66;
  *p++ = 0xa9442668; *p++ = 0xa9452e6a; *p++ = 0xa946366c; *p++ = 0xa9473e6e;
  if (mode == 1) {
    *p++ = insn;
    *p++ = 0x52800010;
    *p++ = 0xb90002d0;
    *p++ = 0x14000003;
    *p++ = 0x52800030;
    *p++ = 0xb90002d0;
  } else {
    *p++ = insn;
  }
  *p++ = 0xd53b4210;
  *p++ = 0xb90002b0;
  *p++ = 0xa9000680; *p++ = 0xa9010e82; *p++ = 0xa9021684; *p++ = 0xa9031e86;
  *p++ = 0xa9042688; *p++ = 0xa9052e8a; *p++ = 0xa906368c; *p++ = 0xa9073e8e;
  *p++ = 0xa9425bf5;
  *p++ = 0xa94153f3;
  *p++ = 0xa8c37bfd;
  *p++ = 0xd65f03c0;
  pthread_jit_write_protect_np(1);
  sys_icache_invalidate(page, ps);
  typedef void (*fn_t)(uint64_t*, uint32_t*, uint64_t*, uint32_t*, void*, uint32_t*);
  fn_t fn = (fn_t)page;
  while (fread(&g_in, sizeof(Rec), 1, stdin) == 1) {
    memcpy(g_scratch, g_in.mem, 64);
    memset(&g_out, 0, sizeof(Rec));
    for (int r = 0; r < 16; r++) {
      if (g_in.x[r] >= 0x402200ULL && g_in.x[r] < 0x402240ULL) {
        g_in.x[r] = (uint64_t)(uintptr_t)g_scratch + (g_in.x[r] - 0x402200ULL);
      }
    }
    uint32_t taken = 0;
    fn(g_in.x, &g_in.nzcv, g_out.x, &g_out.nzcv, g_scratch, &taken);
    for (int r = 0; r < 16; r++) {
      uint64_t base = (uint64_t)(uintptr_t)g_scratch;
      if (g_out.x[r] >= base && g_out.x[r] <= base + 64) {
        g_out.x[r] = 0x402200ULL + (g_out.x[r] - base);
      }
    }
    g_out.meta = taken;
    memcpy(g_out.mem, g_scratch, 64);
    if (fwrite(&g_out, sizeof(Rec), 1, stdout) != 1) return 4;
  }
  return 0;
}
`;
      writeFileSync(cSrc, code, "utf8");
      execFileSync("clang", ["-O2", cSrc, "-o", bin]);
      chmodSync(bin, 0o755);
    }

    const out = execFileSync(bin, {
      input: inBuf,
      maxBuffer: Math.max(16 * 1024 * 1024, cases.length * recSize + 4096),
    });
    if (out.length !== cases.length * recSize) {
      throw new Error(`arm64 CPU harness returned ${String(out.length)} bytes (expected ${String(cases.length * recSize)})`);
    }
    const odv = new DataView(out.buffer, out.byteOffset, out.byteLength);
    const results: Arm64OutputCase[] = [];
    for (let i = 0; i < cases.length; i++) {
      const base = i * recSize;
      const regs: U64Word[] = [];
      for (let r = 0; r < 32; r++) {
        regs.push(u64FromLoHi(odv.getUint32(base + r * 8, true), odv.getUint32(base + r * 8 + 4, true)));
      }
      const nzcv = odv.getUint32(base + 256, true);
      const taken = odv.getUint32(base + 260, true) !== 0;
      const mem = new Uint8Array(64);
      mem.set(out.subarray(base + 264, base + 328));
      results.push({ regs, flags: unpackNzcv(nzcv), mem, branchTaken: taken, nextPc: taken ? 16 : 4 });
    }
    return results;
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}
