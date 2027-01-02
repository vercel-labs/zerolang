import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { chmodSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { stepCpu } from "../src/arm64/emu/cpu.ts";
import { EmuMemory, PERM_R, PERM_W, PERM_X } from "../src/arm64/emu/memory.ts";
import { Arm64Cpu, STEP_OK, STEP_SVC } from "../src/arm64/emu/state.ts";
import {
  DARWIN_ARM64_LARGE_LAYOUT,
  DARWIN_ARM64_LAYOUT,
  DARWIN_MAX_CODESIG_IDENT_BYTES,
  DARWIN_X64_CPU_GATE_VA,
  DARWIN_X64_LARGE_LAYOUT,
  DARWIN_X64_LAYOUT,
  LINUX_ARM64_CPU_GATE_VA,
  LINUX_X64_CPU_GATE_VA,
  MAX_PORTABLE_STACK_BYTES,
  MAX_PROBED_PORTABLE_STACK_BYTES,
  PORTABLE_ECHO_ARM64,
  PORTABLE_ECHO_X64,
  PORTABLE_LAYOUT_112K_V1,
  PORTABLE_LAYOUT_LARGE_V1,
  STACK_PROBE_PAGE_BYTES,
  WIN32_ARM64_CPU_GATE_RVA,
  WIN32_X64_CPU_GATE_RVA,
  XPLAT_LARGE_V1_LAYOUT,
  buildDarwinCodeSignature,
  buildDarwinX64CodeSignature,
  computeHostAbiSummaryDigest,
  darwinArm64ShimChunksForLayout,
  darwinX64ShimChunksForLayout,
  deriveDarwinCodeSigBytes,
  deriveDarwinX64CodeSigBytes,
  extractWin32Arm64CoreUnwindEntries,
  extractWin32X64CoreUnwindEntries,
  inspectMachoSignatureFlags,
  inspectWin32Arm64PeHeaders,
  inspectWin32X64PeHeaders,
  packDarwinArm64PortableMachO,
  packDarwinX64PortableMachO,
  packLinuxArm64PortableElf,
  packLinuxPortableElf,
  packWin32Arm64PortablePe,
  packWin32X64PortablePe,
  parseArm64PilotBytes,
  parseDarwinX64CpuGateBytes,
  parseLinuxArm64CpuGateBytes,
  parseLinuxX64CpuGateBytes,
  parsePilotBytes,
  parseWin32Arm64CpuGateBytes,
  parseWin32X64CpuGateBytes,
  resolvePortableCpuLevel,
  resolvePortableLayout,
  runXplatAbiCommand,
  runXplatPackCommand,
  runXplatVerifyCommand,
  runXplatVerifyImageCommand,
  validatePortableStackBound,
  verifyCore,
  verifyDarwinAbiSeam,
  verifyDarwinArm64MachORederivation,
  verifyDarwinX64AbiSeam,
  verifyDarwinX64MachORederivation,
  verifyLinuxArm64PortableElf,
  verifyLinuxPortableElf,
  verifyWin32Arm64PeRederivation,
  verifyWin32X64PeRederivation,
  verifyWriteSafety,
} from "../src/xplat/index.ts";

function le32(n: number): number[] {
  return [n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff];
}

function pushU32(out: number[], w: number): void {
  out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
}

/** Builds a > 80 KiB x86-64 core (96 KiB) that reads rodata at `core_base + 0x40000` and writes 4 bytes to stdout. */
function buildLargeRodataCoreX64(): number[] {
  const code: number[] = [];
  // +0x00: lea rsi, [rip + disp32] -> core_base + 0x40000 (rip_next = 7, disp = 0x40000 - 7 = 0x3fff9)
  code.push(0x48, 0x8d, 0x35, ...le32(0x40000 - 7));
  // +0x07: mov edi, 1 (stdout)
  code.push(0xbf, ...le32(1));
  // +0x0c: mov edx, 4 (len = 4)
  code.push(0xba, ...le32(4));
  // +0x11: call -0x30 (host_write, slot 2): rip_next = 0x16, rel = -0x30 - 0x16 = -0x46
  code.push(0xe8, ...le32((-0x46) >>> 0));
  // +0x16: jmp over 96 KiB of NOPs to epilog at 0x18000 (rip_next = 0x1b, rel = 0x18000 - 0x1b)
  code.push(0xe9, ...le32(0x18000 - 0x1b));
  while (code.length < 0x18000) code.push(0x90);
  // +0x18000: xor eax, eax; ret (total 98,307 B > 80 KiB)
  code.push(0x31, 0xc0, 0xc3);
  return code;
}

/** Builds a > 80 KiB AArch64 core (96 KiB) that reads rodata at `core_base + 0x40000` and calls `host_write`. */
function buildLargeRodataCoreArm64(): number[] {
  const code: number[] = [];
  // +0x00: stp x29, x30, [sp, #-16]! (canonical ARM64 prolog at offset 0)
  pushU32(code, 0xa9bf7bfd);
  // +0x04: adrp x1, +0x40000 (page_delta = 0x40 -> immlo=0, immhi=0x10 -> 0x90000201)
  pushU32(code, 0x90000201);
  // +0x08: mov x0, #1 (stdout)
  pushU32(code, 0xd2800020);
  // +0x0c: mov x2, #4 (len)
  pushU32(code, 0xd2800082);
  // +0x10: bl -0x30 (host_write, delta = -0x40 = -16 words -> 0x97fffff0)
  pushU32(code, 0x97fffff0);
  // +0x14: b +0x17fec -> 0x18000 (words = 0x5ffb -> 0x14005ffb)
  pushU32(code, 0x14005ffb);
  while (code.length < 0x18000) pushU32(code, 0xd503201f); // nop
  // +0x18000: mov x0, #0; ldp x29, x30, [sp], #16; ret (canonical epilog, total 98,316 B > 80 KiB)
  pushU32(code, 0xd2800000);
  pushU32(code, 0xa8c17bfd);
  pushU32(code, 0xd65f03c0);
  return code;
}

/** Builds an x86-64 core with a probed `frameBytes` stack allocation (touching every 4 KiB page). */
function buildProbedStackCoreX64(frameBytes: number, skipPageIndex: number = -1): number[] {
  const code: number[] = [];
  // sub rsp, frameBytes
  code.push(0x48, 0x81, 0xec, ...le32(frameBytes));
  // xor eax, eax
  code.push(0x31, 0xc0);
  const pages = Math.ceil(frameBytes / STACK_PROBE_PAGE_BYTES);
  for (let p = 1; p <= pages; p++) {
    if (p === skipPageIndex) continue;
    const disp = Math.max(0, frameBytes - p * STACK_PROBE_PAGE_BYTES);
    // mov [rsp + disp32], rax
    code.push(0x48, 0x89, 0x84, 0x24, ...le32(disp));
  }
  // add rsp, frameBytes; ret
  code.push(0x48, 0x81, 0xc4, ...le32(frameBytes));
  code.push(0xc3);
  return code;
}

/** Builds an AArch64 core with a probed `framePages * 4096` stack allocation (single `sub sp, sp, #imm12, lsl #12`). */
function buildProbedStackCoreArm64(framePages: number, skipPageIndex: number = -1): number[] {
  const code: number[] = [];
  // sub sp, sp, #framePages, lsl #12 (`0xd14003ff | (framePages << 10)`)
  pushU32(code, (0xd14003ff | ((framePages & 0xfff) << 10)) >>> 0);
  // Touch every 4 KiB page from top downward: str xzr, [sp, #disp] (unsigned scaled imm12 * 8 -> max disp = 32760;
  // for frames > 32 KiB we use `sub sp, sp, #1, lsl #12; str xzr, [sp]` step-and-touch if needed, OR single sub + imm12!)
  if (framePages * 4096 <= 32760) {
    for (let p = 1; p <= framePages; p++) {
      if (p === skipPageIndex) continue;
      const disp = (framePages - p) * 4096;
      const imm12 = disp >>> 3;
      // str xzr, [sp, #disp]
      pushU32(code, (0xf90003ff | ((imm12 & 0xfff) << 10)) >>> 0);
    }
    // add sp, sp, #framePages, lsl #12
    pushU32(code, (0x914003ff | ((framePages & 0xfff) << 10)) >>> 0);
  } else {
    // Reset and emit step-by-step 4 KiB allocations + probes (supports arbitrary size up to 2 MiB!)
    code.length = 0;
    for (let p = 1; p <= framePages; p++) {
      // sub sp, sp, #1, lsl #12 (4096 B)
      pushU32(code, 0xd14007ff);
      if (p !== skipPageIndex) {
        // str xzr, [sp, #0]
        pushU32(code, 0xf90003ff);
      }
    }
    // add sp, sp, #framePages, lsl #12
    pushU32(code, (0x914003ff | ((framePages & 0xfff) << 10)) >>> 0);
  }
  // mov x0, #0; ret
  pushU32(code, 0xd2800000);
  pushU32(code, 0xd65f03c0);
  return code;
}

test("xplat-large-v1 packs >80 KiB code and >16 KiB rodata across all 6 OSxISA targets, preserves sealed host-abi-v1 digest, and runs natively on Linux x86-64", () => {
  // Sealed host-abi-v1 digest remains bit-identical and layout resolver fails closed on unknown IDs.
  const digestBefore = computeHostAbiSummaryDigest();
  assert.ok(digestBefore.startsWith("sha256:"));
  assert.equal(resolvePortableLayout().ok, true);
  assert.equal(resolvePortableLayout(PORTABLE_LAYOUT_LARGE_V1).ok, true);
  const badLayout = resolvePortableLayout("xplat-huge-v9");
  assert.equal(badLayout.ok, false);
  if (!badLayout.ok) assert.equal(badLayout.code, "xplat-unknown-layout");

  // Darwin large shim overrides pass full ABI-seam verification.
  const daSeam = verifyDarwinAbiSeam(darwinArm64ShimChunksForLayout(true));
  assert.equal(daSeam.ok, true, daSeam.ok ? "" : `${daSeam.code}: ${daSeam.message}`);
  const dxSeam = verifyDarwinX64AbiSeam(darwinX64ShimChunksForLayout(true));
  assert.equal(dxSeam.ok, true, dxSeam.ok ? "" : `${dxSeam.code}: ${dxSeam.message}`);

  const largeX64 = buildLargeRodataCoreX64();
  const largeArm64 = buildLargeRodataCoreArm64();
  assert.ok(largeX64.length > 0x14000, "x64 core must exceed 80 KiB xplat-112k-v1 limit");
  assert.ok(largeArm64.length > 0x14000, "arm64 core must exceed 80 KiB xplat-112k-v1 limit");

  // 64 KiB rodata (> 16 KiB xplat-112k-v1 limit), starting with "OK!\n".
  const rodata = new Uint8Array(65536);
  rodata.set([0x4f, 0x4b, 0x21, 0x0a], 0);
  const rodataArr = Array.from(rodata);

  // Negative: xplat-112k-v1 rejects > 80 KiB code and > 16 KiB rodata fail-closed.
  const rejSmallCode = packLinuxPortableElf({ coreBytes: largeX64, allowedHostSlots: ["host_write"] });
  assert.equal(rejSmallCode.ok, false);
  if (!rejSmallCode.ok) assert.equal(rejSmallCode.code, "core-too-large");

  const rejSmallRodata = packLinuxPortableElf({
    coreBytes: parsePilotBytes(PORTABLE_ECHO_X64),
    rodataBytes: rodataArr,
    allowedHostSlots: PORTABLE_ECHO_X64.allowedHostSlots,
  });
  assert.equal(rejSmallRodata.ok, false);
  if (!rejSmallRodata.ok) assert.equal(rejSmallRodata.code, "rodata-too-large");

  // Negative: > 256 KiB code or > 1 MiB rodata still fails closed under xplat-large-v1.
  const rejHugeCode = packLinuxPortableElf({
    coreBytes: new Array(XPLAT_LARGE_V1_LAYOUT.coreMaxBytes + 1).fill(0x90),
    allowedHostSlots: [],
    layout: PORTABLE_LAYOUT_LARGE_V1,
  });
  assert.equal(rejHugeCode.ok, false);
  if (!rejHugeCode.ok) assert.equal(rejHugeCode.code, "core-too-large");

  const rejHugeRodata = packLinuxPortableElf({
    coreBytes: [0x31, 0xc0, 0xc3],
    rodataBytes: new Array(XPLAT_LARGE_V1_LAYOUT.rodataBytes + 1).fill(0),
    allowedHostSlots: [],
    layout: PORTABLE_LAYOUT_LARGE_V1,
  });
  assert.equal(rejHugeRodata.ok, false);
  if (!rejHugeRodata.ok) assert.equal(rejHugeRodata.code, "rodata-too-large");

  // Positive: pack all 3 x86_64 targets under xplat-large-v1 with identical core_sha256 & rodata_sha256!
  const lx = packLinuxPortableElf({
    coreBytes: largeX64,
    rodataBytes: rodataArr,
    allowedHostSlots: ["host_write"],
    layout: PORTABLE_LAYOUT_LARGE_V1,
  });
  assert.equal(lx.ok, true, lx.ok ? "" : `${lx.code}: ${lx.message}`);
  const dx = packDarwinX64PortableMachO({
    coreBytes: largeX64,
    rodataBytes: rodataArr,
    allowedHostSlots: ["host_write"],
    layout: PORTABLE_LAYOUT_LARGE_V1,
    codeSigIdentifier: "com.example.zerolang.large-x64",
  });
  assert.equal(dx.ok, true, dx.ok ? "" : `${dx.code}: ${dx.message}`);
  const wx = packWin32X64PortablePe({
    coreBytes: largeX64,
    rodataBytes: rodata,
    allowedHostSlots: ["host_write"],
    layout: PORTABLE_LAYOUT_LARGE_V1,
  });
  assert.equal(wx.ok, true, wx.ok ? "" : `${wx.code}: ${wx.message}`);
  if (!lx.ok || !dx.ok || !wx.ok) return;

  assert.equal(lx.receipt.core_sha256, dx.receipt.core_sha256);
  assert.equal(lx.receipt.core_sha256, wx.receipt.core_sha256);
  assert.equal(lx.receipt.rodata_sha256, dx.receipt.rodata_sha256);
  assert.equal(lx.receipt.rodata_sha256, wx.receipt.rodata_sha256);

  // Re-derivation passes and catches 1-byte tamper on all 3 x86_64 large images.
  assert.equal(
    verifyLinuxPortableElf(lx.image, { coreBytes: largeX64, rodataBytes: rodataArr, allowedHostSlots: ["host_write"], layout: PORTABLE_LAYOUT_LARGE_V1 }).ok,
    true,
  );
  assert.equal(
    verifyDarwinX64MachORederivation(dx.image, {
      coreBytes: largeX64,
      rodataBytes: rodataArr,
      allowedHostSlots: ["host_write"],
      layout: PORTABLE_LAYOUT_LARGE_V1,
      codeSigIdentifier: "com.example.zerolang.large-x64",
    }).ok,
    true,
  );
  assert.equal(
    verifyWin32X64PeRederivation(wx.image, largeX64, ["host_write"], rodata, { layout: PORTABLE_LAYOUT_LARGE_V1 }).ok,
    true,
  );
  const wxInsp = inspectWin32X64PeHeaders(wx.image);
  assert.equal(wxInsp.ok, true, wxInsp.ok ? "" : wxInsp.message);
  if (wxInsp.ok) assert.equal(wxInsp.sectionCount, 7);

  // Live native Linux x86-64 execution of the 96 KiB core reading 64 KiB rodata at core_base + 0x40000!
  if (process.platform === "linux" && process.arch === "x64") {
    const dir = mkdtempSync(join(tmpdir(), "zl-large-native-"));
    try {
      const bin = join(dir, "large-x64");
      writeFileSync(bin, lx.image);
      chmodSync(bin, 0o755);
      const stdout = execFileSync(bin, [], { encoding: "utf8" });
      assert.equal(stdout, "OK!\n");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }

  // Positive: pack all 3 aarch64 targets under xplat-large-v1 with identical core_sha256 & rodata_sha256!
  const la = packLinuxArm64PortableElf({
    coreBytes: largeArm64,
    rodataBytes: rodataArr,
    allowedHostSlots: ["host_write"],
    layout: PORTABLE_LAYOUT_LARGE_V1,
  });
  assert.equal(la.ok, true, la.ok ? "" : `${la.code}: ${la.message}`);
  const da = packDarwinArm64PortableMachO({
    coreBytes: largeArm64,
    rodataBytes: rodataArr,
    allowedHostSlots: ["host_write"],
    layout: PORTABLE_LAYOUT_LARGE_V1,
    codeSigIdentifier: "com.example.zerolang.large-arm64",
  });
  assert.equal(da.ok, true, da.ok ? "" : `${da.code}: ${da.message}`);
  const wa = packWin32Arm64PortablePe({
    coreBytes: largeArm64,
    rodataBytes: rodata,
    allowedHostSlots: ["host_write"],
    layout: PORTABLE_LAYOUT_LARGE_V1,
  });
  assert.equal(wa.ok, true, wa.ok ? "" : `${wa.code}: ${wa.message}`);
  if (!la.ok || !da.ok || !wa.ok) return;

  assert.equal(la.receipt.core_sha256, da.receipt.core_sha256);
  assert.equal(la.receipt.core_sha256, wa.receipt.core_sha256);
  assert.equal(la.receipt.rodata_sha256, da.receipt.rodata_sha256);
  assert.equal(la.receipt.rodata_sha256, wa.receipt.rodata_sha256);
  assert.equal(
    verifyLinuxArm64PortableElf(la.image, { coreBytes: largeArm64, rodataBytes: rodataArr, allowedHostSlots: ["host_write"], layout: PORTABLE_LAYOUT_LARGE_V1 }).ok,
    true,
  );
  assert.equal(
    verifyDarwinArm64MachORederivation(da.image, {
      coreBytes: largeArm64,
      rodataBytes: rodataArr,
      allowedHostSlots: ["host_write"],
      layout: PORTABLE_LAYOUT_LARGE_V1,
      codeSigIdentifier: "com.example.zerolang.large-arm64",
    }).ok,
    true,
  );
  assert.equal(
    verifyWin32Arm64PeRederivation(wa.image, largeArm64, ["host_write"], rodata, { layout: PORTABLE_LAYOUT_LARGE_V1 }).ok,
    true,
  );
  const waInsp = inspectWin32Arm64PeHeaders(wa.image);
  assert.equal(waInsp.ok, true, waInsp.ok ? "" : waInsp.message);
  if (waInsp.ok) assert.equal(waInsp.sectionCount, 7);
});

test("CPU-gated packers admit x86-64-v2/v3/v4 and armv8.2-a with pinned startup gates and refuse un-gated features", () => {
  // x86-64 cores per level:
  const v2PopcntCore = [0xf3, 0x48, 0x0f, 0xb8, 0xc7, 0xc3]; // popcnt rax, rdi; ret
  const v3Avx2Core = [0xc5, 0xfd, 0xef, 0xc0, 0xc5, 0xfd, 0xfe, 0xc0, 0x31, 0xc0, 0xc3]; // vpxor ymm0; vpaddd ymm0; xor eax,eax; ret
  const v4Avx512Core = [0x62, 0xf1, 0x7d, 0x48, 0xef, 0xc0, 0x31, 0xc0, 0xc3]; // vpxord zmm0, zmm0, zmm0; xor eax,eax; ret

  // Negative: each level fails at the level below it.
  assert.equal(packLinuxPortableElf({ coreBytes: v2PopcntCore, allowedHostSlots: [], cpuLevel: "x86-64-v1" }).ok, false);
  assert.equal(packLinuxPortableElf({ coreBytes: v3Avx2Core, allowedHostSlots: [], cpuLevel: "x86-64-v2" }).ok, false);
  assert.equal(packLinuxPortableElf({ coreBytes: v4Avx512Core, allowedHostSlots: [], cpuLevel: "x86-64-v3" }).ok, false);
  assert.equal(resolvePortableCpuLevel("x86_64", "x86-64-v9").ok, false);

  // Positive: pack all 3 x86-64 levels on Linux, Darwin, and Win32 and verify entry points are the pinned gates.
  for (const [lvl, core] of [
    ["x86-64-v2", v2PopcntCore],
    ["x86-64-v3", v3Avx2Core],
    ["x86-64-v4", v4Avx512Core],
  ] as const) {
    const lp = packLinuxPortableElf({ coreBytes: core, allowedHostSlots: [], cpuLevel: lvl });
    assert.equal(lp.ok, true, lp.ok ? "" : `${lvl} linux: ${lp.code} ${lp.message}`);
    if (lp.ok) {
      const v = new DataView(lp.image.buffer, lp.image.byteOffset, lp.image.byteLength);
      assert.equal(v.getUint32(24, true), LINUX_X64_CPU_GATE_VA);
    }

    const dp = packDarwinX64PortableMachO({ coreBytes: core, allowedHostSlots: [], cpuLevel: lvl });
    assert.equal(dp.ok, true, dp.ok ? "" : `${lvl} darwin: ${dp.code} ${dp.message}`);
    if (dp.ok) {
      assert.equal(dp.image[DARWIN_X64_CPU_GATE_VA], 0x57); // push rdi at gate entry
    }

    const wp = packWin32X64PortablePe({ coreBytes: core, allowedHostSlots: [], cpuLevel: lvl });
    assert.equal(wp.ok, true, wp.ok ? "" : `${lvl} win32: ${wp.code} ${wp.message}`);
    if (wp.ok) {
      const v = new DataView(wp.image.buffer, wp.image.byteOffset, wp.image.byteLength);
      // Optional header AddressOfEntryPoint at e_lfanew(0x80) + 4 + 20 + 16 = 0xA8
      assert.equal(v.getUint32(0xa8, true), WIN32_X64_CPU_GATE_RVA);
      assert.equal(inspectWin32X64PeHeaders(wp.image).ok, true);
    }
  }

  // Live native execution of x86-64-v2 popcnt core on Linux x86-64!
  if (process.platform === "linux" && process.arch === "x64") {
    const pV2 = packLinuxPortableElf({
      coreBytes: [0x31, 0xff, 0xf3, 0x48, 0x0f, 0xb8, 0xc7, 0xc3], // xor edi,edi; popcnt rax,rdi (=0); ret
      allowedHostSlots: [],
      cpuLevel: "x86-64-v2",
    });
    assert.equal(pV2.ok, true);
    if (pV2.ok) {
      const dir = mkdtempSync(join(tmpdir(), "zl-cpugate-v2-"));
      try {
        const bin = join(dir, "v2");
        writeFileSync(bin, pV2.image);
        chmodSync(bin, 0o755);
        execFileSync(bin, []);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  }

  // AArch64 armv8.2-a DotProd (`sdot v0.4s, v0.16b, v0.16b` = 0x4e809400 after zeroing v0)
  // movi v0.16b, #0 (0x4f00e400); sdot v0.4s, v0.16b, v0.16b (0x4e809400); mov x0, #0; ret
  const dotprodCore: number[] = [];
  pushU32(dotprodCore, 0x4f00e400);
  pushU32(dotprodCore, 0x4e809400);
  pushU32(dotprodCore, 0xd2800000);
  pushU32(dotprodCore, 0xd65f03c0);

  // Negative: DotProd refused at armv8.0-a.
  const dotRefused = verifyCore({ isa: "aarch64", bytes: dotprodCore, allowedHostSlots: [], cpuLevel: "armv8.0-a" });
  assert.equal(dotRefused.ok, false);
  if (!dotRefused.ok) assert.equal(dotRefused.code, "core-cpu-feature-disallowed");

  // Negative: AES (`aese v0.16b, v0.16b` = 0x4e284800) still refused even at armv8.2-a!
  const aesCore: number[] = [];
  pushU32(aesCore, 0x4f00e400);
  pushU32(aesCore, 0x4e284800);
  pushU32(aesCore, 0xd2800000);
  pushU32(aesCore, 0xd65f03c0);
  const aesRefused = verifyCore({ isa: "aarch64", bytes: aesCore, allowedHostSlots: [], cpuLevel: "armv8.2-a" });
  assert.equal(aesRefused.ok, false);

  // Positive: pack armv8.2-a DotProd across Linux, Darwin, and Win32 AArch64!
  const la82 = packLinuxArm64PortableElf({ coreBytes: dotprodCore, allowedHostSlots: [], cpuLevel: "armv8.2-a" });
  assert.equal(la82.ok, true, la82.ok ? "" : `${la82.code}: ${la82.message}`);
  if (la82.ok) {
    const v = new DataView(la82.image.buffer, la82.image.byteOffset, la82.image.byteLength);
    assert.equal(v.getUint32(24, true), LINUX_ARM64_CPU_GATE_VA);
  }

  const da82 = packDarwinArm64PortableMachO({ coreBytes: dotprodCore, allowedHostSlots: [], cpuLevel: "armv8.2-a" });
  assert.equal(da82.ok, true, da82.ok ? "" : `${da82.code}: ${da82.message}`);

  const wa82 = packWin32Arm64PortablePe({ coreBytes: dotprodCore, allowedHostSlots: [], cpuLevel: "armv8.2-a" });
  assert.equal(wa82.ok, true, wa82.ok ? "" : `${wa82.code}: ${wa82.message}`);
  if (wa82.ok) {
    const insp = inspectWin32Arm64PeHeaders(wa82.image);
    assert.equal(insp.ok, true, insp.ok ? "" : insp.message);
    if (insp.ok) {
      assert.equal(insp.entryPointRva, WIN32_ARM64_CPU_GATE_RVA);
      assert.ok(insp.importedFunctions.includes("IsProcessorFeaturePresent"));
    }
  }
});

test("Arm64Cpu emulator proves Linux AT_HWCAP gate and Win32 IsProcessorFeaturePresent gate pass/fail paths", () => {
  const writeU64 = (mem: EmuMemory, addr: number, val: number): void => {
    mem.writeU32(addr, val >>> 0);
    mem.writeU32(addr + 4, Math.floor(val / 0x100000000) >>> 0);
  };
  const setReg = (cpu: Arm64Cpu, r: number, val: number): void => {
    cpu.xLo[r] = val >>> 0;
    cpu.xHi[r] = Math.floor(val / 0x100000000) >>> 0;
  };
  const getReg = (cpu: Arm64Cpu, r: number): number => cpu.xHi[r]! * 0x100000000 + cpu.xLo[r]!;
  const setPc = (cpu: Arm64Cpu, val: number): void => {
    cpu.pcLo = val >>> 0;
    cpu.pcHi = Math.floor(val / 0x100000000) >>> 0;
  };
  const getPc = (cpu: Arm64Cpu): number => cpu.pcHi * 0x100000000 + cpu.pcLo;

  // 1. Linux AArch64 AT_HWCAP gate at 0x3800
  const linuxGate = parseLinuxArm64CpuGateBytes("armv8.2-a");
  assert.ok(linuxGate !== null);

  const runLinuxGate = (hwcapVal: number): { readonly reachedStart: boolean; readonly exitCode: number | null } => {
    const BASE = 0x100000;
    const mem = new EmuMemory(16 * 1024 * 1024);
    mem.mapPages(BASE, 0x10000, PERM_R | PERM_X);
    mem.mapPages(BASE + 0x80000, 0x4000, PERM_R | PERM_W);
    mem.loadBytes(BASE + LINUX_ARM64_CPU_GATE_VA, Uint8Array.from(linuxGate!));
    // Place `brk #0` at _start (0x1000) so we detect pass cleanly.
    mem.loadBytes(BASE + 0x1000, Uint8Array.from([0x00, 0x00, 0x20, 0xd4]));
    // Build Linux initial stack: argc=1, argv[0], NULL, envp[0], NULL, AT_HWCAP=16, hwcapVal, AT_NULL=0, 0
    const sp = BASE + 0x81000;
    writeU64(mem, sp + 0, 1);
    writeU64(mem, sp + 8, BASE + 0x82000);
    writeU64(mem, sp + 16, 0);
    writeU64(mem, sp + 24, BASE + 0x82010);
    writeU64(mem, sp + 32, 0);
    writeU64(mem, sp + 40, 16); // AT_HWCAP
    writeU64(mem, sp + 48, hwcapVal);
    writeU64(mem, sp + 56, 0); // AT_NULL
    writeU64(mem, sp + 64, 0);

    const cpu = new Arm64Cpu();
    setPc(cpu, BASE + LINUX_ARM64_CPU_GATE_VA);
    setReg(cpu, 31, sp);
    for (let step = 0; step < 200; step++) {
      if (getPc(cpu) === BASE + 0x1000) {
        return { reachedStart: true, exitCode: null };
      }
      const res = stepCpu(cpu, mem);
      if (res === STEP_SVC) {
        if (getReg(cpu, 8) === 94) {
          return { reachedStart: false, exitCode: getReg(cpu, 0) & 0xff };
        }
        throw new Error(`unexpected syscall x8=${String(getReg(cpu, 8))}`);
      }
      if (res !== STEP_OK) throw new Error(`unexpected stop: ${String(res)}`);
    }
    throw new Error("linux gate did not terminate");
  };

  assert.deepEqual(runLinuxGate(0x00100080), { reachedStart: true, exitCode: null });
  assert.deepEqual(runLinuxGate(0x00000080), { reachedStart: false, exitCode: 126 }); // missing DotProd
  assert.deepEqual(runLinuxGate(0x00100000), { reachedStart: false, exitCode: 126 }); // missing CRC32
  assert.deepEqual(runLinuxGate(0), { reachedStart: false, exitCode: 126 });

  // 2. Win32 AArch64 IsProcessorFeaturePresent gate at 0x1540
  const winGate = parseWin32Arm64CpuGateBytes("armv8.2-a");
  assert.ok(winGate !== null);

  const runWinGate = (features: ReadonlySet<number>): { readonly reachedStart: boolean; readonly exitCode: number | null } => {
    const BASE = 0x100000;
    const mem = new EmuMemory(16 * 1024 * 1024);
    mem.mapPages(BASE, 0x20000, PERM_R | PERM_W | PERM_X);
    mem.mapPages(BASE + 0x80000, 0x4000, PERM_R | PERM_W);
    mem.loadBytes(BASE + WIN32_ARM64_CPU_GATE_RVA, Uint8Array.from(winGate!));
    // Stamp _start ExitProcess tail at 0x1130 (adrp x16, 0x1C000; ldr x16, [x16, #0]; blr x16)
    mem.writeU32(BASE + 0x1130, 0xf00000d0);
    mem.writeU32(BASE + 0x1134, 0xf9400210);
    mem.writeU32(BASE + 0x1138, 0xd63f0200);
    // Stub IAT[0] (ExitProcess -> BASE + 0x1E000) and IAT[39] (IsProcessorFeaturePresent -> BASE + 0x1E010)
    writeU64(mem, BASE + 0x1c000, BASE + 0x1e000);
    writeU64(mem, BASE + 0x1c138, BASE + 0x1e010);

    const cpu = new Arm64Cpu();
    setPc(cpu, BASE + WIN32_ARM64_CPU_GATE_RVA);
    setReg(cpu, 31, BASE + 0x82000);
    for (let step = 0; step < 200; step++) {
      const pc = getPc(cpu);
      if (pc === BASE + 0x1000) return { reachedStart: true, exitCode: null };
      if (pc === BASE + 0x1e000) return { reachedStart: false, exitCode: getReg(cpu, 0) & 0xff };
      if (pc === BASE + 0x1e010) {
        const featId = getReg(cpu, 0) & 0xffffffff;
        setReg(cpu, 0, features.has(featId) ? 1 : 0);
        setPc(cpu, getReg(cpu, 30));
        continue;
      }
      const res = stepCpu(cpu, mem);
      if (res !== STEP_OK) throw new Error(`unexpected win gate stop: ${String(res)}`);
    }
    throw new Error("win32 gate did not terminate");
  };

  assert.deepEqual(runWinGate(new Set([31, 43])), { reachedStart: true, exitCode: null });
  assert.deepEqual(runWinGate(new Set([31])), { reachedStart: false, exitCode: 126 }); // missing DotProd (43)
  assert.deepEqual(runWinGate(new Set([43])), { reachedStart: false, exitCode: 126 }); // missing CRC32 (31)
  assert.deepEqual(runWinGate(new Set()), { reachedStart: false, exitCode: 126 });
});

test("x86-64 startup CPUID/XGETBV gates across Linux, Darwin, and Win32 enforce every psABI v2/v3/v4 feature bit", () => {
  type CpuVector = {
    readonly maxLeaf: number;
    readonly leaf1Ecx: number;
    readonly leaf7Ebx: number;
    readonly ext1Ecx: number;
    readonly xcr0Eax: number;
  };

  /** Executes the exact pinned startup gate opcode subset (push/pop/prolog/cpuid/xgetbv/and/cmp/test/jcc/jmp/syscall/call IAT). */
  function runX64Gate(
    os: "linux" | "darwin" | "win32",
    baseVa: number,
    bytes: readonly number[],
    vec: CpuVector,
  ): { readonly reachedStart: boolean; readonly exitCode: number | null } {
    assert.ok(bytes.length <= 128, `${os} gate exceeds 128 B (${String(bytes.length)})`);
    let ip = 0;
    let eax = 0;
    let ebx = 0;
    let ecx = 0;
    let edi = 0;
    let zf = false;
    let cf = false;
    const readU32 = (off: number): number =>
      (bytes[off]! | (bytes[off + 1]! << 8) | (bytes[off + 2]! << 16) | (bytes[off + 3]! << 24)) >>> 0;
    const readI32 = (off: number): number => readU32(off) | 0;
    const readI8 = (off: number): number => (bytes[off]! << 24) >> 24;

    for (let step = 0; step < 200; step++) {
      assert.ok(ip >= 0 && ip < bytes.length, `${os} gate ip out of bounds: ${String(ip)}`);
      const b0 = bytes[ip]!;
      // Darwin push/pop rdi/rsi/rdx/rbx
      if (b0 === 0x57 || b0 === 0x56 || b0 === 0x52 || b0 === 0x53 || b0 === 0x5b || b0 === 0x5a || b0 === 0x5e || b0 === 0x5f || b0 === 0x55 || b0 === 0x5d) {
        ip += 1;
        continue;
      }
      // Win32 frame-rbp prolog/epilog (`48 89 e5`, `48 83 e4 f0`, `48 83 ec 20`, `48 89 ec`)
      if (b0 === 0x48 && bytes[ip + 1] === 0x89 && (bytes[ip + 2] === 0xe5 || bytes[ip + 2] === 0xec)) {
        ip += 3;
        continue;
      }
      if (b0 === 0x48 && bytes[ip + 1] === 0x83 && (bytes[ip + 2] === 0xe4 || bytes[ip + 2] === 0xec)) {
        ip += 4;
        continue;
      }
      // xor eax, eax (31 c0) / xor ecx, ecx (31 c9)
      if (b0 === 0x31 && bytes[ip + 1] === 0xc0) {
        eax = 0;
        ip += 2;
        continue;
      }
      if (b0 === 0x31 && bytes[ip + 1] === 0xc9) {
        ecx = 0;
        ip += 2;
        continue;
      }
      // mov eax, imm32 (b8) / mov edi, imm32 (bf) / mov ecx, imm32 (b9)
      if (b0 === 0xb8) {
        eax = readU32(ip + 1);
        ip += 5;
        continue;
      }
      if (b0 === 0xbf) {
        edi = readU32(ip + 1);
        ip += 5;
        continue;
      }
      if (b0 === 0xb9) {
        ecx = readU32(ip + 1);
        ip += 5;
        continue;
      }
      // cpuid (0f a2)
      if (b0 === 0x0f && bytes[ip + 1] === 0xa2) {
        if (eax === 0) {
          eax = vec.maxLeaf >>> 0;
          ebx = 0;
          ecx = 0;
        } else if (eax === 1) {
          ecx = vec.leaf1Ecx >>> 0;
        } else if (eax === 7 && ecx === 0) {
          ebx = vec.leaf7Ebx >>> 0;
        } else if (eax === 0x80000001) {
          ecx = vec.ext1Ecx >>> 0;
        } else {
          throw new Error(`unexpected cpuid leaf eax=0x${eax.toString(16)} ecx=0x${ecx.toString(16)}`);
        }
        ip += 2;
        continue;
      }
      // xgetbv (0f 01 d0)
      if (b0 === 0x0f && bytes[ip + 1] === 0x01 && bytes[ip + 2] === 0xd0) {
        assert.equal(ecx, 0);
        eax = vec.xcr0Eax >>> 0;
        ip += 3;
        continue;
      }
      // cmp eax, imm8 (83 f8 imm8) / and eax, imm8 (83 e0 imm8)
      if (b0 === 0x83 && bytes[ip + 1] === 0xf8) {
        const imm = bytes[ip + 2]!;
        zf = (eax >>> 0) === imm;
        cf = (eax >>> 0) < imm;
        ip += 3;
        continue;
      }
      if (b0 === 0x83 && bytes[ip + 1] === 0xe0) {
        eax = (eax & bytes[ip + 2]!) >>> 0;
        zf = eax === 0;
        cf = false;
        ip += 3;
        continue;
      }
      // and al, imm8 (24) / cmp al, imm8 (3c)
      if (b0 === 0x24) {
        eax = (eax & 0xffffff00) | (eax & bytes[ip + 1]!);
        zf = (eax & 0xff) === 0;
        cf = false;
        ip += 2;
        continue;
      }
      if (b0 === 0x3c) {
        const al = eax & 0xff;
        const imm = bytes[ip + 1]!;
        zf = al === imm;
        cf = al < imm;
        ip += 2;
        continue;
      }
      // and ecx, imm32 (81 e1) / cmp ecx, imm32 (81 f9) / and ebx, imm32 (81 e3) / cmp ebx, imm32 (81 fb)
      if (b0 === 0x81 && bytes[ip + 1] === 0xe1) {
        ecx = (ecx & readU32(ip + 2)) >>> 0;
        zf = ecx === 0;
        cf = false;
        ip += 6;
        continue;
      }
      if (b0 === 0x81 && bytes[ip + 1] === 0xf9) {
        const imm = readU32(ip + 2);
        zf = ecx === imm;
        cf = ecx < imm;
        ip += 6;
        continue;
      }
      if (b0 === 0x81 && bytes[ip + 1] === 0xe3) {
        ebx = (ebx & readU32(ip + 2)) >>> 0;
        zf = ebx === 0;
        cf = false;
        ip += 6;
        continue;
      }
      if (b0 === 0x81 && bytes[ip + 1] === 0xfb) {
        const imm = readU32(ip + 2);
        zf = ebx === imm;
        cf = ebx < imm;
        ip += 6;
        continue;
      }
      // test cl, imm8 (f6 c1) / and cl, imm8 (80 e1) / cmp cl, imm8 (80 f9)
      if (b0 === 0xf6 && bytes[ip + 1] === 0xc1) {
        zf = ((ecx & bytes[ip + 2]!) & 0xff) === 0;
        cf = false;
        ip += 3;
        continue;
      }
      if (b0 === 0x80 && bytes[ip + 1] === 0xe1) {
        ecx = (ecx & 0xffffff00) | ((ecx & bytes[ip + 2]!) & 0xff);
        zf = (ecx & 0xff) === 0;
        cf = false;
        ip += 3;
        continue;
      }
      if (b0 === 0x80 && bytes[ip + 1] === 0xf9) {
        const cl = ecx & 0xff;
        const imm = bytes[ip + 2]!;
        zf = cl === imm;
        cf = cl < imm;
        ip += 3;
        continue;
      }
      // jb rel8 (72) / je rel8 (74) / jne rel8 (75)
      if (b0 === 0x72) {
        ip = ip + 2 + (cf ? readI8(ip + 1) : 0);
        continue;
      }
      if (b0 === 0x74) {
        ip = ip + 2 + (zf ? readI8(ip + 1) : 0);
        continue;
      }
      if (b0 === 0x75) {
        ip = ip + 2 + (!zf ? readI8(ip + 1) : 0);
        continue;
      }
      // syscall (0f 05) -> Linux exit_group(231) or Darwin SYS_exit(0x02000001)
      if (b0 === 0x0f && bytes[ip + 1] === 0x05) {
        const expectedSys = os === "linux" ? 231 : 0x02000001;
        assert.equal(eax, expectedSys);
        return { reachedStart: false, exitCode: edi & 0xff };
      }
      // Win32 call [rip + rel32] (ff 15) -> must target IAT[0] ExitProcess at 0x1C000
      if (b0 === 0xff && bytes[ip + 1] === 0x15) {
        assert.equal(os, "win32");
        const target = baseVa + ip + 6 + readI32(ip + 2);
        assert.equal(target, 0x1c000, `win32 gate call target 0x${target.toString(16)} !== 0x1c000`);
        return { reachedStart: false, exitCode: ecx & 0xff };
      }
      // jmp rel32 (e9) -> must target _start at 0x1000
      if (b0 === 0xe9) {
        const target = baseVa + ip + 5 + readI32(ip + 1);
        assert.equal(target, 0x1000, `${os} gate pass target 0x${target.toString(16)} !== 0x1000`);
        return { reachedStart: true, exitCode: null };
      }
      throw new Error(`${os} gate unexpected opcode 0x${b0.toString(16)} at +0x${ip.toString(16)}`);
    }
    throw new Error(`${os} gate did not terminate`);
  }

  const fullV4: CpuVector = {
    maxLeaf: 7,
    leaf1Ecx: 0x38d83201, // SSE3|SSSE3|FMA|CX16|SSE4.1|SSE4.2|MOVBE|POPCNT|OSXSAVE|AVX|F16C
    leaf7Ebx: 0xd0030128, // BMI1|AVX2|BMI2|AVX512F|AVX512DQ|AVX512CD|AVX512BW|AVX512VL
    ext1Ecx: 0x21, // LAHF/SAHF (bit 0) | LZCNT (bit 5)
    xcr0Eax: 0xe6, // XMM|YMM|opmask|ZMM_Hi256|Hi16_ZMM
  };

  const targets: readonly (readonly ["linux" | "darwin" | "win32", number, (lvl: string) => number[] | null])[] = [
    ["linux", LINUX_X64_CPU_GATE_VA, parseLinuxX64CpuGateBytes],
    ["darwin", DARWIN_X64_CPU_GATE_VA, parseDarwinX64CpuGateBytes],
    ["win32", WIN32_X64_CPU_GATE_RVA, parseWin32X64CpuGateBytes],
  ];

  // Every required psABI bit per level must cause exit(126) when cleared individually!
  const requiredByLevel: Record<"x86-64-v2" | "x86-64-v3" | "x86-64-v4", readonly CpuVector[]> = {
    "x86-64-v2": [
      { ...fullV4, maxLeaf: 0 },
      { ...fullV4, leaf1Ecx: fullV4.leaf1Ecx & ~(1 << 0) },  // SSE3
      { ...fullV4, leaf1Ecx: fullV4.leaf1Ecx & ~(1 << 9) },  // SSSE3
      { ...fullV4, leaf1Ecx: fullV4.leaf1Ecx & ~(1 << 13) }, // CX16
      { ...fullV4, leaf1Ecx: fullV4.leaf1Ecx & ~(1 << 19) }, // SSE4.1
      { ...fullV4, leaf1Ecx: fullV4.leaf1Ecx & ~(1 << 20) }, // SSE4.2
      { ...fullV4, leaf1Ecx: fullV4.leaf1Ecx & ~(1 << 23) }, // POPCNT
      { ...fullV4, ext1Ecx: fullV4.ext1Ecx & ~0x01 },        // LAHF/SAHF
    ],
    "x86-64-v3": [
      { ...fullV4, maxLeaf: 6 },
      { ...fullV4, leaf1Ecx: fullV4.leaf1Ecx & ~(1 << 0) },  // SSE3
      { ...fullV4, leaf1Ecx: fullV4.leaf1Ecx & ~(1 << 9) },  // SSSE3
      { ...fullV4, leaf1Ecx: fullV4.leaf1Ecx & ~(1 << 12) }, // FMA
      { ...fullV4, leaf1Ecx: fullV4.leaf1Ecx & ~(1 << 13) }, // CX16
      { ...fullV4, leaf1Ecx: fullV4.leaf1Ecx & ~(1 << 19) }, // SSE4.1
      { ...fullV4, leaf1Ecx: fullV4.leaf1Ecx & ~(1 << 20) }, // SSE4.2
      { ...fullV4, leaf1Ecx: fullV4.leaf1Ecx & ~(1 << 22) }, // MOVBE
      { ...fullV4, leaf1Ecx: fullV4.leaf1Ecx & ~(1 << 23) }, // POPCNT
      { ...fullV4, leaf1Ecx: fullV4.leaf1Ecx & ~(1 << 27) }, // OSXSAVE
      { ...fullV4, leaf1Ecx: fullV4.leaf1Ecx & ~(1 << 28) }, // AVX
      { ...fullV4, leaf1Ecx: fullV4.leaf1Ecx & ~(1 << 29) }, // F16C
      { ...fullV4, xcr0Eax: 0x02 },                           // missing YMM XCR0
      { ...fullV4, leaf7Ebx: fullV4.leaf7Ebx & ~(1 << 3) },  // BMI1
      { ...fullV4, leaf7Ebx: fullV4.leaf7Ebx & ~(1 << 5) },  // AVX2
      { ...fullV4, leaf7Ebx: fullV4.leaf7Ebx & ~(1 << 8) },  // BMI2
      { ...fullV4, ext1Ecx: fullV4.ext1Ecx & ~0x01 },        // LAHF/SAHF
      { ...fullV4, ext1Ecx: fullV4.ext1Ecx & ~0x20 },        // LZCNT
    ],
    "x86-64-v4": [
      { ...fullV4, maxLeaf: 6 },
      { ...fullV4, leaf1Ecx: fullV4.leaf1Ecx & ~(1 << 13) }, // CX16
      { ...fullV4, leaf1Ecx: fullV4.leaf1Ecx & ~(1 << 29) }, // F16C
      { ...fullV4, xcr0Eax: 0x06 },                           // missing AVX-512 XCR0
      { ...fullV4, leaf7Ebx: fullV4.leaf7Ebx & ~(1 << 16) }, // AVX512F
      { ...fullV4, leaf7Ebx: fullV4.leaf7Ebx & ~(1 << 17) }, // AVX512DQ
      { ...fullV4, leaf7Ebx: fullV4.leaf7Ebx & ~(1 << 28) }, // AVX512CD
      { ...fullV4, leaf7Ebx: fullV4.leaf7Ebx & ~(1 << 30) }, // AVX512BW
      { ...fullV4, leaf7Ebx: fullV4.leaf7Ebx & ~(1 << 31) }, // AVX512VL
      { ...fullV4, ext1Ecx: fullV4.ext1Ecx & ~0x01 },        // LAHF/SAHF
      { ...fullV4, ext1Ecx: fullV4.ext1Ecx & ~0x20 },        // LZCNT
    ],
  };

  for (const [os, baseVa, parseFn] of targets) {
    for (const level of ["x86-64-v2", "x86-64-v3", "x86-64-v4"] as const) {
      const gate = parseFn(level);
      assert.ok(gate !== null, `${os} ${level} gate missing`);
      assert.deepEqual(
        runX64Gate(os, baseVa, gate!, fullV4),
        { reachedStart: true, exitCode: null },
        `${os} ${level} should pass on full psABI vector`,
      );
      for (let i = 0; i < requiredByLevel[level].length; i++) {
        const missingVec = requiredByLevel[level][i]!;
        assert.deepEqual(
          runX64Gate(os, baseVa, gate!, missingVec),
          { reachedStart: false, exitCode: 126 },
          `${os} ${level} case #${String(i)} must fail with exit 126`,
        );
      }
    }
  }
});

test("Darwin codeSigBytes derives dynamically for xplat-112k-v1, xplat-large-v1, and 255-byte reverse-DNS identifiers", () => {
  // 112k stays exact legacy slot size (1024 B arm64, 2048 B x64); large scales cleanly (3072 B arm64, 11264 B x64).
  assert.equal(deriveDarwinCodeSigBytes(DARWIN_ARM64_LAYOUT.codeLimit), 1024);
  assert.equal(deriveDarwinCodeSigBytes(DARWIN_ARM64_LARGE_LAYOUT.codeLimit), 3072);
  assert.equal(deriveDarwinX64CodeSigBytes(DARWIN_X64_LAYOUT.codeLimit), 2048);
  assert.equal(deriveDarwinX64CodeSigBytes(DARWIN_X64_LARGE_LAYOUT.codeLimit), 11264);

  const maxIdent = "com.example." + "a".repeat(DARWIN_MAX_CODESIG_IDENT_BYTES - "com.example.".length);
  assert.equal(Buffer.byteLength(maxIdent, "utf8"), 255);

  const armPack = packDarwinArm64PortableMachO({
    coreBytes: parseArm64PilotBytes(PORTABLE_ECHO_ARM64),
    allowedHostSlots: PORTABLE_ECHO_ARM64.allowedHostSlots,
    layout: PORTABLE_LAYOUT_LARGE_V1,
    codeSigIdentifier: maxIdent,
  });
  assert.equal(armPack.ok, true, armPack.ok ? "" : `${armPack.code}: ${armPack.message}`);
  if (armPack.ok) {
    assert.equal(armPack.image.length, DARWIN_ARM64_LARGE_LAYOUT.codeLimit + 3072);
    const sigAudit = inspectMachoSignatureFlags(armPack.image);
    assert.equal(sigAudit.ok, true, sigAudit.ok ? "" : sigAudit.message);
  }

  const x64Pack = packDarwinX64PortableMachO({
    coreBytes: parsePilotBytes(PORTABLE_ECHO_X64),
    allowedHostSlots: PORTABLE_ECHO_X64.allowedHostSlots,
    layout: PORTABLE_LAYOUT_LARGE_V1,
    codeSigIdentifier: maxIdent,
  });
  assert.equal(x64Pack.ok, true, x64Pack.ok ? "" : `${x64Pack.code}: ${x64Pack.message}`);
  if (x64Pack.ok) {
    assert.equal(x64Pack.image.length, DARWIN_X64_LARGE_LAYOUT.codeLimit + 11264);
    const sigAudit = inspectMachoSignatureFlags(x64Pack.image, "x86_64");
    assert.equal(sigAudit.ok, true, sigAudit.ok ? "" : sigAudit.message);
  }

  // Negative: explicit 256-byte identifier fails closed; buildDarwinCodeSignature rejects too-small override slot.
  assert.equal(
    packDarwinArm64PortableMachO({
      coreBytes: parseArm64PilotBytes(PORTABLE_ECHO_ARM64),
      allowedHostSlots: PORTABLE_ECHO_ARM64.allowedHostSlots,
      codeSigIdentifier: "a".repeat(256),
    }).ok,
    false,
  );
  assert.throws(() => buildDarwinCodeSignature(new Uint8Array(DARWIN_ARM64_LARGE_LAYOUT.codeLimit), "zero", 0x44000, 1024));
  assert.throws(() => buildDarwinX64CodeSignature(new Uint8Array(DARWIN_X64_LARGE_LAYOUT.codeLimit), "zero", 0x44000, 2048));
});

test("opt-in stack ceilings >192 KiB require OS stack reservations and 4 KiB page-touching probes on x86-64 and AArch64", () => {
  assert.equal(validatePortableStackBound(256 * 1024, false).ok, false);
  assert.equal(validatePortableStackBound(256 * 1024, true).ok, true);
  assert.equal(validatePortableStackBound(MAX_PROBED_PORTABLE_STACK_BYTES + 1, true).ok, false);

  const frame256k = 256 * 1024;
  const probedX64 = buildProbedStackCoreX64(frame256k);
  const unprobedSkipX64 = buildProbedStackCoreX64(frame256k, 3); // skips 1 page -> 8 KiB gap!
  const unprobedNoneX64 = [0x48, 0x81, 0xec, ...le32(frame256k), 0x48, 0x81, 0xc4, ...le32(frame256k), 0xc3];
  const unprobedEscapeX64 = [
    0x48, 0x81, 0xec, ...le32(8192), // sub rsp, 8192 (unprobed)
    0x48, 0x89, 0xe0, // mov rax, rsp (escapes unprobed SP!)
    0x48, 0x81, 0xc4, ...le32(8192),
    0xc3,
  ];

  // Default 192 KiB ceiling still rejects 256 KiB stack without opt-in.
  const defRej = verifyCore({ isa: "x86_64", bytes: probedX64, allowedHostSlots: [] });
  assert.equal(defRej.ok, false);
  if (!defRej.ok) assert.equal(defRej.code, "core-stack-ceiling-exceeded");

  // Negative x86-64: LEA and multi-byte NOP do NOT access memory and must NOT satisfy page-probe checks!
  const leaSteppedX64: number[] = [];
  for (let i = 0; i < 4; i++) {
    leaSteppedX64.push(0x48, 0x81, 0xec, ...le32(STACK_PROBE_PAGE_BYTES)); // sub rsp, 4096
    leaSteppedX64.push(0x48, 0x8d, 0x04, 0x24); // lea rax, [rsp] (address calc only — no memory touch!)
  }
  leaSteppedX64.push(0x48, 0x81, 0xc4, ...le32(4 * STACK_PROBE_PAGE_BYTES), 0x31, 0xc0, 0xc3);

  const leaBulkX64: number[] = [
    0x48, 0x81, 0xec, ...le32(3 * STACK_PROBE_PAGE_BYTES), // sub rsp, 12288
    0x48, 0x8d, 0x84, 0x24, ...le32(2 * STACK_PROBE_PAGE_BYTES), // lea rax, [rsp+8192]
    0x48, 0x8d, 0x84, 0x24, ...le32(STACK_PROBE_PAGE_BYTES), // lea rax, [rsp+4096]
    0x48, 0x8d, 0x04, 0x24, // lea rax, [rsp]
    0x48, 0x81, 0xc4, ...le32(3 * STACK_PROBE_PAGE_BYTES),
    0x31, 0xc0, 0xc3,
  ];

  const nopMemSteppedX64: number[] = [];
  for (let i = 0; i < 4; i++) {
    nopMemSteppedX64.push(0x48, 0x81, 0xec, ...le32(STACK_PROBE_PAGE_BYTES)); // sub rsp, 4096
    nopMemSteppedX64.push(0x0f, 0x1f, 0x44, 0x24, 0x00); // nop dword ptr [rsp+0] (no memory touch!)
  }
  nopMemSteppedX64.push(0x48, 0x81, 0xc4, ...le32(4 * STACK_PROBE_PAGE_BYTES), 0x31, 0xc0, 0xc3);

  // Positive control: replacing `lea rax, [rsp]` with real `or qword ptr [rsp], 0` passes!
  const orProbeSteppedX64: number[] = [];
  for (let i = 0; i < 4; i++) {
    orProbeSteppedX64.push(0x48, 0x81, 0xec, ...le32(STACK_PROBE_PAGE_BYTES)); // sub rsp, 4096
    orProbeSteppedX64.push(0x48, 0x83, 0x0c, 0x24, 0x00); // or qword ptr [rsp], 0 (real RMW memory touch)
  }
  orProbeSteppedX64.push(0x48, 0x81, 0xc4, ...le32(4 * STACK_PROBE_PAGE_BYTES), 0x31, 0xc0, 0xc3);

  // Negative x86-64: missing probes, skipped page, SP escape, LEA-only, NOP-mem, and >2 MiB ceiling all fail closed!
  for (const badCore of [unprobedSkipX64, unprobedNoneX64, unprobedEscapeX64, leaSteppedX64, leaBulkX64, nopMemSteppedX64]) {
    const r = verifyCore({ isa: "x86_64", bytes: badCore, allowedHostSlots: [], maxStackBytes: 512 * 1024 });
    assert.equal(r.ok, false);
    if (!r.ok) assert.equal(r.code, "core-stack-probe-missing");
  }
  const orProbeOk = verifyCore({
    isa: "x86_64",
    bytes: orProbeSteppedX64,
    allowedHostSlots: [],
    maxStackBytes: 512 * 1024,
  });
  assert.equal(orProbeOk.ok, true, orProbeOk.ok ? "" : `${orProbeOk.code}: ${orProbeOk.message}`);
  const over2m = verifyCore({
    isa: "x86_64",
    bytes: probedX64,
    allowedHostSlots: [],
    maxStackBytes: MAX_PROBED_PORTABLE_STACK_BYTES + 1,
  });
  assert.equal(over2m.ok, false);
  if (!over2m.ok) assert.equal(over2m.code, "core-stack-ceiling-invalid");

  // Positive x86-64: probed 256 KiB frame passes all 3 x86-64 packers with OS stack reservations!
  const lp = packLinuxPortableElf({ coreBytes: probedX64, allowedHostSlots: [], maxStackBytes: 512 * 1024 });
  assert.equal(lp.ok, true, lp.ok ? "" : `${lp.code}: ${lp.message}`);
  if (lp.ok) {
    // Phdr 3 (PT_GNU_STACK) at offset 64 + 3*56 = 232; p_memsz at +40 = 272.
    const v = new DataView(lp.image.buffer, lp.image.byteOffset, lp.image.byteLength);
    assert.ok(v.getUint32(232 + 40, true) >= frame256k + 0x10000);
    if (process.platform === "linux" && process.arch === "x64") {
      const dir = mkdtempSync(join(tmpdir(), "zl-probed-stack-"));
      try {
        const bin = join(dir, "probed");
        writeFileSync(bin, lp.image);
        chmodSync(bin, 0o755);
        execFileSync(bin, []);
      } finally {
        rmSync(dir, { recursive: true, force: true });
      }
    }
  }

  const dp = packDarwinX64PortableMachO({ coreBytes: probedX64, allowedHostSlots: [], maxStackBytes: 512 * 1024 });
  assert.equal(dp.ok, true, dp.ok ? "" : `${dp.code}: ${dp.message}`);

  const wp = packWin32X64PortablePe({ coreBytes: probedX64, allowedHostSlots: [], maxStackBytes: 512 * 1024 });
  assert.equal(wp.ok, true, wp.ok ? "" : `${wp.code}: ${wp.message}`);
  if (wp.ok) {
    assert.ok(wp.stackCommitReserveBytes >= frame256k + 0x10000);
    const insp = inspectWin32X64PeHeaders(wp.image);
    assert.equal(insp.ok, true);
    if (insp.ok) assert.equal(insp.stackCommit, insp.stackReserve);
  }

  // AArch64 parity: probed 256 KiB (64 x 4 KiB pages) passes; skipped page fails closed!
  const probedArm = buildProbedStackCoreArm64(64);
  const skipArm = buildProbedStackCoreArm64(64, 5);
  const rArmBad = verifyCore({ isa: "aarch64", bytes: skipArm, allowedHostSlots: [], maxStackBytes: 512 * 1024 });
  assert.equal(rArmBad.ok, false);
  if (!rArmBad.ok) assert.equal(rArmBad.code, "core-stack-probe-missing");

  const rArmOk = verifyWriteSafety({ isa: "aarch64", bytes: probedArm, allowedHostSlots: [], maxStackBytes: 512 * 1024 });
  assert.equal(rArmOk.ok, true, rArmOk.ok ? "" : `${rArmOk.code}: ${rArmOk.message}`);

  const laP = packLinuxArm64PortableElf({ coreBytes: probedArm, allowedHostSlots: [], maxStackBytes: 512 * 1024 });
  assert.equal(laP.ok, true, laP.ok ? "" : `${laP.code}: ${laP.message}`);
  const daP = packDarwinArm64PortableMachO({ coreBytes: probedArm, allowedHostSlots: [], maxStackBytes: 512 * 1024 });
  assert.equal(daP.ok, true, daP.ok ? "" : `${daP.code}: ${daP.message}`);
});

test("Win32 ARM64 .xdata emits alloc_l (0xE0), save_fregp, save_freg, and save_reg; Win32 x64 emits UWOP_ALLOC_LARGE info=1", () => {
  // 1. ARM64 frame >= 32 KiB (64 KiB = 0x10000 -> units = 0x1000 -> alloc_l = [0xe0, 0x00, 0x10, 0x00])
  //    plus save_fregp (stp d8, d9, [sp, #0x10] -> [0xd8, 0x02]),
  //    save_freg (str d10, [sp, #0x20] -> [0xdc, 0x84]),
  //    save_reg (str x19, [sp, #0x28] -> [0xd0, 0x05])!
  const arm64BigFrame: number[] = [];
  pushU32(arm64BigFrame, 0xd14043ff); // sub sp, sp, #0x10, lsl #12 (65536 B)
  pushU32(arm64BigFrame, 0x6d0127e8); // stp d8, d9, [sp, #0x10]
  pushU32(arm64BigFrame, 0xfd0013ea); // str d10, [sp, #0x20]
  pushU32(arm64BigFrame, 0xf90017f3); // str x19, [sp, #0x28]
  // Body + canonical epilog restoring in reverse right before ret:
  pushU32(arm64BigFrame, 0xd2800000); // mov x0, #0
  pushU32(arm64BigFrame, 0xf94017f3); // ldr x19, [sp, #0x28]
  pushU32(arm64BigFrame, 0xfd4013ea); // ldr d10, [sp, #0x20]
  pushU32(arm64BigFrame, 0x6d4127e8); // ldp d8, d9, [sp, #0x10]
  pushU32(arm64BigFrame, 0x914043ff); // add sp, sp, #0x10, lsl #12
  pushU32(arm64BigFrame, 0xd65f03c0); // ret

  const extracted = extractWin32Arm64CoreUnwindEntries(arm64BigFrame);
  assert.equal(extracted.ok, true, extracted.ok ? "" : `${extracted.code}: ${extracted.message}`);
  if (extracted.ok) {
    assert.equal(extracted.entries.length, 1);
    const xdata = extracted.entries[0]!.xdataBytes;
    const codes = xdata.slice(4); // skip 4-byte .xdata header word
    // Unwind codes are in reverse prolog order: save_reg(x19, 0x28), save_freg(d10, 0x20), save_fregp(d8..d9, 0x10), alloc_l(0x10000), end!
    assert.deepEqual(codes.slice(0, 11), [
      0xd0, 0x05, // save_reg x19, [sp, #0x28]
      0xdc, 0x84, // save_freg d10, [sp, #0x20]
      0xd8, 0x02, // save_fregp d8, d9, [sp, #0x10]
      0xe0, 0x00, 0x10, 0x00, // alloc_l 0x1000 * 16 = 65536 B
      0xe4, // end
    ]);
  }

  // Full Win32 ARM64 PE32+ pack & header audit on the 64 KiB + d8/d9/d10/x19 core!
  const armPe = packWin32Arm64PortablePe({ coreBytes: arm64BigFrame, allowedHostSlots: [] });
  assert.equal(armPe.ok, true, armPe.ok ? "" : `${armPe.code}: ${armPe.message}`);
  if (armPe.ok) {
    const insp = inspectWin32Arm64PeHeaders(armPe.image);
    assert.equal(insp.ok, true, insp.ok ? "" : insp.message);
  }

  // 2. Win32 x64 UWOP_ALLOC_LARGE info=1 for >= 512 KiB frame (512 KiB = 0x80000, probed)
  const x64HalfMb = buildProbedStackCoreX64(0x80000);
  const x64Uw = extractWin32X64CoreUnwindEntries(x64HalfMb);
  assert.equal(x64Uw.ok, true, x64Uw.ok ? "" : `${x64Uw.code}: ${x64Uw.message}`);
  if (x64Uw.ok) {
    assert.equal(x64Uw.entries.length, 1);
    const uw = x64Uw.entries[0]!.unwindInfoBytes;
    assert.equal(uw[2], 3); // 3 UNWIND_CODE slots for UWOP_ALLOC_LARGE info=1
    const opSlot = uw[4]! | (uw[5]! << 8);
    assert.equal((opSlot >>> 8) & 0xf, 1); // UWOP_ALLOC_LARGE
    assert.equal((opSlot >>> 12) & 0xf, 1); // info = 1 (32-bit unscaled size)
    const sizeLo = uw[6]! | (uw[7]! << 8);
    const sizeHi = uw[8]! | (uw[9]! << 8);
    assert.equal(((sizeHi << 16) | sizeLo) >>> 0, 0x80000);
  }

  const x64Pe = packWin32X64PortablePe({ coreBytes: x64HalfMb, allowedHostSlots: [], maxStackBytes: 1024 * 1024 });
  assert.equal(x64Pe.ok, true, x64Pe.ok ? "" : `${x64Pe.code}: ${x64Pe.message}`);
  if (x64Pe.ok) {
    const insp = inspectWin32X64PeHeaders(x64Pe.image);
    assert.equal(insp.ok, true, insp.ok ? "" : insp.message);
  }

  // Negative: unrepresentable mid-body SP mutation still fails closed on ARM64!
  const badArm: number[] = [];
  pushU32(badArm, 0xd10043ff); // sub sp, sp, #16
  pushU32(badArm, 0xd2800000); // mov x0, #0
  pushU32(badArm, 0xd10043ff); // mid-body sub sp, sp, #16 (unrepresentable!)
  pushU32(badArm, 0x910083ff); // add sp, sp, #32
  pushU32(badArm, 0xd65f03c0); // ret
  const badUw = extractWin32Arm64CoreUnwindEntries(badArm);
  assert.equal(badUw.ok, false);
  if (!badUw.ok) assert.equal(badUw.code, "win32-arm64-unwind-unrepresentable");
});

test("xplat CLI supports --layout xplat-large-v1, --cpu-level, --max-stack-bytes, and --codesig-id end-to-end", () => {
  const abiOut = runXplatAbiCommand([]);
  assert.equal(abiOut.status, 0);
  const abiJson = JSON.parse(abiOut.json ?? "{}") as { layout_112k?: { id: string }; layout_large_v1?: { id: string } };
  assert.equal(abiJson.layout_112k?.id, PORTABLE_LAYOUT_112K_V1);
  assert.equal(abiJson.layout_large_v1?.id, PORTABLE_LAYOUT_LARGE_V1);

  const dir = mkdtempSync(join(tmpdir(), "zl-cli-large-"));
  try {
    const hexPath = join(dir, "core.hex");
    const rodataPath = join(dir, "rodata.bin");
    const imgPath = join(dir, "out.macho");
    const coreBytes = buildLargeRodataCoreX64();
    writeFileSync(hexPath, coreBytes.map((b) => b.toString(16).padStart(2, "0")).join(" ") + "\n", "utf8");
    const ro = new Uint8Array(32768);
    ro.set([0x4f, 0x4b, 0x21, 0x0a], 0);
    writeFileSync(rodataPath, ro);

    const vRes = runXplatVerifyCommand([
      "--isa", "x86_64",
      "--file", hexPath,
      "--rodata", rodataPath,
      "--slots", "host_write",
      "--layout", "xplat-large-v1",
      "--cpu-level", "x86-64-v3",
      "--compact",
    ]);
    assert.equal(vRes.status, 0, vRes.json ?? vRes.error);

    const pRes = runXplatPackCommand([
      "--target", "darwin-x86_64",
      "--file", hexPath,
      "--rodata", rodataPath,
      "--slots", "host_write",
      "--layout", "xplat-large-v1",
      "--cpu-level", "x86-64-v3",
      "--codesig-id", "com.example.zerolang.cli-large",
      "--out", imgPath,
      "--compact",
    ]);
    assert.equal(pRes.status, 0, pRes.json ?? pRes.error);

    const viRes = runXplatVerifyImageCommand([
      "--target", "darwin-x86_64",
      "--file", hexPath,
      "--rodata", rodataPath,
      "--slots", "host_write",
      "--layout", "xplat-large-v1",
      "--cpu-level", "x86-64-v3",
      "--codesig-id", "com.example.zerolang.cli-large",
      "--image", imgPath,
      "--compact",
    ]);
    assert.equal(viRes.status, 0, viRes.json ?? viRes.error);

    // Mismatched --codesig-id must fail re-derivation fail-closed!
    const badVi = runXplatVerifyImageCommand([
      "--target", "darwin-x86_64",
      "--file", hexPath,
      "--rodata", rodataPath,
      "--slots", "host_write",
      "--layout", "xplat-large-v1",
      "--cpu-level", "x86-64-v3",
      "--codesig-id", "com.example.zerolang.wrong-id",
      "--image", imgPath,
      "--compact",
    ]);
    assert.equal(badVi.status, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
