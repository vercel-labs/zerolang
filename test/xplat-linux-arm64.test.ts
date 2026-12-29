/**
 * Linux AArch64 (`linux-aarch64`) 112 KiB PIE ELF64 portable shim, ABI-seam verifier,
 * minimal Linux AArch64 syscall allowlist, packer/re-derivation verifier, and CLI tests.
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { decodeArm64Leaf } from "../src/verify/decode-arm64.ts";
import {
  HOST_ACTIVE_SLOT_COUNT,
  LINUX_ARM64_CORE_VA,
  LINUX_ARM64_FILE_BYTES,
  LINUX_ARM64_MAX_THUNK_BYTES,
  LINUX_ARM64_MAX_TOTAL_SHIM_BYTES,
  LINUX_ARM64_RODATA_VA,
  LINUX_ARM64_SHIM_CHUNKS,
  LINUX_ARM64_SLOT_SYSCALLS,
  LINUX_ARM64_SYSCALL_NAMES,
  PORTABLE_CAT_ARM64,
  PORTABLE_ECHO_ARM64,
  deriveLinuxArm64PortableSyscallAllowlist,
  linuxArm64SlotThunkVa,
  measureLinuxArm64ShimStats,
  packDarwinArm64PortableMachO,
  packLinuxArm64PortableElf,
  packWin32Arm64PortablePe,
  parseArm64PilotBytes,
  parseLinuxArm64ShimChunkBytes,
  resolveXplatCapabilityPolicy,
  runXplatPackCommand,
  runXplatRunCommand,
  runXplatVerifyImageCommand,
  verifyLinuxArm64AbiSeam,
  verifyLinuxArm64PortableElf,
  type LinuxArm64ShimChunk,
} from "../src/xplat/index.ts";

test("Linux AArch64 audited host shim obeys hard byte ceilings (<=128 B/thunk, <=3072 B total), covers all 33 slots, and decodes cleanly", () => {
  const stats = measureLinuxArm64ShimStats();
  assert.equal(stats.withinCeilings, true);
  assert.ok(stats.maxThunkBytes <= LINUX_ARM64_MAX_THUNK_BYTES);
  assert.ok(stats.totalAuditedBytes <= LINUX_ARM64_MAX_TOTAL_SHIM_BYTES);
  assert.equal(stats.chunkCount, 45);

  for (let slot = 0; slot < HOST_ACTIVE_SLOT_COUNT; slot++) {
    const va = linuxArm64SlotThunkVa(slot);
    assert.ok(va !== null, `missing linux-aarch64 thunk for slot ${String(slot)}`);
    assert.ok(va >= 0x1000 && va < 0x2000);
  }

  for (const chunk of LINUX_ARM64_SHIM_CHUNKS) {
    const bytes = parseLinuxArm64ShimChunkBytes(chunk);
    const dec = decodeArm64Leaf(bytes);
    assert.equal(dec.ok, true, `chunk '${chunk.name}' failed decodeArm64Leaf`);
  }
});

test("verifyLinuxArm64AbiSeam proves all 45 Linux AArch64 shim chunks and derives minimal AArch64 syscalls", () => {
  const res = verifyLinuxArm64AbiSeam();
  assert.equal(res.ok, true, res.ok ? "" : `${res.code}: ${res.message}`);
  if (!res.ok) return;
  assert.equal(res.chunks.length, 45);
  assert.ok(res.totalBytes <= LINUX_ARM64_MAX_TOTAL_SHIM_BYTES);
  assert.ok(res.maxChunkBytes <= LINUX_ARM64_MAX_THUNK_BYTES);
  assert.equal(res.allSyscalls.length, LINUX_ARM64_SYSCALL_NAMES.size);
  assert.equal(LINUX_ARM64_SLOT_SYSCALLS.length, HOST_ACTIVE_SLOT_COUNT);

  const catAllow = deriveLinuxArm64PortableSyscallAllowlist(["host_exit", "host_read", "host_write"]);
  assert.equal(catAllow.ok, true);
  if (!catAllow.ok) return;
  assert.deepEqual(catAllow.names, ["read", "write", "exit_group", "rt_sigaction", "mprotect"]);

  const fsAllow = deriveLinuxArm64PortableSyscallAllowlist([
    "host_exit", "host_mkdir", "host_unlink", "host_rename", "host_link", "host_chmod",
  ]);
  assert.equal(fsAllow.ok, true);
  if (!fsAllow.ok) return;
  assert.ok(fsAllow.names.includes("mkdirat"));
  assert.ok(fsAllow.names.includes("unlinkat"));
  assert.ok(fsAllow.names.includes("renameat"));
  assert.ok(fsAllow.names.includes("linkat"));
  assert.ok(fsAllow.names.includes("symlinkat"));
  assert.ok(fsAllow.names.includes("fchmodat"));

  const netAllow = deriveLinuxArm64PortableSyscallAllowlist([
    "host_exit", "host_poll_create", "host_poll_ctl", "host_poll_wait",
  ]);
  assert.equal(netAllow.ok, true);
  if (!netAllow.ok) return;
  assert.ok(netAllow.names.includes("epoll_create1"));
  assert.ok(netAllow.names.includes("epoll_ctl"));
  assert.ok(netAllow.names.includes("epoll_pwait"));

  // Capability policy enforces grants and resolves linux-aarch64 syscalls fail-closed.
  const polCore = resolveXplatCapabilityPolicy({
    target: "linux-aarch64",
    allowedHostSlots: ["host_exit", "host_read", "host_write"],
    enforceGrants: true,
  });
  assert.equal(polCore.ok, true, polCore.ok ? "" : polCore.message);
  if (polCore.ok) {
    assert.deepEqual(polCore.linuxSyscalls, ["read", "write", "exit_group", "rt_sigaction", "mprotect"]);
  }
  const polNetDenied = resolveXplatCapabilityPolicy({
    target: "linux-aarch64",
    allowedHostSlots: ["host_exit", "host_tcp_listen"],
    enforceGrants: true,
  });
  assert.equal(polNetDenied.ok, false);
  if (!polNetDenied.ok) {
    assert.equal(polNetDenied.code, "xplat-grant-required");
  }
});

test("verifyLinuxArm64AbiSeam fails closed on all 7 adversarial AArch64 ABI-seam violations", () => {
  const base = LINUX_ARM64_SHIM_CHUNKS;

  // 1. Unbalanced stack at `ret`: sub sp, sp, #16; ret
  const badStack: LinuxArm64ShimChunk[] = [
    ...base.slice(0, -1),
    { name: "bad_stack", va: 0x1fc0, slotIndex: -1, hex: "ff 43 00 d1  c0 03 5f d6" },
  ];
  const r1 = verifyLinuxArm64AbiSeam(badStack);
  assert.equal(r1.ok, false);
  if (!r1.ok) assert.equal(r1.code, "abi-seam-unbalanced-stack");

  // 2. Callee-saved clobber: mov x19, #1; ret
  const badCallee: LinuxArm64ShimChunk[] = [
    ...base.slice(0, -1),
    { name: "bad_callee", va: 0x1fc0, slotIndex: -1, hex: "33 00 80 d2  c0 03 5f d6" },
  ];
  const r2 = verifyLinuxArm64AbiSeam(badCallee);
  assert.equal(r2.ok, false);
  if (!r2.ok) assert.equal(r2.code, "abi-seam-callee-clobber");

  // 3. Dynamic/unknown syscall in x8: mov x8, x0; svc #0; ret
  const badSys: LinuxArm64ShimChunk[] = [
    ...base.slice(0, -1),
    { name: "bad_sys", va: 0x1fc0, slotIndex: -1, hex: "e8 03 00 aa  01 00 00 d4  c0 03 5f d6" },
  ];
  const r3 = verifyLinuxArm64AbiSeam(badSys);
  assert.equal(r3.ok, false);
  if (!r3.ok) assert.equal(r3.code, "abi-seam-unknown-syscall");

  // 4. Non-zero svc immediate (#0x80 instead of Linux #0): mov x8, #63; svc #0x80; ret
  const badSvcImm: LinuxArm64ShimChunk[] = [
    ...base.slice(0, -1),
    { name: "bad_svc_imm", va: 0x1fc0, slotIndex: -1, hex: "e8 07 80 d2  01 10 00 d4  c0 03 5f d6" },
  ];
  const r4 = verifyLinuxArm64AbiSeam(badSvcImm);
  assert.equal(r4.ok, false);
  if (!r4.ok) assert.equal(r4.code, "abi-seam-unknown-syscall");

  // 5. Unknown jump target: b +0x200
  const badJump: LinuxArm64ShimChunk[] = [
    ...base.slice(0, -1),
    { name: "bad_jump", va: 0x1fc0, slotIndex: -1, hex: "80 00 00 14" },
  ];
  const r5 = verifyLinuxArm64AbiSeam(badJump);
  assert.equal(r5.ok, false);
  if (!r5.ok) assert.equal(r5.code, "abi-seam-unknown-call");

  // 6. Fallthrough past chunk end: mov x0, #0 (no ret/b/exit)
  const badFall: LinuxArm64ShimChunk[] = [
    ...base.slice(0, -1),
    { name: "bad_fall", va: 0x1fc0, slotIndex: -1, hex: "00 00 80 d2" },
  ];
  const r6 = verifyLinuxArm64AbiSeam(badFall);
  assert.equal(r6.ok, false);
  if (!r6.ok) assert.equal(r6.code, "abi-seam-fallthrough");

  // 7. Overlapping VA range
  const badOverlap: LinuxArm64ShimChunk[] = [
    ...base,
    { name: "bad_overlap", va: 0x1004, slotIndex: -1, hex: "c0 03 5f d6" },
  ];
  const r7 = verifyLinuxArm64AbiSeam(badOverlap);
  assert.equal(r7.ok, false);
  if (!r7.ok) assert.equal(r7.code, "abi-seam-va-overlap");
});

test("packLinuxArm64PortableElf enforces write safety, emits 112 KiB EM_AARCH64 PIE ELF64 with cross-OS identical core_sha256, and catches 1-byte tamper", () => {
  const catBytes = parseArm64PilotBytes(PORTABLE_CAT_ARM64);
  const echoBytes = parseArm64PilotBytes(PORTABLE_ECHO_ARM64);
  const catSlots = ["host_exit", "host_read", "host_write"];

  const linuxPack = packLinuxArm64PortableElf({ coreBytes: catBytes, allowedHostSlots: catSlots });
  assert.equal(linuxPack.ok, true, linuxPack.ok ? "" : linuxPack.message);
  if (!linuxPack.ok) return;
  assert.equal(linuxPack.image.length, LINUX_ARM64_FILE_BYTES);
  // ELF64 magic + ET_DYN(3) + EM_AARCH64(0xB7)
  assert.equal(linuxPack.image[0], 0x7f);
  assert.equal(linuxPack.image[1], 0x45);
  assert.equal(linuxPack.image[16], 3);
  assert.equal(linuxPack.image[18], 0xb7);
  assert.equal(linuxPack.receipt.target, "linux-aarch64");
  assert.equal(linuxPack.receipt.isa, "aarch64");

  // Exact byte-for-byte core_sha256 & rodata_sha256 identity across all 3 ARM64 OSes!
  const darwinPack = packDarwinArm64PortableMachO({ coreBytes: catBytes, allowedHostSlots: catSlots });
  const winPack = packWin32Arm64PortablePe({ coreBytes: catBytes, allowedHostSlots: catSlots });
  assert.equal(darwinPack.ok, true);
  assert.equal(winPack.ok, true);
  if (darwinPack.ok && winPack.ok) {
    assert.equal(linuxPack.receipt.core_sha256, darwinPack.receipt.core_sha256);
    assert.equal(linuxPack.receipt.core_sha256, winPack.receipt.core_sha256);
    assert.equal(linuxPack.receipt.rodata_sha256, darwinPack.receipt.rodata_sha256);
    assert.equal(linuxPack.receipt.rodata_sha256, winPack.receipt.rodata_sha256);
  }

  // Re-derivation passes on untouched image and fails closed on 1-byte tamper in header/shim/core/rodata.
  const okRederive = verifyLinuxArm64PortableElf(linuxPack.image, { coreBytes: catBytes, allowedHostSlots: catSlots });
  assert.equal(okRederive.ok, true);

  for (const tamperOff of [0x12, 0x1000, 0x3ff0, LINUX_ARM64_CORE_VA, LINUX_ARM64_RODATA_VA]) {
    const mutated = Uint8Array.from(linuxPack.image);
    mutated[tamperOff] = (mutated[tamperOff]! ^ 0x01) & 0xff;
    const badRederive = verifyLinuxArm64PortableElf(mutated, { coreBytes: catBytes, allowedHostSlots: catSlots });
    assert.equal(badRederive.ok, false);
    if (!badRederive.ok) {
      assert.equal(badRederive.code, "elf-rederivation-mismatch");
      assert.equal(badRederive.offset, tamperOff);
    }
  }

  // Negative packer controls: raw svc #0, unaligned length, non-byte element, unsupported cpuLevel.
  const badSvc = packLinuxArm64PortableElf({ coreBytes: [0x01, 0x00, 0x00, 0xd4], allowedHostSlots: ["host_exit"] });
  assert.equal(badSvc.ok, false);

  const badAlign = packLinuxArm64PortableElf({ coreBytes: [0x00, 0x00, 0x20], allowedHostSlots: ["host_exit"] });
  assert.equal(badAlign.ok, false);
  if (!badAlign.ok) assert.equal(badAlign.code, "core-unaligned");

  const badByte = packLinuxArm64PortableElf({ coreBytes: [0, 0, 0, 256], allowedHostSlots: ["host_exit"] });
  assert.equal(badByte.ok, false);
  if (!badByte.ok) assert.equal(badByte.code, "core-invalid-byte");

  const badCpu = packLinuxArm64PortableElf({ coreBytes: echoBytes, allowedHostSlots: ["host_exit", "host_write"], cpuLevel: "armv9-a" });
  assert.equal(badCpu.ok, false);
  if (!badCpu.ok) assert.equal(badCpu.code, "pack-cpu-level-unsupported");
});

test("xplat-pack, xplat-verify-image, and xplat-run (--mode emu) support linux-aarch64 end-to-end", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-linux-arm64-cli-"));
  try {
    const corePath = join(dir, "cat.hex");
    const outPath = join(dir, "cat-arm64.elf");
    const receiptPath = join(dir, "cat-arm64.receipt.json");
    writeFileSync(corePath, PORTABLE_CAT_ARM64.hex, "utf8");

    const packRes = runXplatPackCommand([
      "--target", "linux-aarch64",
      "--file", corePath,
      "--out", outPath,
      "--slots", "host_exit,host_read,host_write",
      "--receipt", receiptPath,
      "--compact",
    ]);
    assert.equal(packRes.status, 0, packRes.json ?? packRes.text ?? "");
    const packJson = JSON.parse(packRes.json ?? "{}") as { ok?: boolean; target?: string; bytes?: number };
    assert.equal(packJson.ok, true);
    assert.equal(packJson.target, "linux-aarch64");
    assert.equal(packJson.bytes, LINUX_ARM64_FILE_BYTES);

    const verifyRes = runXplatVerifyImageCommand([
      "--target", "linux-aarch64",
      "--file", corePath,
      "--image", outPath,
      "--slots", "host_exit,host_read,host_write",
      "--compact",
    ]);
    assert.equal(verifyRes.status, 0, verifyRes.json ?? verifyRes.text ?? "");

    // 1-byte tamper fails xplat-verify-image closed
    const img = Uint8Array.from(readFileSync(outPath));
    img[0x1004] = (img[0x1004]! ^ 0xff) & 0xff;
    writeFileSync(outPath, img);
    const badVerify = runXplatVerifyImageCommand([
      "--target", "linux-aarch64",
      "--file", corePath,
      "--image", outPath,
      "--slots", "host_exit,host_read,host_write",
      "--compact",
    ]);
    assert.equal(badVerify.status, 1);

    // xplat-run --target linux-aarch64 --mode emu runs on any host OS!
    const runRes = runXplatRunCommand([
      "--target", "linux-aarch64",
      "--file", corePath,
      "--mode", "emu",
      "--slots", "host_exit,host_read,host_write",
      "--stdin", "linux-arm64-emu-ok\n",
      "--compact",
    ]);
    assert.equal(runRes.status, 0, runRes.json ?? runRes.text ?? "");
    const runJson = JSON.parse(runRes.json ?? "{}") as { ok?: boolean; outcome?: string; exit?: number; stdout?: string };
    assert.equal(runJson.ok, true);
    assert.equal(runJson.outcome, "exited");
    assert.equal(runJson.exit, 0);
    assert.equal(runJson.stdout, "linux-arm64-emu-ok\n");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
