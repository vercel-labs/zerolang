/**
 * Darwin x86-64 (`darwin-x86_64`) 112 KiB Mach-O portable shim, ABI-seam verifier,
 * pure-TS ad-hoc `LC_CODE_SIGNATURE` (`CS_ADHOC | CS_RUNTIME`), packer/re-derivation verifier,
 * and CLI tests.
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { resolve } from "node:path";
import test from "node:test";

import { decodeLeaf } from "../src/verify/decode-x64.ts";
import {
  DARWIN_X64_LAYOUT,
  DARWIN_X64_MAX_THUNK_BYTES,
  DARWIN_X64_MAX_TOTAL_SHIM_BYTES,
  DARWIN_X64_SHIM_CHUNKS,
  HOST_ACTIVE_SLOT_COUNT,
  PORTABLE_CAT_X64,
  PORTABLE_ECHO_X64,
  darwinX64SlotThunkVa,
  hostExecutionCapability,
  inspectMachoSignatureFlags,
  measureDarwinX64ShimStats,
  packDarwinX64PortableMachO,
  packLinuxPortableElf,
  packWin32X64PortablePe,
  parseDarwinX64ShimChunkBytes,
  parsePilotBytes,
  resolveDarwinGuestExecHelper,
  runDarwinX64PortableNative,
  runXplatPackCommand,
  runXplatVerifyImageCommand,
  verifyDarwinX64AbiSeam,
  verifyDarwinX64MachORederivation,
  type DarwinX64ShimChunk,
} from "../src/xplat/index.ts";

test("Darwin x86-64 audited host shim obeys hard byte ceilings (<=128 B/thunk, <=3584 B total), covers all 33 slots, and decodes cleanly", () => {
  const stats = measureDarwinX64ShimStats();
  assert.equal(stats.withinCeilings, true);
  assert.ok(stats.maxThunkBytes <= DARWIN_X64_MAX_THUNK_BYTES);
  assert.ok(stats.totalAuditedBytes <= DARWIN_X64_MAX_TOTAL_SHIM_BYTES);
  assert.equal(stats.chunkCount, 52);

  for (let slot = 0; slot < HOST_ACTIVE_SLOT_COUNT; slot++) {
    const va = darwinX64SlotThunkVa(slot);
    assert.ok(va !== null, `missing darwin-x86_64 thunk for slot ${String(slot)}`);
    assert.ok(va >= 0x1000 && va < 0x2000);
  }

  for (const chunk of DARWIN_X64_SHIM_CHUNKS) {
    const bytes = parseDarwinX64ShimChunkBytes(chunk);
    const dec = decodeLeaf(bytes);
    assert.equal(dec.ok, true, `chunk '${chunk.name}' failed decodeLeaf`);
  }
});

test("verifyDarwinX64AbiSeam proves all 52 Darwin x86-64 shim chunks and all 36 BSD/Mach syscalls", () => {
  const res = verifyDarwinX64AbiSeam();
  assert.equal(res.ok, true, res.ok ? "" : `${res.code}: ${res.message}`);
  if (!res.ok) return;
  assert.equal(res.chunks.length, 52);
  assert.ok(res.totalBytes <= DARWIN_X64_MAX_TOTAL_SHIM_BYTES);
  assert.ok(res.maxChunkBytes <= DARWIN_X64_MAX_THUNK_BYTES);
  assert.equal(res.allSyscalls.length, 36);
  // Confirm both BSD class (0x02000000|1 = SYS_exit) and Mach trap class (0x01000000|3 = mach_absolute_time_trap).
  assert.ok(res.allSyscalls.includes(0x02000001));
  assert.ok(res.allSyscalls.includes(0x01000003));
  assert.ok(res.allSyscalls.includes(0x01000059));
});

test("verifyDarwinX64AbiSeam fails closed on all 7 adversarial x86-64 ABI-seam violations", () => {
  const base = DARWIN_X64_SHIM_CHUNKS;

  // 1. Unbalanced stack: push rbx; ret
  const badStack: DarwinX64ShimChunk[] = [
    ...base.slice(0, -1),
    { name: "bad_stack", va: 0x1fc0, slotIndex: -1, hex: "53 c3" },
  ];
  const r1 = verifyDarwinX64AbiSeam(badStack);
  assert.equal(r1.ok, false);
  if (!r1.ok) assert.equal(r1.code, "abi-seam-unbalanced-stack");

  // 2. Callee-saved clobber: xor ebx, ebx; ret
  const badCallee: DarwinX64ShimChunk[] = [
    ...base.slice(0, -1),
    { name: "bad_callee", va: 0x1fc0, slotIndex: -1, hex: "31 db c3" },
  ];
  const r2 = verifyDarwinX64AbiSeam(badCallee);
  assert.equal(r2.ok, false);
  if (!r2.ok) assert.equal(r2.code, "abi-seam-callee-clobber");

  // 3. Dynamic/unknown syscall in rax: mov rax, rdi; syscall; ret
  const badDynSys: DarwinX64ShimChunk[] = [
    ...base.slice(0, -1),
    { name: "bad_dyn_sys", va: 0x1fc0, slotIndex: -1, hex: "48 89 f8 0f 05 c3" },
  ];
  const r3 = verifyDarwinX64AbiSeam(badDynSys);
  assert.equal(r3.ok, false);
  if (!r3.ok) assert.equal(r3.code, "abi-seam-unknown-syscall");

  // 4. Unlisted syscall number (missing 0x02000000 BSD class): mov eax, 3; syscall; ret
  const badNumSys: DarwinX64ShimChunk[] = [
    ...base.slice(0, -1),
    { name: "bad_num_sys", va: 0x1fc0, slotIndex: -1, hex: "b8 03 00 00 00 0f 05 c3" },
  ];
  const r4 = verifyDarwinX64AbiSeam(badNumSys);
  assert.equal(r4.ok, false);
  if (!r4.ok) assert.equal(r4.code, "abi-seam-unknown-syscall");

  // 5. Unknown jump target: jmp +0x200
  const badJump: DarwinX64ShimChunk[] = [
    ...base.slice(0, -1),
    { name: "bad_jump", va: 0x1fc0, slotIndex: -1, hex: "e9 00 02 00 00" },
  ];
  const r5 = verifyDarwinX64AbiSeam(badJump);
  assert.equal(r5.ok, false);
  if (!r5.ok) assert.equal(r5.code, "abi-seam-unknown-call");

  // 6. Fallthrough past chunk end: xor eax, eax (no ret/jmp/exit)
  const badFall: DarwinX64ShimChunk[] = [
    ...base.slice(0, -1),
    { name: "bad_fall", va: 0x1fc0, slotIndex: -1, hex: "31 c0" },
  ];
  const r6 = verifyDarwinX64AbiSeam(badFall);
  assert.equal(r6.ok, false);
  if (!r6.ok) assert.equal(r6.code, "abi-seam-fallthrough");

  // 7. Overlapping VA
  const badOverlap: DarwinX64ShimChunk[] = [
    ...base,
    { name: "bad_overlap", va: 0x1004, slotIndex: -1, hex: "c3" },
  ];
  const r7 = verifyDarwinX64AbiSeam(badOverlap);
  assert.equal(r7.ok, false);
  if (!r7.ok) assert.equal(r7.code, "abi-seam-va-overlap");
});

test("packDarwinX64PortableMachO emits signed CPU_TYPE_X86_64 Mach-O with cross-OS identical core_sha256, validates identifiers, and catches 1-byte tamper", () => {
  const catBytes = parsePilotBytes(PORTABLE_CAT_X64);
  const echoBytes = parsePilotBytes(PORTABLE_ECHO_X64);
  const catSlots = ["host_exit", "host_read", "host_write"];

  const darwinPack = packDarwinX64PortableMachO({ coreBytes: catBytes, allowedHostSlots: catSlots });
  assert.equal(darwinPack.ok, true, darwinPack.ok ? "" : darwinPack.message);
  if (!darwinPack.ok) return;
  assert.equal(darwinPack.image.length, DARWIN_X64_LAYOUT.totalFileBytes);
  assert.equal(darwinPack.receipt.target, "darwin-x86_64");
  assert.equal(darwinPack.receipt.isa, "x86_64");

  // Pure-TS LC_CODE_SIGNATURE inspection enforces CPU_TYPE_X86_64 + CS_ADHOC | CS_RUNTIME
  const sigX64 = inspectMachoSignatureFlags(darwinPack.image, "x86_64");
  assert.equal(sigX64.ok, true, sigX64.ok ? "" : sigX64.message);
  const sigWrongIsa = inspectMachoSignatureFlags(darwinPack.image, "arm64");
  assert.equal(sigWrongIsa.ok, false);

  // Exact byte-for-byte core_sha256 & rodata_sha256 identity across all 3 x86-64 OSes!
  const linuxPack = packLinuxPortableElf({ coreBytes: catBytes, allowedHostSlots: catSlots });
  const winPack = packWin32X64PortablePe({ coreBytes: catBytes, allowedHostSlots: catSlots });
  assert.equal(linuxPack.ok, true);
  assert.equal(winPack.ok, true);
  if (linuxPack.ok && winPack.ok) {
    assert.equal(darwinPack.receipt.core_sha256, linuxPack.receipt.core_sha256);
    assert.equal(darwinPack.receipt.core_sha256, winPack.receipt.core_sha256);
    assert.equal(darwinPack.receipt.rodata_sha256, linuxPack.receipt.rodata_sha256);
    assert.equal(darwinPack.receipt.rodata_sha256, winPack.receipt.rodata_sha256);
  }

  // Re-derivation passes on untouched image and catches 1-byte tamper anywhere (including __LINKEDIT sig).
  const okRed = verifyDarwinX64MachORederivation(darwinPack.image, { coreBytes: catBytes, allowedHostSlots: catSlots });
  assert.equal(okRed.ok, true);
  for (const off of [0x10, 0x1000, 0x3ff0, DARWIN_X64_LAYOUT.coreVa, DARWIN_X64_LAYOUT.rodataVa, DARWIN_X64_LAYOUT.codeLimit + 20]) {
    const mutated = Uint8Array.from(darwinPack.image);
    mutated[off] = (mutated[off]! ^ 0x01) & 0xff;
    const badRed = verifyDarwinX64MachORederivation(mutated, { coreBytes: catBytes, allowedHostSlots: catSlots });
    assert.equal(badRed.ok, false);
    if (!badRed.ok) {
      assert.equal(badRed.code, "darwin-rederivation-mismatch");
      assert.equal(badRed.mismatchOffset, off);
    }
  }

  // Identifier hardening: empty, NUL, control, and oversized identifiers fail closed.
  for (const badId of ["", "zero\0bad", "zero\nbad", "a".repeat(1200)]) {
    const r = packDarwinX64PortableMachO({
      coreBytes: echoBytes,
      allowedHostSlots: ["host_exit", "host_write"],
      codeSigIdentifier: badId,
    });
    assert.equal(r.ok, false);
  }

  // Negative controls: raw syscall, non-byte, unsupported cpuLevel, and R2 unverified refusal.
  const badSys = packDarwinX64PortableMachO({ coreBytes: [0x0f, 0x05], allowedHostSlots: ["host_exit"] });
  assert.equal(badSys.ok, false);

  const badByte = packDarwinX64PortableMachO({ coreBytes: [0xc3, 256], allowedHostSlots: ["host_exit"] });
  assert.equal(badByte.ok, false);
  if (!badByte.ok) assert.equal(badByte.code, "darwin-core-invalid-byte");

  const okV3 = packDarwinX64PortableMachO({
    coreBytes: echoBytes,
    allowedHostSlots: ["host_exit", "host_write"],
    cpuLevel: "x86-64-v3",
  });
  assert.equal(okV3.ok, true, okV3.ok ? "" : okV3.message);

  const badCpu = packDarwinX64PortableMachO({
    coreBytes: echoBytes,
    allowedHostSlots: ["host_exit", "host_write"],
    cpuLevel: "x86-64-v9",
  });
  assert.equal(badCpu.ok, false);
  if (!badCpu.ok) assert.equal(badCpu.code, "core-unknown-cpu-level");

  const refusedR2 = runDarwinX64PortableNative({
    coreBytes: catBytes,
    allowedHostSlots: catSlots,
    unverified: true,
  });
  assert.equal(refusedR2.ok, false);
  assert.ok(refusedR2.error?.includes("unverified-native-refused"));
});

test("xplat-pack and xplat-verify-image support darwin-x86_64 end-to-end", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-darwin-x64-cli-"));
  try {
    const corePath = join(dir, "cat.hex");
    const outPath = join(dir, "cat-x64.macho");
    const receiptPath = join(dir, "cat-x64.receipt.json");
    writeFileSync(corePath, PORTABLE_CAT_X64.hex, "utf8");

    const packRes = runXplatPackCommand([
      "--target", "darwin-x86_64",
      "--file", corePath,
      "--out", outPath,
      "--slots", "host_exit,host_read,host_write",
      "--receipt", receiptPath,
      "--compact",
    ]);
    assert.equal(packRes.status, 0, packRes.json ?? packRes.text ?? "");
    const packJson = JSON.parse(packRes.json ?? "{}") as { ok?: boolean; target?: string; bytes?: number };
    assert.equal(packJson.ok, true);
    assert.equal(packJson.target, "darwin-x86_64");
    assert.equal(packJson.bytes, DARWIN_X64_LAYOUT.totalFileBytes);

    const verifyRes = runXplatVerifyImageCommand([
      "--target", "darwin-x86_64",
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
      "--target", "darwin-x86_64",
      "--file", corePath,
      "--image", outPath,
      "--slots", "host_exit,host_read,host_write",
      "--compact",
    ]);
    assert.equal(badVerify.status, 1);

    // Review regression (r5082619707 & r5082619711):
    // 1. Intel macOS host capability matrix enables native darwin-x86_64 while refusing unverified native.
    const cap = hostExecutionCapability("darwin", "x64", "x86_64");
    assert.equal(cap.mode, "native");
    assert.equal(cap.unverifiedMode, "unavailable");
    assert.equal(cap.nativeTarget, "darwin-x86_64");

    // 2. Helper resolution defaults to guest-exec-darwin-arm64 (even on x64 test hosts) and resolves guest-exec-darwin-x64 for x64.
    const fakeBin = join(dir, "zero");
    const arm64Helper = join(dir, "guest-exec-darwin-arm64");
    const x64Helper = join(dir, "guest-exec-darwin-x64");
    writeFileSync(fakeBin, "");
    writeFileSync(arm64Helper, "");
    writeFileSync(x64Helper, "");
    assert.equal(resolveDarwinGuestExecHelper(fakeBin, "file:///nonexistent/a/b.ts"), arm64Helper);
    assert.equal(resolveDarwinGuestExecHelper(fakeBin, "file:///nonexistent/a/b.ts", "x64"), x64Helper);

    // 3. Review regression (r5082681096): host_tcp_listen preserves backlog in r10d (never rcx) across syscall.
    const listenChunk = DARWIN_X64_SHIM_CHUNKS.find((c) => c.name === "host_tcp_listen");
    assert.ok(listenChunk !== undefined);
    const listenDec = decodeLeaf(parseDarwinX64ShimChunkBytes(listenChunk));
    assert.equal(listenDec.ok, true);
    if (listenDec.ok) {
      const sysIdx = listenDec.insns.findIndex((i) => i.opName === "syscall");
      assert.ok(sysIdx > 0);
      assert.equal(
        listenDec.insns.slice(0, sysIdx).some((i) => i.writesRegs.some((r) => r === "rcx" || r === "ecx")),
        false,
        "host_tcp_listen must not store live arguments in rcx/ecx across syscall",
      );
      assert.equal(
        listenDec.insns.slice(0, sysIdx).some((i) => i.writesRegs.some((r) => r === "r10" || r === "r10d")),
        true,
        "host_tcp_listen must preserve backlog in r10d across syscall",
      );
    }

    const helperSrc = readFileSync(resolve(import.meta.dirname, "..", "native", "guest-exec-macos.c"), "utf8");
    assert.ok(helperSrc.includes("#if defined(__x86_64__)"));
    assert.ok(helperSrc.includes("CPU_TYPE_X86_64"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
