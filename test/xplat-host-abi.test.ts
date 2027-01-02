import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { runXplatVerifyCommand } from "../src/xplat/cli-xplat.ts";

import {
  HOST_ABI_SEALED,
  HOST_ABI_SLOTS,
  HOST_ABI_VERSION,
  HOST_ACTIVE_SLOT_COUNT,
  HOST_ERRNO,
  HOST_HANDLE_TABLE_CAPACITY,
  HOST_OPEN_FLAGS,
  HOST_SLOT_STRIDE_BYTES,
  HOST_TABLE_BYTES,
  HOST_TABLE_SLOTS,
  MAX_PORTABLE_STACK_BYTES,
  XPLAT_112K_LAYOUT,
  auditLinuxExamples,
  computeHostAbiSummaryDigest,
  hostSlotByIndex,
  hostSlotByName,
  hostSlotByOffset,
  packLinuxPortableElf,
  packTaggedHandle,
  resolveAllowedHostSlots,
  slotIndexFromOffset,
  slotOffset,
  unpackTaggedHandle,
  verifyCore,
} from "../src/xplat/index.ts";
import { ROOT } from "./harness.ts";

function le32(n: number): number[] {
  return [n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff];
}

/** Encodes x86-64 `call rel32` placed at byte offset `pc` targeting `targetOffset`. */
function x64Call(pc: number, targetOffset: number): number[] {
  const rel = targetOffset - (pc + 5);
  return [0xe8, ...le32(rel)];
}

/** Encodes x86-64 `jmp rel32` placed at byte offset `pc` targeting `targetOffset`. */
function x64Jmp(pc: number, targetOffset: number): number[] {
  const rel = targetOffset - (pc + 5);
  return [0xe9, ...le32(rel)];
}

/** Encodes AArch64 `bl imm26` placed at byte offset `pc` targeting `targetOffset`. */
function arm64Bl(pc: number, targetOffset: number): number[] {
  const deltaWords = (targetOffset - pc) >> 2;
  const word = (0x94000000 | (deltaWords & 0x03ffffff)) >>> 0;
  return le32(word);
}

/** Encodes AArch64 `b imm26` placed at byte offset `pc` targeting `targetOffset`. */
function arm64B(pc: number, targetOffset: number): number[] {
  const deltaWords = (targetOffset - pc) >> 2;
  const word = (0x14000000 | (deltaWords & 0x03ffffff)) >>> 0;
  return le32(word);
}

test("canonical sealed host-abi-v1 table has 33 active slots, 64 reserved slots, pinned flags, and tagged handles", () => {
  assert.equal(HOST_ABI_VERSION, "host-abi-v1");
  assert.equal(HOST_ABI_SEALED, true);
  assert.equal(HOST_TABLE_SLOTS, 64);
  assert.equal(HOST_SLOT_STRIDE_BYTES, 16);
  assert.equal(HOST_TABLE_BYTES, 0x400);
  assert.equal(HOST_ACTIVE_SLOT_COUNT, 33);
  assert.equal(HOST_ABI_SLOTS.length, 33);

  const seenNames = new Set<string>();
  for (let i = 0; i < HOST_ABI_SLOTS.length; i++) {
    const s = HOST_ABI_SLOTS[i]!;
    assert.equal(s.index, i);
    assert.equal(s.offset, -16 * (i + 1));
    assert.equal(slotOffset(i), s.offset);
    assert.equal(slotIndexFromOffset(s.offset), i);
    assert.equal(hostSlotByIndex(i), s);
    assert.equal(hostSlotByName(s.name), s);
    assert.equal(hostSlotByOffset(s.offset), s);
    assert.equal(seenNames.has(s.name), false);
    seenNames.add(s.name);
  }

  assert.equal(hostSlotByName("host_exit")!.noreturn, true);
  assert.equal(hostSlotByName("host_seek")!.index, 25);
  assert.equal(hostSlotByName("host_poll_wait")!.index, 32);
  assert.equal(hostSlotByOffset(slotOffset(33)), null);
  assert.equal(slotIndexFromOffset(slotOffset(33)), 33);
  assert.equal(slotIndexFromOffset(slotOffset(63)), 63);
  assert.equal(slotIndexFromOffset(-0x410), -1);
  assert.equal(slotIndexFromOffset(-0x14), -1);

  // Pinned portable O_* bits and errno signs.
  assert.equal(HOST_OPEN_FLAGS.RDONLY, 0x0001);
  assert.equal(HOST_OPEN_FLAGS.NOFOLLOW, 0x0100);
  assert.equal(HOST_ERRNO.EBADF, -9);
  assert.equal(HOST_ERRNO.EAGAIN, -11);

  // 112 KiB RW layout non-overlap (16 KiB aligned on Apple silicon).
  assert.equal(XPLAT_112K_LAYOUT.contextBytes, 0x4000);
  assert.equal(XPLAT_112K_LAYOUT.shimStateBytes, 0x8000);
  assert.equal(XPLAT_112K_LAYOUT.scratchBytes, 0x10000);
  assert.equal(
    XPLAT_112K_LAYOUT.contextBytes + XPLAT_112K_LAYOUT.shimStateBytes + XPLAT_112K_LAYOUT.scratchBytes,
    XPLAT_112K_LAYOUT.rwTotalBytes,
  );
  assert.equal(XPLAT_112K_LAYOUT.contextOffset % 0x4000, 0);
  assert.equal(XPLAT_112K_LAYOUT.shimStateOffset % 0x4000, 0);
  assert.equal(XPLAT_112K_LAYOUT.scratchOffset % 0x4000, 0);

  // Tagged handle table pack/unpack.
  assert.equal(HOST_HANDLE_TABLE_CAPACITY, 1024);
  assert.deepEqual(unpackTaggedHandle(0), { gen: 0, idx: 0, isStdio: true });
  assert.deepEqual(unpackTaggedHandle(2), { gen: 0, idx: 2, isStdio: true });
  assert.equal(unpackTaggedHandle(3), null); // non-stdio requires gen >= 1
  const h = packTaggedHandle(7, 42);
  assert.deepEqual(unpackTaggedHandle(h), { gen: 7, idx: 42, isStdio: false });
  assert.equal(unpackTaggedHandle(packTaggedHandle(1, 1024)), null);

  // Slot resolution & summary digest determinism.
  const okRes = resolveAllowedHostSlots(["host_write", "host_exit"]);
  assert.equal(okRes.ok, true);
  if (okRes.ok) assert.deepEqual(okRes.canonicalNames, ["host_exit", "host_write"]);
  assert.equal(resolveAllowedHostSlots(["host_bogus"]).ok, false);
  assert.equal(resolveAllowedHostSlots(["host_exit", "host_exit"]).ok, false);

  const d1 = computeHostAbiSummaryDigest();
  const d2 = computeHostAbiSummaryDigest();
  assert.equal(d1, d2);
  assert.match(d1, /^sha256:[0-9a-f]{64}$/);
});

test("verifyCore accepts valid portable x86-64 and AArch64 cores with host calls, internal calls, and preserved callee-saved regs", () => {
  // x86-64 core: push rbx; mov rbx, rdi; call helper; mov rdi, rax; pop rbx; call host_exit;
  // helper: mov rax, rbx; ret
  const mainPart: number[] = [];
  mainPart.push(0x53); // 0: push rbx
  mainPart.push(0x48, 0x89, 0xfb); // 1: mov rbx, rdi
  const callHelperPc = mainPart.length; // 4
  const helperOffset = 4 + 5 + 3 + 1 + 5; // 18
  mainPart.push(...x64Call(callHelperPc, helperOffset)); // 4..8: call helper
  mainPart.push(0x48, 0x89, 0xc7); // 9..11: mov rdi, rax
  mainPart.push(0x5b); // 12: pop rbx
  mainPart.push(...x64Call(13, slotOffset(0))); // 13..17: call host_exit
  // helper at 18: mov rax, rbx; ret
  mainPart.push(0x48, 0x89, 0xd8, 0xc3);

  const x64Ok = verifyCore({
    isa: "x86_64",
    bytes: mainPart,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(x64Ok.ok, true, x64Ok.ok ? "" : x64Ok.message);
  if (x64Ok.ok) {
    assert.deepEqual(x64Ok.calledHostSlots, ["host_exit"]);
    assert.deepEqual(x64Ok.functionEntries, [0, helperOffset]);
    assert.equal(x64Ok.maxStackBytes, 16); // push rbx (8) + call helper return push (8)
    assert.equal(x64Ok.coreMainReturns, false);
  }

  // AArch64 core: stp x29, x30, [sp, #-16]!; bl host_clock_mono_ns; fmov d0, d8; ldp x29, x30, [sp], #16; ret
  const armOkBytes: number[] = [
    0xfd, 0x7b, 0xbf, 0xa9, // 0: stp x29, x30, [sp, #-16]!
    ...arm64Bl(4, slotOffset(6)), // 4: bl host_clock_mono_ns (slot 6)
    0x00, 0x41, 0x60, 0x1e, // 8: fmov d0, d8 (reads low 64b of v8, preserved across bl!)
    0xfd, 0x7b, 0xc1, 0xa8, // 12: ldp x29, x30, [sp], #16
    0xc0, 0x03, 0x5f, 0xd6, // 16: ret
  ];
  const armOk = verifyCore({
    isa: "aarch64",
    bytes: armOkBytes,
    allowedHostSlots: ["host_clock_mono_ns"],
  });
  assert.equal(armOk.ok, true, armOk.ok ? "" : armOk.message);
  if (armOk.ok) {
    assert.deepEqual(armOk.calledHostSlots, ["host_clock_mono_ns"]);
    assert.equal(armOk.maxStackBytes, 16);
    assert.equal(armOk.coreMainReturns, true);
  }
});

test("verifyCore refuses raw syscalls, reserved/undeclared host slots, non-call host jumps, red zone, std, and x18", () => {
  // Raw x86-64 syscall
  const rSysX64 = verifyCore({ isa: "x86_64", bytes: [0x0f, 0x05, 0xc3], allowedHostSlots: [] });
  assert.equal(rSysX64.ok, false);
  if (!rSysX64.ok) assert.equal(rSysX64.code, "core-raw-syscall-forbidden");

  // Raw AArch64 svc #0
  const rSysArm = verifyCore({ isa: "aarch64", bytes: [0x01, 0x00, 0x00, 0xd4, 0xc0, 0x03, 0x5f, 0xd6], allowedHostSlots: [] });
  assert.equal(rSysArm.ok, false);
  if (!rSysArm.ok) assert.equal(rSysArm.code, "core-raw-syscall-forbidden");

  // Reserved host slot 33 (-0x220)
  const rRes = verifyCore({ isa: "x86_64", bytes: [...x64Call(0, slotOffset(33)), 0xc3], allowedHostSlots: ["host_exit"] });
  assert.equal(rRes.ok, false);
  if (!rRes.ok) assert.equal(rRes.code, "core-reserved-host-slot");

  // Undeclared active host slot 12 (host_open)
  const rUndecl = verifyCore({ isa: "x86_64", bytes: [...x64Call(0, slotOffset(12)), 0xc3], allowedHostSlots: ["host_exit"] });
  assert.equal(rUndecl.ok, false);
  if (!rUndecl.ok) assert.equal(rUndecl.code, "core-disallowed-host-slot");

  // Jump (non-call) to host slot 0
  const rJmpSlot = verifyCore({ isa: "x86_64", bytes: [...x64Jmp(0, slotOffset(0))], allowedHostSlots: ["host_exit"] });
  assert.equal(rJmpSlot.ok, false);
  if (!rJmpSlot.ok) assert.equal(rJmpSlot.code, "core-host-slot-must-call");

  // AArch64 b (non-bl) to host slot 0
  const rArmB = verifyCore({ isa: "aarch64", bytes: [...arm64B(0, slotOffset(0))], allowedHostSlots: ["host_exit"] });
  assert.equal(rArmB.ok, false);
  if (!rArmB.ok) assert.equal(rArmB.code, "core-host-slot-must-call");

  // x86-64 below-SP red zone load: mov rax, [rsp - 8]; ret
  const rRedZone = verifyCore({ isa: "x86_64", bytes: [0x48, 0x8b, 0x44, 0x24, 0xf8, 0xc3], allowedHostSlots: [] });
  assert.equal(rRedZone.ok, false);
  if (!rRedZone.ok) assert.equal(rRedZone.code, "core-red-zone-forbidden");

  // x86-64 std (direction flag)
  const rStd = verifyCore({ isa: "x86_64", bytes: [0xfd, 0xc3], allowedHostSlots: [] });
  assert.equal(rStd.ok, false);
  if (!rStd.ok) assert.equal(rStd.code, "core-df-forbidden");

  // AArch64 x18 platform register
  const rX18 = verifyCore({ isa: "aarch64", bytes: [0xe0, 0x03, 0x12, 0xaa, 0xc0, 0x03, 0x5f, 0xd6], allowedHostSlots: [] });
  assert.equal(rX18.ok, false);
  if (!rX18.ok) assert.equal(rX18.code, "core-platform-reg-forbidden");
});

test("verifyCore catches post-call clobbered GPR, XMM, YMM, ZMM, opmask k1, and AArch64 upper v8 reads", () => {
  // x86-64: call host_clock_mono_ns; mov rax, rdi; ret (rdi clobbered by call!)
  const clobGpr = verifyCore({
    isa: "x86_64",
    bytes: [...x64Call(0, slotOffset(6)), 0x48, 0x89, 0xf8, 0xc3],
    allowedHostSlots: ["host_clock_mono_ns"],
  });
  assert.equal(clobGpr.ok, false);
  if (!clobGpr.ok) assert.equal(clobGpr.code, "core-clobbered-reg-read");

  // x86-64: pxor xmm1, xmm1; call host_clock_mono_ns; movdqa xmm0, xmm1; ret
  const clobXmm = verifyCore({
    isa: "x86_64",
    bytes: [0x66, 0x0f, 0xef, 0xc9, ...x64Call(4, slotOffset(6)), 0x66, 0x0f, 0x6f, 0xc1, 0xc3],
    allowedHostSlots: ["host_clock_mono_ns"],
  });
  assert.equal(clobXmm.ok, false);
  if (!clobXmm.ok) assert.equal(clobXmm.code, "core-clobbered-reg-read");

  // x86-64: vpxor ymm1, ymm1, ymm1; call host_clock_mono_ns; vmovdqa ymm0, ymm1; ret
  const clobYmm = verifyCore({
    isa: "x86_64",
    bytes: [0xc5, 0xf5, 0xef, 0xc9, ...x64Call(4, slotOffset(6)), 0xc5, 0xfd, 0x6f, 0xc1, 0xc3],
    allowedHostSlots: ["host_clock_mono_ns"],
    cpuLevel: "x86-64-v3",
  });
  assert.equal(clobYmm.ok, false);
  if (!clobYmm.ok) assert.equal(clobYmm.code, "core-clobbered-reg-read");

  // x86-64 EVEX ZMM + opmask k1 read after call: call host_clock_mono_ns; vmovdqa64 zmm0{k1}, zmm1; ret
  const clobZmmK = verifyCore({
    isa: "x86_64",
    bytes: [...x64Call(0, slotOffset(6)), 0x62, 0xf1, 0xfd, 0x49, 0x6f, 0xc1, 0xc3],
    allowedHostSlots: ["host_clock_mono_ns"],
    cpuLevel: "x86-64-v4",
  });
  assert.equal(clobZmmK.ok, false);
  if (!clobZmmK.ok) assert.equal(clobZmmK.code, "core-clobbered-reg-read");

  // AArch64: stp x29, x30, [sp, #-16]!; bl host_clock_mono_ns; mov v0.16b, v8.16b (reads clobbered upper 64b of v8!); ldp; ret
  const clobArmV8Hi = verifyCore({
    isa: "aarch64",
    bytes: [
      0xfd, 0x7b, 0xbf, 0xa9,
      ...arm64Bl(4, slotOffset(6)),
      0x00, 0x1d, 0xa8, 0x4e, // mov v0.16b, v8.16b (128-bit read of v8!)
      0xfd, 0x7b, 0xc1, 0xa8,
      0xc0, 0x03, 0x5f, 0xd6,
    ],
    allowedHostSlots: ["host_clock_mono_ns"],
  });
  assert.equal(clobArmV8Hi.ok, false);
  if (!clobArmV8Hi.ok) assert.equal(clobArmV8Hi.code, "core-clobbered-reg-read");

  // AArch64: bl host_clock_mono_ns; ret (without saving/restoring x30!)
  const clobArmLr = verifyCore({
    isa: "aarch64",
    bytes: [...arm64Bl(0, slotOffset(6)), 0xc0, 0x03, 0x5f, 0xd6],
    allowedHostSlots: ["host_clock_mono_ns"],
  });
  assert.equal(clobArmLr.ok, false);
  if (!clobArmLr.ok) assert.equal(clobArmLr.code, "core-clobbered-reg-read");
});

test("verifyCore enforces balanced stack, callee-saved preservation, recursion ban, AArch64 SP alignment, and 192 KiB stack ceiling", () => {
  // Unbalanced ret: push rbx; ret
  const unbal = verifyCore({ isa: "x86_64", bytes: [0x53, 0xc3], allowedHostSlots: [] });
  assert.equal(unbal.ok, false);
  if (!unbal.ok) assert.equal(unbal.code, "core-unbalanced-ret");

  // Clobbered callee-saved at ret: mov rbx, rdi; ret
  const clobCallee = verifyCore({ isa: "x86_64", bytes: [0x48, 0x89, 0xfb, 0xc3], allowedHostSlots: [] });
  assert.equal(clobCallee.ok, false);
  if (!clobCallee.ok) assert.equal(clobCallee.code, "core-callee-saved-clobbered");

  // Loop stack drift: 0: push rbx (1B); 1: jmp 0 (eb fd)
  const drift = verifyCore({ isa: "x86_64", bytes: [0x53, 0xeb, 0xfd], allowedHostSlots: [] });
  assert.equal(drift.ok, false);
  if (!drift.ok) assert.equal(drift.code, "core-loop-stack-drift");

  // Direct recursion: 0: call 0; ret
  const recur = verifyCore({ isa: "x86_64", bytes: [...x64Call(0, 0), 0xc3], allowedHostSlots: [] });
  assert.equal(recur.ok, false);
  if (!recur.ok) assert.equal(recur.code, "core-recursion-forbidden");

  // Exceeds 192 KiB (196,608 B) portable ceiling: sub rsp, 0x31000 (200,704 B); add rsp, 0x31000; ret
  const overCeiling = verifyCore({
    isa: "x86_64",
    bytes: [0x48, 0x81, 0xec, ...le32(0x31000), 0x48, 0x81, 0xc4, ...le32(0x31000), 0xc3],
    allowedHostSlots: [],
  });
  assert.equal(overCeiling.ok, false);
  if (!overCeiling.ok) assert.equal(overCeiling.code, "core-stack-ceiling-exceeded");

  // Exactly at 192 KiB (0x30000 = 196,608 B) passes:
  const atCeiling = verifyCore({
    isa: "x86_64",
    bytes: [0x48, 0x81, 0xec, ...le32(MAX_PORTABLE_STACK_BYTES), 0x48, 0x81, 0xc4, ...le32(MAX_PORTABLE_STACK_BYTES), 0xc3],
    allowedHostSlots: [],
  });
  assert.equal(atCeiling.ok, true);
  if (atCeiling.ok) assert.equal(atCeiling.maxStackBytes, MAX_PORTABLE_STACK_BYTES);

  // AArch64 unaligned SP at bl: sub sp, sp, #8; bl host_exit
  const armUnalign = verifyCore({
    isa: "aarch64",
    bytes: [0xff, 0x23, 0x00, 0xd1, ...arm64Bl(4, slotOffset(0))],
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(armUnalign.ok, false);
  if (!armUnalign.ok) assert.equal(armUnalign.code, "core-sp-unaligned");

  // Saved callee-saved slot invalidated when freed via add rsp, 8 before re-allocating and popping:
  // push rbx; mov rbx, rdi; add rsp, 8; sub rsp, 8; pop rbx; ret
  const freedSlot = verifyCore({
    isa: "x86_64",
    bytes: [0x53, 0x48, 0x89, 0xfb, 0x48, 0x83, 0xc4, 0x08, 0x48, 0x83, 0xec, 0x08, 0x5b, 0xc3],
    allowedHostSlots: [],
  });
  assert.equal(freedSlot.ok, false);
  if (!freedSlot.ok) assert.equal(freedSlot.code, "core-callee-saved-clobbered");

  // RSP-relative memory POP (`pop qword [rsp]`) computes its store address using POST-increment RSP,
  // overwriting saved rbx (`push rbx; xor ebx, ebx; xor eax, eax; push rax; pop qword [rsp]; pop rbx; ret`).
  const popMemRsp = verifyCore({
    isa: "x86_64",
    bytes: [0x53, 0x31, 0xdb, 0x31, 0xc0, 0x50, 0x8f, 0x04, 0x24, 0x5b, 0xc3],
    allowedHostSlots: [],
  });
  assert.equal(popMemRsp.ok, false);
  if (!popMemRsp.ok) assert.equal(popMemRsp.code, "core-callee-saved-clobbered");

  // Memory PUSH [rbx] (`ff 33`) pushes the loaded memory qword, NOT rbx itself.
  const pushMemRbx = verifyCore({
    isa: "x86_64",
    bytes: [0xff, 0x33, 0x31, 0xdb, 0x5b, 0xc3],
    allowedHostSlots: [],
  });
  assert.equal(pushMemRbx.ok, false);
  if (!pushMemRbx.ok) assert.equal(pushMemRbx.code, "core-callee-saved-clobbered");

  // Host call with `ptr_w` output buffer (`host_read`) may overwrite saved return-address (`x30`) provenance on the stack.
  const hostWriteClobbersX30 = verifyCore({
    isa: "aarch64",
    bytes: [
      0xfd, 0x7b, 0xbf, 0xa9, // stp x29, x30, [sp, #-16]!
      0x00, 0x00, 0x80, 0xd2, // mov x0, #0
      0xe1, 0x03, 0x00, 0x91, // mov x1, sp
      0x02, 0x02, 0x80, 0xd2, // mov x2, #16
      ...arm64Bl(0x10, slotOffset(1)), // bl host_read
      0xfd, 0x7b, 0xc1, 0xa8, // ldp x29, x30, [sp], #16
      0xc0, 0x03, 0x5f, 0xd6, // ret
    ],
    allowedHostSlots: ["host_read"],
  });
  assert.equal(hostWriteClobbersX30.ok, false);
  if (!hostWriteClobbersX30.ok) assert.equal(hostWriteClobbersX30.code, "core-callee-saved-clobbered");

  // Positive counterpart: read-only host call (`host_clock_mono_ns`, no `ptr_w`) preserves saved `x30`.
  const hostNoWritePreservesX30 = verifyCore({
    isa: "aarch64",
    bytes: [
      0xfd, 0x7b, 0xbf, 0xa9, // stp x29, x30, [sp, #-16]!
      ...arm64Bl(0x04, slotOffset(6)), // bl host_clock_mono_ns
      0xfd, 0x7b, 0xc1, 0xa8, // ldp x29, x30, [sp], #16
      0xc0, 0x03, 0x5f, 0xd6, // ret
    ],
    allowedHostSlots: ["host_clock_mono_ns"],
  });
  assert.equal(hostNoWritePreservesX30.ok, true);

  // Partial-width store overlapping saved rbx slot ([rsp + 4]) invalidates saved rbx:
  // push rbx; mov rbx, rdi; mov dword [rsp + 4], edi; pop rbx; ret
  const partialOverlap = verifyCore({
    isa: "x86_64",
    bytes: [0x53, 0x48, 0x89, 0xfb, 0x89, 0x7c, 0x24, 0x04, 0x5b, 0xc3],
    allowedHostSlots: [],
  });
  assert.equal(partialOverlap.ok, false);
  if (!partialOverlap.ok) assert.equal(partialOverlap.code, "core-callee-saved-clobbered");

  // Security Review (1): x86-64 `pop rsp` loads arbitrary SP from memory and must be refused.
  const popRsp = verifyCore({
    isa: "x86_64",
    bytes: [0x57, 0x5c, 0xc3], // push rdi; pop rsp; ret
    allowedHostSlots: [],
  });
  assert.equal(popRsp.ok, false);
  if (!popRsp.ok) assert.equal(popRsp.code, "core-dynamic-stack-forbidden");

  // Security Review (2): AArch64 `ret x0` (any non-x30 return register) is an indirect branch (including in leaf mode).
  const retX0Leaf = verifyCore({
    isa: "aarch64",
    bytes: [0x00, 0x00, 0x5f, 0xd6], // ret x0
    allowedHostSlots: [],
    entryMode: "leaf",
  });
  assert.equal(retX0Leaf.ok, false);
  if (!retX0Leaf.ok) assert.equal(retX0Leaf.code, "core-indirect-branch-forbidden");

  const retX0Core = verifyCore({
    isa: "aarch64",
    bytes: [0x00, 0x00, 0x5f, 0xd6], // ret x0
    allowedHostSlots: [],
  });
  assert.equal(retX0Core.ok, false);
  if (!retX0Core.ok) assert.equal(retX0Core.code, "core-indirect-branch-forbidden");

  // Security Review (3a): AArch64 non-SP `ldr x30, [x0]` must fall back to generic handling and clobber preserved x30.
  const nonSpLdrX30 = verifyCore({
    isa: "aarch64",
    bytes: [0x1e, 0x00, 0x40, 0xf9, 0xc0, 0x03, 0x5f, 0xd6], // ldr x30, [x0]; ret
    allowedHostSlots: [],
  });
  assert.equal(nonSpLdrX30.ok, false);
  if (!nonSpLdrX30.ok) assert.equal(nonSpLdrX30.code, "core-callee-saved-clobbered");

  // Internal wrapper calling a `ptr_w` host slot (`host_read`) MUST invalidate caller's saved callee-saved stack slots.
  // main (0x0): push rbx; mov ebx, 1; mov rsi, rsp; mov edx, 8; call wrapper (0x16); pop rbx; ret
  // wrapper (0x16): call -0x20 (host_read -> rel32 = -0x20 - 0x1b = -0x3b = 0xffffffc5); ret
  const wrapperPtrW = verifyCore({
    isa: "x86_64",
    bytes: [
      0x53,                         // 0x00: push rbx
      0xbb, 0x01, 0x00, 0x00, 0x00, // 0x01: mov ebx, 1
      0x48, 0x89, 0xe6,             // 0x06: mov rsi, rsp
      0xba, 0x08, 0x00, 0x00, 0x00, // 0x09: mov edx, 8
      0xe8, 0x03, 0x00, 0x00, 0x00, // 0x0e: call +3 -> 0x16 (wrapper)
      0x5b,                         // 0x13: pop rbx
      0xc3,                         // 0x14: ret
      0x90,                         // 0x15: nop
      0xe8, 0xc5, 0xff, 0xff, 0xff, // 0x16: call -0x3b -> -0x20 (host_read)
      0xc3,                         // 0x1b: ret
    ],
    allowedHostSlots: ["host_read"],
  });
  assert.equal(wrapperPtrW.ok, false);
  if (!wrapperPtrW.ok) assert.equal(wrapperPtrW.code, "core-callee-saved-clobbered");

  // Internal x86-64 helper writing above its entry RSP into caller's saved `rbx` slot (`[rsp + 8]`)
  // MUST invalidate caller's saved callee-saved stack slots.
  // main (0x00): push rbx; mov ebx, 1; call helper (0x0e); pop rbx; ret
  // helper (0x0e): mov [rsp + 8], rdi; ret
  const x64HelperSpAbove = verifyCore({
    isa: "x86_64",
    bytes: [
      0x53,                         // 0x00: push rbx
      0xbb, 0x01, 0x00, 0x00, 0x00, // 0x01: mov ebx, 1
      0xe8, 0x03, 0x00, 0x00, 0x00, // 0x06: call +3 -> 0x0e (helper)
      0x5b,                         // 0x0b: pop rbx
      0xc3,                         // 0x0c: ret
      0x90,                         // 0x0d: nop
      0x48, 0x89, 0x7c, 0x24, 0x08, // 0x0e: mov [rsp + 8], rdi (overwrites caller's saved rbx!)
      0xc3,                         // 0x13: ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(x64HelperSpAbove.ok, false);
  if (!x64HelperSpAbove.ok) assert.equal(x64HelperSpAbove.code, "core-callee-saved-clobbered");

  // Same with local stack allocation: helper allocates 16 B then writes at `[rsp + 24]` (above entry RSP).
  const x64HelperSpSubAbove = verifyCore({
    isa: "x86_64",
    bytes: [
      0x53,                         // 0x00: push rbx
      0xbb, 0x01, 0x00, 0x00, 0x00, // 0x01: mov ebx, 1
      0xe8, 0x03, 0x00, 0x00, 0x00, // 0x06: call +3 -> 0x0e (helper)
      0x5b,                         // 0x0b: pop rbx
      0xc3,                         // 0x0c: ret
      0x90,                         // 0x0d: nop
      0x48, 0x83, 0xec, 0x10,       // 0x0e: sub rsp, 16
      0x48, 0x89, 0x7c, 0x24, 0x18, // 0x12: mov [rsp + 24], rdi (overwrites caller's saved rbx!)
      0x48, 0x83, 0xc4, 0x10,       // 0x17: add rsp, 16
      0xc3,                         // 0x1b: ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(x64HelperSpSubAbove.ok, false);
  if (!x64HelperSpSubAbove.ok) assert.equal(x64HelperSpSubAbove.code, "core-callee-saved-clobbered");

  // Positive control: helper writing strictly inside its own local frame `[rsp + 8]` after `sub rsp, 16` preserves caller saves.
  const x64HelperSpLocalOk = verifyCore({
    isa: "x86_64",
    bytes: [
      0x53,                         // 0x00: push rbx
      0xbb, 0x01, 0x00, 0x00, 0x00, // 0x01: mov ebx, 1
      0xe8, 0x03, 0x00, 0x00, 0x00, // 0x06: call +3 -> 0x0e (helper)
      0x5b,                         // 0x0b: pop rbx
      0xc3,                         // 0x0c: ret
      0x90,                         // 0x0d: nop
      0x48, 0x83, 0xec, 0x10,       // 0x0e: sub rsp, 16
      0x48, 0x89, 0x7c, 0x24, 0x08, // 0x12: mov [rsp + 8], rdi (strictly inside helper's own 16 B frame)
      0x48, 0x83, 0xc4, 0x10,       // 0x17: add rsp, 16
      0xc3,                         // 0x1b: ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(x64HelperSpLocalOk.ok, true, x64HelperSpLocalOk.ok ? "" : x64HelperSpLocalOk.message);

  // Security Review (3b): AArch64 non-SP aliased `str x0, [x0]` must clear saved stack slots so ldp cannot forge preserved x30.
  const aliasedStrArm = verifyCore({
    isa: "aarch64",
    bytes: [
      0xfd, 0x7b, 0xbf, 0xa9, // 0: stp x29, x30, [sp, #-16]!
      0x00, 0x00, 0x00, 0xf9, // 4: str x0, [x0] (unknown-base store may alias saved x30 slot!)
      ...arm64Bl(8, slotOffset(6)), // 8: bl host_clock_mono_ns
      0xfd, 0x7b, 0xc1, 0xa8, // 12: ldp x29, x30, [sp], #16
      0xc0, 0x03, 0x5f, 0xd6, // 16: ret
    ],
    allowedHostSlots: ["host_clock_mono_ns"],
  });
  assert.equal(aliasedStrArm.ok, false);
  if (!aliasedStrArm.ok) assert.equal(aliasedStrArm.code, "core-callee-saved-clobbered");

  // ARM64 helper writing at/above its entry SP (`str x0, [sp, #0]`) into caller's saved `x29`/`x30`
  // MUST invalidate caller's saved callee-saved stack slots.
  // main (0x00): stp x29, x30, [sp, #-16]!; bl helper (0x10); ldp x29, x30, [sp], #16; ret
  // helper (0x10): str x0, [sp, #0]; ret
  const arm64HelperSpAbove = verifyCore({
    isa: "aarch64",
    bytes: [
      0xfd, 0x7b, 0xbf, 0xa9, // 0x00: stp x29, x30, [sp, #-16]!
      ...arm64Bl(4, 16),      // 0x04: bl 0x10 (helper)
      0xfd, 0x7b, 0xc1, 0xa8, // 0x08: ldp x29, x30, [sp], #16
      0xc0, 0x03, 0x5f, 0xd6, // 0x0c: ret
      0xe0, 0x03, 0x00, 0xf9, // 0x10: str x0, [sp, #0] (overwrites caller's saved x29!)
      0xc0, 0x03, 0x5f, 0xd6, // 0x14: ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(arm64HelperSpAbove.ok, false);
  if (!arm64HelperSpAbove.ok) assert.equal(arm64HelperSpAbove.code, "core-callee-saved-clobbered");

  // Same with helper local stack allocation (`sub sp, sp, #16; str x0, [sp, #16]; add sp, sp, #16; ret`).
  const arm64HelperSpSubAbove = verifyCore({
    isa: "aarch64",
    bytes: [
      0xfd, 0x7b, 0xbf, 0xa9, // 0x00: stp x29, x30, [sp, #-16]!
      ...arm64Bl(4, 16),      // 0x04: bl 0x10 (helper)
      0xfd, 0x7b, 0xc1, 0xa8, // 0x08: ldp x29, x30, [sp], #16
      0xc0, 0x03, 0x5f, 0xd6, // 0x0c: ret
      0xff, 0x43, 0x00, 0xd1, // 0x10: sub sp, sp, #16
      0xe0, 0x0b, 0x00, 0xf9, // 0x14: str x0, [sp, #16] (overwrites caller's saved x29!)
      0xff, 0x43, 0x00, 0x91, // 0x18: add sp, sp, #16
      0xc0, 0x03, 0x5f, 0xd6, // 0x1c: ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(arm64HelperSpSubAbove.ok, false);
  if (!arm64HelperSpSubAbove.ok) assert.equal(arm64HelperSpSubAbove.code, "core-callee-saved-clobbered");

  // Positive control: ARM64 helper writing strictly inside its own 16 B local frame (`[sp, #8]`) preserves caller saves.
  const arm64HelperSpLocalOk = verifyCore({
    isa: "aarch64",
    bytes: [
      0xfd, 0x7b, 0xbf, 0xa9, // 0x00: stp x29, x30, [sp, #-16]!
      ...arm64Bl(4, 16),      // 0x04: bl 0x10 (helper)
      0xfd, 0x7b, 0xc1, 0xa8, // 0x08: ldp x29, x30, [sp], #16
      0xc0, 0x03, 0x5f, 0xd6, // 0x0c: ret
      0xff, 0x43, 0x00, 0xd1, // 0x10: sub sp, sp, #16
      0xe0, 0x07, 0x00, 0xf9, // 0x14: str x0, [sp, #8] (strictly inside helper's own 16 B frame)
      0xff, 0x43, 0x00, 0x91, // 0x18: add sp, sp, #16
      0xc0, 0x03, 0x5f, 0xd6, // 0x1c: ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(arm64HelperSpLocalOk.ok, true, arm64HelperSpLocalOk.ok ? "" : arm64HelperSpLocalOk.message);

  // Many staggered internal entries sharing a long NOP suffix must fail closed on work budget
  // without quadratic memory retention across entries.
  const entryCount = 400;
  const sharedNops = 1500;
  const mainBytes: number[] = [];
  const callAreaLen = entryCount * 5 + 1; // 400 * `call rel32` (5 B each) + `ret` (1 B)
  for (let i = 0; i < entryCount; i++) {
    const callOff = i * 5;
    const targetOff = callAreaLen + i;
    mainBytes.push(...x64Call(callOff, targetOff));
  }
  mainBytes.push(0xc3);
  for (let i = 0; i < entryCount + sharedNops; i++) {
    mainBytes.push(0x90);
  }
  mainBytes.push(0xc3);
  const budgetRes = verifyCore({ isa: "x86_64", bytes: mainBytes, allowedHostSlots: [] });
  assert.equal(budgetRes.ok, false, "quadratic shared-suffix entries must fail closed on work budget");
  if (!budgetRes.ok) assert.equal(budgetRes.code, "core-work-budget-exceeded");
});

test("verifyCore handles 10,000-NOP cores iteratively, tracks x86-64 partial GPR writes, enforces AArch64 d8-d15 preservation, and defines arithmetic flags", () => {
  // 1. PRRT_kwDOSejWrM7IuaBF: 10,000 NOPs + ret must verify without stack overflow.
  const tenThousandNops = new Array<number>(10_001).fill(0x90);
  tenThousandNops[10_000] = 0xc3;
  const bigRes = verifyCore({ isa: "x86_64", bytes: tenThousandNops, allowedHostSlots: [] });
  assert.equal(bigRes.ok, true, bigRes.ok ? "" : bigRes.message);
  if (bigRes.ok) assert.equal(bigRes.insnCount, 10_001);

  // 2. PRRT_kwDOSejWrM7IuaBN: 8-bit or 16-bit write to a post-call clobbered GPR must NOT mark upper bits defined.
  const partial8Read64 = verifyCore({
    isa: "x86_64",
    bytes: [...x64Call(0, slotOffset(6)), 0x40, 0xb6, 0x01, 0x48, 0x89, 0xf0, 0xc3], // call; mov sil, 1; mov rax, rsi; ret
    allowedHostSlots: ["host_clock_mono_ns"],
  });
  assert.equal(partial8Read64.ok, false);
  if (!partial8Read64.ok) assert.equal(partial8Read64.code, "core-clobbered-reg-read");

  const partial16Read64 = verifyCore({
    isa: "x86_64",
    bytes: [...x64Call(0, slotOffset(6)), 0x66, 0xbe, 0x01, 0x00, 0x48, 0x89, 0xf0, 0xc3], // call; mov si, 1; mov rax, rsi; ret
    allowedHostSlots: ["host_clock_mono_ns"],
  });
  assert.equal(partial16Read64.ok, false);
  if (!partial16Read64.ok) assert.equal(partial16Read64.code, "core-clobbered-reg-read");

  // Positive counterparts: reading only sil after `mov sil, 1` OR writing 32-bit `mov esi, 1` (zero-extends to 64b) pass.
  const partial8Read8 = verifyCore({
    isa: "x86_64",
    bytes: [...x64Call(0, slotOffset(6)), 0x40, 0xb6, 0x01, 0x40, 0x88, 0xf0, 0xc3], // call; mov sil, 1; mov al, sil; ret
    allowedHostSlots: ["host_clock_mono_ns"],
  });
  assert.equal(partial8Read8.ok, true, partial8Read8.ok ? "" : partial8Read8.message);

  const write32Read64 = verifyCore({
    isa: "x86_64",
    bytes: [...x64Call(0, slotOffset(6)), 0xbe, 0x01, 0x00, 0x00, 0x00, 0x48, 0x89, 0xf0, 0xc3], // call; mov esi, 1; mov rax, rsi; ret
    allowedHostSlots: ["host_clock_mono_ns"],
  });
  assert.equal(write32Read64.ok, true, write32Read64.ok ? "" : write32Read64.message);

  // 3. PRRT_kwDOSejWrM7IuaBT: AArch64 `fmov d8, d9; ret` must fail without saving/restoring d8.
  const clobD8 = verifyCore({
    isa: "aarch64",
    bytes: [0x28, 0x41, 0x60, 0x1e, 0xc0, 0x03, 0x5f, 0xd6], // fmov d8, d9; ret
    allowedHostSlots: [],
  });
  assert.equal(clobD8.ok, false);
  if (!clobD8.ok) assert.equal(clobD8.code, "core-callee-saved-clobbered");

  // Positive counterpart: saving and restoring d8/d9 with stp/ldp passes.
  const savedD8 = verifyCore({
    isa: "aarch64",
    bytes: [
      0xe8, 0x27, 0xbf, 0x6d, // stp d8, d9, [sp, #-16]!
      0x28, 0x41, 0x60, 0x1e, // fmov d8, d9
      0xe8, 0x27, 0xc1, 0x6c, // ldp d8, d9, [sp], #16
      0xc0, 0x03, 0x5f, 0xd6, // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(savedD8.ok, true, savedD8.ok ? "" : savedD8.message);

  // 4. PRRT_kwDOSejWrM7IuaBZ: arithmetic `sub edi, 1; jnz 0; ret` defines flags and verifies cleanly.
  const subJnz = verifyCore({
    isa: "x86_64",
    bytes: [0x83, 0xef, 0x01, 0x75, 0xfb, 0xc3], // 0: sub edi, 1 (3B); 3: jnz 0 (2B); 5: ret
    allowedHostSlots: [],
  });
  assert.equal(subJnz.ok, true, subJnz.ok ? "" : subJnz.message);

  // Flags are still undefined immediately after a host call (call; jnz 0; ret fails).
  const postCallJnz = verifyCore({
    isa: "x86_64",
    bytes: [...x64Call(0, slotOffset(6)), 0x75, 0xf9, 0xc3],
    allowedHostSlots: ["host_clock_mono_ns"],
  });
  assert.equal(postCallJnz.ok, false);
  if (!postCallJnz.ok) assert.equal(postCallJnz.code, "core-clobbered-reg-read");

  // Security Review (25aba07): CLD writes only DF and must NOT mark arithmetic flags defined.
  const cldJz = verifyCore({
    isa: "x86_64",
    bytes: [...x64Call(0, slotOffset(6)), 0xfc, 0x74, 0x00, 0xc3], // call; cld; jz +0; ret
    allowedHostSlots: ["host_clock_mono_ns"],
  });
  assert.equal(cldJz.ok, false);
  if (!cldJz.ok) assert.equal(cldJz.code, "core-clobbered-reg-read");

  const cldSetz = verifyCore({
    isa: "x86_64",
    bytes: [...x64Call(0, slotOffset(6)), 0xfc, 0x0f, 0x94, 0xc0, 0xc3], // call; cld; setz al; ret
    allowedHostSlots: ["host_clock_mono_ns"],
  });
  assert.equal(cldSetz.ok, false);
  if (!cldSetz.ok) assert.equal(cldSetz.code, "core-clobbered-reg-read");

  // CLC writes only CF, not ZF, so `clc; jz` after host call must be refused.
  const clcJz = verifyCore({
    isa: "x86_64",
    bytes: [...x64Call(0, slotOffset(6)), 0xf8, 0x74, 0x00, 0xc3], // call; clc; jz +0; ret
    allowedHostSlots: ["host_clock_mono_ns"],
  });
  assert.equal(clcJz.ok, false);
  if (!clcJz.ok) assert.equal(clcJz.code, "core-clobbered-reg-read");

  // `inc` updates ZF/SF/OF/PF but leaves CF untouched, so `inc eax; jc` after host call must be refused.
  const incJc = verifyCore({
    isa: "x86_64",
    bytes: [...x64Call(0, slotOffset(6)), 0xff, 0xc0, 0x72, 0x00, 0xc3], // call; inc eax; jc +0; ret
    allowedHostSlots: ["host_clock_mono_ns"],
  });
  assert.equal(incJc.ok, false);
  if (!incJc.ok) assert.equal(incJc.code, "core-clobbered-reg-read");

  // Positive counterparts: STC defines CF (`stc; jc` passes), and CMP followed by CLD preserves ZF (`cmp; cld; jz` passes).
  const stcJc = verifyCore({
    isa: "x86_64",
    bytes: [...x64Call(0, slotOffset(6)), 0xf9, 0x72, 0x00, 0xc3], // call; stc; jc +0; ret
    allowedHostSlots: ["host_clock_mono_ns"],
  });
  assert.equal(stcJc.ok, true, stcJc.ok ? "" : stcJc.message);

  const cmpCldJz = verifyCore({
    isa: "x86_64",
    bytes: [...x64Call(0, slotOffset(6)), 0x48, 0x83, 0xf8, 0x00, 0xfc, 0x74, 0x00, 0xc3], // call; cmp rax, 0; cld; jz +0; ret
    allowedHostSlots: ["host_clock_mono_ns"],
  });
  assert.equal(cmpCldJz.ok, true, cmpCldJz.ok ? "" : cmpCldJz.message);

  // Agent Review follow-up (r5050142133): CL-count shifts read only `cl` (low 8 bits of RCX), not full RCX.
  const clShiftOk = verifyCore({
    isa: "x86_64",
    bytes: [0xb1, 0x01, 0x48, 0xd3, 0xe7, 0xc3], // mov cl, 1; shl rdi, cl; ret
    allowedHostSlots: [],
  });
  assert.equal(clShiftOk.ok, true, clShiftOk.ok ? "" : clShiftOk.message);

  const postCallClShiftOk = verifyCore({
    isa: "x86_64",
    bytes: [...x64Call(0, slotOffset(6)), 0xb1, 0x01, 0x48, 0xd3, 0xe0, 0xc3], // call; mov cl, 1; shl rax, cl; ret
    allowedHostSlots: ["host_clock_mono_ns"],
  });
  assert.equal(postCallClShiftOk.ok, true, postCallClShiftOk.ok ? "" : postCallClShiftOk.message);

  // AArch64 non-S arithmetic (`add`, `sub`) does NOT set NZCV, so reading flags (`b.eq`) must be refused.
  const armNonSAddBeq = verifyCore({
    isa: "aarch64",
    bytes: [0x00, 0x04, 0x00, 0x91, 0x20, 0x00, 0x00, 0x54, 0xc0, 0x03, 0x5f, 0xd6], // add x0, x0, #1; b.eq +4; ret
    allowedHostSlots: [],
  });
  assert.equal(armNonSAddBeq.ok, false);
  if (!armNonSAddBeq.ok) assert.equal(armNonSAddBeq.code, "core-clobbered-reg-read");

  const armNonSSubBeq = verifyCore({
    isa: "aarch64",
    bytes: [0x00, 0x04, 0x00, 0xd1, 0x20, 0x00, 0x00, 0x54, 0xc0, 0x03, 0x5f, 0xd6], // sub x0, x0, #1; b.eq +4; ret
    allowedHostSlots: [],
  });
  assert.equal(armNonSSubBeq.ok, false);
  if (!armNonSSubBeq.ok) assert.equal(armNonSSubBeq.code, "core-clobbered-reg-read");

  // Positive AArch64 S-form counterparts (`adds` / `subs` followed by `b.eq`) define NZCV and pass.
  const armAddsBeq = verifyCore({
    isa: "aarch64",
    bytes: [0x00, 0x04, 0x00, 0xb1, 0x20, 0x00, 0x00, 0x54, 0xc0, 0x03, 0x5f, 0xd6], // adds x0, x0, #1; b.eq +4; ret
    allowedHostSlots: [],
  });
  assert.equal(armAddsBeq.ok, true, armAddsBeq.ok ? "" : armAddsBeq.message);

  const armSubsBeq = verifyCore({
    isa: "aarch64",
    bytes: [0x00, 0x04, 0x00, 0xf1, 0x20, 0x00, 0x00, 0x54, 0xc0, 0x03, 0x5f, 0xd6], // subs x0, x0, #1; b.eq +4; ret
    allowedHostSlots: [],
  });
  assert.equal(armSubsBeq.ok, true, armSubsBeq.ok ? "" : armSubsBeq.message);

  // Agent Review (PRRT_kwDOSejWrM7IuuNr): x86-64 immediate shift/rotate counts are masked (& 0x1f / & 0x3f).
  // `shl eax, 32` (32 & 0x1f == 0) and `shl rax, 64` (64 & 0x3f == 0) leave flags untouched and must fail after host call.
  const shl32ZeroEff = verifyCore({
    isa: "x86_64",
    bytes: [...x64Call(0, slotOffset(6)), 0xc1, 0xe0, 0x20, 0x74, 0x00, 0xc3], // call; shl eax, 32; jz +0; ret
    allowedHostSlots: ["host_clock_mono_ns"],
  });
  assert.equal(shl32ZeroEff.ok, false);
  if (!shl32ZeroEff.ok) assert.equal(shl32ZeroEff.code, "core-clobbered-reg-read");

  const shl64ZeroEff = verifyCore({
    isa: "x86_64",
    bytes: [...x64Call(0, slotOffset(6)), 0x48, 0xc1, 0xe0, 0x40, 0x74, 0x00, 0xc3], // call; shl rax, 64; jz +0; ret
    allowedHostSlots: ["host_clock_mono_ns"],
  });
  assert.equal(shl64ZeroEff.ok, false);
  if (!shl64ZeroEff.ok) assert.equal(shl64ZeroEff.code, "core-clobbered-reg-read");

  // Positive counterpart: `shl rax, 65` has effective count `65 & 0x3f == 1`, defining ZF/OF/CF and passing.
  const shl65Eff1 = verifyCore({
    isa: "x86_64",
    bytes: [...x64Call(0, slotOffset(6)), 0x48, 0xc1, 0xe0, 0x41, 0x74, 0x00, 0xc3], // call; shl rax, 65; jz +0; ret
    allowedHostSlots: ["host_clock_mono_ns"],
  });
  assert.equal(shl65Eff1.ok, true, shl65Eff1.ok ? "" : shl65Eff1.message);

  // Carry-consuming AArch64 `ngcs` must require C defined first: refused at entry and after host call.
  const armEntryNgcs = verifyCore({
    isa: "aarch64",
    bytes: [0xe0, 0x03, 0x00, 0xfa, 0x22, 0x00, 0x00, 0x54, 0xc0, 0x03, 0x5f, 0xd6], // ngcs x0, x0; b.cs +4; ret
    allowedHostSlots: [],
  });
  assert.equal(armEntryNgcs.ok, false);
  if (!armEntryNgcs.ok) assert.equal(armEntryNgcs.code, "core-clobbered-reg-read");

  const armPostCallNgcs = verifyCore({
    isa: "aarch64",
    bytes: [
      0xfd, 0x7b, 0xbf, 0xa9, // 0: stp x29, x30, [sp, #-16]!
      ...arm64Bl(4, slotOffset(6)), // 4: bl host_clock_mono_ns
      0xe0, 0x03, 0x00, 0xfa, // 8: ngcs x0, x0 (carry undefined after bl!)
      0x22, 0x00, 0x00, 0x54, // 12: b.cs +4
      0xfd, 0x7b, 0xc1, 0xa8, // 16: ldp x29, x30, [sp], #16
      0xc0, 0x03, 0x5f, 0xd6, // 20: ret
    ],
    allowedHostSlots: ["host_clock_mono_ns"],
  });
  assert.equal(armPostCallNgcs.ok, false);
  if (!armPostCallNgcs.ok) assert.equal(armPostCallNgcs.code, "core-clobbered-reg-read");

  // Positive counterpart: `subs` defines C before `ngcs; b.cs; ret`.
  const armSubsNgcsOk = verifyCore({
    isa: "aarch64",
    bytes: [
      0x00, 0x04, 0x00, 0xf1, // 0: subs x0, x0, #1 (defines NZCV incl. C)
      0xe0, 0x03, 0x00, 0xfa, // 4: ngcs x0, x0
      0x22, 0x00, 0x00, 0x54, // 8: b.cs +4
      0xc0, 0x03, 0x5f, 0xd6, // 12: ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(armSubsNgcsOk.ok, true, armSubsNgcsOk.ok ? "" : armSubsNgcsOk.message);
});

test("read-only Phase 2 audit covers all 27 existing Linux x86-64 examples with zero early decode stops", () => {
  const summary = auditLinuxExamples(join(ROOT, "examples"));
  assert.equal(summary.examplesAudited, 27);
  assert.equal(summary.totalRedZoneAccesses, 0);
  assert.equal(summary.totalIndirectBranches, 0);
  assert.ok(summary.totalRawSyscalls >= 190);
  assert.ok(summary.examplesWithClobberHazards >= 19);
  assert.equal(summary.examplesExceedingPortableStackCeiling, 1); // ls (203,312 B > 196,608 B)

  for (let i = 0; i < summary.entries.length; i++) {
    const e = summary.entries[i]!;
    assert.equal(e.decodeStoppedEarly, false, `${e.name} stopped decoding early`);
    assert.ok(e.decodedInsns > 0, `${e.name} decoded zero instructions`);
  }

  const pingpong = summary.entries.find((e) => e.name === "pingpong");
  assert.ok(pingpong !== undefined);
  assert.equal(pingpong.fitsPortableStackCeiling, true);
  assert.ok(pingpong.retCount > 0); // helper leaves use ret
  assert.ok(pingpong.postSyscallClobberHazards > 0);
});

test("verifyCore x86-64 scalar XMM lane tracking accepts scalar-only consumers and refuses packed reads of uninitialized upper lanes", () => {
  // Positive: `sqrtss xmm9, xmm0; movaps xmm10, xmm9; mulss xmm0, xmm10; ret` only reads lane 0 (:s0).
  const scalarOk = verifyCore({
    isa: "x86_64",
    entryMode: "leaf",
    bytes: [
      0xf3, 0x44, 0x0f, 0x51, 0xc8, // sqrtss xmm9, xmm0
      0x45, 0x0f, 0x28, 0xd1,       // movaps xmm10, xmm9
      0xf3, 0x41, 0x0f, 0x59, 0xc2, // mulss xmm0, xmm10
      0xc3,                         // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(scalarOk.ok, true, scalarOk.ok ? "" : scalarOk.message);

  // Positive: `cvtsi2ss xmm11, edi; addss xmm0, xmm11; ret`.
  const cvtOk = verifyCore({
    isa: "x86_64",
    entryMode: "leaf",
    bytes: [
      0xf3, 0x44, 0x0f, 0x2a, 0xdf, // cvtsi2ss xmm11, edi
      0xf3, 0x41, 0x0f, 0x58, 0xc3, // addss xmm0, xmm11
      0xc3,                         // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(cvtOk.ok, true, cvtOk.ok ? "" : cvtOk.message);

  // Negative 1: packed `addps xmm0, xmm9` after `sqrtss xmm9, xmm0` reads undefined upper 96 bits -> MUST refuse.
  const packedBad = verifyCore({
    isa: "x86_64",
    entryMode: "leaf",
    bytes: [
      0xf3, 0x44, 0x0f, 0x51, 0xc8, // sqrtss xmm9, xmm0
      0x41, 0x0f, 0x58, 0xc1,       // addps xmm0, xmm9 (reads full 128-bit xmm9!)
      0xc3,                         // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(packedBad.ok, false);
  if (!packedBad.ok) assert.equal(packedBad.code, "core-clobbered-reg-read");

  // Negative 2: `movaps xmm10, xmm9` preserves scalar-only definedness, so `addps xmm0, xmm10` MUST refuse.
  const copyPackedBad = verifyCore({
    isa: "x86_64",
    entryMode: "leaf",
    bytes: [
      0xf3, 0x44, 0x0f, 0x51, 0xc8, // sqrtss xmm9, xmm0
      0x45, 0x0f, 0x28, 0xd1,       // movaps xmm10, xmm9
      0x41, 0x0f, 0x58, 0xc2,       // addps xmm0, xmm10 (reads undefined upper lanes!)
      0xc3,                         // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(copyPackedBad.ok, false);
  if (!copyPackedBad.ok) assert.equal(copyPackedBad.code, "core-clobbered-reg-read");

  // Negative 3: `movaps xmm10, xmm9` when xmm9 has NO defined lanes MUST refuse.
  const copyUndefBad = verifyCore({
    isa: "x86_64",
    entryMode: "leaf",
    bytes: [
      0x45, 0x0f, 0x28, 0xd1,       // movaps xmm10, xmm9 (xmm9 completely undefined!)
      0xc3,                         // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(copyUndefBad.ok, false);
  if (!copyUndefBad.ok) assert.equal(copyUndefBad.code, "core-clobbered-reg-read");

  // Negative 4: self-aliased `movss xmm9, xmm9` on undefined xmm9 MUST refuse.
  const selfMovssBad = verifyCore({
    isa: "x86_64",
    entryMode: "leaf",
    bytes: [
      0xf3, 0x45, 0x0f, 0x10, 0xc9, // movss xmm9, xmm9 (reads undefined xmm9:s0!)
      0xf3, 0x41, 0x0f, 0x58, 0xc1, // addss xmm0, xmm9
      0xc3,                         // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(selfMovssBad.ok, false);
  if (!selfMovssBad.ok) assert.equal(selfMovssBad.code, "core-clobbered-reg-read");

  // Negative 5: self-aliased `sqrtss xmm9, xmm9` on undefined xmm9 MUST refuse.
  const selfSqrtssBad = verifyCore({
    isa: "x86_64",
    entryMode: "leaf",
    bytes: [
      0xf3, 0x45, 0x0f, 0x51, 0xc9, // sqrtss xmm9, xmm9 (reads undefined xmm9:s0!)
      0xc3,                         // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(selfSqrtssBad.ok, false);
  if (!selfSqrtssBad.ok) assert.equal(selfSqrtssBad.code, "core-clobbered-reg-read");

  // Negative 6: post-call clobbered `movsd xmm1, xmm1` MUST refuse.
  const postCallSelfMovsdBad = verifyCore({
    isa: "x86_64",
    bytes: [
      ...x64Call(0, slotOffset(6)),        // 0: call host_clock_mono_ns (clobbers xmm1)
      0xf2, 0x0f, 0x10, 0xc9,              // 5: movsd xmm1, xmm1 (reads clobbered xmm1:d0!)
      0xc3,                                // 9: ret
    ],
    allowedHostSlots: ["host_clock_mono_ns"],
  });
  assert.equal(postCallSelfMovsdBad.ok, false);
  if (!postCallSelfMovsdBad.ok) assert.equal(postCallSelfMovsdBad.code, "core-clobbered-reg-read");
});

test("verifyCore leaf nonStackPtrRegs preserves saved slots on caller-buffer stores and refuses stack-aliased or memory-loaded bases", () => {
  // Positive: `push rbx; mov rbx, rdi; mov dword ptr [rbx], 1; pop rbx; ret` with `nonStackPtrRegs: ["rdi"]`.
  const nonStackOk = verifyCore({
    isa: "x86_64",
    entryMode: "leaf",
    nonStackPtrRegs: ["rdi"],
    bytes: [
      0x53,                                     // push rbx
      0x48, 0x89, 0xfb,                         // mov rbx, rdi
      0xc7, 0x03, 0x01, 0x00, 0x00, 0x00,       // mov dword ptr [rbx], 1
      0x5b,                                     // pop rbx
      0xc3,                                     // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(nonStackOk.ok, true, nonStackOk.ok ? "" : nonStackOk.message);

  // Negative 1: without `nonStackPtrRegs`, same store MUST clear saved slots fail-closed.
  const noHintBad = verifyCore({
    isa: "x86_64",
    entryMode: "leaf",
    bytes: [
      0x53,                                     // push rbx
      0x48, 0x89, 0xfb,                         // mov rbx, rdi
      0xc7, 0x03, 0x01, 0x00, 0x00, 0x00,       // mov dword ptr [rbx], 1
      0x5b,                                     // pop rbx
      0xc3,                                     // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(noHintBad.ok, false);
  if (!noHintBad.ok) assert.equal(noHintBad.code, "core-callee-saved-clobbered");

  // Negative 2: `mov rbx, rsp; mov qword ptr [rbx], 0` MUST clear saved slots even with `nonStackPtrRegs: ["rdi"]`.
  const rspAliasBad = verifyCore({
    isa: "x86_64",
    entryMode: "leaf",
    nonStackPtrRegs: ["rdi"],
    bytes: [
      0x53,                                           // push rbx
      0x48, 0x89, 0xe3,                               // mov rbx, rsp
      0x48, 0xc7, 0x03, 0x00, 0x00, 0x00, 0x00,       // mov qword ptr [rbx], 0
      0x5b,                                           // pop rbx
      0xc3,                                           // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(rspAliasBad.ok, false);
  if (!rspAliasBad.ok) assert.equal(rspAliasBad.code, "core-callee-saved-clobbered");

  // Negative 3: 64-bit pointer loaded from memory (`mov rbx, [rdi]; mov qword ptr [rbx], 0`) MUST fail closed.
  const memLoadPtrBad = verifyCore({
    isa: "x86_64",
    entryMode: "leaf",
    nonStackPtrRegs: ["rdi"],
    bytes: [
      0x53,                                           // push rbx
      0x48, 0x8b, 0x1f,                               // mov rbx, qword ptr [rdi]
      0x48, 0xc7, 0x03, 0x00, 0x00, 0x00, 0x00,       // mov qword ptr [rbx], 0
      0x5b,                                           // pop rbx
      0xc3,                                           // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(memLoadPtrBad.ok, false);
  if (!memLoadPtrBad.ok) assert.equal(memLoadPtrBad.code, "core-callee-saved-clobbered");

  // Negative 4: negative displacement `[rbx - 8]` through a caller pointer can step below entry RSP
  // into the local saved-slot frame -> MUST invalidate savedSlots.
  const negDispStoreBad = verifyCore({
    isa: "x86_64",
    entryMode: "leaf",
    nonStackPtrRegs: ["rdi"],
    bytes: [
      0x53,                                           // push rbx
      0x48, 0x89, 0xfb,                               // mov rbx, rdi
      0x48, 0xc7, 0x43, 0xf8, 0x00, 0x00, 0x00, 0x00, // mov qword ptr [rbx - 8], 0
      0x5b,                                           // pop rbx
      0xc3,                                           // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(negDispStoreBad.ok, false);
  if (!negDispStoreBad.ok) assert.equal(negDispStoreBad.code, "core-callee-saved-clobbered");

  // Negative 5: `sub rbx, 8; mov qword ptr [rbx], 0` steps backward -> MUST invalidate.
  const subPtrStoreBad = verifyCore({
    isa: "x86_64",
    entryMode: "leaf",
    nonStackPtrRegs: ["rdi"],
    bytes: [
      0x53,                                           // push rbx
      0x48, 0x89, 0xfb,                               // mov rbx, rdi
      0x48, 0x83, 0xeb, 0x08,                         // sub rbx, 8
      0x48, 0xc7, 0x03, 0x00, 0x00, 0x00, 0x00,       // mov qword ptr [rbx], 0
      0x5b,                                           // pop rbx
      0xc3,                                           // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(subPtrStoreBad.ok, false);
  if (!subPtrStoreBad.ok) assert.equal(subPtrStoreBad.code, "core-callee-saved-clobbered");

  // Negative 6: `lea rbx, [rdi - 8]; mov qword ptr [rbx], 0` steps backward -> MUST invalidate.
  const negLeaStoreBad = verifyCore({
    isa: "x86_64",
    entryMode: "leaf",
    nonStackPtrRegs: ["rdi"],
    bytes: [
      0x53,                                           // push rbx
      0x48, 0x8d, 0x5f, 0xf8,                         // lea rbx, [rdi - 8]
      0x48, 0xc7, 0x03, 0x00, 0x00, 0x00, 0x00,       // mov qword ptr [rbx], 0
      0x5b,                                           // pop rbx
      0xc3,                                           // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(negLeaStoreBad.ok, false);
  if (!negLeaStoreBad.ok) assert.equal(negLeaStoreBad.code, "core-callee-saved-clobbered");

  // Negative 7: negative 64-bit integer index `mov rax, -8; mov [rbx + rax], 0` -> MUST invalidate.
  const negIdxStoreBad = verifyCore({
    isa: "x86_64",
    entryMode: "leaf",
    nonStackPtrRegs: ["rdi"],
    bytes: [
      0x53,                                           // push rbx
      0x48, 0x89, 0xfb,                               // mov rbx, rdi
      0x48, 0xc7, 0xc0, 0xf8, 0xff, 0xff, 0xff,       // mov rax, -8
      0x48, 0xc7, 0x04, 0x03, 0x00, 0x00, 0x00, 0x00, // mov qword ptr [rbx + rax], 0
      0x5b,                                           // pop rbx
      0xc3,                                           // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(negIdxStoreBad.ok, false);
  if (!negIdxStoreBad.ok) assert.equal(negIdxStoreBad.code, "core-callee-saved-clobbered");

  // Negative 8: 64-bit `shl` wraparound on an unsigned int index -> MUST invalidate.
  const shlWrapStoreBad = verifyCore({
    isa: "x86_64",
    entryMode: "leaf",
    nonStackPtrRegs: ["rdi"],
    nonStackIntRegs: ["rsi"],
    bytes: [
      0x53,                                           // push rbx
      0x48, 0x89, 0xfb,                               // mov rbx, rdi
      0x48, 0x89, 0xf0,                               // mov rax, rsi
      0x48, 0xc1, 0xe0, 0x20,                         // shl rax, 32 (could set sign bit / wrap!)
      0x48, 0xc7, 0x04, 0x03, 0x00, 0x00, 0x00, 0x00, // mov qword ptr [rbx + rax], 0
      0x5b,                                           // pop rbx
      0xc3,                                           // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(shlWrapStoreBad.ok, false);
  if (!shlWrapStoreBad.ok) assert.equal(shlWrapStoreBad.code, "core-callee-saved-clobbered");

  // Negative 9: repeated 64-bit `add rax, rax` wraps a 32-bit unsigned value past 2^64 into a negative index -> MUST invalidate.
  const repeatedAdds: number[] = [];
  for (let k = 0; k < 33; k++) repeatedAdds.push(0x48, 0x01, 0xc0); // 33x `add rax, rax`
  const repeatedAddWrapBad = verifyCore({
    isa: "x86_64",
    entryMode: "leaf",
    nonStackPtrRegs: ["rdi"],
    bytes: [
      0x53,                                           // push rbx
      0x48, 0x89, 0xfb,                               // mov rbx, rdi
      0xb8, 0xff, 0xff, 0xff, 0xff,                   // mov eax, 0xffffffff
      ...repeatedAdds,                                // wraps past 2^64 -> negative 64-bit offset!
      0x48, 0xc7, 0x04, 0x03, 0x00, 0x00, 0x00, 0x00, // mov qword ptr [rbx + rax], 0
      0x5b,                                           // pop rbx
      0xc3,                                           // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(repeatedAddWrapBad.ok, false);
  if (!repeatedAddWrapBad.ok) assert.equal(repeatedAddWrapBad.code, "core-callee-saved-clobbered");

  // Negative 10: repeated 64-bit `shl rax, 5` chains past 64 bits -> MUST invalidate.
  const chainedShlWrapBad = verifyCore({
    isa: "x86_64",
    entryMode: "leaf",
    nonStackPtrRegs: ["rdi"],
    bytes: [
      0x53,                                           // push rbx
      0x48, 0x89, 0xfb,                               // mov rbx, rdi
      0xb8, 0xf8, 0xff, 0xff, 0xff,                   // mov eax, 0xfffffff8
      0x48, 0xc1, 0xe0, 0x05,                         // shl rax, 5
      0x48, 0xc1, 0xe0, 0x05,                         // shl rax, 5
      0x48, 0xc1, 0xe0, 0x05,                         // shl rax, 5
      0x48, 0xc1, 0xe0, 0x05,                         // shl rax, 5
      0x48, 0xc1, 0xe0, 0x05,                         // shl rax, 5
      0x48, 0xc1, 0xe0, 0x05,                         // shl rax, 5
      0x48, 0xc1, 0xe0, 0x05,                         // shl rax, 5 (exceeds 64 bits -> negative!)
      0x48, 0xc7, 0x04, 0x03, 0x00, 0x00, 0x00, 0x00, // mov qword ptr [rbx + rax], 0
      0x5b,                                           // pop rbx
      0xc3,                                           // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(chainedShlWrapBad.ok, false);
  if (!chainedShlWrapBad.ok) assert.equal(chainedShlWrapBad.code, "core-callee-saved-clobbered");

  // Negative 11: unbounded loop `add rax, 0x7fffffff` wraps past 2^64 -> MUST invalidate.
  const loopAddWrapBad = verifyCore({
    isa: "x86_64",
    entryMode: "leaf",
    nonStackPtrRegs: ["rdi"],
    bytes: [
      0x53,                                           // push rbx
      0x48, 0x89, 0xfb,                               // mov rbx, rdi
      0x31, 0xc0,                                     // xor eax, eax
      0x48, 0x05, 0xff, 0xff, 0xff, 0x7f,             // loop: add rax, 0x7fffffff (6 B)
      0xff, 0xc9,                                     // dec ecx (2 B)
      0x75, 0xf6,                                     // jnz loop (-10 B)
      0x48, 0xc7, 0x04, 0x03, 0x00, 0x00, 0x00, 0x00, // mov qword ptr [rbx + rax], 0
      0x5b,                                           // pop rbx
      0xc3,                                           // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(loopAddWrapBad.ok, false);
  if (!loopAddWrapBad.ok) assert.equal(loopAddWrapBad.code, "core-callee-saved-clobbered");

  // Negative 12: three-operand `imul rax, rsi, -8` produces a negative offset even when old `rax == 0` -> MUST invalidate.
  const imul3NegImmBad = verifyCore({
    isa: "x86_64",
    entryMode: "leaf",
    nonStackPtrRegs: ["rdi"],
    nonStackIntRegs: ["rsi"],
    bytes: [
      0x53,                                           // push rbx
      0x48, 0x89, 0xfb,                               // mov rbx, rdi
      0x31, 0xc0,                                     // xor eax, eax (old dst bound = 0)
      0x48, 0x6b, 0xc6, 0xf8,                         // imul rax, rsi, -8 (signed negative immediate!)
      0x48, 0xc7, 0x04, 0x03, 0x00, 0x00, 0x00, 0x00, // mov qword ptr [rbx + rax], 0
      0x5b,                                           // pop rbx
      0xc3,                                           // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(imul3NegImmBad.ok, false);
  if (!imul3NegImmBad.ok) assert.equal(imul3NegImmBad.code, "core-callee-saved-clobbered");

  // Negative 13: `shr rax, 64` masks count by `& 63` to 0 (hardware no-op), so repeated `add rax, rax; shr rax, 64` wraps -> MUST invalidate.
  const maskedShrLoopBytes: number[] = [];
  for (let k = 0; k < 33; k++) {
    maskedShrLoopBytes.push(0x48, 0x01, 0xc0);       // add rax, rax
    maskedShrLoopBytes.push(0x48, 0xc1, 0xe8, 0x40); // shr rax, 64 (masked to 0 on x86-64!)
  }
  const maskedShrWrapBad = verifyCore({
    isa: "x86_64",
    entryMode: "leaf",
    nonStackPtrRegs: ["rdi"],
    bytes: [
      0x53,                                           // push rbx
      0x48, 0x89, 0xfb,                               // mov rbx, rdi
      0xb8, 0xff, 0xff, 0xff, 0xff,                   // mov eax, 0xffffffff
      ...maskedShrLoopBytes,
      0x48, 0xc7, 0x04, 0x03, 0x00, 0x00, 0x00, 0x00, // mov qword ptr [rbx + rax], 0
      0x5b,                                           // pop rbx
      0xc3,                                           // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(maskedShrWrapBad.ok, false);
  if (!maskedShrWrapBad.ok) assert.equal(maskedShrWrapBad.code, "core-callee-saved-clobbered");

  // Negative 14: memory `bts`/`btr`/`btc [rbx], rax` adds a signed bit offset (`rax >> 3`) to
  // the nominal base address and can overwrite saved stack slots -> MUST invalidate savedSlots.
  for (const [label, opByte] of [
    ["bts", 0xab],
    ["btr", 0xb3],
    ["btc", 0xbb],
  ] as const) {
    const bitTestStoreBad = verifyCore({
      isa: "x86_64",
      entryMode: "leaf",
      nonStackPtrRegs: ["rdi"],
      bytes: [
        0x53,                                     // push rbx
        0x48, 0x89, 0xfb,                         // mov rbx, rdi
        0x48, 0xc7, 0xc0, 0xc0, 0xff, 0xff, 0xff, // mov rax, -64 (bit offset -> -8 bytes!)
        0x48, 0x0f, opByte, 0x03,                 // bts/btr/btc qword ptr [rbx], rax
        0x5b,                                     // pop rbx
        0xc3,                                     // ret
      ],
      allowedHostSlots: [],
    });
    assert.equal(bitTestStoreBad.ok, false, `${label} [rbx], rax with negative bit offset must invalidate savedSlots`);
    if (!bitTestStoreBad.ok) assert.equal(bitTestStoreBad.code, "core-callee-saved-clobbered");
  }

  // Negative 15: 8-bit and 16-bit partial-register writes leave upper bits of `rax` untouched,
  // so a negative 64-bit offset (`mov rax, -8`) survives `mov al, 0` / `mov ax, 0` / `mov al, [rdi]` /
  // `sete al` / `movzx ax, [rdi]` -> MUST drop provenance and invalidate savedSlots.
  for (const [label, partialInsn] of [
    ["mov al, 0", [0xb0, 0x00]],
    ["mov ax, 0", [0x66, 0xb8, 0x00, 0x00]],
    ["mov al, [rdi]", [0x8a, 0x07]],
    ["cmp+sete al", [0x39, 0xff, 0x0f, 0x94, 0xc0]],
    ["movzx ax, [rdi]", [0x66, 0x0f, 0xb6, 0x07]],
  ] as const) {
    const partialWriteBad = verifyCore({
      isa: "x86_64",
      entryMode: "leaf",
      nonStackPtrRegs: ["rdi"],
      bytes: [
        0x53,                                           // push rbx
        0x48, 0x89, 0xfb,                               // mov rbx, rdi
        0x48, 0xc7, 0xc0, 0xf8, 0xff, 0xff, 0xff,       // mov rax, -8 (upper bits all 1s!)
        ...partialInsn,                                 // partial 8/16-bit write leaves upper bits negative!
        0x48, 0xc7, 0x04, 0x03, 0x00, 0x00, 0x00, 0x00, // mov qword ptr [rbx + rax], 0
        0x5b,                                           // pop rbx
        0xc3,                                           // ret
      ],
      allowedHostSlots: [],
    });
    assert.equal(partialWriteBad.ok, false, `${label} after mov rax,-8 must drop provenance and invalidate savedSlots`);
    if (!partialWriteBad.ok) assert.equal(partialWriteBad.code, "core-callee-saved-clobbered");
  }
});

test("verifyCore enforces closed per-instruction CPU level and feature allowlists across x86-64 and AArch64", () => {
  // 1. AVX2 (`vpxor ymm0, ymm0, ymm0; vpaddd ymm0, ymm0, ymm0; ret`): refused at v1 & v2, accepted at v3.
  const avx2Core = [0xc5, 0xfd, 0xef, 0xc0, 0xc5, 0xfd, 0xfe, 0xc0, 0xc3];
  const rAvx2Default = verifyCore({ isa: "x86_64", bytes: avx2Core, allowedHostSlots: [] });
  assert.equal(rAvx2Default.ok, false);
  if (!rAvx2Default.ok) assert.equal(rAvx2Default.code, "core-cpu-level-exceeded");

  const rAvx2V2 = verifyCore({ isa: "x86_64", bytes: avx2Core, allowedHostSlots: [], cpuLevel: "x86-64-v2" });
  assert.equal(rAvx2V2.ok, false);
  if (!rAvx2V2.ok) assert.equal(rAvx2V2.code, "core-cpu-level-exceeded");

  const rAvx2V3 = verifyCore({ isa: "x86_64", bytes: avx2Core, allowedHostSlots: [], cpuLevel: "x86-64-v3" });
  assert.equal(rAvx2V3.ok, true, rAvx2V3.ok ? "" : rAvx2V3.message);
  if (rAvx2V3.ok) assert.equal(rAvx2V3.cpuLevel, "x86-64-v3");

  // 2. x86-64-v2 (`popcnt rax, rdi; ret`): refused at v1, accepted at v2.
  const popcntCore = [0xf3, 0x48, 0x0f, 0xb8, 0xc7, 0xc3];
  const rPopV1 = verifyCore({ isa: "x86_64", bytes: popcntCore, allowedHostSlots: [] });
  assert.equal(rPopV1.ok, false);
  if (!rPopV1.ok) assert.equal(rPopV1.code, "core-cpu-level-exceeded");

  const rPopV2 = verifyCore({ isa: "x86_64", bytes: popcntCore, allowedHostSlots: [], cpuLevel: "x86-64-v2" });
  assert.equal(rPopV2.ok, true, rPopV2.ok ? "" : rPopV2.message);

  // 3. BMI1 / x86-64-v3 (`tzcnt rax, rdi; ret`): refused at v1 & v2, accepted at v3.
  const tzcntCore = [0xf3, 0x48, 0x0f, 0xbc, 0xc7, 0xc3];
  const rTzV2 = verifyCore({ isa: "x86_64", bytes: tzcntCore, allowedHostSlots: [], cpuLevel: "x86-64-v2" });
  assert.equal(rTzV2.ok, false);
  if (!rTzV2.ok) assert.equal(rTzV2.code, "core-cpu-level-exceeded");

  const rTzV3 = verifyCore({ isa: "x86_64", bytes: tzcntCore, allowedHostSlots: [], cpuLevel: "x86-64-v3" });
  assert.equal(rTzV3.ok, true, rTzV3.ok ? "" : rTzV3.message);

  // 4. EVEX / x86-64-v4 (`vpxorq zmm0, zmm0, zmm0; ret`): refused at v3, accepted at v4.
  const avx512Core = [0x62, 0xf1, 0xfd, 0x48, 0xef, 0xc0, 0xc3];
  const r512V3 = verifyCore({ isa: "x86_64", bytes: avx512Core, allowedHostSlots: [], cpuLevel: "x86-64-v3" });
  assert.equal(r512V3.ok, false);
  if (!r512V3.ok) assert.equal(r512V3.code, "core-cpu-level-exceeded");

  const r512V4 = verifyCore({ isa: "x86_64", bytes: avx512Core, allowedHostSlots: [], cpuLevel: "x86-64-v4" });
  assert.equal(r512V4.ok, true, r512V4.ok ? "" : r512V4.message);

  // 5. SSSE3 (`pxor xmm0, xmm0; pshufb xmm0, xmm0; ret`): requires x86-64-v2, refused at v1, accepted at v2!
  const ssse3Core = [0x66, 0x0f, 0xef, 0xc0, 0x66, 0x0f, 0x38, 0x00, 0xc0, 0xc3];
  const rSsse3V1 = verifyCore({ isa: "x86_64", bytes: ssse3Core, allowedHostSlots: [] });
  assert.equal(rSsse3V1.ok, false);
  if (!rSsse3V1.ok) assert.equal(rSsse3V1.code, "core-cpu-level-exceeded");

  const rSsse3V2 = verifyCore({ isa: "x86_64", bytes: ssse3Core, allowedHostSlots: [], cpuLevel: "x86-64-v2" });
  assert.equal(rSsse3V2.ok, true, rSsse3V2.ok ? "" : rSsse3V2.message);

  // 6. Optional AArch64 HWCAP feature (ARMv8.1 LSE `ldadd x1, x2, [x0]; ret`): baseline sequential
  // atomics are admitted, so ARMv8.1 LSE fails closed on the disallowed `hwcap_atomics` CPU feature.
  const armLse = [0x02, 0x00, 0x21, 0xf8, 0xc0, 0x03, 0x5f, 0xd6];
  const rArmLse = verifyCore({ isa: "aarch64", bytes: armLse, allowedHostSlots: [] });
  assert.equal(rArmLse.ok, false);
  if (!rArmLse.ok) assert.equal(rArmLse.code, "core-cpu-feature-disallowed");

  // 7. Unknown / cross-ISA cpuLevel rejected fail-closed.
  const rBadX64 = verifyCore({ isa: "x86_64", bytes: [0x31, 0xc0, 0xc3], allowedHostSlots: [], cpuLevel: "armv8.0-a" });
  assert.equal(rBadX64.ok, false);
  if (!rBadX64.ok) assert.equal(rBadX64.code, "core-unknown-cpu-level");

  const rBadArm = verifyCore({ isa: "aarch64", bytes: [0xc0, 0x03, 0x5f, 0xd6], allowedHostSlots: [], cpuLevel: "x86-64-v3" });
  assert.equal(rBadArm.ok, false);
  if (!rBadArm.ok) assert.equal(rBadArm.code, "core-unknown-cpu-level");

  // 8. Baseline x86-64-v1 SSE2 (`pxor xmm0, xmm0; ret`) and armv8.0-a NEON (`eor v0.16b, v0.16b, v0.16b; ret`) pass!
  const rSse2 = verifyCore({ isa: "x86_64", bytes: [0x66, 0x0f, 0xef, 0xc0, 0xc3], allowedHostSlots: [] });
  assert.equal(rSse2.ok, true, rSse2.ok ? "" : rSse2.message);

  const rNeon = verifyCore({ isa: "aarch64", bytes: [0x00, 0xe4, 0x00, 0x4f, 0xc0, 0x03, 0x5f, 0xd6], allowedHostSlots: [] });
  assert.equal(rNeon.ok, true, rNeon.ok ? "" : rNeon.message);

  // 9. packLinuxPortableElf refuses AVX2 at default x86-64-v1, admits x86-64-v3 with pinned CPUID/XGETBV gate, and refuses unknown levels.
  const rPackAvxDefault = packLinuxPortableElf({ coreBytes: avx2Core, allowedHostSlots: [] });
  assert.equal(rPackAvxDefault.ok, false);
  if (!rPackAvxDefault.ok) assert.equal(rPackAvxDefault.code, "core-cpu-level-exceeded");

  const rPackV3 = packLinuxPortableElf({ coreBytes: avx2Core, allowedHostSlots: [], cpuLevel: "x86-64-v3" });
  assert.equal(rPackV3.ok, true, rPackV3.ok ? "" : rPackV3.message);
  if (rPackV3.ok) {
    // Entry point must be the pinned startup CPUID/XGETBV gate at 0x3800, not _start (0x1000).
    const view = new DataView(rPackV3.image.buffer, rPackV3.image.byteOffset, rPackV3.image.byteLength);
    assert.equal(view.getUint32(24, true), 0x3800);
  }

  const rPackBadCpu = packLinuxPortableElf({ coreBytes: avx2Core, allowedHostSlots: [], cpuLevel: "x86-64-v9" });
  assert.equal(rPackBadCpu.ok, false);
  if (!rPackBadCpu.ok) assert.equal(rPackBadCpu.code, "core-unknown-cpu-level");

  // 10. CLI `xplat-verify` defaults to x86-64-v1 (refusing AVX2) and admits AVX2 with `--cpu-level x86-64-v3`
  //     binding `cpu_level` into `verified_subject_digest`.
  const tmpDir = mkdtempSync(join(tmpdir(), "xplat-cpu-level-"));
  try {
    const avxHexPath = join(tmpDir, "avx2.hex");
    writeFileSync(avxHexPath, "c5 fd ef c0 c5 fd fe c0 c3\n");
    const cliDefault = runXplatVerifyCommand(["--isa", "x86_64", "--file", avxHexPath, "--entry", "leaf"]);
    assert.equal(cliDefault.status, 1);
    assert.equal(JSON.parse(cliDefault.json ?? "{}").code, "core-cpu-level-exceeded");

    const cliV3 = runXplatVerifyCommand([
      "--isa", "x86_64", "--file", avxHexPath, "--entry", "leaf", "--cpu-level", "x86-64-v3",
    ]);
    assert.equal(cliV3.status, 0, cliV3.json ?? cliV3.error);
    const v3Json = JSON.parse(cliV3.json ?? "{}");
    assert.equal(v3Json.ok, true);
    assert.equal(v3Json.cpu_level, "x86-64-v3");

    const cliV4 = runXplatVerifyCommand([
      "--isa", "x86_64", "--file", avxHexPath, "--entry", "leaf", "--cpu-level", "x86-64-v4",
    ]);
    assert.equal(cliV4.status, 0, cliV4.json ?? cliV4.error);
    const v4Json = JSON.parse(cliV4.json ?? "{}");
    assert.equal(v4Json.cpu_level, "x86-64-v4");
    assert.notEqual(v3Json.verified_subject_digest, v4Json.verified_subject_digest);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("security review: partial XMM copy invalidates wider YMM and ZMM definedness aliases", () => {
  // 1. AVX2 (x86-64-v3): define ymm2, define only lane 0 of xmm9 via sqrtss, copy xmm9 -> xmm2 via movaps,
  //    then read ymm2 via vpaddd -> MUST refuse because bits [127:32] of ymm2 are now undefined!
  const partialYmmBad = verifyCore({
    isa: "x86_64",
    entryMode: "leaf",
    cpuLevel: "x86-64-v3",
    bytes: [
      0xc5, 0xed, 0xef, 0xd2,       // vpxor ymm2, ymm2, ymm2 (defines xmm2, ymm2, zmm2)
      0xf3, 0x44, 0x0f, 0x51, 0xc8, // sqrtss xmm9, xmm0 (defines ONLY xmm9:s0)
      0x41, 0x0f, 0x28, 0xd1,       // movaps xmm2, xmm9 (partial XMM copy -> must invalidate ymm2/zmm2!)
      0xc5, 0xed, 0xfe, 0xc2,       // vpaddd ymm0, ymm2, ymm2 (reads full ymm2!)
      0xc3,                         // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(partialYmmBad.ok, false, "partial XMM copy must invalidate YMM definedness");
  if (!partialYmmBad.ok) assert.equal(partialYmmBad.code, "core-clobbered-reg-read");

  // 2. AVX-512 (x86-64-v4): same check for ZMM definedness alias.
  const partialZmmBad = verifyCore({
    isa: "x86_64",
    entryMode: "leaf",
    cpuLevel: "x86-64-v4",
    bytes: [
      0x62, 0xf1, 0xed, 0x48, 0xef, 0xd2, // vpxorq zmm2, zmm2, zmm2 (defines xmm2, ymm2, zmm2)
      0x62, 0xf1, 0xfd, 0x48, 0xef, 0xc0, // vpxorq zmm0, zmm0, zmm0 (defines zmm0)
      0xf3, 0x44, 0x0f, 0x51, 0xc8,       // sqrtss xmm9, xmm0 (defines ONLY xmm9:s0)
      0x41, 0x0f, 0x28, 0xd1,             // movaps xmm2, xmm9 (partial XMM copy -> must invalidate zmm2!)
      0x62, 0xf1, 0xfd, 0x48, 0xef, 0xc2, // vpxorq zmm0, zmm0, zmm2 (reads full zmm2!)
      0xc3,                               // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(partialZmmBad.ok, false, "partial XMM copy must invalidate ZMM definedness");
  if (!partialZmmBad.ok) assert.equal(partialZmmBad.code, "core-clobbered-reg-read");

  // 3. Positive control: full 128-bit XMM copy (`xorps xmm9, xmm9; movaps xmm2, xmm9`) preserves defined ymm2.
  const fullCopyYmmOk = verifyCore({
    isa: "x86_64",
    entryMode: "leaf",
    cpuLevel: "x86-64-v3",
    bytes: [
      0xc5, 0xed, 0xef, 0xd2,       // vpxor ymm2, ymm2, ymm2
      0x45, 0x0f, 0x57, 0xc9,       // xorps xmm9, xmm9 (defines full 128-bit xmm9)
      0x41, 0x0f, 0x28, 0xd1,       // movaps xmm2, xmm9 (legacy SSE preserves upper 128 bits of ymm2)
      0xc5, 0xed, 0xfe, 0xc2,       // vpaddd ymm0, ymm2, ymm2
      0xc3,                         // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(fullCopyYmmOk.ok, true, fullCopyYmmOk.ok ? "" : fullCopyYmmOk.message);
});
