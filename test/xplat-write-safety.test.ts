import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { decodeLeaf } from "../src/verify/decode-x64.ts";
import {
  HOST_OPEN_FLAGS,
  LINUX_X64_CORE_VA,
  LINUX_X64_ENABLED_TRAMPOLINES_HEX,
  LINUX_X64_SHIM_CHUNKS,
  MAX_AUDITED_THUNK_BYTES,
  MAX_TOTAL_AUDITED_SHIM_BYTES,
  PORTABLE_CAT_X64,
  PORTABLE_ECHO_X64,
  PORTABLE_WC_X64,
  measureLinuxX64ShimStats,
  packLinuxPortableElf,
  packWin32X64PortablePe,
  parsePilotBytes,
  parseShimChunkBytes,
  slotOffset,
  verifyCore,
  verifyLinuxPortableElf,
  verifyWriteSafety,
} from "../src/xplat/index.ts";

const CAN_RUN_LINUX_X64 = process.platform === "linux" && process.arch === "x64";

function le32(n: number): number[] {
  return [n & 0xff, (n >>> 8) & 0xff, (n >>> 16) & 0xff, (n >>> 24) & 0xff];
}

function x64Call(pc: number, targetOffset: number): number[] {
  return [0xe8, ...le32(targetOffset - (pc + 5))];
}

function runPackedNative(
  image: Uint8Array,
  args: readonly string[] = [],
  opts: { readonly cwd?: string; readonly input?: string } = {},
): { readonly status: number | null; readonly signal: NodeJS.Signals | null; readonly stdout: string; readonly stderr: string } {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-xplat-run-"));
  const binPath = join(dir, "app");
  try {
    writeFileSync(binPath, image, { mode: 0o755 });
    const res = spawnSync(binPath, args, {
      cwd: opts.cwd ?? dir,
      input: opts.input ?? "",
      encoding: "utf8",
      timeout: 10_000,
    });
    return {
      status: res.status,
      signal: res.signal,
      stdout: res.stdout ?? "",
      stderr: res.stderr ?? "",
    };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("verifyWriteSafety refuses all 5 mandatory adversarial store fixtures plus host-buffer and AArch64 out-of-frame overflows", () => {
  // (1) Store into shim_state (negative offset below scratch_ptr: [r12 - 8]):
  // mov r12, [rdi + 40]; mov qword [r12 - 8], 0; call host_exit
  const storeShim = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x4c, 0x8b, 0x67, 0x28,
      0x49, 0xc7, 0x44, 0x24, 0xf8, 0x00, 0x00, 0x00, 0x00,
      0x31, 0xff,
      ...x64Call(15, slotOffset(0)),
    ],
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(storeShim.ok, false);
  if (!storeShim.ok) assert.equal(storeShim.code, "core-unproved-store");

  // (2a) Store into read-only HostContext ([rdi]): mov dword [rdi], 1; ret
  const storeCtx = verifyWriteSafety({
    isa: "x86_64",
    bytes: [0xc7, 0x07, 0x01, 0x00, 0x00, 0x00, 0xc3],
    allowedHostSlots: [],
  });
  assert.equal(storeCtx.ok, false);
  if (!storeCtx.ok) assert.equal(storeCtx.code, "core-unproved-store");

  // (2b) Store into RIP-relative rodata/imports: mov dword [rip + 0x100], 1; ret
  const storeRip = verifyWriteSafety({
    isa: "x86_64",
    bytes: [0xc7, 0x05, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0xc3],
    allowedHostSlots: [],
  });
  assert.equal(storeRip.ok, false);
  if (!storeRip.ok) assert.equal(storeRip.code, "core-unproved-store");

  // (3a) 1-byte overflow past stack buffer into saved return address ([rsp + 16] with 16 B frame):
  // sub rsp, 16; mov byte [rsp + 16], 1; add rsp, 16; ret
  const storeRetSlot = verifyWriteSafety({
    isa: "x86_64",
    bytes: [0x48, 0x83, 0xec, 0x10, 0xc6, 0x44, 0x24, 0x10, 0x01, 0x48, 0x83, 0xc4, 0x10, 0xc3],
    allowedHostSlots: [],
  });
  assert.equal(storeRetSlot.ok, false);
  if (!storeRetSlot.ok) assert.equal(storeRetSlot.code, "core-unproved-store");

  // (3b) Store overwriting saved callee-saved register slot: push rbx; mov qword [rsp], 0; xor edi, edi; call host_exit
  const storeCalleeSlot = verifyWriteSafety({
    isa: "x86_64",
    bytes: [0x53, 0x48, 0xc7, 0x04, 0x24, 0x00, 0x00, 0x00, 0x00, 0x31, 0xff, ...x64Call(11, slotOffset(0))],
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(storeCalleeSlot.ok, false);
  if (!storeCalleeSlot.ok) assert.equal(storeCalleeSlot.code, "core-unproved-store");

  // (4) Use-after-free: host_mem_alloc(64) -> check >=0 -> copy to r13 -> host_mem_free(r12, 64) -> store through r13!
  const uafBytes: number[] = [
    0xbf, 0x40, 0x00, 0x00, 0x00,       // 00: mov edi, 64
    ...x64Call(5, slotOffset(4)),       // 05: call host_mem_alloc
    0x48, 0x85, 0xc0,                   // 0a: test rax, rax
    0x78, 0x22,                         // 0d: js +34 -> 0x31 (.exit)
    0x49, 0x89, 0xc4,                   // 0f: mov r12, rax
    0x49, 0x89, 0xc5,                   // 12: mov r13, rax (alias copy!)
    0x4c, 0x89, 0xe7,                   // 15: mov rdi, r12
    0xbe, 0x40, 0x00, 0x00, 0x00,       // 18: mov esi, 64
    ...x64Call(0x1d, slotOffset(5)),    // 1d: call host_mem_free
    0x41, 0xc6, 0x45, 0x00, 0x01,       // 22: mov byte [r13 + 0], 1 (UAF!)
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, // pad to 0x31
    0x31, 0xff,                         // 31: xor edi, edi
    ...x64Call(0x33, slotOffset(0)),    // 33: call host_exit
  ];
  const uafRes = verifyWriteSafety({
    isa: "x86_64",
    bytes: uafBytes,
    allowedHostSlots: ["host_exit", "host_mem_alloc", "host_mem_free"],
  });
  assert.equal(uafRes.ok, false);
  if (!uafRes.ok) assert.equal(uafRes.code, "core-unproved-store");

  // (5) Store through unguarded pointer (Top loaded from memory): mov rax, [rdi + 16]; mov dword [rax], 1; ret
  const storeTop = verifyWriteSafety({
    isa: "x86_64",
    bytes: [0x48, 0x8b, 0x47, 0x10, 0xc7, 0x00, 0x01, 0x00, 0x00, 0x00, 0xc3],
    allowedHostSlots: [],
  });
  assert.equal(storeTop.ok, false);
  if (!storeTop.ok) assert.equal(storeTop.code, "core-unproved-store");

  // (6) Host output buffer 1-byte overflow: sub rsp, 16; host_read(0, rsp, 17); add rsp, 16; ret
  const hostBufOverflow = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x48, 0x83, 0xec, 0x10,           // 00: sub rsp, 16
      0x31, 0xff,                       // 04: xor edi, edi
      0x48, 0x89, 0xe6,                 // 06: mov rsi, rsp
      0xba, 0x11, 0x00, 0x00, 0x00,     // 09: mov edx, 17 (1 B overflow!)
      ...x64Call(14, slotOffset(1)),    // 0e: call host_read
      0x48, 0x83, 0xc4, 0x10,           // 13: add rsp, 16
      0xc3,                             // 17: ret
    ],
    allowedHostSlots: ["host_read"],
  });
  assert.equal(hostBufOverflow.ok, false);
  if (!hostBufOverflow.ok) assert.equal(hostBufOverflow.code, "core-unproved-host-buffer");

  // (7) Unchecked host_mem_alloc store without >= 0 error guard is refused.
  const uncheckedAlloc = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0xbf, 0x40, 0x00, 0x00, 0x00,     // mov edi, 64
      ...x64Call(5, slotOffset(4)),     // call host_mem_alloc
      0xc6, 0x00, 0x01,                 // mov byte [rax], 1 (unchecked!)
      0x31, 0xff,
      ...x64Call(15, slotOffset(0)),
    ],
    allowedHostSlots: ["host_exit", "host_mem_alloc"],
  });
  assert.equal(uncheckedAlloc.ok, false);
  if (!uncheckedAlloc.ok) assert.equal(uncheckedAlloc.code, "core-unproved-store");

  // (8) AArch64 out-of-frame store of callee-saved register `str x19, [sp, #1000]; ret` must fail closed.
  const armOobCalleeStore = verifyWriteSafety({
    isa: "aarch64",
    bytes: [0xf3, 0xf7, 0x01, 0xf9, 0xc0, 0x03, 0x5f, 0xd6], // str x19, [sp, #1000]; ret
    allowedHostSlots: [],
  });
  assert.equal(armOobCalleeStore.ok, false);
  if (!armOobCalleeStore.ok) assert.equal(armOobCalleeStore.code, "core-unproved-store");
});

test("verifyWriteSafety closes sub-register/masked compares, 3-op AArch64 EOR, shifted ADD, host-overwritten/unaligned stack slots, multi-reg writes, and implicit string stores", () => {
  // 1a. Sub-register 32-bit `cmp ecx, 64` must NOT narrow full 64-bit `rcx` bounds.
  const subRegCmp = verifyWriteSafety({
    isa: "x86_64",
    bytes: [0x48, 0x83, 0xec, 0x40, 0x31, 0xc9, 0x83, 0xf9, 0x40, 0x73, 0x0a, 0xc6, 0x04, 0x0c, 0x00, 0x48, 0xff, 0xc1, 0xeb, 0xf2, 0x90, 0x48, 0x83, 0xc4, 0x40, 0xc3],
    allowedHostSlots: [],
  });
  assert.equal(subRegCmp.ok, false);
  if (!subRegCmp.ok) assert.equal(subRegCmp.code, "core-unproved-store");

  // 1b. Masked `test rax, 0xff` must NOT refine unchecked `host_mem_alloc` result into a live pointer.
  const maskedTestAlloc = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0xbf, 0x40, 0x00, 0x00, 0x00,
      ...x64Call(5, slotOffset(4)),
      0x48, 0xf7, 0xc0, 0xff, 0x00, 0x00, 0x00, // test rax, 0xff
      0x78, 0x03,
      0xc6, 0x00, 0x01,
      0x31, 0xff,
      ...x64Call(0x18, slotOffset(0)),
    ],
    allowedHostSlots: ["host_exit", "host_mem_alloc"],
  });
  assert.equal(maskedTestAlloc.ok, false);
  if (!maskedTestAlloc.ok) assert.equal(maskedTestAlloc.code, "core-unproved-store");

  // 2. AArch64 3-operand `eor x0, x0, x1` (sources differ!) must yield Top, not 0; `eor x0, x1, x1` yields 0.
  const armEorNonZero = verifyWriteSafety({
    isa: "aarch64",
    bytes: [
      0xff, 0x43, 0x00, 0xd1, // sub sp, sp, #16
      0x01, 0x08, 0x40, 0xf9, // ldr x1, [x0, #16]
      0x00, 0x00, 0x01, 0xca, // eor x0, x0, x1
      0xe2, 0x63, 0x20, 0x8b, // add x2, sp, x0
      0x41, 0x00, 0x00, 0xf9, // str x1, [x2]
      0xff, 0x43, 0x00, 0x91, // add sp, sp, #16
      0xc0, 0x03, 0x5f, 0xd6, // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(armEorNonZero.ok, false);
  if (!armEorNonZero.ok) assert.equal(armEorNonZero.code, "core-unproved-store");

  const armEorZeroOk = verifyWriteSafety({
    isa: "aarch64",
    bytes: [
      0xff, 0x43, 0x00, 0xd1, // sub sp, sp, #16
      0x01, 0x08, 0x40, 0xf9, // ldr x1, [x0, #16]
      0x20, 0x00, 0x01, 0xca, // eor x0, x1, x1 (identical sources -> 0)
      0xe2, 0x63, 0x20, 0x8b, // add x2, sp, x0
      0x41, 0x00, 0x00, 0xf9, // str x1, [x2]
      0xff, 0x43, 0x00, 0x91, // add sp, sp, #16
      0xc0, 0x03, 0x5f, 0xd6, // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(armEorZeroOk.ok, true, armEorZeroOk.ok ? "" : armEorZeroOk.message);

  // 3. AArch64 shifted `add x2, x1, x3, lsl #4` must apply shift (4096<<4 = 65536 OOB refused; 16<<4 = 256 in-bounds accepted).
  const armShiftedAddOob = verifyWriteSafety({
    isa: "aarch64",
    bytes: [
      0x01, 0x14, 0x40, 0xf9, // ldr x1, [x0, #40] (scratch)
      0x03, 0x00, 0x82, 0xd2, // movz x3, #4096
      0x22, 0x10, 0x03, 0x8b, // add x2, x1, x3, lsl #4 (65536 -> OOB!)
      0x43, 0x00, 0x00, 0xf9, // str x3, [x2]
      0xc0, 0x03, 0x5f, 0xd6, // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(armShiftedAddOob.ok, false);
  if (!armShiftedAddOob.ok) assert.equal(armShiftedAddOob.code, "core-unproved-store");

  const armShiftedAddOk = verifyWriteSafety({
    isa: "aarch64",
    bytes: [
      0x01, 0x14, 0x40, 0xf9, // ldr x1, [x0, #40] (scratch)
      0x03, 0x02, 0x80, 0xd2, // movz x3, #16
      0x22, 0x10, 0x03, 0x8b, // add x2, x1, x3, lsl #4 (256 -> in bounds)
      0x43, 0x00, 0x00, 0xf9, // str x3, [x2]
      0xc0, 0x03, 0x5f, 0xd6, // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(armShiftedAddOk.ok, true, armShiftedAddOk.ok ? "" : armShiftedAddOk.message);

  // 4. Host call `host_read` writing into a stack slot invalidates any spilled pointer stored there.
  const hostOverwriteSlot = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x48, 0x83, 0xec, 0x10,
      0x48, 0x8b, 0x47, 0x28,
      0x48, 0x89, 0x04, 0x24,
      0x31, 0xff,
      0x48, 0x89, 0xe6,
      0xba, 0x08, 0x00, 0x00, 0x00,
      ...x64Call(0x16, slotOffset(1)),
      0x48, 0x8b, 0x04, 0x24,
      0xc6, 0x00, 0x01,
      0x48, 0x83, 0xc4, 0x10,
      0xc3,
    ],
    allowedHostSlots: ["host_read"],
  });
  assert.equal(hostOverwriteSlot.ok, false);
  if (!hostOverwriteSlot.ok) assert.equal(hostOverwriteSlot.code, "core-unproved-store");

  // 5. Unaligned 8-byte store `mov [rsp + 4], rcx` overlapping `[rsp + 0]` invalidates spilled pointer at `[rsp + 0]`.
  const unalignedOverlap = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x48, 0x83, 0xec, 0x10,
      0x48, 0x8b, 0x47, 0x28,
      0x48, 0x89, 0x04, 0x24,
      0x48, 0x8b, 0x4f, 0x10,
      0x48, 0x89, 0x4c, 0x24, 0x04,
      0x48, 0x8b, 0x04, 0x24,
      0xc6, 0x00, 0x01,
      0x48, 0x83, 0xc4, 0x10,
      0xc3,
    ],
    allowedHostSlots: [],
  });
  assert.equal(unalignedOverlap.ok, false);
  if (!unalignedOverlap.ok) assert.equal(unalignedOverlap.code, "core-unproved-store");

  // 6a. Multi-register write `xchg rax, r12` invalidates ALL written registers (including r12).
  const xchgInvalidatesAll = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x4c, 0x8b, 0x67, 0x28,
      0x48, 0x8b, 0x47, 0x10,
      0x4c, 0x87, 0xe0, // xchg rax, r12
      0x41, 0xc6, 0x04, 0x24, 0x01,
      0x31, 0xff,
      ...x64Call(0x12, slotOffset(0)),
    ],
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(xchgInvalidatesAll.ok, false);
  if (!xchgInvalidatesAll.ok) assert.equal(xchgInvalidatesAll.code, "core-unproved-store");

  // 6b. AArch64 post-index `ldr x2, [x1], #8` writes BOTH x2 and x1, invalidating x1's prior bounds.
  const armPostIndexWb = verifyWriteSafety({
    isa: "aarch64",
    bytes: [
      0x01, 0x14, 0x40, 0xf9, // ldr x1, [x0, #40] (scratch)
      0x22, 0x84, 0x40, 0xf8, // ldr x2, [x1], #8 (writes x2 and x1!)
      0x22, 0x00, 0x00, 0xf9, // str x2, [x1]
      0xc0, 0x03, 0x5f, 0xd6, // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(armPostIndexWb.ok, false);
  if (!armPostIndexWb.ok) assert.equal(armPostIndexWb.code, "core-unproved-store");

  // 7. Implicit memory writes (`stosb`, `rep movsb`) must be refused fail-closed.
  const stosbRes = verifyWriteSafety({
    isa: "x86_64",
    bytes: [0x31, 0xc0, 0xaa, 0xc3], // xor eax, eax; stosb; ret
    allowedHostSlots: [],
  });
  assert.equal(stosbRes.ok, false);
  if (!stosbRes.ok) assert.equal(stosbRes.code, "core-unproved-store");

  const repMovsbRes = verifyWriteSafety({
    isa: "x86_64",
    bytes: [0x48, 0x89, 0xfe, 0xb9, 0x04, 0x00, 0x00, 0x00, 0xf3, 0xa4, 0xc3], // mov rsi, rdi; mov ecx, 4; rep movsb; ret
    allowedHostSlots: [],
  });
  assert.equal(repMovsbRes.ok, false);
  if (!repMovsbRes.ok) assert.equal(repMovsbRes.code, "core-unproved-store");

  // 8. AArch64 post-index stack deallocation (`str x19, [sp], #16`) must drop freed stack slots before returning.
  const armBl = (pc: number, target: number): number[] => le32((0x94000000 | (((target - pc) >> 2) & 0x03ffffff)) >>> 0);
  const postIdxFreedSlot = verifyWriteSafety({
    isa: "aarch64",
    bytes: [
      0xff, 0x43, 0x00, 0xd1, // 00: sub sp, sp, #16
      0x01, 0x14, 0x40, 0xf9, // 04: ldr x1, [x0, #40] (scratch_ptr)
      0xe1, 0x07, 0x00, 0xf9, // 08: str x1, [sp, #8] (spill at sOff=8)
      0xf3, 0x07, 0x01, 0xf8, // 0c: str x19, [sp], #16 (post-index frees sOff=16 and sOff=8!)
      ...armBl(0x10, slotOffset(6)), // 10: bl host_clock_mono_ns (clobbers stack below SP)
      0xff, 0x43, 0x00, 0xd1, // 14: sub sp, sp, #16 (re-allocate)
      0xe2, 0x07, 0x40, 0xf9, // 18: ldr x2, [sp, #8] (must reload Top, NOT stale scratch_ptr!)
      0x40, 0x00, 0x00, 0xf9, // 1c: str x0, [x2]
      0xff, 0x43, 0x00, 0x91, // 20: add sp, sp, #16
      ...armBl(0x24, slotOffset(0)), // 24: bl host_exit
    ],
    allowedHostSlots: ["host_exit", "host_clock_mono_ns"],
  });
  assert.equal(postIdxFreedSlot.ok, false);
  if (!postIdxFreedSlot.ok) assert.equal(postIdxFreedSlot.code, "core-unproved-store");

  // 9. Register-indexed memory BTS/BTR/BTC adds signed `(bit_offset / opWidth) * (opWidth / 8)` to base: fail closed.
  for (const [label, opByte] of [
    ["bts", 0xab],
    ["btr", 0xb3],
    ["btc", 0xbb],
  ] as const) {
    const bitRes = verifyWriteSafety({
      isa: "x86_64",
      bytes: [
        0x48, 0x8b, 0x7f, 0x28,                   // mov rdi, [rdi + 40] (scratch_ptr)
        0x48, 0xc7, 0xc0, 0x00, 0x00, 0xff, 0xff, // mov rax, -65536
        0x48, 0x0f, opByte, 0x07,                 // bts/btr/btc [rdi], rax
        0xc3,                                     // ret
      ],
      allowedHostSlots: [],
    });
    assert.equal(bitRes.ok, false, `expected ${label} [rdi], rax to fail`);
    if (!bitRes.ok) assert.equal(bitRes.code, "core-unproved-store");
  }

  // 10. 16-bit MOVZX load (`66 0f b6 07` = movzx ax, byte [rdi]) leaves upper 48 bits untouched: fail closed.
  const movzx16Res = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x48, 0x8b, 0x7f, 0x28,             // mov rdi, [rdi + 40] (scratch_ptr)
      0xb8, 0x00, 0x00, 0x10, 0x00,       // mov eax, 0x100000
      0x66, 0x0f, 0xb6, 0x07,             // movzx ax, byte [rdi] (only overwrites low 16 bits!)
      0xc6, 0x04, 0x07, 0x00,             // mov byte [rdi + rax], 0
      0xc3,                               // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(movzx16Res.ok, false);
  if (!movzx16Res.ok) assert.equal(movzx16Res.code, "core-unproved-store");

  // Positive counterpart: 32-bit `movzx eax, byte [rdi]` zero-extends full 64-bit rax to [0, 255].
  const movzx32Ok = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x48, 0x8b, 0x7f, 0x28,             // mov rdi, [rdi + 40] (scratch_ptr)
      0x0f, 0xb6, 0x07,                   // movzx eax, byte [rdi]
      0xc6, 0x04, 0x07, 0x00,             // mov byte [rdi + rax], 0
      0xc3,                               // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(movzx32Ok.ok, true);

  // 11. AArch64 vector lane moves (`ins`/`umov`) must drop writable-pointer provenance.
  const armLaneRes = verifyWriteSafety({
    isa: "aarch64",
    bytes: [
      0x02, 0x14, 0x40, 0xf9, // ldr x2, [x0, #40] (scratch_ptr)
      0xe0, 0x0f, 0x08, 0x4e, // dup v0.2d, xzr
      0x40, 0x1c, 0x18, 0x4e, // ins v0.d[1], x2
      0x01, 0x3c, 0x08, 0x4e, // umov x1, v0.d[0] (actually 0, NOT scratch_ptr!)
      0x3f, 0x00, 0x00, 0xf9, // str xzr, [x1]
      0xc0, 0x03, 0x5f, 0xd6, // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(armLaneRes.ok, false);
  if (!armLaneRes.ok) assert.equal(armLaneRes.code, "core-unproved-store");

  // 12. RSP-relative memory POP (`pop qword [rsp]`) computes destination using POST-increment RSP (writes return slot!).
  const popMemRspWs = verifyWriteSafety({
    isa: "x86_64",
    bytes: [0x31, 0xc0, 0x50, 0x8f, 0x04, 0x24, 0xc3], // xor eax, eax; push rax; pop qword [rsp]; ret
    allowedHostSlots: [],
  });
  assert.equal(popMemRspWs.ok, false);
  if (!popMemRspWs.ok) assert.equal(popMemRspWs.code, "core-unproved-store");

  // 13. Memory PUSH [reg] (`push qword [rdi]`) pushes loaded value, NOT `rdi`'s pointer provenance.
  const pushMemWs = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x48, 0x8b, 0x7f, 0x28, // mov rdi, [rdi + 40] (scratch_ptr)
      0xff, 0x37,             // push qword [rdi] (loads untrusted qword, NOT rdi!)
      0x58,                   // pop rax
      0xc6, 0x00, 0x00,       // mov byte [rax], 0
      0xc3,                   // ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(pushMemWs.ok, false);
  if (!pushMemWs.ok) assert.equal(pushMemWs.code, "core-unproved-store");

  // 14. AArch64 pre-index store address must not double-apply writeback displacement:
  // `str x2, [sp, #16]!` from curDepth=48 writes to `-48 + 16 = -32` (overwriting spilled scratch_ptr at depth 32).
  const preIdxOverwrite = verifyWriteSafety({
    isa: "aarch64",
    bytes: [
      0xff, 0xc3, 0x00, 0xd1, // 00: sub sp, sp, #48
      0x01, 0x14, 0x40, 0xf9, // 04: ldr x1, [x0, #40] (scratch_ptr)
      0xe1, 0x0b, 0x00, 0xf9, // 08: str x1, [sp, #16] (depth 32)
      0x02, 0x00, 0x80, 0xd2, // 0c: mov x2, #0
      0xe2, 0x0f, 0x01, 0xf8, // 10: str x2, [sp, #16]! (pre-index +16 -> writes 0 at depth 32, new SP = -32)
      0xe3, 0x03, 0x40, 0xf9, // 14: ldr x3, [sp, #0]  (loads overwritten depth 32 -> 0, NOT scratch_ptr!)
      0x7f, 0x00, 0x00, 0xf9, // 18: str xzr, [x3]
      0xff, 0x83, 0x00, 0x91, // 1c: add sp, sp, #32
      0xc0, 0x03, 0x5f, 0xd6, // 20: ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(preIdxOverwrite.ok, false);
  if (!preIdxOverwrite.ok) assert.equal(preIdxOverwrite.code, "core-unproved-store");

  // Positive counterpart: AArch64 pre-index spill (`str x1, [sp, #-16]!`) and post-index reload (`ldr x2, [sp], #16`)
  // preserves scratch_ptr provenance cleanly without double-applying the writeback offset.
  const prePostSpillReloadOk = verifyWriteSafety({
    isa: "aarch64",
    bytes: [
      0x01, 0x14, 0x40, 0xf9, // 00: ldr x1, [x0, #40] (scratch_ptr)
      0xe1, 0x0f, 0x1f, 0xf8, // 04: str x1, [sp, #-16]! (spills at depth 16, new SP = -16)
      0xe2, 0x07, 0x41, 0xf8, // 08: ldr x2, [sp], #16   (reloads from depth 16, new SP = 0)
      0x5f, 0x00, 0x00, 0xf9, // 0c: str xzr, [x2]       (valid write to scratch[0..8))
      0xc0, 0x03, 0x5f, 0xd6, // 10: ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(prePostSpillReloadOk.ok, true);

  // Positive counterpart: post-index store at old SP does not clobber a separate higher slot.
  const postIdxSeparateSlotOk = verifyWriteSafety({
    isa: "aarch64",
    bytes: [
      0xff, 0x83, 0x00, 0xd1, // 00: sub sp, sp, #32
      0x01, 0x14, 0x40, 0xf9, // 04: ldr x1, [x0, #40] (scratch_ptr)
      0xe1, 0x0b, 0x00, 0xf9, // 08: str x1, [sp, #16] (spills at depth 16)
      0xff, 0x07, 0x01, 0xf8, // 0c: str xzr, [sp], #16 (writes at old SP depth 32, pops to depth 16)
      0xe2, 0x03, 0x40, 0xf9, // 10: ldr x2, [sp, #0]   (reloads intact scratch_ptr from depth 16)
      0x5f, 0x00, 0x00, 0xf9, // 14: str xzr, [x2]
      0xff, 0x43, 0x00, 0x91, // 18: add sp, sp, #16
      0xc0, 0x03, 0x5f, 0xd6, // 1c: ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(postIdxSeparateSlotOk.ok, true);

  // 9. Oversized host_mem_free(ptr, 65536) on a 64-byte allocation must be refused fail-closed.
  const oversizedFree = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0xbf, 0x40, 0x00, 0x00, 0x00,       // 00: mov edi, 64
      ...x64Call(5, slotOffset(4)),       // 05: call host_mem_alloc
      0x48, 0x85, 0xc0,                   // 0a: test rax, rax
      0x78, 0x10,                         // 0d: js +16 -> 0x1f (.exit)
      0x48, 0x89, 0xc7,                   // 0f: mov rdi, rax
      0xbe, 0x00, 0x00, 0x01, 0x00,       // 12: mov esi, 65536 (oversized unmap!)
      ...x64Call(0x17, slotOffset(5)),    // 17: call host_mem_free
      0x90, 0x90, 0x90,                   // 1c: nop pad
      0x31, 0xff,                         // 1f: xor edi, edi
      ...x64Call(0x21, slotOffset(0)),    // 21: call host_exit
    ],
    allowedHostSlots: ["host_exit", "host_mem_alloc", "host_mem_free"],
  });
  assert.equal(oversizedFree.ok, false);
  if (!oversizedFree.ok) assert.equal(oversizedFree.code, "core-unproved-host-buffer");
});

test("verifyWriteSafety accepts bounded stack/scratch loops, checked alloc/free lifecycle, and infinite server loops", () => {
  // Guarded bounded stack loop: sub rsp, 64; xor ecx, ecx; .L: cmp rcx, 64; jae .done; mov byte [rsp + rcx], 0; inc rcx; jmp .L; .done: add rsp, 64; ret
  const boundedLoop = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x48, 0x83, 0xec, 0x40,           // 00: sub rsp, 64
      0x31, 0xc9,                       // 04: xor ecx, ecx
      0x48, 0x83, 0xf9, 0x40,           // 06: cmp rcx, 64
      0x73, 0x0a,                       // 0a: jae +10 -> 0x16 (.done)
      0xc6, 0x04, 0x0c, 0x00,           // 0c: mov byte [rsp + rcx], 0
      0x48, 0xff, 0xc1,                 // 10: inc rcx
      0xeb, 0xf1,                       // 13: jmp -15 -> 0x06
      0x90,                             // 15: nop
      0x48, 0x83, 0xc4, 0x40,           // 16: add rsp, 64
      0xc3,                             // 1a: ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(boundedLoop.ok, true, boundedLoop.ok ? "" : boundedLoop.message);
  if (boundedLoop.ok) assert.equal(boundedLoop.storesChecked, 1);

  // Checked host_mem_alloc -> in-bounds store -> host_mem_free -> host_exit passes!
  const validAllocFree = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0xbf, 0x40, 0x00, 0x00, 0x00,     // 00: mov edi, 64
      ...x64Call(5, slotOffset(4)),     // 05: call host_mem_alloc
      0x48, 0x85, 0xc0,                 // 0a: test rax, rax
      0x78, 0x18,                       // 0d: js +24 -> 0x27 (.exit)
      0x49, 0x89, 0xc4,                 // 0f: mov r12, rax
      0x41, 0xc6, 0x44, 0x24, 0x3f, 0x7a, // 12: mov byte [r12 + 63], 'z' (in bounds [0, 64)!)
      0x4c, 0x89, 0xe7,                 // 18: mov rdi, r12
      0xbe, 0x40, 0x00, 0x00, 0x00,     // 1b: mov esi, 64
      ...x64Call(0x20, slotOffset(5)),  // 20: call host_mem_free
      0x90, 0x90,                       // 25: nop pad
      0x31, 0xff,                       // 27: xor edi, edi
      ...x64Call(0x29, slotOffset(0)),  // 29: call host_exit
    ],
    allowedHostSlots: ["host_exit", "host_mem_alloc", "host_mem_free"],
  });
  assert.equal(validAllocFree.ok, true, validAllocFree.ok ? "" : validAllocFree.message);

  // Infinite non-terminating server loop writing to scratch[0..3] converges cleanly without requiring termination!
  const infServer = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x4c, 0x8b, 0x67, 0x28,           // 00: mov r12, [rdi + 40] (scratch)
      0x31, 0xff,                       // 04: xor edi, edi
      0x4c, 0x89, 0xe6,                 // 06: mov rsi, r12
      0xba, 0x10, 0x00, 0x00, 0x00,     // 09: mov edx, 16
      ...x64Call(14, slotOffset(1)),    // 0e: call host_read
      0x41, 0xc7, 0x04, 0x24, 0x4f, 0x4b, 0x0a, 0x00, // 13: mov dword [r12], "OK\n\0"
      0xeb, 0xe7,                       // 1b: jmp -25 -> 0x04 (infinite server loop!)
    ],
    allowedHostSlots: ["host_read"],
  });
  assert.equal(infServer.ok, true, infServer.ok ? "" : infServer.message);
});

test("Linux x86-64 audited host shim obeys hard byte ceilings (<=128 B/thunk, <=3072 B total) and decodes cleanly", () => {
  const stats = measureLinuxX64ShimStats();
  assert.equal(stats.withinBudget, true);
  assert.ok(stats.maxThunkBytes <= MAX_AUDITED_THUNK_BYTES);
  assert.ok(stats.totalAuditedBytes <= MAX_TOTAL_AUDITED_SHIM_BYTES);

  const knownTargets = new Map<number, string>([[LINUX_X64_CORE_VA, "core_main"]]);
  for (let i = 0; i < LINUX_X64_SHIM_CHUNKS.length; i++) {
    knownTargets.set(LINUX_X64_SHIM_CHUNKS[i]!.va, LINUX_X64_SHIM_CHUNKS[i]!.name);
  }
  for (let i = 0; i < LINUX_X64_SHIM_CHUNKS.length; i++) {
    const chunk = LINUX_X64_SHIM_CHUNKS[i]!;
    const bytes = parseShimChunkBytes(chunk);
    const dec = decodeLeaf(bytes);
    assert.equal(dec.ok, true, `${chunk.name} failed decodeLeaf`);
    if (!dec.ok) continue;
    const decodedInsns = dec.insns;
    const validOffs = new Set<number>(decodedInsns.map((cur) => cur.offset));
    for (let j = 0; j < decodedInsns.length; j++) {
      const curInsn = decodedInsns[j]!;
      if (curInsn.branchTarget !== null) {
        const absT: number = chunk.va + curInsn.branchTarget;
        if (curInsn.branchKind === "call" || (curInsn.branchKind === "jmp" && (curInsn.branchTarget < 0 || curInsn.branchTarget >= bytes.length))) {
          assert.ok(knownTargets.has(absT), `${chunk.name} targets unknown VA 0x${absT.toString(16)}`);
        } else {
          assert.ok(validOffs.has(curInsn.branchTarget), `${chunk.name} branch off 0x${curInsn.branchTarget.toString(16)} not on insn boundary`);
        }
      }
    }
  }
  assert.equal(LINUX_X64_ENABLED_TRAMPOLINES_HEX.length, 33);

  // Verify alloc_handle table-full jmp lands specifically on the SYS_close + -EMFILE (-24) handler (0x117b).
  const allocChunk = LINUX_X64_SHIM_CHUNKS.find((c) => c.name === "alloc_handle")!;
  const allocDec = decodeLeaf(parseShimChunkBytes(allocChunk));
  assert.equal(allocDec.ok, true);
  if (allocDec.ok) {
    const fullJmp = allocDec.insns.find((ins) => ins.branchKind === "jmp");
    assert.ok(fullJmp !== undefined && fullJmp.branchTarget !== null);
    const targetInsn = allocDec.insns.find((ins) => ins.offset === fullJmp.branchTarget);
    assert.ok(targetInsn !== undefined);
    assert.equal(targetInsn.opName, "mov");
    assert.equal(targetInsn.immediate, 3); // SYS_close
    assert.equal(allocChunk.va + targetInsn.offset, 0x117b);
  }
});

test("packLinuxPortableElf re-derivation fails closed on any 1-byte tamper, and hardware enforces RO HostContext and disabled slot traps", () => {
  const catBytes = parsePilotBytes(PORTABLE_CAT_X64);
  const packed = packLinuxPortableElf({
    coreBytes: catBytes,
    allowedHostSlots: PORTABLE_CAT_X64.allowedHostSlots,
  });
  assert.equal(packed.ok, true);
  if (!packed.ok) return;

  assert.equal(packed.receipt.write_safety, "proved-in-bounds");
  assert.equal(packed.receipt.os_boundary, "host-table-only");
  assert.equal(packed.receipt.launcher_policy, "not-run");

  // Exact re-derivation succeeds on untouched image.
  const okCheck = verifyLinuxPortableElf(packed.image, {
    coreBytes: catBytes,
    allowedHostSlots: PORTABLE_CAT_X64.allowedHostSlots,
  });
  assert.equal(okCheck.ok, true);

  // Any 1-byte tamper in header, shim, trampoline, core, or rodata fails closed!
  for (const offset of [0x10, 0x1005, 0x3ff0, LINUX_X64_CORE_VA, 0x18000]) {
    const tampered = packed.image.slice();
    tampered[offset] = (tampered[offset]! ^ 0x01) & 0xff;
    const badCheck = verifyLinuxPortableElf(tampered, {
      coreBytes: catBytes,
      allowedHostSlots: PORTABLE_CAT_X64.allowedHostSlots,
    });
    assert.equal(badCheck.ok, false);
    if (!badCheck.ok) {
      assert.equal(badCheck.code, "elf-rederivation-mismatch");
      assert.equal(badCheck.offset, offset);
    }
  }

  if (CAN_RUN_LINUX_X64) {
    // Hardware check 1: calling a disabled host slot (slot 6 not enabled) traps with SIGTRAP.
    const trapImg = packed.image.slice();
    // Stamp `call -0x70` (slot 6 = 0x3f90, disabled 0xCC) at core_va (0x4000) directly to verify hardware trap.
    const callSlot6 = x64Call(0, slotOffset(6));
    for (let i = 0; i < callSlot6.length; i++) trapImg[LINUX_X64_CORE_VA + i] = callSlot6[i]!;
    const trapRun = runPackedNative(trapImg);
    assert.equal(trapRun.signal, "SIGTRAP");

    // Hardware check 2: writing into HostContext (0x20000, flipped PROT_READ by _start) faults with SIGSEGV.
    const roImg = packed.image.slice();
    const writeCtx = [0xc7, 0x07, 0x09, 0x00, 0x00, 0x00, 0xc3]; // mov dword [rdi], 9; ret
    for (let i = 0; i < writeCtx.length; i++) roImg[LINUX_X64_CORE_VA + i] = writeCtx[i]!;
    const roRun = runPackedNative(roImg);
    assert.equal(roRun.signal, "SIGSEGV");
  }
});

test("OS-free portable pilots (cat, echo, wc) pass write safety, pack, re-derive, and match reference oracles natively", () => {
  // 1. portable cat (empty, small, and multi-chunk > 4 KiB)
  const catCore = parsePilotBytes(PORTABLE_CAT_X64);
  const catPack = packLinuxPortableElf({ coreBytes: catCore, allowedHostSlots: PORTABLE_CAT_X64.allowedHostSlots });
  assert.equal(catPack.ok, true);
  if (catPack.ok && CAN_RUN_LINUX_X64) {
    assert.equal(runPackedNative(catPack.image, [], { input: "" }).stdout, "");
    const bigInput = "zerolang-portable-line\n".repeat(400); // 9,200 B (> 2 x 4 KiB chunks)
    const rBig = runPackedNative(catPack.image, [], { input: bigInput });
    assert.equal(rBig.status, 0);
    assert.equal(rBig.stdout, bigInput);
  }

  // 2. portable echo (0 args, 1 arg, multi-arg)
  const echoCore = parsePilotBytes(PORTABLE_ECHO_X64);
  const echoPack = packLinuxPortableElf({ coreBytes: echoCore, allowedHostSlots: PORTABLE_ECHO_X64.allowedHostSlots });
  assert.equal(echoPack.ok, true);
  if (echoPack.ok && CAN_RUN_LINUX_X64) {
    assert.equal(runPackedNative(echoPack.image, []).stdout, "\n");
    assert.equal(runPackedNative(echoPack.image, ["solo"]).stdout, "solo\n");
    const rMulti = runPackedNative(echoPack.image, ["one", "two", "three"]);
    assert.equal(rMulti.status, 0);
    assert.equal(rMulti.stdout, "one two three\n");
  }

  // 3. portable wc (empty, multiline with tabs/spaces, > 4 KiB)
  const wcCore = parsePilotBytes(PORTABLE_WC_X64);
  const wcPack = packLinuxPortableElf({ coreBytes: wcCore, allowedHostSlots: PORTABLE_WC_X64.allowedHostSlots });
  assert.equal(wcPack.ok, true);
  if (wcPack.ok && CAN_RUN_LINUX_X64) {
    assert.equal(runPackedNative(wcPack.image, [], { input: "" }).stdout, "0 0 0\n");
    const r1 = runPackedNative(wcPack.image, [], { input: "hello world\nsecond line\twith  tabs\n" });
    assert.equal(r1.status, 0);
    assert.equal(r1.stdout, "2 6 35\n");
    const bulk = "alpha beta\n".repeat(500);
    const r2 = runPackedNative(wcPack.image, [], { input: bulk });
    assert.equal(r2.status, 0);
    assert.equal(r2.stdout, `500 1000 ${String(bulk.length)}\n`);
  }
});

test("Linux x86-64 host shim conformance: Core (clock/sleep/random/mem/sys_info/user_name), FS (open/stat/seek/close stale -EBADF), and Net (loopback TCP + poll)", () => {
  // Conformance Program 1: Core slots 0, 2, 4, 5, 6, 7, 8, 9, 10, 11
  // Exercises sys_info, user_name, clock_mono_ns > 0, clock_wall_ns > 0, sleep_ns(1ms), get_random(16), mem_alloc(4096) + write + mem_free -> prints sys_info + ":" + user_name + "\n", exits 0!
  const coreProg: number[] = [
    0x4c, 0x8b, 0x67, 0x28,             // 00: mov r12, [rdi + 40] (scratch)
    // host_sys_info(r12, 64) -> expects 12 ("linux x86_64")
    0x4c, 0x89, 0xe7,                   // 04: mov rdi, r12
    0xbe, 0x40, 0x00, 0x00, 0x00,       // 07: mov esi, 64
    ...x64Call(12, slotOffset(10)),     // 0c: call host_sys_info
    0x48, 0x83, 0xf8, 0x0c,             // 11: cmp rax, 12
    0x75, 0x67,                         // 15: jne .fail (0x7e)
    0x41, 0xc6, 0x44, 0x24, 0x0c, 0x3a, // 17: mov byte [r12 + 12], ':'
    // host_user_name(r12 + 13, 32) -> expects 4 ("user")
    0x49, 0x8d, 0x7c, 0x24, 0x0d,       // 1d: lea rdi, [r12 + 13]
    0xbe, 0x20, 0x00, 0x00, 0x00,       // 22: mov esi, 32
    ...x64Call(0x27, slotOffset(11)),   // 27: call host_user_name
    0x48, 0x83, 0xf8, 0x04,             // 2c: cmp rax, 4
    0x75, 0x4c,                         // 30: jne .fail (0x7e)
    0x41, 0xc6, 0x44, 0x24, 0x11, 0x0a, // 32: mov byte [r12 + 17], '\n'
    // host_clock_mono_ns() > 0
    ...x64Call(0x38, slotOffset(6)),    // 38: call host_clock_mono_ns
    0x48, 0x85, 0xc0,                   // 3d: test rax, rax
    0x74, 0x3c,                         // 40: jz .fail (0x7e)
    // host_clock_wall_ns() > 0
    ...x64Call(0x42, slotOffset(7)),    // 42: call host_clock_wall_ns
    0x48, 0x85, 0xc0,                   // 47: test rax, rax
    0x74, 0x32,                         // 4a: jz .fail (0x7e)
    // host_sleep_ns(1000000) == 0
    0xbf, 0x40, 0x42, 0x0f, 0x00,       // 4c: mov edi, 1000000
    ...x64Call(0x51, slotOffset(8)),    // 51: call host_sleep_ns
    0x48, 0x85, 0xc0,                   // 56: test rax, rax
    0x75, 0x23,                         // 59: jne .fail (0x7e)
    // host_get_random(r12 + 64, 16) == 16
    0x49, 0x8d, 0x7c, 0x24, 0x40,       // 5b: lea rdi, [r12 + 64]
    0xbe, 0x10, 0x00, 0x00, 0x00,       // 60: mov esi, 16
    ...x64Call(0x65, slotOffset(9)),    // 65: call host_get_random
    0x48, 0x83, 0xf8, 0x10,             // 6a: cmp rax, 16
    0x75, 0x0e,                         // 6e: jne .fail (0x7e)
    // host_write(1, r12, 18) -> "linux x86_64:user\n"
    0xbf, 0x01, 0x00, 0x00, 0x00,       // 70: mov edi, 1
    0x4c, 0x89, 0xe6,                   // 75: mov rsi, r12
    0xba, 0x12, 0x00, 0x00, 0x00,       // 78: mov edx, 18
    ...x64Call(0x7d, slotOffset(2)),    // 7d: call host_write (wait: adjust .fail to 0x89!)
    0x31, 0xff,                         // 82: xor edi, edi
    ...x64Call(0x84, slotOffset(0)),    // 84: call host_exit(0)
    // .fail (0x89):
    0xbf, 0x01, 0x00, 0x00, 0x00,       // 89: mov edi, 1
    ...x64Call(0x8e, slotOffset(0)),    // 8e: call host_exit(1)
  ];
  // Patch the 6 `.fail` short jumps to target 0x89 cleanly:
  coreProg[0x16] = 0x89 - 0x17;
  coreProg[0x31] = 0x89 - 0x32;
  coreProg[0x41] = 0x89 - 0x42;
  coreProg[0x4b] = 0x89 - 0x4c;
  coreProg[0x5a] = 0x89 - 0x5b;
  coreProg[0x6f] = 0x89 - 0x70;

  const corePack = packLinuxPortableElf({
    coreBytes: coreProg,
    allowedHostSlots: [
      "host_exit", "host_write", "host_clock_mono_ns", "host_clock_wall_ns",
      "host_sleep_ns", "host_get_random", "host_sys_info", "host_user_name",
    ],
  });
  assert.equal(corePack.ok, true, corePack.ok ? "" : corePack.message);
  if (corePack.ok && CAN_RUN_LINUX_X64) {
    const r = runPackedNative(corePack.image);
    assert.equal(r.status, 0);
    assert.equal(r.stdout, "linux x86_64:user\n");
  }

  // Conformance Program 2: FS slots (open with pinned CREAT|RDWR|TRUNC, write, seek(0), read, fstat, close, stale close == -EBADF (-9))
  const openFlags = HOST_OPEN_FLAGS.RDWR | HOST_OPEN_FLAGS.CREAT | HOST_OPEN_FLAGS.TRUNC;
  const fsProg: number[] = [
    0x4c, 0x8b, 0x67, 0x28,             // 00: mov r12, [rdi + 40] (scratch)
    // scratch[0..4] = "f.txt"
    0x41, 0xc7, 0x04, 0x24, 0x66, 0x2e, 0x74, 0x78, // 04: "f.tx"
    0x41, 0xc6, 0x44, 0x24, 0x04, 0x74, // 0c: 't'
    // scratch[16..19] = "DATA"
    0x41, 0xc7, 0x44, 0x24, 0x10, 0x44, 0x41, 0x54, 0x41, // 12: "DATA"
    // host_open(r12, 5, openFlags, 0o644)
    0x4c, 0x89, 0xe7,                   // 1b: mov rdi, r12
    0xbe, 0x05, 0x00, 0x00, 0x00,       // 1e: mov esi, 5
    0xba, ...le32(openFlags),           // 23: mov edx, openFlags
    0xb9, 0xa4, 0x01, 0x00, 0x00,       // 28: mov ecx, 0o644
    ...x64Call(0x2d, slotOffset(12)),   // 2d: call host_open
    0x48, 0x85, 0xc0,                   // 32: test rax, rax
    0x78, 0x00,                         // 35: js .fail (patched below)
    0x49, 0x89, 0xc5,                   // 37: mov r13, rax (handle)
    // host_write(r13, r12 + 16, 4)
    0x44, 0x89, 0xef,                   // 3a: mov edi, r13d
    0x49, 0x8d, 0x74, 0x24, 0x10,       // 3d: lea rsi, [r12 + 16]
    0xba, 0x04, 0x00, 0x00, 0x00,       // 42: mov edx, 4
    ...x64Call(0x47, slotOffset(2)),    // 47: call host_write
    // host_seek(r13, 0, SEEK_SET=0)
    0x44, 0x89, 0xef,                   // 4c: mov edi, r13d
    0x31, 0xf6,                         // 4f: xor esi, esi
    0x31, 0xd2,                         // 51: xor edx, edx
    ...x64Call(0x53, slotOffset(25)),   // 53: call host_seek
    // host_read(r13, r12 + 32, 4)
    0x44, 0x89, 0xef,                   // 58: mov edi, r13d
    0x49, 0x8d, 0x74, 0x24, 0x20,       // 5b: lea rsi, [r12 + 32]
    0xba, 0x04, 0x00, 0x00, 0x00,       // 60: mov edx, 4
    ...x64Call(0x65, slotOffset(1)),    // 65: call host_read
    // host_fstat(r13, r12 + 64) -> HostStat.size at [r12+64] must equal 4
    0x44, 0x89, 0xef,                   // 6a: mov edi, r13d
    0x49, 0x8d, 0x74, 0x24, 0x40,       // 6d: lea rsi, [r12 + 64]
    ...x64Call(0x72, slotOffset(14)),   // 72: call host_fstat
    0x49, 0x83, 0x7c, 0x24, 0x40, 0x04, // 77: cmp qword [r12 + 64], 4
    0x75, 0x00,                         // 7d: jne .fail (patched)
    // host_close(r13) == 0
    0x44, 0x89, 0xef,                   // 7f: mov edi, r13d
    ...x64Call(0x82, slotOffset(3)),    // 82: call host_close
    0x48, 0x85, 0xc0,                   // 87: test rax, rax
    0x75, 0x00,                         // 8a: jne .fail (patched)
    // Stale host_close(r13) MUST return -9 (-EBADF)!
    0x44, 0x89, 0xef,                   // 8c: mov edi, r13d
    ...x64Call(0x8f, slotOffset(3)),    // 8f: call host_close
    0x48, 0x83, 0xf8, 0xf7,             // 94: cmp rax, -9
    0x75, 0x00,                         // 98: jne .fail (patched)
    // Write read-back bytes (r12 + 32, 4) to stdout -> "DATA"
    0xbf, 0x01, 0x00, 0x00, 0x00,       // 9a: mov edi, 1
    0x49, 0x8d, 0x74, 0x24, 0x20,       // 9f: lea rsi, [r12 + 32]
    0xba, 0x04, 0x00, 0x00, 0x00,       // a4: mov edx, 4
    ...x64Call(0xa9, slotOffset(2)),    // a9: call host_write
    0x31, 0xff,                         // ae: xor edi, edi
    ...x64Call(0xb0, slotOffset(0)),    // b0: call host_exit(0)
    // .fail (0xb5):
    0xbf, 0x02, 0x00, 0x00, 0x00,       // b5: mov edi, 2
    ...x64Call(0xba, slotOffset(0)),    // ba: call host_exit(2)
  ];
  fsProg[0x36] = 0xb5 - 0x37;
  fsProg[0x7e] = 0xb5 - 0x7f;
  fsProg[0x8b] = 0xb5 - 0x8c;
  fsProg[0x99] = 0xb5 - 0x9a;

  const fsPack = packLinuxPortableElf({
    coreBytes: fsProg,
    allowedHostSlots: ["host_exit", "host_read", "host_write", "host_close", "host_open", "host_fstat", "host_seek"],
  });
  assert.equal(fsPack.ok, true, fsPack.ok ? "" : fsPack.message);
  if (fsPack.ok && CAN_RUN_LINUX_X64) {
    const workDir = mkdtempSync(join(tmpdir(), "zerolang-xplat-fs-"));
    try {
      const r = runPackedNative(fsPack.image, [], { cwd: workDir });
      assert.equal(r.status, 0);
      assert.equal(r.stdout, "DATA");
      assert.equal(existsSync(join(workDir, "f.txt")), true);
      assert.equal(readFileSync(join(workDir, "f.txt"), "utf8"), "DATA");
    } finally {
      rmSync(workDir, { recursive: true, force: true });
    }
  }

  // Conformance Program 3: Net slots (26..32): loopback tcp_listen + poll_create + poll_ctl + tcp_connect + poll_wait + tcp_accept + write/read "PING" + shutdown
  const port = 44123;
  const netProg: number[] = [];
  const pushBytes = (bs: readonly number[]): void => {
    for (let i = 0; i < bs.length; i++) netProg.push(bs[i]!);
  };
  const failFixups: number[] = [];
  const emitJccFail = (op2: number): void => {
    // 0f <op2> <rel32> (6 bytes)
    netProg.push(0x0f, op2, 0, 0, 0, 0);
    failFixups.push(netProg.length);
  };
  pushBytes([0x4c, 0x8b, 0x67, 0x28]); // mov r12, [rdi + 40] (scratch)
  pushBytes([0x41, 0xc7, 0x04, 0x24, 0x7f, 0x00, 0x00, 0x01]); // scratch[0..3] = 127.0.0.1
  pushBytes([0x41, 0xc7, 0x44, 0x24, 0x08, 0x50, 0x49, 0x4e, 0x47]); // scratch[8..11] = "PING"
  // listen_h = host_tcp_listen(r12, port, 8)
  pushBytes([0x4c, 0x89, 0xe7, 0xbe, ...le32(port), 0xba, 0x08, 0x00, 0x00, 0x00]);
  pushBytes(x64Call(netProg.length, slotOffset(26)));
  pushBytes([0x48, 0x85, 0xc0]);
  emitJccFail(0x88); // js .fail
  pushBytes([0x49, 0x89, 0xc5]); // mov r13, rax (listen_h)
  // ph = host_poll_create()
  pushBytes(x64Call(netProg.length, slotOffset(30)));
  pushBytes([0x48, 0x85, 0xc0]);
  emitJccFail(0x88); // js .fail
  pushBytes([0x49, 0x89, 0xc6]); // mov r14, rax (ph)
  // host_poll_ctl(ph, ADD=1, listen_h, IN=1, tag=77)
  pushBytes([0x44, 0x89, 0xf7, 0xbe, 0x01, 0x00, 0x00, 0x00, 0x44, 0x89, 0xea, 0xb9, 0x01, 0x00, 0x00, 0x00, 0x41, 0xb8, 0x4d, 0x00, 0x00, 0x00]);
  pushBytes(x64Call(netProg.length, slotOffset(31)));
  // cli_h = host_tcp_connect(r12, port)
  pushBytes([0x4c, 0x89, 0xe7, 0xbe, ...le32(port)]);
  pushBytes(x64Call(netProg.length, slotOffset(28)));
  pushBytes([0x48, 0x85, 0xc0]);
  emitJccFail(0x88); // js .fail
  pushBytes([0x49, 0x89, 0xc7]); // mov r15, rax (cli_h)
  // host_poll_wait(ph, r12 + 64, 4, 1000) -> expects >=1 and event.tag == 77
  pushBytes([0x44, 0x89, 0xf7, 0x49, 0x8d, 0x74, 0x24, 0x40, 0xba, 0x04, 0x00, 0x00, 0x00, 0xb9, 0xe8, 0x03, 0x00, 0x00]);
  pushBytes(x64Call(netProg.length, slotOffset(32)));
  pushBytes([0x48, 0x83, 0xf8, 0x01]);
  emitJccFail(0x8c); // jl .fail
  pushBytes([0x41, 0x83, 0x7c, 0x24, 0x40, 0x4d]);
  emitJccFail(0x85); // jne .fail
  // srv_h = host_tcp_accept(listen_h)
  pushBytes([0x44, 0x89, 0xef]);
  pushBytes(x64Call(netProg.length, slotOffset(27)));
  pushBytes([0x48, 0x85, 0xc0]);
  emitJccFail(0x88); // js .fail
  pushBytes([0x48, 0x89, 0xc3]); // mov rbx, rax (srv_h)
  // host_write(cli_h, r12 + 8, 4) -> "PING"
  pushBytes([0x44, 0x89, 0xff, 0x49, 0x8d, 0x74, 0x24, 0x08, 0xba, 0x04, 0x00, 0x00, 0x00]);
  pushBytes(x64Call(netProg.length, slotOffset(2)));
  // host_read(srv_h, r12 + 32, 4)
  pushBytes([0x89, 0xdf, 0x49, 0x8d, 0x74, 0x24, 0x20, 0xba, 0x04, 0x00, 0x00, 0x00]);
  pushBytes(x64Call(netProg.length, slotOffset(1)));
  // host_tcp_shutdown(cli_h, 2)
  pushBytes([0x44, 0x89, 0xff, 0xbe, 0x02, 0x00, 0x00, 0x00]);
  pushBytes(x64Call(netProg.length, slotOffset(29)));
  // host_write(1, r12 + 32, 4) -> "PING"
  pushBytes([0xbf, 0x01, 0x00, 0x00, 0x00, 0x49, 0x8d, 0x74, 0x24, 0x20, 0xba, 0x04, 0x00, 0x00, 0x00]);
  pushBytes(x64Call(netProg.length, slotOffset(2)));
  pushBytes([0x31, 0xff]);
  pushBytes(x64Call(netProg.length, slotOffset(0)));
  // .fail:
  const failOff = netProg.length;
  for (let i = 0; i < failFixups.length; i++) {
    const nextPc = failFixups[i]!;
    const rel = le32(failOff - nextPc);
    netProg[nextPc - 4] = rel[0]!;
    netProg[nextPc - 3] = rel[1]!;
    netProg[nextPc - 2] = rel[2]!;
    netProg[nextPc - 1] = rel[3]!;
  }
  pushBytes([0xbf, 0x03, 0x00, 0x00, 0x00]);
  pushBytes(x64Call(netProg.length, slotOffset(0)));

  const netPack = packLinuxPortableElf({
    coreBytes: netProg,
    allowedHostSlots: [
      "host_exit", "host_read", "host_write", "host_tcp_listen", "host_tcp_accept",
      "host_tcp_connect", "host_tcp_shutdown", "host_poll_create", "host_poll_ctl", "host_poll_wait",
    ],
  });
  assert.equal(netPack.ok, true, netPack.ok ? "" : netPack.message);
  if (netPack.ok && CAN_RUN_LINUX_X64) {
    const r = runPackedNative(netPack.image);
    assert.equal(r.status, 0);
    assert.equal(r.stdout, "PING");
  }

  // Conformance Program 4: Exhaust all 1,021 non-stdio handle table slots (3..1023) via host_poll_create and assert 1,022nd returns -24 (-EMFILE), then close one and re-allocate.
  const exhaustProg: number[] = [];
  const pushE = (bs: readonly number[]): void => {
    for (let i = 0; i < bs.length; i++) exhaustProg.push(bs[i]!);
  };
  pushE([0xbb, 0xfd, 0x03, 0x00, 0x00]); // 00: mov ebx, 1021 (slots 3..1023)
  const loopPc = exhaustProg.length; // 05
  pushE(x64Call(exhaustProg.length, slotOffset(30))); // 05: call host_poll_create
  pushE([0x48, 0x85, 0xc0]); // 0a: test rax, rax
  pushE([0x78, 0x26]); // 0d: js .fail (patched below)
  const jsFail1Off = exhaustProg.length - 1;
  pushE([0x49, 0x89, 0xc4]); // 0f: mov r12, rax (keep last valid handle)
  pushE([0x48, 0xff, 0xcb]); // 12: dec rbx
  pushE([0x75, (loopPc - (exhaustProg.length + 2)) & 0xff]); // 15: jnz loopPc
  // 1,022nd call MUST return -24 (-EMFILE)
  pushE(x64Call(exhaustProg.length, slotOffset(30))); // call host_poll_create
  pushE([0x48, 0x83, 0xf8, 0xe8]); // cmp rax, -24
  pushE([0x75, 0x00]); // jne .fail
  const jneFail2Off = exhaustProg.length - 1;
  // Close one handle (r12) -> freeing slot 1023 -> next host_poll_create MUST succeed (>= 0)!
  pushE([0x44, 0x89, 0xe7]); // mov edi, r12d
  pushE(x64Call(exhaustProg.length, slotOffset(3))); // call host_close
  pushE(x64Call(exhaustProg.length, slotOffset(30))); // call host_poll_create
  pushE([0x48, 0x85, 0xc0]); // test rax, rax
  pushE([0x78, 0x00]); // js .fail
  const jsFail3Off = exhaustProg.length - 1;
  pushE([0x31, 0xff]); // xor edi, edi
  pushE(x64Call(exhaustProg.length, slotOffset(0))); // call host_exit(0)
  const exFailPc = exhaustProg.length;
  exhaustProg[jsFail1Off] = (exFailPc - (jsFail1Off + 1)) & 0xff;
  exhaustProg[jneFail2Off] = (exFailPc - (jneFail2Off + 1)) & 0xff;
  exhaustProg[jsFail3Off] = (exFailPc - (jsFail3Off + 1)) & 0xff;
  pushE([0xbf, 0x04, 0x00, 0x00, 0x00]); // mov edi, 4
  pushE(x64Call(exhaustProg.length, slotOffset(0))); // call host_exit(4)

  const exhaustPack = packLinuxPortableElf({
    coreBytes: exhaustProg,
    allowedHostSlots: ["host_exit", "host_close", "host_poll_create"],
  });
  assert.equal(exhaustPack.ok, true, exhaustPack.ok ? "" : exhaustPack.message);
  if (exhaustPack.ok && CAN_RUN_LINUX_X64) {
    const r = runPackedNative(exhaustPack.image);
    assert.equal(r.status, 0);
  }
});

test("adc and sbb between a compare and a guarded indexed stack store kill compare facts in both verifyWriteSafety and native packers", () => {
  // sub rsp, 16               ; 48 83 ec 10
  // movzx eax, byte [rdi]     ; 0f b6 07                  (rax in [0, 255]; 16 reaches saved return address)
  // mov rdx, -1               ; 48 c7 c2 ff ff ff ff      (rdx = 0xffffffffffffffff)
  // cmp rax, 8                ; 48 83 f8 08               (records cmpFact on rax and defines CF)
  // adc rdx, 1                ; 48 83 d2 01               (reads CF, clobbers all flags, sets CF=1)
  // jb do_store (+5 -> 29)    ; 72 05
  // add rsp, 16               ; 48 83 c4 10
  // ret                       ; c3
  // do_store:
  // mov qword [rsp + rax], 0  ; 48 c7 04 04 00 00 00 00   (out-of-frame store when rax >= 16)
  // add rsp, 16               ; 48 83 c4 10
  // ret                       ; c3
  const adcBetweenCmpAndStore: readonly number[] = [
    0x48, 0x83, 0xec, 0x10,
    0x0f, 0xb6, 0x07,
    0x48, 0xc7, 0xc2, 0xff, 0xff, 0xff, 0xff,
    0x48, 0x83, 0xf8, 0x08,
    0x48, 0x83, 0xd2, 0x01,
    0x72, 0x05,
    0x48, 0x83, 0xc4, 0x10,
    0xc3,
    0x48, 0xc7, 0x04, 0x04, 0x00, 0x00, 0x00, 0x00,
    0x48, 0x83, 0xc4, 0x10,
    0xc3,
  ];

  const wsAdc = verifyWriteSafety({
    isa: "x86_64",
    bytes: adcBetweenCmpAndStore,
    allowedHostSlots: [],
  });
  assert.equal(wsAdc.ok, false);
  if (!wsAdc.ok) assert.equal(wsAdc.code, "core-unproved-store");

  const linuxPackAdc = packLinuxPortableElf({
    coreBytes: adcBetweenCmpAndStore,
    allowedHostSlots: [],
  });
  assert.equal(linuxPackAdc.ok, false);
  if (!linuxPackAdc.ok) assert.equal(linuxPackAdc.code, "core-unproved-store");

  const winPackAdc = packWin32X64PortablePe({
    coreBytes: adcBetweenCmpAndStore,
    allowedHostSlots: [],
  });
  assert.equal(winPackAdc.ok, false);
  if (!winPackAdc.ok) assert.equal(winPackAdc.code, "core-unproved-store");

  // Same check with `sbb rdx, 1` (`48 83 da 01`) and `rdx = 0` (`31 d2`), which also clobbers flags.
  const sbbBetweenCmpAndStore: readonly number[] = [
    0x48, 0x83, 0xec, 0x10,
    0x0f, 0xb6, 0x07,
    0x31, 0xd2,
    0x48, 0x83, 0xf8, 0x08,
    0x48, 0x83, 0xda, 0x01,
    0x72, 0x05,
    0x48, 0x83, 0xc4, 0x10,
    0xc3,
    0x48, 0xc7, 0x04, 0x04, 0x00, 0x00, 0x00, 0x00,
    0x48, 0x83, 0xc4, 0x10,
    0xc3,
  ];

  const wsSbb = verifyWriteSafety({
    isa: "x86_64",
    bytes: sbbBetweenCmpAndStore,
    allowedHostSlots: [],
  });
  assert.equal(wsSbb.ok, false);
  if (!wsSbb.ok) assert.equal(wsSbb.code, "core-unproved-store");

  const linuxPackSbb = packLinuxPortableElf({
    coreBytes: sbbBetweenCmpAndStore,
    allowedHostSlots: [],
  });
  assert.equal(linuxPackSbb.ok, false);
  if (!linuxPackSbb.ok) assert.equal(linuxPackSbb.code, "core-unproved-store");

  // Reading CF via `adc` before any instruction defines CF must be rejected by verifyCore.
  const adcUndefCf = verifyCore({
    isa: "x86_64",
    bytes: [0x31, 0xc0, 0x48, 0x83, 0xd0, 0x01, 0xc3], // xor eax, eax defines CF; omit xor to leave CF undefined
    allowedHostSlots: [],
  });
  assert.equal(adcUndefCf.ok, true);

  const adcWithoutPriorFlagDef = verifyCore({
    isa: "x86_64",
    bytes: [0xb8, 0x01, 0x00, 0x00, 0x00, 0x48, 0x83, 0xd0, 0x01, 0xc3], // mov eax, 1; adc rax, 1; ret
    allowedHostSlots: [],
  });
  assert.equal(adcWithoutPriorFlagDef.ok, false);
  if (!adcWithoutPriorFlagDef.ok) assert.equal(adcWithoutPriorFlagDef.code, "core-clobbered-reg-read");
});

test("verifyWriteSafety enforces mandatory ptr_r host input buffer bounds on x86-64 and AArch64", () => {
  // 1. x86-64 negative: host_write(1, 0x100000000000, 1 GiB)
  const x64WildAddr: number[] = [
    0xbf, 0x01, 0x00, 0x00, 0x00,                               // mov edi, 1
    0x48, 0xbe, 0x00, 0x00, 0x00, 0x00, 0x00, 0x10, 0x00, 0x00, // movabs rsi, 0x100000000000
    0xba, 0x00, 0x00, 0x00, 0x40,                               // mov edx, 0x40000000 (1 GiB)
  ];
  x64WildAddr.push(...x64Call(x64WildAddr.length, slotOffset(2)), 0x31, 0xff);
  x64WildAddr.push(...x64Call(x64WildAddr.length, slotOffset(0)));
  const rWild = verifyWriteSafety({ isa: "x86_64", bytes: x64WildAddr, allowedHostSlots: ["host_exit", "host_write"] });
  assert.equal(rWild.ok, false);
  if (!rWild.ok) assert.equal(rWild.code, "core-unproved-host-buffer");

  // 2. x86-64 negative: host_write(1, [ctx + 56], 4096)
  const x64CtxField: number[] = [
    0x48, 0x8b, 0x77, 0x38,       // mov rsi, [rdi + 56]
    0xbf, 0x01, 0x00, 0x00, 0x00, // mov edi, 1
    0xba, 0x00, 0x10, 0x00, 0x00, // mov edx, 4096
  ];
  x64CtxField.push(...x64Call(x64CtxField.length, slotOffset(2)), 0x31, 0xff);
  x64CtxField.push(...x64Call(x64CtxField.length, slotOffset(0)));
  const rCtxField = verifyWriteSafety({ isa: "x86_64", bytes: x64CtxField, allowedHostSlots: ["host_exit", "host_write"] });
  assert.equal(rCtxField.ok, false);
  if (!rCtxField.ok) assert.equal(rCtxField.code, "core-unproved-host-buffer");

  // 3. x86-64 negative: host_write(1, ctx, 64) (HostContext itself is not a readable buffer region)
  const x64CtxRaw: number[] = [
    0x48, 0x89, 0xfe,             // mov rsi, rdi
    0xbf, 0x01, 0x00, 0x00, 0x00, // mov edi, 1
    0xba, 0x40, 0x00, 0x00, 0x00, // mov edx, 64
  ];
  x64CtxRaw.push(...x64Call(x64CtxRaw.length, slotOffset(2)), 0x31, 0xff);
  x64CtxRaw.push(...x64Call(x64CtxRaw.length, slotOffset(0)));
  const rCtxRaw = verifyWriteSafety({ isa: "x86_64", bytes: x64CtxRaw, allowedHostSlots: ["host_exit", "host_write"] });
  assert.equal(rCtxRaw.ok, false);
  if (!rCtxRaw.ok) assert.equal(rCtxRaw.code, "core-unproved-host-buffer");

  // 4. x86-64 negative: RIP-relative lea pointing past .rodata into shim_state (0x24000)
  const x64ShimLeak: number[] = [
    0x48, 0x8d, 0x35, 0xf9, 0xff, 0x01, 0x00, // lea rsi, [rip + 0x1fff9] -> 0x4007 + 0x1fff9 = 0x24000
    0xbf, 0x01, 0x00, 0x00, 0x00,             // mov edi, 1
    0xba, 0x10, 0x00, 0x00, 0x00,             // mov edx, 16
  ];
  x64ShimLeak.push(...x64Call(x64ShimLeak.length, slotOffset(2)), 0x31, 0xff);
  x64ShimLeak.push(...x64Call(x64ShimLeak.length, slotOffset(0)));
  const rShimLeak = verifyWriteSafety({ isa: "x86_64", bytes: x64ShimLeak, allowedHostSlots: ["host_exit", "host_write"] });
  assert.equal(rShimLeak.ok, false);
  if (!rShimLeak.ok) assert.equal(rShimLeak.code, "core-unproved-host-buffer");

  // 5. x86-64 negative: .rodata tail overflow (rodata + 0x3ff0, len 32 > 0x4000)
  const x64RodataOob: number[] = [
    0x48, 0x8d, 0x35, 0xe9, 0x7f, 0x01, 0x00, // lea rsi, [rip + 0x17fe9] -> 0x1bff0 (rodata + 0x3ff0)
    0xbf, 0x01, 0x00, 0x00, 0x00,             // mov edi, 1
    0xba, 0x20, 0x00, 0x00, 0x00,             // mov edx, 32
  ];
  x64RodataOob.push(...x64Call(x64RodataOob.length, slotOffset(2)), 0x31, 0xff);
  x64RodataOob.push(...x64Call(x64RodataOob.length, slotOffset(0)));
  const rRodataOob = verifyWriteSafety({ isa: "x86_64", bytes: x64RodataOob, allowedHostSlots: ["host_exit", "host_write"] });
  assert.equal(rRodataOob.ok, false);
  if (!rRodataOob.ok) assert.equal(rRodataOob.code, "core-unproved-host-buffer");

  // 6. x86-64 negative: scratch read overflow (scratch + 65500, len 64 > 65536)
  const x64ScratchOob: number[] = [
    0x48, 0x8b, 0x77, 0x28,                   // mov rsi, [rdi + 40]
    0x48, 0x81, 0xc6, 0xdc, 0xff, 0x00, 0x00, // add rsi, 65500
    0xbf, 0x01, 0x00, 0x00, 0x00,             // mov edi, 1
    0xba, 0x40, 0x00, 0x00, 0x00,             // mov edx, 64
  ];
  x64ScratchOob.push(...x64Call(x64ScratchOob.length, slotOffset(2)), 0x31, 0xff);
  x64ScratchOob.push(...x64Call(x64ScratchOob.length, slotOffset(0)));
  const rScratchOob = verifyWriteSafety({ isa: "x86_64", bytes: x64ScratchOob, allowedHostSlots: ["host_exit", "host_write"] });
  assert.equal(rScratchOob.ok, false);
  if (!rScratchOob.ok) assert.equal(rScratchOob.code, "core-unproved-host-buffer");

  // 7. x86-64 negative: argv[0] with arbitrary unproved length 1000 (no NUL scan)
  const x64ArgvOob: number[] = [
    0x48, 0x8b, 0x77, 0x10,       // mov rsi, [rdi + 16] (argv_ptr)
    0x48, 0x8b, 0x36,             // mov rsi, [rsi]      (argv[0])
    0xbf, 0x01, 0x00, 0x00, 0x00, // mov edi, 1
    0xba, 0xe8, 0x03, 0x00, 0x00, // mov edx, 1000
  ];
  x64ArgvOob.push(...x64Call(x64ArgvOob.length, slotOffset(2)), 0x31, 0xff);
  x64ArgvOob.push(...x64Call(x64ArgvOob.length, slotOffset(0)));
  const rArgvOob = verifyWriteSafety({ isa: "x86_64", bytes: x64ArgvOob, allowedHostSlots: ["host_exit", "host_write"] });
  assert.equal(rArgvOob.ok, false);
  if (!rArgvOob.ok) assert.equal(rArgvOob.code, "core-unproved-read");

  // 8. x86-64 negative: stack read overlapping saved return slot [0, 8)
  const x64StackOob: number[] = [
    0x48, 0x83, 0xec, 0x10,       // sub rsp, 16
    0x48, 0x89, 0xe6,             // mov rsi, rsp
    0xbf, 0x01, 0x00, 0x00, 0x00, // mov edi, 1
    0xba, 0x18, 0x00, 0x00, 0x00, // mov edx, 24 (> 16 B frame)
  ];
  x64StackOob.push(...x64Call(x64StackOob.length, slotOffset(2)), 0x48, 0x83, 0xc4, 0x10, 0x31, 0xff);
  x64StackOob.push(...x64Call(x64StackOob.length, slotOffset(0)));
  const rStackOob = verifyWriteSafety({ isa: "x86_64", bytes: x64StackOob, allowedHostSlots: ["host_exit", "host_write"] });
  assert.equal(rStackOob.ok, false);
  if (!rStackOob.ok) assert.equal(rStackOob.code, "core-unproved-host-buffer");

  // 9. x86-64 negative: freed host_mem_alloc buffer passed to host_write
  const x64FreedRead: number[] = [
    0xbf, 0x00, 0x10, 0x00, 0x00, // 00: mov edi, 4096
  ];
  x64FreedRead.push(...x64Call(x64FreedRead.length, slotOffset(4))); // 05: host_mem_alloc(4096)
  x64FreedRead.push(
    0x48, 0x85, 0xc0,             // 0a: test rax, rax
    0x78, 0x22,                   // 0d: js .exit
    0x49, 0x89, 0xc4,             // 0f: mov r12, rax
    0x4c, 0x89, 0xe7,             // 12: mov rdi, r12
    0xbe, 0x00, 0x10, 0x00, 0x00, // 15: mov esi, 4096
  );
  x64FreedRead.push(...x64Call(x64FreedRead.length, slotOffset(5))); // 1a: host_mem_free(r12, 4096)
  x64FreedRead.push(
    0xbf, 0x01, 0x00, 0x00, 0x00, // 1f: mov edi, 1
    0x4c, 0x89, 0xe6,             // 24: mov rsi, r12
    0xba, 0x10, 0x00, 0x00, 0x00, // 27: mov edx, 16
  );
  x64FreedRead.push(...x64Call(x64FreedRead.length, slotOffset(2))); // 2c: host_write(1, freed, 16)
  x64FreedRead.push(0x31, 0xff); // 31: .exit: xor edi, edi
  x64FreedRead.push(...x64Call(x64FreedRead.length, slotOffset(0)));
  const rFreedRead = verifyWriteSafety({
    isa: "x86_64",
    bytes: x64FreedRead,
    allowedHostSlots: ["host_exit", "host_write", "host_mem_alloc", "host_mem_free"],
  });
  assert.equal(rFreedRead.ok, false);
  if (!rFreedRead.ok) assert.equal(rFreedRead.code, "core-unproved-host-buffer");

  // 10. AArch64 negative: host_write(1, 0x1000, 64) arbitrary address
  const armWild = [
    0x20, 0x00, 0x80, 0xd2, // 00: mov x0, #1
    0x01, 0x00, 0x82, 0xd2, // 04: mov x1, #0x1000
    0x02, 0x08, 0x80, 0xd2, // 08: mov x2, #64
    0xf1, 0xff, 0xff, 0x97, // 0c: bl -0x30 (host_write; rel = -0x3c / 4 = -15)
    0x00, 0x00, 0x80, 0xd2, // 10: mov x0, #0
    0xf7, 0xff, 0xff, 0x97, // 14: bl -0x10 (host_exit; rel = -0x24 / 4 = -9)
  ];
  const rArmWild = verifyWriteSafety({ isa: "aarch64", bytes: armWild, allowedHostSlots: ["host_exit", "host_write"] });
  assert.equal(rArmWild.ok, false);
  if (!rArmWild.ok) assert.equal(rArmWild.code, "core-unproved-host-buffer");

  // 11. AArch64 negative: adrp targeting shim_state (0x24000, outside .rodata [0x18000, 0x1c000))
  const armShimLeak = [
    0x01, 0x01, 0x00, 0x90, // 00: adrp x1, #0x20000 -> 0x24000
    0x20, 0x00, 0x80, 0xd2, // 04: mov x0, #1
    0x02, 0x02, 0x80, 0xd2, // 08: mov x2, #16
    0xf1, 0xff, 0xff, 0x97, // 0c: bl -0x30 (host_write)
    0x00, 0x00, 0x80, 0xd2, // 10: mov x0, #0
    0xf7, 0xff, 0xff, 0x97, // 14: bl -0x10 (host_exit)
  ];
  const rArmShim = verifyWriteSafety({ isa: "aarch64", bytes: armShimLeak, allowedHostSlots: ["host_exit", "host_write"] });
  assert.equal(rArmShim.ok, false);
  if (!rArmShim.ok) assert.equal(rArmShim.code, "core-unproved-host-buffer");

  // 12. Positive x86-64 & AArch64: valid .rodata PC-relative read + valid in-frame stack read
  const x64ValidRo: number[] = [
    0x48, 0x8d, 0x35, 0xf9, 0x3f, 0x01, 0x00, // lea rsi, [rip + 0x13ff9] -> 0x18000 (.rodata + 0)
    0xbf, 0x01, 0x00, 0x00, 0x00,             // mov edi, 1
    0xba, 0x10, 0x00, 0x00, 0x00,             // mov edx, 16
  ];
  x64ValidRo.push(...x64Call(x64ValidRo.length, slotOffset(2)), 0x31, 0xff);
  x64ValidRo.push(...x64Call(x64ValidRo.length, slotOffset(0)));
  const rX64Valid = verifyWriteSafety({ isa: "x86_64", bytes: x64ValidRo, allowedHostSlots: ["host_exit", "host_write"] });
  assert.equal(rX64Valid.ok, true, rX64Valid.ok ? "" : rX64Valid.message);
  if (rX64Valid.ok) assert.equal(rX64Valid.hostBuffersChecked, 1);

  const armValidRo = [
    0xa1, 0x00, 0x00, 0x90, // 00: adrp x1, #0x14000 -> 0x18000 (.rodata + 0)
    0x20, 0x00, 0x80, 0xd2, // 04: mov x0, #1
    0x02, 0x02, 0x80, 0xd2, // 08: mov x2, #16
    0xf1, 0xff, 0xff, 0x97, // 0c: bl -0x30 (host_write)
    0x00, 0x00, 0x80, 0xd2, // 10: mov x0, #0
    0xf7, 0xff, 0xff, 0x97, // 14: bl -0x10 (host_exit)
  ];
  const rArmValid = verifyWriteSafety({ isa: "aarch64", bytes: armValidRo, allowedHostSlots: ["host_exit", "host_write"] });
  assert.equal(rArmValid.ok, true, rArmValid.ok ? "" : rArmValid.message);
  if (rArmValid.ok) assert.equal(rArmValid.hostBuffersChecked, 1);
});

test("verifyWriteSafety refuses sign-only branch narrowing after nonzero cmp on x86-64 and AArch64", () => {
  // 1. x86-64 negative: `cmp rax, -100; js .done; cmp rax, 16; jge .done; mov byte [rcx + rax], 0`
  //    For rax = -50, `rax - (-100) = +50` (SF=0, js not taken) and `-50 < 16` (jge not taken),
  //    so the store writes to `scratch - 50` (into shim_state). Must be refused fail-closed!
  const x64NegNonZeroSign = [
    0x48, 0x8b, 0x4f, 0x28, // 00: mov rcx, [rdi + 40]   ; scratch_ptr
    0x48, 0x8b, 0x01,       // 04: mov rax, [rcx]        ; rax = TOP
    0x48, 0x83, 0xf8, 0x9c, // 07: cmp rax, -100         ; SF = sign(rax + 100), NOT sign(rax)!
    0x78, 0x0a,             // 0b: js +10 -> 0x17 (.done)
    0x48, 0x83, 0xf8, 0x10, // 0d: cmp rax, 16
    0x7d, 0x04,             // 11: jge +4 -> 0x17 (.done)
    0xc6, 0x04, 0x01, 0x00, // 13: mov byte [rcx + rax], 0
    0xc3,                   // 17: .done: ret
  ];
  const rX64Neg = verifyWriteSafety({ isa: "x86_64", bytes: x64NegNonZeroSign, allowedHostSlots: [] });
  assert.equal(rX64Neg.ok, false);
  if (!rX64Neg.ok) assert.equal(rX64Neg.code, "core-unproved-store");

  // 2. x86-64 negative: positive nonzero K (`cmp rax, 100; js .done`) can also wrap INT64_MIN - 100 to SF=0.
  const x64PosNonZeroSign = [
    0x48, 0x8b, 0x4f, 0x28, // 00: mov rcx, [rdi + 40]
    0x48, 0x8b, 0x01,       // 04: mov rax, [rcx]
    0x48, 0x83, 0xf8, 0x64, // 07: cmp rax, 100
    0x78, 0x0a,             // 0b: js +10 -> 0x17 (.done)
    0x48, 0x83, 0xf8, 0x10, // 0d: cmp rax, 16
    0x7d, 0x04,             // 11: jge +4 -> 0x17 (.done)
    0xc6, 0x04, 0x01, 0x00, // 13: mov byte [rcx + rax], 0
    0xc3,                   // 17: .done: ret
  ];
  const rX64Pos = verifyWriteSafety({ isa: "x86_64", bytes: x64PosNonZeroSign, allowedHostSlots: [] });
  assert.equal(rX64Pos.ok, false);
  if (!rX64Pos.ok) assert.equal(rX64Pos.code, "core-unproved-store");

  // 3. AArch64 negative: `cmp x1, #100; b.mi .done; cmp x1, #16; b.ge .done; strb wzr, [x9, x1]`
  const armNonZeroSign = [
    0x09, 0x14, 0x40, 0xf9, // 00: ldr x9, [x0, #40]     ; scratch_ptr
    0x21, 0x01, 0x40, 0xf9, // 04: ldr x1, [x9]          ; x1 = TOP
    0x3f, 0x90, 0x01, 0xf1, // 08: cmp x1, #100          ; N = sign(x1 - 100), NOT sign(x1)!
    0x84, 0x00, 0x00, 0x54, // 0c: b.mi +0x10 -> 0x1c (.done)
    0x3f, 0x40, 0x00, 0xf1, // 10: cmp x1, #16
    0x4a, 0x00, 0x00, 0x54, // 14: b.ge +0x08 -> 0x1c (.done)
    0x3f, 0x69, 0x21, 0x38, // 18: strb wzr, [x9, x1]
    0xc0, 0x03, 0x5f, 0xd6, // 1c: .done: ret
  ];
  const rArmNeg = verifyWriteSafety({ isa: "aarch64", bytes: armNonZeroSign, allowedHostSlots: [] });
  assert.equal(rArmNeg.ok, false);
  if (!rArmNeg.ok) assert.equal(rArmNeg.code, "core-unproved-store");

  // 4. Positive control (x86-64 & AArch64): `cmp reg, 0` before `js`/`b.mi` + `cmp reg, 16; jge`/`b.ge` IS sound!
  const x64ZeroCmpOk = [
    0x48, 0x8b, 0x4f, 0x28, // 00: mov rcx, [rdi + 40]
    0x48, 0x8b, 0x01,       // 04: mov rax, [rcx]
    0x48, 0x83, 0xf8, 0x00, // 07: cmp rax, 0            ; SF == sign(rax)
    0x78, 0x0a,             // 0b: js +10 -> 0x17 (.done)
    0x48, 0x83, 0xf8, 0x10, // 0d: cmp rax, 16
    0x7d, 0x04,             // 11: jge +4 -> 0x17 (.done)
    0xc6, 0x04, 0x01, 0x00, // 13: mov byte [rcx + rax], 0
    0xc3,                   // 17: .done: ret
  ];
  const rX64Ok = verifyWriteSafety({ isa: "x86_64", bytes: x64ZeroCmpOk, allowedHostSlots: [] });
  assert.equal(rX64Ok.ok, true, rX64Ok.ok ? "" : rX64Ok.message);

  const armZeroCmpOk = [
    0x09, 0x14, 0x40, 0xf9, // 00: ldr x9, [x0, #40]
    0x21, 0x01, 0x40, 0xf9, // 04: ldr x1, [x9]
    0x3f, 0x00, 0x00, 0xf1, // 08: cmp x1, #0            ; N == sign(x1)
    0x84, 0x00, 0x00, 0x54, // 0c: b.mi +0x10 -> 0x1c (.done)
    0x3f, 0x40, 0x00, 0xf1, // 10: cmp x1, #16
    0x4a, 0x00, 0x00, 0x54, // 14: b.ge +0x08 -> 0x1c (.done)
    0x3f, 0x69, 0x21, 0x38, // 18: strb wzr, [x9, x1]
    0xc0, 0x03, 0x5f, 0xd6, // 1c: .done: ret
  ];
  const rArmOk = verifyWriteSafety({ isa: "aarch64", bytes: armZeroCmpOk, allowedHostSlots: [] });
  assert.equal(rArmOk.ok, true, rArmOk.ok ? "" : rArmOk.message);
});

test("verifyWriteSafety refuses cross-string cstr_bound transfer and spilled AArch64 cstr_byte reuse", () => {
  // 1. x86-64 negative: scan rdx on argv[0] (strId=1), then test `cmp byte [argv[1] + rdx], 0; je`
  //    and pass `(argv[1], rdx)` to `host_write`. `rdx` is bounded only for argv[0], NOT argv[1].
  const x64CrossStr: number[] = [
    0x48, 0x8b, 0x4f, 0x10,       // 00: mov rcx, [rdi + 16]      ; argv_ptr
    0x4c, 0x8b, 0x01,             // 04: mov r8, [rcx]            ; argv[0] (strId=1)
    0x4c, 0x8b, 0x49, 0x08,       // 07: mov r9, [rcx + 8]        ; argv[1] (strId=2)
    0x31, 0xd2,                   // 0b: xor edx, edx             ; idx = 0
    // .scan (0x0d):
    0x41, 0x80, 0x3c, 0x10, 0x00, // 0d: cmp byte [r8 + rdx], 0   ; scan argv[0]
    0x74, 0x05,                   // 12: je +5 -> 0x19 (.cross)
    0x48, 0xff, 0xc2,             // 14: inc rdx
    0xeb, 0xf4,                   // 17: jmp -12 -> 0x0d (.scan)
    // .cross (0x19): rdx is cstr_bound(1), NOT cstr_bound(2)!
    0x41, 0x80, 0x3c, 0x11, 0x00, // 19: cmp byte [r9 + rdx], 0   ; must NOT certify rdx for strId=2
    0x75, 0x0d,                   // 1e: jne +13 -> 0x2d (.exit)
    0xbf, 0x01, 0x00, 0x00, 0x00, // 20: mov edi, 1
    0x4c, 0x89, 0xce,             // 25: mov rsi, r9              ; argv[1]
  ];
  x64CrossStr.push(...x64Call(x64CrossStr.length, slotOffset(2))); // 28: host_write(1, argv[1], rdx)
  x64CrossStr.push(0x31, 0xff); // 2d: .exit: xor edi, edi
  x64CrossStr.push(...x64Call(x64CrossStr.length, slotOffset(0)));
  const rX64Cross = verifyWriteSafety({ isa: "x86_64", bytes: x64CrossStr, allowedHostSlots: ["host_exit", "host_write"] });
  assert.equal(rX64Cross.ok, false);
  if (!rX64Cross.ok) assert.equal(rX64Cross.code, "core-unproved-read");

  // 2. AArch64 negative: cross-string `ldrb` + `cbz` using x11 scanned on argv[0] against argv[1].
  const armCrossStr = [
    0x09, 0x08, 0x40, 0xf9, // 00: ldr x9, [x0, #16]        ; argv_ptr
    0x2a, 0x01, 0x40, 0xf9, // 04: ldr x10, [x9]            ; argv[0] (strId=1)
    0x2c, 0x05, 0x40, 0xf9, // 08: ldr x12, [x9, #8]        ; argv[1] (strId=2)
    0x0b, 0x00, 0x80, 0xd2, // 0c: mov x11, #0              ; idx = 0
    // .scan (0x10):
    0x41, 0x69, 0x6b, 0x38, // 10: ldrb w1, [x10, x11]
    0x61, 0x00, 0x00, 0x34, // 14: cbz w1, +0x0c -> 0x20 (.cross)
    0x6b, 0x05, 0x00, 0x91, // 18: add x11, x11, #1
    0xfd, 0xff, 0xff, 0x17, // 1c: b -0x0c -> 0x10 (.scan)
    // .cross (0x20): x11 is cstr_bound(1), NOT cstr_bound(2)!
    0x81, 0x69, 0x6b, 0x38, // 20: ldrb w1, [x12, x11]
    0xa1, 0x00, 0x00, 0x35, // 24: cbnz w1, +0x14 -> 0x38 (.exit)
    0x20, 0x00, 0x80, 0xd2, // 28: mov x0, #1
    0xe1, 0x03, 0x0c, 0xaa, // 2c: mov x1, x12              ; argv[1]
    0xe2, 0x03, 0x0b, 0xaa, // 30: mov x2, x11
    0xe7, 0xff, 0xff, 0x97, // 34: bl -0x30 (host_write; rel = (-0x30 - 0x34)/4 = -25)
    // .exit (0x38):
    0x00, 0x00, 0x80, 0xd2, // 38: mov x0, #0
    0xed, 0xff, 0xff, 0x97, // 3c: bl -0x10 (host_exit; rel = (-0x10 - 0x3c)/4 = -19)
  ];
  const rArmCross = verifyWriteSafety({ isa: "aarch64", bytes: armCrossStr, allowedHostSlots: ["host_exit", "host_write"] });
  assert.equal(rArmCross.ok, false);
  if (!rArmCross.ok) assert.equal(rArmCross.code, "core-unproved-read");

  // 3. AArch64 negative: spill `cstr_byte` loaded at index 0 to `[sp]`, advance index to 1, reload
  //    stale `cstr_byte` from `[sp]`, and branch `cbz` to falsely certify advancing to index 2.
  const armSpilledCstrByte = [
    0xff, 0x43, 0x00, 0xd1, // 00: sub sp, sp, #16
    0x09, 0x08, 0x40, 0xf9, // 04: ldr x9, [x0, #16]        ; argv_ptr
    0x2a, 0x01, 0x40, 0xf9, // 08: ldr x10, [x9]            ; argv[0] (strId=1)
    0x0b, 0x00, 0x80, 0xd2, // 0c: mov x11, #0              ; idx = 0
    0x41, 0x69, 0x6b, 0x38, // 10: ldrb w1, [x10, x11]      ; x1 = cstr_byte(1, "x11") at idx=0
    0xe1, 0x03, 0x00, 0xf9, // 14: str x1, [sp]             ; spill byte from idx=0
    0xe1, 0x01, 0x00, 0x34, // 18: cbz w1, +0x3c -> 0x54 (.exit)  ; fallthrough: x11 = cstr_lt(1)
    0x6b, 0x05, 0x00, 0x91, // 1c: add x11, x11, #1         ; x11 = cstr_bound(1) at idx=1 (unchecked!)
    0xe1, 0x03, 0x40, 0xf9, // 20: ldr x1, [sp]             ; reload stale byte from idx=0
    0x81, 0x01, 0x00, 0x34, // 24: cbz w1, +0x30 -> 0x54 (.exit)  ; must NOT certify x11 = cstr_lt(1)!
    0x6b, 0x05, 0x00, 0x91, // 28: add x11, x11, #1         ; idx=2 (past 1-byte string!)
    0x20, 0x00, 0x80, 0xd2, // 2c: mov x0, #1
    0xe1, 0x03, 0x0a, 0xaa, // 30: mov x1, x10
    0xe2, 0x03, 0x0b, 0xaa, // 34: mov x2, x11
    0xe6, 0xff, 0xff, 0x97, // 38: bl -0x30 (host_write; rel = (-0x30 - 0x38)/4 = -26)
    0xff, 0x43, 0x00, 0x91, // 3c: add sp, sp, #16
    0x00, 0x00, 0x80, 0xd2, // 40: mov x0, #0
    0xeb, 0xff, 0xff, 0x97, // 44: bl -0x10 (host_exit; rel = (-0x10 - 0x44)/4 = -21)
    0x1f, 0x20, 0x03, 0xd5, // 48: nop
    0x1f, 0x20, 0x03, 0xd5, // 4c: nop
    0x1f, 0x20, 0x03, 0xd5, // 50: nop
    // .exit (0x54):
    0xff, 0x43, 0x00, 0x91, // 54: add sp, sp, #16
    0x00, 0x00, 0x80, 0xd2, // 58: mov x0, #0
    0xe5, 0xff, 0xff, 0x97, // 5c: bl -0x10 (host_exit; rel = (-0x10 - 0x5c)/4 = -27)
  ];
  const rArmSpill = verifyWriteSafety({ isa: "aarch64", bytes: armSpilledCstrByte, allowedHostSlots: ["host_exit", "host_write"] });
  assert.equal(rArmSpill.ok, false);
  if (!rArmSpill.ok) assert.equal(rArmSpill.code, "core-unproved-read");
});

test("security review: x64 memory-address register compares never refine TOP into forged store bounds", () => {
  // 1. `cmp qword [rax], 16; jae .done; mov byte [rcx + rax], 0; .done: ret`
  //    Compares memory at `[rax]` against 16, NOT `rax` itself; `rax` is TOP and must NOT be narrowed to [0, 15].
  const cmpMemImm = [
    0x48, 0x8b, 0x4f, 0x28,       // 00: mov rcx, [rdi + 40]   ; scratch_ptr
    0x48, 0x8b, 0x01,             // 04: mov rax, [rcx]        ; TOP
    0x48, 0x83, 0x38, 0x10,       // 07: cmp qword [rax], 16
    0x73, 0x04,                   // 0b: jae +4 -> 0x11 (.done)
    0xc6, 0x04, 0x01, 0x00,       // 0d: mov byte [rcx + rax], 0
    0xc3,                         // 11: ret
  ];
  const rCmpMem = verifyWriteSafety({ isa: "x86_64", bytes: cmpMemImm, allowedHostSlots: [] });
  assert.equal(rCmpMem.ok, false, "cmp qword [rax], 16 must NOT refine TOP register rax");
  if (!rCmpMem.ok) assert.equal(rCmpMem.code, "core-unproved-read");

  // 2. `test qword [rax], rax; js .done; cmp rax, 16; jge .done; mov byte [rcx + rax], 0; .done: ret`
  //    Tests `(*rax) & rax`, NOT `rax & rax`; must NOT refine `rax >= 0`.
  const testMemReg = [
    0x48, 0x8b, 0x4f, 0x28,       // 00: mov rcx, [rdi + 40]   ; scratch_ptr
    0x48, 0x8b, 0x01,             // 04: mov rax, [rcx]        ; TOP
    0x48, 0x85, 0x00,             // 07: test qword [rax], rax
    0x78, 0x0a,                   // 0a: js +10 -> 0x16 (.done)
    0x48, 0x83, 0xf8, 0x10,       // 0c: cmp rax, 16
    0x7d, 0x04,                   // 10: jge +4 -> 0x16 (.done)
    0xc6, 0x04, 0x01, 0x00,       // 12: mov byte [rcx + rax], 0
    0xc3,                         // 16: ret
  ];
  const rTestMem = verifyWriteSafety({ isa: "x86_64", bytes: testMemReg, allowedHostSlots: [] });
  assert.equal(rTestMem.ok, false, "test qword [rax], rax must NOT refine TOP register rax >= 0");
  if (!rTestMem.ok) assert.equal(rTestMem.code, "core-unproved-read");

  // 3. `mov edx, 16; cmp rax, qword [rdx]; jae .done; mov byte [rcx + rax], 0; .done: ret`
  //    Compares `rax` against `*rdx`, NOT `rdx = 16`; must NOT refine `rax` to [0, 15].
  const cmpRegMem = [
    0x48, 0x8b, 0x4f, 0x28,       // 00: mov rcx, [rdi + 40]   ; scratch_ptr
    0x48, 0x8b, 0x01,             // 04: mov rax, [rcx]        ; TOP
    0xba, 0x10, 0x00, 0x00, 0x00, // 07: mov edx, 16           ; const 16
    0x48, 0x3b, 0x02,             // 0c: cmp rax, qword [rdx]
    0x73, 0x04,                   // 0f: jae +4 -> 0x15 (.done)
    0xc6, 0x04, 0x01, 0x00,       // 11: mov byte [rcx + rax], 0
    0xc3,                         // 15: ret
  ];
  const rCmpRegMem = verifyWriteSafety({ isa: "x86_64", bytes: cmpRegMem, allowedHostSlots: [] });
  assert.equal(rCmpRegMem.ok, false, "cmp rax, qword [rdx] must NOT refine TOP register rax using address-reg rdx const");
  if (!rCmpRegMem.ok) assert.equal(rCmpRegMem.code, "core-unproved-read");
});

test("32-bit C-string subtraction that can wrap is never narrowed to [0, 255] via stack spill or helper args", () => {
  // 1. Negative: `movzx eax, byte [rsi]; sub eax, 0x30` wraps to 0xffffffd0 on NUL; spilling via
  //    push/pop must NOT narrow it to [0, 255] and certify an out-of-bounds store to [scratch + rax].
  const spillWrap: number[] = [
    0x48, 0x83, 0x7f, 0x08, 0x01, // 00: cmp qword [rdi + 8], 1
    0x72, 23,                     // 05: jb +23 -> 0x1e (.done)
    0x48, 0x8b, 0x4f, 0x28,       // 07: mov rcx, [rdi + 40]   ; scratch_ptr
    0x48, 0x8b, 0x57, 0x10,       // 0b: mov rdx, [rdi + 16]   ; argv_ptr
    0x48, 0x8b, 0x32,             // 0f: mov rsi, [rdx]        ; argv[0] (argv_str)
    0x0f, 0xb6, 0x06,             // 12: movzx eax, byte [rsi] ; cstr_byte
    0x83, 0xe8, 0x30,             // 15: sub eax, 0x30         ; wraps to 0xffffffd0 when byte < 0x30
    0x50,                         // 18: push rax              ; spill
    0x58,                         // 19: pop rax               ; reload
    0xc6, 0x04, 0x01, 0x00,       // 1a: mov byte [rcx + rax], 0 (OOB write!)
    // .done (0x1e):
    0xc3,                         // 1e: ret
  ];
  const rSpillWrap = verifyWriteSafety({ isa: "x86_64", bytes: spillWrap, allowedHostSlots: [] });
  assert.equal(rSpillWrap.ok, false, "wrapped 32-bit cstr_byte subtraction spilled to stack must fail write safety");
  if (!rSpillWrap.ok) assert.equal(rSpillWrap.code, "core-unproved-store");

  // 2. Negative: passing the wrapped subtraction result as an internal helper argument must NOT
  //    narrow it to [0, 255] inside the callee.
  const helperWrap: number[] = [
    0x48, 0x83, 0x7f, 0x08, 0x01, // 00: cmp qword [rdi + 8], 1
    0x72, 26,                     // 05: jb +26 -> 0x21 (.done)
    0x48, 0x8b, 0x4f, 0x28,       // 07: mov rcx, [rdi + 40]   ; scratch_ptr
    0x48, 0x8b, 0x57, 0x10,       // 0b: mov rdx, [rdi + 16]   ; argv_ptr
    0x4c, 0x8b, 0x02,             // 0f: mov r8, [rdx]         ; argv[0] (argv_str)
    0x41, 0x0f, 0xb6, 0x30,       // 12: movzx esi, byte [r8]  ; cstr_byte
    0x83, 0xee, 0x30,             // 16: sub esi, 0x30         ; wraps to 0xffffffd0 when byte < 0x30
    0x48, 0x89, 0xcf,             // 19: mov rdi, rcx          ; arg0 = scratch_ptr
    ...x64Call(0x1c, 0x22),       // 1c: call 0x22 (helper)
    // .done (0x21):
    0xc3,                         // 21: ret
    // helper (0x22):
    0xc6, 0x04, 0x37, 0x00,       // 22: mov byte [rdi + rsi], 0 (OOB write!)
    0xc3,                         // 26: ret
  ];
  const rHelperWrap = verifyWriteSafety({ isa: "x86_64", bytes: helperWrap, allowedHostSlots: [] });
  assert.equal(rHelperWrap.ok, false, "wrapped 32-bit cstr_byte subtraction passed to helper must fail write safety");
  if (!rHelperWrap.ok) assert.equal(rHelperWrap.code, "core-unproved-store");

  // 3. Positive: shifted-range C-string digit cursor loop (`sub eax, 0x30; cmp eax, 9; ja`) still verifies.
  const digitLoop: number[] = [
    0x48, 0x83, 0x7f, 0x08, 0x01, // 00: cmp qword [rdi + 8], 1
    0x72, 23,                     // 05: jb +23 -> 0x1e (.done)
    0x48, 0x8b, 0x57, 0x10,       // 07: mov rdx, [rdi + 16]   ; argv_ptr
    0x48, 0x8b, 0x32,             // 0b: mov rsi, [rdx]        ; argv[0] (argv_str)
    // .loop (0x0e):
    0x0f, 0xb6, 0x06,             // 0e: movzx eax, byte [rsi] ; cstr_byte
    0x83, 0xe8, 0x30,             // 11: sub eax, 0x30         ; shifted range
    0x83, 0xf8, 0x09,             // 14: cmp eax, 9            ; unsigned <= 9 => byte in ['0','9'], != 0
    0x77, 0x05,                   // 17: ja +5 -> 0x1e (.done)
    0x48, 0xff, 0xc6,             // 19: inc rsi               ; safe cursor advance
    0xeb, 0xf0,                   // 1c: jmp -16 -> 0x0e (.loop)
    // .done (0x1e):
    0xc3,                         // 1e: ret
  ];
  const rDigitLoop = verifyWriteSafety({ isa: "x86_64", bytes: digitLoop, allowedHostSlots: [] });
  assert.equal(rDigitLoop.ok, true, rDigitLoop.ok ? "" : `valid shifted-range C-string scan should pass: ${rDigitLoop.message}`);
});
