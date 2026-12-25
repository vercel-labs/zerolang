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
  parsePilotBytes,
  parseShimChunkBytes,
  slotOffset,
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

test("verifyWriteSafety refuses non-zero sign-flag refinement, memory-operand cmp/test guards, and entry back-edge untrusted-pointer overwrite", () => {
  // 1a. `cmp rax, -64; js .done` sets SF from `rax - (-64)`, not `rax`; on the fallthrough (`jns`)
  // rax can still be -16, so `[scratch + rax]` writes before the scratch buffer.
  const cmpNegJns = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x48, 0x8b, 0x77, 0x28,       // 00: mov rsi, [rdi + 40] (scratch)
      0x0f, 0xb6, 0x07,             // 04: movzx eax, byte [rdi] ([0, 255])
      0x83, 0xe0, 0x10,             // 07: and eax, 16 ([0, 16])
      0x48, 0x83, 0xe8, 0x10,       // 0a: sub rax, 16 ([-16, 0])
      0x48, 0x83, 0xf8, 0xc0,       // 0e: cmp rax, -64
      0x78, 0x04,                   // 12: js +4 -> 0x18 (.done)
      0xc6, 0x04, 0x06, 0x01,       // 14: mov byte [rsi + rax], 1 (OOB at -16!)
      0xc3,                         // 18: ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(cmpNegJns.ok, false);
  if (!cmpNegJns.ok) assert.equal(cmpNegJns.code, "core-unproved-store");

  // 1b. `cmp rax, 200000; jns .done` sets SF from `rax - 200000`; on the fallthrough (`js`)
  // rax can still be 131069 (positive), so `add rax, 1; mov [scratch + rax], 1` overflows scratch.
  const cmpPosJs = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x48, 0x8b, 0x77, 0x28,             // 00: mov rsi, [rdi + 40] (scratch)
      0x0f, 0xb7, 0x07,                   // 04: movzx eax, word [rdi] ([0, 65535])
      0x48, 0x01, 0xc0,                   // 07: add rax, rax ([0, 131070])
      0x48, 0x83, 0xe8, 0x01,             // 0a: sub rax, 1 ([-1, 131069])
      0x48, 0x3d, 0x40, 0x0d, 0x03, 0x00, // 0e: cmp rax, 200000
      0x79, 0x08,                         // 14: jns +8 -> 0x1e (.done)
      0x48, 0x83, 0xc0, 0x01,             // 16: add rax, 1
      0xc6, 0x04, 0x06, 0x01,             // 1a: mov byte [rsi + rax], 1 (OOB at +131070!)
      0xc3,                               // 1e: ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(cmpPosJs.ok, false);
  if (!cmpPosJs.ok) assert.equal(cmpPosJs.code, "core-unproved-store");

  // 1c. Unbounded decrementing loop widens rax to [-INF, 10]; after signed wraparound past -2^63
  // to +2^63-1, `test rax, rax; jns` holds while rax > 10, so keeping the finite upper bound is unsound.
  const testWrapJns = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x48, 0x8b, 0x77, 0x28,       // 00: mov rsi, [rdi + 40] (scratch)
      0xb8, 0x0a, 0x00, 0x00, 0x00, // 04: mov eax, 10
      0x48, 0xff, 0xc8,             // 09: dec rax (widens to [-INF, 10])
      0x80, 0x3f, 0x00,             // 0c: cmp byte [rdi], 0
      0x75, 0xf8,                   // 0f: jne -8 -> 0x09
      0x48, 0x85, 0xc0,             // 11: test rax, rax
      0x78, 0x04,                   // 14: js +4 -> 0x1a (.done)
      0xc6, 0x04, 0x06, 0x01,       // 16: mov byte [rsi + rax], 1 (OOB after wraparound!)
      0xc3,                         // 1a: ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(testWrapJns.ok, false);
  if (!testWrapJns.ok) assert.equal(testWrapJns.code, "core-unproved-store");

  // 1d. Positive check: `cmp rax, 0; js .done` on a finite interval [-16, 0] validly narrows to [0, 0].
  const cmpZeroJnsOk = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x48, 0x8b, 0x77, 0x28,       // 00: mov rsi, [rdi + 40] (scratch)
      0x0f, 0xb6, 0x07,             // 04: movzx eax, byte [rdi] ([0, 255])
      0x83, 0xe0, 0x10,             // 07: and eax, 16 ([0, 16])
      0x48, 0x83, 0xe8, 0x10,       // 0a: sub rax, 16 ([-16, 0])
      0x48, 0x83, 0xf8, 0x00,       // 0e: cmp rax, 0
      0x78, 0x04,                   // 12: js +4 -> 0x18 (.done)
      0xc6, 0x04, 0x06, 0x01,       // 14: mov byte [rsi + rax], 1 (proved [0, 0])
      0xc3,                         // 18: ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(cmpZeroJnsOk.ok, true, cmpZeroJnsOk.ok ? "" : cmpZeroJnsOk.message);

  // 2a. Memory-operand `cmp qword [rcx], 64` compares `*rcx`, not `rcx`, so it must not bound `rcx`.
  const cmpMemImm = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x48, 0x83, 0xec, 0x40,       // 00: sub rsp, 64
      0x31, 0xc9,                   // 04: xor ecx, ecx
      0x48, 0x83, 0x39, 0x40,       // 06: cmp qword [rcx], 64
      0x73, 0x0a,                   // 0a: jae +10 -> 0x16 (.done)
      0xc6, 0x04, 0x0c, 0x00,       // 0c: mov byte [rsp + rcx], 0
      0x48, 0xff, 0xc1,             // 10: inc rcx
      0xeb, 0xf1,                   // 13: jmp -15 -> 0x06
      0x90,                         // 15: nop
      0x48, 0x83, 0xc4, 0x40,       // 16: add rsp, 64
      0xc3,                         // 1a: ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(cmpMemImm.ok, false);
  if (!cmpMemImm.ok) assert.equal(cmpMemImm.code, "core-unproved-store");

  // 2b. Memory-operand `cmp rcx, qword [rax]` compares `rcx` against `*rax`, not `rax` (64).
  const cmpRegMem = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x48, 0x83, 0xec, 0x40,       // 00: sub rsp, 64
      0xb8, 0x40, 0x00, 0x00, 0x00, // 04: mov eax, 64
      0x31, 0xc9,                   // 09: xor ecx, ecx
      0x48, 0x3b, 0x08,             // 0b: cmp rcx, qword [rax]
      0x73, 0x0a,                   // 0e: jae +10 -> 0x1a (.done)
      0xc6, 0x04, 0x0c, 0x00,       // 10: mov byte [rsp + rcx], 0
      0x48, 0xff, 0xc1,             // 14: inc rcx
      0xeb, 0xf2,                   // 17: jmp -14 -> 0x0b
      0x90,                         // 19: nop
      0x48, 0x83, 0xc4, 0x40,       // 1a: add rsp, 64
      0xc3,                         // 1e: ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(cmpRegMem.ok, false);
  if (!cmpRegMem.ok) assert.equal(cmpRegMem.code, "core-unproved-store");

  // 2c. Memory-operand `test qword [rax], rax` must not refine an unchecked `host_mem_alloc` result.
  const testMemReg = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0xbf, 0x40, 0x00, 0x00, 0x00,       // 00: mov edi, 64
      ...x64Call(5, slotOffset(4)),       // 05: call host_mem_alloc
      0x48, 0x85, 0x00,                   // 0a: test qword [rax], rax
      0x78, 0x03,                         // 0d: js +3 -> 0x12 (.exit)
      0xc6, 0x00, 0x01,                   // 0f: mov byte [rax], 1
      0x31, 0xff,                         // 12: xor edi, edi
      ...x64Call(0x14, slotOffset(0)),    // 14: call host_exit
    ],
    allowedHostSlots: ["host_exit", "host_mem_alloc"],
  });
  assert.equal(testMemReg.ok, false);
  if (!testMemReg.ok) assert.equal(testMemReg.code, "core-unproved-store");

  // 3. Back edge jumping to function entry (1 CFG predecessor) must join with entry's initial
  // state rather than overwriting it, keeping caller-supplied `r12` untrusted (`Top`).
  const entryBackEdgeOverwrite = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x41, 0xc6, 0x04, 0x24, 0x01,       // 00: mov byte [r12], 1 (r12 is Top on entry!)
      0x4c, 0x8b, 0x67, 0x28,             // 05: mov r12, [rdi + 40] (scratch)
      0x80, 0x3f, 0x00,                   // 09: cmp byte [rdi], 0
      0x75, 0xf2,                         // 0c: jne -14 -> 0x00 (single CFG pred of entry)
      0x31, 0xff,                         // 0e: xor edi, edi
      ...x64Call(0x10, slotOffset(0)),    // 10: call host_exit
    ],
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(entryBackEdgeOverwrite.ok, false);
  if (!entryBackEdgeOverwrite.ok) assert.equal(entryBackEdgeOverwrite.code, "core-unproved-store");
});

test("verifyWriteSafety clamps reg-reg add/sub overflow and alloc sizes, clears cmpFact on sbb, and refuses 16-bit movzx upper-bit preservation", () => {
  const dupAddRax = (n: number): number[] => {
    const out: number[] = [];
    for (let i = 0; i < n; i++) out.push(0x48, 0x01, 0xc0); // add rax, rax
    return out;
  };

  // 1a. Reg-reg add/sub must clamp instead of letting float64 rounding turn (2^69 + 65536) - 2^69 into Const(0).
  const doubleRoundZero = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x48, 0x8b, 0x77, 0x28,             // mov rsi, [rdi + 40] (scratch)
      0xb8, 0x01, 0x00, 0x00, 0x00,       // mov eax, 1
      ...dupAddRax(69),                   // concrete 0, unclamped float64 = 2^69
      0xba, 0x00, 0x00, 0x01, 0x00,       // mov edx, 65536
      0x48, 0x89, 0xc1,                   // mov rcx, rax
      0x48, 0x01, 0xd1,                   // add rcx, rdx (unclamped: 2^69 + 65536 === 2^69)
      0x48, 0x29, 0xc1,                   // sub rcx, rax (unclamped: 0, concrete: 65536!)
      0xc6, 0x04, 0x0e, 0x01,             // mov byte [rsi + rcx], 1 (OOB at +65536!)
      0xc3,
    ],
    allowedHostSlots: [],
  });
  assert.equal(doubleRoundZero.ok, false);
  if (!doubleRoundZero.ok) assert.equal(doubleRoundZero.code, "core-unproved-store");

  // 1b. Reg-reg add producing >= 2^64 must not pass host_mem_alloc with a fake giant minSize.
  const allocWrapBytes: number[] = [
    0xb8, 0x01, 0x00, 0x00, 0x00,         // mov eax, 1
    ...dupAddRax(64),                     // concrete 0, unclamped 2^64
    0xba, 0x40, 0x00, 0x00, 0x00,         // mov edx, 64
    0x48, 0x01, 0xd0,                     // add rax, rdx (concrete 64, unclamped 2^64 + 64)
    0x48, 0x89, 0xc7,                     // mov rdi, rax
  ];
  allocWrapBytes.push(...x64Call(allocWrapBytes.length, slotOffset(4)));
  allocWrapBytes.push(
    0x48, 0x85, 0xc0,                     // test rax, rax
    0x78, 0x07,                           // js +7 -> exit
    0xc6, 0x80, 0x00, 0x00, 0x01, 0x00, 0x01, // mov byte [rax + 65536], 1 (OOB on 64 B alloc!)
    0x31, 0xff,                           // xor edi, edi
  );
  allocWrapBytes.push(...x64Call(allocWrapBytes.length, slotOffset(0)));
  const allocWrap64 = verifyWriteSafety({
    isa: "x86_64",
    bytes: allocWrapBytes,
    allowedHostSlots: ["host_exit", "host_mem_alloc"],
  });
  assert.equal(allocWrap64.ok, false);
  if (!allocWrap64.ok) assert.equal(allocWrap64.code, "core-unproved-store");

  // 1c. Widened [64, INF] allocation length can wrap mod 2^64 below 64, so host_mem_alloc must refuse it.
  const allocInfBytes: number[] = [
    0x48, 0x89, 0xfe,                     // 00: mov rsi, rdi (context)
    0xbf, 0x40, 0x00, 0x00, 0x00,         // 03: mov edi, 64
    0x48, 0xff, 0xc7,                     // 08: inc rdi (widens to [64, INF])
    0x80, 0x3e, 0x00,                     // 0b: cmp byte [rsi], 0
    0x75, 0xf8,                           // 0e: jne -8 -> 0x08
  ];
  allocInfBytes.push(...x64Call(allocInfBytes.length, slotOffset(4)));
  allocInfBytes.push(0x48, 0x85, 0xc0, 0x78, 0x03, 0xc6, 0x00, 0x01, 0x31, 0xff);
  allocInfBytes.push(...x64Call(allocInfBytes.length, slotOffset(0)));
  const allocInf = verifyWriteSafety({
    isa: "x86_64",
    bytes: allocInfBytes,
    allowedHostSlots: ["host_exit", "host_mem_alloc"],
  });
  assert.equal(allocInf.ok, false);
  if (!allocInf.ok) assert.equal(allocInf.code, "core-unproved-store");

  // 1d. Reg-reg sub producing wrapped negative values beyond -2^63 must clamp to -INF/Top so
  // `test rcx, rcx; jns` cannot treat a wrapped +2^63-1 value as Const(0).
  const wrappedTestJns = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x48, 0x8b, 0x77, 0x28,             // mov rsi, [rdi + 40] (scratch)
      0xb8, 0x01, 0x00, 0x00, 0x00,       // mov eax, 1
      ...dupAddRax(63),                   // concrete -2^63, unclamped +2^63
      0x31, 0xc9,                         // xor ecx, ecx
      0x80, 0x3f, 0x00,                   // cmp byte [rdi], 0
      0x74, 0x09,                         // je +9 -> .merge (rcx = 0)
      0x0f, 0xb6, 0x17,                   // movzx edx, byte [rdi] ([0, 255])
      0x48, 0x29, 0xc1,                   // sub rcx, rax (unclamped -2^63)
      0x48, 0x29, 0xd1,                   // sub rcx, rdx (unclamped [-2^63-255, -2^63], concrete wraps to +2^63-1!)
      0x48, 0x85, 0xc9,                   // test rcx, rcx
      0x78, 0x04,                         // js +4 -> .done
      0xc6, 0x04, 0x0e, 0x01,             // mov byte [rsi + rcx], 1 (OOB!)
      0xc3,                               // .done: ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(wrappedTestJns.ok, false);
  if (!wrappedTestJns.ok) assert.equal(wrappedTestJns.code, "core-unproved-store");

  // 2. `sbb` writes arithmetic flags (`flagEffect: "clobber"`), so inserting `sbb` between
  // `test rax, rax` and `js` must invalidate `cmpFact` instead of forging SF=0 on `alloc_result`.
  const sbbDecoded = decodeLeaf([0x83, 0xda, 0x00]);
  assert.equal(sbbDecoded.ok, true);
  if (sbbDecoded.ok) {
    assert.equal(sbbDecoded.insns[0]?.opName, "sbb");
    assert.equal(sbbDecoded.insns[0]?.flagEffect, "clobber");
  }
  const sbbForgeFlags = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0xbf, 0x40, 0x00, 0x00, 0x00,       // 00: mov edi, 64
      ...x64Call(5, slotOffset(4)),       // 05: call host_mem_alloc (alloc_result)
      0xba, 0x01, 0x00, 0x00, 0x00,       // 0a: mov edx, 1
      0x48, 0x85, 0xc0,                   // 0f: test rax, rax (sets cmpFact + CF=0)
      0x83, 0xda, 0x00,                   // 12: sbb edx, 0 (clobbers flags with SF=0!)
      0x78, 0x03,                         // 15: js +3 -> 0x1a (.exit)
      0xc6, 0x00, 0x01,                   // 17: mov byte [rax], 1 (unchecked alloc!)
      0x31, 0xff,                         // 1a: xor edi, edi
      ...x64Call(0x1c, slotOffset(0)),    // 1c: call host_exit
    ],
    allowedHostSlots: ["host_exit", "host_mem_alloc"],
  });
  assert.equal(sbbForgeFlags.ok, false);
  if (!sbbForgeFlags.ok) assert.equal(sbbForgeFlags.code, "core-unproved-store");

  // 3a. 16-bit `movzx cx, byte [rdi]` (66 0f b6 0f) preserves the upper 48 bits of rcx (0x10000),
  // so it must leave rcx as Top rather than narrowing it to [0, 255].
  const movzx16UpperBits = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x48, 0x8b, 0x77, 0x28,             // 00: mov rsi, [rdi + 40] (scratch)
      0xb9, 0x00, 0x00, 0x01, 0x00,       // 04: mov ecx, 0x10000 (upper bits survive!)
      0x66, 0x0f, 0xb6, 0x0f,             // 09: movzx cx, byte [rdi] (concrete [65536, 65791])
      0xc6, 0x04, 0x0e, 0x01,             // 0d: mov byte [rsi + rcx], 1 (OOB at +65536!)
      0xc3,                               // 11: ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(movzx16UpperBits.ok, false);
  if (!movzx16UpperBits.ok) assert.equal(movzx16UpperBits.code, "core-unproved-store");

  // 3b. Positive check: 32-bit `movzx ecx, byte [rdi]` zero-extends to 64 bits and stays in [0, 255].
  const movzx32Ok = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x48, 0x8b, 0x77, 0x28,             // 00: mov rsi, [rdi + 40] (scratch)
      0xb9, 0x00, 0x00, 0x01, 0x00,       // 04: mov ecx, 0x10000
      0x0f, 0xb6, 0x0f,                   // 09: movzx ecx, byte [rdi] (zero-extends -> [0, 255])
      0xc6, 0x04, 0x0e, 0x01,             // 0c: mov byte [rsi + rcx], 1 (in bounds!)
      0xc3,                               // 10: ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(movzx32Ok.ok, true, movzx32Ok.ok ? "" : movzx32Ok.message);
});

test("verifyWriteSafety refuses addr32 (0x67) lea pointer truncation and 32-bit zero-extension", () => {
  // 1. `lea rax, [eax]` (67 48 8d 00) truncates scratch pointer to 32 bits, losing provenance.
  const leaAddr32Scratch = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x48, 0x8b, 0x47, 0x28,             // 00: mov rax, [rdi + 40] (scratch)
      0x67, 0x48, 0x8d, 0x00,             // 04: lea rax, [eax] (truncates pointer!)
      0xc6, 0x00, 0x00,                   // 08: mov byte [rax], 0
      0xc3,                               // 0b: ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(leaAddr32Scratch.ok, false);
  if (!leaAddr32Scratch.ok) assert.equal(leaAddr32Scratch.code, "core-unproved-store");

  // 2. `lea rax, [eax + 8]` (67 48 8d 40 08) also truncates scratch pointer with displacement.
  const leaAddr32ScratchDisp = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x48, 0x8b, 0x47, 0x28,             // 00: mov rax, [rdi + 40] (scratch)
      0x67, 0x48, 0x8d, 0x40, 0x08,       // 04: lea rax, [eax + 8]
      0xc6, 0x00, 0x00,                   // 09: mov byte [rax], 0
      0xc3,                               // 0c: ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(leaAddr32ScratchDisp.ok, false);
  if (!leaAddr32ScratchDisp.ok) assert.equal(leaAddr32ScratchDisp.code, "core-unproved-store");

  // 3. `lea rax, [esp]` (67 48 8d 04 24) truncates stack pointer to 32 bits, losing stack provenance.
  const leaAddr32Stack = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x48, 0x83, 0xec, 0x10,             // 00: sub rsp, 16
      0x67, 0x48, 0x8d, 0x04, 0x24,       // 04: lea rax, [esp] (truncates stack ptr!)
      0xc6, 0x00, 0x00,                   // 09: mov byte [rax], 0
      0x48, 0x83, 0xc4, 0x10,             // 0c: add rsp, 16
      0xc3,                               // 10: ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(leaAddr32Stack.ok, false);
  if (!leaAddr32Stack.ok) assert.equal(leaAddr32Stack.code, "core-unproved-store");

  // 4. `lea rax, [eax]` on integer -1 zero-extends 0xffffffff to +4294967295 rather than keeping -1,
  // so `inc rax` produces +4 GiB (OOB) instead of 0.
  const leaAddr32NegInt = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x48, 0x8b, 0x77, 0x28,             // 00: mov rsi, [rdi + 40] (scratch)
      0x31, 0xc0,                         // 04: xor eax, eax (0)
      0x48, 0xff, 0xc8,                   // 06: dec rax (-1)
      0x67, 0x48, 0x8d, 0x00,             // 09: lea rax, [eax] (concrete 0xffffffff!)
      0x48, 0xff, 0xc0,                   // 0d: inc rax (concrete 0x1_0000_0000 = +4 GiB!)
      0xc6, 0x04, 0x06, 0x00,             // 10: mov byte [rsi + rax], 0 (OOB!)
      0xc3,                               // 14: ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(leaAddr32NegInt.ok, false);
  if (!leaAddr32NegInt.ok) assert.equal(leaAddr32NegInt.code, "core-unproved-store");

  // 5. Positive check: 64-bit `lea rax, [rax + 8]` (without 0x67) preserves scratch provenance.
  const lea64Ok = verifyWriteSafety({
    isa: "x86_64",
    bytes: [
      0x48, 0x8b, 0x47, 0x28,             // 00: mov rax, [rdi + 40] (scratch)
      0x48, 0x8d, 0x40, 0x08,             // 04: lea rax, [rax + 8]
      0xc6, 0x00, 0x00,                   // 08: mov byte [rax], 0 (in bounds!)
      0xc3,                               // 0b: ret
    ],
    allowedHostSlots: [],
  });
  assert.equal(lea64Ok.ok, true, lea64Ok.ok ? "" : lea64Ok.message);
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
