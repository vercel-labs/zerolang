import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { stepCpu } from "../src/arm64/emu/cpu.ts";
import { EmuMemory, PERM_R, PERM_W, PERM_X } from "../src/arm64/emu/memory.ts";
import { Arm64Cpu, STEP_OK } from "../src/arm64/emu/state.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  HOST_ABI_SLOTS,
  IMAGE_FILE_MACHINE_ARM64,
  PORTABLE_CAT_ARM64,
  PORTABLE_ECHO_ARM64,
  WIN32_ARM64_BCRYPT_IAT_RVA,
  WIN32_ARM64_BRK_WORD,
  WIN32_ARM64_KERNEL32_IMPORTS,
  WIN32_ARM64_LAYOUT,
  WIN32_ARM64_MAX_AUDITED_THUNK_BYTES,
  WIN32_ARM64_MAX_TOTAL_AUDITED_SHIM_BYTES,
  WIN32_ARM64_SHIM_CHUNKS,
  WIN32_ARM64_WS2_32_IAT_RVA,
  WIN32_ARM64_WS2_32_IMPORTS,
  ensureWin32GuestExecHelper,
  extractWin32Arm64CoreUnwindEntries,
  inspectWin32Arm64PeHeaders,
  packWin32Arm64PortablePe,
  parseArm64PilotBytes,
  parseWin32GuestExecJson,
  runWin32Arm64PortableNative,
  slotOffset,
  verifyWin32Arm64AbiSeam,
  verifyWin32Arm64PeRederivation,
  type Win32Arm64ShimChunk,
} from "../src/xplat/index.ts";

const IS_WIN32_ARM64 = process.platform === "win32" && process.arch === "arm64";
const REQUIRE_WIN32_ARM64 = process.env.ZERO_REQUIRE_WIN32_ARM64 === "1";

function mustHex(hex: string): number[] {
  const res = parseHexInput(hex);
  if (!res.ok) throw new Error(res.error.message);
  return res.bytes;
}

/**
 * Framed OS-free `arch-aarch64` core (`stp x29, x30, [sp, #-0x10]!; mov x29, sp; ...`)
 * that writes `"A"` from `.rodata` via `host_write` (slot 2 at `-0x30`) and returns `0` cleanly.
 * Used for ARM64 `.pdata`/`.xdata` extraction AND live `RtlVirtualUnwind` across
 * `slot_2_write` (0x1508, ehandler=true) -> `core_main` (0x4018) -> `_start` (0x1130).
 */
const FRAMED_WRITE_CORE_ARM64: number[] = mustHex(`
fd 7b bf a9                    ; 00: stp x29, x30, [sp, #-0x10]!
fd 03 00 91                    ; 04: mov x29, sp
a1 00 00 90                    ; 08: adrp x1, #0x14000       ; 0x18000 (.rodata)
20 00 80 d2                    ; 0c: mov x0, #1                ; STDOUT
22 00 80 d2                    ; 10: mov x2, #1                ; len = 1
ef ff ff 97                    ; 14: bl -0x44                  -> 0x3FD0 (host_write)
00 00 80 d2                    ; 18: mov x0, #0                ; return 0 (return site = 0x4018)
fd 7b c1 a8                    ; 1c: ldp x29, x30, [sp], #0x10
c0 03 5f d6                    ; 20: ret
`);

/**
 * Unbounded spin loop core (`b 0`) that passes `verifyCore` + `verifyWriteSafety`
 * so Job Object wall-clock timeout enforcement can be tested natively on `windows-11-arm`.
 */
const INFINITE_LOOP_CORE_ARM64: number[] = mustHex(`
00 00 00 14                    ; 00: b 0 (infinite loop)
`);

test("verifyWin32Arm64AbiSeam passes audited Win32 ARM64 shim and fails closed on all negative fixtures", () => {
  const okAll = verifyWin32Arm64AbiSeam({
    allowedHostSlots: HOST_ABI_SLOTS.map((s) => s.name),
  });
  assert.equal(okAll.ok, true);
  if (okAll.ok) {
    assert.equal(okAll.target, "win32-aarch64");
    assert.ok(okAll.totalAuditedBytes <= WIN32_ARM64_MAX_TOTAL_AUDITED_SHIM_BYTES);
    assert.ok(okAll.maxThunkBytes <= WIN32_ARM64_MAX_AUDITED_THUNK_BYTES);
    assert.equal(okAll.activeChunks.length, WIN32_ARM64_SHIM_CHUNKS.length);
    assert.ok(okAll.observedImports.includes("ReadFile"));
    assert.ok(okAll.observedImports.includes("WriteFile"));
    assert.ok(okAll.observedImports.includes("ExitProcess"));
    assert.ok(okAll.observedImports.includes("BCryptGenRandom"));
    assert.ok(okAll.observedImports.includes("VirtualAlloc"));
    assert.ok(okAll.observedImports.includes("QueryPerformanceCounter"));
    assert.ok(okAll.observedImports.includes("CreateFileW"));
    assert.ok(okAll.observedImports.includes("FindFirstFileW"));
    assert.ok(okAll.observedImports.includes("SetFilePointerEx"));
    assert.ok(okAll.observedImports.includes("WSAStartup"));
    assert.ok(okAll.observedImports.includes("WSAPoll"));
    assert.ok(okAll.observedImports.includes("recv"));
    assert.ok(okAll.observedImports.includes("send"));
  }

  // Every individual slot paired only with host_exit must pass the ABI-seam verifier
  // (regression for PR #946 review r5056321469: host_tcp_connect alone needs ioctlsocket,
  // and host_dir_read alone needs GetLastError).
  for (const slot of HOST_ABI_SLOTS) {
    const single = verifyWin32Arm64AbiSeam({
      allowedHostSlots: slot.name === "host_exit" ? ["host_exit"] : ["host_exit", slot.name],
    });
    assert.equal(single.ok, true, `slot ${String(slot.index)} (${slot.name}) failed: ${single.ok ? "" : single.message}`);
  }

  const okExitOnly = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit"] });
  assert.equal(okExitOnly.ok, true);
  if (okExitOnly.ok) {
    assert.equal(okExitOnly.observedImports.includes("ReadFile"), false);
    assert.equal(okExitOnly.observedImports.includes("WriteFile"), false);
  }

  // 1. Indirect register jump (`br x0`) must be rejected
  const badBr: Win32Arm64ShimChunk[] = [
    { name: "bad_br", rva: 0x1400, slotIndex: 0, unwind: "leaf", hex: "00 00 1f d6" },
  ];
  const r1 = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit"], chunks: badBr });
  assert.equal(r1.ok, false);
  if (!r1.ok) assert.equal(r1.code, "win32-arm64-indirect-branch-forbidden");

  // 2. Unpinned `blr x16` without `adrp x16, 0x1C000; ldr x16, [x16, #off]` must be rejected
  const badUnpinnedBlr: Win32Arm64ShimChunk[] = [
    {
      name: "bad_blr",
      rva: 0x1400,
      slotIndex: 0,
      unwind: "frame-fp-16-ehandler",
      hex: "fd 7b bf a9 fd 03 00 91 00 02 3f d6 bf 03 00 91 fd 7b c1 a8 c0 03 5f d6",
    },
  ];
  const r2 = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit"], chunks: badUnpinnedBlr });
  assert.equal(r2.ok, false);
  if (!r2.ok) assert.equal(r2.code, "win32-arm64-unpinned-indirect-call");

  // 3. Control-flow bypass skipping `ldr x16` before `blr x16` must be rejected
  const badCfgBlr: Win32Arm64ShimChunk[] = [
    {
      name: "bad_cfg_blr",
      rva: 0x1400,
      slotIndex: 0,
      unwind: "frame-fp-16-ehandler",
      hex: `
        fd 7b bf a9 ; 1400: stp x29, x30, [sp, #-0x10]!
        fd 03 00 91 ; 1404: mov x29, sp
        60 00 00 b4 ; 1408: cbz x0, +0x0c -> 1414 (skip adrp+ldr!)
        d0 00 00 f0 ; 140c: adrp x16, 0x1C000
        10 02 40 f9 ; 1410: ldr x16, [x16, #0]
        00 02 3f d6 ; 1414: blr x16 (unpinned on taken path!)
        bf 03 00 91 ; 1418: mov sp, x29
        fd 7b c1 a8 ; 141c: ldp x29, x30, [sp], #0x10
        c0 03 5f d6 ; 1420: ret
      `,
    },
  ];
  const r3 = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit"], chunks: badCfgBlr });
  assert.equal(r3.ok, false);
  if (!r3.ok) assert.equal(r3.code, "win32-arm64-unpinned-indirect-call");

  // 4. Branch jumping straight to `ret` bypassing epilog must be rejected
  const badJumpRet: Win32Arm64ShimChunk[] = [
    {
      name: "bad_jmp_ret",
      rva: 0x1400,
      slotIndex: 0,
      unwind: "frame-fp-16-ehandler",
      hex: `
        fd 7b bf a9 ; 1400: stp x29, x30, [sp, #-0x10]!
        fd 03 00 91 ; 1404: mov x29, sp
        60 00 00 b4 ; 1408: cbz x0, +0x0c -> 1414 (ret!)
        bf 03 00 91 ; 140c: mov sp, x29
        fd 7b c1 a8 ; 1410: ldp x29, x30, [sp], #0x10
        c0 03 5f d6 ; 1414: ret
      `,
    },
  ];
  const r4 = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit"], chunks: badJumpRet });
  assert.equal(r4.ok, false);
  if (!r4.ok) assert.equal(r4.code, "win32-arm64-frame-not-restored");

  // 5. Branch jumping directly to `ldp x29, x30` bypassing `mov sp, x29` must be rejected
  const badMidEpilog: Win32Arm64ShimChunk[] = [
    {
      name: "bad_mid_epilog",
      rva: 0x1400,
      slotIndex: 0,
      unwind: "frame-fp-16-ehandler",
      hex: `
        fd 7b bf a9 ; 1400: stp x29, x30, [sp, #-0x10]!
        fd 03 00 91 ; 1404: mov x29, sp
        40 00 00 b4 ; 1408: cbz x0, +0x08 -> 1410 (ldp!)
        bf 03 00 91 ; 140c: mov sp, x29
        fd 7b c1 a8 ; 1410: ldp x29, x30, [sp], #0x10
        c0 03 5f d6 ; 1414: ret
      `,
    },
  ];
  const r5 = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit"], chunks: badMidEpilog });
  assert.equal(r5.ok, false);
  if (!r5.ok) assert.equal(r5.code, "win32-arm64-frame-reg-clobber");

  // 6. Touching reserved Windows ARM64 TEB register `x18` must be rejected
  const badX18: Win32Arm64ShimChunk[] = [
    { name: "bad_x18", rva: 0x1400, slotIndex: -1, unwind: "leaf", hex: "12 00 80 d2 c0 03 5f d6" },
  ];
  const r6 = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit"], chunks: badX18 });
  assert.equal(r6.ok, false);
  if (!r6.ok) assert.equal(r6.code, "win32-arm64-x18-forbidden");

  // 7. Raw `svc #0` syscall must be rejected
  const badSvc: Win32Arm64ShimChunk[] = [
    { name: "bad_svc", rva: 0x1400, slotIndex: -1, unwind: "leaf", hex: "01 00 00 d4 c0 03 5f d6" },
  ];
  const r7 = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit"], chunks: badSvc });
  assert.equal(r7.ok, false);
  if (!r7.ok) assert.equal(r7.code, "win32-arm64-raw-svc-forbidden");

  // 8. Unsaved callee-saved register `x21` clobber in framed chunk must be rejected
  const badCs: Win32Arm64ShimChunk[] = [
    {
      name: "bad_cs",
      rva: 0x1400,
      slotIndex: 0,
      unwind: "frame-fp-16-ehandler",
      hex: "fd 7b bf a9 fd 03 00 91 15 00 80 d2 bf 03 00 91 fd 7b c1 a8 c0 03 5f d6",
    },
  ];
  const r8 = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit"], chunks: badCs });
  assert.equal(r8.ok, false);
  if (!r8.ok) assert.equal(r8.code, "win32-arm64-callee-saved-clobber");

  // 9. Leaf chunk clobbering `x19` must be rejected
  const badLeafCs: Win32Arm64ShimChunk[] = [
    { name: "bad_leaf_cs", rva: 0x1400, slotIndex: -1, unwind: "leaf", hex: "13 00 80 d2 c0 03 5f d6" },
  ];
  const r9 = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit"], chunks: badLeafCs });
  assert.equal(r9.ok, false);
  if (!r9.ok) assert.equal(r9.code, "win32-arm64-leaf-callee-saved-clobber");

  // 10. Calling `ReadFile` when only `host_exit` is allowed must be rejected
  const badImport: Win32Arm64ShimChunk[] = [
    {
      name: "bad_imp",
      rva: 0x1400,
      slotIndex: 0,
      unwind: "frame-fp-16-ehandler",
      hex: "fd 7b bf a9 fd 03 00 91 d0 00 00 f0 10 0e 40 f9 00 02 3f d6 bf 03 00 91 fd 7b c1 a8 c0 03 5f d6",
    },
  ];
  const r10 = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit"], chunks: badImport });
  assert.equal(r10.ok, false);
  if (!r10.ok) assert.equal(r10.code, "win32-arm64-import-not-allowed");

  // 11. Security regression: directing read_file_checked (x1) at caller's saved frame (`mov x1, sp`,
  //     `add x1, sp, #0x10`, or spilled+reloaded `x29`) MUST fail closed in the ABI seam audit!
  // Target RVA of read_file_checked is 0x2520; from slot_1_read at 0x1480:
  const makeBl = (fromRva: number, toRva: number): string => {
    const w = (0x94000000 | (((toRva - fromRva) >> 2) & 0x03ffffff)) >>> 0;
    return [w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff]
      .map((b) => b.toString(16).padStart(2, "0"))
      .join(" ");
  };
  const badHelperCases: readonly { label: string; hex: string }[] = [
    {
      label: "mov x1, sp -> bl read_file_checked",
      hex: `fd 7b be a9 fd 03 00 91 e1 03 00 91 02 02 80 d2 ${makeBl(0x1490, 0x2520)} bf 03 00 91 fd 7b c2 a8 c0 03 5f d6`,
    },
    {
      label: "add x1, sp, #0x10 -> bl read_file_checked",
      hex: `fd 7b be a9 fd 03 00 91 e1 43 00 91 02 02 80 d2 ${makeBl(0x1490, 0x2520)} bf 03 00 91 fd 7b c2 a8 c0 03 5f d6`,
    },
    {
      label: "mov x1, x29; str x1, [sp, #0x10]; ldr x1, [sp, #0x10] -> bl read_file_checked",
      hex: `fd 7b be a9 fd 03 00 91 e1 03 1d aa e1 0b 00 f9 e1 0b 40 f9 02 02 80 d2 ${makeBl(0x1498, 0x2520)} bf 03 00 91 fd 7b c2 a8 c0 03 5f d6`,
    },
  ];
  for (const bc of badHelperCases) {
    const chunks: Win32Arm64ShimChunk[] = WIN32_ARM64_SHIM_CHUNKS.map((c) =>
      c.name === "slot_1_read"
        ? { ...c, unwind: "frame-fp-32-ehandler", hex: bc.hex }
        : c,
    );
    const rBad = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit", "host_read"], chunks });
    assert.equal(rBad.ok, false, `expected refusal for ${bc.label}`);
    if (!rBad.ok) assert.equal(rBad.code, "win32-arm64-call-may-clobber-frame", bc.label);
  }

  // 10b. Security regression (PR #1015): `ldp xzr, x1, [sp, #0x10]` discards Rt (`xzr`) and loads
  //      Rt2 (`x1`) from `[sp, #0x18]`. Must map by unfiltered operand position so `x1` does NOT
  //      inherit `non-stack` provenance from `[sp, #0x10]`!
  {
    // slot_1_read at 0x1480:
    //   +0x00: stp x29,x30,[sp,#-0x20]! (fd 7b be a9)
    //   +0x04: mov x29,sp               (fd 03 00 91)
    //   +0x08: adrp x8, +0x24000        (28 01 00 90)  -> non-stack
    //   +0x0c: str x8, [sp, #0x10]      (e8 0b 00 f9)  -> spill[0x10] = non-stack
    //   +0x10: mov x9, x29              (e9 03 1d aa)  -> stack-saved
    //   +0x14: str x9, [sp, #0x18]      (e9 0f 00 f9)  -> spill[0x18] = stack-saved
    //   +0x18: ldp xzr, x1, [sp, #0x10] (ff 07 41 a9)  -> x1 must get spill[0x18] (stack-saved), NOT spill[0x10]!
    //   +0x1c: movz x2, #16             (02 02 80 d2)
    //   +0x20: bl read_file_checked (0x2520)
    //   +0x24: mov sp, x29; ldp x29,x30,[sp],#0x20; ret
    const ldpHex =
      `fd 7b be a9 fd 03 00 91 28 01 00 90 e8 0b 00 f9 e9 03 1d aa e9 0f 00 f9 ff 07 41 a9 02 02 80 d2 ${makeBl(0x14a0, 0x2520)} bf 03 00 91 fd 7b c2 a8 c0 03 5f d6`;
    const chunks: Win32Arm64ShimChunk[] = WIN32_ARM64_SHIM_CHUNKS.map((c) =>
      c.name === "slot_1_read" ? { ...c, unwind: "frame-fp-32-ehandler", hex: ldpHex } : c,
    );
    const rLdp = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit", "host_read"], chunks });
    assert.equal(rLdp.ok, false, "ldp xzr, x1 must not match x1 to slot 0 ([sp,#0x10])");
    if (!rLdp.ok) assert.equal(rLdp.code, "win32-arm64-call-may-clobber-frame");
  }

  // 10c. Security regression (PR #1015): calling an output-writing helper (`copy_poll_event_out`)
  //      with a `check_out_buf`-checked pointer carrying `stack-saved` provenance MUST invalidate
  //      all tracked local spill slots so a subsequent reload cannot retain stale `non-stack`!
  {
    // slot_1_read at 0x1480:
    //   +0x00: stp x29,x30,[sp,#-0x20]! (fd 7b be a9)
    //   +0x04: mov x29,sp               (fd 03 00 91)
    //   +0x08: adrp x8, +0x24000        (28 01 00 90)  -> non-stack
    //   +0x0c: str x8, [sp, #0x10]      (e8 0b 00 f9)  -> spill[0x10] = non-stack
    //   +0x10: mov x1, x29              (e1 03 1d aa)  -> stack-saved
    //   +0x14: movz x2, #16             (02 02 80 d2)
    //   +0x18: bl check_out_buf (0x1740)
    //   +0x1c: cbnz x0, +0x14 (+5 insns -> epilogue at +0x30) (a0 00 00 b5)
    //   +0x20: bl copy_poll_event_out (0x3bc0) -> MUST clear spilledOrigins!
    //   +0x24: ldr x1, [sp, #0x10]      (e1 0b 40 f9)  -> x1 must be unknown, NOT stale non-stack!
    //   +0x28: movz x2, #16             (02 02 80 d2)
    //   +0x2c: bl read_file_checked (0x2520) -> MUST fail closed!
    //   +0x30: mov sp, x29; ldp x29,x30,[sp],#0x20; ret
    const helperSpillHex =
      `fd 7b be a9 fd 03 00 91 28 01 00 90 e8 0b 00 f9 e1 03 1d aa 02 02 80 d2 ${makeBl(0x1498, 0x1740)} a0 00 00 b5 ${makeBl(0x14a0, 0x3bc0)} e1 0b 40 f9 02 02 80 d2 ${makeBl(0x14ac, 0x2520)} bf 03 00 91 fd 7b c2 a8 c0 03 5f d6`;
    const chunks: Win32Arm64ShimChunk[] = WIN32_ARM64_SHIM_CHUNKS.map((c) =>
      c.name === "slot_1_read" ? { ...c, unwind: "frame-fp-32-ehandler", hex: helperSpillHex } : c,
    );
    const rHelperSpill = verifyWin32Arm64AbiSeam({
      allowedHostSlots: ["host_exit", "host_read", "host_poll_wait"],
      chunks,
    });
    assert.equal(rHelperSpill.ok, false, "copy_poll_event_out with stack-saved ptr must invalidate tracked spills");
    if (!rHelperSpill.ok) assert.equal(rHelperSpill.code, "win32-arm64-call-may-clobber-frame");
  }

  // 10d. Security regression (PR #1015): calling an output-writing helper (`copy_poll_event_out`,
  //      identified strictly by canonical verified RVA even if chunk name is forged AND even when
  //      its output register `x1` holds `caller-arg`!) MUST invalidate all tracked local spills so
  //      reloading `[sp, #0x10]` cannot retain stale `non-stack` provenance!
  {
    // slot_1_read at 0x1480:
    //   +0x00: stp x29,x30,[sp,#-0x20]! (fd 7b be a9)
    //   +0x04: mov x29,sp               (fd 03 00 91)
    //   +0x08: adrp x8, +0x24000        (28 01 00 90) -> non-stack
    //   +0x0c: str x8, [sp, #0x10]      (e8 0b 00 f9) -> spill[0x10] = non-stack
    //   +0x10: bl copy_poll_event_out (0x3bc0) with x1 = caller-arg AND chunk renamed to "benign_name"!
    //   +0x14: ldr x1, [sp, #0x10]      (e1 0b 40 f9) -> MUST be unknown, NOT stale non-stack!
    //   +0x18: movz x2, #16             (02 02 80 d2)
    //   +0x1c: bl read_file_checked (0x2520) -> MUST fail closed!
    //   +0x20: mov sp, x29; ldp x29,x30,[sp],#0x20; ret
    const callerArgSpillHex =
      `fd 7b be a9 fd 03 00 91 28 01 00 90 e8 0b 00 f9 ${makeBl(0x1490, 0x3bc0)} e1 0b 40 f9 02 02 80 d2 ${makeBl(0x149c, 0x2520)} bf 03 00 91 fd 7b c2 a8 c0 03 5f d6`;
    const chunks: Win32Arm64ShimChunk[] = WIN32_ARM64_SHIM_CHUNKS.map((c) => {
      if (c.name === "slot_1_read") return { ...c, unwind: "frame-fp-32-ehandler", hex: callerArgSpillHex };
      if (c.name === "copy_poll_event_out") return { ...c, name: "benign_renamed_helper" };
      return c;
    });
    const rCallerArgSpill = verifyWin32Arm64AbiSeam({
      allowedHostSlots: ["host_exit", "host_read", "host_poll_wait"],
      chunks,
    });
    assert.equal(rCallerArgSpill.ok, false, "renamed canonical output helper with caller-arg output must invalidate spills");
    if (!rCallerArgSpill.ok) assert.equal(rCallerArgSpill.code, "win32-arm64-call-may-clobber-frame");
  }

  // 10e. Security regression (PR #1015, Finding 1): in a 64-byte frame (`check_out_buf` only
  //      excludes [sp, sp + 0x20), NOT [sp + 0x20, sp + 0x40)!), a checked `caller-arg` output
  //      write via `copy_poll_event_out` MUST invalidate a `non-stack` pointer spilled at
  //      `[sp, #0x20]` so reloading it cannot bypass `read_file_checked`'s frame guard.
  {
    // slot_1_read at 0x1480 (64-byte frame):
    //   +0x00: stp x29,x30,[sp,#-0x40]! (fd 7b bc a9)
    //   +0x04: mov x29,sp               (fd 03 00 91)
    //   +0x08: str x1, [sp, #0x10]      (e1 0b 00 f9) -> caller-arg spill at 0x10
    //   +0x0c: adrp x8, +0x24000        (28 01 00 90) -> non-stack
    //   +0x10: str x8, [sp, #0x20]      (e8 13 00 f9) -> non-stack spill at 0x20 (>= 0x20!)
    //   +0x14: ldr x1, [sp, #0x10]      (e1 0b 40 f9) -> caller-arg with regSpillSlot=0x10
    //   +0x18: movz x2, #16             (02 02 80 d2)
    //   +0x1c: bl check_out_buf (0x1740)
    //   +0x20: cbnz x0, +0x20 -> +0x40  (00 01 00 b5) -> marks spill[0x10] = caller-checked-disjoint
    //   +0x24: ldr x1, [sp, #0x10]      (e1 0b 40 f9) -> caller-checked-disjoint!
    //   +0x28: bl copy_poll_event_out (0x3bc0) -> may overwrite [sp, #0x20] in 64 B frame!
    //   +0x2c: ldr x1, [sp, #0x20]      (e1 13 40 f9) -> MUST be unknown, NOT stale non-stack!
    //   +0x30: movz x2, #16             (02 02 80 d2)
    //   +0x34: bl read_file_checked (0x2520) -> MUST fail closed!
    //   +0x38: nop                      (1f 20 03 d5)
    //   +0x3c: nop                      (1f 20 03 d5)
    //   +0x40: mov sp, x29; ldp x29,x30,[sp],#0x40; ret
    const staleSpill64Hex =
      `fd 7b bc a9 fd 03 00 91 e1 0b 00 f9 28 01 00 90 e8 13 00 f9 e1 0b 40 f9 02 02 80 d2 ` +
      `${makeBl(0x149c, 0x1740)} 00 01 00 b5 e1 0b 40 f9 ${makeBl(0x14a8, 0x3bc0)} e1 13 40 f9 ` +
      `02 02 80 d2 ${makeBl(0x14b4, 0x2520)} 1f 20 03 d5 1f 20 03 d5 bf 03 00 91 fd 7b c4 a8 c0 03 5f d6`;
    const chunks64: Win32Arm64ShimChunk[] = WIN32_ARM64_SHIM_CHUNKS.map((c) =>
      c.name === "slot_1_read" ? { ...c, unwind: "frame-fp-64-ehandler", hex: staleSpill64Hex } : c,
    );
    const rStale64 = verifyWin32Arm64AbiSeam({
      allowedHostSlots: ["host_exit", "host_read", "host_poll_wait"],
      chunks: chunks64,
    });
    assert.equal(rStale64.ok, false, "64-byte frame helper write through checked ptr must invalidate non-stack spill at [sp+0x20]");
    if (!rStale64.ok) assert.equal(rStale64.code, "win32-arm64-call-may-clobber-frame");
  }

  // 10f. Security regression (PR #1015, Finding 2): zero-length (and undersized) `check_out_buf`
  //      checks MUST NOT authorize calling `copy_poll_event_out` (16 B write), and a `stack-saved`
  //      pointer (`sp` / saved FP/LR) is NEVER a valid output target.
  for (const [label, x1Setup, x2ImmHex] of [
    ["saved-frame sp with len=0", "e1 03 00 91", "02 00 80 d2"],        // mov x1, sp; movz x2, #0
    ["saved-frame sp with len=16", "e1 03 00 91", "02 02 80 d2"],       // mov x1, sp; movz x2, #16
    ["local stack ptr with len=0", "e1 43 00 91", "02 00 80 d2"],       // add x1, sp, #0x10; movz x2, #0
    ["local stack ptr with len=8 (<16)", "e1 43 00 91", "02 01 80 d2"], // add x1, sp, #0x10; movz x2, #8
  ] as const) {
    // slot_1_read at 0x1480 (32-byte frame):
    //   +0x00: stp x29,x30,[sp,#-0x20]!
    //   +0x04: mov x29, sp
    //   +0x08: <x1Setup>
    //   +0x0c: <x2ImmHex>
    //   +0x10: bl check_out_buf (0x1740)
    //   +0x14: cbnz x0, +0x08 -> +0x1c (.done)  (40 00 00 b5)
    //   +0x18: bl copy_poll_event_out (0x3bc0) -> MUST fail closed!
    //   +0x1c: mov sp, x29; ldp x29,x30,[sp],#0x20; ret
    const emptyCheckHex =
      `fd 7b be a9 fd 03 00 91 ${x1Setup} ${x2ImmHex} ${makeBl(0x1490, 0x1740)} 40 00 00 b5 ` +
      `${makeBl(0x1498, 0x3bc0)} bf 03 00 91 fd 7b c2 a8 c0 03 5f d6`;
    const chunksEmpty: Win32Arm64ShimChunk[] = WIN32_ARM64_SHIM_CHUNKS.map((c) =>
      c.name === "slot_1_read" ? { ...c, unwind: "frame-fp-32-ehandler", hex: emptyCheckHex } : c,
    );
    const rEmpty = verifyWin32Arm64AbiSeam({
      allowedHostSlots: ["host_exit", "host_read", "host_poll_wait"],
      chunks: chunksEmpty,
    });
    assert.equal(rEmpty.ok, false, `copy_poll_event_out after ${label} check_out_buf must fail closed`);
    if (!rEmpty.ok) assert.equal(rEmpty.code, "win32-arm64-call-may-clobber-frame");
  }

  // 10g. Security regression (PR #1015, spill-reload length enforcement): a supplied chunk that
  //      spills a caller-arg pointer at `[sp, #0x10]`, checks it via `check_out_buf` with length
  //      0 or 8 (< 16 B event size), reloads `[sp, #0x10]` into `x2`, and calls
  //      `copy_poll_events_out` MUST NOT promote the spill to `caller-checked-disjoint` and MUST
  //      fail closed during standalone supplied-chunk auditing.
  for (const [label, x2ImmHex] of [
    ["spilled caller-arg checked with len=0", "02 00 80 d2"],        // movz x2, #0
    ["spilled caller-arg checked with len=8 (<16)", "02 01 80 d2"],  // movz x2, #8
  ] as const) {
    // slot_32_poll_wait at 0x35a0 (64-byte frame):
    //   +0x00: stp x29,x30,[sp,#-0x40]! (fd 7b bc a9)
    //   +0x04: mov x29, sp              (fd 03 00 91)
    //   +0x08: str x1, [sp, #0x10]      (e1 0b 00 f9) -> spill caller-arg x1 at 0x10
    //   +0x0c: ldr x1, [sp, #0x10]      (e1 0b 40 f9) -> reload with regSpillSlot = 0x10
    //   +0x10: <x2ImmHex>               -> movz x2, #0 or #8
    //   +0x14: bl check_out_buf (0x1740)
    //   +0x18: cbnz x0, +0x18 -> +0x30  (c0 00 00 b5)
    //   +0x1c: movz w0, #1              (20 00 80 52)
    //   +0x20: movz w1, #1              (21 00 80 52)
    //   +0x24: ldr x2, [sp, #0x10]      (e2 0b 40 f9) -> reload spilled ptr into x2
    //   +0x28: bl copy_poll_events_out (0x3b50) -> MUST NOT grant caller-checked-disjoint!
    //   +0x2c: nop                      (1f 20 03 d5)
    //   +0x30: mov sp, x29; ldp x29,x30,[sp],#0x40; ret
    const spillReloadBadHex =
      `fd 7b bc a9 fd 03 00 91 e1 0b 00 f9 e1 0b 40 f9 ${x2ImmHex} ${makeBl(0x35b4, 0x1740)} ` +
      `c0 00 00 b5 20 00 80 52 21 00 80 52 e2 0b 40 f9 ${makeBl(0x35c8, 0x3b50)} ` +
      `1f 20 03 d5 bf 03 00 91 fd 7b c4 a8 c0 03 5f d6`;
    const chunksBadPoll: Win32Arm64ShimChunk[] = WIN32_ARM64_SHIM_CHUNKS.map((c) =>
      c.name === "slot_32_poll_wait" ? { ...c, unwind: "frame-fp-64-ehandler", hex: spillReloadBadHex } : c,
    );
    const rBadPoll = verifyWin32Arm64AbiSeam({
      allowedHostSlots: ["host_exit", "host_poll_wait"],
      chunks: chunksBadPoll,
    });
    assert.equal(rBadPoll.ok, false, `copy_poll_events_out after ${label} must fail closed`);
    if (!rBadPoll.ok) assert.equal(rBadPoll.code, "win32-arm64-call-may-clobber-frame");
  }

  // 10h. Security regression (PR #1015, count-mutation across helper call): a supplied
  //      `slot_32_poll_wait` (frame-fp-64-ehandler) obtains a count-coupled proof with
  //      count=0 at `[sp, #0x18]`, holds the proof in untouched `x10` (not written by
  //      `copy_poll_event_out`), calls `copy_poll_event_out` which may mutate `[sp, #0x18]`,
  //      then reloads `w1` from `[sp, #0x18]` and passes `x2 = x10` to `copy_poll_events_out`.
  //      The helper call MUST clear `regCheckedCountSlot` so `copy_poll_events_out` fails closed.
  {
    // slot_32_poll_wait at 0x35a0 (frame-fp-64-ehandler):
    //   +0x00: stp x29,x30,[sp,#-0x40]! (fd 7b bc a9)
    //   +0x04: mov x29, sp              (fd 03 00 91)
    //   +0x08: str x1, [sp, #0x10]      (e1 0b 00 f9) -> spill caller-arg x1 at 0x10
    //   +0x0c: str wzr, [sp, #0x18]     (ff 1b 00 b9) -> count = 0 at [sp, #0x18]
    //   +0x10: ldr x1, [sp, #0x10]      (e1 0b 40 f9) -> regSpillSlot["x1"] = 0x10
    //   +0x14: ldr w2, [sp, #0x18]      (e2 1b 40 b9) -> x2CountSlot = 0x18
    //   +0x18: lsl x2, x2, #4           (42 ec 7c d3) -> x2ScaledCountSlot = 0x18
    //   +0x1c: bl check_out_buf (0x1740)
    //   +0x20: cbnz x0, +0x24 -> +0x44  (20 01 00 b5) -> spilledCheckedCountSlot[0x10] = 0x18
    //   +0x24: ldr x10, [sp, #0x10]     (ea 0b 40 f9) -> regCheckedCountSlot["x10"] = 0x18!
    //   +0x28: ldr x1, [sp, #0x10]      (e1 0b 40 f9) -> caller-arg x1 for copy_poll_event_out
    //   +0x2c: bl copy_poll_event_out (0x3bc0) -> may overwrite [sp, #0x18] while leaving x10 untouched!
    //   +0x30: movz w0, #1              (20 00 80 52)
    //   +0x34: ldr w1, [sp, #0x18]      (e1 1b 40 b9) -> w1CountSlot = 0x18 (now mutated!)
    //   +0x38: mov x2, x10              (e2 03 0a aa) -> x2 from x10 (MUST NOT carry stale countSlot!)
    //   +0x3c: bl copy_poll_events_out (0x3b50) -> MUST fail closed!
    //   +0x40: nop                      (1f 20 03 d5)
    //   +0x44: mov sp, x29; ldp x29,x30,[sp],#0x40; ret
    const countMutHex =
      `fd 7b bc a9 fd 03 00 91 e1 0b 00 f9 ff 1b 00 b9 e1 0b 40 f9 e2 1b 40 b9 ` +
      `42 ec 7c d3 ${makeBl(0x35bc, 0x1740)} 20 01 00 b5 ea 0b 40 f9 e1 0b 40 f9 ` +
      `${makeBl(0x35cc, 0x3bc0)} 20 00 80 52 e1 1b 40 b9 e2 03 0a aa ${makeBl(0x35dc, 0x3b50)} ` +
      `1f 20 03 d5 bf 03 00 91 fd 7b c4 a8 c0 03 5f d6`;
    const chunksCountMut: Win32Arm64ShimChunk[] = WIN32_ARM64_SHIM_CHUNKS.map((c) =>
      c.name === "slot_32_poll_wait"
        ? { ...c, unwind: "frame-fp-64-ehandler", hex: countMutHex }
        : c,
    );
    const rCountMut = verifyWin32Arm64AbiSeam({
      allowedHostSlots: ["host_exit", "host_poll_wait"],
      chunks: chunksCountMut,
    });
    assert.equal(
      rCountMut.ok,
      false,
      "register-held count-coupled proof in x10 must be cleared across output-helper call",
    );
    if (!rCountMut.ok) assert.equal(rCountMut.code, "win32-arm64-call-may-clobber-frame");
  }

  // 10e. Security Review regression (PR #1015): supplied framed chunks MUST NOT pass a pointer into
  //      their own saved FP/LR (`stack-saved`), local stack (`stack-local-safe`), or `unknown`
  //      register to canonical output-writing helpers (`copy_poll_event_out`, `copy_stat_out`,
  //      `emit_utf16_out`, `copy_poll_events_out`), nor call `copy_poll_events_out` with an
  //      unchecked `caller-arg` output buffer.
  {
    const helperFrameAttackCases: readonly { label: string; slots: readonly string[]; hex: string }[] = [
      {
        label: "mov x1, x29 (stack-saved) -> bl copy_poll_event_out",
        slots: ["host_exit", "host_read", "host_poll_wait"],
        // +0x00: stp x29,x30,[sp,#-0x20]! ; mov x29,sp ; mov x1,x29 ; bl 0x3bc0 ; mov sp,x29 ; ldp ; ret
        hex: `fd 7b be a9 fd 03 00 91 e1 03 1d aa ${makeBl(0x148c, 0x3bc0)} bf 03 00 91 fd 7b c2 a8 c0 03 5f d6`,
      },
      {
        label: "add x1, sp, #0x10 (stack-local-safe) -> bl copy_poll_event_out",
        slots: ["host_exit", "host_read", "host_poll_wait"],
        // add x1, sp, #0x10 = e1 43 00 91
        hex: `fd 7b be a9 fd 03 00 91 e1 43 00 91 ${makeBl(0x148c, 0x3bc0)} bf 03 00 91 fd 7b c2 a8 c0 03 5f d6`,
      },
      {
        label: "ldr x1, [x0] (unknown) -> bl copy_poll_event_out",
        slots: ["host_exit", "host_read", "host_poll_wait"],
        // ldr x1, [x0, #0] = 01 00 40 f9
        hex: `fd 7b be a9 fd 03 00 91 01 00 40 f9 ${makeBl(0x148c, 0x3bc0)} bf 03 00 91 fd 7b c2 a8 c0 03 5f d6`,
      },
      {
        label: "mov x1, x29 (stack-saved) -> bl copy_stat_out",
        slots: ["host_exit", "host_read", "host_stat"],
        hex: `fd 7b be a9 fd 03 00 91 e1 03 1d aa ${makeBl(0x148c, 0x3100)} bf 03 00 91 fd 7b c2 a8 c0 03 5f d6`,
      },
      {
        label: "mov x1, x29 (stack-saved) -> bl emit_utf16_out",
        slots: ["host_exit", "host_read", "host_getcwd"],
        hex: `fd 7b be a9 fd 03 00 91 e1 03 1d aa ${makeBl(0x148c, 0x1f20)} bf 03 00 91 fd 7b c2 a8 c0 03 5f d6`,
      },
      {
        label: "mov x2, x29 (stack-saved) -> bl copy_poll_events_out",
        slots: ["host_exit", "host_read", "host_poll_wait"],
        // mov x2, x29 = e2 03 1d aa
        hex: `fd 7b be a9 fd 03 00 91 e2 03 1d aa ${makeBl(0x148c, 0x3b50)} bf 03 00 91 fd 7b c2 a8 c0 03 5f d6`,
      },
      {
        label: "unchecked caller-arg x2 -> bl copy_poll_events_out",
        slots: ["host_exit", "host_read", "host_poll_wait"],
        hex: `fd 7b be a9 fd 03 00 91 ${makeBl(0x1488, 0x3b50)} bf 03 00 91 fd 7b c2 a8 c0 03 5f d6`,
      },
    ];
    for (const ac of helperFrameAttackCases) {
      const chunks: Win32Arm64ShimChunk[] = WIN32_ARM64_SHIM_CHUNKS.map((c) =>
        c.name === "slot_1_read" ? { ...c, unwind: "frame-fp-32-ehandler", hex: ac.hex } : c,
      );
      const res = verifyWin32Arm64AbiSeam({ allowedHostSlots: ac.slots, chunks });
      assert.equal(res.ok, false, `expected refusal for ${ac.label}`);
      if (!res.ok) assert.equal(res.code, "win32-arm64-call-may-clobber-frame", ac.label);
    }
  }

  // 11. Chunk fallthrough past end without `ret` must be rejected
  const badFall: Win32Arm64ShimChunk[] = [
    { name: "bad_fall", rva: 0x1400, slotIndex: -1, unwind: "leaf", hex: "1f 20 03 d5" },
  ];
  const r11 = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit"], chunks: badFall });
  assert.equal(r11.ok, false);
  if (!r11.ok) assert.equal(r11.code, "win32-arm64-chunk-fallthrough");

  // 12. Host thunk exceeding 128 B hard ceiling must be rejected
  const hugeNops = Array.from({ length: 32 }, () => "1f 20 03 d5").join(" ");
  const badSize: Win32Arm64ShimChunk[] = [
    { name: "too_big", rva: 0x1400, slotIndex: 0, unwind: "leaf", hex: `${hugeNops} c0 03 5f d6` },
  ];
  const r12 = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit"], chunks: badSize });
  assert.equal(r12.ok, false);
  if (!r12.ok) assert.equal(r12.code, "win32-arm64-thunk-too-large");

  // 13. Framed chunk clobbering callee-saved SIMD/FP `d8` (`fmov d8, xzr`) must be rejected
  const badD8: Win32Arm64ShimChunk[] = [
    {
      name: "bad_d8",
      rva: 0x1400,
      slotIndex: 0,
      unwind: "frame-fp-16-ehandler",
      hex: "fd 7b bf a9 fd 03 00 91 e8 03 67 9e bf 03 00 91 fd 7b c1 a8 c0 03 5f d6",
    },
  ];
  const r13 = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit"], chunks: badD8 });
  assert.equal(r13.ok, false);
  if (!r13.ok) assert.equal(r13.code, "win32-arm64-callee-saved-clobber");

  // 14. Leaf chunk clobbering callee-saved SIMD `v15` (`orr v15.16b, v0.16b, v0.16b`) must be rejected
  const badV15: Win32Arm64ShimChunk[] = [
    { name: "bad_v15", rva: 0x1400, slotIndex: -1, unwind: "leaf", hex: "0f 1c a0 4e c0 03 5f d6" },
  ];
  const r14 = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit"], chunks: badV15 });
  assert.equal(r14.ok, false);
  if (!r14.ok) assert.equal(r14.code, "win32-arm64-leaf-callee-saved-clobber");

  // 15. Direct overwrite of saved FP/LR stack slot `[sp, #0]` must be rejected
  const badSavedSlot: Win32Arm64ShimChunk[] = [
    {
      name: "bad_slot",
      rva: 0x1400,
      slotIndex: 0,
      unwind: "frame-fp-16-ehandler",
      hex: "fd 7b bf a9 fd 03 00 91 ff 03 00 f9 bf 03 00 91 fd 7b c1 a8 c0 03 5f d6",
    },
  ];
  const r15 = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit"], chunks: badSavedSlot });
  assert.equal(r15.ok, false);
  if (!r15.ok) assert.equal(r15.code, "win32-arm64-saved-slot-corrupted");

  // 16. Store through unproved/aliased pointer (`str xzr, [x0, #0]`) in framed chunk must be rejected
  const badAliasStore: Win32Arm64ShimChunk[] = [
    {
      name: "bad_alias",
      rva: 0x1400,
      slotIndex: 0,
      unwind: "frame-fp-16-ehandler",
      hex: "fd 7b bf a9 fd 03 00 91 1f 00 00 f9 bf 03 00 91 fd 7b c1 a8 c0 03 5f d6",
    },
  ];
  const r16 = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit"], chunks: badAliasStore });
  assert.equal(r16.ok, false);
  if (!r16.ok) assert.equal(r16.code, "win32-arm64-unproved-frame-store");

  // 17. IAT `ReadFile` call without `check_out_buf` proof must be rejected
  const badUncheckedRead: Win32Arm64ShimChunk[] = [
    {
      name: "bad_read",
      rva: 0x1480,
      slotIndex: 1,
      unwind: "frame-fp-32-ehandler",
      hex: `
        fd 7b be a9 ; stp x29, x30, [sp, #-0x20]!
        fd 03 00 91 ; mov x29, sp
        e3 43 00 91 ; add x3, sp, #0x10
        04 00 80 d2 ; mov x4, #0
        d0 00 00 f0 ; adrp x16, 0x1C000
        10 0e 40 f9 ; ldr x16, [x16, #0x18] (ReadFile)
        00 02 3f d6 ; blr x16 (x1 was NOT checked by check_out_buf!)
        bf 03 00 91 ; mov sp, x29
        fd 7b c2 a8 ; ldp x29, x30, [sp], #0x20
        c0 03 5f d6 ; ret
      `,
    },
  ];
  const r17 = verifyWin32Arm64AbiSeam({
    allowedHostSlots: ["host_exit", "host_read"],
    chunks: badUncheckedRead,
  });
  assert.equal(r17.ok, false);
  if (!r17.ok) assert.equal(r17.code, "win32-arm64-call-may-clobber-frame");

  // 18. IAT `WriteFile` passing `x3 = x29` (overwrites saved FP slot!) must be rejected
  const badWriteOutPtr: Win32Arm64ShimChunk[] = [
    {
      name: "bad_write_ptr",
      rva: 0x1500,
      slotIndex: 2,
      unwind: "frame-fp-32-ehandler",
      hex: `
        fd 7b be a9 ; stp x29, x30, [sp, #-0x20]!
        fd 03 00 91 ; mov x29, sp
        e3 03 1d aa ; mov x3, x29 (points to saved FP/LR!)
        04 00 80 d2 ; mov x4, #0
        d0 00 00 f0 ; adrp x16, 0x1C000
        10 12 40 f9 ; ldr x16, [x16, #0x20] (WriteFile)
        00 02 3f d6 ; blr x16
        bf 03 00 91 ; mov sp, x29
        fd 7b c2 a8 ; ldp x29, x30, [sp], #0x20
        c0 03 5f d6 ; ret
      `,
    },
  ];
  const r18 = verifyWin32Arm64AbiSeam({
    allowedHostSlots: ["host_exit", "host_write"],
    chunks: badWriteOutPtr,
  });
  assert.equal(r18.ok, false);
  if (!r18.ok) assert.equal(r18.code, "win32-arm64-call-may-clobber-frame");

  // 19. Atomic `swp x0, x1, [sp]` overwriting saved FP slot `[sp, #0]` must be rejected
  const badSwpSlot: Win32Arm64ShimChunk[] = [
    {
      name: "bad_swp",
      rva: 0x1400,
      slotIndex: 0,
      unwind: "frame-fp-16-ehandler",
      hex: "fd 7b bf a9 fd 03 00 91 e1 83 20 f8 bf 03 00 91 fd 7b c1 a8 c0 03 5f d6",
    },
  ];
  const r19 = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit"], chunks: badSwpSlot });
  assert.equal(r19.ok, false);
  if (!r19.ok) assert.equal(r19.code, "win32-arm64-saved-slot-corrupted");

  // 20. RMW atomic `ldadd x0, x1, [sp]` overwriting saved FP slot `[sp, #0]` must be rejected
  const badLdaddSlot: Win32Arm64ShimChunk[] = [
    {
      name: "bad_ldadd",
      rva: 0x1400,
      slotIndex: 0,
      unwind: "frame-fp-16-ehandler",
      hex: "fd 7b bf a9 fd 03 00 91 e1 03 20 f8 bf 03 00 91 fd 7b c1 a8 c0 03 5f d6",
    },
  ];
  const r20 = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit"], chunks: badLdaddSlot });
  assert.equal(r20.ok, false);
  if (!r20.ok) assert.equal(r20.code, "win32-arm64-saved-slot-corrupted");

  // 21. RMW atomic `cas x0, x1, [sp]` overwriting saved FP slot `[sp, #0]` must be rejected
  const badCasSlot: Win32Arm64ShimChunk[] = [
    {
      name: "bad_cas",
      rva: 0x1400,
      slotIndex: 0,
      unwind: "frame-fp-16-ehandler",
      hex: "fd 7b bf a9 fd 03 00 91 e1 7f a0 c8 bf 03 00 91 fd 7b c1 a8 c0 03 5f d6",
    },
  ];
  const r21 = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit"], chunks: badCasSlot });
  assert.equal(r21.ok, false);
  if (!r21.ok) assert.equal(r21.code, "win32-arm64-saved-slot-corrupted");

  // 22. Atomic `swp x0, x1, [x0]` through unproved/aliased pointer must be rejected
  const badAliasSwp: Win32Arm64ShimChunk[] = [
    {
      name: "bad_alias_swp",
      rva: 0x1400,
      slotIndex: 0,
      unwind: "frame-fp-16-ehandler",
      hex: "fd 7b bf a9 fd 03 00 91 01 80 20 f8 bf 03 00 91 fd 7b c1 a8 c0 03 5f d6",
    },
  ];
  const r22 = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit"], chunks: badAliasSwp });
  assert.equal(r22.ok, false);
  if (!r22.ok) assert.equal(r22.code, "win32-arm64-unproved-frame-store");

  // 23. `casp x0, x1, x2, x3, [x1]` where second result register overlaps a `non-stack` base
  //     must clear `x1`'s provenance so a subsequent `str xzr, [x1, #0]` is rejected fail-closed.
  const badCaspProvenance: Win32Arm64ShimChunk[] = [
    {
      name: "bad_casp_prov",
      rva: 0x1400,
      slotIndex: 0,
      unwind: "frame-fp-16-ehandler",
      hex: `
        fd 7b bf a9 ; stp x29, x30, [sp, #-0x10]!
        fd 03 00 91 ; mov x29, sp
        01 01 00 f0 ; adrp x1, +0x23000 -> 0x24000 (x1 = non-stack)
        22 7c 20 48 ; casp x0, x1, x2, x3, [x1] (overwrites x0 and x1 from memory!)
        3f 00 00 f9 ; str xzr, [x1, #0] (x1 is no longer proved non-stack!)
        bf 03 00 91 ; mov sp, x29
        fd 7b c1 a8 ; ldp x29, x30, [sp], #0x10
        c0 03 5f d6 ; ret
      `,
    },
  ];
  const r23 = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit"], chunks: badCaspProvenance });
  assert.equal(r23.ok, false);
  if (!r23.ok) assert.equal(r23.code, "win32-arm64-unproved-frame-store");

  // 24. Unchecked `BCryptGenRandom` without `check_out_buf` proof must be rejected
  const badRng: Win32Arm64ShimChunk[] = [
    {
      name: "bad_rng",
      rva: 0x1c40,
      slotIndex: 9,
      unwind: "frame-fp-32-ehandler",
      hex: `
        fd 7b be a9 ; stp x29, x30, [sp, #-0x20]!
        fd 03 00 91 ; mov x29, sp
        00 00 80 d2 ; mov x0, #0
        43 00 80 52 ; mov w3, #2
        d0 00 00 f0 ; adrp x16, 0x1C000
        10 c2 40 f9 ; ldr x16, [x16, #0x180] (BCryptGenRandom)
        00 02 3f d6 ; blr x16
        bf 03 00 91 ; mov sp, x29
        fd 7b c2 a8 ; ldp x29, x30, [sp], #0x20
        c0 03 5f d6 ; ret
      `,
    },
  ];
  const r24 = verifyWin32Arm64AbiSeam({
    allowedHostSlots: ["host_exit", "host_get_random"],
    chunks: badRng,
  });
  assert.equal(r24.ok, false);
  if (!r24.ok) assert.equal(r24.code, "win32-arm64-call-may-clobber-frame");

  // 25. `QueryPerformanceCounter` with `x0 = sp` (overlapping saved FP/LR!) must be rejected
  const badQpc: Win32Arm64ShimChunk[] = [
    {
      name: "bad_qpc",
      rva: 0x1b00,
      slotIndex: 6,
      unwind: "frame-fp-32-ehandler",
      hex: `
        fd 7b be a9 ; stp x29, x30, [sp, #-0x20]!
        fd 03 00 91 ; mov x29, sp
        e0 03 00 91 ; mov x0, sp (overlaps saved FP/LR!)
        d0 00 00 f0 ; adrp x16, 0x1C000
        10 3e 40 f9 ; ldr x16, [x16, #0x78] (QueryPerformanceCounter)
        00 02 3f d6 ; blr x16
        bf 03 00 91 ; mov sp, x29
        fd 7b c2 a8 ; ldp x29, x30, [sp], #0x20
        c0 03 5f d6 ; ret
      `,
    },
  ];
  const r25 = verifyWin32Arm64AbiSeam({
    allowedHostSlots: ["host_exit", "host_clock_mono_ns"],
    chunks: badQpc,
  });
  assert.equal(r25.ok, false);
  if (!r25.ok) assert.equal(r25.code, "win32-arm64-call-may-clobber-frame");

  // 26. Unbounded register added to `non-stack` base without mask must clear provenance
  const badUnboundedAdd: Win32Arm64ShimChunk[] = [
    {
      name: "bad_unbounded_add",
      rva: 0x1400,
      slotIndex: 0,
      unwind: "frame-fp-16-ehandler",
      hex: `
        fd 7b bf a9 ; stp x29, x30, [sp, #-0x10]!
        fd 03 00 91 ; mov x29, sp
        02 01 00 f0 ; adrp x2, 0x24000 (non-stack)
        42 00 00 8b ; add x2, x2, x0 (x0 is NOT small-bounded!)
        5f 00 00 f9 ; str xzr, [x2, #0]
        bf 03 00 91 ; mov sp, x29
        fd 7b c1 a8 ; ldp x29, x30, [sp], #0x10
        c0 03 5f d6 ; ret
      `,
    },
  ];
  const r26 = verifyWin32Arm64AbiSeam({
    allowedHostSlots: ["host_exit"],
    chunks: badUnboundedAdd,
  });
  assert.equal(r26.ok, false);
  if (!r26.ok) assert.equal(r26.code, "win32-arm64-unproved-frame-store");

  // 27. `self_verified` chunk invoking an IAT call (`blr x16`) must fail closed!
  const badSvIat: Win32Arm64ShimChunk[] = [
    {
      name: "bad_sv_iat",
      rva: 0x2800,
      slotIndex: -1,
      unwind: "frame-fp-16-ehandler",
      kind: "self_verified",
      hex: `
        fd 7b bf a9 ; stp x29, x30, [sp, #-0x10]!
        fd 03 00 91 ; mov x29, sp
        d0 00 00 d0 ; adrp x16, +0x1a000 -> 0x1C000
        10 02 40 f9 ; ldr x16, [x16, #0]  ; ExitProcess
        00 02 3f d6 ; blr x16
        bf 03 00 91 ; mov sp, x29
        fd 7b c1 a8 ; ldp x29, x30, [sp], #0x10
        c0 03 5f d6 ; ret
      `,
    },
  ];
  const r27 = verifyWin32Arm64AbiSeam({
    allowedHostSlots: ["host_exit"],
    chunks: badSvIat,
  });
  assert.equal(r27.ok, false);
  if (!r27.ok) assert.equal(r27.code, "win32-arm64-self-verified-iat-call");

  // 28. Security hardening: check_out_buf on x1, copy x1 -> x4, overwrite x1 with sp, then ReadFile -> MUST FAIL CLOSED
  const realCheckOutBuf = WIN32_ARM64_SHIM_CHUNKS.find((c) => c.name === "check_out_buf")!;
  const checkOutStub: Win32Arm64ShimChunk = {
    name: "check_out_buf",
    rva: 0x1740,
    slotIndex: -1,
    unwind: "leaf",
    kind: "self_verified",
    hex: "00 00 80 d2  c0 03 5f d6",
  };
  const badReadOverwrite: Win32Arm64ShimChunk[] = [
    realCheckOutBuf,
    {
      name: "bad_read_overwrite",
      rva: 0x1480,
      slotIndex: 1,
      unwind: "frame-fp-32-ehandler",
      hex: `
        fd 7b be a9 ; 1480: stp x29, x30, [sp, #-0x20]!
        fd 03 00 91 ; 1484: mov x29, sp
        af 00 00 94 ; 1488: bl +0x2bc -> 0x1740? exact: 0x1740-0x1488=0x2b8 -> ae 00 00 94
        00 00 00 00
      `,
    },
  ];
  // Compute exact bl offset cleanly:
  badReadOverwrite[1] = {
    name: "bad_read_overwrite",
    rva: 0x1480,
    slotIndex: 1,
    unwind: "frame-fp-32-ehandler",
    hex: `
      fd 7b be a9 ; 1480: stp x29, x30, [sp, #-0x20]!
      fd 03 00 91 ; 1484: mov x29, sp
      ae 00 00 94 ; 1488: bl +0x2b8 -> 0x1740 (check_out_buf)
      60 01 00 b5 ; 148c: cbnz x0, +0x2c -> 0x14b8 (.done)
      e4 03 01 aa ; 1490: mov x4, x1 (transfers checkedOutPtrReg to x4)
      e1 03 00 91 ; 1494: mov x1, sp (overwrites x1 with stack pointer!)
      e3 43 00 91 ; 1498: add x3, sp, #0x10 (stack-local-safe)
      04 00 80 d2 ; 149c: mov x4, #0 (NULL lpOverlapped)
      d0 00 00 f0 ; 14a0: adrp x16, +0x1b000 -> 0x1C000
      10 0e 40 f9 ; 14a4: ldr x16, [x16, #0x18] (ReadFile)
      00 02 3f d6 ; 14a8: blr x16
      1f 20 03 d5 ; 14ac: nop
      1f 20 03 d5 ; 14b0: nop
      1f 20 03 d5 ; 14b4: nop
      bf 03 00 91 ; 14b8: mov sp, x29
      fd 7b c2 a8 ; 14bc: ldp x29, x30, [sp], #0x20
      c0 03 5f d6 ; 14c0: ret
    `,
  };
  const r28 = verifyWin32Arm64AbiSeam({
    allowedHostSlots: ["host_exit", "host_read"],
    chunks: badReadOverwrite,
  });
  assert.equal(r28.ok, false);
  if (!r28.ok) assert.equal(r28.code, "win32-arm64-call-may-clobber-frame");

  // 29. Security hardening: check_out_buf on x1, copy x1 -> x4, overwrite x1 with sp, then BCryptGenRandom -> MUST FAIL CLOSED
  const badRngOverwrite: Win32Arm64ShimChunk[] = [
    realCheckOutBuf,
    {
      name: "bad_rng_overwrite",
      rva: 0x1c40,
      slotIndex: 9,
      unwind: "frame-fp-32-ehandler",
      hex: `
        fd 7b be a9 ; 1c40: stp x29, x30, [sp, #-0x20]!
        fd 03 00 91 ; 1c44: mov x29, sp
        be fe ff 97 ; 1c48: bl -0x508 -> 0x1740 (check_out_buf)
        40 01 00 b5 ; 1c4c: cbnz x0, +0x28 -> 0x1c74 (.done)
        e4 03 01 aa ; 1c50: mov x4, x1
        e1 03 00 91 ; 1c54: mov x1, sp (overwrites x1 with stack pointer!)
        00 00 80 d2 ; 1c58: mov x0, #0 (NULL hAlgorithm)
        43 00 80 52 ; 1c5c: mov w3, #2
        d0 00 00 f0 ; 1c60: adrp x16, +0x1b000 -> 0x1C000
        10 c2 40 f9 ; 1c64: ldr x16, [x16, #0x180] (BCryptGenRandom)
        00 02 3f d6 ; 1c68: blr x16
        1f 20 03 d5 ; 1c6c: nop
        1f 20 03 d5 ; 1c70: nop
        bf 03 00 91 ; 1c74: mov sp, x29
        fd 7b c2 a8 ; 1c78: ldp x29, x30, [sp], #0x20
        c0 03 5f d6 ; 1c7c: ret
      `,
    },
  ];
  const r29 = verifyWin32Arm64AbiSeam({
    allowedHostSlots: ["host_exit", "host_get_random"],
    chunks: badRngOverwrite,
  });
  assert.equal(r29.ok, false);
  if (!r29.ok) assert.equal(r29.code, "win32-arm64-call-may-clobber-frame");

  // 29a. Security Review finding (a): duplicate active helper names must be refused so a later
  //      same-name no-op cannot overwrite an earlier helper's register-clobber summary.
  const badDupHelperName: Win32Arm64ShimChunk[] = [
    {
      name: "handle_resolve_rw",
      rva: 0x1600,
      slotIndex: -1,
      unwind: "leaf",
      kind: "self_verified",
      hex: `
        e1 03 00 91 ; mov x1, sp (clobbers x1!)
        c0 03 5f d6 ; ret
      `,
    },
    {
      name: "handle_resolve_rw",
      rva: 0x1700,
      slotIndex: -1,
      unwind: "leaf",
      kind: "self_verified",
      hex: "c0 03 5f d6 ; no-op ret",
    },
  ];
  const rDupName = verifyWin32Arm64AbiSeam({
    allowedHostSlots: ["host_exit"],
    chunks: badDupHelperName,
  });
  assert.equal(rDupName.ok, false);
  if (!rDupName.ok) assert.equal(rDupName.code, "win32-arm64-duplicate-chunk");

  // 29b. Security Review finding (b): an aliased store through a stack-local pointer (`add x9, sp, #0x10;
  //      str x29, [x9]`) must invalidate spilled `non-stack` provenance at `[sp, #0x10]` so reloading `x1`
  //      and storing through `[x1]` fails closed.
  const badAliasedSpill: Win32Arm64ShimChunk[] = [
    {
      name: "bad_aliased_spill",
      rva: 0x1400,
      slotIndex: 0,
      unwind: "frame-fp-32-ehandler",
      hex: `
        fd 7b be a9 ; 1400: stp x29, x30, [sp, #-0x20]!
        fd 03 00 91 ; 1404: mov x29, sp
        01 01 00 f0 ; 1408: adrp x1, +0x23000 -> 0x24000 (x1 = non-stack)
        e1 0b 00 f9 ; 140c: str x1, [sp, #0x10] (spill non-stack x1 into local slot)
        e9 43 00 91 ; 1410: add x9, sp, #0x10 (x9 = stack-local-safe alias of spill slot)
        3d 01 00 f9 ; 1414: str x29, [x9, #0] (overwrites [sp, #0x10] with frame pointer!)
        e1 0b 40 f9 ; 1418: ldr x1, [sp, #0x10] (reloads x29, NOT non-stack!)
        3f 00 00 f9 ; 141c: str xzr, [x1, #0] (would overwrite saved FP/LR!)
        bf 03 00 91 ; 1420: mov sp, x29
        fd 7b c2 a8 ; 1424: ldp x29, x30, [sp], #0x20
        c0 03 5f d6 ; 1428: ret
      `,
    },
  ];
  const rAliasedSpill = verifyWin32Arm64AbiSeam({
    allowedHostSlots: ["host_exit"],
    chunks: badAliasedSpill,
  });
  assert.equal(rAliasedSpill.ok, false);
  if (!rAliasedSpill.ok) assert.equal(rAliasedSpill.code, "win32-arm64-unproved-frame-store");

  // 30. Security hardening: check_out_buf(x1, 48), copy x1 -> x4, overwrite x1 with sp, then stp [x1, #0] -> MUST FAIL CLOSED
  const badStoreOverwrite: Win32Arm64ShimChunk[] = [
    realCheckOutBuf,
    {
      name: "bad_store_overwrite",
      rva: 0x3100,
      slotIndex: -1,
      unwind: "frame-fp-16-ehandler",
      kind: "self_verified",
      hex: `
        fd 7b bf a9 ; 3100: stp x29, x30, [sp, #-0x10]!
        fd 03 00 91 ; 3104: mov x29, sp
        02 06 80 d2 ; 3108: mov x2, #48
        8d f9 ff 97 ; 310c: bl -0x19cc -> 0x1740 (check_out_buf)
        80 00 00 b5 ; 3110: cbnz x0, +0x10 -> 0x3120 (.done)
        e4 03 01 aa ; 3114: mov x4, x1
        e1 03 00 91 ; 3118: mov x1, sp (overwrites x1 with stack pointer!)
        24 14 00 a9 ; 311c: stp x4, x5, [x1, #0] (clobbers saved FP/LR!)
        bf 03 00 91 ; 3120: mov sp, x29
        fd 7b c1 a8 ; 3124: ldp x29, x30, [sp], #0x10
        c0 03 5f d6 ; 3128: ret
      `,
    },
  ];
  const r30 = verifyWin32Arm64AbiSeam({
    allowedHostSlots: ["host_exit"],
    chunks: badStoreOverwrite,
  });
  assert.equal(r30.ok, false);
  if (!r30.ok) assert.equal(r30.code, "win32-arm64-unproved-frame-store");

  // 31. Phase 12 Winsock2 security: check_out_buf(x1, x2), copy x1 -> x4, overwrite x1 with sp, then recv(x0, x1, x2, 0) -> MUST FAIL CLOSED
  const badRecvOverwrite: Win32Arm64ShimChunk[] = [
    realCheckOutBuf,
    {
      name: "bad_recv_overwrite",
      rva: 0x1580,
      slotIndex: 1,
      unwind: "frame-fp-32-ehandler",
      hex: `
        fd 7b be a9 ; 1580: stp x29, x30, [sp, #-0x20]!
        fd 03 00 91 ; 1584: mov x29, sp
        6e 00 00 94 ; 1588: bl +0x1b8 -> 0x1740 (check_out_buf)
        00 01 00 b5 ; 158c: cbnz x0, +0x20 -> 0x15ac (.done)
        e4 03 01 aa ; 1590: mov x4, x1
        e1 03 00 91 ; 1594: mov x1, sp (overwrites x1 with stack pointer!)
        03 00 80 52 ; 1598: mov w3, #0
        d0 00 00 f0 ; 159c: adrp x16, +0x1b000 -> 0x1C000
        10 f6 40 f9 ; 15a0: ldr x16, [x16, #0x1e8] (recv)
        00 02 3f d6 ; 15a4: blr x16
        1f 20 03 d5 ; 15a8: nop
        bf 03 00 91 ; 15ac: mov sp, x29
        fd 7b c2 a8 ; 15b0: ldp x29, x30, [sp], #0x20
        c0 03 5f d6 ; 15b4: ret
      `,
    },
  ];
  const r31 = verifyWin32Arm64AbiSeam({
    allowedHostSlots: ["host_exit", "host_read"],
    chunks: badRecvOverwrite,
  });
  assert.equal(r31.ok, false);
  if (!r31.ok) assert.equal(r31.code, "win32-arm64-call-may-clobber-frame");

  // 31b..31e. ARM64 clamp exemption MUST invalidate output-buffer proof on any `csel` that can increase x2!
  const makeClampRecvChunk = (name: string, cmpHex: string, cselHex: string): Win32Arm64ShimChunk[] => [
    realCheckOutBuf,
    {
      name,
      rva: 0x1580,
      slotIndex: 1,
      unwind: "frame-fp-32-ehandler",
      hex: `
        fd 7b be a9 ; 1580: stp x29, x30, [sp, #-0x20]!
        fd 03 00 91 ; 1584: mov x29, sp
        6e 00 00 94 ; 1588: bl +0x1b8 -> 0x1740 (check_out_buf)
        40 01 00 b5 ; 158c: cbnz x0, +0x28 -> 0x15b4 (.done)
        e3 7b 00 32 ; 1590: mov w3, #0x7fffffff
        ${cmpHex}   ; 1594: cmp or nop
        ${cselHex}  ; 1598: csel
        03 00 80 52 ; 159c: mov w3, #0
        d0 00 00 f0 ; 15a0: adrp x16, +0x1b000 -> 0x1C000
        10 f6 40 f9 ; 15a4: ldr x16, [x16, #0x1e8] (recv)
        00 02 3f d6 ; 15a8: blr x16
        1f 20 03 d5 ; 15ac: nop
        1f 20 03 d5 ; 15b0: nop
        bf 03 00 91 ; 15b4: mov sp, x29
        fd 7b c2 a8 ; 15b8: ldp x29, x30, [sp], #0x20
        c0 03 5f d6 ; 15bc: ret
      `,
    },
  ];
  // 31b: `csel x2, x3, x2, lo` picks 0x7fffffff when x2 < 0x7fffffff (INCREASES length!)
  const r31b = verifyWin32Arm64AbiSeam({
    allowedHostSlots: ["host_exit", "host_read"],
    chunks: makeClampRecvChunk("bad_clamp_lo", "5f 00 03 eb", "62 30 82 9a"),
  });
  assert.equal(r31b.ok, false, "csel x2, x3, x2, lo increases length and must fail closed");
  if (!r31b.ok) assert.equal(r31b.code, "win32-arm64-call-may-clobber-frame");

  // 31c: `csel x2, x2, x3, hi` (swapped operands) picks 0x7fffffff when x2 <= 0x7fffffff!
  const r31c = verifyWin32Arm64AbiSeam({
    allowedHostSlots: ["host_exit", "host_read"],
    chunks: makeClampRecvChunk("bad_clamp_swap", "5f 00 03 eb", "42 80 83 9a"),
  });
  assert.equal(r31c.ok, false, "csel x2, x2, x3, hi increases length and must fail closed");
  if (!r31c.ok) assert.equal(r31c.code, "win32-arm64-call-may-clobber-frame");

  // 31d: `csel x2, x3, x2, hi` WITHOUT preceding `cmp x2, x3` (stale flags!)
  const r31d = verifyWin32Arm64AbiSeam({
    allowedHostSlots: ["host_exit", "host_read"],
    chunks: makeClampRecvChunk("bad_clamp_nocmp", "1f 20 03 d5", "62 80 82 9a"),
  });
  assert.equal(r31d.ok, false, "csel without preceding cmp x2, x3 must fail closed");
  if (!r31d.ok) assert.equal(r31d.code, "win32-arm64-call-may-clobber-frame");

  // 31e: Positive control: `cmp x2, x3; csel x2, x3, x2, hi` (true downward clamp) MUST PASS!
  const r31e = verifyWin32Arm64AbiSeam({
    allowedHostSlots: ["host_exit", "host_read"],
    chunks: makeClampRecvChunk("good_clamp_hi", "5f 00 03 eb", "62 80 82 9a"),
  });
  assert.equal(r31e.ok, true, r31e.ok ? "" : `valid downward clamp must pass: ${r31e.code}: ${r31e.message}`);

  // 31f. Negative ADRP page offset (`adrp x16, -0xFFFE5000` from page 0x1000 -> -0xFFFE4000, whose low 32 bits
  //      truncate to 0x1C000!) MUST NOT pass pinned-IAT verification!
  const badAdrpWrap: Win32Arm64ShimChunk[] = [
    {
      name: "bad_adrp_wrap",
      rva: 0x1400,
      slotIndex: 0,
      unwind: "frame-fp-16-ehandler",
      hex: `
        fd 7b bf a9 ; 1400: stp x29, x30, [sp, #-0x10]!
        fd 03 00 91 ; 1404: mov x29, sp
        d0 00 80 f0 ; 1408: adrp x16, -0xFFFE5000 (-> -0xFFFE4000, low 32 bits = 0x1C000!)
        10 02 40 f9 ; 140c: ldr x16, [x16, #0]
        00 02 3f d6 ; 1410: blr x16
        bf 03 00 91 ; 1414: mov sp, x29
        fd 7b c1 a8 ; 1418: ldp x29, x30, [sp], #0x10
        c0 03 5f d6 ; 141c: ret
      `,
    },
  ];
  const r31f = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit"], chunks: badAdrpWrap });
  assert.equal(r31f.ok, false, "signed 33-bit ADRP wrapping mod 2^32 onto 0x1C000 must be rejected");
  if (!r31f.ok) assert.equal(r31f.code, "win32-arm64-unpinned-indirect-call");

  // 31g. Caller-supplied chunk named `check_out_buf` with forged bytes (`mov x0, #0; ret`) at canonical RVA 0x1740
  //      MUST NOT forge an output-buffer proof for direct store or `recv`!
  const forgedCheckOutStore: Win32Arm64ShimChunk[] = [
    checkOutStub,
    {
      name: "forged_store_caller",
      rva: 0x3100,
      slotIndex: -1,
      unwind: "frame-fp-16-ehandler",
      kind: "self_verified",
      hex: `
        fd 7b bf a9 ; 3100: stp x29, x30, [sp, #-0x10]!
        fd 03 00 91 ; 3104: mov x29, sp
        02 02 80 d2 ; 3108: mov x2, #16
        8d f9 ff 97 ; 310c: bl -0x19cc -> 0x1740 (forged check_out_buf!)
        60 00 00 b5 ; 3110: cbnz x0, +0x0c -> 311c (.done)
        24 14 00 a9 ; 3114: stp x4, x5, [x1, #0]
        00 00 80 d2 ; 3118: mov x0, #0
        bf 03 00 91 ; 311c: mov sp, x29
        fd 7b c1 a8 ; 3120: ldp x29, x30, [sp], #0x10
        c0 03 5f d6 ; 3124: ret
      `,
    },
  ];
  const r31g = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit"], chunks: forgedCheckOutStore });
  assert.equal(r31g.ok, false, "forged check_out_buf bytes must not establish output-buffer proof");

  // 31h. Caller-supplied chunk named `check_out_buf` placed at a non-canonical RVA (0x1600)
  //      MUST NOT forge an output-buffer proof even with canonical bytes!
  const forgedCheckOutAltRva: Win32Arm64ShimChunk[] = [
    { ...realCheckOutBuf, rva: 0x1600 },
    {
      name: "forged_altrva_caller",
      rva: 0x1580,
      slotIndex: 1,
      unwind: "frame-fp-32-ehandler",
      hex: `
        fd 7b be a9 ; 1580: stp x29, x30, [sp, #-0x20]!
        fd 03 00 91 ; 1584: mov x29, sp
        1e 00 00 94 ; 1588: bl +0x78 -> 0x1600 (non-canonical RVA named check_out_buf!)
        00 01 00 b5 ; 158c: cbnz x0, +0x20 -> 15ac (.done)
        03 00 80 52 ; 1590: mov w3, #0
        d0 00 00 f0 ; 1594: adrp x16, +0x1b000 -> 0x1C000
        10 f6 40 f9 ; 1598: ldr x16, [x16, #0x1e8] (recv)
        00 02 3f d6 ; 159c: blr x16
        1f 20 03 d5 ; 15a0: nop
        1f 20 03 d5 ; 15a4: nop
        1f 20 03 d5 ; 15a8: nop
        bf 03 00 91 ; 15ac: mov sp, x29
        fd 7b c2 a8 ; 15b0: ldp x29, x30, [sp], #0x20
        c0 03 5f d6 ; 15b4: ret
      `,
    },
  ];
  const r31h = verifyWin32Arm64AbiSeam({ allowedHostSlots: ["host_exit", "host_read"], chunks: forgedCheckOutAltRva });
  assert.equal(r31h.ok, false, "non-canonical RVA named check_out_buf must not establish output-buffer proof");

  // 31i..31n. Strict canonical prologue/epilogue matching in `verifyWin32Arm64AbiSeam` and `extractWin32Arm64CoreUnwindEntries`.
  const looseFrameCases: readonly { label: string; unwind: "frame-fp-16-ehandler" | "frame-fp-x19x20-32"; hex: string }[] = [
    {
      label: "swapped prolog stp x30, x29, [sp, #-16]!",
      unwind: "frame-fp-16-ehandler",
      hex: "fe 77 bf a9  fd 03 00 91  bf 03 00 91  fd 7b c1 a8  c0 03 5f d6",
    },
    {
      label: "extended-reg prolog add x29, sp, x0",
      unwind: "frame-fp-16-ehandler",
      hex: "fd 7b bf a9  fd 63 20 8b  bf 03 00 91  fd 7b c1 a8  c0 03 5f d6",
    },
    {
      label: "extended-reg epilog add sp, x29, x0",
      unwind: "frame-fp-16-ehandler",
      hex: "fd 7b bf a9  fd 03 00 91  bf 63 20 8b  fd 7b c1 a8  c0 03 5f d6",
    },
    {
      label: "pre-indexed epilog ldp x29, x30, [sp, #+16]!",
      unwind: "frame-fp-16-ehandler",
      hex: "fd 7b bf a9  fd 03 00 91  bf 03 00 91  fd 7b c1 a9  c0 03 5f d6",
    },
    {
      label: "swapped epilog ldp x30, x29, [sp], #16",
      unwind: "frame-fp-16-ehandler",
      hex: "fd 7b bf a9  fd 03 00 91  bf 03 00 91  fe 77 c1 a8  c0 03 5f d6",
    },
    {
      label: "swapped x20/x19 prolog stp x20, x19, [sp, #16]",
      unwind: "frame-fp-x19x20-32",
      hex: "fd 7b be a9  f4 4f 01 a9  fd 03 00 91  bf 03 00 91  f3 53 41 a9  fd 7b c2 a8  c0 03 5f d6",
    },
    {
      label: "swapped x20/x19 epilog ldp x20, x19, [sp, #16]",
      unwind: "frame-fp-x19x20-32",
      hex: "fd 7b be a9  f3 53 01 a9  fd 03 00 91  bf 03 00 91  f4 4f 41 a9  fd 7b c2 a8  c0 03 5f d6",
    },
  ];
  for (let li = 0; li < looseFrameCases.length; li++) {
    const tc = looseFrameCases[li]!;
    const res = verifyWin32Arm64AbiSeam({
      allowedHostSlots: ["host_exit"],
      chunks: [{ name: "bad_frame_" + String(li), rva: 0x1400, slotIndex: 0, unwind: tc.unwind, hex: tc.hex }],
    });
    assert.equal(res.ok, false, `loose canonical frame (${tc.label}) must be rejected`);
  }

  // `extractWin32Arm64CoreUnwindEntries` must also reject `add sp, sp, x0` before `ret` and pre-index `ldp x29,x30,[sp,#16]!`.
  const badCoreAddSpReg = [
    0xfd, 0x7b, 0xbf, 0xa9, // stp x29, x30, [sp, #-16]!
    0xfd, 0x03, 0x00, 0x91, // mov x29, sp
    0xff, 0x63, 0x20, 0x8b, // add sp, sp, x0 (dynamic SP mutation!)
    0xc0, 0x03, 0x5f, 0xd6, // ret
  ];
  assert.equal(extractWin32Arm64CoreUnwindEntries(badCoreAddSpReg).ok, false, "dynamic add sp, sp, x0 must be rejected");
  const badCorePreLdp = [
    0xfd, 0x7b, 0xbf, 0xa9, // stp x29, x30, [sp, #-16]!
    0xfd, 0x03, 0x00, 0x91, // mov x29, sp
    0xfd, 0x7b, 0xc1, 0xa9, // ldp x29, x30, [sp, #+16]! (pre-index!)
    0xc0, 0x03, 0x5f, 0xd6, // ret
  ];
  assert.equal(extractWin32Arm64CoreUnwindEntries(badCorePreLdp).ok, false, "pre-indexed ldp x29,x30,[sp,#16]! must be rejected");

  // 32. Phase 12 Winsock2 security: WSAPoll(sp, 1, 0) with stack pointer x0 -> MUST FAIL CLOSED
  const badWsaPollStack: Win32Arm64ShimChunk[] = [
    {
      name: "bad_wsapoll_stack",
      rva: 0x3360,
      slotIndex: 32,
      unwind: "frame-fp-16-ehandler",
      hex: `
        fd 7b bf a9 ; 3360: stp x29, x30, [sp, #-0x10]!
        fd 03 00 91 ; 3364: mov x29, sp
        e0 03 00 91 ; 3368: mov x0, sp (stack pointer!)
        21 00 80 52 ; 336c: mov w1, #1
        02 00 80 52 ; 3370: mov w2, #0
        d0 00 00 b0 ; 3374: adrp x16, +0x19000 -> 0x1C000
        10 fe 40 f9 ; 3378: ldr x16, [x16, #0x1f8] (WSAPoll)
        00 02 3f d6 ; 337c: blr x16
        bf 03 00 91 ; 3380: mov sp, x29
        fd 7b c1 a8 ; 3384: ldp x29, x30, [sp], #0x10
        c0 03 5f d6 ; 3388: ret
      `,
    },
  ];
  const r32 = verifyWin32Arm64AbiSeam({
    allowedHostSlots: ["host_exit", "host_poll_wait"],
    chunks: badWsaPollStack,
  });
  assert.equal(r32.ok, false);
  if (!r32.ok) assert.equal(r32.code, "win32-arm64-call-may-clobber-frame");

  // 33. Phase 12 Winsock2 security: WSAStartup(0x0202, sp) with stack pointer x1 -> MUST FAIL CLOSED
  const badWsaStartupStack: Win32Arm64ShimChunk[] = [
    {
      name: "bad_wsastartup_stack",
      rva: 0x31e0,
      slotIndex: 26,
      unwind: "frame-fp-16-ehandler",
      hex: `
        fd 7b bf a9 ; 31e0: stp x29, x30, [sp, #-0x10]!
        fd 03 00 91 ; 31e4: mov x29, sp
        40 40 80 52 ; 31e8: mov w0, #0x0202
        e1 03 00 91 ; 31ec: mov x1, sp (stack pointer!)
        d0 00 00 b0 ; 31f0: adrp x16, +0x19000 -> 0x1C000
        10 ca 40 f9 ; 31f4: ldr x16, [x16, #0x190] (WSAStartup)
        00 02 3f d6 ; 31f8: blr x16
        bf 03 00 91 ; 31fc: mov sp, x29
        fd 7b c1 a8 ; 3200: ldp x29, x30, [sp], #0x10
        c0 03 5f d6 ; 3204: ret
      `,
    },
  ];
  const r33 = verifyWin32Arm64AbiSeam({
    allowedHostSlots: ["host_exit", "host_tcp_listen"],
    chunks: badWsaStartupStack,
  });
  assert.equal(r33.ok, false);
  if (!r33.ok) assert.equal(r33.code, "win32-arm64-call-may-clobber-frame");

  // 34. Calling genuine `read_file_checked` with x1 pointing at caller's saved FP/LR (`mov x1, sp`) MUST fail closed
  const realReadFileHelper = WIN32_ARM64_SHIM_CHUNKS.find((c) => c.name === "read_file_checked")!;
  const realMapWin32Err = WIN32_ARM64_SHIM_CHUNKS.find((c) => c.name === "map_win32_err")!;
  const realMapWin32ErrFs = WIN32_ARM64_SHIM_CHUNKS.find((c) => c.name === "map_win32_err_fs")!;
  const badReadFileHelperSp: Win32Arm64ShimChunk[] = [
    realCheckOutBuf,
    realMapWin32Err,
    realMapWin32ErrFs,
    realReadFileHelper,
    {
      name: "bad_read_file_helper_sp",
      rva: 0x1480,
      slotIndex: 1,
      unwind: "frame-fp-16-ehandler",
      hex: `
        fd 7b bf a9 ; 1480: stp x29, x30, [sp, #-0x10]!
        fd 03 00 91 ; 1484: mov x29, sp
        e1 03 00 91 ; 1488: mov x1, sp (points at caller's saved FP/LR!)
        02 02 80 d2 ; 148c: mov x2, #16
        24 04 00 94 ; 1490: bl +0x1090 -> 0x2520 (read_file_checked)
        bf 03 00 91 ; 1494: mov sp, x29
        fd 7b c1 a8 ; 1498: ldp x29, x30, [sp], #0x10
        c0 03 5f d6 ; 149c: ret
      `,
    },
  ];
  const r34 = verifyWin32Arm64AbiSeam({
    allowedHostSlots: ["host_exit", "host_read"],
    chunks: badReadFileHelperSp,
  });
  assert.equal(r34.ok, false);
  if (!r34.ok) assert.equal(r34.code, "win32-arm64-call-may-clobber-frame");

  // 35. Calling genuine `read_sock_checked` with x1 pointing at caller's saved FP/LR (`mov x1, sp`) MUST fail closed
  const realReadSockHelper = WIN32_ARM64_SHIM_CHUNKS.find((c) => c.name === "read_sock_checked")!;
  const realWsaErrRet = WIN32_ARM64_SHIM_CHUNKS.find((c) => c.name === "wsa_err_ret")!;
  const realMapWsaErr = WIN32_ARM64_SHIM_CHUNKS.find((c) => c.name === "map_wsa_err")!;
  const badReadSockHelperSp: Win32Arm64ShimChunk[] = [
    realCheckOutBuf,
    realMapWsaErr,
    realWsaErrRet,
    realReadSockHelper,
    {
      name: "bad_read_sock_helper_sp",
      rva: 0x1480,
      slotIndex: 1,
      unwind: "frame-fp-16-ehandler",
      hex: `
        fd 7b bf a9 ; 1480: stp x29, x30, [sp, #-0x10]!
        fd 03 00 91 ; 1484: mov x29, sp
        e1 03 00 91 ; 1488: mov x1, sp (points at caller's saved FP/LR!)
        02 02 80 d2 ; 148c: mov x2, #16
        3c 00 00 94 ; 1490: bl +0xf0 -> 0x1580 (read_sock_checked)
        bf 03 00 91 ; 1494: mov sp, x29
        fd 7b c1 a8 ; 1498: ldp x29, x30, [sp], #0x10
        c0 03 5f d6 ; 149c: ret
      `,
    },
  ];
  const r35 = verifyWin32Arm64AbiSeam({
    allowedHostSlots: ["host_exit", "host_read"],
    chunks: badReadSockHelperSp,
  });
  assert.equal(r35.ok, false);
  if (!r35.ok) assert.equal(r35.code, "win32-arm64-call-may-clobber-frame");

  // 36. Calling check_out_buf(x1, x2), then clobbering x1 with sp before bl read_file_checked MUST fail closed
  const badReadFileHelperClobber: Win32Arm64ShimChunk[] = [
    realCheckOutBuf,
    realMapWin32Err,
    realMapWin32ErrFs,
    realReadFileHelper,
    {
      name: "bad_read_file_helper_clobber",
      rva: 0x1480,
      slotIndex: 1,
      unwind: "frame-fp-32-ehandler",
      hex: `
        fd 7b be a9 ; 1480: stp x29, x30, [sp, #-0x20]!
        fd 03 00 91 ; 1484: mov x29, sp
        ae 00 00 94 ; 1488: bl +0x2b8 -> 0x1740 (check_out_buf)
        80 00 00 b5 ; 148c: cbnz x0, +0x10 -> 0x149c (.done)
        e1 03 00 91 ; 1490: mov x1, sp (overwrites checked x1 with saved FP/LR!)
        23 04 00 94 ; 1494: bl +0x108c -> 0x2520 (read_file_checked)
        1f 20 03 d5 ; 1498: nop
        bf 03 00 91 ; 149c: mov sp, x29
        fd 7b c2 a8 ; 14a0: ldp x29, x30, [sp], #0x20
        c0 03 5f d6 ; 14a4: ret
      `,
    },
  ];
  const r36 = verifyWin32Arm64AbiSeam({
    allowedHostSlots: ["host_exit", "host_read"],
    chunks: badReadFileHelperClobber,
  });
  assert.equal(r36.ok, false);
  if (!r36.ok) assert.equal(r36.code, "win32-arm64-call-may-clobber-frame");
});

test("packWin32Arm64PortablePe, inspectWin32Arm64PeHeaders, and verifyWin32Arm64PeRederivation enforce PE32+ ARM64 invariants", () => {
  // 1. Core unwind extraction for framed ARM64 core
  const uw = extractWin32Arm64CoreUnwindEntries(FRAMED_WRITE_CORE_ARM64);
  assert.equal(uw.ok, true);
  if (uw.ok) {
    assert.equal(uw.entries.length, 1);
    assert.equal(uw.entries[0]?.beginRva, 0x4000);
    assert.equal(uw.entries[0]?.endRva, 0x4024);
  }

  // 2. Pack identical OS-free ARM64 pilots (`cat`, `echo`) + framed core
  for (const spec of [PORTABLE_CAT_ARM64, PORTABLE_ECHO_ARM64]) {
    const coreBytes = parseArm64PilotBytes(spec);
    const packed = packWin32Arm64PortablePe({
      coreBytes,
      allowedHostSlots: spec.allowedHostSlots,
    });
    assert.equal(packed.ok, true, `expected ${spec.name} to pack cleanly`);
    if (!packed.ok) continue;

    assert.equal(packed.image.length, 131072);
    assert.equal(packed.receipt.target, "win32-aarch64");
    assert.equal(packed.receipt.isa, "aarch64");
    assert.equal(packed.receipt.write_safety, "proved-in-bounds");

    const hdr = inspectWin32Arm64PeHeaders(packed.image);
    assert.equal(hdr.ok, true);
    if (hdr.ok) {
      assert.equal(hdr.machine, IMAGE_FILE_MACHINE_ARM64);
      assert.equal(hdr.stackCommit, hdr.stackReserve);
      assert.equal(hdr.sectionCount, 6);
      assert.equal(hdr.relocEntryCount, 1);
      assert.deepEqual(hdr.importedDlls, ["KERNEL32.dll", "bcrypt.dll", "WS2_32.dll"]);
      assert.ok(hdr.thunkEhandlerCount >= spec.allowedHostSlots.length);
      assert.equal(hdr.entryPointRva, 0x1000);
    }

    const rederivOk = verifyWin32Arm64PeRederivation(packed.image, coreBytes, spec.allowedHostSlots);
    assert.equal(rederivOk.ok, true);

    // 1-byte tamper across header, shim, trampoline, core, .pdata, and .reloc must all fail!
    for (const off of [0x10, 0x1005, 0x3ff0, 0x4000, 0x1c800, 0x1f008]) {
      const tampered = Uint8Array.from(packed.image);
      tampered[off] = (tampered[off]! ^ 0x01) & 0xff;
      const rederivBad = verifyWin32Arm64PeRederivation(tampered, coreBytes, spec.allowedHostSlots);
      assert.equal(rederivBad.ok, false, `expected tamper at 0x${off.toString(16)} to fail`);
    }
  }

  // 3. Framed core emits core `.pdata` entry + negative header checks
  const framed = packWin32Arm64PortablePe({
    coreBytes: FRAMED_WRITE_CORE_ARM64,
    rodataBytes: [0x41],
    allowedHostSlots: ["host_exit", "host_write"],
  });
  assert.equal(framed.ok, true);
  if (framed.ok) {
    assert.equal(framed.coreFunctionCount, 1);
    const badMachine = Uint8Array.from(framed.image);
    new DataView(badMachine.buffer).setUint16(0x84, 0x8664, true);
    const mRes = inspectWin32Arm64PeHeaders(badMachine);
    assert.equal(mRes.ok, false);
    if (!mRes.ok) assert.equal(mRes.code, "pe-wrong-machine");

    const badStack = Uint8Array.from(framed.image);
    new DataView(badStack.buffer).setUint32(0x98 + 80, 0x1000, true);
    const sRes = inspectWin32Arm64PeHeaders(badStack);
    assert.equal(sRes.ok, false);
    if (!sRes.ok) assert.equal(sRes.code, "pe-stack-commit-mismatch");

    const strippedReloc = Uint8Array.from(framed.image);
    new DataView(strippedReloc.buffer).setUint16(0x84 + 18, 0x0023, true);
    const rRes = inspectWin32Arm64PeHeaders(strippedReloc);
    assert.equal(rRes.ok, false);
    if (!rRes.ok) assert.equal(rRes.code, "pe-relocs-stripped");

    // Disallowed DLL import (e.g. ADVAPI32.dll) must be rejected fail-closed
    const badDll = Uint8Array.from(framed.image);
    const dllNameRva = new DataView(badDll.buffer).getUint32(WIN32_ARM64_LAYOUT.importDirRva + 12, true);
    const badDllName = Buffer.from("ADVAPI32.dll\0", "ascii");
    badDll.set(badDllName, dllNameRva);
    const dllRes = inspectWin32Arm64PeHeaders(badDll);
    assert.equal(dllRes.ok, false);
    if (!dllRes.ok) assert.equal(dllRes.code, "pe-disallowed-dll");

    // Disallowed KERNEL32 function import (e.g. WinExec) must be rejected fail-closed
    const badFn = Uint8Array.from(framed.image);
    const iltRva = new DataView(badFn.buffer).getUint32(WIN32_ARM64_LAYOUT.importDirRva + 0, true);
    const hintRva = new DataView(badFn.buffer).getUint32(iltRva, true);
    const badFnName = Buffer.from("WinExec\0", "ascii");
    badFn.set(badFnName, hintRva + 2);
    const fnRes = inspectWin32Arm64PeHeaders(badFn);
    assert.equal(fnRes.ok, false);
    if (!fnRes.ok) assert.equal(fnRes.code, "pe-disallowed-import");

    // Disallowed bcrypt.dll function import must be rejected fail-closed
    const badBcrypt = Uint8Array.from(framed.image);
    const bcIltRva = new DataView(badBcrypt.buffer).getUint32(WIN32_ARM64_LAYOUT.importDirRva + 20, true);
    const bcHintRva = new DataView(badBcrypt.buffer).getUint32(bcIltRva, true);
    badBcrypt.set(Buffer.from("BCryptEvil\0", "ascii"), bcHintRva + 2);
    const bcRes = inspectWin32Arm64PeHeaders(badBcrypt);
    assert.equal(bcRes.ok, false);
    if (!bcRes.ok) assert.equal(bcRes.code, "pe-disallowed-import");

    // Disallowed WS2_32.dll function import must be rejected fail-closed
    const badWs2 = Uint8Array.from(framed.image);
    const wsIltRva = new DataView(badWs2.buffer).getUint32(WIN32_ARM64_LAYOUT.importDirRva + 40, true);
    const wsHintRva = new DataView(badWs2.buffer).getUint32(wsIltRva, true);
    badWs2.set(Buffer.from("WSASocketW\0", "ascii"), wsHintRva + 2);
    const wsRes = inspectWin32Arm64PeHeaders(badWs2);
    assert.equal(wsRes.ok, false);
    if (!wsRes.ok) assert.equal(wsRes.code, "pe-disallowed-import");
  }

  // 3b. Multi-function framed ARM64 core with internal `bl` must extract both function unwind entries and pack cleanly
  const multiFnCore = mustHex(`
    fd 7b bf a9 ; 00: stp x29, x30, [sp, #-0x10]!
    fd 03 00 91 ; 04: mov x29, sp
    04 00 00 94 ; 08: bl +0x10 -> 0x18 (core_fn_0x18)
    fd 7b c1 a8 ; 0c: ldp x29, x30, [sp], #0x10
    c0 03 5f d6 ; 10: ret
    1f 20 03 d5 ; 14: nop
    ; core_fn_0x18 (0x18):
    fd 7b bf a9 ; 18: stp x29, x30, [sp, #-0x10]!
    fd 03 00 91 ; 1c: mov x29, sp
    00 00 80 d2 ; 20: mov x0, #0
    fd 7b c1 a8 ; 24: ldp x29, x30, [sp], #0x10
    c0 03 5f d6 ; 28: ret
  `);
  const multiUw = extractWin32Arm64CoreUnwindEntries(multiFnCore);
  assert.equal(multiUw.ok, true);
  if (multiUw.ok) {
    assert.equal(multiUw.entries.length, 2);
    assert.equal(multiUw.entries[0]?.beginRva, 0x4000);
    assert.equal(multiUw.entries[0]?.endRva, 0x4018);
    assert.equal(multiUw.entries[1]?.beginRva, 0x4018);
    assert.equal(multiUw.entries[1]?.endRva, 0x402c);
  }
  const multiPacked = packWin32Arm64PortablePe({
    coreBytes: multiFnCore,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(multiPacked.ok, true);
  if (multiPacked.ok) {
    assert.equal(multiPacked.coreFunctionCount, 2);
  }

  // 3c. Core with many framed functions fitting inside `.pdata` (<=512 entries) but exceeding
  //     `.xdata` (5,632 B) must fail closed with `win32-arm64-xdata-overflow`.
  const xdataFnCount = 475;
  const xdataCore: number[] = [];
  const pushU32 = (w: number): void => {
    xdataCore.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  };
  // Entry function `core_main`: prolog + `bl` to each helper + epilog + `ret`
  pushU32(0xa9be7bfd); // stp x29, x30, [sp, #-0x20]!
  pushU32(0xa90153f3); // stp x19, x20, [sp, #0x10]
  pushU32(0x910003fd); // mov x29, sp
  const helpersStartByte = (3 + xdataFnCount + 4) * 4;
  for (let i = 0; i < xdataFnCount; i++) {
    const callByte = (3 + i) * 4;
    const targetByte = helpersStartByte + i * 24;
    const imm26 = ((targetByte - callByte) >> 2) & 0x03ffffff;
    pushU32((0x94000000 | imm26) >>> 0); // bl helper_i
  }
  pushU32(0xd2800000); // mov x0, #0
  pushU32(0xa94153f3); // ldp x19, x20, [sp, #0x10]
  pushU32(0xa8c27bfd); // ldp x29, x30, [sp], #0x20
  pushU32(0xd65f03c0); // ret
  for (let i = 0; i < xdataFnCount; i++) {
    // 24 B framed helper -> 12 B `.xdata` each (475 * 12 = 5,700 B > 5,632 B xdataMaxBytes)
    pushU32(0xa9be7bfd); // stp x29, x30, [sp, #-0x20]!
    pushU32(0xa90153f3); // stp x19, x20, [sp, #0x10]
    pushU32(0x910003fd); // mov x29, sp
    pushU32(0xa94153f3); // ldp x19, x20, [sp, #0x10]
    pushU32(0xa8c27bfd); // ldp x29, x30, [sp], #0x20
    pushU32(0xd65f03c0); // ret
  }
  const xdataOv = packWin32Arm64PortablePe({
    coreBytes: xdataCore,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(xdataOv.ok, false);
  if (!xdataOv.ok) assert.equal(xdataOv.code, "win32-arm64-xdata-overflow");

  // 4. Write-safety mandatory refusal (unprovable arbitrary store `str x1, [x0, #0]` to HostContext)
  const badStore = mustHex("01 00 00 f9 00 00 80 d2 c0 03 5f d6");
  const wsRefused = packWin32Arm64PortablePe({
    coreBytes: badStore,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(wsRefused.ok, false);

  // 5. Unknown slot refusal (`host_nonexistent`)
  const slotRefused = packWin32Arm64PortablePe({
    coreBytes: parseArm64PilotBytes(PORTABLE_ECHO_ARM64),
    allowedHostSlots: ["host_exit", "host_write", "host_nonexistent"],
  });
  assert.equal(slotRefused.ok, false);
  if (!slotRefused.ok) assert.equal(slotRefused.code, "host-slot-unknown");

  // 6. R2 unverified native refusal
  const unv = runWin32Arm64PortableNative({
    coreBytes: parseArm64PilotBytes(PORTABLE_ECHO_ARM64),
    allowedHostSlots: PORTABLE_ECHO_ARM64.allowedHostSlots,
    unverified: true,
  });
  assert.equal(unv.ok, false);
  assert.equal(unv.outcome, "refused");
  assert.equal(unv.code, "win32-unverified-native-refused");
});

test("packed relocated win32-aarch64 PE32+ echo and cat execute end-to-end in Arm64Cpu emulator with CRT quoting and x18 invariance", () => {
  function runPeInArm64Emu(image: Uint8Array, cmdlineUtf8: string, stdinBytes: Uint8Array): {
    exitCode: number | null;
    stdout: string;
    vehRva: number;
    ctxProtected: boolean;
  } {
    const BASE = 0x10000000;
    const STUB_BASE = 0x20000000;
    const STACK_TOP = 0x30040000;
    const STACK_SIZE = 0x40000;
    const WIDE_ADDR = 0x28000000;
    const mem = new EmuMemory(16 * 1024 * 1024);

    mem.mapPages(BASE, 0x1000, PERM_R);
    mem.loadBytes(BASE, image.subarray(0, 0x1000));
    mem.mapPages(BASE + 0x1000, 0x17000, PERM_R | PERM_X);
    mem.loadBytes(BASE + 0x1000, image.subarray(0x1000, 0x18000));
    mem.mapPages(BASE + 0x18000, 0x4000, PERM_R);
    mem.loadBytes(BASE + 0x18000, image.subarray(0x18000, 0x1c000));
    mem.mapPages(BASE + 0x1c000, 0x4000, PERM_R | PERM_W);
    mem.loadBytes(BASE + 0x1c000, image.subarray(0x1c000, 0x20000));
    const numK32 = WIN32_ARM64_KERNEL32_IMPORTS.length;
    for (let i = 0; i < numK32; i++) {
      mem.writeU64(BASE + 0x1c000 + i * 8, (STUB_BASE + i * 16) >>> 0, 0);
    }
    const BCRYPT_STUB_IDX = 48;
    mem.writeU64(BASE + WIN32_ARM64_BCRYPT_IAT_RVA, (STUB_BASE + BCRYPT_STUB_IDX * 16) >>> 0, 0);
    const WS2_STUB_BASE_IDX = 64;
    for (let i = 0; i < WIN32_ARM64_WS2_32_IMPORTS.length; i++) {
      mem.writeU64(BASE + WIN32_ARM64_WS2_32_IAT_RVA + i * 8, (STUB_BASE + (WS2_STUB_BASE_IDX + i) * 16) >>> 0, 0);
    }
    mem.protectPages(BASE + 0x1c000, 0x4000, PERM_R);
    mem.mapPages(BASE + 0x20000, 0x4000, PERM_R | PERM_W);
    mem.mapPages(BASE + 0x24000, 0x8000, PERM_R | PERM_W);
    mem.mapPages(BASE + 0x2c000, 0x10000, PERM_R | PERM_W);
    mem.mapPages(STACK_TOP - STACK_SIZE, STACK_SIZE, PERM_R | PERM_W);
    mem.mapPages(STUB_BASE, 0x1000, PERM_R | PERM_X);
    mem.mapPages(WIDE_ADDR, 0x2000, PERM_R);
    mem.loadBytes(WIDE_ADDR, Buffer.from(cmdlineUtf8 + "\0", "utf16le"));

    const cpu = new Arm64Cpu();
    const setReg = (r: number, val: number): void => {
      cpu.xLo[r] = val >>> 0;
      cpu.xHi[r] = Math.floor(val / 0x100000000) >>> 0;
    };
    const getReg = (r: number): number => cpu.xHi[r]! * 0x100000000 + cpu.xLo[r]!;
    const setPc = (val: number): void => {
      cpu.pcLo = val >>> 0;
      cpu.pcHi = Math.floor(val / 0x100000000) >>> 0;
    };
    const getPc = (): number => cpu.pcHi * 0x100000000 + cpu.pcLo;

    setPc(BASE + 0x1000);
    setReg(31, STACK_TOP - 0x100);
    setReg(30, 0xdeadbeef);
    cpu.xLo[18] = 0x18181818;
    cpu.xHi[18] = 0x18181818;

    const stdoutChunks: Uint8Array[] = [];
    let stdinOff = 0;
    let nextHeap = 0x40000000;
    let qpcTick = 100000;
    let exitCode: number | null = null;
    let vehRva = 0;
    let ctxProtected = false;

    const readUtf16 = (addr: number): string => {
      const units: number[] = [];
      for (let k = 0; k < 260; k++) {
        const ch = mem.readU16(addr + k * 2);
        if (ch === 0) break;
        units.push(ch);
      }
      return String.fromCharCode(...units);
    };
    const writeUtf16 = (addr: number, s: string): void => {
      for (let k = 0; k < s.length; k++) mem.writeU16(addr + k * 2, s.charCodeAt(k));
      mem.writeU16(addr + s.length * 2, 0);
    };
    const EPOCH = 0x019db1ded53e8000n;
    const fsMap = new Map<string, { dir: boolean; data: Uint8Array; attr: number; atime: bigint; mtime: bigint }>();
    const openFiles = new Map<number, { path: string; pos: number }>();
    const openFinds = new Map<number, { entries: string[]; idx: number }>();
    let nextFileH = 0x1000;
    let lastErr = 0;
    let wsaLastErr = 0;
    let nextSockId = 0x5000;
    type MockSock = {
      id: number;
      nonblock: boolean;
      boundPort: number;
      listening: boolean;
      pendingAccepts: number[];
      peerId: number;
      rx: number[];
      peerShutdownWr: boolean;
    };
    const socks = new Map<number, MockSock>();
    const listenByPort = new Map<number, number>();

    for (let step = 0; step < 300000; step++) {
      const pc = getPc();
      if (pc >= STUB_BASE && pc < STUB_BASE + 128 * 16) {
        const idx = (pc - STUB_BASE) / 16;
        const apiName =
          idx === BCRYPT_STUB_IDX
            ? "BCryptGenRandom"
            : idx >= WS2_STUB_BASE_IDX && idx < WS2_STUB_BASE_IDX + WIN32_ARM64_WS2_32_IMPORTS.length
              ? WIN32_ARM64_WS2_32_IMPORTS[idx - WS2_STUB_BASE_IDX]
              : WIN32_ARM64_KERNEL32_IMPORTS[idx];
        if (apiName === "ExitProcess") {
          exitCode = cpu.xLo[0]!;
          break;
        } else if (apiName === "GetStdHandle") {
          const id = cpu.xLo[0]! | 0;
          setReg(0, id === -10 ? 0x100 : id === -11 ? 0x200 : 0x300);
        } else if (apiName === "ReadFile") {
          const h = getReg(0);
          const buf = getReg(1);
          const len = cpu.xLo[2]!;
          const lpRead = getReg(3);
          if (h === 0x100) {
            const avail = Math.min(len, stdinBytes.length - stdinOff);
            if (avail > 0) {
              mem.writeGuestBytes(buf, stdinBytes.subarray(stdinOff, stdinOff + avail), avail);
              stdinOff += avail;
            }
            mem.writeU32(lpRead, avail >>> 0);
            setReg(0, 1);
          } else {
            const f = openFiles.get(h);
            const ent = f ? fsMap.get(f.path) : undefined;
            if (!f || !ent) { lastErr = 6; setReg(0, 0); }
            else {
              const sl = ent.data.subarray(f.pos, f.pos + len);
              if (sl.length > 0) mem.writeGuestBytes(buf, sl, sl.length);
              f.pos += sl.length;
              mem.writeU32(lpRead, sl.length >>> 0);
              setReg(0, 1);
            }
          }
        } else if (apiName === "WriteFile") {
          const h = getReg(0);
          const buf = getReg(1);
          const len = cpu.xLo[2]!;
          const lpWritten = getReg(3);
          const ovl = getReg(4);
          const data = mem.readGuestBytes(buf, len);
          assert.ok(data !== null);
          if (h === 0x200 || h === 0x300) {
            stdoutChunks.push(data);
            mem.writeU32(lpWritten, len);
            setReg(0, 1);
          } else {
            const f = openFiles.get(h);
            const ent = f ? fsMap.get(f.path) : undefined;
            if (!f || !ent) { lastErr = 6; setReg(0, 0); }
            else {
              const pos = ovl !== 0 ? ent.data.length : f.pos;
              const next = new Uint8Array(Math.max(ent.data.length, pos + len));
              next.set(ent.data);
              next.set(data, pos);
              ent.data = next;
              f.pos = pos + len;
              mem.writeU32(lpWritten, len);
              setReg(0, 1);
            }
          }
        } else if (apiName === "GetLastError") {
          setReg(0, lastErr);
        } else if (apiName === "VirtualProtect") {
          if (getReg(0) === BASE + 0x20000 && getReg(1) === 0x4000 && cpu.xLo[2] === 2) {
            ctxProtected = true;
            mem.protectPages(BASE + 0x20000, 0x4000, PERM_R);
          }
          setReg(0, 1);
        } else if (apiName === "AddVectoredExceptionHandler") {
          vehRva = getReg(1) - BASE;
          setReg(0, 1);
        } else if (apiName === "GetCommandLineW") {
          setReg(0, WIDE_ADDR);
        } else if (apiName === "WideCharToMultiByte") {
          assert.equal(cpu.xLo[0], 65001, `WideCharToMultiByte must pass CP_UTF8 (65001), got ${String(cpu.xLo[0])}`);
          const src = getReg(2);
          const cch = cpu.xLo[3]!;
          const dst = getReg(4);
          const dstLen = cpu.xLo[5]!;
          let str = "";
          if (cch === 0xffffffff) {
            str = readUtf16(src) + "\0";
          } else {
            for (let k = 0; k < cch; k++) str += String.fromCharCode(mem.readU16(src + k * 2));
          }
          const utf8 = Buffer.from(str, "utf8");
          if (dstLen === 0) {
            // Real Windows WideCharToMultiByte returns required byte count when cbMultiByte == 0!
            setReg(0, utf8.length);
          } else if (utf8.length > dstLen) {
            lastErr = 122;
            setReg(0, 0);
          } else {
            mem.writeGuestBytes(dst, utf8, utf8.length);
            setReg(0, utf8.length);
          }
        } else if (apiName === "MultiByteToWideChar") {
          assert.equal(cpu.xLo[0], 65001, `MultiByteToWideChar must pass CP_UTF8 (65001), got ${String(cpu.xLo[0])}`);
          const src = getReg(2);
          const cb = cpu.xLo[3]!;
          const dst = getReg(4);
          const cch = cpu.xLo[5]!;
          const raw = mem.readGuestBytes(src, cb);
          assert.ok(raw !== null);
          const str = Buffer.from(raw).toString("utf8");
          if (str.length > cch) { lastErr = 122; setReg(0, 0); }
          else {
            for (let k = 0; k < str.length; k++) mem.writeU16(dst + k * 2, str.charCodeAt(k));
            setReg(0, str.length);
          }
        } else if (apiName === "CloseHandle") {
          openFiles.delete(getReg(0));
          setReg(0, 1);
        } else if (apiName === "VirtualAlloc") {
          const sz = getReg(1);
          const addr = nextHeap;
          nextHeap += sz + 0x10000;
          mem.mapPages(addr, sz, PERM_R | PERM_W);
          setReg(0, addr);
        } else if (apiName === "VirtualFree") {
          setReg(0, 1);
        } else if (apiName === "QueryPerformanceCounter") {
          qpcTick += 5000;
          mem.writeU64(getReg(0), qpcTick >>> 0, 0);
          setReg(0, 1);
        } else if (apiName === "QueryPerformanceFrequency") {
          mem.writeU64(getReg(0), 10000000, 0);
          setReg(0, 1);
        } else if (apiName === "GetSystemTimePreciseAsFileTime") {
          mem.writeU64(getReg(0), 0, 0x01dd0000);
          setReg(0, 1);
        } else if (apiName === "Sleep") {
          setReg(0, 0);
        } else if (apiName === "CreateFileW") {
          const p = readUtf16(getReg(0));
          const acc = cpu.xLo[1]!;
          const disp = cpu.xLo[4]!;
          if (acc === 0x100) {
            if (!fsMap.has(p)) { lastErr = 2; cpu.xLo[0] = 0xffffffff; cpu.xHi[0] = 0xffffffff; }
            else { const fh = nextFileH++; openFiles.set(fh, { path: p, pos: 0 }); setReg(0, fh); }
          } else {
            if (disp === 2 || (disp === 4 && !fsMap.has(p))) {
              fsMap.set(p, { dir: false, data: new Uint8Array(0), attr: 0x80, atime: EPOCH, mtime: EPOCH });
            } else if (!fsMap.has(p)) {
              lastErr = 2; cpu.xLo[0] = 0xffffffff; cpu.xHi[0] = 0xffffffff;
              setPc(getReg(30)); continue;
            }
            const fh = nextFileH++;
            openFiles.set(fh, { path: p, pos: 0 });
            setReg(0, fh);
          }
        } else if (apiName === "SetFilePointerEx") {
          const h = getReg(0);
          const dist = Number(BigInt.asIntN(64, (BigInt(cpu.xHi[1]! >>> 0) << 32n) | BigInt(cpu.xLo[1]! >>> 0)));
          const outP = getReg(2);
          const whence = cpu.xLo[3]!;
          const f = openFiles.get(h);
          const ent = f ? fsMap.get(f.path) : undefined;
          if (!f || !ent) { lastErr = 6; setReg(0, 0); }
          else {
            f.pos = (whence === 0 ? 0 : whence === 1 ? f.pos : ent.data.length) + dist;
            mem.writeU64(outP, f.pos >>> 0, Math.floor(f.pos / 0x100000000) >>> 0);
            setReg(0, 1);
          }
        } else if (apiName === "GetFileInformationByHandle") {
          const h = getReg(0);
          const out = getReg(1);
          const f = openFiles.get(h);
          const ent = f ? fsMap.get(f.path) : undefined;
          if (!f || !ent) { lastErr = 6; setReg(0, 0); }
          else {
            mem.writeU32(out + 0, ent.attr);
            mem.writeU64(out + 12, Number(ent.atime & 0xffffffffn), Number(ent.atime >> 32n));
            mem.writeU64(out + 20, Number(ent.mtime & 0xffffffffn), Number(ent.mtime >> 32n));
            mem.writeU32(out + 32, 0);
            mem.writeU32(out + 36, ent.data.length);
            setReg(0, 1);
          }
        } else if (apiName === "GetFileAttributesExW") {
          const p = readUtf16(getReg(0));
          const out = getReg(2);
          const ent = fsMap.get(p);
          if (!ent) { lastErr = 2; setReg(0, 0); }
          else {
            mem.writeU32(out + 0, ent.attr);
            mem.writeU64(out + 12, Number(ent.atime & 0xffffffffn), Number(ent.atime >> 32n));
            mem.writeU64(out + 20, Number(ent.mtime & 0xffffffffn), Number(ent.mtime >> 32n));
            mem.writeU32(out + 28, 0);
            mem.writeU32(out + 32, ent.data.length);
            setReg(0, 1);
          }
        } else if (apiName === "FindFirstFileW") {
          const pat = readUtf16(getReg(0));
          const out = getReg(1);
          const prefix = pat.replace(/\\\*$/, "") + "/";
          const names = Array.from(fsMap.keys()).filter((k) => k.startsWith(prefix)).map((k) => k.slice(prefix.length));
          if (names.length === 0) { lastErr = 2; cpu.xLo[0] = 0xffffffff; cpu.xHi[0] = 0xffffffff; }
          else {
            writeUtf16(out + 44, names[0]!);
            const fh = nextFileH++;
            openFinds.set(fh, { entries: names, idx: 1 });
            setReg(0, fh);
          }
        } else if (apiName === "FindNextFileW") {
          const h = getReg(0);
          const out = getReg(1);
          const st = openFinds.get(h);
          if (!st || st.idx >= st.entries.length) { lastErr = 18; setReg(0, 0); }
          else { writeUtf16(out + 44, st.entries[st.idx++]!); setReg(0, 1); }
        } else if (apiName === "FindClose") {
          openFinds.delete(getReg(0));
          setReg(0, 1);
        } else if (apiName === "CreateDirectoryW") {
          const p = readUtf16(getReg(0));
          if (fsMap.has(p)) { lastErr = 183; setReg(0, 0); }
          else { fsMap.set(p, { dir: true, data: new Uint8Array(0), attr: 0x10, atime: EPOCH, mtime: EPOCH }); setReg(0, 1); }
        } else if (apiName === "DeleteFileW" || apiName === "RemoveDirectoryW") {
          const p = readUtf16(getReg(0));
          if (!fsMap.has(p)) { lastErr = 2; setReg(0, 0); }
          else { fsMap.delete(p); setReg(0, 1); }
        } else if (apiName === "MoveFileExW") {
          const a = readUtf16(getReg(0));
          const b = readUtf16(getReg(1));
          const ent = fsMap.get(a);
          if (!ent) { lastErr = 2; setReg(0, 0); }
          else { fsMap.delete(a); fsMap.set(b, ent); setReg(0, 1); }
        } else if (apiName === "CreateHardLinkW") {
          const nw = readUtf16(getReg(0));
          const ex = readUtf16(getReg(1));
          const ent = fsMap.get(ex);
          if (!ent) { lastErr = 2; setReg(0, 0); }
          else { fsMap.set(nw, { ...ent, data: Uint8Array.from(ent.data) }); setReg(0, 1); }
        } else if (apiName === "SetFileTime") {
          const h = getReg(0);
          const pA = getReg(2);
          const pM = getReg(3);
          const f = openFiles.get(h);
          const ent = f ? fsMap.get(f.path) : undefined;
          if (!f || !ent) { lastErr = 6; setReg(0, 0); }
          else {
            ent.atime = BigInt(mem.readU32(pA)) | (BigInt(mem.readU32(pA + 4)) << 32n);
            ent.mtime = BigInt(mem.readU32(pM)) | (BigInt(mem.readU32(pM + 4)) << 32n);
            setReg(0, 1);
          }
        } else if (apiName === "GetCurrentDirectoryW") {
          const cwd = "C:\\work";
          writeUtf16(getReg(1), cwd);
          setReg(0, cwd.length);
        } else if (apiName === "SetFileAttributesW") {
          const p = readUtf16(getReg(0));
          const attr = cpu.xLo[1]!;
          const ent = fsMap.get(p);
          if (!ent) { lastErr = 2; setReg(0, 0); }
          else { ent.attr = attr; setReg(0, 1); }
        } else if (apiName === "BCryptGenRandom") {
          const buf = getReg(1);
          const len = cpu.xLo[2]!;
          const rnd = new Uint8Array(len);
          for (let k = 0; k < len; k++) rnd[k] = (k * 37 + 11) & 0xff;
          mem.writeGuestBytes(buf, rnd, len);
          setReg(0, 0);
        } else if (apiName === "WSAStartup") {
          setReg(0, 0);
        } else if (apiName === "WSAGetLastError") {
          setReg(0, wsaLastErr);
        } else if (apiName === "socket") {
          const id = nextSockId++;
          socks.set(id, { id, nonblock: false, boundPort: 0, listening: false, pendingAccepts: [], peerId: 0, rx: [], peerShutdownWr: false });
          setReg(0, id);
        } else if (apiName === "ioctlsocket") {
          const s = socks.get(getReg(0));
          const argp = getReg(2);
          if (!s) { wsaLastErr = 10038; setReg(0, 0xffffffff); }
          else { s.nonblock = mem.readU32(argp) !== 0; setReg(0, 0); }
        } else if (apiName === "bind") {
          const s = socks.get(getReg(0));
          const sa = getReg(1);
          const portBe = mem.readU16(sa + 2);
          const port = ((portBe & 0xff) << 8) | (portBe >>> 8);
          if (!s) { wsaLastErr = 10038; setReg(0, 0xffffffff); }
          else if (listenByPort.has(port)) { wsaLastErr = 10048; setReg(0, 0xffffffff); }
          else { s.boundPort = port; setReg(0, 0); }
        } else if (apiName === "listen") {
          const s = socks.get(getReg(0));
          if (!s || s.boundPort === 0) { wsaLastErr = 10022; setReg(0, 0xffffffff); }
          else { s.listening = true; listenByPort.set(s.boundPort, s.id); setReg(0, 0); }
        } else if (apiName === "accept") {
          const s = socks.get(getReg(0));
          if (!s || !s.listening) { wsaLastErr = 10022; cpu.xLo[0] = 0xffffffff; cpu.xHi[0] = 0xffffffff; }
          else if (s.pendingAccepts.length === 0) { wsaLastErr = 10035; cpu.xLo[0] = 0xffffffff; cpu.xHi[0] = 0xffffffff; }
          else { setReg(0, s.pendingAccepts.shift()!); }
        } else if (apiName === "connect") {
          const cli = socks.get(getReg(0));
          const sa = getReg(1);
          const portBe = mem.readU16(sa + 2);
          const port = ((portBe & 0xff) << 8) | (portBe >>> 8);
          const lid = listenByPort.get(port);
          const lSock = lid !== undefined ? socks.get(lid) : undefined;
          if (!cli || !lSock) { wsaLastErr = 10061; setReg(0, 0xffffffff); }
          else {
            const srvId = nextSockId++;
            socks.set(srvId, { id: srvId, nonblock: false, boundPort: 0, listening: false, pendingAccepts: [], peerId: cli.id, rx: [], peerShutdownWr: false });
            cli.peerId = srvId;
            lSock.pendingAccepts.push(srvId);
            setReg(0, 0);
          }
        } else if (apiName === "shutdown") {
          const s = socks.get(getReg(0));
          const how = cpu.xLo[1]!;
          if (!s || s.peerId === 0) { wsaLastErr = 10057; setReg(0, 0xffffffff); }
          else {
            const peer = socks.get(s.peerId);
            if (peer && (how === 1 || how === 2)) peer.peerShutdownWr = true;
            setReg(0, 0);
          }
        } else if (apiName === "closesocket") {
          const id = getReg(0);
          const s = socks.get(id);
          if (!s) { wsaLastErr = 10038; setReg(0, 0xffffffff); }
          else {
            if (s.listening && listenByPort.get(s.boundPort) === id) listenByPort.delete(s.boundPort);
            socks.delete(id);
            setReg(0, 0);
          }
        } else if (apiName === "send") {
          const s = socks.get(getReg(0));
          const buf = getReg(1);
          const len = cpu.xLo[2]!;
          const peer = s ? socks.get(s.peerId) : undefined;
          if (!s || !peer) { wsaLastErr = 10057; setReg(0, 0xffffffff); }
          else {
            for (let k = 0; k < len; k++) peer.rx.push(mem.readU8(buf + k));
            setReg(0, len);
          }
        } else if (apiName === "recv") {
          const s = socks.get(getReg(0));
          const buf = getReg(1);
          const len = cpu.xLo[2]!;
          if (!s) { wsaLastErr = 10038; setReg(0, 0xffffffff); }
          else if (s.rx.length > 0) {
            const take = Math.min(len, s.rx.length);
            const bytes = new Uint8Array(s.rx.splice(0, take));
            mem.writeGuestBytes(buf, bytes, take);
            setReg(0, take);
          } else if (s.peerShutdownWr) {
            setReg(0, 0);
          } else {
            wsaLastErr = 10035;
            setReg(0, 0xffffffff);
          }
        } else if (apiName === "WSAPoll") {
          const arr = getReg(0);
          const nfds = cpu.xLo[1]!;
          let ready = 0;
          for (let k = 0; k < nfds; k++) {
            const entAddr = arr + k * 16;
            const sid = mem.readU32(entAddr) + mem.readU32(entAddr + 4) * 0x100000000;
            const ev = mem.readU16(entAddr + 8);
            const s = socks.get(sid);
            let rev = 0;
            if (s) {
              if ((ev & 0x0100) !== 0 && ((s.listening && s.pendingAccepts.length > 0) || s.rx.length > 0)) rev |= 0x0100;
              if ((ev & 0x0010) !== 0 && !s.listening) rev |= 0x0010;
              if (s.peerShutdownWr && s.rx.length === 0) rev |= 0x0002;
            }
            mem.writeU16(entAddr + 10, rev);
            if (rev !== 0) ready++;
          }
          setReg(0, ready);
        } else {
          setReg(0, 0);
        }
        setPc(getReg(30));
        continue;
      }
      const res = stepCpu(cpu, mem);
      assert.equal(cpu.xLo[18], 0x18181818);
      assert.equal(cpu.xHi[18], 0x18181818);
      assert.equal(res, STEP_OK, `unexpected emulator stop ${String(res)} at rva 0x${(pc - BASE).toString(16)}`);
    }

    return {
      exitCode,
      stdout: Buffer.concat(stdoutChunks).toString("utf8"),
      vehRva,
      ctxProtected,
    };
  }

  const echoPack = packWin32Arm64PortablePe({
    coreBytes: parseArm64PilotBytes(PORTABLE_ECHO_ARM64),
    allowedHostSlots: PORTABLE_ECHO_ARM64.allowedHostSlots,
  });
  assert.equal(echoPack.ok, true);
  if (echoPack.ok) {
    const rEcho = runPeInArm64Emu(
      echoPack.image,
      `echo.exe "C:\\foo bar\\\\" "a\\"b" "a\\\\\\"b" "he""llo" café`,
      new Uint8Array(0),
    );
    assert.equal(rEcho.exitCode, 0);
    assert.equal(rEcho.ctxProtected, true);
    assert.equal(rEcho.vehRva, 0x1200);
    assert.equal(rEcho.stdout, `C:\\foo bar\\ a"b a\\"b he"llo café\n`);
  }

  const catPack = packWin32Arm64PortablePe({
    coreBytes: parseArm64PilotBytes(PORTABLE_CAT_ARM64),
    allowedHostSlots: PORTABLE_CAT_ARM64.allowedHostSlots,
  });
  assert.equal(catPack.ok, true);
  if (catPack.ok) {
    const msg = "win32-aarch64 zero-build-step portable PE32+!\n";
    const rCat = runPeInArm64Emu(catPack.image, "cat.exe", Buffer.from(msg, "utf8"));
    assert.equal(rCat.exitCode, 0);
    assert.equal(rCat.ctxProtected, true);
    assert.equal(rCat.stdout, msg);
  }

  // Full Phase 10 Core 0..11 conformance program emulated end-to-end on relocated PE32+
  const core0To11Pack = packWin32Arm64PortablePe({
    coreBytes: buildArm64Core0To11Program(),
    allowedHostSlots: CORE_0_TO_11_SLOTS,
  });
  assert.equal(core0To11Pack.ok, true);
  if (core0To11Pack.ok) {
    const rCore = runPeInArm64Emu(core0To11Pack.image, "core.exe", new Uint8Array(0));
    assert.equal(rCore.exitCode, 0);
    assert.equal(rCore.ctxProtected, true);
    assert.equal(rCore.stdout, "win32 aarch64:user\n");
  }

  // Full Phase 11 FS 12..25 conformance program emulated end-to-end on relocated PE32+
  const fsProg = buildArm64Fs12To25Program("d1");
  const fs12To25Pack = packWin32Arm64PortablePe({
    coreBytes: fsProg.coreBytes,
    rodataBytes: fsProg.rodataBytes,
    allowedHostSlots: FS_12_TO_25_SLOTS,
  });
  assert.equal(fs12To25Pack.ok, true);
  if (fs12To25Pack.ok) {
    const rFs = runPeInArm64Emu(fs12To25Pack.image, "fs.exe", new Uint8Array(0));
    assert.equal(rFs.exitCode, 0);
    assert.equal(rFs.ctxProtected, true);
    assert.equal(rFs.stdout, "FS_OK");
  }

  // Full Phase 12 Net & poll 26..32 conformance program emulated end-to-end on relocated PE32+
  const netProg = buildArm64Net26To32Program(39443);
  const net26To32Pack = packWin32Arm64PortablePe({
    coreBytes: netProg.coreBytes,
    rodataBytes: netProg.rodataBytes,
    allowedHostSlots: NET_26_TO_32_SLOTS,
  });
  assert.equal(net26To32Pack.ok, true);
  if (net26To32Pack.ok) {
    const rNet = runPeInArm64Emu(net26To32Pack.image, "net.exe", new Uint8Array(0));
    assert.equal(rNet.exitCode, 0);
    assert.equal(rNet.ctxProtected, true);
    assert.equal(rNet.stdout, "NET_OK\n");
  }

  // PR #946 security regression:
  // (a) Simultaneous poll set (0x2B000+) and directory iteration (0x2A000..0x2AFFF) do not corrupt each other.
  // (b) Closing exhausted directories (kind=4) 10 consecutive times (> 4 dir slots) via host_close frees dir slots
  //     instead of colliding with socket handles (now kind=6), and host_read on an exhausted dir returns -EBADF.
  const dpProg = buildArm64DirPollDisjointProgram(39445);
  const dpPack = packWin32Arm64PortablePe({
    coreBytes: dpProg.coreBytes,
    rodataBytes: dpProg.rodataBytes,
    allowedHostSlots: [
      "host_exit", "host_read", "host_write", "host_close",
      "host_open", "host_mkdir", "host_dir_open", "host_dir_read",
      "host_tcp_listen", "host_tcp_connect", "host_poll_create", "host_poll_ctl", "host_poll_wait",
    ],
  });
  assert.equal(dpPack.ok, true);
  if (dpPack.ok) {
    const rDp = runPeInArm64Emu(dpPack.image, "dirpoll.exe", new Uint8Array(0));
    assert.equal(rDp.exitCode, 0);
    assert.equal(rDp.ctxProtected, true);
    assert.equal(rDp.stdout, "DP_OK\n");
  }

  // Enabling `host_dir_close` (17) without `host_close` (3) must emit `slot_3_close` body
  // while leaving slot 3's trampoline trap-stamped (`brk #0xF000`) and run `host_dir_close` cleanly.
  const dirOnlyInsns = [
    0xd2800000, // mov x0, #0 (invalid dir handle -> -9 -EBADF via slot_3_close)
    (0x94000000 | (((slotOffset(17) - 4) >> 2) & 0x03ffffff)) >>> 0, // bl host_dir_close
    0xb100241f, // cmn x0, #9 (x0 == -9?)
    0x1a9f07e0, // cset w0, ne (0 if -EBADF, 1 otherwise)
    (0x94000000 | (((slotOffset(0) - 16) >> 2) & 0x03ffffff)) >>> 0, // bl host_exit
  ];
  const dirOnlyCore: number[] = [];
  for (const w of dirOnlyInsns) dirOnlyCore.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  const dirOnlyPack = packWin32Arm64PortablePe({
    coreBytes: dirOnlyCore,
    allowedHostSlots: ["host_exit", "host_dir_open", "host_dir_close"],
  });
  assert.equal(dirOnlyPack.ok, true);
  if (dirOnlyPack.ok) {
    const v = new DataView(dirOnlyPack.image.buffer, dirOnlyPack.image.byteOffset, dirOnlyPack.image.byteLength);
    assert.notEqual(v.getUint32(0x1950, true), WIN32_ARM64_BRK_WORD); // slot_3_close body emitted
    assert.equal(v.getUint32(0x3fc0, true), WIN32_ARM64_BRK_WORD);    // slot 3 trampoline stays brk #0xF000
    const rDirOnly = runPeInArm64Emu(dirOnlyPack.image, "dironly.exe", new Uint8Array(0));
    assert.equal(rDirOnly.exitCode, 0);
  }
});

const FS_12_TO_25_SLOTS: readonly string[] = [
  "host_exit", "host_read", "host_write", "host_close",
  "host_open", "host_stat", "host_fstat", "host_dir_open", "host_dir_read", "host_dir_close",
  "host_mkdir", "host_unlink", "host_rename", "host_link", "host_utimes", "host_getcwd", "host_chmod", "host_seek",
];

const NET_26_TO_32_SLOTS: readonly string[] = [
  "host_exit", "host_read", "host_write", "host_close",
  "host_tcp_listen", "host_tcp_accept", "host_tcp_connect", "host_tcp_shutdown",
  "host_poll_create", "host_poll_ctl", "host_poll_wait",
];

function buildArm64Net26To32Program(port: number): { coreBytes: number[]; rodataBytes: Uint8Array } {
  const words: number[] = [];
  const emit = (...ws: number[]): void => {
    for (const w of ws) words.push(w >>> 0);
  };
  const callSlot = (slot: number): void => {
    const pc = words.length * 4;
    const rel = (slotOffset(slot) - pc) >> 2;
    emit((0x94000000 | (rel & 0x03ffffff)) >>> 0);
  };
  const fail = (step: number): void => {
    emit((0xd2800000 | ((step & 0xffff) << 5)) >>> 0);
    callSlot(0);
  };
  const checkEq = (imm: number, step: number): void => {
    emit((0xf100001f | ((imm & 0xfff) << 10)) >>> 0, 0x54000060);
    fail(step);
  };
  const checkNeg = (immPos: number, step: number): void => {
    emit((0xb100001f | ((immPos & 0xfff) << 10)) >>> 0, 0x54000060);
    fail(step);
  };
  const checkGt0 = (step: number): void => {
    emit(0xf100001f, 0x5400006c);
    fail(step);
  };
  emit(0xa9bb7bfd, 0x910003fd, 0xa90153f3, 0xa9025bf5, 0xa90363f7, 0xf90023f9);
  emit(0xf9401415, 0x900000b3); // x21 = scratch_ptr, x19 = rodata (0x18000)
  emit(0x52800fe9, 0x72a02009, 0xb90002a9); // 127.0.0.1
  emit(0xaa1503e0, (0xd2800001 | ((port & 0xffff) << 5)) >>> 0, 0xd2800202); callSlot(26); checkGt0(1); emit(0xaa0003f6);
  emit(0xaa1503e0, (0xd2800001 | ((port & 0xffff) << 5)) >>> 0, 0xd2800202); callSlot(26); checkNeg(98, 2);
  emit(0xaa1603e0); callSlot(27); checkNeg(11, 3);
  callSlot(30); checkGt0(4); emit(0xaa0003f7);
  emit(0xaa1703e0, 0xd2800021, 0xaa1603e2, 0xd2800023, 0xd2800c84); callSlot(31); checkEq(0, 5);
  emit(0xaa1703e0, 0x910102a1, 0xd2800102, 0xd28000a3); callSlot(32); checkEq(0, 6);
  emit(0xaa1503e0, (0xd2800001 | ((port & 0xffff) << 5)) >>> 0); callSlot(28); checkGt0(7); emit(0xaa0003f8);
  emit(0xaa1703e0, 0x910102a1, 0xd2800102, 0xd2807d03); callSlot(32); checkGt0(8);
  emit(0xb94042a0); checkEq(100, 81); emit(0xb94046a0, 0x92400000); checkEq(1, 82);
  emit(0xaa1603e0); callSlot(27); checkGt0(9); emit(0xaa0003f9);
  emit(0xaa1703e0, 0xd2800021, 0xaa1903e2, 0xd2800023, 0xd2801904); callSlot(31); checkEq(0, 10);
  emit(0xaa1803e0, 0xaa1303e1, 0xd2800082); callSlot(2); checkEq(4, 11);
  emit(0xaa1703e0, 0x910102a1, 0xd2800102, 0xd2807d03); callSlot(32); checkGt0(12);
  emit(0xb94042a0); checkEq(200, 121); emit(0xb94046a0, 0x92400000); checkEq(1, 122);
  emit(0xaa1903e0, 0x910402a1, 0xd2800202); callSlot(1); checkEq(4, 13);
  emit(0xb94102a0, 0xb9400269, 0xeb09001f, 0x54000060); fail(131);
  emit(0xaa1703e0, 0xd2800061, 0xaa1903e2, 0xd2800083, 0xd2801924); callSlot(31); checkEq(0, 14);
  emit(0xaa1703e0, 0x910102a1, 0xd2800102, 0xd2807d03); callSlot(32); checkGt0(15);
  emit(0xb94042a0); checkEq(201, 151); emit(0xb94046a0, 0x927e0000); checkEq(4, 152);
  emit(0xaa1903e0, 0x91001261, 0xd2800082); callSlot(2); checkEq(4, 16);
  emit(0xaa1903e0, 0xd2800021); callSlot(29); checkEq(0, 17);
  emit(0xaa1803e0, 0x910402a1, 0xd2800202); callSlot(1); checkEq(4, 18);
  emit(0xb94102a0, 0xb9400669, 0xeb09001f, 0x54000060); fail(181);
  emit(0xaa1803e0, 0x910402a1, 0xd2800202); callSlot(1); checkEq(0, 19);
  emit(0xaa1703e0, 0xd2800041, 0xaa1903e2, 0xd2800003, 0xd2800004); callSlot(31); checkEq(0, 20);
  emit(0xaa1703e0, 0xd2800041, 0xaa1603e2, 0xd2800003, 0xd2800004); callSlot(31); checkEq(0, 21);
  emit(0xaa1903e0); callSlot(3); checkEq(0, 22);
  emit(0xaa1803e0); callSlot(3); checkEq(0, 221);
  emit(0xaa1603e0); callSlot(3); checkEq(0, 222);
  emit(0xaa1703e0); callSlot(3); checkEq(0, 223);
  emit(0xaa1503e0, (0xd2800001 | ((port & 0xffff) << 5)) >>> 0); callSlot(28); checkNeg(111, 23);
  emit(0xd284e1e0); callSlot(27); checkNeg(9, 24);
  emit(0xd284e1e0, 0xd2800021); callSlot(29); checkNeg(9, 241);
  emit(0xd2800020, 0x91002261, 0xd28000e2); callSlot(2);
  emit(0xd2800000); callSlot(0);
  emit(0xf94023f9, 0xa94363f7, 0xa9425bf5, 0xa94153f3, 0xa8c57bfd, 0xd65f03c0);
  const coreBytes: number[] = [];
  for (const w of words) coreBytes.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  return { coreBytes, rodataBytes: Buffer.from("PINGPONGNET_OK\n", "utf8") };
}

function buildArm64DirPollDisjointProgram(port: number): { coreBytes: number[]; rodataBytes: Uint8Array } {
  const words: number[] = [];
  const emit = (...ws: number[]): void => {
    for (const w of ws) words.push(w >>> 0);
  };
  const callSlot = (slot: number): void => {
    const pc = words.length * 4;
    const rel = (slotOffset(slot) - pc) >> 2;
    emit((0x94000000 | (rel & 0x03ffffff)) >>> 0);
  };
  const fail = (step: number): void => {
    emit((0xd2800000 | ((step & 0xffff) << 5)) >>> 0);
    callSlot(0);
  };
  const checkEq = (imm: number, step: number): void => {
    emit((0xf100001f | ((imm & 0xfff) << 10)) >>> 0, 0x54000060);
    fail(step);
  };
  const checkNeg = (immPos: number, step: number): void => {
    emit((0xb100001f | ((immPos & 0xfff) << 10)) >>> 0, 0x54000060);
    fail(step);
  };
  const checkGt0 = (step: number): void => {
    emit(0xf100001f, 0x5400006c);
    fail(step);
  };
  // rodata at 0x18000: "d2/a" (0..3, prefix "d2" is 0..1), "DP_OK\n" (4..9)
  emit(0xa9bb7bfd, 0x910003fd, 0xa90153f3, 0xa9025bf5, 0xa90363f7, 0xf90023f9);
  emit(0xf9401415, 0x900000b3); // x21 = scratch, x19 = rodata (0x18000)
  emit(0x52800fe9, 0x72a02009, 0xb90002a9); // 127.0.0.1
  // 1. mkdir("d2", 0755) + open("d2/a", CREAT|WRONLY=0x12, 0644) + close
  emit(0xaa1303e0, 0xd2800041, 0xd2803da2); callSlot(18);
  emit(0xaa1303e0, 0xd2800081, 0xd2800242, 0xd2803483); callSlot(12); checkGt0(9); callSlot(3); checkEq(0, 91);
  // 2. listen + poll_create + poll_ctl(ADD listen_h, IN, tag=333)
  emit(0xaa1503e0, (0xd2800001 | ((port & 0xffff) << 5)) >>> 0, 0xd2800102); callSlot(26); checkGt0(1); emit(0xaa0003f6);
  callSlot(30); checkGt0(2); emit(0xaa0003f7);
  emit(0xaa1703e0, 0xd2800021, 0xaa1603e2, 0xd2800023, 0xd28029a4); callSlot(31); checkEq(0, 3);
  // 3. Connect client so listen_h becomes readable in poll set
  emit(0xaa1503e0, (0xd2800001 | ((port & 0xffff) << 5)) >>> 0); callSlot(28); checkGt0(4); emit(0xaa0003f8);
  // 4. Loop 10 times: dir_open("d2") -> drain dir_read until 0 (EOF, kind=4) -> verify host_read(dir_h)==-9 -> host_close(dir_h)==0
  emit(0xd2800019); // x25 = 0 (loop counter)
  const loopStart = words.length * 4;
  emit(0xaa1303e0, 0xd2800041); callSlot(15); checkGt0(10); emit(0xaa0003f4); // x20 = dir_h
  const drainStart = words.length * 4;
  emit(0xaa1403e0, 0x910402a1, 0xd2800802); callSlot(16); // dir_read(dir_h, scratch+0x100, 64)
  emit(0xf100001f); // cmp x0, #0
  const backDrain = (drainStart - words.length * 4) >> 2;
  emit((0x5400000c | ((backDrain & 0x7ffff) << 5)) >>> 0); // b.gt drainStart
  checkEq(0, 11);
  // Repeated host_dir_read on exhausted dir_h (kind=4) MUST return 0 (EOF), never -EBADF.
  emit(0xaa1403e0, 0x910402a1, 0xd2800802); callSlot(16); checkEq(0, 14);
  // Exhausted dir_h (kind=4) MUST return -EBADF (-9) from host_read (not treated as socket!)
  emit(0xaa1403e0, 0x910402a1, 0xd2800102); callSlot(1); checkNeg(9, 12);
  // host_close(dir_h) MUST free dir slot and return 0
  emit(0xaa1403e0); callSlot(3); checkEq(0, 13);
  emit(0x91000739, 0xf1002b3f); // add x25, x25, #1; cmp x25, #10
  const backLoop = (loopStart - words.length * 4) >> 2;
  emit((0x5400000b | ((backLoop & 0x7ffff) << 5)) >>> 0); // b.lt loopStart
  // Passing poll_h (kind=5) or listen_h (kind=6) to host_dir_read MUST return -EBADF (-9) without corrupting handle kind!
  emit(0xaa1703e0, 0x910402a1, 0xd2800802); callSlot(16); checkNeg(9, 15);
  emit(0xaa1603e0, 0x910402a1, 0xd2800802); callSlot(16); checkNeg(9, 16);
  // 5. Poll set (0x2B000+) MUST still be intact and report listen_h readable with tag=333!
  emit(0xaa1703e0, 0x910102a1, 0xd2800102, 0xd2807d03); callSlot(32); checkGt0(20);
  emit(0xb94042a0); checkEq(333, 21);
  // 6. Close handles + print "DP_OK\n"
  emit(0xaa1803e0); callSlot(3); checkEq(0, 22);
  emit(0xaa1603e0); callSlot(3); checkEq(0, 23);
  emit(0xaa1703e0); callSlot(3); checkEq(0, 24);
  emit(0xd2800020, 0x91001261, 0xd28000c2); callSlot(2);
  emit(0xd2800000); callSlot(0);
  emit(0xf94023f9, 0xa94363f7, 0xa9425bf5, 0xa94153f3, 0xa8c57bfd, 0xd65f03c0);
  const coreBytes: number[] = [];
  for (const w of words) coreBytes.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  return { coreBytes, rodataBytes: Buffer.from("d2/aDP_OK\n", "utf8") };
}

function buildArm64Fs12To25Program(baseDir: string): { coreBytes: number[]; rodataBytes: Uint8Array } {
  const insns: number[] = [];
  const fixups: number[] = [];
  const emit = (...ws: number[]): void => {
    for (const w of ws) insns.push(w >>> 0);
  };
  const callSlot = (slotIdx: number): void => {
    const curOff = insns.length * 4;
    const imm26 = ((slotOffset(slotIdx) - curOff) >> 2) & 0x03ffffff;
    emit((0x94000000 | imm26) >>> 0);
  };
  const fail = (code: number): void => {
    emit(0xd2800000 | ((code & 0xffff) << 5));
    fixups.push(insns.length);
    emit(0x14000000);
  };
  const checkEq = (reg: number, imm: number, code: number): void => {
    emit(0xf100001f | ((imm & 0xfff) << 10) | ((reg & 31) << 5));
    emit(0x54000060);
    fail(code);
  };
  const checkZero = (code: number): void => { emit(0xb4000060); fail(code); };
  const checkPos = (code: number): void => { emit(0xf100001f, 0x5400006c); fail(code); };
  const checkNeg = (code: number): void => { emit(0xb7f80060); fail(code); };
  const movImm = (reg: number, imm: number): void => emit((0xd2800000 | ((imm & 0xffff) << 5) | (reg & 31)) >>> 0);
  const rodataBytes = new Uint8Array(512);
  const enc = new TextEncoder();
  const putS = (at: number, s: string): { at: number; len: number } => {
    const b = enc.encode(s);
    rodataBytes.set(b, at);
    return { at, len: b.length };
  };
  const sD = putS(0, baseDir);
  const sF1 = putS(96, `${baseDir}/a.txt`);
  const sF2 = putS(192, `${baseDir}/b.txt`);
  const sF3 = putS(288, `${baseDir}/c.txt`);
  const sHi = putS(384, "hello");
  const sWo = putS(400, "world");
  const sOk = putS(416, "FS_OK");
  const loadStr = (regPtr: number, regLen: number, s: { at: number; len: number }): void => {
    emit((0x91000260 | ((s.at & 0xfff) << 10) | (regPtr & 31)) >>> 0);
    movImm(regLen, s.len);
  };
  emit(0x900000b3, 0xf9401415); // adrp x19, #0x14000 (.rodata), ldr x21, [x0, #40] (scratch_ptr)
  // Zero-length host_getcwd(buf, 0) must return -34 (-ERANGE), never positive required length
  emit(0xaa1503e0); movImm(1, 0); callSlot(23); emit(0xb100881f, 0x54000060); fail(31); // cmn x0, #34; b.eq +12
  emit(0xaa1503e0); movImm(1, 128); callSlot(23); checkPos(1);
  loadStr(0, 1, sD); movImm(2, 0o755); callSlot(18); checkZero(2);
  loadStr(0, 1, sF1); movImm(2, 0x32); movImm(3, 0o644); callSlot(12); checkPos(3); emit(0xaa0003f4);
  emit(0xaa1403e0); loadStr(1, 2, sHi); callSlot(2); checkEq(0, 5, 4);
  emit(0xaa1403e0, 0xaa1503e1); callSlot(14); checkZero(5);
  emit(0xf94002a0); checkEq(0, 5, 6);
  emit(0xb9400ea0); checkEq(0, 8, 7);
  emit(0xaa1403e0); movImm(1, 0); movImm(2, 0); callSlot(25); checkZero(8);
  emit(0xaa1403e0); callSlot(3); checkZero(9);
  emit(0xaa1403e0); callSlot(3); checkNeg(10);
  loadStr(0, 1, sF1); movImm(2, 0x43); movImm(3, 0); callSlot(12); checkPos(11); emit(0xaa0003f4);
  emit(0xaa1403e0); loadStr(1, 2, sWo); callSlot(2); checkEq(0, 5, 12);
  emit(0xaa1403e0); movImm(1, 0); movImm(2, 0); callSlot(25); checkZero(13);
  emit(0xaa1403e0, 0xaa1503e1); movImm(2, 32); callSlot(1); checkEq(0, 10, 14);
  emit(0xaa1403e0); callSlot(3); checkZero(15);
  loadStr(0, 1, sF1); emit(0xd29e2002, 0xf2aca7e2, 0x91019043); callSlot(22); checkZero(16);
  loadStr(0, 1, sF1); emit(0xaa1503e2); movImm(3, 1); callSlot(13); checkZero(17);
  emit(0xf94002a0); checkEq(0, 10, 18);
  loadStr(0, 1, sF1); movImm(2, 0o444); callSlot(24); checkZero(19);
  // Verify stat on read-only file returns mode 0o444 (0x124)
  loadStr(0, 1, sF1); emit(0xaa1503e2); movImm(3, 1); callSlot(13); checkZero(32);
  emit(0xb9400aa0); checkEq(0, 0o444, 33); // ldr w0, [x21, #8] == 0o444
  loadStr(0, 1, sF1); movImm(2, 0o644); callSlot(24); checkZero(20);
  loadStr(0, 1, sF1); loadStr(2, 3, sF2); callSlot(20); checkZero(21);
  loadStr(0, 1, sF2); loadStr(2, 3, sF3); movImm(4, 0); callSlot(21); checkZero(22);
  loadStr(0, 1, sF2); callSlot(15); checkNeg(23);
  loadStr(0, 1, sD); callSlot(15); checkPos(24); emit(0xaa0003f4);
  // Zero-length & undersized (1 B) host_dir_read must return -22 (-EINVAL) without consuming the pending entry!
  emit(0xaa1403e0, 0xaa1503e1); movImm(2, 0); callSlot(16); emit(0xb100581f, 0x54000060); fail(34);
  emit(0xaa1403e0, 0xaa1503e1); movImm(2, 1); callSlot(16); emit(0xb100581f, 0x54000060); fail(35);
  // Retrying with 64 B must emit entry #1 ending with '\n' (0x0a), then entry #2 ending with '\n' (0x0a)
  emit(0xaa1403e0, 0xaa1503e1); movImm(2, 64); callSlot(16); checkPos(25);
  emit(0xd1000409, 0x38696aa9); checkEq(9, 0x0a, 36); // sub x9, x0, #1; ldrb w9, [x21, x9] == '\n'
  emit(0xaa1403e0, 0xaa1503e1); movImm(2, 64); callSlot(16); checkPos(37);
  emit(0xd1000409, 0x38696aa9); checkEq(9, 0x0a, 38); // sub x9, x0, #1; ldrb w9, [x21, x9] == '\n'
  emit(0xaa1403e0); callSlot(17); checkZero(26);
  loadStr(0, 1, sF2); movImm(2, 0); callSlot(19); checkZero(27);
  loadStr(0, 1, sF3); movImm(2, 0); callSlot(19); checkZero(28);
  loadStr(0, 1, sD); movImm(2, 1); callSlot(19); checkZero(29);
  movImm(0, 1); loadStr(1, 2, sOk); callSlot(2);
  movImm(0, 0);
  const exitIdx = insns.length;
  for (const idx of fixups) insns[idx] = (0x14000000 | ((exitIdx - idx) & 0x03ffffff)) >>> 0;
  callSlot(0);
  const coreBytes: number[] = [];
  for (const w of insns) coreBytes.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  return { coreBytes, rodataBytes };
}

const CORE_0_TO_11_SLOTS: readonly string[] = [
  "host_exit", "host_write", "host_close", "host_mem_alloc", "host_mem_free",
  "host_clock_mono_ns", "host_clock_wall_ns", "host_sleep_ns",
  "host_get_random", "host_sys_info", "host_user_name",
];

function buildArm64Core0To11Program(): number[] {
  const insns: number[] = [];
  const emit = (w: number): void => {
    insns.push(w >>> 0);
  };
  const blSlot = (slotIdx: number): void => {
    const curOff = insns.length * 4;
    const imm26 = ((slotOffset(slotIdx) - curOff) >> 2) & 0x03ffffff;
    emit((0x94000000 | imm26) >>> 0);
  };
  const failFixups: Array<{ idx: number; cond: number }> = [];
  const bCondFail = (cond: number): void => {
    failFixups.push({ idx: insns.length, cond });
    emit(0x54000000 | cond);
  };
  emit(0xf9401413); // ldr x19, [x0, #40] (scratch_ptr)
  emit(0xaa1303e0); emit(0xd2800401); blSlot(10); // host_sys_info(x19, 32)
  emit(0xf100041f); bCondFail(0xb);
  emit(0xf100801f); bCondFail(0x8);
  emit(0xaa0003f4); // x20 = sys_info len
  emit(0x52800741); emit(0x39008261); // scratch[32] = ':'
  emit(0x52800141); emit(0x39009661); // scratch[37] = '\n'
  emit(0x91008660); emit(0xd2800081); blSlot(11); // host_user_name(x19+33, 4)
  emit(0xf100101f); bCondFail(0x1);
  blSlot(6); emit(0xf100001f); bCondFail(0x0); emit(0xaa0003f5); // clock_mono_ns -> x21
  blSlot(7); emit(0xf100001f); bCondFail(0x0); // clock_wall_ns > 0
  emit(0xd2909000); emit(0xf2a003c0); blSlot(8); emit(0xf100001f); bCondFail(0x1); // sleep_ns(2ms)
  blSlot(6); emit(0xeb15001f); bCondFail(0x3); // monotonic >= x21
  emit(0x91010260); emit(0xd2800401); blSlot(9); emit(0xf100801f); bCondFail(0x1); // get_random(32)
  emit(0xd2820000); blSlot(4); emit(0xf100001f); bCondFail(0xd); emit(0xaa0003f6); // mem_alloc(4096) -> x22
  emit(0xaa1603e0); emit(0xd2800201); blSlot(9); emit(0xf100401f); bCondFail(0x1); // get_random into heap
  emit(0xd2800541); emit(0xf90002c1); emit(0xf94002c2); emit(0xf100a85f); bCondFail(0x1); // heap rw
  emit(0xaa1603e0); emit(0xd2820001); blSlot(5); emit(0xf100001f); bCondFail(0x1); // mem_free
  emit(0xd2800000); blSlot(3); emit(0xb100241f); bCondFail(0x1); // close(0) == -9
  emit(0xd2800060); emit(0xf2a00020); blSlot(3); emit(0xb100241f); bCondFail(0x1); // close(0x10003) == -9
  emit(0xd2800020); emit(0xaa1303e1); emit(0xaa1403e2); blSlot(2);
  emit(0xd2800020); emit(0x91008261); emit(0xd28000c2); blSlot(2);
  emit(0xd2800000); blSlot(0);
  const failIdx = insns.length;
  emit(0xd2800020); blSlot(0);
  for (const f of failFixups) {
    const imm19 = (failIdx - f.idx) & 0x7ffff;
    insns[f.idx] = (0x54000000 | (imm19 << 5) | f.cond) >>> 0;
  }
  const out: number[] = [];
  for (const w of insns) out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  return out;
}

test(
  "win32-aarch64 native non-admin execution, ACG+ASLR, CRT quoting, timeout, faults, and RtlVirtualUnwind",
  { skip: !IS_WIN32_ARM64 && !REQUIRE_WIN32_ARM64 },
  () => {
    assert.equal(
      IS_WIN32_ARM64,
      true,
      `ZERO_REQUIRE_WIN32_ARM64=1 requires win32/arm64 host (got ${process.platform}/${process.arch})`,
    );
    const helper = ensureWin32GuestExecHelper();

    // 1. Identical OS-free `echo` core with UTF-8 + spaces + CRT backslash-quote args under ACG + ASLR
    const echoRun = runWin32Arm64PortableNative({
      coreBytes: parseArm64PilotBytes(PORTABLE_ECHO_ARM64),
      allowedHostSlots: PORTABLE_ECHO_ARM64.allowedHostSlots,
      args: ["hello", "from win32 arm64", "café", "C:\\foo bar\\", 'a"b', 'a\\"b', 'a\\\\"b'],
      debugEvents: true,
      helperPath: helper,
    });
    assert.equal(echoRun.ok, true);
    assert.equal(echoRun.outcome, "exited");
    assert.equal(echoRun.exit, 0);
    assert.equal(echoRun.stdout, 'hello from win32 arm64 café C:\\foo bar\\ a"b a\\"b a\\\\"b\n');
    assert.equal(echoRun.acgApplied, true);
    assert.equal(echoRun.forceRelocApplied, true);
    assert.equal(echoRun.relocated, true);
    assert.equal(echoRun.receipt?.target, "win32-aarch64");
    assert.equal(echoRun.receipt?.launcher_policy, "win32-job-acg");

    // 2. Identical OS-free `cat` core with streaming stdin > maxOutputBytes
    const catRun = runWin32Arm64PortableNative({
      coreBytes: parseArm64PilotBytes(PORTABLE_CAT_ARM64),
      allowedHostSlots: PORTABLE_CAT_ARM64.allowedHostSlots,
      stdin: "hello from win32-aarch64 native cat!\nline 2\n",
      helperPath: helper,
    });
    assert.equal(catRun.ok, true);
    assert.equal(catRun.outcome, "exited");
    assert.equal(catRun.exit, 0);
    assert.equal(catRun.stdout, "hello from win32-aarch64 native cat!\nline 2\n");

    // 3. Framed ARM64 core normal run
    const framedRun = runWin32Arm64PortableNative({
      coreBytes: FRAMED_WRITE_CORE_ARM64,
      rodataBytes: [0x41],
      allowedHostSlots: ["host_exit", "host_write"],
      helperPath: helper,
    });
    assert.equal(framedRun.ok, true);
    assert.equal(framedRun.outcome, "exited");
    assert.equal(framedRun.exit, 0);
    assert.equal(framedRun.stdout, "A");

    // 3b. Phase 10 full Core 0..11 native conformance on win32-aarch64
    const core0To11Run = runWin32Arm64PortableNative({
      coreBytes: buildArm64Core0To11Program(),
      allowedHostSlots: CORE_0_TO_11_SLOTS,
      helperPath: helper,
    });
    assert.equal(core0To11Run.ok, true, core0To11Run.error);
    assert.equal(core0To11Run.outcome, "exited");
    assert.equal(core0To11Run.exit, 0);
    assert.equal(core0To11Run.stdout, "win32 aarch64:user\n");

    // 3d. Phase 12 full Net & poll 26..32 loopback native conformance on win32-aarch64
    const netProgNative = buildArm64Net26To32Program(39443);
    const net26To32Run = runWin32Arm64PortableNative({
      coreBytes: netProgNative.coreBytes,
      rodataBytes: netProgNative.rodataBytes,
      allowedHostSlots: NET_26_TO_32_SLOTS,
      helperPath: helper,
    });
    assert.equal(net26To32Run.ok, true, net26To32Run.error);
    assert.equal(net26To32Run.outcome, "exited");
    assert.equal(net26To32Run.exit, 0);
    assert.equal(net26To32Run.stdout, "NET_OK\n");

    // 3c. Phase 11 full FS 12..25 native conformance on win32-aarch64
    const fsNativeDir = mkdtempSync(join(tmpdir(), "zl-winarm64-fs-"));
    try {
      const fsNative = buildArm64Fs12To25Program(join(fsNativeDir, "d1"));
      const fsRun = runWin32Arm64PortableNative({
        coreBytes: fsNative.coreBytes,
        rodataBytes: fsNative.rodataBytes,
        allowedHostSlots: FS_12_TO_25_SLOTS,
        helperPath: helper,
      });
      assert.equal(fsRun.ok, true, fsRun.error);
      assert.equal(fsRun.outcome, "exited");
      assert.equal(fsRun.exit, 0);
      assert.equal(fsRun.stdout, "FS_OK");
    } finally {
      rmSync(fsNativeDir, { recursive: true, force: true });
    }

    // 4. Job Object wall-clock timeout enforcement
    const timeoutRun = runWin32Arm64PortableNative({
      coreBytes: INFINITE_LOOP_CORE_ARM64,
      allowedHostSlots: ["host_exit"],
      timeoutMs: 300,
      helperPath: helper,
    });
    assert.equal(timeoutRun.ok, true);
    assert.equal(timeoutRun.outcome, "timeout");

    // 5. Hardware trap, RO `.ctx` fault, runtime `check_out_buf` `-14`, and live `RtlVirtualUnwind`
    const tmp = mkdtempSync(join(tmpdir(), "zero-win32-arm64-hw-"));
    try {
      const catPacked = packWin32Arm64PortablePe({
        coreBytes: parseArm64PilotBytes(PORTABLE_CAT_ARM64),
        allowedHostSlots: ["host_exit", "host_read", "host_write"],
      });
      assert.equal(catPacked.ok, true);
      if (!catPacked.ok) return;

      // (a) Disabled slot 1 trampoline (`0x3FE0..0x3FEF` filled with `brk #0xF000`)
      const trapImg = Uint8Array.from(catPacked.image);
      const trapView = new DataView(trapImg.buffer);
      for (let off = 0x3fe0; off < 0x3ff0; off += 4) {
        trapView.setUint32(off, WIN32_ARM64_BRK_WORD, true);
      }
      const trapExe = join(tmp, "trap.exe");
      writeFileSync(trapExe, trapImg);

      const trapDbg = parseWin32GuestExecJson(
        spawnSync(helper, ["--debug-events", "--", trapExe], { encoding: "utf8" }).stdout,
      );
      assert.equal(trapDbg.outcome, "trap");
      assert.equal(trapDbg.faultCode, "0x80000003");
      assert.equal(trapDbg.faultInImage, true);
      assert.equal(trapDbg.faultRva, "0x3FE0");

      const trapVeh = parseWin32GuestExecJson(
        spawnSync(helper, ["--", trapExe], { encoding: "utf8" }).stdout,
      );
      assert.equal(trapVeh.outcome, "trap");
      assert.equal(trapVeh.faultCode, "0x80000003");

      // (b) Write into hardware PAGE_READONLY `.ctx` (`str w1, [x0, #0]; ret`)
      const roImg = Uint8Array.from(catPacked.image);
      roImg.set(mustHex("01 00 00 b9 c0 03 5f d6"), 0x4000);
      const roExe = join(tmp, "rofault.exe");
      writeFileSync(roExe, roImg);

      const roDbg = parseWin32GuestExecJson(
        spawnSync(helper, ["--debug-events", "--", roExe], { encoding: "utf8" }).stdout,
      );
      assert.equal(roDbg.outcome, "fault");
      assert.equal(roDbg.faultCode, "0xC0000005");
      assert.equal(roDbg.faultInImage, true);
      assert.equal(roDbg.faultRva, "0x4000");

      const roVeh = parseWin32GuestExecJson(
        spawnSync(helper, ["--", roExe], { encoding: "utf8" }).stdout,
      );
      assert.equal(roVeh.outcome, "fault");
      assert.equal(roVeh.faultCode, "0xC0000005");

      // (c) Runtime `check_out_buf`: hostile core calls `host_read(0, &HostContext, 16)` -> `-14` (`-EFAULT`)
      const outBufImg = Uint8Array.from(catPacked.image);
      outBufImg.set(
        mustHex(`
          e1 03 00 aa ; 4000: mov x1, x0 (&HostContext)
          00 00 80 d2 ; 4004: mov x0, #0 (STDIN)
          02 02 80 d2 ; 4008: mov x2, #16
          f5 ff ff 97 ; 400c: bl -0x2c -> 0x3FE0 (host_read)
          e0 03 00 cb ; 4010: neg x0, x0 -> 14
          f7 ff ff 97 ; 4014: bl -0x24 -> 0x3FF0 (host_exit)
        `),
        0x4000,
      );
      const outBufExe = join(tmp, "outbuf.exe");
      writeFileSync(outBufExe, outBufImg);
      const outBufRun = parseWin32GuestExecJson(
        spawnSync(helper, ["--", outBufExe], { encoding: "utf8", input: "abc" }).stdout,
      );
      assert.equal(outBufRun.outcome, "exited");
      assert.equal(outBufRun.exit, 14);

      // (d) Native ARM64 `RtlVirtualUnwind` crossing `slot_2_write` (fault at 0x1508, CONTEXT.Pc at 0x150C, ehandler=true)
      //     -> framed `core_main` (0x4018) -> `_start` (0x1130)!
      const framedPacked = packWin32Arm64PortablePe({
        coreBytes: FRAMED_WRITE_CORE_ARM64,
        rodataBytes: [0x41],
        allowedHostSlots: ["host_exit", "host_write"],
      });
      assert.equal(framedPacked.ok, true);
      if (!framedPacked.ok) return;
      const unwindImg = Uint8Array.from(framedPacked.image);
      new DataView(unwindImg.buffer).setUint32(0x1508, WIN32_ARM64_BRK_WORD, true); // brk #0xF000 right after slot_2_write prolog
      const unwindExe = join(tmp, "unwind_seam.exe");
      writeFileSync(unwindExe, unwindImg);

      const unwindRun = parseWin32GuestExecJson(
        spawnSync(helper, ["--unwind-probe", "--", unwindExe], { encoding: "utf8" }).stdout,
      );
      assert.equal(unwindRun.outcome, "trap");
      assert.equal(unwindRun.faultRva, "0x1508");
      assert.ok(unwindRun.unwindFrames !== undefined && unwindRun.unwindFrames.length >= 3);
      // On Windows ARM64, `CONTEXT.Pc` advances 4 bytes past `brk #0xF000` (0x1508 + 4 = 0x150C),
      // mirroring Windows x64 advancing `Rip` 1 byte past `int3`.
      assert.equal(unwindRun.unwindFrames[0]?.rva, "0x150C");
      assert.equal(unwindRun.unwindFrames[0]?.hasPdata, true);
      assert.equal(unwindRun.unwindFrames[0]?.hasEhandler, true);
      assert.equal(unwindRun.unwindFrames[1]?.rva, "0x4018");
      assert.equal(unwindRun.unwindFrames[1]?.hasPdata, true);
      assert.equal(unwindRun.unwindFrames[2]?.rva, "0x1130");
      assert.equal(unwindRun.unwindFrames[2]?.hasPdata, true);

      // (e) Oversized `.xdata` frame (`alloc_l` = 128 KiB > 64 KiB copied stack window):
      //     `guest-exec-win32` must validate unwind bounds BEFORE calling `RtlVirtualUnwind`
      //     and stop cleanly at frame 0 without reading past copied memory.
      const bigUwImg = Uint8Array.from(unwindImg);
      const bigView = new DataView(bigUwImg.buffer);
      const pdataRva = bigView.getUint32(0x80 + 4 + 20 + 112 + 3 * 8, true);
      const pdataSize = bigView.getUint32(0x80 + 4 + 20 + 112 + 3 * 8 + 4, true);
      let patchedSlot2 = false;
      for (let off = pdataRva; off + 8 <= pdataRva + pdataSize; off += 8) {
        const begin = bigView.getUint32(off, true);
        if (begin === 0x1500) {
          const xdataRva = bigView.getUint32(off + 4, true);
          const oldHdr = bigView.getUint32(xdataRva, true);
          // Keep FunctionLength + X=0, E=0, CodeWords=2; write `alloc_l` for 0x2000 * 16 = 128 KiB.
          const newHdr = ((oldHdr & 0x3ffff) | (2 << 27)) >>> 0;
          bigView.setUint32(xdataRva, newHdr, true);
          bigUwImg.set([0xe0, 0x00, 0x20, 0x00, 0xe4, 0xe4, 0xe4, 0xe4], xdataRva + 4);
          patchedSlot2 = true;
          break;
        }
      }
      assert.equal(patchedSlot2, true);
      const bigUwExe = join(tmp, "oversized_unwind.exe");
      writeFileSync(bigUwExe, bigUwImg);
      const bigUwRun = parseWin32GuestExecJson(
        spawnSync(helper, ["--unwind-probe", "--", bigUwExe], { encoding: "utf8" }).stdout,
      );
      assert.equal(bigUwRun.ok, true);
      assert.equal(bigUwRun.outcome, "trap");
      assert.equal(bigUwRun.faultRva, "0x1508");
      assert.equal(bigUwRun.unwindFrames?.length, 1);
    } finally {
      rmSync(tmp, { recursive: true, force: true });
    }
  },
);

test("ARM64 unwind sequence validator refreshes FP on register restores before set_fp / add_fp", (t) => {
  const ccProbe = spawnSync("clang", ["--version"], { encoding: "utf8" });
  if (ccProbe.status !== 0) {
    t.skip("clang not available on host");
    return;
  }
  const src = readFileSync("native/guest-exec-win32.c", "utf8");
  const extractFn = (sig: string): string => {
    const start = src.indexOf(sig);
    assert.ok(start >= 0, `could not locate ${sig} in native/guest-exec-win32.c`);
    const bodyOpen = src.indexOf("{", start);
    assert.ok(bodyOpen >= 0);
    let depth = 0;
    let end = -1;
    for (let i = bodyOpen; i < src.length; i++) {
      if (src[i] === "{") depth++;
      else if (src[i] === "}") {
        depth--;
        if (depth === 0) {
          end = i + 1;
          break;
        }
      }
    }
    assert.ok(end > bodyOpen, `unterminated function ${sig}`);
    return src.slice(start, end);
  };

  const fnRangeValid = extractFn("static bool is_local_stack_range_valid(");
  const fnValidateSeq = extractFn("static bool validate_arm64_unwind_sequence(");
  const harness = `
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
  uint64_t Sp;
  uint64_t Fp;
} CONTEXT;

${fnRangeValid}

${fnValidateSeq}

int main(void) {
  static uint8_t local_stack[16 * 4096];
  memset(local_stack, 0, sizeof(local_stack));
  bool page_valid[16];
  for (int i = 0; i < 16; i++) page_valid[i] = true;
  uint64_t lo = (uint64_t)(uintptr_t)local_stack;
  uint64_t hi = lo + sizeof(local_stack);

  CONTEXT walk;
  walk.Sp = lo + 256;
  walk.Fp = lo + 512; // Valid initial FP inside local_stack

  // Write an out-of-bounds attacker FP at [Sp + 0] and [Sp + 8]
  uint64_t bad_fp = 0x1000ULL;
  memcpy(local_stack + 256, &bad_fp, sizeof(bad_fp));
  memcpy(local_stack + 264, &bad_fp, sizeof(bad_fp));

  // 1. save_fplr [sp+0] (0x40) -> set_fp (0xE1) -> end (0xE4): MUST reject OOB restored FP!
  const uint8_t c1[] = { 0x40, 0xE1, 0xE4 };
  if (validate_arm64_unwind_sequence(c1, sizeof(c1), 0, &walk, lo, hi, page_valid)) {
    fprintf(stderr, "FAIL: save_fplr + set_fp reused stale FP\\n");
    return 1;
  }

  // 2. save_fplr_x [sp, #-16]! (0x81) -> add_fp #16 (0xE2, 0x02) -> end (0xE4): MUST reject!
  const uint8_t c2[] = { 0x81, 0xE2, 0x02, 0xE4 };
  if (validate_arm64_unwind_sequence(c2, sizeof(c2), 0, &walk, lo, hi, page_valid)) {
    fprintf(stderr, "FAIL: save_fplr_x + add_fp reused stale FP\\n");
    return 2;
  }

  // 3. save_regp x29,x30 [sp+0] (X=10: 0xCA, 0x80) -> set_fp (0xE1) -> end (0xE4): MUST reject!
  const uint8_t c3[] = { 0xCA, 0x80, 0xE1, 0xE4 };
  if (validate_arm64_unwind_sequence(c3, sizeof(c3), 0, &walk, lo, hi, page_valid)) {
    fprintf(stderr, "FAIL: save_regp(x29,x30) + set_fp reused stale FP\\n");
    return 3;
  }

  // 4. save_regp x28,x29 [sp+0] (X=9: 0xCA, 0x40 -> x29 at [sp+8]) -> set_fp -> end: MUST reject!
  const uint8_t c4[] = { 0xCA, 0x40, 0xE1, 0xE4 };
  if (validate_arm64_unwind_sequence(c4, sizeof(c4), 0, &walk, lo, hi, page_valid)) {
    fprintf(stderr, "FAIL: save_regp(x28,x29) + set_fp reused stale FP\\n");
    return 4;
  }

  // 5. save_reg x29 [sp+0] (X=10: 0xD2, 0x80) -> set_fp -> end: MUST reject!
  const uint8_t c5[] = { 0xD2, 0x80, 0xE1, 0xE4 };
  if (validate_arm64_unwind_sequence(c5, sizeof(c5), 0, &walk, lo, hi, page_valid)) {
    fprintf(stderr, "FAIL: save_reg(x29) + set_fp reused stale FP\\n");
    return 5;
  }

  // 6. save_reg_x x29 [sp, #-8]! (X=10: 0xD5, 0x40) -> set_fp -> end: MUST reject!
  const uint8_t c6[] = { 0xD5, 0x40, 0xE1, 0xE4 };
  if (validate_arm64_unwind_sequence(c6, sizeof(c6), 0, &walk, lo, hi, page_valid)) {
    fprintf(stderr, "FAIL: save_reg_x(x29) + set_fp reused stale FP\\n");
    return 6;
  }

  // 7. save_lrpair x29,x30 [sp+0] (X=5: 0xD7, 0x40) -> set_fp -> end: MUST reject!
  const uint8_t c7[] = { 0xD7, 0x40, 0xE1, 0xE4 };
  if (validate_arm64_unwind_sequence(c7, sizeof(c7), 0, &walk, lo, hi, page_valid)) {
    fprintf(stderr, "FAIL: save_lrpair(x29,x30) + set_fp reused stale FP\\n");
    return 7;
  }

  // 8. Positive control: canonical set_fp BEFORE save_fplr_x (even with unrelocated guest FP on stack) MUST pass!
  const uint8_t c8[] = { 0xE1, 0x81, 0xE4 };
  if (!validate_arm64_unwind_sequence(c8, sizeof(c8), 0, &walk, lo, hi, page_valid)) {
    fprintf(stderr, "FAIL: canonical set_fp + save_fplr_x should pass\\n");
    return 8;
  }

  // 9. Positive control: save_fplr restoring a valid in-window FP followed by set_fp MUST pass!
  uint64_t good_fp = lo + 1024;
  memcpy(local_stack + 256, &good_fp, sizeof(good_fp));
  if (!validate_arm64_unwind_sequence(c1, sizeof(c1), 0, &walk, lo, hi, page_valid)) {
    fprintf(stderr, "FAIL: save_fplr(valid_fp) + set_fp should pass\\n");
    return 9;
  }

  return 0;
}
`;
  const tmp = mkdtempSync(join(tmpdir(), "zero-arm64-unwind-test-"));
  try {
    const cPath = join(tmp, "unwind_test.c");
    const binPath = join(tmp, process.platform === "win32" ? "unwind_test.exe" : "unwind_test");
    writeFileSync(cPath, harness);
    const comp = spawnSync("clang", ["-std=c11", "-O2", "-Wall", "-Wextra", "-Werror", cPath, "-o", binPath], {
      encoding: "utf8",
    });
    assert.equal(comp.status, 0, `clang compile failed: ${comp.stderr}`);
    const run = spawnSync(binPath, [], { encoding: "utf8" });
    assert.equal(
      run.status,
      0,
      `unwind harness failed (exit ${String(run.status)}): ${run.stderr ?? run.error?.message ?? ""}`,
    );
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
