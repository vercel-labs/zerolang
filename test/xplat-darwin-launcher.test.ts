import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import {
  DARWIN_ARM64_LAYOUT,
  DARWIN_ARM64_SHIM_CHUNKS,
  DARWIN_CS_FLAGS,
  DARWIN_MAX_TOTAL_SHIM_BYTES,
  PORTABLE_CAT_ARM64,
  PORTABLE_ECHO_ARM64,
  buildDarwinDisabledSlotCore,
  buildDarwinSeatbeltProfile,
  buildDarwinTimeoutLoopCore,
  deriveDarwinSyscallAllowlist,
  inspectMachoSignatureFlags,
  isSafeSeatbeltPath,
  packDarwinArm64PortableMachO,
  parseArm64PilotBytes,
  verifyDarwinArm64MachORederivation,
  parseDarwinGuestExecJson,
  runDarwinPortableNative,
  slotOffset,
  verifyDarwinAbiSeam,
  type DarwinShimChunk,
} from "../src/xplat/index.ts";

test("verifyDarwinAbiSeam proves all 54 Darwin AArch64 shim chunks and derives minimal BSD syscalls", () => {
  const seam = verifyDarwinAbiSeam();
  assert.equal(seam.ok, true, seam.ok ? "" : seam.message);
  if (!seam.ok) return;

  assert.equal(seam.chunksVerified, DARWIN_ARM64_SHIM_CHUNKS.length);
  assert.ok(seam.totalAuditedBytes <= DARWIN_MAX_TOTAL_SHIM_BYTES, `total=${String(seam.totalAuditedBytes)}`);
  assert.ok(seam.maxThunkBytes <= 128, `maxThunk=${String(seam.maxThunkBytes)}`);
  assert.ok(seam.allProvedSyscalls.length >= 30);
  assert.equal(seam.digestHex.length, 64);

  const catSys = deriveDarwinSyscallAllowlist(PORTABLE_CAT_ARM64.allowedHostSlots);
  assert.equal(catSys.ok, true);
  if (catSys.ok) {
    assert.deepEqual(catSys.syscallNumbers, [1, 3, 4, 74]);
    assert.deepEqual(catSys.syscallNames, ["exit", "read", "write", "mprotect"]);
  }
  // Slot 6 (`host_clock_mono_ns`) uses Mach traps (-89, -3) and is decoupled from slot 7 (`gettimeofday` 116).
  const monoSys = deriveDarwinSyscallAllowlist(["host_exit", "host_clock_mono_ns"]);
  assert.equal(monoSys.ok, true);
  if (monoSys.ok) {
    assert.deepEqual(monoSys.syscallNumbers, [-89, -3, 1, 74]);
    assert.deepEqual(monoSys.syscallNames, [
      "mach_timebase_info_trap",
      "mach_absolute_time_trap",
      "exit",
      "mprotect",
    ]);
  }
  const wallSys = deriveDarwinSyscallAllowlist(["host_exit", "host_clock_wall_ns"]);
  assert.equal(wallSys.ok, true);
  if (wallSys.ok) {
    assert.deepEqual(wallSys.syscallNumbers, [1, 74, 116]);
    assert.deepEqual(wallSys.syscallNames, ["exit", "mprotect", "gettimeofday"]);
  }
  const badSys = deriveDarwinSyscallAllowlist(["host_exit", "host_nonexistent"]);
  assert.equal(badSys.ok, false);
});

test("verifyDarwinAbiSeam fails closed on all 7 adversarial AArch64 ABI-seam violations", () => {
  // 1. Unbalanced SP at ret: `sub sp, sp, #16; ret`
  const unbalSp: DarwinShimChunk[] = [
    { name: "bad_sp", va: 0x1000, slotIndex: -1, hex: "ff 43 00 d1  c0 03 5f d6" },
  ];
  const r1 = verifyDarwinAbiSeam(unbalSp);
  assert.equal(r1.ok, false);
  if (!r1.ok) assert.equal(r1.code, "abi-seam-unbalanced-stack");

  // 2. Clobbered callee-saved x19 without save/restore: `movz x19, #7; ret`
  const clobCallee: DarwinShimChunk[] = [
    { name: "bad_callee", va: 0x1000, slotIndex: -1, hex: "f3 00 80 d2  c0 03 5f d6" },
  ];
  const r2 = verifyDarwinAbiSeam(clobCallee);
  assert.equal(r2.ok, false);
  if (!r2.ok) assert.equal(r2.code, "abi-seam-callee-clobber");

  // 3. Saved x19 stack slot overwritten before restore:
  //    `sub sp, sp, #16; str x19, [sp]; movz x19, #1; str x0, [sp]; ldr x19, [sp]; add sp, sp, #16; ret`
  const corruptSlot: DarwinShimChunk[] = [
    {
      name: "bad_slot_overwrite",
      va: 0x1000,
      slotIndex: -1,
      hex: "ff 43 00 d1  f3 03 00 f9  33 00 80 d2  e0 03 00 f9  f3 03 40 f9  ff 43 00 91  c0 03 5f d6",
    },
  ];
  const r3 = verifyDarwinAbiSeam(corruptSlot);
  assert.equal(r3.ok, false);
  if (!r3.ok) assert.equal(r3.code, "abi-seam-callee-clobber");

  // 4. svc #0x80 with non-constant x16 (`mov x16, x0; svc #0x80; ret`)
  const badSvc: DarwinShimChunk[] = [
    { name: "bad_svc", va: 0x1000, slotIndex: -1, hex: "f0 03 00 aa  01 10 00 d4  c0 03 5f d6" },
  ];
  const r4 = verifyDarwinAbiSeam(badSvc);
  assert.equal(r4.ok, false);
  if (!r4.ok) assert.equal(r4.code, "abi-seam-unknown-syscall");

  // 4b. svc #0x80 with unallowlisted negative Mach trap (`movn x16, #98` -> -99; `svc #0x80; ret`)
  const badMachTrap: DarwinShimChunk[] = [
    { name: "bad_mach_trap", va: 0x1000, slotIndex: -1, hex: "50 0c 80 92  01 10 00 d4  c0 03 5f d6" },
  ];
  const r4b = verifyDarwinAbiSeam(badMachTrap);
  assert.equal(r4b.ok, false);
  if (!r4b.ok) assert.equal(r4b.code, "abi-seam-unknown-syscall");

  // 5. Direct bl to unrecognized VA (`bl +0x400; ret`)
  const badCall: DarwinShimChunk[] = [
    { name: "bad_call", va: 0x1000, slotIndex: -1, hex: "00 01 00 94  c0 03 5f d6" },
  ];
  const r5 = verifyDarwinAbiSeam(badCall);
  assert.equal(r5.ok, false);
  if (!r5.ok) assert.equal(r5.code, "abi-seam-unknown-call");

  // 6. Unbalanced inter-chunk tail jump (`sub sp, sp, #16; b 0x1020`)
  const badTail: DarwinShimChunk[] = [
    { name: "tail_caller", va: 0x1000, slotIndex: -1, hex: "ff 43 00 d1  07 00 00 14" },
    { name: "tail_callee", va: 0x1020, slotIndex: -1, hex: "c0 03 5f d6" },
  ];
  const r6 = verifyDarwinAbiSeam(badTail);
  assert.equal(r6.ok, false);
  if (!r6.ok) assert.equal(r6.code, "abi-seam-unbalanced-tail-jmp");

  // 7. Fallthrough past end of chunk (`movz x0, #0` with no ret/branch)
  const fallthrough: DarwinShimChunk[] = [
    { name: "bad_fall", va: 0x1000, slotIndex: -1, hex: "00 00 80 d2" },
  ];
  const r7 = verifyDarwinAbiSeam(fallthrough);
  assert.equal(r7.ok, false);
  if (!r7.ok) assert.equal(r7.code, "abi-seam-fallthrough");

  // 8. PRRT_kwDOSejWrM7I1V5q: Untracked write to SP (`mov sp, x0` = `add sp, x0, #0`; `ret`)
  const badSpWrite: DarwinShimChunk[] = [
    { name: "bad_sp_mov", va: 0x1000, slotIndex: -1, hex: "1f 00 00 91  c0 03 5f d6" },
  ];
  const r8 = verifyDarwinAbiSeam(badSpWrite);
  assert.equal(r8.ok, false);
  if (!r8.ok) assert.equal(r8.code, "abi-seam-unbalanced-stack");

  // 9. PRRT_kwDOSejWrM7I1V5l: Direct `bl fd_syscall` with unproved x16 must fail closed!
  //    `stp x29, x30, [sp, #-16]!; bl 0x1020; ldp x29, x30, [sp], #16; ret`
  const badBlSyscall: DarwinShimChunk[] = [
    { name: "bad_bl_sys", va: 0x1000, slotIndex: -1, hex: "fd 7b bf a9  07 00 00 94  fd 7b c1 a8  c0 03 5f d6" },
    { name: "fd_syscall", va: 0x1020, slotIndex: -1, hex: "01 10 00 d4  c0 03 5f d6" },
  ];
  const r9 = verifyDarwinAbiSeam(badBlSyscall);
  assert.equal(r9.ok, false);
  if (!r9.ok) assert.equal(r9.code, "abi-seam-unknown-syscall");

  // 10. PRRT_kwDOSejWrM7I1V5l: Conditional tail branch `b.eq fd_syscall` with unproved x16 must fail closed!
  //     `b.eq +0x20 (0x1020); ret`
  const badCondTailSyscall: DarwinShimChunk[] = [
    { name: "bad_jcc_sys", va: 0x1000, slotIndex: -1, hex: "00 01 00 54  c0 03 5f d6" },
    { name: "fd_syscall", va: 0x1020, slotIndex: -1, hex: "01 10 00 d4  c0 03 5f d6" },
  ];
  const r10 = verifyDarwinAbiSeam(badCondTailSyscall);
  assert.equal(r10.ok, false);
  if (!r10.ok) assert.equal(r10.code, "abi-seam-unknown-syscall");

  // 11. Syscall-state join: SYS_exit (1) on path A joined with SYS_write (4) on path B must NOT treat svc as terminal!
  //     `movz x16, #1; cbz x0, +8 (join); movz x16, #4; svc #0x80; movz x19, #7; ret`
  const exitWriteJoin: DarwinShimChunk[] = [
    {
      name: "bad_exit_write_join",
      va: 0x1000,
      slotIndex: -1,
      hex: "30 00 80 d2  40 00 00 b4  90 00 80 d2  01 10 00 d4  f3 00 80 d2  c0 03 5f d6",
    },
  ];
  const r11 = verifyDarwinAbiSeam(exitWriteJoin);
  assert.equal(r11.ok, false);
  if (!r11.ok) assert.equal(r11.code, "abi-seam-callee-clobber");

  // 12. 128-bit NEON stack store (`str q0, [sp]`) overlaps neighboring saved x19 at `[sp+8]` and must invalidate it!
  //     `sub sp, sp, #32; str x19, [sp, #8]; movz x19, #1; str q0, [sp]; ldr x19, [sp, #8]; add sp, sp, #32; ret`
  const neonOverwrite1: DarwinShimChunk[] = [
    {
      name: "bad_neon_str_q",
      va: 0x1000,
      slotIndex: -1,
      hex: "ff 83 00 d1  f3 07 00 f9  33 00 80 d2  e0 03 80 3d  f3 07 40 f9  ff 83 00 91  c0 03 5f d6",
    },
  ];
  const r12 = verifyDarwinAbiSeam(neonOverwrite1);
  assert.equal(r12.ok, false);
  if (!r12.ok) assert.equal(r12.code, "abi-seam-callee-clobber");

  // 12b. 256-bit NEON pair store (`stp q0, q1, [sp]`) overlaps saved x19 at `[sp+24]` and must invalidate it!
  //      `sub sp, sp, #32; str x19, [sp, #24]; movz x19, #1; stp q0, q1, [sp]; ldr x19, [sp, #24]; add sp, sp, #32; ret`
  const neonOverwrite2: DarwinShimChunk[] = [
    {
      name: "bad_neon_stp_q",
      va: 0x1000,
      slotIndex: -1,
      hex: "ff 83 00 d1  f3 0f 00 f9  33 00 80 d2  e0 07 00 ad  f3 0f 40 f9  ff 83 00 91  c0 03 5f d6",
    },
  ];
  const r12b = verifyDarwinAbiSeam(neonOverwrite2);
  assert.equal(r12b.ok, false);
  if (!r12b.ok) assert.equal(r12b.code, "abi-seam-callee-clobber");

  // 12c. Register copy of an SP-derived pointer (`add x9, sp, #0; mov x10, x9; str xzr, [x10, #16]`)
  //      MUST still invalidate saved x19 at `[sp+16]`!
  const spCopyOverwrite: DarwinShimChunk[] = [
    {
      name: "bad_sp_copy_overwrite",
      va: 0x1000,
      slotIndex: -1,
      hex: "ff 83 00 d1  f3 0b 00 f9  33 00 80 d2  e9 03 00 91  ea 03 09 aa  5f 09 00 f9  f3 0b 40 f9  ff 83 00 91  c0 03 5f d6",
    },
  ];
  const r12c = verifyDarwinAbiSeam(spCopyOverwrite);
  assert.equal(r12c.ok, false);
  if (!r12c.ok) assert.equal(r12c.code, "abi-seam-callee-clobber");

  // 12d. Spilling an SP-derived pointer to stack and reloading it (`str x9, [sp]; ldr x10, [sp]; str xzr, [x10, #16]`)
  //      MUST retain stack-alias provenance and invalidate saved x19 at `[sp+16]`!
  const spStackSpillReload: DarwinShimChunk[] = [
    {
      name: "bad_sp_stack_spill_reload",
      va: 0x1000,
      slotIndex: -1,
      hex: "ff 83 00 d1  f3 0b 00 f9  33 00 80 d2  e9 03 00 91  e9 03 00 f9  ea 03 40 f9  5f 09 00 f9  f3 0b 40 f9  ff 83 00 91  c0 03 5f d6",
    },
  ];
  const r12d = verifyDarwinAbiSeam(spStackSpillReload);
  assert.equal(r12d.ok, false);
  if (!r12d.ok) assert.equal(r12d.code, "abi-seam-callee-clobber");

  // 12d2. Recycling a stack slot across stack shrink + re-expand (`str x9, [sp]; add sp, sp, #16; sub sp, sp, #16; ldr x10, [sp]; str xzr, [x10, #16]`)
  //       MUST retain spilled SP-derived pointer provenance and invalidate saved x19 at `[sp+16]`!
  const spRecycledSlotReload: DarwinShimChunk[] = [
    {
      name: "bad_sp_recycled_slot_reload",
      va: 0x1000,
      slotIndex: -1,
      hex: "ff 83 00 d1  f3 0b 00 f9  33 00 80 d2  e9 03 00 91  e9 03 00 f9  ff 43 00 91  ff 43 00 d1  ea 03 40 f9  5f 09 00 f9  f3 0b 40 f9  ff 83 00 91  c0 03 5f d6",
    },
  ];
  const r12d2 = verifyDarwinAbiSeam(spRecycledSlotReload);
  assert.equal(r12d2.ok, false, "recycled stack slot must not drop spilled SP-derived pointer provenance");
  if (!r12d2.ok) assert.equal(r12d2.code, "abi-seam-callee-clobber");

  // 12e. Spilling an SP-derived pointer to non-stack memory and reloading it (`str x9, [x0]; ldr x10, [x0]; str xzr, [x10, #16]`)
  //      MUST treat the reloaded pointer as potentially aliasing the frame and invalidate saved x19!
  const spMemSpillReload: DarwinShimChunk[] = [
    {
      name: "bad_sp_mem_spill_reload",
      va: 0x1000,
      slotIndex: -1,
      hex: "ff 83 00 d1  f3 0b 00 f9  33 00 80 d2  e9 03 00 91  09 00 00 f9  0a 00 40 f9  5f 09 00 f9  f3 0b 40 f9  ff 83 00 91  c0 03 5f d6",
    },
  ];
  const r12e = verifyDarwinAbiSeam(spMemSpillReload);
  assert.equal(r12e.ok, false);
  if (!r12e.ok) assert.equal(r12e.code, "abi-seam-callee-clobber");

  // 13. Non-x30 `ret x0` (`0xd65f0000`) and `ret` with modified `x30` (`mov x30, x0; ret`) must both fail closed!
  const retX0: DarwinShimChunk[] = [
    { name: "bad_ret_x0", va: 0x1000, slotIndex: -1, hex: "00 00 5f d6" },
  ];
  const r13a = verifyDarwinAbiSeam(retX0);
  assert.equal(r13a.ok, false);
  if (!r13a.ok) assert.equal(r13a.code, "abi-seam-unknown-call");

  const retClobX30: DarwinShimChunk[] = [
    { name: "bad_ret_x30", va: 0x1000, slotIndex: -1, hex: "fe 03 00 aa  c0 03 5f d6" },
  ];
  const r13b = verifyDarwinAbiSeam(retClobX30);
  assert.equal(r13b.ok, false);
  if (!r13b.ok) assert.equal(r13b.code, "abi-seam-callee-clobber");

  // 14. Register-indexed stack load (`ldr x19, [sp, x0]` = `0xf8606bf3`) must NOT certify restore of saved `x19`!
  //     `sub sp, sp, #16; str x19, [sp]; movz x19, #1; ldr x19, [sp, x0]; add sp, sp, #16; ret`
  const indexedRestore: DarwinShimChunk[] = [
    {
      name: "bad_indexed_restore",
      va: 0x1000,
      slotIndex: -1,
      hex: "ff 43 00 d1  f3 03 00 f9  33 00 80 d2  f3 6b 60 f8  ff 43 00 91  c0 03 5f d6",
    },
  ];
  const r14 = verifyDarwinAbiSeam(indexedRestore);
  assert.equal(r14.ok, false);
  if (!r14.ok) assert.equal(r14.code, "abi-seam-callee-clobber");
});

test("inspectMachoSignatureFlags enforces CS_ADHOC|CS_RUNTIME and rejects lab-trace / entitlements in normal mode", () => {
  const cat = packDarwinArm64PortableMachO({
    coreBytes: parseArm64PilotBytes(PORTABLE_CAT_ARM64),
    allowedHostSlots: PORTABLE_CAT_ARM64.allowedHostSlots,
  });
  assert.equal(cat.ok, true);
  if (!cat.ok) return;

  const okAudit = inspectMachoSignatureFlags(cat.image);
  assert.equal(okAudit.ok, true);
  if (okAudit.ok) {
    assert.equal(okAudit.adhoc, true);
    assert.equal(okAudit.hardenedRuntime, true);
    assert.equal(okAudit.labTrace, false);
  }

  const sigOff = DARWIN_ARM64_LAYOUT.codeLimit;
  const view0 = new DataView(cat.image.buffer, cat.image.byteOffset, cat.image.byteLength);
  const cdRel = view0.getUint32(sigOff + 16, false);

  // 1. CS_GET_TASK_ALLOW (lab-trace) rejected
  const lab1 = new Uint8Array(cat.image);
  const v1 = new DataView(lab1.buffer);
  v1.setUint32(sigOff + cdRel + 12, v1.getUint32(sigOff + cdRel + 12, false) | DARWIN_CS_FLAGS.GET_TASK_ALLOW, false);
  const a1 = inspectMachoSignatureFlags(lab1);
  assert.equal(a1.ok, false);
  if (!a1.ok) {
    assert.equal(a1.code, "lab-trace-rejected");
    assert.equal(a1.rejectedLabTrace, true);
  }

  // 2. CS_DEBUGGED rejected
  const lab2 = new Uint8Array(cat.image);
  const v2 = new DataView(lab2.buffer);
  v2.setUint32(sigOff + cdRel + 12, v2.getUint32(sigOff + cdRel + 12, false) | DARWIN_CS_FLAGS.DEBUGGED, false);
  const a2 = inspectMachoSignatureFlags(lab2);
  assert.equal(a2.ok, false);
  if (!a2.ok) {
    assert.equal(a2.code, "lab-trace-rejected");
    assert.equal(a2.rejectedLabTrace, true);
  }

  // 3. Embedded entitlements blob (0xfade7171) rejected
  const entImg = new Uint8Array(cat.image);
  const ve = new DataView(entImg.buffer);
  ve.setUint32(sigOff + cdRel, 0xfade7171, false);
  const a3 = inspectMachoSignatureFlags(entImg);
  assert.equal(a3.ok, false);
  if (!a3.ok) {
    assert.equal(a3.code, "lab-trace-rejected");
    assert.equal(a3.rejectedLabTrace, true);
  }

  // 4. Missing CS_RUNTIME rejected
  const noRt = new Uint8Array(cat.image);
  const vr = new DataView(noRt.buffer);
  vr.setUint32(sigOff + cdRel + 12, DARWIN_CS_FLAGS.ADHOC, false);
  const a4 = inspectMachoSignatureFlags(noRt);
  assert.equal(a4.ok, false);
  if (!a4.ok) assert.equal(a4.code, "missing-required-flags");

  // 5. Truncated / non-Mach-O rejected
  const a5 = inspectMachoSignatureFlags(new Uint8Array(16));
  assert.equal(a5.ok, false);
  if (!a5.ok) assert.equal(a5.code, "invalid-macho");
});

test("buildDarwinSeatbeltProfile blocks path injection, and runDarwinPortableNative refuses unverified execution (R2)", () => {
  const good = buildDarwinSeatbeltProfile({
    binaryPath: "/tmp/zl-darwin-run-123/portable.macho",
    allowDir: "/tmp/zl-work",
    allowLoopbackNet: true,
  });
  assert.equal(good.ok, true);
  if (good.ok) {
    assert.ok(good.profile.includes("(deny default)"));
    assert.ok(good.profile.includes('(subpath "/tmp/zl-work")'));
    assert.ok(good.profile.includes('(local ip "localhost:*")'));
  }

  // Injection & traversal negatives
  for (const badPath of [
    '/tmp/a")(allow default)(literal "',
    "/tmp/a\n(allow default)",
    "/tmp/../etc",
    "relative/path",
    "/tmp/has space",
    "/tmp/has\\backslash",
  ]) {
    assert.equal(isSafeSeatbeltPath(badPath), false, `expected unsafe: ${badPath}`);
    const res = buildDarwinSeatbeltProfile({ binaryPath: badPath });
    assert.equal(res.ok, false);
    const resDir = buildDarwinSeatbeltProfile({ binaryPath: "/tmp/ok", allowDir: badPath });
    assert.equal(resDir.ok, false);
  }

  // R2: unverified native execution refused on every host
  const unv = runDarwinPortableNative({
    coreBytes: parseArm64PilotBytes(PORTABLE_CAT_ARM64),
    allowedHostSlots: PORTABLE_CAT_ARM64.allowedHostSlots,
    unverified: true,
  });
  assert.equal(unv.ok, false);
  assert.equal(unv.outcome, "exec_error");
  assert.ok((unv.error ?? "").includes("unverified-native-refused"));

  // JSON parser positive & fail-closed negative
  const parsed = parseDarwinGuestExecJson(
    '{"ok":true,"outcome":"signal","exit":null,"signal":5,"signalName":"SIGTRAP","stdout":"","stderr":"","stdoutTruncated":false,"stderrTruncated":false,"elapsedMs":12,"peakRssBytes":1671168,"sandbox":"seatbelt","rejectedLabTrace":false}',
  );
  assert.equal(parsed.ok, true);
  assert.equal(parsed.outcome, "signal");
  assert.equal(parsed.signalName, "SIGTRAP");
  assert.equal(parsed.sandbox, "seatbelt");

  const badJson = parseDarwinGuestExecJson("not-json");
  assert.equal(badJson.ok, false);
  assert.equal(badJson.outcome, "exec_error");
});

test("live darwin-aarch64 guest-exec-macos conformance, Seatbelt, timeout, SIGTRAP, and lab-trace rejection", (t) => {
  const requireLive = process.env["ZERO_REQUIRE_DARWIN_ARM64"] === "1";
  if (process.platform !== "darwin" || process.arch !== "arm64") {
    if (requireLive) {
      assert.fail(`ZERO_REQUIRE_DARWIN_ARM64=1 set on non-darwin-arm64 host (${process.platform}/${process.arch})`);
    }
    t.skip(`darwin-aarch64 native runner test runs on darwin/arm64 (host=${process.platform}/${process.arch})`);
    return;
  }

  const helper = join(process.cwd(), "dist", "guest-exec-macos");
  if (!existsSync(helper)) {
    if (requireLive) {
      assert.fail(`ZERO_REQUIRE_DARWIN_ARM64=1 set but ${helper} was not built`);
    }
    t.skip(`${helper} not built`);
    return;
  }

  // 1. echo without sandbox
  const echoRes = runDarwinPortableNative({
    coreBytes: parseArm64PilotBytes(PORTABLE_ECHO_ARM64),
    allowedHostSlots: PORTABLE_ECHO_ARM64.allowedHostSlots,
    argv: ["macos", "ci", "ok"],
    guestExecPath: helper,
  });
  assert.equal(echoRes.ok, true, echoRes.error);
  assert.equal(echoRes.outcome, "exited", `echo outcome=${echoRes.outcome} sig=${String(echoRes.signalName)} stderr=${echoRes.stderr}`);
  assert.equal(echoRes.exit, 0);
  assert.equal(echoRes.stdout, "macos ci ok\n");
  assert.ok(echoRes.peakRssBytes > 0);

  // 2. cat under Seatbelt --sandbox with UTF-8 multi-byte payload (PRRT_kwDOSejWrM7I1V5x: zero mojibake)
  const utf8Sample = "seatbelt-ci-ok café 🚀\n";
  const catRes = runDarwinPortableNative({
    coreBytes: parseArm64PilotBytes(PORTABLE_CAT_ARM64),
    allowedHostSlots: PORTABLE_CAT_ARM64.allowedHostSlots,
    stdin: utf8Sample,
    sandbox: true,
    maxOutputBytes: 1_048_576,
    guestExecPath: helper,
  });
  assert.equal(catRes.ok, true, catRes.error);
  assert.equal(catRes.outcome, "exited", `cat outcome=${catRes.outcome} sig=${String(catRes.signalName)} stderr=${catRes.stderr}`);
  assert.equal(catRes.exit, 0);
  assert.equal(catRes.stdout, utf8Sample);
  assert.equal(catRes.sandbox, "seatbelt");

  // 2a. Phase 10 full Core 0..11 native conformance on darwin-aarch64
  const coreInsns: number[] = [];
  const emitW = (w: number): void => {
    coreInsns.push(w >>> 0);
  };
  const blSlot = (slotIdx: number): void => {
    const curOff = coreInsns.length * 4;
    const imm26 = ((slotOffset(slotIdx) - curOff) >> 2) & 0x03ffffff;
    emitW((0x94000000 | imm26) >>> 0);
  };
  const failFixups: Array<{ idx: number; cond: number }> = [];
  const bCondFail = (cond: number): void => {
    failFixups.push({ idx: coreInsns.length, cond });
    emitW(0x54000000 | cond);
  };
  emitW(0xf9401413); // ldr x19, [x0, #40] (scratch_ptr)
  emitW(0xaa1303e0); emitW(0xd2800401); blSlot(10); // host_sys_info(x19, 32)
  emitW(0xf100041f); bCondFail(0xb);
  emitW(0xf100801f); bCondFail(0x8);
  emitW(0xaa0003f4); // x20 = sys_info len
  emitW(0x52800741); emitW(0x39008261); // scratch[32] = ':'
  emitW(0x52800141); emitW(0x39009661); // scratch[37] = '\n'
  emitW(0x91008660); emitW(0xd2800081); blSlot(11); // host_user_name(x19+33, 4)
  emitW(0xf100101f); bCondFail(0x1);
  blSlot(6); emitW(0xf100001f); bCondFail(0x0); emitW(0xaa0003f5); // clock_mono_ns -> x21
  blSlot(7); emitW(0xf100001f); bCondFail(0x0); // clock_wall_ns > 0
  emitW(0xd2909000); emitW(0xf2a003c0); blSlot(8); emitW(0xf100001f); bCondFail(0x1); // sleep_ns(2ms)
  blSlot(6); emitW(0xeb15001f); bCondFail(0x3); // monotonic >= x21
  emitW(0x91010260); emitW(0xd2800401); blSlot(9); emitW(0xf100801f); bCondFail(0x1); // get_random(32)
  emitW(0xd2820000); blSlot(4); emitW(0xf100001f); bCondFail(0xd); emitW(0xaa0003f6); // mem_alloc(4096) -> x22
  emitW(0xd2800541); emitW(0xf90002c1); emitW(0xf94002c2); emitW(0xf100a85f); bCondFail(0x1); // rw check
  emitW(0xaa1603e0); emitW(0xd2820001); blSlot(5); emitW(0xf100001f); bCondFail(0x1); // mem_free
  emitW(0xd2800000); blSlot(3); emitW(0xb100241f); bCondFail(0x1); // close(0) == -9
  emitW(0xd2800060); emitW(0xf2a00020); blSlot(3); emitW(0xb100241f); bCondFail(0x1); // close(0x10003) == -9
  emitW(0xd2800020); emitW(0xaa1303e1); emitW(0xaa1403e2); blSlot(2);
  emitW(0xd2800020); emitW(0x91008261); emitW(0xd28000c2); blSlot(2);
  emitW(0xd2800000); blSlot(0);
  const failIdx = coreInsns.length;
  emitW(0xd2800020); blSlot(0);
  for (const f of failFixups) {
    const imm19 = (failIdx - f.idx) & 0x7ffff;
    coreInsns[f.idx] = (0x54000000 | (imm19 << 5) | f.cond) >>> 0;
  }
  const coreProgBytes: number[] = [];
  for (const w of coreInsns) {
    coreProgBytes.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  const coreRes = runDarwinPortableNative({
    coreBytes: coreProgBytes,
    allowedHostSlots: [
      "host_exit", "host_write", "host_close", "host_mem_alloc", "host_mem_free",
      "host_clock_mono_ns", "host_clock_wall_ns", "host_sleep_ns",
      "host_get_random", "host_sys_info", "host_user_name",
    ],
    guestExecPath: helper,
  });
  assert.equal(coreRes.ok, true, coreRes.error);
  assert.equal(coreRes.outcome, "exited");
  assert.equal(coreRes.exit, 0);
  assert.equal(coreRes.stdout, "darwin aarch64:user\n");

  // 2a2. Phase 11 FS 12..25 conformance (getcwd, mkdir, open/write/fstat/seek/read/close, APPEND, utimes, stat, chmod, rename, link, dir_open/read/close, unlink/rmdir)
  const fsDir = mkdtempSync(join(tmpdir(), "zl-darwin-fs-"));
  try {
    const fsInsns: number[] = [];
    const fsFixups: number[] = [];
    const fEmit = (...ws: number[]): void => {
      for (const w of ws) fsInsns.push(w >>> 0);
    };
    const fCall = (slotIdx: number): void => {
      const cur = fsInsns.length * 4;
      const imm26 = ((slotOffset(slotIdx) - cur) >> 2) & 0x03ffffff;
      fEmit((0x94000000 | imm26) >>> 0);
    };
    const fFail = (code: number): void => {
      fEmit(0xd2800000 | ((code & 0xffff) << 5));
      fsFixups.push(fsInsns.length);
      fEmit(0x14000000);
    };
    const fEq = (reg: number, imm: number, code: number): void => {
      fEmit(0xf100001f | ((imm & 0xfff) << 10) | ((reg & 31) << 5));
      fEmit(0x54000060);
      fFail(code);
    };
    const fZero = (code: number): void => { fEmit(0xb4000060); fFail(code); };
    const fPos = (code: number): void => { fEmit(0xf100001f, 0x5400006c); fFail(code); };
    const fNeg = (code: number): void => { fEmit(0xb7f80060); fFail(code); };
    const fMov = (reg: number, imm: number): void => fEmit((0xd2800000 | ((imm & 0xffff) << 5) | (reg & 31)) >>> 0);
    const fsRodata = new Uint8Array(512);
    const enc = new TextEncoder();
    const putS = (at: number, s: string): { at: number; len: number } => {
      const b = enc.encode(s);
      fsRodata.set(b, at);
      return { at, len: b.length };
    };
    const sD = putS(0, join(fsDir, "d1"));
    const sF1 = putS(96, join(fsDir, "d1/a.txt"));
    const sF2 = putS(192, join(fsDir, "d1/b.txt"));
    const sF3 = putS(288, join(fsDir, "d1/c.txt"));
    const sHi = putS(384, "hello");
    const sWo = putS(400, "world");
    const sOk = putS(416, "FS_OK");
    const fStr = (rP: number, rL: number, s: { at: number; len: number }): void => {
      fEmit((0x91000260 | ((s.at & 0xfff) << 10) | (rP & 31)) >>> 0);
      fMov(rL, s.len);
    };
    fEmit(0x900000b3, 0xf9401415); // adrp x19, +0x14000 (0x18000 .rodata), ldr x21, [x0,#40] (scratch_ptr)
    fEmit(0xaa1503e0); fMov(1, 128); fCall(23); fPos(1); // getcwd
    fStr(0, 1, sD); fMov(2, 0o755); fCall(18); fZero(2); // mkdir
    fStr(0, 1, sF1); fMov(2, 0x32); fMov(3, 0o644); fCall(12); fPos(3); fEmit(0xaa0003f4); // open
    fEmit(0xaa1403e0); fStr(1, 2, sHi); fCall(2); fEq(0, 5, 4); // write
    fEmit(0xaa1403e0, 0xaa1503e1); fCall(14); fZero(5); // fstat
    fEmit(0xf94002a0); fEq(0, 5, 6);
    fEmit(0xb9400ea0); fEq(0, 8, 7);
    fEmit(0xaa1403e0); fMov(1, 0); fMov(2, 0); fCall(25); fZero(8); // seek
    fEmit(0xaa1403e0); fCall(3); fZero(9); // close
    fEmit(0xaa1403e0); fCall(3); fNeg(10); // double close -> -EBADF
    fStr(0, 1, sF1); fMov(2, 0x43); fMov(3, 0); fCall(12); fPos(11); fEmit(0xaa0003f4); // open APPEND
    fEmit(0xaa1403e0); fStr(1, 2, sWo); fCall(2); fEq(0, 5, 12);
    fEmit(0xaa1403e0); fMov(1, 0); fMov(2, 0); fCall(25); fZero(13);
    fEmit(0xaa1403e0, 0xaa1503e1); fMov(2, 32); fCall(1); fEq(0, 10, 14); // read == 10
    fEmit(0xaa1403e0); fCall(3); fZero(15);
    fStr(0, 1, sF1); fEmit(0xd29e2002, 0xf2aca7e2, 0x91019043); fCall(22); fZero(16); // utimes
    fStr(0, 1, sF1); fEmit(0xaa1503e2); fMov(3, 1); fCall(13); fZero(17); // stat
    fEmit(0xf94002a0); fEq(0, 10, 18);
    fStr(0, 1, sF1); fMov(2, 0o444); fCall(24); fZero(19); // chmod
    fStr(0, 1, sF1); fMov(2, 0o644); fCall(24); fZero(20);
    fStr(0, 1, sF1); fStr(2, 3, sF2); fCall(20); fZero(21); // rename
    fStr(0, 1, sF2); fStr(2, 3, sF3); fMov(4, 0); fCall(21); fZero(22); // link
    fStr(0, 1, sF2); fCall(15); fNeg(23); // dir_open(file) -> -ENOTDIR
    fStr(0, 1, sD); fCall(15); fPos(24); fEmit(0xaa0003f4); // dir_open(dir)
    fEmit(0xaa1403e0, 0xaa1503e1); fMov(2, 64); fCall(16); fPos(25); // dir_read
    fEmit(0xaa1403e0); fCall(17); fZero(26); // dir_close
    fStr(0, 1, sF2); fMov(2, 0); fCall(19); fZero(27); // unlink
    fStr(0, 1, sF3); fMov(2, 0); fCall(19); fZero(28);
    fStr(0, 1, sD); fMov(2, 1); fCall(19); fZero(29); // rmdir
    fMov(0, 1); fStr(1, 2, sOk); fCall(2);
    fMov(0, 0);
    const fsExitIdx = fsInsns.length;
    for (const idx of fsFixups) fsInsns[idx] = (0x14000000 | ((fsExitIdx - idx) & 0x03ffffff)) >>> 0;
    fCall(0);
    const fsCoreBytes: number[] = [];
    for (const w of fsInsns) fsCoreBytes.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
    const fsRes = runDarwinPortableNative({
      coreBytes: fsCoreBytes,
      rodataBytes: Array.from(fsRodata),
      allowedHostSlots: [
        "host_exit", "host_read", "host_write", "host_close",
        "host_open", "host_stat", "host_fstat", "host_dir_open", "host_dir_read", "host_dir_close",
        "host_mkdir", "host_unlink", "host_rename", "host_link", "host_utimes", "host_getcwd", "host_chmod", "host_seek",
      ],
      guestExecPath: helper,
    });
    assert.equal(fsRes.ok, true, fsRes.error);
    assert.equal(fsRes.outcome, "exited");
    assert.equal(fsRes.exit, 0);
    assert.equal(fsRes.stdout, "FS_OK");
  } finally {
    rmSync(fsDir, { recursive: true, force: true });
  }

  // 2b. Non-executable helper returns exec_error cleanly without throwing (PRRT_kwDOSejWrM7I1V5t)
  const nonExecDir = mkdtempSync(join(tmpdir(), "zl-darwin-noexec-"));
  try {
    const nonExecHelper = join(nonExecDir, "not-exec");
    writeFileSync(nonExecHelper, "#!/bin/sh\n", { mode: 0o600 });
    const neRes = runDarwinPortableNative({
      coreBytes: parseArm64PilotBytes(PORTABLE_ECHO_ARM64),
      allowedHostSlots: PORTABLE_ECHO_ARM64.allowedHostSlots,
      guestExecPath: nonExecHelper,
    });
    assert.equal(neRes.ok, false);
    assert.equal(neRes.outcome, "exec_error");
  } finally {
    rmSync(nonExecDir, { recursive: true, force: true });
  }

  // 2a3. Phase 12 Net & poll 26..32 loopback conformance on darwin-aarch64
  const netWords: number[] = [];
  const nEmit = (...ws: number[]): void => {
    for (const w of ws) netWords.push(w >>> 0);
  };
  const nCall = (slotIdx: number): void => {
    const pc = netWords.length * 4;
    const rel = (slotOffset(slotIdx) - pc) >> 2;
    nEmit((0x94000000 | (rel & 0x03ffffff)) >>> 0);
  };
  const nFail = (step: number): void => {
    nEmit((0xd2800000 | ((step & 0xffff) << 5)) >>> 0);
    nCall(0);
  };
  const nCheckEq = (imm: number, step: number): void => {
    nEmit((0xf100001f | ((imm & 0xfff) << 10)) >>> 0, 0x54000060);
    nFail(step);
  };
  const nCheckNeg = (immPos: number, step: number): void => {
    nEmit((0xb100001f | ((immPos & 0xfff) << 10)) >>> 0, 0x54000060);
    nFail(step);
  };
  const nCheckGt0 = (step: number): void => {
    nEmit(0xf100001f, 0x5400006c);
    nFail(step);
  };
  const DARWIN_NET_PORT = 39441;
  nEmit(0xa9bb7bfd, 0x910003fd, 0xa90153f3, 0xa9025bf5, 0xa90363f7, 0xf90023f9);
  nEmit(0xf9401415, 0x900000b3); // x21 = scratch_ptr, x19 = rodata (0x18000)
  nEmit(0x52800fe9, 0x72a02009, 0xb90002a9); // 127.0.0.1 at [x21+0]
  // listen -> dup EADDRINUSE -> idle accept EAGAIN -> poll_create -> poll_ctl(ADD) -> idle wait -> connect -> wait(IN) -> accept
  nEmit(0xaa1503e0, (0xd2800001 | (DARWIN_NET_PORT << 5)) >>> 0, 0xd2800202); nCall(26); nCheckGt0(1); nEmit(0xaa0003f6);
  nEmit(0xaa1503e0, (0xd2800001 | (DARWIN_NET_PORT << 5)) >>> 0, 0xd2800202); nCall(26); nCheckNeg(98, 2);
  nEmit(0xaa1603e0); nCall(27); nCheckNeg(11, 3);
  nCall(30); nCheckGt0(4); nEmit(0xaa0003f7);
  nEmit(0xaa1703e0, 0xd2800021, 0xaa1603e2, 0xd2800023, 0xd2800c84); nCall(31); nCheckEq(0, 5);
  nEmit(0xaa1703e0, 0x910102a1, 0xd2800102, 0xd28000a3); nCall(32); nCheckEq(0, 6);
  nEmit(0xaa1503e0, (0xd2800001 | (DARWIN_NET_PORT << 5)) >>> 0); nCall(28); nCheckGt0(7); nEmit(0xaa0003f8);
  nEmit(0xaa1703e0, 0x910102a1, 0xd2800102, 0xd2807d03); nCall(32); nCheckGt0(8);
  nEmit(0xb94042a0); nCheckEq(100, 81); nEmit(0xb94046a0, 0x92400000); nCheckEq(1, 82);
  nEmit(0xaa1603e0); nCall(27); nCheckGt0(9); nEmit(0xaa0003f9);
  // srv_h ADD(IN, 200) -> cli write PING -> wait(IN, 200) -> srv read PING -> MOD(OUT, 201) -> wait(OUT, 201) -> srv write PONG -> shutdown(WR) -> cli read PONG + EOF -> DEL -> close -> ECONNREFUSED -> EBADF
  nEmit(0xaa1703e0, 0xd2800021, 0xaa1903e2, 0xd2800023, 0xd2801904); nCall(31); nCheckEq(0, 10);
  nEmit(0xaa1803e0, 0xaa1303e1, 0xd2800082); nCall(2); nCheckEq(4, 11);
  nEmit(0xaa1703e0, 0x910102a1, 0xd2800102, 0xd2807d03); nCall(32); nCheckGt0(12);
  nEmit(0xb94042a0); nCheckEq(200, 121); nEmit(0xb94046a0, 0x92400000); nCheckEq(1, 122);
  nEmit(0xaa1903e0, 0x910402a1, 0xd2800202); nCall(1); nCheckEq(4, 13);
  nEmit(0xb94102a0, 0xb9400269, 0xeb09001f, 0x54000060); nFail(131);
  nEmit(0xaa1703e0, 0xd2800061, 0xaa1903e2, 0xd2800083, 0xd2801924); nCall(31); nCheckEq(0, 14);
  nEmit(0xaa1703e0, 0x910102a1, 0xd2800102, 0xd2807d03); nCall(32); nCheckGt0(15);
  nEmit(0xb94042a0); nCheckEq(201, 151); nEmit(0xb94046a0, 0x927e0000); nCheckEq(4, 152);
  nEmit(0xaa1903e0, 0x91001261, 0xd2800082); nCall(2); nCheckEq(4, 16);
  nEmit(0xaa1903e0, 0xd2800021); nCall(29); nCheckEq(0, 17);
  nEmit(0xaa1803e0, 0x910402a1, 0xd2800202); nCall(1); nCheckEq(4, 18);
  nEmit(0xb94102a0, 0xb9400669, 0xeb09001f, 0x54000060); nFail(181);
  nEmit(0xaa1803e0, 0x910402a1, 0xd2800202); nCall(1); nCheckEq(0, 19);
  nEmit(0xaa1703e0, 0xd2800041, 0xaa1903e2, 0xd2800003, 0xd2800004); nCall(31); nCheckEq(0, 20);
  nEmit(0xaa1703e0, 0xd2800041, 0xaa1603e2, 0xd2800003, 0xd2800004); nCall(31); nCheckEq(0, 21);
  nEmit(0xaa1903e0); nCall(3); nCheckEq(0, 22);
  nEmit(0xaa1803e0); nCall(3); nCheckEq(0, 221);
  nEmit(0xaa1603e0); nCall(3); nCheckEq(0, 222);
  nEmit(0xaa1703e0); nCall(3); nCheckEq(0, 223);
  nEmit(0xaa1503e0, (0xd2800001 | (DARWIN_NET_PORT << 5)) >>> 0); nCall(28); nCheckNeg(111, 23);
  nEmit(0xd284e1e0); nCall(27); nCheckNeg(9, 24);
  nEmit(0xd284e1e0, 0xd2800021); nCall(29); nCheckNeg(9, 241);
  nEmit(0xd2800020, 0x91002261, 0xd28000e2); nCall(2);
  nEmit(0xd2800000); nCall(0);
  nEmit(0xf94023f9, 0xa94363f7, 0xa9425bf5, 0xa94153f3, 0xa8c57bfd, 0xd65f03c0);
  const netCoreBytes: number[] = [];
  for (const w of netWords) netCoreBytes.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  const netRes = runDarwinPortableNative({
    coreBytes: netCoreBytes,
    rodataBytes: Array.from(Buffer.from("PINGPONGNET_OK\n", "utf8")),
    allowedHostSlots: [
      "host_exit", "host_read", "host_write", "host_close",
      "host_tcp_listen", "host_tcp_accept", "host_tcp_connect", "host_tcp_shutdown",
      "host_poll_create", "host_poll_ctl", "host_poll_wait",
    ],
    guestExecPath: helper,
  });
  assert.equal(netRes.ok, true, netRes.error);
  assert.equal(netRes.outcome, "exited");
  assert.equal(netRes.exit, 0);
  assert.equal(netRes.stdout, "NET_OK\n");

  // 3. Deterministic timeout via kqueue
  const toRes = runDarwinPortableNative({
    coreBytes: buildDarwinTimeoutLoopCore(),
    allowedHostSlots: ["host_exit"],
    timeoutMs: 200,
    guestExecPath: helper,
  });
  assert.equal(toRes.ok, true, toRes.error);
  assert.equal(toRes.outcome, "timeout");

  // 4. Deterministic SIGTRAP on disabled slot brk #0 & lab-trace rejection directly on guest-exec-macos
  const dir = mkdtempSync(join(tmpdir(), "zl-darwin-ci-"));
  try {
    const trapBase = packDarwinArm64PortableMachO({
      coreBytes: buildDarwinDisabledSlotCore(),
      allowedHostSlots: ["host_exit", "host_open"],
    });
    assert.equal(trapBase.ok, true);
    if (!trapBase.ok) return;

    const trapImg = new Uint8Array(trapBase.image);
    const tv = new DataView(trapImg.buffer);
    const trampOff = DARWIN_ARM64_LAYOUT.coreVa + slotOffset(12);
    tv.setUint32(trampOff, 0xd4200000, true);
    const sigOff = DARWIN_ARM64_LAYOUT.codeLimit;
    const cdOff = sigOff + tv.getUint32(sigOff + 16, false);
    const hashOff = cdOff + tv.getUint32(cdOff + 16, false);
    const pageSize = 1 << tv.getUint8(cdOff + 39);
    const pageIdx = Math.floor(trampOff / pageSize);
    const pageStart = pageIdx * pageSize;
    const pageHash = createHash("sha256")
      .update(trapImg.subarray(pageStart, Math.min(pageStart + pageSize, sigOff)))
      .digest();
    trapImg.set(pageHash, hashOff + pageIdx * 32);
    const trapPath = join(dir, "trap.macho");
    writeFileSync(trapPath, trapImg, { mode: 0o500 });
    const trapOut = spawnSync(helper, ["--macho", trapPath], { encoding: "utf8" });
    const trapJson = parseDarwinGuestExecJson(trapOut.stdout);
    assert.equal(trapJson.ok, true);
    assert.equal(trapJson.outcome, "signal");
    assert.equal(trapJson.signalName, "SIGTRAP");

    // Lab-trace CS_GET_TASK_ALLOW rejected
    const labImg = new Uint8Array(trapBase.image);
    const lv = new DataView(labImg.buffer);
    const lcdOff = sigOff + lv.getUint32(sigOff + 16, false);
    lv.setUint32(lcdOff + 12, lv.getUint32(lcdOff + 12, false) | DARWIN_CS_FLAGS.GET_TASK_ALLOW, false);
    const labPath = join(dir, "lab.macho");
    writeFileSync(labPath, labImg, { mode: 0o500 });
    const labOut = spawnSync(helper, ["--macho", labPath], { encoding: "utf8" });
    const labJson = parseDarwinGuestExecJson(labOut.stdout);
    assert.equal(labJson.ok, false);
    assert.equal(labJson.outcome, "exec_error");
    assert.equal(labJson.rejectedLabTrace, true);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("packDarwinArm64PortableMachO validates codeSigIdentifier bounds and rejects empty, NUL, control, and oversized identifiers fail-closed", () => {
  const core = parseArm64PilotBytes(PORTABLE_CAT_ARM64);
  const slots = PORTABLE_CAT_ARM64.allowedHostSlots;

  const okCustom = packDarwinArm64PortableMachO({
    coreBytes: core,
    allowedHostSlots: slots,
    codeSigIdentifier: "zero-cat-v1",
  });
  assert.equal(okCustom.ok, true);
  if (okCustom.ok) {
    const red = verifyDarwinArm64MachORederivation(okCustom.image, {
      coreBytes: core,
      allowedHostSlots: slots,
      codeSigIdentifier: "zero-cat-v1",
    });
    assert.equal(red.ok, true);
  }

  for (const badId of ["", "zero\0evil", "zero\nnewline", "zero\x7fdel", "a".repeat(256)]) {
    const r = packDarwinArm64PortableMachO({
      coreBytes: core,
      allowedHostSlots: slots,
      codeSigIdentifier: badId,
    });
    assert.equal(r.ok, false);
    if (!r.ok) assert.equal(r.code, "darwin-bad-ident");
  }
});
