import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import { verifyElf, type AuthoredRange, type CatalogRange } from "../src/verify/elf.ts";
import { verifyNativeCloneCallSites } from "../src/verify/native-thread-entry.ts";
import { parseHexSource } from "../src/verify/parse-hex.ts";
import { ROOT } from "./harness.ts";

const CODE_BASE = 0x401000;

test("verifyNativeCloneCallSites proves x86-64 RIP-relative lea and AArch64 adr/adrp+add spawn_worker sites", () => {
  // x86-64:
  //   0x00: lea rdi, [rip + 0x20]   -> target = 0x401000 + 7 + 0x20 = 0x401027 (verified worker entry!)
  //   0x07: mov edx, 0x4000         -> stack_bytes = 16384
  //   0x0c: call +0x10              -> target = 0x401000 + 17 + 0x10 = 0x401021 (spawn_worker!)
  //   0x11: ret
  const x64Good = [
    0x48, 0x8d, 0x3d, 0x20, 0x00, 0x00, 0x00,
    0xba, 0x00, 0x40, 0x00, 0x00,
    0xe8, 0x10, 0x00, 0x00, 0x00,
    0xc3,
  ];
  const rX64 = verifyNativeCloneCallSites({
    arch: "linux-x86_64",
    bytes: x64Good,
    codeBaseVa: CODE_BASE,
    spawnWorkerEntryVas: [0x401021],
    verifiedWorkerEntryVas: [0x401027],
  });
  assert.equal(rX64.ok, true, rX64.ok ? "" : rX64.message);
  if (rX64.ok) {
    assert.equal(rX64.callSites.length, 1);
    assert.equal(rX64.callSites[0]!.workerEntryVa, 0x401027);
    assert.equal(rX64.callSites[0]!.stackBytes, 16384);
    assert.deepEqual(rX64.premises, ["native_threads_unmodeled"]);
  }

  // When concurrentMemoryModelVerified: true, native_threads_unmodeled is graduated.
  const rX64Grad = verifyNativeCloneCallSites({
    arch: "linux-x86_64",
    bytes: x64Good,
    codeBaseVa: CODE_BASE,
    spawnWorkerEntryVas: [0x401021],
    verifiedWorkerEntryVas: [0x401027],
    concurrentMemoryModelVerified: true,
  });
  assert.equal(rX64Grad.ok, true);
  if (rX64Grad.ok) assert.deepEqual(rX64Grad.premises, []);

  // AArch64 (`adr x0, +32; movz x2, #16384; bl +64; ret`):
  //   worker VA = 0x401000 + 32 = 0x401020
  //   spawn_worker VA = 0x401000 + 8 + 64 = 0x401048
  const armAdrGood = [
    0x00, 0x01, 0x00, 0x10,
    0x02, 0x00, 0x88, 0xd2,
    0x10, 0x00, 0x00, 0x94,
    0xc0, 0x03, 0x5f, 0xd6,
  ];
  const rArmAdr = verifyNativeCloneCallSites({
    arch: "linux-aarch64",
    bytes: armAdrGood,
    codeBaseVa: CODE_BASE,
    spawnWorkerEntryVas: [0x401048],
    verifiedWorkerEntryVas: [0x401020],
  });
  assert.equal(rArmAdr.ok, true, rArmAdr.ok ? "" : rArmAdr.message);
  if (rArmAdr.ok) {
    assert.equal(rArmAdr.callSites[0]!.workerEntryVa, 0x401020);
    assert.equal(rArmAdr.callSites[0]!.stackBytes, 16384);
  }

  // AArch64 (`adrp x0, +16384; add x0, x0, #80; movz x2, #8192; bl +64; ret`):
  //   worker VA = (0x401000 & ~0xfff) + 0x4000 + 80 = 0x405050
  //   spawn_worker VA = 0x401000 + 12 + 64 = 0x40104c
  const armAdrpGood = [
    0x20, 0x00, 0x00, 0x90,
    0x00, 0x40, 0x01, 0x91,
    0x02, 0x00, 0x84, 0xd2,
    0x10, 0x00, 0x00, 0x94,
    0xc0, 0x03, 0x5f, 0xd6,
  ];
  const rArmAdrp = verifyNativeCloneCallSites({
    arch: "linux-aarch64",
    bytes: armAdrpGood,
    codeBaseVa: CODE_BASE,
    spawnWorkerEntryVas: [0x40104c],
    verifiedWorkerEntryVas: [0x405050],
  });
  assert.equal(rArmAdrp.ok, true, rArmAdrp.ok ? "" : rArmAdrp.message);
  if (rArmAdrp.ok) {
    assert.equal(rArmAdrp.callSites[0]!.workerEntryVa, 0x405050);
    assert.equal(rArmAdrp.callSites[0]!.stackBytes, 8192);
  }
});

test("verifyNativeCloneCallSites negative controls refuse data/interior targets, dynamic pointers, mid-setup jump bypass, bad stack_bytes, call clobber, and indirect jumps", () => {
  // 1. Worker points to unverified data address or interior instruction offset.
  const x64BadTarget = [
    0x48, 0x8d, 0x3d, 0x21, 0x00, 0x00, 0x00,
    0xba, 0x00, 0x40, 0x00, 0x00,
    0xe8, 0x10, 0x00, 0x00, 0x00,
    0xc3,
  ];
  const negInterior = verifyNativeCloneCallSites({
    arch: "linux-x86_64",
    bytes: x64BadTarget,
    codeBaseVa: CODE_BASE,
    spawnWorkerEntryVas: [0x401021],
    verifiedWorkerEntryVas: [0x401027],
  });
  assert.equal(negInterior.ok, false);
  if (!negInterior.ok) assert.equal(negInterior.code, "clone-unverified-worker-entry");

  // 2. Unproved dynamic worker target (`rdi` never set before `call spawn_worker`).
  const x64Dynamic = [
    0xba, 0x00, 0x40, 0x00, 0x00,
    0xe8, 0x17, 0x00, 0x00, 0x00,
    0xc3,
  ];
  const negDyn = verifyNativeCloneCallSites({
    arch: "linux-x86_64",
    bytes: x64Dynamic,
    codeBaseVa: CODE_BASE,
    spawnWorkerEntryVas: [0x401021],
    verifiedWorkerEntryVas: [0x401027],
  });
  assert.equal(negDyn.ok, false);
  if (!negDyn.ok) assert.equal(negDyn.code, "clone-unproved-worker-entry");

  // 3. Internal branch landing between `lea rdi` and `call spawn_worker` MUST invalidate rdi.
  const x64MidJump = [
    0x74, 0x0c,
    0x48, 0x8d, 0x3d, 0x1e, 0x00, 0x00, 0x00,
    0xba, 0x00, 0x40, 0x00, 0x00,
    0xe8, 0x0e, 0x00, 0x00, 0x00,
    0xc3,
  ];
  const negMid = verifyNativeCloneCallSites({
    arch: "linux-x86_64",
    bytes: x64MidJump,
    codeBaseVa: CODE_BASE,
    spawnWorkerEntryVas: [0x401021],
    verifiedWorkerEntryVas: [0x401027],
  });
  assert.equal(negMid.ok, false);
  if (!negMid.ok) assert.equal(negMid.code, "clone-unproved-worker-entry");

  // 4. Undersized or unaligned stack_bytes MUST fail closed.
  const x64SmallStack = [
    0x48, 0x8d, 0x3d, 0x20, 0x00, 0x00, 0x00,
    0xba, 0x00, 0x08, 0x00, 0x00,
    0xe8, 0x10, 0x00, 0x00, 0x00,
    0xc3,
  ];
  const negSmall = verifyNativeCloneCallSites({
    arch: "linux-x86_64",
    bytes: x64SmallStack,
    codeBaseVa: CODE_BASE,
    spawnWorkerEntryVas: [0x401021],
    verifiedWorkerEntryVas: [0x401027],
  });
  assert.equal(negSmall.ok, false);
  if (!negSmall.ok) assert.equal(negSmall.code, "clone-invalid-stack-bytes");

  const x64UnalignedStack = [
    0x48, 0x8d, 0x3d, 0x20, 0x00, 0x00, 0x00,
    0xba, 0x04, 0x10, 0x00, 0x00,
    0xe8, 0x10, 0x00, 0x00, 0x00,
    0xc3,
  ];
  const negAlign = verifyNativeCloneCallSites({
    arch: "linux-x86_64",
    bytes: x64UnalignedStack,
    codeBaseVa: CODE_BASE,
    spawnWorkerEntryVas: [0x401021],
    verifiedWorkerEntryVas: [0x401027],
  });
  assert.equal(negAlign.ok, false);
  if (!negAlign.ok) assert.equal(negAlign.code, "clone-invalid-stack-bytes");

  // 5. Intervening `call helper` clobbers caller-saved `rdi`/`rdx` before `call spawn_worker`.
  const x64Clobber = [
    0x48, 0x8d, 0x3d, 0x20, 0x00, 0x00, 0x00,
    0xba, 0x00, 0x40, 0x00, 0x00,
    0xe8, 0x50, 0x00, 0x00, 0x00,
    0xe8, 0x0b, 0x00, 0x00, 0x00,
    0xc3,
  ];
  const negClobber = verifyNativeCloneCallSites({
    arch: "linux-x86_64",
    bytes: x64Clobber,
    codeBaseVa: CODE_BASE,
    spawnWorkerEntryVas: [0x401021],
    verifiedWorkerEntryVas: [0x401027],
  });
  assert.equal(negClobber.ok, false);
  if (!negClobber.ok) assert.equal(negClobber.code, "clone-unproved-worker-entry");

  // 6. AArch64 indirect branch (`br x0`) forbidden inside verified worker launcher.
  const armIndirect = [0x00, 0x00, 0x1f, 0xd6];
  const negInd = verifyNativeCloneCallSites({
    arch: "linux-aarch64",
    bytes: armIndirect,
    codeBaseVa: CODE_BASE,
    spawnWorkerEntryVas: [0x401048],
    verifiedWorkerEntryVas: [0x401020],
  });
  assert.equal(negInd.ok, false);
  if (!negInd.ok) assert.equal(negInd.code, "clone-indirect-transfer-forbidden");
});

function writeU16(buf: Uint8Array, off: number, val: number): void {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >>> 8) & 0xff;
}

function writeU32(buf: Uint8Array, off: number, val: number): void {
  buf[off] = val & 0xff;
  buf[off + 1] = (val >>> 8) & 0xff;
  buf[off + 2] = (val >>> 16) & 0xff;
  buf[off + 3] = (val >>> 24) & 0xff;
}

function writeU64(buf: Uint8Array, off: number, val: number): void {
  writeU32(buf, off, val >>> 0);
  writeU32(buf, off + 4, Math.floor(val / 0x100000000) >>> 0);
}

function rel32Le(fromVa: number, insnLen: number, targetVa: number): number[] {
  const rel = (targetVa - (fromVa + insnLen)) | 0;
  return [rel & 0xff, (rel >>> 8) & 0xff, (rel >>> 16) & 0xff, (rel >>> 24) & 0xff];
}

function buildSpawnWorkerPieImage(mainCode: readonly number[]): {
  readonly image: number[];
  readonly ranges: readonly AuthoredRange[];
  readonly catalog: readonly CatalogRange[];
} {
  const spawnHex = parseHexSource(readFileSync(join(ROOT, "catalog/sys/spawn_worker@0.0.0/x86_64/code.hex"), "utf8"));
  const exitHex = parseHexSource(readFileSync(join(ROOT, "catalog/sys/exit@0.0.0/x86_64/code.hex"), "utf8"));
  assert.equal(spawnHex.ok, true);
  assert.equal(exitHex.ok, true);
  const spawnBytes = spawnHex.ok ? spawnHex.source.bytes : [];
  const exitBytes = exitHex.ok ? exitHex.source.bytes : [];
  const workerBytes = [0x31, 0xc0, 0xc3]; // xor eax, eax; ret

  const MAIN_VA = 0x2000;
  const buf = new Uint8Array(0x2000);
  buf.fill(0xcc, 0x1000, 0x1500);
  buf[0] = 0x7f; buf[1] = 0x45; buf[2] = 0x4c; buf[3] = 0x46;
  buf[4] = 2; buf[5] = 1; buf[6] = 1;
  writeU16(buf, 16, 3); // ET_DYN
  writeU16(buf, 18, 62); // EM_X86_64
  writeU32(buf, 20, 1);
  writeU64(buf, 24, MAIN_VA);
  writeU64(buf, 32, 64);
  writeU16(buf, 52, 64);
  writeU16(buf, 54, 56);
  writeU16(buf, 56, 4);

  let ph = 64;
  writeU32(buf, ph, 1); writeU32(buf, ph + 4, 4);
  writeU64(buf, ph + 8, 0); writeU64(buf, ph + 16, 0); writeU64(buf, ph + 24, 0);
  writeU64(buf, ph + 32, 64 + 4 * 56); writeU64(buf, ph + 40, 64 + 4 * 56); writeU64(buf, ph + 48, 0x1000);
  ph += 56;
  writeU32(buf, ph, 1); writeU32(buf, ph + 4, 5);
  writeU64(buf, ph + 8, 0x1000); writeU64(buf, ph + 16, MAIN_VA); writeU64(buf, ph + 24, MAIN_VA);
  writeU64(buf, ph + 32, 0x500); writeU64(buf, ph + 40, 0x500); writeU64(buf, ph + 48, 0x1000);
  ph += 56;
  writeU32(buf, ph, 1); writeU32(buf, ph + 4, 6);
  writeU64(buf, ph + 8, 0x2000); writeU64(buf, ph + 16, 0x4000); writeU64(buf, ph + 24, 0x4000);
  writeU64(buf, ph + 32, 0); writeU64(buf, ph + 40, 0x1000); writeU64(buf, ph + 48, 0x1000);
  ph += 56;
  writeU32(buf, ph, 0x6474e551); writeU32(buf, ph + 4, 6);
  writeU64(buf, ph + 48, 16);

  // Layout inside RX segment (VA 0x2000 -> file 0x1000):
  //   0x2000 (file 0x1000, cap 0x100): authored main
  //   0x2100 (file 0x1100, cap 0x100): authored worker
  //   0x2200 (file 0x1200, cap 0x200): catalog sys/spawn_worker@0.0.0
  //   0x2400 (file 0x1400, cap 0x100): catalog sys/exit@0.0.0
  for (let i = 0; i < mainCode.length; i++) buf[0x1000 + i] = mainCode[i]!;
  for (let i = 0; i < workerBytes.length; i++) buf[0x1100 + i] = workerBytes[i]!;
  for (let i = 0; i < spawnBytes.length; i++) buf[0x1200 + i] = spawnBytes[i]!;
  for (let i = 0; i < exitBytes.length; i++) buf[0x1400 + i] = exitBytes[i]!;

  return {
    image: Array.from(buf),
    ranges: [
      { range_id: "main", file_offset: 0x1000, capacity: 0x100, used_length: mainCode.length, allowed_edges: [] },
      { range_id: "worker", file_offset: 0x1100, capacity: 0x100, used_length: workerBytes.length, allowed_edges: [] },
    ],
    catalog: [
      {
        range_id: "cat_spawn_worker",
        file_offset: 0x1200,
        capacity: 0x200,
        used_length: spawnBytes.length,
        verification_mode: "audited_syscall_primitive",
        side_effect_class: "syscall:clone",
      },
      {
        range_id: "cat_exit",
        file_offset: 0x1400,
        capacity: 0x100,
        used_length: exitBytes.length,
        verification_mode: "audited_syscall_primitive",
        side_effect_class: "syscall:exit",
      },
    ],
  };
}

test("verifyElf wires verifyNativeCloneCallSites automatically on images linking syscall:clone", () => {
  const MAIN_VA = 0x2000;
  const WORKER_VA = 0x2100;
  const SPAWN_VA = 0x2200;
  const EXIT_VA = 0x2400;

  const makeMain = (workerTargetVa: number, stackBytes: number): number[] => {
    const out: number[] = [];
    // lea rdi, [rip + disp32] (7 bytes)
    out.push(0x48, 0x8d, 0x3d, ...rel32Le(MAIN_VA + out.length, 7, workerTargetVa));
    // xor esi, esi (2 bytes)
    out.push(0x31, 0xf6);
    // mov edx, imm32 (5 bytes)
    out.push(0xba, stackBytes & 0xff, (stackBytes >>> 8) & 0xff, (stackBytes >>> 16) & 0xff, (stackBytes >>> 24) & 0xff);
    // call SPAWN_VA (5 bytes)
    out.push(0xe8, ...rel32Le(MAIN_VA + out.length, 5, SPAWN_VA));
    // xor edi, edi; jmp EXIT_VA (7 bytes)
    out.push(0x31, 0xff);
    out.push(0xe9, ...rel32Le(MAIN_VA + out.length, 5, EXIT_VA));
    return out;
  };

  // 0. Default fail-closed: without checkNativeThreadEntry: true, syscall:clone stays refused by syscallPolicy.
  const goodImg = buildSpawnWorkerPieImage(makeMain(WORKER_VA, 16384));
  const defaultRefused = verifyElf(goodImg.image, {
    ranges: goodImg.ranges,
    layout: "standalone",
    catalog: goodImg.catalog,
  });
  assert.equal(defaultRefused.ok, false, "default verifyElf without checkNativeThreadEntry must stay fail-closed on clone");
  assert.equal(defaultRefused.code, "elf-syscall");

  // 1a. Even with checkNativeThreadEntry: true, single-threaded alloc-liveness stays fail-closed on clone unless opted out.
  const allocStillClosed = verifyElf(goodImg.image, {
    ranges: goodImg.ranges,
    layout: "standalone",
    catalog: goodImg.catalog,
    checkNativeThreadEntry: true,
  });
  assert.equal(allocStillClosed.ok, false, "single-threaded alloc-liveness must stay fail-closed on clone");
  assert.equal(allocStillClosed.code, "alloc-unsafe-syscall");

  // 1b. Positive: with checkNativeThreadEntry: true and single-threaded alloc-liveness disabled,
  //     verified worker entry VA (0x2100) + valid 16384-byte stack passes verifyElf.
  const goodRes = verifyElf(goodImg.image, {
    ranges: goodImg.ranges,
    layout: "standalone",
    catalog: goodImg.catalog,
    checkNativeThreadEntry: true,
    checkAllocLiveness: false,
  });
  assert.equal(goodRes.ok, true, goodRes.ok ? "" : `${goodRes.code}: ${goodRes.message}`);

  // 2. Negative: unverified interior worker target (WORKER_VA + 1) fails closed in verifyElf.
  const badTargetImg = buildSpawnWorkerPieImage(makeMain(WORKER_VA + 1, 16384));
  const badTargetRes = verifyElf(badTargetImg.image, {
    ranges: badTargetImg.ranges,
    layout: "standalone",
    catalog: badTargetImg.catalog,
    checkNativeThreadEntry: true,
  });
  assert.equal(badTargetRes.ok, false, "unverified interior worker target must be refused by verifyElf");
  assert.equal(badTargetRes.code, "clone-unverified-worker-entry");

  // 3. Negative: raw syscall:* catalog primitive (EXIT_VA) is NOT a valid worker entry VA.
  const syscallWorkerImg = buildSpawnWorkerPieImage(makeMain(EXIT_VA, 16384));
  const syscallWorkerRes = verifyElf(syscallWorkerImg.image, {
    ranges: syscallWorkerImg.ranges,
    layout: "standalone",
    catalog: syscallWorkerImg.catalog,
    checkNativeThreadEntry: true,
  });
  assert.equal(syscallWorkerRes.ok, false, "syscall:* span must not be admitted as a worker target");
  assert.equal(syscallWorkerRes.code, "clone-unverified-worker-entry");

  // 4. Negative: invalid stack_bytes (< 4096) fails closed in verifyElf.
  const badStackImg = buildSpawnWorkerPieImage(makeMain(WORKER_VA, 1024));
  const badStackRes = verifyElf(badStackImg.image, {
    ranges: badStackImg.ranges,
    layout: "standalone",
    catalog: badStackImg.catalog,
    checkNativeThreadEntry: true,
  });
  assert.equal(badStackRes.ok, false, "invalid stack_bytes must be refused by verifyElf");
  assert.equal(badStackRes.code, "clone-invalid-stack-bytes");

  // 5. Negative: indirect call (`call rax` / `ff d0` on x86-64 and `blr x0` / `00 00 3f d6` on AArch64)
  //    MUST be refused fail-closed (`clone-indirect-transfer-forbidden`).
  const x64CallIndirect = verifyNativeCloneCallSites({
    arch: "linux-x86_64",
    bytes: [0xff, 0xd0, 0xc3],
    codeBaseVa: CODE_BASE,
    spawnWorkerEntryVas: [0x401021],
    verifiedWorkerEntryVas: [0x401027],
  });
  assert.equal(x64CallIndirect.ok, false, "x86-64 call_indirect must fail closed");
  if (!x64CallIndirect.ok) assert.equal(x64CallIndirect.code, "clone-indirect-transfer-forbidden");

  const armBlr = verifyNativeCloneCallSites({
    arch: "linux-aarch64",
    bytes: [0x00, 0x00, 0x3f, 0xd6, 0xc0, 0x03, 0x5f, 0xd6],
    codeBaseVa: CODE_BASE,
    spawnWorkerEntryVas: [0x401048],
    verifiedWorkerEntryVas: [0x401020],
  });
  assert.equal(armBlr.ok, false, "AArch64 blr (call_indirect) must fail closed");
  if (!armBlr.ok) assert.equal(armBlr.code, "clone-indirect-transfer-forbidden");

  // 6. Negative: conditional branch (`je spawn_worker` / `0f 84 rel32`) targeting spawn_worker
  //    without proved worker/stack setup MUST fail closed (cannot bypass via jcc!).
  const jccToSpawn = [
    0x0f, 0x84, ...rel32Le(MAIN_VA, 6, SPAWN_VA),
    0x31, 0xff,
    0xe9, ...rel32Le(MAIN_VA + 8, 5, EXIT_VA),
  ];
  const jccImg = buildSpawnWorkerPieImage(jccToSpawn);
  const jccRes = verifyElf(jccImg.image, {
    ranges: jccImg.ranges,
    layout: "standalone",
    catalog: jccImg.catalog,
    checkNativeThreadEntry: true,
    checkAllocLiveness: false,
  });
  assert.equal(jccRes.ok, false, "conditional branch jcc into spawn_worker without setup must fail closed");
  assert.equal(jccRes.code, "clone-non-call-transfer-forbidden");

  // 7. Negative: branch targeting interior offset of spawn_worker span (`SPAWN_VA + 4`) fails closed.
  const interiorCode = [
    0xe9, ...rel32Le(MAIN_VA, 5, SPAWN_VA + 4),
  ];
  const interiorImg = buildSpawnWorkerPieImage(interiorCode);
  const interiorRes = verifyElf(interiorImg.image, {
    ranges: interiorImg.ranges,
    layout: "standalone",
    catalog: interiorImg.catalog,
    checkNativeThreadEntry: true,
    checkAllocLiveness: false,
  });
  assert.equal(interiorRes.ok, false, "branch to interior offset of spawn_worker must fail closed");
  assert.equal(interiorRes.code, "clone-interior-spawn-target");

  // 8. Negative: cross-span jump from worker directly to `main + callOffset` bypassing `lea rdi`/`mov edx` setup.
  const crossBypassImg = buildSpawnWorkerPieImage(makeMain(WORKER_VA, 16384));
  // Inside makeMain: lea(7) + xor(2) + mov(5) = offset 14 is `call SPAWN_VA` (VA 0x200e).
  // Replace worker (at file 0x1100, VA 0x2100) with `jmp 0x200e` (5 bytes).
  const jumpToCall = [0xe9, ...rel32Le(WORKER_VA, 5, MAIN_VA + 14)];
  for (let i = 0; i < jumpToCall.length; i++) crossBypassImg.image[0x1100 + i] = jumpToCall[i]!;
  const crossBypassRanges: AuthoredRange[] = [
    crossBypassImg.ranges[0]!,
    { range_id: "worker", file_offset: 0x1100, capacity: 0x100, used_length: jumpToCall.length, allowed_edges: [] },
  ];
  const crossBypassRes = verifyElf(crossBypassImg.image, {
    ranges: crossBypassRanges,
    layout: "standalone",
    catalog: crossBypassImg.catalog,
    checkNativeThreadEntry: true,
    checkAllocLiveness: false,
  });
  assert.equal(crossBypassRes.ok, false, "cross-span jump skipping worker setup must fail closed");
  assert.equal(crossBypassRes.code, "clone-unproved-worker-entry");

  // 9. Negative: ELF e_entry pointing directly to SPAWN_VA fails closed (`clone-direct-entry-forbidden`).
  const directEntryImg = buildSpawnWorkerPieImage(makeMain(WORKER_VA, 16384));
  // Patch e_entry (offset 24, u64 LE) from 0x2000 to SPAWN_VA (0x2200).
  directEntryImg.image[24] = SPAWN_VA & 0xff;
  directEntryImg.image[25] = (SPAWN_VA >>> 8) & 0xff;
  const directEntryRes = verifyElf(directEntryImg.image, {
    ranges: directEntryImg.ranges,
    layout: "standalone",
    catalog: directEntryImg.catalog,
    checkNativeThreadEntry: true,
    checkAllocLiveness: false,
  });
  assert.equal(directEntryRes.ok, false, "ELF e_entry entering spawn_worker directly must fail closed");
  assert.equal(directEntryRes.code, "clone-direct-entry-forbidden");

  // 10. Negative: non-terminating span falling through directly into SPAWN_VA fails closed (`clone-fallthrough-forbidden`).
  const fallImg = buildSpawnWorkerPieImage(makeMain(WORKER_VA, 16384));
  // Place a 0x100-byte NOP sled in worker (VA 0x2100..0x2200, right before SPAWN_VA 0x2200) with no ret/jmp!
  for (let i = 0; i < 0x100; i++) fallImg.image[0x1100 + i] = 0x90;
  const fallRanges: AuthoredRange[] = [
    fallImg.ranges[0]!,
    { range_id: "worker", file_offset: 0x1100, capacity: 0x100, used_length: 0x100, allowed_edges: [] },
  ];
  const fallRes = verifyElf(fallImg.image, {
    ranges: fallRanges,
    layout: "standalone",
    catalog: fallImg.catalog,
    checkNativeThreadEntry: true,
    checkAllocLiveness: false,
  });
  assert.equal(fallRes.ok, false, "fallthrough into spawn_worker must fail closed");
  assert.equal(fallRes.code, "clone-fallthrough-forbidden");

  // 11. Negative (critical exploit regression): spawned worker executes `push r11; ret` to forge a
  //     return address into an interior audited syscall site. Even though no direct `call` targets
  //     `worker`, `syscallPolicy` MUST treat `worker` as a live entry point and refuse `push; ret`.
  const rogueWorkerImg = buildSpawnWorkerPieImage(makeMain(WORKER_VA, 16384));
  // worker at file 0x1100 (VA 0x2100): `push r11` (41 53) ; `ret` (c3)
  const rogueWorkerBytes = [0x41, 0x53, 0xc3];
  for (let i = 0; i < rogueWorkerBytes.length; i++) rogueWorkerImg.image[0x1100 + i] = rogueWorkerBytes[i]!;
  const rogueWorkerRanges: AuthoredRange[] = [
    rogueWorkerImg.ranges[0]!,
    { range_id: "worker", file_offset: 0x1100, capacity: 0x100, used_length: rogueWorkerBytes.length, allowed_edges: [] },
  ];
  const rogueWorkerRes = verifyElf(rogueWorkerImg.image, {
    ranges: rogueWorkerRanges,
    layout: "standalone",
    catalog: rogueWorkerImg.catalog,
    checkNativeThreadEntry: true,
    checkAllocLiveness: false,
  });
  assert.equal(rogueWorkerRes.ok, false, "spawned worker with forged push;ret return slot must fail closed");
  assert.equal(rogueWorkerRes.code, "elf-syscall");
  assert.match(rogueWorkerRes.message, /uncontrolled return/);

  // 12. Negative (parent return-slot forgery): tail `jmp spawn_worker` with valid rdi/rdx MUST be refused
  //     (`clone-non-call-transfer-forbidden`) so caller cannot push a forged parent return address first.
  const tailJmpMain: number[] = [];
  tailJmpMain.push(0x41, 0x53); // push r11 (forged return address!)
  tailJmpMain.push(0x48, 0x8d, 0x3d, ...rel32Le(MAIN_VA + tailJmpMain.length, 7, WORKER_VA));
  tailJmpMain.push(0xba, 0x00, 0x40, 0x00, 0x00); // mov edx, 16384
  tailJmpMain.push(0xe9, ...rel32Le(MAIN_VA + tailJmpMain.length, 5, SPAWN_VA)); // jmp spawn_worker
  const tailJmpImg = buildSpawnWorkerPieImage(tailJmpMain);
  const tailJmpRes = verifyElf(tailJmpImg.image, {
    ranges: tailJmpImg.ranges,
    layout: "standalone",
    catalog: tailJmpImg.catalog,
    checkNativeThreadEntry: true,
    checkAllocLiveness: false,
  });
  assert.equal(tailJmpRes.ok, false, "tail jmp into spawn_worker must fail closed");
  assert.equal(tailJmpRes.code, "clone-non-call-transfer-forbidden");

  // 13. Negative: `movzx rdi, al` (narrow source register) must NOT inherit full 64-bit tracked rax.
  //   0x00: lea rax, [rip + 0x20]   (48 8d 05 20 00 00 00) -> rax = 0x401027
  //   0x07: movzx rdi, al           (48 0f b6 f8)          -> rdi = zero-extended low byte only!
  //   0x0b: mov edx, 0x4000         (ba 00 40 00 00)
  //   0x10: call +0x10              (e8 10 00 00 00)       -> 0x401025
  //   0x15: ret                     (c3)
  const movzxBypass = verifyNativeCloneCallSites({
    arch: "linux-x86_64",
    bytes: [
      0x48, 0x8d, 0x05, 0x20, 0x00, 0x00, 0x00,
      0x48, 0x0f, 0xb6, 0xf8,
      0xba, 0x00, 0x40, 0x00, 0x00,
      0xe8, 0x10, 0x00, 0x00, 0x00,
      0xc3,
    ],
    codeBaseVa: CODE_BASE,
    spawnWorkerEntryVas: [0x401025],
    verifiedWorkerEntryVas: [0x401027],
  });
  assert.equal(movzxBypass.ok, false, "movzx from narrow register must not preserve full 64-bit worker VA");
  if (!movzxBypass.ok) assert.equal(movzxBypass.code, "clone-unproved-worker-entry");

  // 14. Negative: ELF e_entry landing at interior offset `MAIN_VA + 14` (`call spawn_worker`) skips
  //     the preceding `lea rdi`/`mov edx` setup -> MUST fail closed (`clone-unproved-worker-entry`).
  const interiorEntryImg = buildSpawnWorkerPieImage(makeMain(WORKER_VA, 16384));
  const interiorEntryVa = MAIN_VA + 14;
  interiorEntryImg.image[24] = interiorEntryVa & 0xff;
  interiorEntryImg.image[25] = (interiorEntryVa >>> 8) & 0xff;
  const interiorEntryRes = verifyElf(interiorEntryImg.image, {
    ranges: interiorEntryImg.ranges,
    layout: "standalone",
    catalog: interiorEntryImg.catalog,
    checkNativeThreadEntry: true,
    checkAllocLiveness: false,
  });
  assert.equal(interiorEntryRes.ok, false, "interior e_entry skipping spawn_worker setup must fail closed");
  assert.ok(
    interiorEntryRes.code === "elf-entry" || interiorEntryRes.code === "clone-unproved-worker-entry",
    `expected elf-entry or clone-unproved-worker-entry, got ${interiorEntryRes.code}`,
  );

  // 15. Negative: hardcoded link-time constant `mov edi, WORKER_VA` (non-PC-relative!) on ET_DYN PIE
  //     image MUST fail closed (`clone-non-pie-worker-entry`) because ASLR relocates ET_DYN at runtime.
  const absImmMain: number[] = [];
  // mov edi, WORKER_VA (bf 00 21 00 00)
  absImmMain.push(0xbf, WORKER_VA & 0xff, (WORKER_VA >>> 8) & 0xff, 0, 0);
  // xor esi, esi (31 f6)
  absImmMain.push(0x31, 0xf6);
  // mov edx, 16384 (ba 00 40 00 00)
  absImmMain.push(0xba, 0x00, 0x40, 0x00, 0x00);
  // call SPAWN_VA
  absImmMain.push(0xe8, ...rel32Le(MAIN_VA + absImmMain.length, 5, SPAWN_VA));
  // xor edi, edi; jmp EXIT_VA
  absImmMain.push(0x31, 0xff);
  absImmMain.push(0xe9, ...rel32Le(MAIN_VA + absImmMain.length, 5, EXIT_VA));
  const absImmImg = buildSpawnWorkerPieImage(absImmMain);
  const absImmRes = verifyElf(absImmImg.image, {
    ranges: absImmImg.ranges,
    layout: "standalone",
    catalog: absImmImg.catalog,
    checkNativeThreadEntry: true,
    checkAllocLiveness: false,
  });
  assert.equal(absImmRes.ok, false, "non-PC-relative constant worker VA on ET_DYN PIE must fail closed");
  assert.equal(absImmRes.code, "clone-non-pie-worker-entry");

  // 16. Negative: declared indirectTargets targeting SPAWN_VA MUST fail closed.
  const indTargetImg = buildSpawnWorkerPieImage(makeMain(WORKER_VA, 16384));
  const indTargetRes = verifyElf(indTargetImg.image, {
    ranges: indTargetImg.ranges,
    layout: "standalone",
    catalog: indTargetImg.catalog,
    indirectTargets: [SPAWN_VA],
    checkNativeThreadEntry: true,
    checkAllocLiveness: false,
  });
  assert.equal(indTargetRes.ok, false, "indirectTargets targeting spawn_worker must fail closed");
  assert.equal(indTargetRes.code, "clone-indirect-transfer-forbidden");

  // 17. Negative: AArch64 `ret x0` (00 00 5f d6) is an indirect register jump -> MUST fail closed.
  const armRetX0 = verifyNativeCloneCallSites({
    arch: "linux-aarch64",
    bytes: [0x00, 0x00, 0x5f, 0xd6],
    codeBaseVa: CODE_BASE,
    spawnWorkerEntryVas: [0x401048],
    verifiedWorkerEntryVas: [0x401020],
  });
  assert.equal(armRetX0.ok, false, "AArch64 ret x0 indirect jump must fail closed");
  if (!armRetX0.ok) assert.equal(armRetX0.code, "clone-indirect-transfer-forbidden");

  // 18. Negative: raw authored `clone` syscall (nr 56) allowed via `allowedSyscalls: ["clone"]`
  //     or custom `syscallPolicy` MUST still fail closed (`clone-unaudited-primitive`) even if
  //     `checkNativeThreadEntry: false` is passed!
  const rawCloneMain = [
    0xb8, 0x38, 0x00, 0x00, 0x00, // mov eax, 56 (SYS_clone)
    0x0f, 0x05,                   // syscall
    0x31, 0xff,                   // xor edi, edi
    0xe9, ...rel32Le(MAIN_VA + 9, 5, EXIT_VA),
  ];
  const rawCloneImg = buildSpawnWorkerPieImage(rawCloneMain);
  // Replace unused spawn_worker region with int3 (0xcc) padding so ELF container checks pass
  // and reach the raw authored `clone` syscall check cleanly.
  for (let i = 0x1200; i < 0x1300; i++) rawCloneImg.image[i] = 0xcc;
  const rawCloneRes = verifyElf(rawCloneImg.image, {
    ranges: rawCloneImg.ranges,
    layout: "standalone",
    catalog: [rawCloneImg.catalog[1]!], // only exit catalog span; no spawn_worker span
    allowedSyscalls: ["clone"],
    checkNativeThreadEntry: false,
    checkAllocLiveness: false,
  });
  assert.equal(rawCloneRes.ok, false, "raw authored clone syscall via allowedSyscalls must never pass");
  assert.equal(rawCloneRes.code, "elf-syscall");

  // 18b. Even a custom `syscallPolicy` permitting a raw authored `clone` site with `checkNativeThreadEntry: false`
  //      MUST fail closed (`clone-unaudited-primitive`) — no fail-open bypass!
  const customCloneRes = verifyElf(rawCloneImg.image, {
    ranges: rawCloneImg.ranges,
    layout: "standalone",
    catalog: [rawCloneImg.catalog[1]!],
    checkNativeThreadEntry: false,
    checkAllocLiveness: false,
    syscallPolicy: () => ({
      ok: true,
      sites: [
        {
          span_id: "main",
          span_kind: "authored",
          file_offset: 0x1005,
          vaddr: MAIN_VA + 5,
          bytes_hex: "0f05",
          encoding: "syscall",
          audited: false,
          side_effect_class: null,
          syscall_number: 56,
          syscall_name: "clone",
          allowed: true,
        },
      ],
    }),
  });
  assert.equal(customCloneRes.ok, false, "custom syscallPolicy permitting raw clone must fail closed");
  assert.equal(customCloneRes.code, "clone-unaudited-primitive");

  // 19. Negative: internal branch targeting mid-instruction offset fails closed (`clone-misaligned-external-entry`).
  //   0x00: jmp +1 (eb 01) -> lands at offset 3, inside `mov edx, 0x4000` (0x02..0x06)!
  //   0x02: mov edx, 0x4000 (ba 00 40 00 00)
  //   0x07: ret (c3)
  const misalignRes = verifyNativeCloneCallSites({
    arch: "linux-x86_64",
    bytes: [0xeb, 0x01, 0xba, 0x00, 0x40, 0x00, 0x00, 0xc3],
    codeBaseVa: CODE_BASE,
    spawnWorkerEntryVas: [0x401025],
    verifiedWorkerEntryVas: [0x401027],
  });
  assert.equal(misalignRes.ok, false, "internal mid-instruction branch must fail closed");
  if (!misalignRes.ok) assert.equal(misalignRes.code, "clone-misaligned-external-entry");

  // 20. Negative (x86-64 16-bit LEA 0x66 prefix): `lea di, [rip+worker]` writes only low 16 bits
  //     and preserves attacker-chosen upper 48 bits -> MUST invalidate rdi and fail closed in both
  //     direct `verifyNativeCloneCallSites` and live `verifyElf`.
  //   0x00: movabs rdi, 0x0000deadbeef0000 (48 bf 00 00 ef be ad de 00 00) -> 10 bytes
  //   0x0a: lea di, [rip + 0x16]           (66 8d 3d 16 00 00 00)          -> 7 bytes (target 0x27)
  //   0x11: mov edx, 0x4000                (ba 00 40 00 00)                -> 5 bytes
  //   0x16: call +0x0a                     (e8 0a 00 00 00)                -> 5 bytes (target 0x25)
  //   0x1b: ret                            (c3)
  const lea16Unit = verifyNativeCloneCallSites({
    arch: "linux-x86_64",
    bytes: [
      0x48, 0xbf, 0x00, 0x00, 0xef, 0xbe, 0xad, 0xde, 0x00, 0x00,
      0x66, 0x8d, 0x3d, 0x16, 0x00, 0x00, 0x00,
      0xba, 0x00, 0x40, 0x00, 0x00,
      0xe8, 0x0a, 0x00, 0x00, 0x00,
      0xc3,
    ],
    codeBaseVa: CODE_BASE,
    spawnWorkerEntryVas: [CODE_BASE + 0x25],
    verifiedWorkerEntryVas: [CODE_BASE + 0x27],
  });
  assert.equal(lea16Unit.ok, false, "16-bit RIP-relative lea (0x66 prefix) must invalidate rdi and fail closed");
  if (!lea16Unit.ok) assert.equal(lea16Unit.code, "clone-unproved-worker-entry");

  const lea16Main: number[] = [];
  lea16Main.push(0x48, 0xbf, 0x00, 0x00, 0xef, 0xbe, 0xad, 0xde, 0x00, 0x00); // movabs rdi, 0xdeadbeef0000
  lea16Main.push(0x66, 0x8d, 0x3d, ...rel32Le(MAIN_VA + lea16Main.length, 7, WORKER_VA)); // lea di, [rip+worker]
  lea16Main.push(0x31, 0xf6); // xor esi, esi
  lea16Main.push(0xba, 0x00, 0x40, 0x00, 0x00); // mov edx, 16384
  lea16Main.push(0xe8, ...rel32Le(MAIN_VA + lea16Main.length, 5, SPAWN_VA));
  lea16Main.push(0x31, 0xff);
  lea16Main.push(0xe9, ...rel32Le(MAIN_VA + lea16Main.length, 5, EXIT_VA));
  const lea16Img = buildSpawnWorkerPieImage(lea16Main);
  const lea16ElfRes = verifyElf(lea16Img.image, {
    ranges: lea16Img.ranges,
    layout: "standalone",
    catalog: lea16Img.catalog,
    checkNativeThreadEntry: true,
    checkAllocLiveness: false,
  });
  assert.equal(lea16ElfRes.ok, false, "live verifyElf must refuse 16-bit lea di worker setup");
  assert.equal(lea16ElfRes.code, "clone-unproved-worker-entry");

  // 21. Negative (x86-64 32-bit LEA without REX.W): `lea edi, [rip+worker]` zero-extends a 32-bit
  //     truncated value and is NOT a 64-bit PC-relative pointer -> rejected on PIE (`clone-non-pie-worker-entry`)
  //     and rejected above 4 GiB (`clone-unverified-worker-entry`).
  const lea32Main: number[] = [];
  lea32Main.push(0x8d, 0x3d, ...rel32Le(MAIN_VA + lea32Main.length, 6, WORKER_VA)); // lea edi, [rip+worker]
  lea32Main.push(0x31, 0xf6);
  lea32Main.push(0xba, 0x00, 0x40, 0x00, 0x00);
  lea32Main.push(0xe8, ...rel32Le(MAIN_VA + lea32Main.length, 5, SPAWN_VA));
  lea32Main.push(0x31, 0xff);
  lea32Main.push(0xe9, ...rel32Le(MAIN_VA + lea32Main.length, 5, EXIT_VA));
  const lea32Img = buildSpawnWorkerPieImage(lea32Main);
  const lea32PieRes = verifyElf(lea32Img.image, {
    ranges: lea32Img.ranges,
    layout: "standalone",
    catalog: lea32Img.catalog,
    checkNativeThreadEntry: true,
    checkAllocLiveness: false,
  });
  assert.equal(lea32PieRes.ok, false, "32-bit lea edi is not PC-relative on ET_DYN PIE");
  assert.equal(lea32PieRes.code, "clone-non-pie-worker-entry");

  // Above 4 GiB non-PIE check: 32-bit lea edi truncates high 32 bits (0x1_0000_1026 -> 0x1026 != 0x1_0000_1026).
  const HIGH_BASE = 0x1_0000_1000;
  const lea32High = verifyNativeCloneCallSites({
    arch: "linux-x86_64",
    bytes: [
      0x8d, 0x3d, 0x20, 0x00, 0x00, 0x00, // 0x00: lea edi, [rip+0x20] -> low32(HIGH_BASE + 0x26) = 0x1026
      0xba, 0x00, 0x40, 0x00, 0x00,       // 0x06: mov edx, 0x4000
      0xe8, 0x10, 0x00, 0x00, 0x00,       // 0x0b: call +0x10 -> HIGH_BASE + 0x20
      0xc3,                               // 0x10: ret
    ],
    codeBaseVa: HIGH_BASE,
    spawnWorkerEntryVas: [HIGH_BASE + 0x20],
    verifiedWorkerEntryVas: [HIGH_BASE + 0x26],
  });
  assert.equal(lea32High.ok, false, "32-bit lea edi above 4 GiB truncates worker VA and must fail closed");
  if (!lea32High.ok) assert.equal(lea32High.code, "clone-unverified-worker-entry");

  // 22. Negative (AArch64 32-bit W-register width truncation after adr/adrp):
  //   a) `adrp x0, #0 ; add w0, w0, #0x20 ; movz x2, #16384 ; bl +0x38` -> `add w0` invalidates x0!
  const armAddW = verifyNativeCloneCallSites({
    arch: "linux-aarch64",
    bytes: [
      0x00, 0x00, 0x00, 0x90, // 0x00: adrp x0, #0
      0x00, 0x80, 0x00, 0x11, // 0x04: add w0, w0, #0x20 (32-bit W-reg!)
      0x02, 0x00, 0x88, 0xd2, // 0x08: movz x2, #0x4000
      0x0e, 0x00, 0x00, 0x94, // 0x0c: bl +0x38 -> CODE_BASE + 0x44
      0xc0, 0x03, 0x5f, 0xd6, // 0x10: ret
    ],
    codeBaseVa: CODE_BASE,
    spawnWorkerEntryVas: [CODE_BASE + 0x44],
    verifiedWorkerEntryVas: [CODE_BASE + 0x20],
  });
  assert.equal(armAddW.ok, false, "AArch64 32-bit add w0 after adrp must invalidate x0 and fail closed");
  if (!armAddW.ok) assert.equal(armAddW.code, "clone-unproved-worker-entry");

  //   b) `adr x0, #0x20 ; mov w0, w0 ; movz x2, #16384 ; bl +0x38` -> `mov w0, w0` truncates to 32-bit
  //      and clears pcRelative, so PIE (`requirePcRelativeWorkerVa: true`) AND >4 GiB fail closed!
  const armMovWBytes = [
    0x00, 0x01, 0x00, 0x10, // 0x00: adr x0, #0x20
    0xe0, 0x03, 0x00, 0x2a, // 0x04: mov w0, w0 (32-bit zero-extending truncation!)
    0x02, 0x00, 0x88, 0xd2, // 0x08: movz x2, #0x4000
    0x0e, 0x00, 0x00, 0x94, // 0x0c: bl +0x38 -> base + 0x44
    0xc0, 0x03, 0x5f, 0xd6, // 0x10: ret
  ];
  const armMovWPie = verifyNativeCloneCallSites({
    arch: "linux-aarch64",
    bytes: armMovWBytes,
    codeBaseVa: CODE_BASE,
    spawnWorkerEntryVas: [CODE_BASE + 0x44],
    verifiedWorkerEntryVas: [CODE_BASE + 0x20],
    requirePcRelativeWorkerVa: true,
  });
  assert.equal(armMovWPie.ok, false, "AArch64 32-bit mov w0 clears pcRelative on PIE");
  if (!armMovWPie.ok) assert.equal(armMovWPie.code, "clone-non-pie-worker-entry");

  const armMovWHigh = verifyNativeCloneCallSites({
    arch: "linux-aarch64",
    bytes: armMovWBytes,
    codeBaseVa: HIGH_BASE,
    spawnWorkerEntryVas: [HIGH_BASE + 0x44],
    verifiedWorkerEntryVas: [HIGH_BASE + 0x20],
  });
  assert.equal(armMovWHigh.ok, false, "AArch64 32-bit mov w0 above 4 GiB truncates pointer and fails closed");
  if (!armMovWHigh.ok) assert.equal(armMovWHigh.code, "clone-unverified-worker-entry");
});

test("verifyNativeCloneCallSites AArch64 invalidates worker pointers clobbered by xzr/wzr loads and writebacks", () => {
  // Base sequence:
  //   0x00: adr x0, +32            (0x10000100 -> target = CODE_BASE + 0x20)
  //   0x04: movz x2, #16384        (0xd2880002 -> stack_bytes = 16384)
  //   0x08: <clobbering insn>
  //   0x0c: bl +64                 (0x94000010 -> target = CODE_BASE + 0x0c + 0x40 = CODE_BASE + 0x4c)
  //   0x10: ret                    (0xd65f03c0)
  const makeSeq = (mid: readonly number[]): number[] => [
    0x00, 0x01, 0x00, 0x10,
    0x02, 0x00, 0x88, 0xd2,
    ...mid,
    0x10, 0x00, 0x00, 0x94,
    0xc0, 0x03, 0x5f, 0xd6,
  ];
  const checkSeq = (mid: readonly number[]) =>
    verifyNativeCloneCallSites({
      arch: "linux-aarch64",
      bytes: makeSeq(mid),
      codeBaseVa: CODE_BASE,
      spawnWorkerEntryVas: [CODE_BASE + 0x4c],
      verifiedWorkerEntryVas: [CODE_BASE + 0x20],
    });

  // 1. `ldp xzr, x0, [sp]` (0xa94003ff): loads attacker value into x0 while first dst is xzr!
  const rLdpXzr = checkSeq([0xff, 0x03, 0x40, 0xa9]);
  assert.equal(rLdpXzr.ok, false, "ldp xzr, x0, [sp] must invalidate tracked x0 worker pointer");
  if (!rLdpXzr.ok) assert.equal(rLdpXzr.code, "clone-unproved-worker-entry");

  // 2. `ldp wzr, w0, [sp]` (0x294003ff): 32-bit pair load into w0 while first dst is wzr!
  const rLdpWzr = checkSeq([0xff, 0x03, 0x40, 0x29]);
  assert.equal(rLdpWzr.ok, false, "ldp wzr, w0, [sp] must invalidate tracked x0 worker pointer");
  if (!rLdpWzr.ok) assert.equal(rLdpWzr.code, "clone-unproved-worker-entry");

  // 3. `ldr xzr, [x0], #8` (0xf840841f): post-index writeback increments x0 while dst is xzr!
  const rLdrXzrWb = checkSeq([0x1f, 0x84, 0x40, 0xf8]);
  assert.equal(rLdrXzrWb.ok, false, "ldr xzr, [x0], #8 must invalidate tracked x0 worker pointer");
  if (!rLdrXzrWb.ok) assert.equal(rLdrXzrWb.code, "clone-unproved-worker-entry");

  // 4. `ldr wzr, [x0], #8` (0xb840841f): 32-bit post-index writeback increments x0 while dst is wzr!
  const rLdrWzrWb = checkSeq([0x1f, 0x84, 0x40, 0xb8]);
  assert.equal(rLdrWzrWb.ok, false, "ldr wzr, [x0], #8 must invalidate tracked x0 worker pointer");
  if (!rLdrWzrWb.ok) assert.equal(rLdrWzrWb.code, "clone-unproved-worker-entry");

  // 5. Positive control: `cmp x0, x1` (`subs xzr, x0, x1` = 0xeb01001f) writes only flags, not x0.
  const rCmp = checkSeq([0x1f, 0x00, 0x01, 0xeb]);
  assert.equal(rCmp.ok, true, rCmp.ok ? "" : `cmp x0, x1 should preserve x0: ${rCmp.message}`);
});
