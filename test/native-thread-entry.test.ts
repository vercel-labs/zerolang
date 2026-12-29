import assert from "node:assert/strict";
import { test } from "node:test";

import { verifyNativeCloneCallSites } from "../src/verify/native-thread-entry.ts";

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
