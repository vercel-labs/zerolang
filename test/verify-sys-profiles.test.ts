import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";

import { parseJson } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { parseProfileSpec, profileAdmits } from "../src/verify/isa-policy.ts";
import { profileById } from "../src/verify/isa-profile.ts";
import { arm64ProfileById } from "../src/verify/isa-arm64.ts";
import type { CallTarget } from "../src/verify/calls.ts";

const ROOT = resolve(import.meta.dirname, "..");

function loadCatalogContract(relDir: string): RoutineContract {
  const raw = parseJson(readFileSync(join(ROOT, relDir, "contract.json"), "utf8"));
  if (!raw.ok) throw new Error(`${relDir}: invalid contract JSON: ${raw.message}`);
  const v = validateContract(raw.value);
  if (!v.ok) throw new Error(`${relDir}: invalid contract schema: ${v.errors[0]?.message ?? "unknown"}`);
  return v.value;
}

function makeVerifiedWorkerContract(target: "linux-x86_64" | "linux-aarch64"): RoutineContract {
  const isX64 = target === "linux-x86_64";
  return {
    schema: "zerolang-contract-v1",
    id: "test/verified_worker",
    version: "0.0.0",
    target,
    isa_profile: isX64 ? "zerolang-catalog-v1" : "zerolang-leaf-arm64-v1",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "1".repeat(64),
    code_bytes: 16,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [{ reg: isX64 ? "rdi" : "x0", name: "arg", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
      returns: [],
      clobbers: isX64 ? ["rax", "flags"] : ["x0", "flags"],
      preserves: isX64 ? ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"] : ["x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp"],
      stack_bytes: 0,
      stack_align: isX64 ? 8 : 16,
    },
    memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
    termination: { kind: "straight_line", max_iterations: null },
  };
}

function makeCallCtx(
  targetVa: number,
  relDir: string,
  extraTargets: readonly CallTarget[] = [],
): { callerRangeId: string; callerVa: number; targets: CallTarget[] } {
  return {
    callerRangeId: "caller",
    callerVa: 0x10000,
    targets: [
      {
        rangeId: relDir,
        entryVa: targetVa,
        allowedOffsets: [0],
        contract: loadCatalogContract(relDir),
        callees: [],
      },
      ...extraTargets,
    ],
  };
}

function x64Call(fromOff: number, targetOff: number): number[] {
  const rel = (targetOff - (fromOff + 5)) | 0;
  return [0xe8, rel & 0xff, (rel >>> 8) & 0xff, (rel >>> 16) & 0xff, (rel >>> 24) & 0xff];
}

function armBl(fromOff: number, targetOff: number): number[] {
  const imm26 = ((targetOff - fromOff) >> 2) & 0x03ffffff;
  const word = (0x94000000 | imm26) >>> 0;
  return [word & 0xff, (word >>> 8) & 0xff, (word >>> 16) & 0xff, (word >>> 24) & 0xff];
}

test("orthogonal +io, +mmap, and +threads profile features parse cleanly on func/stream/simd/module bases and stay refused on pure v1 leaves", () => {
  // Positive: x86-64 and AArch64 non-leaf bases admit +io, +mmap, +threads with canonical sorting!
  const x64All = parseProfileSpec("zerolang-func-v3+threads+io+mmap");
  assert.ok(x64All !== null);
  assert.equal(x64All.canonicalId, "zerolang-func-v3+io+mmap+threads");

  const armAll = parseProfileSpec("zerolang-func-arm64-v2+threads+mmap+io");
  assert.ok(armAll !== null);
  assert.equal(armAll.canonicalId, "zerolang-func-arm64-v2+io+mmap+threads");

  const x64Io = profileById("zerolang-func-v3+io");
  assert.ok(x64Io !== null);
  assert.ok(x64Io.allowedSideEffects.includes("syscall:read"));
  assert.ok(x64Io.allowedSideEffects.includes("syscall:write"));
  assert.ok(x64Io.allowedSideEffects.includes("syscall:exit"));
  assert.equal(x64Io.allowedSideEffects.includes("syscall:mmap_rw"), false);
  assert.equal(x64Io.allowedSideEffects.includes("syscall:clone"), false);

  const x64Mmap = profileById("zerolang-func-v3+mmap");
  assert.ok(x64Mmap !== null);
  assert.ok(x64Mmap.allowedSideEffects.includes("syscall:mmap_rw"));
  assert.ok(x64Mmap.allowedSideEffects.includes("syscall:mprotect"));
  assert.ok(x64Mmap.allowedSideEffects.includes("syscall:seccomp"));
  assert.equal(x64Mmap.allowedSideEffects.includes("syscall:write"), false);
  assert.equal(x64Mmap.allowedSideEffects.includes("syscall:futex"), false);

  const x64Threads = profileById("zerolang-func-v3+threads");
  assert.ok(x64Threads !== null);
  assert.ok(x64Threads.allowedSideEffects.includes("syscall:futex"));
  assert.ok(x64Threads.allowedSideEffects.includes("syscall:clone"));
  assert.equal(x64Threads.allowedSideEffects.includes("syscall:write"), false);
  assert.equal(x64Threads.allowedSideEffects.includes("syscall:mmap_rw"), false);

  const armThreads = arm64ProfileById("zerolang-func-arm64-v2+io+mmap+threads");
  assert.ok(armThreads !== null);
  assert.ok(armThreads.allowedSideEffects.includes("syscall:write"));
  assert.ok(armThreads.allowedSideEffects.includes("syscall:mmap_rw"));
  assert.ok(armThreads.allowedSideEffects.includes("syscall:clone"));
  assert.ok(armThreads.allowedSideEffects.includes("syscall:futex"));

  // Lattice containment: +io+mmap+threads admits +io and plain base, but plain base never admits +io!
  assert.equal(profileAdmits("zerolang-func-v3+io+mmap+threads", "zerolang-func-v3+io"), true);
  assert.equal(profileAdmits("zerolang-func-v3+io+mmap+threads", "zerolang-catalog-v1"), true);
  assert.equal(profileAdmits("zerolang-func-v3", "zerolang-func-v3+io"), false);
  assert.equal(profileAdmits("zerolang-func-v3+io", "zerolang-func-v3+mmap"), false);

  // Negative: frozen pure v1 leaves MUST reject +io, +mmap, and +threads fail-closed!
  for (const bad of [
    "zerolang-leaf-v1+io",
    "zerolang-leaf-v1+mmap",
    "zerolang-leaf-v1+threads",
    "zerolang-catalog-v1+io",
    "zerolang-catalog-v1+mmap",
    "zerolang-catalog-v1+threads",
    "zerolang-leaf-arm64-v1+io",
    "zerolang-leaf-arm64-v1+mmap",
    "zerolang-leaf-arm64-v1+threads",
  ]) {
    assert.equal(parseProfileSpec(bad), null, `${bad} must be refused on pure v1 leaf`);
    assert.equal(profileById(bad), null);
    assert.equal(arm64ProfileById(bad), null);
  }
});

test("x86-64 +io, +mmap, and +threads profiles admit calls to audited catalog/sys primitives with proved preconditions and fail closed otherwise", () => {
  const TARGET_OFF = 0x100;

  // 1. sys/openat (syscall:write): entry rdi = buf, rsi = len; guard len >= 4096 (PATH_MAX), then openat(AT_FDCWD=-100, buf, 0, 0).
  const makeCallOpenat = (minLen: number): number[] => {
    const b: number[] = [
      0x48, 0x81, 0xfe,
      minLen & 0xff, (minLen >>> 8) & 0xff, (minLen >>> 16) & 0xff, (minLen >>> 24) & 0xff, // cmp rsi, minLen
      0x72, 0x1c,                               // jb done (+28)
      0x48, 0x83, 0xec, 0x08,                   // sub rsp, 8 (16-byte aligned for call)
      0x48, 0x89, 0xfe,                         // mov rsi, rdi (pathname = buf)
      0x48, 0xc7, 0xc7, 0x9c, 0xff, 0xff, 0xff, // mov rdi, -100 (AT_FDCWD)
      0x31, 0xd2,                               // xor edx, edx (flags = 0)
      0x31, 0xc9,                               // xor ecx, ecx (mode = 0)
    ];
    b.push(...x64Call(b.length, TARGET_OFF));
    b.push(
      0x48, 0x83, 0xc4, 0x08,                   // add rsp, 8
      0xc3,                                     // ret
      // done:
      0x31, 0xc0,                               // xor eax, eax
      0xc3,                                     // ret
    );
    return b;
  };
  const callOpenat = makeCallOpenat(4096);
  const openatCtx = makeCallCtx(0x10000 + TARGET_OFF, "catalog/sys/openat@0.0.0");

  const openOk = verifyLeaf(callOpenat, profileById("zerolang-func-v3+io")!, openatCtx);
  assert.equal(openOk.ok, true, openOk.ok ? "" : openOk.message);

  // Negative 1z (regression): guarding only 1 byte or 16 bytes readable MUST NOT certify openat!
  for (const shortLen of [1, 16, 4095]) {
    const shortRes = verifyLeaf(makeCallOpenat(shortLen), profileById("zerolang-func-v3+io")!, openatCtx);
    assert.equal(shortRes.ok, false, `openat with only ${String(shortLen)} readable bytes must fail closed`);
    if (!shortRes.ok) assert.equal(shortRes.code, "contract-precondition-failed");
  }

  // Positive + Negative 1y (regression): rodata pathname passes iff NUL-terminated within readable rodata!
  const callOpenatRodata: number[] = [
    0x48, 0x83, 0xec, 0x08,                   // sub rsp, 8
    0x48, 0x8d, 0x35, 0xf5, 0x0f, 0x00, 0x00, // lea rsi, [rip + 0xff5] -> 0x10000 + 11 + 0xff5 = 0x11000
    0x48, 0xc7, 0xc7, 0x9c, 0xff, 0xff, 0xff, // mov rdi, -100 (AT_FDCWD)
    0x31, 0xd2,                               // xor edx, edx
    0x31, 0xc9,                               // xor ecx, ecx
  ];
  callOpenatRodata.push(...x64Call(callOpenatRodata.length, TARGET_OFF));
  callOpenatRodata.push(0x48, 0x83, 0xc4, 0x08, 0xc3);
  const roNulOk = verifyLeaf(
    callOpenatRodata,
    profileById("zerolang-func-v3+io")!,
    openatCtx,
    null,
    null,
    "bytes",
    null,
    { codeVa: 0x10000, roRegions: [{ va: 0x11000, bytes: Array.from(Buffer.from("/fixture/a\0", "utf8")) }] },
  );
  assert.equal(roNulOk.ok, true, roNulOk.ok ? "" : roNulOk.message);
  const roNoNulBad = verifyLeaf(
    callOpenatRodata,
    profileById("zerolang-func-v3+io")!,
    openatCtx,
    null,
    null,
    "bytes",
    null,
    { codeVa: 0x10000, roRegions: [{ va: 0x11000, bytes: Array.from(Buffer.from("/fixture/a", "utf8")) }] },
  );
  assert.equal(roNoNulBad.ok, false, "non-NUL-terminated rodata pathname must fail closed");
  if (!roNoNulBad.ok) assert.equal(roNoNulBad.code, "contract-precondition-failed");

  // Negative 1a: dirfd = -101 (below AT_FDCWD=-100 contract min) MUST fail closed!
  const badDirfd = callOpenat.slice();
  badDirfd[19] = 0x9b; // -101 instead of -100
  const badDirfdRes = verifyLeaf(badDirfd, profileById("zerolang-func-v3+io")!, openatCtx);
  assert.equal(badDirfdRes.ok, false, "openat(dirfd=-101) must fail closed");
  if (!badDirfdRes.ok) assert.equal(badDirfdRes.code, "contract-precondition-failed");

  // Negative: denied without +io or with only +mmap/+threads!
  for (const p of ["zerolang-func-v3", "zerolang-func-v3+mmap", "zerolang-func-v3+threads"]) {
    const deny = verifyLeaf(callOpenat, profileById(p)!, openatCtx);
    assert.equal(deny.ok, false, `openat must fail under ${p}`);
    if (!deny.ok) assert.equal(deny.code, "capability-denied");
  }

  // 1b. sys/close (syscall:write): sub rsp, 8; mov edi, 3; call close; add rsp, 8; ret
  const callClose: number[] = [0x48, 0x83, 0xec, 0x08, 0xbf, 0x03, 0x00, 0x00, 0x00];
  callClose.push(...x64Call(callClose.length, TARGET_OFF));
  callClose.push(0x48, 0x83, 0xc4, 0x08, 0xc3);
  const closeCtx = makeCallCtx(0x10000 + TARGET_OFF, "catalog/sys/close@0.0.0");
  assert.equal(verifyLeaf(callClose, profileById("zerolang-func-v3+io")!, closeCtx).ok, true);
  assert.equal(verifyLeaf(callClose, profileById("zerolang-func-v3")!, closeCtx).ok, false);

  // 2. sys/mmap (syscall:mmap_rw):
  //    sub rsp, 8; xor edi, edi (addr=0); mov esi, 4096 (len); mov edx, 3 (PROT_READ|PROT_WRITE);
  //    mov ecx, 0x22 (MAP_PRIVATE|MAP_ANON); mov r8d, -1 (fd); xor r9d, r9d (off=0); call mmap; add rsp, 8; ret
  const makeCallMmap = (prot: number): number[] => {
    const b: number[] = [
      0x48, 0x83, 0xec, 0x08,                         // sub rsp, 8
      0x31, 0xff,                                     // xor edi, edi
      0xbe, 0x00, 0x10, 0x00, 0x00,                   // mov esi, 4096
      0xba, prot & 0xff, 0x00, 0x00, 0x00,            // mov edx, prot
      0xb9, 0x22, 0x00, 0x00, 0x00,                   // mov ecx, 0x22
      0x49, 0xc7, 0xc0, 0xff, 0xff, 0xff, 0xff,       // mov r8, -1
      0x45, 0x31, 0xc9,                               // xor r9d, r9d
    ];
    b.push(...x64Call(b.length, TARGET_OFF));
    b.push(0x48, 0x83, 0xc4, 0x08, 0xc3);
    return b;
  };
  const mmapCtx = makeCallCtx(0x10000 + TARGET_OFF, "catalog/sys/mmap@0.0.0");

  const mmapOk = verifyLeaf(makeCallMmap(3), profileById("zerolang-func-v3+mmap")!, mmapCtx);
  assert.equal(mmapOk.ok, true, mmapOk.ok ? "" : mmapOk.message);

  // Negative 2a: mmap denied under +io or +threads!
  const mmapDenied = verifyLeaf(makeCallMmap(3), profileById("zerolang-func-v3+io+threads")!, mmapCtx);
  assert.equal(mmapDenied.ok, false);
  if (!mmapDenied.ok) assert.equal(mmapDenied.code, "capability-denied");

  // Negative 2b: W^X contract violation (`prot = 7` PROT_READ|PROT_WRITE|PROT_EXEC > max 3) fails closed even with +mmap!
  const mmapWxBad = verifyLeaf(makeCallMmap(7), profileById("zerolang-func-v3+mmap")!, mmapCtx);
  assert.equal(mmapWxBad.ok, false, "mmap(PROT_EXEC) must fail contract precondition closed");

  // 2c. sys/munmap (syscall:mmap_rw): caller receives 64-byte aligned arena ptr in rdi + length in rsi and delegates to munmap.
  const callMunmap: number[] = [0x48, 0x83, 0xec, 0x08];
  callMunmap.push(...x64Call(callMunmap.length, TARGET_OFF));
  callMunmap.push(0x48, 0x83, 0xc4, 0x08, 0xc3);
  const munmapCtx = makeCallCtx(0x10000 + TARGET_OFF, "catalog/sys/munmap@0.0.0");
  const munmapCallerContract = loadCatalogContract("catalog/sys/munmap@0.0.0");
  const munmapOk = verifyLeaf(callMunmap, profileById("zerolang-func-v3+mmap")!, munmapCtx, munmapCallerContract);
  assert.equal(munmapOk.ok, true, munmapOk.ok ? "" : munmapOk.message);
  assert.equal(verifyLeaf(callMunmap, profileById("zerolang-func-v3+io")!, munmapCtx, munmapCallerContract).ok, false);

  // 3. sys/spawn_worker (syscall:clone) & sys/futex_wake (syscall:futex):
  //    sub rsp, 8; mov edi, <workerVa>; xor esi, esi (arg); mov edx, 65536 (stack_bytes); call spawn_worker; add rsp, 8; ret
  const makeCallSpawn = (workerVa: number): number[] => {
    const b: number[] = [
      0x48, 0x83, 0xec, 0x08,             // sub rsp, 8
      0xbf, workerVa & 0xff, (workerVa >>> 8) & 0xff, (workerVa >>> 16) & 0xff, (workerVa >>> 24) & 0xff,
      0x31, 0xf6,                         // xor esi, esi
      0xba, 0x00, 0x00, 0x01, 0x00,       // mov edx, 65536
    ];
    b.push(...x64Call(b.length, TARGET_OFF));
    b.push(0x48, 0x83, 0xc4, 0x08, 0xc3);
    return b;
  };
  const callSpawn = makeCallSpawn(0x1000);
  const verifiedWorkerTarget: CallTarget = {
    rangeId: "verified_worker",
    entryVa: 0x1000,
    allowedOffsets: [0],
    contract: makeVerifiedWorkerContract("linux-x86_64"),
    callees: [],
  };
  const spawnCtx = makeCallCtx(0x10000 + TARGET_OFF, "catalog/sys/spawn_worker@0.0.0", [verifiedWorkerTarget]);

  const spawnOk = verifyLeaf(callSpawn, profileById("zerolang-func-v3+threads")!, spawnCtx);
  assert.equal(spawnOk.ok, true, spawnOk.ok ? "" : spawnOk.message);

  // Negative 3z (regression): unverified worker VA and interior offset MUST fail closed under +threads!
  const unverifiedSpawnCtx = makeCallCtx(0x10000 + TARGET_OFF, "catalog/sys/spawn_worker@0.0.0");
  const unverifiedSpawn = verifyLeaf(callSpawn, profileById("zerolang-func-v3+threads")!, unverifiedSpawnCtx);
  assert.equal(unverifiedSpawn.ok, false, "spawn_worker with unverified entry VA must fail closed");
  if (!unverifiedSpawn.ok) assert.equal(unverifiedSpawn.code, "contract-precondition-failed");

  const interiorSpawn = verifyLeaf(makeCallSpawn(0x1004), profileById("zerolang-func-v3+threads")!, spawnCtx);
  assert.equal(interiorSpawn.ok, false, "spawn_worker targeting interior offset must fail closed");
  if (!interiorSpawn.ok) assert.equal(interiorSpawn.code, "contract-precondition-failed");

  // Negative 3a: spawn_worker denied under +io+mmap!
  const spawnDenied = verifyLeaf(callSpawn, profileById("zerolang-func-v3+io+mmap")!, spawnCtx);
  assert.equal(spawnDenied.ok, false);
  if (!spawnDenied.ok) assert.equal(spawnDenied.code, "capability-denied");

  // 3a2. sys/futex_wake (syscall:futex): caller takes 4-byte aligned arena ptr in rdi, wakes 1 waiter.
  const callFutex: number[] = [
    0x48, 0x83, 0xec, 0x08,       // sub rsp, 8
    0xbe, 0x01, 0x00, 0x00, 0x00, // mov esi, 1
  ];
  callFutex.push(...x64Call(callFutex.length, TARGET_OFF));
  callFutex.push(0x48, 0x83, 0xc4, 0x08, 0xc3);
  const futexCtx = makeCallCtx(0x10000 + TARGET_OFF, "catalog/sys/futex_wake@0.0.0");
  const futexCallerContract = loadCatalogContract("catalog/sys/futex_wake@0.0.0");
  const futexOk = verifyLeaf(callFutex, profileById("zerolang-func-v3+threads")!, futexCtx, futexCallerContract);
  assert.equal(futexOk.ok, true, futexOk.ok ? "" : futexOk.message);
  const futexDeny = verifyLeaf(callFutex, profileById("zerolang-func-v3+io+mmap")!, futexCtx, futexCallerContract);
  assert.equal(futexDeny.ok, false);
  if (!futexDeny.ok) assert.equal(futexDeny.code, "capability-denied");

  // Negative 3b: raw `syscall` (`0f 05`) STILL permanently banned even under +io+mmap+threads!
  const rawSyscall = verifyLeaf([0x0f, 0x05, 0xc3], profileById("zerolang-func-v3+io+mmap+threads")!);
  assert.equal(rawSyscall.ok, false);
  if (!rawSyscall.ok) assert.equal(rawSyscall.code, "opcode-not-allowed");
});

test("AArch64 +io, +mmap, and +threads profiles match x86-64 parity for catalog/sys-arm64 primitives and still ban raw svc", () => {
  const TARGET_OFF = 0x80;

  // AArch64: sub sp, sp, #16; str x30, [sp]; mov x0, #4096; mov x1, #0; mov x2, #65536; bl spawn_worker; ldr x30, [sp]; add sp, sp, #16; ret
  const armSpawn: number[] = [
    0xff, 0x43, 0x00, 0xd1, // sub sp, sp, #16
    0xfe, 0x03, 0x00, 0xf9, // str x30, [sp]
    0x00, 0x00, 0x82, 0xd2, // movz x0, #0x1000
    0x01, 0x00, 0x80, 0xd2, // movz x1, #0
    0x22, 0x00, 0xa0, 0xd2, // movz x2, #1, lsl #16 (65536)
  ];
  armSpawn.push(...armBl(armSpawn.length, TARGET_OFF));
  armSpawn.push(
    0xfe, 0x03, 0x40, 0xf9, // ldr x30, [sp]
    0xff, 0x43, 0x00, 0x91, // add sp, sp, #16
    0xc0, 0x03, 0x5f, 0xd6, // ret
  );
  const armWorkerTarget: CallTarget = {
    rangeId: "verified_arm_worker",
    entryVa: 0x1000,
    allowedOffsets: [0],
    contract: makeVerifiedWorkerContract("linux-aarch64"),
    callees: [],
  };
  const armCtx = makeCallCtx(0x10000 + TARGET_OFF, "catalog/sys-arm64/spawn_worker@0.0.0", [armWorkerTarget]);

  const ok = verifyLeaf(armSpawn, arm64ProfileById("zerolang-func-arm64-v2+threads")!, armCtx);
  assert.equal(ok.ok, true, ok.ok ? "" : ok.message);

  // Negative: unverified worker VA on AArch64 MUST fail closed!
  const armUnverifiedCtx = makeCallCtx(0x10000 + TARGET_OFF, "catalog/sys-arm64/spawn_worker@0.0.0");
  const armUnverified = verifyLeaf(armSpawn, arm64ProfileById("zerolang-func-arm64-v2+threads")!, armUnverifiedCtx);
  assert.equal(armUnverified.ok, false, "AArch64 spawn_worker with unverified entry VA must fail closed");
  if (!armUnverified.ok) assert.equal(armUnverified.code, "contract-precondition-failed");

  // Negative: denied under +io+mmap!
  const deny = verifyLeaf(armSpawn, arm64ProfileById("zerolang-func-arm64-v2+io+mmap")!, armCtx);
  assert.equal(deny.ok, false);
  if (!deny.ok) assert.equal(deny.code, "capability-denied");

  // Negative: raw `svc #0` (`01 00 00 d4`) STILL permanently banned even under +io+mmap+threads!
  const rawSvc = verifyLeaf([0x01, 0x00, 0x00, 0xd4, 0xc0, 0x03, 0x5f, 0xd6], arm64ProfileById("zerolang-func-arm64-v2+io+mmap+threads")!);
  assert.equal(rawSvc.ok, false);
  if (!rawSvc.ok) assert.equal(rawSvc.code, "opcode-not-allowed");
});
