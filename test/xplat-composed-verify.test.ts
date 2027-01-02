import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { parseJson } from "../src/catalog/json.ts";
import { validateContract, type RoutineContract } from "../src/catalog/schema.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { runXplatVerifyCommand } from "../src/xplat/cli-xplat.ts";
import {
  packDarwinArm64PortableMachO,
  packLinuxPortableElf,
  packWin32Arm64PortablePe,
  packWin32X64PortablePe,
  runArm64PortableEmulated,
  slotOffset,
  verifyComposedCore,
  verifyCore,
  verifyWriteSafety,
} from "../src/xplat/index.ts";

import { resolveCatalogRef, readCatalogContract, readCatalogManifestEntry } from "./harness.ts";

const ROOT = join(import.meta.dirname, "..");

function loadCatalogFixture(relDir: string): { readonly contract: RoutineContract; readonly bytes: number[] } {
  const dir = resolveCatalogRef(relDir);
  const rawJson = parseJson(JSON.stringify(readCatalogContract(dir)));
  if (!rawJson.ok) assert.fail(rawJson.message);
  const validated = validateContract(rawJson.value);
  if (!validated.ok) assert.fail(JSON.stringify(validated.errors));
  const contract = validated.value;
  const manifestRaw = readCatalogManifestEntry(dir) as {
    files: Record<string, string> | Array<{ path: string }>;
  };
  const hexPath = Array.isArray(manifestRaw.files)
    ? manifestRaw.files.find((f) => f.path.endsWith(".hex"))?.path
    : Object.keys(manifestRaw.files).find((k) => k.endsWith(".hex"));
  assert.ok(hexPath !== undefined, `no .hex entry in ${relDir}/manifest.json`);
  const parsed = parseHexInput(
    readFileSync(existsSync(join(dir, "code.hex")) ? join(dir, "code.hex") : join(dir, hexPath), "utf8"),
  );
  if (!parsed.ok) assert.fail(parsed.error.message);
  return { contract, bytes: parsed.bytes };
}

function x64Call(fromOff: number, targetOff: number): number[] {
  const rel = targetOff - (fromOff + 5);
  return [0xe8, rel & 0xff, (rel >> 8) & 0xff, (rel >> 16) & 0xff, (rel >> 24) & 0xff];
}

function x64JmpRel32(fromOff: number, targetOff: number): number[] {
  const rel = targetOff - (fromOff + 5);
  return [0xe9, rel & 0xff, (rel >> 8) & 0xff, (rel >> 16) & 0xff, (rel >> 24) & 0xff];
}

function armBl(fromOff: number, targetOff: number): number[] {
  const w = (0x94000000 | (((targetOff - fromOff) >> 2) & 0x03ffffff)) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

function armLdr64(rt: number, rn: number, byteOff: number): number[] {
  const w = (0xf9400000 | ((byteOff >> 3) << 10) | (rn << 5) | rt) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

function armStr64(rt: number, rn: number, byteOff: number): number[] {
  const w = (0xf9000000 | ((byteOff >> 3) << 10) | (rn << 5) | rt) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

function armMovZ(rd: number, imm16: number): number[] {
  const w = (0xd2800000 | (imm16 << 5) | rd) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

function armAddImm(rd: number, rn: number, imm12: number): number[] {
  const w = (0x91000000 | (imm12 << 10) | (rn << 5) | rd) >>> 0;
  return [w & 0xff, (w >> 8) & 0xff, (w >> 16) & 0xff, (w >> 24) & 0xff];
}

test("deferred callee-spill preservation accepts Fable's 3 AArch64 frame+store probes and x64 frame+store across packers and emulator, while refusing spill overlap and joined-CFG mismatches", () => {
  // Probe 1 (AArch64): non-leaf helper saves (x29, x30) and writes into caller-supplied `scratch` pointer!
  // main (0x00):
  //   00: ldr x0, [x0, #40]         ; scratch_ptr
  //   04: bl helper (0x10)
  //   08: mov x0, #0
  //   0c: bl host_exit
  // helper (0x10):
  //   10: stp x29, x30, [sp, #-16]!
  //   14: mov x1, #42
  //   18: str x1, [x0]              ; store through pointer arg while x29/x30 spilled!
  //   1c: ldp x29, x30, [sp], #16
  //   20: ret
  const probe1Arm: number[] = [
    ...armLdr64(0, 0, 40),
    ...armBl(4, 0x10),
    ...armMovZ(0, 0),
    ...armBl(12, slotOffset(0)),
    // helper @ 0x10:
    0xfd, 0x7b, 0xbf, 0xa9, // stp x29, x30, [sp, #-16]!
    ...armMovZ(1, 42),
    ...armStr64(1, 0, 0),
    0xfd, 0x7b, 0xc1, 0xa8, // ldp x29, x30, [sp], #16
    0xc0, 0x03, 0x5f, 0xd6, // ret
  ];

  // Standalone strict verifyCore STILL refuses (unchanged default behavior)!
  const standaloneRefused = verifyCore({ isa: "aarch64", bytes: probe1Arm, allowedHostSlots: ["host_exit"] });
  assert.equal(standaloneRefused.ok, false);
  if (!standaloneRefused.ok) assert.equal(standaloneRefused.code, "core-callee-saved-clobbered");

  // Phase 3 verifyWriteSafety, Darwin packer, Win32 ARM64 packer, and emulator ALL accept and run cleanly!
  const ws1 = verifyWriteSafety({ isa: "aarch64", bytes: probe1Arm, allowedHostSlots: ["host_exit"] });
  assert.equal(ws1.ok, true, ws1.ok ? "" : ws1.message);
  const macPack = packDarwinArm64PortableMachO({ coreBytes: probe1Arm, allowedHostSlots: ["host_exit"] });
  assert.equal(macPack.ok, true, macPack.ok ? "" : macPack.message);
  const winArmPack = packWin32Arm64PortablePe({ coreBytes: probe1Arm, allowedHostSlots: ["host_exit"] });
  assert.equal(winArmPack.ok, true, winArmPack.ok ? "" : winArmPack.message);
  const emu1 = runArm64PortableEmulated({ coreBytes: probe1Arm, allowedHostSlots: ["host_exit"] });
  assert.equal(emu1.ok, true, emu1.ok ? "" : emu1.message);
  if (emu1.ok) assert.equal(emu1.exitCode, 0);

  // Probe 2 (AArch64): framed helper saving (x29, x30) + (x19, x20) and storing into checked live `host_mem_alloc` buffer!
  const probe2Arm: number[] = [
    ...armMovZ(0, 4096),
    ...armBl(4, slotOffset(4)), // host_mem_alloc(4096)
    0x1f, 0x00, 0x00, 0xf1, // 08: cmp x0, #0
    0x6b, 0x00, 0x00, 0x54, // 0c: b.lt fail (0x18)
    ...armBl(0x10, 0x20), // 10: bl helper
    ...armMovZ(0, 0), // 14: mov x0, #0
    ...armBl(0x18, slotOffset(0)), // 18: bl host_exit
    0x1f, 0x20, 0x03, 0xd5, // 1c: nop
    // helper @ 0x20:
    0xfd, 0x7b, 0xbe, 0xa9, // stp x29, x30, [sp, #-32]!
    0xf3, 0x53, 0x01, 0xa9, // stp x19, x20, [sp, #16]
    0xf3, 0x03, 0x00, 0xaa, // mov x19, x0
    ...armMovZ(20, 99),
    ...armStr64(20, 19, 128), // str x20, [x19, #128]
    0xf3, 0x53, 0x41, 0xa9, // ldp x19, x20, [sp, #16]
    0xfd, 0x7b, 0xc2, 0xa8, // ldp x29, x30, [sp], #32
    0xc0, 0x03, 0x5f, 0xd6, // ret
  ];
  const ws2 = verifyWriteSafety({
    isa: "aarch64",
    bytes: probe2Arm,
    allowedHostSlots: ["host_exit", "host_mem_alloc"],
  });
  assert.equal(ws2.ok, true, ws2.ok ? "" : ws2.message);
  const emu2 = runArm64PortableEmulated({
    coreBytes: probe2Arm,
    allowedHostSlots: ["host_exit", "host_mem_alloc"],
  });
  assert.equal(emu2.ok, true, emu2.ok ? "" : emu2.message);
  if (emu2.ok) assert.equal(emu2.exitCode, 0);

  // Probe 3 (AArch64): framed helper storing into a borrowed non-protected `caller_stack` slice passed from main!
  const probe3Arm: number[] = [
    0xff, 0x83, 0x00, 0xd1, // 00: sub sp, sp, #32 (locals [sp+0..sp+15], saved [sp+16..sp+31])
    0xfd, 0x7b, 0x01, 0xa9, // 04: stp x29, x30, [sp, #16]
    ...armAddImm(0, 31, 0), // 08: add x0, sp, #0 (non-protected local slice [-32, -16))
    ...armBl(0x0c, 0x20), // 0c: bl helper
    0xfd, 0x7b, 0x41, 0xa9, // 10: ldp x29, x30, [sp, #16]
    0xff, 0x83, 0x00, 0x91, // 14: add sp, sp, #32
    ...armMovZ(0, 0), // 18: mov x0, #0
    ...armBl(0x1c, slotOffset(0)), // 1c: bl host_exit
    // helper @ 0x20:
    0xfd, 0x7b, 0xbf, 0xa9, // stp x29, x30, [sp, #-16]!
    ...armMovZ(1, 7),
    ...armStr64(1, 0, 8), // str x1, [x0, #8] -> [-24, -16) strictly inside safe caller_stack [-32, -16)!
    0xfd, 0x7b, 0xc1, 0xa8, // ldp x29, x30, [sp], #16
    0xc0, 0x03, 0x5f, 0xd6, // ret
  ];
  const ws3 = verifyWriteSafety({ isa: "aarch64", bytes: probe3Arm, allowedHostSlots: ["host_exit"] });
  assert.equal(ws3.ok, true, ws3.ok ? "" : ws3.message);
  const emu3 = runArm64PortableEmulated({ coreBytes: probe3Arm, allowedHostSlots: ["host_exit"] });
  assert.equal(emu3.ok, true, emu3.ok ? "" : emu3.message);
  if (emu3.ok) assert.equal(emu3.exitCode, 0);

  // Negative Probe 3b: helper writes past caller's safe slice into caller's saved x29/x30 at [x0, #16]!
  const probe3Overflow = probe3Arm.slice();
  const badStr = armStr64(1, 0, 16);
  for (let i = 0; i < 4; i++) probe3Overflow[0x28 + i] = badStr[i]!;
  const ws3Bad = verifyWriteSafety({ isa: "aarch64", bytes: probe3Overflow, allowedHostSlots: ["host_exit"] });
  assert.equal(ws3Bad.ok, false);
  if (!ws3Bad.ok) assert.equal(ws3Bad.code, "core-unproved-store");

  // x86-64 frame+store (`push rbx; mov [rdi], eax; pop rbx; ret`): passes write safety, Linux ELF, and Win32 x64 PE!
  const x64FrameStore: number[] = [
    0x48, 0x8b, 0x7f, 0x28, // 00: mov rdi, [rdi + 40] (scratch)
    ...x64Call(4, 0x10), // 04: call helper (0x10)
    0x31, 0xff, // 09: xor edi, edi
    ...x64Call(11, slotOffset(0)), // 0b: call host_exit
    // helper @ 0x10:
    0x53, // 10: push rbx
    0xbb, 0x05, 0x00, 0x00, 0x00, // 11: mov ebx, 5
    0x89, 0x1f, // 16: mov [rdi], ebx
    0x5b, // 18: pop rbx
    0xc3, // 19: ret
  ];
  const wsX64 = verifyWriteSafety({ isa: "x86_64", bytes: x64FrameStore, allowedHostSlots: ["host_exit"] });
  assert.equal(wsX64.ok, true, wsX64.ok ? "" : wsX64.message);
  const linPack = packLinuxPortableElf({ coreBytes: x64FrameStore, allowedHostSlots: ["host_exit"] });
  assert.equal(linPack.ok, true, linPack.ok ? "" : linPack.message);
  const win64Pack = packWin32X64PortablePe({ coreBytes: x64FrameStore, allowedHostSlots: ["host_exit"] });
  assert.equal(win64Pack.ok, true, win64Pack.ok ? "" : win64Pack.message);

  // Negative 1a: direct SP spill-overlap (`push rbx; mov [rsp], rax; pop rbx; ret`) MUST be refused!
  const spillOverlapX64: number[] = [
    ...x64Call(0, 0x0c),
    0x31, 0xff,
    ...x64Call(7, slotOffset(0)),
    // helper @ 0x0c:
    0x53, // push rbx
    0x31, 0xc0, // xor eax, eax
    0x48, 0x89, 0x04, 0x24, // mov [rsp], rax (overwrites saved rbx!)
    0x5b, // pop rbx
    0xc3, // ret
  ];
  const rOverlap = verifyWriteSafety({ isa: "x86_64", bytes: spillOverlapX64, allowedHostSlots: ["host_exit"] });
  assert.equal(rOverlap.ok, false);
  if (!rOverlap.ok) assert.equal(rOverlap.code, "core-callee-saved-clobbered");

  // Negative 1b: pointer-aliased spill-overlap (`push rbx; lea rcx, [rsp]; mov [rcx], rax; pop rbx; ret`) MUST fail write safety!
  const aliasedSpillOverlap: number[] = [
    ...x64Call(0, 0x0c),
    0x31, 0xff,
    ...x64Call(7, slotOffset(0)),
    // helper @ 0x0c:
    0x53, // push rbx
    0x31, 0xc0, // xor eax, eax
    0x48, 0x8d, 0x0c, 0x24, // lea rcx, [rsp]
    0x48, 0x89, 0x01, // mov [rcx], rax (overwrites saved rbx through alias!)
    0x5b, // pop rbx
    0xc3, // ret
  ];
  const rAliasedOverlap = verifyWriteSafety({ isa: "x86_64", bytes: aliasedSpillOverlap, allowedHostSlots: ["host_exit"] });
  assert.equal(rAliasedOverlap.ok, false);
  if (!rAliasedOverlap.ok) assert.equal(rAliasedOverlap.code, "core-unproved-store");

  // Negative 2: joined-CFG mismatched spill (`if rdi==0: push rbx else push r12; mov ebx, 1; pop rbx; ret`) MUST fail closed!
  const joinedMismatchX64: number[] = [
    ...x64Call(0, 0x0c),
    0x31, 0xff,
    ...x64Call(7, slotOffset(0)),
    // helper @ 0x0c:
    0x48, 0x85, 0xff, // 0c: test rdi, rdi
    0x74, 0x04, // 0f: jz 0x15
    0x41, 0x54, // 11: push r12 (2 B)
    0xeb, 0x01, // 13: jmp 0x16
    0x53, // 15: push rbx (1 B)
    // join @ 0x16: restorableSlots intersected = empty!
    0xbb, 0x01, 0x00, 0x00, 0x00, // 16: mov ebx, 1 (clobbers rbx!)
    0x5b, // 1b: pop rbx (slot did NOT hold rbx on both paths!)
    0xc3, // 1c: ret
  ];
  const rJoined = verifyWriteSafety({ isa: "x86_64", bytes: joinedMismatchX64, allowedHostSlots: ["host_exit"] });
  assert.equal(rJoined.ok, false);
  if (!rJoined.ok) assert.equal(rJoined.code, "core-callee-saved-clobbered");
});

test("verifyComposedCore reuses verifyContractBytes on real catalog bundles (core/memcpy, core-arm64/memcpy, geom/grid_traverse, img/write_png_stream) and enforces call-site preconditions fail-closed", () => {
  // 1. x86-64 composed `core/memcpy@0.0.0` copying into scratch AND into a borrowed live stack slice!
  const x64Memcpy = loadCatalogFixture("core/memcpy@0.0.0");
  // main:
  //   sub rsp, 64                  ; 00: 48 83 ec 40 (borrowed stack slice [-64, 0))
  //   mov r12, [rdi + 40]          ; 04: 4c 8b 67 28 (scratch)
  //   lea rdi, [rsp + 0]           ; 08: 48 8d 3c 24 (dst = borrowed stack [-64, -32))
  //   mov rsi, r12                 ; 0c: 4c 89 e6    (src = scratch [0, 32))
  //   mov edx, 32                  ; 0f: ba 20 00 00 00 (n = 32)
  //   call memcpy (0x20)           ; 14: e8 ...
  //   add rsp, 64                  ; 19: 48 83 c4 40
  //   xor edi, edi                 ; 1d: 31 ff
  //   call host_exit               ; 1f: e8 ... (ends at 0x24)
  const memcpyOffset = 0x24;
  const x64Main: number[] = [
    0x48, 0x83, 0xec, 0x40,
    0x4c, 0x8b, 0x67, 0x28,
    0x48, 0x8d, 0x3c, 0x24,
    0x4c, 0x89, 0xe6,
    0xba, 0x20, 0x00, 0x00, 0x00,
    ...x64Call(0x14, memcpyOffset),
    0x48, 0x83, 0xc4, 0x40,
    0x31, 0xff,
    ...x64Call(0x1f, slotOffset(0)),
  ];
  assert.equal(x64Main.length, memcpyOffset);
  const x64Composed = [...x64Main, ...x64Memcpy.bytes];
  const rX64Ok = verifyComposedCore({
    isa: "x86_64",
    bytes: x64Composed,
    allowedHostSlots: ["host_exit"],
    placements: [
      {
        rangeStart: memcpyOffset,
        rangeEnd: x64Composed.length,
        entryOffset: memcpyOffset,
        contract: x64Memcpy.contract,
      },
    ],
  });
  assert.equal(rX64Ok.ok, true, rX64Ok.ok ? "" : rX64Ok.message);
  if (rX64Ok.ok) {
    assert.equal(rX64Ok.placementsChecked, 1);
    assert.equal(rX64Ok.contractCallsChecked, 1);
  }

  // Negative 1a: 1-byte tamper in placed catalog bytes -> `catalog-digest-mismatch`!
  const tamperedBytes = x64Composed.slice();
  tamperedBytes[memcpyOffset]! ^= 0x01;
  const rTamper = verifyComposedCore({
    isa: "x86_64",
    bytes: tamperedBytes,
    allowedHostSlots: ["host_exit"],
    placements: [
      { rangeStart: memcpyOffset, rangeEnd: tamperedBytes.length, entryOffset: memcpyOffset, contract: x64Memcpy.contract },
    ],
  });
  assert.equal(rTamper.ok, false);
  if (!rTamper.ok) assert.equal(rTamper.code, "catalog-digest-mismatch");

  // Negative 1b: out-of-bounds `n = 128` overflowing 64-byte borrowed stack slice -> `core-unproved-contract-call`!
  const oobBytes = x64Composed.slice();
  oobBytes[0x10] = 0x80; // mov edx, 128
  const rOob = verifyComposedCore({
    isa: "x86_64",
    bytes: oobBytes,
    allowedHostSlots: ["host_exit"],
    placements: [
      { rangeStart: memcpyOffset, rangeEnd: oobBytes.length, entryOffset: memcpyOffset, contract: x64Memcpy.contract },
    ],
  });
  assert.equal(rOob.ok, false);
  if (!rOob.ok) assert.equal(rOob.code, "core-unproved-contract-call");

  // Negative 1c: overlapping `disjoint_pairs` (`memcpy(scratch, scratch, 32)`) -> `core-unproved-contract-call`!
  const overlapMain: number[] = [
    0x48, 0x8b, 0x7f, 0x28, // 00: mov rdi, [rdi + 40] (scratch)
    0x48, 0x89, 0xfe, // 04: mov rsi, rdi (same scratch+0!)
    0xba, 0x20, 0x00, 0x00, 0x00, // 07: mov edx, 32
    ...x64Call(0x0c, 0x18), // 0c: call memcpy
    0x31, 0xff, // 11: xor edi, edi
    ...x64Call(0x13, slotOffset(0)), // 13: call host_exit (ends at 0x18)
  ];
  const overlapComposed = [...overlapMain, ...x64Memcpy.bytes];
  const rAlias = verifyComposedCore({
    isa: "x86_64",
    bytes: overlapComposed,
    allowedHostSlots: ["host_exit"],
    placements: [
      { rangeStart: 0x18, rangeEnd: overlapComposed.length, entryOffset: 0x18, contract: x64Memcpy.contract },
    ],
  });
  assert.equal(rAlias.ok, false);
  if (!rAlias.ok) assert.equal(rAlias.code, "core-unproved-contract-call");

  // Negative 1d: non-call `jmp` into placed entry OR mid-entry `call` into interior -> `core-branch-into-placed-interior`!
  const jmpPlacedMain: number[] = [
    ...x64JmpRel32(0, 5), // jmp directly into placed routine entry (forbidden!)
  ];
  const jmpComposed = [...jmpPlacedMain, ...x64Memcpy.bytes];
  const rJmp = verifyComposedCore({
    isa: "x86_64",
    bytes: jmpComposed,
    allowedHostSlots: ["host_exit"],
    placements: [
      { rangeStart: 5, rangeEnd: jmpComposed.length, entryOffset: 5, contract: x64Memcpy.contract },
    ],
  });
  assert.equal(rJmp.ok, false);
  if (!rJmp.ok) assert.equal(rJmp.code, "core-branch-into-placed-interior");

  const midEntryMain: number[] = [
    ...x64Call(0, 14), // call into interior of placed routine (offset 12 + 2)!
    0x31, 0xff,
    ...x64Call(7, slotOffset(0)),
  ];
  const midComposed = [...midEntryMain, ...x64Memcpy.bytes];
  const rMid = verifyComposedCore({
    isa: "x86_64",
    bytes: midComposed,
    allowedHostSlots: ["host_exit"],
    placements: [
      { rangeStart: 12, rangeEnd: midComposed.length, entryOffset: 12, contract: x64Memcpy.contract },
    ],
  });
  assert.equal(rMid.ok, false);
  if (!rMid.ok) assert.equal(rMid.code, "core-branch-into-placed-interior");

  // Negative 1e: raw-syscall catalog bundle (`sys/exit@0.0.0`) MUST be refused (`composed-syscall-contract-forbidden`)!
  const sysExit = loadCatalogFixture("sys/exit@0.0.0");
  const sysMain: number[] = [0x31, 0xff, ...x64Call(2, 7)];
  const sysComposed = [...sysMain, ...sysExit.bytes];
  const rSys = verifyComposedCore({
    isa: "x86_64",
    bytes: sysComposed,
    allowedHostSlots: ["host_exit"],
    placements: [
      { rangeStart: 7, rangeEnd: sysComposed.length, entryOffset: 7, contract: sysExit.contract },
    ],
  });
  assert.equal(rSys.ok, false);
  if (!rSys.ok) assert.equal(rSys.code, "composed-syscall-contract-forbidden");

  // 2. AArch64 composed `core-arm64/memcpy@0.0.0`: verifies AND executes end-to-end in `runArm64PortableEmulated`!
  const armMemcpy = loadCatalogFixture("core-arm64/memcpy@0.0.0");
  // main (0x00..0x27, 40 B):
  //   00: ldr x19, [x0, #40]         ; scratch
  //   04: mov x1, #0x41              ; 'A'
  //   08: str x1, [x19, #0]          ; scratch[0..7] = 'A'
  //   0c: add x0, x19, #64           ; dst = scratch + 64
  //   10: mov x1, x19                ; src = scratch + 0 (disjoint!)
  //   14: mov x2, #8                 ; n = 8
  //   18: bl memcpy (0x28)
  //   1c: mov x0, #1                 ; STDOUT
  //   20: add x1, x19, #64           ; buf = scratch + 64
  //   24: mov x2, #1                 ; len = 1
  //   28: bl host_write
  //   2c: mov x0, #0
  //   30: bl host_exit
  const armMemcpyOff = 0x34;
  const armMain: number[] = [
    ...armLdr64(19, 0, 40),
    ...armMovZ(1, 0x41),
    ...armStr64(1, 19, 0),
    ...armAddImm(0, 19, 64),
    0xe1, 0x03, 0x13, 0xaa, // mov x1, x19
    ...armMovZ(2, 8),
    ...armBl(0x18, armMemcpyOff),
    ...armMovZ(0, 1),
    ...armAddImm(1, 19, 64),
    ...armMovZ(2, 1),
    ...armBl(0x28, slotOffset(2)),
    ...armMovZ(0, 0),
    ...armBl(0x30, slotOffset(0)),
  ];
  assert.equal(armMain.length, armMemcpyOff);
  const armComposed = [...armMain, ...armMemcpy.bytes];
  const rArmOk = verifyComposedCore({
    isa: "aarch64",
    bytes: armComposed,
    allowedHostSlots: ["host_exit", "host_write"],
    placements: [
      { rangeStart: armMemcpyOff, rangeEnd: armComposed.length, entryOffset: armMemcpyOff, contract: armMemcpy.contract },
    ],
  });
  assert.equal(rArmOk.ok, true, rArmOk.ok ? "" : rArmOk.message);
  const emuArm = runArm64PortableEmulated({
    coreBytes: armComposed,
    allowedHostSlots: ["host_exit", "host_write"],
    allowUnverified: true, // already verified via verifyComposedCore above!
  });
  assert.equal(emuArm.ok, true, emuArm.ok ? "" : emuArm.message);
  if (emuArm.ok) {
    assert.equal(emuArm.exitCode, 0);
    assert.equal(Buffer.from(emuArm.stdout).toString("utf8"), "A");
  }

  // 3. Real `rbx`-using catalog bundle (`geom/grid_traverse@0.0.0`) AND `img/write_png_stream@0.0.0` (`zerolang-contract-v2` readwrite + add/mul span tree)!
  const gridTraverse = loadCatalogFixture("geom/grid_traverse@0.0.0");
  // grid_traverse(rdi=grid_hdr[64]@0, rsi=voxels[r9=512]@256, rdx=ray[48]@64, rcx=hit_out[32]@128, r8=16, r9=512, xmm0=0.0f)
  const gridMain: number[] = [
    0x48, 0x8b, 0x47, 0x28, // 00: mov rax, [rdi + 40] (scratch)
    0x48, 0x89, 0xc7, // 04: mov rdi, rax (grid_hdr @ 0, align 16)
    0x48, 0x8d, 0xb0, 0x00, 0x01, 0x00, 0x00, // 07: lea rsi, [rax + 256] (voxels)
    0x48, 0x8d, 0x50, 0x40, // 0e: lea rdx, [rax + 64] (ray, align 16)
    0x48, 0x8d, 0x88, 0x80, 0x00, 0x00, 0x00, // 12: lea rcx, [rax + 128] (hit_out, align 16)
    0x41, 0xb8, 0x10, 0x00, 0x00, 0x00, // 19: mov r8d, 16 (max_steps)
    0x41, 0xb9, 0x00, 0x02, 0x00, 0x00, // 1f: mov r9d, 512 (voxel_bytes)
    0x0f, 0x57, 0xc0, // 25: xorps xmm0, xmm0 (tmax)
    ...x64Call(0x28, 0x34), // 28: call grid_traverse @ 0x34
    0x31, 0xff, // 2d: xor edi, edi
    ...x64Call(0x2f, slotOffset(0)), // 2f: call host_exit (ends at 0x34)
  ];
  const gridOff = gridMain.length;
  assert.equal(gridOff, 0x34);
  const gridComposed = [...gridMain, ...gridTraverse.bytes];
  const rGrid = verifyComposedCore({
    isa: "x86_64",
    bytes: gridComposed,
    allowedHostSlots: ["host_exit"],
    placements: [
      { rangeStart: gridOff, rangeEnd: gridComposed.length, entryOffset: gridOff, contract: gridTraverse.contract },
    ],
  });
  assert.equal(rGrid.ok, true, rGrid.ok ? "" : rGrid.message);

  const writePng = loadCatalogFixture("img/write_png_stream@0.0.0");
  // write_png_stream(rdi=state[32]@0, rsi=rgb_row[3*r8=96]@64, rdx=out_buf[43+3*r8=139]@256, rcx=mode=1, r8=width=32, r9=height=32)
  const pngMain: number[] = [
    0x48, 0x8b, 0x47, 0x28, // 00: mov rax, [rdi + 40] (scratch)
    0x48, 0x89, 0xc7, // 04: mov rdi, rax (state @ 0, align 4)
    0x48, 0x8d, 0x70, 0x40, // 07: lea rsi, [rax + 64] (rgb_row @ 64)
    0x48, 0x8d, 0x90, 0x00, 0x01, 0x00, 0x00, // 0b: lea rdx, [rax + 256] (out_buf @ 256)
    0xb9, 0x01, 0x00, 0x00, 0x00, // 12: mov ecx, 1 (mode)
    0x41, 0xb8, 0x20, 0x00, 0x00, 0x00, // 17: mov r8d, 32 (width)
    0x41, 0xb9, 0x20, 0x00, 0x00, 0x00, // 1d: mov r9d, 32 (height)
    ...x64Call(0x23, 0x2f), // 23: call write_png_stream @ 0x2f
    0x31, 0xff, // 28: xor edi, edi
    ...x64Call(0x2a, slotOffset(0)), // 2a: call host_exit (ends at 0x2f)
  ];
  const pngOff = pngMain.length;
  assert.equal(pngOff, 0x2f);
  const pngComposed = [...pngMain, ...writePng.bytes];
  const rPng = verifyComposedCore({
    isa: "x86_64",
    bytes: pngComposed,
    allowedHostSlots: ["host_exit"],
    placements: [
      { rangeStart: pngOff, rangeEnd: pngComposed.length, entryOffset: pngOff, contract: writePng.contract },
    ],
  });
  assert.equal(rPng.ok, true, rPng.ok ? "" : rPng.message);
});

test("3 sound transfer functions (const-mul, const-shl, and self-certifying guarded do-while narrowing) accept safe loops and refuse overflows", () => {
  // 1a. x86-64 positive const-mul: idx = rcx & 15; imul rdx, rcx, 4; mov [rbx + rdx], eax
  const mulOkX64: number[] = [
    0x48, 0x8b, 0x5f, 0x28, // mov rbx, [rdi + 40] (scratch)
    0x48, 0x8b, 0x4f, 0x08, // mov rcx, [rdi + 8] (argc = Top)
    0x48, 0x83, 0xe1, 0x0f, // and rcx, 15 -> [0, 15]
    0x48, 0x6b, 0xd1, 0x04, // imul rdx, rcx, 4 -> [0, 60]
    0x31, 0xc0, // xor eax, eax
    0x89, 0x04, 0x13, // mov [rbx + rdx], eax -> [0, 64) <= 65536
    0x31, 0xff,
    ...x64Call(23, slotOffset(0)),
  ];
  const rMulOk = verifyWriteSafety({ isa: "x86_64", bytes: mulOkX64, allowedHostSlots: ["host_exit"] });
  assert.equal(rMulOk.ok, true, rMulOk.ok ? "" : rMulOk.message);

  // 1b. x86-64 negative const-mul overflow: idx = rcx & 0x7fff (32767); imul rdx, rcx, 4 -> 131068 > 65536!
  const mulBadX64: number[] = [
    0x48, 0x8b, 0x5f, 0x28,
    0x48, 0x8b, 0x4f, 0x08,
    0x48, 0x81, 0xe1, 0xff, 0x7f, 0x00, 0x00, // and rcx, 0x7fff
    0x48, 0x6b, 0xd1, 0x04, // imul rdx, rcx, 4 -> [0, 131068]
    0x31, 0xc0,
    0x89, 0x04, 0x13,
    0x31, 0xff,
    ...x64Call(26, slotOffset(0)),
  ];
  const rMulBad = verifyWriteSafety({ isa: "x86_64", bytes: mulBadX64, allowedHostSlots: ["host_exit"] });
  assert.equal(rMulBad.ok, false);
  if (!rMulBad.ok) assert.equal(rMulBad.code, "core-unproved-store");

  // 2a. x86-64 positive const-shl: idx = rcx & 15; shl rcx, 2 -> [0, 60]; mov [rbx + rcx], eax
  const shlOkX64: number[] = [
    0x48, 0x8b, 0x5f, 0x28,
    0x48, 0x8b, 0x4f, 0x08,
    0x48, 0x83, 0xe1, 0x0f, // and rcx, 15
    0x48, 0xc1, 0xe1, 0x02, // shl rcx, 2 -> [0, 60]
    0x31, 0xc0,
    0x89, 0x04, 0x0b, // mov [rbx + rcx], eax
    0x31, 0xff,
    ...x64Call(23, slotOffset(0)),
  ];
  const rShlOk = verifyWriteSafety({ isa: "x86_64", bytes: shlOkX64, allowedHostSlots: ["host_exit"] });
  assert.equal(rShlOk.ok, true, rShlOk.ok ? "" : rShlOk.message);

  // 2b. x86-64 negative const-shl overflow: shl rcx, 13 on [0, 15] -> 122880 > 65536!
  const shlBadX64 = shlOkX64.slice();
  shlBadX64[15] = 13;
  const rShlBad = verifyWriteSafety({ isa: "x86_64", bytes: shlBadX64, allowedHostSlots: ["host_exit"] });
  assert.equal(rShlBad.ok, false);
  if (!rShlBad.ok) assert.equal(rShlBad.code, "core-unproved-store");

  // 3a. Guarded bottom-tested (`do-while`) loop:
  //   00: mov rbx, [rdi + 40] (scratch)
  //   04: xor ecx, ecx
  // loop (06):
  //   06: mov byte [rbx + rcx], 0
  //   0a: inc rcx
  //   0d: cmp rcx, 64
  //   11: jb loop (-13 -> 0x06)
  //   13: xor edi, edi
  //   15: call host_exit
  const doWhileOk: number[] = [
    0x48, 0x8b, 0x5f, 0x28,
    0x31, 0xc9,
    0xc6, 0x04, 0x0b, 0x00,
    0x48, 0xff, 0xc1,
    0x48, 0x83, 0xf9, 0x40,
    0x72, 0xf3,
    0x31, 0xff,
    ...x64Call(0x15, slotOffset(0)),
  ];
  const rDwOk = verifyWriteSafety({ isa: "x86_64", bytes: doWhileOk, allowedHostSlots: ["host_exit"] });
  assert.equal(rDwOk.ok, true, rDwOk.ok ? "" : rDwOk.message);

  // 3b. Negative off-by-one `do-while` loop (`cmp rcx, 65537; jb loop` writes byte 65536 out of 65536!):
  const doWhileBad: number[] = [
    0x48, 0x8b, 0x5f, 0x28,
    0x31, 0xc9,
    0xc6, 0x04, 0x0b, 0x00,
    0x48, 0xff, 0xc1,
    0x48, 0x81, 0xf9, 0x01, 0x00, 0x01, 0x00, // cmp rcx, 65537
    0x72, 0xf0,
    0x31, 0xff,
    ...x64Call(0x18, slotOffset(0)),
  ];
  const rDwBad = verifyWriteSafety({ isa: "x86_64", bytes: doWhileBad, allowedHostSlots: ["host_exit"] });
  assert.equal(rDwBad.ok, false);
  if (!rDwBad.ok) assert.equal(rDwBad.code, "core-unproved-store");
});

test("strictReadSafety fails closed on arbitrary reads, uninitialized stack reads, context/rodata overflows, and wires through CLI --strict-reads", () => {
  // 1. Valid core reading HostContext + scratch + initialized stack -> passes with strictReadSafety: true!
  const validReads: number[] = [
    0x48, 0x83, 0xec, 0x10, // sub rsp, 16
    0x48, 0x8b, 0x5f, 0x28, // mov rbx, [rdi + 40] (context read in [0, 64))
    0x48, 0x8b, 0x03, // mov rax, [rbx] (scratch read in [0, 65536))
    0x48, 0x89, 0x04, 0x24, // mov [rsp], rax (initializes stack [-16, -8))
    0x48, 0x8b, 0x0c, 0x24, // mov rcx, [rsp] (reads initialized stack [-16, -8))
    0x48, 0x83, 0xc4, 0x10, // add rsp, 16
    0x31, 0xff,
    ...x64Call(25, slotOffset(0)),
  ];
  const rStrictOk = verifyWriteSafety({
    isa: "x86_64",
    bytes: validReads,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
  });
  assert.equal(rStrictOk.ok, true, rStrictOk.ok ? "" : rStrictOk.message);
  if (rStrictOk.ok) assert.ok(rStrictOk.readsChecked >= 3);

  // 2. Negative: uninitialized stack slot read (`sub rsp, 16; mov rax, [rsp]`) -> `core-uninitialized-read`!
  const uninitStackRead: number[] = [
    0x48, 0x83, 0xec, 0x10,
    0x48, 0x8b, 0x04, 0x24, // mov rax, [rsp] BEFORE writing [rsp]!
    0x48, 0x83, 0xc4, 0x10,
    0x31, 0xff,
    ...x64Call(14, slotOffset(0)),
  ];
  const rUninit = verifyWriteSafety({
    isa: "x86_64",
    bytes: uninitStackRead,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
  });
  assert.equal(rUninit.ok, false);
  if (!rUninit.ok) assert.equal(rUninit.code, "core-uninitialized-read");

  // 3. Negative: arbitrary pointer read (`mov eax, 0x1000; mov rax, [rax]`) -> `core-unproved-read`!
  const arbitraryRead: number[] = [
    0xb8, 0x00, 0x10, 0x00, 0x00,
    0x48, 0x8b, 0x00,
    0x31, 0xff,
    ...x64Call(10, slotOffset(0)),
  ];
  const rArb = verifyWriteSafety({
    isa: "x86_64",
    bytes: arbitraryRead,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
  });
  assert.equal(rArb.ok, false);
  if (!rArb.ok) assert.equal(rArb.code, "core-unproved-read");

  // 4. Profile-specific HostContext bounds: reading [rdi + 64] refused at contextBytes=64 (base v1), accepted at contextBytes=128 (app-v1)!
  const ctx64Read: number[] = [
    0x48, 0x8b, 0x47, 0x40, // mov rax, [rdi + 64]
    0x31, 0xff,
    ...x64Call(6, slotOffset(0)),
  ];
  const rCtx64 = verifyWriteSafety({
    isa: "x86_64",
    bytes: ctx64Read,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
    contextBytes: 64,
  });
  assert.equal(rCtx64.ok, false);
  if (!rCtx64.ok) assert.equal(rCtx64.code, "core-unproved-read");

  const rCtx128 = verifyWriteSafety({
    isa: "x86_64",
    bytes: ctx64Read,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
    contextBytes: 128,
  });
  assert.equal(rCtx128.ok, true, rCtx128.ok ? "" : rCtx128.message);

  // 5. Exact `actualRodataBytes` enforcement: reading rodata offset 16 refused when actualRodataBytes=16, accepted when 32!
  // 00: lea rax, [rip + 0x13ff9] -> 0x4007 + 0x13ff9 = 0x18000 (.rodata+0)
  // 07: mov rax, [rax + 16]
  const rodataRead16: number[] = [
    0x48, 0x8d, 0x05, 0xf9, 0x3f, 0x01, 0x00,
    0x48, 0x8b, 0x40, 0x10,
    0x31, 0xff,
    ...x64Call(13, slotOffset(0)),
  ];
  const rRo16 = verifyWriteSafety({
    isa: "x86_64",
    bytes: rodataRead16,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
    actualRodataBytes: 16,
  });
  assert.equal(rRo16.ok, false);
  if (!rRo16.ok) assert.equal(rRo16.code, "core-unproved-read");

  const rRo32 = verifyWriteSafety({
    isa: "x86_64",
    bytes: rodataRead16,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
    actualRodataBytes: 32,
  });
  assert.equal(rRo32.ok, true, rRo32.ok ? "" : rRo32.message);

  // 6. CLI `zero xplat-verify --strict-reads` reports `load_safety: "strict-all-reads"` and refuses uninit stack reads!
  const tmpDir = mkdtempSync(join(tmpdir(), "xplat-strict-reads-"));
  try {
    const okHex = join(tmpDir, "ok.hex");
    const badHex = join(tmpDir, "bad.hex");
    writeFileSync(okHex, validReads.map((b) => b.toString(16).padStart(2, "0")).join(" ") + "\n");
    writeFileSync(badHex, uninitStackRead.map((b) => b.toString(16).padStart(2, "0")).join(" ") + "\n");

    const cliOk = runXplatVerifyCommand(["--isa", "x86_64", "--file", okHex, "--slots", "host_exit", "--strict-reads"]);
    assert.equal(cliOk.status, 0, cliOk.json ?? cliOk.error);
    const jOk = JSON.parse(cliOk.json ?? "{}");
    assert.equal(jOk.load_safety, "strict-all-reads");
    assert.equal(jOk.memory_spatial, "reads-and-stores");

    const cliBad = runXplatVerifyCommand(["--isa", "x86_64", "--file", badHex, "--slots", "host_exit", "--strict-reads"]);
    assert.equal(cliBad.status, 1);
    assert.equal(JSON.parse(cliBad.json ?? "{}").code, "core-uninitialized-read");
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("PR #1105 security fixes (a)-(f): exact contract int/width limits, no speculative host/catalog init, caller_stack strict init, POP [rsp,rsp+8) strict reads, and memory BT refusal", () => {
  const x64Memcpy = loadCatalogFixture("core/memcpy@0.0.0");

  // (a) Calling core/memcpy with rdx = 65537 (> profile.maxInputBytes = 65536) MUST fail closed!
  //   00: mov r12, [rdi+40] (scratch = 64 KiB)
  //   04: mov rdi, r12; lea rsi, [r12+16]; mov edx, 65537; call memcpy; xor edi, edi; call host_exit
  //   (Allocate 131072 B via host_mem_alloc? Even simpler: check with alloc(131072) or check profile limit directly!)
  //   Use host_mem_alloc(131072) so buffer IS 131072 B, proving the rejection is purely profile.max_copy_bytes = 65536!
  const overProfileMain: number[] = [];
  overProfileMain.push(0xbf, 0x00, 0x00, 0x02, 0x00); // mov edi, 131072
  overProfileMain.push(...x64Call(overProfileMain.length, slotOffset(4))); // host_mem_alloc -> rax
  overProfileMain.push(0x48, 0x85, 0xc0); // test rax, rax
  overProfileMain.push(0x78, 0x1c); // js .exit
  overProfileMain.push(0x48, 0x89, 0xc7); // mov rdi, rax (dst = alloc[0..131072))
  overProfileMain.push(0x48, 0x89, 0xc6); // mov rsi, rax (src)
  overProfileMain.push(0xba, 0x01, 0x00, 0x01, 0x00); // mov edx, 65537 (> 65536 profile.max_copy_bytes!)
  const memcpyCallPos = overProfileMain.length;
  overProfileMain.push(0xe8, 0, 0, 0, 0); // patched below
  overProfileMain.push(0x31, 0xff); // xor edi, edi
  overProfileMain.push(...x64Call(overProfileMain.length, slotOffset(0))); // host_exit
  const memcpyOffA = overProfileMain.length;
  const patchedCallA = x64Call(memcpyCallPos, memcpyOffA);
  for (let i = 0; i < 5; i++) overProfileMain[memcpyCallPos + i] = patchedCallA[i]!;
  // Fix js displacement (disp8 at index 14, next IP = 15) to xor edi, edi (offset memcpyCallPos + 5)
  overProfileMain[14] = (memcpyCallPos + 5) - 15;
  const composedA = [...overProfileMain, ...x64Memcpy.bytes];
  const rA = verifyComposedCore({
    isa: "x86_64",
    bytes: composedA,
    allowedHostSlots: ["host_exit", "host_mem_alloc"],
    placements: [{ rangeStart: memcpyOffA, rangeEnd: composedA.length, entryOffset: memcpyOffA, contract: x64Memcpy.contract }],
  });
  assert.equal(rA.ok, false);
  if (!rA.ok) assert.equal(rA.code, "core-unproved-contract-call");

  // (b1) Fixed-size host output (`host_fstat(1, rsp)`) must NOT mark stack initialized on potential failure!
  const hostOutRead: number[] = [];
  hostOutRead.push(0x48, 0x83, 0xec, 0x38); // sub rsp, 56 (48 B HostStat + align)
  hostOutRead.push(0xbf, 0x01, 0x00, 0x00, 0x00); // mov edi, 1
  hostOutRead.push(0x48, 0x89, 0xe6); // mov rsi, rsp
  hostOutRead.push(...x64Call(hostOutRead.length, slotOffset(14))); // host_fstat (slot 14, ptr_w fixed 48 B)
  hostOutRead.push(0x48, 0x8b, 0x04, 0x24); // mov rax, [rsp] (may be uninit if host_fstat failed!)
  hostOutRead.push(0x48, 0x83, 0xc4, 0x38); // add rsp, 56
  hostOutRead.push(0x31, 0xff); // xor edi, edi
  hostOutRead.push(...x64Call(hostOutRead.length, slotOffset(0)));
  const rB1 = verifyWriteSafety({
    isa: "x86_64",
    bytes: hostOutRead,
    allowedHostSlots: ["host_exit", "host_fstat"],
    strictReadSafety: true,
  });
  assert.equal(rB1.ok, false);
  if (!rB1.ok) assert.equal(rB1.code, "core-uninitialized-read");

  // (b2) Placed catalog writable span (`core/memcpy` writing into stack) must NOT speculatively mark stack initialized!
  const catOutMain: number[] = [];
  catOutMain.push(0x48, 0x8b, 0x6f, 0x28); // mov rbp, [rdi+40] (scratch)
  catOutMain.push(0x48, 0x83, 0xec, 0x18); // sub rsp, 24
  catOutMain.push(0x48, 0x89, 0xe7); // mov rdi, rsp (dst = uninit stack[0..8))
  catOutMain.push(0x48, 0x89, 0xee); // mov rsi, rbp (src = scratch[0..8))
  catOutMain.push(0xba, 0x08, 0x00, 0x00, 0x00); // mov edx, 8
  const cPosB2 = catOutMain.length;
  catOutMain.push(0xe8, 0, 0, 0, 0);
  catOutMain.push(0x48, 0x8b, 0x04, 0x24); // mov rax, [rsp] (strict read after catalog write!)
  catOutMain.push(0x48, 0x83, 0xc4, 0x18); // add rsp, 24
  catOutMain.push(0x31, 0xff);
  catOutMain.push(...x64Call(catOutMain.length, slotOffset(0)));
  const memcpyOffB2 = catOutMain.length;
  const pCallB2 = x64Call(cPosB2, memcpyOffB2);
  for (let i = 0; i < 5; i++) catOutMain[cPosB2 + i] = pCallB2[i]!;
  const composedB2 = [...catOutMain, ...x64Memcpy.bytes];
  const rB2 = verifyComposedCore({
    isa: "x86_64",
    bytes: composedB2,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
    placements: [{ rangeStart: memcpyOffB2, rangeEnd: composedB2.length, entryOffset: memcpyOffB2, contract: x64Memcpy.contract }],
  });
  assert.equal(rB2.ok, false);
  if (!rB2.ok) assert.equal(rB2.code, "core-uninitialized-read");

  // (c) Helper reading an UNINITIALIZED borrowed `caller_stack` byte MUST fail under strictReadSafety,
  // while reading an INITIALIZED borrowed `caller_stack` byte MUST pass!
  const makeCallerStackProg = (initBeforeCall: boolean): number[] => {
    const main: number[] = [];
    main.push(0x48, 0x83, 0xec, 0x18); // sub rsp, 24
    if (initBeforeCall) {
      main.push(0x48, 0xc7, 0x04, 0x24, 0x2a, 0x00, 0x00, 0x00); // mov qword [rsp], 42
    }
    main.push(0x48, 0x89, 0xe7); // mov rdi, rsp
    const cPos = main.length;
    main.push(0xe8, 0, 0, 0, 0); // call helper
    main.push(0x48, 0x83, 0xc4, 0x18); // add rsp, 24
    main.push(0x31, 0xff);
    main.push(...x64Call(main.length, slotOffset(0)));
    const helperOff = main.length;
    const pc = x64Call(cPos, helperOff);
    for (let i = 0; i < 5; i++) main[cPos + i] = pc[i]!;
    // helper: mov rax, [rdi]; ret
    main.push(0x48, 0x8b, 0x07, 0xc3);
    return main;
  };
  const rCUninit = verifyWriteSafety({
    isa: "x86_64",
    bytes: makeCallerStackProg(false),
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
    deferCalleeSpillCheck: true,
  });
  assert.equal(rCUninit.ok, false);
  if (!rCUninit.ok) assert.equal(rCUninit.code, "core-unproved-read");

  const rCInit = verifyWriteSafety({
    isa: "x86_64",
    bytes: makeCallerStackProg(true),
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
    deferCalleeSpillCheck: true,
  });
  assert.equal(rCInit.ok, true, rCInit.ok ? "" : rCInit.message);

  // (d) Register POP from uninitialized `[rsp, rsp+8)` MUST fail under strictReadSafety!
  const uninitRegPop: number[] = [];
  uninitRegPop.push(0x48, 0x83, 0xec, 0x08); // sub rsp, 8 (uninitialized!)
  uninitRegPop.push(0x58); // pop rax (reads uninit [rsp, rsp+8)!)
  uninitRegPop.push(0x31, 0xff);
  uninitRegPop.push(...x64Call(uninitRegPop.length, slotOffset(0)));
  const rD = verifyWriteSafety({
    isa: "x86_64",
    bytes: uninitRegPop,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
  });
  assert.equal(rD.ok, false);
  if (!rD.ok) assert.equal(rD.code, "core-unproved-read");

  // (e) Memory POP (`pop qword [scratch]`) from uninitialized `[rsp, rsp+8)` MUST fail under strictReadSafety!
  const uninitMemPop: number[] = [];
  uninitMemPop.push(0x48, 0x8b, 0x77, 0x28); // mov rsi, [rdi+40] (scratch)
  uninitMemPop.push(0x48, 0x83, 0xec, 0x08); // sub rsp, 8 (uninitialized!)
  uninitMemPop.push(0x8f, 0x06); // pop qword [rsi]
  uninitMemPop.push(0x31, 0xff);
  uninitMemPop.push(...x64Call(uninitMemPop.length, slotOffset(0)));
  const rE = verifyWriteSafety({
    isa: "x86_64",
    bytes: uninitMemPop,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
  });
  assert.equal(rE.ok, false);
  if (!rE.ok) assert.equal(rE.code, "core-unproved-read");

  // (f) Register-indexed memory `bt [scratch], rax` MUST fail under strictReadSafety!
  const regBtMem: number[] = [];
  regBtMem.push(0x48, 0x8b, 0x77, 0x28); // mov rsi, [rdi+40] (scratch)
  regBtMem.push(0xb8, 0x00, 0x00, 0x10, 0x00); // mov eax, 0x100000 (huge bit index!)
  regBtMem.push(0x48, 0x0f, 0xa3, 0x06); // bt qword [rsi], rax
  regBtMem.push(0x31, 0xff);
  regBtMem.push(...x64Call(regBtMem.length, slotOffset(0)));
  const rF = verifyWriteSafety({
    isa: "x86_64",
    bytes: regBtMem,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
  });
  assert.equal(rF.ok, false);
  if (!rF.ok) assert.equal(rF.code, "core-unproved-read");

  // (g) Security negative: invalid actualRodataBytes/contextBytes or placedRange without placedContract MUST fail closed!
  const rBadRo = verifyWriteSafety({
    isa: "x86_64",
    bytes: regBtMem,
    allowedHostSlots: ["host_exit"],
    actualRodataBytes: -1,
  });
  assert.equal(rBadRo.ok, false);
  if (!rBadRo.ok) assert.equal(rBadRo.code, "core-invalid-memory-bounds");

  const rMissingContract = verifyWriteSafety({
    isa: "x86_64",
    bytes: uninitRegPop,
    allowedHostSlots: ["host_exit"],
    placedRanges: [{ rangeStart: 4, rangeEnd: 8, entryOffset: 4, stackBytes: 0, preserves: [] }],
  });
  assert.equal(rMissingContract.ok, false);
  if (!rMissingContract.ok) assert.equal(rMissingContract.code, "core-missing-placed-contract");

  // (h) Security negative: --strict-reads with NO --rodata must use actualRodataBytes=0 (fail closed on rodata read)!
  const rodataRead0: number[] = [
    0x48, 0x8d, 0x05, 0xf9, 0x3f, 0x01, 0x00, // lea rax, [rip + 0x13ff9] -> .rodata+0
    0x48, 0x8b, 0x00, // mov rax, [rax]
    0x31, 0xff, // xor edi, edi
    ...x64Call(12, slotOffset(0)),
  ];
  const rEmptyRo = verifyWriteSafety({
    isa: "x86_64",
    bytes: rodataRead0,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
    actualRodataBytes: 0,
  });
  assert.equal(rEmptyRo.ok, false);
  if (!rEmptyRo.ok) assert.equal(rEmptyRo.code, "core-unproved-read");

  // (i) Security negative: under `rodataOffsetFromCore: 0x40000` (app-v1, `.rodata` at 0x50000),
  // a direct RIP-relative read of `0x14000` (base-v1 `.rodata`, INSIDE core code!) MUST fail
  // closed under strictReadSafety, while reading `0x50000` MUST succeed!
  const ripReadOldRodata: number[] = [
    0x48, 0x8b, 0x05, 0xf9, 0x3f, 0x01, 0x00, // mov rax, [rip + 0x13ff9] -> 0x14000 (NOT app-v1 rodata!)
    0x31, 0xff, // xor edi, edi
    ...x64Call(9, slotOffset(0)),
  ];
  const rWrongRo = verifyWriteSafety({
    isa: "x86_64",
    bytes: ripReadOldRodata,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
    rodataOffsetFromCore: 0x40000,
    actualRodataBytes: 64,
  });
  assert.equal(rWrongRo.ok, false, "app-v1 RIP-relative read at 0x14000 (outside 0x50000 rodata) must fail closed");
  if (!rWrongRo.ok) assert.equal(rWrongRo.code, "core-unproved-read");

  const ripReadAppV1Rodata: number[] = [
    0x48, 0x8b, 0x05, 0xf9, 0xff, 0x03, 0x00, // mov rax, [rip + 0x3fff9] -> 0x50000 (app-v1 rodata+0!)
    0x31, 0xff,
    ...x64Call(9, slotOffset(0)),
  ];
  const rRightRo = verifyWriteSafety({
    isa: "x86_64",
    bytes: ripReadAppV1Rodata,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
    rodataOffsetFromCore: 0x40000,
    actualRodataBytes: 64,
  });
  assert.equal(rRightRo.ok, true, rRightRo.ok ? "" : `app-v1 rodata+0 read should pass: ${rRightRo.message}`);

  // (j) Security negative: passing the SAME caller stack buffer in BOTH `rdi` and `rsi` to an
  // internal helper that calls `core/memcpy` (`disjoint_pairs: [["rdi", "rsi"]]`) MUST fail closed!
  // Distinct `caller_stack` slice IDs from the same caller frame may alias and are NEVER provably disjoint.
  const x64MemcpySec = loadCatalogFixture("core/memcpy@0.0.0");
  const aliasMain: number[] = [
    0x48, 0x83, 0xec, 0x20, // 00: sub rsp, 32
    0x48, 0xc7, 0x04, 0x24, 0x00, 0x00, 0x00, 0x00, // 04: mov qword [rsp], 0
    0x48, 0x89, 0xe7, // 0c: mov rdi, rsp
    0x48, 0x89, 0xe6, // 0f: mov rsi, rsp  (EXACT SAME STACK BUFFER!)
    ...x64Call(0x12, 0x20), // 12: call helper (0x20)
    0x48, 0x83, 0xc4, 0x20, // 17: add rsp, 32
    0x31, 0xff, // 1b: xor edi, edi
    ...x64Call(0x1d, slotOffset(0)), // 1d: call host_exit (ends at 0x22 -> pad to helper at 0x22!)
  ];
  const helperOff = aliasMain.length;
  // Re-patch call target in aliasMain to exact `helperOff`:
  const patchedAliasMain: number[] = [
    ...aliasMain.slice(0, 0x12),
    ...x64Call(0x12, helperOff),
    ...aliasMain.slice(0x17),
  ];
  const aliasHelper: number[] = [
    0xba, 0x08, 0x00, 0x00, 0x00, // mov edx, 8
    ...x64Call(5, 11), // call placed memcpy (helperOff + 11)
    0xc3, // ret
  ];
  const placedAliasOff = helperOff + aliasHelper.length;
  const patchedAliasHelper: number[] = [
    0xba, 0x08, 0x00, 0x00, 0x00,
    ...x64Call(helperOff + 5, placedAliasOff),
    0xc3,
  ];
  const aliasComposed = [...patchedAliasMain, ...patchedAliasHelper, ...x64MemcpySec.bytes];
  const rAlias = verifyComposedCore({
    isa: "x86_64",
    bytes: aliasComposed,
    allowedHostSlots: ["host_exit"],
    placements: [
      { rangeStart: placedAliasOff, rangeEnd: aliasComposed.length, entryOffset: placedAliasOff, contract: x64MemcpySec.contract },
    ],
  });
  assert.equal(rAlias.ok, false, "aliased caller_stack pointers passed to disjoint_pairs callee must fail closed");
  if (!rAlias.ok) assert.equal(rAlias.code, "core-unproved-contract-call");

  // (k) Security negative: on x86-64, entry RSP is 8 mod 16 (return address pushed), so `sub rsp, 16; mov rdi, rsp`
  // is 8 mod 16 (MISALIGNED for a 16-byte aligned contract param!) and MUST fail closed!
  const align16Contract = {
    ...x64MemcpySec.contract,
    abi: {
      ...x64MemcpySec.contract.abi,
      params: x64MemcpySec.contract.abi.params.map((p) => (p.kind === "ptr" && p.reg === "rdi" ? { ...p, align: 16 as const } : p)),
    },
  };
  const misalignCore: number[] = [
    0x48, 0x8b, 0x77, 0x28, // 00: mov rsi, [rdi+40] (scratch, 4096-aligned)
    0x48, 0x83, 0xec, 0x10, // 04: sub rsp, 16 -> rsp ≡ 8 (mod 16), NOT 16-byte aligned!
    0x48, 0x89, 0xe7, // 08: mov rdi, rsp
    0xba, 0x08, 0x00, 0x00, 0x00, // 0b: mov edx, 8
    ...x64Call(0x10, 0x20), // 10: call placed routine at 0x20
    0x48, 0x83, 0xc4, 0x10, // 15: add rsp, 16
    0x31, 0xff, // 19: xor edi, edi
    ...x64Call(0x1b, slotOffset(0)), // 1b..1f (len 0x20)
  ];
  assert.equal(misalignCore.length, 0x20);
  const rMisalign = verifyWriteSafety({
    isa: "x86_64",
    bytes: [...misalignCore, ...x64MemcpySec.bytes],
    allowedHostSlots: ["host_exit"],
    placedRanges: [{ rangeStart: 0x20, rangeEnd: 0x20 + x64MemcpySec.bytes.length, entryOffset: 0x20, stackBytes: 0, preserves: x64MemcpySec.contract.abi.preserves }],
    placedContracts: new Map([[0x20, align16Contract]]),
  });
  assert.equal(rMisalign.ok, false, "x86-64 stack at (entry_rsp - 16) is 8 mod 16 and must fail align=16 check");
  if (!rMisalign.ok) assert.equal(rMisalign.code, "core-unproved-contract-call");

  // (l) Security negative: a placed contract that does NOT preserve all callee-saved registers (e.g. drops `rbx`)
  // MUST be rejected by verifyComposedCore AND must clobber `rbx` in verifyWriteSafety!
  const clobberRbxContract = {
    ...x64MemcpySec.contract,
    abi: {
      ...x64MemcpySec.contract.abi,
      preserves: x64MemcpySec.contract.abi.preserves.filter((r) => r !== "rbx"),
      clobbers: [...x64MemcpySec.contract.abi.clobbers, "rbx"],
    },
  };
  const useRbxAfterCall: number[] = [
    0x53, // 00: push rbx
    0x48, 0x8b, 0x5f, 0x28, // 01: mov rbx, [rdi+40] (scratch)
    0x48, 0x89, 0xdf, // 05: mov rdi, rbx
    0x48, 0x8d, 0x73, 0x20, // 08: lea rsi, [rbx+32]
    0xba, 0x08, 0x00, 0x00, 0x00, // 0c: mov edx, 8
    ...x64Call(0x11, 0x22), // 11: call placed (0x22)
    0x48, 0xc7, 0x03, 0x01, 0x00, 0x00, 0x00, // 16: mov qword [rbx], 1 (rbx WAS CLOBBERED BY CALLEE!)
    0x5b, // 1d: pop rbx
    0x31, 0xff, // 1e: xor edi, edi
    ...x64Call(0x20, slotOffset(0)), // 20..24
  ];
  const rbxPlacedOff = useRbxAfterCall.length;
  const patchedUseRbx: number[] = [
    ...useRbxAfterCall.slice(0, 0x11),
    ...x64Call(0x11, rbxPlacedOff),
    ...useRbxAfterCall.slice(0x16),
  ];
  const rClobberWs = verifyWriteSafety({
    isa: "x86_64",
    bytes: [...patchedUseRbx, ...x64MemcpySec.bytes],
    allowedHostSlots: ["host_exit"],
    placedRanges: [{ rangeStart: rbxPlacedOff, rangeEnd: rbxPlacedOff + x64MemcpySec.bytes.length, entryOffset: rbxPlacedOff, stackBytes: 0, preserves: clobberRbxContract.abi.preserves }],
    placedContracts: new Map([[rbxPlacedOff, clobberRbxContract]]),
  });
  assert.equal(rClobberWs.ok, false, "store through rbx after callee clobbered rbx must fail closed");
  const rClobberComp = verifyComposedCore({
    isa: "x86_64",
    bytes: [...patchedUseRbx, ...x64MemcpySec.bytes],
    allowedHostSlots: ["host_exit"],
    placements: [{ rangeStart: rbxPlacedOff, rangeEnd: rbxPlacedOff + x64MemcpySec.bytes.length, entryOffset: rbxPlacedOff, contract: clobberRbxContract }],
  });
  assert.equal(rClobberComp.ok, false, "verifyComposedCore must reject placed contracts that do not preserve platform callee-saved regs");
  if (!rClobberComp.ok) assert.equal(rClobberComp.code, "composed-unsupported-contract");

  // (m) Security regression (PR #1105 pullrequestreview-6525753959):
  // An aliased non-SP store overwriting a spilled AArch64 callee-saved vector `d8` (`v8_lo`)
  // MUST fail closed in verifyWriteSafety (verifyCore must NEVER defer vector d8..d15 invalidation)!
  //   00: sub sp, sp, #16           ; d10043ff
  //   04: str d8, [sp, #0]          ; fd0003e8
  //   08: fmov d8, xzr              ; 9e6703e8 (clobber d8)
  //   0c: add x1, sp, #0            ; 910003e1 (alias x1 = sp)
  //   10: str xzr, [x1, #0]         ; f900003f (aliased store overwrites saved d8 at [sp]!)
  //   14: ldr d8, [sp, #0]          ; fd4003e8 (reloads clobbered d8!)
  //   18: add sp, sp, #16           ; 910043ff
  //   1c: ret                       ; d65f03c0
  const clobberD8Aliased: number[] = [
    0xff, 0x43, 0x00, 0xd1, // sub sp, sp, #16
    0xe8, 0x03, 0x00, 0xfd, // str d8, [sp, #0]
    0xe8, 0x03, 0x67, 0x9e, // fmov d8, xzr
    0xe1, 0x03, 0x00, 0x91, // add x1, sp, #0
    0x3f, 0x00, 0x00, 0xf9, // str xzr, [x1, #0]
    0xe8, 0x03, 0x40, 0xfd, // ldr d8, [sp, #0]
    0xff, 0x43, 0x00, 0x91, // add sp, sp, #16
    0xc0, 0x03, 0x5f, 0xd6, // ret
  ];
  const rD8Alias = verifyWriteSafety({
    isa: "aarch64",
    bytes: clobberD8Aliased,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(rD8Alias.ok, false, "aliased non-SP store overwriting saved AArch64 d8 must fail closed");

  // (n) Regression (PR #1105 discussion_r5070186540):
  // Mixed AArch64 save/restore pair (`stp x19, xzr, [sp, #-16]!` / `ldp x19, xzr, [sp], #16`)
  // with one callee-saved register (`x19`) and one caller-saved/zero register (`xzr`) MUST verify cleanly!
  const mixedPairArm64: number[] = [
    0xf3, 0x7f, 0xbf, 0xa9, // stp x19, xzr, [sp, #-16]!
    0x33, 0x00, 0x80, 0xd2, // mov x19, #1
    0xf3, 0x7f, 0xc1, 0xa8, // ldp x19, xzr, [sp], #16
    0xc0, 0x03, 0x5f, 0xd6, // ret
  ];
  const rMixedPair = verifyWriteSafety({
    isa: "aarch64",
    bytes: mixedPairArm64,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
  });
  assert.equal(rMixedPair.ok, true, rMixedPair.ok ? "" : `mixed stp/ldp x19, xzr should pass: ${rMixedPair.message}`);
});

test("PR #1105 Vercel Security Review fixes (1)-(6): ptr_alias shadowing, arena/struct_ptr refusal, signed return ranges, exact int preconditions, strict write-arg init, and catalog-local stack init", () => {
  const x64Memcpy = loadCatalogFixture("core/memcpy@0.0.0");

  // Finding (1) [HIGH]: Parameter name shadowing another register (`name: "rsi"` on `reg: "rdi"`)
  // MUST be rejected by verifyComposedCore, verifyWriteSafety, AND verifyContractBytes!
  const shadowedContract = {
    ...x64Memcpy.contract,
    abi: {
      ...x64Memcpy.contract.abi,
      params: x64Memcpy.contract.abi.params.map((p) => (p.reg === "rdi" ? { ...p, name: "rsi" } : p)),
      returns: [{ reg: "rax", name: "dst_out", kind: "ptr_alias" as const, same_as_param: "rsi" }],
    },
  };
  const shadowMain: number[] = [
    0x48, 0x8b, 0x77, 0x28, // 00: mov rsi, [rdi+40] (scratch)
    0x48, 0x8d, 0x7e, 0x40, // 04: lea rdi, [rsi+64]
    0xba, 0x08, 0x00, 0x00, 0x00, // 08: mov edx, 8
    ...x64Call(0x0d, 0x19), // 0d: call placed (0x19)
    0x31, 0xff, // 12: xor edi, edi
    ...x64Call(0x14, slotOffset(0)), // 14..18 (len 0x19)
  ];
  assert.equal(shadowMain.length, 0x19);
  const rShadowComp = verifyComposedCore({
    isa: "x86_64",
    bytes: [...shadowMain, ...x64Memcpy.bytes],
    allowedHostSlots: ["host_exit"],
    placements: [{ rangeStart: 0x19, rangeEnd: 0x19 + x64Memcpy.bytes.length, entryOffset: 0x19, contract: shadowedContract }],
  });
  assert.equal(rShadowComp.ok, false, "Finding #1: param name shadowing another register must fail in verifyComposedCore");
  const rShadowWs = verifyWriteSafety({
    isa: "x86_64",
    bytes: [...shadowMain, ...x64Memcpy.bytes],
    allowedHostSlots: ["host_exit"],
    placedRanges: [{ rangeStart: 0x19, rangeEnd: 0x19 + x64Memcpy.bytes.length, entryOffset: 0x19, stackBytes: 0, preserves: shadowedContract.abi.preserves }],
    placedContracts: new Map([[0x19, shadowedContract]]),
  });
  assert.equal(rShadowWs.ok, false, "Finding #1: param name shadowing another register must fail in verifyWriteSafety");

  // Finding (2) [HIGH]: `stateful_arena` contracts and `struct_ptr` (arena_v1) descriptors MUST fail closed!
  const arenaContract = {
    ...x64Memcpy.contract,
    memory: { ...x64Memcpy.contract.memory, side_effect_class: "stateful_arena" as const },
  };
  const rArenaComp = verifyComposedCore({
    isa: "x86_64",
    bytes: [...shadowMain, ...x64Memcpy.bytes],
    allowedHostSlots: ["host_exit"],
    placements: [{ rangeStart: 0x19, rangeEnd: 0x19 + x64Memcpy.bytes.length, entryOffset: 0x19, contract: arenaContract }],
  });
  assert.equal(rArenaComp.ok, false, "Finding #2: stateful_arena contract must be rejected in verifyComposedCore");
  if (!rArenaComp.ok) assert.equal(rArenaComp.code, "composed-unsupported-contract");

  const structPtrContract = {
    ...x64Memcpy.contract,
    abi: {
      ...x64Memcpy.contract.abi,
      params: [
        {
          reg: "rdi",
          name: "arena_desc",
          kind: "struct_ptr" as const,
          struct_type: "arena_v1" as const,
          access: "readwrite" as const,
          regions: ["arena" as const],
          span_bytes: { op: "const" as const, value: 16 },
          align: 8 as const,
          nullable: false,
        },
      ],
      returns: [],
    },
    memory: { ...x64Memcpy.contract.memory, disjoint_pairs: [] },
  };
  const rStructWs = verifyWriteSafety({
    isa: "x86_64",
    bytes: [...shadowMain, ...x64Memcpy.bytes],
    allowedHostSlots: ["host_exit"],
    placedRanges: [{ rangeStart: 0x19, rangeEnd: 0x19 + x64Memcpy.bytes.length, entryOffset: 0x19, stackBytes: 0, preserves: structPtrContract.abi.preserves }],
    placedContracts: new Map([[0x19, structPtrContract]]),
  });
  assert.equal(rStructWs.ok, false, "Finding #2: struct_ptr/arena_v1 descriptor must be rejected in verifyWriteSafety");
  if (!rStructWs.ok) assert.equal(rStructWs.code, "core-unproved-contract-call");

  // Finding (3) [HIGH]: Signed return with `min < 0` is NOT range-checked by catalog/verify.ts,
  // so verifyWriteSafety MUST treat it as unbounded (VAL_TOP) and refuse indexing scratch with it!
  const signedRetContract = {
    ...x64Memcpy.contract,
    abi: {
      ...x64Memcpy.contract.abi,
      params: [],
      returns: [{ reg: "rax", name: "res", kind: "int" as const, width: 64 as const, signed: true, min: -1, max: 10 }],
    },
    memory: { ...x64Memcpy.contract.memory, disjoint_pairs: [] },
  };
  // Caller calls signedRetContract, then stores to [rbx + rax] without bounds-checking rax!
  const useSignedRet: number[] = [
    0x53, // 00: push rbx
    0x48, 0x8b, 0x5f, 0x28, // 01: mov rbx, [rdi+40] (scratch)
    ...x64Call(0x05, 0x17), // 05: call placed (0x17)
    0xc6, 0x04, 0x03, 0x41, // 0a: mov byte [rbx + rax], 0x41 (UNBOUNDED if rax is VAL_TOP!)
    0x5b, // 0e: pop rbx
    0x31, 0xff, // 0f: xor edi, edi
    ...x64Call(0x11, slotOffset(0)), // 11..15
    0x90, // 16: pad to 0x17
  ];
  assert.equal(useSignedRet.length, 0x17);
  const rSignedRet = verifyWriteSafety({
    isa: "x86_64",
    bytes: [...useSignedRet, 0xb8, 0x00, 0x00, 0x10, 0x00, 0xc3], // mov eax, 0x100000; ret
    allowedHostSlots: ["host_exit"],
    placedRanges: [{ rangeStart: 0x17, rangeEnd: 0x1d, entryOffset: 0x17, stackBytes: 0, preserves: signedRetContract.abi.preserves }],
    placedContracts: new Map([[0x17, signedRetContract]]),
  });
  assert.equal(rSignedRet.ok, false, "Finding #3: signed return with min < 0 must NOT be trusted as bounded [min, max]");
  if (!rSignedRet.ok) assert.equal(rSignedRet.code, "core-unproved-store");

  // Finding (4) [HIGH]: Integer args must enforce catalog exact MAX_TRACKED (0xffffffff) AND width cap!
  // (4a) `max: "profile.max_tracked"` must reject `1 << 32 = 0x1_0000_0000` (> 0xffffffff)!
  const trackedIntContract = {
    ...x64Memcpy.contract,
    abi: {
      ...x64Memcpy.contract.abi,
      params: [{ reg: "rdi", name: "n", kind: "int" as const, width: 64 as const, signed: false, min: 0, max: "profile.max_tracked" as const }],
      returns: [],
    },
    memory: { ...x64Memcpy.contract.memory, disjoint_pairs: [] },
  };
  const pass2Pow32: number[] = [
    0xbf, 0x01, 0x00, 0x00, 0x00, // 00: mov edi, 1
    0x48, 0xc1, 0xe7, 0x20, // 05: shl rdi, 32 -> 0x1_0000_0000 (> 0xffffffff!)
    ...x64Call(0x09, 0x15), // 09: call placed (0x15)
    0x31, 0xff, // 0e: xor edi, edi
    ...x64Call(0x10, slotOffset(0)), // 10..14 (len 0x15)
  ];
  assert.equal(pass2Pow32.length, 0x15);
  const rOverTracked = verifyWriteSafety({
    isa: "x86_64",
    bytes: [...pass2Pow32, 0xc3],
    allowedHostSlots: ["host_exit"],
    placedRanges: [{ rangeStart: 0x15, rangeEnd: 0x16, entryOffset: 0x15, stackBytes: 0, preserves: trackedIntContract.abi.preserves }],
    placedContracts: new Map([[0x15, trackedIntContract]]),
  });
  assert.equal(rOverTracked.ok, false, "Finding #4a: 0x1_0000_0000 must fail profile.max_tracked (0xffffffff) cap");
  if (!rOverTracked.ok) assert.equal(rOverTracked.code, "core-unproved-contract-call");

  // (4b) `width: 8, signed: false, max: "profile.max_tracked"` must reject `300` (> 255)!
  const u8IntContract = {
    ...trackedIntContract,
    abi: {
      ...trackedIntContract.abi,
      params: [{ reg: "rdi", name: "b", kind: "int" as const, width: 8 as const, signed: false, min: 0, max: "profile.max_tracked" as const }],
    },
  };
  const pass300: number[] = [
    0xbf, 0x2c, 0x01, 0x00, 0x00, // 00: mov edi, 300 (> 255!)
    ...x64Call(0x05, 0x11), // 05: call placed (0x11)
    0x31, 0xff, // 0a: xor edi, edi
    ...x64Call(0x0c, slotOffset(0)), // 0c..10 (len 0x11)
  ];
  assert.equal(pass300.length, 0x11);
  const rOverU8 = verifyWriteSafety({
    isa: "x86_64",
    bytes: [...pass300, 0xc3],
    allowedHostSlots: ["host_exit"],
    placedRanges: [{ rangeStart: 0x11, rangeEnd: 0x12, entryOffset: 0x11, stackBytes: 0, preserves: u8IntContract.abi.preserves }],
    placedContracts: new Map([[0x11, u8IntContract]]),
  });
  assert.equal(rOverU8.ok, false, "Finding #4b: 300 must fail width=8 unsigned cap (255)");
  if (!rOverU8.ok) assert.equal(rOverU8.code, "core-unproved-contract-call");

  // Finding (5) [MEDIUM]: Under strictReadSafety, passing an UNINITIALIZED caller stack buffer as a
  // genuinely write-only (`access: "write"`, proved never read) catalog param (`core/memcpy` `rdi`)
  // succeeds, while a `readwrite` param or a `write` param whose slice reads `[rdi]` MUST fail closed!
  const uninitWriteArg: number[] = [
    0x48, 0x8b, 0x77, 0x28, // 00: mov rsi, [rdi+40] (scratch, initialized)
    0x48, 0x83, 0xec, 0x10, // 04: sub rsp, 16 (UNINITIALIZED stack!)
    0x48, 0x89, 0xe7, // 08: mov rdi, rsp (write param = uninit stack!)
    0xba, 0x08, 0x00, 0x00, 0x00, // 0b: mov edx, 8
    ...x64Call(0x10, 0x20), // 10: call core/memcpy (0x20)
    0x48, 0x83, 0xc4, 0x10, // 15: add rsp, 16
    0x31, 0xff, // 19: xor edi, edi
    ...x64Call(0x1b, slotOffset(0)), // 1b..1f (len 0x20)
  ];
  assert.equal(uninitWriteArg.length, 0x20);
  const rUninitWrite = verifyComposedCore({
    isa: "x86_64",
    bytes: [...uninitWriteArg, ...x64Memcpy.bytes],
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
    placements: [{ rangeStart: 0x20, rangeEnd: 0x20 + x64Memcpy.bytes.length, entryOffset: 0x20, contract: x64Memcpy.contract }],
  });
  assert.equal(rUninitWrite.ok, true, rUninitWrite.ok ? "" : `write-only core/memcpy should accept uninit stack dst: ${rUninitWrite.message}`);

  // Negative counterpart for Finding (5): a `write`-declared routine that actually reads `[rdi]`
  // (e.g. `mov rax, [rdi]; mov [rdi], rax; ret`) MUST still fail closed on uninitialized stack under strictReadSafety!
  const readsWriteParamSlice = [
    0x48, 0x8b, 0x07, // mov rax, [rdi]
    0x48, 0x89, 0x07, // mov [rdi], rax
    0xc3, // ret
  ];
  const readsWriteParamSha = createHash("sha256").update(Uint8Array.from(readsWriteParamSlice)).digest("hex");
  const readsWriteParamContract = {
    ...x64Memcpy.contract,
    id: "test/reads_write_param",
    code_sha256: `sha256:${readsWriteParamSha}`,
    code_bytes: readsWriteParamSlice.length,
    abi: {
      ...x64Memcpy.contract.abi,
      stack_bytes: 0,
      params: [
        { reg: "rdi", name: "dst", kind: "ptr" as const, access: "write" as const, regions: ["stack" as const, "scratch" as const], span_bytes: { op: "const" as const, value: 8 }, align: 1 as const, nullable: false },
      ],
      returns: [
        { reg: "rax", name: "v", kind: "int" as const, width: 64 as const, signed: false, min: 0, max: "profile.max_u64" as const },
      ],
    },
    memory: { side_effect_class: "mem_write" as const, writes_only_declared_params: true, disjoint_pairs: [] },
    termination: { kind: "straight_line" as const, max_iterations: null },
  };
  const callReadsWriteParam: number[] = [
    0x48, 0x83, 0xec, 0x10, // 00: sub rsp, 16 (UNINITIALIZED)
    0x48, 0x89, 0xe7, // 04: mov rdi, rsp
    ...x64Call(0x07, 0x17), // 07: call reads_write_param (0x17)
    0x48, 0x83, 0xc4, 0x10, // 0c: add rsp, 16
    0x31, 0xff, // 10: xor edi, edi
    ...x64Call(0x12, slotOffset(0)), // 12..16 (len 0x17)
  ];
  assert.equal(callReadsWriteParam.length, 0x17);
  const rDishonestWrite = verifyComposedCore({
    isa: "x86_64",
    bytes: [...callReadsWriteParam, ...readsWriteParamSlice],
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
    placements: [{ rangeStart: 0x17, rangeEnd: 0x17 + readsWriteParamSlice.length, entryOffset: 0x17, contract: readsWriteParamContract }],
  });
  assert.equal(rDishonestWrite.ok, false, "Finding #5: write-access slice that reads [rdi] must still fail closed on uninit stack");
  if (!rDishonestWrite.ok) assert.equal(rDishonestWrite.code, "core-unproved-contract-call");

  // Finding (6) [MEDIUM]: Under strictReadSafety, a placed catalog routine reading an UNINITIALIZED
  // local stack slot (`sub rsp, 16; mov rax, [rsp]; add rsp, 16; ret`) MUST fail closed!
  const uninitCatSlice = [
    0x48, 0x83, 0xec, 0x10, // sub rsp, 16
    0x48, 0x8b, 0x04, 0x24, // mov rax, [rsp]  <-- UNINITIALIZED catalog-local stack read!
    0x48, 0x83, 0xc4, 0x10, // add rsp, 16
    0xc3, // ret
  ];
  const uninitCatSha = createHash("sha256").update(Uint8Array.from(uninitCatSlice)).digest("hex");
  const uninitCatContract = {
    ...x64Memcpy.contract,
    id: "test/uninit_local_stack",
    code_sha256: `sha256:${uninitCatSha}`,
    code_bytes: uninitCatSlice.length,
    abi: {
      ...x64Memcpy.contract.abi,
      params: [],
      returns: [{ reg: "rax", name: "v", kind: "int" as const, width: 64 as const, signed: false, min: 0, max: "profile.max_u64" as const }],
      stack_bytes: 16,
    },
    memory: { side_effect_class: "pure" as const, writes_only_declared_params: true, disjoint_pairs: [] },
    termination: { kind: "straight_line" as const, max_iterations: null },
  };
  const callUninitCat: number[] = [
    ...x64Call(0, 12), // 00: call placed (0x0c)
    0x31, 0xff, // 05: xor edi, edi
    ...x64Call(7, slotOffset(0)), // 07..0b (len 12)
  ];
  assert.equal(callUninitCat.length, 12);
  const rUninitCatStrict = verifyComposedCore({
    isa: "x86_64",
    bytes: [...callUninitCat, ...uninitCatSlice],
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
    placements: [{ rangeStart: 12, rangeEnd: 12 + uninitCatSlice.length, entryOffset: 12, contract: uninitCatContract }],
  });
  assert.equal(rUninitCatStrict.ok, false, "Finding #6: catalog-local uninitialized stack read must fail closed under strictReadSafety");
  if (!rUninitCatStrict.ok) assert.equal(rUninitCatStrict.code, "composed-uninitialized-catalog-stack-read");

  // Positive counterpart for Finding #6: initializing [rsp] before reading it passes strictReadSafety!
  const initCatSlice = [
    0x48, 0x83, 0xec, 0x10, // sub rsp, 16
    0x48, 0xc7, 0x04, 0x24, 0x2a, 0x00, 0x00, 0x00, // mov qword [rsp], 42
    0x48, 0x8b, 0x04, 0x24, // mov rax, [rsp] (INITIALIZED!)
    0x48, 0x83, 0xc4, 0x10, // add rsp, 16
    0xc3, // ret
  ];
  const initCatSha = createHash("sha256").update(Uint8Array.from(initCatSlice)).digest("hex");
  const initCatContract = {
    ...uninitCatContract,
    id: "test/init_local_stack",
    code_sha256: `sha256:${initCatSha}`,
    code_bytes: initCatSlice.length,
  };
  const rInitCatStrict = verifyComposedCore({
    isa: "x86_64",
    bytes: [...callUninitCat, ...initCatSlice],
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
    placements: [{ rangeStart: 12, rangeEnd: 12 + initCatSlice.length, entryOffset: 12, contract: initCatContract }],
  });
  assert.equal(rInitCatStrict.ok, true, rInitCatStrict.ok ? "" : `initialized catalog-local stack read should pass: ${rInitCatStrict.message}`);

  // Regression (PR #1105 discussion_r5071123242):
  // Placed catalog routine using `push rbx; ...; pop rbx; ret` (e.g. `geom/grid_traverse@0.0.0`)
  // MUST pass strict composed verification (`pop` reads pre-increment RSP, not post-increment RSP)!
  const popEpilogueSlice = [
    0x53, // push rbx
    0x48, 0x31, 0xc0, // xor rax, rax
    0x5b, // pop rbx
    0xc3, // ret
  ];
  const popEpilogueSha = createHash("sha256").update(Uint8Array.from(popEpilogueSlice)).digest("hex");
  const popEpilogueContract = {
    ...uninitCatContract,
    id: "test/pop_epilogue",
    code_sha256: `sha256:${popEpilogueSha}`,
    code_bytes: popEpilogueSlice.length,
    abi: { ...uninitCatContract.abi, stack_bytes: 8 },
  };
  const rPopEpilogue = verifyComposedCore({
    isa: "x86_64",
    bytes: [...callUninitCat, ...popEpilogueSlice],
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
    placements: [{ rangeStart: 12, rangeEnd: 12 + popEpilogueSlice.length, entryOffset: 12, contract: popEpilogueContract }],
  });
  assert.equal(rPopEpilogue.ok, true, rPopEpilogue.ok ? "" : `pop epilogue under strict composed verify should pass: ${rPopEpilogue.message}`);

  // Regression (PR #1105 discussion_r5071123249):
  // `lea rdi, [rsp]` computes the address of an uninitialized stack buffer WITHOUT dereferencing memory;
  // strictReadSafety MUST allow `lea` before initialization (while still rejecting actual reads before init)!
  const leaBeforeInit: number[] = [
    0x48, 0x83, 0xec, 0x10, // sub rsp, 16 (uninitialized!)
    0x48, 0x8d, 0x3c, 0x24, // lea rdi, [rsp] (address calculation only, NOT a load!)
    0x48, 0xc7, 0x07, 0x2a, 0x00, 0x00, 0x00, // mov qword [rdi], 42 (initializes [rsp..rsp+8))
    0x48, 0x8b, 0x07, // mov rax, [rdi] (now initialized!)
    0x48, 0x83, 0xc4, 0x10, // add rsp, 16
    0x31, 0xff, // xor edi, edi
    ...x64Call(24, slotOffset(0)),
  ];
  const rLeaOk = verifyWriteSafety({
    isa: "x86_64",
    bytes: leaBeforeInit,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
  });
  assert.equal(rLeaOk.ok, true, rLeaOk.ok ? "" : `lea of uninitialized stack buffer before init should pass: ${rLeaOk.message}`);

  // Regression (PR #1105 @c837269 Finding #1 [HIGH]):
  // A directly supplied contract with `allowed_entry_offsets: []` (missing offset 0) MUST be
  // refused by both `verifyComposedCore` and `verifyContractBytes` (never skipping memory/return checks).
  const unsafeSlice = [0xc6, 0x00, 0x41, 0xc3]; // mov byte [rax], 'A'; ret (unproved store!)
  const unsafeSha = createHash("sha256").update(Uint8Array.from(unsafeSlice)).digest("hex");
  const emptyEntryContract = {
    ...uninitCatContract,
    id: "test/empty_entry_offsets",
    code_sha256: `sha256:${unsafeSha}`,
    code_bytes: unsafeSlice.length,
    allowed_entry_offsets: [] as number[],
    abi: { ...uninitCatContract.abi, stack_bytes: 0 },
  };
  const rEmptyEntry = verifyComposedCore({
    isa: "x86_64",
    bytes: [...callUninitCat, ...unsafeSlice],
    allowedHostSlots: ["host_exit"],
    placements: [{ rangeStart: 12, rangeEnd: 12 + unsafeSlice.length, entryOffset: 12, contract: emptyEntryContract }],
  });
  assert.equal(rEmptyEntry.ok, false, "Finding #1: contract missing offset 0 in allowed_entry_offsets must fail closed");
  if (!rEmptyEntry.ok) assert.equal(rEmptyEntry.code, "composed-unsupported-contract");

  // Also: an unreachable non-NOP instruction after `ret` with no reached state must fail closed, not be skipped!
  const deadTailSlice = [0x31, 0xc0, 0xc3, 0xc6, 0x00, 0x41, 0xc3]; // xor eax, eax; ret; <unreached> mov byte [rax], 'A'; ret
  const deadTailSha = createHash("sha256").update(Uint8Array.from(deadTailSlice)).digest("hex");
  const deadTailContract = {
    ...emptyEntryContract,
    id: "test/dead_tail",
    code_sha256: `sha256:${deadTailSha}`,
    code_bytes: deadTailSlice.length,
    allowed_entry_offsets: [0],
  };
  const rDeadTail = verifyComposedCore({
    isa: "x86_64",
    bytes: [...callUninitCat, ...deadTailSlice],
    allowedHostSlots: ["host_exit"],
    placements: [{ rangeStart: 12, rangeEnd: 12 + deadTailSlice.length, entryOffset: 12, contract: deadTailContract }],
  });
  assert.equal(rDeadTail.ok, false, "Finding #1: unreachable non-NOP instruction in placed routine must fail closed");
  if (!rDeadTail.ok) assert.equal(rDeadTail.code, "unreachable-instruction");

  // Regression (PR #1105 @c837269 Finding #2 [HIGH]):
  // A `profile.max_u64` return with positive `min: 0xffffffff` has NO upper-bound proof above MAX_TRACKED;
  // it must NOT clamp to a false constant [0xffffffff, 0xffffffff] enabling out-of-frame indexed stores!
  const widePosMinRetContract = {
    ...x64Memcpy.contract,
    abi: {
      ...x64Memcpy.contract.abi,
      params: [],
      returns: [{ reg: "rax", name: "big", kind: "int" as const, width: 64 as const, signed: false, min: 0xffffffff, max: "profile.max_u64" as const }],
    },
    memory: { ...x64Memcpy.contract.memory, disjoint_pairs: [] },
  };
  // Caller calls widePosMinRetContract, subtracts 0xffffffff from rax (if rax were falsely const 0xffffffff,
  // rax would become const 0!), then writes [rbx + rax]! Must fail closed (`core-unproved-store`)!
  const useWidePosMin: number[] = [
    0x53, // 00: push rbx
    0x48, 0x8b, 0x5f, 0x28, // 01: mov rbx, [rdi+40] (scratch)
    ...x64Call(0x05, 0x20), // 05: call placed (0x20)
    0x48, 0xb9, 0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, // 0a: movabs rcx, 0xffffffff
    0x48, 0x29, 0xc8, // 14: sub rax, rcx
    0xc6, 0x04, 0x03, 0x41, // 17: mov byte [rbx + rax], 0x41 (OOB if rax was > 0xffffffff!)
    0x5b, // 1b: pop rbx
    0x31, 0xff, // 1c: xor edi, edi
    ...x64Call(0x1e, slotOffset(0)), // 1e..22 -> adjust call target to 0x23!
  ];
  const wideOff = useWidePosMin.length;
  const patchedWideMain: number[] = [
    ...useWidePosMin.slice(0, 0x05),
    ...x64Call(0x05, wideOff),
    ...useWidePosMin.slice(0x0a),
  ];
  const rWidePosMin = verifyWriteSafety({
    isa: "x86_64",
    bytes: [...patchedWideMain, 0xc3],
    allowedHostSlots: ["host_exit"],
    placedRanges: [{ rangeStart: wideOff, rangeEnd: wideOff + 1, entryOffset: wideOff, stackBytes: 0, preserves: widePosMinRetContract.abi.preserves }],
    placedContracts: new Map([[wideOff, widePosMinRetContract]]),
  });
  assert.equal(rWidePosMin.ok, false, "Finding #2: max=profile.max_u64 with min=0xffffffff must stay unbounded, not false constant");
  if (!rWidePosMin.ok) assert.equal(rWidePosMin.code, "core-unproved-store");

  // Regression (PR #1105 @c837269 Finding #3 [MEDIUM]):
  // AArch64 `ldr w2, [x19, w1, sxtw #2]` (`0xb861da62`) with negative 32-bit index `w1 = 0xffffffff` (-1)
  // accesses `scratch - 4` (out of bounds!) and MUST fail closed under strictReadSafety!
  // Also `ldr w2, [x19, w1, uxtw #2]` (`0xb8615a62`) with `w1 = -1` (0xffffffff) accesses `scratch + 16 GiB - 4`
  // and MUST fail closed, while `w1 = 4` with `sxtw #2` (`scratch + 16`) MUST pass!
  const armSxtwNeg: number[] = [
    0x13, 0x14, 0x40, 0xf9, // ldr x19, [x0, #40] (scratch)
    0x01, 0x00, 0x80, 0x12, // movn w1, #0 (w1 = 0xffffffff = -1 in 32-bit signed!)
    0x62, 0xda, 0x61, 0xb8, // ldr w2, [x19, w1, sxtw #2] -> scratch - 4 (OOB!)
    0x00, 0x00, 0x80, 0xd2, // movz x0, #0
    ...armBl(16, slotOffset(0)),
  ];
  const rArmSxtwNeg = verifyWriteSafety({
    isa: "aarch64",
    bytes: armSxtwNeg,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
  });
  assert.equal(rArmSxtwNeg.ok, false, "Finding #3: AArch64 SXTW load with w1=0xffffffff (-1) must fail strictReadSafety");
  if (!rArmSxtwNeg.ok) assert.equal(rArmSxtwNeg.code, "core-unproved-read");

  const armUxtwNeg: number[] = [
    0x13, 0x14, 0x40, 0xf9, // ldr x19, [x0, #40] (scratch)
    0x01, 0x00, 0x80, 0x12, // movn w1, #0 (w1 = 0xffffffff)
    0x62, 0x5a, 0x61, 0xb8, // ldr w2, [x19, w1, uxtw #2] -> scratch + 0x3fffffffc (OOB!)
    0x00, 0x00, 0x80, 0xd2, // movz x0, #0
    ...armBl(16, slotOffset(0)),
  ];
  const rArmUxtwNeg = verifyWriteSafety({
    isa: "aarch64",
    bytes: armUxtwNeg,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
  });
  assert.equal(rArmUxtwNeg.ok, false, "Finding #3: AArch64 UXTW load with w1=0xffffffff must fail strictReadSafety");
  if (!rArmUxtwNeg.ok) assert.equal(rArmUxtwNeg.code, "core-unproved-read");

  const armSxtwPos: number[] = [
    0x13, 0x14, 0x40, 0xf9, // ldr x19, [x0, #40] (scratch)
    0x81, 0x00, 0x80, 0x52, // movz w1, #4
    0x62, 0xda, 0x61, 0xb8, // ldr w2, [x19, w1, sxtw #2] -> scratch + 16 (IN BOUNDS!)
    0x00, 0x00, 0x80, 0xd2, // movz x0, #0
    ...armBl(16, slotOffset(0)),
  ];
  const rArmSxtwPos = verifyWriteSafety({
    isa: "aarch64",
    bytes: armSxtwPos,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
  });
  assert.equal(rArmSxtwPos.ok, true, rArmSxtwPos.ok ? "" : `valid SXTW w1=4 should pass: ${rArmSxtwPos.message}`);

  // Regression (PR #1105 @7f377fc Finding #1 [HIGH]):
  // `test al, ah` compares DISTINCT high/low 8-bit sub-registers (`al=1, ah=0 => al&ah == 0`, so `jnz`
  // does NOT jump at runtime!). Modeling `test al, ah` as `testSelf(al)` wrongly pruned the fall-through
  // unsafe store `mov byte [rsi], 1` and skipped checking it! Must fail closed in both catalog & composed verify!
  const testAlAhSlice = [
    0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1 (al = 1, ah = 0)
    0x84, 0xe0, // test al, ah (0x01 & 0x00 == 0 -> ZF=1, so jnz falls through!)
    0x75, 0x03, // jnz +3 (skip store -> NOT taken at runtime!)
    0xc6, 0x06, 0x01, // mov byte [rsi], 1 (UNPROVED STORE on rsi!)
    0x31, 0xc0, // xor eax, eax
    0xc3, // ret
  ];
  const testAlAhSha = createHash("sha256").update(Uint8Array.from(testAlAhSlice)).digest("hex");
  const testAlAhContract = {
    ...emptyEntryContract,
    id: "test/al_ah_pruned_store",
    code_sha256: `sha256:${testAlAhSha}`,
    code_bytes: testAlAhSlice.length,
    allowed_entry_offsets: [0],
  };
  const rTestAlAh = verifyComposedCore({
    isa: "x86_64",
    bytes: [...callUninitCat, ...testAlAhSlice],
    allowedHostSlots: ["host_exit"],
    placements: [{ rangeStart: 12, rangeEnd: 12 + testAlAhSlice.length, entryOffset: 12, contract: testAlAhContract }],
  });
  assert.equal(rTestAlAh.ok, false, "Finding #1: test al, ah must NOT alias to testSelf or skip unsafe fall-through store");

  // Regression (PR #1105 @7f377fc Finding #2 [HIGH]):
  // AArch64 `x1 = 2^53 + 1` (`movz x1, #0x20, lsl #48; add x1, x1, #1`) rounds in IEEE-754 double to 2^53
  // whose low 32 bits are 0 instead of 1! `str xzr, [sp, w1, uxtw #3]` writes `[sp + 8]` (the saved `x30` LR slot!),
  // NOT `[sp + 0]`. `extendArm64MemIndex` & `addAbsVals` MUST refuse narrowing non-safe integers!
  const arm2Pow53Uxtw: number[] = [
    0xff, 0x43, 0x00, 0xd1, // sub sp, sp, #16
    0xfe, 0x07, 0x00, 0xf9, // str x30, [sp, #8] (saved LR at [sp+8..sp+16))
    0x01, 0x04, 0xe0, 0xd2, // movz x1, #0x20, lsl #48 (x1 = 2^53)
    0x21, 0x04, 0x00, 0x91, // add x1, x1, #1          (x1 = 2^53 + 1 -> w1 = 1!)
    0xff, 0x5b, 0x21, 0xf8, // str xzr, [sp, w1, uxtw #3] -> overwrites saved LR at [sp+8]!
    0xfe, 0x07, 0x40, 0xf9, // ldr x30, [sp, #8]
    0xff, 0x43, 0x00, 0x91, // add sp, sp, #16
    0xc0, 0x03, 0x5f, 0xd6, // ret
  ];
  const rArm2Pow53Uxtw = verifyWriteSafety({
    isa: "aarch64",
    bytes: arm2Pow53Uxtw,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(rArm2Pow53Uxtw.ok, false, "Finding #2: AArch64 UXTW with 2^53+1 must NOT narrow to false constant 0 and overwrite saved LR");

  const arm2Pow53Sxtw: number[] = [
    ...arm2Pow53Uxtw.slice(0, 16),
    0xff, 0xdb, 0x21, 0xf8, // str xzr, [sp, w1, sxtw #3] -> overwrites saved LR at [sp+8]!
    ...arm2Pow53Uxtw.slice(20),
  ];
  const rArm2Pow53Sxtw = verifyWriteSafety({
    isa: "aarch64",
    bytes: arm2Pow53Sxtw,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(rArm2Pow53Sxtw.ok, false, "Finding #2: AArch64 SXTW with 2^53+1 must NOT narrow to false constant 0 and overwrite saved LR");
});

test("verifyComposedCore and verifyWriteSafety reject directly supplied contracts with RSP/SP stack-register parameters or schema violations", () => {
  const x64Memcpy = loadCatalogFixture("core/memcpy@0.0.0");
  const armMemcpy = loadCatalogFixture("core-arm64/memcpy@0.0.0");

  // 1. x86-64: writable `rsp` parameter in a directly supplied placement contract.
  //    Caller allocates 16 B on its stack so pre-CALL RSP points into caller's frame, while
  //    post-CALL RSP inside the callee points at the pushed return address!
  const overwriteRetSlice = [
    0x48, 0x89, 0xe0,                               // mov rax, rsp (copies post-CALL RSP!)
    0x48, 0xc7, 0x00, 0x00, 0x00, 0x00, 0x00,       // mov qword [rax], 0 (overwrites return address!)
    0xc3,                                           // ret
  ];
  const overwriteRetSha = createHash("sha256").update(Uint8Array.from(overwriteRetSlice)).digest("hex");
  const rspParamContract: RoutineContract = {
    ...x64Memcpy.contract,
    id: "test/rsp_param_overwrite",
    code_sha256: `sha256:${overwriteRetSha}`,
    code_bytes: overwriteRetSlice.length,
    abi: {
      ...x64Memcpy.contract.abi,
      params: [
        {
          reg: "rsp",
          name: "stk",
          kind: "ptr",
          access: "write",
          regions: ["buf"],
          span_bytes: { op: "const", value: 8 },
          align: 1,
          nullable: false,
        },
      ],
      returns: [],
      clobbers: ["rax", "rflags"],
      stack_bytes: 0,
    },
    memory: { side_effect_class: "mem_write", writes_only_declared_params: true, disjoint_pairs: [] },
    termination: { kind: "straight_line", max_iterations: null },
  };
  const callerCore: number[] = [
    0x48, 0x83, 0xec, 0x10,       // 00: sub rsp, 16
    0xb8, 0x41, 0x41, 0x41, 0x41, // 04: mov eax, 0x41414141
    ...x64Call(0x09, 0x19),       // 09: call placed (0x19)
    0x48, 0x83, 0xc4, 0x10,       // 0e: add rsp, 16
    0x31, 0xff,                   // 12: xor edi, edi
    ...x64Call(0x14, slotOffset(0)), // 14..18 (len 0x19)
  ];
  assert.equal(callerCore.length, 0x19);

  const rRspComp = verifyComposedCore({
    isa: "x86_64",
    bytes: [...callerCore, ...overwriteRetSlice],
    allowedHostSlots: ["host_exit"],
    placements: [
      {
        rangeStart: 0x19,
        rangeEnd: 0x19 + overwriteRetSlice.length,
        entryOffset: 0x19,
        contract: rspParamContract,
      },
    ],
  });
  assert.equal(rRspComp.ok, false, "verifyComposedCore must reject RSP parameter in directly supplied contract");
  if (!rRspComp.ok) assert.equal(rRspComp.code, "composed-unsupported-contract");

  const rRspWs = verifyWriteSafety({
    isa: "x86_64",
    bytes: [...callerCore, ...overwriteRetSlice],
    allowedHostSlots: ["host_exit"],
    placedRanges: [
      {
        rangeStart: 0x19,
        rangeEnd: 0x19 + overwriteRetSlice.length,
        entryOffset: 0x19,
        stackBytes: 0,
        preserves: rspParamContract.abi.preserves,
      },
    ],
    placedContracts: new Map([[0x19, rspParamContract]]),
  });
  assert.equal(rRspWs.ok, false, "verifyWriteSafety must reject RSP parameter in placedContracts");
  if (!rRspWs.ok) assert.equal(rRspWs.code, "core-unproved-contract-call");

  // 2. AArch64: `sp` parameter in a directly supplied placement contract must also be rejected.
  const armStoreSpSlice = [
    0xe0, 0x03, 0x00, 0xf9, // str x0, [sp]
    0xc0, 0x03, 0x5f, 0xd6, // ret
  ];
  const armStoreSpSha = createHash("sha256").update(Uint8Array.from(armStoreSpSlice)).digest("hex");
  const armSpParamContract: RoutineContract = {
    ...armMemcpy.contract,
    id: "test/sp_param_arm64",
    code_sha256: `sha256:${armStoreSpSha}`,
    code_bytes: armStoreSpSlice.length,
    abi: {
      ...armMemcpy.contract.abi,
      params: [
        {
          reg: "sp",
          name: "stk",
          kind: "ptr",
          access: "write",
          regions: ["buf"],
          span_bytes: { op: "const", value: 8 },
          align: 8,
          nullable: false,
        },
      ],
      returns: [],
      clobbers: ["nzcv"],
      stack_bytes: 0,
    },
    memory: { side_effect_class: "mem_write", writes_only_declared_params: true, disjoint_pairs: [] },
    termination: { kind: "straight_line", max_iterations: null },
  };
  const armCallerCore: number[] = [
    0xff, 0x43, 0x00, 0xd1, // 00: sub sp, sp, #16
    0x00, 0x00, 0x80, 0xd2, // 04: mov x0, #0
    0x04, 0x00, 0x00, 0x94, // 08: bl +0x10 -> 0x18 (placed)
    0xff, 0x43, 0x00, 0x91, // 0c: add sp, sp, #16
    0x00, 0x00, 0x80, 0xd2, // 10: mov x0, #0
    0xf7, 0xff, 0xff, 0x97, // 14: bl -0x24 -> -0x10 (host_exit)
  ];
  assert.equal(armCallerCore.length, 0x18);
  const rArmSpComp = verifyComposedCore({
    isa: "aarch64",
    bytes: [...armCallerCore, ...armStoreSpSlice],
    allowedHostSlots: ["host_exit"],
    placements: [
      {
        rangeStart: 0x18,
        rangeEnd: 0x18 + armStoreSpSlice.length,
        entryOffset: 0x18,
        contract: armSpParamContract,
      },
    ],
  });
  assert.equal(rArmSpComp.ok, false, "verifyComposedCore must reject SP parameter on AArch64");
  if (!rArmSpComp.ok) assert.equal(rArmSpComp.code, "composed-unsupported-contract");

  // 3. Directly supplied contract with another schema violation (e.g. return reg = rsp) must fail schema validation.
  const rspRetSlice = [0xc3]; // ret
  const rspRetSha = createHash("sha256").update(Uint8Array.from(rspRetSlice)).digest("hex");
  const rspRetContract: RoutineContract = {
    ...x64Memcpy.contract,
    id: "test/rsp_return_invalid",
    code_sha256: `sha256:${rspRetSha}`,
    code_bytes: rspRetSlice.length,
    abi: {
      ...x64Memcpy.contract.abi,
      params: [],
      returns: [{ reg: "rsp", name: "out", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" }],
      clobbers: [],
      stack_bytes: 0,
    },
    memory: { side_effect_class: "pure", writes_only_declared_params: true, disjoint_pairs: [] },
    termination: { kind: "straight_line", max_iterations: null },
  };
  const rRspRetComp = verifyComposedCore({
    isa: "x86_64",
    bytes: [...callerCore, ...rspRetSlice],
    allowedHostSlots: ["host_exit"],
    placements: [
      {
        rangeStart: 0x19,
        rangeEnd: 0x19 + rspRetSlice.length,
        entryOffset: 0x19,
        contract: rspRetContract,
      },
    ],
  });
  assert.equal(rRspRetComp.ok, false, "verifyComposedCore must reject contracts failing schema validation (rsp return)");
  if (!rRspRetComp.ok) assert.equal(rRspRetComp.code, "composed-unsupported-contract");
});
