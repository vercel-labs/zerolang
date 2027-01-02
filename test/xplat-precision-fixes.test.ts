import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import test from "node:test";

import { parseHexInput } from "../src/verify/parse-hex.ts";
import { certifyJumpTablesSelfContained } from "../src/verify/bounds.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { MODULE_PROFILE } from "../src/verify/isa-profile.ts";
import { parseJson } from "../src/catalog/json.ts";
import {
  isPureScalarStructParam,
  validateContract,
  type RoutineContract,
} from "../src/catalog/schema.ts";
import { readCatalogContract, resolveCatalogRef } from "./harness.ts";
import {
  classifyHostSlotCapability,
  deriveDarwinSeatbeltOptions,
  isReadOnlyHostOpenFlags,
  resolveXplatCapabilityPolicy,
  summarizeHostSlotCapabilities,
} from "../src/xplat/capability-policy.ts";
import { HOST_OPEN_FLAGS, slotOffset } from "../src/xplat/host-abi.ts";
import { packLinuxPortableElf } from "../src/xplat/pack-linux.ts";
import { verifyComposedCore } from "../src/xplat/verify-composed.ts";
import { verifyCore } from "../src/xplat/verify-core.ts";
import { verifyWriteSafety } from "../src/xplat/write-safety.ts";

function le32(v: number): number[] {
  const u = v >>> 0;
  return [u & 0xff, (u >>> 8) & 0xff, (u >>> 16) & 0xff, (u >>> 24) & 0xff];
}

function x64Call(fromOff: number, targetOff: number): number[] {
  return [0xe8, ...le32(targetOff - (fromOff + 5))];
}

function x64JmpRel32(fromOff: number, targetOff: number): number[] {
  return [0xe9, ...le32(targetOff - (fromOff + 5))];
}

function arm64Bl(fromOff: number, targetOff: number): number[] {
  const imm26 = ((targetOff - fromOff) >> 2) & 0x03ff_ffff;
  return le32((0x9400_0000 | imm26) >>> 0);
}

function arm64Adrp(fromOff: number, targetOff: number, rd: number): number[] {
  const CORE_VA = 0x4000;
  const pcPage = Math.floor((CORE_VA + fromOff) / 4096) * 4096;
  const targetPage = Math.floor((CORE_VA + targetOff) / 4096) * 4096;
  const pageDelta = (targetPage - pcPage) / 4096;
  const imm = pageDelta & 0x1fffff;
  const immlo = imm & 0x3;
  const immhi = (imm >>> 2) & 0x7ffff;
  const word = (0x9000_0000 | (immlo << 29) | (immhi << 5) | (rd & 31)) >>> 0;
  return le32(word);
}

function loadCatalogFixture(bundleRel: string): {
  readonly bytes: number[];
  readonly contract: RoutineContract;
} {
  const dir = resolveCatalogRef(bundleRel);
  const rawJson = parseJson(JSON.stringify(readCatalogContract(dir)));
  if (!rawJson.ok) throw new Error(rawJson.message);
  const validated = validateContract(rawJson.value);
  if (!validated.ok) throw new Error("contract invalid");
  const parsed = parseHexInput(readFileSync(join(dir, "code.hex"), "utf8"));
  if (!parsed.ok) throw new Error("hex invalid");
  return { bytes: parsed.bytes, contract: validated.value };
}

test("xplat verify-core and write-safety certify read-only jump tables on x86-64 and AArch64 and fail closed without rodata or bounds", () => {
  // x86-64 4-entry rel32s jump table in .rodata (at CORE_VA + 0x14000).
  // Reads index from HostContext.argc ([rdi + 0]), guards `cmp rax, 3; ja default`, dispatches via table.
  const buildX64JumpTable = (withGuard: boolean): { bytes: number[]; rodata: number[] } => {
    const out: number[] = [];
    out.push(0x48, 0x8b, 0x07); // 00: mov rax, [rdi] (argc)
    let jaPatchPos = -1;
    if (withGuard) {
      out.push(0x48, 0x83, 0xf8, 0x03); // 03: cmp rax, 3
      jaPatchPos = out.length;
      out.push(0x77, 0x00); // 07: ja default (patched)
    }
    // lea rdx, [rip + disp_to_rodata_0]
    const leaEnd = out.length + 7;
    const rodataOffFromCore = 0x14000;
    const disp = rodataOffFromCore - leaEnd;
    out.push(0x48, 0x8d, 0x15, ...le32(disp)); // lea rdx, [rip + disp]
    out.push(0x48, 0x63, 0x04, 0x82); // movsxd rax, dword ptr [rdx + rax*4]
    out.push(0x48, 0x01, 0xd0); // add rax, rdx
    out.push(0xff, 0xe0); // jmp rax

    const armOffsets: number[] = [];
    for (let arm = 0; arm < 4; arm++) {
      armOffsets.push(out.length);
      out.push(0xbf, ...le32(arm)); // mov edi, arm
      out.push(...x64Call(out.length, slotOffset(0))); // call host_exit
    }
    const defaultOff = out.length;
    if (jaPatchPos >= 0) {
      out[jaPatchPos + 1] = defaultOff - (jaPatchPos + 2);
    }
    out.push(0xbf, ...le32(99)); // mov edi, 99
    out.push(...x64Call(out.length, slotOffset(0))); // call host_exit

    // Entries are rel32s relative to tableVa (rodataOffFromCore): targetOff - rodataOffFromCore.
    const rodata: number[] = [];
    for (let i = 0; i < 4; i++) {
      rodata.push(...le32(armOffsets[i]! - rodataOffFromCore));
    }
    return { bytes: out, rodata };
  };

  const goodX64 = buildX64JumpTable(true);
  const rCoreOk = verifyCore({
    isa: "x86_64",
    bytes: goodX64.bytes,
    rodataBytes: goodX64.rodata,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(rCoreOk.ok, true, rCoreOk.ok ? "" : rCoreOk.message);
  if (rCoreOk.ok) {
    assert.ok(rCoreOk.certifiedJumpTargets !== undefined && rCoreOk.certifiedJumpTargets.size === 1);
  }

  const rWsOk = verifyWriteSafety({
    isa: "x86_64",
    bytes: goodX64.bytes,
    rodataBytes: goodX64.rodata,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
  });
  assert.equal(rWsOk.ok, true, rWsOk.ok ? "" : rWsOk.message);

  // End-to-end packer plumbing with certified jump table.
  const packed = packLinuxPortableElf({
    coreBytes: goodX64.bytes,
    rodataBytes: goodX64.rodata,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(packed.ok, true, packed.ok ? "" : packed.message);

  // Negative 1: missing rodataBytes fails closed.
  const rNoRodata = verifyCore({
    isa: "x86_64",
    bytes: goodX64.bytes,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(rNoRodata.ok, false);
  if (!rNoRodata.ok) assert.equal(rNoRodata.code, "core-indirect-branch-forbidden");

  // Negative 2: unguarded index fails closed even with rodataBytes.
  const unguardedX64 = buildX64JumpTable(false);
  const rUnguarded = verifyCore({
    isa: "x86_64",
    bytes: unguardedX64.bytes,
    rodataBytes: unguardedX64.rodata,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(rUnguarded.ok, false);
  if (!rUnguarded.ok) assert.equal(rUnguarded.code, "core-indirect-branch-forbidden");

  // Negative 3: tampered jump-table entry pointing mid-instruction / outside code fails closed.
  const badRodata = goodX64.rodata.slice();
  const badEntry = le32(0x1234 - 0x14000);
  for (let i = 0; i < 4; i++) badRodata[i] = badEntry[i]!;
  const rBadTarget = verifyCore({
    isa: "x86_64",
    bytes: goodX64.bytes,
    rodataBytes: badRodata,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(rBadTarget.ok, false);
  if (!rBadTarget.ok) assert.equal(rBadTarget.code, "core-indirect-branch-forbidden");

  // Negative 4: indirect call stays refused even with rodataBytes.
  const rIndCall = verifyCore({
    isa: "x86_64",
    bytes: [0x31, 0xc0, 0xff, 0xd0, 0xc3], // xor eax, eax; call rax; ret
    rodataBytes: goodX64.rodata,
    allowedHostSlots: [],
  });
  assert.equal(rIndCall.ok, false);
  if (!rIndCall.ok) assert.equal(rIndCall.code, "core-indirect-branch-forbidden");

  // AArch64 4-entry rel32s jump table in .rodata (at CORE_VA + 0x14000).
  const rodataOffArm = 0x14000;
  const arm: number[] = [];
  arm.push(...le32(0xf940_0001)); // 00: ldr x1, [x0] (argc)
  arm.push(...le32(0xf100_0c3f)); // 04: cmp x1, #3
  const bhiPos = arm.length;
  arm.push(...le32(0x5400_0008)); // 08: b.hi default (patched)
  arm.push(...arm64Adrp(arm.length, rodataOffArm, 2)); // 0c: adrp x2, rodata_page
  arm.push(...le32(0xb8a1_7843)); // 10: ldrsw x3, [x2, x1, lsl #2]
  arm.push(...le32(0x8b03_0043)); // 14: add x3, x2, x3
  arm.push(...le32(0xd61f_0060)); // 18: br x3
  const armTargets: number[] = [];
  for (let i = 0; i < 4; i++) {
    armTargets.push(arm.length);
    arm.push(...le32((0xd280_0000 | (i << 5)) >>> 0)); // mov x0, #i
    arm.push(...arm64Bl(arm.length, slotOffset(0))); // bl host_exit
  }
  const armDefaultOff = arm.length;
  const bhiWord = (0x5400_0008 | ((((armDefaultOff - bhiPos) >> 2) & 0x7ffff) << 5)) >>> 0;
  const bhiBytes = le32(bhiWord);
  for (let i = 0; i < 4; i++) arm[bhiPos + i] = bhiBytes[i]!;
  arm.push(...le32(0xd280_0c60)); // mov x0, #99
  arm.push(...arm64Bl(arm.length, slotOffset(0))); // bl host_exit

  const armRodata: number[] = [];
  for (let i = 0; i < 4; i++) armRodata.push(...le32(armTargets[i]! - rodataOffArm));

  const rArmJt = verifyWriteSafety({
    isa: "aarch64",
    bytes: arm,
    rodataBytes: armRodata,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
  });
  assert.equal(rArmJt.ok, true, rArmJt.ok ? "" : rArmJt.message);

  // Native ELF callers omitting `opts` still admit unreachable NOP alignment padding in `certifyJumpTablesSelfContained`.
  const nopPaddedJt = [
    0x48, 0x83, 0xff, 0x01, // 00: cmp rdi, 1
    0x77, 0x18, // 04: ja default (0x1e)
    0x48, 0x8d, 0x15, ...le32(0x1000 - 0x0d), // 06: lea rdx, [rip + disp] -> VA + 0x1000
    0x48, 0x63, 0x04, 0xba, // 0d: movsxd rax, dword ptr [rdx + rdi*4]
    0x48, 0x01, 0xd0, // 11: add rax, rdx
    0xff, 0xe0, // 14: jmp rax
    0x90, 0x90, // 16: unreachable NOP alignment padding!
    0xb8, 0x01, 0x00, 0x00, 0x00, 0xc3, // 18: arm0: mov eax, 1; ret
    0xb8, 0x02, 0x00, 0x00, 0x00, 0xc3, // 1e: arm1/default: mov eax, 2; ret
  ];
  const decPad = decodeLeaf(nopPaddedJt);
  assert.equal(decPad.ok, true);
  if (decPad.ok) {
    const padCert = certifyJumpTablesSelfContained(
      decPad.insns,
      nopPaddedJt.length,
      MODULE_PROFILE,
      {
        codeVa: 0x4000,
        roRegions: [{ va: 0x5000, bytes: [...le32(0x18 - 0x1000), ...le32(0x1e - 0x1000)] }],
        isPie: true,
      },
    );
    assert.equal(padCert.ok, true, padCert.ok ? "" : padCert.message);
  }
});

test("xplat write-safety reuses shared x86-64 rep string-op bounds for movs/stos/cmps/scas and refuses OOB/RO/saved-slot/DF!=0", () => {
  // Positive 1: `rep movsb` copying 32 bytes from scratch to stack, then reading stack under strictReadSafety.
  const movsbOk: number[] = [
    0x48, 0x8b, 0x77, 0x28, // mov rsi, [rdi + 40] (scratch)
    0x48, 0x83, 0xec, 0x20, // sub rsp, 32
    0x48, 0x89, 0xe7, // mov rdi, rsp (stack[-32..0))
    0xb9, 0x20, 0x00, 0x00, 0x00, // mov ecx, 32
    0xf3, 0xa4, // rep movsb
    0x48, 0x8b, 0x04, 0x24, // mov rax, [rsp] (initialized by rep movsb!)
    0x48, 0x83, 0xc4, 0x20, // add rsp, 32
    0x31, 0xff, // xor edi, edi
  ];
  movsbOk.push(...x64Call(movsbOk.length, slotOffset(0)));
  const rMovsbOk = verifyWriteSafety({
    isa: "x86_64",
    bytes: movsbOk,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
  });
  assert.equal(rMovsbOk.ok, true, rMovsbOk.ok ? "" : rMovsbOk.message);

  // Positive 2: `rep stosq` zeroing 64 bytes (rcx = 8) in scratch, and `rep stosb` initializing 128 stack bytes under strictReadSafety.
  const stosbStack128: number[] = [
    0x48, 0x81, 0xec, ...le32(128), // sub rsp, 128
    0x48, 0x89, 0xe7, // mov rdi, rsp
    0x31, 0xc0, // xor eax, eax
    0xb9, ...le32(128), // mov ecx, 128
    0xf3, 0xaa, // rep stosb (initializes [-128, 0))
    0x48, 0x8b, 0x44, 0x24, 0x60, // mov rax, [rsp + 96] (bytes > 64 initialized!)
    0x48, 0x81, 0xc4, ...le32(128), // add rsp, 128
    0x31, 0xff,
  ];
  stosbStack128.push(...x64Call(stosbStack128.length, slotOffset(0)));
  const rStosb128 = verifyWriteSafety({
    isa: "x86_64",
    bytes: stosbStack128,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
  });
  assert.equal(rStosb128.ok, true, rStosb128.ok ? "" : rStosb128.message);

  const stosqOk: number[] = [
    0x48, 0x8b, 0x7f, 0x28, // mov rdi, [rdi + 40] (scratch)
    0x31, 0xc0, // xor eax, eax
    0xb9, 0x08, 0x00, 0x00, 0x00, // mov ecx, 8
    0xf3, 0x48, 0xab, // rep stosq
    0x31, 0xff,
  ];
  stosqOk.push(...x64Call(stosqOk.length, slotOffset(0)));
  const rStosqOk = verifyWriteSafety({
    isa: "x86_64",
    bytes: stosqOk,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
  });
  assert.equal(rStosqOk.ok, true, rStosqOk.ok ? "" : rStosqOk.message);

  // Positive 3: `repe cmpsb` and `repne scasb` over bounded scratch ranges.
  const cmpsScasOk: number[] = [
    0x48, 0x8b, 0x77, 0x28, // mov rsi, [rdi + 40] (scratch)
    0x48, 0x8d, 0x7e, 0x20, // lea rdi, [rsi + 32]
    0xb9, 0x10, 0x00, 0x00, 0x00, // mov ecx, 16
    0xf3, 0xa6, // repe cmpsb
    0x31, 0xc0, // xor eax, eax
    0xb9, 0x10, 0x00, 0x00, 0x00, // mov ecx, 16
    0xf2, 0xae, // repne scasb
    0x31, 0xff,
  ];
  cmpsScasOk.push(...x64Call(cmpsScasOk.length, slotOffset(0)));
  const rCmpsOk = verifyWriteSafety({
    isa: "x86_64",
    bytes: cmpsScasOk,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
  });
  assert.equal(rCmpsOk.ok, true, rCmpsOk.ok ? "" : rCmpsOk.message);

  // Negative 1: OOB `rep movsb` exceeding 64 KiB scratch.
  const movsbOob: number[] = [
    0x48, 0x8b, 0x77, 0x28, // mov rsi, [rdi + 40]
    0x48, 0x89, 0xf7, // mov rdi, rsi
    0xb9, 0x01, 0x00, 0x01, 0x00, // mov ecx, 65537 (OOB!)
    0xf3, 0xa4, // rep movsb
    0x31, 0xff,
  ];
  movsbOob.push(...x64Call(movsbOob.length, slotOffset(0)));
  const rMovsbOob = verifyWriteSafety({
    isa: "x86_64",
    bytes: movsbOob,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(rMovsbOob.ok, false);
  if (!rMovsbOob.ok) assert.equal(rMovsbOob.code, "core-unproved-store");

  // Negative 2: `rep stosb` into read-only `context`.
  const stosbRo: number[] = [
    0x31, 0xc0, // xor eax, eax
    0xb9, 0x08, 0x00, 0x00, 0x00, // mov ecx, 8
    0xf3, 0xaa, // rep stosb (rdi = context, read-only!)
    0x31, 0xff,
  ];
  stosbRo.push(...x64Call(stosbRo.length, slotOffset(0)));
  const rStosbRo = verifyWriteSafety({
    isa: "x86_64",
    bytes: stosbRo,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(rStosbRo.ok, false);
  if (!rStosbRo.ok) assert.equal(rStosbRo.code, "core-unproved-store");

  // Negative 3: `rep stosb` overlapping saved callee-saved register slot on stack.
  const stosbSaved: number[] = [
    0x53, // push rbx (saved slot [-8, 0))
    0x48, 0x83, 0xec, 0x08, // sub rsp, 8 (frame [-16, 0))
    0x48, 0x89, 0xe7, // mov rdi, rsp
    0x31, 0xc0,
    0xb9, 0x10, 0x00, 0x00, 0x00, // mov ecx, 16 (overwrites [-8, 0) saved rbx!)
    0xf3, 0xaa, // rep stosb
    0x48, 0x83, 0xc4, 0x08,
    0x5b,
    0x31, 0xff,
  ];
  stosbSaved.push(...x64Call(stosbSaved.length, slotOffset(0)));
  const rStosbSaved = verifyWriteSafety({
    isa: "x86_64",
    bytes: stosbSaved,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(rStosbSaved.ok, false);
  if (!rStosbSaved.ok) assert.equal(rStosbSaved.code, "core-unproved-store");

  // Negative 4: `rep movsb` reading uninitialized stack under strictReadSafety.
  const movsbUninit: number[] = [
    0x48, 0x8b, 0x7f, 0x28, // mov rdi, [rdi + 40] (scratch)
    0x48, 0x83, 0xec, 0x10, // sub rsp, 16 (uninit)
    0x48, 0x89, 0xe6, // mov rsi, rsp
    0xb9, 0x08, 0x00, 0x00, 0x00, // mov ecx, 8
    0xf3, 0xa4, // rep movsb
    0x48, 0x83, 0xc4, 0x10,
    0x31, 0xff,
  ];
  movsbUninit.push(...x64Call(movsbUninit.length, slotOffset(0)));
  const rMovsbUninit = verifyWriteSafety({
    isa: "x86_64",
    bytes: movsbUninit,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
  });
  assert.equal(rMovsbUninit.ok, false);
  if (!rMovsbUninit.ok) assert.equal(rMovsbUninit.code, "core-uninitialized-read");

  // Negative 5: `std; rep stosb` refused as `core-df-forbidden`.
  const stdStosb: number[] = [0xfd, 0xf3, 0xaa, 0xc3];
  const rStd = verifyWriteSafety({ isa: "x86_64", bytes: stdStosb, allowedHostSlots: [] });
  assert.equal(rStd.ok, false);
  if (!rStd.ok) assert.equal(rStd.code, "core-df-forbidden");
});

test("xplat admits naturally aligned in-bounds sequential atomics and refuses unaligned, OOB, or disallowed lock forms", () => {
  // Positive x86-64: `lock xadd [scratch], rax`, `lock cmpxchg [scratch+8], rcx`, `pause`.
  const x64AtomicOk: number[] = [
    0x48, 0x8b, 0x77, 0x28, // mov rsi, [rdi + 40] (scratch, 64 KiB aligned)
    0xb8, 0x01, 0x00, 0x00, 0x00, // mov eax, 1
    0xf0, 0x48, 0x0f, 0xc1, 0x06, // lock xadd qword ptr [rsi], rax
    0xb9, 0x02, 0x00, 0x00, 0x00, // mov ecx, 2
    0xf0, 0x48, 0x0f, 0xb1, 0x4e, 0x08, // lock cmpxchg qword ptr [rsi + 8], rcx
    0xf3, 0x90, // pause
    0x31, 0xff,
  ];
  x64AtomicOk.push(...x64Call(x64AtomicOk.length, slotOffset(0)));
  const rX64AtomOk = verifyWriteSafety({
    isa: "x86_64",
    bytes: x64AtomicOk,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
  });
  assert.equal(rX64AtomOk.ok, true, rX64AtomOk.ok ? "" : rX64AtomOk.message);

  // Positive AArch64: baseline ARMv8.0 `ldar`/`stlr`/`dmb ish` on aligned scratch.
  const armAtomicOk: number[] = [
    ...le32(0xf940_1401), // ldr x1, [x0, #40] (scratch)
    ...le32(0xc8df_fc22), // ldar x2, [x1]
    ...le32(0xc89f_fc22), // stlr x2, [x1]
    ...le32(0xd503_3bbf), // dmb ish
    ...le32(0xd280_0000), // mov x0, #0
  ];
  armAtomicOk.push(...arm64Bl(armAtomicOk.length, slotOffset(0)));
  const rArmAtomOk = verifyWriteSafety({
    isa: "aarch64",
    bytes: armAtomicOk,
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
  });
  assert.equal(rArmAtomOk.ok, true, rArmAtomOk.ok ? "" : rArmAtomOk.message);

  // Positive composed: placed routine containing sequential `lock xadd` passes `verifyComposedCore`.
  const atomicSlice = [
    0x48, 0x89, 0xf0, // mov rax, rsi
    0xf0, 0x48, 0x0f, 0xc1, 0x07, // lock xadd qword ptr [rdi], rax
    0xc3, // ret
  ];
  const atomicSha = createHash("sha256").update(Uint8Array.from(atomicSlice)).digest("hex");
  const x64Memcpy = loadCatalogFixture("core/memcpy@0.0.0");
  const atomicContract: RoutineContract = {
    ...x64Memcpy.contract,
    id: "test/atomic_fetch_add_u64",
    isa_profile: "zerolang-func-v2+atomic",
    code_sha256: `sha256:${atomicSha}`,
    code_bytes: atomicSlice.length,
    abi: {
      ...x64Memcpy.contract.abi,
      stack_bytes: 0,
      params: [
        { reg: "rdi", name: "dst", kind: "ptr", access: "readwrite", regions: ["scratch"], span_bytes: { op: "const", value: 8 }, align: 8, nullable: false },
        { reg: "rsi", name: "delta", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
      ],
      returns: [
        { reg: "rax", name: "prev", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
      ],
    },
    memory: { side_effect_class: "mem_write", writes_only_declared_params: true, disjoint_pairs: [] },
    termination: { kind: "straight_line", max_iterations: null },
  };
  const callAtomic: number[] = [
    0x48, 0x8b, 0x7f, 0x28, // 00: mov rdi, [rdi + 40] (scratch)
    0xbe, 0x01, 0x00, 0x00, 0x00, // 04: mov esi, 1
    ...x64Call(9, 21), // 09: call atomic_fetch_add_u64 (21)
    0x31, 0xff, // 0e: xor edi, edi
    ...x64Call(16, slotOffset(0)), // 10..14 (len 21)
  ];
  assert.equal(callAtomic.length, 21);
  const rCompAtomic = verifyComposedCore({
    isa: "x86_64",
    bytes: [...callAtomic, ...atomicSlice],
    allowedHostSlots: ["host_exit"],
    placements: [{ rangeStart: 21, rangeEnd: 21 + atomicSlice.length, entryOffset: 21, contract: atomicContract }],
  });
  assert.equal(rCompAtomic.ok, true, rCompAtomic.ok ? "" : rCompAtomic.message);

  // Negative 1: unaligned x86-64 `lock xadd qword ptr [scratch + 3], rax` fails with `core-unaligned-atomic`.
  const x64Unaligned: number[] = [
    0x48, 0x8b, 0x77, 0x28, // mov rsi, [rdi + 40]
    0xb8, 0x01, 0x00, 0x00, 0x00,
    0xf0, 0x48, 0x0f, 0xc1, 0x46, 0x03, // lock xadd qword ptr [rsi + 3], rax (unaligned!)
    0x31, 0xff,
  ];
  x64Unaligned.push(...x64Call(x64Unaligned.length, slotOffset(0)));
  const rUnaligned = verifyWriteSafety({
    isa: "x86_64",
    bytes: x64Unaligned,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(rUnaligned.ok, false);
  if (!rUnaligned.ok) assert.equal(rUnaligned.code, "core-unaligned-atomic");

  // Negative 2: unaligned AArch64 `ldar x2, [x1]` at `scratch + 2` fails with `core-unaligned-atomic`.
  const armUnaligned: number[] = [
    ...le32(0xf940_1401), // ldr x1, [x0, #40]
    ...le32(0x9100_0821), // add x1, x1, #2 (unaligned!)
    ...le32(0xc8df_fc22), // ldar x2, [x1]
    ...le32(0xd280_0000),
  ];
  armUnaligned.push(...arm64Bl(armUnaligned.length, slotOffset(0)));
  const rArmUnaligned = verifyWriteSafety({
    isa: "aarch64",
    bytes: armUnaligned,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(rArmUnaligned.ok, false);
  if (!rArmUnaligned.ok) assert.equal(rArmUnaligned.code, "core-unaligned-atomic");

  // Negative 3: permanently refused `lock bts` stays refused as `core-atomic-forbidden`.
  const lockBts: number[] = [
    0x48, 0x8b, 0x77, 0x28,
    0x31, 0xc0,
    0xf0, 0x48, 0x0f, 0xab, 0x06, // lock bts qword ptr [rsi], rax
    0x31, 0xff,
  ];
  lockBts.push(...x64Call(lockBts.length, slotOffset(0)));
  const rLockBts = verifyCore({ isa: "x86_64", bytes: lockBts, allowedHostSlots: ["host_exit"] });
  assert.equal(rLockBts.ok, false);
  if (!rLockBts.ok) assert.equal(rLockBts.code, "core-atomic-forbidden");
});

test("xplat admits direct tail calls at depth 0 (acyclic and mutual) while refusing unbalanced depth, clobbered regs, and non-tail cycles", () => {
  // Positive 1: main calls helperA (32B local frame), helperA restores depth===0 and tail-calls helperB (64B local frame).
  // Total worst-case stack MUST be 8 (call helperA) + max(32, 64) = 72 B (no extra 8B push for tail call!).
  const buildTailProg = (unbalancedDepth: boolean, clobberRbx: boolean): number[] => {
    const main: number[] = [];
    main.push(0x48, 0x8b, 0x77, 0x28); // mov rsi, [rdi + 40] (scratch)
    main.push(0x48, 0x8b, 0x07); // mov rax, [rdi] (argc)
    main.push(0x48, 0x85, 0xc0); // test rax, rax
    main.push(0x74, 0x07); // jz call_b (skip 5+2 bytes)
    const callAPos = main.length;
    main.push(0xe8, 0, 0, 0, 0); // call helperA
    main.push(0xeb, 0x05); // jmp done (skip 5 bytes)
    const callBPos = main.length;
    main.push(0xe8, 0, 0, 0, 0); // call helperB (ensures helperB is an internal entry with rsi=scratch)
    main.push(0x31, 0xff);
    main.push(...x64Call(main.length, slotOffset(0)));

    const helperAOff = main.length;
    const helperA: number[] = [];
    helperA.push(0x48, 0x83, 0xec, 0x20); // sub rsp, 32
    if (clobberRbx) {
      helperA.push(0xbb, 0x01, 0x00, 0x00, 0x00); // mov ebx, 1 (clobbered callee-saved!)
    }
    if (!unbalancedDepth) {
      helperA.push(0x48, 0x83, 0xc4, 0x20); // add rsp, 32 (depth === 0)
    }
    const jmpBPos = helperAOff + helperA.length;
    helperA.push(0xe9, 0, 0, 0, 0); // jmp helperB (tail call!)

    const helperBOff = helperAOff + helperA.length;
    const helperB: number[] = [
      0x48, 0x83, 0xec, 0x40, // sub rsp, 64
      0x48, 0xc7, 0x06, 0x2a, 0x00, 0x00, 0x00, // mov qword ptr [rsi], 42 (uses propagated scratch ptr!)
      0x48, 0x83, 0xc4, 0x40, // add rsp, 64
      0xc3, // ret
    ];

    const full = [...main, ...helperA, ...helperB];
    const pA = x64Call(callAPos, helperAOff);
    const pB = x64Call(callBPos, helperBOff);
    const pJmp = x64JmpRel32(jmpBPos, helperBOff);
    for (let i = 0; i < 5; i++) {
      full[callAPos + i] = pA[i]!;
      full[callBPos + i] = pB[i]!;
      full[jmpBPos + i] = pJmp[i]!;
    }
    return full;
  };

  const goodTail = buildTailProg(false, false);
  const rTailCore = verifyCore({ isa: "x86_64", bytes: goodTail, allowedHostSlots: ["host_exit"] });
  assert.equal(rTailCore.ok, true, rTailCore.ok ? "" : rTailCore.message);
  if (rTailCore.ok) {
    assert.equal(rTailCore.maxStackBytes, 72, "tail call adds 0 push bytes: 8 + max(32, 64) = 72");
  }
  const rTailWs = verifyWriteSafety({ isa: "x86_64", bytes: goodTail, allowedHostSlots: ["host_exit"] });
  assert.equal(rTailWs.ok, true, rTailWs.ok ? "" : rTailWs.message);

  // Positive 2: mutual tail-call cycle (helperA <-> helperB at depth === 0) with bounded stack!
  const mMain: number[] = [
    0x48, 0x8b, 0x77, 0x28, // mov rsi, [rdi + 40]
    0x48, 0x8b, 0x07, // mov rax, [rdi]
    0x48, 0x85, 0xc0, // test rax, rax
    0x74, 0x07, // jz call_b
  ];
  const mCallAPos = mMain.length;
  mMain.push(0xe8, 0, 0, 0, 0);
  mMain.push(0xeb, 0x05); // jmp done
  const mCallBPos = mMain.length;
  mMain.push(0xe8, 0, 0, 0, 0);
  mMain.push(0x31, 0xff);
  mMain.push(...x64Call(mMain.length, slotOffset(0)));

  const mAOff = mMain.length;
  const mA: number[] = [
    0x48, 0x83, 0xec, 0x10, // sub rsp, 16
    0x48, 0xc7, 0x06, 0x01, 0x00, 0x00, 0x00, // mov qword [rsi], 1
    0x48, 0x83, 0xc4, 0x10, // add rsp, 16 (depth === 0)
  ];
  const mAJmpBPos = mAOff + mA.length;
  mA.push(0xe9, 0, 0, 0, 0); // jmp B

  const mBOff = mAOff + mA.length;
  const mB: number[] = [
    0x48, 0x85, 0xf6, // test rsi, rsi
    0x74, 0x05, // jz ret_b
  ];
  const mBJmpAPos = mBOff + mB.length;
  mB.push(0xe9, 0, 0, 0, 0); // jmp A (mutual tail call at depth === 0!)
  mB.push(0xc3); // ret_b: ret

  const mutualFull = [...mMain, ...mA, ...mB];
  for (let i = 0; i < 5; i++) {
    mutualFull[mCallAPos + i] = x64Call(mCallAPos, mAOff)[i]!;
    mutualFull[mCallBPos + i] = x64Call(mCallBPos, mBOff)[i]!;
    mutualFull[mAJmpBPos + i] = x64JmpRel32(mAJmpBPos, mBOff)[i]!;
    mutualFull[mBJmpAPos + i] = x64JmpRel32(mBJmpAPos, mAOff)[i]!;
  }
  const rMutual = verifyWriteSafety({ isa: "x86_64", bytes: mutualFull, allowedHostSlots: ["host_exit"] });
  assert.equal(rMutual.ok, true, rMutual.ok ? "" : rMutual.message);

  // Negative 1: tail call at depth !== 0 fails closed with `core-unbalanced-ret`.
  const rUnbal = verifyCore({ isa: "x86_64", bytes: buildTailProg(true, false), allowedHostSlots: ["host_exit"] });
  assert.equal(rUnbal.ok, false);
  if (!rUnbal.ok) assert.equal(rUnbal.code, "core-unbalanced-ret");

  // Negative 2: tail call with clobbered callee-saved `rbx` fails closed with `core-callee-saved-clobbered`.
  const rClob = verifyCore({ isa: "x86_64", bytes: buildTailProg(false, true), allowedHostSlots: ["host_exit"] });
  assert.equal(rClob.ok, false);
  if (!rClob.ok) assert.equal(rClob.code, "core-callee-saved-clobbered");

  // Negative 3: cycle containing a non-tail `call` (`A` calls `B`, `B` tail-calls `A`) MUST fail `core-recursion-forbidden`.
  const cycMain: number[] = [];
  const cycCallAPos = cycMain.length;
  cycMain.push(0xe8, 0, 0, 0, 0);
  cycMain.push(0x31, 0xff);
  cycMain.push(...x64Call(cycMain.length, slotOffset(0)));
  const cycAOff = cycMain.length;
  const cycACallBPos = cycAOff;
  const cycA: number[] = [0xe8, 0, 0, 0, 0, 0xc3]; // call B; ret
  const cycBOff = cycAOff + cycA.length;
  const cycB: number[] = [...x64JmpRel32(cycBOff, cycAOff)]; // jmp A (cycle has non-tail call A->B!)
  const cycFull = [...cycMain, ...cycA, ...cycB];
  for (let i = 0; i < 5; i++) {
    cycFull[cycCallAPos + i] = x64Call(cycCallAPos, cycAOff)[i]!;
    cycFull[cycACallBPos + i] = x64Call(cycACallBPos, cycBOff)[i]!;
  }
  const rNonTailCyc = verifyCore({ isa: "x86_64", bytes: cycFull, allowedHostSlots: ["host_exit"] });
  assert.equal(rNonTailCyc.ok, false);
  if (!rNonTailCyc.ok) assert.equal(rNonTailCyc.code, "core-recursion-forbidden");
});

test("xplat write-safety Bourdoncle WTO converges on forward-placed loop headers and still refuses OOB loop stores", () => {
  // Forward-placed loop header (`jmp header` at higher offset, body at lower offset, back-edge jumps FORWARD!).
  // Under the old `sIdx <= idx` heuristic, the header NEVER widened and hit nonconvergence.
  const buildForwardHeaderLoop = (limit: number): number[] => {
    const out: number[] = [];
    out.push(0x48, 0x8b, 0x77, 0x28); // mov rsi, [rdi + 40] (scratch)
    out.push(0x31, 0xc0); // xor eax, eax (i = 0)
    const jmpHdrPos = out.length;
    out.push(0xeb, 0x00); // jmp header (patched)

    const bodyOff = out.length;
    out.push(0xc6, 0x04, 0x06, 0x00); // mov byte ptr [rsi + rax], 0
    out.push(0x48, 0xff, 0xc0); // inc rax
    // falls through into header (sIdx > idx back-edge from body to header!)
    const headerOff = out.length;
    out[jmpHdrPos + 1] = headerOff - (jmpHdrPos + 2);
    out.push(0x48, 0x3d, ...le32(limit)); // cmp rax, limit
    const jbOff = out.length;
    out.push(0x72, (bodyOff - (jbOff + 2)) & 0xff); // jb body
    out.push(0x31, 0xff);
    out.push(...x64Call(out.length, slotOffset(0)));
    return out;
  };

  const rFwdOk = verifyWriteSafety({
    isa: "x86_64",
    bytes: buildForwardHeaderLoop(1000),
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(rFwdOk.ok, true, rFwdOk.ok ? "" : rFwdOk.message);

  // Negative: OOB limit (70000 > 65536 scratch) fails closed with `core-unproved-store`.
  const rFwdOob = verifyWriteSafety({
    isa: "x86_64",
    bytes: buildForwardHeaderLoop(70000),
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(rFwdOob.ok, false);
  if (!rFwdOob.ok) assert.equal(rFwdOob.code, "core-unproved-store");
});

test("xplat write-safety precise freedParam scrubbing keeps other live allocations usable while refusing UAF and falling back to scrub-all", () => {
  // Helper `free_one(rdi, rsi)` calls `host_mem_free(rdi, rsi)` and frees nothing else.
  // Main allocates bufA (r12) and bufB (r13), calls free_one(bufA, 64), then writes to bufB (ok) or bufA (UAF!).
  const buildTwoAllocProg = (afterFreeTarget: "bufB_ok" | "bufA_uaf" | "opaque_free_bufB_fail"): number[] => {
    const main: number[] = [];
    main.push(0x41, 0x54); // push r12
    main.push(0x41, 0x55); // push r13
    // alloc bufA (64 B)
    main.push(0xbf, ...le32(64));
    main.push(...x64Call(main.length, slotOffset(4))); // host_mem_alloc
    main.push(0x48, 0x85, 0xc0); // test rax, rax
    const js1 = main.length;
    main.push(0x78, 0x00); // js exit
    main.push(0x49, 0x89, 0xc4); // mov r12, rax (bufA)

    // alloc bufB (64 B)
    main.push(0xbf, ...le32(64));
    main.push(...x64Call(main.length, slotOffset(4))); // host_mem_alloc
    main.push(0x48, 0x85, 0xc0);
    const js2 = main.length;
    main.push(0x78, 0x00); // js exit
    main.push(0x49, 0x89, 0xc5); // mov r13, rax (bufB)

    // call free helper(rdi = bufA, rsi = 64)
    main.push(0x4c, 0x89, 0xe7); // mov rdi, r12
    main.push(0xbe, ...le32(64)); // mov esi, 64
    const callHelperPos = main.length;
    main.push(0xe8, 0, 0, 0, 0);

    if (afterFreeTarget === "bufA_uaf") {
      main.push(0x49, 0xc7, 0x04, 0x24, 0x01, 0x00, 0x00, 0x00); // mov qword [r12], 1 (UAF on bufA!)
    } else {
      main.push(0x49, 0xc7, 0x45, 0x00, 0x01, 0x00, 0x00, 0x00); // mov qword [r13], 1 (write to bufB!)
    }

    const exitOff = main.length;
    main[js1 + 1] = exitOff - (js1 + 2);
    main[js2 + 1] = exitOff - (js2 + 2);
    main.push(0x41, 0x5d, 0x41, 0x5c); // pop r13; pop r12
    main.push(0x31, 0xff);
    main.push(...x64Call(main.length, slotOffset(0)));

    const helperOff = main.length;
    const helper: number[] = [];
    if (afterFreeTarget === "opaque_free_bufB_fail") {
      // Helper loads pointer from [rdi] before freeing -> NOT exact entry param -> falls back to scrub-all!
      helper.push(0x48, 0x8b, 0x3f); // mov rdi, [rdi]
    }
    helper.push(...x64Call(helperOff + helper.length, slotOffset(5))); // call host_mem_free
    helper.push(0xc3); // ret

    const full = [...main, ...helper];
    const pCall = x64Call(callHelperPos, helperOff);
    for (let i = 0; i < 5; i++) full[callHelperPos + i] = pCall[i]!;
    return full;
  };

  // Positive: bufB remains live after `free_one(bufA, 64)`.
  const rBufBOk = verifyWriteSafety({
    isa: "x86_64",
    bytes: buildTwoAllocProg("bufB_ok"),
    allowedHostSlots: ["host_exit", "host_mem_alloc", "host_mem_free"],
  });
  assert.equal(rBufBOk.ok, true, rBufBOk.ok ? "" : rBufBOk.message);

  // Negative 1: writing to freed `bufA` fails closed.
  const rBufAUaf = verifyWriteSafety({
    isa: "x86_64",
    bytes: buildTwoAllocProg("bufA_uaf"),
    allowedHostSlots: ["host_exit", "host_mem_alloc", "host_mem_free"],
  });
  assert.equal(rBufAUaf.ok, false);
  if (!rBufAUaf.ok) assert.equal(rBufAUaf.code, "core-unproved-store");

  // Negative 2: opaque free helper falls back to scrub-all, refusing post-call write to `bufB` (and fails host_mem_free check).
  const rOpaque = verifyWriteSafety({
    isa: "x86_64",
    bytes: buildTwoAllocProg("opaque_free_bufB_fail"),
    allowedHostSlots: ["host_exit", "host_mem_alloc", "host_mem_free"],
  });
  assert.equal(rOpaque.ok, false);
});

test("xplat scalar-struct eligibility derives from schema.ts (accepts new pure scalar structs, refuses arena_v1)", () => {
  assert.equal(
    isPureScalarStructParam({
      reg: "rdi",
      name: "hdr",
      kind: "struct_ptr",
      struct_type: "custom_new_scalar_v1",
      access: "read",
      regions: ["scratch"],
      span_bytes: { op: "const", value: 16 },
      align: 8,
      nullable: false,
    }),
    true,
  );
  assert.equal(
    isPureScalarStructParam({
      reg: "rdi",
      name: "arena",
      kind: "struct_ptr",
      struct_type: "arena_v1",
      access: "readwrite",
      regions: ["arena"],
      span_bytes: { op: "const", value: 24 },
      align: 8,
      nullable: false,
    }),
    false,
  );

  // End-to-end `verifyComposedCore` with a brand-new pure scalar struct type (`custom_vec2_v1`) not in any hardcoded list.
  const slice = [
    0x48, 0x8b, 0x07, // mov rax, [rdi]
    0x48, 0x03, 0x47, 0x08, // add rax, [rdi + 8]
    0xc3, // ret
  ];
  const sha = createHash("sha256").update(Uint8Array.from(slice)).digest("hex");
  const x64Memcpy = loadCatalogFixture("core/memcpy@0.0.0");
  const scalarStructContract: RoutineContract = {
    ...x64Memcpy.contract,
    id: "test/sum_custom_vec2",
    code_sha256: `sha256:${sha}`,
    code_bytes: slice.length,
    abi: {
      ...x64Memcpy.contract.abi,
      stack_bytes: 0,
      params: [
        {
          reg: "rdi",
          name: "vec",
          kind: "struct_ptr",
          struct_type: "custom_vec2_v1",
          access: "read",
          regions: ["scratch"],
          span_bytes: { op: "const", value: 16 },
          align: 8,
          nullable: false,
        },
      ],
      returns: [
        { reg: "rax", name: "sum", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_u64" },
      ],
    },
    memory: { side_effect_class: "pure", writes_only_declared_params: true, disjoint_pairs: [] },
    termination: { kind: "straight_line", max_iterations: null },
  };
  const caller: number[] = [
    0x48, 0x8b, 0x7f, 0x28, // 00: mov rdi, [rdi + 40] (scratch)
    ...x64Call(4, 16), // 04: call sum_custom_vec2 (16)
    0x31, 0xff, // 09: xor edi, edi
    ...x64Call(11, slotOffset(0)), // 0b..0f (len 16)
  ];
  assert.equal(caller.length, 16);
  const rOk = verifyComposedCore({
    isa: "x86_64",
    bytes: [...caller, ...slice],
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
    placements: [{ rangeStart: 16, rangeEnd: 16 + slice.length, entryOffset: 16, contract: scalarStructContract }],
  });
  assert.equal(rOk.ok, true, rOk.ok ? "" : rOk.message);

  // Negative: arena_v1 struct_ptr stays refused.
  const arenaStructContract: RoutineContract = {
    ...scalarStructContract,
    abi: {
      ...scalarStructContract.abi,
      params: [
        {
          reg: "rdi",
          name: "arena",
          kind: "struct_ptr",
          struct_type: "arena_v1",
          access: "read",
          regions: ["scratch"],
          span_bytes: { op: "const", value: 16 },
          align: 8,
          nullable: false,
        },
      ],
    },
  };
  const rArena = verifyComposedCore({
    isa: "x86_64",
    bytes: [...caller, ...slice],
    allowedHostSlots: ["host_exit"],
    placements: [{ rangeStart: 16, rangeEnd: 16 + slice.length, entryOffset: 16, contract: arenaStructContract }],
  });
  assert.equal(rArena.ok, false);
  if (!rArena.ok) assert.equal(rArena.code, "composed-unsupported-contract");
});

test("xplat capability-policy classifies constant-RDONLY host_open as fs-ro while writable or dynamic flags stay fs-rw", () => {
  assert.equal(isReadOnlyHostOpenFlags(HOST_OPEN_FLAGS.RDONLY), true);
  assert.equal(isReadOnlyHostOpenFlags(HOST_OPEN_FLAGS.RDONLY | HOST_OPEN_FLAGS.NOFOLLOW), true);
  assert.equal(isReadOnlyHostOpenFlags(HOST_OPEN_FLAGS.WRONLY), false);
  assert.equal(isReadOnlyHostOpenFlags(HOST_OPEN_FLAGS.RDWR), false);
  assert.equal(isReadOnlyHostOpenFlags(HOST_OPEN_FLAGS.RDONLY | HOST_OPEN_FLAGS.CREAT), false);
  assert.equal(isReadOnlyHostOpenFlags(HOST_OPEN_FLAGS.RDONLY | HOST_OPEN_FLAGS.TRUNC), false);
  assert.equal(isReadOnlyHostOpenFlags(0), false);

  // Default (no option) stays fail-closed `fs-rw`.
  assert.equal(classifyHostSlotCapability("host_open"), "fs-rw");
  assert.equal(classifyHostSlotCapability("host_open", { hostOpenReadOnly: true }), "fs-ro");
  const roSum = summarizeHostSlotCapabilities(["host_exit", "host_open", "host_read", "host_close"], {
    hostOpenReadOnly: true,
  });
  assert.equal(roSum.hasFsRo, true);
  assert.equal(roSum.hasFsRw, false);
  assert.deepEqual(roSum.requiredGrants, ["fs-ro"]);

  const buildHostOpenCore = (flagsMode: "rdonly" | "rdonly_nofollow" | "wronly" | "rdonly_creat" | "dynamic"): number[] => {
    const out: number[] = [];
    out.push(0x48, 0x8b, 0x7f, 0x28); // mov rdi, [rdi + 40] (path in scratch)
    out.push(0xbe, ...le32(4)); // mov esi, 4 (plen)
    if (flagsMode === "rdonly") {
      out.push(0xba, ...le32(HOST_OPEN_FLAGS.RDONLY));
    } else if (flagsMode === "rdonly_nofollow") {
      out.push(0xba, ...le32(HOST_OPEN_FLAGS.RDONLY | HOST_OPEN_FLAGS.NOFOLLOW));
    } else if (flagsMode === "wronly") {
      out.push(0xba, ...le32(HOST_OPEN_FLAGS.WRONLY));
    } else if (flagsMode === "rdonly_creat") {
      out.push(0xba, ...le32(HOST_OPEN_FLAGS.RDONLY | HOST_OPEN_FLAGS.CREAT));
    } else {
      out.push(0x8b, 0x17); // mov edx, [rdi] (dynamic non-constant flags!)
    }
    out.push(0x31, 0xc9); // xor ecx, ecx (mode = 0)
    out.push(...x64Call(out.length, slotOffset(12))); // call host_open
    out.push(0x31, 0xff);
    out.push(...x64Call(out.length, slotOffset(0))); // call host_exit
    return out;
  };

  const slots = ["host_exit", "host_open", "host_read", "host_close"];

  // Positive 1: constant RDONLY `host_open` passes Seatbelt with `allowReadOnlyDir` only (no file-write* rules!).
  const rdonlyCore = buildHostOpenCore("rdonly");
  const wsRdonly = verifyWriteSafety({ isa: "x86_64", bytes: rdonlyCore, allowedHostSlots: slots });
  assert.equal(wsRdonly.ok, true, wsRdonly.ok ? "" : wsRdonly.message);
  if (wsRdonly.ok) assert.equal(wsRdonly.hostOpenReadOnly, true);

  const sbRo = deriveDarwinSeatbeltOptions({
    binaryPath: "/tmp/prog",
    allowedHostSlots: slots,
    allowReadOnlyDir: "/tmp/fixture",
    isa: "x86_64",
    coreBytes: rdonlyCore,
  });
  assert.equal(sbRo.ok, true, sbRo.ok ? "" : sbRo.message);
  if (sbRo.ok) {
    assert.equal(sbRo.capabilities.hasFsRo, true);
    assert.equal(sbRo.capabilities.hasFsRw, false);
    assert.equal(sbRo.options.allowDir, undefined);
    assert.equal(sbRo.options.allowReadOnlyDir, "/tmp/fixture");
    assert.equal(sbRo.profile.includes("file-write*"), false);
  }

  // Positive 2: constant RDONLY | NOFOLLOW also classifies as `fs-ro` on Linux policy (no output dir required!).
  const polLinuxRo = resolveXplatCapabilityPolicy({
    target: "linux-x86_64",
    allowedHostSlots: slots,
    coreBytes: buildHostOpenCore("rdonly_nofollow"),
    grants: ["fs-ro"],
    enforceGrants: true,
  });
  assert.equal(polLinuxRo.ok, true, polLinuxRo.ok ? "" : polLinuxRo.message);
  if (polLinuxRo.ok) {
    assert.equal(polLinuxRo.capabilities.hasFsRo, true);
    assert.equal(polLinuxRo.capabilities.hasFsRw, false);
    assert.equal(polLinuxRo.linuxRequiresOutputDir, false);
  }

  // Negative 1..3: WRONLY, RDONLY|CREAT, and dynamic flags ALL stay `fs-rw` and refuse `allowReadOnlyDir`-only Seatbelt!
  for (const mode of ["wronly", "rdonly_creat", "dynamic"] as const) {
    const core = buildHostOpenCore(mode);
    const ws = verifyWriteSafety({ isa: "x86_64", bytes: core, allowedHostSlots: slots });
    assert.equal(ws.ok, true);
    if (ws.ok) assert.equal(ws.hostOpenReadOnly, false, `${mode} must not be classified read-only`);

    const sbFail = deriveDarwinSeatbeltOptions({
      binaryPath: "/tmp/prog",
      allowedHostSlots: slots,
      allowReadOnlyDir: "/tmp/fixture",
      isa: "x86_64",
      coreBytes: core,
      hostOpenReadOnly: true, // ignored when coreBytes proves writable/dynamic!
    });
    assert.equal(sbFail.ok, false, `${mode} must require writable allowDir under Seatbelt`);
    if (!sbFail.ok) assert.equal(sbFail.code, "seatbelt-dir-grant-required");
  }

  // Negative 4: omitting `coreBytes` and `hostOpenReadOnly` defaults fail-closed to `fs-rw`.
  const sbDefault = deriveDarwinSeatbeltOptions({
    binaryPath: "/tmp/prog",
    allowedHostSlots: slots,
    allowReadOnlyDir: "/tmp/fixture",
  });
  assert.equal(sbDefault.ok, false);
  if (!sbDefault.ok) assert.equal(sbDefault.code, "seatbelt-dir-grant-required");
});

test("tail-call SCC solver converges with widening and rejects long pointer-advancing tail-call cycles", () => {
  // 10-function tail-call ring f0 -> f1 -> ... -> f9 -> f0 (exceeding any small fixed round count):
  // f0 stores to [rsi], advances rsi += 8, and tail-calls f1; f1..f8 relay to f_{k+1}; f9 returns on
  // rsi == 0 or tail-calls f0. Without full SCC fixpoint convergence, f0 would falsely keep rsi == scratch+0.
  const RING_LEN = 10;
  const main: number[] = [];
  main.push(0x48, 0x8b, 0x77, 0x28); // mov rsi, [rdi + 40] (scratch + 0)
  main.push(0x48, 0x8b, 0x07); // mov rax, [rdi] (argc)
  const callPatchPos: number[] = [];
  // Make every ring member an authored internal entry by branching on argc in main.
  for (let k = 0; k < RING_LEN; k++) {
    main.push(0x48, 0x83, 0xf8, k); // cmp rax, k
    main.push(0x75, 0x07); // jne +7 (skip call + jmp)
    callPatchPos.push(main.length);
    main.push(0xe8, 0, 0, 0, 0); // call f_k
    main.push(0xeb, 0x00); // jmp exit (patched)
  }
  const exitOff = main.length;
  for (let k = 0; k < RING_LEN; k++) {
    const jmpExitPos = callPatchPos[k]! + 5;
    main[jmpExitPos + 1] = exitOff - (jmpExitPos + 2);
  }
  main.push(0x31, 0xff); // xor edi, edi
  main.push(...x64Call(main.length, slotOffset(0)));

  const fnOffsets: number[] = [];
  const fnJmpPatchPos: number[] = [];
  const body = [...main];
  for (let k = 0; k < RING_LEN; k++) {
    fnOffsets.push(body.length);
    if (k === 0) {
      // f0: mov qword [rsi], 1; add rsi, 8; jmp f1
      body.push(0x48, 0xc7, 0x06, 0x01, 0x00, 0x00, 0x00);
      body.push(0x48, 0x83, 0xc6, 0x08); // add rsi, 8
      fnJmpPatchPos.push(body.length);
      body.push(0xe9, 0, 0, 0, 0); // jmp f1
    } else if (k < RING_LEN - 1) {
      // f_k: nop; jmp f_{k+1}
      body.push(0x90);
      fnJmpPatchPos.push(body.length);
      body.push(0xe9, 0, 0, 0, 0);
    } else {
      // f9: test rsi, rsi; jz ret; jmp f0; ret
      body.push(0x48, 0x85, 0xf6);
      body.push(0x74, 0x05);
      fnJmpPatchPos.push(body.length);
      body.push(0xe9, 0, 0, 0, 0); // jmp f0
      body.push(0xc3);
    }
  }
  for (let k = 0; k < RING_LEN; k++) {
    const cBytes = x64Call(callPatchPos[k]!, fnOffsets[k]!);
    for (let i = 0; i < 5; i++) body[callPatchPos[k]! + i] = cBytes[i]!;
    const nextK = (k + 1) % RING_LEN;
    const jBytes = x64JmpRel32(fnJmpPatchPos[k]!, fnOffsets[nextK]!);
    for (let i = 0; i < 5; i++) body[fnJmpPatchPos[k]! + i] = jBytes[i]!;
  }

  const rRing = verifyWriteSafety({
    isa: "x86_64",
    bytes: body,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(rRing.ok, false, "10-function pointer-advancing tail-call cycle must be rejected");
  if (!rRing.ok) {
    assert.ok(
      rRing.code === "core-unproved-store" || rRing.code === "core-write-safety-nonconvergent",
      `unexpected failure code: ${rRing.code}`,
    );
  }
});

test("cross-function branch landing past a certified jump-table guard is rejected fail-closed", () => {
  // Layout:
  //   main (0x00): optionally jumps directly into helper's interior past `cmp rsi, 3; ja default`,
  //                or calls helper cleanly at its entry with index in `rsi`.
  //   helper:      cmp rsi, 3; ja default; lea rdx, [rip + rodata]; movsxd rax, [rdx + rsi*4]; add rax, rdx; jmp rax
  const buildCrossFnJt = (bypassKind: "none" | "jmp_past_guard" | "jcc_past_guard"): { bytes: number[]; rodata: number[] } => {
    const main: number[] = [];
    main.push(0x48, 0x8b, 0x37); // mov rsi, [rdi] (arbitrary argc in arg reg rsi)
    let bypassPos = -1;
    if (bypassKind === "jmp_past_guard") {
      bypassPos = main.length;
      main.push(0xe9, 0, 0, 0, 0); // jmp helper_after_guard (patched!)
    } else if (bypassKind === "jcc_past_guard") {
      main.push(0x48, 0x85, 0xf6); // test rsi, rsi
      bypassPos = main.length;
      main.push(0x0f, 0x85, 0, 0, 0, 0); // jnz helper_after_guard (patched!)
    }
    const callHelperPos = main.length;
    main.push(0xe8, 0, 0, 0, 0); // call helper
    main.push(0x31, 0xff);
    main.push(...x64Call(main.length, slotOffset(0)));

    const helperOff = main.length;
    const helper: number[] = [];
    helper.push(0x48, 0x83, 0xfe, 0x03); // cmp rsi, 3
    const jaPos = helper.length;
    helper.push(0x77, 0x00); // ja default (patched)
    const afterGuardOff = helperOff + helper.length;
    const rodataOffFromCore = 0x14000;
    const leaEnd = helperOff + helper.length + 7;
    helper.push(0x48, 0x8d, 0x15, ...le32(rodataOffFromCore - leaEnd)); // lea rdx, [rip + disp]
    helper.push(0x48, 0x63, 0x04, 0xb2); // movsxd rax, dword ptr [rdx + rsi*4]
    helper.push(0x48, 0x01, 0xd0); // add rax, rdx
    helper.push(0xff, 0xe0); // jmp rax

    const armOffsets: number[] = [];
    for (let a = 0; a < 4; a++) {
      armOffsets.push(helperOff + helper.length);
      helper.push(0xb8, ...le32(a)); // mov eax, a
      helper.push(0xc3); // ret
    }
    const defaultRel = helper.length;
    helper[jaPos + 1] = defaultRel - (jaPos + 2);
    helper.push(0xb8, ...le32(99)); // mov eax, 99
    helper.push(0xc3); // ret

    const full = [...main, ...helper];
    const pCall = x64Call(callHelperPos, helperOff);
    for (let i = 0; i < 5; i++) full[callHelperPos + i] = pCall[i]!;
    if (bypassKind === "jmp_past_guard") {
      const pJmp = x64JmpRel32(bypassPos, afterGuardOff);
      for (let i = 0; i < 5; i++) full[bypassPos + i] = pJmp[i]!;
    } else if (bypassKind === "jcc_past_guard") {
      const rel = le32(afterGuardOff - (bypassPos + 6));
      for (let i = 0; i < 4; i++) full[bypassPos + 2 + i] = rel[i]!;
    }
    const rodata: number[] = [];
    for (let i = 0; i < 4; i++) {
      rodata.push(...le32(armOffsets[i]! - rodataOffFromCore));
    }
    return { bytes: full, rodata };
  };

  // Positive control: calling helper at its entry passes.
  const okProg = buildCrossFnJt("none");
  const rOk = verifyWriteSafety({
    isa: "x86_64",
    bytes: okProg.bytes,
    rodataBytes: okProg.rodata,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(rOk.ok, true, rOk.ok ? "" : rOk.message);

  // Negative 1: unconditional `jmp` from main landing past helper's index guard MUST be rejected.
  const badJmp = buildCrossFnJt("jmp_past_guard");
  const rBadJmpCore = verifyCore({
    isa: "x86_64",
    bytes: badJmp.bytes,
    rodataBytes: badJmp.rodata,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(rBadJmpCore.ok, false, "cross-function jmp past jump-table guard must fail verifyCore");
  if (!rBadJmpCore.ok) assert.equal(rBadJmpCore.code, "core-indirect-branch-forbidden");

  const rBadJmpWs = verifyWriteSafety({
    isa: "x86_64",
    bytes: badJmp.bytes,
    rodataBytes: badJmp.rodata,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(rBadJmpWs.ok, false, "cross-function jmp past jump-table guard must fail verifyWriteSafety");
  if (!rBadJmpWs.ok) assert.equal(rBadJmpWs.code, "core-indirect-branch-forbidden");

  // Negative 2: conditional `jcc` from main landing past helper's index guard MUST also be rejected.
  const badJcc = buildCrossFnJt("jcc_past_guard");
  const rBadJcc = verifyCore({
    isa: "x86_64",
    bytes: badJcc.bytes,
    rodataBytes: badJcc.rodata,
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(rBadJcc.ok, false, "cross-function jcc past jump-table guard must fail verifyCore");
  if (!rBadJcc.ok) assert.equal(rBadJcc.code, "core-indirect-branch-forbidden");
});

test("AArch64 exclusive stores (stxr/stlxr/stxp/stlxp) do not mark uninitialized stack bytes as initialized", () => {
  const buildExclusiveInitProg = (storeWord: number): number[] => {
    const out: number[] = [
      ...le32(0xd100_43ff), // sub sp, sp, #16 (uninitialized stack [-16, 0))
      ...le32(0xd280_0542), // mov x2, #42
      ...le32(0xd280_0563), // mov x3, #43
      ...le32(storeWord),   // exclusive store to [sp] (may fail without writing!)
      ...le32(0xf940_03e4), // ldr x4, [sp] (must fail core-uninitialized-read!)
      ...le32(0x9100_43ff), // add sp, sp, #16
      ...le32(0xd280_0000), // mov x0, #0
    ];
    out.push(...arm64Bl(out.length, slotOffset(0)));
    return out;
  };

  // All 4 AArch64 exclusive store variants must fail strictReadSafety with `core-uninitialized-read`:
  //   stxr  w1, x2, [sp]     = 0xc801_7fe2
  //   stlxr w1, x2, [sp]     = 0xc801_ffe2
  //   stxp  w1, x2, x3, [sp] = 0xc821_0fe2
  //   stlxp w1, x2, x3, [sp] = 0xc821_8fe2
  for (const [name, word] of [
    ["stxr", 0xc801_7fe2],
    ["stlxr", 0xc801_ffe2],
    ["stxp", 0xc821_0fe2],
    ["stlxp", 0xc821_8fe2],
  ] as const) {
    const r = verifyWriteSafety({
      isa: "aarch64",
      bytes: buildExclusiveInitProg(word),
      allowedHostSlots: ["host_exit"],
      strictReadSafety: true,
    });
    assert.equal(r.ok, false, `${name} to uninitialized stack must not satisfy strictReadSafety`);
    if (!r.ok) assert.equal(r.code, "core-uninitialized-read", `${name} expected core-uninitialized-read, got ${r.code}: ${r.message}`);
  }

  // Positive control: plain unconditional `str x2, [sp]` (0xf900_03e2) DOES initialize [sp, sp+8).
  const rPlain = verifyWriteSafety({
    isa: "aarch64",
    bytes: buildExclusiveInitProg(0xf900_03e2),
    allowedHostSlots: ["host_exit"],
    strictReadSafety: true,
  });
  assert.equal(rPlain.ok, true, rPlain.ok ? "" : rPlain.message);
});

test("x86-64 lods invalidates comparison facts on rax even though flags are preserved", () => {
  // Attack: establish `cmp rax, 8` (flags say rax <= 8), then `lodsq` / `lodsd` loads an untrusted
  // value from `[rsi]` into `rax` without modifying flags, followed by `ja exit` and `mov [rsi + rax], 0`.
  // The verifier MUST drop the stale `cmpFact` on `rax` and refuse the indexed store fail-closed.
  const buildLodsStaleCmp = (lodsBytes: readonly number[]): number[] => {
    const out: number[] = [
      0x48, 0x8b, 0x77, 0x28, // mov rsi, [rdi + 40] (scratch)
      0x31, 0xc0, // xor eax, eax (rax = 0)
      0x48, 0x83, 0xf8, 0x08, // cmp rax, 8 (sets cmpFact on rax <= 8)
      ...lodsBytes, // lodsq / lodsd: overwrites rax without touching flags!
      0x77, 0x04, // ja exit (+4 bytes: skip mov byte [rsi + rax], 0)
      0xc6, 0x04, 0x06, 0x00, // mov byte ptr [rsi + rax], 0 (UNTRUSTED rax!)
      0x31, 0xff, // exit: xor edi, edi
    ];
    out.push(...x64Call(out.length, slotOffset(0)));
    return out;
  };

  for (const [name, bytes] of [
    ["lodsq", [0x48, 0xad]],
    ["lodsd", [0xad]],
  ] as const) {
    const r = verifyWriteSafety({
      isa: "x86_64",
      bytes: buildLodsStaleCmp(bytes),
      allowedHostSlots: ["host_exit"],
    });
    assert.equal(r.ok, false, `${name} must drop stale cmpFact on rax before indexed store`);
    if (!r.ok) assert.equal(r.code, "core-unproved-store");
  }
});

test("cross-function tail call or branch targeting core_main (offset 0) is rejected fail-closed", () => {
  // Attack: main (0x00) trusts rdi as HostContext and loads scratch from [rdi + 40].
  // Main tail-calls helper (which is also an internal entry); helper replaces rdi with scratch (rsi)
  // and jumps back to offset 0, attempting to re-seed HostContext with attacker-controlled memory.
  const buildReenterMain = (kind: "jmp_0" | "jcc_0"): number[] => {
    const main: number[] = [
      0x48, 0x8b, 0x77, 0x28, // 00: mov rsi, [rdi + 40] (scratch from HostContext)
      0x48, 0x8b, 0x07, // 04: mov rax, [rdi] (argc)
      0x48, 0x85, 0xc0, // 07: test rax, rax
      0x74, 0x05, // 0a: jz call_h (skip 5-byte jmp)
    ];
    const jmpHelperPos = main.length;
    main.push(0xe9, 0, 0, 0, 0); // jmp helper (tail call at depth 0)
    const callHelperPos = main.length;
    main.push(0xe8, 0, 0, 0, 0); // call helper (adds helper to internalEntrySet)
    main.push(0x31, 0xff);
    main.push(...x64Call(main.length, slotOffset(0)));

    const helperOff = main.length;
    const helper: number[] = [
      0x48, 0x89, 0xf7, // mov rdi, rsi (substitute scratch for HostContext!)
    ];
    if (kind === "jmp_0") {
      helper.push(...x64JmpRel32(helperOff + helper.length, 0)); // jmp 0 (tail-call re-entry to core_main!)
    } else {
      helper.push(0x48, 0x85, 0xff); // test rdi, rdi
      const jnzOff = helperOff + helper.length;
      helper.push(0x0f, 0x85, ...le32(0 - (jnzOff + 6))); // jnz 0 (conditional re-entry to core_main!)
      helper.push(0xc3); // ret
    }

    const full = [...main, ...helper];
    const pJmp = x64JmpRel32(jmpHelperPos, helperOff);
    const pCall = x64Call(callHelperPos, helperOff);
    for (let i = 0; i < 5; i++) {
      full[jmpHelperPos + i] = pJmp[i]!;
      full[callHelperPos + i] = pCall[i]!;
    }
    return full;
  };

  for (const kind of ["jmp_0", "jcc_0"] as const) {
    const bytes = buildReenterMain(kind);
    const rCore = verifyCore({ isa: "x86_64", bytes, allowedHostSlots: ["host_exit"] });
    assert.equal(rCore.ok, false, `${kind} targeting core_main (0x0) must fail verifyCore`);
    if (!rCore.ok) assert.equal(rCore.code, "core-recursion-forbidden");

    const rWs = verifyWriteSafety({ isa: "x86_64", bytes, allowedHostSlots: ["host_exit"] });
    assert.equal(rWs.ok, false, `${kind} targeting core_main (0x0) must fail verifyWriteSafety`);
    if (!rWs.ok) assert.equal(rWs.code, "core-recursion-forbidden");
  }
});

test("WTO re-queues nested loop components on outside side-entry updates and never accepts uncertified states", () => {
  // Irreducible CFG: outer loop O contains nested inner loop component (H, [B]) plus side-entry block S.
  // Outer iter 0 enters H with rax = 0 and S -> B with r8 = 0, stabilizing (H, [B]) at rax = 0.
  // Outer tail updates r8 -> step (70000 for OOB negative, 8 for in-bounds positive); on outer iter 1,
  // H's direct entry still resets rax = 0, while side-entry S -> B carries the updated r8 into B.
  const buildSideEntryNestedLoop = (stepImm: number, maxOuterIters: number): number[] => {
    const out: number[] = [];
    out.push(0x48, 0x8b, 0x77, 0x28); // mov rsi, [rdi + 40] (scratch)
    out.push(0x31, 0xc9); // xor ecx, ecx (outer counter = 0)
    out.push(0x31, 0xd2); // xor edx, edx (inner exit flag = 0)
    out.push(0x45, 0x31, 0xc0); // xor r8d, r8d (r8 = 0 on outer iter 0)

    const outerHdrOff = out.length;
    out.push(0x48, 0x85, 0xc9); // test rcx, rcx
    const jnzSidePos = out.length;
    out.push(0x75, 0x00); // jnz side_entry_prep (patched)

    // Direct path into inner_hdr resets rax = 0 every outer iteration.
    out.push(0x31, 0xc0); // xor eax, eax
    const innerHdrOff = out.length;
    out.push(0x48, 0x85, 0xd2); // test rdx, rdx
    const jnzTailPos = out.length;
    out.push(0x75, 0x00); // jnz outer_tail (patched)

    const innerBodyOff = out.length;
    out.push(0xc6, 0x04, 0x06, 0x00); // mov byte ptr [rsi + rax], 0 (store using rax!)
    out.push(0xba, ...le32(1)); // mov edx, 1
    out.push(0xeb, (innerHdrOff - (out.length + 2)) & 0xff); // jmp inner_hdr

    const sidePrepOff = out.length;
    out[jnzSidePos + 1] = sidePrepOff - (jnzSidePos + 2);
    out.push(0x4c, 0x89, 0xc0); // mov rax, r8 (carries updated r8 into side entry B!)
    out.push(0xeb, (innerBodyOff - (out.length + 2)) & 0xff); // jmp inner_body (SIDE ENTRY!)

    const outerTailOff = out.length;
    out[jnzTailPos + 1] = outerTailOff - (jnzTailPos + 2);
    out.push(0x49, 0xc7, 0xc0, ...le32(stepImm)); // mov r8, stepImm (constant bounded for positive, OOB for negative)
    out.push(0x48, 0xff, 0xc1); // inc rcx
    out.push(0x48, 0x83, 0xf9, maxOuterIters & 0xff); // cmp rcx, maxOuterIters
    out.push(0x72, (outerHdrOff - (out.length + 2)) & 0xff); // jb outer_hdr
    out.push(0x31, 0xff); // xor edi, edi
    out.push(...x64Call(out.length, slotOffset(0)));
    return out;
  };

  // Negative: side entry delivers OOB rax = 70000 (> 65536 scratch) on outer iter 1 -> MUST fail `core-unproved-store`!
  const rSideOob = verifyWriteSafety({
    isa: "x86_64",
    bytes: buildSideEntryNestedLoop(70000, 2),
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(rSideOob.ok, false, "side entry into nested loop with OOB offset 70000 must fail closed");
  if (!rSideOob.ok) assert.equal(rSideOob.code, "core-unproved-store");

  // Positive control: side entry delivers in-bounds rax = 8 (<= 65535) -> converges and certifies post-fixpoint!
  const rSideOk = verifyWriteSafety({
    isa: "x86_64",
    bytes: buildSideEntryNestedLoop(8, 2),
    allowedHostSlots: ["host_exit"],
  });
  assert.equal(rSideOk.ok, true, rSideOk.ok ? "" : rSideOk.message);
});
