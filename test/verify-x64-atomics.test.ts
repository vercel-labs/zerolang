import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { X86_64_ARCH } from "../src/arch/descriptor.ts";
import type { RoutineContract } from "../src/catalog/schema.ts";
import { TEMPLATES } from "../src/templates/templates.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { GATED_ENVELOPE_DESCRIPTOR_VA, verifyElf } from "../src/verify/elf.ts";
import { verifyLeafIr } from "../src/verify/shadow-ir.ts";
import { profileById } from "../src/verify/isa-profile.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { decodeWithOracle } from "../src/verify/oracle-x64.ts";
import { crossCheck } from "../src/verify/cross-check.ts";
import { X64_FEAT_CX16, requiredCpuFeaturesForInsns } from "../src/verify/isa-policy.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { guestBinaryPath } from "../src/host/guest-exec.ts";
import { collectHostFeatures } from "../src/host/cpu-features.ts";

function hexBytes(s: string): number[] {
  return s.trim().split(/\s+/).map((h) => Number.parseInt(h, 16));
}

function makeBufContract(opts: {
  readonly access: "read" | "write" | "readwrite";
  readonly align: 1 | 2 | 4 | 8 | 16 | 32 | 64;
  readonly spanBytes: number;
  readonly isaProfile?: string;
}): RoutineContract {
  return {
    schema: "zerolang-contract-v1",
    id: "test/atomic_buf",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: opts.isaProfile ?? "zerolang-func-v2+atomic",
    verification_mode: "self_verified",
    code_sha256: "sha256:" + "0".repeat(64),
    code_bytes: 16,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        {
          reg: "rdi",
          name: "buf",
          kind: "ptr",
          access: opts.access,
          regions: opts.access === "read" ? ["buf"] : ["arena"],
          span_bytes: { op: "const", value: opts.spanBytes },
          align: opts.align,
          nullable: false,
        },
      ],
      returns: [],
      clobbers: ["rax", "rcx", "rdx", "flags"],
      preserves: ["rbx", "rbp", "r12", "r13", "r14", "r15"],
      stack_bytes: 64,
      stack_align: 16,
    },
    memory: {
      side_effect_class: "mem_write",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination: {
      kind: "straight_line",
      max_iterations: null,
    },
  };
}

test("x86-64 +atomic admits bounded naturally aligned lock RMW ops and pause across func-v2+atomic and func-v3+atomic", () => {
  const atomicV2 = profileById("zerolang-func-v2+atomic")!;
  const atomicV3 = profileById("zerolang-func-v3+atomic")!;
  const rw8 = makeBufContract({ access: "readwrite", align: 8, spanBytes: 16 });
  const rw4 = makeBufContract({ access: "readwrite", align: 4, spanBytes: 8 });

  const cases: readonly { label: string; hex: string; contract: RoutineContract }[] = [
    { label: "lock add dword [rdi], eax", hex: "b8 01 00 00 00 f0 01 07 c3", contract: rw4 },
    { label: "lock sub dword [rdi], eax", hex: "b8 01 00 00 00 f0 29 07 c3", contract: rw4 },
    { label: "lock and dword [rdi], eax", hex: "b8 0f 00 00 00 f0 21 07 c3", contract: rw4 },
    { label: "lock or dword [rdi], eax", hex: "b8 01 00 00 00 f0 09 07 c3", contract: rw4 },
    { label: "lock xor dword [rdi], eax", hex: "b8 01 00 00 00 f0 31 07 c3", contract: rw4 },
    { label: "lock inc qword [rdi]", hex: "f0 48 ff 07 c3", contract: rw8 },
    { label: "lock dec qword [rdi]", hex: "f0 48 ff 0f c3", contract: rw8 },
    { label: "lock xadd dword [rdi], eax", hex: "b8 01 00 00 00 f0 0f c1 07 c3", contract: rw4 },
    { label: "lock xadd qword [rdi], rax", hex: "b8 01 00 00 00 f0 48 0f c1 07 c3", contract: rw8 },
    { label: "lock cmpxchg dword [rdi], ecx + pause", hex: "31 c0 b9 01 00 00 00 f0 0f b1 0f f3 90 c3", contract: rw4 },
    { label: "lock cmpxchg qword [rdi], rcx + pause", hex: "31 c0 b9 01 00 00 00 f0 48 0f b1 0f f3 90 c3", contract: rw8 },
    // Aligned local stack slot atomic: sub rsp, 24 (rsp 16-byte aligned); mov qword [rsp], 0; lock inc qword [rsp]; add rsp, 24; ret
    {
      label: "lock inc qword [rsp] on 16-byte aligned local slot",
      hex: "48 83 ec 18 48 c7 04 24 00 00 00 00 f0 48 ff 04 24 48 83 c4 18 c3",
      contract: rw8,
    },
  ];

  for (const c of cases) {
    const bytes = hexBytes(c.hex);
    const r2 = verifyLeaf(bytes, atomicV2, null, c.contract);
    assert.equal(r2.ok, true, `${c.label} (func-v2+atomic): ${r2.ok ? "" : r2.message}`);
    const r3 = verifyLeaf(bytes, atomicV3, null, c.contract);
    assert.equal(r3.ok, true, `${c.label} (func-v3+atomic): ${r3.ok ? "" : r3.message}`);
    const rIr = verifyLeafIr(bytes, atomicV2, null, c.contract);
    assert.equal(rIr.ok, true, `${c.label} (IR parity): ${rIr.ok ? "" : rIr.message}`);
  }
});

test("x86-64 +atomic fails closed on missing feature, unaligned address, read-only region, OOB span, permanently banned lock ops, and concurrent-havoc aliasing", () => {
  const atomicV2 = profileById("zerolang-func-v2+atomic")!;
  const atomicV3 = profileById("zerolang-func-v3+atomic")!;
  const plainV3 = profileById("zerolang-func-v3")!;
  const leafAtomic = profileById("zerolang-leaf-v1+atomic")!;

  const rw8 = makeBufContract({ access: "readwrite", align: 8, spanBytes: 16 });
  const rw4 = makeBufContract({ access: "readwrite", align: 4, spanBytes: 16 });
  const rw1 = makeBufContract({ access: "readwrite", align: 1, spanBytes: 16 });
  const ro8 = makeBufContract({ access: "read", align: 8, spanBytes: 16 });
  const rwShort = makeBufContract({ access: "readwrite", align: 8, spanBytes: 4 });

  // 1. Missing +atomic feature refuses lock RMW and pause!
  const xadd64 = hexBytes("b8 01 00 00 00 f0 48 0f c1 07 c3");
  const noAtomic = verifyLeaf(xadd64, plainV3, null, rw8);
  assert.equal(noAtomic.ok, false);
  if (!noAtomic.ok) assert.equal(noAtomic.code, "opcode-not-allowed");

  const pauseOnly = hexBytes("f3 90 c3");
  assert.equal(verifyLeaf(pauseOnly, plainV3).ok, false, "pause must be refused without +atomic");
  assert.equal(verifyLeaf(pauseOnly, leafAtomic).ok, false, "pause must be refused on leaf-v1+atomic");
  assert.equal(verifyLeaf(xadd64, leafAtomic, null, rw8).ok, false, "lock xadd must be refused on leaf-v1+atomic");

  // 2. Unaligned atomic accesses fail closed (`unaligned-memory-access`) in BOTH main and IR verifiers!
  //    (a) 8-byte atomic on 4-byte aligned pointer:
  const unalign4 = verifyLeaf(xadd64, atomicV2, null, rw4);
  assert.equal(unalign4.ok, false, "8-byte lock xadd on 4-byte aligned ptr must fail closed");
  if (!unalign4.ok) assert.equal(unalign4.code, "unaligned-memory-access");
  const unalign4Ir = verifyLeafIr(xadd64, atomicV2, null, rw4);
  assert.equal(unalign4Ir.ok, false, "IR verifier must also refuse unaligned 8-byte lock xadd");
  if (!unalign4Ir.ok) assert.equal(unalign4Ir.code, "unaligned-memory-access");

  //    (b) 4-byte atomic on 1-byte aligned pointer:
  const xadd32 = hexBytes("b8 01 00 00 00 f0 0f c1 07 c3");
  const unalign1 = verifyLeaf(xadd32, atomicV2, null, rw1);
  assert.equal(unalign1.ok, false, "4-byte lock xadd on 1-byte aligned ptr must fail closed");
  if (!unalign1.ok) assert.equal(unalign1.code, "unaligned-memory-access");

  //    (c) Misaligned displacement `[rdi+1]` on 8-byte aligned pointer:
  const unalignDisp = hexBytes("b8 01 00 00 00 f0 0f c1 47 01 c3"); // lock xadd dword [rdi+1], eax
  const unalignDispRes = verifyLeaf(unalignDisp, atomicV2, null, rw8);
  assert.equal(unalignDispRes.ok, false, "lock xadd [rdi+1] must fail alignment");
  if (!unalignDispRes.ok) assert.equal(unalignDispRes.code, "unaligned-memory-access");

  // 3. Read-only buffer refuses locked RMW!
  const roRes = verifyLeaf(xadd64, atomicV2, null, ro8);
  assert.equal(roRes.ok, false, "lock xadd on read-only buffer must fail closed");

  // 4. Out-of-bounds span (8-byte atomic into 4-byte buffer) fails closed!
  const oobRes = verifyLeaf(xadd64, atomicV2, null, rwShort);
  assert.equal(oobRes.ok, false, "8-byte lock xadd into 4-byte buffer must fail bounds");

  // 5. Permanently banned lock ops (`lock bts/btr/btc`, `lock adc/sbb`) stay refused even under +atomic;
  //    unlocked `xadd`/`cmpxchg` stay refused under frozen v1/v2 profiles (`func-v2+atomic`) and are
  //    admitted only as non-atomic single-threaded scalar RMW starting at `zerolang-func-v3`.
  for (const [label, hex] of [
    ["lock bts [rdi], rcx", "f0 48 0f ab 0f c3"],
    ["lock btr [rdi], rcx", "f0 48 0f b3 0f c3"],
    ["lock btc [rdi], rcx", "f0 48 0f bb 0f c3"],
    ["lock adc [rdi], eax", "f0 11 07 c3"],
    ["lock sbb [rdi], eax", "f0 19 07 c3"],
  ] as const) {
    const r = verifyLeaf(hexBytes(hex), atomicV3, null, rw8);
    assert.equal(r.ok, false, `${label} must stay permanently refused even with +atomic`);
    if (!r.ok) assert.equal(r.code, "opcode-not-allowed");
  }
  for (const [label, hex] of [
    ["unlocked xadd [rdi], rax", "48 0f c1 07 c3"],
    ["unlocked cmpxchg [rdi], rcx", "48 0f b1 0f c3"],
  ] as const) {
    const rV2 = verifyLeaf(hexBytes(hex), atomicV2, null, rw8);
    assert.equal(rV2.ok, false, `${label} must stay refused under func-v2+atomic`);
    if (!rV2.ok) assert.equal(rV2.code, "opcode-not-allowed");
    const rV3 = verifyLeaf(hexBytes(hex), plainV3, null, rw8);
    assert.equal(rV3.ok, true, `${label} must verify as non-atomic RMW under func-v3: ${rV3.ok ? "" : rV3.message}`);
  }

  // 6. Concurrent-havoc soundness: after `mov eax, 4; lock xadd qword [rdi], rax`, `rax` holds an
  //    unknown value loaded from concurrent memory (NOT 4!), so indexing `[rdi + rax]` without a
  //    fresh bounds check MUST fail closed!
  const havocLeak = hexBytes("b8 04 00 00 00 f0 48 0f c1 07 0f b6 04 07 c3");
  const havocRes = verifyLeaf(havocLeak, atomicV2, null, rw8);
  assert.equal(havocRes.ok, false, "lock xadd result must be widened to unknown before indexing");
});

test("cmpxchg leaves its source register whole, so an index built from it cannot look bounded", () => {
  const contract = makeBufContract({ access: "readwrite", align: 4, spanBytes: 8 });
  const profile = profileById("zerolang-func-v2+atomic");
  assert.ok(profile !== null, "atomic profile must exist");
  if (profile === null) return;

  // mov rcx, 0x1_0000_0000   ; the low 32 bits are zero, the upper half is not
  // lock cmpxchg [rdi], ecx  ; 32-bit source: ecx is an operand, never written
  // mov al, [rdi + rcx]      ; the same register indexes the 8-byte buffer
  // ret
  const bytes = hexBytes("48 b9 00 00 00 00 01 00 00 00 f0 0f b1 0f 8a 04 0f c3");
  const res = verifyLeaf(bytes, profile, null, contract);
  assert.equal(res.ok, false, "an index carrying the source register's upper bits must not look bounded");
  assert.match(res.code, /memory|bounds|read/);

  // Control: the same program with a source register whose value fits the buffer verifies, so the
  // refusal above is about the 32-bit form leaving the register alone, not about cmpxchg itself.
  const narrow = hexBytes("48 c7 c1 00 00 00 00 f0 0f b1 0f 8a 04 0f c3");
  const okRes = verifyLeaf(narrow, profile, null, contract);
  assert.equal(okRes.ok, true, okRes.code + ": " + okRes.message);
});

test("x86-64 +atomic+cx16 admits 16-byte aligned lock cmpxchg16b with exact rax,rdx,rcx,rbx tracking across main and IR verifiers", () => {
  const cx16V2 = profileById("zerolang-func-v2+atomic+cx16")!;
  const cx16V2Reordered = profileById("zerolang-func-v2+cx16+atomic")!;
  const cx16V3 = profileById("zerolang-func-v3+atomic+cx16")!;
  const cx16SimdV2 = profileById("zerolang-simd-v2+atomic+cx16")!;
  assert.equal(cx16V2.id, cx16V2Reordered.id);

  const rw16 = makeBufContract({ access: "readwrite", align: 16, spanBytes: 16, isaProfile: "zerolang-func-v2+atomic+cx16" });
  const rw32 = makeBufContract({ access: "readwrite", align: 16, spanBytes: 32, isaProfile: "zerolang-func-v2+atomic+cx16" });

  // Metadata + dual-decoder cross-check on `lock cmpxchg16b [rdi]`
  const singleBytes = hexBytes("f0 48 0f c7 0f c3");
  const dec = decodeLeaf(singleBytes);
  assert.equal(dec.ok, true, dec.ok ? "" : dec.message);
  if (dec.ok) {
    const insn = dec.insns[0]!;
    assert.equal(insn.opClass, "cmpxchg");
    assert.equal(insn.opName, "cmpxchg16b");
    assert.equal(insn.lockPrefix, true);
    assert.equal(insn.opWidth, 128);
    assert.equal(insn.flagEffect, "clobber");
    assert.equal(insn.formKey, "base:cmpxchg16b:mem:lock");
    assert.equal(insn.memAccess.length, 1);
    assert.equal(insn.memAccess[0]!.width, 16);
    assert.equal(insn.memAccess[0]!.kind, "readwrite");
    assert.equal(insn.memAccess[0]!.requiredAlign, 16);
    assert.deepEqual(insn.readsRegs, ["rax", "rdx", "rcx", "rbx", "rdi"]);
    assert.deepEqual(insn.writesRegs, ["rax", "rdx"]);
    assert.deepEqual(requiredCpuFeaturesForInsns(dec.insns, "linux-x86_64"), ["cx16"]);
    const cc = crossCheck(singleBytes, dec.insns);
    assert.equal(cc.ok, true, cc.ok ? "" : cc.message);
  }

  const cases: readonly { label: string; hex: string; contract: RoutineContract }[] = [
    {
      // push rbx; xor eax, eax; xor edx, edx; mov ecx, 1; mov ebx, 2; lock cmpxchg16b [rdi]; pop rbx; ret
      label: "lock cmpxchg16b [rdi] on 16-byte aligned 16B buffer",
      hex: "53 31 c0 31 d2 b9 01 00 00 00 bb 02 00 00 00 f0 48 0f c7 0f 5b c3",
      contract: rw16,
    },
    {
      // push rbx; xor eax, eax; xor edx, edx; mov ecx, 1; mov ebx, 2; lock cmpxchg16b [rdi+16]; pop rbx; ret
      label: "lock cmpxchg16b [rdi+16] on 16-byte aligned 32B buffer",
      hex: "53 31 c0 31 d2 b9 01 00 00 00 bb 02 00 00 00 f0 48 0f c7 4f 10 5b c3",
      contract: rw32,
    },
    {
      // push rbx; push r15; mov r15, rdi; xor eax, eax; xor edx, edx; mov ecx, 1; mov ebx, 2; lock cmpxchg16b [r15]; pop r15; pop rbx; ret
      label: "lock cmpxchg16b [r15] (REX.W + REX.B)",
      hex: "53 41 57 49 89 ff 31 c0 31 d2 b9 01 00 00 00 bb 02 00 00 00 f0 49 0f c7 0f 41 5f 5b c3",
      contract: rw16,
    },
    {
      // push rbx; mov r8d, 16; xor eax, eax; xor edx, edx; mov ecx, 1; mov ebx, 2; lock cmpxchg16b [rdi + r8]; pop rbx; ret
      label: "lock cmpxchg16b [rdi + r8] (REX.W + REX.X + SIB)",
      hex: "53 41 b8 10 00 00 00 31 c0 31 d2 b9 01 00 00 00 bb 02 00 00 00 f0 4a 0f c7 0c 07 5b c3",
      contract: {
        ...rw32,
        abi: {
          ...rw32.abi,
          clobbers: ["rax", "rcx", "rdx", "r8", "flags"],
        },
      },
    },
    {
      // sub rsp, 24 (entry residue 8 + 24 = 32 -> 16-byte aligned); mov qword [rsp], 0; mov qword [rsp+8], 0;
      // xor eax, eax; xor edx, edx; xor ecx, ecx; lock cmpxchg16b [rsp]; add rsp, 24; ret
      label: "lock cmpxchg16b [rsp] on 16-byte aligned local stack slot",
      hex: "48 83 ec 18 48 c7 04 24 00 00 00 00 48 c7 44 24 08 00 00 00 00 31 c0 31 d2 31 c9 f0 48 0f c7 0c 24 48 83 c4 18 c3",
      contract: rw16,
    },
    {
      // Control: rcx is read-only in cmpxchg16b, so xor ecx, ecx stays proven == 0 after lock cmpxchg16b [rdi]
      label: "rcx remains tracked across lock cmpxchg16b [rdi]",
      hex: "31 c0 31 d2 31 c9 f0 48 0f c7 0f 0f b6 04 0f c3",
      contract: rw16,
    },
  ];

  for (const c of cases) {
    const bytes = hexBytes(c.hex);
    for (const prof of [cx16V2, cx16V3, cx16SimdV2]) {
      const r = verifyLeaf(bytes, prof, null, c.contract);
      assert.equal(r.ok, true, `${c.label} (${prof.id}): ${r.ok ? "" : r.code + ": " + r.message}`);
    }
    const rIr = verifyLeafIr(bytes, cx16V2, null, c.contract);
    assert.equal(rIr.ok, true, `${c.label} (IR parity): ${rIr.ok ? "" : rIr.code + ": " + rIr.message}`);
  }
});

test("x86-64 lock cmpxchg16b fails closed on missing features, unlocked encoding, misalignment, OOB, read-only, havoc rax/rdx, callee-saved rbx, invalid encodings, and TLS", () => {
  const cx16V2 = profileById("zerolang-func-v2+atomic+cx16")!;
  const cx16Avx512V2 = profileById("zerolang-avx512-v2+atomic+cx16")!;
  const cx16TlsV2 = profileById("zerolang-func-v2+atomic+cx16+tls")!;
  const atomicOnly = profileById("zerolang-func-v2+atomic")!;
  const cx16Only = profileById("zerolang-func-v2+cx16")!;
  const leafCx16 = profileById("zerolang-leaf-v1+atomic+cx16")!;

  const rw16 = makeBufContract({ access: "readwrite", align: 16, spanBytes: 16, isaProfile: "zerolang-func-v2+atomic+cx16" });
  const rw32 = makeBufContract({ access: "readwrite", align: 16, spanBytes: 32, isaProfile: "zerolang-func-v2+atomic+cx16" });
  const rw8 = makeBufContract({ access: "readwrite", align: 8, spanBytes: 16, isaProfile: "zerolang-func-v2+atomic+cx16" });
  const rwShort = makeBufContract({ access: "readwrite", align: 16, spanBytes: 8, isaProfile: "zerolang-func-v2+atomic+cx16" });
  const ro16 = makeBufContract({ access: "read", align: 16, spanBytes: 16, isaProfile: "zerolang-func-v2+atomic+cx16" });

  const cas16 = hexBytes("53 31 c0 31 d2 b9 01 00 00 00 bb 02 00 00 00 f0 48 0f c7 0f 5b c3");

  // 1. Feature gating: requires BOTH +atomic AND +cx16, and non-leaf base profile
  for (const [label, prof] of [
    ["func-v2+atomic (missing +cx16)", atomicOnly],
    ["func-v2+cx16 (missing +atomic)", cx16Only],
    ["leaf-v1+atomic+cx16 (pure leaf)", leafCx16],
  ] as const) {
    const r = verifyLeaf(cas16, prof, null, rw16);
    assert.equal(r.ok, false, `${label} must refuse lock cmpxchg16b`);
    if (!r.ok) assert.equal(r.code, "opcode-not-allowed");
  }

  // 2. Mandatory lock prefix: unlocked cmpxchg16b is permanently refused even under +atomic+cx16
  const unlockedCas16 = hexBytes("53 31 c0 31 d2 b9 01 00 00 00 bb 02 00 00 00 48 0f c7 0f 5b c3");
  for (const prof of [cx16V2, cx16Avx512V2]) {
    const r = verifyLeaf(unlockedCas16, prof, null, rw16);
    assert.equal(r.ok, false, `unlocked cmpxchg16b must be refused in ${prof.id}`);
    if (!r.ok) assert.equal(r.code, "opcode-not-allowed");
  }

  // 3. Mandatory 16-byte alignment (`#GP` prevention): 8-byte aligned pointer, +8 disp, and 8-byte aligned stack slot
  const unalignPtr = verifyLeaf(cas16, cx16V2, null, rw8);
  assert.equal(unalignPtr.ok, false, "lock cmpxchg16b on 8-byte aligned pointer must fail closed");
  if (!unalignPtr.ok) assert.equal(unalignPtr.code, "unaligned-memory-access");
  const unalignPtrIr = verifyLeafIr(cas16, cx16V2, null, rw8);
  assert.equal(unalignPtrIr.ok, false, "IR verifier must refuse 8-byte aligned lock cmpxchg16b");
  if (!unalignPtrIr.ok) assert.equal(unalignPtrIr.code, "unaligned-memory-access");

  const unalignDisp = hexBytes("53 31 c0 31 d2 b9 01 00 00 00 bb 02 00 00 00 f0 48 0f c7 4f 08 5b c3");
  const unalignDispRes = verifyLeaf(unalignDisp, cx16V2, null, rw32);
  assert.equal(unalignDispRes.ok, false, "lock cmpxchg16b [rdi+8] must fail 16-byte alignment");
  if (!unalignDispRes.ok) assert.equal(unalignDispRes.code, "unaligned-memory-access");

  // sub rsp, 16 -> entry residue 8 + 16 = 24 (only 8-byte aligned)
  const unalignStack = hexBytes("48 83 ec 10 48 c7 04 24 00 00 00 00 48 c7 44 24 08 00 00 00 00 31 c0 31 d2 31 c9 f0 48 0f c7 0c 24 48 83 c4 10 c3");
  const unalignStackRes = verifyLeaf(unalignStack, cx16V2, null, rw16);
  assert.equal(unalignStackRes.ok, false, "lock cmpxchg16b [rsp] on 8-byte aligned stack slot must fail closed");
  if (!unalignStackRes.ok) assert.equal(unalignStackRes.code, "unaligned-memory-access");

  // 4. Out-of-bounds span (16B write into 8B buffer) and read-only buffer
  const oobRes = verifyLeaf(cas16, cx16V2, null, rwShort);
  assert.equal(oobRes.ok, false, "16-byte lock cmpxchg16b into 8-byte buffer must fail bounds");
  const roRes = verifyLeaf(cas16, cx16V2, null, ro16);
  assert.equal(roRes.ok, false, "lock cmpxchg16b on read-only buffer must fail closed");

  // 5. Concurrent-havoc soundness for BOTH rax and rdx (both overwritten with loaded m128 on CAS failure!)
  const havocRax = hexBytes("31 c0 31 d2 31 c9 f0 48 0f c7 0f 0f b6 04 07 c3");
  assert.equal(verifyLeaf(havocRax, cx16V2, null, rw16).ok, false, "rax must be widened to top after lock cmpxchg16b");
  assert.equal(verifyLeafIr(havocRax, cx16V2, null, rw16).ok, false, "IR verifier must widen rax to top after lock cmpxchg16b");

  const havocRdx = hexBytes("31 c0 31 d2 31 c9 f0 48 0f c7 0f 0f b6 04 17 c3");
  assert.equal(verifyLeaf(havocRdx, cx16V2, null, rw16).ok, false, "rdx must be widened to top after lock cmpxchg16b");
  assert.equal(verifyLeafIr(havocRdx, cx16V2, null, rw16).ok, false, "IR verifier must widen rdx to top after lock cmpxchg16b");

  // 6. Clobber and callee-saved register discipline: omitting rdx from clobbers OR clobbering rbx without save/restore
  const noRdxClobber: RoutineContract = {
    ...rw16,
    abi: {
      ...rw16.abi,
      clobbers: ["rax", "rcx", "flags"],
    },
  };
  assert.equal(verifyLeaf(cas16, cx16V2, null, noRdxClobber).ok, false, "omitting rdx from abi.clobbers must fail closed");

  const clobberedRbx = hexBytes("31 c0 31 d2 b9 01 00 00 00 bb 02 00 00 00 f0 48 0f c7 0f c3");
  assert.equal(verifyLeaf(clobberedRbx, cx16V2, null, rw16).ok, false, "unsaved rbx write before lock cmpxchg16b must fail closed");

  // 7. Segment-prefixed TLS accesses remain refused even under +tls
  for (const [label, hex] of [
    ["fs: lock cmpxchg16b [rdi]", "64 f0 48 0f c7 0f c3"],
    ["gs: lock cmpxchg16b [rdi]", "65 f0 48 0f c7 0f c3"],
  ] as const) {
    const r = verifyLeaf(hexBytes(hex), cx16TlsV2, null, rw16);
    assert.equal(r.ok, false, `${label} must remain refused`);
    if (!r.ok) assert.equal(r.code, "opcode-not-allowed");
  }

  // 8. Invalid 0f c7 encodings refused by BOTH primary decoder and independent oracle
  const badEncodings: readonly [string, string][] = [
    ["cmpxchg8b (missing REX.W)", "0f c7 0f c3"],
    ["lock cmpxchg8b (missing REX.W)", "f0 0f c7 0f c3"],
    ["register operand mod=3", "f0 48 0f c7 c8 c3"],
    ["unlocked register operand mod=3", "48 0f c7 c8 c3"],
    ["wrong /reg group /0", "f0 48 0f c7 07 c3"],
    ["wrong /reg group /2", "f0 48 0f c7 17 c3"],
    ["wrong /reg group /6 (rdrand-like)", "48 0f c7 37 c3"],
    ["redundant REX.R", "f0 4c 0f c7 0f c3"],
    ["redundant REX.X without SIB", "f0 4a 0f c7 0f c3"],
    ["redundant REX.B on RIP-relative", "f0 49 0f c7 0d 00 00 00 00 c3"],
    ["66 prefix with REX.W", "66 48 0f c7 0f c3"],
    ["lock + 66 prefix", "f0 66 48 0f c7 0f c3"],
    ["f2 prefix", "f2 48 0f c7 0f c3"],
    ["f3 prefix", "f3 48 0f c7 0f c3"],
    ["truncated ModRM", "f0 48 0f c7"],
  ];
  for (const [label, hex] of badEncodings) {
    const bytes = hexBytes(hex);
    assert.equal(decodeLeaf(bytes).ok, false, `primary decoder must refuse ${label}`);
    assert.equal(decodeWithOracle(bytes).ok, false, `oracle decoder must refuse ${label}`);
  }
});

test("elf64-pie-gated enforces X64_FEAT_CX16 CPUID gate for lock cmpxchg16b and executes live on cx16 hosts", () => {
  const tpl = TEMPLATES.find((t) => t.name === "elf64-pie-gated") ?? null;
  assert.ok(tpl !== null && tpl.envelope_hex !== null && tpl.envelope_offset !== null);
  if (tpl === null || tpl.envelope_hex === null || tpl.envelope_offset === null) return;

  // push rbx; sub rsp, 16; mov qword [rsp], 0; mov qword [rsp+8], 0;
  // xor eax, eax; xor edx, edx; mov ebx, 7; mov ecx, 42;
  // lock cmpxchg16b [rsp]; mov rax, [rsp]; add rax, [rsp+8]; add rsp, 16; pop rbx; ret -> 49
  const leafHex =
    "53 48 83 ec 10 48 c7 04 24 00 00 00 00 48 c7 44 24 08 00 00 00 00 " +
    "31 c0 31 d2 bb 07 00 00 00 b9 2a 00 00 00 f0 48 0f c7 0c 24 " +
    "48 8b 04 24 48 03 44 24 08 48 83 c4 10 5b c3";
  const leaf = hexBytes(leafHex);
  const hdrParsed = parseHexInput(tpl.header_hex);
  const envParsed = parseHexInput(tpl.envelope_hex);
  assert.equal(hdrParsed.ok, true);
  assert.equal(envParsed.ok, true);
  if (!hdrParsed.ok || !envParsed.ok) return;
  const hdr = hdrParsed.bytes;
  const env = envParsed.bytes;

  const buildGated = (maskLo: number): number[] => {
    const img = new Array<number>(tpl.image_size).fill(0);
    for (let i = 0; i < hdr.length; i++) img[i] = hdr[i]!;
    for (let i = 0x1000; i < 0x2000; i++) img[i] = 0xcc;
    for (let i = 0; i < env.length; i++) img[tpl.envelope_offset! + i] = env[i]!;
    for (let i = 0; i < leaf.length; i++) img[tpl.file_offset + i] = leaf[i]!;
    img[GATED_ENVELOPE_DESCRIPTOR_VA] = maskLo & 0xff;
    img[GATED_ENVELOPE_DESCRIPTOR_VA + 1] = (maskLo >>> 8) & 0xff;
    img[GATED_ENVELOPE_DESCRIPTOR_VA + 2] = (maskLo >>> 16) & 0xff;
    img[GATED_ENVELOPE_DESCRIPTOR_VA + 3] = (maskLo >>> 24) & 0xff;
    return img;
  };

  const cx16Profile = profileById("zerolang-func-v2+atomic+cx16")!;
  const ranges = [{ range_id: "leaf_main", file_offset: 0x1300, capacity: 3328, used_length: leaf.length, allowed_edges: [] }];

  // Positive: .rodata declares X64_FEAT_CX16 -> verifyElf passes
  const goodImg = buildGated(X64_FEAT_CX16);
  const goodVer = verifyElf(goodImg, { arch: X86_64_ARCH, profile: cx16Profile, ranges });
  assert.equal(goodVer.ok, true, `${goodVer.code}: ${goodVer.message}`);

  // Negative: .rodata omits X64_FEAT_CX16 (mask 0) -> verifyElf fails closed with elf-missing-cpu-gate
  const badImg = buildGated(0);
  const badVer = verifyElf(badImg, { arch: X86_64_ARCH, profile: cx16Profile, ranges });
  assert.equal(badVer.ok, false, "lock cmpxchg16b without X64_FEAT_CX16 gate must fail closed");
  assert.equal(badVer.code, "elf-missing-cpu-gate");

  // Live execution on Linux x86-64 hosts with cx16: confirms 128-bit CAS stores 7 + 42 = 49 ("49\n" = 34390a)
  const bin = guestBinaryPath();
  const host = collectHostFeatures();
  if (bin !== "" && process.platform === "linux" && process.arch === "x64" && host.ok && host.features.includes("cx16")) {
    const dir = mkdtempSync(join(tmpdir(), "zl-cx16-live-"));
    try {
      const inPath = join(dir, "in.bin");
      const elfPath = join(dir, "cx16.elf");
      writeFileSync(inPath, Uint8Array.from([1]));
      writeFileSync(elfPath, Uint8Array.from(goodImg));
      const res = spawnSync(bin, ["--elf", elfPath, "--stdin", inPath, "--allow-no-namespaces"], { encoding: "utf8" });
      assert.equal(res.status, 0, `cx16 gated ELF failed: ${res.stdout} ${res.stderr}`);
      const parsed = JSON.parse(res.stdout.trim()) as { ok: boolean; exit: number; stdout: string };
      assert.equal(parsed.ok, true);
      assert.equal(parsed.exit, 0);
      assert.equal(parsed.stdout, "34390a");
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});
