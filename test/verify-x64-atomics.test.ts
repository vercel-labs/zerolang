import { test } from "node:test";
import assert from "node:assert/strict";

import type { RoutineContract } from "../src/catalog/schema.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { verifyLeafIr } from "../src/verify/shadow-ir.ts";
import { profileById } from "../src/verify/isa-profile.ts";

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
