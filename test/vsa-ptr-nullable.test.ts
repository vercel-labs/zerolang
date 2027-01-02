import { test } from "node:test";
import assert from "node:assert/strict";

import type { RoutineContract } from "../src/catalog/schema.ts";
import { archById } from "../src/arch/descriptor.ts";
import {
  MAX_PTR_BASES,
  emptyFrame,
  isPtr,
  joinState,
  joinVal,
  noWritten,
  ptrBases,
  ptrIsAmbiguous,
  ptrVal,
  sanitizeMultiBasePtr,
  topVal,
  valLeq,
  widenState,
  type FlowState,
  type PtrVal,
  type RegVal,
} from "../src/verify/domain.ts";
import type { CallContext } from "../src/verify/calls.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { LEAF_ARM64_PROFILE } from "../src/verify/isa-arm64.ts";
import { LEAF_PROFILE } from "../src/verify/isa-profile.ts";
import { verifyLeafShadow } from "../src/verify/shadow-ir.ts";

const VALID_SHA = "sha256:" + "a".repeat(64);
const X64_ARCH = archById("linux-x86_64")!;

function hexBytes(hex: string): number[] {
  return hex
    .trim()
    .split(/\s+/)
    .map((b) => Number.parseInt(b, 16));
}

function makeFlowState(
  regs: RegVal[],
  regions: FlowState["regions"],
  lenLo: number = 0,
  lenHi: number = 4096,
  lengthRegion: string = "buf",
): FlowState {
  const padded = regs.slice();
  while (padded.length < 16) padded.push(topVal());
  return {
    regs: padded,
    lenLo,
    lenHi,
    lengthRegion,
    regions,
    frame: emptyFrame(),
    flags: null,
    written: noWritten(16),
  };
}

function makeX64Contract(
  id: string,
  params: RoutineContract["abi"]["params"],
  returns: RoutineContract["abi"]["returns"],
  stackBytes: number = 0,
  clobbers?: string[],
  preserves?: string[],
): RoutineContract {
  return {
    schema: "zerolang-contract-v2",
    id,
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: "zerolang-leaf-v1",
    verification_mode: "self_verified",
    code_sha256: VALID_SHA,
    code_bytes: 16,
    rodata: null,
    abi: {
      params,
      returns,
      clobbers: clobbers ?? ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
      preserves: preserves ?? ["rbx", "rbp", "r12", "r13", "r14", "r15"],
      stack_bytes: stackBytes,
      stack_align: 8,
    },
    memory: {
      side_effect_class: "pure",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination: { kind: "straight_line", max_iterations: null },
    allowed_entry_offsets: [0],
  };
}

function makeArm64Contract(
  id: string,
  params: RoutineContract["abi"]["params"],
  returns: RoutineContract["abi"]["returns"],
  stackBytes: number = 0,
  clobbers?: string[],
  preserves?: string[],
): RoutineContract {
  return {
    schema: "zerolang-contract-v2",
    id,
    version: "0.0.0",
    target: "linux-aarch64",
    isa_profile: "zerolang-leaf-arm64-v1",
    verification_mode: "self_verified",
    code_sha256: VALID_SHA,
    code_bytes: 16,
    rodata: null,
    abi: {
      params,
      returns,
      clobbers: clobbers ?? [
        "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17", "flags",
      ],
      preserves: preserves ?? ["x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30"],
      stack_bytes: stackBytes,
      stack_align: 16,
    },
    memory: {
      side_effect_class: "pure",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination: { kind: "straight_line", max_iterations: null },
    allowed_entry_offsets: [0],
  };
}

function assertShadowOk(
  id: string,
  hex: string,
  profile: typeof LEAF_PROFILE = LEAF_PROFILE,
  callCtx: CallContext | null = null,
  contract: RoutineContract | null = null,
): void {
  const shadow = verifyLeafShadow(id, hexBytes(hex), profile, callCtx, contract);
  assert.equal(shadow.diff, null, `${id}: shadow diff ${JSON.stringify(shadow.diff)}`);
  assert.equal(shadow.oldResult.ok, true, `${id}: ${shadow.oldResult.code}: ${shadow.oldResult.message}`);
  assert.equal(shadow.irResult.ok, true, `${id}: IR ${shadow.irResult.code}: ${shadow.irResult.message}`);
}

function assertShadowRefused(
  id: string,
  hex: string,
  expectedCode: string,
  profile: typeof LEAF_PROFILE = LEAF_PROFILE,
  callCtx: CallContext | null = null,
  contract: RoutineContract | null = null,
): string {
  const shadow = verifyLeafShadow(id, hexBytes(hex), profile, callCtx, contract);
  assert.equal(shadow.diff, null, `${id}: shadow diff ${JSON.stringify(shadow.diff)}`);
  assert.equal(shadow.oldResult.ok, false, `${id}: expected refusal (${expectedCode}) but accepted`);
  assert.equal(shadow.oldResult.code, expectedCode, `${id}: got ${shadow.oldResult.code} (${shadow.oldResult.message})`);
  return shadow.oldResult.message;
}

test("domain VSA multi-base pointer join unions finite bases, drops mismatched length relations, and widens soundly", () => {
  const pA = ptrVal(0, 4, -1, "bufA", false);
  const pB = ptrVal(2, 8, -4, "bufB", false);
  const joined = joinVal(pA, pB);
  assert.equal(isPtr(joined), true);
  const jp = joined as PtrVal;
  assert.deepEqual(ptrBases(jp), ["bufA", "bufB"]);
  assert.equal(ptrIsAmbiguous(jp), true);
  assert.equal(jp.offLo, 0);
  assert.equal(jp.offHi, 8);
  assert.equal(jp.maxOffMinusLen, -1);
  assert.equal(jp.nullable, false);
  assert.equal(valLeq(pA, jp), true);
  assert.equal(valLeq(pB, jp), true);

  // One arm missing maxOffMinusLen drops maxOffMinusLen to null.
  const pBNoRel = ptrVal(0, 8, null, "bufB", false);
  const jNoRel = joinVal(pA, pBNoRel) as PtrVal;
  assert.equal(jNoRel.tag, "ptr");
  assert.deepEqual(ptrBases(jNoRel), ["bufA", "bufB"]);
  assert.equal(jNoRel.maxOffMinusLen, null);

  // joinState drops maxOffMinusLen when any alternative base is unrelated to lengthRegion.
  const regionsMixed: FlowState["regions"] = [
    { id: "bufA", lenLo: 0, lenHi: 4096, writable: false, related: true, drivers: ["rdx"], baseAlign: 1 },
    { id: "bufB", lenLo: 16, lenHi: 16, writable: false, related: false, drivers: [], baseAlign: 1 },
  ];
  const stA = makeFlowState([ptrVal(0, 4, -1, "bufA")], regionsMixed, 0, 4096, "bufA");
  const stB = makeFlowState([ptrVal(0, 4, -1, "bufB")], regionsMixed, 0, 4096, "bufA");
  const stJoined = joinState(stA, stB, X64_ARCH);
  assert.notEqual(stJoined, null);
  const stPtr = stJoined!.regs[0] as PtrVal;
  assert.equal(stPtr.tag, "ptr");
  assert.deepEqual(ptrBases(stPtr), ["bufA", "bufB"]);
  assert.equal(stPtr.maxOffMinusLen, null);

  // sanitizeMultiBasePtr keeps maxOffMinusLen only when every alternative base is related & unit scale.
  const regionsBothRelated: FlowState["regions"] = [
    { id: "bufA", lenLo: 0, lenHi: 4096, writable: false, related: true, drivers: ["rdx"], baseAlign: 1 },
    { id: "bufB", lenLo: 0, lenHi: 4096, writable: false, related: true, drivers: ["rdx"], baseAlign: 1 },
  ];
  const stRel = makeFlowState([jp], regionsBothRelated, 0, 4096, "bufA");
  const cleanRel = sanitizeMultiBasePtr(stRel, jp, X64_ARCH) as PtrVal;
  assert.equal(cleanRel.maxOffMinusLen, -1);

  // Exceeding MAX_PTR_BASES fails closed to topVal().
  let acc: RegVal = ptrVal(0, 0, null, "r0");
  for (let i = 1; i < MAX_PTR_BASES; i++) {
    acc = joinVal(acc, ptrVal(0, 0, null, `r${String(i)}`));
    assert.equal(isPtr(acc), true);
  }
  const overflowed = joinVal(acc, ptrVal(0, 0, null, "rOverflow"));
  assert.equal(overflowed.tag, "top");

  // Widening across growing base sets preserves both bases, drops unrelated maxOffMinusLen, and stays monotone.
  const wSt = widenState(stA, stB, null, 8192, null, 4096, X64_ARCH);
  assert.notEqual(wSt, null);
  const wStPtr = wSt!.regs[0] as PtrVal;
  assert.equal(wStPtr.tag, "ptr");
  assert.deepEqual(ptrBases(wStPtr), ["bufA", "bufB"]);
  assert.equal(wStPtr.maxOffMinusLen, null);
  assert.equal(valLeq(stA.regs[0] as RegVal, wStPtr), true);
  assert.equal(valLeq(stB.regs[0] as RegVal, wStPtr), true);

  // Widening with both related bases retains maxOffMinusLen when non-growing and stays monotone.
  const stRelA = makeFlowState([pA], regionsBothRelated, 0, 4096, "bufA");
  const stRelB = makeFlowState([pB], regionsBothRelated, 0, 4096, "bufA");
  const wRel = widenState(stRelA, stRelB, null, 8192, null, 4096, X64_ARCH);
  assert.notEqual(wRel, null);
  const wRelPtr = wRel!.regs[0] as PtrVal;
  assert.equal(wRelPtr.tag, "ptr");
  assert.deepEqual(ptrBases(wRelPtr), ["bufA", "bufB"]);
  assert.equal(wRelPtr.maxOffMinusLen, -1);
  assert.equal(valLeq(pA, wRelPtr), true);
  assert.equal(valLeq(pB, wRelPtr), true);
});

test("x86-64 multi-base VSA pointer join accepts safe conditional selection (branch + cmov) and rejects OOB or RO write", () => {
  const twoBufContract = makeX64Contract(
    "test/select_buf",
    [
      { reg: "rdi", name: "a", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 16 }, align: 1, nullable: false },
      { reg: "rsi", name: "b", kind: "ptr", access: "read", regions: ["scratch"], span_bytes: { op: "const", value: 32 }, align: 1, nullable: false },
      { reg: "rdx", name: "cond", kind: "int", width: 64, signed: false, min: 0, max: 1 },
    ],
    [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
  );

  // Positive 1: branch merge `p = cond ? bufA : bufB; return *p`
  // test edx, edx; jz +5; mov rax, rdi; jmp +3; mov rax, rsi; movzx eax, byte [rax]; ret
  assertShadowOk("x64-vsa-branch-select", "85 d2 74 05 48 89 f8 eb 03 48 89 f0 0f b6 00 c3", LEAF_PROFILE, null, twoBufContract);

  // Positive 2: branchless `cmove` `mov rax, rdi; test edx, edx; cmove rax, rsi; movzx eax, byte [rax]; ret`
  assertShadowOk("x64-vsa-cmov-select", "48 89 f8 85 d2 48 0f 44 c6 0f b6 00 c3", LEAF_PROFILE, null, twoBufContract);

  // Positive 3: shared symbolic length `L` (`buf` and `scratch` both span `param rdx`, `rcx < rdx`):
  const sharedSymContract = makeX64Contract(
    "test/select_sym",
    [
      { reg: "rdi", name: "a", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "rdx" }, align: 1, nullable: false },
      { reg: "rsi", name: "b", kind: "ptr", access: "read", regions: ["scratch"], span_bytes: { op: "param", reg: "rdx" }, align: 1, nullable: false },
      { reg: "rdx", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      { reg: "rcx", name: "idx", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      { reg: "r8", name: "cond", kind: "int", width: 64, signed: false, min: 0, max: 1 },
    ],
    [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
  );
  // cmp rcx, rdx; jae +20; add rdi, rcx; add rsi, rcx; mov rax, rdi; test r8d, r8d; cmove rax, rsi; movzx eax, byte [rax]; ret; xor eax, eax; ret
  const symSelectHex = "48 39 d1 73 14 48 01 cf 48 01 ce 48 89 f8 45 85 c0 48 0f 44 c6 0f b6 00 c3 31 c0 c3";
  assertShadowOk("x64-vsa-sym-shared-len", symSelectHex, LEAF_PROFILE, null, sharedSymContract);

  // Negative 1: OOB on the smaller candidate (`buf` is 16B, `scratch` is 32B, read `[rax + 16]`):
  assertShadowRefused("x64-vsa-oob-smaller", "48 89 f8 85 d2 48 0f 44 c6 0f b6 40 10 c3", "illegal-memory-access", LEAF_PROFILE, null, twoBufContract);

  // Negative 2: writing through a multi-base pointer when one candidate (`buf`) is read-only:
  const writeMixedContract = makeX64Contract(
    "test/select_write_ro",
    [
      { reg: "rdi", name: "a", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 16 }, align: 1, nullable: false },
      { reg: "rsi", name: "b", kind: "ptr", access: "write", regions: ["scratch"], span_bytes: { op: "const", value: 32 }, align: 1, nullable: false },
      { reg: "rdx", name: "cond", kind: "int", width: 64, signed: false, min: 0, max: 1 },
    ],
    [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 0 }],
  );
  // mov rax, rdi; test edx, edx; cmove rax, rsi; mov byte [rax], 0; xor eax, eax; ret
  assertShadowRefused("x64-vsa-write-ro", "48 89 f8 85 d2 48 0f 44 c6 c6 00 00 31 c0 c3", "illegal-memory-access", LEAF_PROFILE, null, writeMixedContract);

  // Negative 3: `buf` is length-related (`param rdx`) while `scratch` is unrelated fixed 8B -> drops maxOffMinusLen!
  const unrelatedSymContract = makeX64Contract(
    "test/select_unrelated",
    [
      { reg: "rdi", name: "a", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "rdx" }, align: 1, nullable: false },
      { reg: "rsi", name: "b", kind: "ptr", access: "read", regions: ["scratch"], span_bytes: { op: "const", value: 8 }, align: 1, nullable: false },
      { reg: "rdx", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      { reg: "rcx", name: "idx", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      { reg: "r8", name: "cond", kind: "int", width: 64, signed: false, min: 0, max: 1 },
    ],
    [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
  );
  assertShadowRefused("x64-vsa-unrelated-len", symSelectHex, "illegal-memory-access", LEAF_PROFILE, null, unrelatedSymContract);
});

test("AArch64 multi-base VSA pointer join with csel accepts in-bounds reads and rejects OOB on smaller candidate", () => {
  const armTwoBuf = makeArm64Contract(
    "test/arm_select_buf",
    [
      { reg: "x0", name: "a", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 16 }, align: 1, nullable: false },
      { reg: "x1", name: "b", kind: "ptr", access: "read", regions: ["scratch"], span_bytes: { op: "const", value: 32 }, align: 1, nullable: false },
      { reg: "x2", name: "cond", kind: "int", width: 64, signed: false, min: 0, max: 1 },
    ],
    [{ reg: "x0", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
  );

  // cmp w2, #0; csel x0, x0, x1, ne; ldrb w0, [x0]; ret
  assertShadowOk("arm64-vsa-csel-ok", "5f 00 00 71 00 10 81 9a 00 00 40 39 c0 03 5f d6", LEAF_ARM64_PROFILE, null, armTwoBuf);

  // ldrb w0, [x0, #16] is OOB on 16-byte `buf`
  assertShadowRefused("arm64-vsa-csel-oob", "5f 00 00 71 00 10 81 9a 00 40 40 39 c0 03 5f d6", "illegal-memory-access", LEAF_ARM64_PROFILE, null, armTwoBuf);
});

test("single-base ptr - ptr computes bounded offset difference on x86-64 and AArch64 and fails closed on distinct/ambiguous/underflowing pointers", () => {
  const lenReturnContract = makeX64Contract(
    "test/ptr_sub_len",
    [
      { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "rsi" }, align: 1, nullable: false },
      { reg: "rsi", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    [{ reg: "rax", name: "dist", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
  );

  // Positive 1: `mov rax, rdi; add rax, rsi; sub rax, rdi; ret` -> dist in [0, 4096], maxMinusLen = 0
  assertShadowOk("x64-ptr-sub-end", "48 89 f8 48 01 f0 48 29 f8 c3", LEAF_PROFILE, null, lenReturnContract);

  // Positive 2: `sub ptr, base` preserves `maxMinusLen`, allowing indexed read `[rdi + rax]`:
  // cmp rsi, 1; jb +15; lea rax, [rdi + 1]; sub rax, rdi; dec rax; movzx eax, byte [rdi + rax]; ret; xor eax, eax; ret
  assertShadowOk("x64-ptr-sub-read", "48 83 fe 01 72 0f 48 8d 47 01 48 29 f8 48 ff c8 0f b6 04 07 c3 31 c0 c3", LEAF_PROFILE, null, lenReturnContract);

  // Negative 1: subtracting pointers from two distinct bases fails closed to `top` (refused by bounded return):
  const twoPtrBoundedRet = makeX64Contract(
    "test/ptr_sub_distinct",
    [
      { reg: "rdi", name: "a", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 16 }, align: 1, nullable: false },
      { reg: "rsi", name: "b", kind: "ptr", access: "read", regions: ["scratch"], span_bytes: { op: "const", value: 16 }, align: 1, nullable: false },
      { reg: "rdx", name: "cond", kind: "int", width: 64, signed: false, min: 0, max: 1 },
    ],
    [{ reg: "rax", name: "dist", kind: "int", width: 64, signed: false, min: 0, max: 16 }],
  );
  assertShadowRefused("x64-ptr-sub-distinct", "48 89 f0 48 29 f8 c3", "return-value", LEAF_PROFILE, null, twoPtrBoundedRet);

  // Negative 2: subtracting two multi-base VSA pointers with the SAME ambiguous base set `{buf, scratch}` MUST fail closed!
  assertShadowRefused(
    "x64-ptr-sub-ambiguous",
    "48 89 f8 85 d2 48 0f 44 c6 48 89 f9 48 0f 44 ce 48 29 c8 c3",
    "return-value",
    LEAF_PROFILE,
    null,
    twoPtrBoundedRet,
  );

  // Negative 3: potentially underflowing same-base subtraction (`rdi - (rdi + rsi)` when rsi >= 0) fails closed!
  assertShadowRefused("x64-ptr-sub-underflow", "48 89 f8 48 01 f7 48 29 f8 c3", "return-value", LEAF_PROFILE, null, lenReturnContract);

  // Positive 3 (AArch64): `add x2, x0, x1; sub x0, x2, x0; ret`
  const armLenRet = makeArm64Contract(
    "test/arm_ptr_sub_len",
    [
      { reg: "x0", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "x1" }, align: 1, nullable: false },
      { reg: "x1", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    [{ reg: "x0", name: "dist", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
  );
  assertShadowOk("arm64-ptr-sub-end", "02 00 01 8b 40 00 00 cb c0 03 5f d6", LEAF_ARM64_PROFILE, null, armLenRet);

  // Negative 4 (AArch64): distinct bases `sub x0, x1, x0; ret` fails closed!
  const armTwoPtr = makeArm64Contract(
    "test/arm_ptr_sub_distinct",
    [
      { reg: "x0", name: "a", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 16 }, align: 1, nullable: false },
      { reg: "x1", name: "b", kind: "ptr", access: "read", regions: ["scratch"], span_bytes: { op: "const", value: 16 }, align: 1, nullable: false },
    ],
    [{ reg: "x0", name: "dist", kind: "int", width: 64, signed: false, min: 0, max: 16 }],
  );
  assertShadowRefused("arm64-ptr-sub-distinct", "20 00 00 cb c0 03 5f d6", "return-value", LEAF_ARM64_PROFILE, null, armTwoPtr);
});

test("single-base unsigned cmp ptr, end refines bounds on x86-64 and AArch64 and rejects signed/distinct/ambiguous compares", () => {
  // Positive 1 (x86-64): `lea rdx, [rdi + rsi]; cmp rdi, rdx; jae done; movzx eax, byte [rdi]; ret; done: xor eax, eax; ret`
  assertShadowOk("x64-cmp-ptr-end-guard", "48 8d 14 37 48 39 d7 73 04 0f b6 07 c3 31 c0 c3", LEAF_PROFILE);

  // Positive 2 (x86-64 aligned 8-byte step): `and rsi, -8; lea rdx, [rdi + rsi]; cmp rdi, rdx; jae done; mov rax, qword [rdi]; ret; done: xor eax, eax; ret`
  assertShadowOk("x64-cmp-ptr-end-align8", "48 83 e6 f8 48 8d 14 37 48 39 d7 73 04 48 8b 07 c3 31 c0 c3", LEAF_PROFILE);

  // Positive 3 (x86-64 loop where `rdi` widens across iterations and ONLY `cmp rdi, rdx; jae done` proves `[rdi]` in bounds):
  // xor eax, eax; lea rdx, [rdi + rsi]; mov ecx, 4096;
  // loop: cmp rdi, rdx; jae done; movzx r8d, byte [rdi]; add rax, r8; inc rdi; dec rcx; jnz loop; done: ret
  const ptrEndLoopHex = "31 c0 48 8d 14 37 b9 00 10 00 00 48 39 d7 73 0f 44 0f b6 07 4c 01 c0 48 ff c7 48 ff c9 75 ec c3";
  assertShadowOk("x64-cmp-ptr-end-loop", ptrEndLoopHex, LEAF_PROFILE);

  // Negative 1 (x86-64 signed comparison `jge` instead of `jae`): MUST fail closed!
  assertShadowRefused("x64-cmp-ptr-signed", "48 8d 14 37 48 39 d7 7d 04 0f b6 07 c3 31 c0 c3", "illegal-memory-access", LEAF_PROFILE);

  // Negative 2 (x86-64 distinct bases `cmp rdi, rdx`): MUST fail closed!
  const distinctCmpContract = makeX64Contract(
    "test/cmp_distinct",
    [
      { reg: "rdi", name: "a", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "rsi" }, align: 1, nullable: false },
      { reg: "rsi", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      { reg: "rdx", name: "b", kind: "ptr", access: "read", regions: ["scratch"], span_bytes: { op: "const", value: 16 }, align: 1, nullable: false },
      { reg: "rcx", name: "cond", kind: "int", width: 64, signed: false, min: 0, max: 1 },
    ],
    [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
  );
  assertShadowRefused(
    "x64-cmp-ptr-distinct",
    "48 83 c2 08 48 39 d7 73 04 0f b6 07 c3 31 c0 c3",
    "illegal-memory-access",
    LEAF_PROFILE,
    null,
    distinctCmpContract,
  );

  // Negative 3 (x86-64 ambiguous VSA pointers `{buf, scratch}` compared with `{buf, scratch}`): MUST fail closed!
  // mov r8, rdi; test ecx, ecx; cmove r8, rdx; lea r9, [rdi + rsi]; add rdx, 8; cmove r9, rdx;
  // cmp r8, r9; jae done; movzx eax, byte [r8]; ret; done: xor eax, eax; ret
  const cmpAmbigHex = "49 89 f8 85 c9 4c 0f 44 c2 4c 8d 0c 37 48 83 c2 08 4c 0f 44 ca 4d 39 c8 73 05 41 0f b6 00 c3 31 c0 c3";
  assertShadowRefused(
    "x64-cmp-ptr-ambiguous",
    cmpAmbigHex,
    "illegal-memory-access",
    LEAF_PROFILE,
    null,
    distinctCmpContract,
  );

  // Positive 4 (AArch64): `add x2, x0, x1; cmp x0, x2; b.hs done; ldrb w0, [x0]; ret; done: mov x0, #0; ret`
  assertShadowOk("arm64-cmp-ptr-end", "02 00 01 8b 1f 00 02 eb 62 00 00 54 00 00 40 39 c0 03 5f d6 00 00 80 d2 c0 03 5f d6", LEAF_ARM64_PROFILE);

  // Negative 3 (AArch64 signed `b.ge` instead of `b.hs`): MUST fail closed!
  assertShadowRefused(
    "arm64-cmp-ptr-signed",
    "02 00 01 8b 1f 00 02 eb 6a 00 00 54 00 00 40 39 c0 03 5f d6 00 00 80 d2 c0 03 5f d6",
    "illegal-memory-access",
    LEAF_ARM64_PROFILE,
  );
});

test("nullable pointer returns require dominating 64-bit null check on x86-64 and AArch64, and preserve span and read-only provenance", () => {
  const memchrContract = makeX64Contract(
    "core/memchr_ptr",
    [
      { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "rsi" }, align: 1, nullable: false },
      { reg: "rsi", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    [{ reg: "rax", name: "match", kind: "ptr", region: "buf", span_bytes: { op: "const", value: 1 }, nullable: true }],
    0,
    ["rax", "rcx", "r8", "r9", "flags"],
    ["rbx", "rbp", "r12", "r13", "r14", "r15", "rdi", "rsi", "rdx", "r10", "r11"],
  );

  const x64Calls: CallContext = {
    callerRangeId: "range_caller",
    callerVa: 0x1000,
    targets: [{ rangeId: "cat_memchr", entryVa: 0x1100, contract: memchrContract, allowedOffsets: [0], callees: [] }],
  };

  // Positive 1: `call memchr; test rax, rax; jz not_found; movzx eax, byte [rax]; ret; not_found: xor eax, eax; ret`
  assertShadowOk("x64-nullable-test", "e8 fb 00 00 00 48 85 c0 74 04 0f b6 00 c3 31 c0 c3", LEAF_PROFILE, x64Calls);

  // Positive 2: `call memchr; cmp rax, 0; je not_found; movzx eax, byte [rax]; ret; not_found: xor eax, eax; ret`
  assertShadowOk("x64-nullable-cmp0", "e8 fb 00 00 00 48 83 f8 00 74 04 0f b6 00 c3 31 c0 c3", LEAF_PROFILE, x64Calls);

  // Positive 3: `call memchr; test rax, rax; jz not_found; sub rax, rdi; ret; not_found: xor eax, eax; ret`
  const callerIdxContract = makeX64Contract(
    "test/find_idx",
    [
      { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "rsi" }, align: 1, nullable: false },
      { reg: "rsi", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    [{ reg: "rax", name: "idx", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" }],
    8,
  );
  assertShadowOk("x64-nullable-sub-idx", "e8 fb 00 00 00 48 85 c0 74 04 48 29 f8 c3 31 c0 c3", LEAF_PROFILE, x64Calls, callerIdxContract);

  // Negative 1: dereferencing nullable return WITHOUT a null check MUST fail closed!
  const msg = assertShadowRefused("x64-nullable-unchecked", "e8 fb 00 00 00 0f b6 00 c3", "illegal-memory-access", LEAF_PROFILE, x64Calls);
  assert.match(msg, /null pointer/);

  // Negative 2: narrow 32-bit `test eax, eax; jz` and `cmp eax, 0; je` MUST NOT clear nullable!
  assertShadowRefused("x64-nullable-test32", "e8 fb 00 00 00 85 c0 74 04 0f b6 00 c3 31 c0 c3", "illegal-memory-access", LEAF_PROFILE, x64Calls);
  assertShadowRefused("x64-nullable-cmp32", "e8 fb 00 00 00 83 f8 00 74 04 0f b6 00 c3 31 c0 c3", "illegal-memory-access", LEAF_PROFILE, x64Calls);

  // Negative 3: reading 4 bytes (`mov eax, dword [rax]`) when callee span_bytes is 1 MUST fail closed!
  const overReadHex = "e8 fb 00 00 00 48 85 c0 74 03 8b 00 c3 31 c0 c3";
  assertShadowRefused("x64-nullable-overread", overReadHex, "illegal-memory-access", LEAF_PROFILE, x64Calls);

  // Negative 4: nullable `"rodata"` return stays read-only after null check!
  const roNullableContract = makeX64Contract(
    "core/ro_lookup",
    [
      { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "rsi" }, align: 1, nullable: false },
      { reg: "rsi", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    [{ reg: "rax", name: "entry", kind: "ptr", region: "rodata", span_bytes: { op: "const", value: 4 }, nullable: true }],
    0,
    ["rax", "rcx", "flags"],
    ["rbx", "rbp", "r12", "r13", "r14", "r15", "rdi", "rsi", "rdx", "r8", "r9", "r10", "r11"],
  );
  const roCalls: CallContext = {
    callerRangeId: "range_caller",
    callerVa: 0x1000,
    targets: [{ rangeId: "cat_ro_lookup", entryVa: 0x1100, contract: roNullableContract, allowedOffsets: [0], callees: [] }],
  };
  assertShadowOk("x64-nullable-rodata-read", overReadHex, LEAF_PROFILE, roCalls);
  assertShadowRefused(
    "x64-nullable-rodata-write",
    "e8 fb 00 00 00 48 85 c0 74 04 c6 00 00 c3 31 c0 c3",
    "illegal-memory-access",
    LEAF_PROFILE,
    roCalls,
  );

  // AArch64 nullable return with `cbz x0` and `cmp x0, #0; b.eq`, plus negative tests.
  const armMemchrContract = makeArm64Contract(
    "core/arm_memchr_ptr",
    [
      { reg: "x0", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "x1" }, align: 1, nullable: false },
      { reg: "x1", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    [{ reg: "x0", name: "match", kind: "ptr", region: "buf", span_bytes: { op: "const", value: 1 }, nullable: true }],
    0,
    ["x0", "x2", "flags"],
    ["x1", "x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30"],
  );
  const armCalls: CallContext = {
    callerRangeId: "range_arm_caller",
    callerVa: 0x1000,
    targets: [{ rangeId: "cat_arm_memchr", entryVa: 0x1104, contract: armMemchrContract, allowedOffsets: [0], callees: [] }],
  };

  // Positive 4 (AArch64 `cbz x0, +8`):
  assertShadowOk("arm64-nullable-cbz", "fd 7b bf a9 40 00 00 94 40 00 00 b4 00 00 40 39 fd 7b c1 a8 c0 03 5f d6", LEAF_ARM64_PROFILE, armCalls);

  // Positive 5 (AArch64 `cmp x0, #0; b.eq +8`):
  assertShadowOk("arm64-nullable-cmp0", "fd 7b bf a9 40 00 00 94 1f 00 00 f1 40 00 00 54 00 00 40 39 fd 7b c1 a8 c0 03 5f d6", LEAF_ARM64_PROFILE, armCalls);

  // Negative 5 (AArch64 unchecked dereference):
  assertShadowRefused("arm64-nullable-unchecked", "fd 7b bf a9 40 00 00 94 00 00 40 39 fd 7b c1 a8 c0 03 5f d6", "illegal-memory-access", LEAF_ARM64_PROFILE, armCalls);

  // Negative 6 (AArch64 narrow 32-bit `cbz w0`):
  assertShadowRefused("arm64-nullable-cbz32", "fd 7b bf a9 40 00 00 94 40 00 00 34 00 00 40 39 fd 7b c1 a8 c0 03 5f d6", "illegal-memory-access", LEAF_ARM64_PROFILE, armCalls);

  // Sanity check direct verifyLeaf call still agrees:
  const direct = verifyLeaf(hexBytes("e8 fb 00 00 00 48 85 c0 74 04 0f b6 00 c3 31 c0 c3"), LEAF_PROFILE, x64Calls);
  assert.equal(direct.ok, true);
});
