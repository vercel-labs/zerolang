/**
 * Signed contract parameters/returns, `regLeq` `max_param`, custom saved/restored `abi.preserves`,
 * stack-passed parameters mapped onto `CallerStackWindow`, aligned calls in strided loops,
 * sub-slice `(buf + k, len - k)` call/return/syscall bounds, syscall `regLeq` preservation,
 * and AArch64 `calleeStackBytes` accounting.
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import { DEFAULT_ARCH, archById, archGprIndex } from "../src/arch/descriptor.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract, type ContractParam, type ContractReturn, type RoutineContract } from "../src/catalog/schema.ts";
import { applyCallContract, parseCallContext, type CallContext, type CallTarget } from "../src/verify/calls.ts";
import { contractEntryState } from "../src/verify/contract-check.ts";
import { decodeArm64Leaf } from "../src/verify/decode-arm64.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { equalState, equalVal, findRegBound, isInt, isSInt } from "../src/verify/domain.ts";
import { verifyLeaf, verifyLeafWithStates } from "../src/verify/index.ts";
import { LEAF_ARM64_PROFILE, NEON_ARM64_PROFILE } from "../src/verify/isa-arm64.ts";
import { FUNC_V2_PROFILE, LEAF_PROFILE } from "../src/verify/isa-profile.ts";
import { liftAndCheckArm64 } from "../src/verify/lift-arm64.ts";
import { liftAndCheckX64 } from "../src/verify/lift-x64.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { applyInsn } from "../src/verify/transfer.ts";
import { makeIrStepInsnArm64, makeIrStepInsnX64 } from "../src/verify/transfer-ir.ts";
import type { AllowedRangeSyscalls } from "../src/verify/syscalls.ts";

const ALL_X64_GPRS: readonly string[] = [
  "rax", "rcx", "rdx", "rbx", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rsp",
];

const ALL_ARM64_GPRS: readonly string[] = [
  "x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7",
  "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15",
  "x16", "x17", "x18", "x19", "x20", "x21", "x22", "x23",
  "x24", "x25", "x26", "x27", "x28", "x29", "x30", "sp",
];

const DUMMY_SHA = "sha256:" + "0".repeat(64);

function bytesOf(hex: string): number[] {
  const parsed = parseHexInput(hex);
  assert.equal(parsed.ok, true, parsed.ok ? "" : parsed.error.message);
  return parsed.ok ? parsed.bytes : [];
}

function wordsToBytes(words: readonly number[]): number[] {
  const out: number[] = [];
  for (const w of words) {
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

function x64Contract(
  params: ContractParam[],
  returns: ContractReturn[],
  opts: {
    id?: string;
    clobbers?: string[];
    stackBytes?: number;
    stackAlign?: 8 | 16;
    sideEffect?: "pure" | "mem_write";
    profile?: string;
    termination?: RoutineContract["termination"];
  } = {},
): RoutineContract {
  const clobbers = opts.clobbers ?? ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"];
  const preserves = ALL_X64_GPRS.filter((r) => clobbers.indexOf(r) < 0);
  if (clobbers.indexOf("flags") < 0) preserves.push("flags");
  return {
    schema: "zerolang-contract-v1",
    id: opts.id ?? "test/x64",
    version: "1.0.0",
    target: "linux-x86_64",
    isa_profile: opts.profile ?? "zerolang-leaf-v1",
    verification_mode: "self_verified",
    code_sha256: DUMMY_SHA,
    code_bytes: 16,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params,
      returns,
      clobbers,
      preserves,
      stack_bytes: opts.stackBytes ?? 0,
      stack_align: opts.stackAlign ?? 8,
    },
    memory: {
      side_effect_class: opts.sideEffect ?? "pure",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination: opts.termination ?? { kind: "straight_line", max_iterations: null },
  };
}

function arm64Contract(
  params: ContractParam[],
  returns: ContractReturn[],
  opts: {
    id?: string;
    clobbers?: string[];
    stackBytes?: number;
    stackAlign?: 8 | 16;
    sideEffect?: "pure" | "mem_write";
    profile?: string;
    termination?: RoutineContract["termination"];
  } = {},
): RoutineContract {
  const clobbers = opts.clobbers ?? ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x9", "x10", "x11", "flags"];
  const preserves = ALL_ARM64_GPRS.filter((r) => clobbers.indexOf(r) < 0);
  if (clobbers.indexOf("flags") < 0) preserves.push("flags");
  return {
    schema: "zerolang-contract-v1",
    id: opts.id ?? "test/arm64",
    version: "1.0.0",
    target: "linux-aarch64",
    isa_profile: opts.profile ?? "zerolang-leaf-arm64-v1",
    verification_mode: "self_verified",
    code_sha256: DUMMY_SHA,
    code_bytes: 16,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params,
      returns,
      clobbers,
      preserves,
      stack_bytes: opts.stackBytes ?? 0,
      stack_align: opts.stackAlign ?? 16,
    },
    memory: {
      side_effect_class: opts.sideEffect ?? "pure",
      disjoint_pairs: [],
      writes_only_declared_params: true,
    },
    termination: opts.termination ?? { kind: "straight_line", max_iterations: null },
  };
}

function makeCallCtx(targets: { range_id: string; entry_va: number; contract: RoutineContract }[]): CallContext {
  const raw = parseJson(JSON.stringify({
    caller_range_id: "caller",
    caller_va: 0x1000,
    targets,
  }));
  if (!raw.ok) {
    assert.fail(raw.message);
  }
  const ctx = parseCallContext(raw.value, null);
  if (!ctx.ok) {
    assert.fail(ctx.message);
  }
  return ctx.context;
}

// ============================================================================
// 1. Signed contract parameters (min < 0) and SIntVal return range-checking
// ============================================================================

test("signed contract parameters initialize as SIntVal and signed returns are range-checked", () => {
  // Positive x64 (64-bit): rdi in [-100, 100]; mov rax, rdi; add rax, 10; ret -> in [-90, 110]
  const c64Ok = x64Contract(
    [{ reg: "rdi", name: "x", kind: "int", width: 64, signed: true, min: -100, max: 100 }],
    [{ reg: "rax", name: "y", kind: "int", width: 64, signed: true, min: -90, max: 110 }],
  );
  const entry64 = contractEntryState(c64Ok, LEAF_PROFILE);
  assert.equal(entry64.ok, true);
  if (entry64.ok) {
    const v = entry64.state.regs[archGprIndex(DEFAULT_ARCH, "rdi")]!;
    assert.equal(isSInt(v), true);
    if (isSInt(v)) {
      assert.equal(v.width, 64);
      assert.equal(v.lo, -100);
      assert.equal(v.hi, 100);
    }
  }
  // mov rax, rdi (48 89 f8); add rax, 10 (48 83 c0 0a); ret (c3)
  const ok64 = verifyLeaf(bytesOf("48 89 f8 48 83 c0 0a c3"), LEAF_PROFILE, null, c64Ok);
  assert.equal(ok64.ok, true, ok64.code + ": " + ok64.message);

  // Negative x64: return range too narrow [-90, 105] when actual can reach 110 -> return-range-violation
  const c64TightHi = x64Contract(
    [{ reg: "rdi", name: "x", kind: "int", width: 64, signed: true, min: -100, max: 100 }],
    [{ reg: "rax", name: "y", kind: "int", width: 64, signed: true, min: -90, max: 105 }],
  );
  const badHi = verifyLeaf(bytesOf("48 89 f8 48 83 c0 0a c3"), LEAF_PROFILE, null, c64TightHi);
  assert.equal(badHi.ok, false);
  assert.equal(badHi.code, "return-range-violation");

  // Negative x64: return SIntVal(-5, -5) when min is -1 -> return-range-violation (previously skipped!)
  const cNegMin = x64Contract(
    [],
    [{ reg: "rax", name: "err", kind: "int", width: 64, signed: true, min: -1, max: 10 }],
  );
  // mov rax, -5 (48 c7 c0 fb ff ff ff); ret (c3)
  const badMin = verifyLeaf(bytesOf("48 c7 c0 fb ff ff ff c3"), LEAF_PROFILE, null, cNegMin);
  assert.equal(badMin.ok, false);
  assert.equal(badMin.code, "return-range-violation");

  // Positive x64 (32-bit signed param): edi in [-50, 50]; mov eax, edi; ret -> in [-50, 50]
  const c32Ok = x64Contract(
    [{ reg: "rdi", name: "x", kind: "int", width: 32, signed: true, min: -50, max: 50 }],
    [{ reg: "rax", name: "y", kind: "int", width: 32, signed: true, min: -50, max: 50 }],
  );
  // mov eax, edi (89 f8); ret (c3)
  const ok32 = verifyLeaf(bytesOf("89 f8 c3"), LEAF_PROFILE, null, c32Ok);
  assert.equal(ok32.ok, true, ok32.code + ": " + ok32.message);

  // Negative x64: 32-bit SIntVal returned for 64-bit signed return -> return-value
  const c32To64Bad = x64Contract(
    [{ reg: "rdi", name: "x", kind: "int", width: 32, signed: true, min: -50, max: 50 }],
    [{ reg: "rax", name: "y", kind: "int", width: 64, signed: true, min: -50, max: 50 }],
  );
  const bad32To64 = verifyLeaf(bytesOf("89 f8 c3"), LEAF_PROFILE, null, c32To64Bad);
  assert.equal(bad32To64.ok, false);
  assert.equal(bad32To64.code, "return-value");

  // Negative x64: pointer returned as signed int (min < 0) -> return-value (previously bypassed!)
  const cPtrAsSInt = x64Contract(
    [{ reg: "rdi", name: "p", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 8 }, align: 1, nullable: false }],
    [{ reg: "rax", name: "status", kind: "int", width: 64, signed: true, min: -1, max: 10 }],
  );
  // mov rax, rdi; ret
  const badPtr = verifyLeaf(bytesOf("48 89 f8 c3"), LEAF_PROFILE, null, cPtrAsSInt);
  assert.equal(badPtr.ok, false);
  assert.equal(badPtr.code, "return-value");

  // Negative x64: unsigned param with min < 0 -> contract-violation
  const cBadUnsigned = x64Contract(
    [{ reg: "rdi", name: "x", kind: "int", width: 64, signed: false, min: -1, max: 10 }],
    [],
  );
  const badUnsigned = verifyLeaf(bytesOf("c3"), LEAF_PROFILE, null, cBadUnsigned);
  assert.equal(badUnsigned.ok, false);
  assert.equal(badUnsigned.code, "contract-violation");

  // Positive ARM64: x0 in [-20, 20]; add x0, x0, #5; ret -> in [-15, 25]
  const cArm64 = arm64Contract(
    [{ reg: "x0", name: "x", kind: "int", width: 64, signed: true, min: -20, max: 20 }],
    [{ reg: "x0", name: "y", kind: "int", width: 64, signed: true, min: -15, max: 25 }],
  );
  // add x0, x0, #5 (0x91001400); ret (0xd65f03c0)
  const okArm64 = verifyLeaf(wordsToBytes([0x91001400, 0xd65f03c0]), LEAF_ARM64_PROFILE, null, cArm64);
  assert.equal(okArm64.ok, true, okArm64.code + ": " + okArm64.message);

  // Negative ARM64: x0 in [-20, 20]; add x0, x0, #5; ret -> outside [-15, 20]
  const cArm64Bad = arm64Contract(
    [{ reg: "x0", name: "x", kind: "int", width: 64, signed: true, min: -20, max: 20 }],
    [{ reg: "x0", name: "y", kind: "int", width: 64, signed: true, min: -15, max: 20 }],
  );
  const badArm64 = verifyLeaf(wordsToBytes([0x91001400, 0xd65f03c0]), LEAF_ARM64_PROFILE, null, cArm64Bad);
  assert.equal(badArm64.ok, false);
  assert.equal(badArm64.code, "return-range-violation");

  // Negative: wide 64-bit signed param initialized as `top` must NOT satisfy a narrow signed return [-1, 1]
  const cWideSignedToNarrow = x64Contract(
    [{ reg: "rdi", name: "x", kind: "int", width: 64, signed: true, min: -9007199254740991, max: 9007199254740991 }],
    [{ reg: "rax", name: "y", kind: "int", width: 64, signed: true, min: -1, max: 1 }],
  );
  // mov rax, rdi; ret -> rax is `top`, must fail closed with `return-value`
  const badWideTop = verifyLeaf(bytesOf("48 89 f8 c3"), LEAF_PROFILE, null, cWideSignedToNarrow);
  assert.equal(badWideTop.ok, false);
  assert.equal(badWideTop.code, "return-value");

  // Positive: same wide signed param returning a proven signed constant (`mov rax, -1; ret`) verifies
  const okWideConst = verifyLeaf(bytesOf("48 c7 c0 ff ff ff ff c3"), LEAF_PROFILE, null, cWideSignedToNarrow);
  assert.equal(okWideConst.ok, true, okWideConst.code + ": " + okWideConst.message);

  // Negative: 8-bit signed param initialized as `top` must NOT satisfy a narrow signed return [-1, 1]
  const cI8SignedToNarrow = x64Contract(
    [{ reg: "rdi", name: "x", kind: "int", width: 8, signed: true, min: -128, max: 127 }],
    [{ reg: "rax", name: "y", kind: "int", width: 64, signed: true, min: -1, max: 1 }],
  );
  const badI8Top = verifyLeaf(bytesOf("48 89 f8 c3"), LEAF_PROFILE, null, cI8SignedToNarrow);
  assert.equal(badI8Top.ok, false);
  assert.equal(badI8Top.code, "return-value");

  // Negative: 32-bit signed param read at 64-bit (`mov rax, rdi` -> `top`) must NOT satisfy narrow signed return [-1, 1]
  const cI32WideReadToNarrow = x64Contract(
    [{ reg: "rdi", name: "x", kind: "int", width: 32, signed: true, min: -100, max: 100 }],
    [{ reg: "rax", name: "y", kind: "int", width: 64, signed: true, min: -1, max: 1 }],
  );
  const badI32WideRead = verifyLeaf(bytesOf("48 89 f8 c3"), LEAF_PROFILE, null, cI32WideReadToNarrow);
  assert.equal(badI32WideRead.ok, false);
  assert.equal(badI32WideRead.code, "return-value");
});

// ============================================================================
// 2. regLeq max_param (snprintf-style ret <= cap)
// ============================================================================

test("max_param uses regLeq (findRegBound) for non-length parameters and rejects mutated or unguarded params", () => {
  // Contract: (n in rdi, cap in rsi) -> rax <= cap (cap is NOT a pointer length variable, and rsi is in clobbers!)
  const snprintfLike = x64Contract(
    [
      { reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
      { reg: "rsi", name: "cap", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
    ],
    [{ reg: "rax", name: "written", kind: "int", width: 64, signed: false, min: 0, max: 4096, max_param: "rsi" }],
  );
  // mov rax, rdi (48 89 f8); cmp rax, rsi (48 39 f0); jbe done (76 03); mov rax, rsi (48 89 f0); done: ret (c3)
  const clampBytes = bytesOf("48 89 f8 48 39 f0 76 03 48 89 f0 c3");
  const okClamp = verifyLeaf(clampBytes, LEAF_PROFILE, null, snprintfLike);
  assert.equal(okClamp.ok, true, okClamp.code + ": " + okClamp.message);

  // Negative 1: unguarded `mov rax, rdi; ret` -> return-range-violation
  const badUnguarded = verifyLeaf(bytesOf("48 89 f8 c3"), LEAF_PROFILE, null, snprintfLike);
  assert.equal(badUnguarded.ok, false);
  assert.equal(badUnguarded.code, "return-range-violation");

  // Negative 2: mutating `rsi` (`add rsi, 1`) before clamping -> state.written[rsi] is true -> return-range-violation
  // add rsi, 1 (48 83 c6 01); mov rax, rdi (48 89 f8); cmp rax, rsi (48 39 f0); jbe +3 (76 03); mov rax, rsi (48 89 f0); ret (c3)
  const badMutated = verifyLeaf(bytesOf("48 83 c6 01 48 89 f8 48 39 f0 76 03 48 89 f0 c3"), LEAF_PROFILE, null, snprintfLike);
  assert.equal(badMutated.ok, false);
  assert.equal(badMutated.code, "return-range-violation");

  // Positive signed return with max_param: returns -1 on error, or clamped <= cap
  const signedMaxParam = x64Contract(
    [
      { reg: "rdi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
      { reg: "rsi", name: "cap", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
    ],
    [{ reg: "rax", name: "written", kind: "int", width: 64, signed: true, min: -1, max: 4096, max_param: "rsi" }],
  );
  // test rsi, rsi (48 85 f6); jnz ok (75 08); mov rax, -1 (48 c7 c0 ff ff ff ff); ret (c3);
  // ok: mov rax, rdi (48 89 f8); cmp rax, rsi (48 39 f0); jbe done (76 03); mov rax, rsi (48 89 f0); done: ret (c3)
  const okSignedMax = verifyLeaf(
    bytesOf("48 85 f6 75 08 48 c7 c0 ff ff ff ff c3 48 89 f8 48 39 f0 76 03 48 89 f0 c3"),
    LEAF_PROFILE,
    null,
    signedMaxParam,
  );
  assert.equal(okSignedMax.ok, true, okSignedMax.code + ": " + okSignedMax.message);

  // Negative signed return with max_param returning `top` -> refused (cannot prove top <= max_param)
  // mov r8, [rdi] is not allowed without ptr; use `imul rax, rdi, 1000000`? Actually `mov rax, rdi; shl rax, 33; ret` -> top!
  const topRetBad = verifyLeaf(bytesOf("48 89 f8 48 c1 e0 21 c3"), LEAF_PROFILE, null, signedMaxParam);
  assert.equal(topRetBad.ok, false);
  assert.equal(topRetBad.code, "return-value");

  // Positive ARM64: x0 = n, x1 = cap -> x0 <= x1
  const arm64MaxParam = arm64Contract(
    [
      { reg: "x0", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
      { reg: "x1", name: "cap", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
    ],
    [{ reg: "x0", name: "written", kind: "int", width: 64, signed: false, min: 0, max: 4096, max_param: "x1" }],
  );
  // cmp x0, x1 (0xeb01001f); b.ls +8 (0x54000049); mov x0, x1 (0xaa0103e0); ret (0xd65f03c0)
  const okArm64Max = verifyLeaf(
    wordsToBytes([0xeb01001f, 0x54000049, 0xaa0103e0, 0xd65f03c0]),
    LEAF_ARM64_PROFILE,
    null,
    arm64MaxParam,
  );
  assert.equal(okArm64Max.ok, true, okArm64Max.code + ": " + okArm64Max.message);
});

// ============================================================================
// 3. Custom saved/restored abi.preserves
// ============================================================================

test("custom non-parameter GPRs in abi.preserves may be saved and restored, and unrestored writes fail closed", () => {
  // r10 is NOT in x86-64 arch.calleeSaved, but IS in contract.abi.preserves!
  const preserveR10 = x64Contract(
    [],
    [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 100 }],
    { clobbers: ["rax", "flags"], stackBytes: 8, profile: "zerolang-func-v2" },
  );

  // Positive x64 (push/pop under func-v2): push r10 (41 52); mov r10d, 42 (41 ba 2a 00 00 00); mov eax, r10d (44 89 d0); pop r10 (41 5a); ret (c3)
  const okSaveRestore = verifyLeaf(bytesOf("41 52 41 ba 2a 00 00 00 44 89 d0 41 5a c3"), FUNC_V2_PROFILE, null, preserveR10);
  assert.equal(okSaveRestore.ok, true, okSaveRestore.code + ": " + okSaveRestore.message);

  // Positive x64 across a callee that clobbers r10: push r10; call callee; pop r10; ret
  const calleeClobbersR10 = x64Contract(
    [],
    [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 100 }],
    { id: "test/clobber_r10", clobbers: ["rax", "r10", "flags"] },
  );
  const callCtx = makeCallCtx([{ range_id: "callee", entry_va: 0x1100, contract: calleeClobbersR10 }]);
  // 00: push r10 (41 52); 02: call +0xf9 (e8 f9 00 00 00 -> next=0x07, target=0x1100); 07: pop r10 (41 5a); 09: ret (c3)
  const okAroundCall = verifyLeaf(bytesOf("41 52 e8 f9 00 00 00 41 5a c3"), FUNC_V2_PROFILE, callCtx, preserveR10);
  assert.equal(okAroundCall.ok, true, okAroundCall.code + ": " + okAroundCall.message);

  // Negative x64: writing r10 without saving/restoring -> preserved-register
  // mov r10d, 42 (41 ba 2a 00 00 00); mov eax, r10d (44 89 d0); ret (c3)
  const badNoSave = verifyLeaf(bytesOf("41 ba 2a 00 00 00 44 89 d0 c3"), FUNC_V2_PROFILE, null, preserveR10);
  assert.equal(badNoSave.ok, false);
  assert.equal(badNoSave.code, "preserved-register");

  // Negative x64: swapping restored registers (push r10; push r11; pop r10; pop r11; xor eax,eax; ret) -> preserved-register
  const preserveR10R11 = x64Contract(
    [],
    [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 100 }],
    { clobbers: ["rax", "flags"], stackBytes: 16, profile: "zerolang-func-v2" },
  );
  const badSwap = verifyLeaf(bytesOf("41 52 41 53 41 5a 41 5b 31 c0 c3"), FUNC_V2_PROFILE, null, preserveR10R11);
  assert.equal(badSwap.ok, false);
  assert.equal(badSwap.code, "preserved-register");

  // Positive ARM64: x9 in abi.preserves, saved/restored via stack frame
  const preserveX9 = arm64Contract(
    [],
    [{ reg: "x0", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 100 }],
    { clobbers: ["x0", "flags"], stackBytes: 16 },
  );
  // sub sp, sp, #16 (0xd10043ff); str x9, [sp] (0xf90003e9); movz x9, #7 (0xd28000e9);
  // mov x0, x9 (0xaa0903e0); ldr x9, [sp] (0xf94003e9); add sp, sp, #16 (0x910043ff); ret (0xd65f03c0)
  const okArm64Preserve = verifyLeaf(
    wordsToBytes([0xd10043ff, 0xf90003e9, 0xd28000e9, 0xaa0903e0, 0xf94003e9, 0x910043ff, 0xd65f03c0]),
    LEAF_ARM64_PROFILE,
    null,
    preserveX9,
  );
  assert.equal(okArm64Preserve.ok, true, okArm64Preserve.code + ": " + okArm64Preserve.message);

  // Negative ARM64: writing preserved x9 without restore -> preserved-register
  const badArm64Preserve = verifyLeaf(
    wordsToBytes([0xd28000e9, 0xaa0903e0, 0xd65f03c0]),
    LEAF_ARM64_PROFILE,
    null,
    preserveX9,
  );
  assert.equal(badArm64Preserve.ok, false);
  assert.equal(badArm64Preserve.code, "preserved-register");
});

// ============================================================================
// 4. Stack-passed parameters mapped onto CallerStackWindow
// ============================================================================

test("stack-passed contract parameters (>= 7-arg x64, >= 9-arg ARM64) verify and enforce CallerStackWindow safety", () => {
  // 7-arg x64 contract with 7th arg (int) at stack:+8 and 8th arg (ptr) at stack:+16
  const c7X64 = x64Contract(
    [
      { reg: "rdi", name: "a1", kind: "int", width: 64, signed: false, min: 0, max: 10 },
      { reg: "rsi", name: "a2", kind: "int", width: 64, signed: false, min: 0, max: 10 },
      { reg: "rdx", name: "a3", kind: "int", width: 64, signed: false, min: 0, max: 10 },
      { reg: "rcx", name: "a4", kind: "int", width: 64, signed: false, min: 0, max: 10 },
      { reg: "r8", name: "a5", kind: "int", width: 64, signed: false, min: 0, max: 10 },
      { reg: "r9", name: "a6", kind: "int", width: 64, signed: false, min: 0, max: 10 },
      { reg: "stack:+8", name: "a7", kind: "int", width: 64, signed: false, min: 0, max: 50 },
      { reg: "stack:+16", name: "p8", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 8 }, align: 1, nullable: false },
    ],
    [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 305 }],
  );
  // Schema validates stack-passed parameters cleanly!
  const parsedSchema = parseJson(JSON.stringify(c7X64));
  assert.equal(parsedSchema.ok, true);
  if (parsedSchema.ok) {
    const val = validateContract(parsedSchema.value);
    assert.equal(val.ok, true, val.ok ? "" : JSON.stringify(val.errors));
  }

  // Positive x64: load a7 from [rsp+8], load p8 from [rsp+16], read byte [p8], add to a7, return
  // mov rax, [rsp+8] (48 8b 44 24 08); mov r10, [rsp+16] (4c 8b 54 24 10);
  // movzx r11d, byte [r10] (45 0f b6 1a); add rax, r11 (4c 01 d8); ret (c3)
  const okX64Stack = verifyLeaf(bytesOf("48 8b 44 24 08 4c 8b 54 24 10 45 0f b6 1a 4c 01 d8 c3"), LEAF_PROFILE, null, c7X64);
  assert.equal(okX64Stack.ok, true, okX64Stack.code + ": " + okX64Stack.message);

  // Positive x64 with pushed frame: push rbx (53); mov rax, [rsp+16] (48 8b 44 24 10); pop rbx (5b); ret (c3)
  const okX64AfterPush = verifyLeaf(bytesOf("53 48 8b 44 24 10 5b c3"), LEAF_PROFILE, null, c7X64);
  assert.equal(okX64AfterPush.ok, true, okX64AfterPush.code + ": " + okX64AfterPush.message);

  // Negative 1 (return address): reading [rsp+0] -> return-address-overlap
  const badRetSlot = verifyLeaf(bytesOf("48 8b 04 24 c3"), LEAF_PROFILE, null, c7X64);
  assert.equal(badRetSlot.ok, false);
  assert.equal(badRetSlot.code, "return-address-overlap");

  // Negative 2 (OOB caller slot): reading [rsp+24] -> caller-stack-oob
  const badOobSlot = verifyLeaf(bytesOf("48 8b 44 24 18 c3"), LEAF_PROFILE, null, c7X64);
  assert.equal(badOobSlot.ok, false);
  assert.equal(badOobSlot.code, "caller-stack-oob");

  // Negative 3 (write to read-only caller arg): mov [rsp+8], rax; xor eax,eax; ret -> illegal-memory-access
  const badWriteSlot = verifyLeaf(bytesOf("48 89 44 24 08 31 c0 c3"), LEAF_PROFILE, null, c7X64);
  assert.equal(badWriteSlot.ok, false);
  assert.equal(badWriteSlot.code, "illegal-memory-access");

  // Negative 4 (schema): stack:+0 on x86-64 overlaps return address -> rejected by validateContract
  const badSchemaObj = parseJson(JSON.stringify({
    ...c7X64,
    abi: {
      ...c7X64.abi,
      params: [{ reg: "stack:+0", name: "retaddr", kind: "int", width: 64, signed: false, min: 0, max: 10 }],
    },
  }));
  assert.equal(badSchemaObj.ok, true);
  if (badSchemaObj.ok) {
    assert.equal(validateContract(badSchemaObj.value).ok, false);
  }

  // Positive caller calling stack-param callee on x86-64:
  const callee7 = x64Contract(
    [
      { reg: "rdi", name: "a1", kind: "int", width: 64, signed: false, min: 0, max: 10 },
      { reg: "stack:+8", name: "a7", kind: "int", width: 64, signed: false, min: 0, max: 50 },
    ],
    [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 60 }],
    { id: "test/callee7", stackAlign: 8 },
  );
  const callerCtx7 = makeCallCtx([{ range_id: "callee7", entry_va: 0x1100, contract: callee7 }]);
  // Caller: mov edi, 5 (bf 05 00 00 00); sub rsp, 8 (48 83 ec 08); mov eax, 20 (b8 14 00 00 00);
  // mov [rsp], rax (48 89 04 24); call +0xe9 (e8 e9 00 00 00 -> next=0x17, target=0x1100); add rsp, 8 (48 83 c4 08); ret (c3)
  const callerOkBytes = bytesOf("bf 05 00 00 00 48 83 ec 08 b8 14 00 00 00 48 89 04 24 e8 e9 00 00 00 48 83 c4 08 c3");
  const okCaller7 = verifyLeaf(callerOkBytes, FUNC_V2_PROFILE, callerCtx7);
  assert.equal(okCaller7.ok, true, okCaller7.code + ": " + okCaller7.message);

  // Negative caller: calls callee7 without allocating stack slot for stack:+8 -> contract-precondition-failed
  // mov edi, 5 (bf 05 00 00 00); call +0xf6 (e8 f6 00 00 00 -> next=0x0a, target=0x1100); ret (c3)
  const badCaller7 = verifyLeaf(bytesOf("bf 05 00 00 00 e8 f6 00 00 00 c3"), FUNC_V2_PROFILE, callerCtx7);
  assert.equal(badCaller7.ok, false);
  assert.equal(badCaller7.code, "contract-precondition-failed");

  // Positive ARM64 (9th & 10th arg at stack:+0 and stack:+8):
  const c9Arm64 = arm64Contract(
    [
      { reg: "stack:+0", name: "a9", kind: "int", width: 64, signed: false, min: 0, max: 50 },
      { reg: "stack:+8", name: "p10", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 4 }, align: 1, nullable: false },
    ],
    [{ reg: "x0", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 305 }],
  );
  // ldr x0, [sp, #0] (0xf94003e0); ldr x1, [sp, #8] (0xf94007e1); ldrb w2, [x1] (0x39400022);
  // add x0, x0, x2 (0x8b020000); ret (0xd65f03c0)
  const okArm64Stack = verifyLeaf(
    wordsToBytes([0xf94003e0, 0xf94007e1, 0x39400022, 0x8b020000, 0xd65f03c0]),
    LEAF_ARM64_PROFILE,
    null,
    c9Arm64,
  );
  assert.equal(okArm64Stack.ok, true, okArm64Stack.code + ": " + okArm64Stack.message);

  // Negative ARM64: reading [sp, #16] outside declared stack:+0 / stack:+8 -> caller-stack-oob
  const badArm64Oob = verifyLeaf(
    wordsToBytes([0xf9400be0, 0xd65f03c0]),
    LEAF_ARM64_PROFILE,
    null,
    c9Arm64,
  );
  assert.equal(badArm64Oob.ok, false);
  assert.equal(badArm64Oob.code, "caller-stack-oob");
});

// ============================================================================
// 5. Aligned helper calls inside strided loops (effectiveMemAlign)
// ============================================================================

test("aligned helper calls inside strided loops verify via effectiveMemAlign and reject unaligned stride", () => {
  const alignedCallee = x64Contract(
    [
      { reg: "rdi", name: "blk", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "const", value: 16 }, align: 16, nullable: false },
    ],
    [{ reg: "rax", name: "h", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
    { id: "test/aligned16", clobbers: ["rax", "flags"], stackAlign: 8 },
  );
  const callerAligned = x64Contract(
    [
      { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "rsi" }, align: 16, nullable: false },
      { reg: "rsi", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
    {
      clobbers: ["rax", "rcx", "rdx", "rdi", "r8", "r9", "flags"],
      termination: { kind: "bounded_loop", max_iterations: { op: "param", reg: "rsi" } },
    },
  );
  const callCtx = makeCallCtx([{ range_id: "aligned16", entry_va: 0x1100, contract: alignedCallee }]);

  // Positive: r8 = buf (16B aligned), r9 = len & -16, rcx = 0; loop: lea rdi, [r8 + rcx]; call aligned16; add rcx, 16; cmp rcx, r9; jb loop; ret
  // 00: 49 89 f8          mov r8, rdi
  // 03: 49 89 f1          mov r9, rsi
  // 06: 49 83 e1 f0       and r9, -16
  // 0a: 31 c0             xor eax, eax
  // 0c: 31 c9             xor ecx, ecx
  // 0e: 4d 85 c9          test r9, r9
  // 11: 74 11             jz done (0x24)
  // 13: 49 8d 3c 08       lea rdi, [r8 + rcx]
  // 17: e8 e4 00 00 00    call +0xe4 (next=0x1c -> 0x1100)
  // 1c: 48 83 c1 10       add rcx, 16
  // 20: 4c 39 c9          cmp rcx, r9
  // 23: 72 ee             jb 0x13
  // 25: c3                done: ret (fix jz to 0x12 -> 0x25)
  const stride16Hex = "49 89 f8 49 89 f1 49 83 e1 f0 31 c0 31 c9 4d 85 c9 74 12 49 8d 3c 08 e8 e4 00 00 00 48 83 c1 10 4c 39 c9 72 ee c3";
  const okStride = verifyLeaf(bytesOf(stride16Hex), LEAF_PROFILE, callCtx, callerAligned);
  assert.equal(okStride.ok, true, okStride.code + ": " + okStride.message);

  // Negative: same loop with stride 8 (and r9, -16; add rcx, 8 -> rcx is only 8B aligned, not 16B aligned!) -> contract-precondition-failed
  const stride8Hex = "49 89 f8 49 89 f1 49 83 e1 f0 31 c0 31 c9 4d 85 c9 74 12 49 8d 3c 08 e8 e4 00 00 00 48 83 c1 08 4c 39 c9 72 ee c3";
  const badStride = verifyLeaf(bytesOf(stride8Hex), LEAF_PROFILE, callCtx, callerAligned);
  assert.equal(badStride.ok, false);
  assert.equal(badStride.code, "contract-precondition-failed");
});

// ============================================================================
// 6. Sub-slice calls, returns, and syscalls: (buf + k, len - k)
// ============================================================================

test("sub-slice (buf + k, len - k) verifies at call, return, and syscall sites and refuses unguarded slices", () => {
  const sliceCallee = x64Contract(
    [
      { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "rsi" }, align: 1, nullable: false },
      { reg: "rsi", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    [{ reg: "rax", name: "res", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
    { id: "test/slice_callee", clobbers: ["rax", "flags"], stackAlign: 8 },
  );
  const callerSliceContract = x64Contract(
    [
      { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "rsi" }, align: 1, nullable: false },
      { reg: "rsi", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      { reg: "rdx", name: "k", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    [{ reg: "rax", name: "res", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
  );
  const callCtx = makeCallCtx([{ range_id: "slice_callee", entry_va: 0x1100, contract: sliceCallee }]);

  // Positive 1 (order: add rdi, rdx; sub rsi, rdx; call):
  // 00: 48 39 f2       cmp rdx, rsi
  // 03: 77 0c          ja err (0x11)
  // 05: 48 01 d7       add rdi, rdx
  // 08: 48 29 d6       sub rsi, rdx
  // 0b: e8 f0 00 00 00 call +0xf0 (next=0x10 -> 0x1100)
  // 10: c3             ret
  // 11: 31 c0          err: xor eax, eax
  // 13: c3             ret
  const okOrder1 = verifyLeaf(bytesOf("48 39 f2 77 0c 48 01 d7 48 29 d6 e8 f0 00 00 00 c3 31 c0 c3"), LEAF_PROFILE, callCtx, callerSliceContract);
  assert.equal(okOrder1.ok, true, okOrder1.code + ": " + okOrder1.message);

  // Positive 2 (reversed order: sub rsi, rdx; add rdi, rdx; call):
  const okOrder2 = verifyLeaf(bytesOf("48 39 f2 77 0c 48 29 d6 48 01 d7 e8 f0 00 00 00 c3 31 c0 c3"), LEAF_PROFILE, callCtx, callerSliceContract);
  assert.equal(okOrder2.ok, true, okOrder2.code + ": " + okOrder2.message);

  // Positive 3 (lea rdi, [rdi + rdx]; sub rsi, rdx; call):
  // 00: 48 39 f2; 03: 77 0d (-> 0x12); 05: 48 8d 3c 17 (lea rdi, [rdi+rdx]); 09: 48 29 d6; 0c: e8 ef 00 00 00 (next=0x11 -> 0x1100); 11: c3; 12: 31 c0 c3
  const okLea = verifyLeaf(bytesOf("48 39 f2 77 0d 48 8d 3c 17 48 29 d6 e8 ef 00 00 00 c3 31 c0 c3"), LEAF_PROFILE, callCtx, callerSliceContract);
  assert.equal(okLea.ok, true, okLea.code + ": " + okLea.message);

  // Negative (overrun: passes (buf + k, len) without subtracting k from len!) -> contract-precondition-failed
  // 00: 48 39 f2; 03: 77 09 (-> 0x0e); 05: 48 01 d7; 08: e8 f3 00 00 00 (next=0x0d -> 0x1100); 0d: c3; 0e: 31 c0 c3
  const badOverrun = verifyLeaf(bytesOf("48 39 f2 77 09 48 01 d7 e8 f3 00 00 00 c3 31 c0 c3"), LEAF_PROFILE, callCtx, callerSliceContract);
  assert.equal(badOverrun.ok, false);
  assert.equal(badOverrun.code, "contract-precondition-failed");

  // Positive ARM64 sub-slice call: cmp x2, x1; b.hi err; add x0, x0, x2; sub x1, x1, x2; bl callee; ret; err: mov x0, #0; ret
  const arm64SliceCallee = arm64Contract(
    [
      { reg: "x0", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "x1" }, align: 1, nullable: false },
      { reg: "x1", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    [{ reg: "x0", name: "res", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
    { id: "test/arm64_slice_callee", clobbers: ["x0", "flags"], stackAlign: 16 },
  );
  const arm64CallerSlice = arm64Contract(
    [
      { reg: "x0", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "x1" }, align: 1, nullable: false },
      { reg: "x1", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      { reg: "x2", name: "k", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    [{ reg: "x0", name: "res", kind: "int", width: 64, signed: false, min: 0, max: 255 }],
    { stackBytes: 16 },
  );
  const arm64CallCtx = makeCallCtx([{ range_id: "arm64_slice_callee", entry_va: 0x1100, contract: arm64SliceCallee }]);
  // 00: sub sp, sp, #16 (0xd10043ff); 04: str x30, [sp] (0xf90003fe);
  // 08: cmp x2, x1 (0xeb01005f); 0c: b.hi +24 -> 0x24 (0x540000c8);
  // 10: add x0, x0, x2 (0x8b020000); 14: sub x1, x1, x2 (0xcb020021);
  // 18: bl +0xe8 (0x1100 - 0x1018 = 0xe8 -> imm26 = 0x3a -> 0x9400003a);
  // 1c: ldr x30, [sp] (0xf94003fe); 20: add sp, sp, #16 (0x910043ff); 24: ret (0xd65f03c0);
  // wait: err should restore x30 & sp too! Put err at 0x28: movz x0, #0; ldr x30, [sp]; add sp, sp, #16; ret
  const arm64SliceWords = [
    0xd10043ff, // 00: sub sp, sp, #16
    0xf90003fe, // 04: str x30, [sp]
    0xeb01005f, // 08: cmp x2, x1
    0x540000e8, // 0c: b.hi +28 (0x28)
    0x8b020000, // 10: add x0, x0, x2
    0xcb020021, // 14: sub x1, x1, x2
    0x9400003a, // 18: bl +0xe8 (0x1018 -> 0x1100)
    0xf94003fe, // 1c: ldr x30, [sp]
    0x910043ff, // 20: add sp, sp, #16
    0xd65f03c0, // 24: ret
    0xd2800000, // 28: movz x0, #0
    0xf94003fe, // 2c: ldr x30, [sp]
    0x910043ff, // 30: add sp, sp, #16
    0xd65f03c0, // 34: ret
  ];
  const okArm64Slice = verifyLeaf(wordsToBytes(arm64SliceWords), LEAF_ARM64_PROFILE, arm64CallCtx, arm64CallerSlice);
  assert.equal(okArm64Slice.ok, true, okArm64Slice.code + ": " + okArm64Slice.message);

  // Positive syscall sub-slice: write(1, buf + k, len - k)
  // 00: 48 39 f2       cmp rdx, rsi
  // 03: 77 16          ja done (0x1b)
  // 05: 48 01 d7       add rdi, rdx      ; buf + k
  // 08: 48 29 d6       sub rsi, rdx      ; len - k
  // 0b: 48 89 f2       mov rdx, rsi      ; count = len - k
  // 0e: 48 89 fe       mov rsi, rdi      ; buf = buf + k
  // 11: bf 01 00 00 00 mov edi, 1        ; fd = 1
  // 16: b8 01 00 00 00 mov eax, 1        ; SYS_write
  // 1b: 0f 05          syscall (offset 0x1b)
  // 1d: 31 c0          done: xor eax, eax
  // 1f: c3             ret
  // Fix ja to 0x1d: 0x1d - 0x05 = 0x18!
  const sysSliceBytes = bytesOf("48 39 f2 77 18 48 01 d7 48 29 d6 48 89 f2 48 89 fe bf 01 00 00 00 b8 01 00 00 00 0f 05 31 c0 c3");
  const allowedWrite: AllowedRangeSyscalls = {
    offsets: new Set([0x1b]),
    namesByOffset: new Map([[0x1b, "write"]]),
    terminatingOffsets: new Set(),
  };
  const okSysSlice = verifyLeaf(sysSliceBytes, FUNC_V2_PROFILE, null, callerSliceContract, null, "bytes", null, null, null, allowedWrite);
  assert.equal(okSysSlice.ok, true, okSysSlice.code + ": " + okSysSlice.message);

  // Negative syscall sub-slice: write(1, buf + k, len) (forgets `sub rsi, rdx`) -> illegal-memory-access
  // 00: 48 39 f2; 03: 77 15 (-> 0x1a); 05: 48 01 d7; 08: 48 89 f2; 0b: 48 89 fe; 0e: bf 01 00 00 00; 13: b8 01 00 00 00; 18: 0f 05; 1a: 31 c0 c3
  const badSysBytes = bytesOf("48 39 f2 77 15 48 01 d7 48 89 f2 48 89 fe bf 01 00 00 00 b8 01 00 00 00 0f 05 31 c0 c3");
  const allowedWriteBad: AllowedRangeSyscalls = {
    offsets: new Set([0x18]),
    namesByOffset: new Map([[0x18, "write"]]),
    terminatingOffsets: new Set(),
  };
  const badSysSlice = verifyLeaf(badSysBytes, FUNC_V2_PROFILE, null, callerSliceContract, null, "bytes", null, null, null, allowedWriteBad);
  assert.equal(badSysSlice.ok, false);
  assert.equal(badSysSlice.code, "illegal-memory-access");

  // Positive pointer return sub-slice: returns `buf + k` with declared `span_bytes: param("rcx")` where `k + rcx <= len`
  // Specifically: `cmp rdx, rsi; ja err; sub rsi, rdx; cmp rcx, rsi; ja err; add rdi, rdx; mov rax, rdi; ret`
  const subSliceRetContract = x64Contract(
    [
      { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "rsi" }, align: 1, nullable: false },
      { reg: "rsi", name: "len", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      { reg: "rdx", name: "k", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
      { reg: "rcx", name: "sublen", kind: "int", width: 64, signed: false, min: 0, max: "profile.max_input_bytes" },
    ],
    [{ reg: "rax", name: "slice", kind: "ptr", region: "buf", span_bytes: { op: "param", reg: "rcx" }, nullable: true }],
  );
  // 00: 48 39 f2       cmp rdx, rsi
  // 03: 77 13          ja err (0x18)
  // 05: 48 29 d6       sub rsi, rdx
  // 08: 48 39 f1       cmp rcx, rsi
  // 0b: 77 0b          ja err (0x18)
  // 0d: 48 01 d7       add rdi, rdx
  // 10: 48 89 f8       mov rax, rdi
  // 13: c3             ret
  // 14: 31 c0 c3       (pad? err is at 0x14! fix ja offsets: 0x14 - 0x05 = 0x0f, 0x14 - 0x0d = 0x07)
  const okSubRet = verifyLeaf(
    bytesOf("48 39 f2 77 0f 48 29 d6 48 39 f1 77 07 48 01 d7 48 89 f8 c3 31 c0 c3"),
    LEAF_PROFILE,
    null,
    subSliceRetContract,
  );
  assert.equal(okSubRet.ok, true, okSubRet.code + ": " + okSubRet.message);

  // Negative pointer return sub-slice: skips `cmp rcx, rsi; ja err` -> return-range-violation
  const badSubRet = verifyLeaf(
    bytesOf("48 39 f2 77 0a 48 29 d6 48 01 d7 48 89 f8 c3 31 c0 c3"),
    LEAF_PROFILE,
    null,
    subSliceRetContract,
  );
  assert.equal(badSubRet.ok, false);
  assert.equal(badSubRet.code, "return-range-violation");
});

// ============================================================================
// 7. Preserve non-clobbered regLeq across syscalls (and clear clobbered regs)
// ============================================================================

test("syncRegRelations preserves non-clobbered regLeq across syscalls while clearing syscall-clobbered regs", () => {
  const sysContract = x64Contract(
    [
      { reg: "rdi", name: "a", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
      { reg: "rsi", name: "b", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
      { reg: "rcx", name: "c", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
    ],
    [{ reg: "rax", name: "diff", kind: "int", width: 64, signed: false, min: 0, max: 4096 }],
  );
  // 00: 48 39 f7       cmp rdi, rsi     ; establish regLeq(rdi, rsi, 0)
  // 03: 77 14          ja err (0x19)
  // 05: 48 39 f1       cmp rcx, rsi     ; establish regLeq(rcx, rsi, 0)
  // 08: 77 0f          ja err (0x19)
  // 0a: b8 27 00 00 00 mov eax, 39      ; SYS_getpid (no_mem)
  // 0f: 0f 05          syscall          ; clobbers rax, rcx, r11 ONLY!
  // 11: 48 89 f0       mov rax, rsi     ; state AFTER syscall (offset 0x11)
  // 14: 48 29 f8       sub rax, rdi     ; non-underflowing ONLY if regLeq(rdi, rsi) survived!
  // 17: c3             ret
  // 18: 31 c0 c3       err: xor eax, eax; ret  (fix ja: 0x18 - 0x05 = 0x13, 0x18 - 0x0a = 0x0e)
  const x64SysBytes = bytesOf("48 39 f7 77 13 48 39 f1 77 0e b8 27 00 00 00 0f 05 48 89 f0 48 29 f8 c3 31 c0 c3");
  const allowedGetpid: AllowedRangeSyscalls = {
    offsets: new Set([0x0f]),
    namesByOffset: new Map([[0x0f, "getpid"]]),
    terminatingOffsets: new Set(),
  };
  const okX64Sys = verifyLeaf(x64SysBytes, FUNC_V2_PROFILE, null, sysContract, null, "bytes", null, null, null, allowedGetpid);
  assert.equal(okX64Sys.ok, true, okX64Sys.code + ": " + okX64Sys.message);

  // Also check FlowState directly right after syscall: regLeq(rdi, rsi) survived, regLeq(rcx, rsi) cleared!
  const flowX64 = verifyLeafWithStates(x64SysBytes, FUNC_V2_PROFILE, null, sysContract, null, "bytes", null, null, null, allowedGetpid);
  assert.equal(flowX64.ok, true);
  if (flowX64.ok) {
    const afterSysIdx = flowX64.insns.findIndex((ins) => ins.offset === 0x11);
    assert.ok(afterSysIdx >= 0);
    const st = flowX64.states[afterSysIdx]!;
    const rdiIdx = archGprIndex(DEFAULT_ARCH, "rdi");
    const rsiIdx = archGprIndex(DEFAULT_ARCH, "rsi");
    const rcxIdx = archGprIndex(DEFAULT_ARCH, "rcx");
    assert.equal(findRegBound(st, rdiIdx, rsiIdx), 0, "regLeq(rdi, rsi) must survive x86-64 syscall");
    assert.equal(findRegBound(st, rcxIdx, rsiIdx), null, "regLeq(rcx, rsi) must be cleared across x86-64 syscall");
  }

  // ARM64: x1 <= x2 survives `svc #0`, while x0 <= x2 is cleared by `svc #0`!
  const arm64Arch = archById("linux-aarch64")!;
  const arm64SysContract = arm64Contract(
    [
      { reg: "x0", name: "a", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
      { reg: "x1", name: "b", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
      { reg: "x2", name: "c", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
    ],
    [{ reg: "x0", name: "diff", kind: "int", width: 64, signed: false, min: 0, max: 4096 }],
    { clobbers: ["x0", "x1", "x2", "x8", "flags"] },
  );
  // 00: cmp x0, x2 (0xeb02001f)
  // 04: b.hi err (+28 -> 0x20: 0x540000e8)
  // 08: cmp x1, x2 (0xeb02003f)
  // 0c: b.hi err (+20 -> 0x20: 0x540000a8)
  // 10: movz x8, #172 (SYS_getpid: 0xd2801588)
  // 14: svc #0 (0xd4000001)
  // 18: sub x0, x2, x1 (0xcb010040)
  // 1c: ret (0xd65f03c0)
  // 20: movz x0, #0 (0xd2800000)
  // 24: ret (0xd65f03c0)
  const arm64SysBytes = wordsToBytes([
    0xeb02001f, 0x540000e8, 0xeb02003f, 0x540000a8, 0xd2801588, 0xd4000001, 0xcb010040, 0xd65f03c0, 0xd2800000, 0xd65f03c0,
  ]);
  const allowedArm64Getpid: AllowedRangeSyscalls = {
    offsets: new Set([0x14]),
    namesByOffset: new Map([[0x14, "getpid"]]),
    terminatingOffsets: new Set(),
  };
  const flowArm64 = verifyLeafWithStates(arm64SysBytes, NEON_ARM64_PROFILE, null, arm64SysContract, null, "bytes", null, null, null, allowedArm64Getpid);
  assert.equal(flowArm64.ok, true, flowArm64.ok ? "" : flowArm64.result.code + ": " + flowArm64.result.message);
  if (flowArm64.ok) {
    const afterSvcIdx = flowArm64.insns.findIndex((ins) => ins.offset === 0x18);
    assert.ok(afterSvcIdx >= 0);
    const st = flowArm64.states[afterSvcIdx]!;
    assert.equal(findRegBound(st, archGprIndex(arm64Arch, "x1"), archGprIndex(arm64Arch, "x2")), 0, "regLeq(x1, x2) must survive svc #0");
    assert.equal(findRegBound(st, archGprIndex(arm64Arch, "x0"), archGprIndex(arm64Arch, "x2")), null, "regLeq(x0, x2) must be cleared across svc #0");
  }
});

// ============================================================================
// 8. AArch64 calleeStackBytes fix (no 8-byte x86 return-address overcharge)
// ============================================================================

test("AArch64 applyCallContract charges 0 return-push bytes for bl while x86-64 charges 8", () => {
  const arm64Callee = arm64Contract([], [], { id: "test/arm64_zero_stack", stackBytes: 0, stackAlign: 16 });
  const arm64Entry = contractEntryState(arm64Callee, LEAF_ARM64_PROFILE);
  assert.equal(arm64Entry.ok, true);
  const arm64Bl = decodeArm64Leaf(wordsToBytes([0x94000010])); // bl +0x40
  assert.equal(arm64Bl.ok, true);
  if (arm64Entry.ok && arm64Bl.ok) {
    const target: CallTarget = { rangeId: "c", entryVa: 0x1040, allowedOffsets: [0], contract: arm64Callee, callees: [] };
    const res = applyCallContract(arm64Entry.state, arm64Bl.insns[0]!, target, LEAF_ARM64_PROFILE, null, null);
    assert.equal(res.ok, true, res.ok ? "" : res.violation.message);
    if (res.ok) {
      assert.equal(res.calleeStackBytes, 0, "AArch64 bl does not push a return address onto the stack");
    }
  }

  const x64Callee = x64Contract([], [], { id: "test/x64_zero_stack", stackBytes: 0, stackAlign: 8 });
  const x64Entry = contractEntryState(x64Callee, LEAF_PROFILE);
  assert.equal(x64Entry.ok, true);
  const x64Call = decodeLeaf(bytesOf("e8 10 00 00 00"));
  assert.equal(x64Call.ok, true);
  if (x64Entry.ok && x64Call.ok) {
    const target: CallTarget = { rangeId: "c", entryVa: 0x1015, allowedOffsets: [0], contract: x64Callee, callees: [] };
    const res = applyCallContract(x64Entry.state, x64Call.insns[0]!, target, LEAF_PROFILE, null, null);
    assert.equal(res.ok, true, res.ok ? "" : res.violation.message);
    if (res.ok) {
      assert.equal(res.calleeStackBytes, 8, "x86-64 call pushes an 8-byte return address");
    }
  }
});

// ============================================================================
// 9. transfer.ts vs transfer-ir.ts parity on sub with regLeq and callerSlots
// ============================================================================

test("transfer.ts and transfer-ir.ts agree identically on bounded sub and caller-stack parameter loads", () => {
  const cX64 = x64Contract(
    [
      { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "rsi" }, align: 1, nullable: false },
      { reg: "rsi", name: "len", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
      { reg: "stack:+8", name: "k", kind: "int", width: 64, signed: false, min: 0, max: 100 },
    ],
    [{ reg: "rax", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 4096 }],
  );
  const entry = contractEntryState(cX64, LEAF_PROFILE);
  assert.equal(entry.ok, true);
  // mov rdx, [rsp+8] (48 8b 54 24 08); mov eax, 200 (b8 c8 00 00 00); sub rax, rdx (48 29 d0)
  const decoded = decodeLeaf(bytesOf("48 8b 54 24 08 b8 c8 00 00 00 48 29 d0"));
  assert.equal(decoded.ok, true);
  if (entry.ok && decoded.ok) {
    const lifted = liftAndCheckX64(decoded.insns);
    assert.equal(lifted.ok, true);
    if (lifted.ok) {
      const irStep = makeIrStepInsnX64(lifted.lifted);
      let natState = entry.state;
      let irState = entry.state;
      for (const insn of decoded.insns) {
        const nRes = applyInsn(natState, insn, LEAF_PROFILE, null, null, null, null);
        const iRes = irStep(irState, insn, LEAF_PROFILE, null, null, null, null);
        assert.equal(nRes.ok, true);
        assert.equal(iRes.ok, true);
        if (nRes.ok && iRes.ok) {
          for (let r = 0; r < nRes.state.regs.length; r++) {
            assert.equal(
              equalVal(nRes.state.regs[r]!, iRes.state.regs[r]!),
              true,
              `reg[${String(r)}] mismatch on ${insn.opName}`,
            );
          }
          if (insn.opName === "mov") {
            assert.equal(equalState(nRes.state, iRes.state), true, `state mismatch on ${insn.opName}`);
          }
          natState = nRes.state;
          irState = iRes.state;
        }
      }
      const raxVal = natState.regs[archGprIndex(DEFAULT_ARCH, "rax")]!;
      assert.equal(isInt(raxVal), true);
      if (isInt(raxVal)) {
        assert.equal(raxVal.lo, 100);
        assert.equal(raxVal.hi, 200);
      }
    }
  }

  // ARM64 parity on callerSlots load + sub
  const cArm = arm64Contract(
    [{ reg: "stack:+0", name: "k", kind: "int", width: 64, signed: false, min: 0, max: 50 }],
    [{ reg: "x0", name: "out", kind: "int", width: 64, signed: false, min: 0, max: 100 }],
  );
  const armEntry = contractEntryState(cArm, LEAF_ARM64_PROFILE);
  assert.equal(armEntry.ok, true);
  // ldr x1, [sp, #0] (0xf94003e1); movz x2, #100 (0xd2800c82); sub x0, x2, x1 (0xcb010040)
  const decArm = decodeArm64Leaf(wordsToBytes([0xf94003e1, 0xd2800c82, 0xcb010040]));
  assert.equal(decArm.ok, true);
  if (armEntry.ok && decArm.ok) {
    const liftedArm = liftAndCheckArm64(decArm.insns);
    assert.equal(liftedArm.ok, true);
    if (liftedArm.ok) {
      const irStepArm = makeIrStepInsnArm64(liftedArm.lifted);
      let natState = armEntry.state;
      let irState = armEntry.state;
      for (const insn of decArm.insns) {
        const nRes = applyInsn(natState, insn, LEAF_ARM64_PROFILE, null, null, null, null);
        const iRes = irStepArm(irState, insn, LEAF_ARM64_PROFILE, null, null, null, null);
        assert.equal(nRes.ok, true);
        assert.equal(iRes.ok, true);
        if (nRes.ok && iRes.ok) {
          assert.equal(equalState(nRes.state, iRes.state), true, `ARM64 mismatch on ${insn.opName}`);
          natState = nRes.state;
          irState = iRes.state;
        }
      }
      const x0Val = natState.regs[archGprIndex(archById("linux-aarch64")!, "x0")]!;
      assert.equal(isInt(x0Val), true);
      if (isInt(x0Val)) {
        assert.equal(x0Val.lo, 50);
        assert.equal(x0Val.hi, 100);
      }
    }
  }
});
