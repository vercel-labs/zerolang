/**
 * Positive and negative verification tests for:
 *  - Callee-saved SIMD save/restore (`savedSimd`: AArch64 `d8..d15`/`q8..q15`, Win64 `xmm6..xmm15`)
 *  - Frame-anchored 32B/64B dynamic stack alignment (`rbp`/`x29` + `and rsp, -32/-64` + `mov rsp, rbp`)
 *  - 128B/256B/4096B rounding (`andMaskRounding` / `MAX_ALIGN = 4096`)
 *  - ARM64 pointer alignment (`tst x0/w0, #15`, `and x0, x0, #-16`)
 *  - Shared `[base + index]` normalization in `checkAccessAlignment` (swapped `[rcx + rdi]`)
 *  - Unconditional disconnected pure `nop` loop-header padding
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { test } from "node:test";

import { resolveForeignAbiContext } from "../src/foreign/abi.ts";
import type { RoutineContract } from "../src/catalog/schema.ts";
import { isPtr, ptrAbsAlign } from "../src/verify/domain.ts";
import { leafFlow } from "../src/verify/flow.ts";
import { verifyLeaf, verifyLeafWithStates } from "../src/verify/index.ts";
import { NEON_ARM64_PROFILE } from "../src/verify/isa-arm64.ts";
import { AVX2_PROFILE, AVX512_PROFILE, AVX512_V2_PROFILE, SIMD_PROFILE } from "../src/verify/isa-profile.ts";
import { verifyLeafShadow } from "../src/verify/shadow-ir.ts";

function hexBytes(hex: string): number[] {
  return hex.trim().split(/\s+/).map((p) => Number.parseInt(p, 16));
}

function sha256Hex(bytes: readonly number[]): string {
  return "sha256:" + createHash("sha256").update(Buffer.from(bytes)).digest("hex");
}

function makeX64Contract(
  bytesHex: string,
  opts: {
    isaProfile: string;
    align: number;
    spanBytes?: number;
    access?: "read" | "write" | "readwrite";
    stackBytes?: number;
    stackAlign?: 8 | 16;
    clobbers?: string[];
  },
): RoutineContract {
  const bytes = hexBytes(bytesHex);
  const allGpr = [
    "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
    "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
  ];
  const clobbers = opts.clobbers ?? ["xmm0", "flags"];
  const preserves = [
    ...allGpr.filter((r) => clobbers.indexOf(r) < 0),
    ...(clobbers.indexOf("flags") >= 0 ? [] : ["flags"]),
  ];
  return {
    schema: "zerolang-contract-v2",
    id: "test/simd_align_stack_x64",
    version: "0.0.0",
    target: "linux-x86_64",
    isa_profile: opts.isaProfile,
    verification_mode: "self_verified",
    code_sha256: sha256Hex(bytes),
    code_bytes: bytes.length,
    rodata: null,
    allowed_entry_offsets: [0],
    abi: {
      params: [
        {
          reg: "rdi",
          name: "buf",
          kind: "ptr",
          access: opts.access ?? "read",
          regions: [(opts.access ?? "read") === "read" ? "buf" : "scratch"],
          span_bytes: { op: "const", value: opts.spanBytes ?? 64 },
          align: opts.align,
          nullable: false,
        },
      ],
      returns: [],
      clobbers,
      preserves,
      stack_bytes: opts.stackBytes ?? 0,
      stack_align: opts.stackAlign ?? 16,
    },
    memory: {
      regions: [
        {
          id: (opts.access ?? "read") === "read" ? "buf" : "scratch",
          writable: (opts.access ?? "read") !== "read",
          max_bytes: opts.spanBytes ?? 64,
        },
      ],
      disjoint_pairs: [],
    },
    termination: { kind: "bounded", loop_bounds: [] },
    side_effects: ["pure"],
    tests: { vectors: [] },
  } as unknown as RoutineContract;
}

function win64SimdCtx() {
  const abi = resolveForeignAbiContext({
    abi: "win64",
    target: "linux-x86_64",
    signature: "u64-to-u64",
    callerStackBytes: 0,
    profile: SIMD_PROFILE,
    hasExplicitContract: false,
  });
  if (abi.ok === false) throw new Error(abi.message);
  return abi.verifyCtx;
}

test("AArch64 callee-saved SIMD d8..d15/q8..q15 save/restore verifies and partial/missing/clobbered restores fail closed", () => {
  // Positive 1: stp d8, d9, [sp, #-16]!; fadd d8, d0, d1; fadd d9, d0, d1; ldp d8, d9, [sp], #16; ret
  const stpOk = verifyLeafShadow(
    "arm64-stp-d8-d9-ok",
    hexBytes("e8 27 bf 6d 08 28 61 1e 09 28 61 1e e8 27 c1 6c c0 03 5f d6"),
    NEON_ARM64_PROFILE,
  );
  assert.equal(stpOk.diff, null, JSON.stringify(stpOk.diff));
  assert.equal(stpOk.oldResult.ok, true, `${stpOk.oldResult.code}: ${stpOk.oldResult.message}`);

  // Positive 2: sub sp, sp, #16; str d8, [sp]; add v8.16b, v0.16b, v1.16b; ldr d8, [sp]; add sp, sp, #16; ret
  const strOk = verifyLeafShadow(
    "arm64-str-d8-ok",
    hexBytes("ff 43 00 d1 e8 03 00 fd 08 84 21 4e e8 03 40 fd ff 43 00 91 c0 03 5f d6"),
    NEON_ARM64_PROFILE,
  );
  assert.equal(strOk.diff, null, JSON.stringify(strOk.diff));
  assert.equal(strOk.oldResult.ok, true, `${strOk.oldResult.code}: ${strOk.oldResult.message}`);

  // Positive 3: 128-bit stp q8, q9, [sp, #-32]!; add v8.16b, v0.16b, v1.16b; ldp q8, q9, [sp], #32; ret
  const stpQOk = verifyLeafShadow(
    "arm64-stp-q8-q9-ok",
    hexBytes("e8 27 bf ad 08 84 21 4e e8 27 c1 ac c0 03 5f d6"),
    NEON_ARM64_PROFILE,
  );
  assert.equal(stpQOk.diff, null, JSON.stringify(stpQOk.diff));
  assert.equal(stpQOk.oldResult.ok, true, `${stpQOk.oldResult.code}: ${stpQOk.oldResult.message}`);

  // Negative 1: clobber v8 without saving (`add v8.16b, v0.16b, v1.16b; ret`)
  const clobberOnly = verifyLeafShadow(
    "arm64-clobber-v8-fail",
    hexBytes("08 84 21 4e c0 03 5f d6"),
    NEON_ARM64_PROFILE,
  );
  assert.equal(clobberOnly.diff, null, JSON.stringify(clobberOnly.diff));
  assert.equal(clobberOnly.oldResult.ok, false);
  assert.equal(clobberOnly.oldResult.code, "stack-imbalance");

  // Negative 2: overwrite saved d8 slot with `str xzr, [sp]` before restoring `ldr d8, [sp]`
  const clobberSlot = verifyLeafShadow(
    "arm64-overwrite-saved-d8-fail",
    hexBytes("ff 43 00 d1 e8 03 00 fd 08 84 21 4e ff 03 00 f9 e8 03 40 fd ff 43 00 91 c0 03 5f d6"),
    NEON_ARM64_PROFILE,
  );
  assert.equal(clobberSlot.diff, null, JSON.stringify(clobberSlot.diff));
  assert.equal(clobberSlot.oldResult.ok, false);
  assert.equal(clobberSlot.oldResult.code, "stack-imbalance");

  // Negative 3: narrow 4-byte `str s8, [sp]` / `ldr s8, [sp]` does NOT preserve 64-bit d8
  const narrowSave = verifyLeafShadow(
    "arm64-narrow-s8-fail",
    hexBytes("ff 43 00 d1 e8 03 00 bd 08 28 61 1e e8 03 40 bd ff 43 00 91 c0 03 5f d6"),
    NEON_ARM64_PROFILE,
  );
  assert.equal(narrowSave.diff, null, JSON.stringify(narrowSave.diff));
  assert.equal(narrowSave.oldResult.ok, false);
  assert.equal(narrowSave.oldResult.code, "stack-imbalance");

  // Negative 4: restore d8 from wrong slot (`ldr d8, [sp, #8]`)
  const wrongSlot = verifyLeafShadow(
    "arm64-wrong-slot-d8-fail",
    hexBytes("ff 43 00 d1 e8 03 00 fd 08 84 21 4e e8 07 40 fd ff 43 00 91 c0 03 5f d6"),
    NEON_ARM64_PROFILE,
  );
  assert.equal(wrongSlot.diff, null, JSON.stringify(wrongSlot.diff));
  assert.equal(wrongSlot.oldResult.ok, false);
  assert.equal(wrongSlot.oldResult.code, "stack-imbalance");

  // Negative 5: clobber d8 FIRST, then save dirty d8, then reload dirty d8
  const saveAfterDirty = verifyLeafShadow(
    "arm64-save-dirty-d8-fail",
    hexBytes("ff 43 00 d1 08 84 21 4e e8 03 00 fd e8 03 40 fd ff 43 00 91 c0 03 5f d6"),
    NEON_ARM64_PROFILE,
  );
  assert.equal(saveAfterDirty.diff, null, JSON.stringify(saveAfterDirty.diff));
  assert.equal(saveAfterDirty.oldResult.ok, false);
  assert.equal(saveAfterDirty.oldResult.code, "stack-imbalance");
});

test("Win64 x86-64 callee-saved SIMD xmm6..xmm15 save/restore verifies and missing/partial/overwritten restores fail closed", () => {
  const abiCtx = win64SimdCtx();

  // Positive 1: sub rsp, 24; movaps [rsp], xmm6; xorps xmm6, xmm6; movaps xmm6, [rsp]; add rsp, 24; xor eax, eax; ret
  const movapsOkBytes = hexBytes("48 83 ec 18 0f 29 34 24 0f 57 f6 0f 28 34 24 48 83 c4 18 31 c0 c3");
  const movapsOk = verifyLeaf(movapsOkBytes, SIMD_PROFILE, null, null, null, "bytes", null, null, abiCtx);
  assert.equal(movapsOk.ok, true, movapsOk.ok ? "" : `${movapsOk.code}: ${movapsOk.message}`);
  const movapsFlow = leafFlow(movapsOkBytes, SIMD_PROFILE, null, null, null, abiCtx);
  assert.equal(movapsFlow.ok, true, movapsFlow.ok ? "" : `${movapsFlow.code}: ${movapsFlow.message}`);

  // Positive 2: sub rsp, 24; movdqu [rsp], xmm6; pxor xmm6, xmm6; movdqu xmm6, [rsp]; add rsp, 24; xor eax, eax; ret
  const movdquOkBytes = hexBytes("48 83 ec 18 f3 0f 7f 34 24 66 0f ef f6 f3 0f 6f 34 24 48 83 c4 18 31 c0 c3");
  const movdquOk = verifyLeaf(movdquOkBytes, SIMD_PROFILE, null, null, null, "bytes", null, null, abiCtx);
  assert.equal(movdquOk.ok, true, movdquOk.ok ? "" : `${movdquOk.code}: ${movdquOk.message}`);

  // Negative 1: clobber xmm6 without saving/restoring (`pxor xmm6, xmm6; xor eax, eax; ret`)
  const clobberXmm6 = hexBytes("66 0f ef f6 31 c0 c3");
  const clobberRes = verifyLeaf(clobberXmm6, SIMD_PROFILE, null, null, null, "bytes", null, null, abiCtx);
  assert.equal(clobberRes.ok, false);
  assert.equal(clobberRes.code, "abi-violation");

  // Negative 2: overwrite high 8 bytes of saved xmm6 slot (`mov qword [rsp+8], rax`) before restoring
  const partialOverwrite = hexBytes(
    "48 83 ec 18 0f 29 34 24 0f 57 f6 48 89 44 24 08 0f 28 34 24 48 83 c4 18 31 c0 c3",
  );
  const partialRes = verifyLeaf(partialOverwrite, SIMD_PROFILE, null, null, null, "bytes", null, null, abiCtx);
  assert.equal(partialRes.ok, false);
  assert.equal(partialRes.code, "abi-violation");

  // Negative 3: narrow 8-byte `movlps [rsp], xmm6` / `movlps xmm6, [rsp]` does NOT preserve 128-bit xmm6
  const narrowXmm6 = hexBytes("48 83 ec 18 0f 13 34 24 0f 57 f6 0f 12 34 24 48 83 c4 18 31 c0 c3");
  const narrowRes = verifyLeaf(narrowXmm6, SIMD_PROFILE, null, null, null, "bytes", null, null, abiCtx);
  assert.equal(narrowRes.ok, false);
  assert.equal(narrowRes.code, "abi-violation");

  // Negative 4: branch where only one path restores xmm6 (`test rcx, rcx; jz skip; movaps xmm6, [rsp]; skip: add rsp, 24; ret`)
  const oneArmRestore = hexBytes(
    "48 83 ec 18 0f 29 34 24 0f 57 f6 48 85 c9 74 04 0f 28 34 24 48 83 c4 18 31 c0 c3",
  );
  const oneArmRes = verifyLeaf(oneArmRestore, SIMD_PROFILE, null, null, null, "bytes", null, null, abiCtx);
  assert.equal(oneArmRes.ok, false);
  assert.equal(oneArmRes.code, "abi-violation");
});

test("frame-anchored 32B/64B stack alignment verifies AVX2/AVX-512/ARM64 spills and enforces slack, rbp immutability, and isolation", () => {
  // Positive 1 (x86-64 32B AVX2):
  // push rbp (55); mov rbp, rsp (48 89 e5); and rsp, -32 (48 83 e4 e0); sub rsp, 32 (48 83 ec 20);
  // vmovdqa [rsp], ymm0 (c5 fd 7f 04 24); vmovdqa ymm0, [rsp] (c5 fd 6f 04 24);
  // mov rsp, rbp (48 89 ec); pop rbp (5d); ret (c3)
  const avx2AlignedHex = "55 48 89 e5 48 83 e4 e0 48 83 ec 20 c5 fd 7f 04 24 c5 fd 6f 04 24 48 89 ec 5d c3";
  const avx2Ok = verifyLeafShadow("x64-and-rsp-32-ok", hexBytes(avx2AlignedHex), AVX2_PROFILE);
  assert.equal(avx2Ok.diff, null, JSON.stringify(avx2Ok.diff));
  assert.equal(avx2Ok.oldResult.ok, true, `${avx2Ok.oldResult.code}: ${avx2Ok.oldResult.message}`);
  // Stack budget includes 8 (push rbp) + 24 (32 - 8 slack) + 32 (sub rsp, 32) = 64 bytes.
  assert.equal(avx2Ok.oldResult.facts?.stackBytes, 64);

  // Positive 2 (x86-64 64B AVX-512):
  // push rbp; mov rbp, rsp; and rsp, -64 (48 83 e4 c0); sub rsp, 64 (48 83 ec 40);
  // vmovdqa64 [rsp], zmm0 (62 f1 fd 48 7f 04 24); vmovdqa64 zmm0, [rsp] (62 f1 fd 48 6f 04 24);
  // mov rsp, rbp; pop rbp; ret
  const avx512AlignedHex =
    "55 48 89 e5 48 83 e4 c0 48 83 ec 40 62 f1 fd 48 7f 04 24 62 f1 fd 48 6f 04 24 48 89 ec 5d c3";
  const avx512Ok = verifyLeafShadow("x64-and-rsp-64-ok", hexBytes(avx512AlignedHex), AVX512_PROFILE);
  assert.equal(avx512Ok.diff, null, JSON.stringify(avx512Ok.diff));
  assert.equal(avx512Ok.oldResult.ok, true, `${avx512Ok.oldResult.code}: ${avx512Ok.oldResult.message}`);
  // 8 (push rbp) + 56 (64 - 8 slack) + 64 (sub rsp, 64) = 128 bytes.
  assert.equal(avx512Ok.oldResult.facts?.stackBytes, 128);

  // Positive 3 (AArch64 x29-anchored 32B alignment):
  // stp x29, x30, [sp, #-16]!; mov x29, sp; and sp, x29, #-32; sub sp, sp, #32;
  // str q0, [sp]; ldr q0, [sp]; mov sp, x29; ldp x29, x30, [sp], #16; ret
  const arm64AlignedHex =
    "fd 7b bf a9 fd 03 00 91 bf eb 7b 92 ff 83 00 d1 e0 03 80 3d e0 03 c0 3d bf 03 00 91 fd 7b c1 a8 c0 03 5f d6";
  const arm64Ok = verifyLeafShadow("arm64-and-sp-32-ok", hexBytes(arm64AlignedHex), NEON_ARM64_PROFILE);
  assert.equal(arm64Ok.diff, null, JSON.stringify(arm64Ok.diff));
  assert.equal(arm64Ok.oldResult.ok, true, `${arm64Ok.oldResult.code}: ${arm64Ok.oldResult.message}`);
  // 16 (stp x29, x30) + 24 (32 - 8 slack) + 32 (sub sp, sp, #32) = 72 bytes.
  assert.equal(arm64Ok.oldResult.facts?.stackBytes, 72);

  // Negative 1: `and rsp, -32` without anchoring `mov rbp, rsp` first -> refused!
  const unanchored = verifyLeafShadow(
    "x64-and-rsp-unanchored-fail",
    hexBytes("55 48 83 e4 e0 48 83 ec 20 48 89 ec 5d c3"),
    AVX2_PROFILE,
  );
  assert.equal(unanchored.diff, null, JSON.stringify(unanchored.diff));
  assert.equal(unanchored.oldResult.ok, false);
  assert.equal(unanchored.oldResult.code, "stack-imbalance");

  // Negative 2: mutating `rbp` (`xor ebp, ebp`: 31 ed) while dynamically aligned -> refused!
  const mutateRbp = verifyLeafShadow(
    "x64-and-rsp-mutate-rbp-fail",
    hexBytes("55 48 89 e5 48 83 e4 e0 48 83 ec 20 31 ed 48 89 ec 5d c3"),
    AVX2_PROFILE,
  );
  assert.equal(mutateRbp.diff, null, JSON.stringify(mutateRbp.diff));
  assert.equal(mutateRbp.oldResult.ok, false);
  assert.equal(mutateRbp.oldResult.code, "stack-imbalance");

  // Negative 3: returning while still dynamically aligned (forgot `mov rsp, rbp`) -> refused!
  const forgotRestore = verifyLeafShadow(
    "x64-and-rsp-no-restore-fail",
    hexBytes("55 48 89 e5 48 83 e4 e0 48 83 ec 20 48 83 c4 20 5d c3"),
    AVX2_PROFILE,
  );
  assert.equal(forgotRestore.diff, null, JSON.stringify(forgotRestore.diff));
  assert.equal(forgotRestore.oldResult.ok, false);
  assert.equal(forgotRestore.oldResult.code, "stack-imbalance");

  // Negative 4: misaligned 64B zmm spill under 32B alignment (`and rsp, -32; sub rsp, 64; vmovdqa64 [rsp], zmm0`) -> unaligned-memory-access!
  const zmmUnder32 = verifyLeafShadow(
    "x64-zmm-under-32-fail",
    hexBytes("55 48 89 e5 48 83 e4 e0 48 83 ec 40 62 f1 fd 48 7f 04 24 48 89 ec 5d c3"),
    AVX512_PROFILE,
  );
  assert.equal(zmmUnder32.diff, null, JSON.stringify(zmmUnder32.diff));
  assert.equal(zmmUnder32.oldResult.ok, false);
  assert.equal(zmmUnder32.oldResult.code, "unaligned-memory-access");

  // Negative 5: reaching at/above dynamically aligned base (`[rsp + 32]` when `sub rsp, 32`) -> illegal-memory-access!
  const aboveAligned = verifyLeafShadow(
    "x64-above-aligned-base-fail",
    hexBytes("55 48 89 e5 48 83 e4 e0 48 83 ec 20 48 8b 44 24 20 48 89 ec 5d c3"),
    AVX2_PROFILE,
  );
  assert.equal(aboveAligned.diff, null, JSON.stringify(aboveAligned.diff));
  assert.equal(aboveAligned.oldResult.ok, false);
  assert.equal(aboveAligned.oldResult.code, "illegal-memory-access");

  // Negative 6: slack budget enforcement (tight maxFrameBytes = 96 refuses 128B worst-case 64B-aligned frame)
  const tightProfile = { ...AVX512_PROFILE, maxFrameBytes: 96, maxLocalBytes: 96 };
  const budgetFail = verifyLeafShadow("x64-and-rsp-64-budget-fail", hexBytes(avx512AlignedHex), tightProfile);
  assert.equal(budgetFail.diff, null, JSON.stringify(budgetFail.diff));
  assert.equal(budgetFail.oldResult.ok, false);
  assert.equal(budgetFail.oldResult.code, "stack-imbalance");

  // Negative 7: narrow 32-bit `and esp, -32` (83 e4 e0) refused!
  const narrowAndEsp = verifyLeafShadow(
    "x64-narrow-and-esp-fail",
    hexBytes("55 48 89 e5 83 e4 e0 48 89 ec 5d c3"),
    AVX2_PROFILE,
  );
  assert.equal(narrowAndEsp.diff, null, JSON.stringify(narrowAndEsp.diff));
  assert.equal(narrowAndEsp.oldResult.ok, false);
  assert.equal(narrowAndEsp.oldResult.code, "stack-imbalance");

  // Negative 8: `and rsp, -128` (48 83 e4 80) exceeds 64B dynamic stack alignment cap -> refused!
  const overCapAlign = verifyLeafShadow(
    "x64-and-rsp-128-fail",
    hexBytes("55 48 89 e5 48 83 e4 80 48 89 ec 5d c3"),
    AVX512_PROFILE,
  );
  assert.equal(overCapAlign.diff, null, JSON.stringify(overCapAlign.diff));
  assert.equal(overCapAlign.oldResult.ok, false);
  assert.equal(overCapAlign.oldResult.code, "stack-imbalance");
});

test("128B/256B length rounding and pointer alignment up to 4096B verify with 0 shadow diffs", () => {
  // Positive 1: cmp rsi, 128; jb done; and rsi, -128; movzx eax, byte [rdi + rsi - 1]; ret; done: xor eax, eax; ret
  // 48 81 fe 80 00 00 00 | 72 0a | 48 83 e6 80 | 0f b6 44 37 ff | c3 | 31 c0 | c3
  const round128Hex = "48 81 fe 80 00 00 00 72 0a 48 83 e6 80 0f b6 44 37 ff c3 31 c0 c3";
  const r128 = verifyLeafShadow("x64-and-rsi-128-ok", hexBytes(round128Hex), SIMD_PROFILE);
  assert.equal(r128.diff, null, JSON.stringify(r128.diff));
  assert.equal(r128.oldResult.ok, true, `${r128.oldResult.code}: ${r128.oldResult.message}`);

  // Positive 2: add rdi, 128; and rdi, -128; vmovdqa64 zmm0, [rdi]; ret  (on align=1, span=192 -> proves absAlign >= 128 >= 64!)
  // 48 81 c7 80 00 00 00 | 48 83 e7 80 | 62 f1 fd 48 6f 07 | c3
  const ptr128Hex = "48 81 c7 80 00 00 00 48 83 e7 80 62 f1 fd 48 6f 07 c3";
  const p128 = verifyLeafShadow(
    "x64-and-rdi-128-ok",
    hexBytes(ptr128Hex),
    AVX512_PROFILE,
    null,
    makeX64Contract(ptr128Hex, {
      isaProfile: "zerolang-avx512-v1",
      align: 1,
      spanBytes: 192,
      access: "read",
      clobbers: ["rdi", "xmm0", "flags"],
    }),
  );
  assert.equal(p128.diff, null, JSON.stringify(p128.diff));
  assert.equal(p128.oldResult.ok, true, `${p128.oldResult.code}: ${p128.oldResult.message}`);

  // Positive 3: cmp rsi, 256; jb done; and rsi, -256; movzx eax, byte [rdi + rsi - 1]; ret; done: xor eax, eax; ret
  // 48 81 fe 00 01 00 00 (7) | 72 0d (2 -> +13) | 48 81 e6 00 ff ff ff (7) | 0f b6 44 37 ff (5) | c3 (1) | 31 c0 (2) | c3 (1)
  const round256Hex = "48 81 fe 00 01 00 00 72 0d 48 81 e6 00 ff ff ff 0f b6 44 37 ff c3 31 c0 c3";
  const r256 = verifyLeafShadow("x64-and-rsi-256-ok", hexBytes(round256Hex), SIMD_PROFILE);
  assert.equal(r256.diff, null, JSON.stringify(r256.diff));
  assert.equal(r256.oldResult.ok, true, `${r256.oldResult.code}: ${r256.oldResult.message}`);

  // Negative: `and rdi, -128` with only `add rdi, 64` (offLo = 64 < 127) must fail closed!
  const ptr128BadHex = "48 83 c7 40 48 83 e7 80 62 f1 fd 48 6f 07 c3";
  const p128Bad = verifyLeafShadow(
    "x64-and-rdi-128-underflow-fail",
    hexBytes(ptr128BadHex),
    AVX512_PROFILE,
    null,
    makeX64Contract(ptr128BadHex, {
      isaProfile: "zerolang-avx512-v1",
      align: 1,
      spanBytes: 192,
      access: "read",
      clobbers: ["rdi", "xmm0", "flags"],
    }),
  );
  assert.equal(p128Bad.diff, null, JSON.stringify(p128Bad.diff));
  assert.equal(p128Bad.oldResult.ok, false);
  assert.equal(p128Bad.oldResult.code, "illegal-memory-access");
});

test("ARM64 pointer alignment via tst x0/w0, #15 and and x0, x0, #-16 refines absAlign in both direct and IR verifiers", () => {
  // Positive 1: tst x0, #15 (1f 0c 40 f2); b.ne +8 (41 00 00 54); ret (c0 03 5f d6); ret (c0 03 5f d6)
  const tst64Bytes = hexBytes("1f 0c 40 f2 41 00 00 54 c0 03 5f d6 c0 03 5f d6");
  const tst64Shadow = verifyLeafShadow("arm64-tst-x0-15", tst64Bytes, NEON_ARM64_PROFILE);
  assert.equal(tst64Shadow.diff, null, JSON.stringify(tst64Shadow.diff));
  assert.equal(tst64Shadow.oldResult.ok, true, `${tst64Shadow.oldResult.code}: ${tst64Shadow.oldResult.message}`);

  const tst64WithStates = verifyLeafWithStates(tst64Bytes, NEON_ARM64_PROFILE);
  assert.equal(tst64WithStates.ok, true);
  if (tst64WithStates.ok) {
    // At index 2 (fallthrough after `b.ne`, i.e., (x0 & 15) == 0), x0 has absAlign === 16.
    const alignedX0 = tst64WithStates.states[2]!.regs[0]!;
    assert.ok(isPtr(alignedX0));
    assert.equal(ptrAbsAlign(alignedX0), 16);
    // At index 3 (taken `b.ne`, i.e., (x0 & 15) != 0), x0 stays absAlign === 1.
    const unalignedX0 = tst64WithStates.states[3]!.regs[0]!;
    assert.ok(isPtr(unalignedX0));
    assert.equal(ptrAbsAlign(unalignedX0), 1);
  }

  // Positive 2: 32-bit `tst w0, #15` (1f 0c 00 72) also proves 16B alignment on 64-bit pointer x0.
  const tst32Bytes = hexBytes("1f 0c 00 72 41 00 00 54 c0 03 5f d6 c0 03 5f d6");
  const tst32WithStates = verifyLeafWithStates(tst32Bytes, NEON_ARM64_PROFILE);
  assert.equal(tst32WithStates.ok, true);
  if (tst32WithStates.ok) {
    const alignedX0 = tst32WithStates.states[2]!.regs[0]!;
    assert.ok(isPtr(alignedX0));
    assert.equal(ptrAbsAlign(alignedX0), 16);
  }

  // Positive 3: `add x0, x0, #16; and x0, x0, #-16; ret` proves absAlign === 16.
  const andDownBytes = hexBytes("00 40 00 91 00 ec 7c 92 c0 03 5f d6");
  const andDownShadow = verifyLeafShadow("arm64-and-x0-neg16", andDownBytes, NEON_ARM64_PROFILE);
  assert.equal(andDownShadow.diff, null, JSON.stringify(andDownShadow.diff));
  assert.equal(andDownShadow.oldResult.ok, true);
  const andDownStates = verifyLeafWithStates(andDownBytes, NEON_ARM64_PROFILE);
  assert.equal(andDownStates.ok, true);
  if (andDownStates.ok) {
    const alignedX0 = andDownStates.states[2]!.regs[0]!;
    assert.ok(isPtr(alignedX0));
    assert.equal(ptrAbsAlign(alignedX0), 16);
  }

  // Negative: `tst x0, #7` only proves 8B alignment, never 16B.
  const tst7Bytes = hexBytes("1f 08 40 f2 41 00 00 54 c0 03 5f d6 c0 03 5f d6");
  const tst7States = verifyLeafWithStates(tst7Bytes, NEON_ARM64_PROFILE);
  assert.equal(tst7States.ok, true);
  if (tst7States.ok) {
    const x0Val = tst7States.states[2]!.regs[0]!;
    assert.ok(isPtr(x0Val));
    assert.equal(ptrAbsAlign(x0Val), 8);
  }
});

test("checkAccessAlignment shares [base + index] normalization for swapped [rcx + rdi] operands", () => {
  // Positive 1: xor ecx, ecx (31 c9); movaps xmm0, [rcx + rdi] (0f 28 04 39); ret (c3)
  const swapZeroHex = "31 c9 0f 28 04 39 c3";
  const swapZero = verifyLeafShadow(
    "x64-swapped-rcx-rdi-0-ok",
    hexBytes(swapZeroHex),
    SIMD_PROFILE,
    null,
    makeX64Contract(swapZeroHex, {
      isaProfile: "zerolang-simd-v1",
      align: 16,
      spanBytes: 32,
      access: "read",
      clobbers: ["rcx", "xmm0", "flags"],
    }),
  );
  assert.equal(swapZero.diff, null, JSON.stringify(swapZero.diff));
  assert.equal(swapZero.oldResult.ok, true, `${swapZero.oldResult.code}: ${swapZero.oldResult.message}`);

  // Positive 2: mov ecx, 16 (b9 10 00 00 00); movaps xmm0, [rcx + rdi] (0f 28 04 39); ret (c3)
  const swap16Hex = "b9 10 00 00 00 0f 28 04 39 c3";
  const swap16 = verifyLeafShadow(
    "x64-swapped-rcx-rdi-16-ok",
    hexBytes(swap16Hex),
    SIMD_PROFILE,
    null,
    makeX64Contract(swap16Hex, {
      isaProfile: "zerolang-simd-v1",
      align: 16,
      spanBytes: 32,
      access: "read",
      clobbers: ["rcx", "xmm0", "flags"],
    }),
  );
  assert.equal(swap16.diff, null, JSON.stringify(swap16.diff));
  assert.equal(swap16.oldResult.ok, true, `${swap16.oldResult.code}: ${swap16.oldResult.message}`);

  // Negative: mov ecx, 8 (b9 08 00 00 00); movaps xmm0, [rcx + rdi] (0f 28 04 39); ret (c3) -> unaligned!
  const swap8Hex = "b9 08 00 00 00 0f 28 04 39 c3";
  const swap8 = verifyLeafShadow(
    "x64-swapped-rcx-rdi-8-fail",
    hexBytes(swap8Hex),
    SIMD_PROFILE,
    null,
    makeX64Contract(swap8Hex, {
      isaProfile: "zerolang-simd-v1",
      align: 16,
      spanBytes: 32,
      access: "read",
      clobbers: ["rcx", "xmm0", "flags"],
    }),
  );
  assert.equal(swap8.diff, null, JSON.stringify(swap8.diff));
  assert.equal(swap8.oldResult.ok, false);
  assert.equal(swap8.oldResult.code, "unaligned-memory-access");
});

test("disconnected pure nop padding before a loop header verifies natively while non-nop dead bytes fail closed", () => {
  // Native x86-64 leaf with unreachable 8-byte nop padding before a counted loop header:
  // xor eax, eax (31 c0); cmp rax, rsi (48 39 f0); jae done (+19 = 13); jmp loop (+8 = 08);
  // nopl 0(%rax,%rax,1) (0f 1f 84 00 00 00 00 00) [8B disconnected padding];
  // loop: add rax, 1 (48 83 c0 01); cmp rax, rsi (48 39 f0); jb loop (-9 = f7);
  // done: ret (c3)
  const loopPadHex =
    "31 c0 48 39 f0 73 13 eb 08 0f 1f 84 00 00 00 00 00 48 83 c0 01 48 39 f0 72 f7 c3";
  const okRes = verifyLeafShadow("x64-native-loop-nop-pad-ok", hexBytes(loopPadHex), SIMD_PROFILE);
  assert.equal(okRes.diff, null, JSON.stringify(okRes.diff));
  assert.equal(okRes.oldResult.ok, true, `${okRes.oldResult.code}: ${okRes.oldResult.message}`);

  // Replacing the unreachable nop with a real instruction (`xor ecx, ecx`) must still fail closed!
  const badPadHex = "31 c0 48 39 f0 73 0d eb 02 31 c9 48 83 c0 01 48 39 f0 72 f7 c3";
  const badRes = verifyLeafShadow("x64-native-loop-non-nop-fail", hexBytes(badPadHex), SIMD_PROFILE);
  assert.equal(badRes.diff, null, JSON.stringify(badRes.diff));
  assert.equal(badRes.oldResult.ok, false);
  assert.equal(badRes.oldResult.code, "unreachable-instruction");
});

test("syncWalks invalidates stale pointer/counter walks in dynamically aligned spill slots", () => {
  // Negative: spill `rdi` (holding entry walk `off + rsi == len`) into an aligned frame,
  // reassign counter `rsi` (`mov esi, 1`), reload `rdi` into `rcx`, and dereference `[rcx]`
  // with NO length guard (OOB when len == 0!). Must fail closed in both direct and IR verifiers.
  // push rbp (55); mov rbp, rsp (48 89 e5); and rsp, -32 (48 83 e4 e0); sub rsp, 32 (48 83 ec 20);
  // mov [rsp], rdi (48 89 3c 24); mov esi, 1 (be 01 00 00 00); mov rcx, [rsp] (48 8b 0c 24);
  // movzx eax, byte [rcx] (0f b6 01); mov rsp, rbp (48 89 ec); pop rbp (5d); ret (c3)
  const staleWalkHex =
    "55 48 89 e5 48 83 e4 e0 48 83 ec 20 48 89 3c 24 be 01 00 00 00 48 8b 0c 24 0f b6 01 48 89 ec 5d c3";
  const staleRes = verifyLeafShadow("x64-aligned-spill-stale-walk-fail", hexBytes(staleWalkHex), AVX2_PROFILE);
  assert.equal(staleRes.diff, null, JSON.stringify(staleRes.diff));
  assert.equal(staleRes.oldResult.ok, false);
  assert.equal(staleRes.oldResult.code, "illegal-memory-access");

  // Positive: properly guarded (`test rsi, rsi; jz done`) without corrupting `rsi`, reloading
  // the spilled pointer from the aligned frame keeps the live walk and proves `byte [rcx]` safe.
  // test rsi, rsi (48 85 f6); jz done (+28 = 1c);
  // push rbp (55); mov rbp, rsp (48 89 e5); and rsp, -32 (48 83 e4 e0); sub rsp, 32 (48 83 ec 20);
  // mov [rsp], rdi (48 89 3c 24); mov rcx, [rsp] (48 8b 0c 24); movzx eax, byte [rcx] (0f b6 01);
  // mov rsp, rbp (48 89 ec); pop rbp (5d); ret (c3);
  // done: xor eax, eax (31 c0); ret (c3)
  const validWalkHex =
    "48 85 f6 74 1c 55 48 89 e5 48 83 e4 e0 48 83 ec 20 48 89 3c 24 48 8b 0c 24 0f b6 01 48 89 ec 5d c3 31 c0 c3";
  const validRes = verifyLeafShadow("x64-aligned-spill-valid-walk-ok", hexBytes(validWalkHex), AVX2_PROFILE);
  assert.equal(validRes.diff, null, JSON.stringify(validRes.diff));
  assert.equal(validRes.oldResult.ok, true, `${validRes.oldResult.code}: ${validRes.oldResult.message}`);
});

test("checkStackProbes includes dynamic alignment slack and aligned-frame allocation in guard-page probe depth", () => {
  const largeAvx512 = {
    ...AVX512_V2_PROFILE,
    maxStackBytes: 8192,
    maxFrameBytes: 8192,
    maxLocalBytes: 8192,
  };

  // Negative 1: `push rbp` (8B probed) + `and rsp, -64` (56B slack -> 64B) + `sub rsp, 4048`
  // reaches worst-case depth 4112B (4112 - 8 = 4104 > 4096 guard page!) even though 4048 < 4096.
  // Touching `[rsp]` without an intermediate guard-page probe MUST fail closed.
  // push rbp (55); mov rbp, rsp (48 89 e5); and rsp, -64 (48 83 e4 c0);
  // sub rsp, 4048 (48 81 ec d0 0f 00 00); mov [rsp], rax (48 89 04 24);
  // mov rsp, rbp (48 89 ec); pop rbp (5d); ret (c3)
  const slackSkipHex = "55 48 89 e5 48 83 e4 c0 48 81 ec d0 0f 00 00 48 89 04 24 48 89 ec 5d c3";
  const slackSkipRes = verifyLeafShadow("x64-aligned-guard-page-slack-fail", hexBytes(slackSkipHex), largeAvx512);
  assert.equal(slackSkipRes.diff, null, JSON.stringify(slackSkipRes.diff));
  assert.equal(slackSkipRes.oldResult.ok, false);
  assert.equal(slackSkipRes.oldResult.code, "stack-imbalance");
  assert.match(slackSkipRes.oldResult.message, /guard page/);

  // Negative 2: `and rsp, -32; sub rsp, 4096; mov [rsp], rax` skips guard page (4128 - 8 = 4120 > 4096).
  const pageSkipHex = "55 48 89 e5 48 83 e4 e0 48 81 ec 00 10 00 00 48 89 04 24 48 89 ec 5d c3";
  const pageSkipRes = verifyLeafShadow("x64-aligned-guard-page-4096-fail", hexBytes(pageSkipHex), largeAvx512);
  assert.equal(pageSkipRes.diff, null, JSON.stringify(pageSkipRes.diff));
  assert.equal(pageSkipRes.oldResult.ok, false);
  assert.equal(pageSkipRes.oldResult.code, "stack-imbalance");
  assert.match(pageSkipRes.oldResult.message, /guard page/);

  // Positive: sequential intermediate probe at `[rsp + 128]` (maxDeepest = 4160 - 128 = 4032,
  // 4032 - 8 = 4024 <= 4096; advances curProbed to minDeepest = 4104 - 128 = 3976) before
  // touching `[rsp]` (maxDeepest = 4160, 4160 - 3976 = 184 <= 4096) verifies cleanly!
  // mov [rsp + 128], rax = 48 89 84 24 80 00 00 00
  const probedHex =
    "55 48 89 e5 48 83 e4 c0 48 81 ec 00 10 00 00 48 89 84 24 80 00 00 00 48 89 04 24 48 89 ec 5d c3";
  const probedRes = verifyLeafShadow("x64-aligned-guard-page-probed-ok", hexBytes(probedHex), largeAvx512);
  assert.equal(probedRes.diff, null, JSON.stringify(probedRes.diff));
  assert.equal(probedRes.oldResult.ok, true, `${probedRes.oldResult.code}: ${probedRes.oldResult.message}`);
});
