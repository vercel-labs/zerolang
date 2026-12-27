/**
 * Toolchain-free positive and negative soundness tests for compiler-emitted unrolled-loop
 * patterns, relational register bounds, negative length gaps, and x86-64 RIP-relative RODATA
 * pointer resolution (including symmetric `scale=1` SIB addressing).
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import { verifyLeaf } from "../src/verify/index.ts";
import { FUNC_V2_PROFILE } from "../src/verify/isa-profile.ts";
import type { JumpTableContext } from "../src/verify/jump-tables.ts";

function hexBytes(hex: string): number[] {
  return hex
    .trim()
    .split(/\s+/)
    .map((b) => Number.parseInt(b, 16));
}

test("positive & negative: step-4 != loop verifies when bound is masked to multiple of 4 and fails closed when unmasked", () => {
  // Positive:
  //   cmp rsi, 4; jb ret
  //   and rsi, -4
  //   xor eax, eax; xor r8d, r8d
  // loop:
  //   movzx edx, byte [rdi + r8]
  //   add rax, rdx
  //   movzx edx, byte [rdi + r8 + 3]
  //   add rax, rdx
  //   add r8, 4
  //   cmp rsi, r8
  //   jne loop
  // ret: ret
  const alignedLoop = hexBytes(
    "48 83 fe 04 72 23 " +
      "48 83 e6 fc " +
      "31 c0 45 31 c0 " +
      "42 0f b6 14 07 48 01 d0 " +
      "42 0f b6 54 07 03 48 01 d0 " +
      "49 83 c0 04 4c 39 c6 75 e6 " +
      "c3",
  );
  const pos = verifyLeaf(alignedLoop, FUNC_V2_PROFILE);
  assert.equal(pos.ok, true, pos.ok ? "" : `${pos.code}: ${pos.message}`);

  // Negative: omit `and rsi, -4` (replace with 4-byte nop `0f 1f 40 00`).
  // With rsi = 5, r8 steps 0 -> 4 -> 8 != 5 and reads out of bounds / loops past length!
  const unalignedLoop = hexBytes(
    "48 83 fe 04 72 23 " +
      "0f 1f 40 00 " +
      "31 c0 45 31 c0 " +
      "42 0f b6 14 07 48 01 d0 " +
      "42 0f b6 54 07 03 48 01 d0 " +
      "49 83 c0 04 4c 39 c6 75 e6 " +
      "c3",
  );
  const neg = verifyLeaf(unalignedLoop, FUNC_V2_PROFILE);
  assert.equal(neg.ok, false, "unaligned step-4 != loop must fail closed");
});

test("positive & negative: LLVM lookahead-compare induction (lea + add + cmp + mov + jbe)", () => {
  // Positive:
  //   xor eax, eax
  //   cmp rsi, 8; jb ret
  //   xor r8d, r8d
  // loop:
  //   movzx ecx, byte [rdi + r8]
  //   add rax, rcx
  //   movzx ecx, byte [rdi + r8 + 7]
  //   add rax, rcx
  //   lea rdx, [r8 + 8]
  //   add r8, 16
  //   cmp r8, rsi
  //   mov r8, rdx
  //   jbe loop
  // ret: ret
  const lookaheadOk = hexBytes(
    "31 c0 " +
      "48 83 fe 08 72 24 " +
      "45 31 c0 " +
      "42 0f b6 0c 07 48 01 c8 " +
      "42 0f b6 4c 07 07 48 01 c8 " +
      "49 8d 50 08 49 83 c0 10 49 39 f0 49 89 d0 76 df " +
      "c3",
  );
  const pos = verifyLeaf(lookaheadOk, FUNC_V2_PROFILE);
  assert.equal(pos.ok, true, pos.ok ? "" : `${pos.code}: ${pos.message}`);

  // Negative: `add r8, 8` instead of `add r8, 16` only checks `next_r8 <= rsi`,
  // NOT `next_r8 + 8 <= rsi`, so `[rdi + r8 + 7]` can read 7 bytes past end!
  const lookaheadBad = hexBytes(
    "31 c0 " +
      "48 83 fe 08 72 24 " +
      "45 31 c0 " +
      "42 0f b6 0c 07 48 01 c8 " +
      "42 0f b6 4c 07 07 48 01 c8 " +
      "49 8d 50 08 49 83 c0 08 49 39 f0 49 89 d0 76 df " +
      "c3",
  );
  const neg = verifyLeaf(lookaheadBad, FUNC_V2_PROFILE);
  assert.equal(neg.ok, false, "under-guarded lookahead-compare loop must fail closed");
});

test("positive & negative: lockstep inc/dec + negative gap cmp r8,-4 + 4x tail != loop", () => {
  // Exact structure emitted by rustc -C opt-level=3 for the post-8x tail:
  //   xor eax, eax; xor edx, edx
  //   mov r8, rdx; sub r8, rsi; jae ret
  //   mov r9, rsi; and r9, 3; je tail4_check
  // tail1:
  //   movzx ecx, byte [rdi + rdx]; add rax, rcx; inc rdx; dec r9; jne tail1
  // tail4_check:
  //   cmp r8, -4; ja ret
  // tail4:
  //   movzx ecx, byte [rdi + rdx + 3]; add rax, rcx; add rdx, 4; cmp rsi, rdx; jne tail4
  // ret: ret
  const tailOk = hexBytes(
    "31 c0 31 d2 " +
      "49 89 d0 49 29 f0 73 2f " +
      "49 89 f1 49 83 e1 03 74 0f " +
      "0f b6 0c 17 48 01 c8 48 ff c2 49 ff c9 75 f1 " +
      "49 83 f8 fc 77 11 " +
      "0f b6 4c 17 03 48 01 c8 48 83 c2 04 48 39 d6 75 ef " +
      "c3",
  );
  const pos = verifyLeaf(tailOk, FUNC_V2_PROFILE);
  assert.equal(pos.ok, true, pos.ok ? "" : `${pos.code}: ${pos.message}`);

  // Negative: `cmp r8, -2` (`49 83 f8 fe`) instead of `-4` (`fc`) does NOT prove 4 bytes remain
  // when `r9` was 3 (only proves `L - rdx0 >= 2`, which allows `rdx = rdx0 + 3 > L` or `L - rdx = 0`)!
  const tailBad = hexBytes(
    "31 c0 31 d2 " +
      "49 89 d0 49 29 f0 73 2f " +
      "49 89 f1 49 83 e1 03 74 0f " +
      "0f b6 0c 17 48 01 c8 48 ff c2 49 ff c9 75 f1 " +
      "49 83 f8 fe 77 11 " +
      "0f b6 4c 17 03 48 01 c8 48 83 c2 04 48 39 d6 75 ef " +
      "c3",
  );
  const neg = verifyLeaf(tailBad, FUNC_V2_PROFILE);
  assert.equal(neg.ok, false, "cmp r8, -2 must not prove 4 bytes remain for tail4");
});

test("positive & negative: x86-64 RIP-relative RODATA lea with symmetric scale=1 SIB [idx + ptr*1]", () => {
  // Code at va=0x2000, RODATA table (16 bytes) at va=0x1000:
  //   test rsi, rsi; je ret
  //   lea r8, [rip - 0x100c]   ; offset=5, len=7 -> next_rip=0x200c -> targetVa=0x1000
  //   movzx r9d, byte [rdi]
  //   and r9d, 0x0f
  //   movzx eax, byte [r9 + r8*1] ; swapped SIB (base=r9 int [0..15], index=r8 ptr, scale=1)
  //   ret
  // ret: xor eax, eax; ret
  const roCode = hexBytes(
    "48 85 f6 74 15 " +
      "4c 8d 05 f4 ef ff ff " +
      "44 0f b6 0f " +
      "41 83 e1 0f " +
      "47 0f b6 04 01 " +
      "c3 " +
      "31 c0 c3",
  );
  const okCtx: JumpTableContext = {
    codeVa: 0x2000,
    roRegions: [{ va: 0x1000, bytes: new Array<number>(16).fill(0x42) }],
    isPie: true,
  };
  const pos = verifyLeaf(roCode, FUNC_V2_PROFILE, null, null, null, "bytes", null, okCtx);
  assert.equal(pos.ok, true, pos.ok ? "" : `${pos.code}: ${pos.message}`);

  // Negative 1: RODATA region is only 8 bytes, while index `r9` reaches 15 -> must fail closed!
  const shortCtx: JumpTableContext = {
    codeVa: 0x2000,
    roRegions: [{ va: 0x1000, bytes: new Array<number>(8).fill(0x42) }],
    isPie: true,
  };
  const negShort = verifyLeaf(roCode, FUNC_V2_PROFILE, null, null, null, "bytes", null, shortCtx);
  assert.equal(negShort.ok, false, "access past RODATA segment end must fail closed");

  // Negative 2: no RODATA region covers targetVa=0x1000 -> must fail closed!
  const noRo = verifyLeaf(roCode, FUNC_V2_PROFILE, null, null, null, "bytes", null, null);
  assert.equal(noRo.ok, false, "RIP-relative lea without verified RODATA region must fail closed");

  // Security regression #1156(c): narrow 32-bit RIP-relative LEA (`8d 05 ...` = lea eax, [rip+disp32])
  // truncates upper 32 bits and must NEVER be certified as a full-width 64-bit RODATA pointer.
  const narrowRoCode = hexBytes("8d 05 f9 ef ff ff 0f b6 00 c3");
  const narrowRes = verifyLeaf(narrowRoCode, FUNC_V2_PROFILE, null, null, null, "bytes", null, okCtx);
  assert.equal(narrowRes.ok, false, "32-bit RIP-relative LEA must fail closed");

  // Security regression #1156(a): omitting `jae ret` after `sub r8, rsi` leaves r8 === 0 reachable
  // when counter === L, so `cmp r8, -4; ja ret` MUST NOT certify 4 bytes remaining!
  const noJaeTail = hexBytes(
    "31 c0 31 d2 " +
      "49 89 d0 49 29 f0 90 90 " +
      "49 89 f1 49 83 e1 03 74 0f " +
      "0f b6 0c 17 48 01 c8 48 ff c2 49 ff c9 75 f1 " +
      "49 83 f8 fc 77 11 " +
      "0f b6 4c 17 03 48 01 c8 48 83 c2 04 48 39 d6 75 ef " +
      "c3",
  );
  const noJaeRes = verifyLeaf(noJaeTail, FUNC_V2_PROFILE);
  assert.equal(noJaeRes.ok, false, "zero-gap r8 without jae guard must fail closed");
});
