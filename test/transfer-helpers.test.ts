import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { ROOT, readCatalogContract } from "./harness.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract } from "../src/catalog/schema.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  MAX_ALIGN,
  alignedStackAccessAlign,
  andMaskRounding,
  effectiveMemAlign,
  gcdAlign,
  isPow2Align,
  isValidTestAlignMask,
  pow2AlignOfConst,
  stackAccessAlign,
} from "../src/verify/align.ts";
import {
  negateCondition,
  normalizeCond,
  signedCondAsUnsigned,
  unsignedCond,
} from "../src/verify/cond.ts";
import {
  MAX_REG_BOUNDS,
  MAX_REG_DIFFS,
  MAX_REG_SUM_LEN,
  MAX_TRACKED,
  addRegBound,
  addRegDiff,
  addRegSumLen,
  effectiveNonZeroWidth,
  emptyFrame,
  equalVal,
  intVal,
  joinVal,
  noWritten,
  topVal,
  valLeq,
  withNonZeroWidth,
  type FlowState,
} from "../src/verify/domain.ts";
import { verifyLeaf, verifyLeafWithStates } from "../src/verify/index.ts";
import { AVX2_PROFILE, LEAF_PROFILE, SIMD_PROFILE } from "../src/verify/isa-profile.ts";
import { LEAF_ARM64_PROFILE, NEON_ARM64_PROFILE } from "../src/verify/isa-arm64.ts";
import { verifyLeafShadow } from "../src/verify/shadow-ir.ts";
import type { RoutineContract } from "../src/catalog/schema.ts";

function hexBytes(hex: string): number[] {
  return hex.trim().split(/\s+/).map((p) => Number.parseInt(p, 16));
}

test("cond.ts normalizes and negates x86-64 and AArch64 branch predicates", () => {
  assert.equal(normalizeCond("eq"), "e");
  assert.equal(normalizeCond("lo"), "b");
  assert.equal(normalizeCond("hs"), "ae");
  assert.equal(normalizeCond("ls"), "be");
  assert.equal(normalizeCond("hi"), "a");
  assert.equal(normalizeCond("lt"), "l");
  assert.equal(normalizeCond("gt"), "g");
  assert.equal(normalizeCond("mi"), "s");
  assert.equal(normalizeCond("pl"), "ns");
  assert.equal(normalizeCond("p"), "p");
  assert.equal(normalizeCond("pe"), "p");
  assert.equal(normalizeCond("np"), "np");
  assert.equal(normalizeCond("po"), "np");

  assert.equal(negateCondition("eq"), "ne");
  assert.equal(negateCondition("lo"), "ae");
  assert.equal(negateCondition("hs"), "b");
  assert.equal(negateCondition("ls"), "a");
  assert.equal(negateCondition("hi"), "be");
  assert.equal(negateCondition("lt"), "ge");
  assert.equal(negateCondition("gt"), "le");
  assert.equal(negateCondition("mi"), "ns");
  assert.equal(negateCondition("pl"), "s");
  assert.equal(negateCondition("p"), "np");
  assert.equal(negateCondition("pe"), "np");
  assert.equal(negateCondition("np"), "p");
  assert.equal(negateCondition("po"), "p");

  assert.equal(unsignedCond("hi"), "a");
  assert.equal(unsignedCond("lt"), null);
  assert.equal(unsignedCond("p"), null);
  assert.equal(unsignedCond("np"), null);
  assert.equal(signedCondAsUnsigned("lt"), "b");
  assert.equal(signedCondAsUnsigned("hi"), null);
});

test("align.ts guards 32-bit shift overflow on large masks and preserves tight power-of-two rounding", () => {
  assert.equal(MAX_ALIGN, 4096);
  assert.equal(gcdAlign(64, 48), 16);
  assert.equal(gcdAlign(4096, 0), 4096);
  assert.equal(gcdAlign(4096, 128), 128);
  assert.equal(pow2AlignOfConst(0), 4096);
  assert.equal(pow2AlignOfConst(32), 32);
  assert.equal(pow2AlignOfConst(256), 256);
  assert.equal(pow2AlignOfConst(4096), 4096);
  assert.equal(pow2AlignOfConst(24), 8);

  assert.equal(isPow2Align(2), true);
  assert.equal(isPow2Align(128), true);
  assert.equal(isPow2Align(4096), true);
  assert.equal(isPow2Align(8192), false);
  assert.equal(isPow2Align(1), false);
  assert.equal(isPow2Align(48), false);

  assert.equal(isValidTestAlignMask(15, 64), true);
  assert.equal(isValidTestAlignMask(4095, 64), true);
  assert.equal(isValidTestAlignMask(4095, 32), true);
  assert.equal(isValidTestAlignMask(4095, 16), true);
  assert.equal(isValidTestAlignMask(255, 8), true);
  assert.equal(isValidTestAlignMask(511, 8), false);
  assert.equal(isValidTestAlignMask(4096, 64), false);
  assert.equal(isValidTestAlignMask(14, 64), false);

  const left = { lo: 5000, hi: 10000, maxMinusLen: 0, align: 1 };
  for (const align of [2, 4, 8, 16, 32, 64, 128, 256, 512, 1024, 2048, 4096]) {
    const out = andMaskRounding(left, -align, MAX_TRACKED);
    assert.equal(out.align, align, `align=${align}`);
    assert.equal(out.lo, Math.max(0, 5000 - (align - 1)), `lo for align=${align}`);
    assert.equal(out.hi, 10000);
    assert.equal(out.minMinusLen, null);
    assert.equal(out.maxMinusLen, 0);
    assert.equal(out.invalidateWalks, true);
  }

  // Regression: tz = 31 (-2^31) and tz = 32 (-2^32) must NEVER overflow 1 << tz into a bogus lower bound.
  const tz31 = andMaskRounding(left, -2147483648, MAX_TRACKED);
  assert.equal(tz31.lo, 0);
  assert.equal(tz31.align, 4096);
  const tz32 = andMaskRounding(left, -4294967296, MAX_TRACKED);
  assert.equal(tz32.lo, 0);
  assert.equal(tz32.align, 4096);
  const nonSafe = andMaskRounding(left, Number.MAX_SAFE_INTEGER + 100, MAX_TRACKED);
  assert.equal(nonSafe.lo, 0);
  assert.equal(nonSafe.align, 1);

  // Non-power-of-two negative masks keep lo = 0 and sound divisor.
  const nonPow2 = andMaskRounding(left, -6, MAX_TRACKED);
  assert.equal(nonPow2.lo, 0);
  assert.equal(nonPow2.align, 2);

  // Effective memory and stack alignment helpers.
  assert.equal(effectiveMemAlign(16, 64, 64, 1, 16, 1, 32), 16);
  assert.equal(effectiveMemAlign(16, 64, 1, 1, 16, 1, 0), 1);
  assert.equal(effectiveMemAlign(1, 1, 1, 16, 16, 1, 0), 16);
  assert.equal(stackAccessAlign("mod16_8", 8, 0), 16);
  assert.equal(stackAccessAlign("mod16_8", 0, 0), 8);
  assert.equal(stackAccessAlign("mod8_any", 8, 0), 8);
  assert.equal(alignedStackAccessAlign(32, 32, 0), 32);
  assert.equal(alignedStackAccessAlign(32, 32, 16), 16);
  assert.equal(alignedStackAccessAlign(64, 64, 0), 64);
  assert.equal(alignedStackAccessAlign(64, 64, 32), 32);
  assert.equal(alignedStackAccessAlign(64, 40, 0), 8);
});

test("domain.ts width-scoped nonZeroWidth obeys lattice order, join, and equality", () => {
  const top = topVal();
  const nz64 = topVal(64);
  const nz32 = topVal(32);
  const nz16 = topVal(16);

  assert.equal(equalVal(nz32, nz64), false);
  assert.equal(equalVal(nz32, top), false);
  assert.equal(valLeq(nz16, nz32), true);
  assert.equal(valLeq(nz32, nz64), true);
  assert.equal(valLeq(nz64, nz32), false);
  assert.equal(valLeq(top, nz64), false);
  assert.equal(valLeq(nz64, top), true);

  assert.equal(equalVal(joinVal(nz16, nz32), nz32), true);
  assert.equal(equalVal(joinVal(nz32, nz64), nz64), true);
  assert.equal(equalVal(joinVal(nz32, top), top), true);

  const pos8 = intVal(1, 100, null, null);
  assert.equal(effectiveNonZeroWidth(pos8), 8);
  assert.equal(valLeq(pos8, nz16), true);
  assert.equal(valLeq(pos8, nz64), true);
  assert.equal(effectiveNonZeroWidth(withNonZeroWidth(top, 32)), 32);
  assert.equal(effectiveNonZeroWidth(withNonZeroWidth(nz32, 64)), 32);
  assert.equal(effectiveNonZeroWidth(withNonZeroWidth(nz64, 16)), 16);
});

test("lea [len - 16] requires proven len >= 16 guard, and and -16 invalidates exact Walk relations", () => {
  // Guarded: cmp rsi, 16; jb ret0; lea r8, [rsi - 16]; xor ecx, ecx; cmp rcx, r8; ja ret0; movdqu xmm0, [rdi+rcx]; xor eax, eax; ret; ret0: xor eax, eax; ret
  const guardedHex =
    "48 83 fe 10 72 13 4c 8d 46 f0 31 c9 4c 39 c1 77 08 f3 0f 6f 04 0f 31 c0 c3 31 c0 c3";
  const guardedBytes = hexBytes(guardedHex);
  const gShadow = verifyLeafShadow("lea-guarded", guardedBytes, SIMD_PROFILE);
  assert.equal(gShadow.diff, null, JSON.stringify(gShadow.diff));
  assert.equal(gShadow.oldResult.ok, true, `${gShadow.oldResult.code}: ${gShadow.oldResult.message}`);

  // Unguarded: lea r8, [rsi - 16]; xor ecx, ecx; cmp rcx, r8; ja ret0; movdqu xmm0, [rdi+rcx]; xor eax, eax; ret; ret0: xor eax, eax; ret
  const unguardedHex =
    "4c 8d 46 f0 31 c9 4c 39 c1 77 08 f3 0f 6f 04 0f 31 c0 c3 31 c0 c3";
  const unguardedBytes = hexBytes(unguardedHex);
  const uShadow = verifyLeafShadow("lea-unguarded", unguardedBytes, SIMD_PROFILE);
  assert.equal(uShadow.diff, null, JSON.stringify(uShadow.diff));
  assert.equal(uShadow.oldResult.ok, false, "unguarded lea [len - 16] must fail closed");
  assert.equal(uShadow.oldResult.code, "illegal-memory-access");

  // Walk invalidation: rdi + rsi == len at entry; rounding rsi down via `and rsi, -16` must NOT keep
  // a stale walk proving [rdi + 15] stays inside len when len could be 0..15.
  // and rsi, -16; test rsi, rsi; jz done; mov al, [rdi + 16]; done: xor eax, eax; ret
  const walkBrokenHex = "48 83 e6 f0 48 85 f6 74 03 8a 47 10 31 c0 c3";
  const wShadow = verifyLeafShadow("walk-and-invalidated", hexBytes(walkBrokenHex), LEAF_PROFILE);
  assert.equal(wShadow.diff, null, JSON.stringify(wShadow.diff));
  assert.equal(wShadow.oldResult.ok, false);
  assert.equal(wShadow.oldResult.code, "illegal-memory-access");
});

test("width-scoped nonZeroWidth enforces exact slice widths for x86-64 bsf and AArch64 rbit+clz with 0 shadow diffs", () => {
  // Positive x86-64: cmp rsi, 32; jb done; test edx, edx; jz done; bsf eax, edx; movzx eax, byte [rdi+rax]; ret; done: xor eax, eax; ret
  const bsf32Ok = hexBytes("48 83 fe 20 72 0c 85 d2 74 08 0f bc c2 0f b6 04 07 c3 31 c0 c3");
  const okShadow = verifyLeafShadow("bsf32-ok", bsf32Ok, AVX2_PROFILE);
  assert.equal(okShadow.diff, null, JSON.stringify(okShadow.diff));
  assert.equal(okShadow.oldResult.ok, true, `${okShadow.oldResult.code}: ${okShadow.oldResult.message}`);

  // Negative x86-64 (64->32 mismatch): test rdx, rdx (nonZeroWidth=64) does NOT justify 32-bit bsf eax, edx!
  const bsfMismatch = hexBytes("48 83 fe 20 72 0d 48 85 d2 74 08 0f bc c2 0f b6 04 07 c3 31 c0 c3");
  const misShadow = verifyLeafShadow("bsf32-64bit-mismatch", bsfMismatch, AVX2_PROFILE);
  assert.equal(misShadow.diff, null, JSON.stringify(misShadow.diff));
  assert.equal(misShadow.oldResult.ok, false, "64-bit nonZeroWidth must NOT tighten 32-bit bsf");
  assert.equal(misShadow.oldResult.code, "illegal-memory-access");

  // Negative x86-64 (16-bit bsf ax, dx preserves upper 48 bits of rax when rax != 0):
  const bsf16Dirty = hexBytes("48 83 fe 10 72 13 b8 00 00 01 00 66 85 d2 74 09 66 0f bc c2 0f b6 04 07 c3 31 c0 c3");
  const dShadow = verifyLeafShadow("bsf16-dirty-upper48", bsf16Dirty, AVX2_PROFILE);
  assert.equal(dShadow.diff, null, JSON.stringify(dShadow.diff));
  assert.equal(dShadow.oldResult.ok, false, "16-bit bsf ax, dx must NOT claim rax <= 15 when upper 48 bits are nonzero");
  assert.equal(dShadow.oldResult.code, "illegal-memory-access");

  // Positive AArch64: cmp x1, #64; b.lo +20 (0x18); cbz x2, +16 (0x18); rbit x2, x2; clz x2, x2; ldrb w0, [x0, x2]; ret
  const arm64Ok = hexBytes(
    "3f 00 01 f1 a3 00 00 54 82 00 00 b4 42 00 c0 da 42 10 c0 da 00 68 62 38 c0 03 5f d6",
  );
  const armOkShadow = verifyLeafShadow("arm64-rbit-clz-ok", arm64Ok, LEAF_ARM64_PROFILE);
  assert.equal(armOkShadow.diff, null, JSON.stringify(armOkShadow.diff));
  assert.equal(armOkShadow.oldResult.ok, true, `${armOkShadow.oldResult.code}: ${armOkShadow.oldResult.message}`);

  // Negative AArch64: omit `cbz x2` -> `clz x2, x2` has range [0, 64] which can read offset 64 >= 64 -> refused!
  const arm64NoGuard = hexBytes(
    "3f 00 01 f1 83 00 00 54 42 00 c0 da 42 10 c0 da 00 68 62 38 c0 03 5f d6",
  );
  const armBadShadow = verifyLeafShadow("arm64-rbit-clz-noguard", arm64NoGuard, LEAF_ARM64_PROFILE);
  assert.equal(armBadShadow.diff, null, JSON.stringify(armBadShadow.diff));
  assert.equal(armBadShadow.oldResult.ok, false, "clz without nonZeroWidth must stay [0, 64] and fail against len >= 64");
  assert.equal(armBadShadow.oldResult.code, "illegal-memory-access");
});

test("bsf/bsr ZF refines only the distinct source operand and never marks dst strictly positive", () => {
  // Security regression: when edx = 1, `bsf eax, edx` writes eax = 0 with ZF = 0.
  // The ZF-clear edge (`jz done` fallthrough) must NOT refine eax to >= 1, so `sub eax, 1`
  // can wrap to 0xffffffff and the subsequent indexed load `[rdi + rax]` MUST be refused.
  // cmp rsi, 32; jb done; test edx, edx; jz done; bsf eax, edx; jz done; sub eax, 1; movzx eax, byte [rdi+rax]; ret; done: xor eax, eax; ret
  const bsfSubWrap = hexBytes(
    "48 83 fe 20 72 11 85 d2 74 0d 0f bc c2 74 08 83 e8 01 0f b6 04 07 c3 31 c0 c3",
  );
  const wrapShadow = verifyLeafShadow("bsf-zf-dst-zero-sub-wrap", bsfSubWrap, AVX2_PROFILE);
  assert.equal(wrapShadow.diff, null, JSON.stringify(wrapShadow.diff));
  assert.equal(wrapShadow.oldResult.ok, false, "bsf dst=0 followed by sub 1 and indexed load must be refused");
  assert.equal(wrapShadow.oldResult.code, "illegal-memory-access");

  // Aliasing regression (`bsf eax, eax`): dst overwrites src, so ZF must refine neither register.
  const bsfAliasWrap = hexBytes(
    "48 83 fe 20 72 11 85 c0 74 0d 0f bc c0 74 08 83 e8 01 0f b6 04 07 c3 31 c0 c3",
  );
  const aliasShadow = verifyLeafShadow("bsf-zf-alias-sub-wrap", bsfAliasWrap, AVX2_PROFILE);
  assert.equal(aliasShadow.diff, null, JSON.stringify(aliasShadow.diff));
  assert.equal(aliasShadow.oldResult.ok, false, "aliased bsf eax, eax followed by sub 1 and indexed load must be refused");
  assert.equal(aliasShadow.oldResult.code, "illegal-memory-access");

  // Positive ZF-from-source test: `bsf eax, edx; jz done` refines `edx` as non-zero (32-bit),
  // enabling a subsequent `bsf ecx, edx` to prove `[0, 31]` cleanly.
  const bsfZfRefinesSrc = hexBytes(
    "48 83 fe 20 72 0d 0f bc c2 74 08 0f bc ca 0f b6 04 0f c3 31 c0 c3",
  );
  const srcShadow = verifyLeafShadow("bsf-zf-refines-src", bsfZfRefinesSrc, AVX2_PROFILE);
  assert.equal(srcShadow.diff, null, JSON.stringify(srcShadow.diff));
  assert.equal(srcShadow.oldResult.ok, true, `${srcShadow.oldResult.code}: ${srcShadow.oldResult.message}`);
});

test("32-bit bsf/bsr with possibly-zero source must not claim zero-extension of upper 32 bits", () => {
  // Security regression: on AMD (and undefined on Intel), 32-bit `bsf eax, edx` / `bsr eax, edx`
  // leaves `rax` unchanged when `edx == 0`, preserving non-zero upper 32 bits. Claiming `low32`
  // zero-extension would let `cmp eax, 8; jae done` falsely narrow full-width `rax` to `[0, 7]`
  // and allow `[rdi + rax]` to index 4 GiB out of bounds.
  // cmp rsi, 8; jb done; mov rax, 0x100000000; bsf eax, edx; cmp eax, 8; jae done; movzx eax, byte [rdi+rax]; ret; done: xor eax, eax; ret
  const bsf32MaybeZero = hexBytes(
    "48 83 fe 08 72 17 48 b8 00 00 00 00 01 00 00 00 0f bc c2 83 f8 08 73 05 0f b6 04 07 c3 31 c0 c3",
  );
  const bsfShadow = verifyLeafShadow("bsf32-maybe-zero-upper32", bsf32MaybeZero, AVX2_PROFILE);
  assert.equal(bsfShadow.diff, null, JSON.stringify(bsfShadow.diff));
  assert.equal(bsfShadow.oldResult.ok, false, "legacy engine: 32-bit bsf with possibly-zero reg src must not clear upper 32 bits");
  assert.equal(bsfShadow.irResult.ok, false, "IR engine: 32-bit bsf with possibly-zero reg src must not clear upper 32 bits");
  assert.equal(bsfShadow.oldResult.code, "illegal-memory-access");
  assert.equal(bsfShadow.irResult.code, "illegal-memory-access");

  // Same for `bsr eax, edx` (`0f bd c2`).
  const bsr32MaybeZero = hexBytes(
    "48 83 fe 08 72 17 48 b8 00 00 00 00 01 00 00 00 0f bd c2 83 f8 08 73 05 0f b6 04 07 c3 31 c0 c3",
  );
  const bsrShadow = verifyLeafShadow("bsr32-maybe-zero-upper32", bsr32MaybeZero, AVX2_PROFILE);
  assert.equal(bsrShadow.diff, null, JSON.stringify(bsrShadow.diff));
  assert.equal(bsrShadow.oldResult.ok, false, "legacy engine: 32-bit bsr with possibly-zero reg src must not clear upper 32 bits");
  assert.equal(bsrShadow.irResult.ok, false, "IR engine: 32-bit bsr with possibly-zero reg src must not clear upper 32 bits");
  assert.equal(bsrShadow.oldResult.code, "illegal-memory-access");
  assert.equal(bsrShadow.irResult.code, "illegal-memory-access");

  // Same for memory source `bsf eax, dword [rdi]` (`0f bc 07`) which may read 0.
  const bsf32MemMaybeZero = hexBytes(
    "48 83 fe 08 72 17 48 b8 00 00 00 00 01 00 00 00 0f bc 07 83 f8 08 73 05 0f b6 04 07 c3 31 c0 c3",
  );
  const memShadow = verifyLeafShadow("bsf32-mem-maybe-zero-upper32", bsf32MemMaybeZero, AVX2_PROFILE);
  assert.equal(memShadow.diff, null, JSON.stringify(memShadow.diff));
  assert.equal(memShadow.oldResult.ok, false, "legacy engine: 32-bit bsf with memory src must not clear upper 32 bits");
  assert.equal(memShadow.irResult.ok, false, "IR engine: 32-bit bsf with memory src must not clear upper 32 bits");
  assert.equal(memShadow.oldResult.code, "illegal-memory-access");
  assert.equal(memShadow.irResult.code, "illegal-memory-access");

  // 64-bit `test rdx, rdx` does not prove 32-bit `edx != 0`, so `bsf eax, edx` still cannot clear upper 32 bits.
  const bsf32Test64 = hexBytes(
    "48 83 fe 08 72 1c 48 b8 00 00 00 00 01 00 00 00 48 85 d2 74 0d 0f bc c2 83 f8 08 73 05 0f b6 04 07 c3 31 c0 c3",
  );
  const t64Shadow = verifyLeafShadow("bsf32-test64-upper32", bsf32Test64, AVX2_PROFILE);
  assert.equal(t64Shadow.diff, null, JSON.stringify(t64Shadow.diff));
  assert.equal(t64Shadow.oldResult.ok, false, "64-bit nonzero src must not claim 32-bit bsf zero-extension");
  assert.equal(t64Shadow.irResult.ok, false, "64-bit nonzero src must not claim 32-bit bsf zero-extension");
  assert.equal(t64Shadow.oldResult.code, "illegal-memory-access");

  // Positive control: when 32-bit `edx` IS proven nonzero (`test edx, edx; jz done`), hardware writes
  // the bit index in `[0, 31]` and zero-extends to 64 bits even if `rax` had dirty upper 32 bits.
  const bsf32ProvenNz = hexBytes(
    "48 83 fe 20 72 16 48 b8 00 00 00 00 01 00 00 00 85 d2 74 08 0f bc c2 0f b6 04 07 c3 31 c0 c3",
  );
  const nzShadow = verifyLeafShadow("bsf32-proven-nz-clears-upper32", bsf32ProvenNz, AVX2_PROFILE);
  assert.equal(nzShadow.diff, null, JSON.stringify(nzShadow.diff));
  assert.equal(nzShadow.oldResult.ok, true, `${nzShadow.oldResult.code}: ${nzShadow.oldResult.message}`);
  assert.equal(nzShadow.irResult.ok, true, `${nzShadow.irResult.code}: ${nzShadow.irResult.message}`);
});

test("core/memchr_sse2, core/memcmp_sse2, and core/strnlen_sse2 verify with contracts and 0 shadow diffs", () => {
  for (const name of ["memchr_sse2", "memcmp_sse2", "strnlen_sse2"]) {
    const dir = join(ROOT, "catalog", "core", `${name}@0.0.0`, "x86_64");
    const parsed = parseJson(JSON.stringify(readCatalogContract(dir)));
    assert.equal(parsed.ok, true, name);
    if (!parsed.ok) continue;
    const valid = validateContract(parsed.value);
    assert.equal(valid.ok, true, name);
    if (!valid.ok) continue;
    const hex = parseHexInput(readFileSync(join(dir, "code.hex"), "utf8"));
    assert.equal(hex.ok, true, name);
    if (!hex.ok) continue;

    const leaf = verifyLeafWithStates(hex.bytes, SIMD_PROFILE, null, valid.value);
    assert.equal(leaf.ok, true, `${name} contract verifyLeafWithStates failed: ${leaf.result.code}: ${leaf.result.message}`);

    const shadow = verifyLeafShadow(`catalog-${name}`, hex.bytes, SIMD_PROFILE, null, valid.value);
    assert.equal(shadow.diff, null, `${name} shadow diff: ${JSON.stringify(shadow.diff)}`);
    assert.equal(shadow.irResult.ok, true, `${name} IR verify failed`);
  }

  // Contract-free leaf verification also succeeds for single-buffer memchr_sse2 and strnlen_sse2.
  for (const name of ["memchr_sse2", "strnlen_sse2"]) {
    const hex = parseHexInput(readFileSync(join(ROOT, "catalog", "core", `${name}@0.0.0`, "x86_64", "code.hex"), "utf8"));
    assert.equal(hex.ok, true);
    if (!hex.ok) continue;
    const res = verifyLeaf(hex.bytes, SIMD_PROFILE);
    assert.equal(res.ok, true, `${name} contract-free verifyLeaf failed: ${res.code}: ${res.message}`);
  }
});

function wordsToBytes(words: readonly number[]): number[] {
  const out: number[] = [];
  for (let i = 0; i < words.length; i++) {
    const w = words[i] as number;
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

function makeContract(
  target: "linux-x86_64" | "linux-aarch64",
  isaProfile: string,
  id: string,
  bytes: readonly number[],
  params: RoutineContract["abi"]["params"],
): RoutineContract {
  return {
    schema: "zerolang-contract-v2",
    id,
    version: "0.0.0",
    target,
    isa_profile: isaProfile,
    verification_mode: "self_verified",
    code_bytes: bytes.length,
    code_sha256: "sha256:" + "0".repeat(64),
    rodata: null,
    abi: {
      params,
      returns: [],
      clobbers: target === "linux-aarch64"
        ? ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13", "x14", "x15", "x16", "x17"]
        : ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "xmm0"],
      preserves: target === "linux-aarch64"
        ? ["x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29", "x30"]
        : ["rbx", "rbp", "r12", "r13", "r14", "r15"],
      stack_bytes: 0,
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

test("domain.ts relational-fact caps retain up to 32 bounds, 24 diffs, and 24 sum-len facts", () => {
  assert.equal(MAX_REG_BOUNDS, 32);
  assert.equal(MAX_REG_DIFFS, 24);
  assert.equal(MAX_REG_SUM_LEN, 24);

  const st: FlowState = {
    regs: Array.from({ length: 16 }, () => topVal()),
    lenLo: 0,
    lenHi: 4096,
    lengthRegion: "input",
    regions: [],
    frame: emptyFrame(),
    flags: null,
    written: noWritten(16),
  };
  for (let i = 0; i < 40; i++) {
    const a = i % 16;
    const b = (a + 1 + Math.floor(i / 16)) % 16;
    if (a !== b) {
      addRegBound(st, a, b, 0);
      addRegDiff(st, a, b, i);
      addRegSumLen(st, a, b, 0, true);
    }
  }
  assert.equal(st.regLeq?.length, 32);
  assert.equal(st.regDiffs?.length, 24);
  assert.equal(st.regSumLen?.length, 24);
});

test("x86-64 cmovcc branch refinement achieves parity with AArch64 csel and rejects unsound clamps", () => {
  // Positive x86-64 (length-relative branchless clamp):
  // test rsi, rsi; jz done; lea r8, [rsi-1]; mov rax, rdx; cmp rax, r8; cmova rax, r8; movzx eax, byte [rdi+rax]; ret; done: xor eax, eax; ret
  const cmovaLen = hexBytes(
    "48 85 f6 74 13 4c 8d 46 ff 48 89 d0 4c 39 c0 49 0f 47 c0 0f b6 04 07 c3 31 c0 c3",
  );
  const sLen = verifyLeafShadow("x64-cmova-len-ok", cmovaLen, LEAF_PROFILE);
  assert.equal(sLen.diff, null, JSON.stringify(sLen.diff));
  assert.equal(sLen.oldResult.ok, true, `${sLen.oldResult.code}: ${sLen.oldResult.message}`);

  // Positive x86-64 (constant-cap branchless clamp):
  // cmp rsi, 16; jb done; mov ecx, 15; mov rax, rdx; cmp rax, rcx; cmova rax, rcx; movzx eax, byte [rdi+rax]; ret; done: xor eax, eax; ret
  const cmovaConst = hexBytes(
    "48 83 fe 10 72 14 b9 0f 00 00 00 48 89 d0 48 39 c8 48 0f 47 c1 0f b6 04 07 c3 31 c0 c3",
  );
  const sConst = verifyLeafShadow("x64-cmova-const-ok", cmovaConst, LEAF_PROFILE);
  assert.equal(sConst.diff, null, JSON.stringify(sConst.diff));
  assert.equal(sConst.oldResult.ok, true, `${sConst.oldResult.code}: ${sConst.oldResult.message}`);

  // Negative 1: wrong condition `cmovb rax, r8` computes max(rax, r8), leaving rax unbounded -> refused.
  const cmovbWrong = hexBytes(
    "48 85 f6 74 13 4c 8d 46 ff 48 89 d0 4c 39 c0 49 0f 42 c0 0f b6 04 07 c3 31 c0 c3",
  );
  const sWrong = verifyLeafShadow("x64-cmovb-wrong-cond", cmovbWrong, LEAF_PROFILE);
  assert.equal(sWrong.diff, null, JSON.stringify(sWrong.diff));
  assert.equal(sWrong.oldResult.ok, false);
  assert.equal(sWrong.oldResult.code, "illegal-memory-access");

  // Negative 2: signed `cmovg rax, r8` does not clamp negative bit patterns (`>= 2^63`) -> refused.
  const cmovgSigned = hexBytes(
    "48 85 f6 74 13 4c 8d 46 ff 48 89 d0 4c 39 c0 49 0f 4f c0 0f b6 04 07 c3 31 c0 c3",
  );
  const sSigned = verifyLeafShadow("x64-cmovg-signed", cmovgSigned, LEAF_PROFILE);
  assert.equal(sSigned.diff, null, JSON.stringify(sSigned.diff));
  assert.equal(sSigned.oldResult.ok, false);
  assert.equal(sSigned.oldResult.code, "illegal-memory-access");

  // Negative 3: 32-bit `cmp eax, r8d` + 64-bit `cmova rax, r8` leaves upper 32 bits of rax unguarded -> refused.
  const cmp32Cmov64 = hexBytes(
    "48 85 f6 74 13 4c 8d 46 ff 48 89 d0 44 39 c0 49 0f 47 c0 0f b6 04 07 c3 31 c0 c3",
  );
  const sSubw = verifyLeafShadow("x64-cmp32-cmova64", cmp32Cmov64, LEAF_PROFILE);
  assert.equal(sSubw.diff, null, JSON.stringify(sSubw.diff));
  assert.equal(sSubw.oldResult.ok, false);
  assert.equal(sSubw.oldResult.code, "illegal-memory-access");

  // AArch64 parity: cbz x1, done; sub x8, x1, #1; cmp x2, x8; csel x2, x8, x2, hi; ldrb w0, [x0, x2]; ret; done: mov w0, #0; ret
  const armCselOk = wordsToBytes([
    0xb40000c1, 0xd1000428, 0xeb08005f, 0x9a828102, 0x38626800, 0xd65f03c0, 0x52800000, 0xd65f03c0,
  ]);
  const sArmOk = verifyLeafShadow("arm64-csel-ok", armCselOk, LEAF_ARM64_PROFILE);
  assert.equal(sArmOk.diff, null, JSON.stringify(sArmOk.diff));
  assert.equal(sArmOk.oldResult.ok, true, `${sArmOk.oldResult.code}: ${sArmOk.oldResult.message}`);

  // AArch64 negative: wrong condition `csel x2, x8, x2, lo` -> refused.
  const armCselBad = wordsToBytes([
    0xb40000c1, 0xd1000428, 0xeb08005f, 0x9a823102, 0x38626800, 0xd65f03c0, 0x52800000, 0xd65f03c0,
  ]);
  const sArmBad = verifyLeafShadow("arm64-csel-bad", armCselBad, LEAF_ARM64_PROFILE);
  assert.equal(sArmBad.diff, null, JSON.stringify(sArmBad.diff));
  assert.equal(sArmBad.oldResult.ok, false);
  assert.equal(sArmBad.oldResult.code, "illegal-memory-access");
});

test("x86-64 or/xor bitCeilMask parity bounds interval and alignment and rejects OOB masks", () => {
  // Positive: cmp rsi, 16; jb done; and edx, 7; and ecx, 15; xor edx, ecx; or edx, 8; movzx eax, byte [rdi+rdx]; ret; done: xor eax, eax; ret
  const orXorOk = hexBytes(
    "48 83 fe 10 72 10 83 e2 07 83 e1 0f 31 ca 83 ca 08 0f b6 04 17 c3 31 c0 c3",
  );
  const sOk = verifyLeafShadow("x64-or-xor-bitceil-ok", orXorOk, LEAF_PROFILE);
  assert.equal(sOk.diff, null, JSON.stringify(sOk.diff));
  assert.equal(sOk.oldResult.ok, true, `${sOk.oldResult.code}: ${sOk.oldResult.message}`);

  // Negative 1: `and ecx, 31` widens bitCeilMask to 31 >= 16 -> refused.
  const orXorOob = hexBytes(
    "48 83 fe 10 72 10 83 e2 07 83 e1 1f 31 ca 83 ca 08 0f b6 04 17 c3 31 c0 c3",
  );
  const sOob = verifyLeafShadow("x64-or-xor-bitceil-oob", orXorOob, LEAF_PROFILE);
  assert.equal(sOob.diff, null, JSON.stringify(sOob.diff));
  assert.equal(sOob.oldResult.ok, false);
  assert.equal(sOob.oldResult.code, "illegal-memory-access");

  // Negative 2: unmasked `ecx` -> `xor edx, ecx` drops to top -> refused.
  const orXorUnbounded = hexBytes(
    "48 83 fe 10 72 0d 83 e2 07 31 ca 83 ca 08 0f b6 04 17 c3 31 c0 c3",
  );
  const sUnb = verifyLeafShadow("x64-or-xor-unbounded", orXorUnbounded, LEAF_PROFILE);
  assert.equal(sUnb.diff, null, JSON.stringify(sUnb.diff));
  assert.equal(sUnb.oldResult.ok, false);
  assert.equal(sUnb.oldResult.code, "illegal-memory-access");
});

test("x86-64 full affine lea models 3-op integer and scaled non-zero-offset pointers and rejects wraps/truncation", () => {
  // Positive 1: 3-op integer `lea rax, [rcx + rdx*4 + 8]` with rcx in [0,7], rdx in [0,7] -> [8, 43] < 48.
  const leaIntOk = hexBytes(
    "48 83 fe 30 72 10 83 e1 07 83 e2 07 48 8d 44 91 08 0f b6 04 07 c3 31 c0 c3",
  );
  const sIntOk = verifyLeafShadow("x64-lea-3op-int-ok", leaIntOk, LEAF_PROFILE);
  assert.equal(sIntOk.diff, null, JSON.stringify(sIntOk.diff));
  assert.equal(sIntOk.oldResult.ok, true, `${sIntOk.oldResult.code}: ${sIntOk.oldResult.message}`);

  // Positive 2: pointer `lea rax, [rdi + rdx*4 + 8]` after `add rdi, 4` -> offset [12, 40] < 48.
  const leaPtrOk = hexBytes(
    "48 83 fe 30 72 10 48 83 c7 04 83 e2 07 48 8d 44 97 08 0f b6 00 c3 31 c0 c3",
  );
  const sPtrOk = verifyLeafShadow("x64-lea-ptr-scaled-nonzero-ok", leaPtrOk, LEAF_PROFILE);
  assert.equal(sPtrOk.diff, null, JSON.stringify(sPtrOk.diff));
  assert.equal(sPtrOk.oldResult.ok, true, `${sPtrOk.oldResult.code}: ${sPtrOk.oldResult.message}`);

  // Negative 1: 3-op `lea` with `cmp rsi, 40` (max offset is 43) -> refused.
  const leaIntOob = hexBytes(
    "48 83 fe 28 72 10 83 e1 07 83 e2 07 48 8d 44 91 08 0f b6 04 07 c3 31 c0 c3",
  );
  const sIntOob = verifyLeafShadow("x64-lea-3op-int-oob", leaIntOob, LEAF_PROFILE);
  assert.equal(sIntOob.diff, null, JSON.stringify(sIntOob.diff));
  assert.equal(sIntOob.oldResult.ok, false);
  assert.equal(sIntOob.oldResult.code, "illegal-memory-access");

  // Negative 2: unmasked `rcx` in 3-op `lea` could wrap -> refused.
  const leaWrap = hexBytes(
    "48 83 fe 30 72 0d 83 e2 07 48 8d 44 91 08 0f b6 04 07 c3 31 c0 c3",
  );
  const sWrap = verifyLeafShadow("x64-lea-3op-wrap", leaWrap, LEAF_PROFILE);
  assert.equal(sWrap.diff, null, JSON.stringify(sWrap.diff));
  assert.equal(sWrap.oldResult.ok, false);
  assert.equal(sWrap.oldResult.code, "illegal-memory-access");

  // Negative 3: 32-bit `lea eax, [rdi + rdx*4 + 8]` truncates pointer -> dereference refused.
  const lea32Trunc = hexBytes(
    "48 83 fe 30 72 0f 48 83 c7 04 83 e2 07 8d 44 97 08 0f b6 00 c3 31 c0 c3",
  );
  const sTrunc = verifyLeafShadow("x64-lea32-ptr-trunc", lea32Trunc, LEAF_PROFILE);
  assert.equal(sTrunc.diff, null, JSON.stringify(sTrunc.diff));
  assert.equal(sTrunc.oldResult.ok, false);
  assert.equal(sTrunc.oldResult.code, "illegal-memory-access");
});

test("add ptr, int preserves maxOffMinusLen on any related region and refuses unrelated regions on x86-64 and AArch64", () => {
  // x86-64: test rsi, rsi; jz done; lea rcx, [rsi-1]; add rdi, rcx; movzx eax, byte [rdi]; ret; done: xor eax, eax; ret
  const x64RelBytes = hexBytes("48 85 f6 74 0b 48 8d 4e ff 48 01 cf 0f b6 07 c3 31 c0 c3");
  const x64BufContract = makeContract("linux-x86_64", "zerolang-leaf-v1", "x64_add_buf_rel", x64RelBytes, [
    { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "rsi" }, align: 1, nullable: false },
    { reg: "rsi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
  ]);
  const sX64Rel = verifyLeafShadow("x64-add-buf-related", x64RelBytes, LEAF_PROFILE, null, x64BufContract);
  assert.equal(sX64Rel.diff, null, JSON.stringify(sX64Rel.diff));
  assert.equal(sX64Rel.oldResult.ok, true, `${sX64Rel.oldResult.code}: ${sX64Rel.oldResult.message}`);

  // x86-64 negative: r8 points to unrelated region `"other"` (length rdx), MUST NOT accept rcx = rsi - 1.
  // test rsi, rsi; jz done; lea rcx, [rsi-1]; add r8, rcx; movzx eax, byte [r8]; ret; done: xor eax, eax; ret
  const x64UnrelBytes = hexBytes("48 85 f6 74 0c 48 8d 4e ff 49 01 c8 41 0f b6 00 c3 31 c0 c3");
  const x64UnrelContract = makeContract("linux-x86_64", "zerolang-leaf-v1", "x64_add_other_unrel", x64UnrelBytes, [
    { reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "rsi" }, align: 1, nullable: false },
    { reg: "rsi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
    { reg: "r8", name: "other", kind: "ptr", access: "read", regions: ["scratch"], span_bytes: { op: "param", reg: "rdx" }, align: 1, nullable: false },
    { reg: "rdx", name: "m", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
  ]);
  const sX64Unrel = verifyLeafShadow("x64-add-other-unrelated", x64UnrelBytes, LEAF_PROFILE, null, x64UnrelContract);
  assert.equal(sX64Unrel.diff, null, JSON.stringify(sX64Unrel.diff));
  assert.equal(sX64Unrel.oldResult.ok, false);
  assert.equal(sX64Unrel.oldResult.code, "illegal-memory-access");

  // AArch64 positive: cbz x1, done; sub x8, x1, #1; add x0, x0, x8; ldrb w0, [x0]; ret; done: mov w0, #0; ret
  const armRelBytes = wordsToBytes([0xb40000a1, 0xd1000428, 0x8b080000, 0x39400000, 0xd65f03c0, 0x52800000, 0xd65f03c0]);
  const armBufContract = makeContract("linux-aarch64", "zerolang-leaf-arm64-v1", "arm64_add_buf_rel", armRelBytes, [
    { reg: "x0", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "x1" }, align: 1, nullable: false },
    { reg: "x1", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
  ]);
  const sArmRel = verifyLeafShadow("arm64-add-buf-related", armRelBytes, LEAF_ARM64_PROFILE, null, armBufContract);
  assert.equal(sArmRel.diff, null, JSON.stringify(sArmRel.diff));
  assert.equal(sArmRel.oldResult.ok, true, `${sArmRel.oldResult.code}: ${sArmRel.oldResult.message}`);

  // AArch64 negative: x3 points to unrelated region `"scratch"` (length x4), MUST NOT accept x8 = x1 - 1.
  const armUnrelBytes = wordsToBytes([0xb40000a1, 0xd1000428, 0x8b080063, 0x39400060, 0xd65f03c0, 0x52800000, 0xd65f03c0]);
  const armUnrelContract = makeContract("linux-aarch64", "zerolang-leaf-arm64-v1", "arm64_add_other_unrel", armUnrelBytes, [
    { reg: "x0", name: "buf", kind: "ptr", access: "read", regions: ["buf"], span_bytes: { op: "param", reg: "x1" }, align: 1, nullable: false },
    { reg: "x1", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
    { reg: "x3", name: "other", kind: "ptr", access: "read", regions: ["scratch"], span_bytes: { op: "param", reg: "x4" }, align: 1, nullable: false },
    { reg: "x4", name: "m", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
  ]);
  const sArmUnrel = verifyLeafShadow("arm64-add-other-unrelated", armUnrelBytes, LEAF_ARM64_PROFILE, null, armUnrelContract);
  assert.equal(sArmUnrel.diff, null, JSON.stringify(sArmUnrel.diff));
  assert.equal(sArmUnrel.oldResult.ok, false);
  assert.equal(sArmUnrel.oldResult.code, "illegal-memory-access");
});

test("ARM64 lsl/mul and x86-64 imul preserve scaledMaxMinusLen and alignment across scaled spans", () => {
  // Positive ARM64 `lsl x2, x2, #4`: cmp x2, x1; b.hs done; lsl x2, x2, #4; ldr x0, [x0, x2]; ret; done: mov x0, #0; ret
  const armLslOk = wordsToBytes([0xeb01005f, 0x54000082, 0xd37cec42, 0xf8626800, 0xd65f03c0, 0xd2800000, 0xd65f03c0]);
  const armScaledParams: RoutineContract["abi"]["params"] = [
    {
      reg: "x0", name: "buf", kind: "ptr", access: "read", regions: ["buf"],
      span_bytes: { op: "mul", a: { op: "param", reg: "x1" }, b: { op: "const", value: 16 } },
      align: 16, nullable: false,
    },
    { reg: "x1", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 256 },
    { reg: "x2", name: "idx", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
  ];
  const sArmLsl = verifyLeafShadow(
    "arm64-lsl-scaled-ok",
    armLslOk,
    NEON_ARM64_PROFILE,
    null,
    makeContract("linux-aarch64", "zerolang-neon-arm64-v1", "arm64_lsl_scaled", armLslOk, armScaledParams),
  );
  assert.equal(sArmLsl.diff, null, JSON.stringify(sArmLsl.diff));
  assert.equal(sArmLsl.oldResult.ok, true, `${sArmLsl.oldResult.code}: ${sArmLsl.oldResult.message}`);

  // Positive ARM64 `mul x2, x2, x3` (x3 = 16): cmp x2, x1; b.hs done; mov x3, #16; mul x2, x2, x3; ldr x0, [x0, x2]; ret; done: mov x0, #0; ret
  const armMulOk = wordsToBytes([
    0xeb01005f, 0x540000a2, 0xd2800203, 0x9b037c42, 0xf8626800, 0xd65f03c0, 0xd2800000, 0xd65f03c0,
  ]);
  const sArmMul = verifyLeafShadow(
    "arm64-mul-scaled-ok",
    armMulOk,
    NEON_ARM64_PROFILE,
    null,
    makeContract("linux-aarch64", "zerolang-neon-arm64-v1", "arm64_mul_scaled", armMulOk, armScaledParams),
  );
  assert.equal(sArmMul.diff, null, JSON.stringify(sArmMul.diff));
  assert.equal(sArmMul.oldResult.ok, true, `${sArmMul.oldResult.code}: ${sArmMul.oldResult.message}`);

  // Negative ARM64: omit `cmp x2, x1; b.hs done` guard -> `lsl x2, x2, #4` OOB -> refused.
  const armLslBad = wordsToBytes([0xd37cec42, 0xf8626800, 0xd65f03c0]);
  const sArmLslBad = verifyLeafShadow(
    "arm64-lsl-scaled-unguarded",
    armLslBad,
    NEON_ARM64_PROFILE,
    null,
    makeContract("linux-aarch64", "zerolang-neon-arm64-v1", "arm64_lsl_bad", armLslBad, armScaledParams),
  );
  assert.equal(sArmLslBad.diff, null, JSON.stringify(sArmLslBad.diff));
  assert.equal(sArmLslBad.oldResult.ok, false);
  assert.equal(sArmLslBad.oldResult.code, "illegal-memory-access");

  // Positive x86-64 `imul rdx, rdx, 16` + aligned `movdqa xmm0, [rdi + rdx]`:
  // cmp rdx, rsi; jae done; imul rdx, rdx, 16; movdqa xmm0, [rdi + rdx]; xor eax, eax; ret; done: xor eax, eax; ret
  const x64ImulOk = hexBytes("48 39 f2 73 0c 48 6b d2 10 66 0f 6f 04 17 31 c0 c3 31 c0 c3");
  const x64ScaledParams: RoutineContract["abi"]["params"] = [
    {
      reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"],
      span_bytes: { op: "mul", a: { op: "param", reg: "rsi" }, b: { op: "const", value: 16 } },
      align: 16, nullable: false,
    },
    { reg: "rsi", name: "n", kind: "int", width: 64, signed: false, min: 0, max: 256 },
    { reg: "rdx", name: "idx", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
  ];
  const sX64Imul = verifyLeafShadow(
    "x64-imul-scaled-aligned-ok",
    x64ImulOk,
    SIMD_PROFILE,
    null,
    makeContract("linux-x86_64", "zerolang-simd-v1", "x64_imul_scaled", x64ImulOk, x64ScaledParams),
  );
  assert.equal(sX64Imul.diff, null, JSON.stringify(sX64Imul.diff));
  assert.equal(sX64Imul.oldResult.ok, true, `${sX64Imul.oldResult.code}: ${sX64Imul.oldResult.message}`);

  // Negative x86-64: `imul rdx, rdx, 12` (4-byte aligned, NOT 16-byte aligned) in bounds with `movdqa` -> refused.
  // and edx, 63; imul rdx, rdx, 12; movdqa xmm0, [rdi + rdx]; xor eax, eax; ret
  const x64ImulMisaligned = hexBytes("83 e2 3f 48 6b d2 0c 66 0f 6f 04 17 31 c0 c3");
  const x64FixedAlignedParams: RoutineContract["abi"]["params"] = [
    {
      reg: "rdi", name: "buf", kind: "ptr", access: "read", regions: ["buf"],
      span_bytes: { op: "const", value: 4096 },
      align: 16, nullable: false,
    },
    { reg: "rdx", name: "idx", kind: "int", width: 64, signed: false, min: 0, max: 4096 },
  ];
  const sX64Mis = verifyLeafShadow(
    "x64-imul-misaligned",
    x64ImulMisaligned,
    SIMD_PROFILE,
    null,
    makeContract("linux-x86_64", "zerolang-simd-v1", "x64_imul_misaligned", x64ImulMisaligned, x64FixedAlignedParams),
  );
  assert.equal(sX64Mis.diff, null, JSON.stringify(sX64Mis.diff));
  assert.equal(sX64Mis.oldResult.ok, false);
  assert.equal(sX64Mis.oldResult.code, "unaligned-memory-access");
});
