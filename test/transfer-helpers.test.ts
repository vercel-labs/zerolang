import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";

import { ROOT } from "./harness.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateContract } from "../src/catalog/schema.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import {
  MAX_ALIGN,
  andMaskRounding,
  effectiveMemAlign,
  gcdAlign,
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
  MAX_TRACKED,
  effectiveNonZeroWidth,
  equalVal,
  intVal,
  joinVal,
  topVal,
  valLeq,
  withNonZeroWidth,
} from "../src/verify/domain.ts";
import { verifyLeaf, verifyLeafWithStates } from "../src/verify/index.ts";
import { AVX2_PROFILE, LEAF_PROFILE, SIMD_PROFILE } from "../src/verify/isa-profile.ts";
import { LEAF_ARM64_PROFILE } from "../src/verify/isa-arm64.ts";
import { verifyLeafShadow } from "../src/verify/shadow-ir.ts";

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

  assert.equal(negateCondition("eq"), "ne");
  assert.equal(negateCondition("lo"), "ae");
  assert.equal(negateCondition("hs"), "b");
  assert.equal(negateCondition("ls"), "a");
  assert.equal(negateCondition("hi"), "be");
  assert.equal(negateCondition("lt"), "ge");
  assert.equal(negateCondition("gt"), "le");
  assert.equal(negateCondition("mi"), "ns");
  assert.equal(negateCondition("pl"), "s");

  assert.equal(unsignedCond("hi"), "a");
  assert.equal(unsignedCond("lt"), null);
  assert.equal(signedCondAsUnsigned("lt"), "b");
  assert.equal(signedCondAsUnsigned("hi"), null);
});

test("align.ts guards 32-bit shift overflow on large masks and preserves tight power-of-two rounding", () => {
  assert.equal(MAX_ALIGN, 64);
  assert.equal(gcdAlign(64, 48), 16);
  assert.equal(gcdAlign(64, 0), 64);
  assert.equal(pow2AlignOfConst(0), 64);
  assert.equal(pow2AlignOfConst(32), 32);
  assert.equal(pow2AlignOfConst(24), 8);

  const left = { lo: 33, hi: 1000, maxMinusLen: 0, align: 1 };
  for (const align of [2, 4, 8, 16, 32, 64]) {
    const out = andMaskRounding(left, -align, MAX_TRACKED);
    assert.equal(out.align, align, `align=${align}`);
    assert.equal(out.lo, Math.max(0, 33 - (align - 1)), `lo for align=${align}`);
    assert.equal(out.hi, 1000);
    assert.equal(out.minMinusLen, null);
    assert.equal(out.maxMinusLen, 0);
    assert.equal(out.invalidateWalks, true);
  }

  // Regression: tz = 31 (-2^31) and tz = 32 (-2^32) must NEVER overflow 1 << tz into a bogus lower bound.
  const tz31 = andMaskRounding(left, -2147483648, MAX_TRACKED);
  assert.equal(tz31.lo, 0);
  assert.equal(tz31.align, 64);
  const tz32 = andMaskRounding(left, -4294967296, MAX_TRACKED);
  assert.equal(tz32.lo, 0);
  assert.equal(tz32.align, 64);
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
    const dir = join(ROOT, "catalog", "core", "x86_64", `${name}@0.0.0`);
    const parsed = parseJson(readFileSync(join(dir, "contract.json"), "utf8"));
    assert.equal(parsed.ok, true, name);
    if (!parsed.ok) continue;
    const valid = validateContract(parsed.value);
    assert.equal(valid.ok, true, name);
    if (!valid.ok) continue;
    const hex = parseHexInput(readFileSync(join(dir, "x86_64", "code.hex"), "utf8"));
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
    const hex = parseHexInput(readFileSync(join(ROOT, "catalog", "core", "x86_64", `${name}@0.0.0`, "x86_64", "code.hex"), "utf8"));
    assert.equal(hex.ok, true);
    if (!hex.ok) continue;
    const res = verifyLeaf(hex.bytes, SIMD_PROFILE);
    assert.equal(res.ok, true, `${name} contract-free verifyLeaf failed: ${res.code}: ${res.message}`);
  }
});
