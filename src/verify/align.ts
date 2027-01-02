/**
 * Shared power-of-two alignment, checked `and #mask` rounding, and stack/memory alignment
 * helpers consumed by `domain.ts`, `transfer.ts`, `transfer-ir.ts`, and `catalog/verify.ts`.
 *
 * Every bit manipulation here avoids JavaScript 32-bit shift wraparound (`1 << tz` is
 * never evaluated for `tz > 12`) and guards against unsafe floats via `Number.isSafeInteger`.
 */

import type { RequiredAlign } from "../arch/insn.ts";

/** The widest alignment divisor tracked across abstract domains (4096 bytes / page alignment). */
export const MAX_ALIGN = 4096;

/** True when `n` is a tracked power-of-two alignment in `[2, MAX_ALIGN]`. */
export function isPow2Align(n: number): boolean {
  return Number.isSafeInteger(n) && n >= 2 && n <= MAX_ALIGN && (n & (n - 1)) === 0;
}

/**
 * True when `mask` is a power-of-two alignment test mask `A - 1` (`A in [2, MAX_ALIGN]`)
 * whose set bits all fall within the low `opWidth` bits tested by `test`/`tst`.
 */
export function isValidTestAlignMask(mask: number, opWidth: number): boolean {
  if (!Number.isSafeInteger(mask) || mask < 1 || mask >= MAX_ALIGN) {
    return false;
  }
  if (((mask + 1) & mask) !== 0) {
    return false;
  }
  if (opWidth >= 32) return true;
  if (opWidth === 16) return mask <= 0xffff;
  if (opWidth === 8) return mask <= 0xff;
  return false;
}

/** True when `n` is a valid architectural alignment requirement in `{1, 2, 4, 8, 16, 32, 64}`. */
export function isValidRequiredAlign(n: number | undefined): n is RequiredAlign {
  return n === 1 || n === 2 || n === 4 || n === 8 || n === 16 || n === 32 || n === 64;
}

/** Clamps a declared alignment into the largest tracked power-of-two in `[1, MAX_ALIGN]`. */
export function clampAlign(n: number | undefined): number {
  if (n === undefined || !Number.isSafeInteger(n) || n <= 1) return 1;
  let a = 1;
  while (a * 2 <= MAX_ALIGN && a * 2 <= n && (n % (a * 2)) === 0) {
    a *= 2;
  }
  return a;
}

/** Largest power-of-two divisor (up to `align`, capped at `MAX_ALIGN`) that divides `delta`. */
export function gcdAlign(align: number, delta: number): number {
  let a = align > MAX_ALIGN ? MAX_ALIGN : align;
  if (a <= 1 || !Number.isSafeInteger(delta)) {
    return 1;
  }
  const step = delta < 0 ? -delta : delta;
  if (step === 0) {
    return a;
  }
  while (a > 1 && step % a !== 0) {
    a = a / 2;
  }
  return a;
}

/** Largest tracked power-of-two divisor (in `[1, MAX_ALIGN]`) of an exact integer; zero divides by all. */
export function pow2AlignOfConst(value: number): number {
  if (!Number.isSafeInteger(value)) {
    return 1;
  }
  const abs = value < 0 ? -value : value;
  if (abs === 0) {
    return MAX_ALIGN;
  }
  let rest = abs;
  let align = 1;
  while (align < MAX_ALIGN && rest % 2 === 0) {
    rest = rest / 2;
    align = align * 2;
  }
  return align;
}

export type AndMaskInput = {
  lo: number;
  hi: number;
  maxMinusLen: number | null;
  align: number;
};

export type AndMaskOutcome = {
  lo: number;
  hi: number;
  minMinusLen: null;
  maxMinusLen: number | null;
  align: number;
  invalidateWalks: true;
};

/**
 * Sound transfer for `left & mask` on a non-negative tracked integer interval.
 *
 * - Guards `Number.isSafeInteger(mask)`.
 * - Counts trailing zero bits up to 12 (`align = tz >= 12 ? MAX_ALIGN : (1 << tz)`), never
 *   evaluating `1 << tz` for `tz > 12` so 32-bit JS shift overflow cannot happen.
 * - Tightens `lo = Math.max(0, left.lo - (align - 1))` ONLY when `mask < 0 && mask === -align`
 *   for power-of-two `align` in `[2, MAX_ALIGN]`. Otherwise sets `lo = 0` (except `mask === -1`,
 *   which is an identity mask on non-negative integers).
 * - Always drops `minMinusLen` to `null` and signals `invalidateWalks: true` so callers
 *   drop exact pointer/counter `Walk` relations referencing the modified register.
 */
export function andMaskRounding(
  left: AndMaskInput,
  mask: number,
  maxTracked: number,
): AndMaskOutcome {
  const clampedHi = Math.min(left.hi, maxTracked);
  if (!Number.isSafeInteger(mask)) {
    return {
      lo: 0,
      hi: clampedHi,
      minMinusLen: null,
      maxMinusLen: left.maxMinusLen,
      align: 1,
      invalidateWalks: true,
    };
  }
  if (mask === -1) {
    return {
      lo: left.lo,
      hi: clampedHi,
      minMinusLen: null,
      maxMinusLen: left.maxMinusLen,
      align: left.align,
      invalidateWalks: true,
    };
  }
  if (mask < 0) {
    let tz = 0;
    let rest = -mask;
    while (tz < 12 && rest % 2 === 0) {
      rest = rest / 2;
      tz += 1;
    }
    const align = tz >= 12 ? MAX_ALIGN : 1 << tz;
    if (align >= 2 && mask === -align) {
      return {
        lo: Math.max(0, left.lo - (align - 1)),
        hi: clampedHi,
        minMinusLen: null,
        maxMinusLen: left.maxMinusLen,
        align,
        invalidateWalks: true,
      };
    }
    return {
      lo: 0,
      hi: clampedHi,
      minMinusLen: null,
      maxMinusLen: left.maxMinusLen,
      align: tz > 0 ? align : 1,
      invalidateWalks: true,
    };
  }
  return {
    lo: 0,
    hi: Math.min(clampedHi, mask),
    minMinusLen: null,
    maxMinusLen: left.maxMinusLen,
    align: 1,
    invalidateWalks: true,
  };
}

/**
 * Effective proven runtime byte alignment for a memory access over a pointer with candidate
 * regions whose weakest base alignment is `baseAlignMin`, offset alignment `offAlign`,
 * interior alignment cap `ptrAlignCap`, absolute address alignment `absAlign`, index
 * alignment `indexAlign * scale`, and displacement `disp`.
 */
export function effectiveMemAlign(
  baseAlignMin: number,
  offAlign: number,
  ptrAlignCap: number,
  absAlign: number,
  indexAlign: number,
  scale: number,
  disp: number,
): number {
  const rel = Math.min(gcdAlign(baseAlignMin, offAlign), ptrAlignCap);
  const baseEffective = Math.max(rel, absAlign);
  const withIndex = indexAlign > 0 && scale > 0 ? gcdAlign(baseEffective, indexAlign * scale) : baseEffective;
  return gcdAlign(withIndex, disp);
}

export type EntryStackResidue = "mod16_8" | "mod16_0" | "mod8_any";

/**
 * Proven byte alignment of a stack access at `[rsp + disp]` given entry residue and
 * current `rspOffset` (bytes subtracted/pushed below entry `rsp`).
 *
 * - Under `"mod16_8"` (System V x86-64 call entry where `entry_rsp % 16 === 8`):
 *   runtime address is congruent to `(8 - rspOffset + disp) mod 16`, so it is 16-byte
 *   aligned iff `(8 - rspOffset + disp)` is divisible by 16 (and 8-byte aligned iff divisible by 8).
 * - Under `"mod16_0"` (AAPCS64 / Go arm64 entry where `entry_sp % 16 === 0`):
 *   runtime address is congruent to `(disp - rspOffset) mod 16`.
 * - Under `"mod8_any"` (`stack_align: 8` contracts): at most 8-byte aligned, never 16-byte aligned.
 * - Never proves 32-byte or 64-byte stack alignment (aligned YMM/ZMM spills remain refused).
 */
export function stackAccessAlign(
  entryResidue: EntryStackResidue,
  rspOffset: number,
  disp: number,
): number {
  if (!Number.isSafeInteger(rspOffset) || !Number.isSafeInteger(disp)) {
    return 1;
  }
  const rel = disp - rspOffset;
  if (entryResidue === "mod16_8") {
    const mod16 = ((8 + rel) % 16 + 16) % 16;
    if (mod16 === 0) return 16;
    if (mod16 % 8 === 0) return 8;
    if (mod16 % 4 === 0) return 4;
    if (mod16 % 2 === 0) return 2;
    return 1;
  }
  if (entryResidue === "mod16_0") {
    const mod16 = ((rel % 16) + 16) % 16;
    if (mod16 === 0) return 16;
    if (mod16 % 8 === 0) return 8;
    if (mod16 % 4 === 0) return 4;
    if (mod16 % 2 === 0) return 2;
    return 1;
  }
  const mod8 = ((rel % 8) + 8) % 8;
  if (mod8 === 0) return 8;
  if (mod8 % 4 === 0) return 4;
  if (mod8 % 2 === 0) return 2;
  return 1;
}

/**
 * Proven byte alignment of a stack access at `[rsp + disp]` while frame-anchored dynamic
 * alignment `dynamicAlign` (`16 | 32 | 64`) is active and `alignedLocalOffset` bytes have
 * been allocated below the dynamically aligned base `rsp_aligned`.
 *
 * Since `rsp_aligned ≡ 0 (mod dynamicAlign)`, the runtime address `rsp_aligned - alignedLocalOffset + disp`
 * is divisible by `gcdAlign(dynamicAlign, disp - alignedLocalOffset)`.
 */
export function alignedStackAccessAlign(
  dynamicAlign: number,
  alignedLocalOffset: number,
  disp: number,
): number {
  if (!Number.isSafeInteger(alignedLocalOffset) || !Number.isSafeInteger(disp)) {
    return 1;
  }
  return gcdAlign(dynamicAlign, disp - alignedLocalOffset);
}

/**
 * Default entry stack residue for a 16-byte-aligned ABI: `"mod16_0"` on link-register
 * targets (`callReturnPushBytes === 0`, AAPCS64) and `"mod16_8"` on stack-return targets
 * (`callReturnPushBytes === 8`, System V x86-64).
 */
export function defaultEntryStackResidue(callReturnPushBytes: number): EntryStackResidue {
  return callReturnPushBytes === 0 ? "mod16_0" : "mod16_8";
}
