/**
 * The AArch64 value-bounds model behind the catalog verifier's three-address arithmetic.
 *
 * A bound is the verifier's abstract integer: a closed interval of values the register can
 * hold, plus a proven power-of-two divisor. Every value the model keeps is an exact
 * JavaScript integer in `[0, MAX_TRACKED]`, so a bound wider than that is not kept at all.
 *
 * Two rules keep the model sound. The modifier on the second source register (`Rm`: a
 * shifted-register shift, or an extended-register extension and its shift) is applied to
 * the bound before the operation, so a bound never describes `Rm` when the hardware reads
 * `Rm << 2` or `sxtw(Rm)`. And a simplification that holds only because both sources name
 * the same register (`sub x, x, x` is zero, `eon x, x, x` is all ones) requires the
 * identity modifier, because the same register shifted is no longer the same value.
 *
 * The model answers null when it cannot certify a bound. Null is a refusal, never a guess:
 * the caller writes an unknown value, and the verifier then fails closed on any memory
 * access that needed the bound.
 */
import type { Arm64ExtendKind, Arm64OperandModifier, Arm64ShiftKind } from "../arch/insn.ts";
import { MAX_TRACKED } from "../verify/domain.ts";

/** One tracked value: every concrete value is in `[lo, hi]`, all of them and none negative. */
export type Arm64IntBound = {
  lo: number;
  hi: number;
  /** A power of two that divides every value in the bound, or 1 when none is proven. */
  align: number;
};

/** The widest bound the verifier keeps, which is also the largest value it tracks. */
const BOUND_LIMIT = MAX_TRACKED;

/** The largest divisor a bound records. */
const ALIGN_CAP = 64;

/** A value with no tracked content, or an exact zero. */
function exact(value: number, align: number = 1): Arm64IntBound {
  return { lo: value, hi: value, align };
}

/** `bound * 2^amount`, or null when the product leaves the tracked range. */
function shiftLeftBound(bound: Arm64IntBound, amount: number): Arm64IntBound | null {
  if (amount === 0) return bound;
  if (amount >= 64) return null;
  const factor = Math.pow(2, amount);
  if (bound.hi * factor > BOUND_LIMIT) return null;
  return {
    lo: bound.lo * factor,
    hi: bound.hi * factor,
    align: Math.min(ALIGN_CAP, bound.align * factor),
  };
}

/** The 64-bit rotate right of a single value, or null when the result is not tracked. */
function rotateRightExact(value: number, amount: number): Arm64IntBound | null {
  const k = amount % 64;
  if (k === 0) return exact(value, ALIGN_CAP);
  const low = Math.floor(value / Math.pow(2, k));
  const carried = value - low * Math.pow(2, k);
  const high = carried * Math.pow(2, 64 - k);
  if (high > BOUND_LIMIT) return null;
  return exact(low + high);
}

/** The 32-bit result of a rotate right, which is always tracked. */
function rotateRight32(value: number, amount: number): Arm64IntBound {
  const k = amount % 32;
  if (k === 0) return exact(value);
  const low = Math.floor(value / Math.pow(2, k));
  const carried = value - low * Math.pow(2, k);
  return exact((low + carried * Math.pow(2, 32 - k)) % 4294967296);
}

function applyShift(
  bound: Arm64IntBound,
  shift: Arm64ShiftKind,
  amount: number,
  width: number,
): Arm64IntBound | null {
  if (amount < 0 || amount >= width) return null;
  if (shift === "lsl") return shiftLeftBound(bound, amount);
  if (amount === 0) return bound;
  if (shift === "ror") {
    if (bound.lo !== bound.hi) return null;
    return width === 32 ? rotateRight32(bound.lo, amount) : rotateRightExact(bound.lo, amount);
  }
  // The domain tracks non-negative values, and a 32-bit ASR of a value with bit 31 set
  // sign-fills from it, which is not a right shift of the unsigned value.
  if (bound.lo < 0) return null;
  if (shift === "asr" && width === 32 && bound.hi > 0x7fffffff) return null;
  const factor = Math.pow(2, amount);
  return { lo: Math.floor(bound.lo / factor), hi: Math.floor(bound.hi / factor), align: 1 };
}

/** The bits an extend reads, and whether it fills the rest of the register from the sign. */
function extendWidth(extend: Arm64ExtendKind): number {
  if (extend === "uxtb" || extend === "sxtb") return 8;
  if (extend === "uxth" || extend === "sxth") return 16;
  if (extend === "uxtw" || extend === "sxtw") return 32;
  return 64;
}

function isSignedExtend(extend: Arm64ExtendKind): boolean {
  return extend === "sxtb" || extend === "sxth" || extend === "sxtw" || extend === "sxtx";
}

function applyExtend(
  bound: Arm64IntBound,
  extend: Arm64ExtendKind,
  amount: number,
  width: number,
): Arm64IntBound | null {
  const bits = extendWidth(extend);
  const signed = isSignedExtend(extend);
  let base: Arm64IntBound | null;
  if (bits === 64) {
    // UXTX/SXTX read the whole register, so they leave the bound alone.
    base = bound;
  } else if (!signed) {
    const mask = bits === 32 ? 0xffffffff : Math.pow(2, bits) - 1;
    // Masking clears bits, so a value already inside the field is unchanged; anything else
    // lands somewhere in the field, which is all the mask proves.
    base = bound.hi <= mask ? bound : { lo: 0, hi: mask, align: 1 };
  } else if (width === 32 && bits === 32) {
    // SXTW then a 32-bit operation is the identity: the value is sign-extended to 64 bits
    // and the write of `Wd` truncates it back to the same 32 bits.
    base = bound;
  } else {
    const signMax = Math.pow(2, bits - 1) - 1;
    if (bound.hi <= signMax) {
      base = bound;
    } else if (width === 32 && bound.lo > signMax && bound.hi <= Math.pow(2, bits) - 1) {
      // The whole bound sits in the sign-bit-set half of the field, so every value sign
      // extends to a 32-bit pattern at the top of the range.
      const mask = Math.pow(2, bits) - 1;
      base = { lo: 0xffffffff - (mask - bound.lo), hi: 0xffffffff - (mask - bound.hi), align: 1 };
    } else {
      // A signed extension of these bits either sign-fills past the tracked range or
      // straddles both halves, and neither has a single interval.
      return null;
    }
  }
  return shiftLeftBound(base, amount);
}

/**
 * The bound of `Rm` after the instruction's operand modifier, or null when the modifier's
 * effect on this bound is not modeled.
 */
export function arm64ModifierBound(
  bound: Arm64IntBound,
  modifier: Arm64OperandModifier,
  width: number,
): Arm64IntBound | null {
  if (modifier.amount < 0) return null;
  if (modifier.kind === "shift") return applyShift(bound, modifier.shift, modifier.amount, width);
  return applyExtend(bound, modifier.extend, modifier.amount, width);
}

const TWO32 = 4294967296;

/** `a & b`, `a | b`, `a ^ b`, `a & ~b`, `a | ~b`, and `a ^ ~b` over tracked values. */
function logicalExact(op: string, a: number, b: number, width: number): Arm64IntBound | null {
  if (a < 0 || b < 0 || a > BOUND_LIMIT || b > BOUND_LIMIT) return null;
  if (!Number.isSafeInteger(a) || !Number.isSafeInteger(b)) return null;
  const aLo = a % TWO32;
  const bLo = b % TWO32;
  if (width === 32) {
    if (op === "and" || op === "ands") return exact((aLo & bLo) >>> 0);
    if (op === "orr") return exact((aLo | bLo) >>> 0);
    if (op === "eor") return exact((aLo ^ bLo) >>> 0);
    if (op === "bic" || op === "bics") return exact((aLo & ~bLo) >>> 0);
    if (op === "orn") return exact((aLo | ~bLo) >>> 0);
    if (op === "eon") return exact((aLo ^ ~bLo) >>> 0);
    return null;
  }
  if (width !== 64) return null;
  const aHi = Math.floor(a / TWO32);
  const bHi = Math.floor(b / TWO32);
  let resLo = 0;
  let resHi = 0;
  if (op === "and" || op === "ands") {
    resLo = (aLo & bLo) >>> 0;
    resHi = (aHi & bHi) >>> 0;
  } else if (op === "orr") {
    resLo = (aLo | bLo) >>> 0;
    resHi = (aHi | bHi) >>> 0;
  } else if (op === "eor") {
    resLo = (aLo ^ bLo) >>> 0;
    resHi = (aHi ^ bHi) >>> 0;
  } else if (op === "bic" || op === "bics") {
    resLo = (aLo & ~bLo) >>> 0;
    resHi = (aHi & ~bHi) >>> 0;
  } else {
    // 64-bit `orn` and `eon` invert bits above BOUND_LIMIT, leaving the tracked range.
    return null;
  }
  const res = resHi * TWO32 + resLo;
  if (res > BOUND_LIMIT) return null;
  return exact(res);
}

/** The all-ones result of an operation whose sources name the same register, when tracked. */
function allOnes(width: number): Arm64IntBound | null {
  return width === 32 ? exact(0xffffffff) : null;
}

/**
 * The bound of a three-address AArch64 arithmetic result over tracked integers, or null
 * when the operation is not modeled for these bounds.
 *
 * `sameRegister` says `Rn` and `Rm` name the same register, which is only meaningful with
 * the identity operand modifier: the caller passes false whenever a modifier applies,
 * because a shifted or extended source is no longer the same value as the register.
 */
export function arm64AluBound(
  op: string,
  left: Arm64IntBound,
  right: Arm64IntBound,
  width: number,
  sameRegister: boolean,
): Arm64IntBound | null {
  if (sameRegister) {
    if (op === "sub" || op === "subs") return exact(0, ALIGN_CAP);
    if (op === "eor") return exact(0, ALIGN_CAP);
    if (op === "and" || op === "ands" || op === "orr") {
      if (width === 32 && left.hi > 0xffffffff) {
        return left.lo === left.hi ? exact(left.lo % TWO32) : { lo: 0, hi: 0xffffffff, align: 1 };
      }
      return left;
    }
    if (op === "bic" || op === "bics") return exact(0, ALIGN_CAP);
    // `eon x, x, x` is NOT(x XOR x), and `orn x, x, x` is x OR NOT(x): every bit set.
    if (op === "eon" || op === "orn") return allOnes(width);
  }
  if (op === "add" || op === "adds") {
    const cap = width === 32 ? 0xffffffff : BOUND_LIMIT;
    if (left.hi > cap || right.hi > cap || left.hi + right.hi > cap) return null;
    return {
      lo: left.lo + right.lo,
      hi: left.hi + right.hi,
      align: Math.min(left.align, right.align),
    };
  }
  if (op === "sub" || op === "subs") {
    const cap = width === 32 ? 0xffffffff : BOUND_LIMIT;
    if (left.hi > cap || right.hi > cap) return null;
    if (left.lo - right.hi < 0) return null;
    if (left.hi - right.lo > cap) return null;
    return { lo: left.lo - right.hi, hi: left.hi - right.lo, align: 1 };
  }
  if (left.lo === left.hi && right.lo === right.hi) {
    return logicalExact(op, left.lo, right.lo, width);
  }
  return null;
}
