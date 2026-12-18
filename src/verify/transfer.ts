/**
 * Instruction semantics as abstract transfer functions, plus the forward fixpoint.
 *
 * Every rule over-approximates what the hardware does. Where a rule would have to
 * guess (a partial-register write onto an unknown value, an unavailable width, an
 * unsupported operand shape) it drops the value to `top`, which makes every later
 * proof about that register fail closed.
 */
import type { RoutineContract } from "../catalog/schema.ts";
import { DEFAULT_ARCH, archById } from "../arch/descriptor.ts";
import type { DecodedInsn, MemAccess } from "../arch/insn.ts";
import { applyCallContract, type CallTarget } from "./calls.ts";
import type { Cfg, Violation } from "./cfg.ts";
import {
  MAX_ALIGN,
  MAX_STACK_SLOTS,
  normalizeState,
  MAX_TRACKED,
  WIDEN_CAP,
  addWalk,
  copyState,
  emptyFrame,
  equalState,
  equalWalks,
  flagsMention,
  frameAccessRange,
  frameSlotDepth,
  gcdAlign,
  intVal,
  isInt,
  isLength,
  isPtr,
  joinState,
  joinVal,
  markWritten,
  noWritten,
  ptrVal,
  ptrWalking,
  regIndex,
  restoreEntry,
  shiftWalks,
  stateLeq,
  tightenLowerRel,
  tightenUpperRel,
  topVal,
  widenState,
  type CmpOperand,
  type FlagFact,
  type FlowState,
  type RegCap,
  type RegVal,
  type Walk,
} from "./domain.ts";
import { gprIndex, normalizeReg, type LeafProfile } from "./isa-profile.ts";

export type Transition = { ok: true; state: FlowState } | { ok: false; violation: Violation };

function bad(code: string, insn: DecodedInsn | null, invariant: string, message: string): Violation {
  return {
    ok: false,
    code,
    offset: insn === null ? 0 : insn.offset,
    bytesHex: insn === null ? "" : insn.bytesHex,
    violatedInvariant: invariant,
    message,
  };
}

function getRegIdx(state: FlowState, index: number): RegVal {
  if (index < 0 || index >= state.regs.length) {
    return topVal();
  }
  return state.regs[index] as RegVal;
}

function setRegIdx(state: FlowState, index: number, value: RegVal): void {
  if (index >= 0 && index < state.regs.length) {
    state.regs[index] = value;
  }
}

function getReg(state: FlowState, name: string | null): RegVal {
  if (name === null) {
    return topVal();
  }
  return getRegIdx(state, gprIndex(name));
}

function setReg(state: FlowState, name: string, value: RegVal): void {
  setRegIdx(state, gprIndex(name), value);
}

/** Applies a partial-register write the way x86-64 actually does. */
export function writeReg(state: FlowState, name: string, subReg: string | null, value: RegVal): void {
  const index = gprIndex(name);
  markWritten(state, index);
  if (subReg === "full64" || subReg === null) {
    setReg(state, name, value);
    return;
  }
  if (subReg === "low32") {
    if (isInt(value) && value.hi <= 0xffffffff) {
      setReg(state, name, value);
    } else {
      setReg(state, name, intVal(0, 0xffffffff, null, null));
    }
    return;
  }
  const old = getReg(state, name);
  const zeroed = isInt(old) && old.lo === 0 && old.hi === 0;
  if (zeroed && isInt(value) && subReg === "low8" && value.hi <= 0xff) {
    setReg(state, name, value);
    return;
  }
  if (zeroed && isInt(value) && subReg === "low16" && value.hi <= 0xffff) {
    setReg(state, name, value);
    return;
  }
  setReg(state, name, topVal());
}

/** The storage an instruction names a register at; a null sub-register is the whole register. */
function subKindOf(sub: string | null): string {
  return sub === null ? "full64" : sub;
}

function operandOf(insn: DecodedInsn, reg: string | null, sub: string | null, imm: number | null): CmpOperand | null {
  if (reg !== null) {
    const idx = gprIndex(reg);
    if (idx < 0) {
      return null;
    }
    return { kind: "reg", reg: idx, sub: subKindOf(sub) };
  }
  if (imm !== null) {
    return { kind: "imm", val: imm, signedVal: imm };
  }
  return null;
}

function flagFactFor(insn: DecodedInsn): FlagFact | null {
  // A vector width sets no arithmetic flag this model tracks.
  if (insn.opWidth === 128 || insn.opWidth === 256 || insn.opWidth === 512) {
    return null;
  }
  if (insn.flagEffect === "cmp" && insn.memAccess.length === 0) {
    const lhs = operandOf(insn, insn.dstReg, insn.dstSubReg, null);
    const rhs = operandOf(insn, insn.srcReg, insn.srcSubReg, insn.immediate);
    if (lhs === null || rhs === null) {
      return null;
    }
    return { kind: "cmp", width: insn.opWidth, lhs, rhs };
  }
  if (insn.flagEffect === "test" && insn.memAccess.length === 0) {
    if (insn.dstReg === null || insn.srcReg === null || insn.dstReg !== insn.srcReg) {
      return null;
    }
    if (insn.dstSubReg === "high8") {
      return null;
    }
    const idx = gprIndex(insn.dstReg);
    if (idx < 0) {
      return null;
    }
    return { kind: "testSelf", width: insn.opWidth, sub: subKindOf(insn.dstSubReg), reg: idx };
  }
  if (insn.flagEffect === "zero_only" && insn.dstReg !== null && insn.memAccess.length === 0) {
    if (insn.dstSubReg === "high8") {
      return null;
    }
    const idx = gprIndex(insn.dstReg);
    if (idx < 0) {
      return null;
    }
    return { kind: "zeroFlag", width: insn.opWidth, sub: subKindOf(insn.dstSubReg), reg: idx };
  }
  return null;
}

/** Reads an operand the way its own width says it is read. */
function readSub(state: FlowState, name: string | null, sub: string | null): RegVal {
  if (name === null) {
    return topVal();
  }
  const value = getReg(state, name);
  if (sub === "high8") {
    // The high byte cannot be extracted from the tracked whole-register value.
    return topVal();
  }
  if (sub === "low8") {
    return isInt(value) && value.hi <= 255 ? value : intVal(0, 255, null, null);
  }
  if (sub === "low16") {
    return isInt(value) && value.hi <= 65535 ? value : intVal(0, 65535, null, null);
  }
  if (sub === "low32") {
    return isInt(value) && value.hi <= 0xffffffff ? value : intVal(0, 0xffffffff, null, null);
  }
  return value;
}

/**
 * The value a load from the frame restores. Only a whole eight-byte load from one slot
 * that holds a stored value keeps that value's bounds; every other load from the frame
 * is unknown, which is what the memory a store leaves behind can prove.
 */
function frameReadValue(state: FlowState, insn: DecodedInsn, profile: LeafProfile): RegVal | null {
  if (insn.memAccess.length !== 1 || insn.dstReg === null) {
    return null;
  }
  const access = insn.memAccess[0] as MemAccess;
  if (!isFrameAccess(profile, access)) {
    return null;
  }
  if (access.width !== 8 || insn.opWidth !== 64) {
    return null;
  }
  if (insn.dstSubReg !== null && insn.dstSubReg !== "full64") {
    return null;
  }
  const range = frameAccessRange(state.frame, access.disp, access.width);
  if (frameSlotDepth(range.lo) !== range.hi) {
    return null;
  }
  const slot = state.frame.slots.get(range.hi);
  if (slot === undefined || slot.kind !== "spill") {
    return null;
  }
  return slot.value;
}

/** Whether an operand addresses the frame in the stack register. */
function isFrameAccess(profile: LeafProfile, access: MemAccess): boolean {
  return (
    !access.ripRelative &&
    access.base !== null &&
    access.index === null &&
    normalizeReg(access.base) === profile.stackReg
  );
}

/** The value a store leaves in a frame slot, or null when it leaves one no proof reads. */
function frameStoredValue(state: FlowState, insn: DecodedInsn): RegVal | null {
  if (insn.opName !== "mov") {
    return null;
  }
  if (insn.srcReg !== null) {
    if (insn.srcSubReg !== null && insn.srcSubReg !== "full64") {
      return null;
    }
    return getReg(state, insn.srcReg);
  }
  const immediate = immediateValue(insn);
  if (immediate !== null) {
    return intVal(immediate, immediate, null, null);
  }
  return null;
}

/**
 * Records what a store leaves in each frame slot it covers. A whole eight-byte store of
 * a value the transfer knows keeps that value; a narrower or wider store, or one of a
 * value the transfer cannot name, leaves scratch no proof survives. Slots below the
 * allocated frame are red-zone scratch, which the frame does not track.
 */
function recordFrameStores(state: FlowState, insn: DecodedInsn, profile: LeafProfile): void {
  if (insn.opName === "push" || insn.opName === "pop") {
    return;
  }
  for (const access of insn.memAccess) {
    if (!isFrameAccess(profile, access) || access.kind === "read") {
      continue;
    }
    const range = frameAccessRange(state.frame, access.disp, access.width);
    const whole = access.width === 8 && frameSlotDepth(range.lo) === range.hi;
    const stored = whole ? frameStoredValue(state, insn) : null;
    let depth = frameSlotDepth(range.lo);
    if (depth < 8) {
      depth = 8;
    }
    // Every slot the store covers, including the one holding its highest byte.
    const last = frameSlotDepth(range.hi);
    for (; depth <= last; depth += 8) {
      if (depth > state.frame.frameAlloc) {
        continue;
      }
      if (whole && stored !== null && depth === range.hi) {
        state.frame.slots.set(depth, { kind: "spill", value: stored });
      } else {
        state.frame.slots.set(depth, { kind: "local" });
      }
    }
  }
}

/**
 * Reads the r/m operand of an instruction. A register source is read at its own
 * width, a memory source only as far as its width allows, and anything else is
 * unknown. It never substitutes the destination.
 */
function readRm(state: FlowState, insn: DecodedInsn, dst: RegVal, profile: LeafProfile): RegVal {
  if (insn.srcReg !== null) {
    return readSub(state, insn.srcReg, insn.srcSubReg);
  }
  const frameValue = frameReadValue(state, insn, profile);
  if (frameValue !== null) {
    return frameValue;
  }
  if (insn.memAccess.length > 0) {
    return memReadValue((insn.memAccess[0] as { width: number }).width);
  }
  if (insn.immediate !== null) {
    return insn.immediate >= 0 && insn.immediate <= MAX_TRACKED
      ? intVal(insn.immediate, insn.immediate, null, null)
      : topVal();
  }
  return topVal();
}

function memReadValue(width: number): RegVal {
  if (width === 1) return intVal(0, 255, null, null);
  if (width === 2) return intVal(0, 65535, null, null);
  if (width === 4) return intVal(0, 0xffffffff, null, null);
  return topVal();
}

/**
 * The constant a `sub rsp, imm` or `add rsp, imm` moves the stack pointer by. The step
 * has to be a positive multiple of eight written as an immediate, so the depth of the
 * stack pointer stays a number the analysis holds exactly. A step in a register, a
 * `lea`, or a non-multiple of eight is null: the frame it leaves has no bound.
 */
function frameArithStep(insn: DecodedInsn): number | null {
  if (insn.opClass !== "alu" || (insn.opName !== "sub" && insn.opName !== "add")) {
    return null;
  }
  if (insn.dstReg === null || insn.srcReg !== null || insn.memAccess.length !== 0) {
    return null;
  }
  if (insn.dstSubReg !== null && insn.dstSubReg !== "full64") {
    return null;
  }
  if (insn.immediate === null || insn.immediate <= 0 || insn.immediate % 8 !== 0) {
    return null;
  }
  return insn.immediate;
}

/** Shifts a bounded value by a constant, carrying its length-relative bounds. */
/** The range a write of `subReg` can produce, ignoring the incoming value. */
function narrowRange(subReg: string | null): RegVal {
  if (subReg === "low8") return intVal(0, 255, null, null);
  if (subReg === "low16") return intVal(0, 65535, null, null);
  return topVal();
}

function shiftVal(value: RegVal, delta: number): RegVal {
  if (value.tag === "ptr") {
    // Pointer arithmetic on a nullable pointer can turn NULL into a non-zero address,
    // so a subsequent null check cannot restore region provenance.
    if (value.nullable && delta !== 0) {
      return topVal();
    }
    // A pointer that moves by a constant keeps its offset interval and its joint
    // relations, both moved by the same step.
    const offLo = value.offLo + delta;
    const offHi = value.offHi + delta;
    if (offLo < 0 || offHi > MAX_TRACKED) {
      return topVal();
    }
    return ptrWalking(
      offLo,
      offHi,
      value.maxOffMinusLen === null ? null : value.maxOffMinusLen + delta,
      shiftWalks(value.walks, delta),
      value.base,
      value.nullable,
      value.bases,
      value.align,
    );
  }
  if (!isInt(value)) {
    return topVal();
  }
  const lo = value.lo + delta;
  const hi = value.hi + delta;
  if (lo < 0 || hi > MAX_TRACKED) {
    return topVal();
  }
  // The largest power-of-two divisor dividing both the incoming alignment and the constant step.
  const align = gcdAlign(value.align, delta);
  return intVal(
    lo,
    hi,
    value.minMinusLen === null ? null : value.minMinusLen + delta,
    value.maxMinusLen === null ? null : value.maxMinusLen + delta,
    align,
  );
}

function addInts(a: RegVal, b: RegVal, negateB: boolean): RegVal {
  if (!isInt(a) || !isInt(b)) {
    return topVal();
  }
  const lo = negateB ? a.lo - b.hi : a.lo + b.lo;
  const hi = negateB ? a.hi - b.lo : a.hi + b.hi;
  if (lo < 0 || hi > MAX_TRACKED) {
    return topVal();
  }
  return intVal(lo, hi, null, null);
}

function shiftAmount(insn: DecodedInsn, count: number | null): number | null {
  if (count === null) {
    return null;
  }
  if (count < 0 || count >= insn.opWidth) {
    return null;
  }
  return count;
}

/**
 * The immediate an instruction adds, subtracts, or moves, as a value the domain can
 * hold. The imm8 group encodes the same number as the imm32 form, and a negative
 * immediate is a 64-bit two's complement value the domain cannot name, so it stays
 * unknown rather than being read as its low 32 bits.
 */
function immediateValue(insn: DecodedInsn): number | null {
  if (insn.immediateU32 !== null) {
    return insn.immediateU32;
  }
  if (insn.immediate !== null && insn.immediate >= 0 && insn.immediate <= MAX_TRACKED) {
    return insn.immediate;
  }
  return null;
}

function operandValue(state: FlowState, insn: DecodedInsn, profile: LeafProfile): RegVal {
  if (insn.srcReg !== null) {
    return readSub(state, insn.srcReg, insn.srcSubReg);
  }
  const immediate = immediateValue(insn);
  if (immediate !== null) {
    return intVal(immediate, immediate, null, null);
  }
  const frameValue = frameReadValue(state, insn, profile);
  if (frameValue !== null) {
    return frameValue;
  }
  if (insn.memAccess.length > 0) {
    return memReadValue((insn.memAccess[0] as { width: number }).width);
  }
  return topVal();
}

function transferAlu(state: FlowState, insn: DecodedInsn, profile: LeafProfile): void {
  if (insn.dstReg === null) {
    return;
  }
  const dst = readSub(state, insn.dstReg, insn.dstSubReg);
  const src = operandValue(state, insn, profile);

  const sameOperand =
    insn.srcReg !== null &&
    insn.dstReg !== null &&
    insn.dstReg === insn.srcReg &&
    insn.opWidth >= 32;
  let result: RegVal = topVal();
  const constant = insn.srcReg === null ? immediateValue(insn) : null;
  if (sameOperand && (insn.opName === "xor" || insn.opName === "sub")) {
    result = intVal(0, 0, null, null);
  } else if (sameOperand && insn.opName === "and") {
    result = dst;
  } else if (constant !== null && (insn.opName === "add" || insn.opName === "sub")) {
    const narrow = insn.dstSubReg !== null && insn.dstSubReg !== "full64" && insn.dstSubReg !== "low32";
    result = narrow ? narrowRange(insn.dstSubReg) : shiftVal(dst, insn.opName === "add" ? constant : -constant);
  } else if (insn.opName === "add") {
    result = addInts(dst, src, false);
  } else if (insn.opName === "sub" || insn.opName === "cmp") {
    if (isInt(dst) && isInt(src)) {
      const lo = dst.lo - src.hi;
      const hi = dst.hi - src.lo;
      result = lo >= 0 && hi <= MAX_TRACKED ? intVal(lo, hi, null, null) : topVal();
    }
  } else if (insn.opName === "and") {
    if (isInt(dst)) {
      // A constant mask whose low bits are all clear keeps only multiples of the cleared
      // width, and the masked value is never larger than the value it masked. Both facts
      // are what a copy loop needs: a stride of eight stays a multiple of eight, and a
      // length rounded down to a multiple of eight stays no larger than the length.
      let align = 1;
      let maxMinusLen: number | null = null;
      let hi = Math.min(dst.hi, MAX_TRACKED);
      const imm = insn.srcReg === null ? insn.immediate : null;
      if (imm !== null && imm < 0) {
        // `x & -2^k` clears the low k bits. The immediate is negative, which the value
        // domain cannot hold, so the mask is read from the instruction instead.
        let rest = -(imm + 1);
        let cleared = 0;
        let powerOfTwo = rest >= 0;
        while (rest > 0) {
          if ((rest & 1) === 0) {
            powerOfTwo = false;
            break;
          }
          rest = rest >>> 1;
          cleared += 1;
        }
        if (powerOfTwo && cleared >= 1 && cleared <= 6) {
          align = 1 << cleared;
          maxMinusLen = dst.maxMinusLen;
        }
      } else if (imm !== null) {
        hi = Math.min(hi, imm);
      } else if (isInt(src)) {
        hi = Math.min(hi, src.hi);
      }
      result = intVal(0, hi, null, maxMinusLen, align);
    }
  } else if (insn.opName === "or" || insn.opName === "xor") {
    if (isInt(dst) && isInt(src) && dst.lo === dst.hi && src.lo === src.hi) {
      const a = dst.lo;
      const b = src.lo;
      const value = insn.opName === "or" ? a | b : a ^ b;
      if (value >= 0 && value <= MAX_TRACKED) {
        result = intVal(value, value, null, null);
      }
    }
  }

  if (insn.opName !== "cmp") {
    writeReg(state, insn.dstReg, insn.dstSubReg, result);
  }
}

function transferInsn(state: FlowState, insn: DecodedInsn, profile: LeafProfile): string | null {
  const op = insn.opName;

  if (op === "mov") {
    if (insn.dstReg !== null) {
      let value = operandValue(state, insn, profile);
      if (insn.srcReg !== null) {
        // The source is read at its own width; a high-byte source is an unknown byte.
        value = readSub(state, insn.srcReg, insn.srcSubReg);
        if (insn.srcSubReg === "low32" && insn.dstSubReg === "full64") {
          // A 32-bit source zero-extends into a 64-bit destination.
          value = readSub(state, insn.srcReg, "low32");
        }
      }
      writeReg(state, insn.dstReg, insn.dstSubReg, value);
    }
    return null;
  }

  if (op === "movzx") {
    if (insn.dstReg !== null) {
      const src = operandValue(state, insn, profile);
      const mask = insn.srcWidth === 8 ? 255 : 65535;
      const value = isInt(src) && src.hi <= mask ? src : intVal(0, mask, null, null);
      writeReg(state, insn.dstReg, insn.dstSubReg, value);
    }
    return null;
  }

  if (op === "movsx") {
    if (insn.dstReg !== null) {
      const src = operandValue(state, insn, profile);
      const signMax = insn.srcWidth === 8 ? 127 : insn.srcWidth === 16 ? 32767 : 0x7fffffff;
      const value = isInt(src) && src.hi <= signMax ? src : topVal();
      writeReg(state, insn.dstReg, insn.dstSubReg, value);
    }
    return null;
  }

  if (op === "lea") {
    if (insn.dstReg !== null) {
      let value: RegVal = topVal();
      if (insn.memAccess.length > 0) {
        const access = insn.memAccess[0] as {
          base: string | null;
          index: string | null;
          scale: number;
          disp: number;
          ripRelative: boolean;
        };
        if (access.ripRelative) {
          value = topVal();
        } else if (access.base !== null && access.index === null) {
          const base = getReg(state, access.base);
          if (isPtr(base)) {
            if (base.nullable && access.disp !== 0) {
              value = topVal();
            } else {
              value = ptrWalking(
                base.offLo + access.disp,
                base.offHi + access.disp,
                base.maxOffMinusLen === null ? null : base.maxOffMinusLen + access.disp,
                shiftWalks(base.walks, access.disp),
                base.base,
                base.nullable,
                base.bases,
                base.align,
              );
            }
          } else if (isInt(base)) {
            const lo = base.lo + access.disp;
            const hi = base.hi + access.disp;
            value = lo >= 0 && hi <= MAX_TRACKED ? intVal(lo, hi, null, null) : topVal();
          }
        } else if (access.base !== null && access.index !== null && access.scale === 1) {
          const base = getReg(state, access.base);
          const index = getReg(state, access.index);
          if (isPtr(base) && !base.nullable && isInt(index) && base.offLo === 0 && base.offHi === 0) {
            value = ptrVal(
              index.lo + access.disp,
              index.hi + access.disp,
              index.maxMinusLen === null ? null : index.maxMinusLen + access.disp,
              base.base,
              false,
              base.bases,
            );
          }
        }
      }
      writeReg(state, insn.dstReg, insn.dstSubReg, value);
    }
    return null;
  }

  if ((op === "sub" || op === "add") && insn.dstReg !== null && normalizeReg(insn.dstReg) === profile.stackReg) {
    // `sub rsp, imm` allocates the local frame and `add rsp, imm` releases it. Both are
    // constant multiples of eight, so the depth of the stack pointer stays exact; every
    // other write to it is a frame the analysis cannot bound.
    const step = frameArithStep(insn);
    if (step === null) {
      return "untracked-rsp";
    }
    const nextOffset = op === "sub" ? state.frame.rspOffset + step : state.frame.rspOffset - step;
    const minDepth =
      state.frame.pushedDepths.length > 0
        ? (state.frame.pushedDepths[state.frame.pushedDepths.length - 1] as number)
        : 0;
    if (nextOffset < state.frame.pushes * 8 || nextOffset < minDepth) {
      return "frame-underflow";
    }
    if (nextOffset > profile.maxFrameBytes) {
      return "frame-overflow";
    }
    if (nextOffset - state.frame.pushes * 8 > profile.maxLocalBytes) {
      return "local-frame-overflow";
    }
    state.frame.rspOffset = nextOffset;
    if (nextOffset > state.frame.frameAlloc) {
      state.frame.frameAlloc = nextOffset;
    }
    return null;
  }

  if (op === "add" || op === "sub" || op === "and" || op === "or" || op === "xor" || op === "cmp") {
    transferAlu(state, insn, profile);
    return null;
  }

  // Only the two- and three-operand forms name a destination. The one-operand form
  // writes rax and rdx implicitly, which this branch cannot model, so it falls through
  // to the clearing at the end of the transfer instead of leaving those facts in place.
  if (op === "imul" && insn.dstReg !== null) {
    const dst = readSub(state, insn.dstReg, insn.dstSubReg);
    let left: RegVal = dst;
    let right: RegVal = operandValue(state, insn, profile);
    if (insn.immediate !== null) {
      // Three-operand form: the source is multiplied by the immediate, and the
      // destination is only a target. A negative or oversized immediate makes the
      // product unknown rather than silently falling back to `dst * src`.
      // The multiplicand is the r/m operand whether it is a register or memory; the
      // destination is only a target and must never stand in for a missing source.
      left = readRm(state, insn, dst, profile);
      right =
        insn.immediate >= 0 && insn.immediate <= MAX_TRACKED
          ? intVal(insn.immediate, insn.immediate, null, null)
          : topVal();
    }
    let value: RegVal = topVal();
    if (isInt(left) && isInt(right) && left.hi * right.hi <= MAX_TRACKED) {
      value = intVal(left.lo * right.lo, left.hi * right.hi, null, null);
    }
    writeReg(state, insn.dstReg, insn.dstSubReg, value);
    return null;
  }

  if (op === "inc" || op === "dec") {
    if (insn.dstReg !== null) {
      const dst = readSub(state, insn.dstReg, insn.dstSubReg);
      // An 8- or 16-bit increment wraps inside its own width.
      const narrow = insn.dstSubReg !== null && insn.dstSubReg !== "full64" && insn.dstSubReg !== "low32";
      writeReg(
        state,
        insn.dstReg,
        insn.dstSubReg,
        narrow ? narrowRange(insn.dstSubReg) : shiftVal(dst, op === "inc" ? 1 : -1),
      );
    }
    return null;
  }

  if (op === "not" || op === "neg") {
    if (insn.dstReg !== null) {
      const dst = readSub(state, insn.dstReg, insn.dstSubReg);
      let value: RegVal = topVal();
      if (isInt(dst) && dst.lo === dst.hi && dst.lo <= MAX_TRACKED) {
        if (op === "neg" && dst.lo === 0) {
          value = intVal(0, 0, null, null);
        }
      }
      writeReg(state, insn.dstReg, insn.dstSubReg, value);
    }
    return null;
  }

  if (op === "shl" || op === "shr" || op === "sar") {
    if (insn.dstReg !== null) {
      const dst = readSub(state, insn.dstReg, insn.dstSubReg);
      const count = insn.immediate === null ? null : shiftAmount(insn, insn.immediate);
      let value: RegVal = topVal();
      if (isInt(dst)) {
        if (count === null) {
          value = op === "shr" ? intVal(0, dst.hi, null, null) : topVal();
        } else if (count === 0) {
          value = dst;
        } else if (op === "shr") {
          const factor = Math.pow(2, count);
          value = intVal(Math.floor(dst.lo / factor), Math.floor(dst.hi / factor), null, null);
        } else if (op === "shl") {
          const factor = Math.pow(2, count);
          if (dst.hi * factor <= MAX_TRACKED) {
            const nextAlign = dst.align * factor;
            const align = nextAlign > MAX_ALIGN ? MAX_ALIGN : nextAlign;
            value = intVal(dst.lo * factor, dst.hi * factor, null, null, align);
          }
        } else {
          const signLimit = Math.pow(2, insn.opWidth - 1) - 1;
          if (dst.hi <= signLimit) {
            const factor = Math.pow(2, count);
            value = intVal(Math.floor(dst.lo / factor), Math.floor(dst.hi / factor), null, null);
          }
        }
      }
      writeReg(state, insn.dstReg, insn.dstSubReg, value);
    }
    return null;
  }

  if (op === "setcc") {
    if (insn.dstReg !== null) {
      writeReg(state, insn.dstReg, insn.dstSubReg, intVal(0, 1, null, null));
    }
    return null;
  }

  if (op === "cmovcc") {
    if (insn.dstReg !== null) {
      const dst = readSub(state, insn.dstReg, insn.dstSubReg);
      const src = operandValue(state, insn, profile);
      writeReg(state, insn.dstReg, insn.dstSubReg, joinVal(dst, src));
    }
    return null;
  }

  if (op === "push") {
    if (state.frame.pushes >= MAX_STACK_SLOTS) {
      return "too-many-pushes";
    }
    const reg = insn.readsRegs.length > 0 ? (insn.readsRegs[0] as string) : "";
    const value = getReg(state, reg);
    const nextOffset = state.frame.rspOffset + 8;
    if (nextOffset > profile.maxFrameBytes) {
      return "frame-overflow";
    }
    const pushes = state.frame.pushes + 1;
    if (nextOffset - pushes * 8 > profile.maxLocalBytes) {
      return "local-frame-overflow";
    }
    state.frame.rspOffset = nextOffset;
    state.frame.pushes = pushes;
    state.frame.pushedDepths.push(nextOffset);
    if (nextOffset > state.frame.frameAlloc) {
      state.frame.frameAlloc = nextOffset;
    }
    if (value.tag === "saved") {
      state.frame.slots.set(nextOffset, { kind: "savedReg", origReg: value.origReg });
    } else {
      state.frame.slots.set(nextOffset, { kind: "spill", value });
    }
    return null;
  }

  if (op === "pop") {
    const reg = insn.dstReg;
    const topPushed =
      state.frame.pushedDepths.length > 0
        ? (state.frame.pushedDepths[state.frame.pushedDepths.length - 1] as number)
        : -1;
    if (reg === null || state.frame.pushes === 0 || state.frame.rspOffset < 8 || topPushed !== state.frame.rspOffset) {
      return "pop-without-push";
    }
    const depth = state.frame.rspOffset;
    const slot = state.frame.slots.get(depth);
    state.frame.slots.delete(depth);
    state.frame.pushedDepths.pop();
    state.frame.rspOffset = depth - 8;
    state.frame.pushes = state.frame.pushes - 1;
    if (slot !== undefined && slot.kind === "savedReg") {
      setReg(state, reg, { tag: "saved", origReg: slot.origReg });
      const index = gprIndex(reg);
      if (index === slot.origReg) {
        // The slot holds the value the register was handed, so the register is back to
        // its entry value and a span it drives measures its region again.
        restoreEntry(state, index);
      } else {
        markWritten(state, index);
      }
    } else if (slot !== undefined && slot.kind === "spill") {
      setReg(state, reg, slot.value);
      markWritten(state, gprIndex(reg));
    } else {
      setReg(state, reg, topVal());
      markWritten(state, gprIndex(reg));
    }
    return null;
  }

  if (op === "movmskps") {
    if (insn.dstReg !== null) {
      writeReg(state, insn.dstReg, insn.dstSubReg, intVal(0, 15, null, null));
    }
    return null;
  }

  if (op === "pmovmskb") {
    if (insn.dstReg !== null) {
      writeReg(state, insn.dstReg, insn.dstSubReg, intVal(0, 65535, null, null));
    }
    return null;
  }

  if (op === "ret") {
    return null;
  }

  // Nothing above modeled this instruction, so the transfer cannot say what its writes
  // leave behind. Every tracked register it writes loses its facts rather than keeping
  // the ones it had before: an unmodeled write is an unknown value, not an unchanged one.
  // The profile may admit the class for other reasons, and modeling one means adding a
  // branch above it.
  for (const written of insn.writesRegs) {
    const index = gprIndex(written);
    if (index >= 0) {
      state.regs[index] = topVal();
      markWritten(state, index);
    }
  }
  return null;
}

/**
 * The constant step one instruction applies to `regIdx`, or null when its write to that
 * register is anything the transfer cannot account for as a uniform move. The step is
 * read from the instruction, never inferred from how the interval happened to change:
 * two different values can share one interval.
 */
function exactStepOf(insn: DecodedInsn, regIdx: number): number | null {
  if (insn.dstReg === null || gprIndex(insn.dstReg) !== regIdx) {
    return null;
  }
  if (insn.dstSubReg !== null && insn.dstSubReg !== "full64" && insn.dstSubReg !== "low32") {
    return null;
  }
  if (insn.opName === "inc") {
    return 1;
  }
  if (insn.opName === "dec") {
    return -1;
  }
  if (insn.memAccess.length > 0) {
    if (insn.opName !== "lea") {
      return null;
    }
    const access = insn.memAccess[0] as { base: string | null; index: string | null; disp: number };
    if (access.index === null && access.base !== null && gprIndex(access.base) === regIdx) {
      return access.disp;
    }
    return null;
  }
  const immediate = insn.srcReg === null ? immediateValue(insn) : null;
  if (immediate === null) {
    return null;
  }
  if (insn.opName === "add") {
    return immediate;
  }
  if (insn.opName === "sub") {
    return -immediate;
  }
  return null;
}

/**
 * The step one instruction applied to `regIdx` when that step is exact: the instruction
 * moves the register by a constant, and the value it left behind is that move. Null
 * for every write that has to drop a relation, including one that overflowed its own
 * tracked range on the way.
 */
function exactStepApplied(
  before: FlowState,
  after: FlowState,
  insn: DecodedInsn | null,
  regIdx: number,
): number | null {
  if (insn === null || regIdx < 0) {
    return null;
  }
  const step = exactStepOf(insn, regIdx);
  if (step === null) {
    return null;
  }
  const pre = before.regs[regIdx] as RegVal;
  const post = after.regs[regIdx] as RegVal;
  if (!isInt(pre) || !isInt(post)) {
    return null;
  }
  if (post.lo - pre.lo !== step || post.hi - pre.hi !== step) {
    return null;
  }
  return step;
}

/**
 * Carries each joint pointer/counter relation across one instruction. A relation says
 * `off + v(counter) == L + sum`, so it survives exactly while every write moves one of
 * the two by a known constant step, which is added to the sum. A write it cannot
 * account for drops the relation, so the load that depended on it is refused rather
 * than accepted on a fact that no longer holds.
 */
function syncWalks(
  before: FlowState,
  after: FlowState,
  insn: DecodedInsn | null,
  writtenMask: number,
): void {
  if (writtenMask === 0) {
    return;
  }
  for (let i = 0; i < after.regs.length; i++) {
    after.regs[i] = syncValueWalks(before, after, insn, writtenMask, after.regs[i] as RegVal);
  }
  // A spilled pointer keeps the same relations, so a counter the instruction moves has
  // to move them in the slot too. The slot holds the value the store left, not a fresh
  // copy of the register.
  if (after.frame.slots.size > 0) {
    for (let depth = 8; depth <= after.frame.frameAlloc; depth += 8) {
      const slot = after.frame.slots.get(depth);
      if (slot === undefined || slot.kind !== "spill") {
        continue;
      }
      const synced = syncValueWalks(before, after, insn, writtenMask, slot.value);
      if (synced !== slot.value) {
        after.frame.slots.set(depth, { kind: "spill", value: synced });
      }
    }
  }
}

/** Bitmask of the GPR indices 0..15 named in `regs`. */
function regMask(regs: readonly string[]): number {
  let mask = 0;
  for (const name of regs) {
    const idx = gprIndex(name);
    if (idx >= 0) {
      mask |= 1 << idx;
    }
  }
  return mask;
}

/** One tracked value with each relation naming a written register carried or dropped. */
function syncValueWalks(
  before: FlowState,
  after: FlowState,
  insn: DecodedInsn | null,
  writtenMask: number,
  value: RegVal,
): RegVal {
  if (!isPtr(value) || value.walks.length === 0) {
    return value;
  }
  const kept: Walk[] = [];
  for (const walk of value.walks) {
    const touched = (writtenMask & (1 << walk.reg)) !== 0;
    if (!touched) {
      kept.push({ reg: walk.reg, sum: walk.sum });
      continue;
    }
    const step = exactStepApplied(before, after, insn, walk.reg);
    if (step === null) {
      continue;
    }
    kept.push({ reg: walk.reg, sum: walk.sum + step });
  }
  let same = kept.length === value.walks.length;
  if (same) {
    for (let k = 0; k < kept.length; k++) {
      if ((kept[k] as Walk).sum !== (value.walks[k] as Walk).sum) {
        same = false;
      }
    }
  }
  if (same) {
    return value;
  }
  return ptrWalking(
    value.offLo,
    value.offHi,
    value.maxOffMinusLen,
    kept,
    value.base,
    value.nullable,
    value.bases,
    value.align,
  );
}

/**
 * Records the joint relation a state proves now: a pointer at one exact offset and a
 * counter that still holds the immutable input length are related with `sum` equal to
 * that offset. A relation already recorded is never re-derived, because the pointer may
 * have moved since.
 */
function establishWalks(state: FlowState, profile: LeafProfile): void {
  const stackIndex = regIndex(profile.stackReg);
  const count = state.regs.length;
  for (let i = 0; i < count; i++) {
    const value = state.regs[i] as RegVal;
    if (!isPtr(value) || value.offLo !== value.offHi) {
      continue;
    }
    let walks: Walk[] = value.walks;
    for (let j = 0; j < count; j++) {
      if (j === i || j === stackIndex) {
        continue;
      }
      if (!isLength(state.regs[j] as RegVal)) {
        continue;
      }
      walks = addWalk(walks, j, value.offLo);
    }
    if (!equalWalks(walks, value.walks)) {
      state.regs[i] = ptrWalking(
        value.offLo,
        value.offHi,
        value.maxOffMinusLen,
        walks,
        value.base,
        value.nullable,
        value.bases,
        value.align,
      );
    }
  }
}

export function applyInsn(
  state: FlowState,
  insn: DecodedInsn,
  profile: LeafProfile,
  callTargets: ReadonlyMap<number, CallTarget> | null = null,
  callerContract: RoutineContract | null = null,
): Transition {
  if (insn.opClass === "call") {
    const target = callTargets === null ? undefined : callTargets.get(insn.offset);
    if (target === undefined) {
      return {
        ok: false,
        violation: bad("edge-out-of-range", insn, "call target", "direct call has no resolved pinned target"),
      };
    }
    const called = applyCallContract(state, insn, target, profile, callerContract);
    if (called.ok === false) {
      return { ok: false, violation: called.violation };
    }
    // A call rewrites registers through its contract, not through an instruction the
    // transfer can step: every relation that names a register the callee may write is
    // dropped before the state moves on.
    let callMask = 0;
    for (const reg of target.contract.abi.clobbers) {
      const idx = gprIndex(reg);
      if (idx >= 0) callMask |= 1 << idx;
    }
    for (const ret of target.contract.abi.returns) {
      const idx = gprIndex(ret.reg);
      if (idx >= 0) callMask |= 1 << idx;
    }
    syncWalks(state, called.state, null, callMask);
    establishWalks(called.state, profile);
    return { ok: true, state: called.state };
  }

  const next = copyState(state);

  for (const written of insn.writesRegs) {
    if (written === profile.stackReg && insn.opName !== "push" && insn.opName !== "pop") {
      const frameStep = profile.maxLocalBytes > 0 ? frameArithStep(insn) : null;
      if (frameStep === null) {
        return {
          ok: false,
          violation: bad(
            "stack-imbalance",
            insn,
            "stack pointer",
            `rsp may only change through push, pop, and a constant multiple of eight through sub or add in profile ${profile.id}`,
          ),
        };
      }
    }
  }

  if (next.flags !== null && insn.writesRegs.length > 0) {
    const clearFlag =
      insn.flagEffect === "none" ||
      insn.flagEffect === "cmp" ||
      insn.flagEffect === "test" ||
      insn.flagEffect === "zero_only";
    if (clearFlag) {
      for (const written of insn.writesRegs) {
        if (flagsMention(next.flags, gprIndex(written))) {
          next.flags = null;
          break;
        }
      }
    }
  }

  const refusal = transferInsn(next, insn, profile);
  if (refusal === "pop-without-push") {
    return {
      ok: false,
      violation: bad("stack-imbalance", insn, "stack discipline", "pop without a matching push on this path"),
    };
  }
  if (refusal === "too-many-pushes") {
    return {
      ok: false,
      violation: bad("stack-imbalance", insn, "stack discipline", "more saved registers than the red zone allows"),
    };
  }
  if (refusal === "frame-overflow" || refusal === "local-frame-overflow") {
    return {
      ok: false,
      violation: bad(
        "stack-imbalance",
        insn,
        "stack frame",
        `this allocation needs ${String(next.frame.frameAlloc)} bytes of stack; profile ${profile.id} allows ${String(profile.maxFrameBytes)} bytes of frame and ${String(profile.maxLocalBytes)} bytes of locals`,
      ),
    };
  }
  if (refusal === "frame-underflow") {
    return {
      ok: false,
      violation: bad(
        "stack-imbalance",
        insn,
        "stack frame",
        "this release moves rsp above the registers this routine has pushed",
      ),
    };
  }
  if (refusal === "untracked-rsp") {
    return {
      ok: false,
      violation: bad(
        "stack-imbalance",
        insn,
        "stack pointer",
        "rsp moves by a value the frame cannot bound",
      ),
    };
  }

  if (insn.opName === "ret") {
    for (const name of profile.calleeSaved) {
      const idx = gprIndex(name);
      const value = getRegIdx(next, idx);
      if (value.tag !== "saved" || value.origReg !== idx) {
        return {
          ok: false,
          violation: bad(
            "stack-imbalance",
            insn,
            "callee-saved registers",
            name + " is not restored to its entry value at this return",
          ),
        };
      }
    }
  }

  if (insn.flagEffect === "clobber") {
    next.flags = null;
  } else if (insn.flagEffect === "cmp" || insn.flagEffect === "test" || insn.flagEffect === "zero_only") {
    next.flags = flagFactFor(insn);
  }

  if (insn.opName === "ret") {
    const locals = next.frame.rspOffset - next.frame.pushes * 8;
    if (next.frame.rspOffset !== 0 || next.frame.pushes !== 0) {
      return {
        ok: false,
        violation: bad(
          "stack-imbalance",
          insn,
          "stack balance at return",
          String(next.frame.pushes) +
            " saved register(s) and " +
            String(locals) +
            " byte(s) of local frame are still on the stack at this return",
        ),
      };
    }
  }

  recordFrameStores(next, insn, profile);
  syncWalks(state, next, insn, regMask(insn.writesRegs));
  establishWalks(next, profile);
  return { ok: true, state: normalizeState(next) };
}

function widthMax(width: number): number {
  if (width === 8) return 255;
  if (width === 16) return 65535;
  return MAX_TRACKED;
}

function signMax(width: number): number {
  if (width === 8) return 127;
  if (width === 16) return 32767;
  if (width === 32) return 0x7fffffff;
  return MAX_TRACKED;
}

/**
 * The bounds a comparison operand can be reasoned about at its own width. A
 * comparison narrower than the register's proven range proves nothing about the
 * register, and a high-byte operand is never reasoned about at all.
 */
function operandBounds(
  state: FlowState,
  operand: CmpOperand,
  width: number,
): { lo: number; hi: number } | null {
  if (operand.kind === "imm") {
    if (operand.val < 0 || operand.val > widthMax(width)) {
      return null;
    }
    return { lo: operand.val, hi: operand.val };
  }
  const value = getRegIdx(state, operand.reg);
  if (!isInt(value)) {
    return null;
  }
  if (operand.sub === "high8") {
    return null;
  }
  if (value.hi > widthMax(width)) {
    return null;
  }
  if (operand.sub === "low8" && value.hi > 255) {
    return null;
  }
  if (operand.sub === "low16" && value.hi > 65535) {
    return null;
  }
  return { lo: value.lo, hi: value.hi };
}

export function negateCondition(cc: string): string {
  if (cc === "e") return "ne";
  if (cc === "ne") return "e";
  if (cc === "b" || cc === "c" || cc === "nae") return "ae";
  if (cc === "ae" || cc === "nb" || cc === "nc") return "b";
  if (cc === "be" || cc === "na") return "a";
  if (cc === "a" || cc === "nbe") return "be";
  if (cc === "l" || cc === "nge") return "ge";
  if (cc === "ge" || cc === "nl") return "l";
  if (cc === "le" || cc === "ng") return "g";
  if (cc === "g" || cc === "nle") return "le";
  if (cc === "s") return "ns";
  if (cc === "ns") return "s";
  return cc;
}

function unsignedCc(cc: string): string | null {
  if (cc === "b" || cc === "c" || cc === "nae") return "b";
  if (cc === "ae" || cc === "nb" || cc === "nc") return "ae";
  if (cc === "be" || cc === "na") return "be";
  if (cc === "a" || cc === "nbe") return "a";
  if (cc === "e") return "e";
  if (cc === "ne") return "ne";
  return null;
}

function signedCc(cc: string): string | null {
  if (cc === "l" || cc === "nge") return "b";
  if (cc === "ge" || cc === "nl") return "ae";
  if (cc === "le" || cc === "ng") return "be";
  if (cc === "g" || cc === "nle") return "a";
  return null;
}

function tightenRegister(state: FlowState, reg: number, lo: number, hi: number): void {
  const value = getRegIdx(state, reg);
  if (!isInt(value)) {
    return;
  }
  let nextLo = Math.max(value.lo, lo);
  let nextHi = Math.min(value.hi, hi);
  if (nextLo > nextHi) {
    return;
  }
  if (value.align > 1) {
    // The value is a multiple of its proven divisor, so bounds between two multiples
    // narrow to the multiples that bracket them.
    nextLo = Math.ceil(nextLo / value.align) * value.align;
    nextHi = Math.floor(nextHi / value.align) * value.align;
    if (nextLo > nextHi) {
      return;
    }
  }
  if (isLength(value)) {
    state.lenLo = Math.max(state.lenLo, nextLo);
    state.lenHi = Math.min(state.lenHi, nextHi);
    return;
  }
  setRegIdx(state, reg, intVal(nextLo, nextHi, value.minMinusLen, value.maxMinusLen, value.align));
  // A value the state bounds against the length bounds the length in turn: a register
  // proven at least `lo` and known to be at most `L + k` proves `L >= lo - k`. Without
  // that back-edge the domain could not turn "this rounded-down length is nonzero" into
  // "the input holds at least that many bytes".
  if (value.maxMinusLen !== null && nextLo - value.maxMinusLen > state.lenLo) {
    state.lenLo = nextLo - value.maxMinusLen;
  }
  if (value.minMinusLen !== null && nextHi - value.minMinusLen < state.lenHi) {
    state.lenHi = nextHi - value.minMinusLen;
  }
}

/** Narrows a state on one branch outcome. Null means the edge cannot be taken. */
export function refineOnBranch(state: FlowState, cc: string): FlowState | null {
  const flags = state.flags;
  if (flags === null) {
    return state;
  }
  const next = copyState(state);

  if (flags.kind === "testSelf" || flags.kind === "zeroFlag") {
    if (cc !== "e" && cc !== "ne") {
      return next;
    }
    const held = getRegIdx(next, flags.reg);
    // A pointer that may be null is the null pointer on the `e` path and a proven
    // pointer on the `ne` path only when the test examines all 64 bits.
    if (isPtr(held) && held.nullable) {
      if (flags.width !== 64) {
        return next;
      }
      if (cc === "e") {
        setRegIdx(next, flags.reg, intVal(0, 0, null, null));
      } else {
        setRegIdx(
          next,
          flags.reg,
          ptrWalking(held.offLo, held.offHi, held.maxOffMinusLen, held.walks, held.base, false, held.bases, held.align),
        );
      }
      return next.lenLo > next.lenHi ? null : next;
    }
    const value = getRegIdx(next, flags.reg);
    // A narrow test only proves anything about the bits it actually tests.
    if (!isInt(value) || value.hi > widthMax(flags.width)) {
      return next;
    }
    if (cc === "e") {
      tightenRegister(next, flags.reg, 0, 0);
    } else {
      tightenRegister(next, flags.reg, 1, MAX_TRACKED);
    }
    return next.lenLo > next.lenHi ? null : next;
  }

  // A sign flag says the result is non-negative only when comparing against zero at a
  // width that covers the full register's proven range.
  if ((cc === "ns" || cc === "s") && flags.kind === "cmp" && flags.width !== 64) {
    const result = flags.lhs;
    if (result.kind === "reg" && flags.rhs.kind === "imm" && flags.rhs.val === 0) {
      const bounds = operandBounds(next, result, flags.width);
      if (bounds !== null && cc === "ns") {
        tightenRegister(next, result.reg, 0, signMax(flags.width));
      }
      return next.lenLo > next.lenHi ? null : next;
    }
  }

  let condition = cc;
  if (condition !== "e" && condition !== "ne") {
    const signed = signedCc(condition);
    if (signed !== null) {
      const left = operandBounds(next, flags.lhs, flags.width);
      const right = operandBounds(next, flags.rhs, flags.width);
      const limit = signMax(flags.width);
      if (left === null || right === null || left.hi > limit || right.hi > limit) {
        return next;
      }
      condition = signed;
    } else {
      const unsigned = unsignedCc(condition);
      if (unsigned === null) {
        return next;
      }
      condition = unsigned;
    }
  }

  if (flags.width !== 64) {
    const left = operandBounds(next, flags.lhs, flags.width);
    const right = operandBounds(next, flags.rhs, flags.width);
    const limit = widthMax(flags.width);
    if (left === null || right === null || left.hi > limit || right.hi > limit) {
      return next;
    }
  }

  const lhs = operandBounds(next, flags.lhs, flags.width);
  const rhs = operandBounds(next, flags.rhs, flags.width);
  if (lhs === null || rhs === null) {
    return next;
  }

  const lhsReg = flags.lhs.kind === "reg" ? flags.lhs.reg : -1;
  const rhsReg = flags.rhs.kind === "reg" ? flags.rhs.reg : -1;
  const lhsIsLen = lhsReg >= 0 && isLength(getRegIdx(next, lhsReg));
  const rhsIsLen = rhsReg >= 0 && isLength(getRegIdx(next, rhsReg));

  if (condition === "e") {
    if (lhsReg >= 0) tightenRegister(next, lhsReg, rhs.lo, rhs.hi);
    if (rhsReg >= 0) tightenRegister(next, rhsReg, lhs.lo, lhs.hi);
    // The two operands hold one value, so a register compared equal to the length
    // variable *is* the length variable on this path.
    if (rhsIsLen && lhsReg >= 0) {
      const value = getRegIdx(next, lhsReg);
      if (isInt(value)) {
        setRegIdx(next, lhsReg, intVal(value.lo, value.hi, 0, 0, value.align));
      }
    }
    if (lhsIsLen && rhsReg >= 0) {
      const value = getRegIdx(next, rhsReg);
      if (isInt(value)) {
        setRegIdx(next, rhsReg, intVal(value.lo, value.hi, 0, 0, value.align));
      }
    }
    if (lhsIsLen) {
      next.lenLo = Math.max(next.lenLo, rhs.lo);
      next.lenHi = Math.min(next.lenHi, rhs.hi);
    }
    if (rhsIsLen) {
      next.lenLo = Math.max(next.lenLo, lhs.lo);
      next.lenHi = Math.min(next.lenHi, lhs.hi);
    }
    return next.lenLo > next.lenHi ? null : next;
  }

  if (condition === "ne") {
    if (rhs.lo === 0 && rhs.hi === 0 && lhsReg >= 0) {
      tightenRegister(next, lhsReg, Math.max(lhs.lo, 1), lhs.hi);
      if (lhsIsLen) {
        next.lenLo = Math.max(next.lenLo, 1);
      }
    }
    if (lhs.lo === 0 && lhs.hi === 0 && rhsReg >= 0) {
      tightenRegister(next, rhsReg, Math.max(rhs.lo, 1), rhs.hi);
      if (rhsIsLen) {
        next.lenLo = Math.max(next.lenLo, 1);
      }
    }
    // `lhs <= L` and `lhs != L` means `lhs < L`, which is the step-1 `jne` loop.
    if (rhsIsLen && lhsReg >= 0) {
      const value = getRegIdx(next, lhsReg);
      if (isInt(value) && value.maxMinusLen === 0) {
        setRegIdx(
          next,
          lhsReg,
          intVal(value.lo, Math.min(value.hi, next.lenHi - 1), value.minMinusLen, -1),
        );
      }
    }
    if (lhsIsLen && rhsReg >= 0) {
      const value = getRegIdx(next, rhsReg);
      if (isInt(value) && value.maxMinusLen === 0) {
        setRegIdx(
          next,
          rhsReg,
          intVal(value.lo, Math.min(value.hi, next.lenHi - 1), value.minMinusLen, -1),
        );
      }
    }
    if (lhs.hi === rhs.lo && rhs.hi === rhs.lo && lhsReg >= 0) {
      tightenRegister(next, lhsReg, lhs.lo, rhs.lo - 1);
    }
    if (rhs.hi === lhs.lo && lhs.hi === lhs.lo && rhsReg >= 0) {
      tightenRegister(next, rhsReg, rhs.lo, lhs.lo - 1);
    }
    return next.lenLo > next.lenHi ? null : next;
  }

  if (condition === "b") {
    if (lhsReg >= 0) tightenRegister(next, lhsReg, lhs.lo, Math.min(lhs.hi, rhs.hi - 1));
    if (rhsReg >= 0) tightenRegister(next, rhsReg, Math.max(rhs.lo, lhs.lo + 1), rhs.hi);
    if (lhsReg >= 0 && rhsReg >= 0) {
      // Two values that are both multiples of `a` differ by at least `a`, so `lhs < rhs`
      // is `lhs <= rhs - a`; the same step carries every length relation the operands
      // hold, which is how a strided loop proves its wide loads fit inside a span.
      const lhsValue = getRegIdx(next, lhsReg);
      const rhsValue = getRegIdx(next, rhsReg);
      if (isInt(lhsValue) && isInt(rhsValue)) {
        const align = lhsValue.align < rhsValue.align ? lhsValue.align : rhsValue.align;
        if (align > 1) {
          tightenRegister(next, lhsReg, lhs.lo, Math.min(lhs.hi, rhs.hi - align));
        }
        if (rhsValue.maxMinusLen !== null) {
          const value = getRegIdx(next, lhsReg);
          if (isInt(value)) {
            setRegIdx(
              next,
              lhsReg,
              intVal(
                value.lo,
                value.hi,
                value.minMinusLen,
                tightenUpperRel(value.maxMinusLen, rhsValue.maxMinusLen - align),
                value.align,
              ),
            );
          }
        }
        if (lhsValue.minMinusLen !== null) {
          const value = getRegIdx(next, rhsReg);
          if (isInt(value)) {
            setRegIdx(
              next,
              rhsReg,
              intVal(
                value.lo,
                value.hi,
                tightenLowerRel(value.minMinusLen, lhsValue.minMinusLen + align),
                value.maxMinusLen,
                value.align,
              ),
            );
          }
        }
      }
    }
    if (rhsIsLen && lhsReg >= 0) {
      const value = getRegIdx(next, lhsReg);
      if (isInt(value)) {
        setRegIdx(next, lhsReg, intVal(value.lo, value.hi, value.minMinusLen, tightenUpperRel(value.maxMinusLen, -1), value.align));
      }
      next.lenLo = Math.max(next.lenLo, lhs.lo + 1);
    }
    if (lhsIsLen) {
      next.lenHi = Math.min(next.lenHi, rhs.hi - 1);
    }
    return next.lenLo > next.lenHi ? null : next;
  }

  if (condition === "be") {
    if (lhsReg >= 0) tightenRegister(next, lhsReg, lhs.lo, Math.min(lhs.hi, rhs.hi));
    if (rhsReg >= 0) tightenRegister(next, rhsReg, Math.max(rhs.lo, lhs.lo), rhs.hi);
    if (rhsIsLen && lhsReg >= 0) {
      const value = getRegIdx(next, lhsReg);
      if (isInt(value)) {
        setRegIdx(next, lhsReg, intVal(value.lo, value.hi, value.minMinusLen, tightenUpperRel(value.maxMinusLen, 0)));
      }
    }
    if (lhsIsLen) {
      next.lenHi = Math.min(next.lenHi, rhs.hi);
    }
    return next.lenLo > next.lenHi ? null : next;
  }

  if (condition === "ae") {
    if (lhsReg >= 0) tightenRegister(next, lhsReg, Math.max(lhs.lo, rhs.lo), lhs.hi);
    if (rhsReg >= 0) tightenRegister(next, rhsReg, rhs.lo, Math.min(rhs.hi, lhs.hi));
    if (lhsIsLen) {
      next.lenLo = Math.max(next.lenLo, rhs.lo);
    }
    if (rhsIsLen && lhsReg >= 0) {
      const value = getRegIdx(next, lhsReg);
      if (isInt(value)) {
        setRegIdx(next, lhsReg, intVal(value.lo, value.hi, tightenLowerRel(value.minMinusLen, 0), value.maxMinusLen));
      }
    }
    return next.lenLo > next.lenHi ? null : next;
  }

  if (condition === "a") {
    if (lhsReg >= 0) tightenRegister(next, lhsReg, Math.max(lhs.lo, rhs.lo + 1), lhs.hi);
    if (rhsReg >= 0) tightenRegister(next, rhsReg, rhs.lo, Math.min(rhs.hi, lhs.hi - 1));
    if (lhsIsLen) {
      next.lenLo = Math.max(next.lenLo, rhs.lo + 1);
    }
    return next.lenLo > next.lenHi ? null : next;
  }

  return next;
}

export type FlowOutcome = { ok: true; states: FlowState[] } | { ok: false; violation: Violation };

export function solveFlow(
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  profile: LeafProfile,
  callTargets: ReadonlyMap<number, CallTarget> | null = null,
  entry: FlowState | null = null,
  loopCaps: ReadonlyMap<number, readonly RegCap[]> | null = null,
  tailCallOffsets: ReadonlySet<number> | null = null,
  callerContract: RoutineContract | null = null,
): FlowOutcome {
  const states: (FlowState | null)[] = [];
  for (let i = 0; i < cfg.n; i++) {
    states.push(null);
  }

  const arch = archById(profile.target) ?? DEFAULT_ARCH;
  const initial: FlowState =
    entry === null
      ? {
          regs: new Array<RegVal>(arch.gprCount),
          lenLo: 0,
          lenHi: profile.maxInputBytes,
          lengthRegion: "buf",
          regions: [],
          frame: emptyFrame(),
          flags: null,
          written: noWritten(arch.gprCount),
        }
      : copyState(entry);
  if (entry === null) {
    for (const name of profile.calleeSaved) {
      const idx = gprIndex(name);
      initial.regs[idx] = { tag: "saved", origReg: idx };
    }
  }
  for (let i = 0; i < initial.regs.length; i++) {
    if (initial.regs[i] === undefined) {
      initial.regs[i] = topVal();
    }
  }
  if (entry === null) {
    initial.regs[gprIndex(profile.inputPointerReg)] = ptrVal(0, 0, null);
    initial.regs[gprIndex(profile.inputLengthReg)] = intVal(0, profile.maxInputBytes, 0, 0);
  }
  states[0] = normalizeState(initial);

  // Reverse postorder worklist: a binary min-heap keyed by each instruction's rank in
  // `cfg.rpo`, deduplicated by `inWork`. Every acyclic predecessor runs before its join,
  // and a back edge revisits its loop header before work proceeds past the loop.
  const rpoRank = new Int32Array(cfg.n);
  for (let k = 0; k < cfg.rpo.length; k++) {
    rpoRank[cfg.rpo[k] as number] = k;
  }
  const heap = new Int32Array(cfg.n);
  const inWork = new Uint8Array(cfg.n);
  let heapSize = 0;

  const pushWork = (node: number): void => {
    const rank = rpoRank[node] as number;
    if (inWork[rank] !== 0) {
      return;
    }
    inWork[rank] = 1;
    let pos = heapSize;
    heapSize += 1;
    while (pos > 0) {
      const parent = (pos - 1) >> 1;
      const parentRank = heap[parent] as number;
      if (parentRank <= rank) {
        break;
      }
      heap[pos] = parentRank;
      pos = parent;
    }
    heap[pos] = rank;
  };

  const popWork = (): number => {
    const topRank = heap[0] as number;
    inWork[topRank] = 0;
    heapSize -= 1;
    if (heapSize > 0) {
      const last = heap[heapSize] as number;
      let pos = 0;
      while (true) {
        const left = (pos << 1) + 1;
        if (left >= heapSize) {
          break;
        }
        const right = left + 1;
        let child = left;
        let childRank = heap[left] as number;
        if (right < heapSize && (heap[right] as number) < childRank) {
          child = right;
          childRank = heap[right] as number;
        }
        if (last <= childRank) {
          break;
        }
        heap[pos] = childRank;
        pos = child;
      }
      heap[pos] = last;
    }
    return cfg.rpo[topRank] as number;
  };

  pushWork(0);
  let steps = 0;
  const limit = cfg.n * 64 + 64;

  const isHeader = new Uint8Array(cfg.n);
  const backEdgeSet: Set<number> = new Set<number>();
  for (const loop of cfg.loops) {
    isHeader[loop.header] = 1;
    backEdgeSet.add(loop.back * cfg.n + loop.header);
  }

  const isBackEdge = (from: number, to: number): boolean => {
    if (isHeader[to] === 0) {
      return false;
    }
    return backEdgeSet.has(from * cfg.n + to);
  };

  const deliver = (from: number, to: number, incomingState: FlowState): Violation | null => {
    // Normalize against the facts this edge carries before any merge, so a relation a
    // guard established on the way is not lost to the order the states were built in.
    const incoming = normalizeState(incomingState);
    const existing = states[to] ?? null;
    if (existing === null) {
      states[to] = incoming;
      pushWork(to);
      return null;
    }
    if (isBackEdge(from, to)) {
      const caps = loopCaps === null ? null : (loopCaps.get(to) ?? null);
      const widened = widenState(existing, incoming, caps, profile.widenCap);
      if (widened === null) {
        return bad(
          "stack-imbalance",
          insns[to] as DecodedInsn,
          "stack discipline",
          "the back edge reaches the header with a different frame, or contradicts a proven loop bound",
        );
      }
      if (!equalState(existing, widened)) {
        states[to] = widened;
        pushWork(to);
      }
      return null;
    }
    const joined = joinState(existing, incoming);
    if (joined === null) {
      return bad(
        "stack-imbalance",
        insns[to] as DecodedInsn,
        "stack discipline",
        "two paths reach this instruction with different frames: the depth of rsp, the allocated frame extent, and the live saved registers have to agree",
      );
    }
    if (!equalState(existing, joined)) {
      states[to] = joined;
      pushWork(to);
    }
    return null;
  };

  while (heapSize > 0) {
    steps += 1;
    if (steps > limit) {
      return {
        ok: false,
        violation: bad(
          "non-monotone-back-edge",
          insns[0] as DecodedInsn,
          "control flow",
          "the abstract interpretation did not converge, which means a loop changes its facts on every iteration",
        ),
      };
    }
    const index = popWork();
    const state = states[index] ?? null;
    if (state === null) {
      continue;
    }
    const insn = insns[index] as DecodedInsn;
    const applied = applyInsn(state, insn, profile, callTargets, callerContract);
    if (applied.ok === false) {
      return { ok: false, violation: applied.violation };
    }
    const out = applied.state;

    if (insn.opClass === "ret") {
      continue;
    }

    if (insn.opClass === "jcc" && insn.condition !== null) {
      const taken = refineOnBranch(out, insn.condition);
      const fall = refineOnBranch(out, negateCondition(insn.condition));
      if (!insn.terminates) {
        if (fall !== null) {
          const problem = deliver(index, index + 1, fall);
          if (problem !== null) return { ok: false, violation: problem };
        }
      }
      if (insn.branchTarget !== null && taken !== null) {
        const targetIndex = cfg.succ[index] !== undefined ? findTarget(insns, index, cfg, true) : -1;
        if (targetIndex >= 0) {
          const problem = deliver(index, targetIndex, taken);
          if (problem !== null) return { ok: false, violation: problem };
        }
      }
      continue;
    }

    if (insn.opClass === "jmp") {
      if (tailCallOffsets !== null && tailCallOffsets.has(insn.offset)) {
        continue;
      }
      const targetIndex = findTarget(insns, index, cfg, false);
      if (targetIndex >= 0) {
        const problem = deliver(index, targetIndex, out);
        if (problem !== null) return { ok: false, violation: problem };
      }
      continue;
    }

    if (!insn.terminates) {
      const problem = deliver(index, index + 1, out);
      if (problem !== null) return { ok: false, violation: problem };
    }
  }

  const resolved: FlowState[] = [];
  for (let i = 0; i < cfg.n; i++) {
    const state = states[i] ?? null;
    if (state === null) {
      return {
        ok: false,
        violation: bad("unreachable-instruction", insns[i] as DecodedInsn, "reachability", "this instruction has no abstract state"),
      };
    }
    resolved.push(state);
  }
  if (cfg.loops.length > 0) {
    const narrowed = narrowFlow(
      insns,
      cfg,
      normalizeState(initial),
      resolved,
      isHeader,
      profile,
      callTargets,
      tailCallOffsets,
      callerContract,
    );
    return { ok: true, states: narrowed };
  }
  return { ok: true, states: resolved };
}

function stepOutEdges(
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  index: number,
  out: FlowState,
  tailCallOffsets: ReadonlySet<number> | null,
  emit: (to: number, edgeState: FlowState) => boolean,
): boolean {
  const insn = insns[index] as DecodedInsn;
  if (insn.opClass === "ret") {
    return true;
  }
  if (insn.opClass === "jcc" && insn.condition !== null) {
    const taken = refineOnBranch(out, insn.condition);
    const fall = refineOnBranch(out, negateCondition(insn.condition));
    if (!insn.terminates && fall !== null) {
      if (!emit(index + 1, normalizeState(fall))) return false;
    }
    if (insn.branchTarget !== null && taken !== null) {
      const targetIndex = cfg.succ[index] !== undefined ? findTarget(insns, index, cfg, true) : -1;
      if (targetIndex >= 0) {
        if (!emit(targetIndex, normalizeState(taken))) return false;
      }
    }
    return true;
  }
  if (insn.opClass === "jmp") {
    if (tailCallOffsets !== null && tailCallOffsets.has(insn.offset)) {
      return true;
    }
    const targetIndex = findTarget(insns, index, cfg, false);
    if (targetIndex >= 0) {
      if (!emit(targetIndex, normalizeState(out))) return false;
    }
    return true;
  }
  if (!insn.terminates) {
    if (!emit(index + 1, normalizeState(out))) return false;
  }
  return true;
}

/**
 * Sound post-fixpoint narrowing for bounded loops: after widening reaches a post-fixpoint,
 * re-joins each loop header from its incoming edges (keeping the guard's upper bound that
 * widening jumped past), propagates through the body in RPO, and adopts the candidate ONLY
 * after explicitly verifying `F(candidate) <= candidate` on every edge of the CFG.
 */
function narrowFlow(
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  initial: FlowState,
  widened: FlowState[],
  isHeader: Uint8Array,
  profile: LeafProfile,
  callTargets: ReadonlyMap<number, CallTarget> | null,
  tailCallOffsets: ReadonlySet<number> | null,
  callerContract: RoutineContract | null,
): FlowState[] {
  let current = widened;
  for (let round = 0; round < 2; round++) {
    // 1. Collect exact joined incoming states at every node under `current`.
    const joined: (FlowState | null)[] = new Array<FlowState | null>(cfg.n);
    for (let i = 0; i < cfg.n; i++) joined[i] = null;
    joined[0] = initial;

    let stepOk = true;
    for (let i = 0; i < cfg.n; i++) {
      const applied = applyInsn(current[i] as FlowState, insns[i] as DecodedInsn, profile, callTargets, callerContract);
      if (applied.ok === false) {
        stepOk = false;
        break;
      }
      const ok = stepOutEdges(insns, cfg, i, applied.state, tailCallOffsets, (to, edgeState) => {
        const prev = joined[to];
        if (prev === null || prev === undefined) {
          joined[to] = edgeState;
          return true;
        }
        const merged = joinState(prev, edgeState);
        if (merged === null) return false;
        joined[to] = merged;
        return true;
      });
      if (!ok) {
        stepOk = false;
        break;
      }
    }
    if (!stepOk) break;

    // 2. Propagate tightened headers forward in RPO.
    const cand: (FlowState | null)[] = new Array<FlowState | null>(cfg.n);
    for (let i = 0; i < cfg.n; i++) cand[i] = null;
    cand[0] = isHeader[0] === 1 && joined[0] !== null ? joined[0] : initial;

    for (let k = 0; k < cfg.rpo.length; k++) {
      const idx = cfg.rpo[k] as number;
      if (isHeader[idx] === 1 && joined[idx] !== null) {
        cand[idx] = joined[idx] as FlowState;
      }
      const st = cand[idx] ?? (current[idx] as FlowState);
      cand[idx] = st;
      const applied = applyInsn(st, insns[idx] as DecodedInsn, profile, callTargets, callerContract);
      if (applied.ok === false) {
        stepOk = false;
        break;
      }
      const ok = stepOutEdges(insns, cfg, idx, applied.state, tailCallOffsets, (to, edgeState) => {
        if (isHeader[to] === 1) {
          return true;
        }
        const prev = cand[to];
        if (prev === null || prev === undefined) {
          cand[to] = edgeState;
          return true;
        }
        const merged = joinState(prev, edgeState);
        if (merged === null) return false;
        cand[to] = merged;
        return true;
      });
      if (!ok) {
        stepOk = false;
        break;
      }
    }
    if (!stepOk) break;

    const finalized: FlowState[] = new Array<FlowState>(cfg.n);
    for (let i = 0; i < cfg.n; i++) {
      finalized[i] = cand[i] ?? (current[i] as FlowState);
    }

    // 3. Verify `F(finalized) <= finalized` on every edge before adopting.
    if (!stateLeq(initial, finalized[0] as FlowState)) {
      break;
    }
    let sound = true;
    for (let i = 0; i < cfg.n; i++) {
      const applied = applyInsn(finalized[i] as FlowState, insns[i] as DecodedInsn, profile, callTargets, callerContract);
      if (applied.ok === false) {
        sound = false;
        break;
      }
      const ok = stepOutEdges(insns, cfg, i, applied.state, tailCallOffsets, (to, edgeState) => {
        return stateLeq(edgeState, finalized[to] as FlowState);
      });
      if (!ok) {
        sound = false;
        break;
      }
    }
    if (!sound) break;

    let changed = false;
    for (let i = 0; i < cfg.n; i++) {
      if (!equalState(current[i] as FlowState, finalized[i] as FlowState)) {
        changed = true;
        break;
      }
    }
    current = finalized;
    if (!changed) break;
  }
  return current;
}

function findTarget(insns: readonly DecodedInsn[], index: number, cfg: Cfg, differing: boolean): number {
  const insn = insns[index] as DecodedInsn;
  if (insn.branchTarget === null) {
    return -1;
  }
  for (const candidate of cfg.succ[index] as number[]) {
    if ((insns[candidate] as DecodedInsn).offset === insn.branchTarget) {
      return candidate;
    }
  }
  return -1;
}

export { WIDEN_CAP };
