/**
 * The verifier's abstract domain: what a register can hold, what the flags last
 * established, how the stack is shaped, and how those states combine at a join.
 *
 * Every tracked number is an exact JavaScript integer inside [-MAX_TRACKED, MAX_TRACKED],
 * which stays far below 2^53, so Node and the scriptc-compiled binary compute the same
 * answers with no precision loss and no BigInt.
 */
import { REG64 } from "./isa-profile.ts";

export const MAX_TRACKED = 0xffffffff;
export const MAX_STACK_SLOTS = 6;
export const WIDEN_CAP = 8192;

export type PtrBase = "buf" | "rodata" | "scratch" | "arena" | "framebuf" | "stack";

export type PtrVal = {
  tag: "ptr";
  base: PtrBase;
  slot: number;
  writable: boolean;
  nullable: boolean;
  offLo: number;
  offHi: number;
  maxOffMinusLen: number | null;
  fixedCap: number | null;
  lenParamSlot: number | null;
};

export type RegVal =
  | PtrVal
  | { tag: "int"; lo: number; hi: number; minMinusLen: number | null; maxMinusLen: number | null }
  | { tag: "saved"; origReg: string }
  | { tag: "top" };

export type StackSlot = { kind: "savedReg"; origReg: string } | { kind: "other" };

export type CmpOperand =
  | { kind: "reg"; reg: string; sub: string }
  | { kind: "imm"; val: number; signedVal: number };

export type FlagWidth = 8 | 16 | 32 | 64;

export type FlagFact =
  | { kind: "cmp"; width: FlagWidth; lhs: CmpOperand; rhs: CmpOperand }
  | { kind: "testSelf"; width: FlagWidth; reg: string }
  | { kind: "zeroFlag"; width: FlagWidth; reg: string };

export type FlowState = {
  regs: RegVal[];
  lenLo: number;
  lenHi: number;
  stack: StackSlot[];
  flags: FlagFact | null;
};

export function regIndex(name: string): number {
  return REG64.indexOf(name);
}

export function minNull(a: number | null, b: number | null): number | null {
  if (a === null || b === null) return null;
  return a < b ? a : b;
}

export function maxNull(a: number | null, b: number | null): number | null {
  if (a === null || b === null) return null;
  return a > b ? a : b;
}

export function intVal(
  lo: number,
  hi: number,
  minMinusLen: number | null,
  maxMinusLen: number | null,
): RegVal {
  return { tag: "int", lo, hi, minMinusLen, maxMinusLen };
}

export function topVal(): RegVal {
  return { tag: "top" };
}

export function ptrVal(offLo: number, offHi: number, maxOffMinusLen: number | null): PtrVal {
  return {
    tag: "ptr",
    base: "buf",
    slot: 0,
    writable: false,
    nullable: false,
    offLo,
    offHi,
    maxOffMinusLen,
    fixedCap: null,
    lenParamSlot: 0,
  };
}

export function regionPtrVal(
  base: PtrBase,
  slot: number,
  writable: boolean,
  nullable: boolean,
  offLo: number,
  offHi: number,
  maxOffMinusLen: number | null,
  fixedCap: number | null,
  lenParamSlot: number | null,
): PtrVal {
  return {
    tag: "ptr",
    base,
    slot,
    writable,
    nullable,
    offLo,
    offHi,
    maxOffMinusLen,
    fixedCap,
    lenParamSlot,
  };
}

export function withPtrOffsets(
  orig: PtrVal,
  offLo: number,
  offHi: number,
  maxOffMinusLen: number | null,
): PtrVal {
  return {
    tag: "ptr",
    base: orig.base,
    slot: orig.slot,
    writable: orig.writable,
    nullable: orig.nullable,
    offLo,
    offHi,
    maxOffMinusLen,
    fixedCap: orig.fixedCap,
    lenParamSlot: orig.lenParamSlot,
  };
}

export function isInt(value: RegVal): value is { tag: "int"; lo: number; hi: number; minMinusLen: number | null; maxMinusLen: number | null } {
  return value.tag === "int";
}

export function isPtr(value: RegVal): value is PtrVal {
  return value.tag === "ptr";
}

/** A register equal to the immutable entry length. */
export function isLength(value: RegVal): boolean {
  return value.tag === "int" && value.minMinusLen === 0 && value.maxMinusLen === 0;
}

export function equalOperand(a: CmpOperand, b: CmpOperand): boolean {
  if (a.kind !== b.kind) return false;
  if (a.kind === "reg" && b.kind === "reg") return a.reg === b.reg;
  if (a.kind === "imm" && b.kind === "imm") return a.val === b.val;
  return false;
}

export function equalFlags(a: FlagFact | null, b: FlagFact | null): boolean {
  if (a === null || b === null) return a === b;
  if (a.kind !== b.kind || a.width !== b.width) return false;
  if (a.kind === "cmp" && b.kind === "cmp") {
    return equalOperand(a.lhs, b.lhs) && equalOperand(a.rhs, b.rhs);
  }
  if (a.kind === "testSelf" && b.kind === "testSelf") return a.reg === b.reg;
  if (a.kind === "zeroFlag" && b.kind === "zeroFlag") return a.reg === b.reg;
  return false;
}

/** True when a flag fact names `reg` as one of its operands. */
export function flagsMention(flags: FlagFact | null, reg: string): boolean {
  if (flags === null) return false;
  if (flags.kind === "cmp") {
    return (flags.lhs.kind === "reg" && flags.lhs.reg === reg) || (flags.rhs.kind === "reg" && flags.rhs.reg === reg);
  }
  return flags.reg === reg;
}

/**
 * Tightens every interval against the state's own length bounds, and records the
 * length-relative bounds a value carries. A value provably no larger than lenLo - 1
 * is recorded as at most L - 1, which is what lets a scan stay inside the input.
 */
export function normalizeState(state: FlowState): FlowState {
  const next = copyState(state);
  if (next.lenLo > next.lenHi) {
    return next;
  }
  for (let i = 0; i < 16; i++) {
    const value = next.regs[i] as RegVal;
    if (value.tag !== "int") {
      continue;
    }
    let lo = value.lo;
    let hi = value.hi;
    const minMinusLen = value.minMinusLen;
    let maxMinusLen = value.maxMinusLen;
    // A value provably below the length lower bound is at most L - 1. Nothing else is
    // invented: a relation exists only where a guard established it.
    if (maxMinusLen === null && hi < next.lenLo) {
      maxMinusLen = hi - next.lenLo;
    }
    if (minMinusLen !== null) {
      const bound = next.lenLo + minMinusLen;
      if (bound > lo) {
        lo = bound;
      }
    }
    if (maxMinusLen !== null) {
      const bound = next.lenHi + maxMinusLen;
      if (bound < hi) {
        hi = bound;
      }
    }
    if (lo > hi) {
      next.regs[i] = topVal();
      continue;
    }
    next.regs[i] = intVal(lo, hi, minMinusLen, maxMinusLen);
  }
  return next;
}

export function copyState(state: FlowState): FlowState {
  const regs: RegVal[] = [];
  for (const value of state.regs) {
    regs.push(value);
  }
  const stack: StackSlot[] = [];
  for (const slot of state.stack) {
    stack.push(slot);
  }
  return { regs, lenLo: state.lenLo, lenHi: state.lenHi, stack, flags: state.flags };
}

export function equalStack(a: readonly StackSlot[], b: readonly StackSlot[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    const x = a[i] as StackSlot;
    const y = b[i] as StackSlot;
    if (x.kind !== y.kind) return false;
    if (x.kind === "savedReg" && y.kind === "savedReg" && x.origReg !== y.origReg) return false;
  }
  return true;
}

export function joinVal(a: RegVal, b: RegVal): RegVal {
  if (a.tag !== b.tag) return topVal();
  if (a.tag === "top") return topVal();
  if (a.tag === "saved" && b.tag === "saved") {
    return a.origReg === b.origReg ? a : topVal();
  }
  if (a.tag === "ptr" && b.tag === "ptr") {
    if (a.base !== b.base || a.slot !== b.slot || a.lenParamSlot !== b.lenParamSlot) {
      return topVal();
    }
    return regionPtrVal(
      a.base,
      a.slot,
      a.writable && b.writable,
      a.nullable || b.nullable,
      Math.min(a.offLo, b.offLo),
      Math.max(a.offHi, b.offHi),
      maxNull(a.maxOffMinusLen, b.maxOffMinusLen),
      minNull(a.fixedCap, b.fixedCap),
      a.lenParamSlot,
    );
  }
  if (a.tag === "int" && b.tag === "int") {
    return intVal(
      Math.min(a.lo, b.lo),
      Math.max(a.hi, b.hi),
      minNull(a.minMinusLen, b.minMinusLen),
      maxNull(a.maxMinusLen, b.maxMinusLen),
    );
  }
  return topVal();
}

/** Joins two paths. Null means the stacks disagree, which is a rejection. */
export function joinState(a: FlowState, b: FlowState): FlowState | null {
  if (!equalStack(a.stack, b.stack)) {
    return null;
  }
  const regs: RegVal[] = [];
  for (let i = 0; i < 16; i++) {
    regs.push(joinVal(a.regs[i] as RegVal, b.regs[i] as RegVal));
  }
  return normalizeState({
    regs,
    lenLo: Math.min(a.lenLo, b.lenLo),
    lenHi: Math.max(a.lenHi, b.lenHi),
    stack: a.stack.slice(),
    flags: equalFlags(a.flags, b.flags) ? a.flags : null,
  });
}

function widenInt(
  oldV: { lo: number; hi: number; minMinusLen: number | null; maxMinusLen: number | null },
  newV: { lo: number; hi: number; minMinusLen: number | null; maxMinusLen: number | null },
): RegVal {
  const lo = newV.lo < oldV.lo ? 0 : oldV.lo;
  // `val >= L + k` weakens downward: a value that keeps falling must lose the bound.
  const minMinusLen = minNull(oldV.minMinusLen, newV.minMinusLen);
  // `val <= L + k` grows with k, so the widening keeps the larger k once and drops
  // the relation when it grows again, which is what stops a value that outpaces the
  // length from looking bounded.
  let maxMinusLen: number | null;
  if (oldV.maxMinusLen === null || newV.maxMinusLen === null) {
    maxMinusLen = null;
  } else if (newV.maxMinusLen <= oldV.maxMinusLen) {
    maxMinusLen = oldV.maxMinusLen;
  } else if (oldV.maxMinusLen > 0) {
    maxMinusLen = null;
  } else if (newV.maxMinusLen <= MAX_TRACKED) {
    maxMinusLen = newV.maxMinusLen;
  } else {
    maxMinusLen = null;
  }

  let hi: number;
  if (newV.hi <= oldV.hi) {
    hi = oldV.hi;
  } else if (newV.hi <= WIDEN_CAP) {
    hi = WIDEN_CAP;
  } else {
    return topVal();
  }
  if (hi < lo) {
    return topVal();
  }
  return intVal(lo, hi, minMinusLen, maxMinusLen);
}

/** Widens the state a loop header already holds with the one a back edge delivers. */
export function widenState(oldState: FlowState, incoming: FlowState): FlowState | null {
  if (!equalStack(oldState.stack, incoming.stack)) {
    return null;
  }
  const regs: RegVal[] = [];
  for (let i = 0; i < 16; i++) {
    const oldV = oldState.regs[i] as RegVal;
    const newV = joinVal(oldV, incoming.regs[i] as RegVal);
    if (oldV.tag === "int" && newV.tag === "int") {
      regs.push(widenInt(oldV, newV));
    } else if (oldV.tag === "ptr" && newV.tag === "ptr") {
      const offLo = newV.offLo < oldV.offLo ? 0 : oldV.offLo;
      let offHi = newV.offHi <= oldV.offHi ? oldV.offHi : WIDEN_CAP;
      if (offHi < offLo) {
        offHi = newV.offHi <= WIDEN_CAP ? WIDEN_CAP : newV.offHi;
      }
      // `offset <= L + k` weakens upward, like every upper relation.
      const rel = maxNull(oldV.maxOffMinusLen, newV.maxOffMinusLen);
      regs.push(
        regionPtrVal(
          newV.base,
          newV.slot,
          newV.writable,
          newV.nullable,
          offLo,
          offHi,
          rel,
          newV.fixedCap,
          newV.lenParamSlot,
        ),
      );
    } else {
      regs.push(newV);
    }
  }
  return normalizeState({
    regs,
    lenLo: incoming.lenLo < oldState.lenLo ? 0 : oldState.lenLo,
    lenHi: incoming.lenHi > oldState.lenHi ? profileLengthCap() : oldState.lenHi,
    stack: oldState.stack.slice(),
    flags: equalFlags(oldState.flags, incoming.flags) ? oldState.flags : null,
  });
}

function profileLengthCap(): number {
  return 4096;
}

export function equalState(a: FlowState, b: FlowState): boolean {
  if (a.lenLo !== b.lenLo || a.lenHi !== b.lenHi) return false;
  if (!equalFlags(a.flags, b.flags) || !equalStack(a.stack, b.stack)) return false;
  for (let i = 0; i < 16; i++) {
    const x = a.regs[i] as RegVal;
    const y = b.regs[i] as RegVal;
    if (x.tag !== y.tag) return false;
    if (x.tag === "int" && y.tag === "int") {
      if (x.lo !== y.lo || x.hi !== y.hi || x.minMinusLen !== y.minMinusLen || x.maxMinusLen !== y.maxMinusLen) {
        return false;
      }
    } else if (x.tag === "ptr" && y.tag === "ptr") {
      if (
        x.base !== y.base ||
        x.slot !== y.slot ||
        x.writable !== y.writable ||
        x.nullable !== y.nullable ||
        x.offLo !== y.offLo ||
        x.offHi !== y.offHi ||
        x.maxOffMinusLen !== y.maxOffMinusLen ||
        x.fixedCap !== y.fixedCap ||
        x.lenParamSlot !== y.lenParamSlot
      ) {
        return false;
      }
    } else if (x.tag === "saved" && y.tag === "saved") {
      if (x.origReg !== y.origReg) return false;
    }
  }
  return true;
}
