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
export const MAX_WALKS = 4;
export const WALK_CAP = 4096;

/**
 * A pointer's joint relation with a counter it moves against: the pointer's offset
 * and the counter's value change by equal and opposite steps, so `off + v(reg)`
 * stays at the immutable input length plus `sum`. The relation is exact, not an
 * interval: it is kept only while both sides can be tracked exactly, and dropped the
 * moment a step cannot be accounted for.
 */
export type Walk = { reg: string; sum: number };

export type PtrVal = {
  tag: "ptr";
  base: "buf";
  offLo: number;
  offHi: number;
  maxOffMinusLen: number | null;
  walks: Walk[];
};

export type IntVal = {
  tag: "int";
  lo: number;
  hi: number;
  minMinusLen: number | null;
  maxMinusLen: number | null;
};

export type RegVal =
  | PtrVal
  | IntVal
  | { tag: "saved"; origReg: string }
  | { tag: "top" };

export type StackSlot = { kind: "savedReg"; origReg: string } | { kind: "other" };

export type CmpOperand =
  | { kind: "reg"; reg: string; sub: string }
  | { kind: "imm"; val: number; signedVal: number };

export type FlagWidth = 8 | 16 | 32 | 64;

export type FlagFact =
  | { kind: "cmp"; width: FlagWidth; lhs: CmpOperand; rhs: CmpOperand }
  | { kind: "testSelf"; width: FlagWidth; sub: string; reg: string }
  | { kind: "zeroFlag"; width: FlagWidth; sub: string; reg: string };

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

/**
 * Tightens an upper relation `value <= L + k` with the bound a guard just established.
 * A register that carries no relation has the weakest possible one, so the new `k`
 * replaces it. This is a relation a guard proved on this path, not a join: nothing is
 * widened here.
 */
export function tightenUpperRel(old: number | null, next: number): number {
  if (old === null) {
    return next;
  }
  return next < old ? next : old;
}

/** Tightens a lower relation `value >= L + k` the same way, in the other direction. */
export function tightenLowerRel(old: number | null, next: number): number {
  if (old === null) {
    return next;
  }
  return next > old ? next : old;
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

export function ptrVal(offLo: number, offHi: number, maxOffMinusLen: number | null): RegVal {
  return { tag: "ptr", base: "buf", offLo, offHi, maxOffMinusLen, walks: [] };
}

/** A pointer that also carries its joint relation with the counters it moves against. */
export function ptrWalking(
  offLo: number,
  offHi: number,
  maxOffMinusLen: number | null,
  walks: readonly Walk[],
): RegVal {
  return { tag: "ptr", base: "buf", offLo, offHi, maxOffMinusLen, walks: copyWalks(walks) };
}

export function copyWalks(walks: readonly Walk[]): Walk[] {
  const out: Walk[] = [];
  for (const walk of walks) {
    out.push({ reg: walk.reg, sum: walk.sum });
  }
  return out;
}

/** Moves every joint relation by the same step; a sum outside the cap drops the relation. */
export function shiftWalks(walks: readonly Walk[], delta: number): Walk[] {
  const out: Walk[] = [];
  for (const walk of walks) {
    const sum = walk.sum + delta;
    if (sum < -WALK_CAP || sum > WALK_CAP) {
      continue;
    }
    out.push({ reg: walk.reg, sum });
  }
  return out;
}

/** Adds a relation the state proves now, unless that counter is already related. */
export function addWalk(walks: readonly Walk[], reg: string, sum: number): Walk[] {
  for (const walk of walks) {
    if (walk.reg === reg) {
      return copyWalks(walks);
    }
  }
  if (walks.length >= MAX_WALKS || sum < -WALK_CAP || sum > WALK_CAP) {
    return copyWalks(walks);
  }
  const out = copyWalks(walks);
  out.push({ reg, sum });
  return out;
}

/** The relations two paths share exactly; anything a join cannot keep is dropped. */
export function commonWalks(a: readonly Walk[], b: readonly Walk[]): Walk[] {
  const out: Walk[] = [];
  for (const left of a) {
    for (const right of b) {
      if (left.reg === right.reg && left.sum === right.sum) {
        out.push({ reg: left.reg, sum: left.sum });
      }
    }
  }
  return out;
}

export function equalWalks(a: readonly Walk[], b: readonly Walk[]): boolean {
  if (a.length !== b.length) return false;
  for (const left of a) {
    let found = false;
    for (const right of b) {
      if (left.reg === right.reg && left.sum === right.sum) {
        found = true;
      }
    }
    if (!found) return false;
  }
  return true;
}

export function isInt(value: RegVal): value is IntVal {
  return value.tag === "int";
}

export function isPtr(value: RegVal): value is PtrVal {
  return value.tag === "ptr";
}

/** A register equal to the immutable entry length. */
export function isLength(value: RegVal): boolean {
  return value.tag === "int" && value.minMinusLen === 0 && value.maxMinusLen === 0;
}

/**
 * Operand identity for joins, widening, and convergence. A register operand is the
 * canonical register *and* the storage it was named at: `al` and `ah` are the same
 * canonical register but different storage, so a fact about one can never stand in for
 * a fact about the other.
 */
export function equalOperand(a: CmpOperand, b: CmpOperand): boolean {
  if (a.kind !== b.kind) return false;
  if (a.kind === "reg" && b.kind === "reg") return a.reg === b.reg && a.sub === b.sub;
  if (a.kind === "imm" && b.kind === "imm") return a.val === b.val;
  return false;
}

export function equalFlags(a: FlagFact | null, b: FlagFact | null): boolean {
  if (a === null || b === null) return a === b;
  if (a.kind !== b.kind || a.width !== b.width) return false;
  if (a.kind === "cmp" && b.kind === "cmp") {
    return equalOperand(a.lhs, b.lhs) && equalOperand(a.rhs, b.rhs);
  }
  if (a.kind === "testSelf" && b.kind === "testSelf") return a.reg === b.reg && a.sub === b.sub;
  if (a.kind === "zeroFlag" && b.kind === "zeroFlag") return a.reg === b.reg && a.sub === b.sub;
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
    return ptrWalking(
      Math.min(a.offLo, b.offLo),
      Math.max(a.offHi, b.offHi),
      maxNull(a.maxOffMinusLen, b.maxOffMinusLen),
      commonWalks(a.walks, b.walks),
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

/**
 * The lower bounds a widening of an integer interval may land on. Zero is the floor of
 * the domain, which holds no negative value, and one is the bound a loop keeps on a
 * counter that counts down: `dec` sets the zero flag, so the branch that repeats the
 * loop proves the counter is at least one at the top of the next pass. A widening that
 * jumps straight from a shrinking lower bound to zero throws that bound away, the
 * counter's own update then reads a range that covers zero, and `dec` of zero wraps into
 * an unknown value, which costs the loop its proof. Widening to one first keeps the
 * bound the guard establishes, and a counter that really does reach zero still widens to
 * zero from the back edge of the pass after that.
 */
const LOWER_WIDEN_BOUNDS: readonly number[] = [1, 0];

/** The lower bound a widening may jump to, which is the largest one no higher than `lo`. */
function widenLower(lo: number): number {
  for (const bound of LOWER_WIDEN_BOUNDS) {
    if (bound <= lo) {
      return bound;
    }
  }
  return 0;
}

function widenInt(
  oldV: { lo: number; hi: number; minMinusLen: number | null; maxMinusLen: number | null },
  newV: { lo: number; hi: number; minMinusLen: number | null; maxMinusLen: number | null },
): RegVal {
  const lo = newV.lo < oldV.lo ? widenLower(newV.lo) : oldV.lo;
  // `val >= L + k` weakens downward: a value whose k falls keeps the smaller k once,
  // and loses the bound when it falls again. Without that second step a counter that
  // loses one more unit of the length on every pass would change its facts forever.
  let minMinusLen: number | null;
  if (oldV.minMinusLen === null || newV.minMinusLen === null) {
    minMinusLen = null;
  } else if (newV.minMinusLen >= oldV.minMinusLen) {
    minMinusLen = oldV.minMinusLen;
  } else if (oldV.minMinusLen < 0) {
    minMinusLen = null;
  } else {
    minMinusLen = newV.minMinusLen;
  }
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
      // `offset <= L + k` weakens upward, like every upper relation. A joint relation
      // with a counter survives only when the back edge delivers the same one, so a
      // pointer that outruns its counter loses the relation instead of growing it.
      const rel = maxNull(oldV.maxOffMinusLen, newV.maxOffMinusLen);
      regs.push(ptrWalking(offLo, offHi, rel, commonWalks(oldV.walks, newV.walks)));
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
      if (x.offLo !== y.offLo || x.offHi !== y.offHi || x.maxOffMinusLen !== y.maxOffMinusLen) return false;
      if (!equalWalks(x.walks, y.walks)) return false;
    } else if (x.tag === "saved" && y.tag === "saved") {
      if (x.origReg !== y.origReg) return false;
    }
  }
  return true;
}
