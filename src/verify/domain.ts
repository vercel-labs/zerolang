/**
 * The verifier's abstract domain: what a register can hold, what the flags last
 * established, how the stack is shaped, and how those states combine at a join.
 *
 * Every tracked number is an exact JavaScript integer inside [-MAX_TRACKED, MAX_TRACKED],
 * which stays far below 2^53, so Node and the scriptc-compiled binary compute the same
 * answers with no precision loss and no BigInt.
 */
import { DEFAULT_ARCH, archGprIndex, archNormalizeReg, type ArchDescriptor } from "../arch/descriptor.ts";
import {
  MAX_ALIGN,
  defaultEntryStackResidue,
  gcdAlign,
  pow2AlignOfConst,
  stackAccessAlign,
  type EntryStackResidue,
} from "./align.ts";
import {
  MAX_TRACKED_SPILL_SLOTS,
  clobberAllSpillSlots,
  clobberSpillSlotsBelowRsp,
  clobberStraddlingSpillSlots,
  countTrackedSpillSlots,
  findOverlappingSavedRegSlot,
  invalidateOverlappingSpillSlots,
  isInLiveStackFrame,
  isInStackRedZone,
  isTrackableStackInterval,
  joinFrameAllocHighWater,
  readExactSavedSimdSlot,
  readExactSpillSlot,
  stackAccessRange,
  stackIntervalsOverlap,
  stackSlotInterval,
  type ByteIntervalSpill,
  type StackByteInterval,
  type StackSlotEntry,
} from "./stack-slots.ts";

export {
  MAX_ALIGN,
  MAX_TRACKED_SPILL_SLOTS,
  clobberAllSpillSlots,
  clobberSpillSlotsBelowRsp,
  clobberStraddlingSpillSlots,
  findOverlappingSavedRegSlot,
  gcdAlign,
  invalidateOverlappingSpillSlots,
  isInLiveStackFrame,
  isInStackRedZone,
  isTrackableStackInterval,
  joinFrameAllocHighWater,
  stackAccessRange,
  stackIntervalsOverlap,
  stackSlotInterval,
  type ByteIntervalSpill,
  type EntryStackResidue,
  type StackByteInterval,
  type StackSlotEntry,
};

export const MAX_TRACKED = 0xffffffff;
/** Maximum live synthetic `rodata#ret` regions per FlowState (prevents per-call region state blowup). */
export const MAX_SYNTHETIC_RODATA_REGIONS = 16;
export const WIDEN_CAP = 8192;
export const MAX_WALKS = 6;
export const WALK_CAP = 16777216;
/** Maximum absolute affine walk coefficient or linear span scale (keeps products < 2^48). */
export const MAX_WALK_COEFF = 65536;

/**
 * A pointer's exact affine relation with a counter it moves against:
 * `off + coeff * v(reg) == lenScale * L + sum`.
 *
 * The classic byte-walk relation (`off + v(reg) == L + sum`) is `coeff = 1, lenScale = 1`.
 * Constant-bounded strided loops use `lenScale = 0` (e.g., `off + 16 * w6 == 4096`), and
 * count-up strided loops use negative `coeff` (e.g., `off - 32 * w10 == 0`).
 *
 * The relation is exact, not an interval: it is kept only while both sides can be tracked
 * exactly, and dropped the moment a step cannot be accounted for.
 */
export type Walk = { reg: number; reg2: number; coeff: number; lenScale: number; sum: number };

/**
 * The regions a routine may only read: the immutable input the leaf ABI hands it, and the
 * pinned constant block a RIP-relative operand names. Every other region a contract may
 * declare is writable.
 */
export const READ_ONLY_REGIONS: readonly string[] = ["buf", "rodata"];

/**
 * Reserved internal region ID for pointers derived from this routine's own live stack frame
 * (`lea dst, [rsp + disp]`, `mov rbp, rsp`, `add dst, sp, #imm`, `mov x29, sp`).
 *
 * Offsets are signed byte deltas relative to `entry_sp` (`addr = entry_sp + off`), so the
 * live allocated frame covers `[-frame.rspOffset, 0)` (depths `[1, frame.rspOffset]` below
 * `entry_sp`). Using `"stack#local"` keeps a routine's own frame strictly disjoint from any
 * caller-passed `"stack"` contract parameter (`regionLogicalId("stack#local") === "stack"`).
 */
export const LOCAL_STACK_REGION = "stack#local";

/** True iff `id` is the routine's own local stack-frame region (`"stack#local"`). */
export function isLocalStackRegion(id: string): boolean {
  return id === LOCAL_STACK_REGION;
}

export type PtrVal = {
  tag: "ptr";
  base: string;
  /**
   * Sorted unique candidate region bases when a pointer may originate from more than one
   * allocation. Absent when `base` is the sole guaranteed source.
   */
  bases?: readonly string[];
  offLo: number;
  offHi: number;
  maxOffMinusLen: number | null;
  walks: Walk[];
  /**
   * True when the value may still be the null pointer. The offsets describe the
   * non-null case only, so a dereference has to first prove the flag clear.
   */
  nullable: boolean;
  /**
   * Explicit upper cap on proven alignment (in bytes), used when a multi-source pointer
   * return may point into a larger allocation at an unaligned interior offset.
   */
  align?: number;
  /** Proven power-of-two divisor in `[1, 64]` of `ptr - base`. */
  offAlign?: number;
  /** Proven power-of-two divisor in `[1, 64]` of the runtime address `ptr`. */
  absAlign?: number;
};

/** Every candidate region base a pointer value may originate from. */
export function ptrBases(value: PtrVal): readonly string[] {
  return value.bases !== undefined && value.bases.length > 0 ? value.bases : [value.base];
}

/** True when a pointer value may originate from more than one distinct region base. */
export function ptrIsAmbiguous(value: PtrVal): boolean {
  return value.bases !== undefined && value.bases.length > 1;
}

/** True when two pointers carry the exact same set of candidate region bases. */
export function equalPtrBases(a: PtrVal, b: PtrVal): boolean {
  const left = ptrBases(a);
  const right = ptrBases(b);
  if (left.length !== right.length) {
    return false;
  }
  for (let i = 0; i < left.length; i++) {
    if (left[i] !== right[i]) {
      return false;
    }
  }
  return true;
}

/** Maximum distinct candidate region bases tracked by one VSA multi-base pointer value. */
export const MAX_PTR_BASES = 16;

function subsetPtrBases(a: PtrVal, b: PtrVal): boolean {
  const left = ptrBases(a);
  const right = ptrBases(b);
  for (let i = 0; i < left.length; i++) {
    if (right.indexOf(left[i] as string) < 0) {
      return false;
    }
  }
  return true;
}

/**
 * Sorted unique union of candidate region bases from two pointers (Value-Set Analysis,
 * Balakrishnan & Reps 2004). Returns `null` when the union exceeds `MAX_PTR_BASES` so
 * callers fail closed to `topVal()`.
 */
function unionPtrBases(a: PtrVal, b: PtrVal): readonly string[] | null {
  const left = ptrBases(a);
  const right = ptrBases(b);
  const merged: string[] = [];
  for (let i = 0; i < left.length; i++) {
    const entry = left[i] as string;
    if (merged.indexOf(entry) < 0) {
      merged.push(entry);
    }
  }
  for (let i = 0; i < right.length; i++) {
    const entry = right[i] as string;
    if (merged.indexOf(entry) < 0) {
      merged.push(entry);
      if (merged.length > MAX_PTR_BASES) {
        return null;
      }
    }
  }
  merged.sort();
  return merged;
}

function canonicalBases(base: string, bases?: readonly string[]): { base: string; bases?: readonly string[] } {
  if (bases === undefined || bases.length === 0) {
    return { base };
  }
  const unique: string[] = [];
  for (let i = 0; i < bases.length; i++) {
    const entry = bases[i] as string;
    if (unique.indexOf(entry) < 0) {
      unique.push(entry);
    }
  }
  if (unique.length === 1) {
    return { base: unique[0] as string };
  }
  unique.sort();
  return { base: unique[0] as string, bases: unique };
}

export type NonZeroWidth = 8 | 16 | 32 | 64;
export type SIntWidth = 32 | 64;

export const SINT32_MIN = -2147483648;
export const SINT32_MAX = 2147483647;
export const SINT64_MIN = -MAX_TRACKED;
export const SINT64_MAX = MAX_TRACKED;

export function sintMin(width: SIntWidth): number {
  return width === 32 ? SINT32_MIN : SINT64_MIN;
}

export function sintMax(width: SIntWidth): number {
  return width === 32 ? SINT32_MAX : SINT64_MAX;
}

/**
 * Signed machine-width integer interval (`width: 32 | 64`) strictly separate from unsigned `IntVal`.
 * Invariant: `lo < 0`, `sintMin(width) <= lo <= hi <= sintMax(width)`. Non-negative ranges
 * normalize directly to unsigned `IntVal` via `sintVal()`.
 */
export type SIntVal = {
  tag: "sint";
  width: SIntWidth;
  lo: number;
  hi: number;
  align: number;
};

export type ScaledUpperLen = { readonly scale: number; readonly max: number };

export type IntVal = {
  tag: "int";
  lo: number;
  hi: number;
  minMinusLen: number | null;
  maxMinusLen: number | null;
  /**
   * Optional scaled upper bound relative to the entry length `L`:
   * proven `val <= scale * L + max` with `scale >= 2` (produced by constant-count left shifts
   * of length-bounded indices, e.g. `r9 = i << 4` where `i <= L - 1` gives `r9 <= 16*L - 16`).
   */
  scaledMaxMinusLen?: ScaledUpperLen;
  /**
   * The value's proven divisor, a power of two. One means no alignment is known. An
   * aligned value stays aligned through a constant step of the same multiple, which is
   * what lets a copy loop prove its wide loads stay inside a span: two values that are
   * both multiples of `a` and differ by less than `a` are equal.
   */
  align: number;
  /**
   * Narrowest low bit-slice width (`8 | 16 | 32 | 64`) proven non-zero: if `val[w-1:0] != 0`,
   * every wider slice `w2 >= w` is also non-zero, while any narrower slice `w2 < w` is not.
   */
  nonZeroWidth?: NonZeroWidth;
  /** Upper bound on active bit width (`0..64`): proven `0 <= val < 2^maxBitWidth`. */
  maxBitWidth?: number;
};

export type RegVal =
  | PtrVal
  | IntVal
  | SIntVal
  | { tag: "saved"; origReg: number }
  | { tag: "top"; nonZeroWidth?: NonZeroWidth; maxBitWidth?: number };

/** Compile-time exhaustiveness guard for `switch (v.tag)` over `RegVal`. */
export function assertNever(x: never): never {
  throw new Error(`unexpected RegVal variant: ${String(x)}`);
}

/**
 * What a stack byte-interval slot holds. A slot that saved a callee-saved register keeps
 * the register it belongs to (8 bytes covering `[depthHi - 7, depthHi]`), so a `pop`
 * restores that register's entry value. A `spill` slot covers the exact byte interval
 * `[depthHi - (width ?? 8) + 1, depthHi]` (where `width` defaults to 8 when omitted),
 * keeping the bounds of a spilled pointer or bounded integer across reloads. `local` is
 * scratch: allocated, with contents no proof survives.
 */
export type FrameSlot =
  | { kind: "savedReg"; origReg: number; width?: number }
  | { kind: "savedSimd"; simdReg: string; width: number }
  | { kind: "spill"; value: RegVal; width?: number; nonEscaping?: boolean }
  | { kind: "local"; width?: number };

/**
 * Dynamic frame-anchored stack alignment state (`and rsp, -A` on x86-64 or `and sp, x29, #-A`
 * on AArch64, with `A in {16, 32, 64}` anchored to `rbp`/`x29`).
 *
 * While active, `[sp + disp]` accesses are confined strictly to `[0, alignedLocalOffset)` below
 * the aligned base `rsp_aligned` (plus red zone below current `sp`), never reaching into the
 * unknown alignment slack `[rsp_aligned, entry_sp - preAlignRspOffset)` or pre-alignment slots.
 * Worst-case stack depth `preAlignRspOffset + slackBytes + alignedLocalOffset` (`slackBytes = align - 8`)
 * is charged into `frameAlloc`.
 */
export type DynamicStackAlignState = {
  align: 16 | 32 | 64;
  slackBytes: number;
  preAlignRspOffset: number;
  alignedLocalOffset: number;
  slots: Map<number, FrameSlot>;
};

export type CallerStackSlotAccess = "ro_init" | "rw_uninit" | "rw_init";

export type CallerStackSlot = {
  /** Starting byte offset above `entry_sp` (must be >= `forbiddenPrefixBytes`). */
  offset: number;
  /** Byte size of this slot (typically 8). */
  size: number;
  /** Read-only initialized argument, or read-write spill/result slot. */
  access: CallerStackSlotAccess;
  /** Initial abstract value when readable before first write (`ro_init` or `rw_init`). */
  initialValue?: RegVal;
};

export type CallerStackWindow = {
  /** Unwaivably forbidden prefix `[0, forbiddenPrefixBytes)` (8 for x86-64/Go arm64, 0 for AAPCS64). */
  forbiddenPrefixBytes: number;
  /** Total caller stack bytes above `forbiddenPrefixBytes` (`--caller-stack-bytes`). */
  windowBytes: number;
  /** Explicit typed slots inside `[forbiddenPrefixBytes, forbiddenPrefixBytes + windowBytes)`. */
  slots: readonly CallerStackSlot[];
};

export type CallerSlotRuntimeState = {
  initialized: boolean;
  value: RegVal;
  nonEscaping?: boolean;
};

export type ForeignAbiVerifyContext = {
  abiId: string;
  target: "linux-x86_64" | "linux-aarch64";
  signatureId: string | null;
  preservedRegs: readonly string[];
  entryStackResidue: EntryStackResidue;
  /** When true (Go `ABIInternal` on x86-64), `xmm15` must be zero on return and before calls. */
  requireXmm15ZeroAtRet?: boolean;
  /** Callee-saved SIMD registers (e.g. Windows x64 `xmm6`..`xmm15`) that must not be clobbered. */
  preservedSimdRegs?: readonly string[];
  /** Explicit red-zone override in bytes (e.g. `0` for Windows x64 which has no red zone). */
  redZoneBytes?: number;
  callerStack: CallerStackWindow | null;
  entryRegs?: ReadonlyMap<string, RegVal>;
  entryRegions?: readonly RegionState[];
  lenLo?: number;
  lenHi?: number;
  lenReg?: number;
};

/**
 * The frame below the entry `rsp`, addressed by depth: depth 0 is the return address
 * at the entry `rsp`, and a larger depth is further down the stack. `rspOffset` is how
 * far the current `rsp` sits below the entry `rsp`. `frameAlloc` is the high-water
 * `rspOffset` across all paths reaching this state, used SOLELY for stack-budget
 * accounting (never for live frame extent, live slot validity, or initializedness).
 * `pushes` counts the registers pushed and not yet popped.
 */
export type FrameState = {
  rspOffset: number;
  frameAlloc: number;
  pushes: number;
  /** Depths (from entry rsp) allocated by live `push` instructions, in LIFO order. */
  pushedDepths: number[];
  slots: Map<number, FrameSlot>;
  /** Proven stack residue at function entry (`"mod16_8"` for System V call/leaf_main, `"mod8_any"` for stack_align 8). */
  entryStackResidue?: EntryStackResidue;
  /** Opt-in caller-owned stack slot states above `entry_sp` (undefined for default `.hex` leaves). */
  callerSlots?: Map<number, CallerSlotRuntimeState>;
  /** Opt-in Go `ABIInternal` x86-64 `xmm15` non-zero tracking (undefined for default `.hex` leaves). */
  xmm15Dirty?: boolean;
  /** Depth below `entry_sp` anchored in `rbp`/`x29` via `mov rbp, rsp` / `mov x29, sp`. */
  fpAnchorDepth?: number;
  /** Active frame-anchored dynamic stack alignment (`and rsp, -16/-32/-64` / `and sp, x29, #-16/-32/-64`). */
  dynamicAlign?: DynamicStackAlignState;
  /** Sorted canonical names of callee-saved SIMD registers currently modified and not yet restored. */
  dirtySimdRegs?: string[];
};

/**
 * A memory region a pointer may point into, with the length bounds a contract declared
 * for it. The lengths are static: a routine cannot resize its caller's regions, so no
 * instruction changes them and a join keeps the tighter pair.
 */
export type RegionState = {
  id: string;
  lenLo: number;
  lenHi: number;
  writable: boolean;
  /** True when this region's length is the state's own length pair, not the static one. */
  related: boolean;
  /**
   * The parameters whose span expressions measure this region, in declaration order. The
   * first one is the length variable's; a second one only counts once the state proves it
   * equal to the length variable, so a pointer measured by another count is never checked
   * against a length it was not declared over.
   */
  drivers: string[];
  /** Proven base address alignment in bytes (power of two, >= 1). */
  baseAlign: number;
  /**
   * When `related` is true, the region's byte span is `spanScale * L + spanBias`
   * (defaults to `spanScale = 1, spanBias = 0`).
   */
  spanScale?: number;
  spanBias?: number;
  /**
   * True when the contract parameter bound to this region declared `no_capture: true`:
   * the routine must neither store pointers into this region into non-stack memory nor
   * return them (nor pass them to any callee parameter lacking `no_capture: true`).
   */
  noCapture?: boolean;
};

/**
 * Precision-only caps on per-state relational facts (local engineering choice; dropping
 * excess facts weakens precision without affecting soundness, while preserving a
 * deterministic fixpoint state-size bound).
 */
export const MAX_REG_BOUNDS = 32;
export const MAX_REG_DIFFS = 24;
export const MAX_REG_SUM_LEN = 24;

/** Exact unsigned integer inequality `v(lo) + offset <= v(hi)` with `offset >= 0` and `(v(hi) - v(lo)) % modDiff == 0`. */
export type RegBound = { lo: number; hi: number; offset: number; modDiff?: number };

/** Exact integer difference `v(a) == v(b) + delta` between two GPRs. */
export type RegDiff = { a: number; b: number; delta: number };

/**
 * Sum relation against `L` (length of `lengthRegion`):
 * `exact ? v(a) + v(b) == L + slack : v(a) + v(b) <= L + slack` (`|slack| <= 64`),
 * with optional `(L - (v(a) + v(b))) % modDiff == 0` when `slack == 0`.
 */
export type RegSumLen = { a: number; b: number; slack: number; exact: boolean; modDiff?: number };

/**
 * Tracks a two's-complement negative gap `v(reg) === (v(counter) + (remReg >= 0 ? v(remReg) : 0) + slack - r0 - L) mod 2^64`
 * where `0 <= r0 <= maxRem` and `v(counter) + (remReg >= 0 ? v(remReg) : 0) <= L` (after `sub reg, len; jae`).
 */
export type NegLenGap = {
  reg: number;
  counter: number;
  remReg: number;
  maxRem: number;
  slack: number;
  /** True only when `v(reg)` has been proven strictly negative (non-zero mod 2^64), e.g. via `sub r8, L; jae`. */
  strictlyNeg: boolean;
};

export type CmpOperand =
  | { kind: "reg"; reg: number; sub: string; offset?: number }
  | { kind: "imm"; val: number; signedVal: number };

export type FlagWidth = 8 | 16 | 32 | 64;

export type FlagFact =
  | { kind: "cmp"; width: FlagWidth; lhs: CmpOperand; rhs: CmpOperand }
  | { kind: "testSelf"; width: FlagWidth; sub: string; reg: number }
  | { kind: "zeroFlag"; width: FlagWidth; sub: string; reg: number }
  | { kind: "testMask"; width: FlagWidth; reg: number; mask: number };

export type FlowState = {
  regs: RegVal[];
  lenLo: number;
  lenHi: number;
  /** The region whose length `lenLo`/`lenHi` are: the one the length variable counts. */
  lengthRegion: string;
  /** Every other region a pointer may name, with its static length bounds. */
  regions: RegionState[];
  frame: FrameState;
  flags: FlagFact | null;
  /**
   * The registers the routine has written since entry, by register index. A declared span
   * measures a region at the driver's *entry* value, which no instruction changes, so a
   * region whose driver is not the length variable relates to the length pair only while
   * the driver still holds that entry value. A write of any kind clears the flag, and a
   * `pop` of the register's saved slot restores it, because the value that comes back is
   * the one the routine was handed.
   */
  written: boolean[];
  /** Bounded register-pair upper bounds `v(lo) + offset <= v(hi)`. */
  regLeq?: RegBound[];
  /** Bounded register-pair exact differences `v(a) == v(b) + delta`. */
  regDiffs?: RegDiff[];
  /** Bounded register-pair sums against `L`: `v(a) + v(b) <= L + slack` (or `==`). */
  regSumLen?: RegSumLen[];
  /** Power-of-two mask `k - 1` when register `i` holds `L & (k - 1)` (0 if unknown). */
  lenModMasks?: Map<number, number>;
  /** Exact two's-complement negative gap `reg = counter - L` (optional, single active tracker). */
  negLenGap?: NegLenGap;
  /**
   * True when the x86-64 Direction Flag (`DF`) is not proved 0 on all paths reaching this point
   * (set after `std`/`popf`/`popfq`, cleared by `cld`, joined via logical OR). Absent means
   * `DF = 0` per System V AMD64 / Microsoft x64 ABI entry invariant.
   */
  dfUnknown?: true;
  /**
   * Bitmask of GPR indices (`1 << idx`) whose current value may carry bits derived from a
   * non-escaping pointer (`LOCAL_STACK_REGION` or a `no_capture: true` contract parameter),
   * tracked independently of `RegVal` precision so reversible/opaque ALU ops cannot launder
   * a restricted address.
   */
  nonEscapingRegs?: number;
};

/** The written set at entry: no register has been written yet. */
export function noWritten(count: number): boolean[] {
  const out: boolean[] = [];
  for (let i = 0; i < count; i++) {
    out.push(false);
  }
  return out;
}

/** Records that the routine wrote `index`, which ends its entry-value provenance. */
export function markWritten(state: FlowState, index: number): void {
  if (index >= 0 && index < state.written.length) {
    state.written[index] = true;
  }
}

/** Records that `index` holds its entry value again, which a restored save slot proves. */
export function restoreEntry(state: FlowState, index: number): void {
  if (index >= 0 && index < state.written.length) {
    state.written[index] = false;
  }
}

/** The union of two paths' written sets: a register written on either path is written. */
export function joinWritten(a: readonly boolean[], b: readonly boolean[]): boolean[] {
  const out: boolean[] = [];
  const count = a.length < b.length ? a.length : b.length;
  for (let i = 0; i < count; i++) {
    out.push(a[i] === true || b[i] === true);
  }
  return out;
}

/** A frame with nothing allocated and nothing on it: the state at a routine's entry. */
export function emptyFrame(entryStackResidue: EntryStackResidue = "mod16_8"): FrameState {
  return {
    rspOffset: 0,
    frameAlloc: 0,
    pushes: 0,
    pushedDepths: [],
    slots: new Map<number, FrameSlot>(),
    entryStackResidue,
  };
}

function isBareTopVal(v: RegVal): boolean {
  return v.tag === "top" && v.nonZeroWidth === undefined && v.maxBitWidth === undefined;
}

function makeSpillSlot(value: RegVal, width: number, nonEscaping: boolean = false): FrameSlot {
  if (nonEscaping) {
    return width === 8
      ? { kind: "spill", value, nonEscaping: true }
      : { kind: "spill", value, width, nonEscaping: true };
  }
  return width === 8 ? { kind: "spill", value } : { kind: "spill", value, width };
}

/**
 * Validates that `value` is soundly representable as a spill of `width` bytes.
 * Narrower stores truncate upper bits, so pointers, saved registers, and values wider
 * than `width` bytes are never preserved across a sub-64-bit spill.
 */
export function sanitizeSpillValue(value: RegVal, width: number): RegVal | null {
  if (width === 8) {
    return isBareTopVal(value) ? null : value;
  }
  if (width === 4) {
    if (isInt(value) && value.lo >= 0 && value.hi <= 0xffffffff) {
      return value;
    }
    if (isSInt(value) && value.width === 32) {
      return value;
    }
    return null;
  }
  if (width === 2) {
    if (isInt(value) && value.lo >= 0 && value.hi <= 0xffff) {
      return value;
    }
    return null;
  }
  if (width === 1) {
    if (isInt(value) && value.lo >= 0 && value.hi <= 0xff) {
      return value;
    }
    return null;
  }
  return null;
}

function isSavedSpillSlot(slot: FrameSlot): boolean {
  return slot.kind === "spill" && slot.value.tag === "saved";
}

/** Live frame offset for `[sp + disp]` addressing: aligned local depth when dynamically aligned, else `rspOffset`. */
export function activeFrameOffset(frame: FrameState): number {
  return frame.dynamicAlign !== undefined ? frame.dynamicAlign.alignedLocalOffset : frame.rspOffset;
}

/** Worst-case live SP depth below `entry_sp`, including `slackBytes` when dynamic alignment is active. */
export function frameMaxSpDepth(frame: FrameState): number {
  if (frame.dynamicAlign !== undefined) {
    return frame.dynamicAlign.preAlignRspOffset + frame.dynamicAlign.slackBytes + frame.dynamicAlign.alignedLocalOffset;
  }
  return frame.rspOffset;
}

/** Minimum guaranteed live SP depth below `entry_sp` (assuming zero alignment slack when dynamically aligned). */
export function frameMinSpDepth(frame: FrameState): number {
  if (frame.dynamicAlign !== undefined) {
    return frame.dynamicAlign.preAlignRspOffset + frame.dynamicAlign.alignedLocalOffset;
  }
  return frame.rspOffset;
}

/** Live slot map for `[sp + disp]` spills and `savedSimd` slots. */
export function activeFrameSlots(frame: FrameState): Map<number, FrameSlot> {
  return frame.dynamicAlign !== undefined ? frame.dynamicAlign.slots : frame.slots;
}

/** True when canonical callee-saved SIMD register `simdReg` is currently dirty (not holding entry value). */
export function isSimdRegDirty(frame: FrameState, simdReg: string): boolean {
  return frame.dirtySimdRegs !== undefined && frame.dirtySimdRegs.indexOf(simdReg) >= 0;
}

/** Marks canonical callee-saved SIMD register `simdReg` dirty (modified from entry value). */
export function markSimdRegDirty(frame: FrameState, simdReg: string): void {
  if (frame.dirtySimdRegs === undefined) {
    frame.dirtySimdRegs = [simdReg];
    return;
  }
  if (frame.dirtySimdRegs.indexOf(simdReg) >= 0) return;
  frame.dirtySimdRegs.push(simdReg);
  frame.dirtySimdRegs.sort();
}

/** Clears `simdReg` from `dirtySimdRegs` once proven restored from a matching `savedSimd` slot. */
export function clearSimdRegDirty(frame: FrameState, simdReg: string): void {
  if (frame.dirtySimdRegs === undefined) return;
  const idx = frame.dirtySimdRegs.indexOf(simdReg);
  if (idx < 0) return;
  frame.dirtySimdRegs.splice(idx, 1);
  if (frame.dirtySimdRegs.length === 0) {
    frame.dirtySimdRegs = undefined;
  }
}

/**
 * Records a tracked spill covering exact byte interval `[lo, hi]` in the active frame slot map
 * (invalidating any partially or fully overlapping spills and `savedSimd` slots first). Drops
 * excess non-saved spill tracking soundly back to untyped `local` (absent) beyond
 * `MAX_TRACKED_SPILL_SLOTS`. Callee-saved `savedReg` slots are never overwritten or evicted.
 */
export function setFrameSpillInterval(
  frame: FrameState,
  lo: number,
  hi: number,
  value: RegVal,
  nonEscaping: boolean = false,
): void {
  if (lo < 1 || hi < lo) return;
  const width = hi - lo + 1;
  const slots = activeFrameSlots(frame);
  invalidateOverlappingSpillSlots(slots, lo, hi);
  if (findOverlappingSavedRegSlot(slots, lo, hi) !== null) {
    return;
  }
  const sanitized = sanitizeSpillValue(value, width);
  if (sanitized === null) {
    if (nonEscaping) {
      slots.set(hi, makeSpillSlot(topVal(), width, true));
    }
    return;
  }
  if (sanitized.tag === "saved") {
    slots.set(hi, makeSpillSlot(sanitized, width, nonEscaping));
    return;
  }
  if (nonEscaping) {
    slots.set(hi, makeSpillSlot(sanitized, width, true));
    return;
  }
  const spillCount = countTrackedSpillSlots(slots, isSavedSpillSlot);
  if (spillCount < MAX_TRACKED_SPILL_SLOTS) {
    slots.set(hi, makeSpillSlot(sanitized, width));
  }
}

/**
 * Records a callee-saved SIMD register save covering exact byte interval `[lo, hi]` in the
 * active frame slot map (`d8..d15` 8/16B on AArch64, `xmm6..xmm15` 16/32/64B on Win64).
 * Invalidates any overlapping spill or `savedSimd` slot first; never overwrites `savedReg`,
 * and is exempt from `MAX_TRACKED_SPILL_SLOTS` eviction.
 */
export function setFrameSavedSimdInterval(frame: FrameState, lo: number, hi: number, simdReg: string): void {
  if (lo < 1 || hi < lo) return;
  const width = hi - lo + 1;
  const slots = activeFrameSlots(frame);
  invalidateOverlappingSpillSlots(slots, lo, hi);
  if (findOverlappingSavedRegSlot(slots, lo, hi) !== null) {
    return;
  }
  slots.set(hi, { kind: "savedSimd", simdReg, width });
}

/**
 * Returns true iff the active frame slot map holds a `savedSimd` slot for `simdReg` matching
 * the exact byte interval `[lo, hi]`.
 */
export function readFrameSavedSimdInterval(frame: FrameState, lo: number, hi: number, simdReg: string): boolean {
  const slot = readExactSavedSimdSlot(activeFrameSlots(frame), lo, hi);
  return slot !== null && slot.kind === "savedSimd" && slot.simdReg === simdReg;
}

/**
 * Records an 8-byte callee-saved register slot at `[depthHi - 7, depthHi]`, first
 * invalidating every overlapping spill interval so saved and spill slots stay strictly disjoint.
 */
export function setFrameSavedRegSlot(frame: FrameState, depthHi: number, origReg: number): void {
  invalidateOverlappingSpillSlots(frame.slots, depthHi - 7, depthHi);
  frame.slots.set(depthHi, { kind: "savedReg", origReg });
}

/** Reads the spill value matching exact byte interval `[lo, hi]`, or null on mismatch/absence. */
export function readFrameSpillInterval(frame: FrameState, lo: number, hi: number): RegVal | null {
  const slot = readExactSpillSlot(activeFrameSlots(frame), lo, hi);
  if (slot === null || slot.kind !== "spill") return null;
  return slot.value;
}

/**
 * Records a tracked spill slot at `[depth - width + 1, depth]` in `frame.slots` up to
 * `MAX_TRACKED_SPILL_SLOTS`, dropping excess spill tracking soundly back to untyped `local`.
 */
export function setFrameSpillSlot(
  frame: FrameState,
  depth: number,
  value: RegVal,
  width: number = 8,
): void {
  setFrameSpillInterval(frame, depth - width + 1, depth, value);
}

export function copyFrame(frame: FrameState): FrameState {
  const slots = new Map<number, FrameSlot>();
  if (frame.slots.size > 0) {
    for (const [depth, slot] of frame.slots.entries()) {
      slots.set(depth, slot);
    }
  }
  let callerSlots: Map<number, CallerSlotRuntimeState> | undefined = undefined;
  if (frame.callerSlots !== undefined) {
    callerSlots = new Map<number, CallerSlotRuntimeState>();
    for (const [off, cs] of frame.callerSlots.entries()) {
      const copied: CallerSlotRuntimeState = { initialized: cs.initialized, value: cs.value };
      if (cs.nonEscaping === true) copied.nonEscaping = true;
      callerSlots.set(off, copied);
    }
  }
  const out: FrameState = {
    rspOffset: frame.rspOffset,
    frameAlloc: frame.frameAlloc,
    pushes: frame.pushes,
    pushedDepths: frame.pushedDepths.slice(),
    slots: slots,
    entryStackResidue: frame.entryStackResidue,
  };
  if (callerSlots !== undefined) out.callerSlots = callerSlots;
  if (frame.xmm15Dirty !== undefined) out.xmm15Dirty = frame.xmm15Dirty;
  if (frame.fpAnchorDepth !== undefined) out.fpAnchorDepth = frame.fpAnchorDepth;
  if (frame.dynamicAlign !== undefined) {
    const dynSlots = new Map<number, FrameSlot>();
    for (const [depth, slot] of frame.dynamicAlign.slots.entries()) {
      dynSlots.set(depth, slot);
    }
    out.dynamicAlign = {
      align: frame.dynamicAlign.align,
      slackBytes: frame.dynamicAlign.slackBytes,
      preAlignRspOffset: frame.dynamicAlign.preAlignRspOffset,
      alignedLocalOffset: frame.dynamicAlign.alignedLocalOffset,
      slots: dynSlots,
    };
  }
  if (frame.dirtySimdRegs !== undefined && frame.dirtySimdRegs.length > 0) {
    out.dirtySimdRegs = frame.dirtySimdRegs.slice();
  }
  return out;
}

/**
 * The depths an access covers, counting from the entry `rsp` (or dynamically aligned base
 * when `frame.dynamicAlign` is active) down. The access at `[rsp + disp]` starts `disp` bytes
 * above the current `rsp`, so it covers depths `offset - disp` down to
 * `offset - disp - width + 1`. A depth of zero or less reaches above the live frame.
 */
export function frameAccessRange(
  frame: FrameState,
  disp: number,
  width: number,
): { lo: number; hi: number } {
  return stackAccessRange(activeFrameOffset(frame), disp, width);
}

/** The slot a depth falls in: the shallowest eight-byte slot covering it. */
export function frameSlotDepth(depth: number): number {
  return Math.ceil(depth / 8) * 8;
}

/**
 * Drops every slot deeper than the current `rsp`. A `call` writes the return address at
 * `[rsp-8]` and hands the callee the red zone below it, so nothing a store left below
 * the stack pointer the call was made at survives the call. Similarly, releasing frame
 * bytes (`add rsp` / `pop`) clears everything below the new `rsp`.
 */
export function clobberBelowRsp(frame: FrameState): void {
  if (frame.dynamicAlign !== undefined) {
    clobberSpillSlotsBelowRsp(frame.dynamicAlign.slots, frame.dynamicAlign.alignedLocalOffset);
    return;
  }
  clobberSpillSlotsBelowRsp(frame.slots, frame.rspOffset);
}

function equalDepths(a: readonly number[], b: readonly number[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function equalStringList(a: readonly string[] | undefined, b: readonly string[] | undefined): boolean {
  const lenA = a === undefined ? 0 : a.length;
  const lenB = b === undefined ? 0 : b.length;
  if (lenA !== lenB) return false;
  for (let i = 0; i < lenA; i++) {
    if ((a as readonly string[])[i] !== (b as readonly string[])[i]) return false;
  }
  return true;
}

function equalSlotsMap(a: ReadonlyMap<number, FrameSlot>, b: ReadonlyMap<number, FrameSlot>): boolean {
  for (const [depth, x] of a.entries()) {
    const y = b.get(depth) ?? LOCAL_SLOT;
    if (x.kind !== y.kind) return false;
    if (x.kind === "savedReg" && y.kind === "savedReg" && x.origReg !== y.origReg) return false;
    if (
      x.kind === "savedSimd" &&
      y.kind === "savedSimd" &&
      (x.simdReg !== y.simdReg || x.width !== y.width)
    ) {
      return false;
    }
    if (
      x.kind === "spill" &&
      y.kind === "spill" &&
      ((x.width ?? 8) !== (y.width ?? 8) ||
        (x.nonEscaping === true) !== (y.nonEscaping === true) ||
        !equalVal(x.value, y.value))
    ) {
      return false;
    }
  }
  for (const [depth, y] of b.entries()) {
    if (a.has(depth)) continue;
    if (y.kind !== "local") return false;
  }
  return true;
}

/** Two frames agree when every slot holds the same thing at the same byte interval. */
export function equalFrame(a: FrameState, b: FrameState): boolean {
  if (
    a.rspOffset !== b.rspOffset ||
    a.frameAlloc !== b.frameAlloc ||
    a.pushes !== b.pushes ||
    !equalDepths(a.pushedDepths, b.pushedDepths) ||
    a.fpAnchorDepth !== b.fpAnchorDepth ||
    !equalStringList(a.dirtySimdRegs, b.dirtySimdRegs)
  ) {
    return false;
  }
  if (!equalSlotsMap(a.slots, b.slots)) return false;
  if (a.dynamicAlign !== undefined || b.dynamicAlign !== undefined) {
    const da = a.dynamicAlign;
    const db = b.dynamicAlign;
    if (
      da === undefined ||
      db === undefined ||
      da.align !== db.align ||
      da.slackBytes !== db.slackBytes ||
      da.preAlignRspOffset !== db.preAlignRspOffset ||
      da.alignedLocalOffset !== db.alignedLocalOffset ||
      !equalSlotsMap(da.slots, db.slots)
    ) {
      return false;
    }
  }
  if (Boolean(a.xmm15Dirty) !== Boolean(b.xmm15Dirty)) return false;
  if (a.callerSlots !== undefined || b.callerSlots !== undefined) {
    const ca = a.callerSlots;
    const cb = b.callerSlots;
    if (ca === undefined || cb === undefined || ca.size !== cb.size) return false;
    for (const [off, xa] of ca.entries()) {
      const xb = cb.get(off);
      if (xb === undefined || xa.initialized !== xb.initialized || !equalVal(xa.value, xb.value)) {
        return false;
      }
    }
  }
  return true;
}

/**
 * The length bounds of the region `id`. The region the length variable counts is the one
 * whose bounds move with a guard on that variable, so its pair is the state's own. Any
 * other region has the static pair its contract declared, and a region no declaration
 * named has none, which refuses every access through it.
 */
export function regionLength(
  state: FlowState,
  id: string,
  arch: ArchDescriptor = DEFAULT_ARCH,
): { lenLo: number; lenHi: number; related: boolean; scale: number; bias: number } | null {
  for (const region of state.regions) {
    if (region.id !== id) {
      continue;
    }
    const scale = region.spanScale ?? 1;
    const bias = region.spanBias ?? 0;
    let related = region.related;
    if (!related && region.drivers.length === 1) {
      const driver = region.drivers[0] as string;
      const idx = archGprIndex(arch, driver);
      const drvVal = idx < 0 ? null : (state.regs[idx] as RegVal);
      // The span measured the region at the driver's entry value. Relating the region to
      // the length pair needs that value: the driver still holding it, and the value being
      // the length variable itself. A copy into the driver moves the register away from
      // its entry value, so it proves nothing about the region's length.
      const held = idx >= 0 && idx < state.written.length && !state.written[idx];
      if (held && drvVal !== null && isLength(drvVal)) {
        related = true;
      }
    }
    if (!related) {
      return { lenLo: region.lenLo, lenHi: region.lenHi, related: false, scale, bias };
    }
    // The region's own pair is the tightest span any parameter declared for it, so a
    // length pair that has moved past it still cannot widen the region.
    const scaledLo = state.lenLo * scale;
    const scaledHi = state.lenHi * scale;
    const dynLo = scaledLo + bias;
    const dynHi = scaledHi + bias;
    if (
      !Number.isSafeInteger(scaledLo) ||
      !Number.isSafeInteger(scaledHi) ||
      !Number.isSafeInteger(dynLo) ||
      !Number.isSafeInteger(dynHi) ||
      dynLo > MAX_TRACKED
    ) {
      return { lenLo: region.lenLo, lenHi: region.lenHi, related: false, scale, bias };
    }
    const clampedDynHi = dynHi > MAX_TRACKED ? MAX_TRACKED : dynHi;
    const lenLo = region.lenLo > dynLo ? region.lenLo : dynLo;
    const lenHi = region.lenHi < clampedDynHi ? region.lenHi : clampedDynHi;
    return { lenLo: lenLo, lenHi: lenHi, related: true, scale, bias };
  }
  // A state without a region table is the working leaf: its only region is the input the
  // length variable measures, which is the state's own length pair.
  if (id === state.lengthRegion) {
    return { lenLo: state.lenLo, lenHi: state.lenHi, related: true, scale: 1, bias: 0 };
  }
  return null;
}

/** The declaration of a region, for the checks that read more than its length. */
export function findRegionState(state: FlowState, id: string): RegionState | null {
  for (const region of state.regions) {
    if (region.id === id) {
      return region;
    }
  }
  return null;
}

/** Whether a write is allowed through a pointer into `id`. An undeclared region allows none. */
export function regionWritable(state: FlowState, id: string): boolean {
  for (const region of state.regions) {
    if (region.id === id) {
      return region.writable;
    }
  }
  return false;
}

/** Proven base alignment (in bytes) of region `id`, or 1 when undeclared. */
export function regionBaseAlign(state: FlowState, id: string): number {
  for (const region of state.regions) {
    if (region.id === id) {
      return region.baseAlign;
    }
  }
  return 1;
}

/** Strips any per-parameter disambiguation suffix (`<region>#<reg>`) to recover the contract region name. */
export function regionLogicalId(id: string): string {
  const hash = id.indexOf("#");
  return hash < 0 ? id : id.slice(0, hash);
}

/** True when `value` is a pointer whose candidate bases include this routine's local stack frame. */
export function ptrMayReferenceLocalStack(value: RegVal): boolean {
  if (!isPtr(value)) return false;
  const bases = ptrBases(value);
  for (let i = 0; i < bases.length; i++) {
    if (bases[i] === LOCAL_STACK_REGION) return true;
  }
  return false;
}

/** True when `value` is a single-base pointer strictly into this routine's local stack frame. */
export function ptrIsLocalStackOnly(value: RegVal): boolean {
  return isPtr(value) && !ptrIsAmbiguous(value) && value.base === LOCAL_STACK_REGION;
}

/**
 * True when `value` is a non-escaping pointer: either derived from this routine's own local
 * stack frame (`LOCAL_STACK_REGION`) or from a contract parameter declared `no_capture: true`.
 */
export function ptrIsNonEscaping(state: FlowState, value: RegVal): boolean {
  if (!isPtr(value)) return false;
  const bases = ptrBases(value);
  for (let i = 0; i < bases.length; i++) {
    const b = bases[i] as string;
    if (b === LOCAL_STACK_REGION) return true;
    const reg = findRegionState(state, b);
    if (reg !== null && reg.noCapture === true) return true;
  }
  return false;
}

/**
 * True when GPR `idx` carries independent non-escaping taint OR currently holds a
 * non-escaping `PtrVal`.
 */
export function regIdxIsNonEscaping(state: FlowState, idx: number): boolean {
  if (idx < 0 || idx >= state.regs.length) return false;
  if (((state.nonEscapingRegs ?? 0) & (1 << idx)) !== 0) return true;
  return ptrIsNonEscaping(state, state.regs[idx] as RegVal);
}

/**
 * True when register `regName` is the stack pointer (`rsp`/`sp`) or carries non-escaping
 * pointer taint (either via `state.nonEscapingRegs` or `PtrVal` provenance).
 */
export function regIsNonEscaping(
  state: FlowState,
  regName: string,
  arch: ArchDescriptor = DEFAULT_ARCH,
): boolean {
  const norm = archNormalizeReg(arch, regName);
  if (norm === arch.stackReg) return true;
  if (norm === "xzr") return false;
  const idx = archGprIndex(arch, norm);
  return regIdxIsNonEscaping(state, idx);
}

/** Sets or clears the independent non-escaping taint bit for GPR index `idx`. */
export function setRegNonEscaping(state: FlowState, idx: number, tainted: boolean): void {
  if (idx < 0 || idx >= 31) return;
  const bit = 1 << idx;
  const prev = state.nonEscapingRegs ?? 0;
  const next = tainted ? (prev | bit) : (prev & ~bit);
  state.nonEscapingRegs = next === 0 ? undefined : next;
}

/** True when a frame slot holds a spilled value derived from a non-escaping pointer. */
export function slotIsNonEscaping(state: FlowState, slot: FrameSlot): boolean {
  return slot.kind === "spill" && (slot.nonEscaping === true || ptrIsNonEscaping(state, slot.value));
}

/**
 * Constructs a non-null pointer into `LOCAL_STACK_REGION` covering `[entry_sp + offLo, entry_sp + offHi]`,
 * carrying exact runtime stack alignment from `frame.entryStackResidue`.
 */
export function stackPtrVal(
  frame: FrameState,
  offLo: number,
  offHi: number,
  arch: ArchDescriptor = DEFAULT_ARCH,
): RegVal {
  const residue = frame.entryStackResidue ?? defaultEntryStackResidue(arch.callReturnPushBytes);
  const exact = offLo === offHi;
  const offAlign = exact ? pow2AlignOfConst(offLo) : 1;
  const absAlign = exact ? stackAccessAlign(residue, 0, offLo) : 1;
  return ptrWalking(offLo, offHi, null, [], LOCAL_STACK_REGION, false, undefined, undefined, offAlign, absAlign);
}

/**
 * Inclusive stack depth interval `[lo, hi]` below `entry_sp` for an access of `width` bytes
 * starting at `entry_sp + off` where `off in [offLo, offHi]`:
 * - deepest byte is at `entry_sp + offLo` (`hi = -offLo`),
 * - shallowest byte is at `entry_sp + offHi + width - 1` (`lo = -(offHi + width - 1)`).
 */
export function localStackDepthRange(offLo: number, offHi: number, width: number): StackByteInterval {
  return {
    lo: -offHi - width + 1,
    hi: -offLo,
  };
}

/**
 * Drops every spill slot below `state.frame.rspOffset` and invalidates every register and
 * surviving spill slot holding a `LOCAL_STACK_REGION` pointer that could point below the
 * current stack pointer (`offLo < -rspOffset`). Called on frame deallocation (`add rsp`,
 * `pop`, `mov rsp, rbp`, `add sp`, `mov sp, x29`) and across calls (red-zone loss).
 */
export function invalidateLocalStackAliasesBelowRsp(state: FlowState): void {
  const minLiveOff = -state.frame.rspOffset;
  clobberBelowRsp(state.frame);
  for (let i = 0; i < state.regs.length; i++) {
    const v = state.regs[i] as RegVal;
    if (ptrMayReferenceLocalStack(v) && (v as PtrVal).offLo < minLiveOff) {
      state.regs[i] = topVal();
      clearRegRelationsFor(state, i);
    }
  }
  if (state.frame.slots.size > 0) {
    const toDelete: number[] = [];
    for (const [depthHi, slot] of state.frame.slots.entries()) {
      if (slot.kind !== "spill") continue;
      if (ptrMayReferenceLocalStack(slot.value) && (slot.value as PtrVal).offLo < minLiveOff) {
        toDelete.push(depthHi);
      }
    }
    for (let i = 0; i < toDelete.length; i++) {
      state.frame.slots.delete(toDelete[i] as number);
    }
  }
}

/**
 * Invalidates every register and spill slot holding a `LOCAL_STACK_REGION` pointer whose
 * offset interval `[offLo, offHi]` overlaps depth range `[lo, hi]` (entry-relative offsets
 * `[-hi, -lo]`). Called when a new `savedReg` slot is created so no pre-existing alias can
 * point into a newly protected saved-register slot.
 */
export function invalidateLocalStackAliasesInDepthRange(state: FlowState, lo: number, hi: number): void {
  if (hi < lo) return;
  const offStart = -hi;
  const offEnd = -lo;
  for (let i = 0; i < state.regs.length; i++) {
    const v = state.regs[i] as RegVal;
    if (ptrMayReferenceLocalStack(v)) {
      const p = v as PtrVal;
      if (p.offLo <= offEnd && p.offHi >= offStart) {
        state.regs[i] = topVal();
        clearRegRelationsFor(state, i);
      }
    }
  }
  if (state.frame.slots.size > 0) {
    const toDelete: number[] = [];
    for (const [depthHi, slot] of state.frame.slots.entries()) {
      if (slot.kind !== "spill") continue;
      if (ptrMayReferenceLocalStack(slot.value)) {
        const p = slot.value as PtrVal;
        if (p.offLo <= offEnd && p.offHi >= offStart) {
          toDelete.push(depthHi);
        }
      }
    }
    for (let i = 0; i < toDelete.length; i++) {
      state.frame.slots.delete(toDelete[i] as number);
    }
  }
}

/** True for synthetic anonymous read-only regions synthesized for `region: "rodata"` call returns. */
export function isSyntheticRoRegionId(id: string): boolean {
  return id.startsWith("rodata#ret");
}

/**
 * Prunes unreferenced synthetic `rodata#ret` regions from `next.regions` and enforces
 * `MAX_SYNTHETIC_RODATA_REGIONS`, soundly demoting any pointer referencing an evicted
 * synthetic region to `top` so verifier state stays strictly bounded.
 */
export function pruneAndCapSyntheticRoRegions(next: FlowState): void {
  let hasSynthetic = false;
  for (let i = 0; i < next.regions.length; i++) {
    if (isSyntheticRoRegionId(next.regions[i]!.id)) {
      hasSynthetic = true;
      break;
    }
  }
  if (!hasSynthetic) {
    return;
  }
  const referenced = new Set<string>();
  const markPtr = (v: RegVal): void => {
    if (v.tag !== "ptr") return;
    if (v.bases !== undefined) {
      for (let i = 0; i < v.bases.length; i++) {
        const b = v.bases[i] as string;
        if (isSyntheticRoRegionId(b)) referenced.add(b);
      }
    } else if (isSyntheticRoRegionId(v.base)) {
      referenced.add(v.base);
    }
  };
  for (let i = 0; i < next.regs.length; i++) {
    markPtr(next.regs[i] as RegVal);
  }
  for (const slot of next.frame.slots.values()) {
    if (slot.kind === "spill") {
      markPtr(slot.value);
    }
  }
  if (next.frame.dynamicAlign !== undefined) {
    for (const slot of next.frame.dynamicAlign.slots.values()) {
      if (slot.kind === "spill") {
        markPtr(slot.value);
      }
    }
  }
  if (next.frame.callerSlots !== undefined) {
    for (const cs of next.frame.callerSlots.values()) {
      if (cs.initialized) {
        markPtr(cs.value);
      }
    }
  }

  const kept: RegionState[] = [];
  let syntheticKept = 0;
  let evicted: Set<string> | null = null;
  for (let i = 0; i < next.regions.length; i++) {
    const reg = next.regions[i] as RegionState;
    if (!isSyntheticRoRegionId(reg.id)) {
      kept.push(reg);
      continue;
    }
    if (!referenced.has(reg.id)) {
      continue;
    }
    if (syntheticKept < MAX_SYNTHETIC_RODATA_REGIONS) {
      kept.push(reg);
      syntheticKept += 1;
    } else {
      if (evicted === null) evicted = new Set<string>();
      evicted.add(reg.id);
    }
  }
  if (kept.length !== next.regions.length) {
    next.regions = kept;
  }
  if (evicted !== null) {
    const hasEvicted = (v: RegVal): boolean => {
      if (v.tag !== "ptr") return false;
      if (v.bases !== undefined) {
        for (let i = 0; i < v.bases.length; i++) {
          if (evicted.has(v.bases[i] as string)) return true;
        }
        return false;
      }
      return evicted.has(v.base);
    };
    for (let i = 0; i < next.regs.length; i++) {
      if (hasEvicted(next.regs[i] as RegVal)) {
        next.regs[i] = topVal();
      }
    }
    for (const [depth, slot] of next.frame.slots) {
      if (slot.kind === "spill" && hasEvicted(slot.value)) {
        next.frame.slots.delete(depth);
      }
    }
    if (next.frame.dynamicAlign !== undefined) {
      for (const [depth, slot] of next.frame.dynamicAlign.slots) {
        if (slot.kind === "spill" && hasEvicted(slot.value)) {
          next.frame.dynamicAlign.slots.delete(depth);
        }
      }
    }
  }
}

function equalDrivers(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export function copyRegions(regions: readonly RegionState[]): RegionState[] {
  const out: RegionState[] = [];
  for (const region of regions) {
    const entry: RegionState = {
      id: region.id,
      lenLo: region.lenLo,
      lenHi: region.lenHi,
      writable: region.writable,
      related: region.related,
      drivers: region.drivers.slice(),
      baseAlign: region.baseAlign,
    };
    if (region.spanScale !== undefined) entry.spanScale = region.spanScale;
    if (region.spanBias !== undefined) entry.spanBias = region.spanBias;
    out.push(entry);
  }
  return out;
}

/** Two declarations of one region agree on the tighter bounds and on write permission. */
export function joinRegions(a: readonly RegionState[], b: readonly RegionState[]): RegionState[] {
  if (a === b) return a as RegionState[];
  const out: RegionState[] = [];
  for (const left of a) {
    let seen = false;
    for (const existing of out) {
      if (existing.id === left.id) {
        seen = true;
        break;
      }
    }
    if (seen) {
      continue;
    }
    for (const right of b) {
      if (left.id !== right.id) {
        continue;
      }
      const sameScale = (left.spanScale ?? 1) === (right.spanScale ?? 1) && (left.spanBias ?? 0) === (right.spanBias ?? 0);
      const entry: RegionState = {
        id: left.id,
        lenLo: Math.max(left.lenLo, right.lenLo),
        lenHi: Math.min(left.lenHi, right.lenHi),
        writable: left.writable && right.writable,
        related: left.related && right.related && sameScale,
        drivers: left.drivers.slice(),
        baseAlign: left.baseAlign < right.baseAlign ? left.baseAlign : right.baseAlign,
      };
      if (sameScale && left.spanScale !== undefined) entry.spanScale = left.spanScale;
      if (sameScale && left.spanBias !== undefined) entry.spanBias = left.spanBias;
      if (left.noCapture === true || right.noCapture === true) entry.noCapture = true;
      out.push(entry);
      break;
    }
  }
  return out;
}

export function equalRegions(a: readonly RegionState[], b: readonly RegionState[]): boolean {
  if (a === b) return true;
  if (a.length !== b.length) return false;
  for (const left of a) {
    let found = false;
    for (const right of b) {
      if (
        left.id === right.id &&
        left.lenLo === right.lenLo &&
        left.lenHi === right.lenHi &&
        left.writable === right.writable &&
        left.related === right.related &&
        left.baseAlign === right.baseAlign &&
        (left.spanScale ?? 1) === (right.spanScale ?? 1) &&
        (left.spanBias ?? 0) === (right.spanBias ?? 0) &&
        (left.noCapture === true) === (right.noCapture === true) &&
        equalDrivers(left.drivers, right.drivers)
      ) {
        found = true;
      }
    }
    if (!found) return false;
  }
  return true;
}

export function regIndex(name: string, arch: ArchDescriptor = DEFAULT_ARCH): number {
  return archGprIndex(arch, name);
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

/** Exact unsigned bit length of a non-negative 32-bit integer (`0..32`). */
export function bitWidthOfNonNeg(n: number): number {
  if (n <= 0) return 0;
  if (n >= 0xffffffff) return 32;
  let w = 0;
  let cur = n >>> 0;
  while (cur !== 0) {
    w += 1;
    cur >>>= 1;
  }
  return w;
}

/** Proven upper bound on active bit width (`0..64`) of `v`. */
export function effectiveMaxBitWidth(v: RegVal): number {
  if (v.tag === "int") {
    const fromHi = bitWidthOfNonNeg(v.hi);
    if (v.maxBitWidth !== undefined && v.maxBitWidth < fromHi) {
      return v.maxBitWidth;
    }
    return fromHi;
  }
  if (v.tag === "top") {
    return v.maxBitWidth !== undefined && v.maxBitWidth >= 0 && v.maxBitWidth < 64 ? v.maxBitWidth : 64;
  }
  return 64;
}

export function joinMaxBitWidth(a: number, b: number): number | undefined {
  const m = a >= b ? a : b;
  return m < 64 ? m : undefined;
}

/**
 * Computes the sound result of a logical right shift (`shr` / `lsr`) by a constant shift count
 * at `opWidth` (`32 | 64`). Only an **effective nonzero** shift count (`(k & 31) > 0` for 32-bit,
 * `(k & 63) > 0` for 64-bit) reduces `maxBitWidth`. A zero or unknown shift never claims progress.
 */
export function shrConstVal(v: RegVal, rawCount: number, opWidth: 32 | 64): RegVal {
  const eff = opWidth === 32 ? rawCount & 31 : rawCount & 63;
  if (eff === 0) {
    if (v.tag === "int") return v;
    if (v.tag === "top") return topVal(v.nonZeroWidth);
    return topVal();
  }
  if (v.tag === "int") {
    const hi32 = opWidth === 32 && v.hi > 0xffffffff ? 0xffffffff : v.hi;
    const lo32 = opWidth === 32 && v.hi > 0xffffffff ? 0 : v.lo;
    const factor = Math.pow(2, eff);
    const nextLo = Math.floor(lo32 / factor);
    const nextHi = Math.floor(hi32 / factor);
    const srcBits = opWidth === 32 ? Math.min(32, effectiveMaxBitWidth(v)) : effectiveMaxBitWidth(v);
    const nextBits = srcBits > eff ? srcBits - eff : 0;
    return intVal(nextLo, nextHi, null, null, 1, undefined, nextBits < 64 ? nextBits : undefined);
  }
  if (v.tag === "top" || v.tag === "ptr" || v.tag === "saved") {
    const srcBits = opWidth === 32 ? Math.min(32, effectiveMaxBitWidth(v)) : effectiveMaxBitWidth(v);
    const nextBits = srcBits > eff ? srcBits - eff : 0;
    if (nextBits === 0) {
      return intVal(0, 0, null, null, MAX_ALIGN, undefined, 0);
    }
    if (nextBits <= 32) {
      const hi = nextBits === 32 ? 0xffffffff : Math.pow(2, nextBits) - 1;
      return intVal(0, hi, null, null, 1, undefined, nextBits);
    }
    return topVal(undefined, nextBits);
  }
  return topVal();
}

export function withScaledUpper(v: RegVal, s: ScaledUpperLen | undefined): RegVal {
  if (v.tag !== "int" || s === undefined || s.scale < 2 || !Number.isSafeInteger(s.max)) {
    return v;
  }
  return { ...v, scaledMaxMinusLen: s };
}

export function intVal(
  lo: number,
  hi: number,
  minMinusLen: number | null,
  maxMinusLen: number | null,
  align: number = 1,
  nonZeroWidth?: NonZeroWidth,
  maxBitWidth?: number,
): RegVal {
  const fromHi = bitWidthOfNonNeg(hi);
  const bw = maxBitWidth !== undefined && maxBitWidth < fromHi ? maxBitWidth : undefined;
  if (nonZeroWidth !== undefined && bw !== undefined) {
    return { tag: "int", lo, hi, minMinusLen, maxMinusLen, align, nonZeroWidth, maxBitWidth: bw };
  }
  if (nonZeroWidth !== undefined) {
    return { tag: "int", lo, hi, minMinusLen, maxMinusLen, align, nonZeroWidth };
  }
  if (bw !== undefined) {
    return { tag: "int", lo, hi, minMinusLen, maxMinusLen, align, maxBitWidth: bw };
  }
  return { tag: "int", lo, hi, minMinusLen, maxMinusLen, align };
}

export function topVal(nonZeroWidth?: NonZeroWidth, maxBitWidth?: number): RegVal {
  const bw = maxBitWidth !== undefined && maxBitWidth >= 0 && maxBitWidth < 64 ? maxBitWidth : undefined;
  if (nonZeroWidth !== undefined && bw !== undefined) {
    return { tag: "top", nonZeroWidth, maxBitWidth: bw };
  }
  if (nonZeroWidth !== undefined) {
    return { tag: "top", nonZeroWidth };
  }
  if (bw !== undefined) {
    return { tag: "top", maxBitWidth: bw };
  }
  return { tag: "top" };
}

/** Narrowest low slice width proven non-zero for `v`, or `undefined` when zero is possible. */
export function effectiveNonZeroWidth(v: RegVal): NonZeroWidth | undefined {
  switch (v.tag) {
    case "int": {
      let best: NonZeroWidth | undefined = v.nonZeroWidth;
      if (v.lo >= 1) {
        const fromRange: NonZeroWidth =
          v.hi <= 0xff ? 8 : v.hi <= 0xffff ? 16 : v.hi <= 0xffffffff ? 32 : 64;
        if (best === undefined || fromRange < best) {
          best = fromRange;
        }
      }
      return best;
    }
    case "sint":
      return v.hi < 0 ? v.width : undefined;
    case "top":
      return v.nonZeroWidth;
    case "ptr":
      return !v.nullable ? 64 : undefined;
    case "saved":
      return undefined;
    default:
      return assertNever(v);
  }
}

/** Joins two optional `nonZeroWidth` facts: keeps the wider (weaker) width only when both paths prove non-zero. */
export function joinNonZeroWidth(
  a: NonZeroWidth | undefined,
  b: NonZeroWidth | undefined,
): NonZeroWidth | undefined {
  if (a === undefined || b === undefined) return undefined;
  return a >= b ? a : b;
}

/** Refines `v` with a proven non-zero slice of width `width` (`min(old, width)`). */
export function withNonZeroWidth(v: RegVal, width: NonZeroWidth): RegVal {
  switch (v.tag) {
    case "int": {
      const nextNz: NonZeroWidth =
        v.nonZeroWidth !== undefined && v.nonZeroWidth < width ? v.nonZeroWidth : width;
      return intVal(v.lo, v.hi, v.minMinusLen, v.maxMinusLen, v.align, nextNz, v.maxBitWidth);
    }
    case "top": {
      const nextNz: NonZeroWidth =
        v.nonZeroWidth !== undefined && v.nonZeroWidth < width ? v.nonZeroWidth : width;
      return topVal(nextNz, v.maxBitWidth);
    }
    case "sint":
    case "ptr":
    case "saved":
      return v;
    default:
      return assertNever(v);
  }
}

/** Constructs a signed interval (`lo < 0`), normalizing non-negative intervals to unsigned `IntVal`. */
export function sintVal(
  width: SIntWidth,
  lo: number,
  hi: number,
  align?: number,
): RegVal {
  if (lo > hi || lo < sintMin(width) || hi > sintMax(width)) {
    return topVal();
  }
  const resolvedAlign = align ?? (lo === hi ? pow2AlignOfConst(Math.abs(lo)) : 1);
  if (lo >= 0) {
    return intVal(lo, hi, null, null, resolvedAlign);
  }
  return { tag: "sint", width, lo, hi, align: resolvedAlign };
}

/** Shifts a signed interval by a constant delta without signed wrap or overflow. */
export function shiftSIntVal(value: SIntVal, delta: number): RegVal {
  const lo = value.lo + delta;
  const hi = value.hi + delta;
  if (lo < sintMin(value.width) || hi > sintMax(value.width)) {
    return topVal();
  }
  return sintVal(value.width, lo, hi, gcdAlign(value.align, delta));
}

/**
 * Adds or subtracts mixed signed/unsigned intervals or `ptr + sint(64)`.
 * - `ptr + sint(64)` is allowed iff `!ptr.nullable && ptr.offLo + s.lo >= 0 && ptr.offHi + s.hi <= MAX_TRACKED`.
 * - `ptr + sint(32)` with `lo < 0` always fails closed to `top`.
 * - Mixed `sint(w) ± int` yields `sint(w)` iff `int.hi <= sintMax(w)` and result stays within `[sintMin(w), sintMax(w)]`.
 */
export function addSignedVals(
  a: RegVal,
  b: RegVal,
  subtract: boolean,
  width: SIntWidth,
): RegVal {
  // Pointer + signed offset: ONLY 64-bit operation with 64-bit signed offset and proven non-negative result.
  if (a.tag === "ptr" && b.tag === "sint") {
    if (width !== 64 || a.nullable || b.width !== 64) {
      return topVal();
    }
    const offLo = subtract ? a.offLo - b.hi : a.offLo + b.lo;
    const offHi = subtract ? a.offHi - b.lo : a.offHi + b.hi;
    const minOff = ptrMayReferenceLocalStack(a) ? -MAX_TRACKED : 0;
    if (!Number.isSafeInteger(offLo) || !Number.isSafeInteger(offHi) || offLo < minOff || offHi > MAX_TRACKED) {
      return topVal();
    }
    const maxRel =
      a.maxOffMinusLen === null
        ? null
        : subtract
          ? a.maxOffMinusLen - b.lo
          : a.maxOffMinusLen + b.hi;
    return ptrVal(
      offLo,
      offHi,
      maxRel,
      a.base,
      false,
      a.bases,
      a.align,
      gcdAlign(ptrOffAlign(a), b.align),
      gcdAlign(ptrAbsAlign(a), b.align),
    );
  }
  if (!subtract && a.tag === "sint" && b.tag === "ptr") {
    return addSignedVals(b, a, false, width);
  }

  let aLo: number;
  let aHi: number;
  let aAlign: number;
  let bLo: number;
  let bHi: number;
  let bAlign: number;
  const sMax = sintMax(width);
  const sMin = sintMin(width);

  switch (a.tag) {
    case "sint":
      if (a.width !== width) return topVal();
      aLo = a.lo;
      aHi = a.hi;
      aAlign = a.align;
      break;
    case "int":
      if (a.hi > sMax) return topVal();
      aLo = a.lo;
      aHi = a.hi;
      aAlign = a.align;
      break;
    case "ptr":
    case "saved":
    case "top":
      return topVal();
    default:
      return assertNever(a);
  }

  switch (b.tag) {
    case "sint":
      if (b.width !== width) return topVal();
      bLo = b.lo;
      bHi = b.hi;
      bAlign = b.align;
      break;
    case "int":
      if (b.hi > sMax) return topVal();
      bLo = b.lo;
      bHi = b.hi;
      bAlign = b.align;
      break;
    case "ptr":
    case "saved":
    case "top":
      return topVal();
    default:
      return assertNever(b);
  }

  const lo = subtract ? aLo - bHi : aLo + bLo;
  const hi = subtract ? aHi - bLo : aHi + bHi;
  if (lo < sMin || hi > sMax) {
    return topVal();
  }
  return sintVal(width, lo, hi, gcdAlign(aAlign, bAlign));
}

/** Negates a signed or small non-negative integer at width `32 | 64`, failing closed on `INT_MIN`. */
export function negSignedVal(v: RegVal, width: SIntWidth): RegVal {
  const sMin = sintMin(width);
  const sMax = sintMax(width);
  switch (v.tag) {
    case "sint":
      if (v.width !== width || v.lo <= sMin) return topVal();
      return sintVal(width, -v.hi, -v.lo, v.align);
    case "int":
      if (v.lo === 0 && v.hi === 0) return intVal(0, 0, null, null, MAX_ALIGN);
      if (v.hi <= sMax && -v.hi >= sMin) return sintVal(width, -v.hi, -v.lo, v.align);
      return topVal();
    case "ptr":
    case "saved":
    case "top":
      return topVal();
    default:
      return assertNever(v);
  }
}

/** Sign-extends a 32-bit value (`movsxd` / `sxtw`) into a 64-bit value. */
export function sext32To64Val(v: RegVal): RegVal {
  switch (v.tag) {
    case "sint":
      return v.width === 32 ? sintVal(64, v.lo, v.hi, v.align) : topVal();
    case "int":
      return v.hi <= SINT32_MAX ? intVal(v.lo, v.hi, v.minMinusLen, v.maxMinusLen, v.align, v.nonZeroWidth) : topVal();
    case "ptr":
    case "saved":
    case "top":
      return topVal();
    default:
      return assertNever(v);
  }
}

/** Proven offset alignment (`ptr - base`) in `[1, MAX_ALIGN]`. */
export function ptrOffAlign(p: PtrVal): number {
  if (p.offAlign !== undefined) return p.offAlign;
  return p.offLo === p.offHi ? pow2AlignOfConst(p.offLo) : 1;
}

/** Proven absolute runtime address alignment of `ptr` in `[1, MAX_ALIGN]`. */
export function ptrAbsAlign(p: PtrVal): number {
  return p.absAlign ?? 1;
}

function joinPtrAlign(a: number | undefined, b: number | undefined): number | undefined {
  if (a === undefined) return b;
  if (b === undefined) return a;
  return a < b ? a : b;
}

export function ptrVal(
  offLo: number,
  offHi: number,
  maxOffMinusLen: number | null,
  base: string = "buf",
  nullable: boolean = false,
  bases?: readonly string[],
  align?: number,
  offAlign?: number,
  absAlign?: number,
): RegVal {
  const norm = canonicalBases(base, bases);
  const resolvedOffAlign = offAlign ?? (offLo === offHi ? pow2AlignOfConst(offLo) : 1);
  const resolvedAbsAlign = absAlign ?? 1;
  const out: PtrVal =
    norm.bases !== undefined
      ? {
          tag: "ptr",
          base: norm.base,
          bases: norm.bases,
          offLo,
          offHi,
          maxOffMinusLen,
          walks: [],
          nullable,
          offAlign: resolvedOffAlign,
          absAlign: resolvedAbsAlign,
        }
      : {
          tag: "ptr",
          base: norm.base,
          offLo,
          offHi,
          maxOffMinusLen,
          walks: [],
          nullable,
          offAlign: resolvedOffAlign,
          absAlign: resolvedAbsAlign,
        };
  if (align !== undefined) {
    out.align = align;
  }
  return out;
}

/** A pointer that also carries its joint relation with the counters it moves against. */
export function ptrWalking(
  offLo: number,
  offHi: number,
  maxOffMinusLen: number | null,
  walks: readonly Walk[],
  base: string = "buf",
  nullable: boolean = false,
  bases?: readonly string[],
  align?: number,
  offAlign?: number,
  absAlign?: number,
): RegVal {
  const norm = canonicalBases(base, bases);
  const resolvedOffAlign = offAlign ?? (offLo === offHi ? pow2AlignOfConst(offLo) : 1);
  const resolvedAbsAlign = absAlign ?? 1;
  const out: PtrVal =
    norm.bases !== undefined
      ? {
          tag: "ptr",
          base: norm.base,
          bases: norm.bases,
          offLo,
          offHi,
          maxOffMinusLen,
          walks: copyWalks(walks),
          nullable,
          offAlign: resolvedOffAlign,
          absAlign: resolvedAbsAlign,
        }
      : {
          tag: "ptr",
          base: norm.base,
          offLo,
          offHi,
          maxOffMinusLen,
          walks: copyWalks(walks),
          nullable,
          offAlign: resolvedOffAlign,
          absAlign: resolvedAbsAlign,
        };
  if (align !== undefined) {
    out.align = align;
  }
  return out;
}

export function copyWalks(walks: readonly Walk[]): Walk[] {
  const out: Walk[] = [];
  for (const walk of walks) {
    out.push({ reg: walk.reg, reg2: walk.reg2, coeff: walk.coeff, lenScale: walk.lenScale, sum: walk.sum });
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
    out.push({ reg: walk.reg, reg2: walk.reg2, coeff: walk.coeff, lenScale: walk.lenScale, sum });
  }
  return out;
}

/**
 * Evaluates a pointer's affine walk `off + coeff * v(reg) == lenScale * L + sum` against
 * `counter` and `[lenLo, lenHi]`. Returns `{ lo, hi }` only when every intermediate product
 * and sum is an exact safe JavaScript integer; returns null on any overflow.
 */
export function evalWalkInterval(
  walk: Walk,
  counter: IntVal,
  lenLo: number,
  lenHi: number,
  counter2?: IntVal | null,
): { lo: number; hi: number } | null {
  if (walk.reg2 >= 0) {
    if (walk.coeff !== 1 || walk.lenScale !== 1 || counter2 === undefined || counter2 === null) {
      return null;
    }
    const baseLo = lenLo + walk.sum;
    const baseHi = lenHi + walk.sum;
    const lo = baseLo - counter.hi - counter2.hi;
    const hi = baseHi - counter.lo - counter2.lo;
    if (!Number.isSafeInteger(baseLo) || !Number.isSafeInteger(baseHi) || !Number.isSafeInteger(lo) || !Number.isSafeInteger(hi)) {
      return null;
    }
    return { lo, hi };
  }
  if (
    walk.coeff === 0 ||
    Math.abs(walk.coeff) > MAX_WALK_COEFF ||
    walk.lenScale < 0 ||
    walk.lenScale > MAX_WALK_COEFF
  ) {
    return null;
  }
  const lsLo = walk.lenScale * lenLo;
  const lsHi = walk.lenScale * lenHi;
  if (!Number.isSafeInteger(lsLo) || !Number.isSafeInteger(lsHi)) {
    return null;
  }
  const baseLo = lsLo + walk.sum;
  const baseHi = lsHi + walk.sum;
  if (!Number.isSafeInteger(baseLo) || !Number.isSafeInteger(baseHi)) {
    return null;
  }
  let lo: number;
  let hi: number;
  if (walk.coeff > 0) {
    const pHi = walk.coeff * counter.hi;
    const pLo = walk.coeff * counter.lo;
    if (!Number.isSafeInteger(pHi) || !Number.isSafeInteger(pLo)) {
      return null;
    }
    lo = baseLo - pHi;
    hi = baseHi - pLo;
  } else {
    const m = -walk.coeff;
    const pLo = m * counter.lo;
    const pHi = m * counter.hi;
    if (!Number.isSafeInteger(pLo) || !Number.isSafeInteger(pHi)) {
      return null;
    }
    lo = baseLo + pLo;
    hi = baseHi + pHi;
  }
  if (!Number.isSafeInteger(lo) || !Number.isSafeInteger(hi)) {
    return null;
  }
  return { lo, hi };
}

/** Adds a relation the state proves now, unless that (counter, coeff, lenScale) is already related. */
export function addWalk(
  walks: readonly Walk[],
  reg: number,
  sum: number,
  coeff: number = 1,
  lenScale: number = 1,
  reg2: number = -1,
): Walk[] {
  if (
    coeff === 0 ||
    Math.abs(coeff) > MAX_WALK_COEFF ||
    lenScale < 0 ||
    lenScale > MAX_WALK_COEFF ||
    !Number.isSafeInteger(sum)
  ) {
    return copyWalks(walks);
  }
  if (reg2 >= 0 && (reg2 === reg || coeff !== 1 || lenScale !== 1)) {
    return copyWalks(walks);
  }
  for (const walk of walks) {
    if (walk.reg === reg && walk.reg2 === reg2 && walk.coeff === coeff && walk.lenScale === lenScale) {
      return copyWalks(walks);
    }
  }
  if (walks.length >= MAX_WALKS || sum < -WALK_CAP || sum > WALK_CAP) {
    return copyWalks(walks);
  }
  const out = copyWalks(walks);
  out.push({ reg, reg2, coeff, lenScale, sum });
  return out;
}

/** The relations two paths share exactly; anything a join cannot keep is dropped. */
export function commonWalks(a: readonly Walk[], b: readonly Walk[]): Walk[] {
  const out: Walk[] = [];
  for (const left of a) {
    for (const right of b) {
      if (
        left.reg === right.reg &&
        left.reg2 === right.reg2 &&
        left.coeff === right.coeff &&
        left.lenScale === right.lenScale &&
        left.sum === right.sum
      ) {
        out.push({ reg: left.reg, reg2: left.reg2, coeff: left.coeff, lenScale: left.lenScale, sum: left.sum });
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
      if (
        left.reg === right.reg &&
        left.reg2 === right.reg2 &&
        left.coeff === right.coeff &&
        left.lenScale === right.lenScale &&
        left.sum === right.sum
      ) {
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

export function isSInt(value: RegVal): value is SIntVal {
  return value.tag === "sint";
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
  if (a.kind === "reg" && b.kind === "reg") {
    return a.reg === b.reg && a.sub === b.sub && (a.offset ?? 0) === (b.offset ?? 0);
  }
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
  if (a.kind === "testMask" && b.kind === "testMask") return a.reg === b.reg && a.mask === b.mask;
  return false;
}

/** True when a flag fact names `reg` (an integer GPR index 0..15) as one of its operands. */
export function flagsMention(flags: FlagFact | null, reg: number): boolean {
  if (flags === null || reg < 0) return false;
  if (flags.kind === "cmp") {
    return (flags.lhs.kind === "reg" && flags.lhs.reg === reg) || (flags.rhs.kind === "reg" && flags.rhs.reg === reg);
  }
  return flags.reg === reg;
}

/**
 * Tightens every interval against the state's own length bounds in place on a caller-owned
 * private `FlowState` copy, and records the length-relative bounds a value carries.
 *
 * Note: `normalizeState` is NOT idempotent (e.g., clamping `lo`/`hi` to a constant or rounding
 * by `align` in pass 1 can unlock a tighter `pow2AlignOfConst` or `maxMinusLen` in pass 2).
 * Only callers that own a fresh private copy (such as `applyInsn`'s `next`) may call this
 * directly; shared edges such as `deliver()` must keep calling `normalizeState`.
 */
export function normalizeStateInPlace(next: FlowState): FlowState {
  if (next.lenLo > next.lenHi) {
    return next;
  }
  for (let i = 0; i < next.regs.length; i++) {
    const value = next.regs[i] as RegVal;
    if (value.tag !== "int") {
      continue;
    }
    let lo = value.lo;
    let hi = value.hi;
    let minMinusLen = value.minMinusLen;
    let maxMinusLen = value.maxMinusLen;
    // A value the state pins down is a multiple of every power of two that divides it,
    // which is how a counter that starts at zero and steps by eight stays aligned.
    let align = value.align;
    if (align === 1 && lo === hi) {
      align = pow2AlignOfConst(lo);
    }
    // A value provably below the length lower bound is at most L - 1. A relation already
    // recorded is kept when it is the stronger of the two, so a state that learns a
    // tighter length bound also sharpens what its registers are known to be relative to
    // it.
    if (hi <= next.lenLo) {
      const rel = hi - next.lenLo;
      if (maxMinusLen === null || rel < maxMinusLen) {
        maxMinusLen = rel;
      }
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
    if (align > 1) {
      const step = align;
      lo = Math.ceil(lo / step) * step;
      hi = Math.floor(hi / step) * step;
      if (lo > hi) {
        next.regs[i] = topVal();
        continue;
      }
    }
    next.regs[i] = withScaledUpper(
      intVal(lo, hi, minMinusLen, maxMinusLen, align, value.nonZeroWidth),
      value.scaledMaxMinusLen,
    );
  }
  // Tighten every pointer's offset interval from its proven affine walks. When a loop
  // exits and its counter reaches an exact constant (such as 0), this snaps the pointer
  // offset back to its exact post-loop value so subsequent accesses or sequential loops
  // inherit the exact offset instead of the widened loop range.
  for (let i = 0; i < next.regs.length; i++) {
    const value = next.regs[i] as RegVal;
    if (value.tag !== "ptr" || value.walks.length === 0) {
      continue;
    }
    let offLo = value.offLo;
    let offHi = value.offHi;
    let walks = value.walks;
    for (const walk of value.walks) {
      if (walk.reg < 0 || walk.reg >= next.regs.length) {
        continue;
      }
      const counter = next.regs[walk.reg] as RegVal;
      if (counter.tag !== "int") {
        continue;
      }
      let counter2: IntVal | null = null;
      if (walk.reg2 >= 0) {
        if (walk.reg2 >= next.regs.length) continue;
        const c2 = next.regs[walk.reg2] as RegVal;
        if (c2.tag !== "int") continue;
        counter2 = c2;
        // When either summand reaches exact 0, collapse `off + 0 + v(other) == L + sum` to a 1-reg walk!
        if (counter.lo === 0 && counter.hi === 0) {
          walks = addWalk(walks, walk.reg2, walk.sum, 1, 1);
        } else if (c2.lo === 0 && c2.hi === 0) {
          walks = addWalk(walks, walk.reg, walk.sum, 1, 1);
        }
      }
      const interval = evalWalkInterval(walk, counter, next.lenLo, next.lenHi, counter2);
      if (interval === null) {
        continue;
      }
      if (interval.lo > offLo && interval.lo <= offHi) {
        offLo = interval.lo;
      }
      if (interval.hi < offHi && interval.hi >= offLo) {
        offHi = interval.hi;
      }
    }
    if (offLo !== value.offLo || offHi !== value.offHi || !equalWalks(walks, value.walks)) {
      next.regs[i] = ptrWalking(
        offLo,
        offHi,
        value.maxOffMinusLen,
        walks,
        value.base,
        value.nullable,
        value.bases,
        value.align,
        ptrOffAlign(value),
        ptrAbsAlign(value),
      );
    }
  }
  // When `reg` holds `L & mask` (mask = 2^k - 1) and `lenHi <= mask`, `L & mask == L`.
  if (next.lenModMasks !== undefined && next.lenModMasks.size > 0) {
    next.lenModMasks.forEach((mask, reg) => {
      if (next.lenHi <= mask) {
        const cur = next.regs[reg];
        if (cur !== undefined && isInt(cur)) {
          const newLo = next.lenLo > cur.lo ? next.lenLo : cur.lo;
          const newHi = next.lenHi < cur.hi ? next.lenHi : cur.hi;
          if (newLo <= newHi) {
            next.regs[reg] = intVal(newLo, newHi, 0, 0, cur.align, cur.nonZeroWidth);
            for (let z = 0; z < next.regs.length; z++) {
              if (z === reg) continue;
              const zv = next.regs[z];
              if (zv !== undefined && isInt(zv) && zv.lo === 0 && zv.hi === 0) {
                addRegSumLen(next, z, reg, 0, true);
              } else if (zv !== undefined && zv.tag === "ptr" && !zv.nullable && zv.offLo === zv.offHi) {
                const updatedWalks = addWalk(zv.walks, reg, zv.offLo, 1, 1);
                if (!equalWalks(updatedWalks, zv.walks)) {
                  next.regs[z] = ptrWalking(
                    zv.offLo,
                    zv.offHi,
                    zv.maxOffMinusLen,
                    updatedWalks,
                    zv.base,
                    zv.nullable,
                    zv.bases,
                    zv.align,
                    ptrOffAlign(zv),
                    ptrAbsAlign(zv),
                  );
                }
              }
            }
          }
        }
      }
    });
  }
  // Propagate relational bounds `v(lo) + offset <= v(hi)` and `v(a) + v(b) <= L + slack`
  // into integer intervals so bounded loop counters stay tight after joins and widenings.
  if (next.regLeq !== undefined && next.regLeq.length > 0) {
    for (let k = 0; k < next.regLeq.length; k++) {
      const rb = next.regLeq[k]!;
      const loVal = next.regs[rb.lo];
      const hiVal = next.regs[rb.hi];
      if (hiVal !== undefined && isInt(hiVal)) {
        const capHi = hiVal.hi - rb.offset;
        if (capHi >= 0) {
          if (loVal !== undefined && isInt(loVal)) {
            const newHi = capHi < loVal.hi ? capHi : loVal.hi;
            const newRel =
              hiVal.maxMinusLen !== null
                ? tightenUpperRel(loVal.maxMinusLen, hiVal.maxMinusLen - rb.offset)
                : loVal.maxMinusLen;
            if (newHi >= loVal.lo && (newHi !== loVal.hi || newRel !== loVal.maxMinusLen)) {
              next.regs[rb.lo] = intVal(loVal.lo, newHi, loVal.minMinusLen, newRel, loVal.align, loVal.nonZeroWidth);
            }
          }
        }
      }
      const loVal2 = next.regs[rb.lo];
      if (loVal2 !== undefined && isInt(loVal2) && hiVal !== undefined && isInt(hiVal)) {
        const capLo = loVal2.lo + rb.offset;
        if (capLo <= hiVal.hi && capLo > hiVal.lo) {
          const newMinRel =
            loVal2.minMinusLen !== null
              ? tightenLowerRel(hiVal.minMinusLen, loVal2.minMinusLen + rb.offset)
              : hiVal.minMinusLen;
          next.regs[rb.hi] = intVal(capLo, hiVal.hi, newMinRel, hiVal.maxMinusLen, hiVal.align, hiVal.nonZeroWidth);
        }
      }
    }
  }
  if (next.regSumLen !== undefined && next.regSumLen.length > 0) {
    for (let k = 0; k < next.regSumLen.length; k++) {
      const rs = next.regSumLen[k]!;
      const va = next.regs[rs.a];
      const vb = next.regs[rs.b];
      if (va !== undefined && isInt(va) && vb !== undefined && isInt(vb)) {
        // When `rs.slack === 0` and one term is 0, record `regLeq(other, lenReg, 0, rs.modDiff)`.
        if (rs.slack === 0 && (rs.modDiff ?? 1) > 1) {
          if (vb.lo === 0 && vb.hi === 0) {
            for (let li = 0; li < next.regs.length; li++) {
              if (li !== rs.a && isLength(next.regs[li]!)) {
                addRegBound(next, rs.a, li, 0, rs.modDiff);
              }
            }
          }
          if (va.lo === 0 && va.hi === 0) {
            for (let li = 0; li < next.regs.length; li++) {
              if (li !== rs.b && isLength(next.regs[li]!)) {
                addRegBound(next, rs.b, li, 0, rs.modDiff);
              }
            }
          }
        }
        // v(a) <= L + slack - v(b) <= L + slack - vb.lo
        const aMaxRel = rs.slack - vb.lo;
        const aHiCap = next.lenHi + aMaxRel;
        if (aHiCap >= va.lo) {
          const newHi = aHiCap < va.hi ? aHiCap : va.hi;
          const newRel = tightenUpperRel(va.maxMinusLen, aMaxRel);
          if (newHi !== va.hi || newRel !== va.maxMinusLen) {
            next.regs[rs.a] = intVal(va.lo, newHi, va.minMinusLen, newRel, va.align, va.nonZeroWidth);
          }
        }
        const va2 = next.regs[rs.a] as IntVal;
        const bMaxRel = rs.slack - va2.lo;
        const bHiCap = next.lenHi + bMaxRel;
        if (bHiCap >= vb.lo) {
          const newHi = bHiCap < vb.hi ? bHiCap : vb.hi;
          const newRel = tightenUpperRel(vb.maxMinusLen, bMaxRel);
          if (newHi !== vb.hi || newRel !== vb.maxMinusLen) {
            next.regs[rs.b] = intVal(vb.lo, newHi, vb.minMinusLen, newRel, vb.align, vb.nonZeroWidth);
          }
        }
      }
    }
  }
  pruneAndCapSyntheticRoRegions(next);
  return next;
}

/**
 * Tightens every interval against the state's own length bounds, and records the
 * length-relative bounds a value carries. A value provably no larger than lenLo - 1
 * is recorded as at most L - 1, which is what lets a scan stay inside the input.
 */
export function normalizeState(state: FlowState): FlowState {
  return normalizeStateInPlace(copyState(state));
}

export function copyRegBounds(list: readonly RegBound[] | undefined): RegBound[] | undefined {
  if (list === undefined || list.length === 0) return undefined;
  const out: RegBound[] = new Array<RegBound>(list.length);
  for (let i = 0; i < list.length; i++) {
    const r = list[i]!;
    out[i] = r.modDiff !== undefined && r.modDiff > 1
      ? { lo: r.lo, hi: r.hi, offset: r.offset, modDiff: r.modDiff }
      : { lo: r.lo, hi: r.hi, offset: r.offset };
  }
  return out;
}

export function copyRegDiffs(list: readonly RegDiff[] | undefined): RegDiff[] | undefined {
  if (list === undefined || list.length === 0) return undefined;
  const out: RegDiff[] = new Array<RegDiff>(list.length);
  for (let i = 0; i < list.length; i++) {
    const r = list[i]!;
    out[i] = { a: r.a, b: r.b, delta: r.delta };
  }
  return out;
}

export function copyRegSumLen(list: readonly RegSumLen[] | undefined): RegSumLen[] | undefined {
  if (list === undefined || list.length === 0) return undefined;
  const out: RegSumLen[] = new Array<RegSumLen>(list.length);
  for (let i = 0; i < list.length; i++) {
    const r = list[i]!;
    out[i] = r.modDiff !== undefined && r.modDiff > 1
      ? { a: r.a, b: r.b, slack: r.slack, exact: r.exact, modDiff: r.modDiff }
      : { a: r.a, b: r.b, slack: r.slack, exact: r.exact };
  }
  return out;
}

export function copyNegLenGap(g: NegLenGap | undefined): NegLenGap | undefined {
  if (g === undefined) return undefined;
  return { reg: g.reg, counter: g.counter, remReg: g.remReg, maxRem: g.maxRem, slack: g.slack, strictlyNeg: g.strictlyNeg };
}

export function copyLenModMasks(m: ReadonlyMap<number, number> | undefined): Map<number, number> | undefined {
  if (m === undefined || m.size === 0) return undefined;
  const out = new Map<number, number>();
  m.forEach((v, k) => out.set(k, v));
  return out;
}

export function addRegBound(state: FlowState, lo: number, hi: number, offset: number, modDiff?: number): void {
  if (lo < 0 || hi < 0 || lo === hi || offset < 0 || offset > MAX_TRACKED) return;
  const md = modDiff !== undefined && modDiff > 1 ? modDiff : 1;
  let list = state.regLeq;
  if (list === undefined) {
    list = [];
    state.regLeq = list;
  }
  for (let i = 0; i < list.length; i++) {
    const e = list[i]!;
    if (e.lo === lo && e.hi === hi) {
      if (offset > e.offset) e.offset = offset;
      if (md > (e.modDiff ?? 1)) e.modDiff = md;
      return;
    }
  }
  if (list.length < MAX_REG_BOUNDS) {
    list.push(md > 1 ? { lo, hi, offset, modDiff: md } : { lo, hi, offset });
  }
}

export function findRegBoundEntry(state: FlowState, lo: number, hi: number): RegBound | null {
  const list = state.regLeq;
  if (list === undefined) return null;
  for (let i = 0; i < list.length; i++) {
    const e = list[i]!;
    if (e.lo === lo && e.hi === hi) return e;
  }
  return null;
}

export function findRegBound(state: FlowState, lo: number, hi: number): number | null {
  const e = findRegBoundEntry(state, lo, hi);
  return e !== null ? e.offset : null;
}

export function addRegDiff(state: FlowState, a: number, b: number, delta: number): void {
  if (a < 0 || b < 0 || a === b || !Number.isSafeInteger(delta) || Math.abs(delta) > 65536) return;
  // Canonical order: a < b
  const ca = a < b ? a : b;
  const cb = a < b ? b : a;
  const cd = a < b ? delta : -delta;
  let list = state.regDiffs;
  if (list === undefined) {
    list = [];
    state.regDiffs = list;
  }
  for (let i = 0; i < list.length; i++) {
    const e = list[i]!;
    if (e.a === ca && e.b === cb) {
      e.delta = cd;
      return;
    }
  }
  if (list.length < MAX_REG_DIFFS) {
    list.push({ a: ca, b: cb, delta: cd });
  }
}

export function findRegDiff(state: FlowState, a: number, b: number): number | null {
  if (a === b) return 0;
  const list = state.regDiffs;
  if (list === undefined) return null;
  const ca = a < b ? a : b;
  const cb = a < b ? b : a;
  for (let i = 0; i < list.length; i++) {
    const e = list[i]!;
    if (e.a === ca && e.b === cb) {
      return a < b ? e.delta : -e.delta;
    }
  }
  return null;
}

export function addRegSumLen(
  state: FlowState,
  a: number,
  b: number,
  slack: number,
  exact: boolean,
  modDiff?: number,
): void {
  if (a < 0 || b < 0 || a === b || !Number.isSafeInteger(slack) || Math.abs(slack) > 64) return;
  const md = modDiff !== undefined && modDiff > 1 ? modDiff : 1;
  const ca = a < b ? a : b;
  const cb = a < b ? b : a;
  let list = state.regSumLen;
  if (list === undefined) {
    list = [];
    state.regSumLen = list;
  }
  for (let i = 0; i < list.length; i++) {
    const e = list[i]!;
    if (e.a === ca && e.b === cb) {
      if (slack < e.slack) {
        e.slack = slack;
        e.exact = exact;
        if (md > 1) e.modDiff = md;
        else delete e.modDiff;
      } else if (slack === e.slack) {
        e.exact = e.exact || exact;
        if (md > (e.modDiff ?? 1)) e.modDiff = md;
      }
      return;
    }
  }
  if (list.length < MAX_REG_SUM_LEN) {
    list.push(md > 1 ? { a: ca, b: cb, slack, exact, modDiff: md } : { a: ca, b: cb, slack, exact });
  }
}

export function clearRegRelationsFor(state: FlowState, reg: number): void {
  if (state.regLeq !== undefined) {
    const kept: RegBound[] = [];
    for (let i = 0; i < state.regLeq.length; i++) {
      const e = state.regLeq[i]!;
      if (e.lo !== reg && e.hi !== reg) kept.push(e);
    }
    state.regLeq = kept.length > 0 ? kept : undefined;
  }
  if (state.regDiffs !== undefined) {
    const kept: RegDiff[] = [];
    for (let i = 0; i < state.regDiffs.length; i++) {
      const e = state.regDiffs[i]!;
      if (e.a !== reg && e.b !== reg) kept.push(e);
    }
    state.regDiffs = kept.length > 0 ? kept : undefined;
  }
  if (state.regSumLen !== undefined) {
    const kept: RegSumLen[] = [];
    for (let i = 0; i < state.regSumLen.length; i++) {
      const e = state.regSumLen[i]!;
      if (e.a !== reg && e.b !== reg) kept.push(e);
    }
    state.regSumLen = kept.length > 0 ? kept : undefined;
  }
  if (state.lenModMasks !== undefined) {
    state.lenModMasks.delete(reg);
    if (state.lenModMasks.size === 0) state.lenModMasks = undefined;
  }
  if (state.negLenGap !== undefined) {
    const g = state.negLenGap;
    if (g.reg === reg || g.counter === reg || g.remReg === reg) {
      state.negLenGap = undefined;
    }
  }
}

function joinRegBounds(a: readonly RegBound[] | undefined, b: readonly RegBound[] | undefined): RegBound[] | undefined {
  if (a === undefined || b === undefined || a.length === 0 || b.length === 0) return undefined;
  const out: RegBound[] = [];
  for (let i = 0; i < a.length; i++) {
    const ea = a[i]!;
    for (let j = 0; j < b.length; j++) {
      const eb = b[j]!;
      if (ea.lo === eb.lo && ea.hi === eb.hi) {
        const off = ea.offset < eb.offset ? ea.offset : eb.offset;
        const md = Math.min(ea.modDiff ?? 1, eb.modDiff ?? 1);
        if (off >= 0) out.push(md > 1 ? { lo: ea.lo, hi: ea.hi, offset: off, modDiff: md } : { lo: ea.lo, hi: ea.hi, offset: off });
        break;
      }
    }
  }
  return out.length > 0 ? out : undefined;
}

function widenRegBounds(oldList: readonly RegBound[] | undefined, incList: readonly RegBound[] | undefined): RegBound[] | undefined {
  if (oldList === undefined || incList === undefined || oldList.length === 0 || incList.length === 0) return undefined;
  const out: RegBound[] = [];
  for (let i = 0; i < oldList.length; i++) {
    const eo = oldList[i]!;
    for (let j = 0; j < incList.length; j++) {
      const ei = incList[j]!;
      if (eo.lo === ei.lo && eo.hi === ei.hi) {
        const md = Math.min(eo.modDiff ?? 1, ei.modDiff ?? 1);
        const off = ei.offset >= eo.offset ? eo.offset : 0;
        out.push(md > 1 ? { lo: eo.lo, hi: eo.hi, offset: off, modDiff: md } : { lo: eo.lo, hi: eo.hi, offset: off });
        break;
      }
    }
  }
  return out.length > 0 ? out : undefined;
}

function joinRegDiffs(a: readonly RegDiff[] | undefined, b: readonly RegDiff[] | undefined): RegDiff[] | undefined {
  if (a === undefined || b === undefined || a.length === 0 || b.length === 0) return undefined;
  const out: RegDiff[] = [];
  for (let i = 0; i < a.length; i++) {
    const ea = a[i]!;
    for (let j = 0; j < b.length; j++) {
      const eb = b[j]!;
      if (ea.a === eb.a && ea.b === eb.b && ea.delta === eb.delta) {
        out.push({ a: ea.a, b: ea.b, delta: ea.delta });
        break;
      }
    }
  }
  return out.length > 0 ? out : undefined;
}

function joinRegSumLen(a: readonly RegSumLen[] | undefined, b: readonly RegSumLen[] | undefined): RegSumLen[] | undefined {
  if (a === undefined || b === undefined || a.length === 0 || b.length === 0) return undefined;
  const out: RegSumLen[] = [];
  for (let i = 0; i < a.length; i++) {
    const ea = a[i]!;
    for (let j = 0; j < b.length; j++) {
      const eb = b[j]!;
      if (ea.a === eb.a && ea.b === eb.b) {
        const slack = ea.slack > eb.slack ? ea.slack : eb.slack;
        const exact = ea.exact && eb.exact && ea.slack === eb.slack;
        const md = ea.slack === eb.slack ? Math.min(ea.modDiff ?? 1, eb.modDiff ?? 1) : 1;
        out.push(md > 1 ? { a: ea.a, b: ea.b, slack, exact, modDiff: md } : { a: ea.a, b: ea.b, slack, exact });
        break;
      }
    }
  }
  return out.length > 0 ? out : undefined;
}

function widenRegSumLen(oldList: readonly RegSumLen[] | undefined, incList: readonly RegSumLen[] | undefined): RegSumLen[] | undefined {
  if (oldList === undefined || incList === undefined || oldList.length === 0 || incList.length === 0) return undefined;
  const out: RegSumLen[] = [];
  for (let i = 0; i < oldList.length; i++) {
    const eo = oldList[i]!;
    for (let j = 0; j < incList.length; j++) {
      const ei = incList[j]!;
      if (eo.a === ei.a && eo.b === ei.b && ei.slack <= eo.slack) {
        const md = eo.slack === ei.slack ? Math.min(eo.modDiff ?? 1, ei.modDiff ?? 1) : 1;
        const exact = eo.exact && ei.exact && eo.slack === ei.slack;
        out.push(md > 1 ? { a: eo.a, b: eo.b, slack: eo.slack, exact, modDiff: md } : { a: eo.a, b: eo.b, slack: eo.slack, exact });
        break;
      }
    }
  }
  return out.length > 0 ? out : undefined;
}

function joinNegLenGap(a: NegLenGap | undefined, b: NegLenGap | undefined): NegLenGap | undefined {
  if (a === undefined || b === undefined) return undefined;
  if (a.reg !== b.reg || a.counter !== b.counter || a.remReg !== b.remReg || a.slack !== b.slack) return undefined;
  return {
    reg: a.reg,
    counter: a.counter,
    remReg: a.remReg,
    maxRem: a.maxRem > b.maxRem ? a.maxRem : b.maxRem,
    slack: a.slack,
    strictlyNeg: a.strictlyNeg && b.strictlyNeg,
  };
}

function negLenGapLeq(a: NegLenGap | undefined, b: NegLenGap | undefined): boolean {
  if (b === undefined) return true;
  if (a === undefined) return false;
  return (
    a.reg === b.reg &&
    a.counter === b.counter &&
    a.remReg === b.remReg &&
    a.slack === b.slack &&
    a.maxRem <= b.maxRem &&
    (!b.strictlyNeg || a.strictlyNeg)
  );
}

function joinLenModMasks(
  a: ReadonlyMap<number, number> | undefined,
  b: ReadonlyMap<number, number> | undefined,
): Map<number, number> | undefined {
  if (a === undefined || b === undefined || a.size === 0 || b.size === 0) return undefined;
  const out = new Map<number, number>();
  a.forEach((va, k) => {
    if (b.get(k) === va) out.set(k, va);
  });
  return out.size > 0 ? out : undefined;
}

/**
 * A length-modulus fact says a register holds `L & mask`. `a` carries no more than `b` when every
 * mask `a` names `b` names with the same value: a dropped mask is strictly weaker information, so it
 * may never compare equal to (or below) the state that still holds it.
 */
function lenModMasksLeq(
  a: ReadonlyMap<number, number> | undefined,
  b: ReadonlyMap<number, number> | undefined,
): boolean {
  if (a === undefined || a.size === 0) return true;
  if (b === undefined || b.size === 0) return false;
  let ok = true;
  a.forEach((mask, reg) => {
    if (b.get(reg) !== mask) ok = false;
  });
  return ok;
}

function equalLenModMasks(
  a: ReadonlyMap<number, number> | undefined,
  b: ReadonlyMap<number, number> | undefined,
): boolean {
  return lenModMasksLeq(a, b) && lenModMasksLeq(b, a);
}

function regBoundsLeq(a: readonly RegBound[] | undefined, b: readonly RegBound[] | undefined): boolean {
  if (b === undefined || b.length === 0) return true;
  if (a === undefined || a.length === 0) return false;
  for (let i = 0; i < b.length; i++) {
    const eb = b[i]!;
    const bMd = eb.modDiff ?? 1;
    let ok = false;
    for (let j = 0; j < a.length; j++) {
      const ea = a[j]!;
      if (ea.lo === eb.lo && ea.hi === eb.hi && ea.offset >= eb.offset && (ea.modDiff ?? 1) >= bMd) {
        ok = true;
        break;
      }
    }
    if (!ok) return false;
  }
  return true;
}

function regDiffsLeq(a: readonly RegDiff[] | undefined, b: readonly RegDiff[] | undefined): boolean {
  if (b === undefined || b.length === 0) return true;
  if (a === undefined || a.length === 0) return false;
  for (let i = 0; i < b.length; i++) {
    const eb = b[i]!;
    let ok = false;
    for (let j = 0; j < a.length; j++) {
      const ea = a[j]!;
      if (ea.a === eb.a && ea.b === eb.b && ea.delta === eb.delta) {
        ok = true;
        break;
      }
    }
    if (!ok) return false;
  }
  return true;
}

function regSumLenLeq(a: readonly RegSumLen[] | undefined, b: readonly RegSumLen[] | undefined): boolean {
  if (b === undefined || b.length === 0) return true;
  if (a === undefined || a.length === 0) return false;
  for (let i = 0; i < b.length; i++) {
    const eb = b[i]!;
    const bMd = eb.modDiff ?? 1;
    let ok = false;
    for (let j = 0; j < a.length; j++) {
      const ea = a[j]!;
      if (
        ea.a === eb.a &&
        ea.b === eb.b &&
        ea.slack <= eb.slack &&
        (!eb.exact || (ea.exact && ea.slack === eb.slack)) &&
        (bMd <= 1 || (ea.slack === eb.slack && (ea.modDiff ?? 1) >= bMd))
      ) {
        ok = true;
        break;
      }
    }
    if (!ok) return false;
  }
  return true;
}

function equalRegBounds(a: readonly RegBound[] | undefined, b: readonly RegBound[] | undefined): boolean {
  return regBoundsLeq(a, b) && regBoundsLeq(b, a);
}

function equalRegDiffs(a: readonly RegDiff[] | undefined, b: readonly RegDiff[] | undefined): boolean {
  return regDiffsLeq(a, b) && regDiffsLeq(b, a);
}

function equalRegSumLen(a: readonly RegSumLen[] | undefined, b: readonly RegSumLen[] | undefined): boolean {
  return regSumLenLeq(a, b) && regSumLenLeq(b, a);
}

export function copyState(state: FlowState): FlowState {
  const count = state.regs.length;
  const regs: RegVal[] = new Array<RegVal>(count);
  for (let i = 0; i < count; i++) {
    regs[i] = state.regs[i] as RegVal;
  }
  const frame = copyFrame(state.frame);
  const out: FlowState = {
    regs,
    lenLo: state.lenLo,
    lenHi: state.lenHi,
    lengthRegion: state.lengthRegion,
    regions: state.regions,
    frame,
    flags: state.flags,
    written: state.written.slice(),
  };
  if (state.regLeq !== undefined) out.regLeq = copyRegBounds(state.regLeq);
  if (state.regDiffs !== undefined) out.regDiffs = copyRegDiffs(state.regDiffs);
  if (state.regSumLen !== undefined) out.regSumLen = copyRegSumLen(state.regSumLen);
  if (state.lenModMasks !== undefined) out.lenModMasks = copyLenModMasks(state.lenModMasks);
  if (state.negLenGap !== undefined) out.negLenGap = copyNegLenGap(state.negLenGap);
  if (state.dfUnknown === true) out.dfUnknown = true;
  if (state.nonEscapingRegs !== undefined && state.nonEscapingRegs !== 0) {
    out.nonEscapingRegs = state.nonEscapingRegs;
  }
  return out;
}

function mergeXmm15Dirty(a: boolean | undefined, b: boolean | undefined): boolean | undefined {
  if (a === undefined && b === undefined) return undefined;
  if (a === true || b === true) return true;
  if (a === false && b === false) return false;
  return undefined;
}

function unionDirtySimdRegs(
  a: readonly string[] | undefined,
  b: readonly string[] | undefined,
): string[] | undefined {
  const lenA = a === undefined ? 0 : a.length;
  const lenB = b === undefined ? 0 : b.length;
  if (lenA === 0 && lenB === 0) return undefined;
  const out: string[] = [];
  if (a !== undefined) {
    for (let i = 0; i < a.length; i++) {
      const r = a[i] as string;
      if (out.indexOf(r) < 0) out.push(r);
    }
  }
  if (b !== undefined) {
    for (let i = 0; i < b.length; i++) {
      const r = b[i] as string;
      if (out.indexOf(r) < 0) out.push(r);
    }
  }
  out.sort();
  return out;
}

function joinSlotsMap(
  a: ReadonlyMap<number, FrameSlot>,
  b: ReadonlyMap<number, FrameSlot>,
): Map<number, FrameSlot> | null {
  const slots = new Map<number, FrameSlot>();
  for (const [depth, x] of a.entries()) {
    const y = b.get(depth);
    const joined = joinSlot(x, y === undefined ? null : y);
    if (joined === "mismatch") {
      return null;
    }
    if (joined.kind !== "local") {
      slots.set(depth, joined);
    }
  }
  for (const [depth, y] of b.entries()) {
    if (a.has(depth)) continue;
    if (y.kind === "savedReg") {
      return null;
    }
    if (y.kind === "spill" && y.nonEscaping === true) {
      slots.set(depth, makeSpillSlot(topVal(), y.width ?? 8, true));
    }
  }
  return slots;
}

/**
 * Joins the frames two paths deliver. A path's frame disagrees with the other's when
 * the two sit at a different live `rspOffset`, pushed a different set of registers,
 * disagree on active dynamic stack alignment, or disagree on a live `savedReg` slot.
 * High-water `frameAlloc` joins via `Math.max` for stack-budget accounting ONLY (never
 * for live frame extent or initializedness). A spill or `savedSimd` slot keeps its fact
 * only when both paths agree on the exact byte interval `[depthLo, depthHi]`.
 */
export function joinFrame(a: FrameState, b: FrameState): FrameState | null {
  if (
    a.rspOffset !== b.rspOffset ||
    a.pushes !== b.pushes ||
    !equalDepths(a.pushedDepths, b.pushedDepths)
  ) {
    return null;
  }
  const slots = joinSlotsMap(a.slots, b.slots);
  if (slots === null) return null;

  let dynamicAlign: DynamicStackAlignState | undefined = undefined;
  if (a.dynamicAlign !== undefined || b.dynamicAlign !== undefined) {
    const da = a.dynamicAlign;
    const db = b.dynamicAlign;
    if (
      da === undefined ||
      db === undefined ||
      da.align !== db.align ||
      da.slackBytes !== db.slackBytes ||
      da.preAlignRspOffset !== db.preAlignRspOffset ||
      da.alignedLocalOffset !== db.alignedLocalOffset
    ) {
      return null;
    }
    const dynSlots = joinSlotsMap(da.slots, db.slots);
    if (dynSlots === null) return null;
    dynamicAlign = {
      align: da.align,
      slackBytes: da.slackBytes,
      preAlignRspOffset: da.preAlignRspOffset,
      alignedLocalOffset: da.alignedLocalOffset,
      slots: dynSlots,
    };
  }
  const fpAnchorDepth = a.fpAnchorDepth === b.fpAnchorDepth ? a.fpAnchorDepth : undefined;
  if (dynamicAlign !== undefined && fpAnchorDepth === undefined) {
    return null;
  }

  let callerSlots: Map<number, CallerSlotRuntimeState> | undefined = undefined;
  if (a.callerSlots !== undefined && b.callerSlots !== undefined) {
    callerSlots = new Map<number, CallerSlotRuntimeState>();
    for (const [off, xa] of a.callerSlots.entries()) {
      const xb = b.callerSlots.get(off);
      if (xb !== undefined && xa.initialized && xb.initialized) {
        const entry: CallerSlotRuntimeState = { initialized: true, value: joinVal(xa.value, xb.value) };
        if (xa.nonEscaping === true || xb.nonEscaping === true) entry.nonEscaping = true;
        callerSlots.set(off, entry);
      } else {
        const entry: CallerSlotRuntimeState = { initialized: false, value: { tag: "top" } };
        if (xa.nonEscaping === true || (xb !== undefined && xb.nonEscaping === true)) entry.nonEscaping = true;
        callerSlots.set(off, entry);
      }
    }
  }
  const out: FrameState = {
    rspOffset: a.rspOffset,
    frameAlloc: joinFrameAllocHighWater(a.frameAlloc, b.frameAlloc),
    pushes: a.pushes,
    pushedDepths: a.pushedDepths.slice(),
    slots: slots,
    entryStackResidue:
      a.entryStackResidue === b.entryStackResidue ? a.entryStackResidue : "mod8_any",
  };
  if (callerSlots !== undefined) out.callerSlots = callerSlots;
  const mergedXmm15 = mergeXmm15Dirty(a.xmm15Dirty, b.xmm15Dirty);
  if (mergedXmm15 !== undefined) {
    out.xmm15Dirty = mergedXmm15;
  }
  if (fpAnchorDepth !== undefined) out.fpAnchorDepth = fpAnchorDepth;
  if (dynamicAlign !== undefined) out.dynamicAlign = dynamicAlign;
  const dirtySimd = unionDirtySimdRegs(a.dirtySimdRegs, b.dirtySimdRegs);
  if (dirtySimd !== undefined) out.dirtySimdRegs = dirtySimd;
  return out;
}

/**
 * What one slot holds on both paths: `local` when the two paths disagree about a spill
 * or `savedSimd` interval/value, and `mismatch` when one path still holds a saved GPR
 * there and the other has written over it.
 */
function joinSlot(a: FrameSlot | null, b: FrameSlot | null): FrameSlot | "mismatch" {
  const left = a === null ? LOCAL_SLOT : a;
  const right = b === null ? LOCAL_SLOT : b;
  if (left.kind === "savedReg" || right.kind === "savedReg") {
    if (left.kind === "savedReg" && right.kind === "savedReg" && left.origReg === right.origReg) {
      return { kind: "savedReg", origReg: left.origReg };
    }
    return "mismatch";
  }
  const leftNonEsc = left.kind === "spill" && left.nonEscaping === true;
  const rightNonEsc = right.kind === "spill" && right.nonEscaping === true;
  const eitherNonEsc = leftNonEsc || rightNonEsc;
  if (left.kind === "savedSimd" && right.kind === "savedSimd") {
    if (left.simdReg === right.simdReg && left.width === right.width) {
      return left;
    }
    return LOCAL_SLOT;
  }
  if (left.kind === "spill" && right.kind === "spill") {
    const lw = left.width ?? 8;
    const rw = right.width ?? 8;
    if (lw !== rw) {
      return eitherNonEsc ? makeSpillSlot(topVal(), lw > rw ? lw : rw, true) : LOCAL_SLOT;
    }
    const joined = joinVal(left.value, right.value);
    if (isBareTopVal(joined)) {
      return eitherNonEsc ? makeSpillSlot(topVal(), lw, true) : LOCAL_SLOT;
    }
    return makeSpillSlot(joined, lw, eitherNonEsc);
  }
  if (leftNonEsc) {
    return makeSpillSlot(topVal(), left.width ?? 8, true);
  }
  if (rightNonEsc) {
    return makeSpillSlot(topVal(), right.width ?? 8, true);
  }
  return LOCAL_SLOT;
}

const LOCAL_SLOT: FrameSlot = { kind: "local" };

/** Two values carry the same facts when every tracked component agrees. */
export function equalVal(x: RegVal, y: RegVal): boolean {
  if (x.tag !== y.tag) return false;
  switch (x.tag) {
    case "int": {
      const yi = y as IntVal;
      return (
        x.lo === yi.lo &&
        x.hi === yi.hi &&
        x.minMinusLen === yi.minMinusLen &&
        x.maxMinusLen === yi.maxMinusLen &&
        x.align === yi.align &&
        x.nonZeroWidth === yi.nonZeroWidth &&
        x.maxBitWidth === yi.maxBitWidth &&
        (x.scaledMaxMinusLen === undefined
          ? yi.scaledMaxMinusLen === undefined
          : yi.scaledMaxMinusLen !== undefined &&
            x.scaledMaxMinusLen.scale === yi.scaledMaxMinusLen.scale &&
            x.scaledMaxMinusLen.max === yi.scaledMaxMinusLen.max)
      );
    }
    case "sint": {
      const ys = y as SIntVal;
      return x.width === ys.width && x.lo === ys.lo && x.hi === ys.hi && x.align === ys.align;
    }
    case "top": {
      const yt = y as { tag: "top"; nonZeroWidth?: NonZeroWidth; maxBitWidth?: number };
      return x.nonZeroWidth === yt.nonZeroWidth && x.maxBitWidth === yt.maxBitWidth;
    }
    case "ptr": {
      const yp = y as PtrVal;
      return (
        equalPtrBases(x, yp) &&
        x.nullable === yp.nullable &&
        x.align === yp.align &&
        ptrOffAlign(x) === ptrOffAlign(yp) &&
        ptrAbsAlign(x) === ptrAbsAlign(yp) &&
        x.offLo === yp.offLo &&
        x.offHi === yp.offHi &&
        x.maxOffMinusLen === yp.maxOffMinusLen &&
        equalWalks(x.walks, yp.walks)
      );
    }
    case "saved":
      return x.origReg === (y as { tag: "saved"; origReg: number }).origReg;
    default:
      return assertNever(x);
  }
}

export function joinVal(a: RegVal, b: RegVal): RegVal {
  // A path that ends with the null pointer and a path that ends with a proven pointer
  // join to a pointer that may be null: the offsets stay true of the non-null case.
  if (a.tag === "int" && b.tag === "ptr" && a.lo === 0 && a.hi === 0) {
    return ptrWalking(b.offLo, b.offHi, b.maxOffMinusLen, b.walks, b.base, true, b.bases, b.align, ptrOffAlign(b), ptrAbsAlign(b));
  }
  if (a.tag === "ptr" && b.tag === "int" && b.lo === 0 && b.hi === 0) {
    return ptrWalking(a.offLo, a.offHi, a.maxOffMinusLen, a.walks, a.base, true, a.bases, a.align, ptrOffAlign(a), ptrAbsAlign(a));
  }
  // Signed + non-negative unsigned join when unsigned upper bound fits signed width.
  if (a.tag === "sint" && b.tag === "int") {
    if (b.hi <= sintMax(a.width)) {
      return sintVal(a.width, Math.min(a.lo, b.lo), Math.max(a.hi, b.hi), a.align < b.align ? a.align : b.align);
    }
    return topVal(joinNonZeroWidth(effectiveNonZeroWidth(a), effectiveNonZeroWidth(b)));
  }
  if (a.tag === "int" && b.tag === "sint") {
    if (a.hi <= sintMax(b.width)) {
      return sintVal(b.width, Math.min(a.lo, b.lo), Math.max(a.hi, b.hi), a.align < b.align ? a.align : b.align);
    }
    return topVal(joinNonZeroWidth(effectiveNonZeroWidth(a), effectiveNonZeroWidth(b)));
  }
  if (a.tag !== b.tag) {
    return topVal(
      joinNonZeroWidth(effectiveNonZeroWidth(a), effectiveNonZeroWidth(b)),
      joinMaxBitWidth(effectiveMaxBitWidth(a), effectiveMaxBitWidth(b)),
    );
  }
  switch (a.tag) {
    case "top": {
      const bt = b as { tag: "top"; nonZeroWidth?: NonZeroWidth; maxBitWidth?: number };
      return topVal(
        joinNonZeroWidth(a.nonZeroWidth, bt.nonZeroWidth),
        joinMaxBitWidth(effectiveMaxBitWidth(a), effectiveMaxBitWidth(bt)),
      );
    }
    case "saved": {
      const bs = b as { tag: "saved"; origReg: number };
      return a.origReg === bs.origReg ? a : topVal();
    }
    case "ptr": {
      const bp = b as PtrVal;
      const mergedBases = unionPtrBases(a, bp);
      if (mergedBases === null) {
        return topVal();
      }
      return ptrWalking(
        Math.min(a.offLo, bp.offLo),
        Math.max(a.offHi, bp.offHi),
        maxNull(a.maxOffMinusLen, bp.maxOffMinusLen),
        commonWalks(a.walks, bp.walks),
        mergedBases[0] as string,
        a.nullable || bp.nullable,
        mergedBases.length > 1 ? mergedBases : undefined,
        joinPtrAlign(a.align, bp.align),
        Math.min(ptrOffAlign(a), ptrOffAlign(bp)),
        Math.min(ptrAbsAlign(a), ptrAbsAlign(bp)),
      );
    }
    case "int": {
      const bi = b as IntVal;
      const joinedScaled: ScaledUpperLen | undefined =
        a.scaledMaxMinusLen !== undefined &&
        bi.scaledMaxMinusLen !== undefined &&
        a.scaledMaxMinusLen.scale === bi.scaledMaxMinusLen.scale
          ? {
              scale: a.scaledMaxMinusLen.scale,
              max: Math.max(a.scaledMaxMinusLen.max, bi.scaledMaxMinusLen.max),
            }
          : undefined;
      return withScaledUpper(
        intVal(
          Math.min(a.lo, bi.lo),
          Math.max(a.hi, bi.hi),
          minNull(a.minMinusLen, bi.minMinusLen),
          maxNull(a.maxMinusLen, bi.maxMinusLen),
          a.align < bi.align ? a.align : bi.align,
          joinNonZeroWidth(a.nonZeroWidth, bi.nonZeroWidth),
          joinMaxBitWidth(effectiveMaxBitWidth(a), effectiveMaxBitWidth(bi)),
        ),
        joinedScaled,
      );
    }
    case "sint": {
      const bs = b as SIntVal;
      if (a.width !== bs.width) {
        return topVal(joinNonZeroWidth(effectiveNonZeroWidth(a), effectiveNonZeroWidth(bs)));
      }
      return sintVal(
        a.width,
        Math.min(a.lo, bs.lo),
        Math.max(a.hi, bs.hi),
        a.align < bs.align ? a.align : bs.align,
      );
    }
    default:
      return assertNever(a);
  }
}

/**
 * Drops any length relation (`maxOffMinusLen` or length-scaled walk) on a multi-base VSA
 * pointer that does not hold across every alternative region base in `state`.
 */
export function sanitizeMultiBasePtr(
  state: FlowState,
  val: RegVal,
  arch: ArchDescriptor = DEFAULT_ARCH,
): RegVal {
  if (!isPtr(val) || !ptrIsAmbiguous(val)) {
    return val;
  }
  const bases = ptrBases(val);
  let allRelated = bases.length > 0;
  let allUnitScale = allRelated;
  for (let i = 0; i < bases.length; i++) {
    const reg = regionLength(state, bases[i] as string, arch);
    if (reg === null || !reg.related) {
      allRelated = false;
      allUnitScale = false;
      break;
    }
    if (reg.scale !== 1) {
      allUnitScale = false;
    }
  }
  const nextMaxRel = allUnitScale ? val.maxOffMinusLen : null;
  let walksChanged = false;
  let nextWalks: readonly Walk[] = val.walks;
  if (!allRelated && val.walks.length > 0) {
    const kept: Walk[] = [];
    for (let i = 0; i < val.walks.length; i++) {
      const w = val.walks[i]!;
      if (w.lenScale === 0) {
        kept.push(w);
      } else {
        walksChanged = true;
      }
    }
    nextWalks = kept;
  }
  if (nextMaxRel === val.maxOffMinusLen && !walksChanged) {
    return val;
  }
  return ptrWalking(
    val.offLo,
    val.offHi,
    nextMaxRel,
    nextWalks,
    val.base,
    val.nullable,
    val.bases,
    val.align,
    ptrOffAlign(val),
    ptrAbsAlign(val),
  );
}

function sanitizeMultiBaseState(state: FlowState, arch: ArchDescriptor = DEFAULT_ARCH): void {
  for (let i = 0; i < state.regs.length; i++) {
    const v = state.regs[i] as RegVal;
    if (isPtr(v) && ptrIsAmbiguous(v)) {
      state.regs[i] = sanitizeMultiBasePtr(state, v, arch);
    }
  }
  for (const [depth, slot] of state.frame.slots.entries()) {
    if (slot.kind === "spill" && isPtr(slot.value) && ptrIsAmbiguous(slot.value)) {
      const clean = sanitizeMultiBasePtr(state, slot.value, arch);
      if (clean !== slot.value) {
        state.frame.slots.set(depth, makeSpillSlot(clean, slot.width ?? 8));
      }
    }
  }
  if (state.frame.callerSlots !== undefined) {
    for (const [off, entry] of state.frame.callerSlots.entries()) {
      if (entry.initialized && isPtr(entry.value) && ptrIsAmbiguous(entry.value)) {
        const clean = sanitizeMultiBasePtr(state, entry.value, arch);
        if (clean !== entry.value) {
          state.frame.callerSlots.set(off, { initialized: true, value: clean });
        }
      }
    }
  }
}

/** Joins two paths. Null means the stacks disagree, which is a rejection. */
export function joinState(a: FlowState, b: FlowState, arch: ArchDescriptor = DEFAULT_ARCH): FlowState | null {
  if (a.lengthRegion !== b.lengthRegion) {
    return null;
  }
  const frame = joinFrame(a.frame, b.frame);
  if (frame === null) {
    return null;
  }
  const regs: RegVal[] = [];
  for (let i = 0; i < a.regs.length; i++) {
    regs.push(joinVal(a.regs[i] as RegVal, b.regs[i] as RegVal));
  }
  const joined: FlowState = {
    regs,
    lenLo: Math.min(a.lenLo, b.lenLo),
    lenHi: Math.max(a.lenHi, b.lenHi),
    lengthRegion: a.lengthRegion,
    regions: joinRegions(a.regions, b.regions),
    frame,
    flags: equalFlags(a.flags, b.flags) ? a.flags : null,
    written: joinWritten(a.written, b.written),
  };
  const jl = joinRegBounds(a.regLeq, b.regLeq);
  if (jl !== undefined) joined.regLeq = jl;
  const jd = joinRegDiffs(a.regDiffs, b.regDiffs);
  if (jd !== undefined) joined.regDiffs = jd;
  const js = joinRegSumLen(a.regSumLen, b.regSumLen);
  if (js !== undefined) joined.regSumLen = js;
  const jm = joinLenModMasks(a.lenModMasks, b.lenModMasks);
  if (jm !== undefined) joined.lenModMasks = jm;
  const jg = joinNegLenGap(a.negLenGap, b.negLenGap);
  if (jg !== undefined) joined.negLenGap = jg;
  if (a.dfUnknown === true || b.dfUnknown === true) joined.dfUnknown = true;
  const jNonEsc = (a.nonEscapingRegs ?? 0) | (b.nonEscapingRegs ?? 0);
  if (jNonEsc !== 0) joined.nonEscapingRegs = jNonEsc;
  sanitizeMultiBaseState(joined, arch);
  return normalizeState(joined);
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

/** Sorted ascending widening thresholds for one register at a loop header. */
export type WidenThresholds = { lo: readonly number[]; hi: readonly number[] };

/** The lower bound a widening may jump to, which is the largest one no higher than `lo`. */
function widenLower(lo: number, extra: readonly number[] | null = null): number {
  let best = 0;
  for (const bound of LOWER_WIDEN_BOUNDS) {
    if (bound <= lo && bound > best) {
      best = bound;
    }
  }
  if (extra !== null) {
    for (const bound of extra) {
      if (bound >= 0 && bound <= lo && bound > best) {
        best = bound;
      }
    }
  }
  return best;
}

function widenInt(
  oldV: {
    lo: number;
    hi: number;
    minMinusLen: number | null;
    maxMinusLen: number | null;
    align: number;
    nonZeroWidth?: NonZeroWidth;
    scaledMaxMinusLen?: ScaledUpperLen;
  },
  newV: {
    lo: number;
    hi: number;
    minMinusLen: number | null;
    maxMinusLen: number | null;
    align: number;
    nonZeroWidth?: NonZeroWidth;
    scaledMaxMinusLen?: ScaledUpperLen;
  },
  limit: number,
  thresholds: WidenThresholds | null = null,
): RegVal {
  const lo = newV.lo < oldV.lo ? widenLower(newV.lo, thresholds === null ? null : thresholds.lo) : oldV.lo;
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
  } else if (newV.hi <= limit) {
    hi = limit;
    if (thresholds !== null) {
      for (const t of thresholds.hi) {
        if (t >= newV.hi && t <= limit) {
          hi = t;
          break;
        }
      }
    }
  } else {
    return topVal();
  }
  if (hi < lo) {
    return topVal();
  }
  // The widened range holds values from both paths, so it keeps only the divisor both
  // paths prove.
  const align = oldV.align < newV.align ? oldV.align : newV.align;
  const widenedScaled: ScaledUpperLen | undefined =
    oldV.scaledMaxMinusLen !== undefined &&
    newV.scaledMaxMinusLen !== undefined &&
    oldV.scaledMaxMinusLen.scale === newV.scaledMaxMinusLen.scale &&
    newV.scaledMaxMinusLen.max <= oldV.scaledMaxMinusLen.max
      ? oldV.scaledMaxMinusLen
      : undefined;
  return withScaledUpper(
    intVal(lo, hi, minMinusLen, maxMinusLen, align, joinNonZeroWidth(oldV.nonZeroWidth, newV.nonZeroWidth)),
    widenedScaled,
  );
}

function widenSInt(
  oldLo: number,
  oldHi: number,
  oldAlign: number,
  newV: SIntVal,
  limit: number,
  thresholds: WidenThresholds | null = null,
  lenHiThreshold?: number,
): RegVal {
  const minLimit = -limit < sintMin(newV.width) ? sintMin(newV.width) : -limit;
  const maxLimit = limit > sintMax(newV.width) ? sintMax(newV.width) : limit;
  let lo: number;
  if (newV.lo >= oldLo) {
    lo = oldLo;
  } else if (newV.lo >= minLimit) {
    lo = minLimit;
    if (thresholds !== null) {
      for (let i = thresholds.lo.length - 1; i >= 0; i--) {
        const t = thresholds.lo[i] as number;
        if (t <= newV.lo && t >= minLimit) {
          lo = t;
          break;
        }
      }
    }
  } else {
    return topVal();
  }
  let hi: number;
  if (newV.hi <= oldHi) {
    hi = oldHi;
  } else if (newV.hi <= maxLimit) {
    hi = maxLimit;
    if (lenHiThreshold !== undefined && lenHiThreshold >= newV.hi && lenHiThreshold < hi) {
      hi = lenHiThreshold;
    }
    if (thresholds !== null) {
      for (let i = 0; i < thresholds.hi.length; i++) {
        const t = thresholds.hi[i] as number;
        if (t >= newV.hi && t < hi) {
          hi = t;
          break;
        }
      }
    }
  } else {
    return topVal();
  }
  if (hi < lo) return topVal();
  const align = oldAlign < newV.align ? oldAlign : newV.align;
  return sintVal(newV.width, lo, hi, align);
}

/**
 * A bound a loop header holds for one register, proven from the loop's own trip count.
 * Clamping a widened header state to it is what keeps a counter that is never compared
 * with a length from widening to the whole tracked range.
 */
export type RegCap = { reg: number; lo: number; hi: number };

function clampReg(value: RegVal, cap: RegCap): RegVal | null {
  switch (value.tag) {
    case "ptr": {
      const lo = value.offLo < cap.lo ? cap.lo : value.offLo;
      const hi = value.offHi > cap.hi ? cap.hi : value.offHi;
      if (lo > hi) {
        return null;
      }
      return ptrWalking(
        lo,
        hi,
        value.maxOffMinusLen,
        value.walks,
        value.base,
        value.nullable,
        value.bases,
        value.align,
        ptrOffAlign(value),
        ptrAbsAlign(value),
      );
    }
    case "int": {
      const lo = value.lo < cap.lo ? cap.lo : value.lo;
      const hi = value.hi > cap.hi ? cap.hi : value.hi;
      if (lo > hi) {
        return null;
      }
      return intVal(lo, hi, value.minMinusLen, value.maxMinusLen, value.align, value.nonZeroWidth);
    }
    case "sint": {
      const lo = value.lo < cap.lo ? cap.lo : value.lo;
      const hi = value.hi > cap.hi ? cap.hi : value.hi;
      if (lo > hi) {
        return null;
      }
      return sintVal(value.width, lo, hi, value.align);
    }
    case "saved":
    case "top":
      return value;
    default:
      return assertNever(value);
  }
}

/** Upper bound on a pointer's offset proven by its surviving walks under `regs` and `lenHi`. */
function walksUpperBound(
  walks: readonly Walk[],
  regs: readonly RegVal[],
  lenHi: number,
): number | null {
  let best: number | null = null;
  for (const walk of walks) {
    if (walk.reg < 0 || walk.reg >= regs.length) continue;
    const counter = regs[walk.reg] as RegVal;
    if (counter.tag !== "int") continue;
    let counter2: IntVal | null = null;
    if (walk.reg2 >= 0) {
      if (walk.reg2 >= regs.length) continue;
      const c2 = regs[walk.reg2] as RegVal;
      if (c2.tag !== "int") continue;
      counter2 = c2;
    }
    const interval = evalWalkInterval(walk, counter, 0, lenHi, counter2);
    if (interval !== null && interval.hi >= 0 && interval.hi <= MAX_TRACKED && (best === null || interval.hi < best)) {
      best = interval.hi;
    }
  }
  return best;
}

function widenLocalStackPtr(
  oldV: PtrVal,
  newV: PtrVal,
  rspOffset: number,
  walkHi: number | null,
): RegVal {
  // Local stack pointers live in `[-rspOffset, 0]` relative to `entry_sp`.
  // Fail closed on loop back edges whenever either bound escapes `[-rspOffset, 0]`.
  if (
    oldV.offLo < -rspOffset ||
    newV.offLo < -rspOffset ||
    oldV.offHi > 0 ||
    newV.offHi > 0
  ) {
    return topVal();
  }
  const offLo = newV.offLo < oldV.offLo ? -rspOffset : oldV.offLo;
  let offHi: number;
  if (newV.offHi <= oldV.offHi) {
    offHi = oldV.offHi;
  } else if (walkHi !== null && newV.offHi <= walkHi && walkHi <= 0) {
    offHi = walkHi;
  } else {
    offHi = 0;
  }
  if (offHi < offLo || offLo < -rspOffset || offHi > 0) {
    return topVal();
  }
  return ptrWalking(
    offLo,
    offHi,
    null,
    commonWalks(oldV.walks, newV.walks),
    oldV.base,
    oldV.nullable || newV.nullable,
    oldV.bases,
    joinPtrAlign(oldV.align, newV.align),
    Math.min(ptrOffAlign(oldV), ptrOffAlign(newV)),
    Math.min(ptrAbsAlign(oldV), ptrAbsAlign(newV)),
  );
}

function widenRegVal(oldV: RegVal, incomingV: RegVal, limit: number, rspOffset: number = 0): RegVal {
  const newV = joinVal(oldV, incomingV);
  if (oldV.tag === "int" && newV.tag === "int") {
    return widenInt(oldV, newV, limit);
  }
  if ((oldV.tag === "sint" || oldV.tag === "int") && newV.tag === "sint") {
    return widenSInt(oldV.lo, oldV.hi, oldV.align, newV, limit);
  }
  if (newV.tag === "top" && newV.maxBitWidth !== undefined && effectiveMaxBitWidth(newV) > effectiveMaxBitWidth(oldV)) {
    return topVal(newV.nonZeroWidth);
  }
  if (oldV.tag === "ptr" && newV.tag === "ptr" && subsetPtrBases(oldV, newV)) {
    if (ptrIsLocalStackOnly(oldV) && ptrIsLocalStackOnly(newV)) {
      return widenLocalStackPtr(oldV, newV, rspOffset, null);
    }
    // Fail closed on loop back edges: never clamp a negative or unbounded pointer offset up to 0.
    if (oldV.offLo < 0 || newV.offLo < 0 || oldV.offHi > MAX_TRACKED || newV.offHi > MAX_TRACKED) {
      return topVal();
    }
    const offLo = newV.offLo < oldV.offLo ? 0 : oldV.offLo;
    let offHi: number;
    if (newV.offHi <= oldV.offHi) {
      offHi = oldV.offHi;
    } else if (newV.offHi <= limit) {
      offHi = limit;
    } else {
      // A pointer whose offset grows past the widening ceiling with no surviving bound
      // cannot be proven to stay inside any region; never clamp it down to `limit`.
      return topVal();
    }
    if (offHi < offLo || offHi > MAX_TRACKED) {
      return topVal();
    }
    // `offset <= L + k` weakens upward, like every upper relation. A joint relation
    // with a counter survives only when the back edge delivers the same one, so a
    // pointer that outruns its counter loses the relation instead of growing it.
    const rel =
      oldV.maxOffMinusLen !== null &&
      newV.maxOffMinusLen !== null &&
      newV.maxOffMinusLen <= oldV.maxOffMinusLen
        ? oldV.maxOffMinusLen
        : null;
    return ptrWalking(
      offLo,
      offHi,
      rel,
      commonWalks(oldV.walks, newV.walks),
      newV.base,
      oldV.nullable || newV.nullable,
      newV.bases,
      joinPtrAlign(oldV.align, newV.align),
      Math.min(ptrOffAlign(oldV), ptrOffAlign(newV)),
      Math.min(ptrAbsAlign(oldV), ptrAbsAlign(newV)),
    );
  }
  if (newV.tag === "ptr") {
    if (ptrIsLocalStackOnly(newV)) {
      if (newV.offLo < -rspOffset || newV.offHi > 0) return topVal();
    } else if (newV.offLo < 0 || newV.offHi > MAX_TRACKED) {
      return topVal();
    }
  }
  return newV;
}

function widenSlotsMap(
  oldSlots: ReadonlyMap<number, FrameSlot>,
  incomingSlots: ReadonlyMap<number, FrameSlot>,
  limit: number,
  rspOffset: number = 0,
): Map<number, FrameSlot> | null {
  const slots = new Map<number, FrameSlot>();
  for (const [depth, left] of oldSlots.entries()) {
    const right = incomingSlots.get(depth) ?? LOCAL_SLOT;
    if (left.kind === "savedReg" || right.kind === "savedReg") {
      if (left.kind === "savedReg" && right.kind === "savedReg" && left.origReg === right.origReg) {
        slots.set(depth, { kind: "savedReg", origReg: left.origReg });
        continue;
      }
      return null;
    }
    if (left.kind === "savedSimd" && right.kind === "savedSimd") {
      if (left.simdReg === right.simdReg && left.width === right.width) {
        slots.set(depth, left);
      }
      continue;
    }
    const leftNonEsc = left.kind === "spill" && left.nonEscaping === true;
    const rightNonEsc = right.kind === "spill" && right.nonEscaping === true;
    const eitherNonEsc = leftNonEsc || rightNonEsc;
    if (left.kind === "spill" && right.kind === "spill") {
      const lw = left.width ?? 8;
      const rw = right.width ?? 8;
      if (lw !== rw) {
        if (eitherNonEsc) {
          slots.set(depth, makeSpillSlot(topVal(), lw > rw ? lw : rw, true));
        }
        continue;
      }
      const widened = widenRegVal(left.value, right.value, limit, rspOffset);
      if (!isBareTopVal(widened)) {
        slots.set(depth, makeSpillSlot(widened, lw, eitherNonEsc));
      } else if (eitherNonEsc) {
        slots.set(depth, makeSpillSlot(topVal(), lw, true));
      }
    } else if (leftNonEsc) {
      slots.set(depth, makeSpillSlot(topVal(), left.width ?? 8, true));
    } else if (rightNonEsc) {
      slots.set(depth, makeSpillSlot(topVal(), right.width ?? 8, true));
    }
  }
  for (const [depth, right] of incomingSlots.entries()) {
    if (oldSlots.has(depth)) continue;
    if (right.kind === "savedReg") {
      return null;
    }
    if (right.kind === "spill" && right.nonEscaping === true) {
      slots.set(depth, makeSpillSlot(topVal(), right.width ?? 8, true));
    }
  }
  return slots;
}

/**
 * Widens two frames at a loop header. Live `rspOffset`, push count, live pushed depths,
 * active dynamic alignment shape, and every saved-register slot must match; high-water
 * `frameAlloc` joins via `Math.max` (bounded above by `profile.maxFrameBytes`); matching
 * byte-interval spill slots widen with the register widening operator, matching `savedSimd`
 * slots survive, and any mismatching or local slot stays local.
 */
export function widenFrame(oldFrame: FrameState, incomingFrame: FrameState, limit: number): FrameState | null {
  if (
    oldFrame.rspOffset !== incomingFrame.rspOffset ||
    oldFrame.pushes !== incomingFrame.pushes ||
    !equalDepths(oldFrame.pushedDepths, incomingFrame.pushedDepths)
  ) {
    return null;
  }
  const slots = widenSlotsMap(oldFrame.slots, incomingFrame.slots, limit, oldFrame.rspOffset);
  if (slots === null) return null;

  let dynamicAlign: DynamicStackAlignState | undefined = undefined;
  if (oldFrame.dynamicAlign !== undefined || incomingFrame.dynamicAlign !== undefined) {
    const da = oldFrame.dynamicAlign;
    const db = incomingFrame.dynamicAlign;
    if (
      da === undefined ||
      db === undefined ||
      da.align !== db.align ||
      da.slackBytes !== db.slackBytes ||
      da.preAlignRspOffset !== db.preAlignRspOffset ||
      da.alignedLocalOffset !== db.alignedLocalOffset
    ) {
      return null;
    }
    const dynSlots = widenSlotsMap(da.slots, db.slots, limit);
    if (dynSlots === null) return null;
    dynamicAlign = {
      align: da.align,
      slackBytes: da.slackBytes,
      preAlignRspOffset: da.preAlignRspOffset,
      alignedLocalOffset: da.alignedLocalOffset,
      slots: dynSlots,
    };
  }
  const fpAnchorDepth =
    oldFrame.fpAnchorDepth === incomingFrame.fpAnchorDepth ? oldFrame.fpAnchorDepth : undefined;
  if (dynamicAlign !== undefined && fpAnchorDepth === undefined) {
    return null;
  }

  let callerSlots: Map<number, CallerSlotRuntimeState> | undefined = undefined;
  if (oldFrame.callerSlots !== undefined && incomingFrame.callerSlots !== undefined) {
    callerSlots = new Map<number, CallerSlotRuntimeState>();
    for (const [off, left] of oldFrame.callerSlots.entries()) {
      const right = incomingFrame.callerSlots.get(off);
      if (right !== undefined && left.initialized && right.initialized) {
        const entry: CallerSlotRuntimeState = { initialized: true, value: widenRegVal(left.value, right.value, limit) };
        if (left.nonEscaping === true || right.nonEscaping === true) entry.nonEscaping = true;
        callerSlots.set(off, entry);
      } else {
        const entry: CallerSlotRuntimeState = { initialized: false, value: { tag: "top" } };
        if (left.nonEscaping === true || (right !== undefined && right.nonEscaping === true)) entry.nonEscaping = true;
        callerSlots.set(off, entry);
      }
    }
  }
  const out: FrameState = {
    rspOffset: oldFrame.rspOffset,
    frameAlloc: joinFrameAllocHighWater(oldFrame.frameAlloc, incomingFrame.frameAlloc),
    pushes: oldFrame.pushes,
    pushedDepths: oldFrame.pushedDepths.slice(),
    slots,
    entryStackResidue:
      oldFrame.entryStackResidue === incomingFrame.entryStackResidue
        ? oldFrame.entryStackResidue
        : "mod8_any",
  };
  if (callerSlots !== undefined) out.callerSlots = callerSlots;
  const widenedXmm15 = mergeXmm15Dirty(oldFrame.xmm15Dirty, incomingFrame.xmm15Dirty);
  if (widenedXmm15 !== undefined) {
    out.xmm15Dirty = widenedXmm15;
  }
  if (fpAnchorDepth !== undefined) out.fpAnchorDepth = fpAnchorDepth;
  if (dynamicAlign !== undefined) out.dynamicAlign = dynamicAlign;
  const dirtySimd = unionDirtySimdRegs(oldFrame.dirtySimdRegs, incomingFrame.dirtySimdRegs);
  if (dirtySimd !== undefined) out.dirtySimdRegs = dirtySimd;
  return out;
}

/** Widens the state a loop header already holds with the one a back edge delivers. */
export function widenState(
  oldState: FlowState,
  incoming: FlowState,
  caps: readonly RegCap[] | null = null,
  limit: number = WIDEN_CAP,
  thresholdsByReg: ReadonlyMap<number, WidenThresholds> | null = null,
  maxLenHi: number = profileLengthCap(),
  arch: ArchDescriptor = DEFAULT_ARCH,
): FlowState | null {
  if (oldState.lengthRegion !== incoming.lengthRegion) {
    return null;
  }
  const frame = widenFrame(oldState.frame, incoming.frame, limit);
  if (frame === null) {
    return null;
  }
  const lenCap = maxLenHi >= profileLengthCap() ? maxLenHi : profileLengthCap();
  const nextLenHi =
    incoming.lenHi > oldState.lenHi
      ? (incoming.lenHi <= lenCap ? lenCap : MAX_TRACKED)
      : oldState.lenHi;
  // Widen integer registers first so pointer walks can read the widened counter bounds.
  const regs: RegVal[] = new Array<RegVal>(oldState.regs.length);
  for (let i = 0; i < oldState.regs.length; i++) {
    const oldV = oldState.regs[i] as RegVal;
    const newV = joinVal(oldV, incoming.regs[i] as RegVal);
    if (oldV.tag === "int" && newV.tag === "int") {
      const regThresholds = thresholdsByReg === null ? null : (thresholdsByReg.get(i) ?? null);
      regs[i] = widenInt(oldV, newV, limit, regThresholds);
    } else if ((oldV.tag === "sint" || oldV.tag === "int") && newV.tag === "sint") {
      const regThresholds = thresholdsByReg === null ? null : (thresholdsByReg.get(i) ?? null);
      regs[i] = widenSInt(oldV.lo, oldV.hi, oldV.align, newV, limit, regThresholds, nextLenHi);
    } else if (newV.tag === "top" && newV.maxBitWidth !== undefined && effectiveMaxBitWidth(newV) > effectiveMaxBitWidth(oldV)) {
      regs[i] = topVal(newV.nonZeroWidth);
    } else if (oldV.tag === "ptr" && newV.tag === "ptr" && subsetPtrBases(oldV, newV)) {
      regs[i] = newV;
    } else if (newV.tag === "ptr") {
      if (ptrIsLocalStackOnly(newV)) {
        regs[i] = newV.offLo < -frame.rspOffset || newV.offHi > 0 ? topVal() : newV;
      } else if (newV.offLo < 0 || newV.offHi > MAX_TRACKED) {
        regs[i] = topVal();
      } else {
        regs[i] = newV;
      }
    } else {
      regs[i] = newV;
    }
  }
  for (let i = 0; i < oldState.regs.length; i++) {
    const oldV = oldState.regs[i] as RegVal;
    const newV = regs[i] as RegVal;
    if (oldV.tag === "ptr" && newV.tag === "ptr" && subsetPtrBases(oldV, newV)) {
      if (ptrIsLocalStackOnly(oldV) && ptrIsLocalStackOnly(newV)) {
        const walks = commonWalks(oldV.walks, newV.walks);
        const walkHi = walks.length > 0 ? walksUpperBound(walks, regs, nextLenHi) : null;
        regs[i] = widenLocalStackPtr(oldV, newV, frame.rspOffset, walkHi);
        continue;
      }
      // Fail closed on loop back edges: never clamp a negative or unbounded pointer offset up to 0.
      if (oldV.offLo < 0 || newV.offLo < 0 || oldV.offHi > MAX_TRACKED || newV.offHi > MAX_TRACKED) {
        regs[i] = topVal();
        continue;
      }
      const walks = commonWalks(oldV.walks, newV.walks);
      const offLo = newV.offLo < oldV.offLo ? 0 : oldV.offLo;
      const walkHi = walks.length > 0 ? walksUpperBound(walks, regs, nextLenHi) : null;
      let offHi: number;
      if (newV.offHi <= oldV.offHi) {
        offHi = oldV.offHi;
      } else if (walkHi !== null && newV.offHi <= walkHi) {
        offHi = walkHi;
      } else if (newV.offHi <= limit) {
        offHi = limit;
      } else {
        // Never clamp an unbounded pointer offset back down to `limit`.
        regs[i] = topVal();
        continue;
      }
      if (offHi < offLo || offHi > MAX_TRACKED) {
        regs[i] = topVal();
        continue;
      }
      const rel =
        oldV.maxOffMinusLen !== null &&
        newV.maxOffMinusLen !== null &&
        newV.maxOffMinusLen <= oldV.maxOffMinusLen
          ? oldV.maxOffMinusLen
          : null;
      regs[i] = ptrWalking(
        offLo,
        offHi,
        rel,
        walks,
        newV.base,
        oldV.nullable || newV.nullable,
        newV.bases,
        joinPtrAlign(oldV.align, newV.align),
        Math.min(ptrOffAlign(oldV), ptrOffAlign(newV)),
        Math.min(ptrAbsAlign(oldV), ptrAbsAlign(newV)),
      );
    }
  }
  if (caps !== null) {
    for (const cap of caps) {
      const index = cap.reg;
      if (index < 0) {
        continue;
      }
      const clamped = clampReg(regs[index] as RegVal, cap);
      if (clamped === null) {
        return null;
      }
      regs[index] = clamped;
    }
  }
  const widenedOut: FlowState = {
    regs,
    lenLo: incoming.lenLo < oldState.lenLo ? 0 : oldState.lenLo,
    lenHi: nextLenHi,
    lengthRegion: oldState.lengthRegion,
    regions: joinRegions(oldState.regions, incoming.regions),
    frame,
    flags: equalFlags(oldState.flags, incoming.flags) ? oldState.flags : null,
    written: joinWritten(oldState.written, incoming.written),
  };
  const wl = widenRegBounds(oldState.regLeq, incoming.regLeq);
  if (wl !== undefined) widenedOut.regLeq = wl;
  const wd = joinRegDiffs(oldState.regDiffs, incoming.regDiffs);
  if (wd !== undefined) widenedOut.regDiffs = wd;
  const ws = widenRegSumLen(oldState.regSumLen, incoming.regSumLen);
  if (ws !== undefined) widenedOut.regSumLen = ws;
  const wm = joinLenModMasks(oldState.lenModMasks, incoming.lenModMasks);
  if (wm !== undefined) widenedOut.lenModMasks = wm;
  const wg = joinNegLenGap(oldState.negLenGap, incoming.negLenGap);
  if (wg !== undefined) widenedOut.negLenGap = wg;
  if (oldState.dfUnknown === true || incoming.dfUnknown === true) widenedOut.dfUnknown = true;
  const wNonEsc = (oldState.nonEscapingRegs ?? 0) | (incoming.nonEscapingRegs ?? 0);
  if (wNonEsc !== 0) widenedOut.nonEscapingRegs = wNonEsc;
  sanitizeMultiBaseState(widenedOut, arch);
  return normalizeState(widenedOut);
}

function profileLengthCap(): number {
  return 4096;
}

/** True when every concrete value represented by `a` is also represented by `b` (`a <= b`). */
export function valLeq(a: RegVal, b: RegVal): boolean {
  if (b.tag === "top") {
    if (b.maxBitWidth !== undefined && effectiveMaxBitWidth(a) > b.maxBitWidth) {
      return false;
    }
    if (b.nonZeroWidth === undefined) return true;
    const aNz = effectiveNonZeroWidth(a);
    return aNz !== undefined && aNz <= b.nonZeroWidth;
  }
  if (a.tag === "top") return false;
  if (a.tag === "int" && b.tag === "ptr") {
    return a.lo === 0 && a.hi === 0 && b.nullable;
  }
  if (a.tag === "int" && b.tag === "sint") {
    return a.lo >= b.lo && a.hi <= b.hi && a.hi <= sintMax(b.width) && a.align >= b.align;
  }
  if (a.tag !== b.tag) return false;
  if (a.tag === "saved" && b.tag === "saved") {
    return a.origReg === b.origReg;
  }
  if (a.tag === "sint" && b.tag === "sint") {
    return a.width === b.width && a.lo >= b.lo && a.hi <= b.hi && a.align >= b.align;
  }
  if (a.tag === "int" && b.tag === "int") {
    if (a.lo < b.lo || a.hi > b.hi) return false;
    if (b.minMinusLen !== null && (a.minMinusLen === null || a.minMinusLen < b.minMinusLen)) return false;
    if (b.maxMinusLen !== null && (a.maxMinusLen === null || a.maxMinusLen > b.maxMinusLen)) return false;
    if (a.align < b.align) return false;
    if (b.nonZeroWidth !== undefined) {
      const aNz = effectiveNonZeroWidth(a);
      if (aNz === undefined || aNz > b.nonZeroWidth) return false;
    }
    if (b.scaledMaxMinusLen !== undefined) {
      if (
        a.scaledMaxMinusLen === undefined ||
        a.scaledMaxMinusLen.scale !== b.scaledMaxMinusLen.scale ||
        a.scaledMaxMinusLen.max > b.scaledMaxMinusLen.max
      ) {
        return false;
      }
    }
    return true;
  }
  if (a.tag === "ptr" && b.tag === "ptr") {
    if (!subsetPtrBases(a, b)) return false;
    if (a.nullable && !b.nullable) return false;
    if (a.offLo < b.offLo || a.offHi > b.offHi) return false;
    if (ptrOffAlign(a) < ptrOffAlign(b)) return false;
    if (ptrAbsAlign(a) < ptrAbsAlign(b)) return false;
    if ((a.align ?? MAX_ALIGN) < (b.align ?? MAX_ALIGN)) return false;
    if (b.maxOffMinusLen !== null && (a.maxOffMinusLen === null || a.maxOffMinusLen > b.maxOffMinusLen)) return false;
    for (const bw of b.walks) {
      let matched = false;
      for (const aw of a.walks) {
        if (
          aw.reg === bw.reg &&
          aw.reg2 === bw.reg2 &&
          aw.coeff === bw.coeff &&
          aw.lenScale === bw.lenScale &&
          aw.sum === bw.sum
        ) {
          matched = true;
          break;
        }
      }
      if (!matched) return false;
    }
    return true;
  }
  return false;
}

function slotsLeq(
  a: ReadonlyMap<number, FrameSlot>,
  b: ReadonlyMap<number, FrameSlot>,
): boolean {
  for (const [depth, x] of a.entries()) {
    const y = b.get(depth) ?? LOCAL_SLOT;
    if (y.kind === "local" && x.kind === "savedReg") {
      return false;
    }
    if (x.kind === "spill" && x.nonEscaping === true) {
      if (y.kind !== "spill" || y.nonEscaping !== true || (y.width ?? 8) < (x.width ?? 8)) {
        return false;
      }
    }
  }
  for (const [depth, y] of b.entries()) {
    if (y.kind === "local") continue;
    const x = a.get(depth) ?? LOCAL_SLOT;
    if (y.kind === "savedReg") {
      if (x.kind !== "savedReg" || x.origReg !== y.origReg) return false;
      continue;
    }
    if (y.kind === "savedSimd") {
      if (x.kind !== "savedSimd" || x.simdReg !== y.simdReg || x.width !== y.width) return false;
      continue;
    }
    if (y.nonEscaping === true && isBareTopVal(y.value)) {
      continue;
    }
    if (x.kind !== "spill" || (x.width ?? 8) !== (y.width ?? 8) || !valLeq(x.value, y.value)) {
      return false;
    }
  }
  return true;
}

/** True when frame `a` is contained in frame `b` (`a <= b`). */
export function frameLeq(a: FrameState, b: FrameState): boolean {
  if (
    a.rspOffset !== b.rspOffset ||
    a.frameAlloc > b.frameAlloc ||
    a.pushes !== b.pushes ||
    !equalDepths(a.pushedDepths, b.pushedDepths)
  ) {
    return false;
  }
  if (b.fpAnchorDepth !== undefined && a.fpAnchorDepth !== b.fpAnchorDepth) {
    return false;
  }
  if (a.dirtySimdRegs !== undefined) {
    for (let i = 0; i < a.dirtySimdRegs.length; i++) {
      const r = a.dirtySimdRegs[i] as string;
      if (b.dirtySimdRegs === undefined || b.dirtySimdRegs.indexOf(r) < 0) {
        return false;
      }
    }
  }
  const resA = a.entryStackResidue ?? "mod16_8";
  const resB = b.entryStackResidue ?? "mod16_8";
  if (resB !== "mod8_any" && resA !== resB) {
    return false;
  }
  if (!slotsLeq(a.slots, b.slots)) {
    return false;
  }
  if (a.dynamicAlign !== undefined || b.dynamicAlign !== undefined) {
    const da = a.dynamicAlign;
    const db = b.dynamicAlign;
    if (
      da === undefined ||
      db === undefined ||
      da.align !== db.align ||
      da.slackBytes !== db.slackBytes ||
      da.preAlignRspOffset !== db.preAlignRspOffset ||
      da.alignedLocalOffset !== db.alignedLocalOffset ||
      !slotsLeq(da.slots, db.slots)
    ) {
      return false;
    }
  }
  return true;
}

/** True when every concrete state described by `a` is also described by `b` (`a <= b`). */
export function stateLeq(a: FlowState, b: FlowState): boolean {
  if (a.lengthRegion !== b.lengthRegion) return false;
  if (a.lenLo < b.lenLo || a.lenHi > b.lenHi) return false;
  if (!equalRegions(a.regions, b.regions)) return false;
  if (!frameLeq(a.frame, b.frame)) return false;
  if (b.flags !== null && !equalFlags(a.flags, b.flags)) return false;
  if (a.regs.length !== b.regs.length) return false;
  for (let i = 0; i < a.regs.length; i++) {
    if (!valLeq(a.regs[i] as RegVal, b.regs[i] as RegVal)) return false;
  }
  if (!regBoundsLeq(a.regLeq, b.regLeq)) return false;
  if (!regDiffsLeq(a.regDiffs, b.regDiffs)) return false;
  if (!regSumLenLeq(a.regSumLen, b.regSumLen)) return false;
  // `stateLeq(a, b)` says `a` carries at least what `b` carries (`regBoundsLeq` returns true for an
  // empty `b`), so the mask check runs the same direction: every mask of `b` must survive in `a`.
  if (!lenModMasksLeq(b.lenModMasks, a.lenModMasks)) return false;
  if (!negLenGapLeq(a.negLenGap, b.negLenGap)) return false;
  if (a.dfUnknown === true && b.dfUnknown !== true) return false;
  if (((a.nonEscapingRegs ?? 0) & ~(b.nonEscapingRegs ?? 0)) !== 0) return false;
  return true;
}

export type PtrWalkBoundsResult = {
  readonly offLo: number;
  readonly offHi: number;
  readonly maxOffMinusLen: number | null;
};

/**
 * Tightens a pointer's offset interval and length-relative upper bound `off - (scale * L + bias)`
 * using every active affine `Walk` on `value`.
 */
export function ptrWalkBounds(
  state: FlowState,
  value: PtrVal,
  related: boolean,
  scale: number = 1,
  bias: number = 0,
): PtrWalkBoundsResult {
  let offLo = value.offLo;
  let offHi = value.offHi;
  let maxOffMinusLen =
    related && scale === 1 && value.maxOffMinusLen !== null && Number.isSafeInteger(value.maxOffMinusLen - bias)
      ? value.maxOffMinusLen - bias
      : null;
  for (let wi = 0; wi < value.walks.length; wi++) {
    const walk = value.walks[wi]!;
    if (walk.lenScale > 0 && !related) {
      continue;
    }
    const index = walk.reg;
    if (index < 0 || index >= state.regs.length) {
      continue;
    }
    const counter = state.regs[index] as RegVal;
    if (!isInt(counter)) {
      continue;
    }
    let counter2: IntVal | null = null;
    if (walk.reg2 >= 0) {
      if (walk.reg2 >= state.regs.length) continue;
      const c2 = state.regs[walk.reg2] as RegVal;
      if (!isInt(c2)) continue;
      counter2 = c2;
    }
    const interval = evalWalkInterval(walk, counter, state.lenLo, state.lenHi, counter2);
    if (interval === null) {
      continue;
    }
    if (walk.reg2 >= 0) {
      if (related && walk.lenScale === scale && walk.coeff === 1 && counter2 !== null) {
        const rel = walk.sum - counter.lo - counter2.lo - bias;
        if (Number.isSafeInteger(rel) && (maxOffMinusLen === null || rel < maxOffMinusLen)) {
          maxOffMinusLen = rel;
        }
      }
    } else if (walk.coeff > 0) {
      if (related && walk.lenScale === scale) {
        const prod = walk.coeff * counter.lo;
        const rel = walk.sum - prod - bias;
        if (Number.isSafeInteger(prod) && Number.isSafeInteger(rel)) {
          if (maxOffMinusLen === null || rel < maxOffMinusLen) {
            maxOffMinusLen = rel;
          }
        }
      }
    } else {
      const m = -walk.coeff;
      if (related && walk.lenScale === 0 && m === scale && counter.maxMinusLen !== null) {
        const prod = m * counter.maxMinusLen;
        const rel = walk.sum + prod - bias;
        if (Number.isSafeInteger(prod) && Number.isSafeInteger(rel)) {
          if (maxOffMinusLen === null || rel < maxOffMinusLen) {
            maxOffMinusLen = rel;
          }
        }
      }
    }
    if (interval.lo > offLo) {
      offLo = interval.lo;
    }
    if (interval.hi < offHi) {
      offHi = interval.hi;
    }
  }
  return { offLo, offHi, maxOffMinusLen };
}

export type SubSliceCheckResult =
  | { readonly ok: true; readonly walked: PtrWalkBoundsResult }
  | {
      readonly ok: false;
      readonly kind: "unreachable" | "underflow" | "capacity" | "unproven";
      readonly walked: PtrWalkBoundsResult;
    };

/**
 * Proves that a sub-slice `[ptr.off, ptr.off + span)` stays within both the runtime length
 * and declared upper capacity of `candidateBase`'s `region`, reusing pointer affine walks,
 * `regSumLen`, `regLeq`, and length-relative bounds (`maxOffMinusLen`, `spanMaxMinusLen`).
 */
export function provePtrSubSliceInRegion(
  state: FlowState,
  ptr: PtrVal,
  candidateBase: string,
  region: { readonly lenLo: number; readonly lenHi: number; readonly related: boolean; readonly scale: number; readonly bias: number },
  spanLo: number,
  spanHi: number,
  spanMaxMinusLen: number | null,
  spanRegIdx: number = -1,
  spanScale: number = 1,
  spanBias: number = 0,
): SubSliceCheckResult {
  const walked = ptrWalkBounds(state, ptr, region.related, region.scale, region.bias);
  if (walked.offLo > walked.offHi) {
    return { ok: false, kind: "unreachable", walked };
  }
  if (walked.offLo < 0) {
    return { ok: false, kind: "underflow", walked };
  }
  if (spanLo < 0 || spanHi < spanLo) {
    return { ok: false, kind: "unproven", walked };
  }

  const fitsRelCap = (slack: number): boolean => {
    if (!region.related || !Number.isSafeInteger(slack) || slack > 0) return false;
    const scaled = region.scale * state.lenHi;
    if (!Number.isSafeInteger(scaled)) return false;
    const maxEnd = scaled + region.bias + slack;
    return Number.isSafeInteger(maxEnd) && maxEnd <= region.lenHi;
  };

  if (spanHi === 0) {
    if (
      walked.offHi <= region.lenHi ||
      (walked.maxOffMinusLen !== null && fitsRelCap(walked.maxOffMinusLen))
    ) {
      return { ok: true, walked };
    }
    return { ok: false, kind: "capacity", walked };
  }

  const endHi = walked.offHi + spanHi;
  if (Number.isSafeInteger(endHi) && endHi <= region.lenLo && endHi <= region.lenHi) {
    return { ok: true, walked };
  }

  // Pointer relative bound: `off <= scale * L + bias + maxOffMinusLen`, so `off + span <= ... + spanHi`.
  if (
    walked.maxOffMinusLen !== null &&
    Number.isSafeInteger(walked.maxOffMinusLen + spanHi) &&
    fitsRelCap(walked.maxOffMinusLen + spanHi)
  ) {
    return { ok: true, walked };
  }

  // Span relative bound: `span <= L + spanMaxMinusLen` and `off <= walked.offHi`.
  if (
    region.related &&
    region.scale === 1 &&
    spanMaxMinusLen !== null &&
    Number.isSafeInteger(walked.offHi + spanMaxMinusLen - region.bias) &&
    fitsRelCap(walked.offHi + spanMaxMinusLen - region.bias)
  ) {
    return { ok: true, walked };
  }

  // Relational walk & `regSumLen` bounds (single proven base only).
  if (
    !ptrIsAmbiguous(ptr) &&
    ptr.base === candidateBase &&
    spanRegIdx >= 0 &&
    spanRegIdx < state.regs.length &&
    spanScale >= 1 &&
    spanBias >= 0
  ) {
    const spanRegVal = state.regs[spanRegIdx] as RegVal;
    if (isInt(spanRegVal)) {
      for (let wi = 0; wi < ptr.walks.length; wi++) {
        const walk = ptr.walks[wi]!;
        if (walk.reg < 0 || walk.reg >= state.regs.length) continue;
        const wVal = state.regs[walk.reg] as RegVal;
        if (!isInt(wVal)) continue;

        if (walk.reg2 < 0 && walk.coeff > 0 && spanScale <= walk.coeff) {
          // Countdown walk: `off + walk.coeff * v(walk.reg) == walk.lenScale * L + walk.sum`.
          const gap = spanRegIdx === walk.reg ? 0 : findRegBound(state, spanRegIdx, walk.reg);
          if (gap !== null && gap >= 0) {
            const gapScaled = walk.coeff * gap;
            const rhs = walk.sum - gapScaled + spanBias;
            if (Number.isSafeInteger(gapScaled) && Number.isSafeInteger(rhs)) {
              if (walk.lenScale === 0) {
                if (rhs <= region.lenLo && rhs <= region.lenHi) {
                  return { ok: true, walked };
                }
              } else if (region.related && walk.lenScale === region.scale) {
                if (fitsRelCap(rhs - region.bias)) {
                  return { ok: true, walked };
                }
              }
            }
          }
        } else if (
          walk.reg2 < 0 &&
          walk.lenScale === 0 &&
          walk.coeff < 0 &&
          region.related &&
          state.regSumLen !== undefined
        ) {
          // Count-up walk `off == m * v(walk.reg) + walk.sum` combined with `v(walk.reg) + v(other) <= L + slack`.
          const m = -walk.coeff;
          if (m === region.scale && spanScale <= m) {
            for (let si = 0; si < state.regSumLen.length; si++) {
              const rs = state.regSumLen[si]!;
              if (rs.a !== walk.reg && rs.b !== walk.reg) continue;
              const otherReg = rs.a === walk.reg ? rs.b : rs.a;
              if (otherReg < 0 || otherReg >= state.regs.length) continue;
              const otherVal = state.regs[otherReg] as RegVal;
              if (!isInt(otherVal)) continue;
              const gap = spanRegIdx === otherReg ? 0 : findRegBound(state, spanRegIdx, otherReg);
              if (gap !== null && gap >= 0) {
                const slack = m * (rs.slack - gap) + walk.sum + spanBias - region.bias;
                if (Number.isSafeInteger(slack) && fitsRelCap(slack)) {
                  return { ok: true, walked };
                }
              }
            }
          }
        } else if (
          walk.reg2 >= 0 &&
          walk.reg2 < state.regs.length &&
          walk.coeff === 1 &&
          walk.lenScale === 1 &&
          region.related &&
          region.scale === 1 &&
          spanScale <= 1
        ) {
          // Two-register exact walk: `off + v(walk.reg) + v(walk.reg2) == L + walk.sum`.
          const wVal2 = state.regs[walk.reg2] as RegVal;
          if (isInt(wVal2)) {
            const gap1 = spanRegIdx === walk.reg ? 0 : findRegBound(state, spanRegIdx, walk.reg);
            if (gap1 !== null && gap1 >= 0) {
              const slack = walk.sum - wVal2.lo - gap1 + spanBias - region.bias;
              if (Number.isSafeInteger(slack) && fitsRelCap(slack)) {
                return { ok: true, walked };
              }
            }
            const gap2 = spanRegIdx === walk.reg2 ? 0 : findRegBound(state, spanRegIdx, walk.reg2);
            if (gap2 !== null && gap2 >= 0) {
              const slack = walk.sum - wVal.lo - gap2 + spanBias - region.bias;
              if (Number.isSafeInteger(slack) && fitsRelCap(slack)) {
                return { ok: true, walked };
              }
            }
          }
        }
      }
    }
  }

  if (!Number.isSafeInteger(endHi) || endHi > region.lenHi) {
    return { ok: false, kind: "capacity", walked };
  }
  return { ok: false, kind: "unproven", walked };
}

export function equalState(a: FlowState, b: FlowState): boolean {
  if (a.lenLo !== b.lenLo || a.lenHi !== b.lenHi) return false;
  if (a.lengthRegion !== b.lengthRegion || !equalRegions(a.regions, b.regions)) return false;
  if (!equalFlags(a.flags, b.flags) || !equalFrame(a.frame, b.frame)) return false;
  if ((a.dfUnknown === true) !== (b.dfUnknown === true)) return false;
  if ((a.nonEscapingRegs ?? 0) !== (b.nonEscapingRegs ?? 0)) return false;
  if (a.regs.length !== b.regs.length) return false;
  if (a.written.length !== b.written.length) return false;
  for (let i = 0; i < a.written.length; i++) {
    if ((a.written[i] === true) !== (b.written[i] === true)) return false;
  }
  for (let i = 0; i < a.regs.length; i++) {
    if (!equalVal(a.regs[i] as RegVal, b.regs[i] as RegVal)) return false;
  }
  if (!equalRegBounds(a.regLeq, b.regLeq)) return false;
  if (!equalRegDiffs(a.regDiffs, b.regDiffs)) return false;
  if (!equalRegSumLen(a.regSumLen, b.regSumLen)) return false;
  if (!equalLenModMasks(a.lenModMasks, b.lenModMasks)) return false;
  if (!negLenGapLeq(a.negLenGap, b.negLenGap) || !negLenGapLeq(b.negLenGap, a.negLenGap)) return false;
  return true;
}
