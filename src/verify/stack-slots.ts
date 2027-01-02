/**
 * Shared byte-interval stack-slot foundation for native verifiers (`domain.ts`,
 * `bounds.ts`, `transfer.ts`, `transfer-ir.ts`, and downstream catalog/stack passes).
 *
 * Stack bytes below entry `rsp`/`sp` are addressed by positive byte depths:
 * byte `entry_sp - d` has depth `d >= 1`. An access `[sp + disp]` of `width`
 * bytes at current stack depth `rspOffset` covers the inclusive byte interval
 * `[lo, hi]` where `hi = rspOffset - disp` and `lo = hi - width + 1`.
 *
 * Precedent:
 * - Uniform frame byte budget without an artificial push-count ceiling: System V AMD64 ABI
 *   §3.2.2, LLVM `MachineFrameInfo` / GCC `-Wframe-larger-than`, Linux eBPF `MAX_BPF_STACK`.
 * - High-water `frameAlloc` join (`Math.max`) for stack-budget accounting only: standard
 *   monotone max-depth dataflow lattice (Kildall 1973; Cousot & Cousot 1977).
 * - Exact byte-interval spill tracking with overlap invalidation and red-zone clearing on
 *   calls: LLVM `MachineFrameInfo` byte-range slot aliasing and Linux eBPF stack-slot
 *   byte-granularity verifier semantics.
 */

/**
 * Maximum tracked non-saved spill intervals per stack frame
 * (local engineering choice to bound abstract-state size on large frames).
 */
export const MAX_TRACKED_SPILL_SLOTS = 128;

/** Inclusive stack-depth byte interval `[lo, hi]` below entry `rsp`/`sp` (`1 <= lo <= hi`). */
export type StackByteInterval = {
  readonly lo: number;
  readonly hi: number;
};

/** Structural minimum shape for a frame slot stored in a depth-keyed slot map. */
export type StackSlotEntry = {
  readonly kind: "savedReg" | "savedSimd" | "spill" | "local";
  readonly width?: number;
};

/** Generic byte-interval spill entry reusable by verifiers with their own value domain. */
export type ByteIntervalSpill<V> = {
  readonly lo: number;
  readonly hi: number;
  readonly value: V;
};

/** Inclusive depth interval `[lo, hi]` for `[sp + disp]` of `width` bytes at `rspOffset`. */
export function stackAccessRange(rspOffset: number, disp: number, width: number): StackByteInterval {
  const hi = rspOffset - disp;
  return { lo: hi - width + 1, hi };
}

/** Exact inclusive depth interval `[lo, hi]` for a slot keyed at `depthHi` with `width` bytes. */
export function stackSlotInterval(depthHi: number, width: number = 8): StackByteInterval {
  return { lo: depthHi - width + 1, hi: depthHi };
}

/** True iff inclusive byte intervals `[aLo, aHi]` and `[bLo, bHi]` share at least one byte. */
export function stackIntervalsOverlap(aLo: number, aHi: number, bLo: number, bHi: number): boolean {
  return aLo <= bHi && bLo <= aHi;
}

/** True iff `[lo, hi]` lies completely inside the live allocated frame `[1, rspOffset]`. */
export function isInLiveStackFrame(lo: number, hi: number, rspOffset: number): boolean {
  return lo >= 1 && hi >= lo && hi <= rspOffset;
}

/** True iff `[lo, hi]` lies completely inside the red zone `[rspOffset + 1, rspOffset + redZoneBytes]`. */
export function isInStackRedZone(lo: number, hi: number, rspOffset: number, redZoneBytes: number): boolean {
  return redZoneBytes > 0 && lo >= rspOffset + 1 && hi >= lo && hi <= rspOffset + redZoneBytes;
}

/** True iff `[lo, hi]` lies strictly inside either the live frame or the red zone (never straddling). */
export function isTrackableStackInterval(
  lo: number,
  hi: number,
  rspOffset: number,
  redZoneBytes: number,
): boolean {
  return isInLiveStackFrame(lo, hi, rspOffset) || isInStackRedZone(lo, hi, rspOffset, redZoneBytes);
}

/**
 * High-water stack-budget join for `frameAlloc` ONLY.
 * Never use the result for live `rspOffset`, live slot bounds, or slot initializedness.
 */
export function joinFrameAllocHighWater(a: number, b: number): number {
  return a > b ? a : b;
}

/** Deletes every `spill` and `savedSimd` slot in `slots` whose byte interval overlaps `[lo, hi]`. */
export function invalidateOverlappingSpillSlots<S extends StackSlotEntry>(
  slots: Map<number, S>,
  lo: number,
  hi: number,
): void {
  if (slots.size === 0) return;
  const toDelete: number[] = [];
  for (const [depthHi, slot] of slots.entries()) {
    if (slot.kind !== "spill" && slot.kind !== "savedSimd") continue;
    const slotLo = depthHi - (slot.width ?? 8) + 1;
    if (stackIntervalsOverlap(slotLo, depthHi, lo, hi)) {
      toDelete.push(depthHi);
    }
  }
  for (let i = 0; i < toDelete.length; i++) {
    slots.delete(toDelete[i] as number);
  }
}

/**
 * Deletes every slot extending deeper than `rspOffset` (red-zone and released frame bytes).
 * Soundly clears red-zone spills and saved SIMD slots across calls and frame releases (`add rsp` / `pop`).
 */
export function clobberSpillSlotsBelowRsp<S extends StackSlotEntry>(
  slots: Map<number, S>,
  rspOffset: number,
): void {
  if (slots.size === 0) return;
  const toDelete: number[] = [];
  for (const depthHi of slots.keys()) {
    if (depthHi > rspOffset) {
      toDelete.push(depthHi);
    }
  }
  for (let i = 0; i < toDelete.length; i++) {
    slots.delete(toDelete[i] as number);
  }
}

/**
 * Deletes any `spill` or `savedSimd` slot that straddles the live-frame / red-zone boundary `rspOffset`
 * after downward stack allocation (`sub rsp, imm`).
 */
export function clobberStraddlingSpillSlots<S extends StackSlotEntry>(
  slots: Map<number, S>,
  rspOffset: number,
): void {
  if (slots.size === 0) return;
  const toDelete: number[] = [];
  for (const [depthHi, slot] of slots.entries()) {
    if (slot.kind !== "spill" && slot.kind !== "savedSimd") continue;
    const slotLo = depthHi - (slot.width ?? 8) + 1;
    if (slotLo <= rspOffset && depthHi > rspOffset) {
      toDelete.push(depthHi);
    }
  }
  for (let i = 0; i < toDelete.length; i++) {
    slots.delete(toDelete[i] as number);
  }
}

/** Deletes every `spill` and `savedSimd` slot while preserving all `savedReg` slots. */
export function clobberAllSpillSlots<S extends StackSlotEntry>(slots: Map<number, S>): void {
  if (slots.size === 0) return;
  const toDelete: number[] = [];
  for (const [depthHi, slot] of slots.entries()) {
    if (slot.kind === "spill" || slot.kind === "savedSimd") {
      toDelete.push(depthHi);
    }
  }
  for (let i = 0; i < toDelete.length; i++) {
    slots.delete(toDelete[i] as number);
  }
}

/** Returns the first `savedReg` slot whose byte interval overlaps `[lo, hi]`, or null. */
export function findOverlappingSavedRegSlot<S extends StackSlotEntry>(
  slots: ReadonlyMap<number, S>,
  lo: number,
  hi: number,
): { depthHi: number; slot: S } | null {
  if (slots.size === 0) return null;
  for (const [depthHi, slot] of slots.entries()) {
    if (slot.kind !== "savedReg") continue;
    const slotLo = depthHi - (slot.width ?? 8) + 1;
    if (stackIntervalsOverlap(slotLo, depthHi, lo, hi)) {
      return { depthHi, slot };
    }
  }
  return null;
}

/** Reads the `spill` slot matching exact byte interval `[lo, hi]`, or null on any width/depth mismatch. */
export function readExactSpillSlot<S extends StackSlotEntry>(
  slots: ReadonlyMap<number, S>,
  lo: number,
  hi: number,
): S | null {
  if (hi < lo) return null;
  const slot = slots.get(hi);
  if (slot === undefined || slot.kind !== "spill") return null;
  const width = hi - lo + 1;
  if ((slot.width ?? 8) !== width) return null;
  return slot;
}

/** Reads the `savedSimd` slot matching exact byte interval `[lo, hi]`, or null on any width/depth mismatch. */
export function readExactSavedSimdSlot<S extends StackSlotEntry>(
  slots: ReadonlyMap<number, S>,
  lo: number,
  hi: number,
): S | null {
  if (hi < lo) return null;
  const slot = slots.get(hi);
  if (slot === undefined || slot.kind !== "savedSimd") return null;
  const width = hi - lo + 1;
  if ((slot.width ?? 0) !== width) return null;
  return slot;
}

/** Counts tracked `spill` slots in `slots`, optionally exempting special slots (e.g. saved registers). */
export function countTrackedSpillSlots<S extends StackSlotEntry>(
  slots: ReadonlyMap<number, S>,
  isExempt?: (slot: S) => boolean,
): number {
  let count = 0;
  for (const slot of slots.values()) {
    if (slot.kind !== "spill") continue;
    if (isExempt !== undefined && isExempt(slot)) continue;
    count += 1;
  }
  return count;
}

/**
 * Generic byte-interval spill map helpers keyed by `hi` (pairwise-disjoint invariant),
 * reusable directly by verifiers with custom value domains (such as `catalog/verify.ts`).
 */
export function invalidateGenericSpillIntervals<V>(
  spills: Map<number, ByteIntervalSpill<V>>,
  lo: number,
  hi: number,
): void {
  if (spills.size === 0) return;
  const toDelete: number[] = [];
  for (const [keyHi, entry] of spills.entries()) {
    if (stackIntervalsOverlap(entry.lo, entry.hi, lo, hi)) {
      toDelete.push(keyHi);
    }
  }
  for (let i = 0; i < toDelete.length; i++) {
    spills.delete(toDelete[i] as number);
  }
}

export function setGenericSpillInterval<V>(
  spills: Map<number, ByteIntervalSpill<V>>,
  lo: number,
  hi: number,
  value: V,
  maxSlots: number = MAX_TRACKED_SPILL_SLOTS,
): void {
  invalidateGenericSpillIntervals(spills, lo, hi);
  if (hi < lo || lo < 1) return;
  if (spills.size < maxSlots) {
    spills.set(hi, { lo, hi, value });
  }
}

export function readGenericSpillInterval<V>(
  spills: ReadonlyMap<number, ByteIntervalSpill<V>>,
  lo: number,
  hi: number,
): V | null {
  const entry = spills.get(hi);
  if (entry === undefined || entry.lo !== lo || entry.hi !== hi) return null;
  return entry.value;
}

export function clobberGenericSpillsBelowRsp<V>(
  spills: Map<number, ByteIntervalSpill<V>>,
  rspOffset: number,
): void {
  if (spills.size === 0) return;
  const toDelete: number[] = [];
  for (const [keyHi, entry] of spills.entries()) {
    if (entry.hi > rspOffset) {
      toDelete.push(keyHi);
    }
  }
  for (let i = 0; i < toDelete.length; i++) {
    spills.delete(toDelete[i] as number);
  }
}
