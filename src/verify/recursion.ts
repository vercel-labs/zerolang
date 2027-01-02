/**
 * Fail-closed bounded recursion certification (x86-64 and AArch64).
 *
 * Precedent: Floyd (1967) well-founded ranking functions over non-negative integers.
 *
 * A routine may participate in direct or mutual recursion only when:
 *   1. Its contract declares `abi.recursion` with either a single non-negative integer
 *      `measure_reg` or an interval difference `measure_expr: { op: "sub", hi_reg, lo_reg }`,
 *      plus `max_depth` (and every member of a mutual cycle declares the same `max_depth` and
 *      measure kind).
 *   2. Every recursive call / tail-call edge enters at offset 0 and proves both non-negativity
 *      (`measure_call >= 0`) and strict well-founded decrease (`measure_call <= M_0 - 1`, or
 *      logarithmic bit-shrinking `measure_call <= floor(M_0 / 2^k)` / `ceil(M_0 / 2)`).
 *   3. Worst-case nested call depth fits inside `max_depth` (linear `measure_call <= max_depth - 1`,
 *      or logarithmic `1 + ceil(bits(measure_call) / k) <= max_depth`, with total simultaneous
 *      activations explicitly counting the base activation).
 *   4. Worst-case stack consumption across the SCC (base activation + non-tail calls, without
 *      requiring identical frame sizes across asymmetric mutual recursion) fits inside both
 *      `callerContract.abi.stack_bytes` and `profile.maxStackBytes`.
 *
 * Spilled measure slots on the stack are invalidated on any overlapping stack write, any stack
 * deallocation below live `sp`/`rsp`, and any non-stack store unless `bounds.ts` proves the
 * store targets a writable, non-null non-stack region strictly disjoint from the stack.
 *
 * Any recursion lacking a contract declaration, strict measure decrease, non-negativity,
 * depth bound, or stack budget fails closed.
 */
import { archGprIndex, archNormalizeReg, type ArchDescriptor } from "../arch/descriptor.ts";
import type { DecodedInsn, MemAccess } from "../arch/insn.ts";
import type { IntParam, RecursionMeasureExpr, RecursionSpec, RoutineContract } from "../catalog/schema.ts";
import type { CallTarget } from "./calls.ts";
import { callWritesRegs } from "./calls.ts";
import type { Cfg, Violation } from "./cfg.ts";
import { findRegBound, isInt, MAX_TRACKED, type FlowState, type RegVal } from "./domain.ts";
import type { LeafProfile } from "./isa-profile.ts";

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

export type ProvedRecursionEdgeWitness = {
  readonly targetRangeId: string;
  readonly kind: "call" | "tail_call";
  readonly measureId: string;
  /** Proved source-measure decrement (`>= 1` on `measureId`); checked linking uses `max_depth` call steps for stack budgeting. */
  readonly rankDecrease: number;
  readonly callStackBytes: number;
};

export type BoundedRecursionResult =
  | {
      ok: true;
      maxDepth: number;
      totalStackBytes: number;
      recursiveCallSites: number;
      edgeWitnesses: readonly ProvedRecursionEdgeWitness[];
    }
  | { ok: false; violation: Violation };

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

/** Exact binary bit-length of a non-negative safe integer (`bitLength(0) === 0`, `bitLength(1) === 1`, ...). */
function bitLength(v: number): number {
  if (v <= 0) return 0;
  let bits = 0;
  let cur = Math.floor(v);
  while (cur > 0) {
    bits += 1;
    cur = Math.floor(cur / 2);
  }
  return bits;
}

function isFullWidthGprDef(insn: DecodedInsn): boolean {
  return (
    (insn.opWidth === 64 && insn.dstSubReg === "full64") ||
    (insn.opWidth === 32 && insn.dstSubReg === "low32")
  );
}

function isExactWidthValue(opWidth: number, val: RegVal): boolean {
  return opWidth === 64 || (opWidth === 32 && isInt(val) && val.lo >= 0 && val.hi <= 0xffffffff);
}

function maxWidthLimit(opWidth: number): number {
  return opWidth === 32 ? 0xffffffff : MAX_TRACKED;
}

function firstNonStackGpr(arch: ArchDescriptor, regs: readonly string[]): string | null {
  for (let i = 0; i < regs.length; i++) {
    const norm = archNormalizeReg(arch, regs[i] as string);
    if (norm !== arch.stackReg && archGprIndex(arch, norm) >= 0) {
      return norm;
    }
  }
  return null;
}

function isStackDirectMem(m: MemAccess, arch: ArchDescriptor): boolean {
  return !m.ripRelative && m.base !== null && archNormalizeReg(arch, m.base) === arch.stackReg && m.index === null;
}

function isStackSpArith(insn: DecodedInsn, arch: ArchDescriptor): boolean {
  if (insn.dstReg === null || archNormalizeReg(arch, insn.dstReg) !== arch.stackReg || insn.memAccess.length !== 0) {
    return false;
  }
  return true;
}

function applySpArithInvalidation<T extends { width: number }>(
  slots: Map<number, T>,
  insn: DecodedInsn,
  rspDepth: number,
  arch: ArchDescriptor,
): void {
  const op = insn.opName;
  const x64Form = insn.srcReg === null;
  const arm64Form =
    insn.srcReg !== null &&
    archNormalizeReg(arch, insn.srcReg) === arch.stackReg &&
    insn.srcReg2 === null &&
    !insn.operandModifier &&
    insn.opWidth === 64;
  if ((x64Form || arm64Form) && insn.immediate !== null && insn.immediate >= 0) {
    if (op === "add") {
      const newRspDepth = rspDepth - insn.immediate;
      invalidateSlotsBelowRsp(slots, -newRspDepth);
      return;
    }
    if (op === "sub") {
      invalidateSlotsBelowRsp(slots, -rspDepth);
      return;
    }
  }
  slots.clear();
}

function invalidateOverlappingSlots<T extends { width: number }>(
  slots: Map<number, T>,
  writeOff: number,
  writeWidth: number,
): void {
  const writeEnd = writeOff + writeWidth;
  const toDelete: number[] = [];
  for (const [slotOff, slot] of slots.entries()) {
    const slotEnd = slotOff + slot.width;
    if (writeOff < slotEnd && slotOff < writeEnd) {
      toDelete.push(slotOff);
    }
  }
  for (let i = 0; i < toDelete.length; i++) {
    slots.delete(toDelete[i] as number);
  }
}

function invalidateSlotsBelowRsp<T extends { width: number }>(
  slots: Map<number, T>,
  minValidOff: number,
): void {
  const toDelete: number[] = [];
  for (const [slotOff] of slots.entries()) {
    if (slotOff < minValidOff) {
      toDelete.push(slotOff);
    }
  }
  for (let i = 0; i < toDelete.length; i++) {
    slots.delete(toDelete[i] as number);
  }
}

/**
 * Invalidates stack slots on memory writes:
 *  - Direct `[sp/rsp + disp]` writes invalidate only overlapping byte intervals.
 *  - Non-stack writes preserve stack slots ONLY when `bounds.ts` proved the write stays
 *    strictly inside a writable, non-null non-stack region disjoint from the stack; otherwise
 *    all tracked stack slots are cleared fail-closed.
 */
function invalidateOnMemWrites<T extends { width: number }>(
  slots: Map<number, T>,
  insn: DecodedInsn,
  rspDepth: number,
  arch: ArchDescriptor,
  provablyDisjointNonStackWrites: ReadonlySet<number> | null,
): void {
  for (let mi = 0; mi < insn.memAccess.length; mi++) {
    const m = insn.memAccess[mi]!;
    if (m.kind === "read") continue;
    if (isStackDirectMem(m, arch)) {
      const writeOff = m.disp - rspDepth;
      invalidateOverlappingSlots(slots, writeOff, m.width);
    } else if (provablyDisjointNonStackWrites !== null && provablyDisjointNonStackWrites.has(insn.offset)) {
      continue;
    } else {
      slots.clear();
      break;
    }
  }
}

function applyPreIndexSpUpdate<T extends { width: number }>(
  slots: Map<number, T>,
  insn: DecodedInsn,
  rspDepth: number,
  arch: ArchDescriptor,
): number {
  if (
    insn.writeback === "pre" &&
    insn.memAccess.length > 0 &&
    isStackDirectMem(insn.memAccess[0]!, arch)
  ) {
    const newRspDepth = rspDepth - insn.stackDelta;
    if (insn.stackDelta > 0) {
      invalidateSlotsBelowRsp(slots, -newRspDepth);
    } else {
      invalidateSlotsBelowRsp(slots, -rspDepth);
    }
    return -newRspDepth;
  }
  return -rspDepth;
}

function applyPostIndexSpUpdate<T extends { width: number }>(
  slots: Map<number, T>,
  insn: DecodedInsn,
  rspDepth: number,
  arch: ArchDescriptor,
): void {
  if (
    insn.writeback === "post" &&
    insn.memAccess.length > 0 &&
    isStackDirectMem(insn.memAccess[0]!, arch) &&
    insn.stackDelta > 0
  ) {
    invalidateSlotsBelowRsp(slots, -(rspDepth - insn.stackDelta));
  }
}

/**
 * Reverse postorder binary min-heap worklist over `cfg.rpo`, deduplicated by `inWork`.
 * Matches `solveFlow` in `transfer.ts` so diamond joins converge in linear pass order.
 */
type RpoWorklist = {
  push: (node: number) => void;
  pop: () => number;
  size: () => number;
};

function createRpoWorklist(cfg: Cfg): RpoWorklist {
  const rpoLen = cfg.rpo.length;
  const rpoRank = new Int32Array(cfg.n);
  rpoRank.fill(-1);
  for (let k = 0; k < rpoLen; k++) {
    rpoRank[cfg.rpo[k] as number] = k;
  }
  const heap = new Int32Array(rpoLen);
  const inWork = new Uint8Array(rpoLen);
  let heapSize = 0;

  const push = (node: number): void => {
    const rank = rpoRank[node] as number;
    if (rank < 0 || inWork[rank] !== 0) {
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

  const pop = (): number => {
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

  return {
    push,
    pop,
    size: () => heapSize,
  };
}

// ---------------------------------------------------------------------------
// Single-register measure dataflow (`abi.recursion.measure_reg`)
// ---------------------------------------------------------------------------

/**
 * Per-register rank witness relative to entry measure `M_0`:
 *   - `delta <= 0`: `v <= M_0 + delta`
 *   - `shiftBits >= 0`: when `shiftBits >= 1`, `v <= floor(M_0 / 2^shiftBits)` and `M_0 >= 1`
 *     was proven before shifting.
 */
type RegDelta = {
  delta: number;
  shiftBits: number;
};

type StackDeltaSlot = {
  value: RegDelta;
  width: number;
};

type DeltaState = {
  regs: (RegDelta | null)[];
  /** Spilled measure deltas keyed by signed byte offset relative to entry `rsp`/`sp`. */
  slots: Map<number, StackDeltaSlot>;
};

function copyRegDelta(v: RegDelta): RegDelta {
  return { delta: v.delta, shiftBits: v.shiftBits };
}

function joinRegDelta(a: RegDelta | null, b: RegDelta | null): RegDelta | null {
  if (a === null || b === null) return null;
  return {
    delta: a.delta > b.delta ? a.delta : b.delta,
    shiftBits: a.shiftBits < b.shiftBits ? a.shiftBits : b.shiftBits,
  };
}

function equalRegDelta(a: RegDelta | null, b: RegDelta | null): boolean {
  if (a === null || b === null) return a === b;
  return a.delta === b.delta && a.shiftBits === b.shiftBits;
}

function emptyDelta(numRegs: number): DeltaState {
  const regs: (RegDelta | null)[] = [];
  for (let i = 0; i < numRegs; i++) regs.push(null);
  return { regs, slots: new Map<number, StackDeltaSlot>() };
}

function copyDelta(s: DeltaState): DeltaState {
  const regs: (RegDelta | null)[] = [];
  for (let i = 0; i < s.regs.length; i++) {
    const v = s.regs[i] ?? null;
    regs.push(v !== null ? copyRegDelta(v) : null);
  }
  const slots = new Map<number, StackDeltaSlot>();
  for (const [k, v] of s.slots.entries()) {
    slots.set(k, { value: copyRegDelta(v.value), width: v.width });
  }
  return { regs, slots };
}

function joinDelta(a: DeltaState, b: DeltaState): DeltaState {
  const regs: (RegDelta | null)[] = [];
  for (let i = 0; i < a.regs.length; i++) {
    regs.push(joinRegDelta(a.regs[i] ?? null, b.regs[i] ?? null));
  }
  const slots = new Map<number, StackDeltaSlot>();
  for (const [k, va] of a.slots.entries()) {
    const vb = b.slots.get(k);
    if (vb !== undefined && vb.width === va.width) {
      const joined = joinRegDelta(va.value, vb.value);
      if (joined !== null) {
        slots.set(k, { value: joined, width: va.width });
      }
    }
  }
  return { regs, slots };
}

function equalDelta(a: DeltaState, b: DeltaState): boolean {
  if (a.regs.length !== b.regs.length) return false;
  for (let i = 0; i < a.regs.length; i++) {
    if (!equalRegDelta(a.regs[i] ?? null, b.regs[i] ?? null)) return false;
  }
  if (a.slots.size !== b.slots.size) return false;
  for (const [k, v] of a.slots.entries()) {
    const bv = b.slots.get(k);
    if (bv === undefined || bv.width !== v.width || !equalRegDelta(bv.value, v.value)) return false;
  }
  return true;
}

function stepDelta(
  s: DeltaState,
  insn: DecodedInsn,
  flowState: FlowState,
  callTarget: CallTarget | undefined,
  arch: ArchDescriptor,
  provablyDisjointNonStackWrites: ReadonlySet<number> | null,
): DeltaState {
  const next = copyDelta(s);
  const op = insn.opName;
  if (flowState.frame.dynamicAlign !== undefined) {
    next.slots.clear();
  }
  const rspDepth = flowState.frame.rspOffset;

  // Structural invariant: no tracked slot may ever lie below current live `rsp`/`sp`.
  invalidateSlotsBelowRsp(next.slots, -rspDepth);

  // x86-64 stack push: record pushed register's delta at signed offset `-(rspDepth + 8)`.
  if (op === "push") {
    const pushedReg =
      insn.srcReg !== null ? archNormalizeReg(arch, insn.srcReg) : firstNonStackGpr(arch, insn.readsRegs);
    if (pushedReg !== null) {
      const sIdx = archGprIndex(arch, pushedReg);
      const slotOff = -(rspDepth + 8);
      invalidateOverlappingSlots(next.slots, slotOff, 8);
      const d = sIdx >= 0 ? (s.regs[sIdx] ?? null) : null;
      if (d !== null) next.slots.set(slotOff, { value: copyRegDelta(d), width: 8 });
      return next;
    }
  }

  // x86-64 stack pop: restore popped register's delta from `-rspDepth` and invalidate the popped slot.
  if (op === "pop") {
    const poppedReg =
      insn.dstReg !== null ? archNormalizeReg(arch, insn.dstReg) : firstNonStackGpr(arch, insn.writesRegs);
    if (poppedReg !== null) {
      const dIdx = archGprIndex(arch, poppedReg);
      const slotOff = -rspDepth;
      const entry = next.slots.get(slotOff);
      if (dIdx >= 0) {
        next.regs[dIdx] = entry !== undefined && entry.width === 8 ? copyRegDelta(entry.value) : null;
      }
      invalidateOverlappingSlots(next.slots, slotOff, 8);
      invalidateSlotsBelowRsp(next.slots, -(rspDepth - 8));
      return next;
    }
  }

  // Call (`call` on x86-64 / `bl` on AArch64): clobbers declared clobbers + instruction-written
  // link registers (`x30` on AArch64) and invalidates everything below live `rsp`/`sp`.
  if (insn.opClass === "call") {
    invalidateSlotsBelowRsp(next.slots, -rspDepth);
    if (callTarget !== undefined) {
      const clob = callWritesRegs(callTarget.contract);
      for (let i = 0; i < clob.length; i++) {
        const idx = archGprIndex(arch, clob[i] as string);
        if (idx >= 0) next.regs[idx] = null;
      }
      for (let i = 0; i < insn.writesRegs.length; i++) {
        const idx = archGprIndex(arch, archNormalizeReg(arch, insn.writesRegs[i] as string));
        if (idx >= 0) next.regs[idx] = null;
      }
    } else {
      for (let i = 0; i < next.regs.length; i++) next.regs[i] = null;
    }
    return next;
  }

  // Stack pointer adjustment (`add/sub rsp, imm` on x86-64 or `add/sub sp, sp, #imm` on AArch64).
  if (isStackSpArith(insn, arch)) {
    applySpArithInvalidation(next.slots, insn, rspDepth, arch);
    return next;
  }

  // Pre-index stack writeback (e.g. AArch64 `stp x29, x30, [sp, #-32]!` / `str x0, [sp, #-16]!`).
  const liveMinOff = applyPreIndexSpUpdate(next.slots, insn, rspDepth, arch);

  // Invalidate stack slots on any memory write (preserving slots ONLY for bounds-proved non-stack writes).
  invalidateOnMemWrites(next.slots, insn, rspDepth, arch, provablyDisjointNonStackWrites);

  // Single stack spill store: x86-64 `mov [rsp + disp], srcReg` or AArch64 `str`/`stur srcReg, [sp, #disp]`.
  if (
    (op === "mov" || op === "str" || op === "stur") &&
    insn.opClass === "mov" &&
    insn.srcReg !== null &&
    (insn.opWidth === 32 || insn.opWidth === 64) &&
    insn.memAccess.length === 1 &&
    insn.memAccess[0]!.kind === "write" &&
    isStackDirectMem(insn.memAccess[0]!, arch)
  ) {
    const m = insn.memAccess[0]!;
    const writeOff = m.disp - rspDepth;
    if (writeOff < 0 && writeOff >= liveMinOff) {
      const sIdx = archGprIndex(arch, archNormalizeReg(arch, insn.srcReg));
      const sv: RegVal = sIdx >= 0 ? (flowState.regs[sIdx] as RegVal) : { tag: "top" };
      const d = sIdx >= 0 && isExactWidthValue(insn.opWidth, sv) ? (s.regs[sIdx] ?? null) : null;
      if (d !== null) next.slots.set(writeOff, { value: copyRegDelta(d), width: m.width });
    }
    applyPostIndexSpUpdate(next.slots, insn, rspDepth, arch);
    return next;
  }

  // AArch64 pair stack spill store: `stp`/`stnp rt1, rt2, [sp, #disp]` (with none/pre/post writeback).
  if (
    (op === "stp" || op === "stnp") &&
    insn.opClass === "mov" &&
    (insn.opWidth === 32 || insn.opWidth === 64) &&
    insn.memAccess.length === 2 &&
    insn.memAccess[0]!.kind === "write" &&
    insn.memAccess[1]!.kind === "write" &&
    isStackDirectMem(insn.memAccess[0]!, arch) &&
    isStackDirectMem(insn.memAccess[1]!, arch)
  ) {
    const m0 = insn.memAccess[0]!;
    const m1 = insn.memAccess[1]!;
    const off0 = m0.disp - rspDepth;
    const off1 = m1.disp - rspDepth;
    if (insn.srcReg !== null && off0 < 0 && off0 >= liveMinOff) {
      const sIdx0 = archGprIndex(arch, archNormalizeReg(arch, insn.srcReg));
      const sv0: RegVal = sIdx0 >= 0 ? (flowState.regs[sIdx0] as RegVal) : { tag: "top" };
      const d0 = sIdx0 >= 0 && isExactWidthValue(insn.opWidth, sv0) ? (s.regs[sIdx0] ?? null) : null;
      if (d0 !== null) next.slots.set(off0, { value: copyRegDelta(d0), width: m0.width });
    }
    if (insn.srcReg2 !== null && off1 < 0 && off1 >= liveMinOff) {
      const sIdx1 = archGprIndex(arch, archNormalizeReg(arch, insn.srcReg2));
      const sv1: RegVal = sIdx1 >= 0 ? (flowState.regs[sIdx1] as RegVal) : { tag: "top" };
      const d1 = sIdx1 >= 0 && isExactWidthValue(insn.opWidth, sv1) ? (s.regs[sIdx1] ?? null) : null;
      if (d1 !== null) next.slots.set(off1, { value: copyRegDelta(d1), width: m1.width });
    }
    applyPostIndexSpUpdate(next.slots, insn, rspDepth, arch);
    return next;
  }

  // Single stack spill reload: x86-64 `mov dstReg, [rsp + disp]` or AArch64 `ldr`/`ldur dstReg, [sp, #disp]`.
  if (
    (op === "mov" || op === "ldr" || op === "ldur") &&
    insn.opClass === "mov" &&
    insn.dstReg !== null &&
    isFullWidthGprDef(insn) &&
    insn.memAccess.length === 1 &&
    insn.memAccess[0]!.kind === "read" &&
    isStackDirectMem(insn.memAccess[0]!, arch)
  ) {
    const m = insn.memAccess[0]!;
    const dIdx = archGprIndex(arch, archNormalizeReg(arch, insn.dstReg));
    const readOff = m.disp - rspDepth;
    if (dIdx >= 0) {
      const entry = readOff >= liveMinOff ? next.slots.get(readOff) : undefined;
      next.regs[dIdx] = entry !== undefined && entry.width === m.width ? copyRegDelta(entry.value) : null;
    }
    applyPostIndexSpUpdate(next.slots, insn, rspDepth, arch);
    return next;
  }

  // AArch64 pair stack spill reload: `ldp`/`ldnp rt1, rt2, [sp, #disp]` (with none/pre/post writeback).
  if (
    (op === "ldp" || op === "ldnp") &&
    insn.opClass === "mov" &&
    isFullWidthGprDef(insn) &&
    insn.memAccess.length === 2 &&
    insn.memAccess[0]!.kind === "read" &&
    insn.memAccess[1]!.kind === "read" &&
    isStackDirectMem(insn.memAccess[0]!, arch) &&
    isStackDirectMem(insn.memAccess[1]!, arch)
  ) {
    const m0 = insn.memAccess[0]!;
    const m1 = insn.memAccess[1]!;
    const off0 = m0.disp - rspDepth;
    const off1 = m1.disp - rspDepth;
    const e0 = off0 >= liveMinOff ? next.slots.get(off0) : undefined;
    const e1 = off1 >= liveMinOff ? next.slots.get(off1) : undefined;
    if (insn.dstReg !== null) {
      const dIdx0 = archGprIndex(arch, archNormalizeReg(arch, insn.dstReg));
      if (dIdx0 >= 0) {
        next.regs[dIdx0] = e0 !== undefined && e0.width === m0.width ? copyRegDelta(e0.value) : null;
      }
    }
    if (insn.srcReg2 !== null) {
      const dIdx1 = archGprIndex(arch, archNormalizeReg(arch, insn.srcReg2));
      if (dIdx1 >= 0) {
        next.regs[dIdx1] = e1 !== undefined && e1.width === m1.width ? copyRegDelta(e1.value) : null;
      }
    }
    applyPostIndexSpUpdate(next.slots, insn, rspDepth, arch);
    return next;
  }

  // Post-index SP invalidation for any other stack load/store (`ldpsw`, SIMD `ldp`/`stp`, etc.).
  applyPostIndexSpUpdate(next.slots, insn, rspDepth, arch);

  // Exact value-preserving register-to-register `mov` (x86-64 and AArch64).
  if (
    op === "mov" &&
    insn.opClass === "mov" &&
    insn.memAccess.length === 0 &&
    insn.dstReg !== null &&
    insn.srcReg !== null &&
    isFullWidthGprDef(insn) &&
    insn.srcSubReg === insn.dstSubReg
  ) {
    const dIdx = archGprIndex(arch, archNormalizeReg(arch, insn.dstReg));
    const sIdx = archGprIndex(arch, archNormalizeReg(arch, insn.srcReg));
    if (dIdx >= 0) {
      const sv: RegVal = sIdx >= 0 ? (flowState.regs[sIdx] as RegVal) : { tag: "top" };
      const prev = sIdx >= 0 && isExactWidthValue(insn.opWidth, sv) ? (s.regs[sIdx] ?? null) : null;
      next.regs[dIdx] = prev !== null ? copyRegDelta(prev) : null;
    }
    return next;
  }

  // x86-64 `lea dst, [base + disp]` with no index.
  if (op === "lea" && insn.dstReg !== null && isFullWidthGprDef(insn) && insn.memAccess.length === 1) {
    const m = insn.memAccess[0]!;
    const dIdx = archGprIndex(arch, archNormalizeReg(arch, insn.dstReg));
    if (dIdx >= 0) {
      if (!m.ripRelative && m.base !== null && m.index === null) {
        const bIdx = archGprIndex(arch, archNormalizeReg(arch, m.base));
        const bd = bIdx >= 0 ? (s.regs[bIdx] ?? null) : null;
        const bv: RegVal = bIdx >= 0 ? (flowState.regs[bIdx] as RegVal) : { tag: "top" };
        if (bd !== null && isInt(bv) && bv.lo >= 0 && isExactWidthValue(insn.opWidth, bv)) {
          if (m.disp < 0 && bv.lo + m.disp >= 0) {
            next.regs[dIdx] = { delta: bd.delta + m.disp, shiftBits: bd.shiftBits };
            return next;
          }
          if (m.disp === 0) {
            next.regs[dIdx] = copyRegDelta(bd);
            return next;
          }
          if (m.disp > 0 && bd.delta + m.disp <= 0 && bv.hi + m.disp <= maxWidthLimit(insn.opWidth)) {
            next.regs[dIdx] = { delta: bd.delta + m.disp, shiftBits: 0 };
            return next;
          }
        }
      }
      next.regs[dIdx] = null;
    }
    return next;
  }

  // Immediate `dec` / `sub` / `subs` / `add` / `adds` (x86-64 2-op AND AArch64 3-op!).
  const isIncDec = (op === "dec" || op === "inc") && insn.opClass === "incdec";
  const isAluAddSub = (op === "sub" || op === "subs" || op === "add" || op === "adds") && insn.opClass === "alu";
  if (
    (isIncDec || isAluAddSub) &&
    insn.dstReg !== null &&
    insn.srcReg2 === null &&
    !insn.operandModifier &&
    insn.memAccess.length === 0 &&
    isFullWidthGprDef(insn)
  ) {
    const dIdx = archGprIndex(arch, archNormalizeReg(arch, insn.dstReg));
    // x86-64 2-op immediate has `srcReg === null`; AArch64 3-op immediate has `srcReg !== null, immediate !== null`.
    const isImmForm =
      op === "dec" ||
      op === "inc" ||
      (insn.immediate !== null && (insn.srcReg === null || arch.id === "linux-aarch64"));
    if (dIdx >= 0 && isImmForm) {
      const srcName = insn.srcReg !== null ? insn.srcReg : insn.dstReg;
      const sIdx = archGprIndex(arch, archNormalizeReg(arch, srcName));
      const prevD = sIdx >= 0 ? (s.regs[sIdx] ?? null) : null;
      const sv: RegVal = sIdx >= 0 ? (flowState.regs[sIdx] as RegVal) : { tag: "top" };
      const delta =
        op === "dec"
          ? -1
          : op === "inc"
            ? 1
            : insn.immediate !== null
              ? op === "sub" || op === "subs"
                ? -insn.immediate
                : insn.immediate
              : null;
      if (prevD !== null && delta !== null && isInt(sv) && sv.lo >= 0 && isExactWidthValue(insn.opWidth, sv)) {
        if (delta < 0 && sv.lo + delta >= 0) {
          next.regs[dIdx] = { delta: prevD.delta + delta, shiftBits: prevD.shiftBits };
          return next;
        }
        if (delta === 0) {
          next.regs[dIdx] = copyRegDelta(prevD);
          return next;
        }
        if (delta > 0 && prevD.delta + delta <= 0 && sv.hi + delta <= maxWidthLimit(insn.opWidth)) {
          next.regs[dIdx] = { delta: prevD.delta + delta, shiftBits: 0 };
          return next;
        }
      }
      next.regs[dIdx] = null;
      return next;
    }
  }

  // Register-register `sub`/`subs` (`dst = src1 - src2`) when `src2` is a proven positive integer
  // with no unsigned underflow (x86-64 2-op `sub rdi, rcx` and AArch64 3-op `sub x0, x19, x20`).
  if (
    (op === "sub" || op === "subs") &&
    insn.opClass === "alu" &&
    insn.dstReg !== null &&
    !insn.operandModifier &&
    insn.memAccess.length === 0 &&
    isFullWidthGprDef(insn)
  ) {
    const src1Name = insn.srcReg2 !== null ? insn.srcReg : insn.dstReg;
    const src2Name = insn.srcReg2 !== null ? insn.srcReg2 : insn.srcReg;
    if (src1Name !== null && src2Name !== null) {
      const dIdx = archGprIndex(arch, archNormalizeReg(arch, insn.dstReg));
      const s1Idx = archGprIndex(arch, archNormalizeReg(arch, src1Name));
      const s2Idx = archGprIndex(arch, archNormalizeReg(arch, src2Name));
      if (dIdx >= 0) {
        const prev1 = s1Idx >= 0 ? (s.regs[s1Idx] ?? null) : null;
        const v1: RegVal = s1Idx >= 0 ? (flowState.regs[s1Idx] as RegVal) : { tag: "top" };
        const v2: RegVal = s2Idx >= 0 ? (flowState.regs[s2Idx] as RegVal) : { tag: "top" };
        if (
          prev1 !== null &&
          isInt(v1) &&
          isInt(v2) &&
          v1.lo >= 0 &&
          v2.lo >= 1 &&
          v1.lo - v2.hi >= 0 &&
          isExactWidthValue(insn.opWidth, v1) &&
          isExactWidthValue(insn.opWidth, v2)
        ) {
          next.regs[dIdx] = { delta: prev1.delta - v2.lo, shiftBits: prev1.shiftBits };
          return next;
        }
        next.regs[dIdx] = null;
        return next;
      }
    }
  }

  // Immediate logical shift right: x86-64 `shr dst, k` and AArch64 `lsr dst, src, #k`.
  // x86-64 masks shift counts mod 32 (32-bit) / mod 64 (64-bit), so require `1 <= k < opWidth`
  // AND `effShift >= 1` AND `sv.lo >= 1` to prove `floor(x / 2^effShift) <= x - 1`.
  if (
    (op === "shr" || op === "lsr") &&
    insn.opClass === "shift" &&
    insn.dstReg !== null &&
    insn.immediate !== null &&
    insn.srcReg2 === null &&
    insn.memAccess.length === 0 &&
    isFullWidthGprDef(insn)
  ) {
    const dIdx = archGprIndex(arch, archNormalizeReg(arch, insn.dstReg));
    const srcName = insn.srcReg !== null ? insn.srcReg : insn.dstReg;
    const sIdx = archGprIndex(arch, archNormalizeReg(arch, srcName));
    if (dIdx >= 0) {
      const shiftMask = insn.opWidth === 64 ? 63 : 31;
      const effShift = insn.immediate & shiftMask;
      const prevD = sIdx >= 0 ? (s.regs[sIdx] ?? null) : null;
      const sv: RegVal = sIdx >= 0 ? (flowState.regs[sIdx] as RegVal) : { tag: "top" };
      if (
        insn.immediate >= 1 &&
        insn.immediate < insn.opWidth &&
        effShift >= 1 &&
        prevD !== null &&
        prevD.delta <= 0 &&
        isInt(sv) &&
        sv.lo >= 1 &&
        isExactWidthValue(insn.opWidth, sv)
      ) {
        const nextShift = prevD.shiftBits + effShift;
        next.regs[dIdx] = {
          delta: prevD.delta - 1,
          shiftBits: nextShift > 64 ? 64 : nextShift,
        };
        return next;
      }
      next.regs[dIdx] = null;
    }
    return next;
  }

  // Default: any other write clobbers the written register's delta.
  for (let i = 0; i < insn.writesRegs.length; i++) {
    const idx = archGprIndex(arch, archNormalizeReg(arch, insn.writesRegs[i] as string));
    if (idx >= 0) {
      next.regs[idx] = null;
    }
  }
  return next;
}

// ---------------------------------------------------------------------------
// Interval difference measure dataflow (`abi.recursion.measure_expr: hi - lo`)
// ---------------------------------------------------------------------------

/**
 * Symbolic relation to entry interval endpoints `(L_0, H_0)` with measure `M_0 = H_0 - L_0`:
 *   - `lo_off(offset)`: exact `L_0 + offset`
 *   - `hi_off(offset)`: exact `H_0 + offset`
 *   - `sum_lo_hi`: exact `L_0 + H_0` (overflow-free)
 *   - `exact_diff`: exact `H_0 - L_0 = M_0` (non-underflowing)
 *   - `exact_diff_shr(shiftBits)`: exact `floor(M_0 / 2^shiftBits)` (`shiftBits >= 1`)
 *   - `mid(shiftBits, offset)`: exact `L_0 + floor(M_0 / 2^shiftBits) + offset` (`shiftBits >= 1`)
 *   - `between(loGap, hiGap)`: bounded `L_0 + loGap <= v <= H_0 - hiGap` (`loGap >= 0, hiGap >= 0`)
 */
type IntervalSym =
  | { kind: "lo_off"; offset: number }
  | { kind: "hi_off"; offset: number }
  | { kind: "sum_lo_hi" }
  | { kind: "exact_diff" }
  | { kind: "exact_diff_shr"; shiftBits: number }
  | { kind: "mid"; shiftBits: number; offset: number }
  | { kind: "between"; loGap: number; hiGap: number };

type IntervalStackSlot = {
  sym: IntervalSym;
  width: number;
};

type IntervalState = {
  regs: (IntervalSym | null)[];
  slots: Map<number, IntervalStackSlot>;
  /** Proven lower bound on `M_0 = H_0 - L_0` (`-1` means `L_0 <= H_0` not yet proven). */
  minEntryM: number;
};

function copyIntervalSym(v: IntervalSym): IntervalSym {
  if (v.kind === "lo_off") return { kind: "lo_off", offset: v.offset };
  if (v.kind === "hi_off") return { kind: "hi_off", offset: v.offset };
  if (v.kind === "sum_lo_hi") return { kind: "sum_lo_hi" };
  if (v.kind === "exact_diff") return { kind: "exact_diff" };
  if (v.kind === "exact_diff_shr") return { kind: "exact_diff_shr", shiftBits: v.shiftBits };
  if (v.kind === "mid") return { kind: "mid", shiftBits: v.shiftBits, offset: v.offset };
  return { kind: "between", loGap: v.loGap, hiGap: v.hiGap };
}

function equalIntervalSym(a: IntervalSym | null, b: IntervalSym | null): boolean {
  if (a === null || b === null) return a === b;
  if (a.kind !== b.kind) return false;
  if (a.kind === "lo_off" && b.kind === "lo_off") return a.offset === b.offset;
  if (a.kind === "hi_off" && b.kind === "hi_off") return a.offset === b.offset;
  if (a.kind === "sum_lo_hi" && b.kind === "sum_lo_hi") return true;
  if (a.kind === "exact_diff" && b.kind === "exact_diff") return true;
  if (a.kind === "exact_diff_shr" && b.kind === "exact_diff_shr") return a.shiftBits === b.shiftBits;
  if (a.kind === "mid" && b.kind === "mid") return a.shiftBits === b.shiftBits && a.offset === b.offset;
  if (a.kind === "between" && b.kind === "between") return a.loGap === b.loGap && a.hiGap === b.hiGap;
  return false;
}

function joinIntervalSym(a: IntervalSym | null, b: IntervalSym | null): IntervalSym | null {
  if (a === null || b === null) return null;
  if (equalIntervalSym(a, b)) return copyIntervalSym(a);
  if (a.kind === "between" && b.kind === "between") {
    return {
      kind: "between",
      loGap: a.loGap < b.loGap ? a.loGap : b.loGap,
      hiGap: a.hiGap < b.hiGap ? a.hiGap : b.hiGap,
    };
  }
  return null;
}

function emptyIntervalState(numRegs: number, minEntryM: number): IntervalState {
  const regs: (IntervalSym | null)[] = [];
  for (let i = 0; i < numRegs; i++) regs.push(null);
  return { regs, slots: new Map<number, IntervalStackSlot>(), minEntryM };
}

function copyIntervalState(s: IntervalState): IntervalState {
  const regs: (IntervalSym | null)[] = [];
  for (let i = 0; i < s.regs.length; i++) {
    const v = s.regs[i] ?? null;
    regs.push(v !== null ? copyIntervalSym(v) : null);
  }
  const slots = new Map<number, IntervalStackSlot>();
  for (const [k, v] of s.slots.entries()) {
    slots.set(k, { sym: copyIntervalSym(v.sym), width: v.width });
  }
  return { regs, slots, minEntryM: s.minEntryM };
}

function joinIntervalState(a: IntervalState, b: IntervalState): IntervalState {
  const regs: (IntervalSym | null)[] = [];
  for (let i = 0; i < a.regs.length; i++) {
    regs.push(joinIntervalSym(a.regs[i] ?? null, b.regs[i] ?? null));
  }
  const slots = new Map<number, IntervalStackSlot>();
  for (const [k, va] of a.slots.entries()) {
    const vb = b.slots.get(k);
    if (vb !== undefined && vb.width === va.width) {
      const joined = joinIntervalSym(va.sym, vb.sym);
      if (joined !== null) {
        slots.set(k, { sym: joined, width: va.width });
      }
    }
  }
  return {
    regs,
    slots,
    minEntryM: a.minEntryM < b.minEntryM ? a.minEntryM : b.minEntryM,
  };
}

function equalIntervalState(a: IntervalState, b: IntervalState): boolean {
  if (a.minEntryM !== b.minEntryM || a.regs.length !== b.regs.length) return false;
  for (let i = 0; i < a.regs.length; i++) {
    if (!equalIntervalSym(a.regs[i] ?? null, b.regs[i] ?? null)) return false;
  }
  if (a.slots.size !== b.slots.size) return false;
  for (const [k, v] of a.slots.entries()) {
    const bv = b.slots.get(k);
    if (bv === undefined || bv.width !== v.width || !equalIntervalSym(bv.sym, v.sym)) return false;
  }
  return true;
}

/**
 * Refines `minEntryM` and `between(loGap, hiGap)` facts from `FlowState.regLeq` and interval bounds
 * before stepping `insn`. Strictly monotone and sound because `FlowState` already holds at `insn`.
 */
function observeIntervalGuards(s: IntervalState, flowState: FlowState): IntervalState {
  let minM = s.minEntryM;
  const loRegs: { idx: number; offset: number }[] = [];
  const hiRegs: { idx: number; offset: number }[] = [];

  for (let r = 0; r < s.regs.length; r++) {
    const sym = s.regs[r] ?? null;
    if (sym === null) continue;
    if (sym.kind === "lo_off") {
      loRegs.push({ idx: r, offset: sym.offset });
    } else if (sym.kind === "hi_off") {
      hiRegs.push({ idx: r, offset: sym.offset });
    } else if (sym.kind === "exact_diff") {
      const rv = flowState.regs[r] as RegVal;
      if (isInt(rv) && rv.lo > minM) {
        minM = rv.lo;
      }
    }
  }

  for (let i = 0; i < loRegs.length; i++) {
    const l = loRegs[i]!;
    const lv = flowState.regs[l.idx] as RegVal;
    for (let j = 0; j < hiRegs.length; j++) {
      const h = hiRegs[j]!;
      const hv = flowState.regs[h.idx] as RegVal;
      // From `FlowState.regLeq`: `v(l) + gap <= v(h)` => `(L_0 + l.offset) + gap <= H_0 + h.offset`
      // => `H_0 - L_0 >= l.offset - h.offset + gap`.
      const gap = findRegBound(flowState, l.idx, h.idx);
      if (gap !== null) {
        const bound = l.offset - h.offset + gap;
        if (bound > minM) minM = bound;
      }
      if (isInt(lv) && isInt(hv)) {
        const intBound = hv.lo - lv.hi + l.offset - h.offset;
        if (intBound > minM) minM = intBound;
      }
    }
  }

  // Cap `minEntryM` at 64 so the lattice remains strictly finite height.
  if (minM > 64) minM = 64;

  // Check if any currently untracked register is bounded strictly between `L_0` and `H_0` via `regLeq`.
  let changed = minM !== s.minEntryM;
  let nextRegs: (IntervalSym | null)[] | null = null;
  if (loRegs.length > 0 && hiRegs.length > 0) {
    for (let r = 0; r < s.regs.length; r++) {
      const existing = s.regs[r] ?? null;
      if (existing !== null && existing.kind !== "between") continue;
      let bestLoGap = existing !== null ? existing.loGap : -1;
      let bestHiGap = existing !== null ? existing.hiGap : -1;
      for (let i = 0; i < loRegs.length; i++) {
        const l = loRegs[i]!;
        const gap = findRegBound(flowState, l.idx, r);
        if (gap !== null) {
          const g = l.offset + gap;
          if (g >= 0 && g > bestLoGap) bestLoGap = g;
        }
      }
      for (let j = 0; j < hiRegs.length; j++) {
        const h = hiRegs[j]!;
        const gap = findRegBound(flowState, r, h.idx);
        if (gap !== null) {
          const g = gap - h.offset;
          if (g >= 0 && g > bestHiGap) bestHiGap = g;
        }
      }
      if (bestLoGap >= 0 && bestHiGap >= 0) {
        const clampedLo = bestLoGap > 64 ? 64 : bestLoGap;
        const clampedHi = bestHiGap > 64 ? 64 : bestHiGap;
        if (existing === null || existing.loGap !== clampedLo || existing.hiGap !== clampedHi) {
          if (nextRegs === null) {
            nextRegs = [];
            for (let k = 0; k < s.regs.length; k++) {
              const v = s.regs[k] ?? null;
              nextRegs.push(v !== null ? copyIntervalSym(v) : null);
            }
          }
          nextRegs[r] = { kind: "between", loGap: clampedLo, hiGap: clampedHi };
          changed = true;
        }
      }
    }
  }

  if (!changed) return s;
  const out = copyIntervalState(s);
  out.minEntryM = minM;
  if (nextRegs !== null) out.regs = nextRegs;
  return out;
}

function addConstToIntervalSym(
  sym: IntervalSym,
  delta: number,
  sv: RegVal,
  opWidth: number,
): IntervalSym | null {
  if (!isInt(sv) || sv.lo < 0 || !isExactWidthValue(opWidth, sv)) return null;
  if (delta < 0 && sv.lo + delta < 0) return null;
  if (delta > 0 && sv.hi + delta > maxWidthLimit(opWidth)) return null;
  if (delta === 0) return copyIntervalSym(sym);

  if (sym.kind === "lo_off") {
    return { kind: "lo_off", offset: sym.offset + delta };
  }
  if (sym.kind === "hi_off") {
    return { kind: "hi_off", offset: sym.offset + delta };
  }
  if (sym.kind === "mid") {
    return { kind: "mid", shiftBits: sym.shiftBits, offset: sym.offset + delta };
  }
  if (sym.kind === "between") {
    const nextLo = sym.loGap + delta;
    const nextHi = sym.hiGap - delta;
    if (nextLo >= 0 && nextHi >= 0) {
      return { kind: "between", loGap: nextLo, hiGap: nextHi };
    }
    return null;
  }
  return null;
}

function combineAddIntervalSyms(
  a: IntervalSym | null,
  b: IntervalSym | null,
  va: RegVal,
  vb: RegVal,
  opWidth: number,
): IntervalSym | null {
  if (a === null || b === null) return null;
  if (!isInt(va) || !isInt(vb) || va.lo < 0 || vb.lo < 0) return null;
  if (!isExactWidthValue(opWidth, va) || !isExactWidthValue(opWidth, vb)) return null;
  // Require strict no-overflow in machine width (64-bit allows up to `2 * MAX_TRACKED`, well under 2^53).
  const sumLimit = opWidth === 32 ? 0xffffffff : 2 * MAX_TRACKED;
  if (va.hi + vb.hi > sumLimit) return null;

  // `L_0 + H_0` -> `sum_lo_hi`
  if (
    (a.kind === "lo_off" && a.offset === 0 && b.kind === "hi_off" && b.offset === 0) ||
    (b.kind === "lo_off" && b.offset === 0 && a.kind === "hi_off" && a.offset === 0)
  ) {
    return { kind: "sum_lo_hi" };
  }
  // `L_0 + floor(M_0 / 2^k)` -> `mid(k, 0)`
  if (a.kind === "lo_off" && a.offset === 0 && b.kind === "exact_diff_shr") {
    return { kind: "mid", shiftBits: b.shiftBits, offset: 0 };
  }
  if (b.kind === "lo_off" && b.offset === 0 && a.kind === "exact_diff_shr") {
    return { kind: "mid", shiftBits: a.shiftBits, offset: 0 };
  }
  return null;
}

function stepIntervalState(
  rawState: IntervalState,
  insn: DecodedInsn,
  flowState: FlowState,
  callTarget: CallTarget | undefined,
  arch: ArchDescriptor,
  provablyDisjointNonStackWrites: ReadonlySet<number> | null,
): IntervalState {
  const s = observeIntervalGuards(rawState, flowState);
  const next = copyIntervalState(s);
  const op = insn.opName;
  if (flowState.frame.dynamicAlign !== undefined) {
    next.slots.clear();
  }
  const rspDepth = flowState.frame.rspOffset;

  invalidateSlotsBelowRsp(next.slots, -rspDepth);

  // x86-64 push
  if (op === "push") {
    const pushedReg =
      insn.srcReg !== null ? archNormalizeReg(arch, insn.srcReg) : firstNonStackGpr(arch, insn.readsRegs);
    if (pushedReg !== null) {
      const sIdx = archGprIndex(arch, pushedReg);
      const slotOff = -(rspDepth + 8);
      invalidateOverlappingSlots(next.slots, slotOff, 8);
      const sym = sIdx >= 0 ? (s.regs[sIdx] ?? null) : null;
      if (sym !== null) next.slots.set(slotOff, { sym: copyIntervalSym(sym), width: 8 });
      return next;
    }
  }

  // x86-64 pop
  if (op === "pop") {
    const poppedReg =
      insn.dstReg !== null ? archNormalizeReg(arch, insn.dstReg) : firstNonStackGpr(arch, insn.writesRegs);
    if (poppedReg !== null) {
      const dIdx = archGprIndex(arch, poppedReg);
      const slotOff = -rspDepth;
      const entry = next.slots.get(slotOff);
      if (dIdx >= 0) {
        next.regs[dIdx] = entry !== undefined && entry.width === 8 ? copyIntervalSym(entry.sym) : null;
      }
      invalidateOverlappingSlots(next.slots, slotOff, 8);
      invalidateSlotsBelowRsp(next.slots, -(rspDepth - 8));
      return next;
    }
  }

  // Call (`call` / `bl`)
  if (insn.opClass === "call") {
    invalidateSlotsBelowRsp(next.slots, -rspDepth);
    if (callTarget !== undefined) {
      const clob = callWritesRegs(callTarget.contract);
      for (let i = 0; i < clob.length; i++) {
        const idx = archGprIndex(arch, clob[i] as string);
        if (idx >= 0) next.regs[idx] = null;
      }
      for (let i = 0; i < insn.writesRegs.length; i++) {
        const idx = archGprIndex(arch, archNormalizeReg(arch, insn.writesRegs[i] as string));
        if (idx >= 0) next.regs[idx] = null;
      }
    } else {
      for (let i = 0; i < next.regs.length; i++) next.regs[i] = null;
    }
    return next;
  }

  // Stack pointer adjustment
  if (isStackSpArith(insn, arch)) {
    applySpArithInvalidation(next.slots, insn, rspDepth, arch);
    return next;
  }

  const liveMinOff = applyPreIndexSpUpdate(next.slots, insn, rspDepth, arch);
  invalidateOnMemWrites(next.slots, insn, rspDepth, arch, provablyDisjointNonStackWrites);

  // Single stack spill store
  if (
    (op === "mov" || op === "str" || op === "stur") &&
    insn.opClass === "mov" &&
    insn.srcReg !== null &&
    (insn.opWidth === 32 || insn.opWidth === 64) &&
    insn.memAccess.length === 1 &&
    insn.memAccess[0]!.kind === "write" &&
    isStackDirectMem(insn.memAccess[0]!, arch)
  ) {
    const m = insn.memAccess[0]!;
    const writeOff = m.disp - rspDepth;
    if (writeOff < 0 && writeOff >= liveMinOff) {
      const sIdx = archGprIndex(arch, archNormalizeReg(arch, insn.srcReg));
      const sv: RegVal = sIdx >= 0 ? (flowState.regs[sIdx] as RegVal) : { tag: "top" };
      const sym = sIdx >= 0 && isExactWidthValue(insn.opWidth, sv) ? (s.regs[sIdx] ?? null) : null;
      if (sym !== null) next.slots.set(writeOff, { sym: copyIntervalSym(sym), width: m.width });
    }
    applyPostIndexSpUpdate(next.slots, insn, rspDepth, arch);
    return next;
  }

  // AArch64 pair stack spill store (`stp`/`stnp`)
  if (
    (op === "stp" || op === "stnp") &&
    insn.opClass === "mov" &&
    (insn.opWidth === 32 || insn.opWidth === 64) &&
    insn.memAccess.length === 2 &&
    insn.memAccess[0]!.kind === "write" &&
    insn.memAccess[1]!.kind === "write" &&
    isStackDirectMem(insn.memAccess[0]!, arch) &&
    isStackDirectMem(insn.memAccess[1]!, arch)
  ) {
    const m0 = insn.memAccess[0]!;
    const m1 = insn.memAccess[1]!;
    const off0 = m0.disp - rspDepth;
    const off1 = m1.disp - rspDepth;
    if (insn.srcReg !== null && off0 < 0 && off0 >= liveMinOff) {
      const sIdx0 = archGprIndex(arch, archNormalizeReg(arch, insn.srcReg));
      const sv0: RegVal = sIdx0 >= 0 ? (flowState.regs[sIdx0] as RegVal) : { tag: "top" };
      const sym0 = sIdx0 >= 0 && isExactWidthValue(insn.opWidth, sv0) ? (s.regs[sIdx0] ?? null) : null;
      if (sym0 !== null) next.slots.set(off0, { sym: copyIntervalSym(sym0), width: m0.width });
    }
    if (insn.srcReg2 !== null && off1 < 0 && off1 >= liveMinOff) {
      const sIdx1 = archGprIndex(arch, archNormalizeReg(arch, insn.srcReg2));
      const sv1: RegVal = sIdx1 >= 0 ? (flowState.regs[sIdx1] as RegVal) : { tag: "top" };
      const sym1 = sIdx1 >= 0 && isExactWidthValue(insn.opWidth, sv1) ? (s.regs[sIdx1] ?? null) : null;
      if (sym1 !== null) next.slots.set(off1, { sym: copyIntervalSym(sym1), width: m1.width });
    }
    applyPostIndexSpUpdate(next.slots, insn, rspDepth, arch);
    return next;
  }

  // Single stack spill reload
  if (
    (op === "mov" || op === "ldr" || op === "ldur") &&
    insn.opClass === "mov" &&
    insn.dstReg !== null &&
    isFullWidthGprDef(insn) &&
    insn.memAccess.length === 1 &&
    insn.memAccess[0]!.kind === "read" &&
    isStackDirectMem(insn.memAccess[0]!, arch)
  ) {
    const m = insn.memAccess[0]!;
    const dIdx = archGprIndex(arch, archNormalizeReg(arch, insn.dstReg));
    const readOff = m.disp - rspDepth;
    if (dIdx >= 0) {
      const entry = readOff >= liveMinOff ? next.slots.get(readOff) : undefined;
      next.regs[dIdx] = entry !== undefined && entry.width === m.width ? copyIntervalSym(entry.sym) : null;
    }
    applyPostIndexSpUpdate(next.slots, insn, rspDepth, arch);
    return next;
  }

  // AArch64 pair stack spill reload (`ldp`/`ldnp`)
  if (
    (op === "ldp" || op === "ldnp") &&
    insn.opClass === "mov" &&
    isFullWidthGprDef(insn) &&
    insn.memAccess.length === 2 &&
    insn.memAccess[0]!.kind === "read" &&
    insn.memAccess[1]!.kind === "read" &&
    isStackDirectMem(insn.memAccess[0]!, arch) &&
    isStackDirectMem(insn.memAccess[1]!, arch)
  ) {
    const m0 = insn.memAccess[0]!;
    const m1 = insn.memAccess[1]!;
    const off0 = m0.disp - rspDepth;
    const off1 = m1.disp - rspDepth;
    const e0 = off0 >= liveMinOff ? next.slots.get(off0) : undefined;
    const e1 = off1 >= liveMinOff ? next.slots.get(off1) : undefined;
    if (insn.dstReg !== null) {
      const dIdx0 = archGprIndex(arch, archNormalizeReg(arch, insn.dstReg));
      if (dIdx0 >= 0) {
        next.regs[dIdx0] = e0 !== undefined && e0.width === m0.width ? copyIntervalSym(e0.sym) : null;
      }
    }
    if (insn.srcReg2 !== null) {
      const dIdx1 = archGprIndex(arch, archNormalizeReg(arch, insn.srcReg2));
      if (dIdx1 >= 0) {
        next.regs[dIdx1] = e1 !== undefined && e1.width === m1.width ? copyIntervalSym(e1.sym) : null;
      }
    }
    applyPostIndexSpUpdate(next.slots, insn, rspDepth, arch);
    return next;
  }

  applyPostIndexSpUpdate(next.slots, insn, rspDepth, arch);

  // Register-to-register `mov`
  if (
    op === "mov" &&
    insn.opClass === "mov" &&
    insn.memAccess.length === 0 &&
    insn.dstReg !== null &&
    insn.srcReg !== null &&
    isFullWidthGprDef(insn) &&
    insn.srcSubReg === insn.dstSubReg
  ) {
    const dIdx = archGprIndex(arch, archNormalizeReg(arch, insn.dstReg));
    const sIdx = archGprIndex(arch, archNormalizeReg(arch, insn.srcReg));
    if (dIdx >= 0) {
      const sv: RegVal = sIdx >= 0 ? (flowState.regs[sIdx] as RegVal) : { tag: "top" };
      const prev = sIdx >= 0 && isExactWidthValue(insn.opWidth, sv) ? (s.regs[sIdx] ?? null) : null;
      next.regs[dIdx] = prev !== null ? copyIntervalSym(prev) : null;
    }
    return next;
  }

  // x86-64 `lea dst, [base + disp]` or `lea dst, [base + index]` (scale 1, disp 0)
  if (op === "lea" && insn.dstReg !== null && isFullWidthGprDef(insn) && insn.memAccess.length === 1) {
    const m = insn.memAccess[0]!;
    const dIdx = archGprIndex(arch, archNormalizeReg(arch, insn.dstReg));
    if (dIdx >= 0) {
      if (!m.ripRelative && m.base !== null && m.index === null) {
        const bIdx = archGprIndex(arch, archNormalizeReg(arch, m.base));
        const bSym = bIdx >= 0 ? (s.regs[bIdx] ?? null) : null;
        const bv: RegVal = bIdx >= 0 ? (flowState.regs[bIdx] as RegVal) : { tag: "top" };
        next.regs[dIdx] = bSym !== null ? addConstToIntervalSym(bSym, m.disp, bv, insn.opWidth) : null;
        return next;
      }
      if (!m.ripRelative && m.base !== null && m.index !== null && m.scale === 1 && m.disp === 0) {
        const bIdx = archGprIndex(arch, archNormalizeReg(arch, m.base));
        const iIdx = archGprIndex(arch, archNormalizeReg(arch, m.index));
        const bSym = bIdx >= 0 ? (s.regs[bIdx] ?? null) : null;
        const iSym = iIdx >= 0 ? (s.regs[iIdx] ?? null) : null;
        const bv: RegVal = bIdx >= 0 ? (flowState.regs[bIdx] as RegVal) : { tag: "top" };
        const iv: RegVal = iIdx >= 0 ? (flowState.regs[iIdx] as RegVal) : { tag: "top" };
        next.regs[dIdx] = combineAddIntervalSyms(bSym, iSym, bv, iv, insn.opWidth);
        return next;
      }
      next.regs[dIdx] = null;
    }
    return next;
  }

  // Immediate `inc` / `dec` / `add` / `adds` / `sub` / `subs` (x86-64 2-op and AArch64 3-op)
  const isIncDec = (op === "dec" || op === "inc") && insn.opClass === "incdec";
  const isAluAddSub = (op === "sub" || op === "subs" || op === "add" || op === "adds") && insn.opClass === "alu";
  if (
    (isIncDec || isAluAddSub) &&
    insn.dstReg !== null &&
    insn.srcReg2 === null &&
    !insn.operandModifier &&
    insn.memAccess.length === 0 &&
    isFullWidthGprDef(insn)
  ) {
    const dIdx = archGprIndex(arch, archNormalizeReg(arch, insn.dstReg));
    const isImmForm =
      op === "dec" ||
      op === "inc" ||
      (insn.immediate !== null && (insn.srcReg === null || arch.id === "linux-aarch64"));
    if (dIdx >= 0 && isImmForm) {
      const srcName = insn.srcReg !== null ? insn.srcReg : insn.dstReg;
      const sIdx = archGprIndex(arch, archNormalizeReg(arch, srcName));
      const prevSym = sIdx >= 0 ? (s.regs[sIdx] ?? null) : null;
      const sv: RegVal = sIdx >= 0 ? (flowState.regs[sIdx] as RegVal) : { tag: "top" };
      const delta =
        op === "dec"
          ? -1
          : op === "inc"
            ? 1
            : insn.immediate !== null
              ? op === "sub" || op === "subs"
                ? -insn.immediate
                : insn.immediate
              : null;
      next.regs[dIdx] =
        prevSym !== null && delta !== null ? addConstToIntervalSym(prevSym, delta, sv, insn.opWidth) : null;
      return next;
    }
  }

  // Register-register `add`/`adds`: `L_0 + H_0` -> `sum_lo_hi`, `L_0 + floor(M_0 / 2^k)` -> `mid(k, 0)`.
  if (
    (op === "add" || op === "adds") &&
    insn.opClass === "alu" &&
    insn.dstReg !== null &&
    !insn.operandModifier &&
    insn.memAccess.length === 0 &&
    isFullWidthGprDef(insn)
  ) {
    const src1Name = insn.srcReg2 !== null ? insn.srcReg : insn.dstReg;
    const src2Name = insn.srcReg2 !== null ? insn.srcReg2 : insn.srcReg;
    if (src1Name !== null && src2Name !== null) {
      const dIdx = archGprIndex(arch, archNormalizeReg(arch, insn.dstReg));
      const s1Idx = archGprIndex(arch, archNormalizeReg(arch, src1Name));
      const s2Idx = archGprIndex(arch, archNormalizeReg(arch, src2Name));
      if (dIdx >= 0) {
        const sym1 = s1Idx >= 0 ? (s.regs[s1Idx] ?? null) : null;
        const sym2 = s2Idx >= 0 ? (s.regs[s2Idx] ?? null) : null;
        const v1: RegVal = s1Idx >= 0 ? (flowState.regs[s1Idx] as RegVal) : { tag: "top" };
        const v2: RegVal = s2Idx >= 0 ? (flowState.regs[s2Idx] as RegVal) : { tag: "top" };
        next.regs[dIdx] = combineAddIntervalSyms(sym1, sym2, v1, v2, insn.opWidth);
        return next;
      }
    }
  }

  // Register-register `sub`/`subs`: `H_0 - L_0` -> `exact_diff` (requires non-underflow `L_0 <= H_0`!).
  if (
    (op === "sub" || op === "subs") &&
    insn.opClass === "alu" &&
    insn.dstReg !== null &&
    !insn.operandModifier &&
    insn.memAccess.length === 0 &&
    isFullWidthGprDef(insn)
  ) {
    const src1Name = insn.srcReg2 !== null ? insn.srcReg : insn.dstReg;
    const src2Name = insn.srcReg2 !== null ? insn.srcReg2 : insn.srcReg;
    if (src1Name !== null && src2Name !== null) {
      const dIdx = archGprIndex(arch, archNormalizeReg(arch, insn.dstReg));
      const s1Idx = archGprIndex(arch, archNormalizeReg(arch, src1Name));
      const s2Idx = archGprIndex(arch, archNormalizeReg(arch, src2Name));
      if (dIdx >= 0) {
        const sym1 = s1Idx >= 0 ? (s.regs[s1Idx] ?? null) : null;
        const sym2 = s2Idx >= 0 ? (s.regs[s2Idx] ?? null) : null;
        const v1: RegVal = s1Idx >= 0 ? (flowState.regs[s1Idx] as RegVal) : { tag: "top" };
        const v2: RegVal = s2Idx >= 0 ? (flowState.regs[s2Idx] as RegVal) : { tag: "top" };
        const nonUnderflow =
          s.minEntryM >= 0 ||
          (s1Idx >= 0 && s2Idx >= 0 && findRegBound(flowState, s2Idx, s1Idx) !== null) ||
          (isInt(v1) && isInt(v2) && v1.lo >= v2.hi);
        if (
          sym1 !== null &&
          sym2 !== null &&
          sym1.kind === "hi_off" &&
          sym1.offset === 0 &&
          sym2.kind === "lo_off" &&
          sym2.offset === 0 &&
          nonUnderflow &&
          isExactWidthValue(insn.opWidth, v1) &&
          isExactWidthValue(insn.opWidth, v2)
        ) {
          next.regs[dIdx] = { kind: "exact_diff" };
          return next;
        }
        next.regs[dIdx] = null;
        return next;
      }
    }
  }

  // Immediate logical shift right (`shr` / `lsr`):
  //   - `sum_lo_hi >> 1` -> `mid(1, 0)` (exact `L_0 + floor(M_0 / 2)`!)
  //   - `exact_diff >> k` -> `exact_diff_shr(k)` (`floor(M_0 / 2^k)`)
  //   - `exact_diff_shr(k1) >> k2` -> `exact_diff_shr(k1 + k2)`
  if (
    (op === "shr" || op === "lsr") &&
    insn.opClass === "shift" &&
    insn.dstReg !== null &&
    insn.immediate !== null &&
    insn.srcReg2 === null &&
    insn.memAccess.length === 0 &&
    isFullWidthGprDef(insn)
  ) {
    const dIdx = archGprIndex(arch, archNormalizeReg(arch, insn.dstReg));
    const srcName = insn.srcReg !== null ? insn.srcReg : insn.dstReg;
    const sIdx = archGprIndex(arch, archNormalizeReg(arch, srcName));
    if (dIdx >= 0) {
      const shiftMask = insn.opWidth === 64 ? 63 : 31;
      const effShift = insn.immediate & shiftMask;
      const prevSym = sIdx >= 0 ? (s.regs[sIdx] ?? null) : null;
      const sv: RegVal = sIdx >= 0 ? (flowState.regs[sIdx] as RegVal) : { tag: "top" };
      if (
        insn.immediate >= 1 &&
        insn.immediate < insn.opWidth &&
        effShift >= 1 &&
        prevSym !== null &&
        (insn.opWidth === 64 || isExactWidthValue(insn.opWidth, sv))
      ) {
        if (prevSym.kind === "sum_lo_hi" && effShift === 1 && s.minEntryM >= 0) {
          next.regs[dIdx] = { kind: "mid", shiftBits: 1, offset: 0 };
          return next;
        }
        if (prevSym.kind === "exact_diff") {
          next.regs[dIdx] = { kind: "exact_diff_shr", shiftBits: effShift };
          return next;
        }
        if (prevSym.kind === "exact_diff_shr") {
          const totalShift = prevSym.shiftBits + effShift;
          next.regs[dIdx] = { kind: "exact_diff_shr", shiftBits: totalShift > 64 ? 64 : totalShift };
          return next;
        }
      }
      next.regs[dIdx] = null;
    }
    return next;
  }

  // Default: clobber written registers
  for (let i = 0; i < insn.writesRegs.length; i++) {
    const idx = archGprIndex(arch, archNormalizeReg(arch, insn.writesRegs[i] as string));
    if (idx >= 0) {
      next.regs[idx] = null;
    }
  }
  return next;
}

// ---------------------------------------------------------------------------
// Call-site witness evaluation for `measure_expr: hi - lo`
// ---------------------------------------------------------------------------

type CallSiteMeasureCheck =
  | {
      ok: true;
      /** Proven finite upper bound on the callee's measure at this call site. */
      argMeasureHi: number;
      /** Proven floor-halving shift count `k >= 0` (`>= 1` means `M_call <= floor(M_0 / 2^k)`). */
      shiftBits: number;
      /** True when `M_call <= ceil(M_0 / 2)` with `M_0 >= 2` proved. */
      ceilHalf: boolean;
      /** Proven lower bound on caller's entry measure `M_0` at this site. */
      minEntryM: number;
    }
  | { ok: false; code: string; invariant: string; message: string };

function evaluateIntervalCallSite(
  rawState: IntervalState,
  flow: FlowState,
  targetLoIdx: number,
  targetHiIdx: number,
  targetRangeId: string,
  targetExpr: RecursionMeasureExpr,
  entryMaxMeasure: number | null,
): CallSiteMeasureCheck {
  const st = observeIntervalGuards(rawState, flow);
  const symLo = targetLoIdx >= 0 ? (st.regs[targetLoIdx] ?? null) : null;
  const symHi = targetHiIdx >= 0 ? (st.regs[targetHiIdx] ?? null) : null;
  const loV: RegVal = targetLoIdx >= 0 ? (flow.regs[targetLoIdx] as RegVal) : { tag: "top" };
  const hiV: RegVal = targetHiIdx >= 0 ? (flow.regs[targetHiIdx] as RegVal) : { tag: "top" };

  if (!isInt(loV) || !isInt(hiV) || loV.lo < 0 || hiV.lo < 0) {
    return {
      ok: false,
      code: "recursion-depth-exceeded",
      invariant: "bounded recursion interval measure",
      message:
        "recursive call to " +
        targetRangeId +
        " requires bounded non-negative integers in " +
        targetExpr.lo_reg +
        " and " +
        targetExpr.hi_reg,
    };
  }

  const rawIntervalHi = hiV.hi - loV.lo;
  const baseArgHi = rawIntervalHi > 0 ? rawIntervalHi : 0;
  const regLeqLoHi = findRegBound(flow, targetLoIdx, targetHiIdx);
  const flowProvesLoLeHi = (regLeqLoHi !== null && regLeqLoHi >= 0) || loV.hi <= hiV.lo;

  // Case 1: Linear shrink `(L_0 + cLo, H_0 + cHi)` with `cHi - cLo <= -1`.
  if (symLo !== null && symHi !== null && symLo.kind === "lo_off" && symHi.kind === "hi_off") {
    const netDelta = symHi.offset - symLo.offset;
    const nonNeg = flowProvesLoLeHi || (st.minEntryM >= 0 && st.minEntryM + netDelta >= 0);
    if (netDelta <= -1 && nonNeg) {
      const tightened =
        entryMaxMeasure !== null && entryMaxMeasure + netDelta >= 0
          ? Math.min(baseArgHi, entryMaxMeasure + netDelta)
          : baseArgHi;
      return {
        ok: true,
        argMeasureHi: tightened,
        shiftBits: 0,
        ceilHalf: false,
        minEntryM: st.minEntryM,
      };
    }
  }

  // Case 2: Left midpoint `(L_0 + cLo, L_0 + floor(M_0 / 2^k) + cHi)` with `cLo >= 0, cHi <= 0`.
  if (
    symLo !== null &&
    symHi !== null &&
    symLo.kind === "lo_off" &&
    symHi.kind === "mid" &&
    symLo.offset >= 0 &&
    symHi.offset <= 0
  ) {
    const k = symHi.shiftBits;
    const shiftDiff = symHi.offset - symLo.offset;
    const pow2k = Math.pow(2, k);
    const nonNeg =
      (shiftDiff === 0 && st.minEntryM >= 1) ||
      flowProvesLoLeHi ||
      (st.minEntryM >= 1 && Math.floor(st.minEntryM / pow2k) + shiftDiff >= 0);
    if (st.minEntryM >= 1 && nonNeg) {
      const maxFromEntry =
        entryMaxMeasure !== null ? Math.max(0, Math.floor(entryMaxMeasure / pow2k) + shiftDiff) : baseArgHi;
      return {
        ok: true,
        argMeasureHi: Math.min(baseArgHi, maxFromEntry),
        shiftBits: k,
        ceilHalf: false,
        minEntryM: st.minEntryM,
      };
    }
  }

  // Case 3: Right midpoint `(L_0 + floor(M_0 / 2^k) + cLo, H_0 + cHi)` with `cHi <= 0`.
  if (
    symLo !== null &&
    symHi !== null &&
    symLo.kind === "mid" &&
    symHi.kind === "hi_off" &&
    symHi.offset <= 0
  ) {
    const k = symLo.shiftBits;
    const offsetDelta = symHi.offset - symLo.offset;
    const pow2k = Math.pow(2, k);
    // Subcase 3a: Exclusive right half (e.g. binary search `(mid + 1, H_0)` where `offsetDelta <= -1`).
    if (offsetDelta <= -1 && st.minEntryM >= 1) {
      const nonNeg =
        (offsetDelta === -1 && st.minEntryM >= 1) ||
        flowProvesLoLeHi ||
        st.minEntryM - Math.floor(st.minEntryM / pow2k) + offsetDelta >= 0;
      if (nonNeg) {
        const isFloorHalf = k === 1;
        const maxFromEntry =
          entryMaxMeasure !== null
            ? Math.max(
                0,
                isFloorHalf
                  ? Math.floor(Math.max(0, entryMaxMeasure - 1) / 2) + (offsetDelta + 1)
                  : entryMaxMeasure + offsetDelta,
              )
            : baseArgHi;
        return {
          ok: true,
          argMeasureHi: Math.min(baseArgHi, maxFromEntry),
          shiftBits: isFloorHalf ? 1 : 0,
          ceilHalf: false,
          minEntryM: st.minEntryM,
        };
      }
    }
    // Subcase 3b: Inclusive right half (e.g. merge sort `(mid, H_0)` where `offsetDelta === 0`).
    // Requires `M_0 >= 2^k` so `floor(M_0 / 2^k) >= 1` and `M_0 - floor(M_0 / 2^k) <= M_0 - 1`!
    if (offsetDelta === 0 && st.minEntryM >= pow2k) {
      const maxFromEntry =
        entryMaxMeasure !== null
          ? Math.max(0, entryMaxMeasure - Math.floor(entryMaxMeasure / pow2k))
          : baseArgHi;
      return {
        ok: true,
        argMeasureHi: Math.min(baseArgHi, maxFromEntry),
        shiftBits: 0,
        ceilHalf: k === 1,
        minEntryM: st.minEntryM,
      };
    }
  }

  // Case 4: Quicksort / general pivot bounded in `[L_0, H_0]` via `between` or `FlowState.regLeq`.
  if (symLo !== null && symLo.kind === "lo_off" && symLo.offset >= 0) {
    // `(L_0 + cLo, p)` where `p = between(loGap, hiGap)` with `loGap >= cLo` and `hiGap + cLo >= 1`.
    if (symHi !== null && symHi.kind === "between") {
      const nonNeg = flowProvesLoLeHi || symHi.loGap >= symLo.offset;
      if (nonNeg && symHi.hiGap + symLo.offset >= 1) {
        const tightened =
          entryMaxMeasure !== null
            ? Math.min(baseArgHi, Math.max(0, entryMaxMeasure - (symHi.hiGap + symLo.offset)))
            : baseArgHi;
        return { ok: true, argMeasureHi: tightened, shiftBits: 0, ceilHalf: false, minEntryM: st.minEntryM };
      }
    }
    // Or `FlowState.regLeq` directly proves `lo' <= hi'` and `hi' + g <= H_0 + cHi` with `g - cHi + cLo >= 1`.
    if (flowProvesLoLeHi) {
      for (let r = 0; r < st.regs.length; r++) {
        const rs = st.regs[r] ?? null;
        if (rs !== null && rs.kind === "hi_off") {
          const gap = findRegBound(flow, targetHiIdx, r);
          if (gap !== null && gap - rs.offset + symLo.offset >= 1) {
            const dec = gap - rs.offset + symLo.offset;
            const tightened =
              entryMaxMeasure !== null ? Math.min(baseArgHi, Math.max(0, entryMaxMeasure - dec)) : baseArgHi;
            return { ok: true, argMeasureHi: tightened, shiftBits: 0, ceilHalf: false, minEntryM: st.minEntryM };
          }
        }
      }
    }
  }

  if (symHi !== null && symHi.kind === "hi_off" && symHi.offset <= 0) {
    // `(p, H_0 + cHi)` where `p = between(loGap, hiGap)` with `hiGap >= -cHi` and `loGap - cHi >= 1`.
    if (symLo !== null && symLo.kind === "between") {
      const nonNeg = flowProvesLoLeHi || symLo.hiGap >= -symHi.offset;
      if (nonNeg && symLo.loGap - symHi.offset >= 1) {
        const dec = symLo.loGap - symHi.offset;
        const tightened =
          entryMaxMeasure !== null ? Math.min(baseArgHi, Math.max(0, entryMaxMeasure - dec)) : baseArgHi;
        return { ok: true, argMeasureHi: tightened, shiftBits: 0, ceilHalf: false, minEntryM: st.minEntryM };
      }
    }
    // Or `FlowState.regLeq` directly proves `lo' <= hi'` and `L_0 + cLo + g <= lo'` with `g + cLo - cHi >= 1`.
    if (flowProvesLoLeHi) {
      for (let r = 0; r < st.regs.length; r++) {
        const rs = st.regs[r] ?? null;
        if (rs !== null && rs.kind === "lo_off") {
          const gap = findRegBound(flow, r, targetLoIdx);
          if (gap !== null && gap + rs.offset - symHi.offset >= 1) {
            const dec = gap + rs.offset - symHi.offset;
            const tightened =
              entryMaxMeasure !== null ? Math.min(baseArgHi, Math.max(0, entryMaxMeasure - dec)) : baseArgHi;
            return { ok: true, argMeasureHi: tightened, shiftBits: 0, ceilHalf: false, minEntryM: st.minEntryM };
          }
        }
      }
    }
  }

  return {
    ok: false,
    code: "recursion-unbounded",
    invariant: "strict recursion measure decrease",
    message:
      "recursive call to " +
      targetRangeId +
      " does not prove 0 <= (" +
      targetExpr.hi_reg +
      " - " +
      targetExpr.lo_reg +
      ") strictly less than entry measure",
  };
}

// ---------------------------------------------------------------------------
// Cycle participant discovery
// ---------------------------------------------------------------------------

/**
 * Computes the set of target range IDs participating in any cycle with `callerRangeId`.
 */
export function recursiveCycleParticipants(
  callerRangeId: string,
  callerEdges: readonly string[],
  targets: readonly CallTarget[],
): Set<string> {
  const adj = new Map<string, string[]>();
  adj.set(callerRangeId, callerEdges.slice());
  for (let i = 0; i < targets.length; i++) {
    const t = targets[i] as CallTarget;
    adj.set(t.rangeId, t.callees.slice());
  }

  const canReachCaller = new Set<string>();
  const revAdj = new Map<string, string[]>();
  for (const [u, vs] of adj.entries()) {
    for (let i = 0; i < vs.length; i++) {
      const v = vs[i] as string;
      let list = revAdj.get(v);
      if (list === undefined) {
        list = [];
        revAdj.set(v, list);
      }
      list.push(u);
    }
  }
  const revQueue: string[] = [];
  const callersOfCaller = revAdj.get(callerRangeId) ?? [];
  for (let i = 0; i < callersOfCaller.length; i++) {
    const c = callersOfCaller[i] as string;
    if (!canReachCaller.has(c)) {
      canReachCaller.add(c);
      revQueue.push(c);
    }
  }
  while (revQueue.length > 0) {
    const cur = revQueue.pop() as string;
    const preds = revAdj.get(cur) ?? [];
    for (let i = 0; i < preds.length; i++) {
      const p = preds[i] as string;
      if (!canReachCaller.has(p)) {
        canReachCaller.add(p);
        revQueue.push(p);
      }
    }
  }

  const fromCaller = new Set<string>();
  const fwdQueue: string[] = [];
  for (let i = 0; i < callerEdges.length; i++) {
    const e = callerEdges[i] as string;
    if (!fromCaller.has(e)) {
      fromCaller.add(e);
      fwdQueue.push(e);
    }
  }
  while (fwdQueue.length > 0) {
    const cur = fwdQueue.pop() as string;
    const nexts = adj.get(cur) ?? [];
    for (let i = 0; i < nexts.length; i++) {
      const nxt = nexts[i] as string;
      if (!fromCaller.has(nxt)) {
        fromCaller.add(nxt);
        fwdQueue.push(nxt);
      }
    }
  }

  const cycleNodes = new Set<string>();
  for (const node of fromCaller) {
    if (canReachCaller.has(node)) {
      cycleNodes.add(node);
    }
  }
  if (cycleNodes.size > 0) {
    cycleNodes.add(callerRangeId);
  }
  return cycleNodes;
}

// ---------------------------------------------------------------------------
// Entry contract param helpers
// ---------------------------------------------------------------------------

function findIntParam(contract: RoutineContract, regName: string, arch: ArchDescriptor): IntParam | null {
  const norm = archNormalizeReg(arch, regName);
  for (let i = 0; i < contract.abi.params.length; i++) {
    const p = contract.abi.params[i]!;
    if (p.kind === "int" && archNormalizeReg(arch, p.reg) === norm) {
      return p;
    }
  }
  return null;
}

function numericIntLimit(max: IntParam["max"], profile: LeafProfile): number | null {
  if (typeof max === "number") return max;
  if (max === "profile.max_input_bytes") return profile.maxInputBytes;
  if (max === "profile.max_copy_bytes") return profile.maxInputBytes;
  if (max === "profile.max_tracked") return MAX_TRACKED;
  return null;
}

// ---------------------------------------------------------------------------
// Asymmetric SCC worst-case stack computation
// ---------------------------------------------------------------------------

type SccEdge = { to: string; weight: number };

/**
 * Computes worst-case stack bytes across all call chains of length `<= maxDepth` (plus base
 * activation) starting at `callerRangeId` in the recursive SCC, without requiring identical
 * frame sizes across mutually recursive routines.
 */
function computeSccWorstStack(
  callerRangeId: string,
  callerBaseFrame: number,
  callerEdges: readonly SccEdge[],
  recursiveTargetIds: ReadonlySet<string>,
  peerMap: ReadonlyMap<string, CallTarget>,
  maxDepth: number,
): number {
  const nodes: string[] = [callerRangeId];
  for (const id of recursiveTargetIds) {
    if (id !== callerRangeId) nodes.push(id);
  }
  const idxOf = new Map<string, number>();
  for (let i = 0; i < nodes.length; i++) {
    idxOf.set(nodes[i] as string, i);
  }

  const baseWeight: number[] = [];
  const edges: { toIdx: number; weight: number }[][] = [];

  for (let i = 0; i < nodes.length; i++) {
    const id = nodes[i] as string;
    if (id === callerRangeId) {
      baseWeight.push(callerBaseFrame);
      const list: { toIdx: number; weight: number }[] = [];
      for (let e = 0; e < callerEdges.length; e++) {
        const edge = callerEdges[e]!;
        const toIdx = idxOf.get(edge.to);
        if (toIdx !== undefined) {
          list.push({ toIdx, weight: edge.weight });
        }
      }
      edges.push(list);
    } else {
      const peer = peerMap.get(id)!;
      const peerRec = peer.contract.abi.recursion!;
      // If peer declares `frame_bytes`, its own verification enforces `max(recFrame, baseFrame) <= frame_bytes`.
      // Otherwise its own verification enforces `(maxDepth + 1) * max(recFrame, baseFrame) <= stack_bytes`,
      // so `floor(stack_bytes / (maxDepth + 1))` is a sound upper bound on peer's per-activation stack.
      const peerFrame =
        peerRec.frame_bytes !== undefined
          ? peerRec.frame_bytes
          : Math.floor(peer.contract.abi.stack_bytes / (maxDepth + 1));
      baseWeight.push(peerFrame);
      const list: { toIdx: number; weight: number }[] = [];
      for (let c = 0; c < peer.callees.length; c++) {
        const toIdx = idxOf.get(peer.callees[c] as string);
        if (toIdx !== undefined) {
          list.push({ toIdx, weight: peerFrame });
        }
      }
      edges.push(list);
    }
  }

  // Exact finite-horizon DP: `prev[u]` = worst-case stack starting at `u` with depth budget `d - 1`.
  const count = nodes.length;
  let prev: number[] = baseWeight.slice();
  for (let d = 1; d <= maxDepth; d++) {
    const cur: number[] = baseWeight.slice();
    for (let u = 0; u < count; u++) {
      let best = cur[u] as number;
      const out = edges[u] as { toIdx: number; weight: number }[];
      for (let e = 0; e < out.length; e++) {
        const edge = out[e]!;
        const cand = edge.weight + (prev[edge.toIdx] as number);
        if (cand > best) best = cand;
      }
      cur[u] = best;
    }
    prev = cur;
  }
  return prev[0] as number;
}

// ---------------------------------------------------------------------------
// Main entry point
// ---------------------------------------------------------------------------

/**
 * Certifies bounded recursion for `callerContract` over `insns`, `cfg`, and `states`.
 */
export function verifyBoundedRecursion(
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  states: readonly FlowState[],
  callTargets: ReadonlyMap<number, CallTarget>,
  tailCallTargets: ReadonlyMap<number, CallTarget>,
  recursiveTargetIds: ReadonlySet<string>,
  callerContract: RoutineContract | null,
  profile: LeafProfile,
  arch: ArchDescriptor,
  callerVa: number = 0,
  provablyDisjointNonStackWrites: ReadonlySet<number> | null = null,
  callerRangeId: string = "",
  allTargets: readonly CallTarget[] = [],
): BoundedRecursionResult {
  if (recursiveTargetIds.size === 0) {
    return { ok: true, maxDepth: 0, totalStackBytes: 0, recursiveCallSites: 0, edgeWitnesses: [] };
  }

  // Caller MUST declare `abi.recursion` to participate in bounded recursion.
  const recSpec: RecursionSpec | undefined = callerContract?.abi.recursion;
  if (callerContract === null || recSpec === undefined) {
    return {
      ok: false,
      violation: bad(
        "call-cycle",
        insns[0] ?? null,
        "bounded recursion contract",
        "recursive routine must declare abi.recursion with measure_reg or measure_expr and max_depth",
      ),
    };
  }

  // Measure-decrease certification analyzes entry offset 0 only: reject any recursive routine
  // that exposes non-zero alternate entry offsets.
  if (
    callerContract.allowed_entry_offsets.length !== 1 ||
    callerContract.allowed_entry_offsets[0] !== 0
  ) {
    return {
      ok: false,
      violation: bad(
        "recursion-unbounded",
        insns[0] ?? null,
        "bounded recursion entry offset",
        "recursive routine must allow entry only at offset 0",
      ),
    };
  }

  const isIntervalMode = recSpec.measure_expr !== undefined;
  const n = insns.length;
  const maxSteps = Math.max(4096, n * 32);

  // Run forward RPO min-heap dataflow for either single-reg or interval (`hi - lo`) measure.
  let singleDeltaStates: (DeltaState | null)[] | null = null;
  let intervalStates: (IntervalState | null)[] | null = null;
  let entryMeasureReg = "";
  let entryMaxMeasure: number | null = null;

  if (!isIntervalMode) {
    if (recSpec.measure_reg === undefined) {
      return {
        ok: false,
        violation: bad(
          "call-cycle",
          insns[0] ?? null,
          "bounded recursion contract",
          "recursive routine must declare abi.recursion measure_reg or measure_expr",
        ),
      };
    }
    entryMeasureReg = archNormalizeReg(arch, recSpec.measure_reg);
    const entryMeasureIdx = archGprIndex(arch, entryMeasureReg);
    if (entryMeasureIdx < 0) {
      return {
        ok: false,
        violation: bad(
          "recursion-unbounded",
          insns[0] ?? null,
          "recursion measure",
          "declared recursion measure_reg " + recSpec.measure_reg + " is not a GPR",
        ),
      };
    }

    singleDeltaStates = [];
    for (let i = 0; i < n; i++) singleDeltaStates.push(null);
    const init = emptyDelta(arch.gpr64.length);
    init.regs[entryMeasureIdx] = { delta: 0, shiftBits: 0 };
    singleDeltaStates[0] = init;

    const work = createRpoWorklist(cfg);
    work.push(0);
    let steps = 0;
    while (work.size() > 0) {
      if (++steps > maxSteps) {
        return {
          ok: false,
          violation: bad(
            "recursion-unbounded",
            insns[0] ?? null,
            "recursion analysis limit",
            "recursion measure dataflow did not converge",
          ),
        };
      }
      const idx = work.pop();
      const cur = singleDeltaStates[idx] ?? null;
      if (cur === null) continue;
      const insn = insns[idx] as DecodedInsn;
      const flow = states[idx] as FlowState;
      const out = stepDelta(cur, insn, flow, callTargets.get(insn.offset), arch, provablyDisjointNonStackWrites);
      const succs = cfg.succ[idx] as number[];
      for (let s = 0; s < succs.length; s++) {
        const to = succs[s] as number;
        const prev = singleDeltaStates[to] ?? null;
        if (prev === null) {
          singleDeltaStates[to] = copyDelta(out);
          work.push(to);
        } else {
          const joined = joinDelta(prev, out);
          if (!equalDelta(prev, joined)) {
            singleDeltaStates[to] = joined;
            work.push(to);
          }
        }
      }
    }
  } else {
    const expr = recSpec.measure_expr as RecursionMeasureExpr;
    const entryLoReg = archNormalizeReg(arch, expr.lo_reg);
    const entryHiReg = archNormalizeReg(arch, expr.hi_reg);
    const entryLoIdx = archGprIndex(arch, entryLoReg);
    const entryHiIdx = archGprIndex(arch, entryHiReg);
    if (entryLoIdx < 0 || entryHiIdx < 0 || entryLoIdx === entryHiIdx) {
      return {
        ok: false,
        violation: bad(
          "recursion-unbounded",
          insns[0] ?? null,
          "recursion measure",
          "declared recursion measure_expr registers (" + expr.hi_reg + " - " + expr.lo_reg + ") must be distinct GPRs",
        ),
      };
    }

    const loParam = findIntParam(callerContract, expr.lo_reg, arch);
    const hiParam = findIntParam(callerContract, expr.hi_reg, arch);
    const loMax = loParam !== null ? numericIntLimit(loParam.max, profile) : null;
    const hiMax = hiParam !== null ? numericIntLimit(hiParam.max, profile) : null;
    const initMinM =
      loParam !== null && hiParam !== null && loMax !== null && hiParam.min >= loMax
        ? Math.min(64, hiParam.min - loMax)
        : -1;
    if (loParam !== null && hiMax !== null && hiMax >= loParam.min) {
      entryMaxMeasure = hiMax - loParam.min;
    }

    intervalStates = [];
    for (let i = 0; i < n; i++) intervalStates.push(null);
    const init = emptyIntervalState(arch.gpr64.length, initMinM);
    init.regs[entryLoIdx] = { kind: "lo_off", offset: 0 };
    init.regs[entryHiIdx] = { kind: "hi_off", offset: 0 };
    intervalStates[0] = init;

    const work = createRpoWorklist(cfg);
    work.push(0);
    let steps = 0;
    while (work.size() > 0) {
      if (++steps > maxSteps) {
        return {
          ok: false,
          violation: bad(
            "recursion-unbounded",
            insns[0] ?? null,
            "recursion analysis limit",
            "recursion measure dataflow did not converge",
          ),
        };
      }
      const idx = work.pop();
      const cur = intervalStates[idx] ?? null;
      if (cur === null) continue;
      const insn = insns[idx] as DecodedInsn;
      const flow = states[idx] as FlowState;
      const out = stepIntervalState(
        cur,
        insn,
        flow,
        callTargets.get(insn.offset),
        arch,
        provablyDisjointNonStackWrites,
      );
      const succs = cfg.succ[idx] as number[];
      for (let s = 0; s < succs.length; s++) {
        const to = succs[s] as number;
        const prev = intervalStates[to] ?? null;
        if (prev === null) {
          intervalStates[to] = copyIntervalState(out);
          work.push(to);
        } else {
          const joined = joinIntervalState(prev, out);
          if (!equalIntervalState(prev, joined)) {
            intervalStates[to] = joined;
            work.push(to);
          }
        }
      }
    }
  }

  // Collect peer CallTargets across the SCC for asymmetric worst-case stack computation.
  const peerMap = new Map<string, CallTarget>();
  for (let i = 0; i < allTargets.length; i++) {
    const t = allTargets[i]!;
    if (recursiveTargetIds.has(t.rangeId)) {
      peerMap.set(t.rangeId, t);
    }
  }
  for (const t of callTargets.values()) {
    if (recursiveTargetIds.has(t.rangeId) && !peerMap.has(t.rangeId)) {
      peerMap.set(t.rangeId, t);
    }
  }
  for (const t of tailCallTargets.values()) {
    if (recursiveTargetIds.has(t.rangeId) && !peerMap.has(t.rangeId)) {
      peerMap.set(t.rangeId, t);
    }
  }

  type ObservedRecSite = {
    insn: DecodedInsn;
    targetId: string;
    kind: "call" | "tail_call";
    label: string;
    argMeasureHi: number;
    shiftBits: number;
    ceilHalf: boolean;
    minEntryM: number;
    rankDecrease: number;
    callStackBytes: number;
  };

  const canonicalMeasureId =
    "recursion:" + (isIntervalMode ? "interval_sub" : "single_reg") + ":depth=" + String(recSpec.max_depth);
  const recSites: ObservedRecSite[] = [];
  const callerSccEdges: SccEdge[] = [];
  let maxFrameAtNonTailRec = 0;
  let hasNonTailRec = false;
  let hasMutualRec = false;
  let maxBaseFrame = 0;

  for (let i = 0; i < n; i++) {
    const insn = insns[i] as DecodedInsn;
    const flow = states[i] as FlowState;
    if (flow.frame.frameAlloc > maxBaseFrame) {
      maxBaseFrame = flow.frame.frameAlloc;
    }

    const isCall = insn.opClass === "call";
    const target = isCall ? callTargets.get(insn.offset) : tailCallTargets.get(insn.offset);
    if (target === undefined) {
      continue;
    }

    // Account for non-recursive callee stack usage while the recursive activation chain is live.
    if (!recursiveTargetIds.has(target.rangeId)) {
      const calleeStack =
        flow.frame.frameAlloc +
        (isCall ? arch.callReturnPushBytes : 0) +
        target.contract.abi.stack_bytes;
      if (calleeStack > maxBaseFrame) {
        maxBaseFrame = calleeStack;
      }
      continue;
    }

    const targetRec = target.contract.abi.recursion;
    if (targetRec === undefined || targetRec.max_depth !== recSpec.max_depth) {
      return {
        ok: false,
        violation: bad(
          "call-cycle",
          insn,
          "bounded recursion contract",
          "recursive target " + target.rangeId + " must declare matching abi.recursion max_depth",
        ),
      };
    }

    // Every direct or mutual recursive call/tail-call MUST enter its target at offset 0,
    // and the target must only expose entry offset 0.
    const targetOffset = insn.branchTarget !== null ? callerVa + insn.branchTarget - target.entryVa : -1;
    if (
      targetOffset !== 0 ||
      target.contract.allowed_entry_offsets.length !== 1 ||
      target.contract.allowed_entry_offsets[0] !== 0
    ) {
      return {
        ok: false,
        violation: bad(
          "recursion-unbounded",
          insn,
          "bounded recursion entry offset",
          "recursive call to " + target.rangeId + " must target entry offset 0 only",
        ),
      };
    }

    const isSelfCall =
      target.contract.id === callerContract.id &&
      target.contract.code_sha256 === callerContract.code_sha256;
    if (!isSelfCall) {
      hasMutualRec = true;
    }

    if (!isIntervalMode) {
      if (targetRec.measure_reg === undefined || targetRec.measure_expr !== undefined) {
        return {
          ok: false,
          violation: bad(
            "recursion-unbounded",
            insn,
            "bounded recursion measure kind",
            "recursive target " + target.rangeId + " must declare measure_reg matching caller measure kind",
          ),
        };
      }
      const targetMeasureReg = archNormalizeReg(arch, targetRec.measure_reg);
      const targetMeasureIdx = archGprIndex(arch, targetMeasureReg);
      const dState = singleDeltaStates![i] ?? null;
      const callDelta = dState !== null && targetMeasureIdx >= 0 ? (dState.regs[targetMeasureIdx] ?? null) : null;

      // 1. Strict decrease: `measure_call <= M_0 - 1`.
      if (callDelta === null || callDelta.delta >= 0) {
        return {
          ok: false,
          violation: bad(
            "recursion-unbounded",
            insn,
            "strict recursion measure decrease",
            "recursive call to " +
              target.rangeId +
              " does not prove " +
              targetMeasureReg +
              " strictly less than entry " +
              entryMeasureReg,
          ),
        };
      }

      // 2. Non-negativity and finite upper bound on argument measure.
      const argVal: RegVal = targetMeasureIdx >= 0 ? (flow.regs[targetMeasureIdx] as RegVal) : { tag: "top" };
      if (!isInt(argVal) || argVal.lo < 0) {
        const detail = isInt(argVal)
          ? "[" + String(argVal.lo) + ", " + String(argVal.hi) + "]"
          : argVal.tag;
        return {
          ok: false,
          violation: bad(
            "recursion-depth-exceeded",
            insn,
            "bounded recursion depth",
            "recursive call argument " +
              targetMeasureReg +
              " has range " +
              detail +
              ", outside [0, " +
              String(recSpec.max_depth - 1) +
              "] for max_depth " +
              String(recSpec.max_depth),
          ),
        };
      }

      const siteKind: "call" | "tail_call" = isCall ? "call" : "tail_call";
      const siteCallStackBytes = isCall ? flow.frame.frameAlloc + arch.callReturnPushBytes : 0;
      recSites.push({
        insn,
        targetId: target.rangeId,
        kind: siteKind,
        label: targetMeasureReg,
        argMeasureHi: argVal.hi,
        shiftBits: callDelta.shiftBits,
        ceilHalf: false,
        minEntryM: callDelta.shiftBits >= 1 ? 1 : 0,
        rankDecrease: Math.max(1, -callDelta.delta),
        callStackBytes: siteCallStackBytes,
      });
    } else {
      if (targetRec.measure_expr === undefined || targetRec.measure_reg !== undefined) {
        return {
          ok: false,
          violation: bad(
            "recursion-unbounded",
            insn,
            "bounded recursion measure kind",
            "recursive target " + target.rangeId + " must declare measure_expr matching caller measure kind",
          ),
        };
      }
      const targetLoReg = archNormalizeReg(arch, targetRec.measure_expr.lo_reg);
      const targetHiReg = archNormalizeReg(arch, targetRec.measure_expr.hi_reg);
      const targetLoIdx = archGprIndex(arch, targetLoReg);
      const targetHiIdx = archGprIndex(arch, targetHiReg);
      const iState = intervalStates![i] ?? null;
      if (iState === null) {
        return {
          ok: false,
          violation: bad(
            "recursion-unbounded",
            insn,
            "strict recursion measure decrease",
            "unreachable or uninitialized interval recursion state at call to " + target.rangeId,
          ),
        };
      }
      const check = evaluateIntervalCallSite(
        iState,
        flow,
        targetLoIdx,
        targetHiIdx,
        target.rangeId,
        targetRec.measure_expr,
        entryMaxMeasure,
      );
      if (check.ok === false) {
        return {
          ok: false,
          violation: bad(check.code, insn, check.invariant, check.message),
        };
      }
      const siteKind: "call" | "tail_call" = isCall ? "call" : "tail_call";
      const siteCallStackBytes = isCall ? flow.frame.frameAlloc + arch.callReturnPushBytes : 0;
      recSites.push({
        insn,
        targetId: target.rangeId,
        kind: siteKind,
        label: "(" + targetHiReg + " - " + targetLoReg + ")",
        argMeasureHi: check.argMeasureHi,
        shiftBits: check.shiftBits,
        ceilHalf: check.ceilHalf,
        minEntryM: check.minEntryM,
        rankDecrease: 1,
        callStackBytes: siteCallStackBytes,
      });
    }

    if (isCall) {
      hasNonTailRec = true;
      const callerFramePlusRet = flow.frame.frameAlloc + arch.callReturnPushBytes;
      if (callerFramePlusRet > maxFrameAtNonTailRec) {
        maxFrameAtNonTailRec = callerFramePlusRet;
      }
      callerSccEdges.push({ to: target.rangeId, weight: callerFramePlusRet });
    } else {
      callerSccEdges.push({ to: target.rangeId, weight: 0 });
    }
  }

  // 3. Depth bound check across all recursive call sites:
  //    - Logarithmic floor-shift mode (direct self-recursion only, EVERY site proves `shiftBits >= 1`):
  //      with `k = min(shiftBits)`, nested calls <= `1 + ceil(bitLength(argMeasureHi) / k)`
  //      (total activations = nested calls + 1, explicitly counting the base activation).
  //    - Logarithmic ceil-halving mode (direct self-recursion only, EVERY site proves halving or ceil-half):
  //      if every site has `minEntryM >= 2`, nested calls <= `1 + bitLength(argMeasureHi - 1)`;
  //      otherwise nested calls <= `2 + bitLength(argMeasureHi)` (accounting for `1 -> 0` base step).
  //    - Linear mode (default / mutual recursion / mixed): `argMeasureHi <= max_depth - 1`.
  let allFloorShift = !hasMutualRec && recSites.length > 0;
  let minShiftBits = 64;
  let allHalvingOrCeilHalf = !hasMutualRec && recSites.length > 0;
  let allMinEntryAtLeast2 = recSites.length > 0;

  for (let i = 0; i < recSites.length; i++) {
    const site = recSites[i]!;
    if (site.shiftBits < 1) {
      allFloorShift = false;
    } else if (site.shiftBits < minShiftBits) {
      minShiftBits = site.shiftBits;
    }
    if (site.shiftBits < 1 && !site.ceilHalf) {
      allHalvingOrCeilHalf = false;
    }
    if (site.minEntryM < 2) {
      allMinEntryAtLeast2 = false;
    }
  }

  for (let i = 0; i < recSites.length; i++) {
    const site = recSites[i]!;
    if (allFloorShift) {
      const nestedCalls =
        site.argMeasureHi <= 0 ? 1 : 1 + Math.ceil(bitLength(site.argMeasureHi) / minShiftBits);
      if (nestedCalls > recSpec.max_depth) {
        return {
          ok: false,
          violation: bad(
            "recursion-depth-exceeded",
            site.insn,
            "bounded logarithmic recursion depth",
            "logarithmic recursive call argument " +
              site.label +
              " up to " +
              String(site.argMeasureHi) +
              " with shift k=" +
              String(minShiftBits) +
              " requires " +
              String(nestedCalls) +
              " nested calls (" +
              String(nestedCalls + 1) +
              " activations including base), exceeding max_depth " +
              String(recSpec.max_depth),
          ),
        };
      }
    } else if (allHalvingOrCeilHalf) {
      const nestedCalls = allMinEntryAtLeast2
        ? site.argMeasureHi <= 1
          ? 1
          : 1 + bitLength(site.argMeasureHi - 1)
        : site.argMeasureHi <= 0
          ? 1
          : 2 + bitLength(site.argMeasureHi);
      if (nestedCalls > recSpec.max_depth) {
        return {
          ok: false,
          violation: bad(
            "recursion-depth-exceeded",
            site.insn,
            "bounded logarithmic recursion depth",
            "halving recursive call argument " +
              site.label +
              " up to " +
              String(site.argMeasureHi) +
              " requires " +
              String(nestedCalls) +
              " nested calls (" +
              String(nestedCalls + 1) +
              " activations including base), exceeding max_depth " +
              String(recSpec.max_depth),
          ),
        };
      }
    } else if (site.argMeasureHi >= recSpec.max_depth) {
      return {
        ok: false,
        violation: bad(
          "recursion-depth-exceeded",
          site.insn,
          "bounded recursion depth",
          "recursive call argument " +
            site.label +
            " has upper bound " +
            String(site.argMeasureHi) +
            ", outside [0, " +
            String(recSpec.max_depth - 1) +
            "] for max_depth " +
            String(recSpec.max_depth),
        ),
      };
    }
  }

  // 4. Verify optional declared `frame_bytes` bound on caller's own single activation.
  const callerSingleFrame = Math.max(maxFrameAtNonTailRec, maxBaseFrame);
  if (recSpec.frame_bytes !== undefined && callerSingleFrame > recSpec.frame_bytes) {
    return {
      ok: false,
      violation: bad(
        "stack-imbalance",
        insns[0] ?? null,
        "bounded recursion frame budget",
        "single-activation frame " +
          String(callerSingleFrame) +
          " bytes exceeds declared abi.recursion.frame_bytes " +
          String(recSpec.frame_bytes) +
          " bytes",
      ),
    };
  }

  // 5. Worst-case stack across `max_depth` nested calls + base activation (explicitly supporting
  //    asymmetric mutual recursion frames via finite-horizon SCC DP).
  let totalStackBytes: number;
  if (!hasMutualRec) {
    totalStackBytes = hasNonTailRec
      ? recSpec.max_depth * maxFrameAtNonTailRec + maxBaseFrame
      : maxBaseFrame;
  } else {
    const effCallerId = callerRangeId.length > 0 ? callerRangeId : callerContract.id;
    // Ensure every non-caller member of `recursiveTargetIds` has a valid peer contract.
    for (const id of recursiveTargetIds) {
      if (id === effCallerId) continue;
      const peer = peerMap.get(id);
      if (peer === undefined || peer.contract.abi.recursion === undefined || peer.contract.abi.recursion.max_depth !== recSpec.max_depth) {
        return {
          ok: false,
          violation: bad(
            "call-cycle",
            insns[0] ?? null,
            "bounded recursion contract",
            "mutual recursion peer " + id + " must declare matching abi.recursion max_depth",
          ),
        };
      }
    }
    const sccDpStack = computeSccWorstStack(
      effCallerId,
      maxBaseFrame,
      callerSccEdges,
      recursiveTargetIds,
      peerMap,
      recSpec.max_depth,
    );
    if (recSpec.frame_bytes !== undefined) {
      totalStackBytes = sccDpStack;
    } else {
      // Without explicit `frame_bytes`, enforce `(max_depth + 1) * callerSingleFrame` as well so
      // peer verifications using `floor(stack_bytes / (max_depth + 1))` remain unconditionally sound.
      const uniformMin = (recSpec.max_depth + 1) * callerSingleFrame;
      totalStackBytes = sccDpStack > uniformMin ? sccDpStack : uniformMin;
    }
  }

  if (totalStackBytes > callerContract.abi.stack_bytes) {
    return {
      ok: false,
      violation: bad(
        "stack-imbalance",
        insns[0] ?? null,
        "bounded recursion contract stack budget",
        "worst-case recursive stack " +
          String(totalStackBytes) +
          " bytes exceeds declared abi.stack_bytes " +
          String(callerContract.abi.stack_bytes) +
          " bytes",
      ),
    };
  }

  if (totalStackBytes > profile.maxStackBytes) {
    return {
      ok: false,
      violation: bad(
        "stack-imbalance",
        insns[0] ?? null,
        "bounded recursion stack budget",
        "worst-case recursive stack " +
          String(totalStackBytes) +
          " bytes (max_depth " +
          String(recSpec.max_depth) +
          " x " +
          String(maxFrameAtNonTailRec) +
          " + " +
          String(maxBaseFrame) +
          ") exceeds profile limit " +
          String(profile.maxStackBytes) +
          " bytes",
      ),
    };
  }

  const aggregatedWitnesses = new Map<string, ProvedRecursionEdgeWitness>();
  for (let i = 0; i < recSites.length; i++) {
    const site = recSites[i]!;
    const key = site.targetId + "\0" + site.kind;
    const prev = aggregatedWitnesses.get(key);
    if (prev === undefined) {
      aggregatedWitnesses.set(key, {
        targetRangeId: site.targetId,
        kind: site.kind,
        measureId: canonicalMeasureId,
        rankDecrease: site.rankDecrease,
        callStackBytes: site.callStackBytes,
      });
    } else {
      aggregatedWitnesses.set(key, {
        targetRangeId: site.targetId,
        kind: site.kind,
        measureId: canonicalMeasureId,
        rankDecrease: Math.min(prev.rankDecrease, site.rankDecrease),
        callStackBytes: Math.max(prev.callStackBytes, site.callStackBytes),
      });
    }
  }

  return {
    ok: true,
    maxDepth: recSpec.max_depth,
    totalStackBytes,
    recursiveCallSites: recSites.length,
    edgeWitnesses: Array.from(aggregatedWitnesses.values()),
  };
}
