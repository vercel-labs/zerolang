/**
 * Fail-closed bounded recursion certification.
 *
 * A routine may participate in direct or mutual recursion only when its contract declares
 * `abi.recursion = { measure_reg, max_depth }` (and every member of a mutual cycle
 * declares the same `max_depth`), every recursive call edge strictly decreases the
 * non-negative integer measure (`0 <= measure_call <= measure_entry - 1`), the measure at
 * every recursive call is bounded below `max_depth`, and worst-case stack consumption
 * across `max_depth` nested activations fits inside `profile.maxStackBytes`.
 *
 * Any recursion lacking a contract declaration, strict measure decrease, non-negativity,
 * depth bound, or stack budget fails closed.
 */
import { archGprIndex, archNormalizeReg, type ArchDescriptor } from "../arch/descriptor.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import type { RecursionSpec, RoutineContract } from "../catalog/schema.ts";
import type { CallTarget } from "./calls.ts";
import { callWritesRegs } from "./calls.ts";
import type { Cfg, Violation } from "./cfg.ts";
import { isInt, type FlowState, type RegVal } from "./domain.ts";
import type { LeafProfile } from "./isa-profile.ts";

/**
 * Per-instruction upper-bound offset relative to entry measure `M_0`:
 *   `regs[r] = d` means at this point, register `r` holds an integer `<= M_0 + d`.
 *   `null` means unknown / not proven bounded by `M_0 + d`.
 * Stack slots track spills by frame depth (bytes below entry `rsp`) so callee-saved
 * saves (`push rbx; mov rbx, rdi; ...; call self; ...; lea rdi, [rbx - 2]; call self`)
 * and frame spills (`mov [rsp + k], rdi; ...; mov rdi, [rsp + k]`) retain exact deltas!
 */
type StackDeltaSlot = {
  delta: number;
  width: number;
};

type DeltaState = {
  regs: (number | null)[];
  /** Spilled measure deltas keyed by signed byte offset relative to entry `rsp` (`disp - frameAlloc`). */
  slots: Map<number, StackDeltaSlot>;
};

export type BoundedRecursionResult =
  | { ok: true; maxDepth: number; totalStackBytes: number; recursiveCallSites: number }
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

function emptyDelta(numRegs: number): DeltaState {
  const regs: (number | null)[] = [];
  for (let i = 0; i < numRegs; i++) regs.push(null);
  return { regs, slots: new Map<number, StackDeltaSlot>() };
}

function copyDelta(s: DeltaState): DeltaState {
  const slots = new Map<number, StackDeltaSlot>();
  for (const [k, v] of s.slots.entries()) {
    slots.set(k, { delta: v.delta, width: v.width });
  }
  return { regs: s.regs.slice(), slots };
}

function joinDelta(a: DeltaState, b: DeltaState): DeltaState {
  const regs: (number | null)[] = [];
  for (let i = 0; i < a.regs.length; i++) {
    const va = a.regs[i] ?? null;
    const vb = b.regs[i] ?? null;
    if (va !== null && vb !== null) {
      regs.push(va > vb ? va : vb);
    } else {
      regs.push(null);
    }
  }
  const slots = new Map<number, StackDeltaSlot>();
  for (const [k, va] of a.slots.entries()) {
    const vb = b.slots.get(k);
    if (vb !== undefined && vb.width === va.width) {
      slots.set(k, { delta: va.delta > vb.delta ? va.delta : vb.delta, width: va.width });
    }
  }
  return { regs, slots };
}

function equalDelta(a: DeltaState, b: DeltaState): boolean {
  if (a.regs.length !== b.regs.length) return false;
  for (let i = 0; i < a.regs.length; i++) {
    if ((a.regs[i] ?? null) !== (b.regs[i] ?? null)) return false;
  }
  if (a.slots.size !== b.slots.size) return false;
  for (const [k, v] of a.slots.entries()) {
    const bv = b.slots.get(k);
    if (bv === undefined || bv.delta !== v.delta || bv.width !== v.width) return false;
  }
  return true;
}

function invalidateOverlappingSlots(slots: Map<number, StackDeltaSlot>, writeOff: number, writeWidth: number): void {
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

function invalidateSlotsBelowRsp(slots: Map<number, StackDeltaSlot>, minValidOff: number): void {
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

function isFullWidthGprDef(insn: DecodedInsn): boolean {
  return (
    (insn.opWidth === 64 && insn.dstSubReg === "full64") ||
    (insn.opWidth === 32 && insn.dstSubReg === "low32")
  );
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

function stepDelta(
  s: DeltaState,
  insn: DecodedInsn,
  flowState: FlowState,
  callTarget: CallTarget | undefined,
  arch: ArchDescriptor,
): DeltaState {
  const next = copyDelta(s);
  const op = insn.opName;
  const rspDepth = flowState.frame.rspOffset;

  // Enforce structural invariant: no tracked slot may ever lie below current live `rsp` (`-rspDepth`).
  invalidateSlotsBelowRsp(next.slots, -rspDepth);

  // Stack push: record pushed register's delta at signed offset `-(rspDepth + 8)`.
  // Note: x86-64 `push r64` leaves `srcReg` null and lists the pushed register in `readsRegs`.
  if (op === "push") {
    const pushedReg =
      insn.srcReg !== null ? archNormalizeReg(arch, insn.srcReg) : firstNonStackGpr(arch, insn.readsRegs);
    if (pushedReg !== null) {
      const sIdx = archGprIndex(arch, pushedReg);
      const slotOff = -(rspDepth + 8);
      invalidateOverlappingSlots(next.slots, slotOff, 8);
      const d = sIdx >= 0 ? (s.regs[sIdx] ?? null) : null;
      if (d !== null) next.slots.set(slotOff, { delta: d, width: 8 });
      return next;
    }
  }

  // Stack pop: restore popped register's delta from `-rspDepth` and invalidate the popped slot.
  if (op === "pop") {
    const poppedReg =
      insn.dstReg !== null ? archNormalizeReg(arch, insn.dstReg) : firstNonStackGpr(arch, insn.writesRegs);
    if (poppedReg !== null) {
      const dIdx = archGprIndex(arch, poppedReg);
      const slotOff = -rspDepth;
      const entry = next.slots.get(slotOff);
      if (dIdx >= 0) {
        next.regs[dIdx] = entry !== undefined && entry.width === 8 ? entry.delta : null;
      }
      invalidateOverlappingSlots(next.slots, slotOff, 8);
      invalidateSlotsBelowRsp(next.slots, -(rspDepth - 8));
      return next;
    }
  }

  // Call: clobbers declared clobber + return registers and invalidates everything below live `rsp`
  // (where the return address and callee frame live).
  if (insn.opClass === "call") {
    invalidateSlotsBelowRsp(next.slots, -rspDepth);
    if (callTarget !== undefined) {
      const clob = callWritesRegs(callTarget.contract);
      for (let i = 0; i < clob.length; i++) {
        const idx = archGprIndex(arch, clob[i] as string);
        if (idx >= 0) next.regs[idx] = null;
      }
    } else {
      for (let i = 0; i < next.regs.length; i++) next.regs[i] = null;
    }
    return next;
  }

  // Stack pointer adjustment (`add rsp, imm` / `sub rsp, imm` / any other write to `rsp`):
  // deallocating stack space MUST immediately invalidate all slots below the new live `rsp`, and
  // allocating fresh stack space MUST NOT resurrect stale deltas below the old live `rsp`.
  if (insn.dstReg !== null && archNormalizeReg(arch, insn.dstReg) === arch.stackReg) {
    if (op === "add" && insn.srcReg === null && insn.immediate !== null && insn.immediate >= 0) {
      const newRspDepth = rspDepth - insn.immediate;
      invalidateSlotsBelowRsp(next.slots, -newRspDepth);
    } else if (op === "sub" && insn.srcReg === null && insn.immediate !== null && insn.immediate >= 0) {
      invalidateSlotsBelowRsp(next.slots, -rspDepth);
    } else {
      next.slots.clear();
    }
    return next;
  }

  // First: invalidate stack slots on ANY memory write that may overlap or alias the stack frame!
  // This catches immediate stores (`mov [rsp+k], 0`), read-modify-writes (`add [rsp+k], 1`),
  // partial-byte overwrites, indexed stack writes, and pointer-aliased writes (`mov [rax], ...`).
  for (let mi = 0; mi < insn.memAccess.length; mi++) {
    const m = insn.memAccess[mi]!;
    if (m.kind === "read") continue;
    if (m.base !== null && archNormalizeReg(arch, m.base) === arch.stackReg && m.index === null) {
      const writeOff = m.disp - rspDepth;
      invalidateOverlappingSlots(next.slots, writeOff, m.width);
    } else {
      next.slots.clear();
      break;
    }
  }

  // Stack spill store: `mov [rsp + disp], srcReg` (full 32-bit or 64-bit register store).
  if (
    op === "mov" &&
    insn.srcReg !== null &&
    (insn.opWidth === 32 || insn.opWidth === 64) &&
    insn.memAccess.length === 1 &&
    (insn.memAccess[0]!).kind === "write" &&
    (insn.memAccess[0]!).base !== null &&
    archNormalizeReg(arch, (insn.memAccess[0]!).base as string) === arch.stackReg &&
    (insn.memAccess[0]!).index === null
  ) {
    const m = insn.memAccess[0]!;
    const writeOff = m.disp - rspDepth;
    if (writeOff < 0 && writeOff >= -rspDepth) {
      const sIdx = archGprIndex(arch, archNormalizeReg(arch, insn.srcReg));
      const d = sIdx >= 0 ? (s.regs[sIdx] ?? null) : null;
      if (d !== null) next.slots.set(writeOff, { delta: d, width: m.width });
    }
    return next;
  }

  // Stack spill reload: `mov dstReg, [rsp + disp]` (matching exact spilled width, 32/64-bit).
  if (
    op === "mov" &&
    insn.dstReg !== null &&
    isFullWidthGprDef(insn) &&
    insn.memAccess.length === 1 &&
    (insn.memAccess[0]!).kind === "read" &&
    (insn.memAccess[0]!).base !== null &&
    archNormalizeReg(arch, (insn.memAccess[0]!).base as string) === arch.stackReg &&
    (insn.memAccess[0]!).index === null
  ) {
    const m = insn.memAccess[0]!;
    const dIdx = archGprIndex(arch, archNormalizeReg(arch, insn.dstReg));
    const readOff = m.disp - rspDepth;
    if (dIdx >= 0) {
      const entry = readOff >= -rspDepth ? next.slots.get(readOff) : undefined;
      next.regs[dIdx] = entry !== undefined && entry.width === m.width ? entry.delta : null;
    }
    return next;
  }

  // Exact value-preserving register-to-register `mov` ONLY (`movzx` and partial-width moves
  // truncate bits and MUST clear delta!).
  if (
    op === "mov" &&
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
      const exactCopy =
        insn.opWidth === 64 || (insn.opWidth === 32 && isInt(sv) && sv.lo >= 0 && sv.hi <= 0xffffffff);
      next.regs[dIdx] = exactCopy && sIdx >= 0 ? (s.regs[sIdx] ?? null) : null;
    }
    return next;
  }

  // `lea dst, [base + disp]` with no index and `disp < 0` (e.g. `lea rdi, [rbx - 1]` or `[rbx - 2]`).
  if (op === "lea" && insn.dstReg !== null && isFullWidthGprDef(insn) && insn.memAccess.length === 1) {
    const m = insn.memAccess[0]!;
    const dIdx = archGprIndex(arch, archNormalizeReg(arch, insn.dstReg));
    if (dIdx >= 0) {
      if (!m.ripRelative && insn.addr32 !== true && m.base !== null && m.index === null) {
        const bIdx = archGprIndex(arch, archNormalizeReg(arch, m.base));
        const bd = bIdx >= 0 ? (s.regs[bIdx] ?? null) : null;
        const bv: RegVal = bIdx >= 0 ? (flowState.regs[bIdx] as RegVal) : { tag: "top" };
        if (bd !== null && isInt(bv) && bv.lo >= 0) {
          if (m.disp < 0 && bv.lo + m.disp >= 0) {
            next.regs[dIdx] = bd + m.disp;
            return next;
          }
          if (m.disp === 0) {
            next.regs[dIdx] = bd;
            return next;
          }
          if (m.disp > 0 && bd + m.disp <= 0) {
            next.regs[dIdx] = bd + m.disp;
            return next;
          }
        }
      }
      next.regs[dIdx] = null;
    }
    return next;
  }

  // `dec dst`, `sub dst, imm`, `add dst, imm` (with no unsigned underflow!).
  if (
    (op === "dec" || op === "sub" || op === "add") &&
    insn.dstReg !== null &&
    insn.srcReg === null &&
    insn.memAccess.length === 0 &&
    isFullWidthGprDef(insn)
  ) {
    const dIdx = archGprIndex(arch, archNormalizeReg(arch, insn.dstReg));
    if (dIdx >= 0) {
      const prevD = s.regs[dIdx] ?? null;
      const dv: RegVal = flowState.regs[dIdx] as RegVal;
      const delta =
        op === "dec"
          ? -1
          : insn.immediate !== null
            ? op === "sub"
              ? -insn.immediate
              : insn.immediate
            : null;
      if (prevD !== null && delta !== null && isInt(dv) && dv.lo >= 0) {
        if (delta < 0 && dv.lo + delta >= 0) {
          next.regs[dIdx] = prevD + delta;
          return next;
        }
        if (delta > 0 && prevD + delta <= 0) {
          next.regs[dIdx] = prevD + delta;
          return next;
        }
        if (delta === 0) {
          next.regs[dIdx] = prevD;
          return next;
        }
      }
      next.regs[dIdx] = null;
    }
    return next;
  }

  // `shr dst, k`: x86-64 masks shift counts mod 32 (32-bit) / mod 64 (64-bit), so a shift by
  // 32 (32-bit) or 64 (64-bit) is a no-op! Require `1 <= k < opWidth` AND `effShift >= 1`
  // AND `dv.lo >= 1` to prove strict decrease `floor(x / 2^effShift) <= x - 1`.
  if (
    op === "shr" &&
    insn.dstReg !== null &&
    insn.immediate !== null &&
    insn.memAccess.length === 0 &&
    isFullWidthGprDef(insn)
  ) {
    const dIdx = archGprIndex(arch, archNormalizeReg(arch, insn.dstReg));
    if (dIdx >= 0) {
      const shiftMask = insn.opWidth === 64 ? 63 : 31;
      const effShift = insn.immediate & shiftMask;
      const prevD = s.regs[dIdx] ?? null;
      const dv: RegVal = flowState.regs[dIdx] as RegVal;
      if (
        insn.immediate >= 1 &&
        insn.immediate < insn.opWidth &&
        effShift >= 1 &&
        prevD !== null &&
        isInt(dv) &&
        dv.lo >= 1
      ) {
        next.regs[dIdx] = prevD - 1;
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

/**
 * Computes the set of target range IDs participating in any cycle with `callerRangeId`.
 */
export function recursiveCycleParticipants(
  callerRangeId: string,
  callerEdges: readonly string[],
  targets: readonly CallTarget[],
): Set<string> {
  // Build adjacency list over all ranges.
  const adj = new Map<string, string[]>();
  adj.set(callerRangeId, callerEdges.slice());
  for (let i = 0; i < targets.length; i++) {
    const t = targets[i] as CallTarget;
    adj.set(t.rangeId, t.callees.slice());
  }

  // A node `u` is on a cycle with `callerRangeId` iff `u` is reachable from `callerRangeId`
  // AND `callerRangeId` is reachable from `u` (including direct self-edge).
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
): BoundedRecursionResult {
  if (recursiveTargetIds.size === 0) {
    return { ok: true, maxDepth: 0, totalStackBytes: 0, recursiveCallSites: 0 };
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
        "recursive routine must declare abi.recursion with measure_reg and max_depth",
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

  const entryMeasureReg = archNormalizeReg(arch, recSpec.measure_reg);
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

  // Run forward dataflow for `delta` relative to entry measure `M_0`.
  const n = insns.length;
  const deltaStates: (DeltaState | null)[] = [];
  for (let i = 0; i < n; i++) deltaStates.push(null);

  const init = emptyDelta(arch.gpr64.length);
  init.regs[entryMeasureIdx] = 0;
  deltaStates[0] = init;

  const worklist: number[] = [0];
  let steps = 0;
  const maxSteps = Math.max(4096, n * 32);

  while (worklist.length > 0) {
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
    const idx = worklist.pop() as number;
    const cur = deltaStates[idx] ?? null;
    if (cur === null) continue;
    const insn = insns[idx] as DecodedInsn;
    const flow = states[idx] as FlowState;
    const out = stepDelta(cur, insn, flow, callTargets.get(insn.offset), arch);
    const succs = cfg.succ[idx] as number[];
    for (let s = 0; s < succs.length; s++) {
      const to = succs[s] as number;
      const prev = deltaStates[to] ?? null;
      if (prev === null) {
        deltaStates[to] = copyDelta(out);
        worklist.push(to);
      } else {
        const joined = joinDelta(prev, out);
        if (!equalDelta(prev, joined)) {
          deltaStates[to] = joined;
          worklist.push(to);
        }
      }
    }
  }

  // Verify every recursive call / tail-call site AND compute worst-case recursive stack depth.
  let recursiveCallSites = 0;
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

    // Account for non-recursive callee stack usage while the recursive activation chain is live!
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

    recursiveCallSites += 1;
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

    const targetMeasureReg = archNormalizeReg(arch, targetRec.measure_reg);
    const targetMeasureIdx = archGprIndex(arch, targetMeasureReg);
    const dState = deltaStates[i] ?? null;
    const callDelta = dState !== null && targetMeasureIdx >= 0 ? (dState.regs[targetMeasureIdx] ?? null) : null;

    // 1. Strict decrease: `measure_call <= M_0 - 1`.
    if (callDelta === null || callDelta >= 0) {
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

    // 2. Non-negativity and upper depth bound: `0 <= measure_call <= max_depth - 1`.
    const argVal: RegVal = targetMeasureIdx >= 0 ? (flow.regs[targetMeasureIdx] as RegVal) : { tag: "top" };
    if (!isInt(argVal) || argVal.lo < 0 || argVal.hi >= recSpec.max_depth) {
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

    const isSelfCall =
      target.contract.id === callerContract.id &&
      target.contract.code_sha256 === callerContract.code_sha256;
    if (!isSelfCall) {
      hasMutualRec = true;
      if (target.contract.abi.stack_bytes > callerContract.abi.stack_bytes) {
        return {
          ok: false,
          violation: bad(
            "stack-imbalance",
            insn,
            "bounded recursion contract stack budget",
            "mutual recursive target " +
              target.rangeId +
              " declares abi.stack_bytes " +
              String(target.contract.abi.stack_bytes) +
              ", exceeding caller abi.stack_bytes " +
              String(callerContract.abi.stack_bytes),
          ),
        };
      }
    }

    if (isCall) {
      hasNonTailRec = true;
      const callerFramePlusRet = flow.frame.frameAlloc + arch.callReturnPushBytes;
      if (callerFramePlusRet > maxFrameAtNonTailRec) {
        maxFrameAtNonTailRec = callerFramePlusRet;
      }
    }
  }

  // 3. Worst-case stack across `max_depth` nested calls + base-case activation.
  //    - For direct self-recursion: pure tail recursion does not grow with depth; non-tail
  //      recursion uses at most `max_depth * maxFrameAtNonTailRec + maxBaseFrame`.
  //    - For mutual recursion: every SCC member bounds each activation (recursive frame or
  //      base activation) uniformly so any chain of up to `max_depth + 1` activations across
  //      mutually recursive routines fits inside `callerContract.abi.stack_bytes`.
  const totalStackBytes = hasMutualRec
    ? (recSpec.max_depth + 1) * Math.max(maxFrameAtNonTailRec, maxBaseFrame)
    : hasNonTailRec
      ? recSpec.max_depth * maxFrameAtNonTailRec + maxBaseFrame
      : maxBaseFrame;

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

  return {
    ok: true,
    maxDepth: recSpec.max_depth,
    totalStackBytes,
    recursiveCallSites,
  };
}
