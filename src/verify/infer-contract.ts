/**
 * Fail-closed contract inference for machine-code routines.
 *
 * Infers a complete `zerolang-contract-v1` signature from decoded machine code:
 *   - live-in parameter registers (SysV x86-64 / AAPCS64 order),
 *   - pointer vs. integer parameter roles, read/write access, and default `(ptr, len)` or
 *     `(dst, src, len)` spans,
 *   - exact register `clobbers` and `preserves` partitions,
 *   - stack usage, stack alignment, side-effect class, and termination kind,
 *   - return register and proven return range.
 *
 * Authors may supply partial non-default overrides (for example, a fixed span, a custom
 * integer range, or a writable buffer region). Every inferred contract is validated against
 * `validateContract` and verified end-to-end by `verifyLeaf` before being returned.
 * Anything unprovable fails closed.
 */
import { createHash } from "node:crypto";

import { DEFAULT_ARCH, archById, archGprIndex, archNormalizeReg, type ArchDescriptor } from "../arch/descriptor.ts";
import { decodeForArch, profileVerdictForArch } from "../arch/dispatch.ts";
import type { DecodedInsn, MemAccess } from "../arch/insn.ts";
import { asArr, asObj, asSafeInt, asString, objGet, type JsonObject, type JsonValue } from "../catalog/json.ts";
import {
  validateContract,
  type IntLimit,
  type RegionId,
  type RoutineContract,
  type SideEffectClass,
  type SpanExpr,
  type TerminationKind,
} from "../catalog/schema.ts";
import { structureStates, type LeafFacts } from "./bounds.ts";
import { callWritesRegs, type CallContext, type CallTarget } from "./calls.ts";
import { buildCfg, type Cfg } from "./cfg.ts";
import { MAX_LENGTH_VARS, contractEntryState } from "./contract-check.ts";
import {
  MAX_TRACKED,
  isInt,
  isPtr,
  ptrIsAmbiguous,
  type FlowState,
  type ForeignAbiVerifyContext,
  type RegVal,
} from "./domain.ts";
import { discoverJumpTables, type JumpTableContext } from "./jump-tables.ts";
import { verifyLeaf, type VerifyResult } from "./index.ts";
import { profileAllowsKmask, profileAllowsVector, profileTracksVectorPartition } from "./isa-policy.ts";
import { LEAF_PROFILE, type LeafProfile } from "./isa-profile.ts";
import { proveLoopIterationBounds } from "./loops.ts";
import {
  MAX_TRACKED_SPILL_SLOTS,
  isTrackableStackInterval,
  stackAccessRange,
  stackIntervalsOverlap,
} from "./stack-slots.ts";
import { isReturnInsn } from "./transfer.ts";

export type ContractOverrides = {
  id?: string;
  version?: string;
  params?: readonly JsonValue[];
  returns?: readonly JsonValue[];
  disjoint_pairs?: readonly [string, string][];
  side_effect_class?: SideEffectClass;
  stack_align?: 8 | 16;
};

export type InferContractOptions = {
  id?: string;
  version?: string;
  profile?: LeafProfile;
  callCtx?: CallContext | null;
  overrides?: ContractOverrides | null;
  jumpTableCtx?: JumpTableContext | null;
  abiCtx?: ForeignAbiVerifyContext | null;
};

export type InferContractResult =
  | {
      ok: true;
      code: "verified";
      message: string;
      contract: RoutineContract;
      facts: LeafFacts;
      oracle: VerifyResult["oracle"];
    }
  | {
      ok: false;
      code: string;
      message: string;
      offset: number | null;
      bytesHex: string | null;
    };

const X64_ARG_REGS: readonly string[] = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
const ARM64_ARG_REGS: readonly string[] = ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"];

function sideEffectAdmits(declared: SideEffectClass, required: SideEffectClass): boolean {
  if (required === "pure") return true;
  if (declared === required) return true;
  if (declared === "stateful_arena" && required === "mem_write") return true;
  return false;
}

function joinSideEffect(a: SideEffectClass, b: SideEffectClass): SideEffectClass | null {
  if (sideEffectAdmits(a, b)) return a;
  if (sideEffectAdmits(b, a)) return b;
  return null;
}

function argRegsFor(arch: ArchDescriptor): readonly string[] {
  return arch.id === "linux-aarch64" ? ARM64_ARG_REGS : X64_ARG_REGS;
}

function sha256Hex(bytes: readonly number[]): string {
  const buf = Buffer.alloc(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    buf[i] = bytes[i] as number;
  }
  return "sha256:" + createHash("sha256").update(buf).digest("hex");
}

/**
 * Recognizes architecture-standard self-zeroing idioms (`xor r, r` / `sub r, r` on x86-64;
 * `eor r, r, r` / `sub r, r, r` without operand modifier on AArch64) so backward liveness
 * does not treat a freshly zeroed register as live-in.
 * Precedent: LLVM `TargetInstrInfo::isZeroIdiom` (`X86InstrInfo` / `AArch64InstrInfo`).
 */
function isSelfZeroIdiom(arch: ArchDescriptor, insn: DecodedInsn, reg: string): boolean {
  if (
    insn.memAccess.length !== 0 ||
    insn.dstReg === null ||
    insn.srcReg === null ||
    insn.immediate !== null ||
    (insn.opWidth !== 32 && insn.opWidth !== 64) ||
    archNormalizeReg(arch, insn.dstReg) !== reg
  ) {
    return false;
  }
  if (arch.id === "linux-aarch64") {
    return (
      (insn.opName === "eor" || insn.opName === "sub") &&
      !insn.operandModifier &&
      insn.srcReg2 !== null &&
      insn.dstReg === insn.srcReg &&
      insn.dstReg === insn.srcReg2
    );
  }
  return (
    (insn.opName === "xor" || insn.opName === "sub") &&
    insn.srcReg2 === null &&
    insn.dstReg === insn.srcReg
  );
}

/**
 * Backward liveness analysis over `cfg` using a postorder (reverse of RPO) worklist with a
 * strict fail-closed work cap. Includes memory address base/index registers and resolved
 * callee parameter uses, and kills full-width writes and callee clobbers/returns.
 * Returns `null` if the worklist cap is exceeded (caller fails closed with `analysis-limit`).
 */
function computeLiveInGprs(
  arch: ArchDescriptor,
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  callTargets: ReadonlyMap<number, CallTarget>,
  tailCallTargets: ReadonlyMap<number, CallTarget>,
): Set<string> | null {
  const n = insns.length;
  const numGprs = arch.gpr64.length;
  const useMask: boolean[][] = [];
  const defMask: boolean[][] = [];
  const liveIn: boolean[][] = [];

  for (let i = 0; i < n; i++) {
    const u: boolean[] = [];
    const d: boolean[] = [];
    const li: boolean[] = [];
    for (let r = 0; r < numGprs; r++) {
      u.push(false);
      d.push(false);
      li.push(false);
    }
    const insn = insns[i] as DecodedInsn;
    for (let j = 0; j < insn.readsRegs.length; j++) {
      const reg = archNormalizeReg(arch, insn.readsRegs[j] as string);
      if (isSelfZeroIdiom(arch, insn, reg)) continue;
      const idx = archGprIndex(arch, reg);
      if (idx >= 0) u[idx] = true;
    }
    // Include memory address base/index registers (e.g. immediate stores `mov byte [rdi], 1`
    // whose destination pointer is otherwise unused!).
    for (let j = 0; j < insn.memAccess.length; j++) {
      const m = insn.memAccess[j]!;
      if (m.base !== null) {
        const bReg = archNormalizeReg(arch, m.base);
        if (bReg !== arch.stackReg) {
          const bIdx = archGprIndex(arch, bReg);
          if (bIdx >= 0) u[bIdx] = true;
        }
      }
      if (m.index !== null) {
        const iReg = archNormalizeReg(arch, m.index);
        if (iReg !== arch.stackReg) {
          const iIdx = archGprIndex(arch, iReg);
          if (iIdx >= 0) u[iIdx] = true;
        }
      }
    }
    for (let j = 0; j < insn.writesRegs.length; j++) {
      const reg = archNormalizeReg(arch, insn.writesRegs[j] as string);
      const idx = archGprIndex(arch, reg);
      // Only a full 32- or 64-bit write kills the previous register value.
      const kills = insn.opWidth === 32 || insn.opWidth === 64 || insn.dstSubReg === "full64" || insn.dstSubReg === "low32";
      if (idx >= 0 && kills) d[idx] = true;
    }
    // Include resolved callee parameter reads and clobber/return writes.
    const callee = insn.opClass === "call"
      ? callTargets.get(insn.offset)
      : insn.opClass === "jmp"
        ? tailCallTargets.get(insn.offset)
        : undefined;
    if (callee !== undefined) {
      const cParams = callee.contract.abi.params;
      for (let p = 0; p < cParams.length; p++) {
        const pReg = archNormalizeReg(arch, (cParams[p]!).reg);
        const pIdx = archGprIndex(arch, pReg);
        if (pIdx >= 0) u[pIdx] = true;
      }
      const cWrites = callWritesRegs(callee.contract);
      for (let w = 0; w < cWrites.length; w++) {
        const wReg = archNormalizeReg(arch, cWrites[w] as string);
        const wIdx = archGprIndex(arch, wReg);
        if (wIdx >= 0) d[wIdx] = true;
      }
    }
    useMask.push(u);
    defMask.push(d);
    liveIn.push(li);
  }

  // Worklist seeded in postorder (reverse of cfg.rpo: exits first, entry last) for O(V + E) convergence.
  const work: number[] = [];
  const inQueue: boolean[] = [];
  for (let i = 0; i < n; i++) inQueue.push(false);
  for (let k = cfg.rpo.length - 1; k >= 0; k--) {
    const node = cfg.rpo[k] as number;
    if (!inQueue[node]) {
      inQueue[node] = true;
      work.push(node);
    }
  }
  for (let i = n - 1; i >= 0; i--) {
    if (!inQueue[i]) {
      inQueue[i] = true;
      work.push(i);
    }
  }

  const maxWork = Math.max(256, n * 32);
  let steps = 0;
  let head = 0;
  while (head < work.length) {
    steps += 1;
    if (steps > maxWork) {
      return null;
    }
    const i = work[head] as number;
    head += 1;
    inQueue[i] = false;

    const li = liveIn[i] as boolean[];
    const u = useMask[i] as boolean[];
    const d = defMask[i] as boolean[];
    const succs = cfg.succ[i] as number[];
    let nodeChanged = false;
    for (let r = 0; r < numGprs; r++) {
      let outBit = false;
      for (let s = 0; s < succs.length; s++) {
        const sIn = liveIn[succs[s] as number] as boolean[];
        if (sIn[r] === true) {
          outBit = true;
          break;
        }
      }
      const nextIn = (u[r] === true) || (outBit && d[r] !== true);
      if (nextIn !== li[r]) {
        li[r] = nextIn;
        nodeChanged = true;
      }
    }
    if (nodeChanged) {
      const preds = cfg.pred[i] as number[];
      for (let p = 0; p < preds.length; p++) {
        const pred = preds[p] as number;
        if (!inQueue[pred]) {
          inQueue[pred] = true;
          work.push(pred);
        }
      }
    }
  }

  const out = new Set<string>();
  if (n > 0) {
    const entry = liveIn[0] as boolean[];
    for (let r = 0; r < numGprs; r++) {
      if (entry[r] === true) {
        out.add(arch.gpr64[r] as string);
      }
    }
  }
  return out;
}

type PtrUsage = {
  read: boolean;
  write: boolean;
  hasIndexed: boolean;
  maxConstEnd: number;
  maxRequiredAlign: number;
  indexRegs: Set<string>;
  loops: Set<number>;
  directLenArgs: Set<string>;
};

type PtrAnalysis = {
  usage: Map<string, PtrUsage>;
  cmpArgsByReg: Map<string, Set<string>>;
  cmpArgsByArg: Map<string, Set<string>>;
  loopArgsByHeader: Map<number, Set<string>>;
};

type OriginVal =
  | { readonly kind: "none" }
  | { readonly kind: "arg"; readonly argIdx: number; readonly disp: number | null }
  | { readonly kind: "ambiguous" };

type OriginSlot = {
  readonly lo: number;
  readonly hi: number;
  readonly width: number;
  readonly origin: OriginVal;
};

type OriginState = {
  regs: OriginVal[];
  rspOffset: number | null;
  slots: Map<number, OriginSlot>;
};

const NONE_ORIGIN: OriginVal = { kind: "none" };
const AMBIGUOUS_ORIGIN: OriginVal = { kind: "ambiguous" };

function originEq(a: OriginVal, b: OriginVal): boolean {
  if (a.kind !== b.kind) return false;
  if (a.kind === "arg" && b.kind === "arg") {
    return a.argIdx === b.argIdx && a.disp === b.disp;
  }
  return true;
}

function originJoin(a: OriginVal, b: OriginVal): OriginVal {
  if (originEq(a, b)) return a;
  if (a.kind === "arg" && b.kind === "arg" && a.argIdx === b.argIdx) {
    return { kind: "arg", argIdx: a.argIdx, disp: a.disp === b.disp ? a.disp : null };
  }
  return AMBIGUOUS_ORIGIN;
}

function cloneOriginState(st: OriginState): OriginState {
  const slots = new Map<number, OriginSlot>();
  for (const [k, v] of st.slots.entries()) {
    slots.set(k, v);
  }
  return {
    regs: st.regs.slice(),
    rspOffset: st.rspOffset,
    slots,
  };
}

function joinOriginStates(prev: OriginState, incoming: OriginState): { state: OriginState; changed: boolean } {
  const numGprs = prev.regs.length;
  let changed = false;
  const regs = prev.regs.slice();
  for (let r = 0; r < numGprs; r++) {
    const joined = originJoin(prev.regs[r] as OriginVal, incoming.regs[r] as OriginVal);
    if (!originEq(joined, prev.regs[r] as OriginVal)) {
      regs[r] = joined;
      changed = true;
    }
  }
  const rspOffset = prev.rspOffset !== null && prev.rspOffset === incoming.rspOffset ? prev.rspOffset : null;
  if (rspOffset !== prev.rspOffset) {
    changed = true;
  }
  const slots = new Map<number, OriginSlot>();
  if (rspOffset !== null) {
    for (const [k, ps] of prev.slots.entries()) {
      const ns = incoming.slots.get(k);
      if (ns !== undefined && ps.lo === ns.lo && ps.hi === ns.hi && ps.width === ns.width) {
        const joined = originJoin(ps.origin, ns.origin);
        if (joined.kind === "arg") {
          if (!originEq(joined, ps.origin)) changed = true;
          slots.set(k, { lo: ps.lo, hi: ps.hi, width: ps.width, origin: joined });
        } else {
          changed = true;
        }
      } else {
        changed = true;
      }
    }
  } else if (prev.slots.size > 0) {
    changed = true;
  }
  return { state: { regs, rspOffset, slots }, changed };
}

function addSetEntry<K, V>(map: Map<K, Set<V>>, key: K, val: V): void {
  let set = map.get(key);
  if (set === undefined) {
    set = new Set<V>();
    map.set(key, set);
  }
  set.add(val);
}

/**
 * Forward provenance tracking from each entry ABI parameter register across register moves,
 * 2- and 3-operand pointer arithmetic (`add`/`adds`/`sub`/`subs`/`lea`), ARM64 pre-/post-index
 * writeback loads/stores, and byte-interval stack spills/reloads (`push`/`pop`, `mov [rsp+d]`,
 * `str`/`ldr`/`stp`/`ldp [sp, #d]`). Also collects comparison and loop-counter guard evidence
 * for multi-buffer length pairing.
 *
 * Precedent:
 * - `(base, const_offset | Top)` pointer provenance: LLVM `ValueTracking::stripAndAccumulateConstantOffsets`.
 * - Byte-interval stack spill propagation with overlap invalidation and call red-zone clearing:
 *   LLVM `MachineFrameInfo` / Linux eBPF stack-slot verifier (`src/verify/stack-slots.ts`).
 */
function analyzePtrUsage(
  arch: ArchDescriptor,
  profile: LeafProfile,
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  liveArgs: readonly string[],
  callTargets: ReadonlyMap<number, CallTarget>,
  tailCallTargets: ReadonlyMap<number, CallTarget>,
): PtrAnalysis | null {
  const n = insns.length;
  const numGprs = arch.gpr64.length;
  const inOrigin: (OriginState | null)[] = [];
  for (let i = 0; i < n; i++) inOrigin.push(null);

  const initRegs: OriginVal[] = [];
  for (let r = 0; r < numGprs; r++) initRegs.push(NONE_ORIGIN);
  for (let a = 0; a < liveArgs.length; a++) {
    const gIdx = archGprIndex(arch, liveArgs[a] as string);
    if (gIdx >= 0) initRegs[gIdx] = { kind: "arg", argIdx: a, disp: 0 };
  }
  inOrigin[0] = { regs: initRegs, rspOffset: 0, slots: new Map<number, OriginSlot>() };

  const readOrig = (st: OriginState, rawName: string | null): OriginVal => {
    if (rawName === null) return NONE_ORIGIN;
    const norm = archNormalizeReg(arch, rawName);
    if (norm === arch.stackReg) return NONE_ORIGIN;
    const gIdx = archGprIndex(arch, norm);
    return gIdx >= 0 ? (st.regs[gIdx] as OriginVal) : NONE_ORIGIN;
  };

  const writeOrig = (st: OriginState, rawName: string | null, val: OriginVal): void => {
    if (rawName === null) return;
    const norm = archNormalizeReg(arch, rawName);
    if (norm === arch.stackReg) return;
    const gIdx = archGprIndex(arch, norm);
    if (gIdx >= 0) st.regs[gIdx] = val;
  };

  const clobberSlotsBelow = (st: OriginState): void => {
    if (st.rspOffset === null || st.slots.size === 0) return;
    const toDel: number[] = [];
    for (const hi of st.slots.keys()) {
      if (hi > st.rspOffset) toDel.push(hi);
    }
    for (let i = 0; i < toDel.length; i++) st.slots.delete(toDel[i] as number);
  };

  const applyStackDelta = (st: OriginState, delta: number): void => {
    if (st.rspOffset === null) return;
    const nextOff = st.rspOffset - delta;
    if (nextOff < 0 || nextOff > profile.maxFrameBytes) {
      st.rspOffset = null;
      st.slots.clear();
      return;
    }
    st.rspOffset = nextOff;
    if (delta > 0) clobberSlotsBelow(st);
  };

  const recordStackStore = (st: OriginState, effDisp: number, width: number, origin: OriginVal | null): void => {
    if (st.rspOffset === null) {
      st.slots.clear();
      return;
    }
    const range = stackAccessRange(st.rspOffset, effDisp, width);
    if (st.slots.size > 0) {
      const toDel: number[] = [];
      for (const [k, slot] of st.slots.entries()) {
        if (stackIntervalsOverlap(slot.lo, slot.hi, range.lo, range.hi)) {
          toDel.push(k);
        }
      }
      for (let i = 0; i < toDel.length; i++) st.slots.delete(toDel[i] as number);
    }
    if (
      width === 8 &&
      origin !== null &&
      origin.kind === "arg" &&
      isTrackableStackInterval(range.lo, range.hi, st.rspOffset, profile.redZoneBytes) &&
      st.slots.size < MAX_TRACKED_SPILL_SLOTS
    ) {
      st.slots.set(range.hi, { lo: range.lo, hi: range.hi, width: 8, origin });
    }
  };

  const loadStackSlot = (st: OriginState, effDisp: number, width: number): OriginVal => {
    if (st.rspOffset === null || width !== 8) return NONE_ORIGIN;
    const range = stackAccessRange(st.rspOffset, effDisp, width);
    const slot = st.slots.get(range.hi);
    if (slot !== undefined && slot.lo === range.lo && slot.hi === range.hi && slot.width === 8) {
      return slot.origin;
    }
    return NONE_ORIGIN;
  };

  const work: number[] = [0];
  const inQueue: boolean[] = [];
  for (let i = 0; i < n; i++) inQueue.push(false);
  inQueue[0] = true;
  const maxSteps = Math.max(512, n * 64);
  let steps = 0;
  let head = 0;
  while (head < work.length) {
    steps += 1;
    if (steps > maxSteps) {
      return null;
    }
    const idx = work[head] as number;
    head += 1;
    inQueue[idx] = false;
    const cur = inOrigin[idx] ?? null;
    if (cur === null) continue;
    const out = cloneOriginState(cur);
    const insn = insns[idx] as DecodedInsn;

    const callee = insn.opClass === "call"
      ? callTargets.get(insn.offset)
      : insn.opClass === "jmp"
        ? tailCallTargets.get(insn.offset)
        : undefined;
    if (callee !== undefined) {
      clobberSlotsBelow(out);
      const cWrites = callWritesRegs(callee.contract);
      for (let w = 0; w < cWrites.length; w++) {
        writeOrig(out, cWrites[w] as string, NONE_ORIGIN);
      }
    } else if (insn.opName === "push") {
      const srcName = insn.srcReg ?? (insn.readsRegs.length > 0 ? (insn.readsRegs[0] as string) : null);
      const srcOrig = readOrig(cur, srcName);
      applyStackDelta(out, -8);
      if (out.rspOffset !== null) {
        recordStackStore(out, 0, 8, srcOrig);
      }
    } else if (insn.opName === "pop") {
      const loaded = loadStackSlot(out, 0, 8);
      applyStackDelta(out, 8);
      writeOrig(out, insn.dstReg, loaded);
    } else if (
      (insn.opName === "sub" || insn.opName === "add") &&
      insn.memAccess.length === 0 &&
      insn.dstReg !== null &&
      archNormalizeReg(arch, insn.dstReg) === arch.stackReg
    ) {
      const validSpArith =
        insn.opWidth === 64 &&
        !insn.operandModifier &&
        insn.srcReg2 === null &&
        insn.immediate !== null &&
        insn.immediate > 0 &&
        (arch.id === "linux-aarch64"
          ? insn.srcReg !== null && archNormalizeReg(arch, insn.srcReg) === arch.stackReg
          : insn.srcReg === null);
      if (validSpArith) {
        applyStackDelta(out, insn.opName === "sub" ? -(insn.immediate as number) : (insn.immediate as number));
      } else {
        out.rspOffset = null;
        out.slots.clear();
      }
    } else if (
      insn.memAccess.length > 0 &&
      !(insn.opName === "lea") &&
      !(insn.memAccess[0]!).ripRelative &&
      (insn.memAccess[0]!).base !== null &&
      archNormalizeReg(arch, (insn.memAccess[0]!).base as string) === arch.stackReg
    ) {
      const first = insn.memAccess[0]!;
      let hasIndexedStackWrite = false;
      for (let mIdx = 0; mIdx < insn.memAccess.length; mIdx++) {
        const m = insn.memAccess[mIdx]!;
        if (m.kind !== "read" && m.index !== null) {
          hasIndexedStackWrite = true;
          break;
        }
      }
      if (hasIndexedStackWrite) {
        out.slots.clear();
        for (let w = 0; w < insn.writesRegs.length; w++) {
          writeOrig(out, insn.writesRegs[w] as string, NONE_ORIGIN);
        }
      } else {
        if (arch.id === "linux-aarch64" && insn.writeback === "pre") {
          applyStackDelta(out, insn.stackDelta);
        }
        const dispDelta = arch.id === "linux-aarch64" && insn.writeback === "pre" ? -insn.stackDelta : 0;
        if (first.kind === "write") {
          if ((insn.opName === "stp" || insn.opName === "stnp") && insn.memAccess.length === 2) {
            const second = insn.memAccess[1]!;
            const o1 = insn.opClass === "mov" && first.width === 8 ? readOrig(cur, insn.srcReg) : null;
            const o2 = insn.opClass === "mov" && second.width === 8 ? readOrig(cur, insn.srcReg2) : null;
            recordStackStore(out, first.disp + dispDelta, first.width, o1);
            recordStackStore(out, second.disp + dispDelta, second.width, o2);
          } else {
            const o1 = insn.opClass === "mov" && first.width === 8 && first.index === null ? readOrig(cur, insn.srcReg) : null;
            recordStackStore(out, first.disp + dispDelta, first.width, o1);
            for (let mIdx = 1; mIdx < insn.memAccess.length; mIdx++) {
              const m = insn.memAccess[mIdx]!;
              if (m.kind !== "read") {
                recordStackStore(out, m.disp + dispDelta, m.width, null);
              }
            }
          }
        } else if (first.kind === "read") {
          if ((insn.opName === "ldp" || insn.opName === "ldnp") && insn.memAccess.length === 2) {
            const second = insn.memAccess[1]!;
            const v1 = insn.opClass === "mov" && first.width === 8 ? loadStackSlot(out, first.disp + dispDelta, first.width) : NONE_ORIGIN;
            const v2 = insn.opClass === "mov" && second.width === 8 ? loadStackSlot(out, second.disp + dispDelta, second.width) : NONE_ORIGIN;
            writeOrig(out, insn.dstReg, v1);
            writeOrig(out, insn.srcReg2, v2);
          } else if (insn.dstReg !== null) {
            const v =
              insn.opClass === "mov" && first.index === null && first.width === 8 && insn.opWidth === 64
                ? loadStackSlot(out, first.disp + dispDelta, first.width)
                : NONE_ORIGIN;
            writeOrig(out, insn.dstReg, v);
          } else {
            for (let w = 0; w < insn.writesRegs.length; w++) {
              writeOrig(out, insn.writesRegs[w] as string, NONE_ORIGIN);
            }
          }
        } else {
          for (let mIdx = 0; mIdx < insn.memAccess.length; mIdx++) {
            const m = insn.memAccess[mIdx]!;
            if (m.kind !== "read") {
              recordStackStore(out, m.disp + dispDelta, m.width, null);
            }
          }
          for (let w = 0; w < insn.writesRegs.length; w++) {
            writeOrig(out, insn.writesRegs[w] as string, NONE_ORIGIN);
          }
        }
        if (arch.id === "linux-aarch64" && insn.writeback === "post") {
          applyStackDelta(out, insn.stackDelta);
        }
      }
    } else if (
      arch.id === "linux-aarch64" &&
      insn.memAccess.length > 0 &&
      (insn.writeback === "pre" || insn.writeback === "post") &&
      (insn.memAccess[0]!).base !== null
    ) {
      const baseNorm = archNormalizeReg(arch, (insn.memAccess[0]!).base as string);
      for (let w = 0; w < insn.writesRegs.length; w++) {
        const wNorm = archNormalizeReg(arch, insn.writesRegs[w] as string);
        if (wNorm !== baseNorm) {
          writeOrig(out, wNorm, NONE_ORIGIN);
        }
      }
      const curBase = readOrig(cur, baseNorm);
      if (curBase.kind === "arg") {
        const nextDisp = curBase.disp !== null && insn.immediate !== null ? curBase.disp + insn.immediate : null;
        writeOrig(out, baseNorm, { kind: "arg", argIdx: curBase.argIdx, disp: nextDisp });
      }
    } else if (
      insn.opName === "mov" &&
      insn.opClass === "mov" &&
      insn.memAccess.length === 0 &&
      insn.dstReg !== null &&
      insn.srcReg !== null &&
      insn.opWidth === 64
    ) {
      writeOrig(out, insn.dstReg, readOrig(cur, insn.srcReg));
    } else if (insn.opName === "lea" && insn.dstReg !== null && insn.memAccess.length === 1) {
      const m = insn.memAccess[0]!;
      const bOrig = readOrig(cur, m.base);
      if (bOrig.kind === "arg") {
        const nextDisp = m.index === null && bOrig.disp !== null ? bOrig.disp + m.disp : null;
        writeOrig(out, insn.dstReg, { kind: "arg", argIdx: bOrig.argIdx, disp: nextDisp });
      } else if (m.base === null && m.index !== null && m.scale === 1) {
        const iOrig = readOrig(cur, m.index);
        if (iOrig.kind === "arg") {
          const nextDisp = iOrig.disp !== null ? iOrig.disp + m.disp : null;
          writeOrig(out, insn.dstReg, { kind: "arg", argIdx: iOrig.argIdx, disp: nextDisp });
        } else {
          writeOrig(out, insn.dstReg, NONE_ORIGIN);
        }
      } else {
        writeOrig(out, insn.dstReg, NONE_ORIGIN);
      }
    } else if (
      (insn.opName === "add" ||
        insn.opName === "adds" ||
        insn.opName === "sub" ||
        insn.opName === "subs" ||
        insn.opName === "inc" ||
        insn.opName === "dec") &&
      insn.dstReg !== null &&
      insn.memAccess.length === 0 &&
      insn.opWidth === 64
    ) {
      if (insn.opName === "inc" || insn.opName === "dec") {
        const lo = readOrig(cur, insn.dstReg);
        if (lo.kind === "arg") {
          const delta = insn.opName === "inc" ? 1 : -1;
          writeOrig(out, insn.dstReg, { kind: "arg", argIdx: lo.argIdx, disp: lo.disp !== null ? lo.disp + delta : null });
        } else {
          writeOrig(out, insn.dstReg, NONE_ORIGIN);
        }
      } else {
        const isAdd = insn.opName === "add" || insn.opName === "adds";
        const lhsName = arch.id === "linux-aarch64" ? insn.srcReg : insn.dstReg;
        const rhsName = arch.id === "linux-aarch64" ? insn.srcReg2 : insn.srcReg;
        const lo = readOrig(cur, lhsName);
        if (rhsName === null) {
          if (lo.kind === "arg") {
            const delta = insn.immediate !== null ? (isAdd ? insn.immediate : -insn.immediate) : null;
            const nextDisp = lo.disp !== null && delta !== null ? lo.disp + delta : null;
            writeOrig(out, insn.dstReg, { kind: "arg", argIdx: lo.argIdx, disp: nextDisp });
          } else {
            writeOrig(out, insn.dstReg, NONE_ORIGIN);
          }
        } else {
          const ro = readOrig(cur, rhsName);
          if (isAdd) {
            if (lo.kind === "arg" && ro.kind === "none") {
              writeOrig(out, insn.dstReg, { kind: "arg", argIdx: lo.argIdx, disp: null });
            } else if (ro.kind === "arg" && lo.kind === "none" && !insn.operandModifier) {
              writeOrig(out, insn.dstReg, { kind: "arg", argIdx: ro.argIdx, disp: null });
            } else if (lo.kind === "arg" && ro.kind === "arg" && lo.argIdx !== ro.argIdx) {
              writeOrig(out, insn.dstReg, { kind: "arg", argIdx: lo.argIdx, disp: null });
            } else {
              writeOrig(out, insn.dstReg, NONE_ORIGIN);
            }
          } else {
            if (lo.kind === "arg" && !(ro.kind === "arg" && ro.argIdx === lo.argIdx)) {
              writeOrig(out, insn.dstReg, { kind: "arg", argIdx: lo.argIdx, disp: null });
            } else {
              writeOrig(out, insn.dstReg, NONE_ORIGIN);
            }
          }
        }
      }
    } else {
      for (let w = 0; w < insn.writesRegs.length; w++) {
        writeOrig(out, insn.writesRegs[w] as string, NONE_ORIGIN);
      }
    }

    const succs = cfg.succ[idx] as number[];
    for (let s = 0; s < succs.length; s++) {
      const to = succs[s] as number;
      const prev = inOrigin[to] ?? null;
      if (prev === null) {
        inOrigin[to] = cloneOriginState(out);
        if (!inQueue[to]) {
          inQueue[to] = true;
          work.push(to);
        }
      } else {
        const merged = joinOriginStates(prev, out);
        if (merged.changed) {
          inOrigin[to] = merged.state;
          if (!inQueue[to]) {
            inQueue[to] = true;
            work.push(to);
          }
        }
      }
    }
  }

  // Map each instruction index to the loop headers whose natural loop body contains it.
  const nodeLoopHeaders: number[][] = [];
  for (let i = 0; i < n; i++) nodeLoopHeaders.push([]);
  for (let li = 0; li < cfg.loops.length; li++) {
    const loop = cfg.loops[li]!;
    for (let bi = 0; bi < loop.body.length; bi++) {
      const node = loop.body[bi] as number;
      const list = nodeLoopHeaders[node] as number[];
      if (list.indexOf(loop.header) < 0) list.push(loop.header);
    }
  }

  const usage = new Map<string, PtrUsage>();
  const ensureUsage = (argName: string): PtrUsage => {
    let u = usage.get(argName);
    if (u === undefined) {
      u = {
        read: false,
        write: false,
        hasIndexed: false,
        maxConstEnd: 0,
        maxRequiredAlign: 1,
        indexRegs: new Set<string>(),
        loops: new Set<number>(),
        directLenArgs: new Set<string>(),
      };
      usage.set(argName, u);
    }
    return u;
  };

  const ptrArithIndexRegs = new Map<string, Set<string>>();
  const cmpArgsByReg = new Map<string, Set<string>>();
  const cmpArgsByArg = new Map<string, Set<string>>();
  const loopArgsByHeader = new Map<number, Set<string>>();

  for (let i = 0; i < n; i++) {
    const insn = insns[i] as DecodedInsn;
    const orig = inOrigin[i] ?? null;
    if (orig === null) continue;
    const headersAtNode = nodeLoopHeaders[i] as number[];

    // Record comparison guard evidence (`cmp rA, rB` / `subs`).
    if (
      (insn.opName === "cmp" || insn.flagEffect === "cmp" || ((insn.opName === "subs" || insn.opName === "sub") && insn.flagEffect !== "none")) &&
      insn.memAccess.length === 0 &&
      insn.readsRegs.length === 2
    ) {
      const rA = archNormalizeReg(arch, insn.readsRegs[0] as string);
      const rB = archNormalizeReg(arch, insn.readsRegs[1] as string);
      const oA = readOrig(orig, rA);
      const oB = readOrig(orig, rB);
      if (oB.kind === "arg") {
        const argB = liveArgs[oB.argIdx] as string;
        addSetEntry(cmpArgsByReg, rA, argB);
        for (let hi = 0; hi < headersAtNode.length; hi++) {
          addSetEntry(loopArgsByHeader, headersAtNode[hi] as number, argB);
        }
        if (oA.kind === "arg" && oA.argIdx !== oB.argIdx) {
          const argA = liveArgs[oA.argIdx] as string;
          addSetEntry(cmpArgsByArg, argA, argB);
          addSetEntry(cmpArgsByArg, argB, argA);
        }
      }
      if (oA.kind === "arg") {
        const argA = liveArgs[oA.argIdx] as string;
        addSetEntry(cmpArgsByReg, rB, argA);
        for (let hi = 0; hi < headersAtNode.length; hi++) {
          addSetEntry(loopArgsByHeader, headersAtNode[hi] as number, argA);
        }
      }
    }

    // Record countdown / branch-zero loop-counter evidence for arguments decremented or tested in loops.
    if (headersAtNode.length > 0) {
      if (
        (insn.opName === "dec" || insn.opName === "sub" || insn.opName === "subs" || (insn.opName === "add" && insn.immediate !== null && insn.immediate < 0)) &&
        insn.dstReg !== null &&
        insn.memAccess.length === 0
      ) {
        const srcName = arch.id === "linux-aarch64" ? insn.srcReg : insn.dstReg;
        const cOrig = readOrig(orig, srcName);
        if (cOrig.kind === "arg") {
          const cArg = liveArgs[cOrig.argIdx] as string;
          for (let hi = 0; hi < headersAtNode.length; hi++) {
            addSetEntry(loopArgsByHeader, headersAtNode[hi] as number, cArg);
          }
        }
      } else if ((insn.opName === "cbz" || insn.opName === "cbnz" || insn.opName === "test") && insn.readsRegs.length === 1) {
        const cOrig = readOrig(orig, insn.readsRegs[0] as string);
        if (cOrig.kind === "arg") {
          const cArg = liveArgs[cOrig.argIdx] as string;
          for (let hi = 0; hi < headersAtNode.length; hi++) {
            addSetEntry(loopArgsByHeader, headersAtNode[hi] as number, cArg);
          }
        }
      }
    }

    // Record register offsets added into entry pointers (`add dst, ptr, idx`, `lea dst, [ptr + idx]`).
    if (insn.opName === "lea" && insn.memAccess.length === 1) {
      const m = insn.memAccess[0]!;
      const bOrig = readOrig(orig, m.base);
      if (bOrig.kind === "arg" && m.index !== null) {
        const iNorm = archNormalizeReg(arch, m.index);
        if (iNorm !== arch.stackReg) {
          addSetEntry(ptrArithIndexRegs, liveArgs[bOrig.argIdx] as string, iNorm);
        }
      }
    } else if (
      (insn.opName === "add" || insn.opName === "adds") &&
      insn.memAccess.length === 0 &&
      insn.opWidth === 64
    ) {
      const lhsName = arch.id === "linux-aarch64" ? insn.srcReg : insn.dstReg;
      const rhsName = arch.id === "linux-aarch64" ? insn.srcReg2 : insn.srcReg;
      if (lhsName !== null && rhsName !== null) {
        const lo = readOrig(orig, lhsName);
        const ro = readOrig(orig, rhsName);
        if (lo.kind === "arg" && ro.kind !== "arg") {
          addSetEntry(ptrArithIndexRegs, liveArgs[lo.argIdx] as string, archNormalizeReg(arch, rhsName));
        } else if (ro.kind === "arg" && lo.kind !== "arg" && !insn.operandModifier) {
          addSetEntry(ptrArithIndexRegs, liveArgs[ro.argIdx] as string, archNormalizeReg(arch, lhsName));
        } else if (lo.kind === "arg" && ro.kind === "arg" && lo.argIdx !== ro.argIdx) {
          addSetEntry(ptrArithIndexRegs, liveArgs[lo.argIdx] as string, archNormalizeReg(arch, rhsName));
        }
      }
    }

    // Record pointer parameters forwarded to resolved callees.
    const callee = insn.opClass === "call"
      ? callTargets.get(insn.offset)
      : insn.opClass === "jmp"
        ? tailCallTargets.get(insn.offset)
        : undefined;
    if (callee !== undefined) {
      const cParams = callee.contract.abi.params;
      for (let p = 0; p < cParams.length; p++) {
        const cp = cParams[p]!;
        if (cp.kind !== "ptr" && cp.kind !== "struct_ptr") continue;
        const pOrig = readOrig(orig, cp.reg);
        if (pOrig.kind !== "arg") continue;
        const argName = liveArgs[pOrig.argIdx] as string;
        const u = ensureUsage(argName);
        if (cp.access === "read" || cp.access === "readwrite") u.read = true;
        if (cp.access === "write" || cp.access === "readwrite") u.write = true;
        if (cp.align > u.maxRequiredAlign) u.maxRequiredAlign = cp.align;
        if (cp.span_bytes.op === "const" && pOrig.disp !== null && pOrig.disp >= 0) {
          const end = pOrig.disp + cp.span_bytes.value;
          if (end > u.maxConstEnd) u.maxConstEnd = end;
        } else {
          u.hasIndexed = true;
          if (cp.span_bytes.op === "param") {
            const lenOrig = readOrig(orig, cp.span_bytes.reg);
            if (lenOrig.kind === "arg") {
              u.directLenArgs.add(liveArgs[lenOrig.argIdx] as string);
            }
          }
        }
        for (let hi = 0; hi < headersAtNode.length; hi++) u.loops.add(headersAtNode[hi] as number);
      }
    }

    if (insn.opName === "lea" || insn.opName === "push" || insn.opName === "pop") continue;
    for (let mIdx = 0; mIdx < insn.memAccess.length; mIdx++) {
      const m = insn.memAccess[mIdx]!;
      if (m.base === null) continue;
      const bName = archNormalizeReg(arch, m.base);
      if (bName === arch.stackReg) continue;
      const bOrig = readOrig(orig, bName);
      if (bOrig.kind !== "arg") continue;
      const argName = liveArgs[bOrig.argIdx] as string;
      const u = ensureUsage(argName);
      if (m.kind === "read" || m.kind === "readwrite") u.read = true;
      if (m.kind === "write" || m.kind === "readwrite") u.write = true;
      const reqAlign = m.requiredAlign ?? 1;
      if (reqAlign > u.maxRequiredAlign) u.maxRequiredAlign = reqAlign;
      for (let hi = 0; hi < headersAtNode.length; hi++) u.loops.add(headersAtNode[hi] as number);
      if (m.index !== null) {
        u.hasIndexed = true;
        const iNorm = archNormalizeReg(arch, m.index);
        if (iNorm !== arch.stackReg) u.indexRegs.add(iNorm);
      } else if (bOrig.disp === null) {
        u.hasIndexed = true;
      } else {
        const totalDisp = bOrig.disp + m.disp;
        if (totalDisp >= 0) {
          const end = totalDisp + m.width;
          if (end > u.maxConstEnd) u.maxConstEnd = end;
        } else {
          u.hasIndexed = true;
        }
      }
    }
  }

  // Merge arithmetic index registers into dereferenced pointer entries.
  for (const [argName, u] of usage.entries()) {
    const arithIdxs = ptrArithIndexRegs.get(argName);
    if (arithIdxs !== undefined) {
      for (const reg of arithIdxs) u.indexRegs.add(reg);
    }
  }

  return { usage, cmpArgsByReg, cmpArgsByArg, loopArgsByHeader };
}

const MAX_OVERRIDE_ENTRIES = 64;

function isValidOverrideRegName(name: string): boolean {
  if (name.length < 2 || name.length > 6) return false;
  const first = name.charCodeAt(0);
  if (first < 97 || first > 122) return false; // 'a'..'z'
  for (let i = 1; i < name.length; i++) {
    const c = name.charCodeAt(i);
    const isLower = c >= 97 && c <= 122;
    const isDigit = c >= 48 && c <= 57;
    if (!isLower && !isDigit) return false;
  }
  return true;
}

function validateOverrideRegList(
  arr: readonly JsonValue[],
  fieldName: string,
): { ok: true } | { ok: false; message: string } {
  if (arr.length > MAX_OVERRIDE_ENTRIES) {
    return {
      ok: false,
      message: `${fieldName} has ${String(arr.length)} entries, above limit ${String(MAX_OVERRIDE_ENTRIES)}`,
    };
  }
  const seen = new Set<string>();
  for (let i = 0; i < arr.length; i++) {
    const item = asObj(arr[i] as JsonValue);
    if (item === null) {
      return { ok: false, message: `${fieldName}[${String(i)}] must be a JSON object` };
    }
    const reg = asString(objGet(item, "reg"));
    if (reg === null || !isValidOverrideRegName(reg)) {
      return { ok: false, message: `${fieldName}[${String(i)}].reg must be a valid register name` };
    }
    if (seen.has(reg)) {
      return { ok: false, message: `${fieldName} contains duplicate register "${reg}"` };
    }
    seen.add(reg);
  }
  return { ok: true };
}

/** Parses an optional JSON overrides document for `zero infer-contract --overrides`. */
export function parseContractOverrides(raw: JsonValue): { ok: true; overrides: ContractOverrides } | { ok: false; message: string } {
  const obj = asObj(raw);
  if (obj === null) {
    return { ok: false, message: "contract overrides must be a JSON object" };
  }
  const overrides: ContractOverrides = {};
  const idVal = objGet(obj, "id");
  if (idVal !== null) {
    const s = asString(idVal);
    if (s === null || s.length === 0) return { ok: false, message: "overrides.id must be a non-empty string" };
    overrides.id = s;
  }
  const verVal = objGet(obj, "version");
  if (verVal !== null) {
    const s = asString(verVal);
    if (s === null || s.length === 0) return { ok: false, message: "overrides.version must be a non-empty string" };
    overrides.version = s;
  }
  const paramsVal = objGet(obj, "params");
  if (paramsVal !== null) {
    const arr = asArr(paramsVal);
    if (arr === null) return { ok: false, message: "overrides.params must be an array" };
    const checked = validateOverrideRegList(arr, "overrides.params");
    if (checked.ok === false) return checked;
    overrides.params = arr;
  }
  const retsVal = objGet(obj, "returns");
  if (retsVal !== null) {
    const arr = asArr(retsVal);
    if (arr === null) return { ok: false, message: "overrides.returns must be an array" };
    const checked = validateOverrideRegList(arr, "overrides.returns");
    if (checked.ok === false) return checked;
    overrides.returns = arr;
  }
  const disjointVal = objGet(obj, "disjoint_pairs");
  if (disjointVal !== null) {
    const arr = asArr(disjointVal);
    if (arr === null) return { ok: false, message: "overrides.disjoint_pairs must be an array" };
    if (arr.length > MAX_OVERRIDE_ENTRIES) {
      return {
        ok: false,
        message: `overrides.disjoint_pairs has ${String(arr.length)} entries, above limit ${String(MAX_OVERRIDE_ENTRIES)}`,
      };
    }
    const pairs: [string, string][] = [];
    for (let i = 0; i < arr.length; i++) {
      const pairArr = asArr(arr[i] as JsonValue);
      if (pairArr === null || pairArr.length !== 2) {
        return { ok: false, message: `overrides.disjoint_pairs[${String(i)}] must be a 2-element array` };
      }
      const a = asString(pairArr[0] as JsonValue);
      const b = asString(pairArr[1] as JsonValue);
      if (a === null || b === null || !isValidOverrideRegName(a) || !isValidOverrideRegName(b)) {
        return { ok: false, message: `overrides.disjoint_pairs[${String(i)}] entries must be valid register names` };
      }
      pairs.push([a, b]);
    }
    overrides.disjoint_pairs = pairs;
  }
  const seVal = objGet(obj, "side_effect_class");
  if (seVal !== null) {
    const s = asString(seVal);
    if (s !== "pure" && s !== "mem_write" && s !== "stateful_arena") {
      return { ok: false, message: "overrides.side_effect_class must be pure, mem_write, or stateful_arena" };
    }
    overrides.side_effect_class = s;
  }
  const alignVal = objGet(obj, "stack_align");
  if (alignVal !== null) {
    const n = asSafeInt(alignVal);
    if (n !== 8 && n !== 16) {
      return { ok: false, message: "overrides.stack_align must be 8 or 16" };
    }
    overrides.stack_align = n;
  }
  return { ok: true, overrides };
}

function jNull(): JsonValue {
  return { kind: "null" };
}
function jBool(value: boolean): JsonValue {
  return { kind: "bool", value };
}
function jNum(value: number): JsonValue {
  return { kind: "num", value };
}
function jStr(value: string): JsonValue {
  return { kind: "str", value };
}
function jArr(items: JsonValue[]): JsonValue {
  return { kind: "arr", items };
}
function jObj(entries: readonly [string, JsonValue][]): JsonObject {
  const keys: string[] = [];
  const values: JsonValue[] = [];
  for (let i = 0; i < entries.length; i++) {
    const pair = entries[i] as [string, JsonValue];
    keys.push(pair[0]);
    values.push(pair[1]);
  }
  return { kind: "obj", keys, values };
}
function jCloneObj(obj: JsonObject): JsonObject {
  return { kind: "obj", keys: obj.keys.slice(), values: obj.values.slice() };
}
function jSetKey(obj: JsonObject, key: string, val: JsonValue): void {
  const idx = obj.keys.indexOf(key);
  if (idx >= 0) {
    obj.values[idx] = val;
  } else {
    obj.keys.push(key);
    obj.values.push(val);
  }
}
function jSpanExpr(span: SpanExpr): JsonValue {
  if (span.op === "const") {
    return jObj([["op", jStr("const")], ["value", jNum(span.value)]]);
  }
  if (span.op === "param") {
    return jObj([["op", jStr("param")], ["reg", jStr(span.reg)]]);
  }
  if (span.op === "div_const") {
    return jObj([["op", jStr("div_const")], ["a", jSpanExpr(span.a)], ["divisor", jNum(span.divisor)]]);
  }
  if (span.op === "shr_const") {
    return jObj([["op", jStr("shr_const")], ["a", jSpanExpr(span.a)], ["shift", jNum(span.shift)]]);
  }
  if (span.op === "align_up") {
    return jObj([["op", jStr("align_up")], ["a", jSpanExpr(span.a)], ["align", jNum(span.align)]]);
  }
  return jObj([["op", jStr(span.op)], ["a", jSpanExpr(span.a)], ["b", jSpanExpr(span.b)]]);
}
function jIntLimit(lim: IntLimit): JsonValue {
  return typeof lim === "number" ? jNum(lim) : jStr(lim);
}

function mergeJsonOverrides(
  inferred: readonly JsonObject[],
  overrides: readonly JsonValue[] | undefined,
): JsonObject[] {
  const out: JsonObject[] = [];
  const indexByReg = new Map<string, number>();
  for (let i = 0; i < inferred.length; i++) {
    const cloned = jCloneObj(inferred[i] as JsonObject);
    const reg = asString(objGet(cloned, "reg"));
    if (reg !== null) indexByReg.set(reg, out.length);
    out.push(cloned);
  }
  if (overrides === undefined) return out;
  for (let i = 0; i < overrides.length; i++) {
    const ovObj = asObj(overrides[i] as JsonValue);
    if (ovObj === null) continue;
    const reg = asString(objGet(ovObj, "reg"));
    if (reg === null || !isValidOverrideRegName(reg)) continue;
    const foundIdx = indexByReg.get(reg);
    const merged: JsonObject = foundIdx !== undefined ? jCloneObj(out[foundIdx] as JsonObject) : jObj([]);
    for (let k = 0; k < ovObj.keys.length; k++) {
      jSetKey(merged, ovObj.keys[k] as string, ovObj.values[k] as JsonValue);
    }
    if (foundIdx !== undefined) {
      out[foundIdx] = merged;
    } else {
      indexByReg.set(reg, out.length);
      out.push(merged);
    }
  }
  return out;
}

const MAX_ENTRY_OFFSETS_PER_TARGET = 256;

type IndexedCallTargets = {
  /** Exact allowed target VA (`entryVa + offset`) -> CallTarget for O(1) resolution. */
  byAllowedVa: Map<number, CallTarget>;
  /** Targets sorted by `entryVa` for O(log T) interior-entry diagnostics on misses. */
  sorted: CallTarget[];
};

type CallTargetIndexResult =
  | { ok: true; index: IndexedCallTargets }
  | { ok: false; code: string; message: string };

function buildCallTargetIndex(ctx: CallContext): CallTargetIndexResult {
  const byAllowedVa = new Map<number, CallTarget>();
  const sorted = ctx.targets.slice().sort((a, b) => a.entryVa - b.entryVa);
  for (let i = 0; i < sorted.length; i++) {
    const target = sorted[i] as CallTarget;
    const contractOffsets = target.contract.allowed_entry_offsets;
    if (
      target.allowedOffsets.length > MAX_ENTRY_OFFSETS_PER_TARGET ||
      contractOffsets.length > MAX_ENTRY_OFFSETS_PER_TARGET
    ) {
      return {
        ok: false,
        code: "analysis-limit",
        message:
          `call target ${target.rangeId} declares more than ${String(MAX_ENTRY_OFFSETS_PER_TARGET)} entry offsets`,
      };
    }
    const contractOffsetSet = new Set<number>();
    for (let j = 0; j < contractOffsets.length; j++) {
      contractOffsetSet.add(contractOffsets[j] as number);
    }
    for (let k = 0; k < target.allowedOffsets.length; k++) {
      const off = target.allowedOffsets[k] as number;
      if (off >= 0 && off < target.contract.code_bytes && contractOffsetSet.has(off)) {
        const va = target.entryVa + off;
        if (!byAllowedVa.has(va)) {
          byAllowedVa.set(va, target);
        }
      }
    }
  }
  return { ok: true, index: { byAllowedVa, sorted } };
}

function resolveCallTargetIndexed(
  insn: DecodedInsn,
  ctx: CallContext | null,
  index: IndexedCallTargets | null,
  kind: "call" | "tail-call",
): { ok: true; target: CallTarget } | { ok: false; code: string; message: string; offset: number; bytesHex: string } {
  const label = kind === "tail-call" ? "tail call" : "call";
  if (insn.branchTarget === null) {
    return {
      ok: false,
      code: "edge-out-of-range",
      message: `${label} instruction has no direct relative target`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
    };
  }
  if (ctx === null || index === null) {
    return {
      ok: false,
      code: "edge-out-of-range",
      message: `direct ${label} requires a pinned call-target table; standalone leaves have no callees`,
      offset: insn.offset,
      bytesHex: insn.bytesHex,
    };
  }
  const targetVa = ctx.callerVa + insn.branchTarget;
  const hit = index.byAllowedVa.get(targetVa);
  if (hit !== undefined) {
    if (hit.rangeId === ctx.callerRangeId) {
      return {
        ok: false,
        code: "call-cycle",
        message: `direct recursive ${label} to ${hit.rangeId} is not allowed`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
      };
    }
    return { ok: true, target: hit };
  }
  // O(log T) binary search to distinguish interior entry vs. out-of-range target.
  const sorted = index.sorted;
  let lo = 0;
  let hi = sorted.length - 1;
  while (lo <= hi) {
    const mid = (lo + hi) >>> 1;
    const t = sorted[mid] as CallTarget;
    const end = t.entryVa + t.contract.code_bytes;
    if (targetVa < t.entryVa) {
      hi = mid - 1;
    } else if (targetVa >= end) {
      lo = mid + 1;
    } else {
      return {
        ok: false,
        code: "entry-into-interior",
        message: `${label} target VA 0x${targetVa.toString(16)} enters ${t.rangeId} at disallowed offset +${String(targetVa - t.entryVa)}`,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
      };
    }
  }
  return {
    ok: false,
    code: "edge-out-of-range",
    message: `${label} target VA 0x${targetVa.toString(16)} does not match any pinned range in the profile`,
    offset: insn.offset,
    bytesHex: insn.bytesHex,
  };
}

function clampParamAlign(req: number): 1 | 2 | 4 | 8 | 16 | 32 | 64 {
  if (req >= 64) return 64;
  if (req >= 32) return 32;
  if (req >= 16) return 16;
  if (req >= 8) return 8;
  if (req >= 4) return 4;
  if (req >= 2) return 2;
  return 1;
}

function canonicalVectorReg(arch: ArchDescriptor, raw: string): string | null {
  const norm = archNormalizeReg(arch, raw);
  if (arch.id === "linux-x86_64" && (norm.startsWith("ymm") || norm.startsWith("zmm"))) {
    const suffix = norm.slice(3);
    const num = Number(suffix);
    if (Number.isInteger(num) && num >= 0 && num < 32) {
      return "xmm" + String(num);
    }
    return null;
  }
  if (arch.vectorRegs.indexOf(norm) >= 0 || arch.vectorRegsExt.indexOf(norm) >= 0) return norm;
  return null;
}

function canonicalKmaskReg(arch: ArchDescriptor, raw: string): string | null {
  const norm = archNormalizeReg(arch, raw);
  return arch.maskRegs.indexOf(norm) >= 0 ? norm : null;
}

/**
 * Infers a routine contract from raw machine-code bytes + optional non-default overrides,
 * validates it against `zerolang-contract-v1` (or `zerolang-contract-v2` when vector
 * registers are used under a vector profile), and proves it fail-closed with `verifyLeaf`.
 */
export function inferContract(
  bytes: readonly number[],
  options: InferContractOptions = {},
): InferContractResult {
  const profile: LeafProfile = options.profile ?? LEAF_PROFILE;
  const arch: ArchDescriptor = archById(profile.target) ?? DEFAULT_ARCH;
  const callCtx = options.callCtx ?? null;
  const overrides = options.overrides ?? null;

  // 0. Enforce leaf size gate BEFORE decoding or call-target resolution.
  if (bytes.length === 0) {
    return {
      ok: false,
      code: "undecodable",
      message: "the leaf contains no instructions",
      offset: null,
      bytesHex: null,
    };
  }
  if (bytes.length > profile.maxLeafBytes) {
    const label = profile.id === "zerolang-leaf-v1" ? "the v1 maximum" : "profile " + profile.id + " maximum";
    return {
      ok: false,
      code: "capacity-overflow",
      message: "leaf is " + String(bytes.length) + " bytes; " + label + " is " + String(profile.maxLeafBytes),
      offset: null,
      bytesHex: null,
    };
  }

  const jumpTableCtx = options.jumpTableCtx ?? null;
  const abiCtx = options.abiCtx ?? null;

  // 1. Decode and enforce ISA profile allowlist first.
  const decoded = decodeForArch(arch, bytes);
  if (decoded.ok === false) {
    return {
      ok: false,
      code: decoded.code,
      message: decoded.message,
      offset: decoded.offset,
      bytesHex: decoded.bytesHex,
    };
  }
  const insns = decoded.insns;
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    const verdict = profileVerdictForArch(arch, profile.id, insn);
    if (verdict.ok === false) {
      // Match `verifyLeaf` (`src/verify/index.ts`): defer AArch64 `adr`/`adrp` and `br`
      // when `jumpTableCtx` is present so `discoverJumpTables` + `structureStates` + `verifyLeaf`
      // certify every site against verified read-only regions; `x18` is always refused immediately.
      const deferArm64JumpTable =
        arch.id === "linux-aarch64" &&
        jumpTableCtx !== null &&
        ((insn.opClass === "adr" &&
          (insn.opName === "adr" || insn.opName === "adrp") &&
          insn.dstReg !== "x18") ||
          (insn.opClass === "jmp_indirect" && insn.opName === "br" && insn.srcReg !== "x18"));
      if (deferArm64JumpTable) {
        continue;
      }
      return {
        ok: false,
        code: verdict.code,
        message: verdict.message,
        offset: insn.offset,
        bytesHex: insn.bytesHex,
      };
    }
  }

  const indexOf = new Map<number, number>();
  for (let i = 0; i < insns.length; i++) {
    indexOf.set((insns[i] as DecodedInsn).offset, i);
  }

  // Lazily build the address-indexed call-target lookup ONLY when the routine actually contains
  // a direct call or cross-range tail call, so call-free routines pay zero indexing cost.
  let callIndex: IndexedCallTargets | null = null;
  const ensureCallIndex = ():
    | { ok: true; index: IndexedCallTargets | null }
    | { ok: false; code: string; message: string } => {
    if (callCtx === null) return { ok: true, index: null };
    if (callIndex !== null) return { ok: true, index: callIndex };
    const builtIdx = buildCallTargetIndex(callCtx);
    if (builtIdx.ok === false) return builtIdx;
    callIndex = builtIdx.index;
    return { ok: true, index: callIndex };
  };
  const callTargets = new Map<number, CallTarget>();
  const tailCallTargets = new Map<number, CallTarget>();
  const tailCallOffsets = new Set<number>();
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    if (insn.opClass === "call") {
      const idxRes = ensureCallIndex();
      if (idxRes.ok === false) {
        return {
          ok: false,
          code: idxRes.code,
          message: idxRes.message,
          offset: insn.offset,
          bytesHex: insn.bytesHex,
        };
      }
      const resolved = resolveCallTargetIndexed(insn, callCtx, idxRes.index, "call");
      if (resolved.ok === false) {
        return {
          ok: false,
          code: resolved.code,
          message: resolved.message,
          offset: resolved.offset,
          bytesHex: resolved.bytesHex,
        };
      }
      callTargets.set(insn.offset, resolved.target);
    } else if (
      insn.opClass === "jmp" &&
      insn.branchTarget !== null &&
      (insn.branchTarget < 0 || insn.branchTarget >= bytes.length) &&
      callCtx !== null
    ) {
      const idxRes = ensureCallIndex();
      if (idxRes.ok === false) {
        return {
          ok: false,
          code: idxRes.code,
          message: idxRes.message,
          offset: insn.offset,
          bytesHex: insn.bytesHex,
        };
      }
      const resolved = resolveCallTargetIndexed(insn, callCtx, idxRes.index, "tail-call");
      if (resolved.ok === false) {
        return {
          ok: false,
          code: resolved.code,
          message: resolved.message,
          offset: resolved.offset,
          bytesHex: resolved.bytesHex,
        };
      }
      tailCallTargets.set(insn.offset, resolved.target);
      tailCallOffsets.add(insn.offset);
    }
  }

  const discoveredJt = discoverJumpTables(insns, indexOf, bytes.length, jumpTableCtx, arch);
  if (discoveredJt.ok === false) {
    return {
      ok: false,
      code: discoveredJt.violation.code,
      message: discoveredJt.violation.message,
      offset: discoveredJt.violation.offset,
      bytesHex: discoveredJt.violation.bytesHex,
    };
  }
  const jtMap = discoveredJt.targetsByJmpIndex.size > 0 ? discoveredJt.targetsByJmpIndex : null;

  const built = buildCfg(
    insns,
    indexOf,
    bytes.length,
    tailCallOffsets.size > 0 ? tailCallOffsets : null,
    jtMap,
    null,
    abiCtx !== null,
  );
  if (built.ok === false) {
    return {
      ok: false,
      code: built.violation.code,
      message: built.violation.message,
      offset: built.violation.offset,
      bytesHex: built.violation.bytesHex,
    };
  }
  const cfg = built.cfg;
  const MAX_INFERRED_LOOPS = 256;
  if (cfg.loops.length > MAX_INFERRED_LOOPS) {
    return {
      ok: false,
      code: "analysis-limit",
      message:
        "routine contains " +
        String(cfg.loops.length) +
        " natural loops, exceeding inference cap " +
        String(MAX_INFERRED_LOOPS),
      offset: null,
      bytesHex: null,
    };
  }

  // 2. Compute live-in ABI parameters and classify pointers vs. integers.
  const liveIn = computeLiveInGprs(arch, insns, cfg, callTargets, tailCallTargets);
  if (liveIn === null) {
    return {
      ok: false,
      code: "analysis-limit",
      message: "backward liveness analysis exceeded work cap",
      offset: null,
      bytesHex: null,
    };
  }
  const argRegs = argRegsFor(arch);
  const liveArgs: string[] = [];
  for (let i = 0; i < argRegs.length; i++) {
    const r = argRegs[i] as string;
    if (liveIn.has(r)) liveArgs.push(r);
  }
  const ptrAnalysis = analyzePtrUsage(arch, profile, insns, cfg, liveArgs, callTargets, tailCallTargets);
  if (ptrAnalysis === null) {
    return {
      ok: false,
      code: "analysis-limit",
      message: "pointer provenance analysis exceeded work cap",
      offset: null,
      bytesHex: null,
    };
  }
  const ptrUsage = ptrAnalysis.usage;

  // Pair pointers with length registers across 1..MAX_REGIONS buffers and 1..MAX_LENGTH_VARS
  // length parameters using comparison/loop guard evidence with deterministic ABI fallback
  // (`(ptr, len)`, `(dst, src0, src1, ..., len)`, `(ptr0, len0, ptr1, len1)`, `(ptr0, ptr1, len0, len1)`).
  // Precedent: Rust/Go slice-pair ABI & C99 §6.7.3.1 `restrict` multi-buffer signatures.
  const ptrArgs: string[] = [];
  const intArgs: string[] = [];
  const intArgSet = new Set<string>();
  for (let i = 0; i < liveArgs.length; i++) {
    const r = liveArgs[i] as string;
    if (ptrUsage.has(r)) {
      ptrArgs.push(r);
    } else {
      intArgs.push(r);
      intArgSet.add(r);
    }
  }

  const indexedPtrs: string[] = [];
  for (let i = 0; i < ptrArgs.length; i++) {
    const pReg = ptrArgs[i] as string;
    const pu = ptrUsage.get(pReg)!;
    if (pu.hasIndexed || pu.maxConstEnd === 0) {
      indexedPtrs.push(pReg);
    }
  }

  const lengthRegForPtr = new Map<string, string>();
  const usedAsLength = new Set<string>();
  if (indexedPtrs.length > 0 && intArgs.length > 0) {
    const bindPtrLen = (pReg: string, lenReg: string): void => {
      lengthRegForPtr.set(pReg, lenReg);
      usedAsLength.add(lenReg);
    };

    if (intArgs.length === 1) {
      const lenReg = intArgs[0] as string;
      for (let i = 0; i < indexedPtrs.length; i++) {
        bindPtrLen(indexedPtrs[i] as string, lenReg);
      }
    } else {
      // Collect per-pointer guard evidence: integer args compared against any index register
      // of `pReg`, decremented/tested in any loop dereferencing `pReg`, or forwarded to a callee.
      const evidenceByPtr = new Map<string, Set<string>>();
      const allEvidenceInts = new Set<string>();
      for (let i = 0; i < indexedPtrs.length; i++) {
        const pReg = indexedPtrs[i] as string;
        const pu = ptrUsage.get(pReg)!;
        const ev = new Set<string>();
        for (const dLen of pu.directLenArgs) {
          if (intArgSet.has(dLen)) ev.add(dLen);
        }
        for (const idxReg of pu.indexRegs) {
          const cmpSet = ptrAnalysis.cmpArgsByReg.get(idxReg);
          if (cmpSet !== undefined) {
            for (const cArg of cmpSet) {
              if (intArgSet.has(cArg)) ev.add(cArg);
            }
          }
        }
        for (const hdr of pu.loops) {
          const lSet = ptrAnalysis.loopArgsByHeader.get(hdr);
          if (lSet !== undefined) {
            for (const lArg of lSet) {
              if (intArgSet.has(lArg)) ev.add(lArg);
            }
          }
        }
        evidenceByPtr.set(pReg, ev);
        for (const a of ev) allEvidenceInts.add(a);
      }

      // Check interleaved `(ptr_k, len_k)` slice-pair layout where every indexed pointer is
      // immediately followed in `liveArgs` by a distinct integer parameter that either guards
      // `pReg` directly or is compared against a guarding integer parameter (`cmp x1, x3`).
      const livePos = new Map<string, number>();
      for (let i = 0; i < liveArgs.length; i++) livePos.set(liveArgs[i] as string, i);

      let interleavedMatches = indexedPtrs.length >= 2 && indexedPtrs.length <= MAX_LENGTH_VARS;
      const interleavedPairs: [string, string][] = [];
      const seenInterleaved = new Set<string>();
      if (interleavedMatches) {
        for (let i = 0; i < indexedPtrs.length; i++) {
          const pReg = indexedPtrs[i] as string;
          const pos = livePos.get(pReg) ?? -1;
          const nextReg = pos >= 0 && pos + 1 < liveArgs.length ? (liveArgs[pos + 1] as string) : null;
          if (nextReg === null || !intArgSet.has(nextReg) || seenInterleaved.has(nextReg)) {
            interleavedMatches = false;
            break;
          }
          const ev = evidenceByPtr.get(pReg) as Set<string>;
          let linked = ev.has(nextReg);
          if (!linked) {
            const cmpPeers = ptrAnalysis.cmpArgsByArg.get(nextReg);
            if (cmpPeers !== undefined) {
              for (const peer of cmpPeers) {
                if (ev.has(peer) || allEvidenceInts.has(peer)) {
                  linked = true;
                  break;
                }
              }
            }
          }
          // When there is no conflicting guard evidence pointing elsewhere, accept clean `(ptr, int, ptr, int)`.
          if (!linked && ev.size === 0 && allEvidenceInts.size === 0) {
            linked = true;
          }
          if (!linked) {
            interleavedMatches = false;
            break;
          }
          seenInterleaved.add(nextReg);
          interleavedPairs.push([pReg, nextReg]);
        }
      }

      if (interleavedMatches) {
        for (let i = 0; i < interleavedPairs.length; i++) {
          const pair = interleavedPairs[i]!;
          bindPtrLen(pair[0], pair[1]);
        }
      } else {
        // Assign using direct guard evidence first.
        for (let i = 0; i < indexedPtrs.length; i++) {
          const pReg = indexedPtrs[i] as string;
          const ev = evidenceByPtr.get(pReg) as Set<string>;
          if (ev.size === 1) {
            for (const only of ev) bindPtrLen(pReg, only);
          } else if (ev.size > 1) {
            const pos = livePos.get(pReg) ?? -1;
            const nextReg = pos >= 0 && pos + 1 < liveArgs.length ? (liveArgs[pos + 1] as string) : null;
            if (nextReg !== null && ev.has(nextReg)) {
              bindPtrLen(pReg, nextReg);
            } else if (indexedPtrs.length === intArgs.length && ev.has(intArgs[i] as string)) {
              bindPtrLen(pReg, intArgs[i] as string);
            } else {
              for (let j = 0; j < intArgs.length; j++) {
                const cand = intArgs[j] as string;
                if (ev.has(cand)) {
                  bindPtrLen(pReg, cand);
                  break;
                }
              }
            }
          }
        }
        // Fallback for any still-unbound indexed pointers.
        let defaultLen = intArgs[0] as string;
        if (allEvidenceInts.size > 0) {
          for (let j = 0; j < intArgs.length; j++) {
            if (allEvidenceInts.has(intArgs[j] as string)) {
              defaultLen = intArgs[j] as string;
              break;
            }
          }
        }
        const groupedLengths =
          indexedPtrs.length === intArgs.length &&
          indexedPtrs.length <= MAX_LENGTH_VARS &&
          usedAsLength.size === 0;
        for (let i = 0; i < indexedPtrs.length; i++) {
          const pReg = indexedPtrs[i] as string;
          if (lengthRegForPtr.has(pReg)) continue;
          if (groupedLengths) {
            bindPtrLen(pReg, intArgs[i] as string);
          } else {
            bindPtrLen(pReg, defaultLen);
          }
        }
      }
    }
  }

  const rawParams: JsonObject[] = [];
  let hasMemWrite = false;
  // Pairwise write-disjointness: any two buffers where at least one is written are declared
  // disjoint; two read-only buffers may alias freely (C99 §6.7.3.1 `restrict`, Rust `&mut`/`&`).
  const disjointPairs: [string, string][] = [];
  for (let i = 0; i < ptrArgs.length; i++) {
    const pA = ptrArgs[i] as string;
    const uA = ptrUsage.get(pA)!;
    for (let j = i + 1; j < ptrArgs.length; j++) {
      const pB = ptrArgs[j] as string;
      const uB = ptrUsage.get(pB)!;
      if (uA.write || uB.write) {
        disjointPairs.push([pA, pB]);
      }
    }
  }

  let writePtrCount = 0;
  let readPtrCount = 0;
  for (let i = 0; i < ptrArgs.length; i++) {
    if (ptrUsage.get(ptrArgs[i] as string)!.write) writePtrCount += 1;
    else readPtrCount += 1;
  }
  const lenCount = usedAsLength.size;
  let writePtrIdx = 0;
  let readPtrIdx = 0;
  let lenParamIdx = 0;

  for (let i = 0; i < liveArgs.length; i++) {
    const r = liveArgs[i] as string;
    const pu = ptrUsage.get(r);
    if (pu !== undefined) {
      const access = pu.write ? (pu.read ? "readwrite" : "write") : "read";
      if (pu.write) hasMemWrite = true;
      const regions: RegionId[] = pu.write ? ["scratch", "arena"] : ["buf"];
      const lenReg = lengthRegForPtr.get(r);
      let span: SpanExpr;
      if (lenReg !== undefined) {
        span = { op: "param", reg: lenReg };
      } else if (pu.maxConstEnd > 0) {
        span = { op: "const", value: pu.maxConstEnd };
      } else {
        span = { op: "const", value: 1 };
      }
      let pName: string;
      if (pu.write) {
        pName = writePtrCount === 1 ? "dst" : "dst" + String(writePtrIdx);
        writePtrIdx += 1;
      } else if (ptrArgs.length === 1) {
        pName = "buf";
      } else {
        pName = readPtrCount === 1 ? "src" : "src" + String(readPtrIdx);
        readPtrIdx += 1;
      }
      const regItems: JsonValue[] = [];
      for (let ri = 0; ri < regions.length; ri++) regItems.push(jStr(regions[ri] as string));
      rawParams.push(
        jObj([
          ["reg", jStr(r)],
          ["name", jStr(pName)],
          ["kind", jStr("ptr")],
          ["access", jStr(access)],
          ["regions", jArr(regItems)],
          ["span_bytes", jSpanExpr(span)],
          ["align", jNum(clampParamAlign(pu.maxRequiredAlign))],
          ["nullable", jBool(false)],
        ]),
      );
    } else {
      const isLen = usedAsLength.has(r);
      const maxLim: IntLimit = isLen ? "profile.max_input_bytes" : "profile.max_u64";
      let iName: string;
      if (isLen) {
        iName = lenCount === 1 ? "len" : "len" + String(lenParamIdx);
        lenParamIdx += 1;
      } else {
        iName = "arg_" + r;
      }
      rawParams.push(
        jObj([
          ["reg", jStr(r)],
          ["name", jStr(iName)],
          ["kind", jStr("int")],
          ["width", jNum(64)],
          ["signed", jBool(false)],
          ["min", jNum(0)],
          ["max", jIntLimit(maxLim)],
        ]),
      );
    }
  }

  const finalParams = mergeJsonOverrides(rawParams, overrides?.params);

  // 3. Determine exact register clobbers & preserves partition (accounting for semantic
  //    callee-saved restoration verified across all CFG paths in `solved.states`, vector/opmask
  //    registers under vector profiles, and every resolved callee's clobbers, returns, flags, and writes).
  //    Precedent: AAPCS64 §6.1.1 & System V AMD64 ABI §3.2.1 (semantic callee-saved preservation
  //    independent of spill encoding: `push`/`pop`, `stp`/`ldp`, `str`/`ldr`, frame `mov`, red zone).
  const writtenGprs = new Set<string>();
  const writtenVecRegs = new Set<string>();
  const touchedVecRegs = new Set<string>();
  const writtenKmaskRegs = new Set<string>();
  let modifiesFlags = false;
  let hasCall = false;
  let inferredSideEffect: SideEffectClass = hasMemWrite ? "mem_write" : "pure";
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    if (insn.flagEffect !== "none") modifiesFlags = true;
    for (let mi = 0; mi < insn.memAccess.length; mi++) {
      const m = insn.memAccess[mi]!;
      if (m.kind !== "read") {
        const bReg = m.base !== null ? archNormalizeReg(arch, m.base) : null;
        if (bReg !== arch.stackReg) {
          hasMemWrite = true;
          const joinedMem = joinSideEffect(inferredSideEffect, "mem_write");
          if (joinedMem === null) {
            return {
              ok: false,
              code: "contract-inference-failed",
              message:
                'cannot combine side_effect_class "' +
                inferredSideEffect +
                '" with direct memory write ("mem_write")',
              offset: insn.offset,
              bytesHex: insn.bytesHex,
            };
          }
          inferredSideEffect = joinedMem;
        }
      }
    }
    const callee = insn.opClass === "call"
      ? callTargets.get(insn.offset)
      : insn.opClass === "jmp"
        ? tailCallTargets.get(insn.offset)
        : undefined;
    if (insn.opClass === "call") hasCall = true;
    if (callee !== undefined) {
      const cWrites = callWritesRegs(callee.contract);
      for (let cw = 0; cw < cWrites.length; cw++) {
        const rawW = cWrites[cw] as string;
        const reg = archNormalizeReg(arch, rawW);
        if (archGprIndex(arch, reg) >= 0) {
          writtenGprs.add(reg);
        }
        const vReg = canonicalVectorReg(arch, rawW);
        if (vReg !== null) {
          writtenVecRegs.add(vReg);
          touchedVecRegs.add(vReg);
        }
        const kReg = canonicalKmaskReg(arch, rawW);
        if (kReg !== null) writtenKmaskRegs.add(kReg);
      }
      if (callee.contract.abi.clobbers.indexOf("flags") >= 0) {
        modifiesFlags = true;
      }
      const calleeEffect = callee.contract.memory.side_effect_class;
      if (calleeEffect !== "pure") {
        hasMemWrite = true;
      }
      const joinedCallee = joinSideEffect(inferredSideEffect, calleeEffect);
      if (joinedCallee === null) {
        return {
          ok: false,
          code: "contract-inference-failed",
          message:
            'cannot combine incompatible callee side_effect_class "' +
            inferredSideEffect +
            '" and "' +
            calleeEffect +
            '"',
          offset: insn.offset,
          bytesHex: insn.bytesHex,
        };
      }
      inferredSideEffect = joinedCallee;
    }
    for (let rr = 0; rr < insn.readsRegs.length; rr++) {
      const vReg = canonicalVectorReg(arch, insn.readsRegs[rr] as string);
      if (vReg !== null) touchedVecRegs.add(vReg);
    }
    for (let w = 0; w < insn.writesRegs.length; w++) {
      const rawW = insn.writesRegs[w] as string;
      const reg = archNormalizeReg(arch, rawW);
      if (archGprIndex(arch, reg) >= 0) {
        writtenGprs.add(reg);
      }
      const vReg = canonicalVectorReg(arch, rawW);
      if (vReg !== null) {
        writtenVecRegs.add(vReg);
        touchedVecRegs.add(vReg);
      }
      const kReg = canonicalKmaskReg(arch, rawW);
      if (kReg !== null) writtenKmaskRegs.add(kReg);
    }
  }

  // Also check if overrides introduce any vector parameter/return so we select v2 schema cleanly.
  let overrideUsesVec = false;
  if (overrides?.params !== undefined) {
    for (let i = 0; i < overrides.params.length; i++) {
      const ov = asObj(overrides.params[i] as JsonValue);
      const r = ov !== null ? asString(objGet(ov, "reg")) : null;
      if (r !== null && canonicalVectorReg(arch, r) !== null) overrideUsesVec = true;
    }
  }
  if (overrides?.returns !== undefined) {
    for (let i = 0; i < overrides.returns.length; i++) {
      const ov = asObj(overrides.returns[i] as JsonValue);
      const r = ov !== null ? asString(objGet(ov, "reg")) : null;
      if (r !== null && canonicalVectorReg(arch, r) !== null) overrideUsesVec = true;
    }
  }

  const useV2Schema =
    profileAllowsVector(profile.id) &&
    (touchedVecRegs.size > 0 || writtenVecRegs.size > 0 || writtenKmaskRegs.size > 0 || overrideUsesVec);
  const contractSchemaId = useV2Schema ? "zerolang-contract-v2" : "zerolang-contract-v1";

  const baseClobbers: string[] = [];
  const basePreserves: string[] = [];
  for (let r = 0; r < arch.gpr64.length; r++) {
    const reg = arch.gpr64[r] as string;
    if (reg === arch.stackReg || profile.calleeSaved.indexOf(reg) >= 0) {
      basePreserves.push(reg);
      continue;
    }
    if (!writtenGprs.has(reg)) {
      basePreserves.push(reg);
    } else {
      baseClobbers.push(reg);
    }
  }
  if (modifiesFlags) baseClobbers.push("flags");
  else basePreserves.push("flags");

  if (useV2Schema) {
    if (profileTracksVectorPartition(profile.id)) {
      for (let vi = 0; vi < arch.vectorRegs.length; vi++) {
        const vReg = arch.vectorRegs[vi] as string;
        if (arch.calleeSavedSimd.indexOf(vReg) >= 0 || !writtenVecRegs.has(vReg)) {
          basePreserves.push(vReg);
        } else {
          baseClobbers.push(vReg);
        }
      }
      for (let vi = 0; vi < arch.vectorRegsExt.length; vi++) {
        const vExt = arch.vectorRegsExt[vi] as string;
        if (writtenVecRegs.has(vExt) && arch.calleeSavedSimd.indexOf(vExt) < 0) {
          baseClobbers.push(vExt);
        }
      }
    } else {
      for (let vi = 0; vi < arch.vectorRegs.length; vi++) {
        const vReg = arch.vectorRegs[vi] as string;
        if (writtenVecRegs.has(vReg) && arch.calleeSavedSimd.indexOf(vReg) < 0) {
          baseClobbers.push(vReg);
        }
      }
      for (let vi = 0; vi < arch.vectorRegsExt.length; vi++) {
        const vExt = arch.vectorRegsExt[vi] as string;
        if (writtenVecRegs.has(vExt) && arch.calleeSavedSimd.indexOf(vExt) < 0) {
          baseClobbers.push(vExt);
        }
      }
      if (profileAllowsKmask(profile.id)) {
        for (let ki = 0; ki < arch.maskRegs.length; ki++) {
          const kReg = arch.maskRegs[ki] as string;
          if (writtenKmaskRegs.has(kReg)) {
            baseClobbers.push(kReg);
          }
        }
      }
    }
  }

  // 4. Infer return register (`rax` / `x0` if written or live-in; refined from `solved.states`
  //    below into tightened `int`, `ptr_alias`, or `ptr` return contracts).
  const resultReg = profile.resultReg;
  const rawReturns: JsonObject[] = [];
  if (writtenGprs.has(resultReg) || liveIn.has(resultReg)) {
    rawReturns.push(
      jObj([
        ["reg", jStr(resultReg)],
        ["name", jStr("result")],
        ["kind", jStr("int")],
        ["width", jNum(64)],
        ["signed", jBool(false)],
        ["min", jNum(0)],
        ["max", jStr("profile.max_u64")],
      ]),
    );
  }
  const finalReturns = mergeJsonOverrides(rawReturns, overrides?.returns);

  // 5. Infer termination kind & stack parameters.
  //    Defer loop-nesting classification until after `structureStates` (`certifyLoops`) rejects
  //    invalid loops, then classify nesting in linear O(sum |body|) time with a hard work budget.
  let termKind: TerminationKind = cfg.loops.length > 0 ? "bounded_loop" : "straight_line";

  if (
    overrides?.side_effect_class !== undefined &&
    !sideEffectAdmits(overrides.side_effect_class, inferredSideEffect)
  ) {
    return {
      ok: false,
      code: "contract-inference-failed",
      message:
        'override declares side_effect_class "' +
        overrides.side_effect_class +
        '", which is weaker than inferred "' +
        inferredSideEffect +
        '"',
      offset: null,
      bytesHex: null,
    };
  }
  const sideEffect: SideEffectClass = overrides?.side_effect_class ?? inferredSideEffect;
  let hasAligned16StackAccess = false;
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    if (insn.opClass === "lea") continue;
    for (let j = 0; j < insn.memAccess.length; j++) {
      const access = insn.memAccess[j] as MemAccess;
      if (
        !access.ripRelative &&
        access.base !== null &&
        archNormalizeReg(arch, access.base) === arch.stackReg &&
        (access.requiredAlign ?? 1) >= 16
      ) {
        hasAligned16StackAccess = true;
        break;
      }
    }
    if (hasAligned16StackAccess) break;
  }
  // AAPCS64 §6.2.2.1 requires 16-byte SP alignment at public interfaces on AArch64.
  const stackAlign: 8 | 16 =
    overrides?.stack_align ?? (arch.id === "linux-aarch64" || hasCall || hasAligned16StackAccess ? 16 : 8);
  const finalDisjoint = overrides?.disjoint_pairs !== undefined ? overrides.disjoint_pairs : disjointPairs;

  // Helper to assemble + validate a candidate contract with a given stack_bytes, returns, and proven max_iterations.
  const buildCandidate = (
    stackBytes: number,
    retList: readonly JsonObject[],
    maxIterationsValue: number | null,
  ): RoutineContract | string => {
    const clobbers = baseClobbers.slice();
    const preserves = basePreserves.slice();
    for (let i = 0; i < retList.length; i++) {
      const retObj = retList[i] as JsonObject;
      const r = asString(objGet(retObj, "reg"));
      const rKind = asString(objGet(retObj, "kind"));
      if (r !== null && rKind !== "ptr_alias") {
        const pIdx = preserves.indexOf(r);
        if (pIdx >= 0) preserves.splice(pIdx, 1);
        if (clobbers.indexOf(r) < 0) clobbers.push(r);
      }
    }
    const clobItems: JsonValue[] = [];
    for (let i = 0; i < clobbers.length; i++) clobItems.push(jStr(clobbers[i] as string));
    const presItems: JsonValue[] = [];
    for (let i = 0; i < preserves.length; i++) presItems.push(jStr(preserves[i] as string));
    const paramItems: JsonValue[] = [];
    for (let i = 0; i < finalParams.length; i++) paramItems.push(finalParams[i] as JsonObject);
    const retItems: JsonValue[] = [];
    for (let i = 0; i < retList.length; i++) retItems.push(retList[i] as JsonObject);
    const disjItems: JsonValue[] = [];
    for (let i = 0; i < finalDisjoint.length; i++) {
      const pair = finalDisjoint[i] as [string, string];
      disjItems.push(jArr([jStr(pair[0]), jStr(pair[1])]));
    }
    const termObj =
      termKind === "straight_line"
        ? jObj([["kind", jStr("straight_line")]])
        : jObj([
            ["kind", jStr(termKind)],
            ["max_iterations", jObj([["op", jStr("const")], ["value", jNum(maxIterationsValue ?? profile.maxInputBytes)]])],
          ]);

    const rawDoc = jObj([
      ["schema", jStr(contractSchemaId)],
      ["id", jStr(overrides?.id ?? options.id ?? "inferred/routine")],
      ["version", jStr(overrides?.version ?? options.version ?? "0.0.0")],
      ["target", jStr(arch.id)],
      ["isa_profile", jStr(profile.id)],
      ["verification_mode", jStr("self_verified")],
      ["code_sha256", jStr(sha256Hex(bytes))],
      ["code_bytes", jNum(bytes.length)],
      ["rodata", jNull()],
      ["allowed_entry_offsets", jArr([jNum(0)])],
      [
        "abi",
        jObj([
          ["params", jArr(paramItems)],
          ["returns", jArr(retItems)],
          ["clobbers", jArr(clobItems)],
          ["preserves", jArr(presItems)],
          ["stack_bytes", jNum(stackBytes)],
          ["stack_align", jNum(stackAlign)],
        ]),
      ],
      [
        "memory",
        jObj([
          ["side_effect_class", jStr(sideEffect)],
          ["disjoint_pairs", jArr(disjItems)],
          ["writes_only_declared_params", jBool(true)],
        ]),
      ],
      ["termination", termObj],
    ]);
    const val = validateContract(rawDoc);
    if (val.ok === false) {
      const first = val.errors[0];
      return first === undefined ? "inferred contract failed schema validation" : `${first.path}: ${first.message}`;
    }
    return val.value;
  };

  // First pass: validate with profile.maxStackBytes so we can solve flow states (threading
  // `jumpTableCtx` and `abiCtx`), verify callee-saved `saved` tags at every return, compute
  // exact transitive stack depth, prove exact loop bounds, and refine int/pointer returns!
  const initialCandidate = buildCandidate(profile.maxStackBytes, finalReturns, profile.maxInputBytes);
  if (typeof initialCandidate === "string") {
    return {
      ok: false,
      code: "contract-inference-failed",
      message: initialCandidate,
      offset: null,
      bytesHex: null,
    };
  }

  const solved = structureStates(
    insns,
    bytes.length,
    profile,
    callCtx,
    initialCandidate,
    jumpTableCtx,
    undefined,
    abiCtx,
  );
  if (solved.ok === false) {
    return {
      ok: false,
      code: solved.code,
      message: solved.message,
      offset: solved.offset,
      bytesHex: solved.bytesHex,
    };
  }

  // Confirm from `solved.states` that every callee-saved register holds its exact entry
  // `saved` identity at every reachable return instruction (fail closed if not).
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    if (!isReturnInsn(insn)) continue;
    const st = solved.states[i] as FlowState;
    for (let c = 0; c < profile.calleeSaved.length; c++) {
      const csReg = profile.calleeSaved[c] as string;
      const csIdx = archGprIndex(arch, csReg);
      if (csIdx < 0) continue;
      const sv = st.regs[csIdx] as RegVal;
      if (sv.tag !== "saved" || sv.origReg !== csIdx) {
        return {
          ok: false,
          code: "stack-imbalance",
          message: csReg + " is not restored to its entry value at this return",
          offset: insn.offset,
          bytesHex: insn.bytesHex,
        };
      }
    }
  }

  // Full worst-case stack depth: local frames + call/tail-call transitive stack + recursion.
  let maxFullStack = solved.recursiveStackBytes;
  for (let i = 0; i < insns.length; i++) {
    const fb = (solved.states[i] as FlowState).frame.frameAlloc;
    if (fb > maxFullStack) maxFullStack = fb;
    const insn = insns[i] as DecodedInsn;
    if (insn.opClass === "call") {
      const target = callTargets.get(insn.offset);
      if (target !== undefined) {
        const callDepth = fb + arch.callReturnPushBytes + target.contract.abi.stack_bytes;
        if (callDepth > maxFullStack) maxFullStack = callDepth;
      }
    } else if (insn.opClass === "jmp") {
      const target = tailCallTargets.get(insn.offset);
      if (target !== undefined) {
        const tailDepth = fb + target.contract.abi.stack_bytes;
        if (tailDepth > maxFullStack) maxFullStack = tailDepth;
      }
    }
  }
  let exactStackBytes = Math.ceil(maxFullStack / 8) * 8;
  if (exactStackBytes > profile.maxStackBytes) {
    return {
      ok: false,
      code: "stack-imbalance",
      message:
        "inferred worst-case stack " +
        String(exactStackBytes) +
        " bytes exceeds profile limit " +
        String(profile.maxStackBytes),
      offset: null,
      bytesHex: null,
    };
  }

  // Prove a sound finite `max_iterations` upper bound for every loop directly from the
  // converged flow states via `proveLoopIterationBounds` (shared with `certifyLoops`),
  // summing sibling loops and multiplying only nested children in the loop-nesting forest!
  // Precedent: Tarjan/Havlak loop-nesting tree & Gulwani SPEED (POPL 2009) sequential-sum / nested-product cost composition.
  let provenMaxIterations: number | null = null;
  if (cfg.loops.length > 0) {
    const headerBodies = new Map<number, Set<number>>();
    const MAX_LOOP_SCAN_WORK = 65536;
    let loopScanWork = 0;
    for (let li = 0; li < cfg.loops.length; li++) {
      const loop = cfg.loops[li]!;
      let bSet = headerBodies.get(loop.header);
      if (bSet === undefined) {
        bSet = new Set<number>();
        headerBodies.set(loop.header, bSet);
      }
      for (let bi = 0; bi < loop.body.length; bi++) {
        loopScanWork += 1;
        if (loopScanWork > MAX_LOOP_SCAN_WORK) {
          return {
            ok: false,
            code: "analysis-limit",
            message: "loop body analysis exceeded work budget",
            offset: null,
            bytesHex: null,
          };
        }
        bSet.add(loop.body[bi] as number);
      }
    }

    // Build the exact loop-nesting forest in O(sum |bodySet|) work: for every nested header
    // `node` contained in `header`'s body, record `header` as an enclosing candidate and pick
    // the tightest enclosing parent (smallest body size) for each header.
    const parentOf = new Map<number, number>();
    const childrenOf = new Map<number, number[]>();
    for (const h of headerBodies.keys()) childrenOf.set(h, []);
    let nested = false;
    for (const [header, bodySet] of headerBodies.entries()) {
      for (const node of bodySet) {
        loopScanWork += 1;
        if (loopScanWork > MAX_LOOP_SCAN_WORK) {
          return {
            ok: false,
            code: "analysis-limit",
            message: "loop nesting analysis exceeded work budget",
            offset: null,
            bytesHex: null,
          };
        }
        if (node !== header && headerBodies.has(node)) {
          nested = true;
          const prevParent = parentOf.get(node);
          if (
            prevParent === undefined ||
            bodySet.size < (headerBodies.get(prevParent) as Set<number>).size
          ) {
            parentOf.set(node, header);
          }
        }
      }
    }
    if (nested) {
      termKind = "nested_bounded_loop";
    }
    for (const [child, parent] of parentOf.entries()) {
      (childrenOf.get(parent) as number[]).push(child);
    }

    const boundsRes = proveLoopIterationBounds(insns, cfg, solved.states, profile, callTargets);
    if (boundsRes.ok === false) {
      return {
        ok: false,
        code: boundsRes.code,
        message: boundsRes.message,
        offset: boundsRes.offset,
        bytesHex: boundsRes.bytesHex,
      };
    }
    const headerBounds = boundsRes.headerBounds;

    // Evaluate loop-nesting forest bottom-up (ordered by increasing body size so every child
    // is computed before its strictly larger enclosing parent). Each header can be entered
    // up to `headerVisits = b + 1` times (at most `b` back-edge updates plus 1 terminating
    // visit before exit), so any child loop placed before the parent's exit test executes up
    // to `headerVisits` times per invocation of the parent!
    const orderedHeaders = Array.from(headerBodies.keys()).sort(
      (a, b) => (headerBodies.get(a) as Set<number>).size - (headerBodies.get(b) as Set<number>).size,
    );
    const headerCost = new Map<number, number>();
    for (let hi = 0; hi < orderedHeaders.length; hi++) {
      const h = orderedHeaders[hi] as number;
      const b = headerBounds.get(h);
      if (b === undefined) {
        const hInsn = insns[h] as DecodedInsn;
        return {
          ok: false,
          code: "contract-inference-failed",
          message: "cannot prove a sound finite max_iterations bound for loop at offset " + String(hInsn.offset),
          offset: hInsn.offset,
          bytesHex: hInsn.bytesHex,
        };
      }
      const headerVisits = b + 1;
      if (!Number.isSafeInteger(headerVisits) || headerVisits > MAX_TRACKED) {
        return {
          ok: false,
          code: "contract-inference-failed",
          message: "proven loop iteration bound exceeds MAX_TRACKED",
          offset: null,
          bytesHex: null,
        };
      }
      const kids = childrenOf.get(h) as number[];
      if (kids.length === 0) {
        headerCost.set(h, headerVisits);
      } else {
        let kidSum = 0;
        for (let ki = 0; ki < kids.length; ki++) {
          const kc = headerCost.get(kids[ki] as number);
          if (kc === undefined || kidSum + kc > MAX_TRACKED) {
            return {
              ok: false,
              code: "contract-inference-failed",
              message: "proven loop iteration bound exceeds MAX_TRACKED",
              offset: null,
              bytesHex: null,
            };
          }
          kidSum += kc;
        }
        const cost = headerVisits + headerVisits * kidSum;
        if (!Number.isSafeInteger(cost) || cost > MAX_TRACKED) {
          return {
            ok: false,
            code: "contract-inference-failed",
            message: "proven loop iteration product exceeds MAX_TRACKED",
            offset: null,
            bytesHex: null,
          };
        }
        headerCost.set(h, cost);
      }
    }

    let totalIters = 0;
    for (const h of headerBodies.keys()) {
      if (!parentOf.has(h)) {
        const rc = headerCost.get(h) as number;
        if (totalIters + rc > MAX_TRACKED) {
          return {
            ok: false,
            code: "contract-inference-failed",
            message: "proven loop iteration sum exceeds MAX_TRACKED",
            offset: null,
            bytesHex: null,
          };
        }
        totalIters += rc;
      }
    }
    provenMaxIterations = totalIters > 0 ? totalIters : 1;
  }

  // Refine return contract from converged `solved.states` at all `ret` instructions:
  // - All `int` -> tighten `[min, max]`,
  // - All `ptr` into one declared parameter's region -> `ptr_alias` (exact offset 0, non-null)
  //   or `ptr` (in-bounds / offset / nullable pointer return).
  const tightenedReturns: JsonObject[] = [];
  for (let i = 0; i < finalReturns.length; i++) tightenedReturns.push(jCloneObj(finalReturns[i] as JsonObject));
  if (overrides?.returns === undefined && tightenedReturns.length === 1) {
    const retObj = tightenedReturns[0] as JsonObject;
    const regName = asString(objGet(retObj, "reg"));
    const rIdx = regName !== null ? archGprIndex(arch, regName) : -1;
    if (rIdx >= 0) {
      let minLo = Number.POSITIVE_INFINITY;
      let maxHi = -1;
      let allBoundedInt = true;
      let allSamePtr = true;
      let allZeroNonNullAlias = true;
      let anyNullablePtr = false;
      let ptrBaseId: string | null = null;
      let sawRet = false;
      for (let i = 0; i < insns.length; i++) {
        if (!isReturnInsn(insns[i] as DecodedInsn)) continue;
        sawRet = true;
        const rv = (solved.states[i] as FlowState).regs[rIdx] as RegVal;
        if (isInt(rv) && rv.lo >= 0) {
          if (rv.lo < minLo) minLo = rv.lo;
          if (rv.hi > maxHi) maxHi = rv.hi;
          allSamePtr = false;
        } else if (isPtr(rv) && !ptrIsAmbiguous(rv)) {
          allBoundedInt = false;
          if (ptrBaseId === null) {
            ptrBaseId = rv.base;
          } else if (ptrBaseId !== rv.base) {
            allSamePtr = false;
          }
          if (rv.nullable) {
            anyNullablePtr = true;
            allZeroNonNullAlias = false;
          }
          if (rv.offLo !== 0 || rv.offHi !== 0) {
            allZeroNonNullAlias = false;
          }
        } else {
          allBoundedInt = false;
          allSamePtr = false;
        }
      }
      if (sawRet && allBoundedInt && minLo <= maxHi) {
        jSetKey(retObj, "min", jNum(minLo));
        jSetKey(retObj, "max", jNum(maxHi));
      } else if (sawRet && allSamePtr && ptrBaseId !== null) {
        const entryInfo = contractEntryState(initialCandidate, profile);
        if (entryInfo.ok) {
          let matchedReg: string | null = null;
          let matchedLogicalRegion: RegionId | null = null;
          for (let pi = 0; pi < initialCandidate.abi.params.length; pi++) {
            const cp = initialCandidate.abi.params[pi]!;
            if (cp.kind !== "ptr" && cp.kind !== "struct_ptr") continue;
            const pIdx = archGprIndex(arch, cp.reg);
            if (pIdx < 0) continue;
            const ev = entryInfo.state.regs[pIdx] as RegVal;
            if (isPtr(ev) && !ptrIsAmbiguous(ev) && ev.base === ptrBaseId) {
              matchedReg = cp.reg;
              matchedLogicalRegion = cp.regions[0] as RegionId;
              break;
            }
          }
          if (matchedReg !== null && matchedLogicalRegion !== null) {
            if (allZeroNonNullAlias) {
              tightenedReturns[0] = jObj([
                ["reg", jStr(regName as string)],
                ["name", jStr("result")],
                ["kind", jStr("ptr_alias")],
                ["same_as_param", jStr(matchedReg)],
              ]);
            } else {
              tightenedReturns[0] = jObj([
                ["reg", jStr(regName as string)],
                ["name", jStr("result")],
                ["kind", jStr("ptr")],
                ["region", jStr(matchedLogicalRegion)],
                ["span_bytes", jSpanExpr({ op: "const", value: 0 })],
                ["nullable", jBool(anyNullablePtr)],
              ]);
            }
          }
        }
      }
    }
  }

  let finalCandidate = buildCandidate(exactStackBytes, tightenedReturns, provenMaxIterations);
  if (typeof finalCandidate === "string") {
    return {
      ok: false,
      code: "contract-inference-failed",
      message: finalCandidate,
      offset: null,
      bytesHex: null,
    };
  }

  // 6. Fail-closed verification: run full `verifyLeaf` (including independent second decoder)
  //    against the final inferred contract!
  let verified = verifyLeaf(
    bytes,
    profile,
    callCtx,
    finalCandidate,
    null,
    "bytes",
    null,
    jumpTableCtx,
    abiCtx,
  );
  if (verified.ok === false || verified.facts === null) {
    return {
      ok: false,
      code: verified.code,
      message: verified.message,
      offset: verified.offset,
      bytesHex: verified.bytesHex,
    };
  }

  // If `verifyLeaf` reported a larger transitive stack requirement than our pre-verify sum,
  // raise `stack_bytes` to the exact multiple of 8 (still bounded by `profile.maxStackBytes`)
  // and re-verify fail-closed so the returned contract is always exact.
  if (verified.facts.stackBytes > exactStackBytes) {
    exactStackBytes = Math.ceil(verified.facts.stackBytes / 8) * 8;
    if (exactStackBytes > profile.maxStackBytes) {
      return {
        ok: false,
        code: "stack-imbalance",
        message:
          "inferred worst-case stack " +
          String(exactStackBytes) +
          " bytes exceeds profile limit " +
          String(profile.maxStackBytes),
        offset: null,
        bytesHex: null,
      };
    }
    const rebuilt = buildCandidate(exactStackBytes, tightenedReturns, provenMaxIterations);
    if (typeof rebuilt === "string") {
      return {
        ok: false,
        code: "contract-inference-failed",
        message: rebuilt,
        offset: null,
        bytesHex: null,
      };
    }
    finalCandidate = rebuilt;
    verified = verifyLeaf(
      bytes,
      profile,
      callCtx,
      finalCandidate,
      null,
      "bytes",
      null,
      jumpTableCtx,
      abiCtx,
    );
    if (verified.ok === false || verified.facts === null) {
      return {
        ok: false,
        code: verified.code,
        message: verified.message,
        offset: verified.offset,
        bytesHex: verified.bytesHex,
      };
    }
  }

  return {
    ok: true,
    code: "verified",
    message: "inferred contract verified against machine code",
    contract: finalCandidate,
    facts: verified.facts,
    oracle: verified.oracle,
  };
}
