/**
 * Structural verification: builds the control-flow graph, solves the abstract
 * interpretation, certifies loop termination, and checks every memory access against
 * the bounds the analysis proved.
 *
 * This module is an orchestrator. It holds no syntax heuristics of its own.
 */
import { DEFAULT_ARCH, archById, archGprIndex, archNormalizeReg, archRegName64, type ArchDescriptor } from "../arch/descriptor.ts";
import type { DecodedInsn, MemAccess } from "../arch/insn.ts";
import {
  applyTailCallContract,
  callStackAlignmentSlack,
  checkCallGraphAcyclic,
  cumulativeCalleeStackBytes,
  resolveCallTarget,
  type CallContext,
  type CallSiteVerifyEnv,
  type CallTarget,
} from "./calls.ts";
import { buildCfg, type Cfg, type Violation } from "./cfg.ts";
import { checkContractRegisters, checkContractReturns, contractEntryState } from "./contract-check.ts";
import type { RoutineContract } from "../catalog/schema.ts";
import {
  alignedStackAccessAlign,
  clampAlign,
  effectiveMemAlign,
  gcdAlign,
  isValidRequiredAlign,
  MAX_ALIGN,
  stackAccessAlign,
  defaultEntryStackResidue,
} from "./align.ts";
import {
  activeFrameSlots,
  clobberAllSpillSlots,
  clobberBelowRsp,
  copyState,
  emptyFrame,
  evalWalkInterval,
  findOverlappingSavedRegSlot,
  findRegBound,
  findRegionState,
  frameAccessRange,
  frameMaxSpDepth,
  frameMinSpDepth,
  intVal,
  isInLiveStackFrame,
  isInStackRedZone,
  isInt,
  isLength,
  isPtr,
  joinFrameAllocHighWater,
  LOCAL_STACK_REGION,
  localStackDepthRange,
  MAX_TRACKED,
  MAX_TRACKED_SPILL_SLOTS,
  noWritten,
  ptrAbsAlign,
  ptrBases,
  ptrIsLocalStackOnly,
  ptrIsNonEscaping,
  ptrMayReferenceLocalStack,
  ptrOffAlign,
  ptrVal,
  regIsNonEscaping,
  regionLength,
  regionLogicalId,
  regionWritable,
  regIndex,
  slotIsNonEscaping,
  stackAccessRange,
  stackPtrVal,
  topVal,
  type CallerSlotRuntimeState,
  type CallerStackSlot,
  type CallerStackWindow,
  type FlowState,
  type ForeignAbiVerifyContext,
  type FrameState,
  type IntVal,
  type PtrVal,
  type RegVal,
  type RegionState,
} from "./domain.ts";
import { countTrackedSpillSlots } from "./stack-slots.ts";
import { certifyLoops } from "./loops.ts";
import {
  recursiveCycleParticipants,
  verifyBoundedRecursion,
  type ProvedRecursionEdgeWitness,
} from "./recursion.ts";
import {
  discoverJumpTables,
  findArm64RoDataTargetForSpans,
  verifyJumpTablesPostFlow,
  type CertifiedJumpTable,
  type JumpTableContext,
  type RoDataSpan,
} from "./jump-tables.ts";
import { applyInsn, isReturnInsn, resolveLocalStackAccess, solveFlow, type StepInsnFn } from "./transfer.ts";
import type { AllowedRangeSyscalls } from "./syscalls.ts";
import { liftAndCheckArm64 } from "./lift-arm64.ts";
import { liftAndCheckX64 } from "./lift-x64.ts";
import { makeIrStepInsnArm64, makeIrStepInsnX64 } from "./transfer-ir.ts";
import type { LeafProfile } from "./isa-profile.ts";

export type { Violation };

export type LeafFacts = {
  bytes: number;
  instructions: number;
  loops: number;
  stackBytes: number;
  calleeSavedUsed: string[];
  branches: number;
  calls: number;
  maxRecursionDepth?: number;
  jumpTables?: number;
  jumpTableTargets?: number[];
  /** Single-activation own frame high-water mark (set when calls > 0 to separate own frame from cumulative callee stack). */
  ownFrameBytes?: number;
  recursionEdgeWitnesses?: readonly ProvedRecursionEdgeWitness[];
};

export type StructureOk = {
  ok: true;
  facts: LeafFacts;
  states: FlowState[];
  tailCallOffsets?: ReadonlySet<number>;
};

export type StructureResult = StructureOk | Violation;

/** A byte span inside one range that an approved exception covers. */
export type WaiverWindow = {
  start: number;
  end: number;
  exceptionId: string;
};

/** A memory-access violation an approved exception waived. */
export type WaivedSite = {
  offset: number;
  length: number;
  code: string;
  message: string;
  bytesHex: string;
  exceptionId: string;
};

/** Where a waiver sweep has reached, and how much work it may still do. */
export type WaiverCursor = {
  index: number;
  work: number;
  exhausted: boolean;
};

/**
 * The window that covers a whole instruction, or null. Instructions are visited in offset
 * order and the windows are sorted by start, so the cursor walks the list once. Each window
 * is passed at most twice, and `work` bounds the whole sweep: a list that would cost more is
 * refused rather than searched, so a crafted ledger cannot buy unlimited checking.
 */
function waiverAt(
  windows: readonly WaiverWindow[],
  cursor: WaiverCursor,
  insn: DecodedInsn,
): WaiverWindow | null {
  while (cursor.index < windows.length) {
    const head = windows[cursor.index] as WaiverWindow;
    if (head.end > insn.offset) break;
    cursor.index += 1;
    cursor.work -= 1;
    if (cursor.work < 0) {
      cursor.exhausted = true;
      return null;
    }
  }
  for (let i = cursor.index; i < windows.length; i++) {
    const window = windows[i] as WaiverWindow;
    if (window.start > insn.offset) break;
    cursor.work -= 1;
    if (cursor.work < 0) {
      cursor.exhausted = true;
      return null;
    }
    if (window.end >= insn.offset + insn.length) return window;
  }
  return null;
}

function violation(code: string, insn: DecodedInsn | null, invariant: string, message: string): Violation {
  return {
    ok: false,
    code,
    offset: insn === null ? 0 : insn.offset,
    bytesHex: insn === null ? "" : insn.bytesHex,
    violatedInvariant: invariant,
    message,
  };
}

/**
 * The offset bounds a pointer's joint relations with counters prove. A relation says
 * `off + v(counter) == L + sum`, so the offset is `L + sum - v(counter)`: it can only
 * reach the length once the counter has run down to the width being read. Every
 * relation is a true statement about the same offset, so the tightest of them wins.
 *
 * A relation is stated against the length variable, so it only bounds a pointer whose
 * region that variable measures. For any other region only the interval is used.
 */
function walkBounds(
  state: FlowState,
  value: PtrVal,
  related: boolean,
  scale: number = 1,
  bias: number = 0,
): { offLo: number; offHi: number; maxOffMinusLen: number | null } {
  let offLo = value.offLo;
  let offHi = value.offHi;
  let maxOffMinusLen =
    related && scale === 1 && value.maxOffMinusLen !== null ? value.maxOffMinusLen - bias : null;
  for (const walk of value.walks) {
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
    if (walk.reg2 >= 0 && counter2 !== null) {
      if (related && walk.coeff === 1 && walk.lenScale === scale) {
        const rel = walk.sum - counter.lo - counter2.lo - bias;
        if (Number.isSafeInteger(rel)) {
          if (maxOffMinusLen === null || rel < maxOffMinusLen) {
            maxOffMinusLen = rel;
          }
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
  return { offLo: offLo, offHi: offHi, maxOffMinusLen: maxOffMinusLen };
}

/** The pinned constant segment's address span `[base, end)` relative to code offset 0. */
export function rodataSegment(
  contract: RoutineContract | null,
  byteLength: number,
): { base: number; end: number; bytes: number; align: number } | null {
  if (contract === null || contract.rodata === null || contract.rodata.bytes <= 0) {
    return null;
  }
  const align = contract.rodata.align;
  const base =
    contract.rodata.pc_rel_offset !== undefined
      ? contract.rodata.pc_rel_offset
      : Math.ceil(byteLength / align) * align;
  return { base: base, end: base + contract.rodata.bytes, bytes: contract.rodata.bytes, align: align };
}

type RoDataDefEntry = {
  regionId: string;
  offset: number;
  align: number;
  absAlign: number;
};

type RoSpanSetup = {
  codeVa: number;
  roSpans: RoDataSpan[];
  baseAligns: number[];
  isPageFixedVa: boolean;
};

function buildRoSpanSetup(
  jumpTableCtx: JumpTableContext | null,
  contract: RoutineContract | null,
  byteLength: number,
): RoSpanSetup {
  if (jumpTableCtx !== null) {
    const roSpans: RoDataSpan[] = [];
    const baseAligns: number[] = [];
    const isPageFixedVa = jumpTableCtx.isPageFixedVa !== false;
    for (let i = 0; i < jumpTableCtx.roRegions.length; i++) {
      const reg = jumpTableCtx.roRegions[i]!;
      roSpans.push({ va: reg.va, byteLength: reg.bytes.length });
      const rawAlign = reg.align !== undefined ? reg.align : isPageFixedVa ? gcdAlign(4096, reg.va) : 1;
      baseAligns.push(clampAlign(rawAlign));
    }
    return { codeVa: jumpTableCtx.codeVa, roSpans, baseAligns, isPageFixedVa };
  }
  const contractRoSeg = rodataSegment(contract, byteLength);
  if (contractRoSeg !== null) {
    return {
      codeVa: 0,
      roSpans: [{ va: contractRoSeg.base, byteLength: contractRoSeg.bytes }],
      baseAligns: [clampAlign(contractRoSeg.align)],
      isPageFixedVa: false,
    };
  }
  return { codeVa: 0, roSpans: [], baseAligns: [], isPageFixedVa: false };
}

function collectRoDataDefs(
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  arch: ArchDescriptor,
  setup: RoSpanSetup,
  jumpTableLeaOffsets: ReadonlySet<number>,
  codeBaseLeaOffsets: ReadonlySet<number>,
  certifiedLeaOffsets: Set<number>,
  extraEntryIndices: ReadonlySet<number> | null,
):
  | { ok: true; roDataDefs: Map<number, RoDataDefEntry>; usedRoIndices: Set<number> }
  | { ok: false; violation: Violation } {
  const roDataDefs = new Map<number, RoDataDefEntry>();
  const usedRoIndices = new Set<number>();
  if (arch.id === "linux-aarch64") {
    const spanCtx = setup.roSpans.length > 0 ? { codeVa: setup.codeVa, roSpans: setup.roSpans } : null;
    for (let i = 0; i < insns.length; i++) {
      const insn = insns[i] as DecodedInsn;
      if (insn.opClass !== "adr" || codeBaseLeaOffsets.has(insn.offset)) continue;
      const roTarget = findArm64RoDataTargetForSpans(insns, cfg, i, spanCtx, arch, extraEntryIndices);
      if (roTarget.ok === false) {
        if (jumpTableLeaOffsets.has(insn.offset)) {
          return {
            ok: false,
            violation: violation(
              "unproven-indirect-jump",
              insn,
              "constant jump table entry",
              roTarget.message,
            ),
          };
        }
        return {
          ok: false,
          violation: violation(
            roTarget.reason === "mid-pair-branch" ? "illegal-memory-access" : "opcode-not-allowed",
            insn,
            "PC-relative address formation",
            roTarget.message,
          ),
        };
      }
      certifiedLeaOffsets.add(insn.offset);
      usedRoIndices.add(roTarget.regionIndex);
      const baseAlign = setup.baseAligns[roTarget.regionIndex]!;
      const regionId = "rodata#seg" + String(roTarget.regionIndex);
      const align = gcdAlign(baseAlign, roTarget.offset);
      const absAlign = setup.isPageFixedVa
        ? clampAlign(gcdAlign(4096, roTarget.targetVa))
        : align;
      roDataDefs.set(roTarget.defOffset, { regionId, offset: roTarget.offset, align, absAlign });
    }
  } else if (arch.id === "linux-x86_64" && setup.roSpans.length > 0) {
    for (let i = 0; i < insns.length; i++) {
      const insn = insns[i] as DecodedInsn;
      if (insn.opName !== "lea" || insn.opWidth !== 64 || insn.dstReg === null || insn.memAccess.length !== 1) continue;
      const access = insn.memAccess[0]!;
      if (!access.ripRelative || access.index !== null || access.base !== null) continue;
      const targetVa = setup.codeVa + insn.offset + insn.length + access.disp;
      for (let r = 0; r < setup.roSpans.length; r++) {
        const span = setup.roSpans[r]!;
        if (targetVa >= span.va && targetVa <= span.va + span.byteLength) {
          certifiedLeaOffsets.add(insn.offset);
          usedRoIndices.add(r);
          const off = targetVa - span.va;
          const regionId = "rodata#seg" + String(r);
          const align = gcdAlign(setup.baseAligns[r]!, off);
          const absAlign = setup.isPageFixedVa ? clampAlign(gcdAlign(4096, targetVa)) : align;
          roDataDefs.set(insn.offset, { regionId, offset: off, align, absAlign });
          break;
        }
      }
    }
  }
  return { ok: true, roDataDefs, usedRoIndices };
}

function attachUsedRoRegions(
  entry: FlowState,
  setup: RoSpanSetup,
  usedRoIndices: ReadonlySet<number>,
): void {
  for (const rIdx of usedRoIndices) {
    const span = setup.roSpans[rIdx]!;
    const regionId = "rodata#seg" + String(rIdx);
    if (findRegionState(entry, regionId) === null) {
      entry.regions.push({
        id: regionId,
        lenLo: span.byteLength,
        lenHi: span.byteLength,
        writable: false,
        related: false,
        drivers: [],
        baseAlign: setup.baseAligns[rIdx]!,
      });
    }
  }
}

/** A stack operand written the way the source writes it, `[rsp-8]` or `[sp+8]`. */
function stackOperand(stackReg: string, disp: number): string {
  return disp >= 0 ? "[" + stackReg + "+" + String(disp) + "]" : "[" + stackReg + "-" + String(-disp) + "]";
}

type AccessProblem = {
  code: string;
  message: string;
  unwaivable?: boolean;
};

function findCoveringCallerSlot(
  window: CallerStackWindow,
  entryLo: number,
  entryHi: number,
): CallerStackSlot | null {
  for (let i = 0; i < window.slots.length; i++) {
    const slot = window.slots[i] as CallerStackSlot;
    if (entryLo >= slot.offset && entryHi <= slot.offset + slot.size) {
      return slot;
    }
  }
  return null;
}

/**
 * Whether an access at `[rsp + disp]` (or `[sp + disp]`) stays in memory the routine owns.
 * It has to lie inside the live frame below the current stack pointer, or in the red zone
 * below it, or (when an opt-in foreign ABI context declares a caller stack window) inside
 * an explicitly typed caller slot above the unwaivably forbidden return-address prefix.
 */
function frameAccessProblem(
  frame: FrameState,
  profile: LeafProfile,
  disp: number,
  width: number,
  kind: "read" | "write" | "readwrite",
  insn: DecodedInsn,
  arch: ArchDescriptor,
  abiCtx: ForeignAbiVerifyContext | null = null,
  callerStackOverride: CallerStackWindow | null = null,
): AccessProblem | null {
  if (frame.dynamicAlign !== undefined) {
    const dyn = frame.dynamicAlign;
    let effectiveAligned = dyn.alignedLocalOffset;
    let effectiveDisp = disp;
    if (insn.writeback === "pre" && insn.stackDelta !== 0) {
      effectiveAligned = dyn.alignedLocalOffset - insn.stackDelta;
      const worstDepth = dyn.preAlignRspOffset + dyn.slackBytes + effectiveAligned;
      if (effectiveAligned < 0 || worstDepth > profile.maxFrameBytes) {
        return {
          code: "illegal-memory-access",
          message:
            "stack access at " +
            stackOperand(profile.stackReg, disp) +
            " leaves the " +
            String(profile.maxFrameBytes) +
            "-byte frame bound",
        };
      }
      effectiveDisp = disp - insn.stackDelta;
    }
    const range = stackAccessRange(effectiveAligned, effectiveDisp, width);
    const inFrame = isInLiveStackFrame(range.lo, range.hi, effectiveAligned);
    const inRedZone = isInStackRedZone(range.lo, range.hi, effectiveAligned, profile.redZoneBytes);
    if (!inFrame && !inRedZone) {
      if (range.lo <= 0) {
        return {
          code: "illegal-memory-access",
          message:
            "stack access at " +
            stackOperand(profile.stackReg, disp) +
            " reaches at or above the dynamically aligned stack base (" +
            String(effectiveAligned) +
            " local byte(s) allocated)",
        };
      }
      if (range.hi > effectiveAligned + profile.redZoneBytes) {
        return {
          code: "illegal-memory-access",
          message: "stack access reaches below the " + String(profile.redZoneBytes) + "-byte red zone",
        };
      }
      return {
        code: "illegal-memory-access",
        message:
          "stack access at " +
          stackOperand(profile.stackReg, disp) +
          " leaves the " +
          String(effectiveAligned) +
          "-byte aligned local frame this routine allocated",
      };
    }
    const overlappingSaved = findOverlappingSavedRegSlot(dyn.slots, range.lo, range.hi);
    if (overlappingSaved !== null && overlappingSaved.slot.kind === "savedReg") {
      return {
        code: "illegal-memory-access",
        message:
          "stack access overlaps " +
          archRegName64(arch, overlappingSaved.slot.origReg) +
          ", which this routine saved at [" +
          profile.stackReg +
          " + " +
          String(effectiveAligned - overlappingSaved.depthHi) +
          "] and has not popped",
      };
    }
    return null;
  }
  let effectiveFrame = frame;
  let effectiveDisp = disp;
  if (insn.writeback === "pre" && insn.stackDelta !== 0) {
    const nextOffset = frame.rspOffset - insn.stackDelta;
    if (nextOffset < 0 || nextOffset > profile.maxFrameBytes) {
      return {
        code: "illegal-memory-access",
        message:
          "stack access at " +
          stackOperand(profile.stackReg, disp) +
          " leaves the " +
          String(profile.maxFrameBytes) +
          "-byte frame bound",
      };
    }
    effectiveFrame = {
      rspOffset: nextOffset,
      frameAlloc: joinFrameAllocHighWater(frame.frameAlloc, nextOffset),
      pushes: frame.pushes,
      pushedDepths: frame.pushedDepths,
      slots: frame.slots,
      callerSlots: frame.callerSlots,
    };
    effectiveDisp = disp - insn.stackDelta;
  }
  const range = frameAccessRange(effectiveFrame, effectiveDisp, width);
  const inFrame = isInLiveStackFrame(range.lo, range.hi, effectiveFrame.rspOffset);
  const inRedZone = isInStackRedZone(range.lo, range.hi, effectiveFrame.rspOffset, profile.redZoneBytes);
  if (!inFrame && !inRedZone) {
    if (range.lo <= 0) {
      const callerStack = callerStackOverride ?? (abiCtx !== null ? abiCtx.callerStack : null);
      if (callerStack !== null) {
        const entryLo = effectiveDisp - effectiveFrame.rspOffset;
        const entryHi = entryLo + width;
        if (entryLo < callerStack.forbiddenPrefixBytes) {
          if (callerStack.forbiddenPrefixBytes > 0) {
            return {
              code: "return-address-overlap",
              unwaivable: true,
              message:
                "stack access at " +
                stackOperand(profile.stackReg, disp) +
                " overlaps the forbidden [entry_sp + 0 .. " +
                String(callerStack.forbiddenPrefixBytes - 1) +
                "] return-address slot",
            };
          }
          return {
            code: "caller-stack-oob",
            message:
              "stack access at " +
              stackOperand(profile.stackReg, disp) +
              " straddles the local frame and caller stack boundary",
          };
        }
        const windowEnd = callerStack.forbiddenPrefixBytes + callerStack.windowBytes;
        if (entryHi > windowEnd) {
          return {
            code: "caller-stack-oob",
            message:
              "stack access at " +
              stackOperand(profile.stackReg, disp) +
              " (entry_sp + " +
              String(entryLo) +
              ".." +
              String(entryHi - 1) +
              ") exceeds the " +
              String(callerStack.windowBytes) +
              "-byte caller stack window",
          };
        }
        const slot = findCoveringCallerSlot(callerStack, entryLo, entryHi);
        if (slot === null) {
          return {
            code: "caller-stack-oob",
            message:
              "stack access at " +
              stackOperand(profile.stackReg, disp) +
              " does not fit within any declared caller stack slot",
          };
        }
        if (kind !== "read" && slot.access === "ro_init") {
          return {
            code: "illegal-memory-access",
            message:
              "stack write at " +
              stackOperand(profile.stackReg, disp) +
              " targets read-only caller argument slot [entry_sp + " +
              String(slot.offset) +
              "]",
          };
        }
        if (kind !== "write" && slot.access === "rw_uninit") {
          const runtimeSlot = effectiveFrame.callerSlots?.get(slot.offset);
          if (runtimeSlot === undefined || !runtimeSlot.initialized) {
            return {
              code: "uninitialized-caller-slot",
              message:
                "stack read at " +
                stackOperand(profile.stackReg, disp) +
                " reads uninitialized caller spill/result slot [entry_sp + " +
                String(slot.offset) +
                "] before writing",
            };
          }
        }
        return null;
      }
      return {
        code: "illegal-memory-access",
        message:
          "stack access at " +
          stackOperand(profile.stackReg, disp) +
          " reaches the return address at " +
          stackOperand(profile.stackReg, effectiveFrame.rspOffset) +
          " or the caller's frame above it",
      };
    }
    if (range.hi > effectiveFrame.rspOffset + profile.redZoneBytes) {
      return {
        code: "illegal-memory-access",
        message: "stack access reaches below the " + String(profile.redZoneBytes) + "-byte red zone",
      };
    }
    return {
      code: "illegal-memory-access",
      message:
        "stack access at " +
        stackOperand(profile.stackReg, disp) +
        " leaves the " +
        String(effectiveFrame.rspOffset) +
        "-byte frame this routine allocated",
    };
  }
  // The access meets every saved-register byte interval it overlaps, including partial
  // overlaps on any sub-byte or unaligned access.
  const overlappingSaved = findOverlappingSavedRegSlot(effectiveFrame.slots, range.lo, range.hi);
  if (overlappingSaved !== null && overlappingSaved.slot.kind === "savedReg") {
    return {
      code: "illegal-memory-access",
      message:
        "stack access overlaps " +
        archRegName64(arch, overlappingSaved.slot.origReg) +
        ", which this routine saved at [" +
        profile.stackReg +
        " + " +
        String(effectiveFrame.rspOffset - overlappingSaved.depthHi) +
        "] and has not popped",
    };
  }
  return null;
}

/**
 * Checks an access of `width` bytes to `LOCAL_STACK_REGION` at signed entry-relative offset
 * range `[offLo, offHi]` (`addr = entry_sp + off`). Requires every accessed byte to lie
 * strictly inside the live allocated frame `[1, frame.rspOffset]` (never touching the return
 * address at depth `<= 0`, caller stack, or below `rspOffset`) and strictly disjoint from
 * every live `savedReg` slot.
 */
function localStackAccessProblem(
  frame: FrameState,
  offLo: number,
  offHi: number,
  width: number,
  profile: LeafProfile,
  arch: ArchDescriptor,
  abiCtx: ForeignAbiVerifyContext | null = null,
): AccessProblem | null {
  if (!Number.isSafeInteger(offLo) || !Number.isSafeInteger(offHi) || offLo > offHi) {
    return {
      code: "illegal-memory-access",
      message: "this stack access has no offset the analysis can reach, so it cannot be placed inside the stack frame",
    };
  }
  const range = localStackDepthRange(offLo, offHi, width);
  if (!Number.isSafeInteger(range.lo) || !Number.isSafeInteger(range.hi)) {
    return {
      code: "illegal-memory-access",
      message: "stack access offset overflows the tracked range",
    };
  }
  if (range.lo <= 0) {
    const callerStack = abiCtx !== null ? abiCtx.callerStack : null;
    if (callerStack !== null && callerStack.forbiddenPrefixBytes > 0) {
      return {
        code: "return-address-overlap",
        unwaivable: true,
        message:
          "stack access overlaps the forbidden [entry_sp + 0 .. " +
          String(callerStack.forbiddenPrefixBytes - 1) +
          "] return-address slot",
      };
    }
    return {
      code: "illegal-memory-access",
      message: "stack access reaches the return address or the caller's frame above it",
    };
  }
  if (!isInLiveStackFrame(range.lo, range.hi, frame.rspOffset)) {
    return {
      code: "illegal-memory-access",
      message:
        "stack access leaves the " +
        String(frame.rspOffset) +
        "-byte frame this routine allocated",
    };
  }
  const overlappingSaved = findOverlappingSavedRegSlot(frame.slots, range.lo, range.hi);
  if (overlappingSaved !== null && overlappingSaved.slot.kind === "savedReg") {
    return {
      code: "illegal-memory-access",
      message:
        "stack access overlaps " +
        archRegName64(arch, overlappingSaved.slot.origReg) +
        ", which this routine saved at [" +
        profile.stackReg +
        " + " +
        String(frame.rspOffset - overlappingSaved.depthHi) +
        "] and has not popped",
    };
  }
  return null;
}

/**
 * Checks an indexed direct stack operand `[rsp + idx * scale + disp]` / `[sp, idx, lsl #k]`
 * against the live local frame `[1, frame.rspOffset]` minus live `savedReg` slots.
 */
function indexedStackAccessProblem(
  access: { index: string; scale: number; disp: number; width: number; indexSigned32?: boolean },
  state: FlowState,
  profile: LeafProfile,
  arch: ArchDescriptor,
  abiCtx: ForeignAbiVerifyContext | null = null,
): AccessProblem | null {
  if (state.frame.dynamicAlign !== undefined) {
    return {
      code: "illegal-memory-access",
      message: "indexed stack addressing is not allowed while dynamic stack alignment is active",
    };
  }
  const zeroIndex = arch.id === "linux-aarch64" && (access.index === "xzr" || access.index === "wzr");
  let indexValue: RegVal;
  if (zeroIndex) {
    indexValue = intVal(0, 0, null, null);
  } else {
    const idxReg = archGprIndex(arch, access.index);
    indexValue = idxReg >= 0 ? (state.regs[idxReg] as RegVal) : topVal();
  }
  if (!isInt(indexValue)) {
    return {
      code: "illegal-memory-access",
      message: "indexed stack access through " + access.index + ", which has no bounded value",
    };
  }
  if (access.indexSigned32 === true && indexValue.hi > 0x7fffffff) {
    return {
      code: "illegal-memory-access",
      message: "signed 32-bit indexed stack access through " + access.index + " may sign-extend negative",
    };
  }
  if (
    access.scale !== 1 &&
    access.scale !== 2 &&
    access.scale !== 4 &&
    access.scale !== 8 &&
    access.scale !== 16
  ) {
    return { code: "illegal-memory-access", message: "unsupported index scale" };
  }
  if (indexValue.hi * access.scale > MAX_TRACKED) {
    return { code: "illegal-memory-access", message: "the index times its scale is too large to bound" };
  }
  const offLo = -state.frame.rspOffset + indexValue.lo * access.scale + access.disp;
  const offHi = -state.frame.rspOffset + indexValue.hi * access.scale + access.disp;
  return localStackAccessProblem(state.frame, offLo, offHi, access.width, profile, arch, abiCtx);
}

/** Validates that every memory access carries valid `requiredAlign` metadata (fail-closed). */
export function checkRequiredAlignMeta(insn: DecodedInsn): string | null {
  for (const access of insn.memAccess) {
    if (!isValidRequiredAlign(access.requiredAlign)) {
      return `decoded memory access at offset ${String(insn.offset)} is missing valid requiredAlign metadata`;
    }
  }
  return null;
}

type NormalizedMemBaseIndex = {
  baseName: string;
  indexName: string | null;
  baseValue: RegVal;
};

/**
 * Normalizes `[base + index]` when `scale === 1` and the syntactic index holds a proven
 * whole-register pointer while the syntactic base holds an integer offset (e.g. `[rcx + rdi]`).
 * Shared by both `checkAccess` and `checkAccessAlignment`.
 */
function normalizeMemBaseIndex(
  access: MemAccess,
  state: FlowState,
  arch: ArchDescriptor,
): NormalizedMemBaseIndex {
  const rawBase = access.base as string;
  let baseName = rawBase;
  let indexName = access.index;
  const rawBaseIdx = archGprIndex(arch, rawBase);
  let baseValue: RegVal = rawBaseIdx >= 0 ? (state.regs[rawBaseIdx] as RegVal) : ({ tag: "top" } as RegVal);
  // The swap below reads the index's *whole* register value, so it is only meaningful when the
  // operand names that whole register. A W-register index (AArch64 `[xN, wM, uxtw]`, or any other
  // narrowing/extending form) carries only the low 32 bits: swapping there would prove an access
  // against the full X pointer the hardware never formed.
  const indexIsWholeRegister =
    access.index !== null && archNormalizeReg(arch, access.index) === access.index;
  if (
    !isPtr(baseValue) &&
    access.scale === 1 &&
    !access.indexSigned32 &&
    access.index !== null &&
    indexIsWholeRegister
  ) {
    const rawIdxIdx = archGprIndex(arch, access.index);
    const rawIdxVal: RegVal = rawIdxIdx >= 0 ? (state.regs[rawIdxIdx] as RegVal) : ({ tag: "top" } as RegVal);
    if (isPtr(rawIdxVal) && isInt(baseValue)) {
      baseName = access.index;
      indexName = rawBase;
      baseValue = rawIdxVal;
    }
  }
  return { baseName, indexName, baseValue };
}

/**
 * Checks architectural alignment requirements (`requiredAlign > 1`) across stack, RIP-relative
 * `rodata`, and pointer memory accesses. Never waived by `mem-bounds` exceptions.
 */
export function checkAccessAlignment(
  insn: DecodedInsn,
  state: FlowState,
  profile: LeafProfile,
  rodata: { base: number; end: number; bytes: number; align: number } | null,
  arch: ArchDescriptor,
  jumpTableCtx: JumpTableContext | null,
): string | null {
  for (const access of insn.memAccess) {
    // Atomic memory operations (AArch64 `opClass === "atomic"` / x86-64 `lockPrefix`) require
    // natural operand-width alignment (2/4/8/16 B) to prevent architectural alignment faults and
    // cross-cacheline atomic tearing.
    const baseReq = access.requiredAlign ?? 1;
    const needsNaturalAlign = insn.lockPrefix === true || insn.opClass === "atomic";
    const req = needsNaturalAlign && access.width > baseReq ? access.width : baseReq;
    if (req <= 1) {
      continue;
    }
    if (access.ripRelative) {
      if (rodata !== null) {
        const target = insn.opClass === "ldr_lit" ? access.disp : insn.offset + insn.length + access.disp;
        const eff = gcdAlign(clampAlign(rodata.align), target - rodata.base);
        if (eff < req) {
          return (
            `RIP-relative access at offset ${String(target - rodata.base)} into rodata (align ${String(rodata.align)}) ` +
            `proves ${String(eff)}-byte alignment, below required ${String(req)} bytes`
          );
        }
        continue;
      }
      if (jumpTableCtx !== null) {
        const targetVa =
          jumpTableCtx.codeVa + (insn.opClass === "ldr_lit" ? access.disp : insn.offset + insn.length + access.disp);
        let eff = gcdAlign(MAX_ALIGN, targetVa);
        if (jumpTableCtx.isPageFixedVa === false) {
          eff = 1;
          for (let r = 0; r < jumpTableCtx.roRegions.length; r++) {
            const reg = jumpTableCtx.roRegions[r]!;
            if (targetVa >= reg.va && targetVa + access.width <= reg.va + reg.bytes.length) {
              eff = gcdAlign(clampAlign(reg.align ?? 1), targetVa - reg.va);
              break;
            }
          }
        }
        if (eff < req) {
          return (
            `RIP-relative access at virtual address 0x${targetVa.toString(16)} ` +
            `proves ${String(eff)}-byte alignment, below required ${String(req)} bytes`
          );
        }
        continue;
      }
      return `aligned ${String(req)}-byte RIP-relative access requires a pinned constant segment`;
    }
    if (access.base === null) {
      return `aligned ${String(req)}-byte absolute access has no proven alignment`;
    }
    if (access.base === profile.stackReg) {
      const residue = state.frame.entryStackResidue ?? defaultEntryStackResidue(arch.callReturnPushBytes);
      let eff =
        state.frame.dynamicAlign !== undefined
          ? alignedStackAccessAlign(state.frame.dynamicAlign.align, state.frame.dynamicAlign.alignedLocalOffset, access.disp)
          : stackAccessAlign(residue, state.frame.rspOffset, access.disp);
      if (access.index !== null) {
        const zeroIndex = arch.id === "linux-aarch64" && (access.index === "xzr" || access.index === "wzr");
        let idxAlign = 1;
        if (zeroIndex) {
          idxAlign = MAX_ALIGN;
        } else {
          const idxReg = archGprIndex(arch, access.index);
          const idxVal = idxReg >= 0 ? (state.regs[idxReg] as RegVal) : ({ tag: "top" } as RegVal);
          idxAlign = isInt(idxVal) ? idxVal.align : 1;
        }
        eff = gcdAlign(eff, idxAlign * access.scale);
      }
      if (eff < req) {
        if (state.frame.dynamicAlign !== undefined) {
          return (
            `stack access ${stackOperand(profile.stackReg, access.disp)} under dynamic ${String(state.frame.dynamicAlign.align)}-byte alignment ` +
            `and alignedLocalOffset ${String(state.frame.dynamicAlign.alignedLocalOffset)} proves ${String(eff)}-byte alignment, ` +
            `below required ${String(req)} bytes`
          );
        }
        return (
          `stack access ${stackOperand(profile.stackReg, access.disp)} under entry residue ${residue} ` +
          `and rspOffset ${String(state.frame.rspOffset)} proves ${String(eff)}-byte alignment, ` +
          `below required ${String(req)} bytes`
        );
      }
      continue;
    }
    const norm = normalizeMemBaseIndex(access, state, arch);
    const effBaseName = norm.baseName;
    const effIndexName = norm.indexName;
    const baseValue = norm.baseValue;
    if (!isPtr(baseValue) || baseValue.nullable) {
      return `aligned ${String(req)}-byte access through ${effBaseName} has no proven pointer alignment`;
    }
    if (ptrIsLocalStackOnly(baseValue)) {
      const residue = state.frame.entryStackResidue ?? defaultEntryStackResidue(arch.callReturnPushBytes);
      let eff =
        baseValue.offLo === baseValue.offHi
          ? stackAccessAlign(residue, 0, baseValue.offLo + access.disp)
          : gcdAlign(ptrAbsAlign(baseValue), access.disp);
      if (access.index !== null) {
        const zeroIndex = arch.id === "linux-aarch64" && (access.index === "xzr" || access.index === "wzr");
        let idxAlign = 1;
        if (zeroIndex) {
          idxAlign = MAX_ALIGN;
        } else {
          const idxReg = archGprIndex(arch, access.index);
          const idxVal = idxReg >= 0 ? (state.regs[idxReg] as RegVal) : ({ tag: "top" } as RegVal);
          idxAlign = isInt(idxVal) ? idxVal.align : 1;
        }
        eff = gcdAlign(eff, idxAlign * access.scale);
      }
      if (eff < req) {
        return (
          `local stack pointer access through ${access.base} proves ${String(eff)}-byte alignment, ` +
          `below required ${String(req)} bytes`
        );
      }
      continue;
    }
    const candidateBases = ptrBases(baseValue);
    let baseAlignMin = MAX_ALIGN;
    for (let bi = 0; bi < candidateBases.length; bi++) {
      const candidateBase = candidateBases[bi] as string;
      const declared = findRegionState(state, candidateBase);
      const rAlign = declared !== null ? clampAlign(declared.baseAlign) : 1;
      if (rAlign < baseAlignMin) {
        baseAlignMin = rAlign;
      }
    }
    let indexAlign = 0;
    if (effIndexName !== null) {
      const zeroIndex = arch.id === "linux-aarch64" && (effIndexName === "xzr" || effIndexName === "wzr");
      if (zeroIndex) {
        indexAlign = MAX_ALIGN;
      } else {
        const idxReg = archGprIndex(arch, effIndexName);
        const idxVal = idxReg >= 0 ? (state.regs[idxReg] as RegVal) : ({ tag: "top" } as RegVal);
        indexAlign = isInt(idxVal) ? idxVal.align : 1;
      }
    }
    const eff = effectiveMemAlign(
      baseAlignMin,
      ptrOffAlign(baseValue),
      baseValue.align ?? MAX_ALIGN,
      ptrAbsAlign(baseValue),
      indexAlign,
      access.scale,
      access.disp,
    );
    if (eff < req) {
      return (
        `memory access through ${effBaseName} proves ${String(eff)}-byte alignment ` +
        `(baseAlign=${String(baseAlignMin)}, offAlign=${String(ptrOffAlign(baseValue))}, absAlign=${String(ptrAbsAlign(baseValue))}), ` +
        `below required ${String(req)} bytes`
      );
    }
  }
  return null;
}

export function checkAccessWithCode(
  insn: DecodedInsn,
  state: FlowState,
  profile: LeafProfile,
  rodata: { base: number; end: number; bytes: number; align: number } | null,
  arch: ArchDescriptor,
  jumpTableCtx: JumpTableContext | null,
  abiCtx: ForeignAbiVerifyContext | null,
  callerStackOverride: CallerStackWindow | null = null,
): AccessProblem | null {
  for (const access of insn.memAccess) {
    if (!access.ripRelative && access.base === profile.stackReg) {
      const fp =
        access.index !== null
          ? indexedStackAccessProblem(
              {
                index: access.index,
                scale: access.scale,
                disp: access.disp,
                width: access.width,
                indexSigned32: access.indexSigned32,
              },
              state,
              profile,
              arch,
              abiCtx,
            )
          : frameAccessProblem(
              state.frame,
              profile,
              access.disp,
              access.width,
              access.kind,
              insn,
              arch,
              abiCtx,
              callerStackOverride,
            );
      if (fp !== null) return fp;
    }
  }
  const msg = checkAccess(insn, state, profile, rodata, arch, jumpTableCtx, abiCtx, callerStackOverride);
  return msg === null ? null : { code: "illegal-memory-access", message: msg };
}

function checkAccess(
  insn: DecodedInsn,
  state: FlowState,
  profile: LeafProfile,
  rodata: { base: number; end: number; bytes: number; align: number } | null,
  arch: ArchDescriptor,
  jumpTableCtx: JumpTableContext | null,
  abiCtx: ForeignAbiVerifyContext | null = null,
  callerStackOverride: CallerStackWindow | null = null,
): string | null {
  for (const access of insn.memAccess) {
    if (access.ripRelative) {
      // A RIP-relative operand addresses `(insn.offset + insn.length) + disp` and may only
      // read inside the routine's pinned constant segment or verified read-only regions.
      if (access.kind !== "read") {
        return "the pinned constant segment is read-only";
      }
      if (rodata !== null) {
        const target = insn.opClass === "ldr_lit" ? access.disp : insn.offset + insn.length + access.disp;
        if (target < rodata.base) {
          return "this RIP-relative read addresses bytes before the pinned constant segment";
        }
        if (target + access.width > rodata.end) {
          return (
            "this RIP-relative read reaches " +
            String(target + access.width - rodata.base) +
            " bytes into a " +
            String(rodata.bytes) +
            "-byte constant segment"
          );
        }
        continue;
      }
      if (jumpTableCtx !== null) {
        const targetVa =
          jumpTableCtx.codeVa + (insn.opClass === "ldr_lit" ? access.disp : insn.offset + insn.length + access.disp);
        let covered = false;
        for (let r = 0; r < jumpTableCtx.roRegions.length; r++) {
          const reg = jumpTableCtx.roRegions[r]!;
          if (targetVa >= reg.va && targetVa + access.width <= reg.va + reg.bytes.length) {
            covered = true;
            break;
          }
        }
        if (!covered) {
          return `this RIP-relative read at 0x${targetVa.toString(16)} lies outside every verified read-only segment`;
        }
        continue;
      }
      return "RIP-relative addressing needs a pinned read-only constant segment, and this routine declares none";
    }
    if (access.base === null) {
      return "absolute addressing is not part of the leaf contract";
    }

    if (access.base === profile.stackReg) {
      const frameProblem =
        access.index !== null
          ? indexedStackAccessProblem(
              {
                index: access.index,
                scale: access.scale,
                disp: access.disp,
                width: access.width,
                indexSigned32: access.indexSigned32,
              },
              state,
              profile,
              arch,
              abiCtx,
            )
          : frameAccessProblem(
              state.frame,
              profile,
              access.disp,
              access.width,
              access.kind,
              insn,
              arch,
              abiCtx,
              callerStackOverride,
            );
      if (frameProblem !== null) {
        return frameProblem.message;
      }
      continue;
    }

    const norm = normalizeMemBaseIndex(access, state, arch);
    const effBaseName = norm.baseName;
    const effIndexName = norm.indexName;
    const baseValue = norm.baseValue;
    if (!isPtr(baseValue)) {
      return "memory access through " + effBaseName + ", which is not a proven pointer to a declared region";
    }
    if (baseValue.nullable) {
      return "memory access through " + effBaseName + ", which may be the null pointer";
    }
    // Check the access against every candidate base this pointer may originate from.
    // A pointer returned from a multi-parameter region must stay within every candidate's
    // own permission, length drivers, and bounds, even if a later guard widens one of them.
    const candidateBases = ptrBases(baseValue);
    for (let bi = 0; bi < candidateBases.length; bi++) {
      const candidateBase = candidateBases[bi] as string;
      if (candidateBase === LOCAL_STACK_REGION) {
        const walked = walkBounds(state, baseValue, false, 1, 0);
        let offLo = walked.offLo + access.disp;
        let offHi = walked.offHi + access.disp;
        if (effIndexName !== null) {
          const zeroIndex = arch.id === "linux-aarch64" && (effIndexName === "xzr" || effIndexName === "wzr");
          let indexValue: RegVal;
          if (zeroIndex) {
            indexValue = intVal(0, 0, null, null);
          } else {
            const idxReg = archGprIndex(arch, effIndexName);
            indexValue = idxReg >= 0 ? (state.regs[idxReg] as RegVal) : topVal();
          }
          if (!isInt(indexValue)) {
            return "indexed access through " + effIndexName + ", which has no bounded value";
          }
          if (access.indexSigned32 === true && indexValue.hi > 0x7fffffff) {
            return "signed 32-bit indexed access through " + effIndexName + " may sign-extend negative";
          }
          if (
            access.scale !== 1 &&
            access.scale !== 2 &&
            access.scale !== 4 &&
            access.scale !== 8 &&
            access.scale !== 16
          ) {
            return "unsupported index scale";
          }
          if (indexValue.hi * access.scale > MAX_TRACKED) {
            return "the index times its scale is too large to bound";
          }
          offLo = walked.offLo + indexValue.lo * access.scale + access.disp;
          offHi = walked.offHi + indexValue.hi * access.scale + access.disp;
        }
        const localProb = localStackAccessProblem(state.frame, offLo, offHi, access.width, profile, arch, abiCtx);
        if (localProb !== null) {
          return localProb.message;
        }
        continue;
      }
      const region = regionLength(state, candidateBase, arch);
      if (region === null) {
        return (
          "memory access through " +
          access.base +
          ', which points into region "' +
          candidateBase +
          '", and no declared span bounds that region'
        );
      }
      if (access.kind !== "read" && !regionWritable(state, candidateBase)) {
        return "region " + candidateBase + " is read-only";
      }
      const declared = findRegionState(state, candidateBase);
      if (declared !== null && region.related) {
        // Every span expression that measures this region beyond the length variable's own
        // must equal the length variable here, or the offset would be checked against a
        // length the pointer was never declared over.
        for (let d = 1; d < declared.drivers.length; d++) {
          const driver = declared.drivers[d] as string;
          if (driver === state.lengthRegion) {
            continue;
          }
          const index = archGprIndex(arch, driver);
          const other = index < 0 ? null : (state.regs[index] as RegVal);
          if (other === null || !isLength(other)) {
            return (
              "region " +
              candidateBase +
              " is measured by " +
              driver +
              ", which is not proven equal to the length variable at this access"
            );
          }
        }
      } else if (declared !== null && declared.drivers.length > 0) {
        // A region the access does not tie to the length variable has no span that this
        // access measures, so any driver left on it refuses the access.
        const driver = declared.drivers[0] as string;
        return (
          "region " +
          candidateBase +
          " is measured by " +
          driver +
          ", which is not proven equal to the length variable at this access"
        );
      }

      const walked = walkBounds(state, baseValue, region.related, region.scale, region.bias);
      let offLo = walked.offLo + access.disp;
      let offHi = walked.offHi + access.disp;
      let offMaxMinusLen =
        walked.maxOffMinusLen === null ? null : walked.maxOffMinusLen + access.disp;
      if (effIndexName !== null) {
        const zeroIndex = arch.id === "linux-aarch64" && (effIndexName === "xzr" || effIndexName === "wzr");
        let indexValue: RegVal;
        if (zeroIndex) {
          indexValue = { tag: "int", lo: 0, hi: 0, minMinusLen: null, maxMinusLen: null, align: 1 };
        } else {
          const idxReg = archGprIndex(arch, effIndexName);
          indexValue = idxReg >= 0 ? (state.regs[idxReg] as RegVal) : ({ tag: "top" } as RegVal);
        }
        if (!isInt(indexValue)) {
          return "indexed access through " + effIndexName + ", which has no bounded value";
        }
        if (access.indexSigned32 === true && indexValue.hi > 0x7fffffff) {
          return "signed 32-bit indexed access through " + effIndexName + " may sign-extend negative";
        }
        if (
          access.scale !== 1 &&
          access.scale !== 2 &&
          access.scale !== 4 &&
          access.scale !== 8 &&
          access.scale !== 16
        ) {
          return "unsupported index scale";
        }
        if (indexValue.hi * access.scale > MAX_TRACKED) {
          return "the index times its scale is too large to bound";
        }
        offLo = walked.offLo + indexValue.lo * access.scale + access.disp;
        offHi = walked.offHi + indexValue.hi * access.scale + access.disp;
        const simpleIndex =
          region.related &&
          walked.offLo === 0 &&
          walked.offHi === 0 &&
          access.scale === region.scale &&
          indexValue.maxMinusLen !== null;
        const scaledIndex =
          !simpleIndex &&
          region.related &&
          walked.offLo === 0 &&
          walked.offHi === 0 &&
          indexValue.scaledMaxMinusLen !== undefined &&
          indexValue.scaledMaxMinusLen.scale * access.scale === region.scale;
        if (simpleIndex) {
          const prod = (indexValue.maxMinusLen as number) * access.scale;
          const rel = prod + access.disp - region.bias;
          offMaxMinusLen = Number.isSafeInteger(prod) && Number.isSafeInteger(rel) ? rel : null;
        } else if (scaledIndex) {
          const prod = indexValue.scaledMaxMinusLen!.max * access.scale;
          const rel = prod + access.disp - region.bias;
          offMaxMinusLen = Number.isSafeInteger(prod) && Number.isSafeInteger(rel) ? rel : null;
        } else {
          offMaxMinusLen = null;
          // Walk-backed indexed access: if `base.off + v(wReg) == L + sum` and `v(index) + gap <= v(wReg)`,
          // then `base.off + v(index) + disp <= L + sum - gap + disp`.
          if (region.related && region.scale === 1 && access.scale === 1 && effIndexName !== null && baseValue.base === candidateBase) {
            const idxReg = archGprIndex(arch, effIndexName);
            if (idxReg >= 0) {
              for (let wi = 0; wi < baseValue.walks.length; wi++) {
                const walk = baseValue.walks[wi]!;
                if (walk.reg2 < 0 && walk.coeff === 1 && walk.lenScale === 1) {
                  const gap = findRegBound(state, idxReg, walk.reg);
                  if (gap !== null && gap >= 0) {
                    const rel = walk.sum - gap + access.disp - region.bias;
                    if (Number.isSafeInteger(rel) && (offMaxMinusLen === null || rel < offMaxMinusLen)) {
                      offMaxMinusLen = rel;
                    }
                  }
                }
              }
            }
          }
        }
      }

      if (offMaxMinusLen !== null && offMaxMinusLen <= 0 && region.related && region.scale === 1) {
        // `offMaxMinusLen` already accounts for `region.bias` (`actual_offset - region_length`),
        // and `region.lenHi` already bounds `region_length`, so `actual_offset <= region.lenHi + offMaxMinusLen`.
        const relHi = region.lenHi + offMaxMinusLen;
        if (Number.isSafeInteger(relHi) && relHi < offHi) {
          offHi = relHi;
        }
      }

      if (offLo > offHi) {
        return "this access has no offset the analysis can reach, so it cannot be placed inside the region";
      }
      if (offLo < 0) {
        return "this access starts before the region";
      }
      if (offHi + access.width > region.lenHi) {
        return (
          "this access can reach " +
          String(offHi + access.width) +
          " bytes into a region bounded at " +
          String(region.lenHi)
        );
      }
      const guardedByLength = offHi + access.width <= region.lenLo;
      const guardedByRelative =
        offMaxMinusLen !== null && offMaxMinusLen + access.width <= 0;
      if (!guardedByLength && !guardedByRelative) {
        // The access is inside the region's declared max span (checked above) but
        // neither the region's proven length (`region.lenLo`) nor a relation to the
        // length variable rules it inside. Name the offending byte offset and the
        // span the length is declared over, so an agent fixing the routine knows
        // which guard is missing.
        const reach = offHi + access.width;
        return (
          "this access reaches byte " +
          String(reach) +
          " (offset " +
          String(offHi) +
          "+" +
          String(access.width) +
          ") of region \"" +
          candidateBase +
          "\", which its declared length span (" +
          String(region.lenLo) +
          ".." +
          String(region.lenHi) +
          " bytes) is not proven to cover"
        );
      }
    }
  }
  return null;
}

/** The abstract state before every instruction, with the graph it was solved over. */
export type StructureFlow = {
  ok: true;
  cfg: Cfg;
  /** One state per instruction, in instruction order. */
  states: FlowState[];
  callTargets: Map<number, CallTarget>;
  /** Tail calls resolved to a callee, by the `jmp` offset that issues them. */
  tailCallTargets: Map<number, CallTarget>;
  /** The `jmp` offsets that leave the range, or null when there are none. */
  tailCallOffsets: ReadonlySet<number> | null;
  /** The natural loops the certificate covered. */
  loops: number;
  maxRecursionDepth: number;
  recursiveStackBytes: number;
  recursiveTargetIds: ReadonlySet<string>;
  recursionEdgeWitnesses: readonly ProvedRecursionEdgeWitness[];
  jumpTables: CertifiedJumpTable[];
  certifiedLeaOffsets: ReadonlySet<number>;
  certifiedLoadOffsets: ReadonlySet<number>;
  /** Effective caller-stack window (from `abiCtx` or contract stack-passed parameters). */
  callerStack?: CallerStackWindow | null;
};

/**
 * The proof a routine has to pass before any instruction is checked: the call graph and
 * its targets, the entry state, the control-flow graph, the abstract interpretation over
 * it, and the loop certificates. `verifyStructure` continues from here with the per
 * instruction checks; a reader that only wants the states (`zero lsp` hover) stops here
 * instead, so both read the same solution.
 */
function initCallerSlotStates(window: CallerStackWindow): Map<number, CallerSlotRuntimeState> {
  const out = new Map<number, CallerSlotRuntimeState>();
  for (let i = 0; i < window.slots.length; i++) {
    const slot = window.slots[i] as CallerStackSlot;
    const initialized = slot.access === "ro_init" || slot.access === "rw_init";
    out.set(slot.offset, {
      initialized,
      value: initialized && slot.initialValue !== undefined ? slot.initialValue : topVal(),
    });
  }
  return out;
}

/**
 * Merges a foreign ABI's preserved register set with mandatory architectural return-address
 * invariants from the default profile so a foreign ABI descriptor can never drop link-register
 * (`x30`) preservation on AArch64.
 */
function mergeForeignPreservedRegs(
  profile: LeafProfile,
  abiCtx: ForeignAbiVerifyContext,
  arch: ArchDescriptor,
): readonly string[] {
  const out: string[] = [];
  const seen = new Set<string>();
  const add = (raw: string): void => {
    const canon = archNormalizeReg(arch, raw);
    if (!seen.has(canon)) {
      seen.add(canon);
      out.push(canon);
    }
  };
  for (let i = 0; i < abiCtx.preservedRegs.length; i++) {
    add(abiCtx.preservedRegs[i] as string);
  }
  if (arch.id === "linux-aarch64" || profile.calleeSaved.indexOf("x30") >= 0) {
    add("x30");
  }
  return out;
}

function buildForeignAbiEntryState(
  abiCtx: ForeignAbiVerifyContext,
  profile: LeafProfile,
  arch: ArchDescriptor,
): FlowState {
  const regs: RegVal[] = new Array<RegVal>(arch.gprCount);
  for (let i = 0; i < arch.gprCount; i++) {
    regs[i] = topVal();
  }
  for (let i = 0; i < profile.calleeSaved.length; i++) {
    const idx = archGprIndex(arch, profile.calleeSaved[i] as string);
    if (idx >= 0) {
      regs[idx] = { tag: "saved", origReg: idx };
    }
  }
  if (abiCtx.entryRegs !== undefined) {
    for (const [name, val] of abiCtx.entryRegs.entries()) {
      const idx = archGprIndex(arch, name);
      if (idx >= 0) {
        regs[idx] = val;
      }
    }
  }
  if (arch.id === "linux-aarch64") {
    const lrIdx = archGprIndex(arch, "x30");
    if (lrIdx >= 0) {
      regs[lrIdx] = { tag: "saved", origReg: lrIdx };
    }
  }
  const frame = emptyFrame(abiCtx.entryStackResidue);
  if (abiCtx.callerStack !== null) {
    frame.callerSlots = initCallerSlotStates(abiCtx.callerStack);
  }
  if (abiCtx.requireXmm15ZeroAtRet === true) {
    frame.xmm15Dirty = false;
  }
  const regions: RegionState[] =
    abiCtx.entryRegions !== undefined
      ? abiCtx.entryRegions.map((r) => ({ ...r, drivers: r.drivers.slice() }))
      : [];
  return {
    regs,
    lenLo: abiCtx.lenLo ?? 0,
    lenHi: abiCtx.lenHi ?? profile.maxInputBytes,
    lengthRegion: regions.length > 0 ? (regions[0] as RegionState).id : "input",
    regions,
    frame,
    flags: null,
    written: noWritten(arch.gprCount),
  };
}

/**
 * Returns true ONLY when every non-stack write of `insn` is proven by `checkAccess` to target a
 * declared, writable, non-null non-stack region strictly disjoint from the call stack (never
 * `"stack"`, never nullable, never unknown, never out-of-bounds). Fails closed on any store that
 * could possibly alias the stack frame.
 */
export function isProvablyNonStackDisjointWrite(
  insn: DecodedInsn,
  state: FlowState,
  profile: LeafProfile,
  rodata: { base: number; end: number; bytes: number; align: number } | null,
  arch: ArchDescriptor,
  jumpTableCtx: JumpTableContext | null,
  abiCtx: ForeignAbiVerifyContext | null,
  contract: RoutineContract | null,
): boolean {
  let hasNonStackWrite = false;
  for (let mi = 0; mi < insn.memAccess.length; mi++) {
    const access = insn.memAccess[mi]!;
    if (access.kind === "read") continue;
    if (access.ripRelative || access.base === null) return false;
    if (archNormalizeReg(arch, access.base) === arch.stackReg) continue;
    hasNonStackWrite = true;

    const rawBaseIdx = archGprIndex(arch, access.base);
    let baseValue: RegVal = rawBaseIdx >= 0 ? (state.regs[rawBaseIdx] as RegVal) : topVal();
    const indexIsWholeRegister =
      access.index !== null && archNormalizeReg(arch, access.index) === access.index;
    if (
      !isPtr(baseValue) &&
      access.scale === 1 &&
      !access.indexSigned32 &&
      access.index !== null &&
      indexIsWholeRegister
    ) {
      const rawIdxIdx = archGprIndex(arch, access.index);
      const rawIdxVal: RegVal = rawIdxIdx >= 0 ? (state.regs[rawIdxIdx] as RegVal) : topVal();
      if (isPtr(rawIdxVal) && isInt(baseValue)) {
        baseValue = rawIdxVal;
      }
    }
    if (!isPtr(baseValue) || baseValue.nullable) {
      return false;
    }
    const candidateBases = ptrBases(baseValue);
    if (candidateBases.length === 0) return false;
    for (let bi = 0; bi < candidateBases.length; bi++) {
      const candidateBase = candidateBases[bi] as string;
      const logicalBase = regionLogicalId(candidateBase);
      if (
        logicalBase !== "buf" &&
        logicalBase !== "scratch" &&
        logicalBase !== "arena" &&
        logicalBase !== "framebuf"
      ) {
        return false;
      }
      if (!regionWritable(state, candidateBase)) {
        return false;
      }
      // Also check contract parameter declarations: `contractEntryState` binds a multi-region
      // parameter (such as `regions: ["scratch", "stack"]`) to its first writable region ID, so
      // fail closed if any matching declared pointer parameter permits `"stack"`.
      if (contract !== null) {
        const hashIdx = candidateBase.indexOf("#");
        const regSuffix = hashIdx >= 0 ? candidateBase.slice(hashIdx + 1) : null;
        for (let pi = 0; pi < contract.abi.params.length; pi++) {
          const p = contract.abi.params[pi]!;
          if (p.kind !== "ptr" && p.kind !== "struct_ptr") continue;
          if ((p.regions as readonly string[]).indexOf("stack") < 0) continue;
          if (regSuffix !== null) {
            if (p.reg === regSuffix) return false;
          } else if ((p.regions as readonly string[]).indexOf(logicalBase) >= 0) {
            return false;
          }
        }
      }
    }
  }
  if (!hasNonStackWrite) return false;
  return checkAccess(insn, state, profile, rodata, arch, jumpTableCtx, abiCtx) === null;
}

export function structureStates(
  insns: readonly DecodedInsn[],
  byteLength: number,
  profile: LeafProfile,
  callCtx: CallContext | null = null,
  contract: RoutineContract | null = null,
  jumpTableCtx: JumpTableContext | null = null,
  stepInsn: StepInsnFn = applyInsn,
  abiCtx: ForeignAbiVerifyContext | null = null,
  allowedSyscalls: AllowedRangeSyscalls | null = null,
): StructureFlow | Violation {
  if (insns.length === 0) {
    return violation("undecodable", null, "no instructions", "the leaf contains no instructions");
  }
  if (byteLength > profile.maxLeafBytes) {
    const label = profile.id === "zerolang-leaf-v1" ? "the v1 maximum" : "profile " + profile.id + " maximum";
    return violation(
      "capacity-overflow",
      null,
      "leaf size",
      "leaf is " + String(byteLength) + " bytes; " + label + " is " + String(profile.maxLeafBytes),
    );
  }

  const indexOf = new Map<number, number>();
  for (let i = 0; i < insns.length; i++) {
    indexOf.set((insns[i] as DecodedInsn).offset, i);
  }

  // Resolve all direct call targets and cross-range tail calls, and verify the inter-range
  // call graph is acyclic.
  const callTargets = new Map<number, CallTarget>();
  const tailCallTargets = new Map<number, CallTarget>();
  const tailCallOffsets = new Set<number>();
  const callerCallees: string[] = [];
  let firstCallInsn: DecodedInsn | null = null;
  for (const insn of insns) {
    if (insn.opClass === "call") {
      if (firstCallInsn === null) {
        firstCallInsn = insn;
      }
      const resolved = resolveCallTarget(insn, callCtx, "call", contract);
      if (resolved.ok === false) {
        return resolved.violation;
      }
      callTargets.set(insn.offset, resolved.target);
      if (callerCallees.indexOf(resolved.target.rangeId) < 0) {
        callerCallees.push(resolved.target.rangeId);
      }
    } else if (
      insn.opClass === "jmp" &&
      insn.branchTarget !== null &&
      (insn.branchTarget < 0 || insn.branchTarget >= byteLength) &&
      callCtx !== null
    ) {
      if (firstCallInsn === null) {
        firstCallInsn = insn;
      }
      const resolved = resolveCallTarget(insn, callCtx, "tail-call", contract);
      if (resolved.ok === false) {
        return resolved.violation;
      }
      tailCallTargets.set(insn.offset, resolved.target);
      tailCallOffsets.add(insn.offset);
      if (callerCallees.indexOf(resolved.target.rangeId) < 0) {
        callerCallees.push(resolved.target.rangeId);
      }
    }
  }
  if (callCtx !== null && callerCallees.length > 0) {
    const cycle = checkCallGraphAcyclic(callCtx, callerCallees, firstCallInsn, contract);
    if (cycle !== null) {
      return cycle;
    }
  }

  const arch = archById(profile.target) ?? DEFAULT_ARCH;
  if (abiCtx !== null) {
    profile = {
      ...profile,
      calleeSaved: mergeForeignPreservedRegs(profile, abiCtx, arch),
      calleeSavedSimd: abiCtx.preservedSimdRegs !== undefined ? abiCtx.preservedSimdRegs : profile.calleeSavedSimd,
      redZoneBytes: abiCtx.redZoneBytes !== undefined ? abiCtx.redZoneBytes : profile.redZoneBytes,
    };
  }

  // A contract decides what the routine enters with: which registers hold parameters,
  // which regions the pointers point into, and which region the length variable
  // measures. Without one the routine starts from the leaf ABI (or opt-in foreign ABI).
  let entry: FlowState | null = null;
  let contractCallerStack: CallerStackWindow | null = null;
  if (contract !== null) {
    const bound = contractEntryState(contract, profile);
    if (bound.ok === false) {
      return bound.violation;
    }
    entry = bound.state;
    contractCallerStack = bound.callerStack ?? null;
    if (abiCtx !== null) {
      entry.frame.entryStackResidue = abiCtx.entryStackResidue;
      if (abiCtx.callerStack !== null) {
        entry.frame.callerSlots = initCallerSlotStates(abiCtx.callerStack);
      }
      if (abiCtx.requireXmm15ZeroAtRet === true) {
        entry.frame.xmm15Dirty = false;
      }
    }
    const discipline = checkContractRegisters(contract, insns, profile, callTargets);
    if (discipline !== null) {
      return discipline;
    }
  } else if (abiCtx !== null) {
    entry = buildForeignAbiEntryState(abiCtx, profile, arch);
  }
  const effectiveCallerStack: CallerStackWindow | null =
    abiCtx !== null && abiCtx.callerStack !== null ? abiCtx.callerStack : contractCallerStack;

  const discoveredJt = discoverJumpTables(insns, indexOf, byteLength, jumpTableCtx, arch);
  if (discoveredJt.ok === false) {
    return discoveredJt.violation;
  }
  const jtMap = discoveredJt.targetsByJmpIndex.size > 0 ? discoveredJt.targetsByJmpIndex : null;
  const certifiedLeaOffsets = new Set<number>();
  const jumpTableLeaOffsets = new Set<number>();
  const codeBaseLeaOffsets = new Set<number>();
  for (let t = 0; t < discoveredJt.tables.length; t++) {
    const tbl = discoveredJt.tables[t] as CertifiedJumpTable;
    const leaOff = (insns[tbl.leaIndex] as DecodedInsn).offset;
    certifiedLeaOffsets.add(leaOff);
    jumpTableLeaOffsets.add(leaOff);
    if (tbl.baseLeaIndex !== null) {
      const baseLeaOff = (insns[tbl.baseLeaIndex] as DecodedInsn).offset;
      certifiedLeaOffsets.add(baseLeaOff);
      codeBaseLeaOffsets.add(baseLeaOff);
    }
  }

  const tailSet = tailCallOffsets.size > 0 ? tailCallOffsets : null;
  const built = buildCfg(
    insns,
    indexOf,
    byteLength,
    tailSet,
    jtMap,
    allowedSyscalls !== null ? allowedSyscalls.terminatingOffsets : null,
    true,
  );
  if (built.ok === false) {
    return built.violation;
  }
  const cfg = built.cfg;

  // Certify PC-relative address formation (`adr`/`adrp [+ add]` on AArch64, RIP-relative
  // `lea` on x86-64) strictly against verified read-only regions (`jumpTableCtx.roRegions`,
  // or a synthesized standalone span from `contract.rodata` when `jumpTableCtx === null`),
  // binding each result as a read-only `ptrVal` in `FlowState`.
  const roSpanSetup = buildRoSpanSetup(jumpTableCtx, contract, byteLength);
  const roCollected = collectRoDataDefs(
    insns,
    cfg,
    arch,
    roSpanSetup,
    jumpTableLeaOffsets,
    codeBaseLeaOffsets,
    certifiedLeaOffsets,
    null,
  );
  if (roCollected.ok === false) {
    return roCollected.violation;
  }
  const roDataDefs = roCollected.roDataDefs;
  const usedRoIndices = roCollected.usedRoIndices;
  if (roDataDefs.size > 0 && roSpanSetup.roSpans.length > 0) {
    let activeEntry: FlowState;
    if (entry === null) {
      const defaultRegs: RegVal[] = new Array<RegVal>(arch.gprCount);
      for (let r = 0; r < arch.gprCount; r++) defaultRegs[r] = topVal();
      for (const name of profile.calleeSaved) {
        const idx = archGprIndex(arch, name);
        if (idx >= 0) defaultRegs[idx] = { tag: "saved", origReg: idx };
      }
      defaultRegs[archGprIndex(arch, profile.inputPointerReg)] = ptrVal(0, 0, null);
      defaultRegs[archGprIndex(arch, profile.inputLengthReg)] = intVal(0, profile.maxInputBytes, 0, 0);
      activeEntry = {
        regs: defaultRegs,
        lenLo: 0,
        lenHi: profile.maxInputBytes,
        lengthRegion: "buf",
        regions: [
          {
            id: "buf",
            lenLo: 0,
            lenHi: profile.maxInputBytes,
            writable: false,
            related: true,
            drivers: [],
            baseAlign: 1,
          },
        ],
        frame: emptyFrame(defaultEntryStackResidue(arch.callReturnPushBytes)),
        flags: null,
        written: noWritten(arch.gprCount),
      };
      entry = activeEntry;
    } else {
      activeEntry = entry;
    }
    attachUsedRoRegions(activeEntry, roSpanSetup, usedRoIndices);
  }

  const callSiteEnv: CallSiteVerifyEnv = { callCtx, jumpTableCtx };
  const effectiveStep: StepInsnFn = (state, insn, prof, ct, cc, wh, as) => {
    const res = stepInsn(state, insn, prof, ct, cc, wh, as, callSiteEnv);
    if (res.ok === false || roDataDefs.size === 0) return res;
    const def = roDataDefs.get(insn.offset);
    if (def !== undefined && insn.dstReg !== null) {
      const idx = archGprIndex(arch, insn.dstReg);
      if (idx >= 0) {
        res.state.regs[idx] = ptrVal(
          def.offset,
          def.offset,
          null,
          def.regionId,
          false,
          undefined,
          def.align,
          undefined,
          def.absAlign,
        );
      }
    }
    return res;
  };

  const flow = solveFlow(insns, cfg, profile, callTargets, entry, null, tailSet, contract, effectiveStep, allowedSyscalls);
  if (flow.ok === false) {
    return flow.violation;
  }
  const states = flow.states;

  if (discoveredJt.tables.length > 0) {
    const jtProblem = verifyJumpTablesPostFlow(discoveredJt.tables, insns, cfg, states, arch);
    if (jtProblem !== null) {
      return jtProblem;
    }
  }

  const certified = certifyLoops(insns, cfg, states, profile, callTargets);
  if (certified.ok === false) {
    return certified.violation;
  }

  let maxRecursionDepth = 0;
  let recursiveStackBytes = 0;
  let recursiveTargetIds = new Set<string>();
  let recursionEdgeWitnesses: readonly ProvedRecursionEdgeWitness[] = [];
  if (callCtx !== null && callerCallees.length > 0) {
    const cycleIds = recursiveCycleParticipants(callCtx.callerRangeId, callerCallees, callCtx.targets);
    if (cycleIds.size > 0) {
      recursiveTargetIds = cycleIds;
      const recRodata = jumpTableCtx !== null ? null : rodataSegment(contract, byteLength);
      const provablyDisjointNonStackWrites = new Set<number>();
      for (let i = 0; i < insns.length; i++) {
        const insn = insns[i] as DecodedInsn;
        if (insn.memAccess.length === 0 || insn.opName === "lea") continue;
        const st = states[i] as FlowState;
        if (isProvablyNonStackDisjointWrite(insn, st, profile, recRodata, arch, jumpTableCtx, abiCtx, contract)) {
          provablyDisjointNonStackWrites.add(insn.offset);
        }
      }
      const recCheck = verifyBoundedRecursion(
        insns,
        cfg,
        states,
        callTargets,
        tailCallTargets,
        cycleIds,
        contract,
        profile,
        arch,
        callCtx.callerVa,
        provablyDisjointNonStackWrites,
        callCtx.callerRangeId,
        callCtx.targets,
      );
      if (recCheck.ok === false) {
        return recCheck.violation;
      }
      maxRecursionDepth = recCheck.maxDepth;
      recursiveStackBytes = recCheck.totalStackBytes;
      recursionEdgeWitnesses = recCheck.edgeWitnesses;
    }
  }

  return {
    ok: true,
    cfg,
    states,
    callTargets,
    tailCallTargets,
    tailCallOffsets: tailSet,
    loops: certified.loops,
    maxRecursionDepth,
    recursiveStackBytes,
    recursiveTargetIds,
    recursionEdgeWitnesses,
    jumpTables: discoveredJt.tables,
    certifiedLeaOffsets,
    certifiedLoadOffsets: discoveredJt.certifiedLoadOffsets,
    callerStack: effectiveCallerStack,
  };
}

/**
 * Verifies exact ARMv8.3-A Pointer Authentication (PAC) sign/authenticate pairing across
 * every reachable CFG path and join on AArch64 (`0 = unsigned`, `1 = IA`, `2 = IB`).
 * Fails closed (`pac-mismatch`) on unauthenticated `ret`, wrong key, double-sign, `xpaclri`
 * stripping of signed `x30`, or conflicting PAC states across control-flow joins.
 */
export function checkArm64PacPairing(
  insns: readonly DecodedInsn[],
  cfg: { readonly succ: readonly (readonly number[])[] },
  reachable: readonly boolean[],
  entryIndex: number = 0,
): StructureResult | null {
  let hasPac = false;
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    if (insn.opClass === "pac" || insn.opName === "retaa" || insn.opName === "retab") {
      hasPac = true;
      break;
    }
  }
  if (!hasPac) return null;

  const entryState: number[] = [];
  for (let i = 0; i < insns.length; i++) entryState.push(-1);
  if (entryIndex < 0 || entryIndex >= insns.length) return null;
  const queue: number[] = [entryIndex];
  entryState[entryIndex] = 0;

  for (let qHead = 0; qHead < queue.length; qHead++) {
    const idx = queue[qHead] as number;
    if (!reachable[idx]) continue;
    const pacIn = entryState[idx] as number;
    const insn = insns[idx] as DecodedInsn;
    let pacOut = pacIn;

    if (insn.opName === "paciasp") {
      if (pacIn !== 0) {
        return violation("pac-mismatch", insn, "PAC pairing", "paciasp executed while x30 is already signed");
      }
      pacOut = 1;
    } else if (insn.opName === "pacibsp") {
      if (pacIn !== 0) {
        return violation("pac-mismatch", insn, "PAC pairing", "pacibsp executed while x30 is already signed");
      }
      pacOut = 2;
    } else if (insn.opName === "autiasp") {
      if (pacIn !== 1) {
        return violation("pac-mismatch", insn, "PAC pairing", "autiasp requires x30 to be signed with paciasp");
      }
      pacOut = 0;
    } else if (insn.opName === "autibsp") {
      if (pacIn !== 2) {
        return violation("pac-mismatch", insn, "PAC pairing", "autibsp requires x30 to be signed with pacibsp");
      }
      pacOut = 0;
    } else if (insn.opName === "xpaclri") {
      if (pacIn !== 0) {
        return violation("pac-mismatch", insn, "PAC pairing", "xpaclri strips PAC without authenticating x30");
      }
    } else if (insn.opName === "retaa") {
      if (pacIn !== 1) {
        return violation("pac-mismatch", insn, "PAC pairing", "retaa requires x30 to be signed with paciasp");
      }
      continue;
    } else if (insn.opName === "retab") {
      if (pacIn !== 2) {
        return violation("pac-mismatch", insn, "PAC pairing", "retab requires x30 to be signed with pacibsp");
      }
      continue;
    } else if (isReturnInsn(insn)) {
      if (pacIn !== 0) {
        return violation("pac-mismatch", insn, "PAC pairing", "ret executed with unauthenticated PAC-signed x30");
      }
      continue;
    }

    const succs = cfg.succ[idx] as readonly number[];
    if (insn.branchKind === "jmp" && succs.length === 0) {
      if (pacIn !== 0) {
        return violation("pac-mismatch", insn, "PAC pairing", "tail call executed with unauthenticated PAC-signed x30");
      }
      continue;
    }
    for (let s = 0; s < succs.length; s++) {
      const succ = succs[s] as number;
      if (!reachable[succ]) continue;
      const prev = entryState[succ] as number;
      if (prev === -1) {
        entryState[succ] = pacOut;
        queue.push(succ);
      } else if (prev !== pacOut) {
        return violation(
          "pac-mismatch",
          insns[succ] as DecodedInsn,
          "PAC pairing",
          "control-flow join merges incompatible PAC signing states for x30",
        );
      }
    }
  }
  return null;
}

export type CertifiedJumpSite = {
  readonly jmpOffset: number;
  readonly targetOffsets: readonly number[];
};

export type CertifyJumpTablesOptions = {
  /** Direct `call` / `bl` offsets that never return (e.g. `host_exit`). */
  readonly noreturnCallOffsets?: ReadonlySet<number> | null;
  /** Direct `jmp` offsets that are tail calls to another function (treated as terminating). */
  readonly tailCallOffsets?: ReadonlySet<number> | null;
  /** When true, direct `call` / `bl` instructions are modeled conservatively as opaque (havoc non-saved GPRs, flags, spills). */
  readonly allowOpaqueCalls?: boolean;
  /** When true, unreachable pure NOP alignment padding inside the slice is permitted. */
  readonly allowUnreachableNopPadding?: boolean;
};

export type SelfContainedJumpTableCert =
  | {
      ok: true;
      jumpTables: number;
      jumpTableTargets: number[];
      certifiedJumps: readonly CertifiedJumpSite[];
      certifiedLoadOffsets: readonly number[];
    }
  | Violation;

/**
 * Self-contained post-flow jump-table certification for whole-image ELF and portable core verification.
 *
 * Unlike `verifyStructure(..., contract = null)` — which initializes the leaf ABI's input
 * length register (`rsi` on x86-64, `x1` on AArch64) to `[0, profile.maxInputBytes]` —
 * this check starts with EVERY general-purpose register completely unconstrained (`top`),
 * assuming nothing about what any direct ELF caller may pass. A jump table is certified
 * only when the dispatching routine itself establishes a dominating unsigned bound at a
 * width matching the full 64-bit index register (e.g., 64-bit `cmp`/`and`, or an in-routine
 * 32-bit zero-extending definition followed by a 32-bit unsigned guard).
 */
export function certifyJumpTablesSelfContained(
  insns: readonly DecodedInsn[],
  byteLength: number,
  profile: LeafProfile,
  jumpTableCtx: JumpTableContext | null,
  extraEntryOffsets: readonly number[] | null = null,
  allowSyscalls: boolean = false,
  opts?: CertifyJumpTablesOptions,
): SelfContainedJumpTableCert {
  const indexOf = new Map<number, number>();
  for (let i = 0; i < insns.length; i++) {
    indexOf.set((insns[i] as DecodedInsn).offset, i);
  }
  const arch = archById(profile.target) ?? DEFAULT_ARCH;

  const discoveredJt = discoverJumpTables(insns, indexOf, byteLength, jumpTableCtx, arch);
  if (discoveredJt.ok === false) {
    return discoveredJt.violation;
  }
  const jtMap = discoveredJt.targetsByJmpIndex.size > 0 ? discoveredJt.targetsByJmpIndex : null;
  const certifiedLeaOffsets = new Set<number>();
  const jumpTableLeaOffsets = new Set<number>();
  const codeBaseLeaOffsets = new Set<number>();
  for (let t = 0; t < discoveredJt.tables.length; t++) {
    const tbl = discoveredJt.tables[t] as CertifiedJumpTable;
    const leaOff = (insns[tbl.leaIndex] as DecodedInsn).offset;
    certifiedLeaOffsets.add(leaOff);
    jumpTableLeaOffsets.add(leaOff);
    if (tbl.baseLeaIndex !== null) {
      const baseLeaOff = (insns[tbl.baseLeaIndex] as DecodedInsn).offset;
      certifiedLeaOffsets.add(baseLeaOff);
      codeBaseLeaOffsets.add(baseLeaOff);
    }
  }

  const built = buildCfg(
    insns,
    indexOf,
    byteLength,
    opts?.tailCallOffsets ?? null,
    jtMap,
    null,
    opts?.allowUnreachableNopPadding ?? true,
    false,
    opts?.noreturnCallOffsets ?? null,
  );
  if (built.ok === false) {
    return built.violation;
  }
  const cfg = built.cfg;

  // Resolve any external/cross-span interior entry offsets (`> 0`): every entry must land on
  // a decoded instruction boundary reachable in the CFG, cannot enter mid-`adrp+add` pair or
  // mid-jump-table dispatch, and is seeded with unconstrained registers in `solveFlow`.
  const extraEntryIndices: number[] = [];
  const extraEntrySet = new Set<number>();
  if (extraEntryOffsets !== null && extraEntryOffsets.length > 0) {
    const inRpo = new Uint8Array(cfg.n);
    for (let k = 0; k < cfg.rpo.length; k++) {
      inRpo[cfg.rpo[k] as number] = 1;
    }
    for (let ei = 0; ei < extraEntryOffsets.length; ei++) {
      const off = extraEntryOffsets[ei] as number;
      if (off <= 0) continue;
      const idx = indexOf.get(off);
      if (idx === undefined) {
        return {
          ok: false,
          code: "entry-into-interior",
          offset: off,
          bytesHex: "",
          violatedInvariant: "external entry on instruction boundary",
          message: "external interior entry at offset +" + String(off) + " does not land on an instruction boundary",
        };
      }
      if (inRpo[idx] === 0) {
        const insn = insns[idx] as DecodedInsn;
        return {
          ok: false,
          code: "unproven-indirect-jump",
          offset: off,
          bytesHex: insn.bytesHex,
          violatedInvariant: "external interior entry",
          message: "external interior entry at offset +" + String(off) + " is unreachable from span entry 0 and cannot be certified",
        };
      }
      if (!extraEntrySet.has(idx)) {
        extraEntrySet.add(idx);
        extraEntryIndices.push(idx);
      }
    }
  }

  // Certify every PC-relative `.rodata` address formation (both standalone and jump-table bases)
  // so `FlowState` tracks exact read-only base pointers across hoisted loops and branches.
  const roSpanSetup = buildRoSpanSetup(jumpTableCtx, null, byteLength);
  const roCollected = collectRoDataDefs(
    insns,
    cfg,
    arch,
    roSpanSetup,
    jumpTableLeaOffsets,
    codeBaseLeaOffsets,
    certifiedLeaOffsets,
    extraEntrySet.size > 0 ? extraEntrySet : null,
  );
  if (roCollected.ok === false) {
    return roCollected.violation;
  }
  const roDataDefs = roCollected.roDataDefs;
  const usedRoIndices = roCollected.usedRoIndices;

  // Unconstrained caller entry state: every argument/scratch GPR starts at `top` (arbitrary
  // 64-bit value, zero leaf-ABI assumptions on `rdi`/`rsi` or `x0`/`x1`); callee-saved
  // registers keep their entry `saved` marker so `solveFlow`'s return check succeeds.
  const regs: RegVal[] = new Array<RegVal>(arch.gprCount);
  for (let r = 0; r < arch.gprCount; r++) {
    regs[r] = topVal();
  }
  for (const name of profile.calleeSaved) {
    const idx = archGprIndex(arch, name);
    if (idx >= 0) {
      regs[idx] = { tag: "saved", origReg: idx };
    }
  }
  const unconstrainedEntry: FlowState = {
    regs,
    lenLo: 0,
    lenHi: profile.maxInputBytes,
    lengthRegion: "buf",
    regions: [],
    frame: emptyFrame(defaultEntryStackResidue(arch.callReturnPushBytes)),
    flags: null,
    written: noWritten(arch.gprCount),
  };
  if (roDataDefs.size > 0 && roSpanSetup.roSpans.length > 0) {
    attachUsedRoRegions(unconstrainedEntry, roSpanSetup, usedRoIndices);
  }

  // Wrap `applyInsn` so any memory write that could alias the stack (non-frame store,
  // indexed stack store, RIP-relative store, or string op) invalidates all tracked frame
  // spill slots. Because ELF jump-table certification runs without `checkMemory` / region
  // disjointness proofs (and an unverified ELF caller can alias argument registers to `rsp`),
  // no spill value may survive a potentially aliasing store.
  const stackRegIdxJt = archGprIndex(arch, profile.stackReg);
  const stepJumpTableInsn: StepInsnFn = (
    state,
    insn,
    prof,
    callTargets,
    callerContract,
    walkHints,
    allowedSyscalls,
  ) => {
    if (
      (allowSyscalls && insn.opClass === "syscall") ||
      (opts?.allowOpaqueCalls === true && insn.opClass === "call")
    ) {
      // Conservatively havoc every non-stack non-saved GPR value, flags, relational facts, and all
      // frame spill slots across `syscall`/`svc #0` or opaque direct `call`/`bl` so no stale index
      // bound or spilled register can ever survive the call.
      const next = copyState(state);
      next.flags = null;
      next.regLeq = undefined;
      next.regDiffs = undefined;
      next.regSumLen = undefined;
      next.lenModMasks = undefined;
      next.negLenGap = undefined;
      for (let r = 0; r < next.regs.length; r++) {
        if (r === stackRegIdxJt) continue;
        const cur = next.regs[r] as RegVal;
        if (cur.tag !== "saved") {
          next.regs[r] = topVal();
        }
      }
      clobberAllSpillSlots(next.frame.slots);
      if (next.frame.dynamicAlign !== undefined) {
        clobberAllSpillSlots(next.frame.dynamicAlign.slots);
      }
      return { ok: true, state: next };
    }
    const res = applyInsn(
      state,
      insn,
      prof,
      callTargets,
      callerContract,
      walkHints,
      allowedSyscalls,
    );
    if (res.ok === false) return res;
    if (roDataDefs.size > 0) {
      const def = roDataDefs.get(insn.offset);
      if (def !== undefined && insn.dstReg !== null) {
        const idx = archGprIndex(arch, insn.dstReg);
        if (idx >= 0) {
          res.state.regs[idx] = ptrVal(
            def.offset,
            def.offset,
            null,
            def.regionId,
            false,
            undefined,
            def.align,
            undefined,
            def.absAlign,
          );
        }
      }
    }
    let mayAliasSpill = insn.opClass === "string";
    if (!mayAliasSpill) {
      for (let m = 0; m < insn.memAccess.length; m++) {
        const access = insn.memAccess[m]!;
        if (access.kind === "read") continue;
        const isDirectStackSlot =
          !access.ripRelative &&
          access.base !== null &&
          access.index === null &&
          archNormalizeReg(arch, access.base) === prof.stackReg;
        if (!isDirectStackSlot) {
          mayAliasSpill = true;
          break;
        }
      }
    }
    if (mayAliasSpill) {
      if (res.state.frame.slots.size > 0) {
        clobberAllSpillSlots(res.state.frame.slots);
      }
      if (res.state.frame.dynamicAlign !== undefined && res.state.frame.dynamicAlign.slots.size > 0) {
        clobberAllSpillSlots(res.state.frame.dynamicAlign.slots);
      }
    }
    return res;
  };

  const extraEntriesArg = extraEntryIndices.length > 0 ? extraEntryIndices : null;
  const flow = solveFlow(
    insns,
    cfg,
    profile,
    null,
    unconstrainedEntry,
    null,
    null,
    null,
    stepJumpTableInsn,
    null,
    extraEntriesArg,
  );
  if (flow.ok === false) {
    return flow.violation;
  }

  if (discoveredJt.tables.length > 0) {
    const jtProblem = verifyJumpTablesPostFlow(
      discoveredJt.tables,
      insns,
      cfg,
      flow.states,
      arch,
      extraEntriesArg,
    );
    if (jtProblem !== null) {
      return jtProblem;
    }
  }

  const allTargets: number[] = [];
  const certifiedJumps: CertifiedJumpSite[] = [];
  const certifiedLoadOffsets: number[] = [];
  for (let t = 0; t < discoveredJt.tables.length; t++) {
    const tbl = discoveredJt.tables[t] as CertifiedJumpTable;
    const siteTargets: number[] = [];
    for (let j = 0; j < tbl.targetOffsets.length; j++) {
      const off = tbl.targetOffsets[j] as number;
      if (allTargets.indexOf(off) < 0) allTargets.push(off);
      if (siteTargets.indexOf(off) < 0) siteTargets.push(off);
    }
    siteTargets.sort((a, b) => a - b);
    certifiedJumps.push({ jmpOffset: tbl.jmpOffset, targetOffsets: siteTargets });
    if (certifiedLoadOffsets.indexOf(tbl.loadOffset) < 0) certifiedLoadOffsets.push(tbl.loadOffset);
  }
  allTargets.sort((a, b) => a - b);
  certifiedLoadOffsets.sort((a, b) => a - b);
  return {
    ok: true,
    jumpTables: discoveredJt.tables.length,
    jumpTableTargets: allTargets,
    certifiedJumps,
    certifiedLoadOffsets,
  };
}

export type ReturnSlotSafetyOptions = {
  /** Certified jump-table targets keyed by span-relative indirect-jump instruction offset. */
  readonly jumpTargetsByJmpOffset?: ReadonlyMap<number, readonly number[]> | null;
  /** External interior entry offsets (`> 0`) if any. */
  readonly extraEntryOffsets?: readonly number[] | null;
  /** Callback proving a direct `call` / `bl` to span-relative byte offset `relTarget` targets a return-slot-safe callee. */
  readonly isSafeDirectCall?: ((relTarget: number) => boolean) | null;
  /** True when verifying as a callee (refuses all indirect branches, certified or not). */
  readonly forbidIndirectBranch?: boolean;
  /** True when uncertified indirect jumps must fail closed here instead of deferring to `verifyElf`'s jump-table pass. */
  readonly forbidUncertifiedIndirect?: boolean;
  /** True when cross-span non-call exits (`jmp`, `jcc`, fallthrough) must also leave stack & return slot balanced. */
  readonly requireBalancedCrossSpanExits?: boolean;
};

export type ReturnSlotSafetyResult =
  | { readonly ok: true }
  | { readonly ok: false; readonly reason: string; readonly offset: number };

/**
 * True only when a non-call/non-ret instruction that writes the architectural stack pointer
 * (`rsp` on x86-64, `sp` on AArch64) is one of the exact bounded frame-stepping forms modeled by
 * `solveFlow`. Rejects `pop rsp`, `push rsp`, 16-bit `push`/`pop`, `mov rsp, ...`, `lea rsp, ...`,
 * `leave`/`enter`, `mov sp, xN`, and narrow `esp`/`wsp` arithmetic regardless of ISA profile.
 */
function isAllowedReturnSlotStackWrite(arch: ArchDescriptor, insn: DecodedInsn): boolean {
  const stackReg = arch.stackReg;
  let touchesStack = insn.stackDelta !== 0;
  if (!touchesStack && insn.dstReg !== null && archNormalizeReg(arch, insn.dstReg) === stackReg) {
    touchesStack = true;
  }
  if (!touchesStack) {
    for (let i = 0; i < insn.writesRegs.length; i++) {
      if (archNormalizeReg(arch, insn.writesRegs[i] as string) === stackReg) {
        touchesStack = true;
        break;
      }
    }
  }
  if (!touchesStack) {
    return true;
  }
  if (arch.id === "linux-x86_64") {
    // 1. Plain 64-bit register/imm `push` (never `push rsp`, never 16-bit, never memory-source push).
    if (
      insn.opName === "push" &&
      (insn.opWidth === null || insn.opWidth === 64) &&
      insn.stackDelta === -8 &&
      insn.dstReg === null &&
      insn.memAccess.length === 1 &&
      insn.memAccess[0]!.kind === "write" &&
      insn.memAccess[0]!.base === "rsp" &&
      insn.memAccess[0]!.width === 8 &&
      (insn.readsRegs.length === 0 ||
        (insn.readsRegs.length === 1 && archNormalizeReg(arch, insn.readsRegs[0] as string) !== "rsp"))
    ) {
      return true;
    }
    // 2. Plain 64-bit register `pop r64` (never `pop rsp`, never 16-bit, never memory-dest pop).
    if (
      insn.opName === "pop" &&
      (insn.opWidth === null || insn.opWidth === 64) &&
      insn.stackDelta === 8 &&
      insn.dstReg !== null &&
      archNormalizeReg(arch, insn.dstReg) !== "rsp" &&
      insn.memAccess.length === 1 &&
      insn.memAccess[0]!.kind === "read" &&
      insn.memAccess[0]!.base === "rsp" &&
      insn.memAccess[0]!.width === 8
    ) {
      return true;
    }
    // 3. 64-bit immediate `sub rsp, imm` / `add rsp, imm` with positive 8-byte-aligned immediate.
    if (
      insn.opClass === "alu" &&
      (insn.opName === "sub" || insn.opName === "add") &&
      insn.opWidth === 64 &&
      insn.dstReg === "rsp" &&
      insn.srcReg === null &&
      insn.memAccess.length === 0 &&
      insn.immediate !== null &&
      insn.immediate > 0 &&
      insn.immediate % 8 === 0
    ) {
      return true;
    }
    return false;
  }
  if (arch.id === "linux-aarch64") {
    // 1. 64-bit immediate `sub sp, sp, #imm` / `add sp, sp, #imm` (16-byte aligned).
    if (
      (insn.opName === "sub" || insn.opName === "add") &&
      insn.opWidth === 64 &&
      !insn.operandModifier &&
      insn.dstReg === "sp" &&
      insn.srcReg === "sp" &&
      insn.srcReg2 === null &&
      insn.memAccess.length === 0 &&
      insn.immediate !== null &&
      insn.immediate > 0 &&
      insn.immediate % 16 === 0
    ) {
      return true;
    }
    // 2. 64-bit 16-byte-aligned `sp` pre/post-index writeback load/store (never loading into `sp`).
    if (
      (insn.writeback === "pre" || insn.writeback === "post") &&
      insn.memAccess.length > 0 &&
      insn.memAccess[0]!.base === "sp" &&
      insn.memAccess[0]!.index === null &&
      insn.stackDelta !== 0 &&
      insn.stackDelta % 16 === 0 &&
      (insn.dstReg === null || archNormalizeReg(arch, insn.dstReg) !== "sp") &&
      (insn.srcReg2 === null || archNormalizeReg(arch, insn.srcReg2) !== "sp")
    ) {
      return true;
    }
    return false;
  }
  return false;
}

/**
 * Abstract-interpretation return-slot safety proof for ELF executable spans.
 *
 * Precedent:
 * - Stack-frame isolation and return-slot disjointness (`[entry_sp, entry_sp + 8)` on x86-64
 *   and protected `savedReg(x30)` slot + ARMv8.3 PAC pairing on AArch64): Morrisett et al.
 *   (1999) Typed Assembly Language stack-type discipline and Cousot & Cousot (1977) abstract
 *   interpretation, matching `src/xplat/write-safety.ts` and `frameAccessProblem` above.
 *
 * Assumes completely unconstrained caller GPRs (`topVal()`) AND an arbitrary caller stack
 * location at span entry (so even a caller that pivoted `rsp`/`sp` into `.data` or aliased an
 * argument register to `rsp`/`sp` can never forge a return target):
 * - Every stack-pointer write must be an exact bounded 64-bit `push`/`pop`/`add`/`sub` immediate
 *   (or AArch64 16-byte-aligned `sp` writeback), rejecting `pop rsp` and stack pivots regardless
 *   of ISA profile.
 * - Every memory write must be a direct stack-pointer access strictly inside `[1, rspOffset]`
 *   (never touching `[entry_sp, entry_sp + 8)` or any `savedReg` slot including saved `x30`).
 *   All non-stack writes (including RIP-relative / writable `PT_LOAD` writes) fail closed here.
 * - Every reachable `ret` / `retaa` / `retab` must satisfy `rspOffset === 0 && pushes === 0`,
 *   plain return encoding (`0xc3` on x86-64; `ret x30` / `retaa` / `retab` on AArch64), and
 *   on AArch64 `x30 === saved(x30)` with strict PAC sign/authenticate pairing at `rspOffset === 0`.
 * - Direct `call` / `bl` targets must be proved return-slot safe by `isSafeDirectCall`, and
 *   clobber all non-stack GPRs (including `x30` on AArch64) plus red-zone slots.
 */
export function verifyReturnSlotSafety(
  insns: readonly DecodedInsn[],
  byteLength: number,
  profile: LeafProfile,
  options: ReturnSlotSafetyOptions = {},
): ReturnSlotSafetyResult {
  if (insns.length === 0) {
    return { ok: true };
  }
  const arch = archById(profile.target) ?? DEFAULT_ARCH;
  const isX64 = arch.id === "linux-x86_64";
  const isArm64 = arch.id === "linux-aarch64";
  if (!isX64 && !isArm64) {
    return { ok: false, reason: "unsupported architecture for return-slot safety proof", offset: 0 };
  }

  const indexOf = new Map<number, number>();
  for (let i = 0; i < insns.length; i++) {
    indexOf.set((insns[i] as DecodedInsn).offset, i);
  }

  const jumpTargetsByJmpOffset = options.jumpTargetsByJmpOffset ?? null;
  const isSafeDirectCall = options.isSafeDirectCall ?? null;
  const forbidIndirectBranch = options.forbidIndirectBranch === true;
  const forbidUncertifiedIndirect = options.forbidUncertifiedIndirect === true || forbidIndirectBranch;
  const requireBalancedCrossSpanExits = options.requireBalancedCrossSpanExits === true;

  const jtMapByIndex = new Map<number, number[]>();
  const crossSpanJmpOffsets = new Set<number>();
  const crossSpanJccIndices = new Set<number>();
  let hasUncertifiedJmpIndirect = false;

  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    if (insn.opClass === "syscall") {
      return { ok: false, reason: "syscall in returning span", offset: insn.offset };
    }
    if (insn.opClass === "string") {
      return { ok: false, reason: "string instruction in returning span", offset: insn.offset };
    }
    if (insn.opName === "xpaclri") {
      return { ok: false, reason: "xpaclri strips PAC without authentication", offset: insn.offset };
    }
    if (isReturnInsn(insn)) {
      if (isX64) {
        if (insn.opName !== "ret" || insn.bytesHex !== "c3") {
          return { ok: false, reason: "non-standard x86-64 ret encoding", offset: insn.offset };
        }
      } else {
        const isPlainRet = insn.opName === "ret" && insn.srcReg === "x30";
        const isPacRet = insn.opName === "retaa" || insn.opName === "retab";
        if (!isPlainRet && !isPacRet) {
          return { ok: false, reason: "non-x30 AArch64 return", offset: insn.offset };
        }
      }
      continue;
    }
    if (insn.branchKind === "call") {
      if (
        insn.branchTarget === null ||
        isSafeDirectCall === null ||
        isSafeDirectCall(insn.branchTarget) === false
      ) {
        return { ok: false, reason: "call target is not proved return-slot safe", offset: insn.offset };
      }
      continue;
    }
    if (
      insn.opClass === "jmp_indirect" ||
      insn.opClass === "call_indirect" ||
      (insn.opClass === "branch" && insn.branchTarget === null)
    ) {
      if (forbidIndirectBranch || insn.opClass !== "jmp_indirect") {
        return { ok: false, reason: "uncertified indirect branch in returning span", offset: insn.offset };
      }
      const targetOffs = jumpTargetsByJmpOffset !== null ? jumpTargetsByJmpOffset.get(insn.offset) : undefined;
      if (targetOffs === undefined || targetOffs.length === 0) {
        if (forbidUncertifiedIndirect) {
          return { ok: false, reason: "indirect jump lacks certified jump-table targets", offset: insn.offset };
        }
        hasUncertifiedJmpIndirect = true;
        continue;
      }
      const targetIndices: number[] = [];
      for (let t = 0; t < targetOffs.length; t++) {
        const tIdx = indexOf.get(targetOffs[t] as number);
        if (tIdx === undefined) {
          return { ok: false, reason: "jump-table target is not a decoded instruction start", offset: insn.offset };
        }
        targetIndices.push(tIdx);
      }
      jtMapByIndex.set(i, targetIndices);
      continue;
    }
    if (insn.branchTarget !== null) {
      if (insn.branchTarget < 0 || insn.branchTarget >= byteLength) {
        if (insn.opClass === "jmp") {
          crossSpanJmpOffsets.add(insn.offset);
        } else {
          crossSpanJccIndices.add(i);
        }
      }
    }
    if (!isAllowedReturnSlotStackWrite(arch, insn)) {
      return { ok: false, reason: "disallowed stack-pointer write in returning span", offset: insn.offset };
    }
  }

  // When an image has neither trusted spans nor `allowed_syscalls` (`forbidIndirectBranch === false`),
  // an uncertified `jmp_indirect` cannot build a closed CFG here; accept ONLY if the span performs
  // zero stack/frame/memory writes and never modifies `rsp`/`x30`, letting `verifyElf`'s subsequent
  // `certifyJumpTablesSelfContained` pass emit the exact `jump-table-*` refusal code.
  if (hasUncertifiedJmpIndirect) {
    for (let i = 0; i < insns.length; i++) {
      const insn = insns[i] as DecodedInsn;
      if (isX64) {
        if (insn.stackDelta !== 0) {
          return { ok: false, reason: "stack change alongside uncertified indirect jump", offset: insn.offset };
        }
        for (let m = 0; m < insn.memAccess.length; m++) {
          if (insn.memAccess[m]!.kind !== "read") {
            return { ok: false, reason: "memory write alongside uncertified indirect jump", offset: insn.offset };
          }
        }
        if (
          (insn.dstReg !== null && archNormalizeReg(arch, insn.dstReg) === "rsp") ||
          insn.writesRegs.some((r) => archNormalizeReg(arch, r) === "rsp")
        ) {
          return { ok: false, reason: "rsp write alongside uncertified indirect jump", offset: insn.offset };
        }
      } else {
        const isPacSignOrAuth =
          insn.opName === "paciasp" ||
          insn.opName === "pacibsp" ||
          insn.opName === "autiasp" ||
          insn.opName === "autibsp";
        if (
          !isPacSignOrAuth &&
          ((insn.dstReg !== null && archNormalizeReg(arch, insn.dstReg) === "x30") ||
            insn.writesRegs.some((r) => archNormalizeReg(arch, r) === "x30"))
        ) {
          return { ok: false, reason: "x30 write alongside uncertified indirect jump", offset: insn.offset };
        }
        if (insn.stackDelta !== 0) {
          return { ok: false, reason: "sp change alongside uncertified indirect jump", offset: insn.offset };
        }
      }
    }
    return { ok: true };
  }

  const built = buildCfg(
    insns,
    indexOf,
    byteLength,
    crossSpanJmpOffsets.size > 0 ? crossSpanJmpOffsets : null,
    jtMapByIndex.size > 0 ? jtMapByIndex : null,
    null,
    true,
    true,
  );
  if (built.ok === false) {
    return { ok: false, reason: built.violation.message, offset: built.violation.offset };
  }
  const cfg = built.cfg;

  const extraEntryIndices: number[] = [];
  const extraEntryOffsets = options.extraEntryOffsets ?? null;
  if (extraEntryOffsets !== null && extraEntryOffsets.length > 0) {
    const inRpo = new Uint8Array(cfg.n);
    for (let k = 0; k < cfg.rpo.length; k++) {
      inRpo[cfg.rpo[k] as number] = 1;
    }
    for (let ei = 0; ei < extraEntryOffsets.length; ei++) {
      const off = extraEntryOffsets[ei] as number;
      if (off <= 0) continue;
      const idx = indexOf.get(off);
      if (idx === undefined || inRpo[idx] === 0) {
        return { ok: false, reason: "external interior entry is invalid or unreachable", offset: off };
      }
      if (extraEntryIndices.indexOf(idx) < 0) {
        extraEntryIndices.push(idx);
      }
    }
  }

  // Return-slot safety requires preserving only the hardware return slot: `[entry_sp, entry_sp + 8)`
  // on x86-64 and `x30` (plus its protected `savedReg` frame slot) on AArch64. Non-return
  // callee-saved GPRs and SIMD registers do not affect return-address integrity.
  const returnSlotProfile: LeafProfile = {
    ...profile,
    maxFrameBytes: profile.maxFrameBytes > 4096 ? profile.maxFrameBytes : 4096,
    maxLocalBytes: profile.maxLocalBytes > 4096 ? profile.maxLocalBytes : 4096,
    calleeSaved: isArm64 ? ["x30"] : [],
  };

  const entryRegs: RegVal[] = new Array<RegVal>(arch.gprCount);
  for (let r = 0; r < arch.gprCount; r++) {
    entryRegs[r] = topVal();
  }
  const x30Idx = isArm64 ? archGprIndex(arch, "x30") : -1;
  if (isArm64 && x30Idx >= 0) {
    entryRegs[x30Idx] = { tag: "saved", origReg: x30Idx };
  }

  const unconstrainedEntry: FlowState = {
    regs: entryRegs,
    lenLo: 0,
    lenHi: returnSlotProfile.maxInputBytes,
    lengthRegion: "buf",
    regions: [],
    frame: emptyFrame(defaultEntryStackResidue(arch.callReturnPushBytes)),
    flags: null,
    written: noWritten(arch.gprCount),
  };

  const stackRegIdx = archGprIndex(arch, returnSlotProfile.stackReg);
  const stepReturnSlotInsn: StepInsnFn = (
    state,
    insn,
    prof,
    _callTargets,
    _callerContract,
    _walkHints,
    _allowedSyscalls,
  ) => {
    if (insn.branchKind === "call") {
      // Every direct call target has already been proved return-slot safe and non-recursive,
      // so the callee returns with `rspOffset` unchanged and never writes above its own entry_sp.
      // Conservatively clobber every non-stack GPR (including `x30` on AArch64) and red-zone slots.
      const next = copyState(state);
      next.flags = null;
      next.regLeq = undefined;
      next.regDiffs = undefined;
      next.regSumLen = undefined;
      next.lenModMasks = undefined;
      next.negLenGap = undefined;
      for (let r = 0; r < next.regs.length; r++) {
        if (r === stackRegIdx) continue;
        next.regs[r] = topVal();
      }
      clobberBelowRsp(next.frame);
      return { ok: true, state: next };
    }
    return applyInsn(state, insn, prof, null, null, null, null);
  };

  const extraEntriesArg = extraEntryIndices.length > 0 ? extraEntryIndices : null;
  const flow = solveFlow(
    insns,
    cfg,
    returnSlotProfile,
    null,
    unconstrainedEntry,
    null,
    crossSpanJmpOffsets.size > 0 ? crossSpanJmpOffsets : null,
    null,
    stepReturnSlotInsn,
    null,
    extraEntriesArg,
  );
  if (flow.ok === false) {
    return { ok: false, reason: flow.violation.message, offset: flow.violation.offset };
  }
  const states = flow.states;
  const reachable: boolean[] = new Array<boolean>(insns.length);
  for (let i = 0; i < insns.length; i++) {
    reachable[i] = states[i] !== null && states[i] !== undefined;
  }

  const checkBalancedState = (st: FlowState, offset: number): ReturnSlotSafetyResult | null => {
    if (st.frame.dynamicAlign !== undefined || st.frame.rspOffset !== 0 || st.frame.pushes !== 0) {
      return { ok: false, reason: "stack is not balanced at exit", offset };
    }
    if (isArm64 && x30Idx >= 0) {
      const lrVal = st.regs[x30Idx] as RegVal;
      if (lrVal.tag !== "saved" || lrVal.origReg !== x30Idx) {
        return { ok: false, reason: "AArch64 link register x30 is not preserved at exit", offset };
      }
    }
    return null;
  };

  for (let i = 0; i < insns.length; i++) {
    if (!reachable[i]) continue;
    const state = states[i] as FlowState;
    const insn = insns[i] as DecodedInsn;

    if (
      isArm64 &&
      (insn.opName === "paciasp" ||
        insn.opName === "pacibsp" ||
        insn.opName === "autiasp" ||
        insn.opName === "autibsp" ||
        insn.opName === "retaa" ||
        insn.opName === "retab") &&
      (state.frame.dynamicAlign !== undefined || state.frame.rspOffset !== 0)
    ) {
      return { ok: false, reason: "AArch64 PAC sign/auth executed with non-zero stack frame offset", offset: insn.offset };
    }

    if (isReturnInsn(insn)) {
      const retErr = checkBalancedState(state, insn.offset);
      if (retErr !== null) return retErr;
      continue;
    }

    if (
      requireBalancedCrossSpanExits &&
      (crossSpanJmpOffsets.has(insn.offset) || crossSpanJccIndices.has(i))
    ) {
      const exitErr = checkBalancedState(state, insn.offset);
      if (exitErr !== null) return exitErr;
    }

    if (insn.segPrefix !== undefined && insn.opName !== "lea") {
      for (let m = 0; m < insn.memAccess.length; m++) {
        const access = insn.memAccess[m]!;
        if (access.kind !== "read") {
          return {
            ok: false,
            reason: "segment-prefixed memory write cannot be proved disjoint from return slot",
            offset: insn.offset,
          };
        }
      }
    }

    if (
      insn.memAccess.length > 0 &&
      insn.opName !== "push" &&
      insn.opName !== "pop" &&
      insn.opName !== "lea"
    ) {
      for (let m = 0; m < insn.memAccess.length; m++) {
        const access = insn.memAccess[m]!;
        if (access.kind === "read") continue;
        if (
          insn.segPrefix === undefined &&
          !access.ripRelative &&
          access.base !== null &&
          archNormalizeReg(arch, access.base) === returnSlotProfile.stackReg
        ) {
          if (access.index !== null) {
            return { ok: false, reason: "indexed stack write cannot be proved disjoint from return slot", offset: insn.offset };
          }
          const frameProb = frameAccessProblem(
            state.frame,
            returnSlotProfile,
            access.disp,
            access.width,
            access.kind,
            insn,
            arch,
            null,
          );
          if (frameProb !== null) {
            return { ok: false, reason: frameProb.message, offset: insn.offset };
          }
          continue;
        }
        // Any non-stack memory write (including RIP-relative / writable PT_LOAD `.data` stores)
        // cannot be assumed disjoint from the hardware return slot without a whole-image proof
        // that no caller pivoted SP into that segment, so fail closed here.
        return {
          ok: false,
          reason: "non-stack memory write cannot be proved disjoint from return slot",
          offset: insn.offset,
        };
      }
    }
  }

  if (requireBalancedCrossSpanExits && insns.length > 0 && reachable[insns.length - 1]) {
    const lastIdx = insns.length - 1;
    const lastInsn = insns[lastIdx] as DecodedInsn;
    if (!lastInsn.terminates) {
      const post = stepReturnSlotInsn(
        states[lastIdx] as FlowState,
        lastInsn,
        returnSlotProfile,
        null,
        null,
        null,
        null,
      );
      if (post.ok === false) {
        return { ok: false, reason: post.violation.message, offset: post.violation.offset };
      }
      const fallErr = checkBalancedState(post.state, lastInsn.offset);
      if (fallErr !== null) return fallErr;
    }
  }

  if (isArm64) {
    const pacErr = checkArm64PacPairing(insns, cfg, reachable);
    if (pacErr !== null && pacErr.ok === false) {
      return { ok: false, reason: pacErr.message, offset: pacErr.offset };
    }
  }

  return { ok: true };
}

export function verifyStructure(
  insns: readonly DecodedInsn[],
  byteLength: number,
  profile: LeafProfile,
  callCtx: CallContext | null = null,
  contract: RoutineContract | null = null,
  /** Spans, sorted by start, that approved exceptions cover, and where waived sites go. */
  waiverWindows: readonly WaiverWindow[] | null = null,
  waivedSites: WaivedSite[] | null = null,
  jumpTableCtx: JumpTableContext | null = null,
  stepInsn: StepInsnFn = applyInsn,
  abiCtx: ForeignAbiVerifyContext | null = null,
  allowedSyscalls: AllowedRangeSyscalls | null = null,
): StructureResult {
  const res = verifyStructureCore(
    insns,
    byteLength,
    profile,
    callCtx,
    contract,
    waiverWindows,
    waivedSites,
    jumpTableCtx,
    stepInsn,
    abiCtx,
    allowedSyscalls,
  );
  if (stepInsn === applyInsn && process.env.ZERO_IR_SHADOW === "1") {
    const archS = archById(profile.target) ?? DEFAULT_ARCH;
    let irStep: StepInsnFn;
    if (archS.id === "linux-aarch64") {
      const l = liftAndCheckArm64(insns);
      if (l.ok === false) throw new Error(`IR_LIFT_FAIL arm64@${l.offset} ${l.opName}: ${l.mismatches.join("; ")}`);
      irStep = makeIrStepInsnArm64(l.lifted);
    } else {
      const l = liftAndCheckX64(insns);
      if (l.ok === false) throw new Error(`IR_LIFT_FAIL x64@${l.offset} ${l.opName}: ${l.mismatches.join("; ")}`);
      irStep = makeIrStepInsnX64(l.lifted);
    }
    const irRes = verifyStructureCore(
      insns,
      byteLength,
      profile,
      callCtx,
      contract,
      waiverWindows,
      null,
      jumpTableCtx,
      irStep,
      abiCtx,
      allowedSyscalls,
    );
    const oldCode = res.ok ? "verified" : res.code;
    const irCode = irRes.ok ? "verified" : irRes.code;
    if (res.ok !== irRes.ok || oldCode !== irCode) {
      throw new Error(
        `IR_SHADOW_DIFF old=(${String(res.ok)}:${oldCode} ${res.ok ? "" : res.message}) vs ir=(${String(irRes.ok)}:${irCode} ${irRes.ok ? "" : irRes.message})`,
      );
    }
  }
  return res;
}

/**
 * Minimum OS stack guard page size across Linux x86-64, Linux AArch64 (4 KiB pages),
 * Windows x64/ARM64, and macOS x64. Any stack access or call advancing more than one
 * guard page below the last probed stack depth without probing each intermediate 4 KiB
 * page fails closed with `stack-imbalance` (precedent: Qualys Stack Clash / GCC
 * `-fstack-clash-protection` / LLVM `probe-stack` / Windows `__chkstk`).
 */
export const OS_STACK_GUARD_PAGE_BYTES = 4096;

function readStackAwareReg(state: FlowState, regName: string, arch: ArchDescriptor): RegVal {
  const norm = archNormalizeReg(arch, regName);
  if (norm === arch.stackReg) {
    return stackPtrVal(state.frame, -frameMaxSpDepth(state.frame), -frameMinSpDepth(state.frame), arch);
  }
  const idx = archGprIndex(arch, norm);
  return idx >= 0 ? (state.regs[idx] as RegVal) : topVal();
}

function isVectorOrMaskRegName(regName: string, arch: ArchDescriptor): boolean {
  const low = regName.toLowerCase();
  if (arch.id === "linux-x86_64") {
    if (low.startsWith("xmm") || low.startsWith("ymm") || low.startsWith("zmm")) return true;
    if (low.length === 2 && low.charCodeAt(0) === 107) {
      const d = low.charCodeAt(1);
      return d >= 48 && d <= 55;
    }
    return false;
  }
  if (low.length >= 2 && low.length <= 3) {
    const p = low.charCodeAt(0);
    // 'v'=118, 'q'=113, 'd'=100, 's'=115, 'h'=104, 'b'=98
    if (p === 118 || p === 113 || p === 100 || p === 115 || p === 104 || p === 98) {
      for (let i = 1; i < low.length; i++) {
        const c = low.charCodeAt(i);
        if (c < 48 || c > 57) return false;
      }
      return true;
    }
  }
  return false;
}

function isStrictlyLocalStackWriteAccess(
  access: MemAccess,
  state: FlowState,
  profile: LeafProfile,
  arch: ArchDescriptor,
): boolean {
  if (access.ripRelative || access.base === null) return false;
  const normBase = archNormalizeReg(arch, access.base);
  if (normBase === profile.stackReg) {
    if (access.index !== null) return true;
    return state.frame.callerSlots === undefined || access.disp < state.frame.rspOffset;
  }
  const rawBaseIdx = archGprIndex(arch, access.base);
  let baseValue: RegVal = rawBaseIdx >= 0 ? (state.regs[rawBaseIdx] as RegVal) : topVal();
  const indexIsWholeRegister =
    access.index !== null && archNormalizeReg(arch, access.index) === access.index;
  if (
    !isPtr(baseValue) &&
    access.scale === 1 &&
    !access.indexSigned32 &&
    access.index !== null &&
    indexIsWholeRegister
  ) {
    const rawIdxIdx = archGprIndex(arch, access.index);
    const rawIdxVal: RegVal = rawIdxIdx >= 0 ? (state.regs[rawIdxIdx] as RegVal) : topVal();
    if (isPtr(rawIdxVal) && isInt(baseValue)) {
      baseValue = rawIdxVal;
    }
  }
  return ptrIsLocalStackOnly(baseValue);
}

function readOverlapsNonEscapingSpill(
  access: MemAccess,
  state: FlowState,
  profile: LeafProfile,
  arch: ArchDescriptor,
): { overlaps: boolean; exactEightByte: boolean } {
  const resolved = resolveLocalStackAccess(state, access, 0, profile, arch);
  if (resolved === null) {
    return { overlaps: false, exactEightByte: false };
  }
  if (resolved.kind === "unbounded_stack") {
    const slots = activeFrameSlots(state.frame);
    for (const slot of slots.values()) {
      if (slotIsNonEscaping(state, slot)) {
        return { overlaps: true, exactEightByte: false };
      }
    }
    if (state.frame.dynamicAlign === undefined && state.frame.callerSlots !== undefined) {
      for (const cs of state.frame.callerSlots.values()) {
        if (cs.nonEscaping === true || (cs.initialized && ptrIsNonEscaping(state, cs.value))) {
          return { overlaps: true, exactEightByte: false };
        }
      }
    }
    return { overlaps: false, exactEightByte: false };
  }
  if (
    resolved.kind === "exact_direct" &&
    state.frame.dynamicAlign === undefined &&
    state.frame.callerSlots !== undefined &&
    resolved.disp >= state.frame.rspOffset
  ) {
    const entryLo = resolved.disp - state.frame.rspOffset;
    const entryHi = entryLo + access.width;
    for (const [off, cs] of state.frame.callerSlots.entries()) {
      if (
        entryLo < off + 8 &&
        entryHi > off &&
        (cs.nonEscaping === true || (cs.initialized && ptrIsNonEscaping(state, cs.value)))
      ) {
        return { overlaps: true, exactEightByte: entryLo === off && access.width === 8 };
      }
    }
    return { overlaps: false, exactEightByte: false };
  }
  const slots = activeFrameSlots(state.frame);
  for (const [depthHi, slot] of slots.entries()) {
    if (!slotIsNonEscaping(state, slot)) continue;
    const w = slot.width ?? 8;
    const slotLo = depthHi - w + 1;
    if (slotLo <= resolved.range.hi && resolved.range.lo <= depthHi) {
      const exactEightByte =
        (resolved.kind === "exact_direct" || resolved.kind === "exact_indirect") &&
        access.width === 8 &&
        w === 8 &&
        resolved.range.lo === slotLo &&
        resolved.range.hi === depthHi;
      return { overlaps: true, exactEightByte };
    }
  }
  return { overlaps: false, exactEightByte: false };
}

/**
 * Enforces the mandatory non-escape invariant for `LOCAL_STACK_REGION` pointers and
 * `no_capture: true` contract parameters (unwaivable):
 * - (a) storing a non-escaping pointer into non-local-stack memory is unconditionally refused,
 * - storing a non-escaping pointer into an untracked local stack slot (partial/indexed/evicted)
 *   is refused so it cannot be laundered to `top` across a reload,
 * - transferring a non-escaping pointer from a GPR or a spilled stack slot into a vector/mask
 *   register, or reading a spilled non-escaping pointer via a partial/indexed/non-reload op,
 *   is refused, and
 * - (d) returning a non-escaping pointer at `ret` is unconditionally refused (with or without a contract).
 */
function checkNonEscapeInsn(
  insn: DecodedInsn,
  state: FlowState,
  profile: LeafProfile,
  arch: ArchDescriptor,
  contract: RoutineContract | null,
): Violation | null {
  if (insn.memAccess.length > 0 && insn.opName !== "lea") {
    let writesVec = false;
    let writesNonSpGpr = false;
    for (let wi = 0; wi < insn.writesRegs.length; wi++) {
      const wName = insn.writesRegs[wi] as string;
      if (isVectorOrMaskRegName(wName, arch)) {
        writesVec = true;
      } else {
        const wNorm = archNormalizeReg(arch, wName);
        if (wNorm !== profile.stackReg && archGprIndex(arch, wNorm) >= 0) {
          writesNonSpGpr = true;
        }
      }
    }
    if (writesVec || writesNonSpGpr) {
      const isTrackableReloadOp =
        insn.opName === "mov" ||
        insn.opName === "pop" ||
        insn.opName === "ldr" ||
        insn.opName === "ldur" ||
        insn.opName === "ldp" ||
        insn.opName === "ldnp";
      const isFull64Dst = insn.dstSubReg === null || insn.dstSubReg === "full64";
      for (let mi = 0; mi < insn.memAccess.length; mi++) {
        const access = insn.memAccess[mi]!;
        if (access.kind === "write") continue;
        const ov = readOverlapsNonEscapingSpill(access, state, profile, arch);
        if (!ov.overlaps) continue;
        if (writesVec) {
          return violation(
            "illegal-memory-access",
            insn,
            "non-escaping pointer",
            "cannot load a spilled non-escaping pointer into a vector or mask register",
          );
        }
        if (!isTrackableReloadOp || !ov.exactEightByte || !isFull64Dst) {
          return violation(
            "illegal-memory-access",
            insn,
            "non-escaping pointer",
            "cannot read a spilled non-escaping pointer via a partial, indexed, or non-reload operation",
          );
        }
      }
    }
  }
  if (
    insn.memAccess.length > 0 &&
    insn.opName !== "lea" &&
    insn.opName !== "push" &&
    insn.opName !== "pop"
  ) {
    const isTrackableSpillOp =
      insn.opName === "mov" ||
      insn.opName === "str" ||
      insn.opName === "stp" ||
      insn.opName === "stnp" ||
      insn.opName === "stur";
    for (let mi = 0; mi < insn.memAccess.length; mi++) {
      const access = insn.memAccess[mi]!;
      if (access.kind === "read") continue;
      const strictlyLocal = isStrictlyLocalStackWriteAccess(access, state, profile, arch);
      const normBase = access.base !== null ? archNormalizeReg(arch, access.base) : null;
      const normIdx = access.index !== null ? archNormalizeReg(arch, access.index) : null;
      const valRegs: string[] = [];
      const addValReg = (r: string | null): void => {
        if (r === null) return;
        const n = archNormalizeReg(arch, r);
        if (valRegs.indexOf(n) < 0) valRegs.push(n);
      };
      // Include explicit store value operands even when equal to `access.base` (e.g. `mov [rdi], rdi`).
      addValReg(insn.srcReg);
      addValReg(insn.srcReg2);
      for (let ri = 0; ri < insn.readsRegs.length; ri++) {
        const r = insn.readsRegs[ri] as string;
        const nr = archNormalizeReg(arch, r);
        if (nr === normBase || nr === normIdx) continue;
        if (isVectorOrMaskRegName(r, arch)) continue;
        addValReg(r);
      }
      for (let vi = 0; vi < valRegs.length; vi++) {
        const vReg = valRegs[vi] as string;
        const v = readStackAwareReg(state, vReg, arch);
        if (!ptrIsNonEscaping(state, v) && !regIsNonEscaping(state, vReg, arch)) continue;
        if (!strictlyLocal) {
          return violation(
            "illegal-memory-access",
            insn,
            "non-escaping pointer",
            `cannot store non-escaping stack or no_capture pointer from ${vReg} into non-stack memory`,
          );
        }
        // Spilling a non-escaping pointer into this routine's own local stack is allowed ONLY
        // when the spill slot is tracked verbatim (exact 8-byte `mov`/`str`/`stp` within cap),
        // so reloading it preserves non-escape tracking and cannot launder it to `top`.
        const dispDelta =
          arch.id === "linux-aarch64" && insn.writeback === "pre" && normBase === profile.stackReg
            ? -insn.stackDelta
            : 0;
        const resolved = resolveLocalStackAccess(state, access, dispDelta, profile, arch);
        const exactSlot =
          isTrackableSpillOp &&
          access.width === 8 &&
          access.index === null &&
          resolved !== null &&
          (resolved.kind === "exact_direct" || resolved.kind === "exact_indirect");
        let canTrack = false;
        if (exactSlot && resolved !== null && (resolved.kind === "exact_direct" || resolved.kind === "exact_indirect")) {
          const existing = state.frame.slots.get(resolved.range.hi);
          const alreadyTracked = existing !== undefined && existing.kind === "spill";
          const spillCount = countTrackedSpillSlots(
            state.frame.slots,
            (s) => s.kind === "spill" && s.value.tag === "saved",
          );
          canTrack = alreadyTracked || spillCount < MAX_TRACKED_SPILL_SLOTS;
        }
        if (!canTrack) {
          return violation(
            "illegal-memory-access",
            insn,
            "non-escaping pointer",
            `cannot store non-escaping stack or no_capture pointer from ${vReg} into an untracked local stack slot`,
          );
        }
      }
    }
  }

  // Refuse GPR -> vector/mask transfers of non-escaping pointers (prevents laundering through XMM/V regs).
  let writesVecOrMask = false;
  for (let wi = 0; wi < insn.writesRegs.length; wi++) {
    if (isVectorOrMaskRegName(insn.writesRegs[wi] as string, arch)) {
      writesVecOrMask = true;
      break;
    }
  }
  if (writesVecOrMask) {
    for (let ri = 0; ri < insn.readsRegs.length; ri++) {
      const r = insn.readsRegs[ri] as string;
      if (isVectorOrMaskRegName(r, arch)) continue;
      const nr = archNormalizeReg(arch, r);
      let isAddrReg = false;
      for (let mi = 0; mi < insn.memAccess.length; mi++) {
        const a = insn.memAccess[mi]!;
        if (
          (a.base !== null && archNormalizeReg(arch, a.base) === nr) ||
          (a.index !== null && archNormalizeReg(arch, a.index) === nr)
        ) {
          isAddrReg = true;
          break;
        }
      }
      if (isAddrReg) continue;
      const v = readStackAwareReg(state, r, arch);
      if (ptrIsNonEscaping(state, v) || regIsNonEscaping(state, r, arch)) {
        return violation(
          "illegal-memory-access",
          insn,
          "non-escaping pointer",
          `cannot transfer non-escaping stack or no_capture pointer from ${r} into a vector or mask register`,
        );
      }
    }
  }

  // Unconditionally refuse returning a non-escaping pointer (or tainted derivative) at `ret` (even without a contract).
  if (isReturnInsn(insn)) {
    const primaryVal = readStackAwareReg(state, arch.resultReg, arch);
    if (ptrIsNonEscaping(state, primaryVal) || regIsNonEscaping(state, arch.resultReg, arch)) {
      return violation(
        "return-value",
        insn,
        "non-escaping pointer",
        `cannot return a non-escaping stack or no_capture pointer in ${arch.resultReg}`,
      );
    }
    if (contract === null) {
      const secondaryReg = arch.id === "linux-aarch64" ? "x1" : "rdx";
      const secondaryVal = readStackAwareReg(state, secondaryReg, arch);
      if (ptrMayReferenceLocalStack(secondaryVal) || regIsNonEscaping(state, secondaryReg, arch)) {
        return violation(
          "return-value",
          insn,
          "non-escaping pointer",
          `cannot return a local stack pointer in ${secondaryReg}`,
        );
      }
    }
  }
  return null;
}

function stackProbeDepthForAccess(
  access: MemAccess,
  state: FlowState,
  profile: LeafProfile,
  arch: ArchDescriptor,
): { deepestMax: number; deepestMin: number; exact: boolean } | null {
  if (access.ripRelative || access.base === null) return null;
  const maxSpDepth = frameMaxSpDepth(state.frame);
  const minSpDepth = frameMinSpDepth(state.frame);
  if (access.base === profile.stackReg) {
    if (access.index === null) {
      return { deepestMax: maxSpDepth - access.disp, deepestMin: minSpDepth - access.disp, exact: true };
    }
    const zeroIndex = arch.id === "linux-aarch64" && (access.index === "xzr" || access.index === "wzr");
    let idxLo = 0;
    let idxHi = 0;
    if (!zeroIndex) {
      const idxReg = archGprIndex(arch, access.index);
      const idxVal = idxReg >= 0 ? (state.regs[idxReg] as RegVal) : topVal();
      if (!isInt(idxVal) || idxVal.hi * access.scale > MAX_TRACKED) {
        return { deepestMax: maxSpDepth, deepestMin: 0, exact: false };
      }
      idxLo = idxVal.lo;
      idxHi = idxVal.hi;
    }
    return {
      deepestMax: maxSpDepth - (access.disp + idxLo * access.scale),
      deepestMin: minSpDepth - (access.disp + idxHi * access.scale),
      exact: idxLo === idxHi,
    };
  }
  let effIndexName: string | null = access.index;
  const rawBaseIdx = archGprIndex(arch, access.base);
  let baseValue: RegVal = rawBaseIdx >= 0 ? (state.regs[rawBaseIdx] as RegVal) : topVal();
  const indexIsWholeRegister =
    access.index !== null && archNormalizeReg(arch, access.index) === access.index;
  if (
    !isPtr(baseValue) &&
    access.scale === 1 &&
    !access.indexSigned32 &&
    access.index !== null &&
    indexIsWholeRegister
  ) {
    const rawIdxIdx = archGprIndex(arch, access.index);
    const rawIdxVal: RegVal = rawIdxIdx >= 0 ? (state.regs[rawIdxIdx] as RegVal) : topVal();
    if (isPtr(rawIdxVal) && isInt(baseValue)) {
      effIndexName = access.base;
      baseValue = rawIdxVal;
    }
  }
  if (!ptrMayReferenceLocalStack(baseValue)) return null;
  const ptr = baseValue as PtrVal;
  let offLo = ptr.offLo + access.disp;
  let offHi = ptr.offHi + access.disp;
  if (effIndexName !== null) {
    const zeroIndex = arch.id === "linux-aarch64" && (effIndexName === "xzr" || effIndexName === "wzr");
    if (!zeroIndex) {
      const idxReg = archGprIndex(arch, effIndexName);
      const idxVal = idxReg >= 0 ? (state.regs[idxReg] as RegVal) : topVal();
      if (!isInt(idxVal) || idxVal.hi * access.scale > MAX_TRACKED) {
        return { deepestMax: maxSpDepth, deepestMin: 0, exact: false };
      }
      offLo = ptr.offLo + idxVal.lo * access.scale + access.disp;
      offHi = ptr.offHi + idxVal.hi * access.scale + access.disp;
    }
  }
  return { deepestMax: -offLo, deepestMin: -offHi, exact: ptrIsLocalStackOnly(ptr) && offLo === offHi };
}

export function checkStackProbes(
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  states: readonly FlowState[],
  profile: LeafProfile,
  arch: ArchDescriptor,
  callTargets: ReadonlyMap<number, CallTarget>,
  callCtx: CallContext | null,
  calleeStackMemo: Map<string, number>,
): Violation | null {
  if (insns.length === 0) return null;

  // Fast path: if no reachable memory access or call can exceed one OS guard page below
  // entry SP (including worst-case dynamic alignment slack and aligned-frame allocation),
  // no guard-page skip is possible.
  let needsProbeCheck = false;
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    const state = states[i] as FlowState;
    const maxSpDepth = frameMaxSpDepth(state.frame);
    if (insn.opName !== "lea" && insn.opClass !== "lea") {
      for (let m = 0; m < insn.memAccess.length; m++) {
        const access = insn.memAccess[m]!;
        const probe = stackProbeDepthForAccess(access, state, profile, arch);
        if (probe === null) continue;
        if (probe.deepestMax > OS_STACK_GUARD_PAGE_BYTES) {
          needsProbeCheck = true;
          break;
        }
      }
      if (needsProbeCheck) break;
    }
    if (insn.opClass === "call") {
      const target = callTargets.get(insn.offset);
      const calleeStack = target !== undefined ? cumulativeCalleeStackBytes(target, callCtx, calleeStackMemo) : 0;
      const callHorizon =
        maxSpDepth +
        arch.callReturnPushBytes +
        (arch.callReturnPushBytes === 0 ? Math.min(calleeStack, OS_STACK_GUARD_PAGE_BYTES) : 0);
      if (callHorizon > OS_STACK_GUARD_PAGE_BYTES) {
        needsProbeCheck = true;
        break;
      }
    }
  }
  if (!needsProbeCheck) return null;

  // Forward must-dataflow over the CFG (meet = Math.min) tracking the deepest stack offset
  // below entry SP guaranteed to have been touched on EVERY path reaching each instruction.
  const probedIn: (number | null)[] = new Array<number | null>(insns.length).fill(null);
  probedIn[0] = 0;
  const worklist: number[] = [0];
  let steps = 0;
  const stepCap = insns.length * 64 + 1024;

  while (worklist.length > 0) {
    steps += 1;
    if (steps > stepCap) {
      return violation(
        "stack-imbalance",
        insns[0] ?? null,
        "stack guard-page probe",
        "stack-probe verification exceeded its deterministic work budget",
      );
    }
    const idx = worklist.pop() as number;
    let curProbed = probedIn[idx] as number;
    const insn = insns[idx] as DecodedInsn;
    const state = states[idx] as FlowState;
    const maxSpDepth = frameMaxSpDepth(state.frame);
    const minSpDepth = frameMinSpDepth(state.frame);

    // `lea` computes an address without touching memory and never probes a stack page.
    // Masked EVEX accesses (`evexMask` 1..7) suppress faults when the mask is zero, so
    // they must still satisfy the guard-page check when active but cannot advance `curProbed`.
    if (insn.opName !== "lea" && insn.opClass !== "lea") {
      const mayFaultSuppress = insn.evexMask !== undefined && insn.evexMask !== 0;
      for (let m = 0; m < insn.memAccess.length; m++) {
        const access = insn.memAccess[m]!;
        const probe = stackProbeDepthForAccess(access, state, profile, arch);
        if (probe === null) continue;
        if (probe.deepestMax > 0) {
          if (probe.deepestMax - curProbed > OS_STACK_GUARD_PAGE_BYTES) {
            return violation(
              "stack-imbalance",
              insn,
              "stack guard-page probe",
              `stack access at depth ${String(probe.deepestMax)} B skips past an unprobed ${String(OS_STACK_GUARD_PAGE_BYTES)}-byte OS stack guard page (last probed depth ${String(curProbed)} B); probe each ${String(OS_STACK_GUARD_PAGE_BYTES)}-byte page sequentially`,
            );
          }
          if (!mayFaultSuppress && probe.exact && probe.deepestMin > curProbed) {
            curProbed = probe.deepestMin;
          }
        }
      }
    }

    if (insn.opClass === "call") {
      const target = callTargets.get(insn.offset);
      const calleeStack = target !== undefined ? cumulativeCalleeStackBytes(target, callCtx, calleeStackMemo) : 0;
      const callReturnDepthMax = maxSpDepth + arch.callReturnPushBytes;
      const callReturnDepthMin = minSpDepth + arch.callReturnPushBytes;
      if (callReturnDepthMax - curProbed > OS_STACK_GUARD_PAGE_BYTES) {
        return violation(
          "stack-imbalance",
          insn,
          "stack guard-page probe",
          `call at stack depth ${String(callReturnDepthMax)} B skips past an unprobed ${String(OS_STACK_GUARD_PAGE_BYTES)}-byte OS stack guard page (last probed depth ${String(curProbed)} B); probe the local frame before calling`,
        );
      }
      if (arch.callReturnPushBytes > 0 && callReturnDepthMin > curProbed) {
        curProbed = callReturnDepthMin;
      }
      if (arch.callReturnPushBytes === 0 && calleeStack > 0) {
        const calleeFirstStep = Math.min(calleeStack, OS_STACK_GUARD_PAGE_BYTES);
        if (maxSpDepth + calleeFirstStep - curProbed > OS_STACK_GUARD_PAGE_BYTES) {
          return violation(
            "stack-imbalance",
            insn,
            "stack guard-page probe",
            `call at stack depth ${String(maxSpDepth)} B into callee needing ${String(calleeStack)} B can skip past an unprobed ${String(OS_STACK_GUARD_PAGE_BYTES)}-byte OS stack guard page (last probed depth ${String(curProbed)} B); probe the local frame before calling`,
          );
        }
      }
    }

    const succs = cfg.succ[idx] as readonly number[];
    for (let s = 0; s < succs.length; s++) {
      const succ = succs[s] as number;
      const prev = probedIn[succ];
      if (prev === undefined || prev === null || curProbed < prev) {
        probedIn[succ] = curProbed;
        worklist.push(succ);
      }
    }
  }
  return null;
}

function verifyStructureCore(
  insns: readonly DecodedInsn[],
  byteLength: number,
  profile: LeafProfile,
  callCtx: CallContext | null = null,
  contract: RoutineContract | null = null,
  /** Spans, sorted by start, that approved exceptions cover, and where waived sites go. */
  waiverWindows: readonly WaiverWindow[] | null = null,
  waivedSites: WaivedSite[] | null = null,
  jumpTableCtx: JumpTableContext | null = null,
  stepInsn: StepInsnFn = applyInsn,
  abiCtx: ForeignAbiVerifyContext | null = null,
  allowedSyscalls: AllowedRangeSyscalls | null = null,
): StructureResult {
  if (contract !== null) {
    let hasNoCapture = false;
    for (let pi = 0; pi < contract.abi.params.length; pi++) {
      const p = contract.abi.params[pi]!;
      if ((p.kind === "ptr" || p.kind === "struct_ptr") && p.no_capture === true) {
        hasNoCapture = true;
        break;
      }
    }
    if (
      hasNoCapture &&
      (contract.allowed_entry_offsets.length !== 1 || contract.allowed_entry_offsets[0] !== 0)
    ) {
      return violation(
        "contract-violation",
        insns[0] ?? null,
        "non-escaping pointer",
        "no_capture requires allowed_entry_offsets to be [0] (interior entry points are not supported)",
      );
    }
  }
  const solved = structureStates(
    insns,
    byteLength,
    profile,
    callCtx,
    contract,
    jumpTableCtx,
    stepInsn,
    abiCtx,
    allowedSyscalls,
  );
  if (solved.ok === false) {
    return solved;
  }
  const states = solved.states;
  const callTargets = solved.callTargets;
  const tailSet = solved.tailCallOffsets;
  const tailCallTargets = solved.tailCallTargets;
  const arch = archById(profile.target) ?? DEFAULT_ARCH;
  if (abiCtx !== null) {
    profile = {
      ...profile,
      calleeSaved: mergeForeignPreservedRegs(profile, abiCtx, arch),
      calleeSavedSimd: abiCtx.preservedSimdRegs !== undefined ? abiCtx.preservedSimdRegs : profile.calleeSavedSimd,
      redZoneBytes: abiCtx.redZoneBytes !== undefined ? abiCtx.redZoneBytes : profile.redZoneBytes,
    };
  }
  let maxStackBytes = 0;
  let maxOwnFrameBytes = 0;
  let branches = 0;
  let calls = 0;
  const calleeSavedUsed = new Set<string>();
  const windows: readonly WaiverWindow[] = waiverWindows ?? [];
  const cursor: WaiverCursor = {
    index: 0,
    work: 4 * (insns.length + windows.length) + 64,
    exhausted: false,
  };
  const calleeStackMemo = new Map<string, number>();
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    const state = states[i] as FlowState;
    const frameBytes = state.frame.frameAlloc;
    if (frameBytes > maxStackBytes) {
      maxStackBytes = frameBytes;
    }
    if (frameBytes > maxOwnFrameBytes) {
      maxOwnFrameBytes = frameBytes;
    }
    const tailTarget = tailCallTargets.get(insn.offset);
    if (insn.opClass === "call") {
      calls += 1;
      const ownAtCall = frameBytes + arch.callReturnPushBytes;
      if (ownAtCall > maxOwnFrameBytes) {
        maxOwnFrameBytes = ownAtCall;
      }
      const target = callTargets.get(insn.offset);
      if (target !== undefined && !solved.recursiveTargetIds.has(target.rangeId)) {
        const calleeStack = cumulativeCalleeStackBytes(target, callCtx, calleeStackMemo);
        const alignSlack = callStackAlignmentSlack(frameBytes, arch.callReturnPushBytes, target.contract.abi.stack_align);
        const callDepth = frameBytes + arch.callReturnPushBytes + alignSlack + calleeStack;
        if (callDepth > maxStackBytes) {
          maxStackBytes = callDepth;
        }
      }
    } else if (tailTarget !== undefined) {
      calls += 1;
      const tailRes = applyTailCallContract(state, insn, tailTarget, profile, contract, { callCtx, jumpTableCtx });
      if (tailRes.ok === false) {
        return tailRes.violation;
      }
      const tailStack = cumulativeCalleeStackBytes(tailTarget, callCtx, calleeStackMemo);
      if (!solved.recursiveTargetIds.has(tailTarget.rangeId) && tailStack > maxStackBytes) {
        maxStackBytes = tailStack;
      }
    } else if (insn.branchTarget !== null || insn.opClass === "jmp_indirect") {
      branches += 1;
    }
    for (const written of insn.writesRegs) {
      const reg = archNormalizeReg(arch, written);
      if (profile.calleeSaved.indexOf(reg) >= 0) {
        calleeSavedUsed.add(reg);
      }
    }
    const rodata = jumpTableCtx !== null ? null : rodataSegment(contract, byteLength);
    if (arch.id === "linux-aarch64" && insn.opClass === "adr" && !solved.certifiedLeaOffsets.has(insn.offset)) {
      return violation(
        "opcode-not-allowed",
        insn,
        "PC-relative address formation",
        `${insn.opName}: PC-relative address formation is only allowed as part of a certified constant jump table`,
      );
    }
    if (insn.opName === "lea" && !solved.certifiedLeaOffsets.has(insn.offset)) {
      /* `lea` computes an address without touching memory, so it is not a dereference
       * and the load that follows is checked on its own. A RIP-relative operand may only
       * name the pinned constant segment (or, for an ELF image, a verified read-only
       * PT_LOAD segment), and an absolute one is refused. */
      let leaProblem: string | null = null;
      for (const access of insn.memAccess) {
        if (access.ripRelative) {
          if (jumpTableCtx !== null) {
            const targetVa = jumpTableCtx.codeVa + insn.offset + insn.length + access.disp;
            let covered = false;
            for (let r = 0; r < jumpTableCtx.roRegions.length; r++) {
              const reg = jumpTableCtx.roRegions[r]!;
              if (targetVa >= reg.va && targetVa <= reg.va + reg.bytes.length) {
                covered = true;
                break;
              }
            }
            if (!covered) {
              leaProblem = `this RIP-relative address 0x${targetVa.toString(16)} leaves every verified read-only segment`;
              break;
            }
            continue;
          }
          const target = insn.offset + insn.length + access.disp;
          if (rodata === null || target < rodata.base || target > rodata.end) {
            leaProblem = "this RIP-relative address leaves the pinned read-only constant segment";
            break;
          }
          continue;
        }
        // Scaled-index-only LEA (`lea rdx, [rdi*8 + disp]`) performs pure integer arithmetic
        // without dereferencing memory or materializing an absolute address; only base-less
        // AND index-less LEA (`lea rax, [disp32]`) is absolute addressing.
        if (access.base === null && access.index === null) {
          leaProblem = "absolute addressing is not part of the leaf contract";
          break;
        }
      }
      if (leaProblem !== null) {
        const window = waiverAt(windows, cursor, insn);
        if (cursor.exhausted) {
          return violation("exception-budget-exceeded", insn, "waivers", "the waiver index is past its work budget");
        }
        if (window === null) {
          return violation("illegal-memory-access", insn, "memory access", leaProblem);
        }
        if (waivedSites !== null) {
          waivedSites.push({
            offset: insn.offset,
            length: insn.length,
            code: "illegal-memory-access",
            message: leaProblem,
            bytesHex: insn.bytesHex,
            exceptionId: window.exceptionId,
          });
        }
      }
    }
    if (
      insn.memAccess.length > 0 &&
      insn.opName !== "push" &&
      insn.opName !== "pop" &&
      insn.opName !== "lea" &&
      !solved.certifiedLoadOffsets.has(insn.offset)
    ) {
      const missingMeta = checkRequiredAlignMeta(insn);
      if (missingMeta !== null) {
        return violation("decoder-missing-align", insn, "memory alignment metadata", missingMeta);
      }
      const problem = checkAccessWithCode(
        insn,
        state,
        profile,
        rodata,
        arch,
        jumpTableCtx,
        abiCtx,
        solved.callerStack ?? null,
      );
      if (problem !== null) {
        if (problem.unwaivable === true) {
          return violation(problem.code, insn, "memory access", problem.message);
        }
        /* An approved exception waives the violation it covers, at the instruction it was
         * reviewed at. Every other instruction is still checked in this same pass, so a
         * later access the exception does not cover is found and fails the range. */
        const window = waiverAt(windows, cursor, insn);
        if (cursor.exhausted) {
          return violation("exception-budget-exceeded", insn, "waivers", "the waiver index is past its work budget");
        }
        if (window === null) {
          return violation(problem.code, insn, "memory access", problem.message);
        }
        if (waivedSites !== null) {
          waivedSites.push({
            offset: insn.offset,
            length: insn.length,
            code: problem.code,
            message: problem.message,
            bytesHex: insn.bytesHex,
            exceptionId: window.exceptionId,
          });
        }
      }
      // Architectural alignment is non-waivable: checked even when bounds were waived.
      const alignProblem = checkAccessAlignment(insn, state, profile, rodata, arch, jumpTableCtx);
      if (alignProblem !== null) {
        return violation("unaligned-memory-access", insn, "memory alignment", alignProblem);
      }
    }
    const escapeViolation = checkNonEscapeInsn(insn, state, profile, arch, contract);
    if (escapeViolation !== null) {
      return escapeViolation;
    }
    if (abiCtx !== null && abiCtx.requireXmm15ZeroAtRet === true && isReturnInsn(insn)) {
      if (state.frame.xmm15Dirty !== false) {
        return violation(
          "abi-violation",
          insn,
          "go-internal xmm15 zero register",
          "xmm15 is not proven zero at this return under go-internal ABI",
        );
      }
    }
    if (contract !== null && isReturnInsn(insn)) {
      const returned = checkContractReturns(contract, state, insn, profile);
      if (returned !== null) {
        return returned;
      }
    }
  }

  if (arch.id === "linux-aarch64") {
    const pacErr = checkArm64PacPairing(insns, solved.cfg, states.map((s) => s !== null));
    if (pacErr !== null) {
      return pacErr;
    }
  }

  const probeErr = checkStackProbes(insns, solved.cfg, states, profile, arch, callTargets, callCtx, calleeStackMemo);
  if (probeErr !== null) {
    return probeErr;
  }

  if (solved.recursiveStackBytes > maxStackBytes) {
    maxStackBytes = solved.recursiveStackBytes;
  }

  const facts: LeafFacts = {
    bytes: byteLength,
    instructions: insns.length,
    loops: solved.loops,
    stackBytes: maxStackBytes,
    calleeSavedUsed: Array.from(calleeSavedUsed).sort(),
    branches,
    calls,
  };
  if (solved.maxRecursionDepth > 0) {
    facts.maxRecursionDepth = solved.maxRecursionDepth;
  }
  if (solved.jumpTables.length > 0) {
    facts.jumpTables = solved.jumpTables.length;
    const allTargets: number[] = [];
    for (let t = 0; t < solved.jumpTables.length; t++) {
      const tbl = solved.jumpTables[t] as CertifiedJumpTable;
      for (let k = 0; k < tbl.targetOffsets.length; k++) {
        const off = tbl.targetOffsets[k] as number;
        if (allTargets.indexOf(off) < 0) allTargets.push(off);
      }
    }
    allTargets.sort((a, b) => a - b);
    facts.jumpTableTargets = allTargets;
  }
  if (calls > 0) {
    facts.ownFrameBytes = maxOwnFrameBytes;
  }
  if (solved.recursionEdgeWitnesses.length > 0) {
    facts.recursionEdgeWitnesses = solved.recursionEdgeWitnesses;
  }
  return { ok: true, facts, states, tailCallOffsets: tailSet ?? undefined };
}
