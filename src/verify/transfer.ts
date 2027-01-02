/**
 * Instruction semantics as abstract transfer functions, plus the forward fixpoint.
 *
 * Every rule over-approximates what the hardware does. Where a rule would have to
 * guess (a partial-register write onto an unknown value, an unavailable width, an
 * unsupported operand shape) it drops the value to `top`, which makes every later
 * proof about that register fail closed.
 */
import type { RoutineContract } from "../catalog/schema.ts";
import { DEFAULT_ARCH, archById, archGprIndex, archNormalizeReg, type ArchDescriptor } from "../arch/descriptor.ts";
import type { Arm64OperandModifier, DecodedInsn, MemAccess, OperandWidth } from "../arch/insn.ts";
import { applyCallContract, type CallSiteVerifyEnv, type CallTarget } from "./calls.ts";
import { dominates, type Cfg, type Violation } from "./cfg.ts";
import {
  andMaskRounding,
  defaultEntryStackResidue,
  isPow2Align,
  isValidTestAlignMask,
  pow2AlignOfConst,
} from "./align.ts";
import { negateCondition, normalizeCond, signedCondAsUnsigned, unsignedCond } from "./cond.ts";
import {
  restoreX64StringPreservedWalks,
  stepDirectionFlagZero,
  stepX64StringFlow,
} from "./x64-string-bounds.ts";
import {
  MAX_ALIGN,
  MAX_WALK_COEFF,
  SINT32_MIN,
  SINT64_MIN,
  WALK_CAP,
  activeFrameOffset,
  activeFrameSlots,
  clearSimdRegDirty,
  isSimdRegDirty,
  markSimdRegDirty,
  readFrameSavedSimdInterval,
  setFrameSavedSimdInterval,
  withScaledUpper,
  type ScaledUpperLen,
  addRegBound,
  addRegDiff,
  addRegSumLen,
  addSignedVals,
  assertNever,
  clearRegRelationsFor,
  clobberAllSpillSlots,
  clobberBelowRsp,
  clobberStraddlingSpillSlots,
  effectiveNonZeroWidth,
  findRegBound,
  findRegBoundEntry,
  findRegDiff,
  invalidateLocalStackAliasesBelowRsp,
  invalidateLocalStackAliasesInDepthRange,
  invalidateOverlappingSpillSlots,
  isInLiveStackFrame,
  isTrackableStackInterval,
  joinFrameAllocHighWater,
  localStackDepthRange,
  normalizeState,
  normalizeStateInPlace,
  MAX_TRACKED,
  WIDEN_CAP,
  addWalk,
  copyState,
  emptyFrame,
  equalState,
  equalWalks,
  evalWalkInterval,
  findRegionState,
  flagsMention,
  frameAccessRange,
  readFrameSpillInterval,
  sanitizeMultiBasePtr,
  sanitizeSpillValue,
  setFrameSavedRegSlot,
  setFrameSpillInterval,
  gcdAlign,
  intVal,
  isInt,
  isLength,
  isPtr,
  isSInt,
  isSyntheticRoRegionId,
  joinState,
  joinVal,
  markWritten,
  negSignedVal,
  noWritten,
  sext32To64Val,
  shiftSIntVal,
  shrConstVal,
  sintMax,
  sintMin,
  sintVal,
  stackPtrVal,
  withNonZeroWidth,
  type NonZeroWidth,
  type IntVal,
  type PtrVal,
  type RegBound,
  type RegDiff,
  type RegSumLen,
  type SIntVal,
  type SIntWidth,
  type StackByteInterval,
  ptrAbsAlign,
  ptrBases,
  ptrIsAmbiguous,
  ptrIsLocalStackOnly,
  ptrIsNonEscaping,
  ptrMayReferenceLocalStack,
  ptrOffAlign,
  ptrVal,
  ptrWalking,
  provePtrSubSliceInRegion,
  regIdxIsNonEscaping,
  regIndex,
  regIsNonEscaping,
  regionLength,
  regionWritable,
  restoreEntry,
  setRegNonEscaping,
  shiftWalks,
  slotIsNonEscaping,
  stateLeq,
  tightenLowerRel,
  tightenUpperRel,
  topVal,
  valLeq,
  widenState,
  type CmpOperand,
  type FlagFact,
  type FlowState,
  type FrameSlot,
  type FrameState,
  type RegCap,
  type RegVal,
  type Walk,
  type WidenThresholds,
} from "./domain.ts";
import { ARM64_CALLEE_SAVED_SIMD } from "./isa-arm64.ts";
import { type LeafProfile } from "./isa-profile.ts";
import {
  classifySyscallMemoryEffect,
  isPointerFreeSetsockoptOption,
  type AllowedRangeSyscalls,
  type SyscallMemOp,
} from "./syscalls.ts";

export type Transition = { ok: true; state: FlowState } | { ok: false; violation: Violation };

export type StepInsnFn = (
  state: FlowState,
  insn: DecodedInsn,
  profile: LeafProfile,
  callTargets?: ReadonlyMap<number, CallTarget> | null,
  callerContract?: RoutineContract | null,
  walkHints?: WalkHintTable | null,
  allowedSyscalls?: AllowedRangeSyscalls | null,
  callSiteEnv?: CallSiteVerifyEnv | null,
) => Transition;

const X64_SYSCALL_ARG_REGS: readonly string[] = ["rdi", "rsi", "rdx", "r10", "r8", "r9"];
const ARM64_SYSCALL_ARG_REGS: readonly string[] = ["x0", "x1", "x2", "x3", "x4", "x5"];

function syscallPtrWalkBounds(
  state: FlowState,
  value: PtrVal,
  related: boolean,
  scale: number,
  bias: number,
): { offLo: number; offHi: number; maxOffMinusLen: number | null } {
  let offLo = value.offLo;
  let offHi = value.offHi;
  let maxOffMinusLen =
    related && scale === 1 && value.maxOffMinusLen !== null ? value.maxOffMinusLen - bias : null;
  for (let wi = 0; wi < value.walks.length; wi++) {
    const walk = value.walks[wi] as Walk;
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
    const interval = evalWalkInterval(walk, counter, state.lenLo, state.lenHi);
    if (interval === null) {
      continue;
    }
    if (walk.coeff > 0) {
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
    if (interval.lo > offLo) offLo = interval.lo;
    if (interval.hi < offHi) offHi = interval.hi;
  }
  return { offLo, offHi, maxOffMinusLen };
}

const SYSCALL_PATH_MAX_BYTES = 4096;
const SYSCALL_SOCKADDR_STORAGE_BYTES = 128;
const SYSCALL_SOCKLEN_BYTES = 4;

function isConstZeroInt(val: RegVal): boolean {
  return isInt(val) && val.lo === 0 && val.hi === 0;
}

function checkSyscallRegionDrivers(
  state: FlowState,
  arch: ArchDescriptor,
  insn: DecodedInsn,
  syscallName: string,
  base: string,
  related: boolean,
): Violation | null {
  const declared = findRegionState(state, base);
  if (declared !== null && related) {
    for (let d = 1; d < declared.drivers.length; d++) {
      const driver = declared.drivers[d] as string;
      if (driver === state.lengthRegion) {
        continue;
      }
      const index = archGprIndex(arch, driver);
      const other = index < 0 ? null : (state.regs[index] as RegVal);
      if (other === null || !isLength(other)) {
        return bad(
          "illegal-memory-access",
          insn,
          "memory bounds",
          `syscall ${syscallName}: region "${base}" is measured by ${driver}, which is not proven equal to the length variable`,
        );
      }
    }
  } else if (declared !== null && declared.drivers.length > 0) {
    const driver = declared.drivers[0] as string;
    return bad(
      "illegal-memory-access",
      insn,
      "memory bounds",
      `syscall ${syscallName}: region "${base}" is measured by ${driver}, which is not proven equal to the length variable`,
    );
  }
  return null;
}

function parseRoDataSegIndex(candidateBase: string): number {
  const prefix = "rodata#seg";
  if (!candidateBase.startsWith(prefix)) return -1;
  const idxText = candidateBase.slice(prefix.length);
  if (idxText.length === 0) return -1;
  let value = 0;
  for (let i = 0; i < idxText.length; i++) {
    const code = idxText.charCodeAt(i);
    if (code < 48 || code > 57) return -1;
    value = value * 10 + (code - 48);
  }
  return value;
}

function hasProvenSyscallRodataNul(
  candidateBase: string,
  offLo: number,
  offHi: number,
  callSiteEnv: CallSiteVerifyEnv | null,
): boolean {
  const jumpTableCtx = callSiteEnv !== null ? callSiteEnv.jumpTableCtx : null;
  if (jumpTableCtx === null || offLo < 0 || offLo > offHi) return false;
  const segIdx = parseRoDataSegIndex(candidateBase);
  if (segIdx < 0 || segIdx >= jumpTableCtx.roRegions.length) return false;
  const seg = jumpTableCtx.roRegions[segIdx];
  if (seg === undefined || offHi >= seg.bytes.length) return false;
  const limit = Math.min(seg.bytes.length, offLo + SYSCALL_PATH_MAX_BYTES);
  for (let i = offHi; i < limit; i++) {
    if ((seg.bytes[i] as number) === 0) return true;
  }
  return false;
}
function checkSyscallBuffer(
  state: FlowState,
  arch: ArchDescriptor,
  insn: DecodedInsn,
  syscallName: string,
  bufArg: number,
  lenArg: number,
  requireWritable: boolean,
  nullable: boolean = false,
): Violation | null {
  const argRegs = arch.id === "linux-aarch64" ? ARM64_SYSCALL_ARG_REGS : X64_SYSCALL_ARG_REGS;
  const bufName = argRegs[bufArg];
  const lenName = argRegs[lenArg];
  if (bufName === undefined || lenName === undefined) {
    return bad(
      "illegal-memory-access",
      insn,
      "memory bounds",
      `syscall ${syscallName}: invalid buffer argument descriptor`,
    );
  }
  const bufIdx = archGprIndex(arch, bufName);
  const lenIdx = archGprIndex(arch, lenName);
  if (bufIdx < 0 || lenIdx < 0) {
    return bad(
      "illegal-memory-access",
      insn,
      "memory bounds",
      `syscall ${syscallName}: missing buffer argument register`,
    );
  }
  const bufVal = state.regs[bufIdx] as RegVal;
  if (nullable && isConstZeroInt(bufVal)) {
    return null;
  }
  const lenVal = state.regs[lenIdx] as RegVal;
  if (!isPtr(bufVal)) {
    return bad(
      "illegal-memory-access",
      insn,
      "memory bounds",
      `syscall ${syscallName}: buffer pointer ${bufName} is not a proven pointer to a declared region`,
    );
  }
  if (bufVal.nullable && !nullable) {
    return bad(
      "illegal-memory-access",
      insn,
      "memory bounds",
      `syscall ${syscallName}: buffer pointer ${bufName} may be the null pointer`,
    );
  }
  if (!isInt(lenVal) || lenVal.lo < 0 || lenVal.hi > MAX_TRACKED) {
    return bad(
      "illegal-memory-access",
      insn,
      "memory bounds",
      `syscall ${syscallName}: buffer length ${lenName} is not a proven non-negative bounded integer`,
    );
  }
  const bases = ptrBases(bufVal);
  if (bases.length === 0) {
    return bad(
      "illegal-memory-access",
      insn,
      "memory bounds",
      `syscall ${syscallName}: buffer pointer ${bufName} has no declared region base`,
    );
  }
  for (let i = 0; i < bases.length; i++) {
    const base = bases[i] as string;
    const region = regionLength(state, base, arch);
    if (region === null) {
      return bad(
        "illegal-memory-access",
        insn,
        "memory bounds",
        `syscall ${syscallName}: buffer pointer ${bufName} points into region "${base}", which has no declared span`,
      );
    }
    if (requireWritable && !regionWritable(state, base)) {
      return bad(
        "illegal-memory-access",
        insn,
        "memory bounds",
        `syscall ${syscallName}: buffer pointer ${bufName} requires writable access, but region "${base}" is read-only`,
      );
    }
    const driverErr = checkSyscallRegionDrivers(state, arch, insn, syscallName, base, region.related);
    if (driverErr !== null) return driverErr;

    const subSlice = provePtrSubSliceInRegion(
      state,
      bufVal,
      base,
      region,
      lenVal.lo,
      lenVal.hi,
      lenVal.maxMinusLen,
      lenIdx,
      1,
      0,
    );
    if (!subSlice.ok) {
      const walked = subSlice.walked;
      if (subSlice.kind === "unreachable") {
        return bad(
          "illegal-memory-access",
          insn,
          "memory bounds",
          `syscall ${syscallName}: buffer pointer ${bufName} has no reachable offset inside region "${base}"`,
        );
      }
      if (subSlice.kind === "underflow") {
        return bad(
          "illegal-memory-access",
          insn,
          "memory bounds",
          `syscall ${syscallName}: buffer pointer ${bufName} starts before region "${base}"`,
        );
      }
      if (subSlice.kind === "capacity") {
        const endHi = walked.offHi + lenVal.hi;
        return bad(
          "illegal-memory-access",
          insn,
          "memory bounds",
          `syscall ${syscallName}: buffer [${String(walked.offLo)}, ${String(endHi)}) can exceed region "${base}" capacity (${String(region.lenHi)})`,
        );
      }
      return bad(
        "illegal-memory-access",
        insn,
        "memory bounds",
        `syscall ${syscallName}: buffer (${bufName}, ${lenName}) is not proven to stay inside region "${base}"`,
      );
    }
  }
  return null;
}

function checkSyscallFixed(
  state: FlowState,
  arch: ArchDescriptor,
  insn: DecodedInsn,
  syscallName: string,
  ptrArg: number,
  bytes: number,
  arm64Bytes: number | undefined,
  requireWritable: boolean,
  nullable: boolean = false,
): Violation | null {
  const argRegs = arch.id === "linux-aarch64" ? ARM64_SYSCALL_ARG_REGS : X64_SYSCALL_ARG_REGS;
  const ptrName = argRegs[ptrArg];
  if (ptrName === undefined) {
    return bad(
      "illegal-memory-access",
      insn,
      "memory bounds",
      `syscall ${syscallName}: invalid pointer argument descriptor`,
    );
  }
  const ptrIdx = archGprIndex(arch, ptrName);
  if (ptrIdx < 0) {
    return bad(
      "illegal-memory-access",
      insn,
      "memory bounds",
      `syscall ${syscallName}: missing pointer argument register`,
    );
  }
  const ptrVal = state.regs[ptrIdx] as RegVal;
  if (nullable && isConstZeroInt(ptrVal)) {
    return null;
  }
  if (!isPtr(ptrVal)) {
    return bad(
      "illegal-memory-access",
      insn,
      "memory bounds",
      `syscall ${syscallName}: pointer ${ptrName} is not a proven pointer to a declared region`,
    );
  }
  if (ptrVal.nullable && !nullable) {
    return bad(
      "illegal-memory-access",
      insn,
      "memory bounds",
      `syscall ${syscallName}: pointer ${ptrName} may be the null pointer`,
    );
  }
  const byteCount = arch.id === "linux-aarch64" && arm64Bytes !== undefined ? arm64Bytes : bytes;
  const bases = ptrBases(ptrVal);
  if (bases.length === 0) {
    return bad(
      "illegal-memory-access",
      insn,
      "memory bounds",
      `syscall ${syscallName}: pointer ${ptrName} has no declared region base`,
    );
  }
  for (let i = 0; i < bases.length; i++) {
    const base = bases[i] as string;
    const region = regionLength(state, base, arch);
    if (region === null) {
      return bad(
        "illegal-memory-access",
        insn,
        "memory bounds",
        `syscall ${syscallName}: pointer ${ptrName} points into region "${base}", which has no declared span`,
      );
    }
    if (requireWritable && !regionWritable(state, base)) {
      return bad(
        "illegal-memory-access",
        insn,
        "memory bounds",
        `syscall ${syscallName}: pointer ${ptrName} requires writable access, but region "${base}" is read-only`,
      );
    }
    const driverErr = checkSyscallRegionDrivers(state, arch, insn, syscallName, base, region.related);
    if (driverErr !== null) return driverErr;

    const walked = syscallPtrWalkBounds(state, ptrVal, region.related, region.scale, region.bias);
    if (walked.offLo > walked.offHi) {
      return bad(
        "illegal-memory-access",
        insn,
        "memory bounds",
        `syscall ${syscallName}: pointer ${ptrName} has no reachable offset inside region "${base}"`,
      );
    }
    if (walked.offLo < 0) {
      return bad(
        "illegal-memory-access",
        insn,
        "memory bounds",
        `syscall ${syscallName}: pointer ${ptrName} starts before region "${base}"`,
      );
    }
    const endHi = walked.offHi + byteCount;
    if (!Number.isSafeInteger(endHi) || endHi > region.lenHi) {
      return bad(
        "illegal-memory-access",
        insn,
        "memory bounds",
        `syscall ${syscallName}: fixed ${String(byteCount)}-byte access [${String(walked.offLo)}, ${String(endHi)}) via ${ptrName} can exceed region "${base}" capacity (${String(region.lenHi)})`,
      );
    }
    const unitScale = region.scale === 1 && region.bias === 0;
    const guardedByLenLo = endHi <= region.lenLo;
    const guardedByPtrRel =
      region.related &&
      unitScale &&
      walked.maxOffMinusLen !== null &&
      Number.isSafeInteger(walked.maxOffMinusLen + byteCount) &&
      walked.maxOffMinusLen + byteCount <= 0;
    if (!guardedByLenLo && !guardedByPtrRel) {
      return bad(
        "illegal-memory-access",
        insn,
        "memory bounds",
        `syscall ${syscallName}: fixed ${String(byteCount)}-byte access via ${ptrName} is not proven to stay inside region "${base}"`,
      );
    }
  }
  return null;
}

function checkSyscallCstr(
  state: FlowState,
  arch: ArchDescriptor,
  insn: DecodedInsn,
  syscallName: string,
  ptrArg: number,
  nullable: boolean,
  callSiteEnv: CallSiteVerifyEnv | null,
): Violation | null {
  const argRegs = arch.id === "linux-aarch64" ? ARM64_SYSCALL_ARG_REGS : X64_SYSCALL_ARG_REGS;
  const ptrName = argRegs[ptrArg];
  if (ptrName === undefined) {
    return bad(
      "illegal-memory-access",
      insn,
      "memory bounds",
      `syscall ${syscallName}: invalid pathname argument descriptor`,
    );
  }
  const ptrIdx = archGprIndex(arch, ptrName);
  if (ptrIdx < 0) {
    return bad(
      "illegal-memory-access",
      insn,
      "memory bounds",
      `syscall ${syscallName}: missing pathname argument register`,
    );
  }
  const ptrVal = state.regs[ptrIdx] as RegVal;
  if (nullable && isConstZeroInt(ptrVal)) {
    return null;
  }
  if (!isPtr(ptrVal)) {
    return bad(
      "illegal-memory-access",
      insn,
      "memory bounds",
      `syscall ${syscallName}: pathname pointer ${ptrName} is not a proven pointer to a declared region`,
    );
  }
  if (ptrVal.nullable && !nullable) {
    return bad(
      "illegal-memory-access",
      insn,
      "memory bounds",
      `syscall ${syscallName}: pathname pointer ${ptrName} may be the null pointer`,
    );
  }
  const bases = ptrBases(ptrVal);
  if (bases.length === 0) {
    return bad(
      "illegal-memory-access",
      insn,
      "memory bounds",
      `syscall ${syscallName}: pathname pointer ${ptrName} has no declared region base`,
    );
  }
  for (let i = 0; i < bases.length; i++) {
    const base = bases[i] as string;
    const region = regionLength(state, base, arch);
    if (region === null) {
      return bad(
        "illegal-memory-access",
        insn,
        "memory bounds",
        `syscall ${syscallName}: pathname pointer ${ptrName} points into region "${base}", which has no declared span`,
      );
    }
    const driverErr = checkSyscallRegionDrivers(state, arch, insn, syscallName, base, region.related);
    if (driverErr !== null) return driverErr;

    const walked = syscallPtrWalkBounds(state, ptrVal, region.related, region.scale, region.bias);
    if (walked.offLo > walked.offHi || walked.offLo < 0) {
      return bad(
        "illegal-memory-access",
        insn,
        "memory bounds",
        `syscall ${syscallName}: pathname pointer ${ptrName} has no valid starting offset inside region "${base}"`,
      );
    }
    const unitScale = region.scale === 1 && region.bias === 0;
    const endHi = walked.offHi + SYSCALL_PATH_MAX_BYTES;
    const boundedByPathMax =
      Number.isSafeInteger(endHi) &&
      endHi <= region.lenHi &&
      (endHi <= region.lenLo ||
        (region.related &&
          unitScale &&
          walked.maxOffMinusLen !== null &&
          Number.isSafeInteger(walked.maxOffMinusLen + SYSCALL_PATH_MAX_BYTES) &&
          walked.maxOffMinusLen + SYSCALL_PATH_MAX_BYTES <= 0));
    const nulTerminatedRodata = hasProvenSyscallRodataNul(base, walked.offLo, walked.offHi, callSiteEnv);
    if (!boundedByPathMax && !nulTerminatedRodata) {
      return bad(
        "illegal-memory-access",
        insn,
        "memory bounds",
        `syscall ${syscallName}: pathname pointer ${ptrName} requires a proven NUL-terminated rodata string or at least ${String(SYSCALL_PATH_MAX_BYTES)} readable bytes in region "${base}"`,
      );
    }
  }
  return null;
}

function checkSyscallSockaddrOpt(
  state: FlowState,
  arch: ArchDescriptor,
  insn: DecodedInsn,
  syscallName: string,
  addrArg: number,
  lenPtrArg: number,
): Violation | null {
  const argRegs = arch.id === "linux-aarch64" ? ARM64_SYSCALL_ARG_REGS : X64_SYSCALL_ARG_REGS;
  const addrName = argRegs[addrArg];
  const lenPtrName = argRegs[lenPtrArg];
  if (addrName === undefined || lenPtrName === undefined) {
    return bad(
      "illegal-memory-access",
      insn,
      "memory bounds",
      `syscall ${syscallName}: invalid sockaddr argument descriptor`,
    );
  }
  const addrIdx = archGprIndex(arch, addrName);
  const lenPtrIdx = archGprIndex(arch, lenPtrName);
  if (addrIdx < 0 || lenPtrIdx < 0) {
    return bad(
      "illegal-memory-access",
      insn,
      "memory bounds",
      `syscall ${syscallName}: missing sockaddr argument register`,
    );
  }
  const addrVal = state.regs[addrIdx] as RegVal;
  const lenPtrVal = state.regs[lenPtrIdx] as RegVal;
  if (isConstZeroInt(addrVal) && isConstZeroInt(lenPtrVal)) {
    return null;
  }
  const addrErr = checkSyscallFixed(
    state,
    arch,
    insn,
    syscallName,
    addrArg,
    SYSCALL_SOCKADDR_STORAGE_BYTES,
    undefined,
    true,
    false,
  );
  if (addrErr !== null) return addrErr;
  return checkSyscallFixed(
    state,
    arch,
    insn,
    syscallName,
    lenPtrArg,
    SYSCALL_SOCKLEN_BYTES,
    undefined,
    true,
    false,
  );
}

function checkSyscallSetsockopt(
  state: FlowState,
  arch: ArchDescriptor,
  insn: DecodedInsn,
  syscallName: string,
  levelArg: number,
  optnameArg: number,
  optvalArg: number,
  optlenArg: number,
): Violation | null {
  const argRegs = arch.id === "linux-aarch64" ? ARM64_SYSCALL_ARG_REGS : X64_SYSCALL_ARG_REGS;
  const levelName = argRegs[levelArg];
  const optnameName = argRegs[optnameArg];
  if (levelName === undefined || optnameName === undefined) {
    return bad(
      "illegal-memory-access",
      insn,
      "memory bounds",
      `syscall ${syscallName}: invalid level/optname argument descriptor`,
    );
  }
  const levelIdx = archGprIndex(arch, levelName);
  const optnameIdx = archGprIndex(arch, optnameName);
  if (levelIdx < 0 || optnameIdx < 0) {
    return bad(
      "illegal-memory-access",
      insn,
      "memory bounds",
      `syscall ${syscallName}: missing level/optname argument register`,
    );
  }
  const levelVal = state.regs[levelIdx] as RegVal;
  const optnameVal = state.regs[optnameIdx] as RegVal;
  if (!isInt(levelVal) || levelVal.lo !== levelVal.hi) {
    return bad(
      "illegal-memory-access",
      insn,
      "memory bounds",
      `syscall ${syscallName}: level register ${levelName} must be a statically proved constant integer`,
    );
  }
  if (!isInt(optnameVal) || optnameVal.lo !== optnameVal.hi) {
    return bad(
      "illegal-memory-access",
      insn,
      "memory bounds",
      `syscall ${syscallName}: optname register ${optnameName} must be a statically proved constant integer`,
    );
  }
  if (!isPointerFreeSetsockoptOption(levelVal.lo, optnameVal.lo)) {
    return bad(
      "illegal-memory-access",
      insn,
      "memory bounds",
      `syscall ${syscallName}: option (level=${String(levelVal.lo)}, optname=${String(optnameVal.lo)}) is not in the pointer-free flat setsockopt allowlist`,
    );
  }
  return checkSyscallBuffer(state, arch, insn, syscallName, optvalArg, optlenArg, false, false);
}

function checkSyscallMemOp(
  state: FlowState,
  arch: ArchDescriptor,
  insn: DecodedInsn,
  syscallName: string,
  op: SyscallMemOp,
  callSiteEnv: CallSiteVerifyEnv | null,
): Violation | null {
  switch (op.op) {
    case "read_ptr_len":
      return checkSyscallBuffer(state, arch, insn, syscallName, op.ptrArg, op.lenArg, false, op.nullable === true);
    case "write_ptr_len":
      return checkSyscallBuffer(state, arch, insn, syscallName, op.ptrArg, op.lenArg, true, op.nullable === true);
    case "read_fixed":
      return checkSyscallFixed(
        state,
        arch,
        insn,
        syscallName,
        op.ptrArg,
        op.bytes,
        op.arm64Bytes,
        false,
        op.nullable === true,
      );
    case "write_fixed":
      return checkSyscallFixed(
        state,
        arch,
        insn,
        syscallName,
        op.ptrArg,
        op.bytes,
        op.arm64Bytes,
        true,
        op.nullable === true,
      );
    case "read_cstr":
      return checkSyscallCstr(state, arch, insn, syscallName, op.ptrArg, op.nullable === true, callSiteEnv);
    case "write_sockaddr_opt":
      return checkSyscallSockaddrOpt(state, arch, insn, syscallName, op.addrArg, op.lenPtrArg);
    case "read_setsockopt_allowlisted":
      return checkSyscallSetsockopt(
        state,
        arch,
        insn,
        syscallName,
        op.levelArg,
        op.optnameArg,
        op.optvalArg,
        op.optlenArg,
      );
  }
}

/**
 * Verifies guest-memory safety of an admitted `syscall` / `svc #0`.
 *
 * - Unknown/unmodeled syscalls are refused fail-closed (`opcode-not-allowed`).
 * - Pure scalar syscalls (`no_mem`) never touch guest memory and preserve frame facts.
 * - Synchronous flat-buffer syscalls (`read_buf_len`, `write_buf_len`, `read_fixed`,
 *   `write_fixed`, `read_cstr`, and `flat_mem`) must prove every touched span inside a
 *   declared region with the required read/write permission and NUL termination; otherwise
 *   verification fails closed with `illegal-memory-access`.
 * - Other memory-touching syscalls (`unproven_mem`: nested vectors, `futex`, variable-length
 *   arrays) are refused fail-closed with `illegal-memory-access`.
 */
export function applySyscallMemoryEffect(
  preState: FlowState,
  _nextState: FlowState,
  insn: DecodedInsn,
  arch: ArchDescriptor,
  allowedSyscalls: AllowedRangeSyscalls | null,
  callSiteEnv: CallSiteVerifyEnv | null = null,
): Violation | null {
  if (insn.opClass !== "syscall") return null;
  const name = allowedSyscalls !== null ? (allowedSyscalls.namesByOffset.get(insn.offset) ?? null) : null;
  if (name === null) {
    return bad(
      "opcode-not-allowed",
      insn,
      "syscall memory effect",
      "unmodeled syscall: missing proved syscall identity",
    );
  }
  const effect = classifySyscallMemoryEffect(name);
  if (effect.kind === "unknown") {
    return bad(
      "opcode-not-allowed",
      insn,
      "syscall memory effect",
      "syscall " + name + ": memory effects are not modeled for standalone leaf verification",
    );
  }
  if (effect.kind === "no_mem") {
    return null;
  }
  if (effect.kind === "read_buf_len") {
    return checkSyscallBuffer(preState, arch, insn, name, effect.bufArg, effect.lenArg, false, false);
  }
  if (effect.kind === "write_buf_len") {
    return checkSyscallBuffer(preState, arch, insn, name, effect.bufArg, effect.lenArg, true, false);
  }
  if (effect.kind === "read_fixed") {
    return checkSyscallFixed(
      preState,
      arch,
      insn,
      name,
      effect.ptrArg,
      effect.bytes,
      effect.arm64Bytes,
      false,
      effect.nullable === true,
    );
  }
  if (effect.kind === "write_fixed") {
    return checkSyscallFixed(
      preState,
      arch,
      insn,
      name,
      effect.ptrArg,
      effect.bytes,
      effect.arm64Bytes,
      true,
      effect.nullable === true,
    );
  }
  if (effect.kind === "read_cstr") {
    return checkSyscallCstr(preState, arch, insn, name, effect.ptrArg, effect.nullable === true, callSiteEnv);
  }
  if (effect.kind === "flat_mem") {
    for (let i = 0; i < effect.ops.length; i++) {
      const err = checkSyscallMemOp(preState, arch, insn, name, effect.ops[i]!, callSiteEnv);
      if (err !== null) return err;
    }
    return null;
  }
  return bad(
    "illegal-memory-access",
    insn,
    "memory bounds",
    `syscall ${name}: memory-touching pointer arguments cannot be proved in a declared region`,
  );
}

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

function getReg(state: FlowState, name: string | null, arch: ArchDescriptor = DEFAULT_ARCH): RegVal {
  if (name === null) {
    return topVal();
  }
  if (arch.id === "linux-aarch64" && (name === "xzr" || name === "wzr")) {
    return intVal(0, 0, null, null);
  }
  if (name === arch.stackReg) {
    if (state.frame.dynamicAlign !== undefined) {
      return topVal();
    }
    return stackPtrVal(state.frame, -state.frame.rspOffset, -state.frame.rspOffset, arch);
  }
  return getRegIdx(state, archGprIndex(arch, name));
}

function setReg(state: FlowState, name: string, value: RegVal, arch: ArchDescriptor = DEFAULT_ARCH): void {
  if (arch.id === "linux-aarch64" && (name === "xzr" || name === "wzr")) {
    return;
  }
  setRegIdx(state, archGprIndex(arch, name), value);
}

/** Applies a partial-register write the way x86-64 or AArch64 hardware actually does. */
export function writeReg(
  state: FlowState,
  name: string,
  subReg: string | null,
  value: RegVal,
  arch: ArchDescriptor = DEFAULT_ARCH,
): void {
  if (arch.id === "linux-aarch64" && (name === "xzr" || name === "wzr")) {
    return;
  }
  markWritten(state, archGprIndex(arch, name));
  if (subReg === "full64" || subReg === null) {
    setReg(state, name, value, arch);
    return;
  }
  if (subReg === "low32") {
    if (isSInt(value) && value.width === 32) {
      setReg(state, name, value, arch);
    } else if (isInt(value) && value.hi <= 0xffffffff) {
      setReg(state, name, value, arch);
    } else if (value.tag === "top" && value.nonZeroWidth !== undefined && value.nonZeroWidth <= 32) {
      setReg(state, name, intVal(0, 0xffffffff, null, null, 1, value.nonZeroWidth), arch);
    } else {
      setReg(state, name, intVal(0, 0xffffffff, null, null), arch);
    }
    return;
  }
  const old = getReg(state, name, arch);
  const zeroed = isInt(old) && old.lo === 0 && old.hi === 0;
  if (zeroed && isInt(value) && subReg === "low8" && value.hi <= 0xff) {
    setReg(state, name, value, arch);
    return;
  }
  if (zeroed && isInt(value) && subReg === "low16" && value.hi <= 0xffff) {
    setReg(state, name, value, arch);
    return;
  }
  setReg(state, name, topVal(), arch);
}

/** The storage an instruction names a register at; a null sub-register is the whole register. */
function subKindOf(sub: string | null): string {
  return sub === null ? "full64" : sub;
}

function arm64RegSub(name: string): string {
  return name.startsWith("w") ? "low32" : "full64";
}

function operandOf(
  insn: DecodedInsn,
  reg: string | null,
  sub: string | null,
  imm: number | null,
  arch: ArchDescriptor,
): CmpOperand | null {
  if (reg !== null) {
    if (arch.id === "linux-aarch64" && (reg === "xzr" || reg === "wzr")) {
      return { kind: "imm", val: 0, signedVal: 0 };
    }
    const idx = archGprIndex(arch, reg);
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

function flagFactFor(insn: DecodedInsn, arch: ArchDescriptor): FlagFact | null {
  // A vector width sets no arithmetic flag this model tracks.
  if (insn.opWidth === 128 || insn.opWidth === 256 || insn.opWidth === 512) {
    return null;
  }
  if (insn.operandModifier) {
    return null;
  }
  if (insn.flagEffect === "cmp" && insn.opName === "cmp" && insn.memAccess.length === 0) {
    if (arch.id === "linux-aarch64") {
      const lhs = operandOf(insn, insn.srcReg, insn.srcSubReg, null, arch);
      const rhs =
        insn.srcReg2 !== null
          ? operandOf(insn, insn.srcReg2, arm64RegSub(insn.srcReg2), null, arch)
          : operandOf(insn, null, null, insn.immediate, arch);
      if (lhs === null || rhs === null) {
        return null;
      }
      return { kind: "cmp", width: insn.opWidth, lhs, rhs };
    }
    const lhs = operandOf(insn, insn.dstReg, insn.dstSubReg, null, arch);
    const rhs = operandOf(insn, insn.srcReg, insn.srcSubReg, insn.immediate, arch);
    if (lhs === null || rhs === null) {
      return null;
    }
    return { kind: "cmp", width: insn.opWidth, lhs, rhs };
  }
  if (insn.flagEffect === "test" && insn.memAccess.length === 0) {
    if (arch.id === "linux-aarch64") {
      if (insn.srcReg !== null && insn.srcReg2 === null && insn.immediate !== null) {
        const m = insn.immediate;
        if (isValidTestAlignMask(m, insn.opWidth)) {
          const idx = archGprIndex(arch, insn.srcReg);
          if (idx >= 0) {
            return { kind: "testMask", width: insn.opWidth, reg: idx, mask: m };
          }
        }
        return null;
      }
      if (insn.srcReg === null || insn.srcReg2 === null || insn.srcReg !== insn.srcReg2) {
        return null;
      }
      const idx = archGprIndex(arch, insn.srcReg);
      if (idx < 0) {
        return null;
      }
      return { kind: "testSelf", width: insn.opWidth, sub: subKindOf(insn.srcSubReg), reg: idx };
    }
    if (insn.dstReg !== null && insn.srcReg === null && insn.immediate !== null && insn.dstSubReg !== "high8") {
      const m = insn.immediate;
      if (isValidTestAlignMask(m, insn.opWidth) || (m > 0 && m <= 0xffffffff)) {
        const idx = archGprIndex(arch, insn.dstReg);
        if (idx >= 0) {
          return { kind: "testMask", width: insn.opWidth, reg: idx, mask: m };
        }
      }
      return null;
    }
    if (insn.dstReg === null || insn.srcReg === null || insn.dstReg !== insn.srcReg) {
      return null;
    }
    if (insn.dstSubReg === "high8") {
      return null;
    }
    const idx = archGprIndex(arch, insn.dstReg);
    if (idx < 0) {
      return null;
    }
    return { kind: "testSelf", width: insn.opWidth, sub: subKindOf(insn.dstSubReg), reg: idx };
  }
  if (insn.opName === "blsr" && (insn.opWidth === 32 || insn.opWidth === 64) && insn.dstReg !== null) {
    const idx = regIndex(insn.dstReg);
    if (idx < 0) return null;
    return { kind: "zeroFlag", width: insn.opWidth, sub: subKindOf(insn.dstSubReg), reg: idx };
  }
  if (insn.opName === "bsf" || insn.opName === "bsr") {
    // `bsf` and `bsr` set ZF = 1 iff the source operand is zero, never from the destination
    // bit index (which can be 0 when bit 0 is set and ZF is clear). Track the source
    // register only when it is distinct from the overwritten destination.
    if (insn.memAccess.length > 0 || insn.srcReg === null || insn.dstReg === null) {
      return null;
    }
    const srcIdx = archGprIndex(arch, insn.srcReg);
    const dstIdx = archGprIndex(arch, insn.dstReg);
    if (srcIdx < 0 || srcIdx === dstIdx) {
      return null;
    }
    return { kind: "zeroFlag", width: insn.opWidth, sub: subKindOf(insn.srcSubReg), reg: srcIdx };
  }
  if (
    insn.opName === "add" &&
    insn.opWidth === 64 &&
    insn.srcReg === null &&
    insn.dstReg !== null &&
    insn.memAccess.length === 0 &&
    insn.dstSubReg !== "high8" &&
    insn.immediate !== null &&
    insn.immediate < 0 &&
    insn.immediate >= -MAX_TRACKED
  ) {
    const idx = archGprIndex(arch, insn.dstReg);
    if (idx >= 0) {
      return { kind: "zeroFlag", width: 64, sub: subKindOf(insn.dstSubReg), reg: idx };
    }
  }
  if (insn.flagEffect === "zero_only" && insn.dstReg !== null && insn.memAccess.length === 0) {
    if (insn.dstSubReg === "high8") {
      return null;
    }
    const idx = archGprIndex(arch, insn.dstReg);
    if (idx < 0) {
      return null;
    }
    return { kind: "zeroFlag", width: insn.opWidth, sub: subKindOf(insn.dstSubReg), reg: idx };
  }
  return null;
}

/** Reads an operand the way its own width says it is read. */
function readSub(
  state: FlowState,
  name: string | null,
  sub: string | null,
  arch: ArchDescriptor = DEFAULT_ARCH,
): RegVal {
  if (name === null) {
    return topVal();
  }
  const value = getReg(state, name, arch);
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
    if (isSInt(value) && value.width === 32) {
      return value;
    }
    return isInt(value) && value.hi <= 0xffffffff ? value : intVal(0, 0xffffffff, null, null);
  }
  // A 32-bit signed negative value stored via `low32` is zero-extended into the 64-bit
  // register, NOT sign-extended; reading it at 64 bits must widen to `top` unless
  // explicitly sign-extended via `movsxd`/`sxtw`.
  if (isSInt(value) && value.width === 32) {
    return topVal();
  }
  return value;
}

export type ResolvedLocalStackAccess =
  | { readonly kind: "exact_direct"; readonly range: StackByteInterval; readonly disp: number }
  | { readonly kind: "exact_indirect"; readonly range: StackByteInterval }
  | { readonly kind: "range"; readonly range: StackByteInterval }
  | { readonly kind: "unbounded_stack" };

/**
 * Classifies whether `access` targets this routine's local stack frame (either directly via
 * `[rsp + disp]` / `[rsp + idx*scale + disp]` or indirectly via a `LOCAL_STACK_REGION` pointer
 * such as `rbp`/`x29` or `lea [rsp + k]`) and computes its conservative depth interval.
 * Shared by `transfer.ts` and `transfer-ir.ts` for exact spill invalidation and reload parity.
 */
export function resolveLocalStackAccess(
  state: FlowState,
  access: MemAccess,
  dispDelta: number,
  profile: LeafProfile,
  arch: ArchDescriptor = DEFAULT_ARCH,
  regState: FlowState = state,
): ResolvedLocalStackAccess | null {
  if (access.ripRelative || access.base === null) {
    return null;
  }
  const disp = access.disp + dispDelta;
  if (archNormalizeReg(arch, access.base) === profile.stackReg) {
    if (access.index === null) {
      return { kind: "exact_direct", range: frameAccessRange(state.frame, disp, access.width), disp };
    }
    if (state.frame.dynamicAlign !== undefined) {
      return { kind: "unbounded_stack" };
    }
    const zeroIndex = arch.id === "linux-aarch64" && (access.index === "xzr" || access.index === "wzr");
    let idxLo = 0;
    let idxHi = 0;
    if (!zeroIndex) {
      const idxReg = archGprIndex(arch, access.index);
      const idxVal = idxReg >= 0 ? (regState.regs[idxReg] as RegVal) : topVal();
      if (!isInt(idxVal) || idxVal.hi * access.scale > MAX_TRACKED) {
        return { kind: "unbounded_stack" };
      }
      idxLo = idxVal.lo;
      idxHi = idxVal.hi;
    }
    const offLo = -state.frame.rspOffset + idxLo * access.scale + disp;
    const offHi = -state.frame.rspOffset + idxHi * access.scale + disp;
    if (!Number.isSafeInteger(offLo) || !Number.isSafeInteger(offHi)) {
      return { kind: "unbounded_stack" };
    }
    return { kind: "range", range: localStackDepthRange(offLo, offHi, access.width) };
  }

  let effIndexName: string | null = access.index;
  const rawBaseIdx = archGprIndex(arch, access.base);
  let baseValue: RegVal = rawBaseIdx >= 0 ? (regState.regs[rawBaseIdx] as RegVal) : topVal();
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
    const rawIdxVal: RegVal = rawIdxIdx >= 0 ? (regState.regs[rawIdxIdx] as RegVal) : topVal();
    if (isPtr(rawIdxVal) && isInt(baseValue)) {
      effIndexName = access.base;
      baseValue = rawIdxVal;
    }
  }
  if (!ptrMayReferenceLocalStack(baseValue)) {
    return null;
  }
  const ptr = baseValue as PtrVal;
  let offLo = ptr.offLo + disp;
  let offHi = ptr.offHi + disp;
  if (effIndexName !== null) {
    const zeroIndex = arch.id === "linux-aarch64" && (effIndexName === "xzr" || effIndexName === "wzr");
    if (!zeroIndex) {
      const idxReg = archGprIndex(arch, effIndexName);
      const idxVal = idxReg >= 0 ? (regState.regs[idxReg] as RegVal) : topVal();
      if (!isInt(idxVal) || idxVal.hi * access.scale > MAX_TRACKED) {
        return { kind: "unbounded_stack" };
      }
      offLo = ptr.offLo + idxVal.lo * access.scale + disp;
      offHi = ptr.offHi + idxVal.hi * access.scale + disp;
    }
  }
  if (!Number.isSafeInteger(offLo) || !Number.isSafeInteger(offHi)) {
    return { kind: "unbounded_stack" };
  }
  const range = localStackDepthRange(offLo, offHi, access.width);
  if (
    ptrIsLocalStackOnly(ptr) &&
    effIndexName === null &&
    offLo === offHi &&
    isInLiveStackFrame(range.lo, range.hi, state.frame.rspOffset)
  ) {
    return { kind: "exact_indirect", range };
  }
  return { kind: "range", range };
}

/**
 * Updates `state.frame.slots` (and caller stack slots if applicable) for a single memory write
 * `access` that may target the local stack frame. Shared by `transfer.ts` and `transfer-ir.ts`.
 * `addrState` supplies pre-instruction register values so RMW writes that clobber their own
 * base/index register (e.g. `cmpxchg [rax], rcx`) still resolve and invalidate the target slot.
 */
export function recordLocalStackWriteAccess(
  state: FlowState,
  access: MemAccess,
  dispDelta: number,
  stored: RegVal | null,
  profile: LeafProfile,
  arch: ArchDescriptor = DEFAULT_ARCH,
  addrState: FlowState = state,
  storedTainted: boolean = false,
): void {
  const valTainted = storedTainted || (stored !== null && ptrIsNonEscaping(addrState, stored));
  const resolved = resolveLocalStackAccess(state, access, dispDelta, profile, arch, addrState);
  if (resolved === null) {
    if (!access.ripRelative && access.base !== null && archNormalizeReg(arch, access.base) !== profile.stackReg) {
      const bIdx = archGprIndex(arch, access.base);
      const bVal: RegVal = bIdx >= 0 ? (addrState.regs[bIdx] as RegVal) : topVal();
      if (!isPtr(bVal)) {
        let swappedPtr = false;
        if (access.scale === 1 && !access.indexSigned32 && access.index !== null && archNormalizeReg(arch, access.index) === access.index) {
          const iIdx = archGprIndex(arch, access.index);
          const iVal: RegVal = iIdx >= 0 ? (addrState.regs[iIdx] as RegVal) : topVal();
          swappedPtr = isPtr(iVal) && isInt(bVal);
        }
        if (!swappedPtr) {
          clobberAllSpillSlots(activeFrameSlots(state.frame));
        }
      }
    }
    return;
  }
  if (resolved.kind === "unbounded_stack") {
    clobberAllSpillSlots(activeFrameSlots(state.frame));
    return;
  }
  if (resolved.kind === "exact_direct") {
    if (state.frame.dynamicAlign === undefined && state.frame.callerSlots !== undefined && resolved.disp >= state.frame.rspOffset) {
      const entryLo = resolved.disp - state.frame.rspOffset;
      const entryHi = entryLo + access.width;
      for (const [off, prev] of state.frame.callerSlots.entries()) {
        if (entryLo < off + 8 && entryHi > off) {
          if (entryLo === off && access.width === 8) {
            const nextCs: { initialized: boolean; value: RegVal; nonEscaping?: boolean } = {
              initialized: true,
              value: stored ?? topVal(),
            };
            if (valTainted) nextCs.nonEscaping = true;
            state.frame.callerSlots.set(off, nextCs);
          } else {
            const nextCs: { initialized: boolean; value: RegVal; nonEscaping?: boolean } = {
              initialized: prev.initialized,
              value: topVal(),
            };
            if (valTainted || prev.nonEscaping === true) nextCs.nonEscaping = true;
            state.frame.callerSlots.set(off, nextCs);
          }
        }
      }
      return;
    }
    invalidateOverlappingSpillSlots(activeFrameSlots(state.frame), resolved.range.lo, resolved.range.hi);
    if (
      (stored !== null || valTainted) &&
      isTrackableStackInterval(resolved.range.lo, resolved.range.hi, activeFrameOffset(state.frame), profile.redZoneBytes)
    ) {
      setFrameSpillInterval(state.frame, resolved.range.lo, resolved.range.hi, stored ?? topVal(), valTainted);
    }
    return;
  }
  invalidateOverlappingSpillSlots(activeFrameSlots(state.frame), resolved.range.lo, resolved.range.hi);
  if (
    resolved.kind === "exact_indirect" &&
    (stored !== null || valTainted) &&
    state.frame.dynamicAlign === undefined &&
    isInLiveStackFrame(resolved.range.lo, resolved.range.hi, state.frame.rspOffset)
  ) {
    setFrameSpillInterval(state.frame, resolved.range.lo, resolved.range.hi, stored ?? topVal(), valTainted);
  }
}

/**
 * Checks whether `insn` is a verified 64-bit frame-pointer restore (`mov rsp, rbp` on x86-64
 * or `mov sp, x29` on AArch64) whose source register holds an exact singleton `LOCAL_STACK_REGION`
 * pointer at a properly aligned depth. Returns the target `rspOffset` or `null`.
 */
export function verifiedFramePtrRestoreOffset(
  state: FlowState,
  insn: DecodedInsn,
  profile: LeafProfile,
  arch: ArchDescriptor = DEFAULT_ARCH,
): number | null {
  if (
    state.frame.dynamicAlign !== undefined ||
    profile.maxLocalBytes <= 0 ||
    insn.opName !== "mov" ||
    insn.memAccess.length !== 0 ||
    insn.dstReg !== profile.stackReg ||
    insn.srcReg === null
  ) {
    return null;
  }
  if (arch.id === "linux-aarch64") {
    if (insn.opWidth !== 64 || insn.srcReg === profile.stackReg) {
      return null;
    }
  } else {
    if (
      (insn.dstSubReg !== null && insn.dstSubReg !== "full64") ||
      (insn.srcSubReg !== null && insn.srcSubReg !== "full64") ||
      (insn.opWidth !== null && insn.opWidth !== 64)
    ) {
      return null;
    }
  }
  const srcVal = getReg(state, insn.srcReg, arch);
  if (!isPtr(srcVal) || !ptrIsLocalStackOnly(srcVal) || srcVal.nullable || srcVal.offLo !== srcVal.offHi || srcVal.offLo > 0) {
    return null;
  }
  const targetOffset = -srcVal.offLo;
  const alignStep = arch.id === "linux-aarch64" ? 16 : 8;
  if (!Number.isSafeInteger(targetOffset) || targetOffset < 0 || targetOffset % alignStep !== 0) {
    return null;
  }
  return targetOffset;
}

/**
 * Applies a verified frame-pointer restore (`mov rsp, rbp` / `mov sp, x29`) to `state`,
 * enforcing push-depth underflow, frame/local budgets, and alias/spill invalidation.
 */
export function applyFramePtrRestore(
  state: FlowState,
  targetOffset: number,
  profile: LeafProfile,
  arch: ArchDescriptor = DEFAULT_ARCH,
): string | null {
  if (state.frame.dynamicAlign !== undefined) {
    return "untracked-rsp";
  }
  if (arch.id === "linux-aarch64") {
    if (targetOffset < 0 || targetOffset % 16 !== 0) return "frame-underflow";
    if (targetOffset > profile.maxFrameBytes) return "frame-overflow";
    if (targetOffset > profile.maxLocalBytes) return "local-frame-overflow";
  } else {
    const minDepth =
      state.frame.pushedDepths.length > 0
        ? (state.frame.pushedDepths[state.frame.pushedDepths.length - 1] as number)
        : 0;
    if (targetOffset < state.frame.pushes * 8 || targetOffset < minDepth) {
      return "frame-underflow";
    }
    if (targetOffset > profile.maxFrameBytes) return "frame-overflow";
    if (targetOffset - state.frame.pushes * 8 > profile.maxLocalBytes) {
      return "local-frame-overflow";
    }
  }
  const prevOffset = state.frame.rspOffset;
  state.frame.rspOffset = targetOffset;
  state.frame.frameAlloc = joinFrameAllocHighWater(state.frame.frameAlloc, targetOffset);
  if (targetOffset < prevOffset) {
    invalidateLocalStackAliasesBelowRsp(state);
    if (state.frame.fpAnchorDepth !== undefined && targetOffset < state.frame.fpAnchorDepth) {
      state.frame.fpAnchorDepth = undefined;
    }
  } else if (targetOffset > prevOffset) {
    clobberStraddlingSpillSlots(state.frame.slots, targetOffset);
  }
  return null;
}

/**
 * The value a load from the frame restores. Only an exact-interval load from a tracked spill
 * slot (via `[rsp + disp]` or an exact singleton `LOCAL_STACK_REGION` pointer like `[rbp - k]`)
 * keeps that value's bounds; every other load from the frame is unknown.
 */
function frameReadValue(state: FlowState, insn: DecodedInsn, profile: LeafProfile): RegVal | null {
  if (insn.memAccess.length !== 1 || insn.dstReg === null) {
    return null;
  }
  const access = insn.memAccess[0] as MemAccess;
  const resolved = resolveLocalStackAccess(state, access, 0, profile, DEFAULT_ARCH);
  if (resolved === null || (resolved.kind !== "exact_direct" && resolved.kind !== "exact_indirect")) {
    return null;
  }
  const w = access.width;
  if (w === 8) {
    if (insn.opWidth !== 64 || (insn.dstSubReg !== null && insn.dstSubReg !== "full64")) {
      return null;
    }
  } else if (w === 4) {
    const is32Load = insn.opWidth === 32 && (insn.dstSubReg === null || insn.dstSubReg === "low32");
    const isSext32 = insn.opName === "movsx" && insn.srcWidth === 32 && insn.opWidth === 64;
    if (!is32Load && !isSext32) {
      return null;
    }
  } else if (w === 2) {
    const is16Load = insn.opWidth === 16 && (insn.dstSubReg === null || insn.dstSubReg === "low16");
    const isExt16 = (insn.opName === "movzx" || insn.opName === "movsx") && insn.srcWidth === 16;
    if (!is16Load && !isExt16) {
      return null;
    }
  } else if (w === 1) {
    const is8Load = insn.opWidth === 8 && (insn.dstSubReg === null || insn.dstSubReg === "low8");
    const isExt8 = (insn.opName === "movzx" || insn.opName === "movsx") && insn.srcWidth === 8;
    if (!is8Load && !isExt8) {
      return null;
    }
  } else {
    return null;
  }
  if (
    resolved.kind === "exact_direct" &&
    state.frame.dynamicAlign === undefined &&
    state.frame.callerSlots !== undefined &&
    resolved.disp >= state.frame.rspOffset
  ) {
    const entryOff = resolved.disp - state.frame.rspOffset;
    const cs = state.frame.callerSlots.get(entryOff);
    if (cs !== undefined && cs.initialized) {
      if (w === 8) return cs.value;
      return sanitizeSpillValue(cs.value, w);
    }
    return null;
  }
  if (
    resolved.kind === "exact_direct"
      ? !isTrackableStackInterval(resolved.range.lo, resolved.range.hi, activeFrameOffset(state.frame), profile.redZoneBytes)
      : state.frame.dynamicAlign !== undefined || !isInLiveStackFrame(resolved.range.lo, resolved.range.hi, state.frame.rspOffset)
  ) {
    return null;
  }
  return readFrameSpillInterval(state.frame, resolved.range.lo, resolved.range.hi);
}

/** Whether an operand addresses the frame in the stack register. */
function isFrameAccess(profile: LeafProfile, access: MemAccess, arch: ArchDescriptor = DEFAULT_ARCH): boolean {
  return (
    !access.ripRelative &&
    access.base !== null &&
    access.index === null &&
    archNormalizeReg(arch, access.base) === profile.stackReg
  );
}

/** The value a store leaves in a frame byte interval, or null when it leaves one no proof reads. */
function frameStoredValue(state: FlowState, insn: DecodedInsn, width: number): RegVal | null {
  if (insn.opName !== "mov") {
    return null;
  }
  if (insn.srcReg !== null) {
    if (width === 8) {
      if (insn.srcSubReg !== null && insn.srcSubReg !== "full64") {
        return null;
      }
      return sanitizeSpillValue(getReg(state, insn.srcReg), 8);
    }
    if (width === 4) {
      if (insn.srcSubReg !== "low32") {
        return null;
      }
      return sanitizeSpillValue(readSub(state, insn.srcReg, "low32"), 4);
    }
    if (width === 2) {
      if (insn.srcSubReg !== "low16") {
        return null;
      }
      return sanitizeSpillValue(readSub(state, insn.srcReg, "low16"), 2);
    }
    if (width === 1) {
      if (insn.srcSubReg !== "low8") {
        return null;
      }
      return sanitizeSpillValue(readSub(state, insn.srcReg, "low8"), 1);
    }
    return null;
  }
  const immediate = immediateValue(insn);
  if (immediate !== null) {
    return sanitizeSpillValue(
      intVal(immediate, immediate, null, null, pow2AlignOfConst(immediate)),
      width,
    );
  }
  return null;
}

/**
 * Records what a store leaves in the exact byte interval `[range.lo, range.hi]` it covers,
 * both inside the live frame `[1, rspOffset]` and inside the red zone
 * `[rspOffset + 1, rspOffset + redZoneBytes]`. Any partially or fully overlapping spill is
 * invalidated first; a store of an untrackable width or value leaves untyped local scratch.
 */
function recordFrameStores(preState: FlowState, nextState: FlowState, insn: DecodedInsn, profile: LeafProfile): void {
  if (insn.opName === "push" || insn.opName === "pop") {
    return;
  }
  const srcTainted =
    insn.opName === "mov" &&
    insn.srcReg !== null &&
    regIsNonEscaping(preState, insn.srcReg, DEFAULT_ARCH);
  for (const access of insn.memAccess) {
    if (access.kind === "read") {
      continue;
    }
    const stored = frameStoredValue(preState, insn, access.width);
    recordLocalStackWriteAccess(nextState, access, 0, stored, profile, DEFAULT_ARCH, preState, srcTainted);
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
  switch (value.tag) {
    case "ptr": {
      if (value.nullable && delta !== 0) {
        return topVal();
      }
      const offLo = value.offLo + delta;
      const offHi = value.offHi + delta;
      const minOff = ptrMayReferenceLocalStack(value) ? -MAX_TRACKED : 0;
      if (!Number.isSafeInteger(offLo) || !Number.isSafeInteger(offHi) || offLo < minOff || offHi > MAX_TRACKED) {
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
        gcdAlign(ptrOffAlign(value), delta),
        gcdAlign(ptrAbsAlign(value), delta),
      );
    }
    case "sint":
      return shiftSIntVal(value, delta);
    case "int": {
      const lo = value.lo + delta;
      const hi = value.hi + delta;
      if (lo < 0 || hi > MAX_TRACKED) {
        return topVal();
      }
      const align = gcdAlign(value.align, delta);
      return intVal(
        lo,
        hi,
        value.minMinusLen === null ? null : value.minMinusLen + delta,
        value.maxMinusLen === null ? null : value.maxMinusLen + delta,
        align,
      );
    }
    case "saved":
    case "top":
      return topVal();
    default:
      return assertNever(value);
  }
}

function addInts(a: RegVal, b: RegVal, negateB: boolean, width: SIntWidth = 64): RegVal {
  if (isSInt(a) || isSInt(b)) {
    return addSignedVals(a, b, negateB, width);
  }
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

/**
 * Signed immediate for 64-bit `add` / `sub` instructions (`add r64, -8` is mathematically
 * identical to `sub r64, 8` modulo 2^64, with identical ZF and underflow semantics).
 */
function signedArithImmediate(insn: DecodedInsn): number | null {
  const pos = immediateValue(insn);
  if (pos !== null) return pos;
  if (
    insn.opWidth === 64 &&
    insn.immediate !== null &&
    insn.immediate < 0 &&
    insn.immediate >= -MAX_TRACKED
  ) {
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

/**
 * Shared abstract transfer for bounded non-underflowing integer subtraction `a - b`
 * (used identically by `transfer.ts` and `transfer-ir.ts`). When interval subtraction
 * `a.lo - b.hi` dips below zero, checks `regLeq(bIdx, aIdx)` and `a.minMinusLen >= b.maxMinusLen`
 * to prove `v(b) + gap <= v(a)` and preserve `[max(gap, a.lo - b.hi), a.hi - b.lo]` without
 * unsigned wrap (`sub64_reg_leq_sound` in `prove-transfers.ts`).
 */
export function subBoundedIntVals(
  state: FlowState,
  a: RegVal,
  b: RegVal,
  aIdx: number = -1,
  bIdx: number = -1,
  width: SIntWidth = 64,
): RegVal {
  if (isSInt(a) || isSInt(b)) {
    return addSignedVals(a, b, true, width);
  }
  if (!isInt(a) || !isInt(b)) {
    return topVal();
  }
  const hi = a.hi - b.lo;
  if (hi < 0 || hi > MAX_TRACKED) {
    return topVal();
  }
  let lo = a.lo - b.hi;
  if (lo < 0) {
    let provenGap = -1;
    if (aIdx >= 0 && bIdx >= 0) {
      const gap = findRegBound(state, bIdx, aIdx);
      if (gap !== null && gap >= 0) {
        provenGap = gap;
      }
    }
    if (a.minMinusLen !== null && b.maxMinusLen !== null && a.minMinusLen >= b.maxMinusLen) {
      const lenGap = a.minMinusLen - b.maxMinusLen;
      if (lenGap > provenGap) {
        provenGap = lenGap;
      }
    }
    if (provenGap < 0) {
      return topVal();
    }
    lo = provenGap;
  }
  if (lo > hi) {
    return topVal();
  }
  const minRel = a.minMinusLen !== null && Number.isSafeInteger(a.minMinusLen - b.hi) ? a.minMinusLen - b.hi : null;
  const maxRel = a.maxMinusLen !== null && Number.isSafeInteger(a.maxMinusLen - b.lo) ? a.maxMinusLen - b.lo : null;
  const align = gcdAlign(a.align, b.align);
  return intVal(lo, hi, minRel, maxRel, align);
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
  const arithConstant =
    insn.srcReg === null && (insn.opName === "add" || insn.opName === "sub")
      ? signedArithImmediate(insn)
      : constant;
  if (sameOperand && (insn.opName === "xor" || insn.opName === "sub")) {
    result = intVal(0, 0, null, null, MAX_ALIGN);
  } else if (sameOperand && (insn.opName === "and" || insn.opName === "or")) {
    result = dst;
  } else if (arithConstant !== null && (insn.opName === "add" || insn.opName === "sub")) {
    const narrow = insn.dstSubReg !== null && insn.dstSubReg !== "full64" && insn.dstSubReg !== "low32";
    result = narrow ? narrowRange(insn.dstSubReg) : shiftVal(dst, insn.opName === "add" ? arithConstant : -arithConstant);
  } else if (insn.opName === "add") {
    if (insn.opWidth === 64 && isPtr(dst) && !dst.nullable && isInt(src)) {
      result = addPtrAndInt(state, dst, src);
    } else if (insn.opWidth === 64 && isInt(dst) && isPtr(src) && !src.nullable) {
      result = addPtrAndInt(state, src, dst);
    } else {
      const w: SIntWidth = insn.opWidth === 32 ? 32 : 64;
      result = addInts(dst, src, false, w);
    }
  } else if (insn.opName === "sub" || insn.opName === "cmp") {
    if (insn.opWidth === 64 && isPtr(dst) && isInt(src) && src.lo === src.hi) {
      result = shiftVal(dst, -src.lo);
    } else if (insn.opWidth === 64 && isPtr(dst) && isPtr(src)) {
      result = subPtrs(state, dst, src);
    } else {
      const w: SIntWidth = insn.opWidth === 32 ? 32 : 64;
      const useRegIdx =
        insn.opName === "sub" &&
        insn.srcReg !== null &&
        (insn.opWidth === 64 || insn.opWidth === 32) &&
        (insn.dstSubReg === null || insn.dstSubReg === "full64" || insn.dstSubReg === "low32") &&
        (insn.srcSubReg === null || insn.srcSubReg === "full64" || insn.srcSubReg === "low32");
      const aIdx = useRegIdx ? regIndex(insn.dstReg) : -1;
      const bIdx = useRegIdx && insn.srcReg !== null ? regIndex(insn.srcReg) : -1;
      result = subBoundedIntVals(state, dst, src, aIdx, bIdx, w);
    }
  } else if (insn.opName === "and") {
    if (insn.opWidth === 64 && isPtr(dst) && !dst.nullable && insn.srcReg === null && insn.immediate !== null && insn.immediate < 0) {
      result = andPtrNegPow2Mask(dst, insn.immediate);
    } else if (isInt(dst)) {
      const imm = insn.srcReg === null ? insn.immediate : null;
      if (imm !== null) {
        const rounded = andMaskRounding(dst, imm, MAX_TRACKED);
        result = intVal(rounded.lo, rounded.hi, rounded.minMinusLen, rounded.maxMinusLen, rounded.align);
      } else {
        const hi = isInt(src) ? Math.min(dst.hi, src.hi, MAX_TRACKED) : Math.min(dst.hi, MAX_TRACKED);
        result = intVal(0, hi, null, null, 1);
      }
    }
  } else if (insn.opName === "or") {
    result = evalBitwiseOr(dst, src);
  } else if (insn.opName === "xor") {
    result = evalBitwiseXor(dst, src);
  }

  if (insn.opName !== "cmp") {
    writeReg(state, insn.dstReg, insn.dstSubReg, result);
  }
}

/** Frame-pointer register name for `arch` (`rbp` on x86-64, `x29` on AArch64). */
export function framePointerReg(arch: ArchDescriptor): string {
  return arch.id === "linux-aarch64" ? "x29" : "rbp";
}

/** True when `insn` is `mov rbp, rsp` (x86-64) or `mov x29, sp` (AArch64) anchoring the frame pointer. */
export function isFpAnchorMov(
  insn: DecodedInsn,
  profile: LeafProfile,
  arch: ArchDescriptor,
): boolean {
  const fp = framePointerReg(arch);
  return (
    insn.opName === "mov" &&
    insn.opWidth === 64 &&
    insn.memAccess.length === 0 &&
    insn.dstReg === fp &&
    insn.srcReg === profile.stackReg &&
    (insn.dstSubReg === null || insn.dstSubReg === "full64") &&
    (insn.srcSubReg === null || insn.srcSubReg === "full64")
  );
}

/** True when `insn` is `mov rsp, rbp` (x86-64) or `mov sp, x29` (AArch64) restoring `sp` from the frame anchor. */
export function isFpRestoreMov(
  insn: DecodedInsn,
  profile: LeafProfile,
  arch: ArchDescriptor,
): boolean {
  const fp = framePointerReg(arch);
  return (
    insn.opName === "mov" &&
    insn.opWidth === 64 &&
    insn.memAccess.length === 0 &&
    insn.dstReg === profile.stackReg &&
    insn.srcReg === fp &&
    (insn.dstSubReg === null || insn.dstSubReg === "full64") &&
    (insn.srcSubReg === null || insn.srcSubReg === "full64")
  );
}

/**
 * Recognizes 64-bit dynamic stack alignment `and rsp, -A` (x86-64) or `and sp, x29, #-A` (AArch64)
 * for `A in {16, 32, 64}`. Returns `A` or `null`.
 */
export function parseDynamicStackAlign(
  insn: DecodedInsn,
  profile: LeafProfile,
  arch: ArchDescriptor,
): 16 | 32 | 64 | null {
  if (
    insn.opName !== "and" ||
    insn.opWidth !== 64 ||
    insn.memAccess.length !== 0 ||
    insn.dstReg !== profile.stackReg ||
    insn.immediate === null ||
    insn.operandModifier
  ) {
    return null;
  }
  if (arch.id === "linux-aarch64") {
    if (insn.srcReg !== "x29" || insn.srcReg2 !== null) return null;
  } else {
    if (insn.srcReg !== null || (insn.dstSubReg !== null && insn.dstSubReg !== "full64")) return null;
  }
  const a = -insn.immediate;
  if (a === 16 || a === 32 || a === 64) {
    return a;
  }
  return null;
}

/**
 * Applies `and rsp, -A` / `and sp, x29, #-A` anchored to `frame.fpAnchorDepth`, charging
 * worst-case alignment slack `A - 8` into `frameAlloc` and isolating subsequent `[sp + disp]`
 * accesses strictly below the aligned base until `mov rsp, rbp` / `mov sp, x29`.
 */
export function applyDynamicStackAlign(
  frame: FrameState,
  align: 16 | 32 | 64,
  profile: LeafProfile,
  arch: ArchDescriptor,
): string | null {
  if (profile.maxLocalBytes <= 0) {
    return "untracked-rsp";
  }
  if (frame.fpAnchorDepth === undefined || frame.dynamicAlign !== undefined) {
    return "untracked-rsp";
  }
  const topPushed =
    frame.pushedDepths.length > 0
      ? (frame.pushedDepths[frame.pushedDepths.length - 1] as number)
      : 0;
  if (topPushed > frame.fpAnchorDepth) {
    return "frame-underflow";
  }
  const preAlignRspOffset = arch.id === "linux-aarch64" ? frame.fpAnchorDepth : frame.rspOffset;
  if (preAlignRspOffset < frame.fpAnchorDepth) {
    return "frame-underflow";
  }
  const slackBytes = align - 8;
  const worstDepth = preAlignRspOffset + slackBytes;
  if (worstDepth > profile.maxFrameBytes) {
    return "frame-overflow";
  }
  if (worstDepth - frame.pushes * 8 > profile.maxLocalBytes) {
    return "local-frame-overflow";
  }
  if (arch.id === "linux-aarch64" && frame.rspOffset !== frame.fpAnchorDepth) {
    frame.rspOffset = frame.fpAnchorDepth;
    clobberBelowRsp(frame);
  }
  frame.dynamicAlign = {
    align,
    slackBytes,
    preAlignRspOffset,
    alignedLocalOffset: 0,
    slots: new Map(),
  };
  frame.frameAlloc = joinFrameAllocHighWater(frame.frameAlloc, worstDepth);
  return null;
}

/** Restores `rsp`/`sp` to `frame.fpAnchorDepth` and exits any active dynamic alignment. */
export function applyFpRestore(frame: FrameState): string | null {
  if (frame.fpAnchorDepth === undefined) {
    return "untracked-rsp";
  }
  const anchor = frame.fpAnchorDepth;
  const topPushed =
    frame.pushedDepths.length > 0
      ? (frame.pushedDepths[frame.pushedDepths.length - 1] as number)
      : 0;
  if (anchor < frame.pushes * 8 || anchor < topPushed) {
    return "frame-underflow";
  }
  frame.dynamicAlign = undefined;
  frame.rspOffset = anchor;
  clobberBelowRsp(frame);
  return null;
}

/**
 * Applies a constant downward (`deltaBytesDown > 0`) or upward (`deltaBytesDown < 0`) stack
 * adjustment to `frame`, supporting both static and frame-anchored dynamically aligned frames.
 */
export function applyStackDelta(
  frame: FrameState,
  deltaBytesDown: number,
  profile: LeafProfile,
): string | null {
  if (frame.dynamicAlign !== undefined) {
    const dyn = frame.dynamicAlign;
    const nextAligned = dyn.alignedLocalOffset + deltaBytesDown;
    if (nextAligned < 0) {
      return "frame-underflow";
    }
    const worstDepth = dyn.preAlignRspOffset + dyn.slackBytes + nextAligned;
    if (worstDepth > profile.maxFrameBytes) {
      return "frame-overflow";
    }
    if (worstDepth - frame.pushes * 8 > profile.maxLocalBytes) {
      return "local-frame-overflow";
    }
    dyn.alignedLocalOffset = nextAligned;
    frame.frameAlloc = joinFrameAllocHighWater(frame.frameAlloc, worstDepth);
    if (deltaBytesDown < 0) {
      clobberBelowRsp(frame);
    } else if (deltaBytesDown > 0) {
      clobberStraddlingSpillSlots(dyn.slots, nextAligned);
    }
    return null;
  }
  const nextOffset = frame.rspOffset + deltaBytesDown;
  const minDepth =
    frame.pushedDepths.length > 0
      ? (frame.pushedDepths[frame.pushedDepths.length - 1] as number)
      : 0;
  if (nextOffset < frame.pushes * 8 || nextOffset < minDepth) {
    return "frame-underflow";
  }
  if (nextOffset > profile.maxFrameBytes) {
    return "frame-overflow";
  }
  if (nextOffset - frame.pushes * 8 > profile.maxLocalBytes) {
    return "local-frame-overflow";
  }
  frame.rspOffset = nextOffset;
  frame.frameAlloc = joinFrameAllocHighWater(frame.frameAlloc, nextOffset);
  if (deltaBytesDown < 0) {
    clobberBelowRsp(frame);
    if (frame.fpAnchorDepth !== undefined && nextOffset < frame.fpAnchorDepth) {
      frame.fpAnchorDepth = undefined;
    }
  } else if (deltaBytesDown > 0) {
    clobberStraddlingSpillSlots(frame.slots, nextOffset);
  }
  return null;
}

/**
 * Updates `frame.fpAnchorDepth` and enforces frame-pointer immutability while dynamic stack
 * alignment is active whenever `insn` writes `rbp` (x86-64) or `x29` (AArch64).
 */
export function updateFpAnchorForInsn(
  frame: FrameState,
  insn: DecodedInsn,
  profile: LeafProfile,
  arch: ArchDescriptor,
): string | null {
  const fp = framePointerReg(arch);
  let writesFp = false;
  for (let i = 0; i < insn.writesRegs.length; i++) {
    if (archNormalizeReg(arch, insn.writesRegs[i] as string) === fp) {
      writesFp = true;
      break;
    }
  }
  if (!writesFp) return null;
  if (frame.dynamicAlign !== undefined) {
    return "fp-modified-while-aligned";
  }
  if (isFpAnchorMov(insn, profile, arch)) {
    frame.fpAnchorDepth = frame.rspOffset;
    return null;
  }
  frame.fpAnchorDepth = undefined;
  return null;
}

/** Effective callee-saved SIMD register list for `(profile, arch)`. */
export function effectiveCalleeSavedSimd(
  profile: LeafProfile,
  _arch: ArchDescriptor,
): readonly string[] {
  return profile.calleeSavedSimd;
}

/** Canonicalizes a SIMD register name (`b/h/s/d/q/vN` -> `vN` on AArch64; `xmm/ymm/zmmN` -> `xmmN` on x86-64). */
export function normalizeSimdRegName(reg: string, arch: ArchDescriptor): string | null {
  if (arch.id === "linux-aarch64") {
    const norm = archNormalizeReg(arch, reg);
    return norm.startsWith("v") ? norm : null;
  }
  const lower = reg.toLowerCase();
  if (lower.startsWith("xmm")) return lower;
  if (lower.startsWith("ymm") || lower.startsWith("zmm")) return "xmm" + lower.slice(3);
  return null;
}

const X64_SIMD_SAVE_RESTORE_OPS: ReadonlySet<string> = new Set([
  "movaps",
  "movups",
  "movapd",
  "movupd",
  "movdqa",
  "movdqu",
  "vmovaps",
  "vmovups",
  "vmovapd",
  "vmovupd",
  "vmovdqa",
  "vmovdqu",
  "vmovdqa32",
  "vmovdqa64",
  "vmovdqu32",
  "vmovdqu64",
]);

/**
 * Tracks `savedSimd` stack slots (`d8..d15` 8/16B on AArch64, `xmm6..xmm15` 16/32/64B on Win64)
 * and updates `frame.dirtySimdRegs` across one instruction step.
 */
export function applySimdSaveRestore(
  state: FlowState,
  insn: DecodedInsn,
  profile: LeafProfile,
  arch: ArchDescriptor,
  dispDelta: number = 0,
): void {
  const preserved = effectiveCalleeSavedSimd(profile, arch);
  if (preserved.length === 0) return;
  const frame = state.frame;
  const activeOff = activeFrameOffset(frame);
  const restored: string[] = [];

  if (arch.id === "linux-aarch64") {
    if (
      insn.opClass === "neon_mov" &&
      insn.memAccess.length > 0 &&
      isFrameAccess(profile, insn.memAccess[0] as MemAccess, arch)
    ) {
      const first = insn.memAccess[0] as MemAccess;
      if (first.kind === "write") {
        const pairs: { reg: string | null; access: MemAccess }[] =
          insn.opName === "stp" && insn.memAccess.length === 2
            ? [
                { reg: insn.srcReg, access: first },
                { reg: insn.srcReg2, access: insn.memAccess[1] as MemAccess },
              ]
            : insn.opName === "str" || insn.opName === "stur"
              ? [{ reg: insn.srcReg, access: first }]
              : [];
        for (let i = 0; i < pairs.length; i++) {
          const p = pairs[i]!;
          const range = frameAccessRange(frame, p.access.disp + dispDelta, p.access.width);
          invalidateOverlappingSpillSlots(activeFrameSlots(frame), range.lo, range.hi);
          if (
            p.reg !== null &&
            p.access.width >= 8 &&
            isTrackableStackInterval(range.lo, range.hi, activeOff, profile.redZoneBytes)
          ) {
            const canon = normalizeSimdRegName(p.reg, arch);
            if (canon !== null && preserved.indexOf(canon) >= 0 && !isSimdRegDirty(frame, canon)) {
              setFrameSavedSimdInterval(frame, range.lo, range.hi, canon);
            }
          }
        }
        return;
      }
      if (first.kind === "read") {
        const pairs: { reg: string | null; access: MemAccess }[] =
          insn.opName === "ldp" && insn.memAccess.length === 2
            ? [
                { reg: insn.dstReg, access: first },
                { reg: insn.srcReg2, access: insn.memAccess[1] as MemAccess },
              ]
            : insn.opName === "ldr" || insn.opName === "ldur"
              ? [{ reg: insn.dstReg, access: first }]
              : [];
        const restoredHere = new Map<string, boolean>();
        for (let i = 0; i < pairs.length; i++) {
          const p = pairs[i]!;
          if (p.reg === null) continue;
          const canon = normalizeSimdRegName(p.reg, arch);
          if (canon === null || preserved.indexOf(canon) < 0) continue;
          const range = frameAccessRange(frame, p.access.disp + dispDelta, p.access.width);
          const ok =
            p.access.width >= 8 &&
            isTrackableStackInterval(range.lo, range.hi, activeOff, profile.redZoneBytes) &&
            readFrameSavedSimdInterval(frame, range.lo, range.hi, canon);
          const prev = restoredHere.get(canon);
          restoredHere.set(canon, prev === undefined ? ok : prev && ok);
        }
        for (const [canon, ok] of restoredHere.entries()) {
          if (ok) {
            clearSimdRegDirty(frame, canon);
            restored.push(canon);
          } else {
            markSimdRegDirty(frame, canon);
          }
        }
      }
    }
  } else {
    if (
      insn.opName !== "vzeroupper" &&
      X64_SIMD_SAVE_RESTORE_OPS.has(insn.opName) &&
      (insn.evexMask === undefined || insn.evexMask === null) &&
      insn.memAccess.length === 1 &&
      isFrameAccess(profile, insn.memAccess[0] as MemAccess, arch)
    ) {
      const access = insn.memAccess[0] as MemAccess;
      const range = frameAccessRange(frame, access.disp, access.width);
      if (access.kind === "write") {
        if (
          insn.srcReg !== null &&
          access.width >= 16 &&
          isTrackableStackInterval(range.lo, range.hi, activeOff, profile.redZoneBytes)
        ) {
          const canon = normalizeSimdRegName(insn.srcReg, arch);
          if (canon !== null && preserved.indexOf(canon) >= 0 && !isSimdRegDirty(frame, canon)) {
            setFrameSavedSimdInterval(frame, range.lo, range.hi, canon);
          }
        }
        return;
      }
      if (access.kind === "read" && insn.dstReg !== null) {
        const canon = normalizeSimdRegName(insn.dstReg, arch);
        if (canon !== null && preserved.indexOf(canon) >= 0) {
          const ok =
            access.width >= 16 &&
            isTrackableStackInterval(range.lo, range.hi, activeOff, profile.redZoneBytes) &&
            readFrameSavedSimdInterval(frame, range.lo, range.hi, canon);
          if (ok) {
            clearSimdRegDirty(frame, canon);
            restored.push(canon);
          } else {
            markSimdRegDirty(frame, canon);
          }
        }
      }
    }
  }

  if (arch.id !== "linux-aarch64" && insn.opName === "vzeroupper") {
    return;
  }
  for (let i = 0; i < insn.writesRegs.length; i++) {
    const canon = normalizeSimdRegName(insn.writesRegs[i] as string, arch);
    if (canon !== null && preserved.indexOf(canon) >= 0 && restored.indexOf(canon) < 0) {
      markSimdRegDirty(frame, canon);
    }
  }
}

/** Verifies every callee-saved SIMD register holds its entry value at a return or tail call. */
export function checkSimdReturnDiscipline(
  frame: FrameState,
  insn: DecodedInsn,
  arch: ArchDescriptor,
): Violation | null {
  if (frame.dirtySimdRegs === undefined || frame.dirtySimdRegs.length === 0) {
    return null;
  }
  const reg = frame.dirtySimdRegs[0] as string;
  if (arch.id === "linux-aarch64") {
    return bad(
      "stack-imbalance",
      insn,
      "callee-saved SIMD registers",
      `callee-saved SIMD register ${reg} is not restored to its entry value at this return`,
    );
  }
  return bad(
    "abi-violation",
    insn,
    `callee-saved SIMD register ${reg}`,
    `callee-saved SIMD register ${reg} is not restored to its entry value at this return`,
  );
}

function applyArm64StackStep(state: FlowState, stackDelta: number, profile: LeafProfile): string | null {
  if (stackDelta === 0 || stackDelta % 16 !== 0) {
    return "untracked-rsp";
  }
  const err = applyStackDelta(state.frame, -stackDelta, profile);
  if (err === null && stackDelta > 0) {
    invalidateLocalStackAliasesBelowRsp(state);
  }
  return err;
}

function recordArm64FrameStoreAt(
  state: FlowState,
  disp: number,
  width: number,
  stored: RegVal | null,
  profile: LeafProfile,
  storedTainted: boolean = false,
): void {
  const valTainted = storedTainted || (stored !== null && ptrIsNonEscaping(state, stored));
  if (state.frame.dynamicAlign === undefined && state.frame.callerSlots !== undefined && disp >= state.frame.rspOffset) {
    const entryLo = disp - state.frame.rspOffset;
    const entryHi = entryLo + width;
    for (const [off, prev] of state.frame.callerSlots.entries()) {
      if (entryLo < off + 8 && entryHi > off) {
        if (entryLo === off && width === 8) {
          const nextCs: { initialized: boolean; value: RegVal; nonEscaping?: boolean } = {
            initialized: true,
            value: stored ?? topVal(),
          };
          if (valTainted) nextCs.nonEscaping = true;
          state.frame.callerSlots.set(off, nextCs);
        } else {
          const nextCs: { initialized: boolean; value: RegVal; nonEscaping?: boolean } = {
            initialized: prev.initialized,
            value: topVal(),
          };
          if (valTainted || prev.nonEscaping === true) nextCs.nonEscaping = true;
          state.frame.callerSlots.set(off, nextCs);
        }
      }
    }
    return;
  }
  const range = frameAccessRange(state.frame, disp, width);
  invalidateOverlappingSpillSlots(activeFrameSlots(state.frame), range.lo, range.hi);
  if (stored !== null && stored.tag === "saved" && state.frame.dynamicAlign === undefined) {
    invalidateLocalStackAliasesInDepthRange(state, range.lo, range.hi);
  }
  if (
    (stored !== null || valTainted) &&
    isTrackableStackInterval(range.lo, range.hi, activeFrameOffset(state.frame), profile.redZoneBytes)
  ) {
    setFrameSpillInterval(state.frame, range.lo, range.hi, stored ?? topVal(), valTainted);
  }
}

/** Smallest `2^k - 1` greater than or equal to `n` (for `0 <= n <= MAX_TRACKED`). */
function bitCeilMask(n: number): number {
  if (n <= 0) return 0;
  let mask = 1;
  while (mask < n && mask < MAX_TRACKED) {
    mask = mask * 2 + 1;
  }
  return mask > MAX_TRACKED ? MAX_TRACKED : mask;
}

/**
 * True when every candidate region base of `ptr` is length-related to `state.lengthRegion`
 * (`regionLength(state, base, arch)?.related === true`). Gates `maxOffMinusLen` and
 * `regSumLen`-derived walks so length-relative bounds apply to any related contract region
 * (`"buf"`, `"scratch"`, `"arena"`, `"input"`, ...) without leaking onto unrelated regions.
 */
export function ptrRegionRelated(
  state: FlowState,
  ptr: PtrVal,
  arch: ArchDescriptor = DEFAULT_ARCH,
): boolean {
  const bases = ptrBases(ptr);
  if (bases.length === 0) return false;
  for (let i = 0; i < bases.length; i++) {
    const reg = regionLength(state, bases[i] as string, arch);
    if (reg === null || !reg.related) return false;
  }
  return true;
}

/**
 * Shared abstract transfer for `ptr + idx` (non-null pointer + unsigned interval).
 * Preserves `maxOffMinusLen` iff `ptrRegionRelated(state, ptr, arch)` holds, avoiding
 * cross-region length leakage (`add_ptr_int_related_max_rel` / `neg_unrelated_region_max_rel`
 * in `prove-transfers.ts`). Precedent: Cousot & Cousot (1977) interval abstract interpretation.
 */
export function addPtrAndInt(
  state: FlowState,
  ptr: PtrVal,
  idx: IntVal,
  arch: ArchDescriptor = DEFAULT_ARCH,
): RegVal {
  if (ptr.nullable) return topVal();
  const offLo = ptr.offLo + idx.lo;
  const offHi = ptr.offHi + idx.hi;
  const minOff = ptrMayReferenceLocalStack(ptr) ? -MAX_TRACKED : 0;
  if (!Number.isSafeInteger(offLo) || !Number.isSafeInteger(offHi) || offLo < minOff || offHi > MAX_TRACKED) {
    return topVal();
  }
  const related = ptrRegionRelated(state, ptr, arch);
  let maxOffMinusLen: number | null = null;
  if (related) {
    if (idx.maxMinusLen !== null) {
      const cand = ptr.offHi + idx.maxMinusLen;
      if (Number.isSafeInteger(cand)) {
        maxOffMinusLen = cand;
      }
    }
    if (ptr.maxOffMinusLen !== null) {
      const cand = ptr.maxOffMinusLen + idx.hi;
      if (Number.isSafeInteger(cand) && (maxOffMinusLen === null || cand < maxOffMinusLen)) {
        maxOffMinusLen = cand;
      }
    }
  }
  const walks = idx.lo === idx.hi ? shiftWalks(ptr.walks, idx.lo) : [];
  return ptrWalking(
    offLo,
    offHi,
    maxOffMinusLen,
    walks,
    ptr.base,
    false,
    ptr.bases,
    ptr.align,
    gcdAlign(ptrOffAlign(ptr), idx.align),
    gcdAlign(ptrAbsAlign(ptr), idx.align),
  );
}

/**
 * True iff `a` and `b` are both non-null, non-ambiguous pointers into the exact same
 * declared, non-synthetic live allocation with in-range `[0, MAX_TRACKED]` offsets.
 *
 * Restricts `ptr1 - ptr2` and `cmp ptr1, ptr2` strictly to a single proven common live
 * allocation identity (never ambiguous VSA base sets, never interned `rodata#ret_*` regions,
 * never nullable pointers).
 */
export function sameSingleNonNullPtrBase(
  state: FlowState,
  a: PtrVal,
  b: PtrVal,
  arch: ArchDescriptor = DEFAULT_ARCH,
): boolean {
  if (a.nullable || b.nullable) return false;
  if (ptrIsAmbiguous(a) || ptrIsAmbiguous(b)) return false;
  if (a.base !== b.base) return false;
  if (isSyntheticRoRegionId(a.base)) return false;
  if (regionLength(state, a.base, arch) === null) return false;
  if (
    a.offLo < 0 ||
    a.offHi > MAX_TRACKED ||
    a.offLo > a.offHi ||
    b.offLo < 0 ||
    b.offHi > MAX_TRACKED ||
    b.offLo > b.offHi
  ) {
    return false;
  }
  return true;
}

/**
 * Shared abstract transfer for 64-bit `ptr1 - ptr2` restricted strictly to a single proven
 * common live allocation identity (`sub64_ptr_same_base_sound` in `prove-transfers.ts`).
 * Fails closed to `topVal()` if the subtraction can underflow below 0, if either pointer is
 * nullable or multi-base, or if the bases do not share one live allocation identity.
 */
export function subPtrs(
  state: FlowState,
  dst: PtrVal,
  src: PtrVal,
  arch: ArchDescriptor = DEFAULT_ARCH,
): RegVal {
  if (!sameSingleNonNullPtrBase(state, dst, src, arch)) {
    return topVal();
  }
  const lo = dst.offLo - src.offHi;
  const hi = dst.offHi - src.offLo;
  if (!Number.isSafeInteger(lo) || !Number.isSafeInteger(hi) || lo < 0 || hi > MAX_TRACKED) {
    return topVal();
  }
  let maxMinusLen: number | null = null;
  if (dst.maxOffMinusLen !== null && ptrRegionRelated(state, dst, arch)) {
    const cand = dst.maxOffMinusLen - src.offLo;
    if (Number.isSafeInteger(cand)) {
      maxMinusLen = cand;
    }
  }
  const offAlign = gcdAlign(ptrOffAlign(dst), ptrOffAlign(src));
  const align = lo === hi ? pow2AlignOfConst(lo) : offAlign;
  return intVal(lo, hi, null, maxMinusLen, align);
}

/**
 * Shared abstract transfer for aligning a non-null pointer down by `-N` (`N` power of two in `[2, MAX_ALIGN]`)
 * when `ptr.offLo >= N - 1`, preserving region membership and proving `absAlign >= N`.
 */
export function andPtrNegPow2Mask(ptr: PtrVal, rawImm: number): RegVal {
  if (ptr.nullable || rawImm >= 0) return topVal();
  const n = -rawImm;
  if (isPow2Align(n) && ptr.offLo >= n - 1) {
    return ptrVal(
      ptr.offLo - (n - 1),
      ptr.offHi,
      ptr.maxOffMinusLen,
      ptr.base,
      false,
      ptr.bases,
      ptr.align,
      1,
      Math.max(ptrAbsAlign(ptr), n),
    );
  }
  return topVal();
}

/**
 * Shared abstract transfer for unsigned bitwise `or` (`or` / `orr`) over `[0, MAX_TRACKED]`.
 * Bounds `(a | b)` within `[max(a.lo, b.lo), bitCeilMask(max(a.hi, b.hi))]` and preserves
 * common power-of-two trailing-zero alignment `gcdAlign(a.align, b.align)` (`or64_bitceil`,
 * `xor64_bitceil_align` in `prove-transfers.ts`). Precedent: Warren (2012) *Hacker's Delight*
 * Ch. 4 & Cousot & Cousot (1977) interval abstract interpretation.
 */
export function evalBitwiseOr(a: RegVal, b: RegVal): RegVal {
  if (!isInt(a) || !isInt(b) || a.hi > MAX_TRACKED || b.hi > MAX_TRACKED) {
    return topVal();
  }
  if (a.lo === a.hi && b.lo === b.hi) {
    const value = (a.lo | b.lo) >>> 0;
    return value <= MAX_TRACKED ? intVal(value, value, null, null, pow2AlignOfConst(value)) : topVal();
  }
  const hi = bitCeilMask(a.hi > b.hi ? a.hi : b.hi);
  const lo = a.lo > b.lo ? a.lo : b.lo;
  return intVal(lo <= hi ? lo : 0, hi, null, null, gcdAlign(a.align, b.align));
}

/**
 * Shared abstract transfer for unsigned bitwise `xor` (`xor` / `eor`) over `[0, MAX_TRACKED]`.
 * Bounds `(a ^ b)` within `[0, bitCeilMask(max(a.hi, b.hi))]` and preserves common
 * power-of-two trailing-zero alignment `gcdAlign(a.align, b.align)` (`xor64_bitceil_align`
 * in `prove-transfers.ts`). Precedent: Warren (2012) *Hacker's Delight* Ch. 4 &
 * Cousot & Cousot (1977) interval abstract interpretation.
 */
export function evalBitwiseXor(a: RegVal, b: RegVal): RegVal {
  if (!isInt(a) || !isInt(b) || a.hi > MAX_TRACKED || b.hi > MAX_TRACKED) {
    return topVal();
  }
  if (a.lo === a.hi && b.lo === b.hi) {
    const value = (a.lo ^ b.lo) >>> 0;
    return value <= MAX_TRACKED ? intVal(value, value, null, null, pow2AlignOfConst(value)) : topVal();
  }
  return intVal(0, bitCeilMask(a.hi > b.hi ? a.hi : b.hi), null, null, gcdAlign(a.align, b.align));
}

/**
 * Shared abstract transfer for scaling an unsigned `IntVal` by a non-negative constant
 * `factor` (`shl` / `lsl` / constant `imul` / constant `mul`). Preserves exact interval,
 * power-of-two alignment, and `scaledMaxMinusLen` (`scale64_lsl_mul_scaled_upper_sound`
 * in `prove-transfers.ts`). Precedent: Cousot & Cousot (1977) interval abstract interpretation.
 */
export function scaleIntByFactor(src: IntVal, factor: number, maxRes: number = MAX_TRACKED): RegVal {
  if (!Number.isSafeInteger(factor) || factor < 0) return topVal();
  if (factor === 0) return intVal(0, 0, null, null, MAX_ALIGN);
  if (factor === 1) return src.hi <= maxRes ? src : topVal();
  if (src.hi > Math.floor(maxRes / factor)) return topVal();
  const lo = src.lo * factor;
  const hi = src.hi * factor;
  if (!Number.isSafeInteger(lo) || !Number.isSafeInteger(hi) || lo < 0 || hi > maxRes) {
    return topVal();
  }
  const fAlign = pow2AlignOfConst(factor);
  const nextAlign = src.align * fAlign;
  const align = nextAlign > MAX_ALIGN ? MAX_ALIGN : nextAlign;
  let scaled: ScaledUpperLen | undefined = undefined;
  if (factor <= MAX_WALK_COEFF && src.maxMinusLen !== null) {
    const sm = src.maxMinusLen * factor;
    if (Number.isSafeInteger(sm)) scaled = { scale: factor, max: sm };
  } else if (src.scaledMaxMinusLen !== undefined) {
    const ns = src.scaledMaxMinusLen.scale * factor;
    const sm = src.scaledMaxMinusLen.max * factor;
    if (ns <= MAX_WALK_COEFF && Number.isSafeInteger(sm)) scaled = { scale: ns, max: sm };
  }
  return withScaledUpper(intVal(lo, hi, null, null, align), scaled);
}

/**
 * Shared abstract transfer for constant-count left shift (`shl` / `lsl`) on an unsigned `IntVal`.
 */
export function shiftLeftInt(src: IntVal, count: number, opWidth: number): RegVal {
  if (!Number.isSafeInteger(count) || count < 0 || count >= opWidth) return topVal();
  if (count === 0) return src;
  if (src.lo === 0 && src.hi === 0) return intVal(0, 0, null, null, MAX_ALIGN);
  if (count > 31) return topVal();
  const maxRes = opWidth === 32 ? 0xffffffff : MAX_TRACKED;
  return scaleIntByFactor(src, Math.pow(2, count), maxRes);
}

type BitWord = { readonly lo: number; readonly hi: number };

function extractConstU64(v: RegVal, opWidth: 32 | 64): BitWord | null {
  if (isInt(v) && v.lo === v.hi && v.lo >= 0 && v.lo <= 0xffffffff) {
    return { lo: v.lo >>> 0, hi: 0 };
  }
  if (isSInt(v) && v.width === opWidth && v.lo === v.hi && v.lo < 0 && v.lo >= sintMin(opWidth)) {
    return { lo: (4294967296 + v.lo) >>> 0, hi: opWidth === 64 ? 0xffffffff : 0 };
  }
  return null;
}

function regValFromConstU64(lo: number, hi: number, opWidth: 32 | 64): RegVal {
  const uLo = lo >>> 0;
  if (opWidth === 32) {
    return intVal(uLo, uLo, null, null, pow2AlignOfConst(uLo));
  }
  const uHi = hi >>> 0;
  if (uHi === 0) {
    return intVal(uLo, uLo, null, null, pow2AlignOfConst(uLo));
  }
  if (uHi === 0xffffffff && uLo >= 1) {
    const signed = uLo - 4294967296;
    return sintVal(64, signed, signed, pow2AlignOfConst(Math.abs(signed)));
  }
  return topVal(64);
}

function lowMaskBitWord(widthBits: number, opWidth: 32 | 64): BitWord {
  if (widthBits <= 0) return { lo: 0, hi: 0 };
  if (widthBits <= 32 || opWidth === 32) {
    const eff = widthBits >= 32 ? 32 : widthBits;
    return { lo: (0xffffffff >>> (32 - eff)) >>> 0, hi: 0 };
  }
  const hiBits = widthBits >= 64 ? 32 : widthBits - 32;
  return { lo: 0xffffffff, hi: (0xffffffff >>> (32 - hiBits)) >>> 0 };
}

function shlBitWord(word: BitWord, shift: number, opWidth: 32 | 64): BitWord {
  const uLo = word.lo >>> 0;
  if (opWidth === 32) {
    const s = shift & 31;
    return { lo: s === 0 ? uLo : (uLo << s) >>> 0, hi: 0 };
  }
  const uHi = word.hi >>> 0;
  const s = shift & 63;
  if (s === 0) return { lo: uLo, hi: uHi };
  if (s === 32) return { lo: 0, hi: uLo };
  if (s < 32) {
    return {
      lo: (uLo << s) >>> 0,
      hi: ((uHi << s) | (uLo >>> (32 - s))) >>> 0,
    };
  }
  return { lo: 0, hi: (uLo << (s - 32)) >>> 0 };
}

function rorBitWord(word: BitWord, count: number, opWidth: 32 | 64): BitWord {
  const uLo = word.lo >>> 0;
  if (opWidth === 32) {
    const c = count & 31;
    if (c === 0) return { lo: uLo, hi: 0 };
    return { lo: ((uLo >>> c) | (uLo << (32 - c))) >>> 0, hi: 0 };
  }
  const uHi = word.hi >>> 0;
  const c = count & 63;
  if (c === 0) return { lo: uLo, hi: uHi };
  if (c === 32) return { lo: uHi, hi: uLo };
  if (c < 32) {
    return {
      lo: ((uLo >>> c) | (uHi << (32 - c))) >>> 0,
      hi: ((uHi >>> c) | (uLo << (32 - c))) >>> 0,
    };
  }
  const s = c - 32;
  return {
    lo: ((uHi >>> s) | (uLo << (32 - s))) >>> 0,
    hi: ((uLo >>> s) | (uHi << (32 - s))) >>> 0,
  };
}

function extrBitWord(hiW: BitWord, loW: BitWord, lsb: number, opWidth: 32 | 64): BitWord {
  const lLo = loW.lo >>> 0;
  const hLo = hiW.lo >>> 0;
  if (opWidth === 32) {
    const c = lsb & 31;
    if (c === 0) return { lo: lLo, hi: 0 };
    return { lo: ((lLo >>> c) | (hLo << (32 - c))) >>> 0, hi: 0 };
  }
  const lHi = loW.hi >>> 0;
  const hHi = hiW.hi >>> 0;
  const c = lsb & 63;
  if (c === 0) return { lo: lLo, hi: lHi };
  if (c === 32) return { lo: lHi, hi: hLo };
  if (c < 32) {
    return {
      lo: ((lLo >>> c) | (lHi << (32 - c))) >>> 0,
      hi: ((lHi >>> c) | (hLo << (32 - c))) >>> 0,
    };
  }
  const s = c - 32;
  return {
    lo: ((lHi >>> s) | (hLo << (32 - s))) >>> 0,
    hi: ((hLo >>> s) | (hHi << (32 - s))) >>> 0,
  };
}

function ubfxBitWord(word: BitWord, lsb: number, widthBits: number, opWidth: 32 | 64): BitWord {
  const shifted = extrBitWord({ lo: 0, hi: 0 }, word, lsb, opWidth);
  const mask = lowMaskBitWord(widthBits, opWidth);
  return {
    lo: (shifted.lo & mask.lo) >>> 0,
    hi: opWidth === 32 ? 0 : ((shifted.hi & mask.hi) >>> 0),
  };
}

/**
 * Sound abstract transfer for AArch64 unsigned bitfield extract (`ubfx` / `ubfm` with `imms >= immr`).
 * Verified by `arm64_ubfx_bounded` in `prove-transfers.ts`.
 */
export function evalArm64Ubfx(src: RegVal, lsb: number, widthBits: number, opWidth: 32 | 64): RegVal {
  if (lsb < 0 || widthBits < 1 || lsb + widthBits > opWidth) return topVal();
  const c = extractConstU64(src, opWidth);
  if (c !== null) {
    const f = ubfxBitWord(c, lsb, widthBits, opWidth);
    return regValFromConstU64(f.lo, f.hi, opWidth);
  }
  if (isInt(src) && src.hi <= MAX_TRACKED) {
    if (lsb >= 32) return intVal(0, 0, null, null, MAX_ALIGN);
    if (lsb + widthBits > 32) {
      if (lsb === 0) return src;
      const factor = Math.pow(2, lsb);
      return intVal(Math.floor(src.lo / factor), Math.floor(src.hi / factor), null, null);
    }
    const mask = Math.pow(2, widthBits) - 1;
    if (lsb === 0 && src.hi <= mask) return src;
    const period = Math.pow(2, lsb + widthBits);
    if (Math.floor(src.lo / period) === Math.floor(src.hi / period)) {
      const factor = Math.pow(2, lsb);
      const lo = Math.floor((src.lo % period) / factor);
      const hi = Math.floor((src.hi % period) / factor);
      return intVal(lo, hi, null, null, lo === hi ? pow2AlignOfConst(lo) : 1);
    }
    return intVal(0, mask, null, null);
  }
  if (widthBits <= 32) {
    return intVal(0, Math.pow(2, widthBits) - 1, null, null);
  }
  return topVal(undefined, widthBits);
}

/**
 * Sound abstract transfer for AArch64 unsigned bitfield insert in zero (`ubfiz` / `ubfm` with `imms < immr`).
 */
export function evalArm64Ubfiz(src: RegVal, lsb: number, widthBits: number, opWidth: 32 | 64): RegVal {
  if (lsb < 0 || widthBits < 1 || lsb + widthBits > opWidth) return topVal();
  const c = extractConstU64(src, opWidth);
  if (c !== null) {
    const low = ubfxBitWord(c, 0, widthBits, opWidth);
    const shifted = shlBitWord(low, lsb, opWidth);
    return regValFromConstU64(shifted.lo, shifted.hi, opWidth);
  }
  const low = evalArm64Ubfx(src, 0, widthBits, opWidth);
  if (isInt(low)) {
    if (low.lo === 0 && low.hi === 0) return intVal(0, 0, null, null, MAX_ALIGN);
    if (lsb <= 31) {
      return scaleIntByFactor(low, Math.pow(2, lsb), opWidth === 32 ? 0xffffffff : MAX_TRACKED);
    }
  }
  return topVal();
}

/**
 * Sound abstract transfer for AArch64 signed bitfield extract (`sbfx` / `sbfm` with `imms >= immr`).
 * Produces unsigned `IntVal` when the extracted sign bit is proven 0, and signed `SIntVal`
 * when negative values are possible (`arm64_sbfx_nonneg_sound` and `arm64_sbfx_signed_range_sound`
 * in `prove-transfers.ts`).
 */
export function evalArm64Sbfx(src: RegVal, lsb: number, widthBits: number, opWidth: 32 | 64): RegVal {
  if (lsb < 0 || widthBits < 1 || lsb + widthBits > opWidth) return topVal();
  const c = extractConstU64(src, opWidth);
  if (c !== null) {
    const f = ubfxBitWord(c, lsb, widthBits, opWidth);
    if (widthBits <= 32) {
      const signBit = Math.pow(2, widthBits - 1);
      if (f.lo < signBit) {
        return intVal(f.lo, f.lo, null, null, pow2AlignOfConst(f.lo));
      }
      const signed = f.lo - Math.pow(2, widthBits);
      return sintVal(opWidth, signed, signed, pow2AlignOfConst(Math.abs(signed)));
    }
    const signBitHi = Math.pow(2, widthBits - 33);
    if (f.hi < signBitHi) {
      return f.hi === 0 ? intVal(f.lo, f.lo, null, null, pow2AlignOfConst(f.lo)) : topVal(64);
    }
    const topMaskHi = widthBits === 64 ? 0 : ((~(0xffffffff >>> (64 - widthBits))) >>> 0);
    const sHi = (f.hi | topMaskHi) >>> 0;
    return regValFromConstU64(f.lo, sHi, 64);
  }
  if (isInt(src) && src.hi <= MAX_TRACKED) {
    if (lsb >= 32) return intVal(0, 0, null, null, MAX_ALIGN);
    if (lsb + widthBits > 32) {
      if (lsb === 0) return src;
      const factor = Math.pow(2, lsb);
      return intVal(Math.floor(src.lo / factor), Math.floor(src.hi / factor), null, null);
    }
    const mod = Math.pow(2, widthBits);
    const signBit = Math.pow(2, widthBits - 1);
    if (lsb === 0 && src.hi < signBit) return src;
    const period = Math.pow(2, lsb + widthBits);
    if (Math.floor(src.lo / period) === Math.floor(src.hi / period)) {
      const factor = Math.pow(2, lsb);
      const fLo = Math.floor((src.lo % period) / factor);
      const fHi = Math.floor((src.hi % period) / factor);
      if (fHi < signBit) {
        return intVal(fLo, fHi, null, null, fLo === fHi ? pow2AlignOfConst(fLo) : 1);
      }
      if (fLo >= signBit) {
        const sLo = fLo - mod;
        const sHi = fHi - mod;
        return sintVal(opWidth, sLo, sHi, sLo === sHi ? pow2AlignOfConst(Math.abs(sLo)) : 1);
      }
    }
    return sintVal(opWidth, -signBit, signBit - 1);
  }
  if (isSInt(src) && src.width === opWidth && lsb === 0) {
    if (widthBits > 32) return src;
    const signBit = Math.pow(2, widthBits - 1);
    if (src.lo >= -signBit && src.hi <= signBit - 1) return src;
  }
  if (widthBits <= 32) {
    const signBit = Math.pow(2, widthBits - 1);
    return sintVal(opWidth, -signBit, signBit - 1);
  }
  return topVal();
}

/**
 * Sound abstract transfer for AArch64 signed bitfield insert in zero (`sbfiz` / `sbfm` with `imms < immr`).
 * Verified by `arm64_sbfiz_scale_sound` in `prove-transfers.ts`.
 */
export function evalArm64Sbfiz(src: RegVal, lsb: number, widthBits: number, opWidth: 32 | 64): RegVal {
  if (lsb < 0 || widthBits < 1 || lsb + widthBits > opWidth) return topVal();
  const extracted = evalArm64Sbfx(src, 0, widthBits, opWidth);
  if (isInt(extracted)) {
    if (extracted.lo === 0 && extracted.hi === 0) return intVal(0, 0, null, null, MAX_ALIGN);
    if (lsb <= 31) {
      return scaleIntByFactor(extracted, Math.pow(2, lsb), opWidth === 32 ? 0xffffffff : MAX_TRACKED);
    }
    return topVal();
  }
  if (isSInt(extracted) && extracted.width === opWidth && lsb <= 31) {
    const factor = Math.pow(2, lsb);
    const lo = extracted.lo * factor;
    const hi = extracted.hi * factor;
    if (lo >= sintMin(opWidth) && hi <= sintMax(opWidth)) {
      const nextAlign = extracted.align * pow2AlignOfConst(factor);
      const align = nextAlign > MAX_ALIGN ? MAX_ALIGN : nextAlign;
      return sintVal(opWidth, lo, hi, align);
    }
  }
  return topVal();
}

function evalArm64InsertField(
  dst: RegVal,
  src: RegVal,
  srcLsb: number,
  destLsb: number,
  widthBits: number,
  opWidth: 32 | 64,
): RegVal {
  if (
    srcLsb < 0 ||
    destLsb < 0 ||
    widthBits < 1 ||
    srcLsb + widthBits > opWidth ||
    destLsb + widthBits > opWidth
  ) {
    return topVal();
  }
  if (destLsb === 0 && widthBits === opWidth) {
    return evalArm64Ubfx(src, srcLsb, widthBits, opWidth);
  }
  const dConst = extractConstU64(dst, opWidth);
  const sConst = extractConstU64(src, opWidth);
  if (dConst !== null && sConst !== null) {
    const field = ubfxBitWord(sConst, srcLsb, widthBits, opWidth);
    const ins = shlBitWord(field, destLsb, opWidth);
    const mask = shlBitWord(lowMaskBitWord(widthBits, opWidth), destLsb, opWidth);
    const resLo = ((dConst.lo & (~mask.lo >>> 0)) | (ins.lo & mask.lo)) >>> 0;
    const resHi = opWidth === 32 ? 0 : (((dConst.hi & (~mask.hi >>> 0)) | (ins.hi & mask.hi)) >>> 0);
    return regValFromConstU64(resLo, resHi, opWidth);
  }
  const fieldVal = evalArm64Ubfx(src, srcLsb, widthBits, opWidth);
  let dstInt: IntVal;
  if (isInt(dst) && dst.hi <= MAX_TRACKED) {
    dstInt = dst;
  } else if (opWidth === 32) {
    dstInt = { tag: "int", lo: 0, hi: 0xffffffff, minMinusLen: null, maxMinusLen: null, align: 1 };
  } else {
    return topVal();
  }
  if (destLsb >= 32) {
    if (isInt(fieldVal) && fieldVal.lo === 0 && fieldVal.hi === 0) return dstInt;
    return topVal();
  }
  let effWidth = widthBits;
  if (destLsb + widthBits > 32) {
    const maxLowField = Math.pow(2, 32 - destLsb) - 1;
    if (!isInt(fieldVal) || fieldVal.hi > maxLowField) return topVal();
    effWidth = 32 - destLsb;
  }
  const base = Math.pow(2, destLsb);
  const span = Math.pow(2, effWidth);
  const end = Math.pow(2, destLsb + effWidth);
  const fieldMax = span - 1;
  const fLo = isInt(fieldVal) ? fieldVal.lo : 0;
  const fHi = isInt(fieldVal) && fieldVal.hi <= fieldMax ? fieldVal.hi : fieldMax;
  const insLo = fLo * base;
  const insHi = fHi * base;
  const dLo = dstInt.lo;
  const dHi = dstInt.hi;
  const highLo = Math.floor(dLo / end) * end;
  const highHi = Math.floor(dHi / end) * end;
  let clearLo: number;
  let clearHi: number;
  if (destLsb === 0) {
    clearLo = highLo;
    clearHi = highHi;
  } else if (Math.floor(dLo / base) === Math.floor(dHi / base)) {
    clearLo = highLo + (dLo % base);
    clearHi = highHi + (dHi % base);
  } else {
    clearLo = highLo;
    const capped = highHi + (base - 1);
    clearHi = dHi < capped ? dHi : capped;
  }
  const resLo = clearLo + insLo;
  const resHi = clearHi + insHi;
  let align = 1;
  if (resLo === resHi) {
    align = pow2AlignOfConst(resLo);
  } else if (clearLo === 0 && clearHi === 0) {
    const fAlign = isInt(fieldVal) ? fieldVal.align : 1;
    const nextAlign = fAlign * pow2AlignOfConst(base);
    align = nextAlign > MAX_ALIGN ? MAX_ALIGN : nextAlign;
  } else if (destLsb === 0 && isInt(fieldVal)) {
    align = gcdAlign(end >= MAX_ALIGN ? MAX_ALIGN : end, fieldVal.align);
  }
  return intVal(resLo, resHi, null, null, align);
}

/**
 * Sound abstract transfer for AArch64 bitfield extract and insert at low end (`bfxil` / `bfm` with `imms >= immr`).
 * Verified by `arm64_bfxil_interval_sound` in `prove-transfers.ts`.
 */
export function evalArm64Bfxil(
  dst: RegVal,
  src: RegVal,
  lsb: number,
  widthBits: number,
  opWidth: 32 | 64,
): RegVal {
  return evalArm64InsertField(dst, src, lsb, 0, widthBits, opWidth);
}

/**
 * Sound abstract transfer for AArch64 bitfield insert (`bfi` / `bfc` / `bfm` with `imms < immr`).
 * Verified by `arm64_bfi_interval_sound` in `prove-transfers.ts`.
 */
export function evalArm64Bfi(
  dst: RegVal,
  src: RegVal,
  lsb: number,
  widthBits: number,
  opWidth: 32 | 64,
): RegVal {
  return evalArm64InsertField(dst, src, 0, lsb, widthBits, opWidth);
}

/**
 * Sound abstract transfer for AArch64 rotate right (`ror rd, rn, #imm` and `ror rd, rn, rm`).
 * Folds exact constants and preserves tight intervals when no non-zero bits wrap into the high half
 * (`arm64_ror64_aligned_sound` in `prove-transfers.ts`).
 */
export function evalArm64Ror(src: RegVal, count: number | null, opWidth: 32 | 64): RegVal {
  if (isInt(src) && src.lo === 0 && src.hi === 0) {
    return intVal(0, 0, null, null, MAX_ALIGN);
  }
  const srcNz = effectiveNonZeroWidth(src);
  if (count === null) {
    if (opWidth === 32) {
      return intVal(0, 0xffffffff, null, null, 1, srcNz !== undefined && srcNz <= 32 ? 32 : undefined);
    }
    return topVal(srcNz !== undefined && srcNz <= 64 ? 64 : undefined);
  }
  const c = count & (opWidth === 64 ? 63 : 31);
  if (c === 0) {
    if (opWidth === 32) {
      if ((isInt(src) && src.hi <= 0xffffffff) || (isSInt(src) && src.width === 32)) return src;
      return intVal(0, 0xffffffff, null, null, 1, srcNz !== undefined && srcNz <= 32 ? srcNz : undefined);
    }
    return src;
  }
  const w = extractConstU64(src, opWidth);
  if (w !== null) {
    const r = rorBitWord(w, c, opWidth);
    return regValFromConstU64(r.lo, r.hi, opWidth);
  }
  if (isInt(src) && src.hi <= MAX_TRACKED) {
    if (c <= 12 && src.align >= Math.pow(2, c)) {
      const factor = Math.pow(2, c);
      return intVal(Math.floor(src.lo / factor), Math.floor(src.hi / factor), null, null);
    }
    if (opWidth === 32) {
      if (src.hi < Math.pow(2, c)) {
        return scaleIntByFactor(src, Math.pow(2, 32 - c), 0xffffffff);
      }
      return intVal(0, 0xffffffff, null, null, 1, srcNz !== undefined && srcNz <= 32 ? 32 : undefined);
    }
    if (c >= 33) {
      return scaleIntByFactor(src, Math.pow(2, 64 - c), MAX_TRACKED);
    }
    return topVal(srcNz !== undefined && srcNz <= 64 ? 64 : undefined);
  }
  if (opWidth === 32) {
    return intVal(0, 0xffffffff, null, null, 1, srcNz !== undefined && srcNz <= 32 ? 32 : undefined);
  }
  return topVal(srcNz !== undefined && srcNz <= 64 ? 64 : undefined);
}

/**
 * Sound abstract transfer for AArch64 extract register (`extr rd, rn, rm, #lsb`).
 * Extracts `opWidth` bits starting at `lsb` from the concatenation `(rn : rm)`
 * (`arm64_extr64_sound` in `prove-transfers.ts`).
 */
export function evalArm64Extr(hi: RegVal, lo: RegVal, lsb: number, opWidth: 32 | 64): RegVal {
  if (lsb < 0 || lsb >= opWidth) return topVal();
  const c = lsb & (opWidth === 64 ? 63 : 31);
  if (c === 0) {
    if (opWidth === 32) {
      if ((isInt(lo) && lo.hi <= 0xffffffff) || (isSInt(lo) && lo.width === 32)) return lo;
      return intVal(0, 0xffffffff, null, null);
    }
    return lo;
  }
  const hConst = extractConstU64(hi, opWidth);
  const lConst = extractConstU64(lo, opWidth);
  if (hConst !== null && lConst !== null) {
    const r = extrBitWord(hConst, lConst, c, opWidth);
    return regValFromConstU64(r.lo, r.hi, opWidth);
  }
  const shift = opWidth - c;
  let loPartLo: number;
  let loPartHi: number;
  if (isInt(lo) && lo.hi <= MAX_TRACKED) {
    const factor = Math.pow(2, c);
    loPartLo = c >= 32 ? 0 : Math.floor(lo.lo / factor);
    loPartHi = c >= 32 ? 0 : Math.floor(lo.hi / factor);
  } else if (shift <= 32) {
    loPartLo = 0;
    loPartHi = Math.pow(2, shift) - 1;
  } else {
    return topVal();
  }
  if (shift >= 32) {
    const hiLow = evalArm64Ubfx(hi, 0, c, opWidth);
    const hiLowZero =
      (isInt(hiLow) && hiLow.lo === 0 && hiLow.hi === 0) ||
      (isInt(hi) && c <= 12 && hi.align >= Math.pow(2, c));
    if (!hiLowZero) return topVal();
    return intVal(loPartLo, loPartHi, null, null, loPartLo === loPartHi ? pow2AlignOfConst(loPartLo) : 1);
  }
  const hiLow = evalArm64Ubfx(hi, 0, c, opWidth);
  const maxHiLow = Math.pow(2, 32 - shift) - 1;
  if (!isInt(hiLow) || hiLow.hi > maxHiLow) {
    return opWidth === 32 ? intVal(0, 0xffffffff, null, null) : topVal();
  }
  const shiftFactor = Math.pow(2, shift);
  const hiPartLo = hiLow.lo * shiftFactor;
  const hiPartHi = hiLow.hi * shiftFactor;
  const resLo = loPartLo + hiPartLo;
  const resHi = loPartHi + hiPartHi;
  let align = 1;
  if (resLo === resHi) {
    align = pow2AlignOfConst(resLo);
  } else if (loPartLo === 0 && loPartHi === 0) {
    const nextAlign = hiLow.align * pow2AlignOfConst(shiftFactor);
    align = nextAlign > MAX_ALIGN ? MAX_ALIGN : nextAlign;
  }
  return intVal(resLo, resHi, null, null, align);
}

/**
 * Shared abstract transfer for unsigned integer multiplication (`imul` / `mul` / `umull`).
 * Delegates constant factors to `scaleIntByFactor` to preserve `scaledMaxMinusLen` and
 * alignment, and multiplies interval bounds with alignment `min(MAX_ALIGN, a.align * b.align)`
 * when no overflow past `MAX_TRACKED` can occur (`mul64_bounded`, `mul64_const_scale`,
 * `scale64_lsl_mul_scaled_upper_sound` in `prove-transfers.ts`).
 */
export function mulIntVals(left: RegVal, right: RegVal): RegVal {
  if (!isInt(left) || !isInt(right)) return topVal();
  if (right.lo === right.hi) return scaleIntByFactor(left, right.lo);
  if (left.lo === left.hi) return scaleIntByFactor(right, left.lo);
  if (right.hi !== 0 && left.hi > Math.floor(MAX_TRACKED / right.hi)) return topVal();
  const lo = left.lo * right.lo;
  const hi = left.hi * right.hi;
  if (!Number.isSafeInteger(lo) || !Number.isSafeInteger(hi) || lo < 0 || hi > MAX_TRACKED) {
    return topVal();
  }
  const nextAlign = left.align * right.align;
  const align = nextAlign > MAX_ALIGN ? MAX_ALIGN : nextAlign;
  return intVal(lo, hi, null, null, align);
}

/**
 * Shared abstract transfer for full affine x86-64 `lea dst, [base + index * scale + disp]`
 * (used identically by `transfer.ts` and `transfer-ir.ts`). Models `[base + disp]`,
 * `[index * scale + disp]`, `[ptr + idx * scale + disp]` (arbitrary `base.off` and
 * `scale in {1, 2, 4, 8}`, plus commuted `[idx + ptr + disp]` at `scale == 1`),
 * `[ptr + sint64 * scale + disp]`, and 3-op pure integer `[int + int * scale + disp]`,
 * failing closed to `topVal()` on any possible wrap (`lea64_affine_3op_sound`,
 * `lea64_ptr_scaled_offset_sound`, `neg_lea64_affine_wrap` in `prove-transfers.ts`).
 * Precedent: Cousot & Cousot (1977) interval abstract interpretation.
 */
export function evalAffineLea(
  state: FlowState,
  base: RegVal | null,
  index: RegVal | null,
  scale: number,
  disp: number,
  width: number,
  arch: ArchDescriptor = DEFAULT_ARCH,
): RegVal {
  if (width !== 32 && width !== 64) return topVal();
  if (!Number.isSafeInteger(disp)) return topVal();
  const validScale = scale === 1 || scale === 2 || scale === 4 || scale === 8;

  // 1. `[base + disp]`
  if (base !== null && index === null) {
    if (isPtr(base)) {
      if (width !== 64) return topVal();
      if (base.nullable && disp !== 0) return topVal();
      const offLo = base.offLo + disp;
      const offHi = base.offHi + disp;
      if (!Number.isSafeInteger(offLo) || !Number.isSafeInteger(offHi) || offLo < -MAX_TRACKED || offHi > MAX_TRACKED) {
        return topVal();
      }
      const maxRel =
        base.maxOffMinusLen !== null && Number.isSafeInteger(base.maxOffMinusLen + disp)
          ? base.maxOffMinusLen + disp
          : null;
      return ptrWalking(
        offLo,
        offHi,
        maxRel,
        shiftWalks(base.walks, disp),
        base.base,
        base.nullable,
        base.bases,
        base.align,
        gcdAlign(ptrOffAlign(base), disp),
        gcdAlign(ptrAbsAlign(base), disp),
      );
    }
    if (isInt(base)) {
      const lo = base.lo + disp;
      const hi = base.hi + disp;
      if (!Number.isSafeInteger(lo) || !Number.isSafeInteger(hi) || lo < 0 || hi > MAX_TRACKED) {
        return topVal();
      }
      const minRel =
        base.minMinusLen !== null && Number.isSafeInteger(base.minMinusLen + disp)
          ? base.minMinusLen + disp
          : null;
      const maxRel =
        base.maxMinusLen !== null && Number.isSafeInteger(base.maxMinusLen + disp)
          ? base.maxMinusLen + disp
          : null;
      const scaled: ScaledUpperLen | undefined =
        base.scaledMaxMinusLen !== undefined && Number.isSafeInteger(base.scaledMaxMinusLen.max + disp)
          ? { scale: base.scaledMaxMinusLen.scale, max: base.scaledMaxMinusLen.max + disp }
          : undefined;
      return withScaledUpper(intVal(lo, hi, minRel, maxRel, gcdAlign(base.align, disp)), scaled);
    }
    if (width === 64 && isSInt(base) && base.width === 64) {
      return shiftSIntVal(base, disp);
    }
    return topVal();
  }

  // 2. `[index * scale + disp]`
  if (base === null && index !== null) {
    if (!validScale || !isInt(index)) return topVal();
    const scaledLo = index.lo * scale;
    const scaledHi = index.hi * scale;
    const lo = scaledLo + disp;
    const hi = scaledHi + disp;
    if (
      !Number.isSafeInteger(scaledLo) ||
      !Number.isSafeInteger(scaledHi) ||
      !Number.isSafeInteger(lo) ||
      !Number.isSafeInteger(hi) ||
      lo < 0 ||
      hi > MAX_TRACKED
    ) {
      return topVal();
    }
    const idxAlign = Math.min(MAX_ALIGN, index.align * scale);
    const align = gcdAlign(idxAlign, disp);
    let minRel: number | null = null;
    let maxRel: number | null = null;
    let scaled: ScaledUpperLen | undefined = undefined;
    if (scale === 1) {
      minRel = index.minMinusLen !== null && Number.isSafeInteger(index.minMinusLen + disp) ? index.minMinusLen + disp : null;
      maxRel = index.maxMinusLen !== null && Number.isSafeInteger(index.maxMinusLen + disp) ? index.maxMinusLen + disp : null;
      if (index.scaledMaxMinusLen !== undefined && Number.isSafeInteger(index.scaledMaxMinusLen.max + disp)) {
        scaled = { scale: index.scaledMaxMinusLen.scale, max: index.scaledMaxMinusLen.max + disp };
      }
    } else if (index.maxMinusLen !== null && scale <= MAX_WALK_COEFF) {
      const sm = index.maxMinusLen * scale + disp;
      if (Number.isSafeInteger(sm)) scaled = { scale, max: sm };
    } else if (index.scaledMaxMinusLen !== undefined) {
      const ns = index.scaledMaxMinusLen.scale * scale;
      const sm = index.scaledMaxMinusLen.max * scale + disp;
      if (ns <= MAX_WALK_COEFF && Number.isSafeInteger(sm)) scaled = { scale: ns, max: sm };
    }
    return withScaledUpper(intVal(lo, hi, minRel, maxRel, align), scaled);
  }

  // 3. `[base + index * scale + disp]`
  if (base !== null && index !== null) {
    if (!validScale) return topVal();

    // Commuted `[int + ptr*1 + disp]`
    if (width === 64 && isInt(base) && isPtr(index) && !index.nullable && scale === 1) {
      return evalAffineLea(state, index, base, 1, disp, width, arch);
    }

    // `[ptr + int * scale + disp]`
    if (width === 64 && isPtr(base) && !base.nullable && isInt(index)) {
      const scaledLo = index.lo * scale;
      const scaledHi = index.hi * scale;
      const offLo = base.offLo + scaledLo + disp;
      const offHi = base.offHi + scaledHi + disp;
      if (
        !Number.isSafeInteger(scaledLo) ||
        !Number.isSafeInteger(scaledHi) ||
        !Number.isSafeInteger(offLo) ||
        !Number.isSafeInteger(offHi) ||
        offLo < -MAX_TRACKED ||
        offHi > MAX_TRACKED
      ) {
        return topVal();
      }
      const related = ptrRegionRelated(state, base, arch);
      let maxRel: number | null = null;
      if (related) {
        if (scale === 1 && index.maxMinusLen !== null) {
          const cand = base.offHi + index.maxMinusLen + disp;
          if (Number.isSafeInteger(cand)) maxRel = cand;
        }
        if (base.maxOffMinusLen !== null) {
          const cand = base.maxOffMinusLen + scaledHi + disp;
          if (Number.isSafeInteger(cand) && (maxRel === null || cand < maxRel)) maxRel = cand;
        }
      }
      const idxAlign = Math.min(MAX_ALIGN, index.align * scale);
      const offAlign = gcdAlign(gcdAlign(ptrOffAlign(base), idxAlign), disp);
      const absAlign = gcdAlign(gcdAlign(ptrAbsAlign(base), idxAlign), disp);
      const walks = index.lo === index.hi ? shiftWalks(base.walks, scaledLo + disp) : [];
      return ptrWalking(
        offLo,
        offHi,
        maxRel,
        walks,
        base.base,
        false,
        base.bases,
        base.align,
        offAlign,
        absAlign,
      );
    }

    // `[ptr + sint64 * scale + disp]`
    if (width === 64 && isPtr(base) && !base.nullable && isSInt(index) && index.width === 64) {
      const scaledLo = index.lo * scale;
      const scaledHi = index.hi * scale;
      const offLo = base.offLo + scaledLo + disp;
      const offHi = base.offHi + scaledHi + disp;
      const minOff = ptrMayReferenceLocalStack(base) ? -MAX_TRACKED : 0;
      if (
        !Number.isSafeInteger(scaledLo) ||
        !Number.isSafeInteger(scaledHi) ||
        !Number.isSafeInteger(offLo) ||
        !Number.isSafeInteger(offHi) ||
        offLo < minOff ||
        offHi > MAX_TRACKED
      ) {
        return topVal();
      }
      const maxRel =
        ptrRegionRelated(state, base, arch) &&
        base.maxOffMinusLen !== null &&
        Number.isSafeInteger(base.maxOffMinusLen + scaledHi + disp)
          ? base.maxOffMinusLen + scaledHi + disp
          : null;
      const idxAlign = Math.min(MAX_ALIGN, index.align * scale);
      return ptrVal(
        offLo,
        offHi,
        maxRel,
        base.base,
        false,
        base.bases,
        base.align,
        gcdAlign(gcdAlign(ptrOffAlign(base), idxAlign), disp),
        gcdAlign(gcdAlign(ptrAbsAlign(base), idxAlign), disp),
      );
    }

    // Pure integer 3-op `[int + int * scale + disp]`
    if (isInt(base) && isInt(index)) {
      const scaledLo = index.lo * scale;
      const scaledHi = index.hi * scale;
      const lo = base.lo + scaledLo + disp;
      const hi = base.hi + scaledHi + disp;
      if (
        !Number.isSafeInteger(scaledLo) ||
        !Number.isSafeInteger(scaledHi) ||
        !Number.isSafeInteger(lo) ||
        !Number.isSafeInteger(hi) ||
        lo < 0 ||
        hi > MAX_TRACKED
      ) {
        return topVal();
      }
      const idxAlign = Math.min(MAX_ALIGN, index.align * scale);
      const align = gcdAlign(gcdAlign(base.align, idxAlign), disp);
      let minRel: number | null = null;
      if (base.minMinusLen !== null && Number.isSafeInteger(base.minMinusLen + scaledLo + disp)) {
        minRel = base.minMinusLen + scaledLo + disp;
      }
      if (scale === 1 && index.minMinusLen !== null && Number.isSafeInteger(base.lo + index.minMinusLen + disp)) {
        const cand = base.lo + index.minMinusLen + disp;
        if (minRel === null || cand > minRel) minRel = cand;
      }
      let maxRel: number | null = null;
      if (base.maxMinusLen !== null && Number.isSafeInteger(base.maxMinusLen + scaledHi + disp)) {
        maxRel = base.maxMinusLen + scaledHi + disp;
      }
      if (scale === 1 && index.maxMinusLen !== null && Number.isSafeInteger(base.hi + index.maxMinusLen + disp)) {
        const cand = base.hi + index.maxMinusLen + disp;
        if (maxRel === null || cand < maxRel) maxRel = cand;
      }
      let scaled: ScaledUpperLen | undefined = undefined;
      if (scale > 1 && index.maxMinusLen !== null && scale <= MAX_WALK_COEFF) {
        const sm = base.hi + index.maxMinusLen * scale + disp;
        if (Number.isSafeInteger(sm)) scaled = { scale, max: sm };
      } else if (index.scaledMaxMinusLen !== undefined) {
        const ns = index.scaledMaxMinusLen.scale * scale;
        const sm = base.hi + index.scaledMaxMinusLen.max * scale + disp;
        if (ns <= MAX_WALK_COEFF && Number.isSafeInteger(sm)) scaled = { scale: ns, max: sm };
      } else if (base.scaledMaxMinusLen !== undefined) {
        const sm = base.scaledMaxMinusLen.max + scaledHi + disp;
        if (Number.isSafeInteger(sm)) scaled = { scale: base.scaledMaxMinusLen.scale, max: sm };
      }
      return withScaledUpper(intVal(lo, hi, minRel, maxRel, align), scaled);
    }
  }

  return topVal();
}

function readArm64FrameSlotAt(
  state: FlowState,
  disp: number,
  width: number,
  profile: LeafProfile,
): RegVal | null {
  if (width !== 8 && width !== 4 && width !== 2 && width !== 1) {
    return null;
  }
  if (state.frame.dynamicAlign === undefined && state.frame.callerSlots !== undefined && disp >= state.frame.rspOffset) {
    const entryOff = disp - state.frame.rspOffset;
    const cs = state.frame.callerSlots.get(entryOff);
    if (cs !== undefined && cs.initialized) {
      if (width === 8) return cs.value;
      return sanitizeSpillValue(cs.value, width);
    }
    return null;
  }
  const range = frameAccessRange(state.frame, disp, width);
  if (!isTrackableStackInterval(range.lo, range.hi, activeFrameOffset(state.frame), profile.redZoneBytes)) {
    return null;
  }
  return readFrameSpillInterval(state.frame, range.lo, range.hi);
}

/**
 * Applies an AArch64 shifted-register or extended-register modifier to the second source
 * operand (`Rm`) soundly within `[0, MAX_TRACKED]`. Any operation that could wrap, shift
 * a negative sign bit, or exceed `MAX_TRACKED` fails closed to `topVal()`.
 */
export function applyArm64Modifier(
  val: RegVal,
  mod: Arm64OperandModifier | null | undefined,
  opWidth: OperandWidth,
): RegVal {
  if (mod === undefined || mod === null) {
    return val;
  }
  const maxRes = opWidth === 32 ? 0xffffffff : MAX_TRACKED;
  if (mod.kind === "shift") {
    if (mod.amount === 0) {
      return val;
    }
    if (!isInt(val) || mod.amount < 0 || mod.amount >= (opWidth === 32 ? 32 : 64)) {
      return topVal();
    }
    if (opWidth === 32 && val.hi > 0xffffffff) {
      return topVal();
    }
    if (mod.shift === "lsl") {
      if (mod.amount > 31) {
        return topVal();
      }
      return scaleIntByFactor(val, Math.pow(2, mod.amount), maxRes);
    }
    if (mod.shift === "lsr") {
      const factor = Math.pow(2, mod.amount);
      return intVal(Math.floor(val.lo / factor), Math.floor(val.hi / factor), null, null);
    }
    if (mod.shift === "asr") {
      const signLimit = opWidth === 32 ? 0x7fffffff : MAX_TRACKED;
      if (val.hi <= signLimit) {
        const factor = Math.pow(2, mod.amount);
        return intVal(Math.floor(val.lo / factor), Math.floor(val.hi / factor), null, null);
      }
      return topVal();
    }
    return topVal();
  }
  // Extended-register operand (`uxtb`/`uxth`/`uxtw`/`uxtx`/`sxtb`/`sxth`/`sxtw`/`sxtx` + left shift 0..4).
  if (mod.amount < 0 || mod.amount > 4) {
    return topVal();
  }
  let base: RegVal = topVal();
  if (mod.extend === "uxtb") {
    base = isInt(val) && val.hi <= 0xff ? val : intVal(0, 0xff, null, null);
  } else if (mod.extend === "uxth") {
    base = isInt(val) && val.hi <= 0xffff ? val : intVal(0, 0xffff, null, null);
  } else if (mod.extend === "uxtw") {
    base = isInt(val) && val.hi <= 0xffffffff ? val : intVal(0, 0xffffffff, null, null);
  } else if (mod.extend === "uxtx") {
    base = isInt(val) && val.hi <= MAX_TRACKED ? val : topVal();
  } else if (mod.extend === "sxtb") {
    base = isInt(val) && val.hi <= 0x7f ? val : topVal();
  } else if (mod.extend === "sxth") {
    base = isInt(val) && val.hi <= 0x7fff ? val : topVal();
  } else if (mod.extend === "sxtw") {
    base = isInt(val) && val.hi <= 0x7fffffff ? val : topVal();
  } else if (mod.extend === "sxtx") {
    base = isInt(val) && val.hi <= MAX_TRACKED ? val : topVal();
  }
  if (!isInt(base)) {
    return topVal();
  }
  if (mod.amount === 0) {
    return base;
  }
  return scaleIntByFactor(base, Math.pow(2, mod.amount), maxRes);
}

function transferAluArm64(state: FlowState, insn: DecodedInsn, arch: ArchDescriptor): void {
  if (insn.dstReg === null) {
    return;
  }
  if (insn.operandModifier && (insn.src2Modifier === undefined || insn.src2Modifier === null)) {
    writeReg(state, insn.dstReg, insn.dstSubReg, topVal(), arch);
    return;
  }
  const lhs = readSub(state, insn.srcReg, insn.srcSubReg, arch);
  const hasRegRhs = insn.srcReg2 !== null;
  const imm = hasRegRhs ? null : immediateValue(insn);
  const rawRhs = hasRegRhs
    ? readSub(state, insn.srcReg2, arm64RegSub(insn.srcReg2 as string), arch)
    : imm !== null
      ? intVal(imm, imm, null, null)
      : topVal();
  const rhs = hasRegRhs ? applyArm64Modifier(rawRhs, insn.src2Modifier, insn.opWidth) : rawRhs;

  const op = insn.opName;
  const sameSrc = !insn.operandModifier && hasRegRhs && insn.srcReg !== null && insn.srcReg === insn.srcReg2;
  const w: SIntWidth = insn.opWidth === 32 ? 32 : 64;
  let result: RegVal = topVal();

  if (op === "add" || op === "adds") {
    if (!hasRegRhs && imm !== null) {
      result = shiftVal(lhs, imm);
    } else if (insn.opWidth === 64 && isPtr(lhs) && !lhs.nullable && isInt(rhs)) {
      result = addPtrAndInt(state, lhs, rhs, arch);
    } else if (insn.opWidth === 64 && isInt(lhs) && isPtr(rhs) && !rhs.nullable) {
      result = addPtrAndInt(state, rhs, lhs, arch);
    } else {
      result = addInts(lhs, rhs, false, w);
    }
  } else if (op === "sub" || op === "subs") {
    if (sameSrc && insn.opWidth >= 32) {
      result = intVal(0, 0, null, null, MAX_ALIGN);
    } else if (!hasRegRhs && imm !== null) {
      result = shiftVal(lhs, -imm);
    } else if (insn.opWidth === 64 && isPtr(lhs) && isInt(rhs) && rhs.lo === rhs.hi) {
      result = shiftVal(lhs, -rhs.lo);
    } else if (insn.opWidth === 64 && !insn.operandModifier && isPtr(lhs) && isPtr(rhs)) {
      result = subPtrs(state, lhs, rhs, arch);
    } else {
      const useRegIdx =
        hasRegRhs &&
        !insn.operandModifier &&
        (insn.opWidth === 64 || insn.opWidth === 32) &&
        insn.srcReg !== null &&
        insn.srcReg2 !== null;
      const aIdx = useRegIdx && insn.srcReg !== null ? archGprIndex(arch, insn.srcReg) : -1;
      const bIdx = useRegIdx && insn.srcReg2 !== null ? archGprIndex(arch, insn.srcReg2) : -1;
      result = subBoundedIntVals(state, lhs, rhs, aIdx, bIdx, w);
    }
  } else if (op === "and" || op === "ands") {
    const rawImm = hasRegRhs ? null : insn.immediate;
    if (sameSrc) {
      result = lhs;
    } else if (insn.opWidth === 64 && isPtr(lhs) && !lhs.nullable && rawImm !== null && rawImm < 0) {
      result = andPtrNegPow2Mask(lhs, rawImm);
    } else if (isInt(lhs)) {
      if (rawImm !== null) {
        const rounded = andMaskRounding(lhs, rawImm, MAX_TRACKED);
        result = intVal(rounded.lo, rounded.hi, rounded.minMinusLen, rounded.maxMinusLen, rounded.align);
      } else {
        const hi = isInt(rhs) ? Math.min(lhs.hi, rhs.hi, MAX_TRACKED) : Math.min(lhs.hi, MAX_TRACKED);
        result = intVal(0, hi, null, null, 1);
      }
    } else if (rawImm !== null && rawImm >= 0 && rawImm <= MAX_TRACKED) {
      result = intVal(0, rawImm, null, null);
    } else if (hasRegRhs && isInt(rhs) && rhs.hi <= MAX_TRACKED) {
      result = intVal(0, rhs.hi, null, null);
    }
  } else if (op === "orr") {
    result = sameSrc ? lhs : evalBitwiseOr(lhs, rhs);
  } else if (op === "eor") {
    result = sameSrc && insn.opWidth >= 32 ? intVal(0, 0, null, null, MAX_ALIGN) : evalBitwiseXor(lhs, rhs);
  }

  writeReg(state, insn.dstReg, insn.dstSubReg, result, arch);
}

function writesXmm15Alias(writesRegs: readonly string[]): boolean {
  for (let i = 0; i < writesRegs.length; i++) {
    const r = writesRegs[i] as string;
    if (r === "xmm15" || r === "ymm15" || r === "zmm15") {
      return true;
    }
  }
  return false;
}

export function isReturnInsn(insn: DecodedInsn): boolean {
  return (
    insn.opClass === "ret" ||
    insn.opName === "ret" ||
    insn.opName === "retaa" ||
    insn.opName === "retab"
  );
}

function transferInsnArm64(
  state: FlowState,
  insn: DecodedInsn,
  profile: LeafProfile,
  arch: ArchDescriptor,
): string | null {
  const op = insn.opName;

  if (isFpRestoreMov(insn, profile, arch)) {
    const err = applyFpRestore(state.frame);
    if (err === null) {
      invalidateLocalStackAliasesBelowRsp(state);
    }
    return err;
  }
  const dynAlignArm = parseDynamicStackAlign(insn, profile, arch);
  if (dynAlignArm !== null) {
    return applyDynamicStackAlign(state.frame, dynAlignArm, profile, arch);
  }

  if (insn.opClass === "pac") {
    for (let i = 0; i < insn.writesRegs.length; i++) {
      const written = insn.writesRegs[i] as string;
      const idx = archGprIndex(arch, written);
      if (idx < 0) continue;
      const cur = getRegIdx(state, idx);
      // Preserve only the untouched link-register entry identity (`saved` x30) needed for
      // callee-saved return checks; clear all integer/pointer facts on any written register.
      if (archNormalizeReg(arch, written) === "x30" && cur.tag === "saved" && cur.origReg === idx) {
        continue;
      }
      state.regs[idx] = topVal();
      markWritten(state, idx);
    }
    return null;
  }

  if (insn.opClass === "syscall") {
    // Linux AArch64 `svc #0` overwrites `x0` with the syscall return value / -errno.
    const x0Idx = archGprIndex(arch, "x0");
    if (x0Idx >= 0) {
      state.regs[x0Idx] = topVal();
      markWritten(state, x0Idx);
    }
    return null;
  }

  if (
    isReturnInsn(insn) ||
    op === "nop" ||
    op === "yield" ||
    insn.opClass === "barrier" ||
    insn.opClass === "prefetch" ||
    insn.opClass === "bti" ||
    insn.opClass === "jmp" ||
    insn.opClass === "jcc" ||
    insn.opClass === "cmp" ||
    insn.opClass === "test"
  ) {
    return null;
  }

  if (insn.opClass === "atomic") {
    // Invalidate any stack spill slot overwritten by an atomic store or RMW (`stlr`, `stlxr`,
    // `stlxp`, `ldadd*`, `swp*`, `cas*`, `casp*`) whether addressed directly via `sp` or through a stack pointer.
    for (let i = 0; i < insn.memAccess.length; i++) {
      const m = insn.memAccess[i] as MemAccess;
      if (m.kind !== "read") {
        recordLocalStackWriteAccess(state, m, 0, null, profile, arch);
      }
    }
    // Exclusive store (`stxr*`/`stlxr*`/`stxp`/`stlxp`) writes status `0` (success) or `1` (retry) into Ws.
    if (op.startsWith("stxr") || op.startsWith("stlxr") || op === "stxp" || op === "stlxp") {
      if (insn.dstReg !== null) {
        writeReg(state, insn.dstReg, "low32", intVal(0, 1, null, null), arch);
      }
      return null;
    }
    // Acquire loads, exclusive loads, and LSE RMW ops observe concurrent memory: widen written
    // GPRs to unknown values bounded only by operand width (`top` for 64-bit).
    const bound =
      insn.opWidth === 8
        ? intVal(0, 0xff, null, null)
        : insn.opWidth === 16
          ? intVal(0, 0xffff, null, null)
          : insn.opWidth === 32
            ? intVal(0, 0xffffffff, null, null)
            : topVal();
    for (let i = 0; i < insn.writesRegs.length; i++) {
      const written = insn.writesRegs[i] as string;
      writeReg(state, written, insn.opWidth === 64 ? "full64" : "low32", bound, arch);
    }
    return null;
  }

  // `sub sp, sp, #imm` and `add sp, sp, #imm` (must be 16-byte aligned).
  if (
    (op === "sub" || op === "add") &&
    insn.dstReg !== null &&
    archNormalizeReg(arch, insn.dstReg) === profile.stackReg
  ) {
    // A narrow spelling of the stack pointer only moves the low half of the address, so
    // the register keeps a value the frame cannot be placed at: refuse it instead of
    // stepping the depth as though the whole pointer had moved.
    if (
      insn.dstReg !== profile.stackReg ||
      (insn.srcReg !== null && insn.srcReg !== profile.stackReg) ||
      (arch.id === "linux-aarch64" && insn.opWidth !== 64)
    ) {
      return "narrow-stack-arith";
    }
    if (
      insn.operandModifier ||
      insn.srcReg === null ||
      archNormalizeReg(arch, insn.srcReg) !== profile.stackReg ||
      insn.srcReg2 !== null ||
      insn.memAccess.length !== 0 ||
      insn.immediate === null ||
      insn.immediate <= 0 ||
      insn.immediate % 16 !== 0
    ) {
      return "untracked-rsp";
    }
    return applyArm64StackStep(state, op === "sub" ? -insn.immediate : insn.immediate, profile);
  }

  // Memory load/store instructions (single and pair, stack and region).
  if (insn.memAccess.length > 0) {
    const first = insn.memAccess[0] as MemAccess;
    const onStack = isFrameAccess(profile, first, arch);

    if (onStack && insn.writeback === "pre") {
      const stepErr = applyArm64StackStep(state, insn.stackDelta, profile);
      if (stepErr !== null) {
        return stepErr;
      }
    }

    const dispDelta = onStack && insn.writeback === "pre" ? -insn.stackDelta : 0;

    if (first.kind === "write") {
      const readArm64StoreVal = (regName: string | null, w: number): RegVal | null => {
        if (insn.opClass !== "mov" || regName === null) return null;
        if (w === 8) return getReg(state, regName, arch);
        if (w === 4) return readSub(state, regName, "low32", arch);
        if (w === 2) return readSub(state, regName, "low16", arch);
        if (w === 1) return readSub(state, regName, "low8", arch);
        return null;
      };
      const isArm64StoreTainted = (regName: string | null): boolean =>
        insn.opClass === "mov" && regName !== null && regIsNonEscaping(state, regName, arch);
      if (onStack) {
        if ((op === "stp" || op === "stnp") && insn.memAccess.length === 2) {
          const second = insn.memAccess[1] as MemAccess;
          const v1 = readArm64StoreVal(insn.srcReg, first.width);
          const v2 = readArm64StoreVal(insn.srcReg2, second.width);
          recordArm64FrameStoreAt(state, first.disp + dispDelta, first.width, v1, profile, isArm64StoreTainted(insn.srcReg));
          recordArm64FrameStoreAt(state, second.disp + dispDelta, second.width, v2, profile, isArm64StoreTainted(insn.srcReg2));
        } else {
          const v = readArm64StoreVal(insn.srcReg, first.width);
          recordArm64FrameStoreAt(state, first.disp + dispDelta, first.width, v, profile, isArm64StoreTainted(insn.srcReg));
        }
      } else {
        // Indexed `[sp, xN]` or indirect `LOCAL_STACK_REGION` stores (e.g. `[x29, #-k]`, `[x0]`):
        // invalidate overlapping spills and record exact singleton indirect frame spills.
        if ((op === "stp" || op === "stnp") && insn.memAccess.length === 2) {
          const second = insn.memAccess[1] as MemAccess;
          const v1 = readArm64StoreVal(insn.srcReg, first.width);
          const v2 = readArm64StoreVal(insn.srcReg2, second.width);
          recordLocalStackWriteAccess(state, first, 0, v1, profile, arch, state, isArm64StoreTainted(insn.srcReg));
          recordLocalStackWriteAccess(state, second, 0, v2, profile, arch, state, isArm64StoreTainted(insn.srcReg2));
        } else {
          for (let mi = 0; mi < insn.memAccess.length; mi++) {
            const m = insn.memAccess[mi] as MemAccess;
            if (m.kind === "read") continue;
            const v = mi === 0 ? readArm64StoreVal(insn.srcReg, m.width) : null;
            recordLocalStackWriteAccess(state, m, 0, v, profile, arch, state, mi === 0 && isArm64StoreTainted(insn.srcReg));
          }
        }
      }
    } else if (first.kind === "read") {
      const readArm64IndirectLocalSlot = (m: MemAccess): RegVal | null => {
        const res = resolveLocalStackAccess(state, m, 0, profile, arch);
        if (res === null || res.kind !== "exact_indirect") return null;
        if (!isInLiveStackFrame(res.range.lo, res.range.hi, state.frame.rspOffset)) return null;
        return readFrameSpillInterval(state.frame, res.range.lo, res.range.hi);
      };
      if ((op === "ldp" || op === "ldnp") && insn.memAccess.length === 2) {
        const second = insn.memAccess[1] as MemAccess;
        const isGprPair = insn.opClass === "mov" && (first.width === 8 || first.width === 4);
        const v1 = isGprPair
          ? (onStack
              ? (readArm64FrameSlotAt(state, first.disp + dispDelta, first.width, profile) ?? memReadValue(first.width))
              : (readArm64IndirectLocalSlot(first) ?? memReadValue(first.width)))
          : insn.opClass === "mov"
            ? memReadValue(first.width)
            : topVal();
        const v2 = isGprPair
          ? (onStack
              ? (readArm64FrameSlotAt(state, second.disp + dispDelta, second.width, profile) ?? memReadValue(second.width))
              : (readArm64IndirectLocalSlot(second) ?? memReadValue(second.width)))
          : insn.opClass === "mov"
            ? memReadValue(second.width)
            : topVal();
        if (insn.dstReg !== null) {
          writeReg(state, insn.dstReg, insn.dstSubReg, v1, arch);
        }
        if (insn.srcReg2 !== null) {
          writeReg(state, insn.srcReg2, arm64RegSub(insn.srcReg2), v2, arch);
        }
      } else if (op === "ldpsw" && insn.memAccess.length === 2) {
        if (insn.dstReg !== null) writeReg(state, insn.dstReg, insn.dstSubReg, topVal(), arch);
        if (insn.srcReg2 !== null) writeReg(state, insn.srcReg2, arm64RegSub(insn.srcReg2), topVal(), arch);
      } else if (insn.dstReg !== null) {
        let loaded: RegVal = topVal();
        const isSpillLoadShape =
          (insn.opClass === "mov" && (first.width === 8 || first.width === 4) && insn.opWidth === first.width * 8) ||
          (insn.opClass === "movzx" && (first.width === 1 || first.width === 2));
        if (onStack && isSpillLoadShape) {
          loaded =
            readArm64FrameSlotAt(state, first.disp + dispDelta, first.width, profile) ??
            memReadValue(first.width);
        } else if (!onStack && isSpillLoadShape) {
          loaded = readArm64IndirectLocalSlot(first) ?? memReadValue(first.width);
        } else if (insn.opClass === "movzx" || (insn.opClass === "mov" && first.width <= 4)) {
          loaded = memReadValue(first.width);
        }
        writeReg(state, insn.dstReg, insn.dstSubReg, loaded, arch);
      }
    }

    applySimdSaveRestore(state, insn, profile, arch, dispDelta);

    if (onStack && insn.writeback === "post") {
      const stepErr = applyArm64StackStep(state, insn.stackDelta, profile);
      if (stepErr !== null) {
        return stepErr;
      }
    } else if (!onStack && (insn.writeback === "pre" || insn.writeback === "post") && first.base !== null) {
      markWritten(state, archGprIndex(arch, first.base));
      if (insn.immediate !== null) {
        setReg(state, first.base, shiftVal(getReg(state, first.base, arch), insn.immediate), arch);
      } else if (insn.srcReg2 !== null) {
        const lhs = getReg(state, first.base, arch);
        const rhs = getReg(state, insn.srcReg2, arch);
        let nextBase: RegVal;
        if (isPtr(lhs) && !lhs.nullable && isInt(rhs)) {
          nextBase = addPtrAndInt(state, lhs, rhs, arch);
        } else if (isInt(lhs) && isPtr(rhs) && !rhs.nullable) {
          nextBase = addPtrAndInt(state, rhs, lhs, arch);
        } else {
          nextBase = addInts(lhs, rhs, false);
        }
        setReg(state, first.base, nextBase, arch);
      } else {
        setReg(state, first.base, topVal(), arch);
      }
    }
    return null;
  }

  // NEON unsigned lane extract (`umov w, v.b/h/s[i]`): bound by element width.
  if (op === "umov" && insn.dstReg !== null) {
    if (insn.srcWidth === 8) {
      writeReg(state, insn.dstReg, insn.dstSubReg, intVal(0, 255, null, null), arch);
      return null;
    }
    if (insn.srcWidth === 16) {
      writeReg(state, insn.dstReg, insn.dstSubReg, intVal(0, 65535, null, null), arch);
      return null;
    }
    if (insn.srcWidth === 32) {
      writeReg(state, insn.dstReg, insn.dstSubReg, intVal(0, 0xffffffff, null, null), arch);
      return null;
    }
  }

  // Register and immediate moves.
  if (op === "mov" || op === "movz" || op === "movn" || op === "movk") {
    if (op === "mov" && insn.dstReg !== null && archNormalizeReg(arch, insn.dstReg) === profile.stackReg) {
      const targetOffset = verifiedFramePtrRestoreOffset(state, insn, profile, arch);
      if (targetOffset === null) {
        return "untracked-rsp";
      }
      return applyFramePtrRestore(state, targetOffset, profile, arch);
    }
    if (insn.dstReg !== null) {
      let value: RegVal = topVal();
      if (op === "mov" && insn.srcReg !== null) {
        value = readSub(state, insn.srcReg, insn.srcSubReg, arch);
      } else if (op === "movk") {
        const lsb = insn.bitfieldLsb;
        const imm16 = insn.immediate;
        if (lsb !== undefined && imm16 !== null && imm16 >= 0 && imm16 <= 0xffff) {
          const prev = readSub(state, insn.dstReg, insn.dstSubReg, arch);
          if (isInt(prev) && prev.lo === prev.hi && prev.lo <= 0xffffffff) {
            if (lsb === 0 || lsb === 16) {
              const mask = lsb === 0 ? 0xffff0000 : 0x0000ffff;
              const composed = ((prev.lo & mask) | ((imm16 << lsb) >>> 0)) >>> 0;
              value = intVal(composed, composed, null, null);
            } else if ((lsb === 32 || lsb === 48) && imm16 === 0 && insn.opWidth === 64) {
              value = intVal(prev.lo, prev.lo, null, null);
            }
          }
        }
      } else {
        const imm = immediateValue(insn);
        if (imm !== null) {
          value = intVal(imm, imm, null, null);
        } else if (insn.immediate !== null && insn.immediate < 0 && insn.immediateU32 === null) {
          if (insn.opWidth === 32 && insn.immediate >= SINT32_MIN) {
            value = sintVal(32, insn.immediate, insn.immediate);
          } else if (insn.opWidth === 64 && insn.immediate >= SINT64_MIN) {
            value = sintVal(64, insn.immediate, insn.immediate);
          }
        }
      }
      writeReg(state, insn.dstReg, insn.dstSubReg, value, arch);
    }
    return null;
  }

  // Bitfield extract / insert / clear (`ubfx`, `ubfiz`, `sbfx`, `sbfiz`, `bfxil`, `bfi`, `bfc`).
  if (
    (op === "ubfx" ||
      op === "ubfiz" ||
      op === "sbfx" ||
      op === "sbfiz" ||
      op === "bfxil" ||
      op === "bfi" ||
      op === "bfc") &&
    insn.dstReg !== null
  ) {
    const lsb = insn.bitfieldLsb;
    const widthBits = insn.bitfieldWidth;
    const opW: 32 | 64 = insn.opWidth === 32 ? 32 : 64;
    let value: RegVal = topVal();
    if (lsb !== undefined && widthBits !== undefined && widthBits >= 1 && lsb >= 0 && lsb + widthBits <= opW) {
      if (op === "ubfx" && insn.srcReg !== null) {
        value = evalArm64Ubfx(readSub(state, insn.srcReg, insn.srcSubReg, arch), lsb, widthBits, opW);
      } else if (op === "ubfiz" && insn.srcReg !== null) {
        value = evalArm64Ubfiz(readSub(state, insn.srcReg, insn.srcSubReg, arch), lsb, widthBits, opW);
      } else if (op === "sbfx" && insn.srcReg !== null) {
        value = evalArm64Sbfx(readSub(state, insn.srcReg, insn.srcSubReg, arch), lsb, widthBits, opW);
      } else if (op === "sbfiz" && insn.srcReg !== null) {
        value = evalArm64Sbfiz(readSub(state, insn.srcReg, insn.srcSubReg, arch), lsb, widthBits, opW);
      } else if (op === "bfxil" && insn.srcReg !== null) {
        value = evalArm64Bfxil(
          readSub(state, insn.dstReg, insn.dstSubReg, arch),
          readSub(state, insn.srcReg, insn.srcSubReg, arch),
          lsb,
          widthBits,
          opW,
        );
      } else if (op === "bfi" && insn.srcReg !== null) {
        value = evalArm64Bfi(
          readSub(state, insn.dstReg, insn.dstSubReg, arch),
          readSub(state, insn.srcReg, insn.srcSubReg, arch),
          lsb,
          widthBits,
          opW,
        );
      } else if (op === "bfc") {
        value = evalArm64Bfi(
          readSub(state, insn.dstReg, insn.dstSubReg, arch),
          intVal(0, 0, null, null, MAX_ALIGN),
          lsb,
          widthBits,
          opW,
        );
      }
    }
    writeReg(state, insn.dstReg, insn.dstSubReg, value, arch);
    return null;
  }

  // Extract (`extr rd, rn, rm, #lsb`) and rotate right (`ror rd, rn, #imm` / `ror rd, rn, rm`).
  if (op === "extr" && insn.dstReg !== null && insn.srcReg !== null && insn.srcReg2 !== null) {
    const opW: 32 | 64 = insn.opWidth === 32 ? 32 : 64;
    const lsb = insn.immediate;
    const value =
      lsb !== null && lsb >= 0 && lsb < opW
        ? evalArm64Extr(
            readSub(state, insn.srcReg, insn.srcSubReg, arch),
            readSub(state, insn.srcReg2, arm64RegSub(insn.srcReg2), arch),
            lsb,
            opW,
          )
        : topVal();
    writeReg(state, insn.dstReg, insn.dstSubReg, value, arch);
    return null;
  }
  if (op === "ror" && insn.dstReg !== null && insn.srcReg !== null) {
    const opW: 32 | 64 = insn.opWidth === 32 ? 32 : 64;
    const src = readSub(state, insn.srcReg, insn.srcSubReg, arch);
    let count: number | null =
      insn.srcReg2 === null && insn.immediate !== null ? (insn.immediate & (opW === 64 ? 63 : 31)) : null;
    if (count === null && insn.srcReg2 !== null) {
      const cntVal = readSub(state, insn.srcReg2, arm64RegSub(insn.srcReg2), arch);
      if (isInt(cntVal) && cntVal.lo === cntVal.hi) {
        count = cntVal.lo & (opW === 64 ? 63 : 31);
      }
    }
    writeReg(state, insn.dstReg, insn.dstSubReg, evalArm64Ror(src, count, opW), arch);
    return null;
  }

  // Zero and sign extensions (`uxtb`, `uxth`, `sxtb`, `sxth`, `sxtw`).
  if (insn.opClass === "movzx" && insn.dstReg !== null && insn.srcReg !== null) {
    const src = readSub(state, insn.srcReg, insn.srcSubReg, arch);
    const mask = insn.srcWidth === 8 ? 255 : 65535;
    const value = isInt(src) && src.hi <= mask ? src : intVal(0, mask, null, null);
    writeReg(state, insn.dstReg, insn.dstSubReg, value, arch);
    return null;
  }
  if (insn.opClass === "movsx" && insn.dstReg !== null && insn.srcReg !== null) {
    const src = readSub(state, insn.srcReg, insn.srcSubReg, arch);
    let value: RegVal;
    if (insn.srcWidth === 32 && insn.opWidth === 64) {
      value = sext32To64Val(src);
    } else {
      const limit = insn.srcWidth === 8 ? 127 : insn.srcWidth === 16 ? 32767 : 0x7fffffff;
      value = isInt(src) && src.hi <= limit ? src : topVal();
    }
    writeReg(state, insn.dstReg, insn.dstSubReg, value, arch);
    return null;
  }

  // Carry arithmetic (`adc`, `adcs`, `sbc`, `sbcs`, `ngc`, `ngcs`): result depends on PSTATE.C,
  // so 64-bit writes widen to `top` and 32-bit writes zero-extend to `[0, 0xffffffff]` via `writeReg`.
  if (insn.opClass === "alu_carry") {
    if (insn.dstReg !== null) {
      writeReg(state, insn.dstReg, insn.dstSubReg, topVal(), arch);
    }
    if (insn.flagEffect !== "none") {
      state.flags = null;
    }
    return null;
  }

  // Three-address ALU.
  if (
    op === "add" || op === "adds" || op === "sub" || op === "subs" ||
    op === "and" || op === "ands" || op === "orr" || op === "eor" ||
    op === "bic" || op === "bics" || op === "orn" || op === "eon"
  ) {
    transferAluArm64(state, insn, arch);
    return null;
  }

  // Multiply and multiply-add (`mul`, `umull`, `madd`, `umaddl`).
  if ((op === "mul" || op === "umull") && insn.dstReg !== null && insn.srcReg !== null && insn.srcReg2 !== null) {
    const left = readSub(state, insn.srcReg, insn.srcSubReg, arch);
    const right = readSub(state, insn.srcReg2, arm64RegSub(insn.srcReg2), arch);
    writeReg(state, insn.dstReg, insn.dstSubReg, mulIntVals(left, right), arch);
    return null;
  }
  if (
    (op === "madd" || op === "umaddl") &&
    insn.dstReg !== null &&
    insn.srcReg !== null &&
    insn.srcReg2 !== null &&
    insn.srcReg3 !== undefined &&
    insn.srcReg3 !== null
  ) {
    const left = readSub(state, insn.srcReg, insn.srcSubReg, arch);
    const right = readSub(state, insn.srcReg2, arm64RegSub(insn.srcReg2), arch);
    const accReg = insn.srcReg3;
    const acc = readSub(state, accReg, arm64RegSub(accReg), arch);
    const prod = mulIntVals(left, right);
    let value: RegVal = topVal();
    if (isInt(prod)) {
      if (isInt(acc) && acc.hi <= MAX_TRACKED - prod.hi) {
        value = intVal(acc.lo + prod.lo, acc.hi + prod.hi, null, null, gcdAlign(acc.align, prod.align));
      } else if (insn.opWidth === 64 && isPtr(acc) && !acc.nullable) {
        value = addPtrAndInt(state, acc, prod, arch);
      }
    }
    writeReg(state, insn.dstReg, insn.dstSubReg, value, arch);
    return null;
  }

  // Unsigned division (`udiv`): 0 / 0 = 0 on AArch64, and `a / b <= a` for all non-negative integers.
  if (op === "udiv" && insn.dstReg !== null && insn.srcReg !== null) {
    const left = readSub(state, insn.srcReg, insn.srcSubReg, arch);
    const value = isInt(left) ? intVal(0, left.hi, null, null) : topVal();
    writeReg(state, insn.dstReg, insn.dstSubReg, value, arch);
    return null;
  }

  // Shifts (`lsl`, `lsr`, `asr`).
  if ((op === "lsl" || op === "lsr" || op === "asr") && insn.dstReg !== null && insn.srcReg !== null) {
    const src = readSub(state, insn.srcReg, insn.srcSubReg, arch);
    let count: number | null =
      insn.srcReg2 === null && insn.immediate !== null ? shiftAmount(insn, insn.immediate) : null;
    if (count === null && insn.srcReg2 !== null) {
      const cntVal = readSub(state, insn.srcReg2, arm64RegSub(insn.srcReg2), arch);
      if (isInt(cntVal) && cntVal.lo === cntVal.hi) {
        count = cntVal.lo & (insn.opWidth === 64 ? 63 : 31);
      }
    }
    let value: RegVal = topVal();
    if (op === "lsr" && (insn.opWidth === 32 || insn.opWidth === 64) && insn.srcReg2 === null && insn.immediate !== null) {
      value = shrConstVal(src, insn.immediate, insn.opWidth === 32 ? 32 : 64);
    } else if (isInt(src)) {
      if (count === null) {
        value = op === "lsr" ? intVal(0, src.hi, null, null) : topVal();
      } else if (count === 0) {
        value = src;
      } else if (op === "lsr") {
        const factor = Math.pow(2, count);
        value = intVal(Math.floor(src.lo / factor), Math.floor(src.hi / factor), null, null);
      } else if (op === "lsl") {
        value = shiftLeftInt(src, count, insn.opWidth);
      } else {
        const signLimit = Math.pow(2, insn.opWidth - 1) - 1;
        if (src.hi <= signLimit) {
          const factor = Math.pow(2, count);
          value = intVal(Math.floor(src.lo / factor), Math.floor(src.hi / factor), null, null);
        }
      }
    }
    writeReg(state, insn.dstReg, insn.dstSubReg, value, arch);
    return null;
  }

  // Conditional selects (`cset`, `csel`, `cinc`, `csinc`), refined by flags when known.
  if (op === "cset" && insn.dstReg !== null) {
    writeReg(state, insn.dstReg, insn.dstSubReg, intVal(0, 1, null, null), arch);
    return null;
  }
  if (op === "csel" && insn.dstReg !== null && insn.srcReg !== null && insn.srcReg2 !== null) {
    const tState = insn.condition !== null ? refineOnBranch(state, insn.condition, true) : state;
    const fState = insn.condition !== null ? refineOnBranch(state, negateCondition(insn.condition), true) : state;
    const a = tState === null ? null : readSub(tState, insn.srcReg, insn.srcSubReg, arch);
    const b = fState === null ? null : readSub(fState, insn.srcReg2, arm64RegSub(insn.srcReg2), arch);
    const res =
      a === null ? (b ?? topVal()) : b === null ? a : sanitizeMultiBasePtr(state, joinVal(a, b), arch);
    writeReg(state, insn.dstReg, insn.dstSubReg, res, arch);
    return null;
  }
  if (op === "cinc" && insn.dstReg !== null && insn.srcReg !== null) {
    const tState = insn.condition !== null ? refineOnBranch(state, insn.condition, true) : state;
    const fState = insn.condition !== null ? refineOnBranch(state, negateCondition(insn.condition), true) : state;
    const a = tState === null ? null : shiftVal(readSub(tState, insn.srcReg, insn.srcSubReg, arch), 1);
    const b = fState === null ? null : readSub(fState, insn.srcReg, insn.srcSubReg, arch);
    const res =
      a === null ? (b ?? topVal()) : b === null ? a : sanitizeMultiBasePtr(state, joinVal(a, b), arch);
    writeReg(state, insn.dstReg, insn.dstSubReg, res, arch);
    return null;
  }
  if (op === "csinc" && insn.dstReg !== null && insn.srcReg !== null && insn.srcReg2 !== null) {
    const tState = insn.condition !== null ? refineOnBranch(state, insn.condition, true) : state;
    const fState = insn.condition !== null ? refineOnBranch(state, negateCondition(insn.condition), true) : state;
    const a = tState === null ? null : readSub(tState, insn.srcReg, insn.srcSubReg, arch);
    const b = fState === null ? null : shiftVal(readSub(fState, insn.srcReg2, arm64RegSub(insn.srcReg2), arch), 1);
    const res =
      a === null ? (b ?? topVal()) : b === null ? a : sanitizeMultiBasePtr(state, joinVal(a, b), arch);
    writeReg(state, insn.dstReg, insn.dstSubReg, res, arch);
    return null;
  }

  // Count leading zeros (`clz`): tightens to `[0, w - 1]` only when `src` is proven non-zero
  // within width `w` (`nonZeroWidth <= w`).
  if (op === "clz" && insn.dstReg !== null) {
    const w: 32 | 64 = insn.opWidth === 32 ? 32 : 64;
    const srcVal = insn.srcReg !== null ? getReg(state, insn.srcReg, arch) : topVal();
    const srcNz = effectiveNonZeroWidth(srcVal);
    const hi = srcNz !== undefined && srcNz <= w ? w - 1 : w;
    writeReg(state, insn.dstReg, insn.dstSubReg, intVal(0, hi, null, null), arch);
    return null;
  }

  // Reverse bits (`rbit`): preserves `nonZeroWidth = w` only when `src` is proven non-zero
  // within width `w`.
  if (op === "rbit" && insn.dstReg !== null) {
    const w: 32 | 64 = insn.opWidth === 32 ? 32 : 64;
    const srcVal = insn.srcReg !== null ? getReg(state, insn.srcReg, arch) : topVal();
    const srcNz = effectiveNonZeroWidth(srcVal);
    const out = srcNz !== undefined && srcNz <= w ? topVal(w) : topVal();
    writeReg(state, insn.dstReg, insn.dstSubReg, out, arch);
    return null;
  }

  // Unmodeled instruction: clear every written GPR to top (fail closed).
  for (const written of insn.writesRegs) {
    const index = archGprIndex(arch, written);
    if (index >= 0) {
      state.regs[index] = topVal();
    }
  }
  return null;
}

function transferInsn(state: FlowState, insn: DecodedInsn, profile: LeafProfile, arch: ArchDescriptor): string | null {
  if (arch.id === "linux-aarch64") {
    return transferInsnArm64(state, insn, profile, arch);
  }
  const op = insn.opName;

  if (op === "pause" || op === "lfence" || op === "sfence" || op === "mfence") {
    return null;
  }

  if (isFpRestoreMov(insn, profile, arch)) {
    const err = applyFpRestore(state.frame);
    if (err === null) {
      invalidateLocalStackAliasesBelowRsp(state);
    }
    return err;
  }
  const dynAlignX64 = parseDynamicStackAlign(insn, profile, arch);
  if (dynAlignX64 !== null) {
    return applyDynamicStackAlign(state.frame, dynAlignX64, profile, arch);
  }

  // Locked atomic RMW operations (`lock add/sub/and/or/xor/inc/dec/not/neg/xadd/cmpxchg/cmpxchg16b`)
  // and non-locked `xadd`/`cmpxchg`: widen written registers soundly. For 32-bit `cmpxchg`,
  // a matching compare leaves `rax` untouched (preserving its upper 32 bits) and a mismatching
  // reg-reg compare leaves `dst` untouched, so `cmpxchg` must widen to full `top` rather than
  // claiming 32-bit zero-extension. Memory writes and stack-slot invalidation are handled by
  // `applyInsn`.
  if (insn.lockPrefix === true || op === "xadd" || op === "cmpxchg" || op === "cmpxchg16b") {
    for (const written of insn.writesRegs) {
      if (insn.opWidth === 32 && op !== "cmpxchg") {
        writeReg(state, written, "low32", intVal(0, 0xffffffff, null, null));
      } else {
        writeReg(state, written, "full64", topVal());
      }
    }
    return null;
  }

  if (op === "mov") {
    if (insn.dstReg !== null && archNormalizeReg(arch, insn.dstReg) === profile.stackReg) {
      const targetOffset = verifiedFramePtrRestoreOffset(state, insn, profile, arch);
      if (targetOffset === null) {
        return "untracked-rsp";
      }
      return applyFramePtrRestore(state, targetOffset, profile, arch);
    }
    if (insn.dstReg !== null) {
      let value = operandValue(state, insn, profile);
      if (insn.srcReg !== null) {
        // The source is read at its own width; a high-byte source is an unknown byte.
        value = readSub(state, insn.srcReg, insn.srcSubReg);
        if (insn.srcSubReg === "low32" && insn.dstSubReg === "full64") {
          // A 32-bit source zero-extends into a 64-bit destination.
          value = readSub(state, insn.srcReg, "low32");
        }
      } else if (
        value.tag === "top" &&
        insn.memAccess.length === 0 &&
        insn.immediate !== null &&
        insn.immediate < 0 &&
        insn.immediateU32 === null
      ) {
        if ((insn.opWidth === 32 || insn.dstSubReg === "low32") && insn.immediate >= SINT32_MIN) {
          value = sintVal(32, insn.immediate, insn.immediate);
        } else if ((insn.opWidth === 64 || insn.dstSubReg === "full64") && insn.immediate >= SINT64_MIN) {
          value = sintVal(64, insn.immediate, insn.immediate);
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
      let value: RegVal;
      if (insn.srcWidth === 32 && insn.opWidth === 64) {
        value = sext32To64Val(src);
      } else {
        const signMax = insn.srcWidth === 8 ? 127 : insn.srcWidth === 16 ? 32767 : 0x7fffffff;
        value = isInt(src) && src.hi <= signMax ? src : topVal();
      }
      writeReg(state, insn.dstReg, insn.dstSubReg, value);
    }
    return null;
  }

  if (op === "lea") {
    if (insn.dstReg !== null) {
      let value: RegVal = topVal();
      if (insn.memAccess.length > 0) {
        const access = insn.memAccess[0]!;
        if (!access.ripRelative) {
          const base = access.base !== null ? readSub(state, access.base, "full64", arch) : null;
          const index = access.index !== null ? readSub(state, access.index, "full64", arch) : null;
          value = evalAffineLea(state, base, index, access.scale, access.disp, insn.opWidth, arch);
        }
      }
      writeReg(state, insn.dstReg, insn.dstSubReg, value);
    }
    return null;
  }

  if ((op === "sub" || op === "add") && insn.dstReg !== null && archNormalizeReg(arch, insn.dstReg) === profile.stackReg) {
    // `sub rsp, imm` allocates the local frame and `add rsp, imm` releases it. Both are
    // constant multiples of eight, so the depth of the stack pointer stays exact; every
    // other write to it is a frame the analysis cannot bound.
    const step = frameArithStep(insn);
    if (step === null) {
      return "untracked-rsp";
    }
    const err = applyStackDelta(state.frame, op === "sub" ? step : -step, profile);
    if (err === null && op === "add") {
      invalidateLocalStackAliasesBelowRsp(state);
    }
    return err;
  }

  if (op === "add" || op === "sub" || op === "and" || op === "or" || op === "xor" || op === "cmp") {
    transferAlu(state, insn, profile);
    return null;
  }

  if (op === "adc" || op === "sbb") {
    if (insn.dstReg !== null) {
      writeReg(state, insn.dstReg, insn.dstSubReg, topVal());
    }
    state.flags = null;
    return null;
  }

  if (insn.opClass === "bittest") {
    if (op !== "bt" && insn.dstReg !== null) {
      writeReg(state, insn.dstReg, insn.dstSubReg, topVal());
    }
    state.flags = null;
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
    writeReg(state, insn.dstReg, insn.dstSubReg, mulIntVals(left, right));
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

  if (op === "crc32" && insn.dstReg !== null) {
    writeReg(state, insn.dstReg, insn.dstSubReg, intVal(0, 0xffffffff, null, null));
    return null;
  }

  if (op === "bswap" && insn.dstReg !== null) {
    if (insn.opWidth === 32) {
      const dst = readSub(state, insn.dstReg, insn.dstSubReg);
      let value: RegVal = intVal(0, 0xffffffff, null, null);
      if (isInt(dst) && dst.lo === dst.hi && dst.lo >= 0 && dst.lo <= 0xffffffff) {
        const v = dst.lo >>> 0;
        const swapped =
          (((v & 0xff) << 24) | ((v & 0xff00) << 8) | ((v >>> 8) & 0xff00) | ((v >>> 24) & 0xff)) >>> 0;
        value = intVal(swapped, swapped, null, null);
      }
      writeReg(state, insn.dstReg, insn.dstSubReg, value);
    } else {
      writeReg(state, insn.dstReg, insn.dstSubReg, topVal());
    }
    return null;
  }

  if (op === "not" || op === "neg") {
    if (insn.dstReg !== null) {
      const dst = readSub(state, insn.dstReg, insn.dstSubReg);
      let value: RegVal = topVal();
      if (op === "neg" && (insn.opWidth === 32 || insn.opWidth === 64)) {
        if (isSInt(dst)) {
          value = negSignedVal(dst, insn.opWidth === 32 ? 32 : 64);
        } else if (isInt(dst) && dst.lo === dst.hi && dst.lo <= MAX_TRACKED) {
          if (dst.lo === 0) {
            value = intVal(0, 0, null, null);
          } else {
            value = negSignedVal(dst, insn.opWidth === 32 ? 32 : 64);
          }
        }
      }
      writeReg(state, insn.dstReg, insn.dstSubReg, value);
    }
    return null;
  }

  if (op === "popcnt" && insn.dstReg !== null) {
    const w = insn.opWidth === 16 ? 16 : insn.opWidth === 32 ? 32 : 64;
    writeReg(state, insn.dstReg, insn.dstSubReg, intVal(0, w, null, null));
    return null;
  }

  if ((op === "tzcnt" || op === "lzcnt") && insn.dstReg !== null) {
    const w: NonZeroWidth = insn.opWidth === 16 ? 16 : insn.opWidth === 32 ? 32 : 64;
    let provenNonZero = false;
    if (insn.memAccess.length === 0 && insn.srcReg !== null) {
      const srcNz = effectiveNonZeroWidth(getReg(state, insn.srcReg));
      provenNonZero = srcNz !== undefined && srcNz <= w;
    }
    writeReg(state, insn.dstReg, insn.dstSubReg, intVal(0, provenNonZero ? w - 1 : w, null, null));
    return null;
  }

  if (op === "blsr" && (insn.opWidth === 32 || insn.opWidth === 64) && insn.dstReg !== null) {
    const maxW = insn.opWidth === 32 ? 0xffffffff : MAX_TRACKED;
    let val: RegVal = topVal();
    if (insn.memAccess.length === 0 && insn.srcReg !== null) {
      const sv = readSub(state, insn.srcReg, insn.srcSubReg);
      if (isInt(sv) && sv.lo >= 0 && sv.hi <= maxW) {
        val = intVal(0, sv.lo >= 1 ? sv.hi - 1 : sv.hi, null, null);
      }
    }
    writeReg(state, insn.dstReg, insn.dstSubReg, val);
    return null;
  }

  if ((op === "bsf" || op === "bsr") && insn.dstReg !== null) {
    let provenNonZero = false;
    let w: NonZeroWidth = 64;
    if (insn.memAccess.length === 0 && insn.srcReg !== null) {
      w = insn.opWidth === 16 ? 16 : insn.opWidth === 32 ? 32 : 64;
      const srcNz = effectiveNonZeroWidth(getReg(state, insn.srcReg));
      provenNonZero = srcNz !== undefined && srcNz <= w;
    }
    if (provenNonZero) {
      writeReg(state, insn.dstReg, insn.dstSubReg, intVal(0, w - 1, null, null));
    } else {
      // When the source may be zero, AMD preserves the destination (including upper
      // 32 bits) and Intel leaves it undefined, so 32-bit bsf/bsr must not claim
      // zero-extension through low-32 write handling.
      writeReg(state, insn.dstReg, "full64", topVal());
    }
    return null;
  }

  if (op === "shl" || op === "shr" || op === "sar") {
    if (insn.dstReg !== null) {
      const dst = readSub(state, insn.dstReg, insn.dstSubReg);
      let count = insn.immediate === null ? null : shiftAmount(insn, insn.immediate);
      if (count === null && insn.immediate === null && insn.srcReg !== null) {
        const cntVal = readSub(state, insn.srcReg, insn.srcSubReg);
        if (isInt(cntVal) && cntVal.lo === cntVal.hi) {
          const masked = cntVal.lo & (insn.opWidth === 64 ? 63 : 31);
          if (masked < insn.opWidth) count = masked;
        }
      }
      let value: RegVal = topVal();
      if (op === "shr" && (insn.opWidth === 32 || insn.opWidth === 64) && insn.immediate !== null && insn.srcReg === null) {
        const w: 32 | 64 = insn.opWidth === 32 ? 32 : 64;
        value = shrConstVal(dst, insn.immediate, w);
      } else if (isInt(dst)) {
        if (count === null) {
          value = op === "shr" ? intVal(0, dst.hi, null, null) : topVal();
        } else if (count === 0) {
          value = dst;
        } else if (op === "shr") {
          const factor = Math.pow(2, count);
          value = intVal(Math.floor(dst.lo / factor), Math.floor(dst.hi / factor), null, null);
        } else if (op === "shl") {
          value = shiftLeftInt(dst, count, insn.opWidth);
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

  if (op === "rol" || op === "ror") {
    if (insn.dstReg !== null) {
      const dst = readSub(state, insn.dstReg, insn.dstSubReg);
      let value: RegVal = topVal();
      if (isInt(dst) && dst.lo === 0 && dst.hi === 0) {
        value = intVal(0, 0, null, null);
      } else if (insn.opWidth === 8) {
        value = intVal(0, 0xff, null, null);
      } else if (insn.opWidth === 16) {
        value = intVal(0, 0xffff, null, null);
      } else if (insn.opWidth === 32) {
        value = intVal(0, 0xffffffff, null, null);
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
      // Flag-conditioned select refinement (parity with AArch64 `csel`, verified by
      // `cmov64_clamp_above_sound` / `cmov64_clamp_const_sound` in `prove-transfers.ts`).
      // Precedent: Cousot & Cousot (1977) conditional branch refinement.
      const tState =
        insn.condition !== null && state.flags !== null ? refineOnBranch(state, insn.condition, true) : state;
      const fState =
        insn.condition !== null && state.flags !== null
          ? refineOnBranch(state, negateCondition(insn.condition), true)
          : state;
      const trueVal = tState === null ? null : operandValue(tState, insn, profile);
      const falseVal = fState === null ? null : readSub(fState, insn.dstReg, insn.dstSubReg);
      const res =
        trueVal === null
          ? (falseVal ?? topVal())
          : falseVal === null
            ? trueVal
            : sanitizeMultiBasePtr(state, joinVal(falseVal, trueVal));
      writeReg(state, insn.dstReg, insn.dstSubReg, res);
    }
    return null;
  }

  if (op === "push") {
    if (state.frame.dynamicAlign !== undefined) {
      return "untracked-rsp";
    }
    let value: RegVal;
    let pushedTainted = false;
    if (insn.readsRegs.length > 0) {
      const pushReg = insn.readsRegs[0] as string;
      value = getReg(state, pushReg);
      pushedTainted = regIsNonEscaping(state, pushReg, DEFAULT_ARCH);
    } else if (insn.immediate !== null) {
      if (insn.immediate >= 0 && insn.immediate <= MAX_TRACKED) {
        value = intVal(insn.immediate, insn.immediate, null, null, pow2AlignOfConst(insn.immediate) ?? undefined);
      } else if (insn.immediate < 0 && insn.immediate >= SINT64_MIN) {
        value = sintVal(64, insn.immediate, insn.immediate);
      } else {
        value = topVal();
      }
    } else {
      value = topVal();
    }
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
    state.frame.frameAlloc = joinFrameAllocHighWater(state.frame.frameAlloc, nextOffset);
    if (value.tag === "saved") {
      invalidateLocalStackAliasesInDepthRange(state, nextOffset - 7, nextOffset);
      setFrameSavedRegSlot(state.frame, nextOffset, value.origReg);
    } else {
      setFrameSpillInterval(state.frame, nextOffset - 7, nextOffset, value, pushedTainted);
    }
    return null;
  }

  if (op === "pop") {
    if (state.frame.dynamicAlign !== undefined) {
      return "untracked-rsp";
    }
    const reg = insn.dstReg;
    if (
      reg !== null &&
      (archNormalizeReg(arch, reg) === profile.stackReg ||
        (insn.opWidth !== null && insn.opWidth !== 64))
    ) {
      return "untracked-rsp";
    }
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
    invalidateLocalStackAliasesBelowRsp(state);
    if (state.frame.fpAnchorDepth !== undefined && state.frame.rspOffset < state.frame.fpAnchorDepth) {
      state.frame.fpAnchorDepth = undefined;
    }
    if (slot !== undefined && slot.kind === "savedReg") {
      setReg(state, reg, { tag: "saved", origReg: slot.origReg });
      const index = archGprIndex(arch, reg);
      if (index === slot.origReg) {
        // The slot holds the value the register was handed, so the register is back to
        // its entry value and a span it drives measures its region again.
        restoreEntry(state, index);
      } else {
        markWritten(state, index);
      }
    } else if (slot !== undefined && slot.kind === "spill" && (slot.width ?? 8) === 8) {
      const restored =
        ptrMayReferenceLocalStack(slot.value) && (slot.value as PtrVal).offLo < -state.frame.rspOffset
          ? topVal()
          : slot.value;
      setReg(state, reg, restored);
      markWritten(state, archGprIndex(arch, reg));
    } else {
      setReg(state, reg, topVal());
      markWritten(state, archGprIndex(arch, reg));
    }
    return null;
  }

  if (op === "movmskps" || op === "vmovmskps") {
    if (insn.dstReg !== null) {
      writeReg(state, insn.dstReg, insn.dstSubReg, intVal(0, insn.srcWidth === 256 ? 255 : 15, null, null));
    }
    return null;
  }

  if (op === "vmovmskpd") {
    if (insn.dstReg !== null) {
      writeReg(state, insn.dstReg, insn.dstSubReg, intVal(0, insn.srcWidth === 256 ? 15 : 3, null, null));
    }
    return null;
  }

  if (op === "pmovmskb" || op === "vpmovmskb") {
    if (insn.dstReg !== null) {
      writeReg(state, insn.dstReg, insn.dstSubReg, intVal(0, insn.srcWidth === 256 ? 0xffffffff : 65535, null, null));
    }
    return null;
  }

  if (op === "kmovb" || op === "kmovw" || op === "kmovd" || op === "kmovq") {
    if (insn.dstReg !== null && archGprIndex(arch, insn.dstReg) >= 0) {
      const bound =
        op === "kmovb"
          ? intVal(0, 255, null, null)
          : op === "kmovw"
            ? intVal(0, 65535, null, null)
            : op === "kmovd"
              ? intVal(0, 0xffffffff, null, null)
              : topVal();
      writeReg(state, insn.dstReg, insn.dstSubReg, bound, arch);
    }
    return null;
  }

  if (op === "bzhi" && insn.dstReg !== null) {
    let res: RegVal = topVal();
    if (insn.srcReg2 !== null) {
      const iv = readSub(state, insn.srcReg2, insn.opWidth === 32 ? "low32" : "full64", arch);
      if (isInt(iv) && iv.lo >= 0 && iv.hi <= 31) {
        const hiMask = iv.hi === 0 ? 0 : iv.hi === 31 ? 0x7fffffff : ((1 << iv.hi) - 1);
        res = intVal(0, hiMask, null, null);
      }
    }
    writeReg(state, insn.dstReg, insn.dstSubReg, res, arch);
    return null;
  }

  if (isReturnInsn(insn)) {
    return null;
  }

  // Nothing above modeled this instruction, so the transfer cannot say what its writes
  // leave behind. Every tracked register it writes loses its facts rather than keeping
  // the ones it had before: an unmodeled write is an unknown value, not an unchanged one.
  // The profile may admit the class for other reasons, and modeling one means adding a
  // branch above it.
  for (const written of insn.writesRegs) {
    const index = archGprIndex(arch, written);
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
export function exactStepOf(insn: DecodedInsn, regIdx: number, arch: ArchDescriptor): number | null {
  if (insn.dstReg === null || archGprIndex(arch, insn.dstReg) !== regIdx) {
    return null;
  }
  if (insn.dstSubReg !== null && insn.dstSubReg !== "full64" && insn.dstSubReg !== "low32") {
    return null;
  }
  if (arch.id === "linux-aarch64") {
    if (insn.operandModifier || insn.srcReg2 !== null || insn.memAccess.length > 0) {
      return null;
    }
    if (insn.srcReg === null || archGprIndex(arch, insn.srcReg) !== regIdx) {
      return null;
    }
    const imm = immediateValue(insn);
    if (imm === null) {
      return null;
    }
    if (insn.opName === "add" || insn.opName === "adds") {
      return imm;
    }
    if (insn.opName === "sub" || insn.opName === "subs") {
      return -imm;
    }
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
    const access = insn.memAccess[0]!;
    if (access.index === null && access.base !== null && archGprIndex(arch, access.base) === regIdx) {
      return access.disp;
    }
    return null;
  }
  const immediate =
    insn.srcReg === null
      ? insn.opName === "add" || insn.opName === "sub"
        ? signedArithImmediate(insn)
        : immediateValue(insn)
      : null;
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
export function exactStepApplied(
  before: FlowState,
  after: FlowState,
  insn: DecodedInsn | null,
  regIdx: number,
  arch: ArchDescriptor,
): number | null {
  if (insn === null || regIdx < 0) {
    return null;
  }
  const step = exactStepOf(insn, regIdx, arch);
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
export function syncWalks(
  before: FlowState,
  after: FlowState,
  insn: DecodedInsn | null,
  writtenMask: number,
  arch: ArchDescriptor,
): void {
  if (writtenMask === 0) {
    return;
  }
  for (let i = 0; i < after.regs.length; i++) {
    after.regs[i] = syncValueWalks(before, after, insn, writtenMask, after.regs[i] as RegVal, arch);
  }
  // A spilled pointer keeps the same relations, so a counter the instruction moves has
  // to move them in the slot too. The slot holds the value the store left, not a fresh
  // copy of the register. Sync both static frame slots and dynamically aligned frame slots.
  const syncSlotMap = (slots: Map<number, FrameSlot>): void => {
    if (slots.size === 0) return;
    for (const [depth, slot] of slots.entries()) {
      if (slot.kind !== "spill") {
        continue;
      }
      const synced = syncValueWalks(before, after, insn, writtenMask, slot.value, arch);
      if (synced !== slot.value) {
        slots.set(
          depth,
          slot.width === undefined
            ? { kind: "spill", value: synced }
            : { kind: "spill", value: synced, width: slot.width },
        );
      }
    }
  };
  syncSlotMap(after.frame.slots);
  if (after.frame.dynamicAlign !== undefined) {
    syncSlotMap(after.frame.dynamicAlign.slots);
  }
  if (after.frame.callerSlots !== undefined && after.frame.callerSlots.size > 0) {
    for (const [off, cs] of after.frame.callerSlots.entries()) {
      if (!cs.initialized) {
        continue;
      }
      const synced = syncValueWalks(before, after, insn, writtenMask, cs.value, arch);
      if (synced !== cs.value) {
        after.frame.callerSlots.set(off, { initialized: true, value: synced });
      }
    }
  }
}

/** Bitmask of the GPR indices 0..31 named in `regs`. */
export function regMask(regs: readonly string[], arch: ArchDescriptor): number {
  let mask = 0;
  for (const name of regs) {
    const idx = archGprIndex(arch, name);
    if (idx >= 0 && idx < 32) {
      mask |= 1 << idx;
    }
  }
  return mask;
}

/**
 * A candidate `(ptrReg, counterReg, coeff)` affine walk ratio observed in a loop body.
 * Hints never assert an unproven fact: `establishWalks` only instantiates a walk when
 * the pointer offset is exact and the counter is either an exact constant or equal to `L`,
 * and every join/widen drops the walk unless every path preserves it identically.
 */
export type WalkHint = { ptrReg: number; counterReg: number; coeff: number };
export type WalkHintTable = readonly (readonly WalkHint[])[];

const MAX_WALK_HINTS_PER_REG = 8;
const MAX_TOTAL_WALK_HINTS = 64;
const MAX_THRESHOLDS_PER_REG = 8;

/** Constant pointer step an instruction applies to `regIdx`, or null if not a constant step. */
function ptrConstantStep(insn: DecodedInsn, regIdx: number, arch: ArchDescriptor): number | null {
  if (arch.id === "linux-aarch64") {
    if (
      (insn.writeback === "pre" || insn.writeback === "post") &&
      insn.memAccess.length > 0 &&
      insn.immediate !== null &&
      insn.immediate !== 0
    ) {
      const first = insn.memAccess[0] as MemAccess;
      if (first.base !== null && archGprIndex(arch, first.base) === regIdx) {
        return insn.immediate;
      }
    }
    if (
      !insn.operandModifier &&
      insn.srcReg2 === null &&
      insn.memAccess.length === 0 &&
      insn.dstReg !== null &&
      insn.srcReg !== null &&
      archGprIndex(arch, insn.dstReg) === regIdx &&
      archGprIndex(arch, insn.srcReg) === regIdx &&
      insn.immediate !== null &&
      insn.immediate !== 0
    ) {
      if (insn.opName === "add" || insn.opName === "adds") return insn.immediate;
      if (insn.opName === "sub" || insn.opName === "subs") return -insn.immediate;
    }
    return null;
  }
  return exactStepOf(insn, regIdx, arch);
}

/** Collects candidate affine `(ptr, counter, coeff)` walk ratios indexed by `ptrReg`, capped to prevent blowup. */
function collectWalkHints(
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  profile: LeafProfile,
  arch: ArchDescriptor,
): WalkHintTable {
  const byPtr: WalkHint[][] = [];
  for (let i = 0; i < arch.gprCount; i++) {
    byPtr.push([]);
  }
  let totalHints = 0;
  const stackIdx = archGprIndex(arch, profile.stackReg);
  const addHint = (ptrReg: number, counterReg: number, coeff: number): void => {
    if (
      ptrReg < 0 ||
      ptrReg >= arch.gprCount ||
      ptrReg === counterReg ||
      coeff === 0 ||
      Math.abs(coeff) > MAX_WALK_COEFF ||
      totalHints >= MAX_TOTAL_WALK_HINTS
    ) {
      return;
    }
    const list = byPtr[ptrReg] as WalkHint[];
    if (list.length >= MAX_WALK_HINTS_PER_REG) {
      return;
    }
    for (const h of list) {
      if (h.counterReg === counterReg && h.coeff === coeff) return;
    }
    list.push({ ptrReg, counterReg, coeff });
    totalHints += 1;
  };

  for (const loop of cfg.loops) {
    if (totalHints >= MAX_TOTAL_WALK_HINTS) break;
    // Collect per-register step updates across the loop body.
    const counterSteps: { reg: number; delta: number }[] = [];
    const ptrSteps: { reg: number; delta: number }[] = [];
    for (let r = 0; r < arch.gprCount; r++) {
      if (r === stackIdx) continue;
      let writeCount = 0;
      let singleCounterDelta: number | null = null;
      let totalPtrDelta = 0;
      let allDominatingPtrSteps = true;
      let anyWrite = false;
      for (const bi of loop.body) {
        const insn = insns[bi] as DecodedInsn;
        let writesR = false;
        for (const w of insn.writesRegs) {
          if (archGprIndex(arch, w) === r) {
            writesR = true;
            break;
          }
        }
        if (!writesR) continue;
        anyWrite = true;
        writeCount += 1;
        const pStep = ptrConstantStep(insn, r, arch);
        if (pStep === null || !dominates(cfg, bi, loop.back)) {
          allDominatingPtrSteps = false;
        } else {
          totalPtrDelta += pStep;
        }
        const cStep = exactStepOf(insn, r, arch);
        if (cStep !== null && cStep !== 0 && dominates(cfg, bi, loop.back)) {
          singleCounterDelta = cStep;
        } else {
          singleCounterDelta = null;
        }
      }
      if (!anyWrite) continue;
      if (writeCount === 1 && singleCounterDelta !== null) {
        counterSteps.push({ reg: r, delta: singleCounterDelta });
      }
      if (allDominatingPtrSteps && totalPtrDelta !== 0) {
        ptrSteps.push({ reg: r, delta: totalPtrDelta });
      }
    }
    for (const p of ptrSteps) {
      for (const c of counterSteps) {
        if (p.reg === c.reg) continue;
        if ((-p.delta) % c.delta === 0) {
          addHint(p.reg, c.reg, -p.delta / c.delta);
        }
      }
    }
  }
  return byPtr;
}

/**
 * Collects sorted constant comparison and mask thresholds per register for each loop header.
 * Each `(header, reg)` is capped at `MAX_THRESHOLDS_PER_REG`; if a crafted loop compares a
 * register against more distinct constants than the cap, thresholds for that register are
 * dropped so widening jumps directly to `widenCap` in O(1) iterations.
 */
function collectLoopThresholds(
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  arch: ArchDescriptor,
): Map<number, Map<number, WidenThresholds>> {
  const result = new Map<number, Map<number, WidenThresholds>>();
  const overflowedByHeader = new Map<number, Set<number>>();
  const pushBounded = (arr: number[], val: number, overflowed: Set<number>, reg: number): void => {
    if (val < 0 || val > MAX_TRACKED || overflowed.has(reg)) return;
    if (arr.indexOf(val) >= 0) return;
    if (arr.length >= MAX_THRESHOLDS_PER_REG) {
      overflowed.add(reg);
      return;
    }
    arr.push(val);
  };
  for (const loop of cfg.loops) {
    let headerMap = result.get(loop.header);
    if (headerMap === undefined) {
      headerMap = new Map<number, WidenThresholds>();
      result.set(loop.header, headerMap);
    }
    let overflowed = overflowedByHeader.get(loop.header);
    if (overflowed === undefined) {
      overflowed = new Set<number>();
      overflowedByHeader.set(loop.header, overflowed);
    }
    const loBuckets = new Map<number, number[]>();
    const hiBuckets = new Map<number, number[]>();
    const ensure = (reg: number): void => {
      if (!loBuckets.has(reg)) {
        const prev = headerMap.get(reg);
        loBuckets.set(reg, prev === undefined ? [] : prev.lo.slice());
      }
      if (!hiBuckets.has(reg)) {
        const prev = headerMap.get(reg);
        hiBuckets.set(reg, prev === undefined ? [] : prev.hi.slice());
      }
    };
    for (const bi of loop.body) {
      const insn = insns[bi] as DecodedInsn;
      if (insn.opName === "cmp" && insn.memAccess.length === 0 && !insn.operandModifier) {
        const regName = arch.id === "linux-aarch64" ? insn.srcReg : insn.dstReg;
        const imm =
          insn.srcReg2 === null
            ? (immediateValue(insn) ?? (insn.immediate !== null && insn.immediate >= -WIDEN_CAP && insn.immediate < 0 ? insn.immediate : null))
            : null;
        if (regName !== null && imm !== null && imm >= -WIDEN_CAP && imm <= MAX_TRACKED) {
          const r = archGprIndex(arch, regName);
          if (r >= 0 && !overflowed.has(r)) {
            ensure(r);
            const loArr = loBuckets.get(r) as number[];
            const hiArr = hiBuckets.get(r) as number[];
            if (imm > -WIDEN_CAP) pushBounded(hiArr, imm - 1, overflowed, r);
            pushBounded(hiArr, imm, overflowed, r);
            if (imm < MAX_TRACKED) pushBounded(hiArr, imm + 1, overflowed, r);
            pushBounded(loArr, imm, overflowed, r);
            if (imm < MAX_TRACKED) pushBounded(loArr, imm + 1, overflowed, r);
          }
        }
      } else if (arch.id === "linux-aarch64" && insn.dstReg !== null) {
        const r = archGprIndex(arch, insn.dstReg);
        if (r >= 0 && !overflowed.has(r)) {
          if (insn.opName === "uxtb") {
            ensure(r);
            pushBounded(hiBuckets.get(r) as number[], 255, overflowed, r);
          } else if (insn.opName === "uxth") {
            ensure(r);
            pushBounded(hiBuckets.get(r) as number[], 65535, overflowed, r);
          } else if (insn.opName === "ubfx" && insn.bitfieldWidth !== undefined && insn.bitfieldWidth >= 1 && insn.bitfieldWidth <= 31) {
            ensure(r);
            pushBounded(hiBuckets.get(r) as number[], Math.pow(2, insn.bitfieldWidth) - 1, overflowed, r);
          } else if (insn.opName === "sbfx" && insn.bitfieldWidth !== undefined && insn.bitfieldWidth >= 2 && insn.bitfieldWidth <= 32) {
            ensure(r);
            pushBounded(hiBuckets.get(r) as number[], Math.pow(2, insn.bitfieldWidth - 1) - 1, overflowed, r);
          } else if ((insn.opName === "and" || insn.opName === "ands") && insn.srcReg2 === null && insn.immediate !== null && insn.immediate > 0 && insn.immediate <= MAX_TRACKED) {
            ensure(r);
            pushBounded(hiBuckets.get(r) as number[], insn.immediate, overflowed, r);
          }
        }
      }
    }
    for (const [r, loArr] of loBuckets.entries()) {
      if (overflowed.has(r)) {
        headerMap.delete(r);
        continue;
      }
      const hiArr = hiBuckets.get(r) as number[];
      loArr.sort((a, b) => a - b);
      hiArr.sort((a, b) => a - b);
      headerMap.set(r, { lo: loArr, hi: hiArr });
    }
  }
  return result;
}

/** One tracked value with each relation naming a written register carried or dropped. */
function syncValueWalks(
  before: FlowState,
  after: FlowState,
  insn: DecodedInsn | null,
  writtenMask: number,
  value: RegVal,
  arch: ArchDescriptor,
): RegVal {
  if (!isPtr(value) || value.walks.length === 0) {
    return value;
  }
  const isCallOrSys =
    insn !== null && (insn.opClass === "call" || insn.opClass === "call_indirect" || insn.opClass === "syscall");
  const kept: Walk[] = [];
  for (const walk of value.walks) {
    const touched1 = (writtenMask & (1 << walk.reg)) !== 0;
    const touched2 = walk.reg2 >= 0 && (writtenMask & (1 << walk.reg2)) !== 0;
    if (!touched1 && !touched2) {
      kept.push({ reg: walk.reg, reg2: walk.reg2, coeff: walk.coeff, lenScale: walk.lenScale, sum: walk.sum });
      continue;
    }
    if (isCallOrSys) {
      continue;
    }
    let nextSum = walk.sum;
    let ok = true;
    if (touched1) {
      const step1 = exactStepApplied(before, after, insn, walk.reg, arch);
      if (step1 === null) {
        ok = false;
      } else {
        const delta1 = walk.coeff * step1;
        if (!Number.isSafeInteger(delta1) || !Number.isSafeInteger(nextSum + delta1)) {
          ok = false;
        } else {
          nextSum += delta1;
        }
      }
    }
    if (ok && touched2 && walk.reg2 >= 0) {
      const step2 = exactStepApplied(before, after, insn, walk.reg2, arch);
      if (step2 === null || !Number.isSafeInteger(nextSum + step2)) {
        ok = false;
      } else {
        nextSum += step2;
      }
    }
    if (!ok || nextSum < -WALK_CAP || nextSum > WALK_CAP) {
      continue;
    }
    kept.push({ reg: walk.reg, reg2: walk.reg2, coeff: walk.coeff, lenScale: walk.lenScale, sum: nextSum });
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
    ptrOffAlign(value),
    ptrAbsAlign(value),
  );
}

/**
 * Records the joint relations a state proves now:
 *   1. A pointer at one exact offset and a counter equal to `L` (`coeff = 1, lenScale = 1`).
 *   2. For each hinted `(ptr, counter, coeff)` from a loop in the CFG, when `ptr` has an
 *      exact offset `[c, c]` and `counter` is either an exact constant `[n, n]`
 *      (`lenScale = 0, sum = c + coeff * n`) or equal to `L` with `coeff > 0`
 *      (`lenScale = coeff, sum = c`).
 */
export function establishWalks(
  state: FlowState,
  profile: LeafProfile,
  arch: ArchDescriptor,
  walkHints: WalkHintTable | null = null,
): void {
  const stackIndex = archGprIndex(arch, profile.stackReg);
  const count = state.regs.length;
  for (let i = 0; i < count; i++) {
    const value = state.regs[i] as RegVal;
    if (!isPtr(value) || value.nullable || value.offLo !== value.offHi) {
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
      walks = addWalk(walks, j, value.offLo, 1, 1);
    }
    if (state.regSumLen !== undefined) {
      for (let k = 0; k < state.regSumLen.length; k++) {
        const e = state.regSumLen[k]!;
        if (
          e.exact &&
          e.a !== e.b &&
          e.a !== i &&
          e.b !== i &&
          e.a !== stackIndex &&
          e.b !== stackIndex &&
          e.a >= 0 &&
          e.a < count &&
          e.b >= 0 &&
          e.b < count
        ) {
          const ea = state.regs[e.a] as RegVal;
          const eb = state.regs[e.b] as RegVal;
          if (isInt(ea) && isInt(eb) && !(ea.lo === 0 && ea.hi === 0) && !(eb.lo === 0 && eb.hi === 0)) {
            walks = addWalk(walks, e.a, value.offLo + e.slack, 1, 1, e.b);
          }
        }
      }
    }
    if (walkHints !== null && i < walkHints.length) {
      const regHints = walkHints[i] as readonly WalkHint[];
      for (const hint of regHints) {
        if (hint.counterReg === stackIndex || hint.counterReg < 0 || hint.counterReg >= count) {
          continue;
        }
        const cVal = state.regs[hint.counterReg] as RegVal;
        if (isInt(cVal) && cVal.lo === cVal.hi) {
          const prod = hint.coeff * cVal.lo;
          const sum = value.offLo + prod;
          if (Number.isSafeInteger(prod) && Number.isSafeInteger(sum)) {
            walks = addWalk(walks, hint.counterReg, sum, hint.coeff, 0);
          }
        } else if (isLength(cVal) && hint.coeff > 0) {
          walks = addWalk(walks, hint.counterReg, value.offLo, hint.coeff, hint.coeff);
        }
      }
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
        ptrOffAlign(value),
        ptrAbsAlign(value),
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
  walkHints: WalkHintTable | null = null,
  allowedSyscalls: AllowedRangeSyscalls | null = null,
  callSiteEnv: CallSiteVerifyEnv | null = null,
): Transition {
  const arch = archById(profile.target) ?? DEFAULT_ARCH;

  if (insn.opClass === "call") {
    const target = callTargets === null ? undefined : callTargets.get(insn.offset);
    if (target === undefined) {
      return {
        ok: false,
        violation: bad("edge-out-of-range", insn, "call target", "direct call has no resolved pinned target"),
      };
    }
    const called = applyCallContract(state, insn, target, profile, callerContract, callSiteEnv);
    if (called.ok === false) {
      return { ok: false, violation: called.violation };
    }
    // A call rewrites registers through its contract (and link register for `bl`), not
    // through an instruction the transfer can step: every relation that names a register
    // the call may write is dropped before the state moves on.
    let callMask = regMask(insn.writesRegs, arch);
    for (const reg of target.contract.abi.clobbers) {
      const idx = archGprIndex(arch, reg);
      if (idx >= 0 && idx < 32) callMask |= 1 << idx;
    }
    for (const ret of target.contract.abi.returns) {
      const idx = archGprIndex(arch, ret.reg);
      if (idx >= 0 && idx < 32) callMask |= 1 << idx;
    }
    syncWalks(state, called.state, null, callMask, arch);
    establishWalks(called.state, profile, arch, walkHints);
    // `applyCallContract` already dropped every relation that names a rewritten register, so the
    // call path only has to establish the walks.
    return { ok: true, state: called.state };
  }

  const next = copyState(state);

  if (arch.id === "linux-x86_64") {
    const nextDfZero = stepDirectionFlagZero(state.dfUnknown !== true, insn);
    if (nextDfZero) {
      delete next.dfUnknown;
    } else {
      next.dfUnknown = true;
    }
    if (insn.opClass === "string") {
      const step = stepX64StringFlow(state, next, insn, arch);
      if (step.clobbersFlags) {
        next.flags = null;
      } else if (next.flags !== null) {
        for (let wi = 0; wi < step.writtenRegs.length; wi++) {
          const idx = archGprIndex(arch, step.writtenRegs[wi]!);
          if (idx >= 0 && flagsMention(next.flags, idx)) {
            next.flags = null;
            break;
          }
        }
      }
      const wMask = regMask(step.writtenRegs, arch);
      syncWalks(state, next, insn, wMask, arch);
      syncRegRelations(state, next, insn, wMask, arch);
      restoreX64StringPreservedWalks(next, step.preservedWalks);
      establishWalks(next, profile, arch, walkHints);
      return { ok: true, state: normalizeStateInPlace(next) };
    }
  }

  for (const written of insn.writesRegs) {
    if (archNormalizeReg(arch, written) === profile.stackReg && insn.opName !== "push" && insn.opName !== "pop") {
      if (arch.id === "linux-aarch64") {
        // Only the 64-bit spelling names the stack pointer. `wsp` is the low half of the
        // same register, and an arithmetic write through it truncates the address the
        // frame is placed at, which no depth the analysis tracks can describe.
        const narrowSpelling =
          (insn.dstReg !== null && insn.dstReg !== profile.stackReg && archNormalizeReg(arch, insn.dstReg) === profile.stackReg) ||
          (insn.srcReg !== null && insn.srcReg !== profile.stackReg && archNormalizeReg(arch, insn.srcReg) === profile.stackReg) ||
          ((insn.opName === "add" || insn.opName === "sub") && insn.opWidth !== 64);
        if (narrowSpelling) {
          return {
            ok: false,
            violation: bad(
              "stack-imbalance",
              insn,
              "stack pointer",
              `sp may only be written at 64 bits; a narrow stack register truncates the stack address`,
            ),
          };
        }
        const isAlignedArith =
          (insn.opName === "sub" || insn.opName === "add") &&
          !insn.operandModifier &&
          insn.opWidth === 64 &&
          insn.dstReg === profile.stackReg &&
          insn.srcReg === profile.stackReg &&
          insn.srcReg2 === null &&
          insn.memAccess.length === 0 &&
          insn.immediate !== null &&
          insn.immediate > 0 &&
          insn.immediate % 16 === 0;
        const isAlignedWriteback =
          (insn.writeback === "pre" || insn.writeback === "post") &&
          insn.memAccess.length > 0 &&
          isFrameAccess(profile, insn.memAccess[0] as MemAccess, arch) &&
          insn.stackDelta !== 0 &&
          insn.stackDelta % 16 === 0;
        const isAnchoredSpOp =
          isFpRestoreMov(insn, profile, arch) ||
          (profile.maxLocalBytes > 0 && parseDynamicStackAlign(insn, profile, arch) !== null);
        const isFrameRestore = verifiedFramePtrRestoreOffset(state, insn, profile, arch) !== null;
        if (!isAlignedArith && !isAlignedWriteback && !isAnchoredSpOp && !isFrameRestore) {
          return {
            ok: false,
            violation: bad(
              "stack-imbalance",
              insn,
              "stack pointer",
              `sp may only change by a 16-byte-aligned immediate through add, sub, pre/post-indexed stack load/store, or x29-anchored alignment/restore in profile ${profile.id}`,
            ),
          };
        }
      } else {
        const frameStep = profile.maxLocalBytes > 0 ? frameArithStep(insn) : null;
        const isAnchoredRspOp =
          isFpRestoreMov(insn, profile, arch) ||
          (profile.maxLocalBytes > 0 && parseDynamicStackAlign(insn, profile, arch) !== null);
        const isFrameRestore = verifiedFramePtrRestoreOffset(state, insn, profile, arch) !== null;
        if (frameStep === null && !isAnchoredRspOp && !isFrameRestore) {
          return {
            ok: false,
            violation: bad(
              "stack-imbalance",
              insn,
              "stack pointer",
              `rsp may only change through push, pop, constant multiples of eight through sub/add, or rbp-anchored alignment/restore in profile ${profile.id}`,
            ),
          };
        }
      }
    }
  }

  const refusal = transferInsn(next, insn, profile, arch);
  if (insn.opClass === "syscall") {
    const sysViolation = applySyscallMemoryEffect(state, next, insn, arch, allowedSyscalls, callSiteEnv);
    if (sysViolation !== null) {
      return { ok: false, violation: sysViolation };
    }
  }
  const fpRefusal = refusal === null ? updateFpAnchorForInsn(next.frame, insn, profile, arch) : null;
  if (fpRefusal === "fp-modified-while-aligned") {
    return {
      ok: false,
      violation: bad(
        "stack-imbalance",
        insn,
        "frame pointer",
        `${framePointerReg(arch)} cannot be modified while the stack is dynamically aligned`,
      ),
    };
  }
  if (refusal === "callee-saved-simd") {
    return {
      ok: false,
      violation: bad(
        "stack-imbalance",
        insn,
        "callee-saved SIMD registers",
        "callee-saved SIMD register (v8..v15) is modified and cannot be proven restored under AAPCS64",
      ),
    };
  }
  if (refusal === "pop-without-push") {
    return {
      ok: false,
      violation: bad("stack-imbalance", insn, "stack discipline", "pop without a matching push on this path"),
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
        arch.id === "linux-aarch64"
          ? "this release moves sp above the entry stack frame"
          : "this release moves rsp above the registers this routine has pushed",
      ),
    };
  }
  if (refusal === "narrow-stack-arith") {
    return {
      ok: false,
      violation: bad(
        "stack-imbalance",
        insn,
        "stack pointer",
        `${profile.stackReg} moves at 32 bits, which truncates the stack address; only a full 64-bit ${profile.stackReg} operand can be tracked`,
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
        `${profile.stackReg} moves by a value the frame cannot bound`,
      ),
    };
  }

  if (next.frame.xmm15Dirty !== undefined && writesXmm15Alias(insn.writesRegs)) {
    if (insn.opName !== "vzeroupper") {
      const legacySelfZero =
        (insn.opName === "xorps" || insn.opName === "xorpd" || insn.opName === "pxor") &&
        insn.dstReg === "xmm15" &&
        insn.srcReg === "xmm15" &&
        insn.memAccess.length === 0;
      const vexSelfZero =
        (insn.opName === "vpxor" ||
          insn.opName === "vpxord" ||
          insn.opName === "vpxorq" ||
          insn.opName === "vxorps" ||
          insn.opName === "vxorpd") &&
        (insn.dstReg === "xmm15" || insn.dstReg === "ymm15" || insn.dstReg === "zmm15") &&
        insn.srcReg !== null &&
        insn.srcReg === insn.srcReg2 &&
        insn.memAccess.length === 0 &&
        (insn.evexMask === undefined || insn.evexMask === null);
      next.frame.xmm15Dirty = !(legacySelfZero || vexSelfZero);
    }
  }

  if (isReturnInsn(insn)) {
    if (next.frame.xmm15Dirty === true) {
      return {
        ok: false,
        violation: bad(
          "abi-violation",
          insn,
          "go-internal xmm15 zero register",
          "xmm15 is not zero at this return under go-internal ABI",
        ),
      };
    }
    for (const name of profile.calleeSaved) {
      const idx = archGprIndex(arch, name);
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

  if (
    insn.opName === "blsr" ||
    (insn.opName === "add" &&
      insn.opWidth === 64 &&
      insn.srcReg === null &&
      insn.dstReg !== null &&
      insn.dstReg !== profile.stackReg &&
      insn.memAccess.length === 0 &&
      insn.dstSubReg !== "high8" &&
      insn.immediate !== null &&
      insn.immediate < 0 &&
      insn.immediate >= -MAX_TRACKED)
  ) {
    next.flags = flagFactFor(insn, arch);
  } else if (insn.flagEffect === "clobber" || insn.opClass === "syscall") {
    next.flags = null;
  } else if (insn.flagEffect === "cmp" || insn.flagEffect === "test" || insn.flagEffect === "zero_only") {
    next.flags = flagFactFor(insn, arch);
  } else if (next.flags !== null && insn.writesRegs.length > 0) {
    let rewritten = false;
    if (
      insn.opName === "mov" &&
      insn.memAccess.length === 0 &&
      insn.flagEffect === "none" &&
      insn.opWidth === 64 &&
      insn.dstReg !== null &&
      insn.srcReg !== null &&
      insn.writesRegs.length === 1
    ) {
      const dstIdx = archGprIndex(arch, insn.dstReg);
      const srcIdx = archGprIndex(arch, insn.srcReg);
      if (dstIdx >= 0 && srcIdx >= 0 && flagsMention(next.flags, dstIdx)) {
        const updated = rewriteCmpFlagsAfterMov(state, next.flags, dstIdx, srcIdx);
        if (updated !== null) {
          next.flags = updated;
          rewritten = true;
        }
      }
    }
    if (!rewritten) {
      for (const written of insn.writesRegs) {
        if (flagsMention(next.flags, archGprIndex(arch, written))) {
          next.flags = null;
          break;
        }
      }
    }
  }

  if (isReturnInsn(insn)) {
    const simdViolation = checkSimdReturnDiscipline(next.frame, insn, arch);
    if (simdViolation !== null) {
      return { ok: false, violation: simdViolation };
    }
    if (next.frame.dynamicAlign !== undefined) {
      return {
        ok: false,
        violation: bad(
          "stack-imbalance",
          insn,
          "stack balance at return",
          `${profile.stackReg} is still dynamically aligned at this return; restore ${profile.stackReg} from ${framePointerReg(arch)} before returning`,
        ),
      };
    }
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

  if (arch.id !== "linux-aarch64") {
    recordFrameStores(state, next, insn, profile);
    applySimdSaveRestore(next, insn, profile, arch, 0);
  } else if (insn.memAccess.length === 0) {
    applySimdSaveRestore(next, insn, profile, arch, 0);
  }
  let writtenMask = regMask(insn.writesRegs, arch);
  if (arch.id === "linux-aarch64" && insn.opClass === "syscall") {
    const x0Idx = archGprIndex(arch, "x0");
    if (x0Idx >= 0 && x0Idx < 32) {
      writtenMask |= 1 << x0Idx;
    }
  }
  syncWalks(state, next, insn, writtenMask, arch);
  syncRegRelations(state, next, insn, writtenMask, arch);
  establishWalks(next, profile, arch, walkHints);
  propagateNonEscapingTaint(state, next, insn, profile, arch);
  return { ok: true, state: normalizeStateInPlace(next) };
}

function accessReadsNonEscapingSpill(
  access: MemAccess,
  state: FlowState,
  profile: LeafProfile,
  arch: ArchDescriptor,
): boolean {
  const resolved = resolveLocalStackAccess(state, access, 0, profile, arch);
  if (resolved === null) return false;
  const slots = activeFrameSlots(state.frame);
  if (resolved.kind === "unbounded_stack") {
    for (const slot of slots.values()) {
      if (slotIsNonEscaping(state, slot)) return true;
    }
    if (state.frame.dynamicAlign === undefined && state.frame.callerSlots !== undefined) {
      for (const cs of state.frame.callerSlots.values()) {
        if (cs.nonEscaping === true || (cs.initialized && ptrIsNonEscaping(state, cs.value))) return true;
      }
    }
    return false;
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
      if (entryLo < off + 8 && entryHi > off) {
        if (cs.nonEscaping === true || (cs.initialized && ptrIsNonEscaping(state, cs.value))) {
          return true;
        }
      }
    }
    return false;
  }
  for (const [depthHi, slot] of slots.entries()) {
    if (!slotIsNonEscaping(state, slot)) continue;
    const w = slot.width ?? 8;
    const slotLo = depthHi - w + 1;
    if (slotLo <= resolved.range.hi && resolved.range.lo <= depthHi) {
      return true;
    }
  }
  return false;
}

/**
 * Propagates independent non-escaping pointer taint (`FlowState.nonEscapingRegs`) across one
 * instruction step from `preState` to `nextState`. Shared by `transfer.ts` and `transfer-ir.ts`
 * so reversible or opaque GPR ops (`xor`, `ror`, `neg`, `bswap`, `add`/`sub`, etc.) that widen
 * a register to `top` or `int` can never launder a `LOCAL_STACK_REGION` or `no_capture` pointer.
 */
export function propagateNonEscapingTaint(
  preState: FlowState,
  nextState: FlowState,
  insn: DecodedInsn,
  profile: LeafProfile,
  arch: ArchDescriptor,
): void {
  if (insn.opClass === "call" || insn.opClass === "call_indirect") {
    return;
  }
  const op = insn.opName;
  if (insn.opClass === "syscall") {
    if (arch.id === "linux-x86_64") {
      const raxIdx = archGprIndex(arch, "rax");
      const rcxIdx = archGprIndex(arch, "rcx");
      const r11Idx = archGprIndex(arch, "r11");
      if (raxIdx >= 0) setRegNonEscaping(nextState, raxIdx, false);
      if (rcxIdx >= 0) setRegNonEscaping(nextState, rcxIdx, false);
      if (r11Idx >= 0) setRegNonEscaping(nextState, r11Idx, false);
    } else if (arch.id === "linux-aarch64") {
      const x0Idx = archGprIndex(arch, "x0");
      if (x0Idx >= 0) setRegNonEscaping(nextState, x0Idx, false);
    }
    return;
  }
  if (insn.writesRegs.length === 0) {
    return;
  }

  const isNarrowSubWrite =
    arch.id === "linux-x86_64" &&
    (insn.dstSubReg === "low8" || insn.dstSubReg === "high8" || insn.dstSubReg === "low16");

  // Precompute whether any memory read operand overlaps a tainted spill slot.
  let anyMemReadTainted = false;
  if (insn.memAccess.length > 0 && op !== "lea") {
    for (let mi = 0; mi < insn.memAccess.length; mi++) {
      const m = insn.memAccess[mi]!;
      if (m.kind === "write") continue;
      if (accessReadsNonEscapingSpill(m, preState, profile, arch)) {
        anyMemReadTainted = true;
        break;
      }
    }
  }

  // Pure memory load overwrite (does NOT taint destination with address base/index registers).
  const isPureMemLoad =
    insn.memAccess.length > 0 &&
    op !== "lea" &&
    (op === "mov" ||
      op === "movzx" ||
      op === "movsx" ||
      op === "ldr" ||
      op === "ldur" ||
      op === "ldp" ||
      op === "ldnp" ||
      op === "ldrb" ||
      op === "ldrh" ||
      op === "ldrsb" ||
      op === "ldrsh" ||
      op === "ldrsw");

  // Self-clearing full-register idioms (`xor r, r`, `eor r, r, r`, `sub r, r`, `and r, 0`).
  const isSelfClear =
    insn.memAccess.length === 0 &&
    !isNarrowSubWrite &&
    insn.dstReg !== null &&
    (((op === "xor" || op === "eor" || op === "sub") &&
      insn.srcReg !== null &&
      archNormalizeReg(arch, insn.dstReg) === archNormalizeReg(arch, insn.srcReg) &&
      (insn.srcReg2 === null || archNormalizeReg(arch, insn.srcReg2) === archNormalizeReg(arch, insn.srcReg)) &&
      insn.immediate === null &&
      !insn.operandModifier) ||
      (op === "and" && insn.immediate === 0 && insn.srcReg === null));

  // Same-base single-base pointer subtraction (`sub dst, a, b` cancels the base address).
  let isSameBasePtrDiff = false;
  if (op === "sub" && insn.memAccess.length === 0 && !isNarrowSubWrite && insn.dstReg !== null) {
    const lhsName = arch.id === "linux-aarch64" ? insn.srcReg : insn.dstReg;
    const rhsName = arch.id === "linux-aarch64" ? insn.srcReg2 : insn.srcReg;
    if (lhsName !== null && rhsName !== null && !insn.operandModifier) {
      const lv = getReg(preState, lhsName, arch);
      const rv = getReg(preState, rhsName, arch);
      if (isPtr(lv) && isPtr(rv) && !ptrIsAmbiguous(lv) && !ptrIsAmbiguous(rv) && lv.base === rv.base) {
        isSameBasePtrDiff = true;
      }
    }
  }

  // Pure constant immediate load (`mov dst, imm` / `movz` / `movn`).
  const isPureImmLoad =
    insn.memAccess.length === 0 &&
    !isNarrowSubWrite &&
    (op === "mov" || op === "movz" || op === "movn") &&
    insn.readsRegs.length === 0;

  // Address-only registers (used solely as memAccess base/index, not as a data operand).
  const isAddrOnlyReg = (norm: string): boolean => {
    if (op === "lea" || insn.memAccess.length === 0) return false;
    let inMem = false;
    for (let mi = 0; mi < insn.memAccess.length; mi++) {
      const m = insn.memAccess[mi]!;
      if (m.base !== null && archNormalizeReg(arch, m.base) === norm) inMem = true;
      if (m.index !== null && archNormalizeReg(arch, m.index) === norm) inMem = true;
    }
    if (!inMem) return false;
    if (insn.srcReg !== null && archNormalizeReg(arch, insn.srcReg) === norm) return false;
    if (insn.srcReg2 !== null && archNormalizeReg(arch, insn.srcReg2) === norm) return false;
    if (
      insn.dstReg !== null &&
      archNormalizeReg(arch, insn.dstReg) === norm &&
      !isPureMemLoad
    ) {
      return false;
    }
    // Implicit data registers on x86-64 (`cmpxchg` reads `rax`, `mul`/`div` read `rax`/`rdx`, shifts read `rcx`).
    if (
      arch.id === "linux-x86_64" &&
      (op === "cmpxchg" || op === "cmpxchg16b" || op === "mul" || op === "imul" || op === "div" || op === "idiv") &&
      (norm === "rax" || norm === "rdx")
    ) {
      return false;
    }
    return true;
  };

  let anyDataInputTainted = anyMemReadTainted;
  if (!isPureMemLoad) {
    for (let ri = 0; ri < insn.readsRegs.length; ri++) {
      const rName = insn.readsRegs[ri] as string;
      const rNorm = archNormalizeReg(arch, rName);
      if (isAddrOnlyReg(rNorm)) continue;
      if (regIsNonEscaping(preState, rName, arch)) {
        anyDataInputTainted = true;
        break;
      }
    }
  }

  for (let wi = 0; wi < insn.writesRegs.length; wi++) {
    const wName = insn.writesRegs[wi] as string;
    const wNorm = archNormalizeReg(arch, wName);
    if (wNorm === profile.stackReg || wNorm === "xzr") continue;
    const wIdx = archGprIndex(arch, wNorm);
    if (wIdx < 0) continue;

    if (ptrIsNonEscaping(nextState, nextState.regs[wIdx] as RegVal)) {
      setRegNonEscaping(nextState, wIdx, true);
      continue;
    }
    if (op === "pop") {
      const poppedSlot = preState.frame.slots.get(preState.frame.rspOffset);
      const poppedTainted = poppedSlot !== undefined && slotIsNonEscaping(preState, poppedSlot);
      setRegNonEscaping(nextState, wIdx, poppedTainted);
      continue;
    }
    if (isSelfClear || isSameBasePtrDiff || isPureImmLoad) {
      setRegNonEscaping(nextState, wIdx, false);
      continue;
    }
    if (op === "xchg" && insn.memAccess.length === 0 && insn.dstReg !== null && insn.srcReg !== null) {
      const dNorm = archNormalizeReg(arch, insn.dstReg);
      const sNorm = archNormalizeReg(arch, insn.srcReg);
      const incoming = wNorm === dNorm
        ? regIsNonEscaping(preState, sNorm, arch)
        : regIsNonEscaping(preState, dNorm, arch);
      const prevTaint = isNarrowSubWrite ? regIdxIsNonEscaping(preState, wIdx) : false;
      setRegNonEscaping(nextState, wIdx, incoming || prevTaint);
      continue;
    }
    if (isPureMemLoad) {
      let loadTainted = anyMemReadTainted;
      if ((op === "ldp" || op === "ldnp") && insn.memAccess.length === 2) {
        if (insn.dstReg !== null && archNormalizeReg(arch, insn.dstReg) === wNorm) {
          loadTainted = accessReadsNonEscapingSpill(insn.memAccess[0]!, preState, profile, arch);
        } else if (insn.srcReg2 !== null && archNormalizeReg(arch, insn.srcReg2) === wNorm) {
          loadTainted = accessReadsNonEscapingSpill(insn.memAccess[1]!, preState, profile, arch);
        }
      }
      const prevTaint = isNarrowSubWrite ? regIdxIsNonEscaping(preState, wIdx) : false;
      setRegNonEscaping(nextState, wIdx, loadTainted || prevTaint);
      continue;
    }
    const prevTaint = isNarrowSubWrite ? regIdxIsNonEscaping(preState, wIdx) : false;
    setRegNonEscaping(nextState, wIdx, anyDataInputTainted || prevTaint);
  }
}

/**
 * Updates bounded relational facts (`regLeq`, `regDiffs`, `regSumLen`, `lenModMasks`) across
 * one instruction step. Any untracked write to a register clears all relations mentioning it
 * fail-closed.
 */
export function syncRegRelations(
  before: FlowState,
  after: FlowState,
  insn: DecodedInsn,
  writtenMask: number,
  arch: ArchDescriptor,
): void {
  if (insn.opClass === "call" || insn.opClass === "call_indirect") {
    // Calls may clobber any caller-saved register and return an arbitrary value:
    // drop all relational facts fail-closed so no stale relation survives across a call boundary.
    after.regLeq = undefined;
    after.regDiffs = undefined;
    after.regSumLen = undefined;
    after.lenModMasks = undefined;
    after.negLenGap = undefined;
    return;
  }
  if (insn.opClass === "syscall") {
    // Linux syscalls clobber only their ABI scratch/return registers (`rax`, `rcx`, `r11` on
    // x86-64; `x0` on AArch64); clear relations mentioning clobbered registers while preserving
    // relations between untouched registers across the syscall.
    if (arch.id !== "linux-x86_64" && arch.id !== "linux-aarch64") {
      after.regLeq = undefined;
      after.regDiffs = undefined;
      after.regSumLen = undefined;
      after.lenModMasks = undefined;
      after.negLenGap = undefined;
      return;
    }
    let clobberedMask = writtenMask;
    const syscallClobbers = arch.id === "linux-aarch64" ? ["x0"] : ["rax", "rcx", "r11"];
    for (let ci = 0; ci < syscallClobbers.length; ci++) {
      const idx = archGprIndex(arch, syscallClobbers[ci] as string);
      if (idx >= 0 && idx < 32) {
        clobberedMask |= 1 << idx;
      }
    }
    for (let r = 0; r < after.regs.length && r < 32; r++) {
      if ((clobberedMask & (1 << r)) !== 0) {
        clearRegRelationsFor(after, r);
      }
    }
    return;
  }
  if (writtenMask === 0) return;

  // Identify single-GPR write when present.
  let singleReg = -1;
  let writeCount = 0;
  for (let r = 0; r < after.regs.length && r < 32; r++) {
    if ((writtenMask & (1 << r)) !== 0) {
      singleReg = r;
      writeCount += 1;
    }
  }

  const clearAllWritten = (): void => {
    for (let r = 0; r < after.regs.length && r < 32; r++) {
      if ((writtenMask & (1 << r)) !== 0) {
        clearRegRelationsFor(after, r);
      }
    }
  };

  if (writeCount !== 1 || singleReg < 0 || insn.memAccess.length > 0 && insn.opName !== "lea") {
    clearAllWritten();
    return;
  }

  const dstIdx = singleReg;
  const dstBefore = before.regs[dstIdx]!;
  const dstAfter = after.regs[dstIdx]!;

  // 1. Pointer advance `add ptrReg, idxReg` (x64 2-op or ARM64 3-op without modifier) or
  //    `lea dst, [ptrReg + idxReg + disp]` (scale 1) from a constant-offset pointer: record
  //    exact count-up walk `off - v(idxReg) == ptrBefore.offLo + disp` and (when `off == 0`
  //    and `idxReg + rem == L`) countdown walk `off + v(rem) == L`.
  if (
    (insn.opName === "add" || insn.opName === "adds" || insn.opName === "lea") &&
    insn.opWidth === 64 &&
    !insn.operandModifier &&
    isPtr(dstAfter) &&
    !dstAfter.nullable &&
    !ptrIsAmbiguous(dstAfter)
  ) {
    let ptrBefore: PtrVal | null = null;
    let idxReg = -1;
    let extraDisp = 0;
    if (insn.opName === "lea") {
      if (insn.memAccess.length === 1) {
        const m = insn.memAccess[0]!;
        if (!m.ripRelative && m.base !== null && m.index !== null && m.scale === 1 && m.disp >= 0) {
          const bIdx = archGprIndex(arch, m.base);
          const iIdx = archGprIndex(arch, m.index);
          const bVal = bIdx >= 0 ? (before.regs[bIdx] as RegVal) : topVal();
          const iVal = iIdx >= 0 ? (before.regs[iIdx] as RegVal) : topVal();
          if (isPtr(bVal) && !bVal.nullable && !ptrIsAmbiguous(bVal) && bVal.offLo === bVal.offHi && bVal.base === dstAfter.base && isInt(iVal)) {
            ptrBefore = bVal;
            idxReg = iIdx;
            extraDisp = m.disp;
          } else if (isPtr(iVal) && !iVal.nullable && !ptrIsAmbiguous(iVal) && iVal.offLo === iVal.offHi && iVal.base === dstAfter.base && isInt(bVal)) {
            ptrBefore = iVal;
            idxReg = bIdx;
            extraDisp = m.disp;
          }
        }
      }
    } else if (arch.id === "linux-aarch64") {
      if (insn.srcReg !== null && insn.srcReg2 !== null) {
        const s1Idx = archGprIndex(arch, insn.srcReg);
        const s2Idx = archGprIndex(arch, insn.srcReg2);
        const s1Val = s1Idx >= 0 ? (before.regs[s1Idx] as RegVal) : topVal();
        const s2Val = s2Idx >= 0 ? (before.regs[s2Idx] as RegVal) : topVal();
        if (isPtr(s1Val) && !s1Val.nullable && !ptrIsAmbiguous(s1Val) && s1Val.offLo === s1Val.offHi && s1Val.base === dstAfter.base && isInt(s2Val)) {
          ptrBefore = s1Val;
          idxReg = s2Idx;
        } else if (isPtr(s2Val) && !s2Val.nullable && !ptrIsAmbiguous(s2Val) && s2Val.offLo === s2Val.offHi && s2Val.base === dstAfter.base && isInt(s1Val)) {
          ptrBefore = s2Val;
          idxReg = s1Idx;
        }
      }
    } else if (insn.srcReg !== null) {
      const sIdx = archGprIndex(arch, insn.srcReg);
      const sVal = sIdx >= 0 ? (before.regs[sIdx] as RegVal) : topVal();
      if (isPtr(dstBefore) && !dstBefore.nullable && !ptrIsAmbiguous(dstBefore) && dstBefore.offLo === dstBefore.offHi && dstBefore.base === dstAfter.base && isInt(sVal)) {
        ptrBefore = dstBefore;
        idxReg = sIdx;
      } else if (isPtr(sVal) && !sVal.nullable && !ptrIsAmbiguous(sVal) && sVal.offLo === sVal.offHi && sVal.base === dstAfter.base && isInt(dstBefore)) {
        ptrBefore = sVal;
        idxReg = dstIdx;
      }
    }
    const baseReg = ptrBefore !== null ? regionLength(before, ptrBefore.base, arch) : null;
    if (ptrBefore !== null && baseReg !== null && baseReg.related && baseReg.scale === 1) {
      clearRegRelationsFor(after, dstIdx);
      const baseOff = ptrBefore.offLo + extraDisp;
      let walks = dstAfter.walks;
      if (idxReg >= 0 && idxReg !== dstIdx && Number.isSafeInteger(baseOff) && Math.abs(baseOff) <= WALK_CAP) {
        walks = addWalk(walks, idxReg, baseOff, -1, 0);
      }
      if (idxReg >= 0 && baseOff === 0 && before.regSumLen !== undefined) {
        for (let i = 0; i < before.regSumLen.length; i++) {
          const rs = before.regSumLen[i]!;
          if (rs.exact && rs.slack === 0 && (rs.a === idxReg || rs.b === idxReg)) {
            const remReg = rs.a === idxReg ? rs.b : rs.a;
            if (remReg !== dstIdx) {
              walks = addWalk(walks, remReg, 0, 1, 1);
            }
          }
        }
      }
      if (walks !== dstAfter.walks) {
        after.regs[dstIdx] = ptrWalking(
          dstAfter.offLo,
          dstAfter.offHi,
          dstAfter.maxOffMinusLen,
          walks,
          dstAfter.base,
          dstAfter.nullable,
          dstAfter.bases,
          dstAfter.align,
          ptrOffAlign(dstAfter),
          ptrAbsAlign(dstAfter),
        );
      }
      return;
    }
  }

  // 2. Register-to-register `mov dst, src` (full 64-bit, or 32-bit ONLY when the SOURCE was already <= u32).
  if (
    insn.opName === "mov" &&
    insn.srcReg !== null &&
    insn.memAccess.length === 0 &&
    (insn.opWidth === 64 || insn.opWidth === 32)
  ) {
    const srcIdx = archGprIndex(arch, insn.srcReg);
    const srcBefore = srcIdx >= 0 ? before.regs[srcIdx]! : null;
    const widthPreserving =
      insn.opWidth === 64 ||
      (srcBefore !== null && isInt(srcBefore) && srcBefore.hi <= 0xffffffff);
    if (srcIdx >= 0 && srcIdx !== dstIdx && widthPreserving) {
      const prevLeq = before.regLeq;
      const prevDiffs = before.regDiffs;
      const prevSum = before.regSumLen;
      const prevMod = before.lenModMasks?.get(srcIdx);
      clearRegRelationsFor(after, dstIdx);
      if (isInt(dstAfter)) {
        addRegDiff(after, dstIdx, srcIdx, 0);
        addRegBound(after, dstIdx, srcIdx, 0);
        addRegBound(after, srcIdx, dstIdx, 0);
        if (prevLeq !== undefined) {
          for (let i = 0; i < prevLeq.length; i++) {
            const e = prevLeq[i]!;
            if (e.lo === srcIdx && e.hi !== dstIdx) addRegBound(after, dstIdx, e.hi, e.offset, e.modDiff);
            if (e.hi === srcIdx && e.lo !== dstIdx) addRegBound(after, e.lo, dstIdx, e.offset, e.modDiff);
          }
        }
        if (prevDiffs !== undefined) {
          for (let i = 0; i < prevDiffs.length; i++) {
            const e = prevDiffs[i]!;
            if (e.a === srcIdx && e.b !== dstIdx) addRegDiff(after, dstIdx, e.b, e.delta);
            else if (e.b === srcIdx && e.a !== dstIdx) addRegDiff(after, e.a, dstIdx, e.delta);
          }
        }
        if (prevSum !== undefined) {
          for (let i = 0; i < prevSum.length; i++) {
            const e = prevSum[i]!;
            if (e.a === srcIdx && e.b !== dstIdx) addRegSumLen(after, dstIdx, e.b, e.slack, e.exact, e.modDiff);
            else if (e.b === srcIdx && e.a !== dstIdx) addRegSumLen(after, e.a, dstIdx, e.slack, e.exact, e.modDiff);
          }
        }
        if (prevMod !== undefined) {
          if (after.lenModMasks === undefined) after.lenModMasks = new Map<number, number>();
          after.lenModMasks.set(dstIdx, prevMod);
        }
        // Any pointer carrying a single-register walk over `srcIdx` satisfies the same walk over `dstIdx`.
        for (let p = 0; p < after.regs.length; p++) {
          if (p === dstIdx || p === srcIdx) continue;
          const pv = after.regs[p] as RegVal;
          if (!isPtr(pv) || pv.walks.length === 0) continue;
          let walks = pv.walks;
          for (let wi = 0; wi < pv.walks.length; wi++) {
            const w = pv.walks[wi]!;
            if (w.reg2 < 0 && w.reg === srcIdx) {
              walks = addWalk(walks, dstIdx, w.sum, w.coeff, w.lenScale);
            }
          }
          if (walks !== pv.walks) {
            after.regs[p] = ptrWalking(
              pv.offLo,
              pv.offHi,
              pv.maxOffMinusLen,
              walks,
              pv.base,
              pv.nullable,
              pv.bases,
              pv.align,
              ptrOffAlign(pv),
              ptrAbsAlign(pv),
            );
          }
        }
      }
      return;
    }
  }

  // 3. Self-zeroing (`xor r, r` / `mov r, 0`) on integer register.
  if (isInt(dstAfter) && dstAfter.lo === 0 && dstAfter.hi === 0) {
    clearRegRelationsFor(after, dstIdx);
    for (let j = 0; j < after.regs.length; j++) {
      if (j === dstIdx) continue;
      const other = after.regs[j]!;
      if (isInt(other) && other.lo >= 1) {
        addRegBound(after, dstIdx, j, other.lo < 64 ? other.lo : 64);
      }
      if (isLength(other)) {
        addRegSumLen(after, dstIdx, j, 0, true);
      }
    }
    return;
  }

  // 4. Constant-step update (`add`/`sub`/`inc`/`dec` or `lea dst, [base + disp]`) without wrap.
  let stepBase = -1;
  let stepDelta: number | null = null;
  if (insn.opWidth === 64 && isInt(dstAfter)) {
    if (insn.opName === "inc") {
      stepBase = dstIdx;
      stepDelta = 1;
    } else if (insn.opName === "dec") {
      stepBase = dstIdx;
      stepDelta = -1;
    } else if (insn.opName === "add" && insn.srcReg === null && insn.immediate !== null && Math.abs(insn.immediate) <= 4096) {
      stepBase = dstIdx;
      stepDelta = insn.immediate;
    } else if (insn.opName === "sub" && insn.srcReg === null && insn.immediate !== null && Math.abs(insn.immediate) <= 4096) {
      stepBase = dstIdx;
      stepDelta = -insn.immediate;
    } else if (insn.opName === "lea" && insn.memAccess.length === 1) {
      const m = insn.memAccess[0]!;
      if (m.index === null && m.base !== null && !m.ripRelative && Math.abs(m.disp) <= 4096) {
        stepBase = archGprIndex(arch, m.base);
        stepDelta = m.disp;
      }
    }
  }
  if (stepBase >= 0 && stepDelta !== null && stepDelta !== 0) {
    const baseBefore = before.regs[stepBase]!;
    const noWrap =
      isInt(baseBefore) &&
      baseBefore.lo + stepDelta >= 0 &&
      baseBefore.hi + stepDelta <= MAX_TRACKED;
    if (noWrap) {
      if (stepBase === dstIdx) {
        // In-place shift of `dstIdx` by `stepDelta`.
        if (after.regLeq !== undefined) {
          const nextLeq: RegBound[] = [];
          for (let i = 0; i < after.regLeq.length; i++) {
            const e = after.regLeq[i]!;
            const md = e.modDiff ?? 1;
            const keepMd = md > 1 && Math.abs(stepDelta) % md === 0 ? md : 1;
            if (e.lo === dstIdx) {
              const newOff = e.offset - stepDelta;
              if (newOff >= 0) {
                nextLeq.push(keepMd > 1 ? { lo: e.lo, hi: e.hi, offset: newOff, modDiff: keepMd } : { lo: e.lo, hi: e.hi, offset: newOff });
              }
            } else if (e.hi === dstIdx) {
              const newOff = e.offset + stepDelta;
              if (newOff >= 0 && newOff <= MAX_TRACKED) {
                nextLeq.push(keepMd > 1 ? { lo: e.lo, hi: e.hi, offset: newOff, modDiff: keepMd } : { lo: e.lo, hi: e.hi, offset: newOff });
              }
            } else {
              nextLeq.push(e);
            }
          }
          after.regLeq = nextLeq.length > 0 ? nextLeq : undefined;
        }
        if (after.regDiffs !== undefined) {
          const nextDiffs: RegDiff[] = [];
          for (let i = 0; i < after.regDiffs.length; i++) {
            const e = after.regDiffs[i]!;
            if (e.a === dstIdx) {
              const nd = e.delta + stepDelta;
              if (Math.abs(nd) <= 65536) nextDiffs.push({ a: e.a, b: e.b, delta: nd });
            } else if (e.b === dstIdx) {
              const nd = e.delta - stepDelta;
              if (Math.abs(nd) <= 65536) nextDiffs.push({ a: e.a, b: e.b, delta: nd });
            } else {
              nextDiffs.push(e);
            }
          }
          after.regDiffs = nextDiffs.length > 0 ? nextDiffs : undefined;
        }
        if (after.regSumLen !== undefined) {
          const nextSum: RegSumLen[] = [];
          for (let i = 0; i < after.regSumLen.length; i++) {
            const e = after.regSumLen[i]!;
            if (e.a === dstIdx && e.b === dstIdx) {
              const ns = e.slack + stepDelta * 2;
              if (Math.abs(ns) <= 64) {
                nextSum.push({ a: e.a, b: e.b, slack: ns, exact: e.exact });
              }
            } else if (e.a === dstIdx || e.b === dstIdx) {
              const ns = e.slack + stepDelta;
              if (Math.abs(ns) <= 64) {
                nextSum.push(
                  e.modDiff !== undefined && e.modDiff > 1
                    ? { a: e.a, b: e.b, slack: ns, exact: e.exact, modDiff: e.modDiff }
                    : { a: e.a, b: e.b, slack: ns, exact: e.exact },
                );
              }
            } else {
              nextSum.push(e);
            }
          }
          after.regSumLen = nextSum.length > 0 ? nextSum : undefined;
        }
        if (after.negLenGap !== undefined) {
          const g = after.negLenGap;
          if (g.reg === dstIdx) {
            after.negLenGap = undefined;
          } else if (g.counter === dstIdx && g.remReg === dstIdx) {
            after.negLenGap = undefined;
          } else if (g.counter === dstIdx || g.remReg === dstIdx) {
            const ns = g.slack - stepDelta;
            if (Math.abs(ns) <= 64) {
              after.negLenGap = {
                reg: g.reg,
                counter: g.counter,
                remReg: g.remReg,
                maxRem: g.maxRem,
                slack: ns,
                // A counter step keeps `v(reg)` unchanged (the slack moves with the counter), so a
                // marker that described it before the step still describes it after.
                strictlyNeg: g.strictlyNeg,
              };
            } else {
              after.negLenGap = undefined;
            }
          }
        }
        if (after.lenModMasks !== undefined) {
          after.lenModMasks.delete(dstIdx);
          if (after.lenModMasks.size === 0) after.lenModMasks = undefined;
        }
        return;
      }
      // Out-of-place `lea dst, [stepBase + stepDelta]`
      const prevLeq = before.regLeq;
      clearRegRelationsFor(after, dstIdx);
      addRegDiff(after, dstIdx, stepBase, stepDelta);
      if (stepDelta > 0) {
        addRegBound(after, stepBase, dstIdx, stepDelta);
      } else {
        addRegBound(after, dstIdx, stepBase, -stepDelta);
      }
      if (prevLeq !== undefined) {
        for (let i = 0; i < prevLeq.length; i++) {
          const e = prevLeq[i]!;
          if (e.lo === stepBase && e.hi !== dstIdx) {
            const newOff = e.offset - stepDelta;
            if (newOff >= 0) addRegBound(after, dstIdx, e.hi, newOff);
          }
        }
      }
      return;
    }
  }

  // 5. Power-of-two bitmasking of `L`: `(L & -k) + (L & (k - 1)) == L`, and `aligned_j + (L & (k - 1)) <= L`.
  if (insn.opName === "and" && insn.srcReg === null && insn.immediate !== null && isInt(dstAfter)) {
    const mask = insn.immediate;
    const wasLen = isLength(dstBefore);
    const prevGap = before.negLenGap;
    clearRegRelationsFor(after, dstIdx);
    if (wasLen) {
      if (mask > 0 && mask <= 63 && (mask & (mask + 1)) === 0) {
        const k = mask + 1;
        if (after.lenModMasks === undefined) after.lenModMasks = new Map<number, number>();
        after.lenModMasks.set(dstIdx, mask);
        for (let j = 0; j < after.regs.length; j++) {
          if (j === dstIdx) continue;
          const other = after.regs[j]!;
          if (isInt(other) && other.align >= k && other.maxMinusLen !== null && other.maxMinusLen <= 0) {
            addRegSumLen(after, j, dstIdx, 0, false, k);
            // Bind `remReg` into active `negLenGap` for `counter = j`:
            // `v(r8) === v(j) - L === v(j) + v(dstIdx) - r0 - L` with `r0 = v(dstIdx) <= mask`.
            if (prevGap !== undefined && prevGap.counter === j && prevGap.remReg < 0 && prevGap.reg !== dstIdx) {
              after.negLenGap = {
                reg: prevGap.reg,
                counter: prevGap.counter,
                remReg: dstIdx,
                maxRem: mask,
                slack: prevGap.slack,
                strictlyNeg: prevGap.strictlyNeg,
              };
            }
          }
        }
      } else if (mask < 0 && -mask <= 64 && ((-mask) & (-mask - 1)) === 0) {
        const remMask = -mask - 1;
        if (after.lenModMasks !== undefined) {
          after.lenModMasks.forEach((m, j) => {
            if (j !== dstIdx && m === remMask) {
              addRegSumLen(after, dstIdx, j, 0, true);
            }
          });
        }
      }
    }
    return;
  }

  // 6. Negative length gap `sub dst, lenReg` where `dst == counter` before subtraction and `counter <= L`.
  // A two-operand subtraction (`sub dst, src`) computes `dst = dst - src` on x86-64, which is how the
  // `dst == counter; src == L` gap arises. AArch64's three-operand `sub x4, x1, x2` computes
  // `x4 = x1 - x2`, so there `sub x4, x1, x2` says nothing about `L - x2`; require the two-operand
  // form (`srcReg2 === null`) before tracking a gap.
  if (
    insn.opName === "sub" &&
    insn.opWidth === 64 &&
    insn.srcReg !== null &&
    insn.srcReg2 === null &&
    insn.memAccess.length === 0
  ) {
    const srcIdx = archGprIndex(arch, insn.srcReg);
    if (srcIdx >= 0 && isLength(before.regs[srcIdx]!) && isInt(dstBefore) && dstBefore.maxMinusLen !== null && dstBefore.maxMinusLen <= 0) {
      let counterIdx = -1;
      if (before.regDiffs !== undefined) {
        for (let i = 0; i < before.regDiffs.length; i++) {
          const e = before.regDiffs[i]!;
          if (e.delta === 0) {
            if (e.a === dstIdx && e.b !== dstIdx && e.b !== srcIdx) {
              counterIdx = e.b;
              break;
            }
            if (e.b === dstIdx && e.a !== dstIdx && e.a !== srcIdx) {
              counterIdx = e.a;
              break;
            }
          }
        }
      }
      clearRegRelationsFor(after, dstIdx);
      if (counterIdx >= 0) {
        const strictlyNeg = dstBefore.maxMinusLen !== null && dstBefore.maxMinusLen <= -1;
        after.negLenGap = { reg: dstIdx, counter: counterIdx, remReg: -1, maxRem: 0, slack: 0, strictlyNeg };
        // A form that sets flags makes them identical to `cmp counterIdx, srcIdx`, because
        // v_before(dstIdx) === v(counterIdx) and neither counterIdx nor srcIdx was written. A form
        // that sets none (AArch64 plain `sub`) leaves NZCV alone: inventing the comparison here would
        // overwrite the flags the hardware still holds.
        if (insn.flagEffect !== "none") {
          after.flags = {
            kind: "cmp",
            width: 64,
            lhs: { kind: "reg", reg: counterIdx, sub: "full64" },
            rhs: { kind: "reg", reg: srcIdx, sub: "full64" },
          };
        }
      }
      return;
    }
  }

  // 7. Exact sub-slice remainder `rem = L - k` (`sub dst, src` on x64 or `sub dst, len, src` on ARM64)
  //    when non-underflow was proved (`isInt(dstAfter)`): record `v(dst) + v(k) == L`.
  if (
    (insn.opName === "sub" || insn.opName === "subs") &&
    insn.opWidth === 64 &&
    !insn.operandModifier &&
    insn.memAccess.length === 0 &&
    isInt(dstAfter)
  ) {
    let lhsIdx = -1;
    let rhsIdx = -1;
    if (arch.id === "linux-aarch64") {
      if (insn.srcReg !== null && insn.srcReg2 !== null) {
        lhsIdx = archGprIndex(arch, insn.srcReg);
        rhsIdx = archGprIndex(arch, insn.srcReg2);
      }
    } else if (insn.srcReg !== null && insn.srcReg2 === null) {
      lhsIdx = dstIdx;
      rhsIdx = archGprIndex(arch, insn.srcReg);
    }
    if (
      lhsIdx >= 0 &&
      rhsIdx >= 0 &&
      rhsIdx !== dstIdx &&
      isLength(before.regs[lhsIdx]!) &&
      isInt(before.regs[rhsIdx]!)
    ) {
      clearRegRelationsFor(after, dstIdx);
      addRegSumLen(after, dstIdx, rhsIdx, 0, true);
      // Upgrade any pointer carrying `off - v(rhsIdx) == sum` with `v(dstIdx) + v(rhsIdx) == L`
      // to also carry `off + v(dstIdx) == L + sum`.
      for (let p = 0; p < after.regs.length; p++) {
        if (p === dstIdx) continue;
        const pv = after.regs[p] as RegVal;
        if (!isPtr(pv) || pv.nullable || ptrIsAmbiguous(pv) || pv.walks.length === 0) continue;
        const baseReg = regionLength(after, pv.base, arch);
        if (baseReg === null || !baseReg.related || baseReg.scale !== 1) continue;
        let walks = pv.walks;
        for (let wi = 0; wi < pv.walks.length; wi++) {
          const w = pv.walks[wi]!;
          if (w.reg2 < 0 && w.reg === rhsIdx && w.coeff === -1 && w.lenScale === 0) {
            walks = addWalk(walks, dstIdx, w.sum, 1, 1);
          }
        }
        if (walks !== pv.walks) {
          after.regs[p] = ptrWalking(
            pv.offLo,
            pv.offHi,
            pv.maxOffMinusLen,
            walks,
            pv.base,
            pv.nullable,
            pv.bases,
            pv.align,
            ptrOffAlign(pv),
            ptrAbsAlign(pv),
          );
        }
      }
      return;
    }
  }

  // Default: fail closed and clear all relations mentioning written registers.
  clearAllWritten();
}

function rewriteCmpFlagsAfterMov(
  stateBefore: FlowState,
  flags: FlagFact,
  dstIdx: number,
  srcIdx: number,
): FlagFact | null {
  if (flags.kind !== "cmp" || flags.width !== 64) return null;
  const delta = findRegDiff(stateBefore, dstIdx, srcIdx);
  if (delta === null) return null;
  const rewriteOp = (op: CmpOperand): CmpOperand | null => {
    if (op.kind === "reg" && op.reg === dstIdx) {
      if (op.sub !== "full64") return null;
      return { kind: "reg", reg: dstIdx, sub: op.sub, offset: (op.offset ?? 0) + delta };
    }
    return op;
  };
  const newLhs = rewriteOp(flags.lhs);
  const newRhs = rewriteOp(flags.rhs);
  if (newLhs === null || newRhs === null) return null;
  return {
    kind: "cmp",
    width: flags.width,
    lhs: newLhs,
    rhs: newRhs,
  };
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
  const off = operand.offset ?? 0;
  const lo = value.lo + off;
  const hi = value.hi + off;
  if (lo < 0 || hi > widthMax(width)) {
    return null;
  }
  return { lo, hi };
}

export { negateCondition };

/**
 * Intersects `reg`'s proven integer interval with `[lo, hi]` (respecting alignment).
 * Returns `false` when the intersection is empty (meaning this branch edge is unreachable),
 * and `true` otherwise.
 */
function tightenRegister(state: FlowState, reg: number, lo: number, hi: number): boolean {
  const value = getRegIdx(state, reg);
  if (!isInt(value)) {
    return true;
  }
  let nextLo = Math.max(value.lo, lo);
  let nextHi = Math.min(value.hi, hi);
  if (nextLo > nextHi) {
    return false;
  }
  if (value.align > 1) {
    // The value is a multiple of its proven divisor, so bounds between two multiples
    // narrow to the multiples that bracket them.
    nextLo = Math.ceil(nextLo / value.align) * value.align;
    nextHi = Math.floor(nextHi / value.align) * value.align;
    if (nextLo > nextHi) {
      return false;
    }
  }
  if (isLength(value)) {
    state.lenLo = Math.max(state.lenLo, nextLo);
    state.lenHi = Math.min(state.lenHi, nextHi);
    return state.lenLo <= state.lenHi;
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
  return state.lenLo <= state.lenHi;
}

function tightenPtrOffset(
  state: FlowState,
  reg: number,
  lo: number,
  hi: number,
  upperRel: number | null,
): boolean {
  const value = getRegIdx(state, reg);
  if (!isPtr(value)) {
    return true;
  }
  let nextLo = Math.max(value.offLo, lo);
  let nextHi = Math.min(value.offHi, hi);
  if (nextLo > nextHi) {
    return false;
  }
  const offAlign = ptrOffAlign(value);
  if (offAlign > 1) {
    nextLo = Math.ceil(nextLo / offAlign) * offAlign;
    nextHi = Math.floor(nextHi / offAlign) * offAlign;
    if (nextLo > nextHi) {
      return false;
    }
  }
  const nextRel = upperRel !== null ? tightenUpperRel(value.maxOffMinusLen, upperRel) : value.maxOffMinusLen;
  setRegIdx(
    state,
    reg,
    ptrWalking(
      nextLo,
      nextHi,
      nextRel,
      value.walks,
      value.base,
      value.nullable,
      value.bases,
      value.align,
      offAlign,
      ptrAbsAlign(value),
    ),
  );
  if (nextRel !== null && Number.isSafeInteger(nextLo - nextRel) && nextLo - nextRel > state.lenLo) {
    state.lenLo = nextLo - nextRel;
  }
  return state.lenLo <= state.lenHi;
}

function isZeroCmpOperand(state: FlowState, op: CmpOperand): boolean {
  if (op.kind === "imm") {
    return op.val === 0 && op.signedVal === 0;
  }
  if (op.sub !== "full64" || (op.offset ?? 0) !== 0) {
    return false;
  }
  const val = getRegIdx(state, op.reg);
  return isInt(val) && val.lo === 0 && val.hi === 0;
}

function signedOperandBounds(
  state: FlowState,
  operand: CmpOperand,
  width: SIntWidth,
): { lo: number; hi: number; isSigned: boolean } | null {
  const sMin = sintMin(width);
  const sMax = sintMax(width);
  if (operand.kind === "imm") {
    const v = operand.signedVal !== undefined ? operand.signedVal : operand.val;
    if (v < sMin || v > sMax) return null;
    return { lo: v, hi: v, isSigned: v < 0 };
  }
  if (operand.sub === "high8" || operand.sub === "low8" || operand.sub === "low16") {
    return null;
  }
  if ((operand.offset ?? 0) !== 0) {
    return null;
  }
  if (width === 64 && operand.sub !== "full64") {
    return null;
  }
  const value = getRegIdx(state, operand.reg);
  if (isSInt(value)) {
    if (value.width !== width) return null;
    return { lo: value.lo, hi: value.hi, isSigned: true };
  }
  if (isInt(value) && value.hi <= sMax) {
    return { lo: value.lo, hi: value.hi, isSigned: false };
  }
  return null;
}

function tightenSignedRegister(
  state: FlowState,
  reg: number,
  width: SIntWidth,
  lo: number,
  hi: number,
): boolean {
  const value = getRegIdx(state, reg);
  if (isSInt(value)) {
    if (value.width !== width) return true;
    const nextLo = Math.max(value.lo, lo);
    const nextHi = Math.min(value.hi, hi);
    if (nextLo > nextHi) return false;
    setRegIdx(state, reg, sintVal(width, nextLo, nextHi, value.align));
    return true;
  }
  if (isInt(value)) {
    return tightenRegister(state, reg, Math.max(0, lo), hi);
  }
  return true;
}

/** Narrows a state on one branch outcome. Null means the edge cannot be taken. */
export function refineOnBranch(state: FlowState, cc: string, pruneDead: boolean = false): FlowState | null {
  const flags = state.flags;
  if (flags === null) {
    return state;
  }

  // Handle unsigned compare of a tracked negative gap `v(reg) === (v(counter) + v(remReg) + slack - r0 - L) mod 2^64`
  // against a small negative sign-extended 64-bit immediate (`cmp r8, -4; ja ret` -> fallthrough `be`):
  // Because `v(counter) + v(remReg) <= L` and `r0 <= maxRem`, `v(reg) <= 2^64 - K` unsigned implies
  // `v(counter) + v(remReg) <= L - K + maxRem - slack`.
  if (
    flags.kind === "cmp" &&
    flags.width === 64 &&
    flags.lhs.kind === "reg" &&
    (flags.lhs.offset ?? 0) === 0 &&
    flags.rhs.kind === "imm" &&
    flags.rhs.signedVal < 0 &&
    flags.rhs.signedVal >= -64 &&
    state.negLenGap !== undefined &&
    state.negLenGap.reg === flags.lhs.reg &&
    normalizeCond(cc) === "be"
  ) {
    const g = state.negLenGap;
    const K = -flags.rhs.signedVal;
    const counterVal = getRegIdx(state, g.counter);
    const remVal = g.remReg >= 0 ? getRegIdx(state, g.remReg) : null;
    const remZero = g.remReg < 0 || (remVal !== null && isInt(remVal) && remVal.lo === 0 && remVal.hi === 0);
    // Soundness: `v(reg) <=u 2^64 - K` implies `X <= -K` ONLY when `v(reg)` is proven strictly negative (non-zero mod 2^64).
    if (
      g.strictlyNeg &&
      isInt(counterVal) &&
      counterVal.maxMinusLen !== null &&
      counterVal.maxMinusLen <= 0 &&
      remZero
    ) {
      const gap = K - g.maxRem + g.slack;
      if (gap >= 1) {
        const next = copyState(state);
        for (let li = 0; li < next.regs.length; li++) {
          if (li === g.counter || !isLength(next.regs[li]!)) continue;
          const existing = findRegBoundEntry(next, g.counter, li);
          const md = existing?.modDiff ?? 1;
          const roundedGap = md > 1 ? Math.ceil(gap / md) * md : gap;
          addRegBound(next, g.counter, li, roundedGap, md);
          const cur = getRegIdx(next, g.counter);
          if (isInt(cur)) {
            const hiCap = Math.min(cur.hi, next.lenHi - roundedGap);
            if (cur.lo <= hiCap) {
              setRegIdx(
                next,
                g.counter,
                intVal(cur.lo, hiCap, cur.minMinusLen, tightenUpperRel(cur.maxMinusLen, -roundedGap), cur.align, cur.nonZeroWidth),
              );
            }
          }
        }
        return normalizeStateInPlace(next);
      }
    }
  }
  const normCc = normalizeCond(cc);
  const next = copyState(state);

  if (flags.kind === "testMask") {
    if (normCc !== "e") {
      return next;
    }
    const held = getRegIdx(next, flags.reg);
    const alignN = isValidTestAlignMask(flags.mask, flags.width) ? flags.mask + 1 : 1;
    if (isPtr(held)) {
      if (alignN > 1) {
        setRegIdx(
          next,
          flags.reg,
          ptrWalking(
            held.offLo,
            held.offHi,
            held.maxOffMinusLen,
            held.walks,
            held.base,
            held.nullable,
            held.bases,
            held.align,
            ptrOffAlign(held),
            Math.max(ptrAbsAlign(held), alignN),
          ),
        );
      }
    } else if (isInt(held)) {
      let nextHi = held.hi;
      if (held.hi <= 0xffffffff && flags.mask > 0) {
        const widthMask =
          flags.width === 8 ? 0xff : flags.width === 16 ? 0xffff : 0xffffffff;
        const effMask = (flags.mask & widthMask) >>> 0;
        const hiMask = bitCeilMask(held.hi);
        const clearedHi = (hiMask & ~effMask) >>> 0;
        if (clearedHi < nextHi) {
          nextHi = clearedHi;
        }
      }
      if (held.lo > nextHi) {
        return null;
      }
      setRegIdx(
        next,
        flags.reg,
        intVal(
          held.lo,
          nextHi,
          held.minMinusLen,
          held.maxMinusLen,
          Math.max(held.align, alignN),
          held.nonZeroWidth,
        ),
      );
    }
    return next.lenLo > next.lenHi ? null : next;
  }

  if (flags.kind === "testSelf" || flags.kind === "zeroFlag") {
    const held = getRegIdx(next, flags.reg);
    // Signed refinement on `test reg, reg` (`OF=0`, so `ge`/`ns` <=> `>= 0`, `l`/`s` <=> `< 0`, `le` <=> `<= 0`, `g` <=> `> 0`).
    if (flags.kind === "testSelf" && isSInt(held) && (flags.width === 32 || flags.width === 64) && held.width === flags.width) {
      const w: SIntWidth = flags.width;
      const sMin = sintMin(w);
      const sMax = sintMax(w);
      if (normCc === "s" || normCc === "l") {
        if (!tightenSignedRegister(next, flags.reg, w, sMin, -1) && pruneDead) return null;
        return next;
      }
      if (normCc === "ns" || normCc === "ge") {
        if (!tightenSignedRegister(next, flags.reg, w, 0, sMax) && pruneDead) return null;
        return next;
      }
      if (normCc === "le") {
        if (!tightenSignedRegister(next, flags.reg, w, sMin, 0) && pruneDead) return null;
        return next;
      }
      if (normCc === "g") {
        if (!tightenSignedRegister(next, flags.reg, w, 1, sMax) && pruneDead) return null;
        return next;
      }
      if (normCc === "e") {
        if (!tightenSignedRegister(next, flags.reg, w, 0, 0) && pruneDead) return null;
        return next;
      }
      if (normCc === "ne") {
        if (held.lo === 0 && !tightenSignedRegister(next, flags.reg, w, 1, sMax) && pruneDead) return null;
        if (held.hi === 0 && !tightenSignedRegister(next, flags.reg, w, sMin, -1) && pruneDead) return null;
        return next;
      }
      return next;
    }
    if (normCc !== "e" && normCc !== "ne") {
      return next;
    }
    // A pointer that may be null is the null pointer on the `e` path and a proven
    // pointer on the `ne` path only when the test examines all 64 bits.
    if (isPtr(held) && held.nullable) {
      if (flags.width !== 64) {
        return next;
      }
      if (normCc === "e") {
        setRegIdx(next, flags.reg, intVal(0, 0, null, null));
      } else {
        setRegIdx(
          next,
          flags.reg,
          ptrWalking(
            held.offLo,
            held.offHi,
            held.maxOffMinusLen,
            held.walks,
            held.base,
            false,
            held.bases,
            held.align,
            ptrOffAlign(held),
            ptrAbsAlign(held),
          ),
        );
      }
      return next.lenLo > next.lenHi ? null : next;
    }
    const value = getRegIdx(next, flags.reg);
    // A non-zero branch at width `w` proves the low `w` bits are non-zero even when the
    // register is `top` or exceeds `widthMax(w)`.
    if (normCc === "ne") {
      // `high8` tests bits 15..8 (not bits 7..0), so the narrowest low slice proven non-zero is 16.
      const nzWidth: NonZeroWidth = flags.sub === "high8" && flags.width === 8 ? 16 : flags.width;
      if (isInt(value) && value.hi <= widthMax(flags.width) && flags.sub !== "high8") {
        // A non-zero multiple of `align` (non-negative int with value % align === 0) is at least `align`.
        const minNz = value.align > 1 ? value.align : 1;
        const ok = tightenRegister(next, flags.reg, minNz, MAX_TRACKED);
        if (pruneDead && !ok) {
          return null;
        }
        setRegIdx(next, flags.reg, withNonZeroWidth(getRegIdx(next, flags.reg), nzWidth));
      } else if (value.tag === "int" || value.tag === "top") {
        setRegIdx(next, flags.reg, withNonZeroWidth(value, nzWidth));
      }
      return next.lenLo > next.lenHi ? null : normalizeStateInPlace(next);
    }
    // A zero branch proves the whole register is 0 only when the tested width covers its range.
    if (!isInt(value) || value.hi > widthMax(flags.width)) {
      return next;
    }
    const ok = tightenRegister(next, flags.reg, 0, 0);
    if (pruneDead && !ok) {
      return null;
    }
    return next.lenLo > next.lenHi ? null : normalizeStateInPlace(next);
  }

  // A sign flag says the result is non-negative only when comparing against zero at a
  // width that covers the full register's proven range.
  if ((normCc === "ns" || normCc === "s") && flags.kind === "cmp" && flags.width !== 64) {
    const result = flags.lhs;
    if (result.kind === "reg" && flags.rhs.kind === "imm" && flags.rhs.val === 0) {
      const bounds = operandBounds(next, result, flags.width);
      if (bounds !== null && normCc === "ns") {
        if (!tightenRegister(next, result.reg, 0, signMax(flags.width)) && pruneDead) {
          return null;
        }
      }
      return next.lenLo > next.lenHi ? null : next;
    }
  }

  // 64-bit pointer comparisons: nullable null-check (`cmp ptr, 0` / `cmp 0, ptr`) and
  // single-base unsigned ordering (`cmp ptr1, ptr2`) restricted strictly to a single proven
  // common live allocation identity (`cmp64_ptr_same_base_lt_sound`, `cmp64_ptr_same_base_le_eq_sound`,
  // `cmp64_nullable_ptr_zero_sound` in `prove-transfers.ts`).
  if (flags.kind === "cmp" && flags.width === 64) {
    const pCond = unsignedCond(normCc);
    if (pCond !== null) {
      const lhsIsFullReg = flags.lhs.kind === "reg" && flags.lhs.sub === "full64" && (flags.lhs.offset ?? 0) === 0;
      const rhsIsFullReg = flags.rhs.kind === "reg" && flags.rhs.sub === "full64" && (flags.rhs.offset ?? 0) === 0;
      const lhsVal = lhsIsFullReg ? getRegIdx(next, (flags.lhs as { kind: "reg"; reg: number }).reg) : null;
      const rhsVal = rhsIsFullReg ? getRegIdx(next, (flags.rhs as { kind: "reg"; reg: number }).reg) : null;

      if (lhsVal !== null && isPtr(lhsVal) && lhsVal.nullable && isZeroCmpOperand(next, flags.rhs)) {
        const ptrReg = (flags.lhs as { kind: "reg"; reg: number }).reg;
        if (pCond === "e" || pCond === "be") {
          setRegIdx(next, ptrReg, intVal(0, 0, null, null));
          return next.lenLo > next.lenHi ? null : next;
        }
        if (pCond === "ne" || pCond === "a") {
          setRegIdx(
            next,
            ptrReg,
            ptrWalking(
              lhsVal.offLo,
              lhsVal.offHi,
              lhsVal.maxOffMinusLen,
              lhsVal.walks,
              lhsVal.base,
              false,
              lhsVal.bases,
              lhsVal.align,
              ptrOffAlign(lhsVal),
              ptrAbsAlign(lhsVal),
            ),
          );
          return next.lenLo > next.lenHi ? null : next;
        }
        if (pCond === "b") {
          return pruneDead ? null : next;
        }
        return next;
      }

      if (rhsVal !== null && isPtr(rhsVal) && rhsVal.nullable && isZeroCmpOperand(next, flags.lhs)) {
        const ptrReg = (flags.rhs as { kind: "reg"; reg: number }).reg;
        if (pCond === "e" || pCond === "ae") {
          setRegIdx(next, ptrReg, intVal(0, 0, null, null));
          return next.lenLo > next.lenHi ? null : next;
        }
        if (pCond === "ne" || pCond === "b") {
          setRegIdx(
            next,
            ptrReg,
            ptrWalking(
              rhsVal.offLo,
              rhsVal.offHi,
              rhsVal.maxOffMinusLen,
              rhsVal.walks,
              rhsVal.base,
              false,
              rhsVal.bases,
              rhsVal.align,
              ptrOffAlign(rhsVal),
              ptrAbsAlign(rhsVal),
            ),
          );
          return next.lenLo > next.lenHi ? null : next;
        }
        if (pCond === "a") {
          return pruneDead ? null : next;
        }
        return next;
      }

      if (
        lhsVal !== null &&
        rhsVal !== null &&
        isPtr(lhsVal) &&
        isPtr(rhsVal) &&
        sameSingleNonNullPtrBase(next, lhsVal, rhsVal)
      ) {
        const lhsReg = (flags.lhs as { kind: "reg"; reg: number }).reg;
        const rhsReg = (flags.rhs as { kind: "reg"; reg: number }).reg;
        if (lhsReg === rhsReg) {
          if (pCond === "b" || pCond === "a" || pCond === "ne") {
            return pruneDead ? null : next;
          }
          return next;
        }
        const lhsOffAlign = ptrOffAlign(lhsVal);
        const rhsOffAlign = ptrOffAlign(rhsVal);
        const step = lhsOffAlign < rhsOffAlign ? lhsOffAlign : rhsOffAlign;
        if (pCond === "b") {
          if (pruneDead && lhsVal.offLo >= rhsVal.offHi) return null;
          const lhsMaxHi = rhsVal.offHi - step;
          if (lhsMaxHi < 0) return pruneDead ? null : next;
          const lhsRel = rhsVal.maxOffMinusLen !== null ? rhsVal.maxOffMinusLen - step : null;
          if (!tightenPtrOffset(next, lhsReg, lhsVal.offLo, lhsMaxHi, lhsRel) && pruneDead) return null;
          if (!tightenPtrOffset(next, rhsReg, lhsVal.offLo + step, rhsVal.offHi, null) && pruneDead) return null;
          return next.lenLo > next.lenHi ? null : next;
        }
        if (pCond === "be") {
          if (pruneDead && lhsVal.offLo > rhsVal.offHi) return null;
          if (!tightenPtrOffset(next, lhsReg, lhsVal.offLo, rhsVal.offHi, rhsVal.maxOffMinusLen) && pruneDead) return null;
          if (!tightenPtrOffset(next, rhsReg, lhsVal.offLo, rhsVal.offHi, null) && pruneDead) return null;
          return next.lenLo > next.lenHi ? null : next;
        }
        if (pCond === "a") {
          if (pruneDead && lhsVal.offHi <= rhsVal.offLo) return null;
          const rhsMaxHi = lhsVal.offHi - step;
          if (rhsMaxHi < 0) return pruneDead ? null : next;
          const rhsRel = lhsVal.maxOffMinusLen !== null ? lhsVal.maxOffMinusLen - step : null;
          if (!tightenPtrOffset(next, rhsReg, rhsVal.offLo, rhsMaxHi, rhsRel) && pruneDead) return null;
          if (!tightenPtrOffset(next, lhsReg, rhsVal.offLo + step, lhsVal.offHi, null) && pruneDead) return null;
          return next.lenLo > next.lenHi ? null : next;
        }
        if (pCond === "ae") {
          if (pruneDead && lhsVal.offHi < rhsVal.offLo) return null;
          if (!tightenPtrOffset(next, rhsReg, rhsVal.offLo, lhsVal.offHi, lhsVal.maxOffMinusLen) && pruneDead) return null;
          if (!tightenPtrOffset(next, lhsReg, rhsVal.offLo, lhsVal.offHi, null) && pruneDead) return null;
          return next.lenLo > next.lenHi ? null : next;
        }
        if (pCond === "e") {
          if (pruneDead && (lhsVal.offHi < rhsVal.offLo || rhsVal.offHi < lhsVal.offLo)) return null;
          const lo = Math.max(lhsVal.offLo, rhsVal.offLo);
          const hi = Math.min(lhsVal.offHi, rhsVal.offHi);
          const rel =
            lhsVal.maxOffMinusLen !== null && rhsVal.maxOffMinusLen !== null
              ? Math.min(lhsVal.maxOffMinusLen, rhsVal.maxOffMinusLen)
              : (lhsVal.maxOffMinusLen ?? rhsVal.maxOffMinusLen);
          if (!tightenPtrOffset(next, lhsReg, lo, hi, rel) && pruneDead) return null;
          if (!tightenPtrOffset(next, rhsReg, lo, hi, rel) && pruneDead) return null;
          return next.lenLo > next.lenHi ? null : next;
        }
        if (pCond === "ne") {
          if (
            pruneDead &&
            lhsVal.offLo === lhsVal.offHi &&
            rhsVal.offLo === rhsVal.offHi &&
            lhsVal.offLo === rhsVal.offLo
          ) {
            return null;
          }
          if (rhsVal.offLo === rhsVal.offHi) {
            if (
              lhsVal.offHi === rhsVal.offLo &&
              !tightenPtrOffset(next, lhsReg, lhsVal.offLo, rhsVal.offLo - 1, null) &&
              pruneDead
            ) {
              return null;
            }
            if (
              lhsVal.offLo === rhsVal.offHi &&
              !tightenPtrOffset(next, lhsReg, rhsVal.offHi + 1, lhsVal.offHi, null) &&
              pruneDead
            ) {
              return null;
            }
          }
          if (lhsVal.offLo === lhsVal.offHi) {
            if (
              rhsVal.offHi === lhsVal.offLo &&
              !tightenPtrOffset(next, rhsReg, rhsVal.offLo, lhsVal.offLo - 1, null) &&
              pruneDead
            ) {
              return null;
            }
            if (
              rhsVal.offLo === lhsVal.offHi &&
              !tightenPtrOffset(next, rhsReg, lhsVal.offHi + 1, rhsVal.offHi, null) &&
              pruneDead
            ) {
              return null;
            }
          }
          return next.lenLo > next.lenHi ? null : next;
        }
      }
    }
  }

  // Signed comparison refinement when at least one operand is a tracked `SIntVal` at matching width.
  // Drop signed refinement whenever MOV flag rewriting attached a non-zero offset to either operand.
  if (
    flags.kind === "cmp" &&
    (flags.width === 32 || flags.width === 64) &&
    (flags.lhs.kind !== "reg" || (flags.lhs.offset ?? 0) === 0) &&
    (flags.rhs.kind !== "reg" || (flags.rhs.offset ?? 0) === 0) &&
    (normCc === "l" || normCc === "le" || normCc === "g" || normCc === "ge" || normCc === "e" || normCc === "ne")
  ) {
    const w: SIntWidth = flags.width;
    const sLhs = signedOperandBounds(next, flags.lhs, w);
    const sRhs = signedOperandBounds(next, flags.rhs, w);
    if (sLhs !== null && sRhs !== null && (sLhs.isSigned || sRhs.isSigned)) {
      const sMin = sintMin(w);
      const sMax = sintMax(w);
      const lhsReg = flags.lhs.kind === "reg" ? flags.lhs.reg : -1;
      const rhsReg = flags.rhs.kind === "reg" ? flags.rhs.reg : -1;
      if (normCc === "e") {
        if (pruneDead && (sLhs.hi < sRhs.lo || sRhs.hi < sLhs.lo)) return null;
        if (lhsReg >= 0 && !tightenSignedRegister(next, lhsReg, w, sRhs.lo, sRhs.hi) && pruneDead) return null;
        if (rhsReg >= 0 && !tightenSignedRegister(next, rhsReg, w, sLhs.lo, sLhs.hi) && pruneDead) return null;
        return next;
      }
      if (normCc === "ne") {
        if (pruneDead && sLhs.lo === sLhs.hi && sRhs.lo === sRhs.hi && sLhs.lo === sRhs.lo) return null;
        if (lhsReg >= 0 && sRhs.lo === sRhs.hi) {
          if (sLhs.lo === sRhs.lo && !tightenSignedRegister(next, lhsReg, w, sRhs.lo + 1, sMax) && pruneDead) return null;
          if (sLhs.hi === sRhs.lo && !tightenSignedRegister(next, lhsReg, w, sMin, sRhs.lo - 1) && pruneDead) return null;
        }
        if (rhsReg >= 0 && sLhs.lo === sLhs.hi) {
          if (sRhs.lo === sLhs.lo && !tightenSignedRegister(next, rhsReg, w, sLhs.lo + 1, sMax) && pruneDead) return null;
          if (sRhs.hi === sLhs.lo && !tightenSignedRegister(next, rhsReg, w, sMin, sLhs.lo - 1) && pruneDead) return null;
        }
        return next;
      }
      if (normCc === "l") {
        if (pruneDead && sLhs.lo >= sRhs.hi) return null;
        if (lhsReg >= 0 && !tightenSignedRegister(next, lhsReg, w, sMin, sRhs.hi - 1) && pruneDead) return null;
        if (rhsReg >= 0 && !tightenSignedRegister(next, rhsReg, w, sLhs.lo + 1, sMax) && pruneDead) return null;
        return next;
      }
      if (normCc === "le") {
        if (pruneDead && sLhs.lo > sRhs.hi) return null;
        if (lhsReg >= 0 && !tightenSignedRegister(next, lhsReg, w, sMin, sRhs.hi) && pruneDead) return null;
        if (rhsReg >= 0 && !tightenSignedRegister(next, rhsReg, w, sLhs.lo, sMax) && pruneDead) return null;
        return next;
      }
      if (normCc === "g") {
        if (pruneDead && sLhs.hi <= sRhs.lo) return null;
        if (lhsReg >= 0 && !tightenSignedRegister(next, lhsReg, w, sRhs.lo + 1, sMax) && pruneDead) return null;
        if (rhsReg >= 0 && !tightenSignedRegister(next, rhsReg, w, sMin, sLhs.hi - 1) && pruneDead) return null;
        return next;
      }
      if (normCc === "ge") {
        if (pruneDead && sLhs.hi < sRhs.lo) return null;
        if (lhsReg >= 0 && !tightenSignedRegister(next, lhsReg, w, sRhs.lo, sMax) && pruneDead) return null;
        if (rhsReg >= 0 && !tightenSignedRegister(next, rhsReg, w, sMin, sLhs.hi) && pruneDead) return null;
        return next;
      }
    }
  }

  let condition = normCc;
  if (condition !== "e" && condition !== "ne") {
    const signed = signedCondAsUnsigned(condition);
    if (signed !== null) {
      const left = operandBounds(next, flags.lhs, flags.width);
      const right = operandBounds(next, flags.rhs, flags.width);
      const limit = signMax(flags.width);
      if (left === null || right === null || left.hi > limit || right.hi > limit) {
        return next;
      }
      condition = signed;
    } else {
      const unsigned = unsignedCond(condition);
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
    // A 64-bit unsigned `<` or `<=` against a proven non-negative upper bound proves
    // `0 <= reg <= rhs.hi - 1` (or `rhs.hi`) and carries `rhs.maxMinusLen` / `regLeq`
    // for ANY arbitrary 64-bit register value, without relying on caller-provided entry
    // bounds (`cmov64_clamp_above_sound` in `prove-transfers.ts`). Narrower widths
    // (`flags.width < 64`) and signed comparisons never enter here, so a 32-bit
    // `cmp esi, K` cannot narrow an unconstrained 64-bit register.
    if (
      flags.width === 64 &&
      flags.lhs.kind === "reg" &&
      (flags.lhs.offset ?? 0) === 0 &&
      (flags.rhs.kind !== "reg" || (flags.rhs.offset ?? 0) === 0) &&
      lhs === null &&
      getRegIdx(next, flags.lhs.reg).tag === "top" &&
      rhs !== null &&
      (condition === "b" || condition === "be")
    ) {
      const step = condition === "b" ? 1 : 0;
      const upper = rhs.hi - step;
      if (upper < 0) {
        return pruneDead ? null : next;
      }
      let maxRel: number | null = null;
      if (flags.rhs.kind === "reg") {
        const rhsVal = getRegIdx(next, flags.rhs.reg);
        if (isInt(rhsVal)) {
          addRegBound(next, flags.lhs.reg, flags.rhs.reg, step);
          if (rhsVal.maxMinusLen !== null) {
            maxRel = rhsVal.maxMinusLen - step;
          }
          if (step > 0 && isLength(rhsVal)) {
            next.lenLo = Math.max(next.lenLo, 1);
          }
        }
      }
      setRegIdx(next, flags.lhs.reg, intVal(0, upper, null, maxRel));
      return next.lenLo > next.lenHi ? null : next;
    }
    if (
      flags.width === 64 &&
      flags.rhs.kind === "reg" &&
      (flags.rhs.offset ?? 0) === 0 &&
      (flags.lhs.kind !== "reg" || (flags.lhs.offset ?? 0) === 0) &&
      rhs === null &&
      getRegIdx(next, flags.rhs.reg).tag === "top" &&
      lhs !== null &&
      (condition === "a" || condition === "ae")
    ) {
      const step = condition === "a" ? 1 : 0;
      const upper = lhs.hi - step;
      if (upper < 0) {
        return pruneDead ? null : next;
      }
      let maxRel: number | null = null;
      if (flags.lhs.kind === "reg") {
        const lhsVal = getRegIdx(next, flags.lhs.reg);
        if (isInt(lhsVal)) {
          addRegBound(next, flags.rhs.reg, flags.lhs.reg, step);
          if (lhsVal.maxMinusLen !== null) {
            maxRel = lhsVal.maxMinusLen - step;
          }
          if (step > 0 && isLength(lhsVal)) {
            next.lenLo = Math.max(next.lenLo, 1);
          }
        }
      }
      setRegIdx(next, flags.rhs.reg, intVal(0, upper, null, maxRel));
      return next.lenLo > next.lenHi ? null : next;
    }
    return next;
  }

  const lhsReg = flags.lhs.kind === "reg" ? flags.lhs.reg : -1;
  const rhsReg = flags.rhs.kind === "reg" ? flags.rhs.reg : -1;
  const lhsOff = flags.lhs.kind === "reg" ? (flags.lhs.offset ?? 0) : 0;
  const rhsOff = flags.rhs.kind === "reg" ? (flags.rhs.offset ?? 0) : 0;
  const lhsIsLen = lhsReg >= 0 && lhsOff === 0 && isLength(getRegIdx(next, lhsReg));
  const rhsIsLen = rhsReg >= 0 && rhsOff === 0 && isLength(getRegIdx(next, rhsReg));

  // Dedicated offset-shifted comparison handling (`v(lhsReg) + lhsOff <op> v(rhsReg) + rhsOff`)
  // emitted when a flag-preserving `mov` rewrites a lookahead compare (`lea rdx,[r8+8]; add r8,16; cmp r8,rsi; mov r8,rdx; jbe`).
  if (lhsOff !== 0 || rhsOff !== 0) {
    if (condition === "be" && lhsReg >= 0 && rhsReg >= 0 && rhsOff === 0 && lhsOff > 0) {
      // v(lhsReg) + lhsOff <= v(rhsReg)
      if (pruneDead && lhs.lo > rhs.hi) return null;
      const capHi = rhs.hi - lhsOff;
      if (capHi < 0) return pruneDead ? null : next;
      if (!tightenRegister(next, lhsReg, 0, capHi) && pruneDead) return null;
      const rhsVal = getRegIdx(next, rhsReg);
      const lhsVal = getRegIdx(next, lhsReg);
      if (isInt(lhsVal) && isInt(rhsVal)) {
        addRegBound(next, lhsReg, rhsReg, lhsOff);
        if (rhsVal.maxMinusLen !== null) {
          setRegIdx(
            next,
            lhsReg,
            intVal(
              lhsVal.lo,
              lhsVal.hi,
              lhsVal.minMinusLen,
              tightenUpperRel(lhsVal.maxMinusLen, rhsVal.maxMinusLen - lhsOff),
              lhsVal.align,
              lhsVal.nonZeroWidth,
            ),
          );
        }
      }
      return next.lenLo > next.lenHi ? null : next;
    }
    if (condition === "a" && lhsReg >= 0 && rhsReg >= 0 && rhsOff === 0 && lhsOff > 0) {
      // v(lhsReg) + lhsOff > v(rhsReg) => v(lhsReg) >= v(rhsReg) - lhsOff + 1
      if (pruneDead && lhs.hi <= rhs.lo) return null;
      return next.lenLo > next.lenHi ? null : next;
    }
    return next;
  }

  if (condition === "e") {
    if (pruneDead && (lhs.hi < rhs.lo || rhs.hi < lhs.lo)) {
      return null;
    }
    if (lhsReg >= 0 && !tightenRegister(next, lhsReg, rhs.lo, rhs.hi) && pruneDead) return null;
    if (rhsReg >= 0 && !tightenRegister(next, rhsReg, lhs.lo, lhs.hi) && pruneDead) return null;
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
    if (lhsReg >= 0 && rhsReg >= 0 && lhsReg !== rhsReg) {
      addRegBound(next, lhsReg, rhsReg, 0);
      addRegBound(next, rhsReg, lhsReg, 0);
      addRegDiff(next, lhsReg, rhsReg, 0);
      // Copy regSumLen across equal registers (`r8 == rsi` copies `rsi + rdx == L` onto `r8 + rdx == L`).
      if (next.regSumLen !== undefined) {
        const snapshot = next.regSumLen.slice();
        for (let i = 0; i < snapshot.length; i++) {
          const e = snapshot[i]!;
          if (e.a === lhsReg && e.b !== rhsReg) addRegSumLen(next, rhsReg, e.b, e.slack, e.exact);
          else if (e.b === lhsReg && e.a !== rhsReg) addRegSumLen(next, e.a, rhsReg, e.slack, e.exact);
          if (e.a === rhsReg && e.b !== lhsReg) addRegSumLen(next, lhsReg, e.b, e.slack, e.exact);
          else if (e.b === rhsReg && e.a !== lhsReg) addRegSumLen(next, e.a, lhsReg, e.slack, e.exact);
        }
      }
      const lv = getRegIdx(next, lhsReg);
      const rv = getRegIdx(next, rhsReg);
      if (isInt(lv) && isInt(rv)) {
        const minRel =
          lv.minMinusLen !== null && rv.minMinusLen !== null
            ? Math.max(lv.minMinusLen, rv.minMinusLen)
            : (lv.minMinusLen ?? rv.minMinusLen);
        const maxRel =
          lv.maxMinusLen !== null && rv.maxMinusLen !== null
            ? Math.min(lv.maxMinusLen, rv.maxMinusLen)
            : (lv.maxMinusLen ?? rv.maxMinusLen);
        const align = lv.align > rv.align ? lv.align : rv.align;
        setRegIdx(next, lhsReg, intVal(lv.lo, lv.hi, minRel, maxRel, align, lv.nonZeroWidth));
        setRegIdx(next, rhsReg, intVal(rv.lo, rv.hi, minRel, maxRel, align, rv.nonZeroWidth));
      }
    }
    return next.lenLo > next.lenHi ? null : next;
  }

  if (condition === "ne") {
    if (pruneDead && lhs.lo === lhs.hi && rhs.lo === rhs.hi && lhs.lo === rhs.lo) {
      return null;
    }
    if (rhs.lo === 0 && rhs.hi === 0 && lhsReg >= 0) {
      if (!tightenRegister(next, lhsReg, Math.max(lhs.lo, 1), lhs.hi) && pruneDead) return null;
      if (lhsIsLen) {
        next.lenLo = Math.max(next.lenLo, 1);
      }
    }
    if (lhs.lo === 0 && lhs.hi === 0 && rhsReg >= 0) {
      if (!tightenRegister(next, rhsReg, Math.max(rhs.lo, 1), rhs.hi) && pruneDead) return null;
      if (rhsIsLen) {
        next.lenLo = Math.max(next.lenLo, 1);
      }
    }
    // `lhs <= rhs` and `lhs != rhs` with common alignment or `modDiff` proves `lhs + step <= rhs`.
    if (lhsReg >= 0 && rhsReg >= 0 && lhsReg !== rhsReg) {
      const lhsVal = getRegIdx(next, lhsReg);
      const rhsVal = getRegIdx(next, rhsReg);
      if (isInt(lhsVal) && isInt(rhsVal)) {
        const align = lhsVal.align < rhsVal.align ? lhsVal.align : rhsVal.align;
        const lhsLeEntry = findRegBoundEntry(next, lhsReg, rhsReg);
        if (lhsLeEntry !== null && lhsLeEntry.offset >= 0) {
          const md = lhsLeEntry.modDiff ?? 1;
          const minStep = md > align ? md : align;
          const step = lhsLeEntry.offset > minStep ? lhsLeEntry.offset : minStep;
          addRegBound(next, lhsReg, rhsReg, step, md);
          const hiCap = Math.min(lhsVal.hi, rhsVal.hi - step);
          if (lhsVal.lo > hiCap) {
            if (pruneDead) return null;
          } else {
            const rel =
              rhsVal.maxMinusLen !== null
                ? tightenUpperRel(lhsVal.maxMinusLen, rhsVal.maxMinusLen - step)
                : lhsVal.maxMinusLen;
            setRegIdx(next, lhsReg, intVal(lhsVal.lo, hiCap, lhsVal.minMinusLen, rel, lhsVal.align, lhsVal.nonZeroWidth));
          }
        }
        const rhsLeEntry = findRegBoundEntry(next, rhsReg, lhsReg);
        if (rhsLeEntry !== null && rhsLeEntry.offset >= 0) {
          const md = rhsLeEntry.modDiff ?? 1;
          const minStep = md > align ? md : align;
          const step = rhsLeEntry.offset > minStep ? rhsLeEntry.offset : minStep;
          addRegBound(next, rhsReg, lhsReg, step, md);
          const hiCap = Math.min(rhsVal.hi, lhsVal.hi - step);
          if (rhsVal.lo > hiCap) {
            if (pruneDead) return null;
          } else {
            const rel =
              lhsVal.maxMinusLen !== null
                ? tightenUpperRel(rhsVal.maxMinusLen, lhsVal.maxMinusLen - step)
                : rhsVal.maxMinusLen;
            setRegIdx(next, rhsReg, intVal(rhsVal.lo, hiCap, rhsVal.minMinusLen, rel, rhsVal.align, rhsVal.nonZeroWidth));
          }
        }
      }
    }
    // `lhs <= L` and `lhs != L` means `lhs < L`, which is the step-1 `jne` loop.
    if (rhsIsLen && lhsReg >= 0) {
      const value = getRegIdx(next, lhsReg);
      if (isInt(value) && value.maxMinusLen === 0) {
        const hi = Math.min(value.hi, next.lenHi - 1);
        if (value.lo > hi) {
          if (pruneDead) return null;
        } else {
          setRegIdx(next, lhsReg, intVal(value.lo, hi, value.minMinusLen, -1, value.align));
        }
      }
    }
    if (lhsIsLen && rhsReg >= 0) {
      const value = getRegIdx(next, rhsReg);
      if (isInt(value) && value.maxMinusLen === 0) {
        const hi = Math.min(value.hi, next.lenHi - 1);
        if (value.lo > hi) {
          if (pruneDead) return null;
        } else {
          setRegIdx(next, rhsReg, intVal(value.lo, hi, value.minMinusLen, -1, value.align));
        }
      }
    }
    if (rhs.hi === rhs.lo && lhsReg >= 0) {
      if (lhs.hi === rhs.lo && !tightenRegister(next, lhsReg, lhs.lo, rhs.lo - 1) && pruneDead) return null;
      if (lhs.lo === rhs.hi && !tightenRegister(next, lhsReg, rhs.hi + 1, lhs.hi) && pruneDead) return null;
    }
    if (lhs.hi === lhs.lo && rhsReg >= 0) {
      if (rhs.hi === lhs.lo && !tightenRegister(next, rhsReg, rhs.lo, lhs.lo - 1) && pruneDead) return null;
      if (rhs.lo === lhs.hi && !tightenRegister(next, rhsReg, lhs.hi + 1, rhs.hi) && pruneDead) return null;
    }
    return next.lenLo > next.lenHi ? null : next;
  }

  if (condition === "b") {
    if (pruneDead && lhs.lo >= rhs.hi) {
      return null;
    }
    // `counter < L` bounds the saved gap by `maxRem + slack - 1` (`v(reg) = counter + remainder +
    // slack - L` and `counter <= L - 1`), so the gap is strictly negative only when no remainder and
    // no slack are in play. A sign taken with either in play can be false, and a later
    // remainder-zero guard would then consume it as though it had been proved.
    if (
      next.negLenGap !== undefined &&
      lhsReg === next.negLenGap.counter &&
      rhsIsLen &&
      next.negLenGap.slack === 0 &&
      next.negLenGap.maxRem === 0
    ) {
      next.negLenGap = { ...next.negLenGap, strictlyNeg: true };
    }
    if (lhsReg >= 0 && !tightenRegister(next, lhsReg, lhs.lo, Math.min(lhs.hi, rhs.hi - 1)) && pruneDead) return null;
    if (rhsReg >= 0 && !tightenRegister(next, rhsReg, Math.max(rhs.lo, lhs.lo + 1), rhs.hi) && pruneDead) return null;
    if (lhsReg >= 0 && rhsReg >= 0) {
      // Two values that are both multiples of `a` differ by at least `a`, so `lhs < rhs`
      // is `lhs <= rhs - a`; the same step carries every length relation the operands
      // hold, which is how a strided loop proves its wide loads fit inside a span.
      const lhsValue = getRegIdx(next, lhsReg);
      const rhsValue = getRegIdx(next, rhsReg);
      if (isInt(lhsValue) && isInt(rhsValue)) {
        const align = lhsValue.align < rhsValue.align ? lhsValue.align : rhsValue.align;
        addRegBound(next, lhsReg, rhsReg, align);
        if (align > 1) {
          if (!tightenRegister(next, lhsReg, lhs.lo, Math.min(lhs.hi, rhs.hi - align)) && pruneDead) return null;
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
      if (next.lenLo <= next.lenHi && next.lenModMasks !== undefined && next.lenModMasks.size > 0) {
        normalizeStateInPlace(next);
      }
    }
    return next.lenLo > next.lenHi ? null : next;
  }

  if (condition === "be") {
    if (pruneDead && lhs.lo > rhs.hi) {
      return null;
    }
    if (lhsReg >= 0 && !tightenRegister(next, lhsReg, lhs.lo, Math.min(lhs.hi, rhs.hi)) && pruneDead) return null;
    if (rhsReg >= 0 && !tightenRegister(next, rhsReg, Math.max(rhs.lo, lhs.lo), rhs.hi) && pruneDead) return null;
    if (lhsReg >= 0 && rhsReg >= 0) {
      const lhsValue = getRegIdx(next, lhsReg);
      const rhsValue = getRegIdx(next, rhsReg);
      if (isInt(lhsValue) && isInt(rhsValue)) {
        addRegBound(next, lhsReg, rhsReg, 0);
        if (rhsValue.maxMinusLen !== null) {
          setRegIdx(
            next,
            lhsReg,
            intVal(
              lhsValue.lo,
              lhsValue.hi,
              lhsValue.minMinusLen,
              tightenUpperRel(lhsValue.maxMinusLen, rhsValue.maxMinusLen),
              lhsValue.align,
              lhsValue.nonZeroWidth,
            ),
          );
        }
        if (lhsValue.minMinusLen !== null) {
          setRegIdx(
            next,
            rhsReg,
            intVal(
              rhsValue.lo,
              rhsValue.hi,
              tightenLowerRel(rhsValue.minMinusLen, lhsValue.minMinusLen),
              rhsValue.maxMinusLen,
              rhsValue.align,
              rhsValue.nonZeroWidth,
            ),
          );
        }
      }
    }
    if (rhsIsLen && lhsReg >= 0) {
      const value = getRegIdx(next, lhsReg);
      if (isInt(value)) {
        setRegIdx(next, lhsReg, intVal(value.lo, value.hi, value.minMinusLen, tightenUpperRel(value.maxMinusLen, 0), value.align));
      }
    }
    if (lhsIsLen) {
      next.lenHi = Math.min(next.lenHi, rhs.hi);
      if (next.lenLo <= next.lenHi && next.lenModMasks !== undefined && next.lenModMasks.size > 0) {
        normalizeStateInPlace(next);
      }
    }
    return next.lenLo > next.lenHi ? null : next;
  }

  if (condition === "ae") {
    if (pruneDead && lhs.hi < rhs.lo) {
      return null;
    }
    if (lhsReg >= 0 && !tightenRegister(next, lhsReg, Math.max(lhs.lo, rhs.lo), lhs.hi) && pruneDead) return null;
    if (rhsReg >= 0 && !tightenRegister(next, rhsReg, rhs.lo, Math.min(rhs.hi, lhs.hi)) && pruneDead) return null;
    if (lhsReg >= 0 && rhsReg >= 0) {
      const lhsValue = getRegIdx(next, lhsReg);
      const rhsValue = getRegIdx(next, rhsReg);
      if (isInt(lhsValue) && isInt(rhsValue)) {
        addRegBound(next, rhsReg, lhsReg, 0);
        if (lhsValue.maxMinusLen !== null) {
          setRegIdx(
            next,
            rhsReg,
            intVal(
              rhsValue.lo,
              rhsValue.hi,
              rhsValue.minMinusLen,
              tightenUpperRel(rhsValue.maxMinusLen, lhsValue.maxMinusLen),
              rhsValue.align,
              rhsValue.nonZeroWidth,
            ),
          );
        }
        if (rhsValue.minMinusLen !== null) {
          setRegIdx(
            next,
            lhsReg,
            intVal(
              lhsValue.lo,
              lhsValue.hi,
              tightenLowerRel(lhsValue.minMinusLen, rhsValue.minMinusLen),
              lhsValue.maxMinusLen,
              lhsValue.align,
              lhsValue.nonZeroWidth,
            ),
          );
        }
      }
    }
    if (lhsIsLen) {
      next.lenLo = Math.max(next.lenLo, rhs.lo);
      if (rhsReg >= 0) {
        const value = getRegIdx(next, rhsReg);
        if (isInt(value)) {
          setRegIdx(next, rhsReg, intVal(value.lo, value.hi, value.minMinusLen, tightenUpperRel(value.maxMinusLen, 0), value.align));
        }
      }
    }
    if (rhsIsLen && lhsReg >= 0) {
      const value = getRegIdx(next, lhsReg);
      if (isInt(value)) {
        setRegIdx(next, lhsReg, intVal(value.lo, value.hi, tightenLowerRel(value.minMinusLen, 0), value.maxMinusLen, value.align));
      }
    }
    return next.lenLo > next.lenHi ? null : next;
  }

  if (condition === "a") {
    if (pruneDead && lhs.hi <= rhs.lo) {
      return null;
    }
    if (lhsReg >= 0 && !tightenRegister(next, lhsReg, Math.max(lhs.lo, rhs.lo + 1), lhs.hi) && pruneDead) return null;
    if (rhsReg >= 0 && !tightenRegister(next, rhsReg, rhs.lo, Math.min(rhs.hi, lhs.hi - 1)) && pruneDead) return null;
    if (lhsReg >= 0 && rhsReg >= 0) {
      const lhsValue = getRegIdx(next, lhsReg);
      const rhsValue = getRegIdx(next, rhsReg);
      if (isInt(lhsValue) && isInt(rhsValue)) {
        const align = lhsValue.align < rhsValue.align ? lhsValue.align : rhsValue.align;
        addRegBound(next, rhsReg, lhsReg, align);
        if (align > 1) {
          if (!tightenRegister(next, rhsReg, rhs.lo, Math.min(rhs.hi, lhs.hi - align)) && pruneDead) return null;
        }
        if (lhsValue.maxMinusLen !== null) {
          const value = getRegIdx(next, rhsReg);
          if (isInt(value)) {
            setRegIdx(
              next,
              rhsReg,
              intVal(
                value.lo,
                value.hi,
                value.minMinusLen,
                tightenUpperRel(value.maxMinusLen, lhsValue.maxMinusLen - align),
                value.align,
              ),
            );
          }
        }
        if (rhsValue.minMinusLen !== null) {
          const value = getRegIdx(next, lhsReg);
          if (isInt(value)) {
            setRegIdx(
              next,
              lhsReg,
              intVal(
                value.lo,
                value.hi,
                tightenLowerRel(value.minMinusLen, rhsValue.minMinusLen + align),
                value.maxMinusLen,
                value.align,
              ),
            );
          }
        }
      }
    }
    if (lhsIsLen) {
      next.lenLo = Math.max(next.lenLo, rhs.lo + 1);
      if (rhsReg >= 0) {
        const value = getRegIdx(next, rhsReg);
        if (isInt(value)) {
          setRegIdx(next, rhsReg, intVal(value.lo, value.hi, value.minMinusLen, tightenUpperRel(value.maxMinusLen, -1), value.align));
        }
      }
    }
    return next.lenLo > next.lenHi ? null : next;
  }

  return next;
}

/**
 * Refines `state` along the `taken` or fall-through edge of a conditional branch instruction.
 *
 * AArch64 `cbz`/`cbnz` test their own `srcReg` directly without consulting NZCV flags, and
 * `tbz`/`tbnz`/`b.al`/`b.nv` must never read stale comparison flags. All other conditional
 * branches (`jcc`, `b.<cond>`) refine against `state.flags`.
 */
export function refineOnInsnBranch(
  state: FlowState,
  insn: DecodedInsn,
  taken: boolean,
  arch: ArchDescriptor = DEFAULT_ARCH,
): FlowState | null {
  if (arch.id === "linux-aarch64") {
    if (insn.opName === "cbz" || insn.opName === "cbnz") {
      const isZero = (insn.opName === "cbz") === taken;
      if (insn.srcReg === null) {
        return state;
      }
      if (insn.srcReg === "xzr" || insn.srcReg === "wzr") {
        return isZero ? copyState(state) : null;
      }
      const idx = archGprIndex(arch, insn.srcReg);
      if (idx < 0) {
        return state;
      }
      // A `w` register tests only the low 32 bits. On the zero branch it never proves
      // anything about a 64-bit value above 2^32-1, while on the non-zero branch it proves
      // `nonZeroWidth = 32` for the low 32-bit slice.
      if (insn.opWidth !== 64 && isZero) {
        const held = getRegIdx(state, idx);
        if (!isInt(held) || held.hi > 0xffffffff) {
          return copyState(state);
        }
      }
      const savedFlags = state.flags;
      const syntheticWidth: 32 | 64 = insn.opWidth === 64 ? 64 : 32;
      const synthetic: FlowState = {
        ...state,
        flags: {
          kind: "testSelf",
          width: syntheticWidth,
          sub: subKindOf(insn.srcSubReg),
          reg: idx,
        },
      };
      const refined = refineOnBranch(synthetic, isZero ? "e" : "ne", true);
      if (refined === null) {
        return null;
      }
      refined.flags = savedFlags;
      return refined;
    }
    if (
      insn.opName === "tbz" ||
      insn.opName === "tbnz" ||
      insn.opName === "b.al" ||
      insn.opName === "b.nv"
    ) {
      return copyState(state);
    }
  }
  if (insn.condition === null) {
    return state;
  }
  const pruneDead = arch.id === "linux-aarch64";
  return taken
    ? refineOnBranch(state, insn.condition, pruneDead)
    : refineOnBranch(state, negateCondition(insn.condition), pruneDead);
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
  stepInsn: StepInsnFn = applyInsn,
  allowedSyscalls: AllowedRangeSyscalls | null = null,
  extraEntryIndices: readonly number[] | null = null,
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
          frame: emptyFrame(defaultEntryStackResidue(arch.callReturnPushBytes)),
          flags: null,
          written: noWritten(arch.gprCount),
        }
      : copyState(entry);
  if (entry === null) {
    for (const name of profile.calleeSaved) {
      const idx = archGprIndex(arch, name);
      if (idx >= 0) {
        initial.regs[idx] = { tag: "saved", origReg: idx };
      }
    }
  }
  for (let i = 0; i < initial.regs.length; i++) {
    if (initial.regs[i] === undefined) {
      initial.regs[i] = topVal();
    }
  }
  if (entry === null) {
    initial.regs[archGprIndex(arch, profile.inputPointerReg)] = ptrVal(0, 0, null);
    initial.regs[archGprIndex(arch, profile.inputLengthReg)] = intVal(0, profile.maxInputBytes, 0, 0);
  }
  const walkHints = cfg.loops.length > 0 ? collectWalkHints(insns, cfg, profile, arch) : null;
  const loopThresholds = cfg.loops.length > 0 ? collectLoopThresholds(insns, cfg, arch) : null;
  establishWalks(initial, profile, arch, walkHints);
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
  if (extraEntryIndices !== null) {
    for (let ei = 0; ei < extraEntryIndices.length; ei++) {
      const eIdx = extraEntryIndices[ei] as number;
      if (eIdx > 0 && eIdx < cfg.n) {
        states[eIdx] = normalizeState(copyState(initial));
        pushWork(eIdx);
      }
    }
  }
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
      const thresholds = loopThresholds === null ? null : (loopThresholds.get(to) ?? null);
      const widened = widenState(existing, incoming, caps, profile.widenCap, thresholds, initial.lenHi, arch);
      if (widened === null) {
        return bad(
          "stack-imbalance",
          insns[to] as DecodedInsn,
          "stack discipline",
          "the back edge reaches the header with a different frame, or contradicts a proven loop bound",
        );
      }
      /* The entry is a header of every loop that starts at it, and its seeded state is the only
       * place the caller's own facts come from: the untrusted pointer and the length it points
       * with. Widening a back edge into it would replace that seed with the loop's own
       * self-description, so a routine whose entry is a loop header would forget the provenance it
       * was handed and could be walked into a write the seed had ruled out. Joining keeps both. */
      const merged = to === 0 ? (joinState(widened, initial, arch) ?? widened) : widened;
      if (!equalState(existing, merged)) {
        states[to] = merged;
        pushWork(to);
      }
      return null;
    }
    const joined = joinState(existing, incoming, arch);
    if (joined === null) {
      return bad(
        "stack-imbalance",
        insns[to] as DecodedInsn,
        "stack discipline",
        "two paths reach this instruction with different frames: the depth of rsp, the live pushes, and the live saved registers have to agree",
      );
    }
    if (!equalState(existing, joined)) {
      states[to] = joined;
      pushWork(to);
    }
    return null;
  };

  while (heapSize > 0) {
    const index = popWork();
    const state = states[index] ?? null;
    if (state === null) {
      continue;
    }
    let synthRoCount = 0;
    for (let ri = 0; ri < state.regions.length; ri++) {
      if (isSyntheticRoRegionId(state.regions[ri]!.id)) synthRoCount += 1;
    }
    steps += 1 + synthRoCount;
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
    const insn = insns[index] as DecodedInsn;
    const applied = stepInsn(state, insn, profile, callTargets, callerContract, walkHints, allowedSyscalls);
    if (applied.ok === false) {
      return { ok: false, violation: applied.violation };
    }
    const out = applied.state;

    if (isReturnInsn(insn)) {
      continue;
    }

    if (insn.opClass === "jcc" && insn.condition !== null) {
      const targetIndex = insn.branchTarget !== null && cfg.succ[index] !== undefined ? findTarget(insns, index, cfg, true) : -1;
      if (!insn.terminates && targetIndex === index + 1) {
        const problem = deliver(index, index + 1, out);
        if (problem !== null) return { ok: false, violation: problem };
        continue;
      }
      const taken = refineOnInsnBranch(out, insn, true, arch);
      const fall = refineOnInsnBranch(out, insn, false, arch);
      if (!insn.terminates) {
        if (fall !== null) {
          const problem = deliver(index, index + 1, fall);
          if (problem !== null) return { ok: false, violation: problem };
        }
      }
      if (targetIndex >= 0 && taken !== null) {
        const problem = deliver(index, targetIndex, taken);
        if (problem !== null) return { ok: false, violation: problem };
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

    if (insn.opClass === "jmp_indirect") {
      const succs = cfg.succ[index] as number[];
      for (let s = 0; s < succs.length; s++) {
        const problem = deliver(index, succs[s] as number, out);
        if (problem !== null) return { ok: false, violation: problem };
      }
      continue;
    }

    if (!insn.terminates && (cfg.succ[index] as number[]).indexOf(index + 1) >= 0) {
      const problem = deliver(index, index + 1, out);
      if (problem !== null) return { ok: false, violation: problem };
    }
  }

  const resolved: FlowState[] = [];
  const initNorm = normalizeState(initial);
  for (let i = 0; i < cfg.n; i++) {
    const state = states[i] ?? null;
    if (state === null) {
      if (cfg.unreachablePadding !== undefined && cfg.unreachablePadding[i] === 1) {
        resolved.push(initNorm);
        continue;
      }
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
      walkHints,
      stepInsn,
      allowedSyscalls,
      extraEntryIndices,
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
  arch: ArchDescriptor,
  emit: (to: number, edgeState: FlowState) => boolean,
): boolean {
  const insn = insns[index] as DecodedInsn;
  if (isReturnInsn(insn)) {
    return true;
  }
  if (insn.opClass === "jcc" && insn.condition !== null) {
    const targetIndex = insn.branchTarget !== null && cfg.succ[index] !== undefined ? findTarget(insns, index, cfg, true) : -1;
    if (!insn.terminates && targetIndex === index + 1) {
      return emit(index + 1, normalizeState(out));
    }
    const taken = refineOnInsnBranch(out, insn, true, arch);
    const fall = refineOnInsnBranch(out, insn, false, arch);
    if (!insn.terminates && fall !== null) {
      if (!emit(index + 1, normalizeState(fall))) return false;
    }
    if (targetIndex >= 0 && taken !== null) {
      if (!emit(targetIndex, normalizeState(taken))) return false;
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
  if (insn.opClass === "jmp_indirect") {
    const succs = cfg.succ[index] as number[];
    for (let s = 0; s < succs.length; s++) {
      if (!emit(succs[s] as number, normalizeState(out))) return false;
    }
    return true;
  }
  if (!insn.terminates && (cfg.succ[index] as number[]).indexOf(index + 1) >= 0) {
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
  walkHints: WalkHintTable | null = null,
  stepInsn: StepInsnFn = applyInsn,
  allowedSyscalls: AllowedRangeSyscalls | null = null,
  extraEntryIndices: readonly number[] | null = null,
): FlowState[] {
  const arch = archById(profile.target) ?? DEFAULT_ARCH;
  let current = widened;
  for (let round = 0; round < 2; round++) {
    // 1. Collect exact joined incoming states at every node under `current`,
    //    preserving entry seeds at both offset 0 and every external entry index.
    const joined: (FlowState | null)[] = new Array<FlowState | null>(cfg.n);
    for (let i = 0; i < cfg.n; i++) joined[i] = null;
    joined[0] = initial;
    if (extraEntryIndices !== null) {
      for (let ei = 0; ei < extraEntryIndices.length; ei++) {
        const eIdx = extraEntryIndices[ei] as number;
        if (eIdx > 0 && eIdx < cfg.n) {
          joined[eIdx] = initial;
        }
      }
    }

    let stepOk = true;
    for (let i = 0; i < cfg.n; i++) {
      if (cfg.unreachablePadding !== undefined && cfg.unreachablePadding[i] === 1) {
        joined[i] = current[i] as FlowState;
        continue;
      }
      const applied = stepInsn(
        current[i] as FlowState,
        insns[i] as DecodedInsn,
        profile,
        callTargets,
        callerContract,
        walkHints,
        allowedSyscalls,
      );
      if (applied.ok === false) {
        stepOk = false;
        break;
      }
      const ok = stepOutEdges(insns, cfg, i, applied.state, tailCallOffsets, arch, (to, edgeState) => {
        const prev = joined[to];
        if (prev === null || prev === undefined) {
          joined[to] = edgeState;
          return true;
        }
        const merged = joinState(prev, edgeState, arch);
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

    // 2. Propagate tightened headers forward in RPO, keeping every external entry seeded with `initial`.
    const cand: (FlowState | null)[] = new Array<FlowState | null>(cfg.n);
    for (let i = 0; i < cfg.n; i++) cand[i] = null;
    cand[0] = isHeader[0] === 1 && joined[0] !== null ? joined[0] : initial;
    if (extraEntryIndices !== null) {
      for (let ei = 0; ei < extraEntryIndices.length; ei++) {
        const eIdx = extraEntryIndices[ei] as number;
        if (eIdx > 0 && eIdx < cfg.n) {
          const jE = joined[eIdx];
          cand[eIdx] = isHeader[eIdx] === 1 && jE !== null && jE !== undefined ? jE : initial;
        }
      }
    }

    for (let k = 0; k < cfg.rpo.length; k++) {
      const idx = cfg.rpo[k] as number;
      if (isHeader[idx] === 1 && joined[idx] !== null) {
        // Per-register meet at headers: narrow only registers whose joined incoming value is
        // strictly contained in the current post-fixpoint, so one unguarded register does not
        // destabilize narrowing of bounded loop counters.
        const curH = current[idx] as FlowState;
        const jH = joined[idx] as FlowState;
        const narrowedH = copyState(curH);
        for (let r = 0; r < narrowedH.regs.length; r++) {
          const jv = jH.regs[r] as RegVal;
          const cv = curH.regs[r] as RegVal;
          if (valLeq(jv, cv)) {
            narrowedH.regs[r] = jv;
          }
        }
        if (jH.lenLo >= curH.lenLo && jH.lenHi <= curH.lenHi) {
          narrowedH.lenLo = jH.lenLo;
          narrowedH.lenHi = jH.lenHi;
        }
        cand[idx] = normalizeState(narrowedH);
      }
      const st = cand[idx] ?? (current[idx] as FlowState);
      cand[idx] = st;
      const applied = stepInsn(st, insns[idx] as DecodedInsn, profile, callTargets, callerContract, walkHints, allowedSyscalls);
      if (applied.ok === false) {
        stepOk = false;
        break;
      }
      const ok = stepOutEdges(insns, cfg, idx, applied.state, tailCallOffsets, arch, (to, edgeState) => {
        if (isHeader[to] === 1) {
          return true;
        }
        const prev = cand[to];
        if (prev === null || prev === undefined) {
          cand[to] = edgeState;
          return true;
        }
        const merged = joinState(prev, edgeState, arch);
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

    // 3. Verify `F(finalized) <= finalized` on every entry and every edge before adopting.
    if (!stateLeq(initial, finalized[0] as FlowState)) {
      break;
    }
    let entriesSound = true;
    if (extraEntryIndices !== null) {
      for (let ei = 0; ei < extraEntryIndices.length; ei++) {
        const eIdx = extraEntryIndices[ei] as number;
        if (eIdx > 0 && eIdx < cfg.n && !stateLeq(initial, finalized[eIdx] as FlowState)) {
          entriesSound = false;
          break;
        }
      }
    }
    if (!entriesSound) {
      break;
    }
    let sound = true;
    for (let i = 0; i < cfg.n; i++) {
      const applied = stepInsn(
        finalized[i] as FlowState,
        insns[i] as DecodedInsn,
        profile,
        callTargets,
        callerContract,
        walkHints,
        allowedSyscalls,
      );
      if (applied.ok === false) {
        sound = false;
        break;
      }
      const ok = stepOutEdges(insns, cfg, i, applied.state, tailCallOffsets, arch, (to, edgeState) => {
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
