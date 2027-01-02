/**
 * IR-backed abstract transfer engine for x86-64 and AArch64 (Step 6 shadow mode).
 *
 * Abstractly interprets `LiftedInsn.stmts` (`src/verify/ir-x64.ts`) and
 * `LiftedArm64Insn.stmts` (`src/verify/ir-arm64.ts`) directly over `FlowState`
 * (`src/verify/domain.ts`):
 *   - Exact-tier IR statements evaluate expressions and update `regs`, `frame`, `flags`,
 *     `written`, and walking relations.
 *   - Havoc-tier IR statements (`havocReg`, `havocMem`, `havocFlags`, `touch`, `sideEffect`)
 *     are accepted by the verifier and over-approximate soundly (`havocReg` writes `top`,
 *     `havocFlags` clears flags).
 *
 * No duplicate decoding: `makeIrStepInsnX64` / `makeIrStepInsnArm64` consume the lifted IR
 * already cross-checked by `liftAndCheckX64` / `liftAndCheckArm64`.
 */
import { DEFAULT_ARCH, archById, archGprIndex, archNormalizeReg, type ArchDescriptor } from "../arch/descriptor.ts";
import type { DecodedInsn, MemAccess, SubRegKind } from "../arch/insn.ts";
import type { RoutineContract } from "../catalog/schema.ts";
import { applyCallContract, type CallSiteVerifyEnv, type CallTarget } from "./calls.ts";
import type { Violation } from "./cfg.ts";
import { andMaskRounding, isValidTestAlignMask, pow2AlignOfConst } from "./align.ts";
import {
  restoreX64StringPreservedWalks,
  stepDirectionFlagZero,
  stepX64StringFlow,
} from "./x64-string-bounds.ts";
import {
  MAX_ALIGN,
  MAX_TRACKED,
  SINT32_MIN,
  SINT64_MIN,
  activeFrameOffset,
  activeFrameSlots,
  addSignedVals,
  assertNever,
  clobberStraddlingSpillSlots,
  copyState,
  effectiveNonZeroWidth,
  flagsMention,
  gcdAlign,
  intVal,
  invalidateLocalStackAliasesBelowRsp,
  invalidateLocalStackAliasesInDepthRange,
  isInLiveStackFrame,
  isInt,
  isPtr,
  isSInt,
  isTrackableStackInterval,
  joinFrameAllocHighWater,
  joinVal,
  markWritten,
  negSignedVal,
  normalizeState,
  ptrAbsAlign,
  ptrMayReferenceLocalStack,
  ptrOffAlign,
  ptrWalking,
  readFrameSpillInterval,
  regIsNonEscaping,
  restoreEntry,
  sanitizeMultiBasePtr,
  sanitizeSpillValue,
  setFrameSavedRegSlot,
  setFrameSpillInterval,
  sext32To64Val,
  shiftSIntVal,
  shiftWalks,
  shrConstVal,
  sintVal,
  stackPtrVal,
  type PtrVal,
  type SIntWidth,
  topVal,
  type CmpOperand,
  type FlagFact,
  type NonZeroWidth,
  type FlowState,
  type RegVal,
} from "./domain.ts";
import type { Arm64Expr, Arm64FlagSpec, Arm64Stmt, LiftedArm64Insn } from "./ir-arm64.ts";
import type { IrAddr, IrExpr, IrFlagSpec, IrStmt, LiftedInsn, U64Word } from "./ir-x64.ts";
import { ARM64_CALLEE_SAVED_SIMD } from "./isa-arm64.ts";
import type { LeafProfile } from "./isa-profile.ts";
import type { AllowedRangeSyscalls } from "./syscalls.ts";
import {
  addPtrAndInt,
  andPtrNegPow2Mask,
  applyArm64Modifier,
  applyDynamicStackAlign,
  applyFpRestore,
  applyFramePtrRestore,
  applySimdSaveRestore,
  applyStackDelta,
  applySyscallMemoryEffect,
  checkSimdReturnDiscipline,
  establishWalks,
  evalAffineLea,
  evalArm64Bfi,
  evalArm64Bfxil,
  evalArm64Extr,
  evalArm64Ror,
  evalArm64Sbfiz,
  evalArm64Sbfx,
  evalArm64Ubfiz,
  evalArm64Ubfx,
  evalBitwiseOr,
  evalBitwiseXor,
  framePointerReg,
  isFpRestoreMov,
  mulIntVals,
  negateCondition,
  parseDynamicStackAlign,
  propagateNonEscapingTaint,
  recordLocalStackWriteAccess,
  refineOnBranch,
  regMask,
  resolveLocalStackAccess,
  shiftLeftInt,
  subBoundedIntVals,
  subPtrs,
  syncRegRelations,
  syncWalks,
  updateFpAnchorForInsn,
  verifiedFramePtrRestoreOffset,
  writeReg,
  type StepInsnFn,
  type Transition,
  type WalkHintTable,
} from "./transfer.ts";

function bad(code: string, insn: DecodedInsn, invariant: string, message: string): Violation {
  return {
    ok: false,
    code,
    offset: insn.offset,
    bytesHex: insn.bytesHex,
    violatedInvariant: invariant,
    message,
  };
}

function u64ToSafeSigned(w: U64Word): number | null {
  if (w.hi === 0) return w.lo >>> 0;
  if (w.hi === 0xffffffff && (w.lo & 0x80000000) !== 0) return w.lo | 0;
  return null;
}

function u64ToTrackedNonNeg(w: U64Word): number | null {
  if (w.hi !== 0) return null;
  const v = w.lo >>> 0;
  return v <= MAX_TRACKED ? v : null;
}

function widthMask(w: number): number {
  if (w === 8) return 0xff;
  if (w === 16) return 0xffff;
  if (w === 32) return 0xffffffff;
  return MAX_TRACKED;
}

function shiftRegVal(value: RegVal, delta: number): RegVal {
  switch (value.tag) {
    case "ptr": {
      if (value.nullable && delta !== 0) return topVal();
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
      if (lo < 0 || hi > MAX_TRACKED) return topVal();
      const minMinusLen = value.minMinusLen === null ? null : value.minMinusLen + delta;
      const maxMinusLen = value.maxMinusLen === null ? null : value.maxMinusLen + delta;
      const align =
        value.align !== undefined && delta !== 0
          ? gcdAlign(value.align, pow2AlignOfConst(Math.abs(delta)))
          : value.align;
      return intVal(lo, hi, minMinusLen, maxMinusLen, align);
    }
    case "saved":
    case "top":
      return topVal();
    default:
      return assertNever(value);
  }
}

function addIntVals(a: RegVal, b: RegVal, subtract: boolean, width: SIntWidth = 64): RegVal {
  if (isSInt(a) || isSInt(b)) {
    return addSignedVals(a, b, subtract, width);
  }
  if (!isInt(a) || !isInt(b)) return topVal();
  if (!subtract) {
    const lo = a.lo + b.lo;
    const hi = a.hi + b.hi;
    if (lo < 0 || hi > MAX_TRACKED) return topVal();
    const minRel =
      a.minMinusLen !== null && b.lo === b.hi
        ? a.minMinusLen + b.lo
        : b.minMinusLen !== null && a.lo === a.hi
          ? b.minMinusLen + a.lo
          : null;
    const maxRel =
      a.maxMinusLen !== null && b.lo === b.hi
        ? a.maxMinusLen + b.hi
        : b.maxMinusLen !== null && a.lo === a.hi
          ? b.maxMinusLen + a.hi
          : null;
    const align =
      a.align !== undefined && b.align !== undefined ? gcdAlign(a.align, b.align) : undefined;
    return intVal(lo, hi, minRel, maxRel, align);
  }
  const lo = a.lo - b.hi;
  const hi = a.hi - b.lo;
  if (lo < 0 || hi > MAX_TRACKED) return topVal();
  const minRel = a.minMinusLen !== null ? a.minMinusLen - b.hi : null;
  const maxRel = a.maxMinusLen !== null ? a.maxMinusLen - b.lo : null;
  const align =
    a.align !== undefined && b.align !== undefined ? gcdAlign(a.align, b.align) : undefined;
  return intVal(lo, hi, minRel, maxRel, align);
}

function readX64SubVal(state: FlowState, reg: string, sub: SubRegKind | null, arch: ArchDescriptor): RegVal {
  if (reg === arch.stackReg && (sub === null || sub === "full64")) {
    if (state.frame.dynamicAlign !== undefined) return topVal();
    return stackPtrVal(state.frame, -state.frame.rspOffset, -state.frame.rspOffset, arch);
  }
  const idx = archGprIndex(arch, reg);
  if (idx < 0) return topVal();
  const held = state.regs[idx] as RegVal;
  if (sub === null || sub === "full64") {
    if (isSInt(held) && held.width === 32) return topVal();
    return held;
  }
  if (sub === "high8") return intVal(0, 255, null, null);
  const limit = sub === "low8" ? 255 : sub === "low16" ? 65535 : 0xffffffff;
  if (sub === "low32") {
    if (isSInt(held) && held.width === 32) return held;
    if (isInt(held) && held.lo >= 0 && held.hi <= MAX_TRACKED) return held;
    return topVal();
  }
  if (isInt(held) && held.lo >= 0 && held.hi <= limit) return held;
  return intVal(0, limit, null, null);
}

function irAddrToMemAccess(addr: IrAddr, width: number, kind: "read" | "write"): MemAccess {
  return {
    kind,
    base: addr.base,
    index: addr.index,
    scale: addr.scale,
    disp: addr.disp,
    width,
    ripRelative: addr.ripRelative,
  };
}

function readFrameSlotX64(state: FlowState, addr: IrAddr, width: number, profile: LeafProfile): RegVal | null {
  if (width !== 8 && width !== 4 && width !== 2 && width !== 1) return null;
  const resolved = resolveLocalStackAccess(state, irAddrToMemAccess(addr, width, "read"), 0, profile, DEFAULT_ARCH);
  if (resolved === null || (resolved.kind !== "exact_direct" && resolved.kind !== "exact_indirect")) {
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
      if (width === 8) return cs.value;
      return sanitizeSpillValue(cs.value, width);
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
  if (width === 8) {
    const rawSlot = activeFrameSlots(state.frame).get(resolved.range.hi);
    if (rawSlot !== undefined && rawSlot.kind === "savedReg") {
      return { tag: "saved", origReg: rawSlot.origReg };
    }
  }
  return readFrameSpillInterval(state.frame, resolved.range.lo, resolved.range.hi);
}

function evalX64IrExpr(
  state: FlowState,
  tmps: Map<number, RegVal>,
  tmpSrc: Map<number, IrExpr>,
  expr: IrExpr,
  profile: LeafProfile,
  arch: ArchDescriptor,
): RegVal {
  switch (expr.kind) {
    case "const": {
      const v = u64ToTrackedNonNeg(expr.value);
      if (v !== null) return intVal(v, v, null, null, pow2AlignOfConst(v) ?? undefined);
      const sv = u64ToSafeSigned(expr.value);
      if (sv !== null && sv < 0) {
        if (expr.width === 32 && sv >= SINT32_MIN) return sintVal(32, sv, sv);
        if (expr.width === 64 && sv >= SINT64_MIN) return sintVal(64, sv, sv);
      }
      return topVal();
    }
    case "reg":
      return readX64SubVal(state, expr.place.reg, expr.place.sub, arch);
    case "tmp":
      return tmps.get(expr.id) ?? topVal();
    case "load": {
      const spilled = readFrameSlotX64(state, expr.addr, expr.width, profile);
      if (spilled !== null) return spilled;
      if (expr.width === 1) return intVal(0, 255, null, null);
      if (expr.width === 2) return intVal(0, 65535, null, null);
      return topVal();
    }
    case "lea": {
      const a = expr.addr;
      if (a.ripRelative) return topVal();
      const bv = a.base !== null ? readX64SubVal(state, a.base, "full64", arch) : null;
      const iv = a.index !== null ? readX64SubVal(state, a.index, "full64", arch) : null;
      return evalAffineLea(state, bv, iv, a.scale, a.disp, expr.width, arch);
    }
    case "unop": {
      if (expr.op === "neg" && (expr.width === 32 || expr.width === 64)) {
        const xv = evalX64IrExpr(state, tmps, tmpSrc, expr.x, profile, arch);
        return negSignedVal(xv, expr.width === 32 ? 32 : 64);
      }
      if (expr.op === "bswap" && expr.width === 32) {
        const xv = evalX64IrExpr(state, tmps, tmpSrc, expr.x, profile, arch);
        if (isInt(xv) && xv.lo === xv.hi && xv.lo >= 0 && xv.lo <= 0xffffffff) {
          const v = xv.lo >>> 0;
          const swapped =
            (((v & 0xff) << 24) | ((v & 0xff00) << 8) | ((v >>> 8) & 0xff00) | ((v >>> 24) & 0xff)) >>> 0;
          return intVal(swapped, swapped, null, null);
        }
        return intVal(0, 0xffffffff, null, null);
      }
      return topVal();
    }
    case "binop": {
      // Self-xor / self-sub produces exact 0 on 32/64-bit register ops.
      if (
        (expr.op === "xor" || expr.op === "sub") &&
        (expr.width === 32 || expr.width === 64) &&
        expr.a.kind === "tmp" &&
        expr.b.kind === "tmp"
      ) {
        // Handled via caller self-op detection or equal singletons below.
      }
      const av = evalX64IrExpr(state, tmps, tmpSrc, expr.a, profile, arch);
      const bv = evalX64IrExpr(state, tmps, tmpSrc, expr.b, profile, arch);
      const bw: SIntWidth = expr.width === 32 ? 32 : 64;
      switch (expr.op) {
        case "add": {
          const srcB = expr.b.kind === "tmp" ? (tmpSrc.get(expr.b.id) ?? expr.b) : expr.b;
          const rawB = srcB.kind === "const" ? u64ToSafeSigned(srcB.value) : null;
          if (expr.width === 64 && rawB !== null && rawB < 0 && rawB >= -MAX_TRACKED) {
            return shiftRegVal(av, rawB);
          }
          if (expr.width === 64 && isPtr(av) && isInt(bv)) {
            return addPtrAndInt(state, av, bv, arch);
          }
          if (expr.width === 64 && isInt(av) && isPtr(bv)) {
            return addPtrAndInt(state, bv, av, arch);
          }
          return addIntVals(av, bv, false, bw);
        }
        case "sub": {
          if (expr.width === 64 && isPtr(av) && isInt(bv) && bv.lo === bv.hi) return shiftRegVal(av, -bv.lo);
          if (expr.width === 64 && isPtr(av) && isPtr(bv)) return subPtrs(state, av, bv, arch);
          if (isInt(av) && isInt(bv) && av.lo === av.hi && bv.lo === bv.hi && av.lo === bv.lo) {
            return intVal(0, 0, null, null, MAX_ALIGN);
          }
          const srcA = expr.a.kind === "tmp" ? (tmpSrc.get(expr.a.id) ?? expr.a) : expr.a;
          const srcB = expr.b.kind === "tmp" ? (tmpSrc.get(expr.b.id) ?? expr.b) : expr.b;
          const regAOk =
            (expr.width === 64 || expr.width === 32) &&
            srcA.kind === "reg" &&
            (srcA.place.sub === "full64" || srcA.place.sub === "low32");
          const regBOk =
            (expr.width === 64 || expr.width === 32) &&
            srcB.kind === "reg" &&
            (srcB.place.sub === "full64" || srcB.place.sub === "low32");
          const aIdx = regAOk && regBOk ? archGprIndex(arch, srcA.place.reg) : -1;
          const bIdx = regAOk && regBOk ? archGprIndex(arch, srcB.place.reg) : -1;
          return subBoundedIntVals(state, av, bv, aIdx, bIdx, bw);
        }
        case "and": {
          const srcB = expr.b.kind === "tmp" ? (tmpSrc.get(expr.b.id) ?? expr.b) : expr.b;
          const rawB = srcB.kind === "const" ? u64ToSafeSigned(srcB.value) : null;
          if (expr.width === 64 && rawB !== null && rawB < 0 && isPtr(av)) {
            return andPtrNegPow2Mask(av, rawB);
          }
          if (rawB !== null && isInt(av)) {
            const rounded = andMaskRounding(av, rawB, MAX_TRACKED);
            return intVal(rounded.lo, rounded.hi, rounded.minMinusLen, rounded.maxMinusLen, rounded.align);
          }
          const bConst = isInt(bv) && bv.lo === bv.hi ? bv.lo : null;
          if (bConst !== null && bConst >= 0) {
            const hi = isInt(av) && av.hi < bConst ? av.hi : bConst;
            const maxRel = isInt(av) ? av.maxMinusLen : null;
            return intVal(0, hi <= MAX_TRACKED ? hi : MAX_TRACKED, null, maxRel);
          }
          if (isInt(av) && isInt(bv)) {
            const hi = av.hi < bv.hi ? av.hi : bv.hi;
            return intVal(0, hi, null, null);
          }
          return topVal();
        }
        case "or":
          return evalBitwiseOr(av, bv);
        case "xor":
          return evalBitwiseXor(av, bv);
        case "shl": {
          if (isInt(av) && isInt(bv) && bv.lo === bv.hi) {
            return shiftLeftInt(av, bv.lo, expr.width);
          }
          return topVal();
        }
        case "shr": {
          const srcB = expr.b.kind === "tmp" ? (tmpSrc.get(expr.b.id) ?? expr.b) : expr.b;
          if (
            (expr.width === 32 || expr.width === 64) &&
            isInt(bv) &&
            bv.lo === bv.hi &&
            srcB.kind === "const"
          ) {
            return shrConstVal(av, bv.lo, expr.width === 32 ? 32 : 64);
          }
          if (isInt(av) && av.lo >= 0 && isInt(bv) && bv.lo === bv.hi && bv.lo >= 0 && bv.lo < expr.width) {
            const div = Math.pow(2, bv.lo);
            return intVal(Math.floor(av.lo / div), Math.floor(av.hi / div), null, null);
          }
          return topVal();
        }
        case "sar": {
          // Arithmetic right shift agrees with unsigned division ONLY when the sign bit at `expr.width`
          // is guaranteed to be 0 (for 32-bit `sar`, bit 31 may be set when `av.hi >= 0x80000000`).
          const signMax =
            expr.width === 8 ? 0x7f : expr.width === 16 ? 0x7fff : expr.width === 32 ? 0x7fffffff : MAX_TRACKED;
          if (
            isInt(av) &&
            av.lo >= 0 &&
            av.hi <= signMax &&
            isInt(bv) &&
            bv.lo === bv.hi &&
            bv.lo >= 0 &&
            bv.lo < expr.width
          ) {
            const div = Math.pow(2, bv.lo);
            return intVal(Math.floor(av.lo / div), Math.floor(av.hi / div), null, null);
          }
          return topVal();
        }
        case "imul":
          return mulIntVals(av, bv);
        default:
          return topVal();
      }
    }
    case "zext": {
      const xv = evalX64IrExpr(state, tmps, tmpSrc, expr.x, profile, arch);
      const lim = widthMask(expr.fromWidth);
      if (isInt(xv) && xv.lo >= 0 && xv.hi <= lim) return xv;
      return lim <= MAX_TRACKED ? intVal(0, lim, null, null) : topVal();
    }
    case "sext": {
      const xv = evalX64IrExpr(state, tmps, tmpSrc, expr.x, profile, arch);
      if (expr.fromWidth === 32 && expr.toWidth === 64) {
        return sext32To64Val(xv);
      }
      const sMax = expr.fromWidth === 8 ? 127 : expr.fromWidth === 16 ? 32767 : 0x7fffffff;
      if (isInt(xv) && xv.lo >= 0 && xv.hi <= sMax) return xv;
      return topVal();
    }
    case "cond":
      return intVal(0, 1, null, null);
    case "select": {
      // Flag-conditioned select refinement matching x86-64 `cmovcc` in `transfer.ts` and
      // AArch64 `csel` (`cmov64_clamp_above_sound` / `cmov64_clamp_const_sound` in `prove-transfers.ts`).
      const trueState = state.flags !== null ? refineOnBranch(state, expr.cc, true) : state;
      const falseState = state.flags !== null ? refineOnBranch(state, negateCondition(expr.cc), true) : state;
      const trueExpr = expr.ifTrue.kind === "tmp" ? (tmpSrc.get(expr.ifTrue.id) ?? expr.ifTrue) : expr.ifTrue;
      const falseExpr = expr.ifFalse.kind === "tmp" ? (tmpSrc.get(expr.ifFalse.id) ?? expr.ifFalse) : expr.ifFalse;
      const tv = trueState === null ? null : evalX64IrExpr(trueState, tmps, tmpSrc, trueExpr, profile, arch);
      const fv = falseState === null ? null : evalX64IrExpr(falseState, tmps, tmpSrc, falseExpr, profile, arch);
      if (tv !== null && fv !== null) return sanitizeMultiBasePtr(state, joinVal(fv, tv), arch);
      if (tv !== null) return tv;
      if (fv !== null) return fv;
      return topVal();
    }
    case "vecToGpr":
      return topVal();
    case "vecMovemask":
      return intVal(0, expr.width === 256 ? 0xffffffff : 65535, null, null);
    case "maskToGpr": {
      if (expr.bits === 8) return intVal(0, 255, null, null);
      if (expr.bits === 16) return intVal(0, 65535, null, null);
      if (expr.bits === 32) return intVal(0, 0xffffffff, null, null);
      return topVal();
    }
    case "popcnt":
      return intVal(0, expr.width, null, null);
    case "crc32":
      return intVal(0, 0xffffffff, null, null);
    case "bzhi": {
      const iv = evalX64IrExpr(state, tmps, tmpSrc, expr.index, profile, arch);
      if (isInt(iv) && iv.lo >= 0 && iv.hi <= 31) {
        const hiMask = iv.hi === 0 ? 0 : iv.hi === 31 ? 0x7fffffff : ((1 << iv.hi) - 1);
        return intVal(0, hiMask, null, null);
      }
      return topVal();
    }
    case "bitscan": {
      const sv = evalX64IrExpr(state, tmps, tmpSrc, expr.x, profile, arch);
      const nz = effectiveNonZeroWidth(sv);
      if (expr.dir === "tzcnt" || expr.dir === "lzcnt") {
        const hi = nz !== undefined && nz <= expr.width ? expr.width - 1 : expr.width;
        return intVal(0, hi, null, null);
      }
      if (nz !== undefined && nz <= expr.width) {
        return intVal(0, expr.width - 1, null, null);
      }
      return topVal();
    }
    case "bmiUnary": {
      if (expr.op === "blsr") {
        const sv = evalX64IrExpr(state, tmps, tmpSrc, expr.x, profile, arch);
        const maxW = expr.width === 32 ? 0xffffffff : MAX_TRACKED;
        if (isInt(sv) && sv.lo >= 0 && sv.hi <= maxW) {
          return intVal(0, sv.lo >= 1 ? sv.hi - 1 : sv.hi, null, null);
        }
      }
      return topVal();
    }
  }
}

function cmpOperandFromIrExpr(expr: IrExpr, tmpSrc: Map<number, IrExpr>, arch: ArchDescriptor): CmpOperand | null {
  const e = expr.kind === "tmp" ? (tmpSrc.get(expr.id) ?? expr) : expr;
  if (e.kind === "reg") {
    const idx = archGprIndex(arch, e.place.reg);
    if (idx < 0) return null;
    const sub = e.place.sub ?? "full64";
    return { kind: "reg", reg: idx, sub };
  }
  if (e.kind === "const") {
    const v = u64ToSafeSigned(e.value);
    if (v !== null && v >= 0 && v <= MAX_TRACKED) return { kind: "imm", val: v, signedVal: v };
  }
  return null;
}

function flagFactFromX64Spec(
  spec: IrFlagSpec,
  tmpSrc: Map<number, IrExpr>,
  arch: ArchDescriptor,
): FlagFact | null {
  if (spec.kind === "cmp") {
    const lhs = cmpOperandFromIrExpr(spec.lhs, tmpSrc, arch);
    const rhs = cmpOperandFromIrExpr(spec.rhs, tmpSrc, arch);
    if (lhs !== null && rhs !== null) return { kind: "cmp", lhs, rhs, width: spec.width };
    return null;
  }
  if (spec.kind === "test") {
    const lhs = cmpOperandFromIrExpr(spec.lhs, tmpSrc, arch);
    const rhs = cmpOperandFromIrExpr(spec.rhs, tmpSrc, arch);
    if (lhs !== null && rhs !== null && lhs.kind === "reg" && rhs.kind === "reg" && lhs.reg === rhs.reg && lhs.sub === rhs.sub) {
      return { kind: "testSelf", reg: lhs.reg, width: spec.width, sub: lhs.sub };
    }
    if (lhs !== null && rhs !== null && lhs.kind === "reg" && rhs.kind === "imm" && lhs.sub !== "high8") {
      const m = rhs.val;
      if (isValidTestAlignMask(m, spec.width) || (m > 0 && m <= 0xffffffff)) {
        return { kind: "testMask", width: spec.width, reg: lhs.reg, mask: m };
      }
    }
    return null;
  }
  if (spec.kind === "incdec") {
    const r = cmpOperandFromIrExpr(spec.before, tmpSrc, arch);
    if (r !== null && r.kind === "reg") return { kind: "zeroFlag", reg: r.reg, width: spec.width, sub: r.sub };
    return null;
  }
  if (spec.kind === "alu" && (spec.op === "and" || spec.op === "or" || spec.op === "xor")) {
    const lhs = cmpOperandFromIrExpr(spec.lhs, tmpSrc, arch);
    if (lhs !== null && lhs.kind === "reg") return { kind: "zeroFlag", reg: lhs.reg, width: spec.width, sub: lhs.sub };
    return null;
  }
  if (spec.kind === "bitscan") {
    if (spec.op === "tzcnt" || spec.op === "lzcnt") return null;
    const op = cmpOperandFromIrExpr(spec.src, tmpSrc, arch);
    if (op !== null && op.kind === "reg") {
      return { kind: "zeroFlag", width: spec.width, sub: op.sub, reg: op.reg };
    }
    return null;
  }
  if (spec.kind === "bmiUnary" && spec.op === "blsr") {
    return null;
  }
  if (spec.kind === "alu" && spec.op === "sub") {
    const lhs = cmpOperandFromIrExpr(spec.lhs, tmpSrc, arch);
    if (lhs !== null && lhs.kind === "reg") {
      return { kind: "cmp", lhs, rhs: { kind: "imm", val: 0, signedVal: 0 }, width: spec.width };
    }
  }
  return null;
}

function checkReturnDiscipline(
  next: FlowState,
  insn: DecodedInsn,
  profile: LeafProfile,
  arch: ArchDescriptor,
): Violation | null {
  const simdViolation = checkSimdReturnDiscipline(next.frame, insn, arch);
  if (simdViolation !== null) return simdViolation;
  for (const name of profile.calleeSaved) {
    const idx = archGprIndex(arch, name);
    const value = next.regs[idx] as RegVal;
    if (value.tag !== "saved" || value.origReg !== idx) {
      return bad(
        "stack-imbalance",
        insn,
        "callee-saved registers",
        name + " is not restored to its entry value at this return",
      );
    }
  }
  if (next.frame.dynamicAlign !== undefined) {
    return bad(
      "stack-imbalance",
      insn,
      "stack balance at return",
      `${profile.stackReg} is still dynamically aligned at this return; restore ${profile.stackReg} from ${framePointerReg(arch)} before returning`,
    );
  }
  const locals = next.frame.rspOffset - next.frame.pushes * 8;
  if (next.frame.rspOffset !== 0 || next.frame.pushes !== 0) {
    return bad(
      "stack-imbalance",
      insn,
      "stack balance at return",
      String(next.frame.pushes) +
        " saved register(s) and " +
        String(locals) +
        " byte(s) of local frame are still on the stack at this return",
    );
  }
  return null;
}

function stackRefusalViolation(
  refusal: string,
  insn: DecodedInsn,
  profile: LeafProfile,
  arch: ArchDescriptor,
): Violation {
  if (refusal === "frame-underflow") {
    return bad(
      "stack-imbalance",
      insn,
      "stack frame",
      arch.id === "linux-aarch64"
        ? "this release moves sp above the entry stack frame"
        : "this release moves rsp above the registers this routine has pushed",
    );
  }
  if (refusal === "frame-overflow") {
    return bad("stack-imbalance", insn, "stack frame", "the stack frame grows past the profile's stack budget");
  }
  if (refusal === "local-frame-overflow") {
    return bad("stack-imbalance", insn, "local frame", "the local stack frame grows past the profile's local-frame budget");
  }
  return bad(
    "stack-imbalance",
    insn,
    "stack pointer",
    `${profile.stackReg} moves by a value the frame cannot bound in profile ${profile.id}`,
  );
}

/** Creates an x86-64 IR-backed `StepInsnFn` for `solveFlow` / `verifyStructure`. */
export function makeIrStepInsnX64(liftedList: readonly LiftedInsn[]): StepInsnFn {
  const byOffset = new Map<number, LiftedInsn>();
  for (let i = 0; i < liftedList.length; i++) {
    const item = liftedList[i] as LiftedInsn;
    byOffset.set(item.offset, item);
  }

  return function applyIrInsnX64(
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
    const lifted = byOffset.get(insn.offset);
    if (lifted === undefined) {
      return { ok: false, violation: bad("undecodable", insn, "IR lifting", `missing lifted IR at offset ${String(insn.offset)}`) };
    }

    if (insn.opClass === "call") {
      const target = callTargets === null ? undefined : callTargets.get(insn.offset);
      if (target === undefined) {
        return { ok: false, violation: bad("edge-out-of-range", insn, "call target", "direct call has no resolved pinned target") };
      }
      const called = applyCallContract(state, insn, target, profile, callerContract, callSiteEnv);
      if (called.ok === false) return { ok: false, violation: called.violation };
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
      return { ok: true, state: called.state };
    }

    const next = copyState(state);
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
      propagateNonEscapingTaint(state, next, insn, profile, arch);
      return { ok: true, state: normalizeState(next) };
    }
    const tmps = new Map<number, RegVal>();
    const tmpSrc = new Map<number, IrExpr>();
    let flagsUpdated = false;
    let newFlags: FlagFact | null = null;
    const writtenRegs: string[] = [];

    for (let i = 0; i < lifted.stmts.length; i++) {
      const stmt = lifted.stmts[i] as IrStmt;
      switch (stmt.kind) {
        case "let": {
          tmpSrc.set(stmt.id, stmt.expr);
          // Detect self-xor / self-sub (`xor r, r` / `sub r, r`) and self-and / self-or (`and r, r` / `or r, r`).
          if (
            stmt.expr.kind === "binop" &&
            (stmt.expr.op === "xor" || stmt.expr.op === "sub" || stmt.expr.op === "and" || stmt.expr.op === "or") &&
            (stmt.expr.width === 32 || stmt.expr.width === 64)
          ) {
            const ea = stmt.expr.a.kind === "tmp" ? tmpSrc.get(stmt.expr.a.id) : stmt.expr.a;
            const eb = stmt.expr.b.kind === "tmp" ? tmpSrc.get(stmt.expr.b.id) : stmt.expr.b;
            if (
              ea !== undefined &&
              eb !== undefined &&
              ea.kind === "reg" &&
              eb.kind === "reg" &&
              ea.place.reg === eb.place.reg &&
              ea.place.sub === eb.place.sub
            ) {
              if (stmt.expr.op === "xor" || stmt.expr.op === "sub") {
                tmps.set(stmt.id, intVal(0, 0, null, null, MAX_ALIGN));
              } else {
                tmps.set(stmt.id, evalX64IrExpr(next, tmps, tmpSrc, ea, profile, arch));
              }
              break;
            }
          }
          tmps.set(stmt.id, evalX64IrExpr(next, tmps, tmpSrc, stmt.expr, profile, arch));
          break;
        }
        case "writeReg": {
          const reg = stmt.place.reg;
          writtenRegs.push(reg);
          // Stack pointer arithmetic (`sub rsp, k` / `add rsp, k`), `and rsp, -A`, and `mov rsp, rbp`
          if (reg === profile.stackReg) {
            if (isFpRestoreMov(insn, profile, arch)) {
              const err = applyFpRestore(next.frame);
              if (err !== null) {
                return { ok: false, violation: stackRefusalViolation(err, insn, profile, arch) };
              }
              invalidateLocalStackAliasesBelowRsp(next);
              break;
            }
            const dynAlign = parseDynamicStackAlign(insn, profile, arch);
            if (dynAlign !== null) {
              const err = applyDynamicStackAlign(next.frame, dynAlign, profile, arch);
              if (err !== null) {
                return { ok: false, violation: stackRefusalViolation(err, insn, profile, arch) };
              }
              break;
            }
            const restoreOff = verifiedFramePtrRestoreOffset(next, insn, profile, arch);
            if (restoreOff !== null) {
              const err = applyFramePtrRestore(next, restoreOff, profile, arch);
              if (err !== null) {
                return { ok: false, violation: stackRefusalViolation(err, insn, profile, arch) };
              }
              break;
            }
            const rawVal = stmt.value.kind === "tmp" ? tmpSrc.get(stmt.value.id) : stmt.value;
            let step: number | null = null;
            let isSub = false;
            if (
              profile.maxLocalBytes > 0 &&
              rawVal !== undefined &&
              rawVal.kind === "binop" &&
              (rawVal.op === "sub" || rawVal.op === "add") &&
              rawVal.width === 64
            ) {
              const ea = rawVal.a.kind === "tmp" ? tmpSrc.get(rawVal.a.id) : rawVal.a;
              const eb = rawVal.b.kind === "tmp" ? tmpSrc.get(rawVal.b.id) : rawVal.b;
              if (ea !== undefined && eb !== undefined && ea.kind === "reg" && ea.place.reg === profile.stackReg && eb.kind === "const") {
                const c = u64ToSafeSigned(eb.value);
                if (c !== null && c > 0 && c % 8 === 0) {
                  step = c;
                  isSub = rawVal.op === "sub";
                }
              }
            }
            if (step === null) {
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
            const stepErr = applyStackDelta(next.frame, isSub ? step : -step, profile);
            if (stepErr !== null) {
              return { ok: false, violation: stackRefusalViolation(stepErr, insn, profile, arch) };
            }
            if (!isSub) {
              invalidateLocalStackAliasesBelowRsp(next);
            }
            break;
          }
          if (stmt.value.kind === "bitscan") {
            const idx = archGprIndex(arch, reg);
            const srcIdx = insn.srcReg !== null ? archGprIndex(arch, insn.srcReg) : -1;
            const srcVal = srcIdx >= 0 ? (next.regs[srcIdx] as RegVal) : topVal();
            const srcNz = effectiveNonZeroWidth(srcVal);
            if (stmt.value.dir === "tzcnt" || stmt.value.dir === "lzcnt") {
              const provenNonZero = insn.memAccess.length === 0 && srcIdx >= 0 && srcNz !== undefined && srcNz <= stmt.value.width;
              writeReg(next, reg, stmt.place.sub, intVal(0, provenNonZero ? stmt.value.width - 1 : stmt.value.width, null, null), arch);
            } else if (insn.memAccess.length === 0 && srcIdx >= 0 && srcNz !== undefined && srcNz <= stmt.value.width) {
              writeReg(next, reg, stmt.place.sub, intVal(0, stmt.value.width - 1, null, null), arch);
            } else if (idx >= 0) {
              next.regs[idx] = topVal();
              markWritten(next, idx);
            }
            break;
          }
          const v = evalX64IrExpr(next, tmps, tmpSrc, stmt.value, profile, arch);
          writeReg(next, reg, stmt.place.sub, v, arch);
          break;
        }
        case "writeVec":
        case "writeMask":
          break;
        case "storeVec": {
          recordLocalStackWriteAccess(next, irAddrToMemAccess(stmt.addr, stmt.bytes, "write"), 0, null, profile, arch, state);
          break;
        }
        case "storeMask": {
          recordLocalStackWriteAccess(next, irAddrToMemAccess(stmt.addr, stmt.bytes, "write"), 0, null, profile, arch, state);
          break;
        }
        case "store": {
          const memAcc = irAddrToMemAccess(stmt.addr, stmt.width, "write");
          const stored =
            insn.opName === "mov"
              ? sanitizeSpillValue(evalX64IrExpr(state, tmps, tmpSrc, stmt.value, profile, arch), stmt.width)
              : null;
          const srcTainted =
            insn.opName === "mov" && insn.srcReg !== null && regIsNonEscaping(state, insn.srcReg, arch);
          recordLocalStackWriteAccess(next, memAcc, 0, stored, profile, arch, state, srcTainted);
          break;
        }
        case "push": {
          if (next.frame.dynamicAlign !== undefined) {
            return { ok: false, violation: bad("stack-imbalance", insn, "stack pointer", "push is not allowed while stack is dynamically aligned") };
          }
          const nextOffset = next.frame.rspOffset + 8;
          const pushes = next.frame.pushes + 1;
          if (nextOffset > profile.maxFrameBytes) {
            return { ok: false, violation: bad("stack-imbalance", insn, "stack frame", "stack push exceeds the profile's stack budget") };
          }
          if (nextOffset - pushes * 8 > profile.maxLocalBytes) {
            return { ok: false, violation: bad("stack-imbalance", insn, "local frame", "local stack frame exceeds the profile's local-frame budget") };
          }
          const v = evalX64IrExpr(next, tmps, tmpSrc, stmt.value, profile, arch);
          const pushTainted = insn.readsRegs.length > 0 && regIsNonEscaping(state, insn.readsRegs[0] as string, arch);
          if (v.tag === "saved") {
            invalidateLocalStackAliasesInDepthRange(next, nextOffset - 7, nextOffset);
            setFrameSavedRegSlot(next.frame, nextOffset, v.origReg);
          } else {
            setFrameSpillInterval(next.frame, nextOffset - 7, nextOffset, v, pushTainted);
          }
          next.frame.rspOffset = nextOffset;
          next.frame.pushes = pushes;
          next.frame.pushedDepths.push(nextOffset);
          next.frame.frameAlloc = joinFrameAllocHighWater(next.frame.frameAlloc, nextOffset);
          break;
        }
        case "pop": {
          if (next.frame.dynamicAlign !== undefined) {
            return { ok: false, violation: bad("stack-imbalance", insn, "stack pointer", "pop is not allowed while stack is dynamically aligned") };
          }
          const topPushed =
            next.frame.pushedDepths.length > 0
              ? (next.frame.pushedDepths[next.frame.pushedDepths.length - 1] as number)
              : -1;
          if (next.frame.pushes === 0 || next.frame.rspOffset < 8 || topPushed !== next.frame.rspOffset) {
            return { ok: false, violation: bad("stack-imbalance", insn, "stack frame", "pop without a matching push on this path") };
          }
          const depth = next.frame.rspOffset;
          const slot = next.frame.slots.get(depth);
          next.frame.slots.delete(depth);
          next.frame.pushedDepths.pop();
          next.frame.rspOffset = depth - 8;
          next.frame.pushes -= 1;
          invalidateLocalStackAliasesBelowRsp(next);
          if (next.frame.fpAnchorDepth !== undefined && next.frame.rspOffset < next.frame.fpAnchorDepth) {
            next.frame.fpAnchorDepth = undefined;
          }
          const reg = stmt.dst.reg;
          writtenRegs.push(reg);
          const idx = archGprIndex(arch, reg);
          if (slot !== undefined && slot.kind === "savedReg") {
            if (idx >= 0) next.regs[idx] = { tag: "saved", origReg: slot.origReg };
            if (idx === slot.origReg) restoreEntry(next, idx);
            else markWritten(next, idx);
          } else if (slot !== undefined && slot.kind === "spill" && (slot.width ?? 8) === 8) {
            const restored =
              ptrMayReferenceLocalStack(slot.value) && (slot.value as PtrVal).offLo < -next.frame.rspOffset
                ? topVal()
                : slot.value;
            if (idx >= 0) next.regs[idx] = restored;
            markWritten(next, idx);
          } else {
            if (idx >= 0) next.regs[idx] = topVal();
            markWritten(next, idx);
          }
          break;
        }
        case "setFlags": {
          flagsUpdated = true;
          if (stmt.spec.kind === "bmiUnary" && stmt.spec.op === "blsr" && insn.dstReg !== null) {
            const dIdx = archGprIndex(arch, insn.dstReg);
            const sub = stmt.spec.width === 32 ? "low32" : "full64";
            newFlags = dIdx >= 0 ? { kind: "zeroFlag", width: stmt.spec.width, sub, reg: dIdx } : null;
            break;
          }
          if (stmt.spec.kind === "bitscan") {
            if (
              insn.memAccess.length === 0 &&
              insn.srcReg !== null &&
              insn.dstReg !== null &&
              archGprIndex(arch, insn.srcReg) !== archGprIndex(arch, insn.dstReg)
            ) {
              newFlags = flagFactFromX64Spec(stmt.spec, tmpSrc, arch);
            } else {
              newFlags = null;
            }
            break;
          }
          newFlags = flagFactFromX64Spec(stmt.spec, tmpSrc, arch);
          break;
        }
        case "havocReg": {
          const reg = stmt.place.reg;
          if (archNormalizeReg(arch, reg) === profile.stackReg) {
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
          writtenRegs.push(reg);
          const idx = archGprIndex(arch, reg);
          // PAC/AUT re-sign the pointer but leave the register's role alone, so the untouched
          // link-register entry identity (`saved` x30) must survive for the callee-saved return
          // check, exactly as the existing verifier keeps it.
          if (idx >= 0 && insn.opClass === "pac" && archNormalizeReg(arch, reg) === "x30") {
            const cur = next.regs[idx] as RegVal;
            if (cur.tag === "saved" && cur.origReg === idx) {
              markWritten(next, idx);
              break;
            }
          }
          if (idx >= 0) {
            if ((insn.opName === "bsf" || insn.opName === "bsr") && insn.memAccess.length === 0 && insn.srcReg !== null) {
              const srcIdx = archGprIndex(arch, insn.srcReg);
              const srcVal = srcIdx >= 0 ? (state.regs[srcIdx] as RegVal) : topVal();
              const w: NonZeroWidth = insn.opWidth === 16 ? 16 : insn.opWidth === 32 ? 32 : 64;
              const srcNz = effectiveNonZeroWidth(srcVal);
              if (srcNz !== undefined && srcNz <= w) {
                writeReg(next, reg, insn.dstSubReg, intVal(0, w - 1, null, null), arch);
              } else {
                // When the source may be zero, AMD preserves the destination (including upper
                // 32 bits) and Intel leaves it undefined, so 32-bit bsf/bsr must not claim
                // zero-extension through low-32 write handling.
                next.regs[idx] = topVal();
                markWritten(next, idx);
              }
            } else {
              next.regs[idx] = topVal();
              markWritten(next, idx);
            }
          }
          break;
        }
        case "havocFlags": {
          flagsUpdated = true;
          if (
            (insn.opName === "bsf" || insn.opName === "bsr") &&
            insn.memAccess.length === 0 &&
            insn.srcReg !== null &&
            insn.dstReg !== null
          ) {
            const srcIdx = archGprIndex(arch, insn.srcReg);
            const dstIdx = archGprIndex(arch, insn.dstReg);
            if (srcIdx >= 0 && srcIdx !== dstIdx) {
              newFlags = {
                kind: "zeroFlag",
                width: insn.opWidth === 16 ? 16 : insn.opWidth === 32 ? 32 : 64,
                sub: insn.srcSubReg ?? "full64",
                reg: srcIdx,
              };
              break;
            }
          }
          newFlags = null;
          break;
        }
        case "havocMem": {
          if (stmt.access.kind !== "read") {
            recordLocalStackWriteAccess(next, stmt.access, 0, null, profile, arch, state);
          }
          break;
        }
        case "touch":
        case "sideEffect":
        case "branch":
        case "branchIndirect":
        case "jcc":
        case "call":
          break;
        case "ret": {
          const retViolation = checkReturnDiscipline(next, insn, profile, arch);
          if (retViolation !== null) return { ok: false, violation: retViolation };
          break;
        }
        case "repneScasb": {
          const rdiI = archGprIndex(arch, "rdi");
          const rcxI = archGprIndex(arch, "rcx");
          if (rdiI >= 0) next.regs[rdiI] = topVal();
          if (rcxI >= 0) next.regs[rcxI] = topVal();
          writtenRegs.push("rdi", "rcx");
          flagsUpdated = true;
          newFlags = null;
          break;
        }
        case "divU64": {
          const raxI = archGprIndex(arch, "rax");
          const rdxI = archGprIndex(arch, "rdx");
          if (raxI >= 0) next.regs[raxI] = topVal();
          if (rdxI >= 0) next.regs[rdxI] = topVal();
          writtenRegs.push("rax", "rdx");
          flagsUpdated = true;
          newFlags = null;
          break;
        }
        case "mulWide":
        case "divWide": {
          const raxI = archGprIndex(arch, "rax");
          if (raxI >= 0) next.regs[raxI] = topVal();
          writtenRegs.push("rax");
          if (stmt.width !== 8) {
            const rdxI = archGprIndex(arch, "rdx");
            if (rdxI >= 0) next.regs[rdxI] = topVal();
            writtenRegs.push("rdx");
          }
          flagsUpdated = true;
          newFlags = null;
          break;
        }
        case "nop":
          break;
      }
    }

    if (insn.opClass === "syscall") {
      const sysViolation = applySyscallMemoryEffect(state, next, insn, arch, allowedSyscalls, callSiteEnv);
      if (sysViolation !== null) return { ok: false, violation: sysViolation };
    }

    const fpRefusalX64 = updateFpAnchorForInsn(next.frame, insn, profile, arch);
    if (fpRefusalX64 === "fp-modified-while-aligned") {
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
    applySimdSaveRestore(next, insn, profile, arch, 0);

    // Update flags: preserve existing FlagFact unless overwritten or clobbered by written regs.
    if (
      insn.opName === "add" &&
      insn.opWidth === 64 &&
      insn.srcReg === null &&
      insn.dstReg !== null &&
      insn.dstReg !== profile.stackReg &&
      insn.memAccess.length === 0 &&
      insn.dstSubReg !== "high8" &&
      insn.immediate !== null &&
      insn.immediate < 0 &&
      insn.immediate >= -MAX_TRACKED
    ) {
      const zIdx = archGprIndex(arch, insn.dstReg);
      next.flags = zIdx >= 0 ? { kind: "zeroFlag", width: 64, sub: "full64", reg: zIdx } : null;
    } else if (flagsUpdated) {
      next.flags = newFlags;
    } else if (next.flags !== null) {
      for (const w of writtenRegs) {
        const idx = archGprIndex(arch, w);
        if (idx >= 0 && flagsMention(next.flags, idx)) {
          next.flags = null;
          break;
        }
      }
    }

    const wMask = regMask(writtenRegs, arch);
    syncWalks(state, next, insn, wMask, arch);
    syncRegRelations(state, next, insn, wMask, arch);
    establishWalks(next, profile, arch, walkHints);
    propagateNonEscapingTaint(state, next, insn, profile, arch);

    return { ok: true, state: normalizeState(next) };
  };
}

function evalArm64IrExpr(
  state: FlowState,
  tmps: Map<number, RegVal>,
  tmpSrc: Map<number, Arm64Expr>,
  expr: Arm64Expr,
  insn: DecodedInsn,
  profile: LeafProfile,
  arch: ArchDescriptor,
): RegVal {
  switch (expr.kind) {
    case "const": {
      const v = u64ToTrackedNonNeg(expr.value);
      if (v !== null) return intVal(v, v, null, null, pow2AlignOfConst(v) ?? undefined);
      const sv = u64ToSafeSigned(expr.value);
      if (sv !== null && sv < 0) {
        if (expr.width === 32 && sv >= SINT32_MIN) return sintVal(32, sv, sv);
        if (expr.width === 64 && sv >= SINT64_MIN) return sintVal(64, sv, sv);
      }
      return topVal();
    }
    case "reg": {
      const norm = archNormalizeReg(arch, expr.place.reg);
      if (norm === "xzr") return intVal(0, 0, null, null, MAX_ALIGN);
      if (norm === arch.stackReg && expr.place.width === 64) {
        if (state.frame.dynamicAlign !== undefined) return topVal();
        return stackPtrVal(state.frame, -state.frame.rspOffset, -state.frame.rspOffset, arch);
      }
      const idx = archGprIndex(arch, norm);
      if (idx < 0) return topVal();
      const held = state.regs[idx] as RegVal;
      if (expr.place.width === 32) {
        if (isSInt(held) && held.width === 32) return held;
        const nz = effectiveNonZeroWidth(held);
        const nz32: NonZeroWidth | undefined = nz !== undefined && nz <= 32 ? nz : undefined;
        if (isInt(held) && held.hi > 0xffffffff) return topVal(nz32);
        if (held.tag === "top") return topVal(nz32);
      } else if (isSInt(held) && held.width === 32) {
        return topVal();
      }
      return held;
    }
    case "tmp":
      return tmps.get(expr.id) ?? topVal();
    case "load": {
      if (!expr.addr.pcRelative && !expr.signed && (expr.width === 8 || expr.width === 4 || expr.width === 2 || expr.width === 1)) {
        const dispDelta = insn.writeback === "pre" && expr.addr.base === profile.stackReg ? -insn.stackDelta : 0;
        const memAcc: MemAccess = {
          kind: "read",
          base: expr.addr.base,
          index: expr.addr.index,
          scale: expr.addr.scale,
          disp: expr.addr.disp,
          width: expr.width,
          ripRelative: false,
          indexSigned32: expr.addr.indexExtend === "sxtw",
        };
        const resolved = resolveLocalStackAccess(state, memAcc, dispDelta, profile, arch);
        if (resolved !== null && (resolved.kind === "exact_direct" || resolved.kind === "exact_indirect")) {
          if (
            resolved.kind === "exact_direct" &&
            state.frame.dynamicAlign === undefined &&
            state.frame.callerSlots !== undefined &&
            resolved.disp >= state.frame.rspOffset
          ) {
            const entryOff = resolved.disp - state.frame.rspOffset;
            const cs = state.frame.callerSlots.get(entryOff);
            if (cs !== undefined && cs.initialized) {
              const loaded = expr.width === 8 ? cs.value : sanitizeSpillValue(cs.value, expr.width);
              if (loaded !== null) return loaded;
            }
          }
          const valid =
            resolved.kind === "exact_direct"
              ? isTrackableStackInterval(resolved.range.lo, resolved.range.hi, activeFrameOffset(state.frame), profile.redZoneBytes)
              : state.frame.dynamicAlign === undefined && isInLiveStackFrame(resolved.range.lo, resolved.range.hi, state.frame.rspOffset);
          if (valid) {
            if (expr.width === 8) {
              const rawSlot = activeFrameSlots(state.frame).get(resolved.range.hi);
              if (rawSlot !== undefined && rawSlot.kind === "savedReg") {
                return { tag: "saved", origReg: rawSlot.origReg };
              }
            }
            const spilled = readFrameSpillInterval(state.frame, resolved.range.lo, resolved.range.hi);
            if (spilled !== null) return spilled;
          }
        }
      }
      if (!expr.signed) {
        if (expr.width === 1) return intVal(0, 255, null, null);
        if (expr.width === 2) return intVal(0, 65535, null, null);
      }
      return topVal();
    }
    case "vecExtractGpr": {
      if (insn.opName === "umov" && !expr.signed) {
        if (expr.size === 0) return intVal(0, 255, null, null);
        if (expr.size === 1) return intVal(0, 65535, null, null);
        if (expr.size === 2) return intVal(0, 0xffffffff, null, null);
      }
      return topVal();
    }
    case "pcAddr":
      return topVal();
    case "unop": {
      if (expr.op === "clz") {
        const w: 32 | 64 = expr.width === 32 ? 32 : 64;
        const sv = evalArm64IrExpr(state, tmps, tmpSrc, expr.x, insn, profile, arch);
        const srcNz = effectiveNonZeroWidth(sv);
        return intVal(0, srcNz !== undefined && srcNz <= w ? w - 1 : w, null, null);
      }
      if (expr.op === "cls") return intVal(0, expr.width, null, null);
      if (expr.op === "rbit") {
        const w: 32 | 64 = expr.width === 32 ? 32 : 64;
        const sv = evalArm64IrExpr(state, tmps, tmpSrc, expr.x, insn, profile, arch);
        const srcNz = effectiveNonZeroWidth(sv);
        return srcNz !== undefined && srcNz <= w ? topVal(w) : topVal();
      }
      return topVal();
    }
    case "binop": {
      const av = evalArm64IrExpr(state, tmps, tmpSrc, expr.a, insn, profile, arch);
      const bv = evalArm64IrExpr(state, tmps, tmpSrc, expr.b, insn, profile, arch);
      const bw: SIntWidth = expr.width === 32 ? 32 : 64;
      switch (expr.op) {
        case "add":
          if (expr.width === 64 && isPtr(av) && isInt(bv)) {
            return addPtrAndInt(state, av, bv, arch);
          }
          if (expr.width === 64 && isInt(av) && isPtr(bv)) {
            return addPtrAndInt(state, bv, av, arch);
          }
          return addIntVals(av, bv, false, bw);
        case "sub": {
          if (expr.width === 64 && isPtr(av) && isInt(bv) && bv.lo === bv.hi) return shiftRegVal(av, -bv.lo);
          if (expr.width === 64 && isPtr(av) && isPtr(bv)) return subPtrs(state, av, bv, arch);
          const srcA = expr.a.kind === "tmp" ? (tmpSrc.get(expr.a.id) ?? expr.a) : expr.a;
          const srcB = expr.b.kind === "tmp" ? (tmpSrc.get(expr.b.id) ?? expr.b) : expr.b;
          const regOk =
            (expr.width === 64 || expr.width === 32) &&
            srcA.kind === "reg" &&
            srcB.kind === "reg" &&
            !insn.operandModifier;
          const aIdx = regOk ? archGprIndex(arch, archNormalizeReg(arch, srcA.place.reg)) : -1;
          const bIdx = regOk ? archGprIndex(arch, archNormalizeReg(arch, srcB.place.reg)) : -1;
          return subBoundedIntVals(state, av, bv, aIdx, bIdx, bw);
        }
        case "and": {
          const srcB = expr.b.kind === "tmp" ? (tmpSrc.get(expr.b.id) ?? expr.b) : expr.b;
          const rawB = srcB.kind === "const" ? u64ToSafeSigned(srcB.value) : null;
          if (expr.width === 64 && rawB !== null && rawB < 0 && isPtr(av)) {
            return andPtrNegPow2Mask(av, rawB);
          }
          if (rawB !== null && isInt(av)) {
            const rounded = andMaskRounding(av, rawB, MAX_TRACKED);
            return intVal(rounded.lo, rounded.hi, rounded.minMinusLen, rounded.maxMinusLen, rounded.align);
          }
          if (isInt(bv) && bv.lo === bv.hi && bv.lo >= 0) {
            const hi = isInt(av) && av.hi < bv.lo ? av.hi : bv.lo;
            return intVal(0, hi <= MAX_TRACKED ? hi : MAX_TRACKED, null, isInt(av) ? av.maxMinusLen : null);
          }
          if (isInt(av) && isInt(bv)) return intVal(0, av.hi < bv.hi ? av.hi : bv.hi, null, null);
          return topVal();
        }
        case "orr":
          return evalBitwiseOr(av, bv);
        case "eor":
          return evalBitwiseXor(av, bv);
        case "lsl":
          if (isInt(av) && isInt(bv) && bv.lo === bv.hi) {
            return shiftLeftInt(av, bv.lo & (expr.width === 64 ? 63 : 31), expr.width);
          }
          return topVal();
        case "lsr": {
          const srcB = expr.b.kind === "tmp" ? (tmpSrc.get(expr.b.id) ?? expr.b) : expr.b;
          if (
            (expr.width === 32 || expr.width === 64) &&
            isInt(bv) &&
            bv.lo === bv.hi &&
            srcB.kind === "const"
          ) {
            return shrConstVal(av, bv.lo, expr.width === 32 ? 32 : 64);
          }
          if (isInt(av) && av.lo >= 0 && isInt(bv) && bv.lo === bv.hi && bv.lo >= 0 && bv.lo < expr.width) {
            const d = Math.pow(2, bv.lo);
            return intVal(Math.floor(av.lo / d), Math.floor(av.hi / d), null, null);
          }
          return topVal();
        }
        case "asr": {
          const signMax = expr.width === 32 ? 0x7fffffff : MAX_TRACKED;
          if (isInt(av) && av.lo >= 0 && av.hi <= signMax && isInt(bv) && bv.lo === bv.hi && bv.lo >= 0 && bv.lo < expr.width) {
            const d = Math.pow(2, bv.lo);
            return intVal(Math.floor(av.lo / d), Math.floor(av.hi / d), null, null);
          }
          return topVal();
        }
        case "ror": {
          const count = isInt(bv) && bv.lo === bv.hi ? bv.lo & (expr.width === 64 ? 63 : 31) : null;
          return evalArm64Ror(av, count, expr.width);
        }
        case "mul":
          return mulIntVals(av, bv);
        case "udiv":
          if (isInt(av) && isInt(bv) && bv.lo >= 1) return intVal(0, Math.floor(av.hi / bv.lo), null, null);
          return topVal();
        default:
          return topVal();
      }
    }
    case "madd": {
      const m1 = evalArm64IrExpr(state, tmps, tmpSrc, expr.mul1, insn, profile, arch);
      const m2 = evalArm64IrExpr(state, tmps, tmpSrc, expr.mul2, insn, profile, arch);
      const acc = evalArm64IrExpr(state, tmps, tmpSrc, expr.acc, insn, profile, arch);
      if (!expr.negate) {
        const prod = mulIntVals(m1, m2);
        if (isInt(prod)) {
          if (isInt(acc) && acc.hi <= MAX_TRACKED - prod.hi) {
            return intVal(acc.lo + prod.lo, acc.hi + prod.hi, null, null, gcdAlign(acc.align, prod.align));
          }
          if (expr.width === 64 && isPtr(acc) && !acc.nullable) {
            return addPtrAndInt(state, acc, prod, arch);
          }
        }
      }
      return topVal();
    }
    case "mulLong":
      return topVal();
    case "shiftMod":
      return applyArm64Modifier(
        evalArm64IrExpr(state, tmps, tmpSrc, expr.x, insn, profile, arch),
        { kind: "shift", shift: expr.shift, amount: expr.amount },
        expr.width,
      );
    case "extMod":
      return applyArm64Modifier(
        evalArm64IrExpr(state, tmps, tmpSrc, expr.x, insn, profile, arch),
        { kind: "extend", extend: expr.extend, amount: expr.amount },
        expr.width,
      );
    case "zext": {
      const xv = evalArm64IrExpr(state, tmps, tmpSrc, expr.x, insn, profile, arch);
      const lim = widthMask(expr.fromWidth);
      if (isInt(xv) && xv.lo >= 0 && xv.hi <= lim) return xv;
      return lim <= MAX_TRACKED ? intVal(0, lim, null, null) : topVal();
    }
    case "sext": {
      const xv = evalArm64IrExpr(state, tmps, tmpSrc, expr.x, insn, profile, arch);
      if (expr.fromWidth === 32 && expr.toWidth === 64) {
        return sext32To64Val(xv);
      }
      return topVal();
    }
    case "bitfield": {
      const xv = evalArm64IrExpr(state, tmps, tmpSrc, expr.src, insn, profile, arch);
      if (expr.op === "ubfm") {
        return expr.imms >= expr.immr
          ? evalArm64Ubfx(xv, expr.immr, expr.imms - expr.immr + 1, expr.width)
          : evalArm64Ubfiz(xv, expr.width - expr.immr, expr.imms + 1, expr.width);
      }
      if (expr.op === "sbfm") {
        return expr.imms >= expr.immr
          ? evalArm64Sbfx(xv, expr.immr, expr.imms - expr.immr + 1, expr.width)
          : evalArm64Sbfiz(xv, expr.width - expr.immr, expr.imms + 1, expr.width);
      }
      const dv = evalArm64IrExpr(state, tmps, tmpSrc, expr.dst, insn, profile, arch);
      return expr.imms >= expr.immr
        ? evalArm64Bfxil(dv, xv, expr.immr, expr.imms - expr.immr + 1, expr.width)
        : evalArm64Bfi(dv, xv, expr.width - expr.immr, expr.imms + 1, expr.width);
    }
    case "extr": {
      const hiV = evalArm64IrExpr(state, tmps, tmpSrc, expr.hi, insn, profile, arch);
      const loV = evalArm64IrExpr(state, tmps, tmpSrc, expr.lo, insn, profile, arch);
      return evalArm64Extr(hiV, loV, expr.lsb, expr.width);
    }
    case "movk":
      return topVal();
    case "csel": {
      if (expr.op === "csinc" && expr.ifTrue.kind === "const" && expr.ifFalse.kind === "const") {
        return intVal(0, 1, null, null);
      }
      if (expr.op === "csel") {
        const trueState = state.flags !== null ? refineOnBranch(state, expr.cc, true) : state;
        const falseState = state.flags !== null ? refineOnBranch(state, negateCondition(expr.cc), true) : state;
        const tv = trueState === null ? null : evalArm64IrExpr(trueState, tmps, tmpSrc, expr.ifTrue, insn, profile, arch);
        const fv = falseState === null ? null : evalArm64IrExpr(falseState, tmps, tmpSrc, expr.ifFalse, insn, profile, arch);
        if (tv !== null && fv !== null) return sanitizeMultiBasePtr(state, joinVal(tv, fv), arch);
        if (tv !== null) return tv;
        if (fv !== null) return fv;
        return topVal();
      }
      if (expr.op === "csinc") {
        const trueState = state.flags !== null ? refineOnBranch(state, expr.cc, true) : state;
        const falseState = state.flags !== null ? refineOnBranch(state, negateCondition(expr.cc), true) : state;
        const tv = trueState === null ? null : evalArm64IrExpr(trueState, tmps, tmpSrc, expr.ifTrue, insn, profile, arch);
        const fv =
          falseState === null
            ? null
            : shiftRegVal(evalArm64IrExpr(falseState, tmps, tmpSrc, expr.ifFalse, insn, profile, arch), 1);
        if (tv !== null && fv !== null) return sanitizeMultiBasePtr(state, joinVal(tv, fv), arch);
        if (tv !== null) return tv;
        if (fv !== null) return fv;
        return topVal();
      }
      return topVal();
    }
  }
}

function cmpOpArm64(expr: Arm64Expr, tmpSrc: Map<number, Arm64Expr>, arch: ArchDescriptor): CmpOperand | null {
  const e = expr.kind === "tmp" ? (tmpSrc.get(expr.id) ?? expr) : expr;
  if (e.kind === "reg") {
    const idx = archGprIndex(arch, e.place.reg);
    if (idx < 0) return null;
    return { kind: "reg", reg: idx, sub: e.place.width === 32 ? "low32" : "full64" };
  }
  if (e.kind === "const") {
    const v = u64ToSafeSigned(e.value);
    if (v !== null && v >= 0 && v <= MAX_TRACKED) return { kind: "imm", val: v, signedVal: v };
  }
  return null;
}

function flagFactFromArm64Spec(
  spec: Arm64FlagSpec,
  insn: DecodedInsn,
  tmpSrc: Map<number, Arm64Expr>,
  arch: ArchDescriptor,
): FlagFact | null {
  if (spec.kind === "sub" && spec.summary === "cmp") {
    const lhs = cmpOpArm64(spec.lhs, tmpSrc, arch);
    const rhs = cmpOpArm64(spec.rhs, tmpSrc, arch);
    if (lhs !== null && rhs !== null) return { kind: "cmp", lhs, rhs, width: spec.width };
  }
  if ((spec.kind === "add" || spec.kind === "sub" || spec.kind === "logic") && spec.summary === "zero_only" && insn.dstReg !== null) {
    const idx = archGprIndex(arch, insn.dstReg);
    if (idx >= 0) {
      return { kind: "zeroFlag", reg: idx, width: spec.width, sub: spec.width === 32 ? "low32" : "full64" };
    }
  }
  if (spec.kind === "logic" && spec.summary === "test") {
    const r = spec.result;
    if (r.kind === "binop" && r.op === "and") {
      const lhs = cmpOpArm64(r.a, tmpSrc, arch);
      const rhs = cmpOpArm64(r.b, tmpSrc, arch);
      if (lhs !== null && rhs !== null && lhs.kind === "reg" && rhs.kind === "reg" && lhs.reg === rhs.reg) {
        return { kind: "testSelf", reg: lhs.reg, width: spec.width, sub: lhs.sub };
      }
      if (lhs !== null && rhs !== null && lhs.kind === "reg" && rhs.kind === "imm") {
        const m = rhs.val;
        if (isValidTestAlignMask(m, spec.width)) {
          return { kind: "testMask", width: spec.width, reg: lhs.reg, mask: m };
        }
      }
    }
  }
  return null;
}

/** Creates an ARM64 IR-backed `StepInsnFn` for `solveFlow` / `verifyStructure`. */
export function makeIrStepInsnArm64(liftedList: readonly LiftedArm64Insn[]): StepInsnFn {
  const byOffset = new Map<number, LiftedArm64Insn>();
  for (let i = 0; i < liftedList.length; i++) {
    const item = liftedList[i] as LiftedArm64Insn;
    byOffset.set(item.offset, item);
  }

  return function applyIrInsnArm64(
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
    const lifted = byOffset.get(insn.offset);
    if (lifted === undefined) {
      return { ok: false, violation: bad("undecodable", insn, "IR lifting", `missing lifted ARM64 IR at offset ${String(insn.offset)}`) };
    }

    if (insn.opClass === "call") {
      const target = callTargets === null ? undefined : callTargets.get(insn.offset);
      if (target === undefined) {
        return { ok: false, violation: bad("edge-out-of-range", insn, "call target", "direct call has no resolved pinned target") };
      }
      const called = applyCallContract(state, insn, target, profile, callerContract, callSiteEnv);
      if (called.ok === false) return { ok: false, violation: called.violation };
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
      return { ok: true, state: called.state };
    }

    const next = copyState(state);
    const tmps = new Map<number, RegVal>();
    const tmpSrc = new Map<number, Arm64Expr>();
    let flagsUpdated = false;
    let newFlags: FlagFact | null = null;
    const writtenRegs: string[] = [];

    // Enforce 64-bit 16-byte-aligned SP discipline (or x29-anchored alignment/restore) on ARM64 writes to `sp`.
    const isAnchoredSpOp =
      isFpRestoreMov(insn, profile, arch) ||
      (profile.maxLocalBytes > 0 && parseDynamicStackAlign(insn, profile, arch) !== null);
    for (const w of insn.writesRegs) {
      if (archNormalizeReg(arch, w) === profile.stackReg) {
        const narrowSpelling =
          (insn.dstReg !== null && insn.dstReg !== profile.stackReg && archNormalizeReg(arch, insn.dstReg) === profile.stackReg) ||
          (insn.srcReg !== null && insn.srcReg !== profile.stackReg && archNormalizeReg(arch, insn.srcReg) === profile.stackReg) ||
          ((insn.opName === "add" || insn.opName === "sub") && insn.opWidth !== 64);
        if (narrowSpelling) {
          return { ok: false, violation: bad("stack-imbalance", insn, "stack pointer", "sp may only be written at 64 bits; a narrow stack register truncates the stack address") };
        }
        const isFrameRestore = verifiedFramePtrRestoreOffset(state, insn, profile, arch) !== null;
        if (!isAnchoredSpOp && !isFrameRestore && (insn.stackDelta === 0 || insn.stackDelta % 16 !== 0)) {
          return { ok: false, violation: bad("stack-imbalance", insn, "stack pointer", `sp may only change by a 16-byte-aligned immediate or x29-anchored alignment/restore in profile ${profile.id}`) };
        }
      }
    }

    // Apply pre-index SP writeback before memory accesses; post-index after.
    const applySpDelta = (delta: number): Violation | null => {
      const err = applyStackDelta(next.frame, -delta, profile);
      if (err === null && delta > 0) {
        invalidateLocalStackAliasesBelowRsp(next);
      }
      return err === null ? null : stackRefusalViolation(err, insn, profile, arch);
    };

    if (insn.writeback === "pre" && insn.stackDelta !== 0) {
      const v = applySpDelta(insn.stackDelta);
      if (v !== null) return { ok: false, violation: v };
    }

    for (let i = 0; i < lifted.stmts.length; i++) {
      const stmt = lifted.stmts[i] as Arm64Stmt;
      switch (stmt.kind) {
        case "let":
          tmpSrc.set(stmt.id, stmt.expr);
          if (
            stmt.expr.kind === "binop" &&
            (stmt.expr.op === "sub" || stmt.expr.op === "eor" || stmt.expr.op === "and" || stmt.expr.op === "orr") &&
            (stmt.expr.width === 32 || stmt.expr.width === 64)
          ) {
            const ea = stmt.expr.a.kind === "tmp" ? tmpSrc.get(stmt.expr.a.id) : stmt.expr.a;
            const eb = stmt.expr.b.kind === "tmp" ? tmpSrc.get(stmt.expr.b.id) : stmt.expr.b;
            if (
              ea !== undefined &&
              eb !== undefined &&
              ea.kind === "reg" &&
              eb.kind === "reg" &&
              ea.place.reg === eb.place.reg &&
              ea.place.width === eb.place.width
            ) {
              if (stmt.expr.op === "sub" || stmt.expr.op === "eor") {
                tmps.set(stmt.id, intVal(0, 0, null, null, MAX_ALIGN));
              } else {
                tmps.set(stmt.id, evalArm64IrExpr(next, tmps, tmpSrc, ea, insn, profile, arch));
              }
              break;
            }
          }
          tmps.set(stmt.id, evalArm64IrExpr(next, tmps, tmpSrc, stmt.expr, insn, profile, arch));
          break;
        case "writeReg": {
          const reg = stmt.place.reg;
          if (reg === "xzr") break;
          writtenRegs.push(reg);
          if (reg === profile.stackReg) {
            if (isFpRestoreMov(insn, profile, arch)) {
              const err = applyFpRestore(next.frame);
              if (err !== null) return { ok: false, violation: stackRefusalViolation(err, insn, profile, arch) };
              invalidateLocalStackAliasesBelowRsp(next);
              break;
            }
            const dynAlignArm = parseDynamicStackAlign(insn, profile, arch);
            if (dynAlignArm !== null) {
              const err = applyDynamicStackAlign(next.frame, dynAlignArm, profile, arch);
              if (err !== null) return { ok: false, violation: stackRefusalViolation(err, insn, profile, arch) };
              break;
            }
            if (insn.writeback === "none" && insn.stackDelta !== 0) {
              const v = applySpDelta(insn.stackDelta);
              if (v !== null) return { ok: false, violation: v };
            } else {
              const restoreOff = verifiedFramePtrRestoreOffset(next, insn, profile, arch);
              if (restoreOff !== null) {
                const err = applyFramePtrRestore(next, restoreOff, profile, arch);
                if (err !== null) {
                  return { ok: false, violation: bad("stack-imbalance", insn, "stack frame", "stack frame restore violates budget") };
                }
              }
            }
            break;
          }
          const v = evalArm64IrExpr(next, tmps, tmpSrc, stmt.value, insn, profile, arch);
          writeReg(next, reg, stmt.place.width === 32 ? "low32" : "full64", v, arch);
          break;
        }
        case "store": {
          if (!stmt.addr.pcRelative) {
            const dispDelta = insn.writeback === "pre" && stmt.addr.base === profile.stackReg ? -insn.stackDelta : 0;
            const memAcc: MemAccess = {
              kind: "write",
              base: stmt.addr.base,
              index: stmt.addr.index,
              scale: stmt.addr.scale,
              disp: stmt.addr.disp,
              width: stmt.width,
              ripRelative: false,
              indexSigned32: stmt.addr.indexExtend === "sxtw",
            };
            const raw = evalArm64IrExpr(next, tmps, tmpSrc, stmt.value, insn, profile, arch);
            const sv = sanitizeSpillValue(raw, stmt.width);
            const rawValExpr = stmt.value.kind === "tmp" ? tmpSrc.get(stmt.value.id) : stmt.value;
            const armStoreTainted =
              rawValExpr !== undefined &&
              rawValExpr.kind === "reg" &&
              regIsNonEscaping(state, rawValExpr.place.reg, arch);
            if (sv !== null && sv.tag === "saved" && next.frame.dynamicAlign === undefined) {
              const res = resolveLocalStackAccess(next, memAcc, dispDelta, profile, arch, state);
              if (res !== null && (res.kind === "exact_direct" || res.kind === "exact_indirect")) {
                invalidateLocalStackAliasesInDepthRange(next, res.range.lo, res.range.hi);
              }
            }
            recordLocalStackWriteAccess(next, memAcc, dispDelta, sv, profile, arch, state, armStoreTainted);
          }
          break;
        }
        case "writeVec":
        case "loadVecMulti":
          break;
        case "storeVec": {
          if (!stmt.addr.pcRelative) {
            const dispDelta = insn.writeback === "pre" && stmt.addr.base === profile.stackReg ? -insn.stackDelta : 0;
            const memAcc: MemAccess = {
              kind: "write",
              base: stmt.addr.base,
              index: stmt.addr.index,
              scale: stmt.addr.scale,
              disp: stmt.addr.disp,
              width: stmt.bytes,
              ripRelative: false,
              indexSigned32: stmt.addr.indexExtend === "sxtw",
            };
            recordLocalStackWriteAccess(next, memAcc, dispDelta, null, profile, arch, state);
          }
          break;
        }
        case "storeVecMulti": {
          if (!stmt.addr.pcRelative) {
            const dispDelta = insn.writeback === "pre" && stmt.addr.base === profile.stackReg ? -insn.stackDelta : 0;
            const memAcc: MemAccess = {
              kind: "write",
              base: stmt.addr.base,
              index: stmt.addr.index,
              scale: stmt.addr.scale,
              disp: stmt.addr.disp,
              width: stmt.nregs * stmt.bytesPerReg,
              ripRelative: false,
              indexSigned32: stmt.addr.indexExtend === "sxtw",
            };
            recordLocalStackWriteAccess(next, memAcc, dispDelta, null, profile, arch, state);
          }
          break;
        }
        case "havocMem": {
          if (stmt.access.kind !== "read") {
            const dispDelta =
              insn.writeback === "pre" &&
              stmt.access.base !== null &&
              archNormalizeReg(arch, stmt.access.base) === profile.stackReg
                ? -insn.stackDelta
                : 0;
            recordLocalStackWriteAccess(next, stmt.access, dispDelta, null, profile, arch, state);
          }
          break;
        }
        case "setFlags":
          flagsUpdated = true;
          newFlags = flagFactFromArm64Spec(stmt.spec, insn, tmpSrc, arch);
          break;
        case "havocReg": {
          const reg = stmt.place.reg;
          writtenRegs.push(reg);
          const idx = archGprIndex(arch, reg);
          // PAC/AUT re-sign the pointer but leave the register's role alone, so the untouched
          // link-register entry identity (`saved` x30) survives for the callee-saved return
          // check, exactly as the existing verifier keeps it.
          if (idx >= 0 && insn.opClass === "pac" && archNormalizeReg(arch, reg) === "x30") {
            const cur = next.regs[idx] as RegVal;
            if (cur.tag === "saved" && cur.origReg === idx) {
              markWritten(next, idx);
              break;
            }
          }
          if (idx >= 0) {
            // Post/pre-indexed NEON/FP load/store (`ld1 {v0.16b}, [x0], #16`, `ldr q0, [x0], #16`):
            // the vector register is havoc'd, while the base pointer advances by exact `insn.immediate`.
            const memBase = insn.memAccess.length > 0 ? insn.memAccess[0]!.base : null;
            if (
              (insn.writeback === "pre" || insn.writeback === "post") &&
              memBase !== null &&
              archNormalizeReg(arch, memBase) === reg &&
              insn.immediate !== null
            ) {
              writeReg(next, reg, "full64", shiftRegVal(next.regs[idx] as RegVal, insn.immediate), arch);
            } else {
              next.regs[idx] = topVal();
              markWritten(next, idx);
            }
          }
          void ARM64_CALLEE_SAVED_SIMD;
          break;
        }
        case "havocFlags":
          flagsUpdated = true;
          newFlags = null;
          break;
        case "ret": {
          const retViolation = checkReturnDiscipline(next, insn, profile, arch);
          if (retViolation !== null) return { ok: false, violation: retViolation };
          break;
        }
        case "sideEffect": {
          // Linux AArch64 `svc #0` overwrites `x0` with the syscall return value / -errno
          // and invalidates pre-syscall flag facts.
          if (insn.opClass === "syscall") {
            const sysViolation = applySyscallMemoryEffect(state, next, insn, arch, allowedSyscalls, callSiteEnv);
            if (sysViolation !== null) return { ok: false, violation: sysViolation };
            const x0Idx = archGprIndex(arch, "x0");
            if (x0Idx >= 0) {
              next.regs[x0Idx] = topVal();
              markWritten(next, x0Idx);
              writtenRegs.push("x0");
            }
            flagsUpdated = true;
            newFlags = null;
          }
          break;
        }
        default:
          break;
      }
    }

    const dispDeltaArm =
      insn.writeback === "pre" &&
      insn.memAccess.length > 0 &&
      !insn.memAccess[0]!.ripRelative &&
      insn.memAccess[0]!.base !== null &&
      insn.memAccess[0]!.index === null &&
      archNormalizeReg(arch, insn.memAccess[0]!.base) === profile.stackReg
        ? -insn.stackDelta
        : 0;
    applySimdSaveRestore(next, insn, profile, arch, dispDeltaArm);

    if (insn.writeback === "post" && insn.stackDelta !== 0) {
      const v = applySpDelta(insn.stackDelta);
      if (v !== null) return { ok: false, violation: v };
    }

    const fpRefusalArm = updateFpAnchorForInsn(next.frame, insn, profile, arch);
    if (fpRefusalArm === "fp-modified-while-aligned") {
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

    if (flagsUpdated) {
      next.flags = newFlags;
    } else if (next.flags !== null) {
      for (const w of writtenRegs) {
        const idx = archGprIndex(arch, w);
        if (idx >= 0 && flagsMention(next.flags, idx)) {
          next.flags = null;
          break;
        }
      }
    }

    const wMask = regMask(writtenRegs, arch);
    syncWalks(state, next, insn, wMask, arch);
    syncRegRelations(state, next, insn, wMask, arch);
    establishWalks(next, profile, arch, walkHints);
    propagateNonEscapingTaint(state, next, insn, profile, arch);

    return { ok: true, state: normalizeState(next) };
  };
}
