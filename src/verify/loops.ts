/**
 * Loop termination certification.
 *
 * A loop is accepted only when all five conditions hold for some induction register:
 * exactly one write to it in the body, an update that dominates the back edge, a
 * nonzero constant step, no wrap or underflow at the update, and a bounded ranking
 * measure on the back edge. The last condition is visible in the domain: an unguarded
 * counter grows past the profile's widening cap and becomes `top`, so the proof cannot
 * be made.
 */
import { DEFAULT_ARCH, archById, archGprIndex, archNormalizeReg, type ArchDescriptor } from "../arch/descriptor.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import { callWritesRegs, type CallTarget } from "./calls.ts";
import { dominates, type Cfg, type NaturalLoop, type Violation } from "./cfg.ts";
import {
  MAX_TRACKED,
  effectiveNonZeroWidth,
  findRegDiff,
  isInt,
  isPtr,
  isSInt,
  ptrIsAmbiguous,
  sintMax,
  sintMin,
  type FlowState,
  type PtrVal,
  type RegVal,
} from "./domain.ts";
import { applyArm64Modifier, applyInsn, refineOnInsnBranch } from "./transfer.ts";
import type { LeafProfile } from "./isa-profile.ts";

export type LoopVerdict =
  | { ok: true; loops: number; osBlockingCallees: string[] }
  | { ok: false; violation: Violation };

export type LoopBoundsVerdict =
  | { ok: true; headerBounds: Map<number, number> }
  | { ok: false; code: string; message: string; offset: number | null; bytesHex: string | null };

type Step = {
  sign: 1 | -1;
  delta: number | null;
  checkedBounds: boolean;
  bitmaskDrain?: boolean;
  bitmaskWidth?: 32 | 64;
  shiftDrainWidth?: 32 | 64;
  shiftDrainEff?: number;
  udivWidth?: 32 | 64;
  udivMinDivisor?: number;
  minAbsDelta?: number;
  lslShift?: number;
  constTarget?: number;
  ptrBase?: string;
};

function isSingleBasePtr(value: RegVal): value is PtrVal {
  return isPtr(value) && !value.nullable && !ptrIsAmbiguous(value);
}

type Refusal = { code: string; offset: number; bytesHex: string; message: string };

function refuse(insn: DecodedInsn, message: string): Refusal {
  return { code: "non-monotone-back-edge", offset: insn.offset, bytesHex: insn.bytesHex, message };
}

function readRegForLoop(state: FlowState, name: string | null, arch: ArchDescriptor): RegVal {
  if (name === null) return { tag: "top" };
  if (arch.id === "linux-aarch64" && (name === "xzr" || name === "wzr")) {
    return { tag: "int", lo: 0, hi: 0, minMinusLen: null, maxMinusLen: null, align: 1 };
  }
  const idx = archGprIndex(arch, name);
  if (idx < 0 || idx >= state.regs.length) return { tag: "top" };
  const val = state.regs[idx] as RegVal;
  if (name.startsWith("w") && isInt(val) && val.hi > 0xffffffff) {
    return { tag: "int", lo: 0, hi: 0xffffffff, minMinusLen: null, maxMinusLen: null, align: 1 };
  }
  return val;
}

function arm64DirectStep(
  insn: DecodedInsn,
  state: FlowState,
  regIdx: number,
  expectedDstIdx: number,
  arch: ArchDescriptor,
): Step | null {
  const value = state.regs[regIdx] as RegVal;
  // Pre/post-indexed load/store writeback on a single-provenance pointer (`ldr/str/ldp/stp`).
  if (
    expectedDstIdx === regIdx &&
    (insn.writeback === "pre" || insn.writeback === "post") &&
    insn.memAccess.length > 0 &&
    insn.immediate !== null &&
    insn.immediate !== 0 &&
    Math.abs(insn.immediate) <= 4096
  ) {
    const first = insn.memAccess[0]!;
    if (
      first.base !== null &&
      archGprIndex(arch, first.base) === regIdx &&
      (insn.dstReg === null || archGprIndex(arch, insn.dstReg) !== regIdx) &&
      isSingleBasePtr(value)
    ) {
      const d = insn.immediate;
      if (d > 0 && value.offHi + d <= MAX_TRACKED) {
        return { sign: 1, delta: d, checkedBounds: true, minAbsDelta: d, ptrBase: value.base };
      }
      if (d < 0 && value.offLo + d >= 0) {
        return { sign: -1, delta: d, checkedBounds: true, minAbsDelta: -d, ptrBase: value.base };
      }
    }
    return null;
  }
  if (insn.memAccess.length > 0 || insn.dstReg === null || archGprIndex(arch, insn.dstReg) !== expectedDstIdx) {
    return null;
  }
  if (isSingleBasePtr(value)) {
    if (insn.opWidth !== 64) {
      return null;
    }
    const imm = insn.immediate;
    if (
      insn.srcReg !== null &&
      archGprIndex(arch, insn.srcReg) === regIdx &&
      insn.srcReg2 === null &&
      !insn.operandModifier &&
      imm !== null &&
      imm !== 0 &&
      Math.abs(imm) <= 4096
    ) {
      const d =
        insn.opName === "add" || insn.opName === "adds"
          ? imm
          : insn.opName === "sub" || insn.opName === "subs"
            ? -imm
            : 0;
      if (d > 0 && value.offHi + d <= MAX_TRACKED) {
        return { sign: 1, delta: d, checkedBounds: true, minAbsDelta: d, ptrBase: value.base };
      }
      if (d < 0 && value.offLo + d >= 0) {
        return { sign: -1, delta: d, checkedBounds: true, minAbsDelta: -d, ptrBase: value.base };
      }
      return null;
    }
    if (insn.srcReg !== null && insn.srcReg2 !== null) {
      if (archGprIndex(arch, insn.srcReg) === regIdx) {
        if (insn.operandModifier && (insn.src2Modifier === undefined || insn.src2Modifier === null)) {
          return null;
        }
        const rhs = applyArm64Modifier(readRegForLoop(state, insn.srcReg2, arch), insn.src2Modifier, 64);
        if (!isInt(rhs) || rhs.lo < 1) {
          return null;
        }
        if ((insn.opName === "add" || insn.opName === "adds") && value.offHi + rhs.hi <= MAX_TRACKED) {
          return { sign: 1, delta: null, checkedBounds: true, minAbsDelta: rhs.lo, ptrBase: value.base };
        }
        if ((insn.opName === "sub" || insn.opName === "subs") && value.offLo - rhs.hi >= 0) {
          return { sign: -1, delta: null, checkedBounds: true, minAbsDelta: rhs.lo, ptrBase: value.base };
        }
        return null;
      }
      if (
        !insn.operandModifier &&
        (insn.opName === "add" || insn.opName === "adds") &&
        archGprIndex(arch, insn.srcReg2) === regIdx
      ) {
        const rhs = readRegForLoop(state, insn.srcReg, arch);
        if (isInt(rhs) && rhs.lo >= 1 && value.offHi + rhs.hi <= MAX_TRACKED) {
          return { sign: 1, delta: null, checkedBounds: true, minAbsDelta: rhs.lo, ptrBase: value.base };
        }
      }
    }
    return null;
  }
  if (isSInt(value)) {
    if (insn.opWidth !== value.width || insn.srcReg === null || archGprIndex(arch, insn.srcReg) !== regIdx) {
      return null;
    }
    const imm = insn.immediate;
    if (insn.srcReg2 === null && !insn.operandModifier && imm !== null && imm !== 0 && Math.abs(imm) <= 4096) {
      const d = insn.opName === "add" || insn.opName === "adds" ? imm : insn.opName === "sub" || insn.opName === "subs" ? -imm : 0;
      if (d !== 0) {
        if (d > 0 && value.hi + d > sintMax(value.width)) return null;
        if (d < 0 && value.lo + d < sintMin(value.width)) return null;
        return { sign: d > 0 ? 1 : -1, delta: d, checkedBounds: true };
      }
    }
    return null;
  }
  // Bitmask drain (`and`/`ands dst, reg, tmp` or `and`/`ands dst, tmp, reg` where
  // `findRegDiff(state, tmpIdx, regIdx) === -1`): clears the lowest set bit of any non-zero
  // unsigned 32-bit or 64-bit value (`0 <= (x & (x - 1)) < x`).
  if (
    (insn.opName === "and" || insn.opName === "ands") &&
    (insn.opWidth === 32 || insn.opWidth === 64) &&
    !insn.operandModifier &&
    insn.srcReg !== null &&
    insn.srcReg2 !== null
  ) {
    const s1 = archGprIndex(arch, insn.srcReg);
    const s2 = archGprIndex(arch, insn.srcReg2);
    const tmpIdx = s1 === regIdx && s2 !== regIdx ? s2 : s2 === regIdx && s1 !== regIdx ? s1 : -1;
    if (tmpIdx >= 0 && findRegDiff(state, tmpIdx, regIdx) === -1) {
      const w: 32 | 64 = insn.opWidth === 32 ? 32 : 64;
      const nz = effectiveNonZeroWidth(value);
      if (
        (isInt(value) && value.lo >= 1 && value.hi <= (w === 32 ? 0xffffffff : MAX_TRACKED)) ||
        (nz !== undefined && nz <= w)
      ) {
        return {
          sign: -1,
          delta: null,
          checkedBounds: true,
          bitmaskDrain: true,
          bitmaskWidth: w,
        };
      }
    }
  }
  // Unsigned division drain (`udiv dst, reg, divisor` with `divisor.lo >= 2`): for any non-zero
  // unsigned 32-bit or 64-bit dividend, `0 <= floor(x / d) <= floor(x / 2) < x`.
  if (
    insn.opName === "udiv" &&
    (insn.opWidth === 32 || insn.opWidth === 64) &&
    !insn.operandModifier &&
    insn.srcReg !== null &&
    archGprIndex(arch, insn.srcReg) === regIdx &&
    insn.srcReg2 !== null
  ) {
    const rhs = readRegForLoop(state, insn.srcReg2, arch);
    const w: 32 | 64 = insn.opWidth === 32 ? 32 : 64;
    const nz = effectiveNonZeroWidth(value);
    if (
      isInt(rhs) &&
      rhs.lo >= 2 &&
      ((isInt(value) && value.lo >= 1 && value.hi <= (w === 32 ? 0xffffffff : MAX_TRACKED)) ||
        (nz !== undefined && nz <= w))
    ) {
      return {
        sign: -1,
        delta: null,
        checkedBounds: true,
        udivWidth: w,
        udivMinDivisor: rhs.lo,
      };
    }
  }
  // Full-u64 / u32 constant logical right-shift drain (`lsr xD, xD, #k`, effective k > 0) on
  // any non-zero value strictly drains `maxBitWidth` by `eff >= 1` per iteration without wrap.
  if (
    expectedDstIdx === regIdx &&
    insn.opName === "lsr" &&
    (insn.opWidth === 32 || insn.opWidth === 64) &&
    insn.srcReg !== null &&
    archGprIndex(arch, insn.srcReg) === regIdx &&
    insn.srcReg2 === null &&
    !insn.operandModifier &&
    insn.immediate !== null
  ) {
    const w: 32 | 64 = insn.opWidth === 32 ? 32 : 64;
    const eff = w === 32 ? insn.immediate & 31 : insn.immediate & 63;
    const nz = effectiveNonZeroWidth(value);
    if (eff > 0 && ((isInt(value) && value.lo >= 1) || (nz !== undefined && nz <= w))) {
      return {
        sign: -1,
        delta: null,
        checkedBounds: true,
        bitmaskDrain: true,
        shiftDrainWidth: w,
        shiftDrainEff: eff,
      };
    }
  }
  if (!isInt(value)) {
    return null;
  }
  const isWide = insn.opWidth === 64 || (insn.opWidth === 32 && value.hi <= 0xffffffff);
  if (!isWide) {
    return null;
  }
  const maxBound = insn.opWidth === 32 ? 0xffffffff : MAX_TRACKED;
  const imm = insn.immediate;

  // Constant state transition (`movz`/`mov` immediate): strictly advances when `before` is
  // strictly below (increasing) or strictly above (decreasing) the constant target.
  if (
    expectedDstIdx === regIdx &&
    (insn.opName === "movz" || insn.opName === "mov") &&
    insn.srcReg === null &&
    insn.srcReg2 === null &&
    imm !== null &&
    imm >= 0 &&
    imm <= maxBound
  ) {
    if (value.hi < imm) {
      return { sign: 1, delta: null, checkedBounds: true, constTarget: imm };
    }
    if (value.lo > imm) {
      return { sign: -1, delta: null, checkedBounds: true, constTarget: imm };
    }
    return null;
  }

  // Commutative register-step `add`/`adds dst, rhs, reg` when `srcReg2 === reg`.
  if (
    (insn.opName === "add" || insn.opName === "adds") &&
    !insn.operandModifier &&
    insn.srcReg !== null &&
    insn.srcReg2 !== null &&
    archGprIndex(arch, insn.srcReg2) === regIdx &&
    archGprIndex(arch, insn.srcReg) !== regIdx
  ) {
    const rhs = readRegForLoop(state, insn.srcReg, arch);
    if (isInt(rhs) && rhs.lo >= 1 && value.hi + rhs.hi <= maxBound) {
      return { sign: 1, delta: null, checkedBounds: true, minAbsDelta: rhs.lo };
    }
    return null;
  }

  if (insn.srcReg === null || archGprIndex(arch, insn.srcReg) !== regIdx) {
    return null;
  }

  // Shift-step loops (`lsr #k` strictly decreases positive integers; `lsl #k` strictly
  // increases positive integers without wrapping).
  if (insn.srcReg2 === null && !insn.operandModifier && imm !== null && imm >= 1 && imm <= 31) {
    if (insn.opName === "lsr") {
      if (value.lo >= 1) {
        const w: 32 | 64 = insn.opWidth === 32 ? 32 : 64;
        return {
          sign: -1,
          delta: null,
          checkedBounds: true,
          bitmaskDrain: true,
          shiftDrainWidth: w,
          shiftDrainEff: imm,
        };
      }
      return null;
    }
    if (insn.opName === "lsl") {
      const factor = Math.pow(2, imm);
      if (value.lo >= 1 && value.hi <= Math.floor(maxBound / factor)) {
        return { sign: 1, delta: null, checkedBounds: true, lslShift: imm };
      }
      return null;
    }
  }

  // Immediate `add`/`adds`/`sub`/`subs`.
  if (insn.srcReg2 === null && !insn.operandModifier) {
    if ((insn.opName === "add" || insn.opName === "adds") && imm !== null && imm !== 0 && Math.abs(imm) <= 4096) {
      if (imm > 0 && value.hi + imm > maxBound) return null;
      if (imm < 0 && value.lo + imm < 0) return null;
      return { sign: imm > 0 ? 1 : -1, delta: imm, checkedBounds: true, minAbsDelta: Math.abs(imm) };
    }
    if ((insn.opName === "sub" || insn.opName === "subs") && imm !== null && imm !== 0 && Math.abs(imm) <= 4096) {
      const d = -imm;
      if (d > 0 && value.hi + d > maxBound) return null;
      if (d < 0 && value.lo + d < 0) return null;
      return { sign: d > 0 ? 1 : -1, delta: d, checkedBounds: true, minAbsDelta: Math.abs(d) };
    }
    return null;
  }

  // Register-step `add`/`adds`/`sub`/`subs` (including shifted/extended `src2Modifier`).
  if (insn.srcReg2 !== null) {
    if (insn.operandModifier && (insn.src2Modifier === undefined || insn.src2Modifier === null)) {
      return null;
    }
    const rawRhs = readRegForLoop(state, insn.srcReg2, arch);
    const rhs = applyArm64Modifier(rawRhs, insn.src2Modifier, insn.opWidth);
    if (!isInt(rhs) || rhs.lo < 1) {
      return null;
    }
    if (insn.opName === "add" || insn.opName === "adds") {
      if (value.hi + rhs.hi <= maxBound) {
        return { sign: 1, delta: null, checkedBounds: true, minAbsDelta: rhs.lo };
      }
      return null;
    }
    if (insn.opName === "sub" || insn.opName === "subs") {
      if (value.lo - rhs.hi >= 0) {
        return { sign: -1, delta: null, checkedBounds: true, minAbsDelta: rhs.lo };
      }
      return null;
    }
  }
  return null;
}

function x64DirectStep(
  insn: DecodedInsn,
  state: FlowState,
  regIdx: number,
  expectedDstIdx: number,
  reg: string,
  arch: ArchDescriptor,
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  unionBody: readonly number[],
  updateIdx: number,
): Step | null {
  if (insn.dstReg === null || archGprIndex(arch, insn.dstReg) !== expectedDstIdx) {
    return null;
  }
  const reqSub = insn.opWidth === 32 ? "low32" : insn.opWidth === 64 ? "full64" : null;
  if (reqSub === null || insn.dstSubReg !== reqSub) {
    return null;
  }
  const w: 32 | 64 = insn.opWidth === 32 ? 32 : 64;
  const value = state.regs[regIdx] as RegVal;
  const nz = effectiveNonZeroWidth(value);

  // Single-instruction BMI1 bitmask drain (`blsr dst, reg`): for any non-zero unsigned integer
  // in width `w`, `0 <= (reg & (reg - 1)) < reg`, so the counter strictly decreases without wrap.
  if (
    insn.opName === "blsr" &&
    insn.memAccess.length === 0 &&
    insn.srcReg !== null &&
    archGprIndex(arch, insn.srcReg) === regIdx &&
    insn.srcSubReg === reqSub &&
    ((isInt(value) && value.lo >= 1 && value.hi <= (w === 32 ? 0xffffffff : MAX_TRACKED)) ||
      (nz !== undefined && nz <= w))
  ) {
    return {
      sign: -1,
      delta: null,
      checkedBounds: true,
      bitmaskDrain: true,
      bitmaskWidth: w,
    };
  }

  // Bitmask drain (`and reg, tmp` where `v(tmp) == v(reg) - 1`, proven via `regDiffs` or an
  // immediately preceding `lea tmp, [reg - 1]`): clears the lowest set bit of any non-zero
  // unsigned 32-bit or 64-bit value (`0 <= (x & (x - 1)) < x`).
  if (
    expectedDstIdx === regIdx &&
    insn.opName === "and" &&
    insn.memAccess.length === 0 &&
    insn.srcReg !== null &&
    insn.srcSubReg === reqSub &&
    ((isInt(value) && value.lo >= 1 && value.hi <= (w === 32 ? 0xffffffff : MAX_TRACKED)) ||
      (nz !== undefined && nz <= w))
  ) {
    const tmpIdx = archGprIndex(arch, insn.srcReg);
    if (tmpIdx >= 0 && tmpIdx !== regIdx && findRegDiff(state, tmpIdx, regIdx) === -1) {
      return {
        sign: -1,
        delta: null,
        checkedBounds: true,
        bitmaskDrain: true,
        bitmaskWidth: w,
      };
    }
    if (
      isInt(value) &&
      updateIdx > 0 &&
      unionBody.indexOf(updateIdx - 1) >= 0 &&
      (cfg.pred[updateIdx]?.length ?? 0) === 1 &&
      cfg.pred[updateIdx]?.[0] === updateIdx - 1
    ) {
      const prev = insns[updateIdx - 1] as DecodedInsn;
      const tmpReg = archNormalizeReg(arch, insn.srcReg);
      if (
        tmpReg !== reg &&
        prev.opName === "lea" &&
        prev.opWidth === insn.opWidth &&
        prev.dstSubReg === reqSub &&
        prev.addr32 !== true &&
        prev.dstReg !== null &&
        archNormalizeReg(arch, prev.dstReg) === tmpReg &&
        prev.memAccess.length > 0
      ) {
        const access = prev.memAccess[0]!;
        if (access.index === null && access.base !== null && archNormalizeReg(arch, access.base) === reg && access.disp === -1) {
          return {
            sign: -1,
            delta: null,
            checkedBounds: true,
            bitmaskDrain: true,
            bitmaskWidth: w,
          };
        }
      }
    }
  }

  // Full-u64 / u32 constant logical right-shift drain (`shr reg, imm`, effective imm > 0):
  // strictly reduces active bit width by `eff >= 1` per iteration on any proven non-zero value.
  if (
    expectedDstIdx === regIdx &&
    insn.opName === "shr" &&
    insn.memAccess.length === 0 &&
    insn.srcReg === null &&
    insn.immediate !== null
  ) {
    const eff = w === 32 ? insn.immediate & 31 : insn.immediate & 63;
    if (eff > 0 && ((isInt(value) && value.lo >= 1) || (nz !== undefined && nz <= w))) {
      return {
        sign: -1,
        delta: null,
        checkedBounds: true,
        bitmaskDrain: true,
        shiftDrainWidth: w,
        shiftDrainEff: eff,
      };
    }
  }

  // Single-provenance pointer offset stepping (`inc`, `dec`, `add`/`sub` imm/reg, `lea`).
  if (isSingleBasePtr(value)) {
    if (w !== 64) {
      return null;
    }
    const imm = insn.immediate;
    if (expectedDstIdx === regIdx && insn.memAccess.length === 0) {
      if (insn.opName === "inc") {
        if (value.offHi + 1 <= MAX_TRACKED) {
          return { sign: 1, delta: 1, checkedBounds: true, minAbsDelta: 1, ptrBase: value.base };
        }
        return null;
      }
      if (insn.opName === "dec") {
        if (value.offLo - 1 >= 0) {
          return { sign: -1, delta: -1, checkedBounds: true, minAbsDelta: 1, ptrBase: value.base };
        }
        return null;
      }
      if (insn.opName === "add" && insn.srcReg === null && imm !== null && imm !== 0 && Math.abs(imm) <= 4096) {
        if (imm > 0 && value.offHi + imm <= MAX_TRACKED) {
          return { sign: 1, delta: imm, checkedBounds: true, minAbsDelta: imm, ptrBase: value.base };
        }
        if (imm < 0 && value.offLo + imm >= 0) {
          return { sign: -1, delta: imm, checkedBounds: true, minAbsDelta: -imm, ptrBase: value.base };
        }
        return null;
      }
      if (insn.opName === "sub" && insn.srcReg === null && imm !== null && imm !== 0 && Math.abs(imm) <= 4096) {
        const d = -imm;
        if (d > 0 && value.offHi + d <= MAX_TRACKED) {
          return { sign: 1, delta: d, checkedBounds: true, minAbsDelta: d, ptrBase: value.base };
        }
        if (d < 0 && value.offLo + d >= 0) {
          return { sign: -1, delta: d, checkedBounds: true, minAbsDelta: -d, ptrBase: value.base };
        }
        return null;
      }
      if ((insn.opName === "add" || insn.opName === "sub") && insn.srcReg !== null && insn.srcSubReg === "full64") {
        const rhs = readRegForLoop(state, insn.srcReg, arch);
        if (!isInt(rhs) || rhs.lo < 1) {
          return null;
        }
        if (insn.opName === "add" && value.offHi + rhs.hi <= MAX_TRACKED) {
          return { sign: 1, delta: null, checkedBounds: true, minAbsDelta: rhs.lo, ptrBase: value.base };
        }
        if (insn.opName === "sub" && value.offLo - rhs.hi >= 0) {
          return { sign: -1, delta: null, checkedBounds: true, minAbsDelta: rhs.lo, ptrBase: value.base };
        }
        return null;
      }
    }
    if (insn.opName === "lea" && insn.addr32 !== true && insn.memAccess.length === 1) {
      const access = insn.memAccess[0]!;
      if (!access.ripRelative && access.base !== null && archGprIndex(arch, access.base) === regIdx) {
        if (access.index === null && access.disp !== 0 && Math.abs(access.disp) <= 4096) {
          const d = access.disp;
          if (d > 0 && value.offHi + d <= MAX_TRACKED) {
            return { sign: 1, delta: d, checkedBounds: true, minAbsDelta: d, ptrBase: value.base };
          }
          if (d < 0 && value.offLo + d >= 0) {
            return { sign: -1, delta: d, checkedBounds: true, minAbsDelta: -d, ptrBase: value.base };
          }
          return null;
        }
        if (access.index !== null && access.disp >= 0 && access.disp <= 4096) {
          const idxVal = readRegForLoop(state, access.index, arch);
          if (isInt(idxVal)) {
            const minStep = idxVal.lo * access.scale + access.disp;
            const maxStep = idxVal.hi * access.scale + access.disp;
            if (minStep >= 1 && value.offHi + maxStep <= MAX_TRACKED) {
              return { sign: 1, delta: null, checkedBounds: true, minAbsDelta: minStep, ptrBase: value.base };
            }
          }
        }
      }
    }
    return null;
  }

  // Signed integer constant-step updates (`inc`, `dec`, `add`/`sub` imm, `lea`).
  if (isSInt(value)) {
    if (insn.opWidth !== value.width) {
      return null;
    }
    const imm = insn.immediate;
    let d: number | null = null;
    if (expectedDstIdx === regIdx && insn.memAccess.length === 0) {
      if (insn.opName === "inc") d = 1;
      else if (insn.opName === "dec") d = -1;
      else if (insn.opName === "add" && insn.srcReg === null && imm !== null && imm !== 0 && Math.abs(imm) <= 4096) d = imm;
      else if (insn.opName === "sub" && insn.srcReg === null && imm !== null && imm !== 0 && Math.abs(imm) <= 4096) d = -imm;
    }
    if (d === null && insn.opName === "lea" && insn.addr32 !== true && insn.memAccess.length === 1) {
      const access = insn.memAccess[0]!;
      if (
        !access.ripRelative &&
        access.index === null &&
        access.base !== null &&
        archGprIndex(arch, access.base) === regIdx &&
        access.disp !== 0 &&
        Math.abs(access.disp) <= 4096
      ) {
        d = access.disp;
      }
    }
    if (d !== null && d !== 0) {
      if (d > 0 && value.hi + d > sintMax(value.width)) return null;
      if (d < 0 && value.lo + d < sintMin(value.width)) return null;
      return { sign: d > 0 ? 1 : -1, delta: d, checkedBounds: true };
    }
    return null;
  }

  if (!isInt(value) || value.hi > (w === 32 ? 0xffffffff : MAX_TRACKED)) {
    return null;
  }
  const maxBound = w === 32 ? 0xffffffff : MAX_TRACKED;
  const imm = insn.immediate;

  // Constant state transition (`mov reg, imm` or `xor reg, reg`): strictly advances when `before`
  // is strictly below (increasing) or strictly above (decreasing) the constant target.
  if (expectedDstIdx === regIdx && insn.memAccess.length === 0) {
    if (insn.opName === "mov" && insn.srcReg === null) {
      const targetImm = insn.immediateU32 !== null ? insn.immediateU32 : imm;
      if (targetImm !== null && targetImm >= 0 && targetImm <= maxBound) {
        if (value.hi < targetImm) {
          return { sign: 1, delta: null, checkedBounds: true, constTarget: targetImm };
        }
        if (value.lo > targetImm) {
          return { sign: -1, delta: null, checkedBounds: true, constTarget: targetImm };
        }
      }
      return null;
    }
    if (insn.opName === "xor" && insn.srcReg !== null && archGprIndex(arch, insn.srcReg) === regIdx && insn.srcSubReg === reqSub) {
      if (value.lo > 0) {
        return { sign: -1, delta: null, checkedBounds: true, constTarget: 0 };
      }
      return null;
    }
  }

  // Constant left-shift step (`shl reg, imm`): strictly increases positive integers without wrap.
  if (
    expectedDstIdx === regIdx &&
    insn.opName === "shl" &&
    insn.memAccess.length === 0 &&
    insn.srcReg === null &&
    imm !== null
  ) {
    const eff = w === 32 ? imm & 31 : imm & 63;
    if (eff >= 1 && eff <= 31 && value.lo >= 1) {
      const factor = Math.pow(2, eff);
      if (value.hi <= Math.floor(maxBound / factor)) {
        return { sign: 1, delta: null, checkedBounds: true, lslShift: eff };
      }
    }
    return null;
  }

  if (expectedDstIdx === regIdx && insn.memAccess.length === 0) {
    if (insn.opName === "inc") {
      if (value.hi + 1 <= maxBound) return { sign: 1, delta: 1, checkedBounds: true, minAbsDelta: 1 };
      return null;
    }
    if (insn.opName === "dec") {
      if (value.lo - 1 >= 0) return { sign: -1, delta: -1, checkedBounds: true, minAbsDelta: 1 };
      return null;
    }
    if (insn.opName === "add" && insn.srcReg === null && imm !== null && imm !== 0 && Math.abs(imm) <= 4096) {
      if (imm > 0 && value.hi + imm <= maxBound) return { sign: 1, delta: imm, checkedBounds: true, minAbsDelta: imm };
      if (imm < 0 && value.lo + imm >= 0) return { sign: -1, delta: imm, checkedBounds: true, minAbsDelta: -imm };
      return null;
    }
    if (insn.opName === "sub" && insn.srcReg === null && imm !== null && imm !== 0 && Math.abs(imm) <= 4096) {
      const d = -imm;
      if (d > 0 && value.hi + d <= maxBound) return { sign: 1, delta: d, checkedBounds: true, minAbsDelta: d };
      if (d < 0 && value.lo + d >= 0) return { sign: -1, delta: d, checkedBounds: true, minAbsDelta: -d };
      return null;
    }
    // Register-step `add reg, rhs` / `sub reg, rhs` (parity with ARM64).
    if ((insn.opName === "add" || insn.opName === "sub") && insn.srcReg !== null && insn.srcSubReg === reqSub) {
      const rhs = readRegForLoop(state, insn.srcReg, arch);
      if (!isInt(rhs) || rhs.lo < 1) {
        return null;
      }
      if (insn.opName === "add" && value.hi + rhs.hi <= maxBound) {
        return { sign: 1, delta: null, checkedBounds: true, minAbsDelta: rhs.lo };
      }
      if (insn.opName === "sub" && value.lo - rhs.hi >= 0) {
        return { sign: -1, delta: null, checkedBounds: true, minAbsDelta: rhs.lo };
      }
      return null;
    }
  }

  if (insn.opName === "lea" && insn.addr32 !== true && insn.memAccess.length === 1) {
    const access = insn.memAccess[0]!;
    if (!access.ripRelative && access.base !== null && archGprIndex(arch, access.base) === regIdx) {
      if (access.index === null && access.disp !== 0 && Math.abs(access.disp) <= 4096) {
        const d = access.disp;
        if (d > 0 && value.hi + d <= maxBound) return { sign: 1, delta: d, checkedBounds: true, minAbsDelta: d };
        if (d < 0 && value.lo + d >= 0) return { sign: -1, delta: d, checkedBounds: true, minAbsDelta: -d };
        return null;
      }
      if (access.index !== null && access.disp >= 0 && access.disp <= 4096) {
        const idxVal = readRegForLoop(state, access.index, arch);
        if (isInt(idxVal)) {
          const minStep = idxVal.lo * access.scale + access.disp;
          const maxStep = idxVal.hi * access.scale + access.disp;
          if (minStep >= 1 && value.hi + maxStep <= maxBound) {
            return { sign: 1, delta: null, checkedBounds: true, minAbsDelta: minStep };
          }
        }
      }
    }
  }
  return null;
}

function stepOf(
  insn: DecodedInsn,
  state: FlowState,
  reg: string,
  arch: ArchDescriptor,
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  states: readonly FlowState[],
  unionBody: readonly number[],
  updateIdx: number,
  callTargets: ReadonlyMap<number, CallTarget> | null,
): Step | null {
  const regIdx = archGprIndex(arch, reg);
  if (regIdx < 0) {
    return null;
  }
  if (arch.id === "linux-aarch64") {
    const direct = arm64DirectStep(insn, state, regIdx, regIdx, arch);
    if (direct !== null) {
      return direct;
    }
    // Single-hop temporary update: `tmp = step(reg); ...; mov reg, tmp` where `tmp` is
    // written once in `unionBody` at an instruction dominating `mov`, and `reg` is written
    // only at `mov` in `unionBody`.
    if (
      insn.opName === "mov" &&
      insn.memAccess.length === 0 &&
      insn.dstReg !== null &&
      insn.srcReg !== null &&
      archGprIndex(arch, insn.dstReg) === regIdx
    ) {
      const tmpIdx = archGprIndex(arch, insn.srcReg);
      if (tmpIdx >= 0 && tmpIdx !== regIdx) {
        let defIdx = -1;
        let tmpWrites = 0;
        let regWrites = 0;
        for (const bi of unionBody) {
          const bodyInsn = insns[bi] as DecodedInsn;
          for (const written of insnWrites(bodyInsn, callTargets)) {
            const wIdx = archGprIndex(arch, written);
            if (wIdx === tmpIdx) {
              tmpWrites += 1;
              defIdx = bi;
            }
            if (wIdx === regIdx) {
              regWrites += 1;
            }
          }
        }
        if (tmpWrites === 1 && regWrites === 1 && defIdx >= 0 && dominates(cfg, defIdx, updateIdx)) {
          const defInsn = insns[defIdx] as DecodedInsn;
          if (defInsn.opWidth <= insn.opWidth) {
            return arm64DirectStep(defInsn, states[defIdx] as FlowState, regIdx, tmpIdx, arch);
          }
        }
      }
    }
    return null;
  }
  const direct = x64DirectStep(insn, state, regIdx, regIdx, reg, arch, insns, cfg, unionBody, updateIdx);
  if (direct !== null) {
    return direct;
  }
  // Single-hop temporary update on x86-64: `tmp = step(reg); ...; mov reg, tmp` (parity with ARM64).
  if (
    insn.opName === "mov" &&
    insn.memAccess.length === 0 &&
    insn.dstReg !== null &&
    insn.srcReg !== null &&
    archGprIndex(arch, insn.dstReg) === regIdx &&
    (insn.opWidth === 32 || insn.opWidth === 64)
  ) {
    const reqSub = insn.opWidth === 32 ? "low32" : "full64";
    if (insn.dstSubReg === reqSub && insn.srcSubReg === reqSub) {
      const tmpIdx = archGprIndex(arch, insn.srcReg);
      if (tmpIdx >= 0 && tmpIdx !== regIdx) {
        let defIdx = -1;
        let tmpWrites = 0;
        let regWrites = 0;
        for (const bi of unionBody) {
          const bodyInsn = insns[bi] as DecodedInsn;
          for (const written of insnWrites(bodyInsn, callTargets)) {
            const wIdx = archGprIndex(arch, written);
            if (wIdx === tmpIdx) {
              tmpWrites += 1;
              defIdx = bi;
            }
            if (wIdx === regIdx) {
              regWrites += 1;
            }
          }
        }
        if (tmpWrites === 1 && regWrites === 1 && defIdx >= 0 && dominates(cfg, defIdx, updateIdx)) {
          const defInsn = insns[defIdx] as DecodedInsn;
          if (defInsn.opWidth <= insn.opWidth) {
            return x64DirectStep(defInsn, states[defIdx] as FlowState, regIdx, tmpIdx, reg, arch, insns, cfg, unionBody, defIdx);
          }
        }
      }
    }
  }
  return null;
}

function insnWrites(insn: DecodedInsn, callTargets: ReadonlyMap<number, CallTarget> | null): readonly string[] {
  if (insn.opClass === "call" && callTargets !== null) {
    const target = callTargets.get(insn.offset);
    if (target !== undefined) {
      return callWritesRegs(target.contract);
    }
  }
  return insn.writesRegs;
}

type HeaderCertResult = { ok: true; bound: number | null } | { ok: false; refusal: Refusal };

/**
 * Tries to certify all back edges of one loop header jointly with one common induction
 * register `reg`. Every write to `reg` across the union of the header's loop bodies must
 * move `reg` by a nonzero constant step in the same direction without wrap or underflow,
 * and every back edge must have a single dominating update and a bounded value.
 *
 * When certification succeeds, also derives a sound finite iteration upper bound directly
 * from the certified ranking measure (LLVM `ScalarEvolution::computeBackedgeTakenCount`
 * and Gulwani SPEED POPL 2009 linear ranking-function bound synthesis).
 */
function certifyHeaderWith(
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  states: readonly FlowState[],
  profile: LeafProfile,
  headerLoops: readonly NaturalLoop[],
  unionBody: readonly number[],
  reg: string,
  callTargets: ReadonlyMap<number, CallTarget> | null,
  arch: ArchDescriptor,
): HeaderCertResult {
  let commonSign = 0;
  let commonPtrBase: string | null = null;
  let sawNonPtr = false;
  let allBitmaskDrain = true;
  let maxBitmaskWidth = 0;
  let shiftDrainWidth: 32 | 64 | null = null;
  let allShiftDrain = true;
  let minShiftEff = Number.POSITIVE_INFINITY;
  let allUdiv = true;
  let udivWidth: 32 | 64 | null = null;
  let minUdivDivisor = Number.POSITIVE_INFINITY;
  let allLsl = true;
  let minLslShift = Number.POSITIVE_INFINITY;
  let allConstTransition = true;
  const constTargets = new Set<number>();
  let minStep = Number.POSITIVE_INFINITY;
  let updateMinLo = Number.POSITIVE_INFINITY;
  let updateMaxHi = Number.NEGATIVE_INFINITY;
  const regIdx = archGprIndex(arch, reg);

  // Every write to `reg` anywhere in the union body must be a constant step in the same
  // direction with no wrap or underflow, so multiple back edges cannot oscillate or reset
  // the induction register.
  for (const index of unionBody) {
    const insn = insns[index] as DecodedInsn;
    let writesReg = false;
    for (const written of insnWrites(insn, callTargets)) {
      if (written === reg) {
        writesReg = true;
        break;
      }
    }
    if (!writesReg) {
      continue;
    }
    const step = stepOf(
      insn,
      states[index] as FlowState,
      reg,
      arch,
      insns,
      cfg,
      states,
      unionBody,
      index,
      callTargets,
    );
    if (step === null) {
      return { ok: false, refusal: refuse(insn, "the counter update is not inc, dec, add, sub, or lea with a nonzero constant step") };
    }
    if (step.ptrBase !== undefined) {
      if (sawNonPtr) {
        return { ok: false, refusal: refuse(insn, "the induction register mixes pointer and integer updates") };
      }
      if (commonPtrBase === null) {
        commonPtrBase = step.ptrBase;
      } else if (commonPtrBase !== step.ptrBase) {
        return { ok: false, refusal: refuse(insn, "the pointer counter changes base allocation inside the loop") };
      }
    } else {
      if (commonPtrBase !== null) {
        return { ok: false, refusal: refuse(insn, "the induction register mixes pointer and integer updates") };
      }
      sawNonPtr = true;
    }
    if (step.bitmaskDrain !== true) {
      allBitmaskDrain = false;
    } else if (step.bitmaskWidth !== undefined && step.bitmaskWidth > maxBitmaskWidth) {
      maxBitmaskWidth = step.bitmaskWidth;
    }
    if (step.shiftDrainWidth === undefined || step.shiftDrainEff === undefined || step.shiftDrainEff < 1) {
      allShiftDrain = false;
    } else {
      if (shiftDrainWidth === null) {
        shiftDrainWidth = step.shiftDrainWidth;
      } else if (shiftDrainWidth !== step.shiftDrainWidth) {
        allShiftDrain = false;
      }
      if (step.shiftDrainEff < minShiftEff) {
        minShiftEff = step.shiftDrainEff;
      }
    }
    if (step.udivWidth === undefined || step.udivMinDivisor === undefined || step.udivMinDivisor < 2) {
      allUdiv = false;
    } else {
      if (udivWidth === null) {
        udivWidth = step.udivWidth;
      } else if (udivWidth !== step.udivWidth) {
        allUdiv = false;
      }
      if (step.udivMinDivisor < minUdivDivisor) {
        minUdivDivisor = step.udivMinDivisor;
      }
    }
    if (step.lslShift === undefined || step.lslShift < 1) {
      allLsl = false;
    } else if (step.lslShift < minLslShift) {
      minLslShift = step.lslShift;
    }
    if (step.constTarget === undefined) {
      allConstTransition = false;
    } else {
      constTargets.add(step.constTarget);
    }
    const absDelta =
      step.minAbsDelta !== undefined
        ? step.minAbsDelta
        : step.delta !== null
          ? Math.abs(step.delta)
          : 1;
    if (absDelta < minStep) {
      minStep = absDelta;
    }
    const sign = step.sign;
    if (commonSign === 0) {
      commonSign = sign;
    } else if (commonSign !== sign) {
      return { ok: false, refusal: refuse(insn, "the counter moves in opposite directions across loop paths, so it can oscillate") };
    }
    const before = states[index] as FlowState;
    const beforeValue = before.regs[regIdx] as RegVal;
    if (step.shiftDrainWidth !== undefined) {
      const nz = effectiveNonZeroWidth(beforeValue);
      if (!(isInt(beforeValue) && beforeValue.lo >= 1) && !(nz !== undefined && nz <= step.shiftDrainWidth)) {
        return { ok: false, refusal: refuse(insn, "the shift-drain counter is not proven nonzero at its update") };
      }
      continue;
    }
    if (step.bitmaskDrain === true && step.bitmaskWidth !== undefined) {
      const nz = effectiveNonZeroWidth(beforeValue);
      if (
        !(isInt(beforeValue) && beforeValue.lo >= 1 && beforeValue.hi <= (step.bitmaskWidth === 32 ? 0xffffffff : MAX_TRACKED)) &&
        !(nz !== undefined && nz <= step.bitmaskWidth)
      ) {
        return { ok: false, refusal: refuse(insn, "the bitmask-drain counter is not proven nonzero at its update") };
      }
      continue;
    }
    if (step.udivWidth !== undefined) {
      const nz = effectiveNonZeroWidth(beforeValue);
      if (isInt(beforeValue) && beforeValue.lo >= 1 && beforeValue.hi <= (step.udivWidth === 32 ? 0xffffffff : MAX_TRACKED)) {
        if (beforeValue.lo < updateMinLo) updateMinLo = beforeValue.lo;
        if (beforeValue.hi > updateMaxHi) updateMaxHi = beforeValue.hi;
        continue;
      }
      if (nz !== undefined && nz <= step.udivWidth) {
        continue;
      }
      return { ok: false, refusal: refuse(insn, "the udiv counter is not proven nonzero at its update") };
    }
    if (commonPtrBase !== null) {
      if (
        !isSingleBasePtr(beforeValue) ||
        beforeValue.base !== commonPtrBase ||
        beforeValue.offLo < 0 ||
        beforeValue.offHi > MAX_TRACKED
      ) {
        return { ok: false, refusal: refuse(insn, "the pointer counter lacks a single-provenance bounded offset at its update") };
      }
      if (beforeValue.offLo < updateMinLo) updateMinLo = beforeValue.offLo;
      if (beforeValue.offHi > updateMaxHi) updateMaxHi = beforeValue.offHi;
      if (!step.checkedBounds && step.delta !== null) {
        if (step.delta > 0 && beforeValue.offHi + step.delta > MAX_TRACKED) {
          return { ok: false, refusal: refuse(insn, "the pointer counter offset can wrap at its update") };
        }
        if (step.delta < 0 && beforeValue.offLo + step.delta < 0) {
          return { ok: false, refusal: refuse(insn, "the pointer counter offset can underflow at its update") };
        }
      }
      continue;
    }
    if (isSInt(beforeValue)) {
      if (beforeValue.lo < updateMinLo) updateMinLo = beforeValue.lo;
      if (beforeValue.hi > updateMaxHi) updateMaxHi = beforeValue.hi;
      if (!step.checkedBounds && step.delta !== null) {
        if (step.delta > 0 && beforeValue.hi + step.delta > sintMax(beforeValue.width)) {
          return { ok: false, refusal: refuse(insn, "the signed counter can overflow at its update") };
        }
        if (step.delta < 0 && beforeValue.lo + step.delta < sintMin(beforeValue.width)) {
          return { ok: false, refusal: refuse(insn, "the signed counter can underflow at its update") };
        }
      }
    } else if (isInt(beforeValue)) {
      if (beforeValue.lo < updateMinLo) updateMinLo = beforeValue.lo;
      if (beforeValue.hi > updateMaxHi) updateMaxHi = beforeValue.hi;
      if (!step.checkedBounds && step.delta !== null) {
        if (step.delta > 0 && beforeValue.hi + step.delta > MAX_TRACKED) {
          return { ok: false, refusal: refuse(insn, "the counter can wrap at its update") };
        }
        if (step.delta < 0 && beforeValue.lo + step.delta < 0) {
          return { ok: false, refusal: refuse(insn, "the counter can underflow at its update") };
        }
      }
    } else {
      return { ok: false, refusal: refuse(insn, "the counter has no bounded value at its update, so a wrap cannot be ruled out") };
    }
  }

  if (commonSign === 0) {
    const firstBack = insns[(headerLoops[0] as NaturalLoop).back] as DecodedInsn;
    return { ok: false, refusal: refuse(firstBack, "the loop body does not update the counter") };
  }

  // Every back edge of the header must be dominated by its single counter update in its
  // natural loop body and carry a bounded value on the back-edge branch.
  for (const loop of headerLoops) {
    let updateIndex = -1;
    let bodyWrites = 0;
    for (const index of loop.body) {
      const insn = insns[index] as DecodedInsn;
      for (const written of insnWrites(insn, callTargets)) {
        if (written === reg) {
          bodyWrites += 1;
          updateIndex = index;
        }
      }
    }
    const backInsn = insns[loop.back] as DecodedInsn;
    if (bodyWrites !== 1 || updateIndex < 0) {
      return { ok: false, refusal: refuse(backInsn, "the loop body does not write the counter exactly once on this back edge") };
    }
    const updateInsn = insns[updateIndex] as DecodedInsn;
    if (!dominates(cfg, updateIndex, loop.back)) {
      return { ok: false, refusal: refuse(updateInsn, "a path reaches the back edge without the counter update") };
    }

    const applied = applyInsn(states[loop.back] as FlowState, backInsn, profile, callTargets);
    if (applied.ok === false) {
      const problem = applied.violation;
      return {
        ok: false,
        refusal: { code: problem.code, offset: problem.offset, bytesHex: problem.bytesHex, message: problem.message },
      };
    }
    let backState: FlowState | null = applied.state;
    if (backInsn.opClass === "jcc" && backInsn.condition !== null) {
      const headerOffset = (insns[loop.header] as DecodedInsn).offset;
      const isTakenBack = backInsn.branchTarget === headerOffset;
      backState = refineOnInsnBranch(applied.state, backInsn, isTakenBack, arch);
    }
    const backValue = backState === null ? null : (backState.regs[regIdx] as RegVal);
    if (allShiftDrain && shiftDrainWidth !== null && backValue !== null) {
      const nz = effectiveNonZeroWidth(backValue);
      if ((isInt(backValue) && backValue.lo >= 1) || (nz !== undefined && nz <= shiftDrainWidth)) {
        continue;
      }
      return {
        ok: false,
        refusal: refuse(
          backInsn,
          "the shift-drain counter is not proven nonzero on the back edge, so termination cannot be established",
        ),
      };
    }
    if (allBitmaskDrain && maxBitmaskWidth > 0 && backValue !== null) {
      const maxMask = maxBitmaskWidth === 32 ? 0xffffffff : MAX_TRACKED;
      if (isInt(backValue) && backValue.lo >= 0 && backValue.hi <= maxMask) {
        continue;
      }
      if (backValue.tag === "top" && (maxBitmaskWidth === 64 || (effectiveNonZeroWidth(backValue) ?? 65) <= maxBitmaskWidth)) {
        continue;
      }
      return {
        ok: false,
        refusal: refuse(
          backInsn,
          "the bitmask-drain counter is not bounded on the back edge, so termination cannot be established",
        ),
      };
    }
    if (allUdiv && udivWidth !== null && backValue !== null) {
      const maxDiv = udivWidth === 32 ? 0xffffffff : MAX_TRACKED;
      if (isInt(backValue) && backValue.lo >= 0 && backValue.hi <= maxDiv) {
        continue;
      }
      if (backValue.tag === "top" && (udivWidth === 64 || (effectiveNonZeroWidth(backValue) ?? 65) <= udivWidth)) {
        continue;
      }
      return {
        ok: false,
        refusal: refuse(
          backInsn,
          "the udiv counter is not bounded on the back edge, so termination cannot be established",
        ),
      };
    }
    if (commonPtrBase !== null) {
      if (
        backValue === null ||
        !isSingleBasePtr(backValue) ||
        backValue.base !== commonPtrBase ||
        backValue.offLo < 0 ||
        backValue.offHi > MAX_TRACKED
      ) {
        return {
          ok: false,
          refusal: refuse(
            backInsn,
            "the pointer counter lacks a single-provenance bounded offset on the back edge, so the loop need not terminate",
          ),
        };
      }
      if (commonSign > 0 && backValue.offHi > profile.widenCap) {
        return {
          ok: false,
          refusal: refuse(
            backInsn,
            "the pointer counter offset is not bounded by a guard on the path to the back edge, so the loop need not terminate",
          ),
        };
      }
      if (commonSign < 0 && (backValue.offLo < 0 || backValue.offHi > profile.widenCap)) {
        return {
          ok: false,
          refusal: refuse(
            backInsn,
            "the decreasing pointer counter offset is not bounded on the back edge, so the loop need not terminate",
          ),
        };
      }
      continue;
    }
    if (backValue !== null && isSInt(backValue)) {
      if (backValue.lo < -profile.widenCap || backValue.hi > profile.widenCap) {
        return {
          ok: false,
          refusal: refuse(backInsn, "the signed counter is not bounded by a guard on the path to the back edge, so the loop need not terminate"),
        };
      }
      continue;
    }
    if (backValue === null || !isInt(backValue)) {
      return {
        ok: false,
        refusal: refuse(
          backInsn,
          "the counter has no bounded value on the back edge, so the branch cannot be shown to depend on progress",
        ),
      };
    }
    if (commonSign > 0 && backValue.hi > profile.widenCap) {
      return {
        ok: false,
        refusal: refuse(backInsn, "the counter is not bounded by a guard on the path to the back edge, so the loop need not terminate"),
      };
    }
    const maxDecreasing = allBitmaskDrain ? 0xffffffff : profile.widenCap;
    if (commonSign < 0 && (backValue.lo < 0 || backValue.hi > maxDecreasing)) {
      return {
        ok: false,
        refusal: refuse(backInsn, "the decreasing counter is not bounded on the back edge, so the loop need not terminate"),
      };
    }
  }

  // Proven upper bound on back-edge-taking dominating updates `U` (`>= 1`).
  // Callers computing total header visits (including the terminating visit before exit)
  // add `+ 1` (`H = U + 1`).
  let bound: number | null = null;
  if (allShiftDrain && shiftDrainWidth !== null && Number.isFinite(minShiftEff) && minShiftEff >= 1) {
    bound = Math.ceil(shiftDrainWidth / minShiftEff);
  } else if (allBitmaskDrain && maxBitmaskWidth > 0) {
    bound = maxBitmaskWidth;
  } else if (allUdiv && udivWidth !== null && Number.isFinite(minUdivDivisor) && minUdivDivisor >= 2) {
    if (Number.isFinite(updateMaxHi) && updateMaxHi >= 1 && updateMaxHi <= MAX_TRACKED) {
      let p = 1;
      let trips = 0;
      const lim = Math.floor(updateMaxHi / minUdivDivisor);
      while (p <= updateMaxHi) {
        trips += 1;
        if (p > lim) break;
        p *= minUdivDivisor;
      }
      bound = trips;
    } else {
      bound = udivWidth;
    }
  } else if (allConstTransition && constTargets.size >= 1) {
    // Every strictly monotone constant transition in `commonSign` direction lands on a
    // distinct target constant in `constTargets`, so at most `constTargets.size` back-edge
    // updates can execute before no further monotone transition is possible.
    if (constTargets.size <= MAX_TRACKED) {
      bound = constTargets.size;
    }
  } else if (
    allLsl &&
    Number.isFinite(minLslShift) &&
    minLslShift >= 1 &&
    Number.isFinite(updateMinLo) &&
    updateMinLo >= 1 &&
    updateMaxHi >= updateMinLo
  ) {
    bound = Math.floor(Math.log2(updateMaxHi / updateMinLo) / minLslShift) + 1;
  } else if (
    Number.isFinite(updateMinLo) &&
    Number.isFinite(updateMaxHi) &&
    updateMinLo <= updateMaxHi &&
    Number.isFinite(minStep) &&
    minStep >= 1
  ) {
    const trips = Math.floor((updateMaxHi - updateMinLo) / minStep) + 1;
    if (Number.isSafeInteger(trips) && trips >= 1 && trips <= MAX_TRACKED) {
      bound = trips;
    }
  }
  return { ok: true, bound };
}

/**
 * Detects an LLVM lookahead-compare induction sequence on `reg` inside a single-back-edge loop:
 *   `lea tmp, [reg + step]` (step > 0)
 *   `add reg, lookahead` (lookahead > 0, consecutive)
 *   `cmp reg, bound` (consecutive)
 *   `mov reg, tmp` (consecutive, dominating `loop.back`)
 * where `reg` is written ONLY at `add` and `mov` in `loop.body` and `tmp` is not written between `lea` and `mov`.
 * Returns the index of `lea` and the exact positive `step`, or `null`.
 */
function matchLookaheadCompareStep(
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  states: readonly FlowState[],
  loop: NaturalLoop,
  reg: string,
  arch: ArchDescriptor,
  callTargets: ReadonlyMap<number, CallTarget> | null,
): { leaIdx: number; movIdx: number; step: number; lookahead: number } | null {
  if (arch.id !== "linux-x86_64") return null;
  const writes: number[] = [];
  for (const idx of loop.body) {
    const insn = insns[idx] as DecodedInsn;
    for (const w of insnWrites(insn, callTargets)) {
      if (w === reg) {
        writes.push(idx);
        break;
      }
    }
  }
  if (writes.length !== 2) return null;
  writes.sort((a, b) => a - b);
  const addIdx = writes[0] as number;
  const movIdx = writes[1] as number;
  if (movIdx !== addIdx + 2 || addIdx < 1) return null;
  const leaIdx = addIdx - 1;
  const cmpIdx = addIdx + 1;
  if (loop.body.indexOf(leaIdx) < 0 || loop.body.indexOf(cmpIdx) < 0) return null;
  // Require straight-line chain lea -> add -> cmp -> mov with single predecessors.
  if (
    (cfg.pred[addIdx]?.length ?? 0) !== 1 || cfg.pred[addIdx]?.[0] !== leaIdx ||
    (cfg.pred[cmpIdx]?.length ?? 0) !== 1 || cfg.pred[cmpIdx]?.[0] !== addIdx ||
    (cfg.pred[movIdx]?.length ?? 0) !== 1 || cfg.pred[movIdx]?.[0] !== cmpIdx
  ) {
    return null;
  }
  if (!dominates(cfg, movIdx, loop.back)) return null;

  const leaInsn = insns[leaIdx] as DecodedInsn;
  const addInsn = insns[addIdx] as DecodedInsn;
  const cmpInsn = insns[cmpIdx] as DecodedInsn;
  const movInsn = insns[movIdx] as DecodedInsn;

  if (
    leaInsn.opName !== "lea" ||
    leaInsn.opWidth !== 64 ||
    leaInsn.dstReg === null ||
    leaInsn.memAccess.length !== 1
  ) {
    return null;
  }
  const tmpReg = archNormalizeReg(arch, leaInsn.dstReg);
  if (tmpReg === reg) return null;
  const mem = leaInsn.memAccess[0]!;
  if (
    mem.index !== null ||
    mem.ripRelative ||
    mem.base === null ||
    archNormalizeReg(arch, mem.base) !== reg ||
    mem.disp <= 0 ||
    mem.disp > 4096
  ) {
    return null;
  }
  if (
    addInsn.opName !== "add" ||
    addInsn.opWidth !== 64 ||
    addInsn.srcReg !== null ||
    addInsn.memAccess.length !== 0 ||
    addInsn.immediate === null ||
    addInsn.immediate <= 0 ||
    addInsn.immediate > 4096
  ) {
    return null;
  }
  if (cmpInsn.opName !== "cmp" || cmpInsn.opWidth !== 64) {
    return null;
  }
  if (
    movInsn.opName !== "mov" ||
    movInsn.opWidth !== 64 ||
    movInsn.memAccess.length !== 0 ||
    movInsn.dstReg === null ||
    movInsn.srcReg === null ||
    archNormalizeReg(arch, movInsn.dstReg) !== reg ||
    archNormalizeReg(arch, movInsn.srcReg) !== tmpReg
  ) {
    return null;
  }
  const regIdx = archGprIndex(arch, reg);
  const before = (states[leaIdx] as FlowState).regs[regIdx] as RegVal;
  const maxStep = mem.disp > addInsn.immediate ? mem.disp : addInsn.immediate;
  if (!isInt(before) || before.hi + maxStep > MAX_TRACKED) {
    return null;
  }
  return { leaIdx, movIdx, step: mem.disp, lookahead: addInsn.immediate };
}

function certifyLookaheadHeader(
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  states: readonly FlowState[],
  profile: LeafProfile,
  headerLoops: readonly NaturalLoop[],
  reg: string,
  callTargets: ReadonlyMap<number, CallTarget> | null,
  arch: ArchDescriptor,
): HeaderCertResult {
  const regIdx = archGprIndex(arch, reg);
  let minLo = Number.POSITIVE_INFINITY;
  let maxHi = Number.NEGATIVE_INFINITY;
  let minStep = Number.POSITIVE_INFINITY;
  for (const loop of headerLoops) {
    const matched = matchLookaheadCompareStep(insns, cfg, states, loop, reg, arch, callTargets);
    if (matched === null) {
      return { ok: false, refusal: refuse(insns[loop.back] as DecodedInsn, "lookahead induction pattern does not match") };
    }
    const before = (states[matched.leaIdx] as FlowState).regs[regIdx] as RegVal;
    if (isInt(before)) {
      if (before.lo < minLo) minLo = before.lo;
      if (before.hi > maxHi) maxHi = before.hi;
    }
    if (matched.step < minStep) minStep = matched.step;
    const backInsn = insns[loop.back] as DecodedInsn;
    const applied = applyInsn(states[loop.back] as FlowState, backInsn, profile, callTargets);
    if (applied.ok === false) {
      const problem = applied.violation;
      return {
        ok: false,
        refusal: { code: problem.code, offset: problem.offset, bytesHex: problem.bytesHex, message: problem.message },
      };
    }
    let backState: FlowState | null = applied.state;
    if (backInsn.opClass === "jcc" && backInsn.condition !== null) {
      const headerOffset = (insns[loop.header] as DecodedInsn).offset;
      const isTakenBack = backInsn.branchTarget === headerOffset;
      backState = refineOnInsnBranch(applied.state, backInsn, isTakenBack, arch);
    }
    const backValue = backState === null ? null : (backState.regs[regIdx] as RegVal);
    if (backValue === null || !isInt(backValue) || backValue.hi > profile.widenCap) {
      return { ok: false, refusal: refuse(backInsn, "the lookahead counter is not bounded on the back edge") };
    }
  }
  let bound: number | null = null;
  if (Number.isFinite(minLo) && Number.isFinite(maxHi) && minLo <= maxHi && Number.isFinite(minStep) && minStep >= 1) {
    const trips = Math.floor((maxHi - minLo) / minStep) + 1;
    if (Number.isSafeInteger(trips) && trips >= 1 && trips <= MAX_TRACKED) {
      bound = trips;
    }
  }
  return { ok: true, bound };
}

export function certifyLoops(
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  states: readonly FlowState[],
  profile: LeafProfile,
  callTargets: ReadonlyMap<number, CallTarget> | null = null,
): LoopVerdict {
  // Group natural loops by header so multi-back-edge loops are certified jointly under one
  // common monotone ranking register instead of allowing opposing updates per back edge.
  const headers: number[] = [];
  const byHeader = new Map<number, NaturalLoop[]>();
  for (const loop of cfg.loops) {
    let list = byHeader.get(loop.header);
    if (list === undefined) {
      list = [];
      byHeader.set(loop.header, list);
      headers.push(loop.header);
    }
    list.push(loop);
  }

  const osBlockingSet = new Set<string>();
  for (const header of headers) {
    const headerLoops = byHeader.get(header) as NaturalLoop[];
    const unionBody: number[] = [];
    for (const loop of headerLoops) {
      for (const index of loop.body) {
        if (unionBody.indexOf(index) < 0) {
          unionBody.push(index);
        }
      }
    }

    if (callTargets !== null) {
      for (const index of unionBody) {
        const insn = insns[index] as DecodedInsn;
        if (insn.opClass === "call") {
          const target = callTargets.get(insn.offset);
          if (target !== undefined && target.contract.termination.kind === "os_blocking") {
            osBlockingSet.add(`${target.contract.id}@${target.contract.version}`);
          }
        }
      }
    }

    const arch = archById(profile.target) ?? DEFAULT_ARCH;
    const firstLoop = headerLoops[0] as NaturalLoop;
    const backInsn = insns[firstLoop.back] as DecodedInsn;
    const candidates: string[] = [];
    // Every register in `arch.loopRankRegs` may rank a loop except the stack pointer, which
    // the domain tracks through frame adjustments. A candidate must be written exactly once
    // in each back edge's natural loop body so every iteration on every back edge advances
    // it monotonically.
    for (const name of arch.loopRankRegs) {
      if (name === profile.stackReg) {
        continue;
      }
      let fitsAll = true;
      for (const loop of headerLoops) {
        let count = 0;
        for (const index of loop.body) {
          const insn = insns[index] as DecodedInsn;
          for (const written of insnWrites(insn, callTargets)) {
            if (written === name) {
              count += 1;
            }
          }
        }
        if (count !== 1) {
          fitsAll = false;
          break;
        }
      }
      if (fitsAll) {
        candidates.push(name);
      }
    }

    if (candidates.length === 0) {
      let lookaheadOk = false;
      for (const name of arch.loopRankRegs) {
        if (name === profile.stackReg) continue;
        if (certifyLookaheadHeader(insns, cfg, states, profile, headerLoops, name, callTargets, arch).ok) {
          lookaheadOk = true;
          break;
        }
      }
      if (lookaheadOk) {
        continue;
      }
      return {
        ok: false,
        violation: {
          ok: false,
          code: "non-monotone-back-edge",
          offset: backInsn.offset,
          bytesHex: backInsn.bytesHex,
          violatedInvariant: "bounded loop",
          message: "the loop body has no register written exactly once that could rank the loop",
        },
      };
    }

    let lastRefusal: Refusal | null = null;
    for (const candidate of candidates) {
      const res = certifyHeaderWith(
        insns,
        cfg,
        states,
        profile,
        headerLoops,
        unionBody,
        candidate,
        callTargets,
        arch,
      );
      if (res.ok) {
        lastRefusal = null;
        break;
      }
      lastRefusal = {
        code: res.refusal.code,
        offset: res.refusal.offset,
        bytesHex: res.refusal.bytesHex,
        message: `counter ${candidate}: ${res.refusal.message}`,
      };
    }

    if (lastRefusal !== null) {
      // Fallback: check LLVM lookahead-compare induction pattern (`lea tmp,[r+k]; add r,m; cmp r,b; mov r,tmp; jcc`).
      let lookaheadOk = false;
      for (const name of arch.loopRankRegs) {
        if (name === profile.stackReg) continue;
        if (certifyLookaheadHeader(insns, cfg, states, profile, headerLoops, name, callTargets, arch).ok) {
          lookaheadOk = true;
          break;
        }
      }
      if (!lookaheadOk) {
        return {
          ok: false,
          violation: {
            ok: false,
            code: lastRefusal.code,
            offset: lastRefusal.offset,
            bytesHex: lastRefusal.bytesHex,
            violatedInvariant: "bounded loop",
            message: lastRefusal.message,
          },
        };
      }
    }
  }

  return { ok: true, loops: cfg.loops.length, osBlockingCallees: Array.from(osBlockingSet).sort() };
}

/**
 * Proves a sound finite per-header iteration upper bound for every natural loop in `cfg`,
 * using the exact same induction-variable, shift-drain, bitmask-drain, signed-counter,
 * ARM64 3-operand (`add`/`adds`/`sub`/`subs`, register-step, single-hop `mov`), and
 * lookahead certification rules as `certifyLoops`. Fails closed if any header lacks a
 * proven finite bound in `[1, MAX_TRACKED]`.
 */
export function proveLoopIterationBounds(
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  states: readonly FlowState[],
  profile: LeafProfile,
  callTargets: ReadonlyMap<number, CallTarget> | null = null,
): LoopBoundsVerdict {
  const headers: number[] = [];
  const byHeader = new Map<number, NaturalLoop[]>();
  for (const loop of cfg.loops) {
    let list = byHeader.get(loop.header);
    if (list === undefined) {
      list = [];
      byHeader.set(loop.header, list);
      headers.push(loop.header);
    }
    list.push(loop);
  }

  const arch = archById(profile.target) ?? DEFAULT_ARCH;
  const headerBounds = new Map<number, number>();

  for (const header of headers) {
    const headerLoops = byHeader.get(header) as NaturalLoop[];
    const unionBody: number[] = [];
    for (const loop of headerLoops) {
      for (const index of loop.body) {
        if (unionBody.indexOf(index) < 0) {
          unionBody.push(index);
        }
      }
    }

    let bestBound: number | null = null;
    for (const name of arch.loopRankRegs) {
      if (name === profile.stackReg) continue;
      let fitsAll = true;
      for (const loop of headerLoops) {
        let count = 0;
        for (const index of loop.body) {
          const insn = insns[index] as DecodedInsn;
          for (const written of insnWrites(insn, callTargets)) {
            if (written === name) {
              count += 1;
            }
          }
        }
        if (count !== 1) {
          fitsAll = false;
          break;
        }
      }
      if (fitsAll) {
        const res = certifyHeaderWith(insns, cfg, states, profile, headerLoops, unionBody, name, callTargets, arch);
        if (res.ok && res.bound !== null && (bestBound === null || res.bound < bestBound)) {
          bestBound = res.bound;
        }
      } else {
        const la = certifyLookaheadHeader(insns, cfg, states, profile, headerLoops, name, callTargets, arch);
        if (la.ok && la.bound !== null && (bestBound === null || la.bound < bestBound)) {
          bestBound = la.bound;
        }
      }
    }

    if (bestBound === null) {
      const hInsn = insns[header] as DecodedInsn;
      return {
        ok: false,
        code: "contract-inference-failed",
        message: "cannot prove a sound finite max_iterations bound for loop at offset " + String(hInsn.offset),
        offset: hInsn.offset,
        bytesHex: hInsn.bytesHex,
      };
    }
    headerBounds.set(header, bestBound);
  }

  return { ok: true, headerBounds };
}
