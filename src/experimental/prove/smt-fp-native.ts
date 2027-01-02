/**
 * Native x86-64 SSE/SSE2 and AArch64 Scalar/NEON IEEE-754 floating-point SMT-LIB2 step engine
 * (`P4.3b`).
 *
 * Soundness & portability invariants:
 * - Zero `BigInt`; compiles statically under `scriptc --strict`.
 * - Conservative NaN payload semantics (ISA §4.3): NEVER assumes universal WASM NaN canonicalization
 *   on native targets. Every arithmetic op returns a fresh unconstrained NaN bit-vector when the
 *   IEEE-754 result is NaN, while bitwise sign/move ops (`fabs`, `fneg`, `fmov`, `movss`/`movsd`,
 *   `xorps`/`andps`/`orps`) preserve every payload bit identically.
 * - Exact architecture semantics:
 *   - x86-64 `minss`/`minsd`/`minps`/`minpd`: `(ite (fp.lt a b) a b)` (returns second operand `b` on NaN or ±0.0).
 *   - x86-64 `maxss`/`maxsd`/`maxps`/`maxpd`: `(ite (fp.gt a b) a b)` (returns second operand `b` on NaN or ±0.0).
 *   - x86-64 legacy scalar SSE (`addss`/`addsd` etc.): modifies low 32/64 bits of `xmm`, preserving upper bits.
 *   - AArch64 scalar `s`/`d` writes: zero-extend upper bits of the 128-bit `vN` register.
 *   - AArch64 `fmin`/`fmax` propagate NaN + order `-0.0 < +0.0`; `fminnm`/`fmaxnm` return non-NaN when one operand is NaN.
 *   - AArch64 `fmadd`/`fmsub`/`fnmadd`/`fnmsub`/`fmla`/`fmls`: exact single-round `(fp.fma RNE ...)`.
 *   - Explicit caller `MXCSR` / `FPCR` RNE, no-FTZ/DAZ assumptions via `defaultFpEnvForTarget`.
 */
import type { DecodedInsn as Arm64DecodedInsn } from "../../verify/decode-arm64.ts";
import type { DecodedInsn as X64DecodedInsn } from "../../verify/decode-x64.ts";
import type { FpRoundingMode, FpSort } from "./fp-ieee.ts";
import {
  fpBinOpToSmt,
  fpBitwiseAbsSmt,
  fpBitwiseNegSmt,
  fpFromBvSmt,
  fpNanBvConstraint,
  fpRoundingToSmt,
  fpRoundToIntegralSmt,
  fpToBvSmt,
  fpUnOpToSmt,
} from "./fp-smt.ts";

// ---------------------------------------------------------------------------
// Supported instruction catalogs
// ---------------------------------------------------------------------------

export const X64_SSE_FP_MNEMONICS: readonly string[] = [
  // Scalar f32 (SSE)
  "movss", "addss", "subss", "mulss", "divss", "sqrtss", "minss", "maxss", "ucomiss", "comiss",
  // Scalar f64 (SSE2)
  "movsd", "addsd", "subsd", "mulsd", "divsd", "sqrtsd", "minsd", "maxsd", "ucomisd", "comisd",
  // Packed f32 / f64 (SSE / SSE2)
  "addps", "subps", "mulps", "divps", "sqrtps", "minps", "maxps",
  "addpd", "subpd", "mulpd", "divpd", "sqrtpd", "minpd", "maxpd",
  "xorps", "xorpd", "andps", "andpd", "orps", "orpd",
  "movaps", "movups", "movapd", "movupd", "shufps",
  // Scalar conversions
  "cvtss2sd", "cvtsd2ss", "cvtsi2ss", "cvtsi2sd", "cvttss2si", "cvttsd2si",
];

export const ARM64_FP_MNEMONICS: readonly string[] = [
  // Scalar & NEON arithmetic
  "fadd", "fsub", "fmul", "fdiv", "fnmul", "fsqrt", "fabs", "fneg",
  "fmin", "fmax", "fminnm", "fmaxnm",
  // Single-round FMA (scalar & NEON)
  "fmadd", "fmsub", "fnmadd", "fnmsub", "fmla", "fmls",
  // Moves, rounding, compare, select, conversions
  "fmov", "frintn", "frintp", "frintm", "frintz",
  "fcmp", "fcmpe", "fcsel",
  "fcvt", "scvtf", "ucvtf", "fcvtzs", "fcvtzu",
];

const X64_SSE_FP_SET = new Set<string>(X64_SSE_FP_MNEMONICS);
const ARM64_FP_SET = new Set<string>(ARM64_FP_MNEMONICS);

export function isX64FpMnemonic(opName: string): boolean {
  return X64_SSE_FP_SET.has(opName);
}

export function isArm64FpMnemonic(opName: string): boolean {
  return ARM64_FP_SET.has(opName);
}

// ---------------------------------------------------------------------------
// Shared IEEE-754 helpers
// ---------------------------------------------------------------------------

function freshNan(
  freshBv: (bits: 32 | 64, constraint: (sym: string) => string) => string | null,
  sort: FpSort,
): string | null {
  return freshBv(sort === "f32" ? 32 : 64, (sym) => fpNanBvConstraint(sort, sym));
}

/** Exact x86 SSE `minss`/`minsd`/`minps`/`minpd`: returns `a` iff `a < b`, otherwise `b`. */
function x86MinBv(sort: FpSort, aBv: string, bBv: string): string {
  return `(ite (fp.lt ${fpFromBvSmt(sort, aBv)} ${fpFromBvSmt(sort, bBv)}) ${aBv} ${bBv})`;
}

/** Exact x86 SSE `maxss`/`maxsd`/`maxps`/`maxpd`: returns `a` iff `a > b`, otherwise `b`. */
function x86MaxBv(sort: FpSort, aBv: string, bBv: string): string {
  return `(ite (fp.gt ${fpFromBvSmt(sort, aBv)} ${fpFromBvSmt(sort, bBv)}) ${aBv} ${bBv})`;
}

function isQuietNaNBv(sort: FpSort, bv: string): string {
  const qBit = sort === "f32" ? "22" : "51";
  return `(and (fp.isNaN ${fpFromBvSmt(sort, bv)}) (= ((_ extract ${qBit} ${qBit}) ${bv}) #b1))`;
}

function isSignalingNaNBv(sort: FpSort, bv: string): string {
  const qBit = sort === "f32" ? "22" : "51";
  return `(and (fp.isNaN ${fpFromBvSmt(sort, bv)}) (= ((_ extract ${qBit} ${qBit}) ${bv}) #b0))`;
}

/**
 * Exact ARM64 `fminnm` (`FPMinNum`):
 * - If either operand is a signaling NaN (`qBit == 0`), returns a quieted NaN (`nanSym`).
 * - Else if one operand is a quiet NaN (`qBit == 1`) and the other is not NaN, returns the non-NaN operand.
 * - Else evaluates IEEE-754 minimum (`-0.0 < +0.0`, NaN if both are NaN).
 */
function arm64MinNmBv(
  sort: FpSort,
  aBv: string,
  bBv: string,
  freshBv: (bits: 32 | 64, constraint: (sym: string) => string) => string | null,
): string | null {
  const nanSym = freshNan(freshBv, sort);
  if (nanSym === null) return null;
  const aFp = fpFromBvSmt(sort, aBv);
  const bFp = fpFromBvSmt(sort, bBv);
  const aSNaN = isSignalingNaNBv(sort, aBv);
  const bSNaN = isSignalingNaNBv(sort, bBv);
  const aQNaN = isQuietNaNBv(sort, aBv);
  const bQNaN = isQuietNaNBv(sort, bBv);
  const normalMin = fpToBvSmt(sort, fpBinOpToSmt("fp_min", aFp, bFp, "RNE"), nanSym);
  return `(ite (or ${aSNaN} ${bSNaN}) ${nanSym} (ite (and ${aQNaN} (not (fp.isNaN ${bFp}))) ${bBv} (ite (and ${bQNaN} (not (fp.isNaN ${aFp}))) ${aBv} ${normalMin})))`;
}

/**
 * Exact ARM64 `fmaxnm` (`FPMaxNum`):
 * - If either operand is a signaling NaN (`qBit == 0`), returns a quieted NaN (`nanSym`).
 * - Else if one operand is a quiet NaN (`qBit == 1`) and the other is not NaN, returns the non-NaN operand.
 * - Else evaluates IEEE-754 maximum (`-0.0 < +0.0`, NaN if both are NaN).
 */
function arm64MaxNmBv(
  sort: FpSort,
  aBv: string,
  bBv: string,
  freshBv: (bits: 32 | 64, constraint: (sym: string) => string) => string | null,
): string | null {
  const nanSym = freshNan(freshBv, sort);
  if (nanSym === null) return null;
  const aFp = fpFromBvSmt(sort, aBv);
  const bFp = fpFromBvSmt(sort, bBv);
  const aSNaN = isSignalingNaNBv(sort, aBv);
  const bSNaN = isSignalingNaNBv(sort, bBv);
  const aQNaN = isQuietNaNBv(sort, aBv);
  const bQNaN = isQuietNaNBv(sort, bBv);
  const normalMax = fpToBvSmt(sort, fpBinOpToSmt("fp_max", aFp, bFp, "RNE"), nanSym);
  return `(ite (or ${aSNaN} ${bSNaN}) ${nanSym} (ite (and ${aQNaN} (not (fp.isNaN ${bFp}))) ${bBv} (ite (and ${bQNaN} (not (fp.isNaN ${aFp}))) ${aBv} ${normalMax})))`;
}

function bvZeroHex(bits: number): string {
  return "#x" + "0".repeat(bits / 4);
}

// ---------------------------------------------------------------------------
// x86-64 SSE / SSE2 FP Step Engine
// ---------------------------------------------------------------------------

export type X64FpStepContext = {
  readonly vecBits: number;
  /** Active caller MXCSR rounding mode (`spec.fpEnv.rounding_mode`, default `RNE`). */
  readonly rm: FpRoundingMode;
  readXmm(regName: string): string | null;
  writeXmm(regName: string, valTerm: string): boolean;
  readGpr(regName: string): string | null;
  writeGpr(regName: string, valTerm: string): boolean;
  /** Loads `byteWidth` (4, 8, or 16) bytes from the decoded memory operand of `ins`. */
  loadMemOperand(ins: X64DecodedInsn, byteWidth: 4 | 8 | 16): string | null;
  /** Stores `valTerm` (`byteWidth * 8` bits) to the decoded memory operand of `ins`. */
  storeMemOperand(ins: X64DecodedInsn, valTerm: string, byteWidth: 4 | 8 | 16): boolean;
  /** Sets x86-64 arithmetic/comparison flags for `ucomiss` / `ucomisd`. */
  setFlags(zf: string, cf: string, pf: string, sf: string, of: string): void;
  /** Declares a fresh symbolic bit-vector with an assertion constraint. */
  freshBv(bits: 32 | 64, constraint: (sym: string) => string): string | null;
  /** Records a non-overflow/non-NaN safety obligation if needed. */
  bindBv(bits: number, expr: string): string;
};

export type NativeFpStepResult =
  | { handled: false }
  | { handled: true; ok: true }
  | { handled: true; ok: false; code: string; message: string };

function isXmmName(reg: string | null): reg is string {
  return reg !== null && (reg.startsWith("xmm") || reg.startsWith("ymm") || reg.startsWith("zmm"));
}

function replaceLowBits(fullVec: string, fullBits: number, lowVal: string, lowBits: number): string {
  if (lowBits >= fullBits) return lowVal;
  return `(concat ((_ extract ${String(fullBits - 1)} ${String(lowBits)}) ${fullVec}) ${lowVal})`;
}

function zeroExtendToVec(lowVal: string, lowBits: number, fullBits: number): string {
  if (lowBits >= fullBits) return lowVal;
  return `(concat ${bvZeroHex(fullBits - lowBits)} ${lowVal})`;
}

/**
 * Symbolically steps one x86-64 SSE/SSE2 floating-point instruction using `QF_FPBV` with
 * conservative NaN payload semantics.
 */
export function stepX64FpInsn(ins: X64DecodedInsn, ctx: X64FpStepContext): NativeFpStepResult {
  const op = ins.opName;
  if (!isX64FpMnemonic(op)) return { handled: false };

  const hasMem = ins.memAccess.length > 0;
  const dstReg = ins.dstReg;
  const srcReg = ins.srcReg;

  // --- 1. Scalar moves: movss / movsd ---
  if (op === "movss" || op === "movsd") {
    const bw: 4 | 8 = op === "movss" ? 4 : 8;
    const bits = bw * 8;
    if (hasMem && dstReg === null && isXmmName(srcReg)) {
      const sv = ctx.readXmm(srcReg);
      if (sv === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${srcReg}` };
      const low = `((_ extract ${String(bits - 1)} 0) ${sv})`;
      if (!ctx.storeMemOperand(ins, low, bw)) {
        return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot store ${op}` };
      }
      return { handled: true, ok: true };
    }
    if (isXmmName(dstReg)) {
      if (hasMem) {
        // Intel SDM: movss/movsd xmm, m32/m64 zeroes upper bits [127:32/64] (and [vecBits-1:128] preserved)
        const loaded = ctx.loadMemOperand(ins, bw);
        if (loaded === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot load ${op}` };
        const low128 = zeroExtendToVec(loaded, bits, 128);
        const dv = ctx.readXmm(dstReg);
        if (dv === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${dstReg}` };
        const nextVal = replaceLowBits(dv, ctx.vecBits, low128, 128);
        return ctx.writeXmm(dstReg, nextVal)
          ? { handled: true, ok: true }
          : { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot write ${dstReg}` };
      }
      if (isXmmName(srcReg)) {
        const dv = ctx.readXmm(dstReg);
        const sv = ctx.readXmm(srcReg);
        if (dv === null || sv === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} operands` };
        const low = `((_ extract ${String(bits - 1)} 0) ${sv})`;
        return ctx.writeXmm(dstReg, replaceLowBits(dv, ctx.vecBits, low, bits))
          ? { handled: true, ok: true }
          : { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot write ${dstReg}` };
      }
    }
    return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `unsupported ${op} operand form` };
  }

  // --- 2. Packed 128-bit moves: movaps / movups / movapd / movupd ---
  if (op === "movaps" || op === "movups" || op === "movapd" || op === "movupd") {
    if (hasMem && dstReg === null && isXmmName(srcReg)) {
      const sv = ctx.readXmm(srcReg);
      if (sv === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${srcReg}` };
      const low128 = ctx.vecBits === 128 ? sv : `((_ extract 127 0) ${sv})`;
      return ctx.storeMemOperand(ins, low128, 16)
        ? { handled: true, ok: true }
        : { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot store ${op}` };
    }
    if (isXmmName(dstReg)) {
      const dv = ctx.readXmm(dstReg);
      if (dv === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${dstReg}` };
      let src128: string | null = null;
      if (hasMem) {
        src128 = ctx.loadMemOperand(ins, 16);
      } else if (isXmmName(srcReg)) {
        const sv = ctx.readXmm(srcReg);
        if (sv !== null) src128 = ctx.vecBits === 128 ? sv : `((_ extract 127 0) ${sv})`;
      }
      if (src128 === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} source` };
      return ctx.writeXmm(dstReg, replaceLowBits(dv, ctx.vecBits, src128, 128))
        ? { handled: true, ok: true }
        : { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot write ${dstReg}` };
    }
    return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `unsupported ${op} operand form` };
  }

  // --- 3. Packed bitwise: xorps/xorpd/andps/andpd/orps/orpd ---
  if (op === "xorps" || op === "xorpd" || op === "andps" || op === "andpd" || op === "orps" || op === "orpd") {
    if (!isXmmName(dstReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires xmm dst` };
    const dv = ctx.readXmm(dstReg);
    if (dv === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${dstReg}` };
    const d128 = ctx.vecBits === 128 ? dv : `((_ extract 127 0) ${dv})`;
    let s128: string | null = null;
    if (hasMem) {
      s128 = ctx.loadMemOperand(ins, 16);
    } else if (isXmmName(srcReg)) {
      const sv = ctx.readXmm(srcReg);
      if (sv !== null) s128 = ctx.vecBits === 128 ? sv : `((_ extract 127 0) ${sv})`;
    }
    if (s128 === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} source` };
    const bvOp = op.startsWith("xor") ? "bvxor" : op.startsWith("and") ? "bvand" : "bvor";
    const res128 = ctx.bindBv(128, `(${bvOp} ${d128} ${s128})`);
    return ctx.writeXmm(dstReg, replaceLowBits(dv, ctx.vecBits, res128, 128))
      ? { handled: true, ok: true }
      : { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot write ${dstReg}` };
  }

  // --- 3b. Packed f32 shuffle: shufps xmm, xmm/m128, imm8 ---
  if (op === "shufps") {
    if (!isXmmName(dstReg) || ins.immediate === null) {
      return { handled: true, ok: false, code: "prove-unmodeled-insn", message: "shufps requires xmm dst and imm8" };
    }
    const dv = ctx.readXmm(dstReg);
    if (dv === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${dstReg}` };
    const d128 = ctx.vecBits === 128 ? dv : `((_ extract 127 0) ${dv})`;
    let s128: string | null = null;
    if (hasMem) {
      s128 = ctx.loadMemOperand(ins, 16);
    } else if (isXmmName(srcReg)) {
      const sv = ctx.readXmm(srcReg);
      if (sv !== null) s128 = ctx.vecBits === 128 ? sv : `((_ extract 127 0) ${sv})`;
    }
    if (s128 === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: "cannot read shufps source" };
    const imm = ins.immediate & 0xff;
    const pick = (vec: string, lane: number): string =>
      `((_ extract ${String(lane * 32 + 31)} ${String(lane * 32)}) ${vec})`;
    const l0 = pick(d128, imm & 3);
    const l1 = pick(d128, (imm >>> 2) & 3);
    const l2 = pick(s128, (imm >>> 4) & 3);
    const l3 = pick(s128, (imm >>> 6) & 3);
    const res128 = ctx.bindBv(128, `(concat (concat ${l3} ${l2}) (concat ${l1} ${l0}))`);
    return ctx.writeXmm(dstReg, replaceLowBits(dv, ctx.vecBits, res128, 128))
      ? { handled: true, ok: true }
      : { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot write ${dstReg}` };
  }

  // --- 4. Scalar comparisons: ucomiss / comiss / ucomisd / comisd ---
  if (op === "ucomiss" || op === "comiss" || op === "ucomisd" || op === "comisd") {
    const sort: FpSort = op.endsWith("ss") ? "f32" : "f64";
    const bw: 4 | 8 = sort === "f32" ? 4 : 8;
    const bits = bw * 8;
    const lhsReg = dstReg ?? (ins.readsRegs[0] ?? null);
    if (!isXmmName(lhsReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} missing lhs xmm` };
    const lv = ctx.readXmm(lhsReg);
    if (lv === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${lhsReg}` };
    const aBv = `((_ extract ${String(bits - 1)} 0) ${lv})`;
    let bBv: string | null = null;
    if (hasMem) {
      bBv = ctx.loadMemOperand(ins, bw);
    } else if (isXmmName(srcReg)) {
      const sv = ctx.readXmm(srcReg);
      if (sv !== null) bBv = `((_ extract ${String(bits - 1)} 0) ${sv})`;
    }
    if (bBv === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} rhs` };
    const aFp = fpFromBvSmt(sort, aBv);
    const bFp = fpFromBvSmt(sort, bBv);
    const isUnord = `(or (fp.isNaN ${aFp}) (fp.isNaN ${bFp}))`;
    const isEq = `(fp.eq ${aFp} ${bFp})`;
    const isLt = `(fp.lt ${aFp} ${bFp})`;
    // Intel SDM: unordered -> ZF=1,PF=1,CF=1; eq -> ZF=1,PF=0,CF=0; lt -> ZF=0,PF=0,CF=1; gt -> ZF=0,PF=0,CF=0; OF=SF=0.
    const zf = `(or ${isUnord} ${isEq})`;
    const cf = `(or ${isUnord} ${isLt})`;
    const pf = isUnord;
    ctx.setFlags(zf, cf, pf, "false", "false");
    return { handled: true, ok: true };
  }

  // --- 5. Scalar arithmetic: add/sub/mul/div/sqrt/min/max (ss / sd) ---
  if (
    op === "addss" || op === "subss" || op === "mulss" || op === "divss" || op === "sqrtss" || op === "minss" || op === "maxss" ||
    op === "addsd" || op === "subsd" || op === "mulsd" || op === "divsd" || op === "sqrtsd" || op === "minsd" || op === "maxsd"
  ) {
    if (!isXmmName(dstReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires xmm dst` };
    const sort: FpSort = op.endsWith("ss") ? "f32" : "f64";
    const bw: 4 | 8 = sort === "f32" ? 4 : 8;
    const bits = bw * 8;
    const dv = ctx.readXmm(dstReg);
    if (dv === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${dstReg}` };
    const aBv = `((_ extract ${String(bits - 1)} 0) ${dv})`;
    let bBv: string | null = null;
    if (hasMem) {
      bBv = ctx.loadMemOperand(ins, bw);
    } else if (isXmmName(srcReg)) {
      const sv = ctx.readXmm(srcReg);
      if (sv !== null) bBv = `((_ extract ${String(bits - 1)} 0) ${sv})`;
    }
    if (bBv === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} src` };
    const stem = op.slice(0, op.length - 2);
    let resBv: string;
    if (stem === "min") {
      resBv = x86MinBv(sort, aBv, bBv);
    } else if (stem === "max") {
      resBv = x86MaxBv(sort, aBv, bBv);
    } else if (stem === "sqrt") {
      const nanSym = freshNan(ctx.freshBv, sort);
      if (nanSym === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${op} term budget exceeded` };
      resBv = fpToBvSmt(sort, fpUnOpToSmt("fp_sqrt", fpFromBvSmt(sort, bBv), ctx.rm), nanSym);
    } else {
      const nanSym = freshNan(ctx.freshBv, sort);
      if (nanSym === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${op} term budget exceeded` };
      const fpOp =
        stem === "add" ? "fp_add" : stem === "sub" ? "fp_sub" : stem === "mul" ? "fp_mul" : "fp_div";
      resBv = fpToBvSmt(sort, fpBinOpToSmt(fpOp, fpFromBvSmt(sort, aBv), fpFromBvSmt(sort, bBv), ctx.rm), nanSym);
    }
    const bound = ctx.bindBv(bits, resBv);
    return ctx.writeXmm(dstReg, replaceLowBits(dv, ctx.vecBits, bound, bits))
      ? { handled: true, ok: true }
      : { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot write ${dstReg}` };
  }

  // --- 6. Packed 128-bit arithmetic: add/sub/mul/div/sqrt/min/max (ps = 4×f32, pd = 2×f64) ---
  if (
    op === "addps" || op === "subps" || op === "mulps" || op === "divps" || op === "sqrtps" || op === "minps" || op === "maxps" ||
    op === "addpd" || op === "subpd" || op === "mulpd" || op === "divpd" || op === "sqrtpd" || op === "minpd" || op === "maxpd"
  ) {
    if (!isXmmName(dstReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires xmm dst` };
    const sort: FpSort = op.endsWith("ps") ? "f32" : "f64";
    const laneBits = sort === "f32" ? 32 : 64;
    const nLanes = sort === "f32" ? 4 : 2;
    const dv = ctx.readXmm(dstReg);
    if (dv === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${dstReg}` };
    let s128: string | null = null;
    if (hasMem) {
      s128 = ctx.loadMemOperand(ins, 16);
    } else if (isXmmName(srcReg)) {
      const sv = ctx.readXmm(srcReg);
      if (sv !== null) s128 = ctx.vecBits === 128 ? sv : `((_ extract 127 0) ${sv})`;
    }
    if (s128 === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} src` };
    const stem = op.slice(0, op.length - 2);
    const laneParts: string[] = [];
    for (let i = nLanes - 1; i >= 0; i--) {
      const hi = (i + 1) * laneBits - 1;
      const lo = i * laneBits;
      const aBv = `((_ extract ${String(hi)} ${String(lo)}) ${dv})`;
      const bBv = `((_ extract ${String(hi)} ${String(lo)}) ${s128})`;
      let resBv: string;
      if (stem === "min") {
        resBv = x86MinBv(sort, aBv, bBv);
      } else if (stem === "max") {
        resBv = x86MaxBv(sort, aBv, bBv);
      } else if (stem === "sqrt") {
        const nanSym = freshNan(ctx.freshBv, sort);
        if (nanSym === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${op} term budget exceeded` };
        resBv = fpToBvSmt(sort, fpUnOpToSmt("fp_sqrt", fpFromBvSmt(sort, bBv), ctx.rm), nanSym);
      } else {
        const nanSym = freshNan(ctx.freshBv, sort);
        if (nanSym === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${op} term budget exceeded` };
        const fpOp =
          stem === "add" ? "fp_add" : stem === "sub" ? "fp_sub" : stem === "mul" ? "fp_mul" : "fp_div";
        resBv = fpToBvSmt(sort, fpBinOpToSmt(fpOp, fpFromBvSmt(sort, aBv), fpFromBvSmt(sort, bBv), ctx.rm), nanSym);
      }
      laneParts.push(ctx.bindBv(laneBits, resBv));
    }
    let packed = laneParts[0] as string;
    for (let i = 1; i < laneParts.length; i++) {
      packed = `(concat ${packed} ${laneParts[i] as string})`;
    }
    const res128 = ctx.bindBv(128, packed);
    return ctx.writeXmm(dstReg, replaceLowBits(dv, ctx.vecBits, res128, 128))
      ? { handled: true, ok: true }
      : { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot write ${dstReg}` };
  }

  // --- 7. Scalar conversions: cvtss2sd, cvtsd2ss, cvtsi2ss, cvtsi2sd, cvttss2si, cvttsd2si ---
  if (op === "cvtss2sd" || op === "cvtsd2ss") {
    if (!isXmmName(dstReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires xmm dst` };
    const fromSort: FpSort = op === "cvtss2sd" ? "f32" : "f64";
    const toSort: FpSort = op === "cvtss2sd" ? "f64" : "f32";
    const srcBw: 4 | 8 = fromSort === "f32" ? 4 : 8;
    const dstBits = toSort === "f32" ? 32 : 64;
    const dv = ctx.readXmm(dstReg);
    if (dv === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${dstReg}` };
    let srcBv: string | null = null;
    if (hasMem) {
      srcBv = ctx.loadMemOperand(ins, srcBw);
    } else if (isXmmName(srcReg)) {
      const sv = ctx.readXmm(srcReg);
      if (sv !== null) srcBv = `((_ extract ${String(srcBw * 8 - 1)} 0) ${sv})`;
    }
    if (srcBv === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} src` };
    const nanSym = freshNan(ctx.freshBv, toSort);
    if (nanSym === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${op} term budget exceeded` };
    const eb = toSort === "f32" ? "8 24" : "11 53";
    const smtRm = fpRoundingToSmt(ctx.rm);
    const resBv = ctx.bindBv(dstBits, fpToBvSmt(toSort, `((_ to_fp ${eb}) ${smtRm} ${fpFromBvSmt(fromSort, srcBv)})`, nanSym));
    return ctx.writeXmm(dstReg, replaceLowBits(dv, ctx.vecBits, resBv, dstBits))
      ? { handled: true, ok: true }
      : { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot write ${dstReg}` };
  }
  if (op === "cvtsi2ss" || op === "cvtsi2sd") {
    if (!isXmmName(dstReg) || srcReg === null) {
      return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires xmm dst and gpr src` };
    }
    const toSort: FpSort = op === "cvtsi2ss" ? "f32" : "f64";
    const dstBits = toSort === "f32" ? 32 : 64;
    const dv = ctx.readXmm(dstReg);
    const gv = hasMem ? ctx.loadMemOperand(ins, ins.opWidth === 64 ? 8 : 4) : ctx.readGpr(srcReg);
    if (dv === null || gv === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} operands` };
    const eb = toSort === "f32" ? "8 24" : "11 53";
    const smtRm = fpRoundingToSmt(ctx.rm);
    const resBv = ctx.bindBv(dstBits, `(fp.to_ieee_bv ((_ to_fp ${eb}) ${smtRm} ${gv}))`);
    return ctx.writeXmm(dstReg, replaceLowBits(dv, ctx.vecBits, resBv, dstBits))
      ? { handled: true, ok: true }
      : { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot write ${dstReg}` };
  }
  if (op === "cvttss2si" || op === "cvttsd2si") {
    if (dstReg === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires gpr dst` };
    const fromSort: FpSort = op === "cvttss2si" ? "f32" : "f64";
    const srcBw: 4 | 8 = fromSort === "f32" ? 4 : 8;
    const dstBits = ins.opWidth === 64 ? 64 : 32;
    let srcBv: string | null = null;
    if (hasMem) {
      srcBv = ctx.loadMemOperand(ins, srcBw);
    } else if (isXmmName(srcReg)) {
      const sv = ctx.readXmm(srcReg);
      if (sv !== null) srcBv = `((_ extract ${String(srcBw * 8 - 1)} 0) ${sv})`;
    }
    if (srcBv === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} src` };
    const xFp = fpFromBvSmt(fromSort, srcBv);
    // Intel SDM: out-of-range or NaN produces integer indefinite (0x80000000 or 0x8000000000000000).
    const indef = dstBits === 64 ? "#x8000000000000000" : "#x80000000";
    const loLit =
      fromSort === "f32"
        ? (dstBits === 64 ? "((_ to_fp 8 24) #xdf000000)" : "((_ to_fp 8 24) #xcf000000)")
        : (dstBits === 64 ? "((_ to_fp 11 53) #xc3e0000000000000)" : "((_ to_fp 11 53) #xc1e0000000200000)");
    const hiLit =
      fromSort === "f32"
        ? (dstBits === 64 ? "((_ to_fp 8 24) #x5f000000)" : "((_ to_fp 8 24) #x4f000000)")
        : (dstBits === 64 ? "((_ to_fp 11 53) #x43e0000000000000)" : "((_ to_fp 11 53) #x41e0000000000000)");
    const loCmp = fromSort === "f64" && dstBits === 32 ? `(fp.leq ${xFp} ${loLit})` : `(fp.lt ${xFp} ${loLit})`;
    const oob = `(or (fp.isNaN ${xFp}) ${loCmp} (fp.geq ${xFp} ${hiLit}))`;
    const conv = `((_ fp.to_sbv ${String(dstBits)}) RTZ ${xFp})`;
    const resBv = ctx.bindBv(dstBits, `(ite ${oob} ${indef} ${conv})`);
    return ctx.writeGpr(dstReg, resBv)
      ? { handled: true, ok: true }
      : { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot write ${dstReg}` };
  }

  return { handled: false };
}

// ---------------------------------------------------------------------------
// AArch64 Scalar & NEON FP Step Engine
// ---------------------------------------------------------------------------

export type Arm64FpStepContext = {
  /** Active caller FPCR rounding mode (`spec.fpEnv.rounding_mode`, default `RNE`). */
  readonly rm: FpRoundingMode;
  readVecIdx(idx: number): string | null;
  writeVecNarrowIdx(idx: number, val: string, width: 32 | 64 | 128): boolean;
  readGprIdx(idx: number, is64: boolean): string | null;
  writeGprIdx(idx: number, val: string, is64: boolean): boolean;
  setNzcv(n: string, z: string, c: string, v: string): void;
  evalCond(cond: string): string | null;
  freshBv(bits: 32 | 64, constraint: (sym: string) => string): string | null;
  bindBv(bits: number, expr: string): string;
};

function arm64Bits(word: number, hi: number, lo: number): number {
  const width = hi - lo + 1;
  return (word >>> lo) & (width === 32 ? 0xffffffff : (1 << width) - 1);
}

function arm64Bit(word: number, pos: number): number {
  return (word >>> pos) & 1;
}

function evalScalarArm64Bin(
  op: string,
  sort: FpSort,
  aBv: string,
  bBv: string,
  ctx: Arm64FpStepContext,
): string | null {
  if (op === "fminnm") return arm64MinNmBv(sort, aBv, bBv, ctx.freshBv);
  if (op === "fmaxnm") return arm64MaxNmBv(sort, aBv, bBv, ctx.freshBv);
  const nanSym = freshNan(ctx.freshBv, sort);
  if (nanSym === null) return null;
  const aFp = fpFromBvSmt(sort, aBv);
  const bFp = fpFromBvSmt(sort, bBv);
  const smtRm = fpRoundingToSmt(ctx.rm);
  if (op === "fnmul") {
    return fpToBvSmt(sort, `(fp.neg (fp.mul ${smtRm} ${aFp} ${bFp}))`, nanSym);
  }
  const fpOp =
    op === "fadd" ? "fp_add"
    : op === "fsub" ? "fp_sub"
    : op === "fmul" ? "fp_mul"
    : op === "fdiv" ? "fp_div"
    : op === "fmin" ? "fp_min"
    : "fp_max";
  return fpToBvSmt(sort, fpBinOpToSmt(fpOp, aFp, bFp, ctx.rm), nanSym);
}

function evalScalarArm64Un(
  op: string,
  sort: FpSort,
  aBv: string,
  ctx: Arm64FpStepContext,
): string | null {
  if (op === "fmov") return aBv;
  if (op === "fabs") return fpBitwiseAbsSmt(sort, aBv);
  if (op === "fneg") return fpBitwiseNegSmt(sort, aBv);
  const nanSym = freshNan(ctx.freshBv, sort);
  if (nanSym === null) return null;
  const aFp = fpFromBvSmt(sort, aBv);
  if (op === "fsqrt") return fpToBvSmt(sort, fpUnOpToSmt("fp_sqrt", aFp, ctx.rm), nanSym);
  const rm: FpRoundingMode =
    op === "frintp" ? "RTP" : op === "frintm" ? "RTN" : op === "frintz" ? "RTZ" : "RNE";
  return fpToBvSmt(sort, fpRoundToIntegralSmt(aFp, rm), nanSym);
}

/**
 * Symbolically steps one AArch64 scalar or NEON vector floating-point instruction using `QF_FPBV`
 * with conservative NaN payload semantics.
 */
export function stepArm64FpInsn(
  ins: Arm64DecodedInsn,
  word: number,
  ctx: Arm64FpStepContext,
): NativeFpStepResult {
  const op = ins.opName;

  // --- 1. Scalar 3-source FMA: fmadd / fmsub / fnmadd / fnmsub ---
  // Encoding: bit[31]=0, bits[30:24]=0x1f, ftype=bits[23:22] in {0,1}
  if (
    (op === "fmadd" || op === "fmsub" || op === "fnmadd" || op === "fnmsub") &&
    arm64Bits(word, 30, 24) === 0x1f
  ) {
    const ftype = arm64Bits(word, 23, 22);
    if (ftype !== 0 && ftype !== 1) return { handled: false };
    const sort: FpSort = ftype === 0 ? "f32" : "f64";
    const width: 32 | 64 = ftype === 0 ? 32 : 64;
    const rm = arm64Bits(word, 20, 16);
    const ra = arm64Bits(word, 14, 10);
    const rn = arm64Bits(word, 9, 5);
    const rd = arm64Bits(word, 4, 0);
    const vn = ctx.readVecIdx(rn);
    const vm = ctx.readVecIdx(rm);
    const va = ctx.readVecIdx(ra);
    if (vn === null || vm === null || va === null) {
      return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} operands` };
    }
    const nanSym = freshNan(ctx.freshBv, sort);
    if (nanSym === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${op} term budget exceeded` };
    const rnFp = fpFromBvSmt(sort, `((_ extract ${String(width - 1)} 0) ${vn})`);
    const rmFp = fpFromBvSmt(sort, `((_ extract ${String(width - 1)} 0) ${vm})`);
    const raFp = fpFromBvSmt(sort, `((_ extract ${String(width - 1)} 0) ${va})`);
    // ARM Architecture Reference Manual exact single-round definitions:
    //   fmadd:  ra + (rn * rm)     -> (fp.fma RNE rn rm ra)
    //   fmsub:  ra + (-rn * rm)    -> (fp.fma RNE (fp.neg rn) rm ra)
    //   fnmadd: -ra + (-rn * rm)   -> (fp.fma RNE (fp.neg rn) rm (fp.neg ra))
    //   fnmsub: -ra + (rn * rm)    -> (fp.fma RNE rn rm (fp.neg ra))
    const smtRm = fpRoundingToSmt(ctx.rm);
    const fmaFp =
      op === "fmadd" ? `(fp.fma ${smtRm} ${rnFp} ${rmFp} ${raFp})`
      : op === "fmsub" ? `(fp.fma ${smtRm} (fp.neg ${rnFp}) ${rmFp} ${raFp})`
      : op === "fnmadd" ? `(fp.fma ${smtRm} (fp.neg ${rnFp}) ${rmFp} (fp.neg ${raFp}))`
      : `(fp.fma ${smtRm} ${rnFp} ${rmFp} (fp.neg ${raFp}))`;
    const resBv = ctx.bindBv(width, fpToBvSmt(sort, fmaFp, nanSym));
    return ctx.writeVecNarrowIdx(rd, resBv, width)
      ? { handled: true, ok: true }
      : { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot write ${op} dst` };
  }

  // --- 2. Scalar 2-source FP: fadd/fsub/fmul/fdiv/fnmul/fmin/fmax/fminnm/fmaxnm ---
  if (
    arm64Bits(word, 30, 24) === 0x1e &&
    arm64Bit(word, 31) === 0 &&
    arm64Bit(word, 21) === 1 &&
    arm64Bits(word, 11, 10) === 2 &&
    (op === "fadd" || op === "fsub" || op === "fmul" || op === "fdiv" || op === "fnmul" ||
      op === "fmin" || op === "fmax" || op === "fminnm" || op === "fmaxnm")
  ) {
    const ftype = arm64Bits(word, 23, 22);
    if (ftype !== 0 && ftype !== 1) return { handled: false };
    const sort: FpSort = ftype === 0 ? "f32" : "f64";
    const width: 32 | 64 = ftype === 0 ? 32 : 64;
    const rm = arm64Bits(word, 20, 16);
    const rn = arm64Bits(word, 9, 5);
    const rd = arm64Bits(word, 4, 0);
    const vn = ctx.readVecIdx(rn);
    const vm = ctx.readVecIdx(rm);
    if (vn === null || vm === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op}` };
    const aBv = `((_ extract ${String(width - 1)} 0) ${vn})`;
    const bBv = `((_ extract ${String(width - 1)} 0) ${vm})`;
    const res = evalScalarArm64Bin(op, sort, aBv, bBv, ctx);
    if (res === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${op} term budget exceeded` };
    return ctx.writeVecNarrowIdx(rd, ctx.bindBv(width, res), width)
      ? { handled: true, ok: true }
      : { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot write ${op}` };
  }

  // --- 3. Scalar 1-source FP: fmov (reg-reg), fabs, fneg, fsqrt, fcvt, frintn/p/m/z ---
  if (
    arm64Bits(word, 30, 24) === 0x1e &&
    arm64Bit(word, 31) === 0 &&
    arm64Bit(word, 21) === 1 &&
    arm64Bits(word, 14, 10) === 16
  ) {
    const ftype = arm64Bits(word, 23, 22);
    if (ftype !== 0 && ftype !== 1) return { handled: false };
    const rn = arm64Bits(word, 9, 5);
    const rd = arm64Bits(word, 4, 0);
    const vn = ctx.readVecIdx(rn);
    if (vn === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op}` };

    if (op === "fcvt") {
      const fromSort: FpSort = ftype === 0 ? "f32" : "f64";
      const toSort: FpSort = ftype === 0 ? "f64" : "f32";
      const fromW = ftype === 0 ? 32 : 64;
      const toW: 32 | 64 = ftype === 0 ? 64 : 32;
      const nanSym = freshNan(ctx.freshBv, toSort);
      if (nanSym === null) return { handled: true, ok: false, code: "prove-term-budget", message: "fcvt term budget exceeded" };
      const eb = toSort === "f32" ? "8 24" : "11 53";
      const smtRm = fpRoundingToSmt(ctx.rm);
      const srcFp = fpFromBvSmt(fromSort, `((_ extract ${String(fromW - 1)} 0) ${vn})`);
      const resBv = ctx.bindBv(toW, fpToBvSmt(toSort, `((_ to_fp ${eb}) ${smtRm} ${srcFp})`, nanSym));
      return ctx.writeVecNarrowIdx(rd, resBv, toW)
        ? { handled: true, ok: true }
        : { handled: true, ok: false, code: "prove-unmodeled-insn", message: "cannot write fcvt" };
    }

    if (op === "fmov" || op === "fabs" || op === "fneg" || op === "fsqrt" ||
        op === "frintn" || op === "frintp" || op === "frintm" || op === "frintz") {
      const sort: FpSort = ftype === 0 ? "f32" : "f64";
      const width: 32 | 64 = ftype === 0 ? 32 : 64;
      const aBv = `((_ extract ${String(width - 1)} 0) ${vn})`;
      const res = evalScalarArm64Un(op, sort, aBv, ctx);
      if (res === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${op} term budget exceeded` };
      return ctx.writeVecNarrowIdx(rd, ctx.bindBv(width, res), width)
        ? { handled: true, ok: true }
        : { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot write ${op}` };
    }
  }

  // --- 4. Scalar FCMP / FCMPE ---
  if (
    (op === "fcmp" || op === "fcmpe") &&
    arm64Bits(word, 30, 24) === 0x1e &&
    arm64Bit(word, 31) === 0 &&
    arm64Bit(word, 21) === 1 &&
    arm64Bits(word, 13, 10) === 8
  ) {
    const ftype = arm64Bits(word, 23, 22);
    if (ftype !== 0 && ftype !== 1) return { handled: false };
    const sort: FpSort = ftype === 0 ? "f32" : "f64";
    const width = ftype === 0 ? 32 : 64;
    const rn = arm64Bits(word, 9, 5);
    const rm = arm64Bits(word, 20, 16);
    const isZero = (arm64Bits(word, 4, 3) & 1) === 1;
    const vn = ctx.readVecIdx(rn);
    if (vn === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} Rn` };
    const aBv = `((_ extract ${String(width - 1)} 0) ${vn})`;
    let bBv: string;
    if (isZero) {
      bBv = bvZeroHex(width);
    } else {
      const vm = ctx.readVecIdx(rm);
      if (vm === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} Rm` };
      bBv = `((_ extract ${String(width - 1)} 0) ${vm})`;
    }
    const aFp = fpFromBvSmt(sort, aBv);
    const bFp = fpFromBvSmt(sort, bBv);
    const isUnord = `(or (fp.isNaN ${aFp}) (fp.isNaN ${bFp}))`;
    const isEq = `(fp.eq ${aFp} ${bFp})`;
    const isLt = `(fp.lt ${aFp} ${bFp})`;
    // ARM64 Architecture Manual NZCV:
    //   eq: 0110, lt: 1000, gt: 0010, unordered: 0011
    const nf = isLt;
    const zf = isEq;
    const cf = `(not ${isLt})`;
    const vf = isUnord;
    ctx.setNzcv(nf, zf, cf, vf);
    return { handled: true, ok: true };
  }

  // --- 5. Scalar FCSEL ---
  if (
    op === "fcsel" &&
    arm64Bits(word, 30, 24) === 0x1e &&
    arm64Bit(word, 31) === 0 &&
    arm64Bit(word, 21) === 1 &&
    arm64Bits(word, 11, 10) === 3
  ) {
    const ftype = arm64Bits(word, 23, 22);
    if (ftype !== 0 && ftype !== 1) return { handled: false };
    const width: 32 | 64 = ftype === 0 ? 32 : 64;
    const rm = arm64Bits(word, 20, 16);
    const rn = arm64Bits(word, 9, 5);
    const rd = arm64Bits(word, 4, 0);
    const condExpr = ins.condition !== null ? ctx.evalCond(ins.condition) : null;
    const vn = ctx.readVecIdx(rn);
    const vm = ctx.readVecIdx(rm);
    if (condExpr === null || vn === null || vm === null) {
      return { handled: true, ok: false, code: "prove-unmodeled-insn", message: "cannot evaluate fcsel" };
    }
    const aBv = `((_ extract ${String(width - 1)} 0) ${vn})`;
    const bBv = `((_ extract ${String(width - 1)} 0) ${vm})`;
    const resBv = ctx.bindBv(width, `(ite ${condExpr} ${aBv} ${bBv})`);
    return ctx.writeVecNarrowIdx(rd, resBv, width)
      ? { handled: true, ok: true }
      : { handled: true, ok: false, code: "prove-unmodeled-insn", message: "cannot write fcsel" };
  }

  // --- 6. Scalar integer <-> FP conversions: scvtf, ucvtf, fcvtzs, fcvtzu ---
  if (
    (op === "scvtf" || op === "ucvtf" || op === "fcvtzs" || op === "fcvtzu") &&
    arm64Bits(word, 30, 24) === 0x1e &&
    arm64Bit(word, 21) === 1 &&
    arm64Bits(word, 15, 10) === 0
  ) {
    const sf = arm64Bit(word, 31) === 1;
    const ftype = arm64Bits(word, 23, 22);
    if (ftype !== 0 && ftype !== 1) return { handled: false };
    const sort: FpSort = ftype === 0 ? "f32" : "f64";
    const fpW: 32 | 64 = ftype === 0 ? 32 : 64;
    const gprW: 32 | 64 = sf ? 64 : 32;
    const rn = arm64Bits(word, 9, 5);
    const rd = arm64Bits(word, 4, 0);

    if (op === "scvtf" || op === "ucvtf") {
      const gv = ctx.readGprIdx(rn, sf);
      if (gv === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op}` };
      const eb = sort === "f32" ? "8 24" : "11 53";
      const smtRm = fpRoundingToSmt(ctx.rm);
      const convFp = op === "scvtf" ? `((_ to_fp ${eb}) ${smtRm} ${gv})` : `((_ to_fp_unsigned ${eb}) ${smtRm} ${gv})`;
      return ctx.writeVecNarrowIdx(rd, ctx.bindBv(fpW, `(fp.to_ieee_bv ${convFp})`), fpW)
        ? { handled: true, ok: true }
        : { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot write ${op}` };
    }

    // fcvtzs / fcvtzu: ARM64 saturating RTZ conversion (NaN -> 0, overflow -> min/max)
    const vn = ctx.readVecIdx(rn);
    if (vn === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op}` };
    const xFp = fpFromBvSmt(sort, `((_ extract ${String(fpW - 1)} 0) ${vn})`);
    const signed = op === "fcvtzs";
    const zeroLit = gprW === 64 ? "#x0000000000000000" : "#x00000000";
    const loSat = signed ? (gprW === 64 ? "#x8000000000000000" : "#x80000000") : zeroLit;
    const hiSat = signed
      ? (gprW === 64 ? "#x7fffffffffffffff" : "#x7fffffff")
      : (gprW === 64 ? "#xffffffffffffffff" : "#xffffffff");
    const loLit = signed
      ? (sort === "f32"
        ? (gprW === 64 ? "((_ to_fp 8 24) #xdf000000)" : "((_ to_fp 8 24) #xcf000000)")
        : (gprW === 64 ? "((_ to_fp 11 53) #xc3e0000000000000)" : "((_ to_fp 11 53) #xc1e0000000200000)"))
      : (sort === "f32" ? "((_ to_fp 8 24) #xbf800000)" : "((_ to_fp 11 53) #xbff0000000000000)");
    const hiLit = signed
      ? (sort === "f32"
        ? (gprW === 64 ? "((_ to_fp 8 24) #x5f000000)" : "((_ to_fp 8 24) #x4f000000)")
        : (gprW === 64 ? "((_ to_fp 11 53) #x43e0000000000000)" : "((_ to_fp 11 53) #x41e0000000000000)"))
      : (sort === "f32"
        ? (gprW === 64 ? "((_ to_fp 8 24) #x5f800000)" : "((_ to_fp 8 24) #x4f800000)")
        : (gprW === 64 ? "((_ to_fp 11 53) #x43f0000000000000)" : "((_ to_fp 11 53) #x41f0000000000000)"));
    const loCmp = (!signed || (sort === "f64" && gprW === 32)) ? `(fp.leq ${xFp} ${loLit})` : `(fp.lt ${xFp} ${loLit})`;
    const conv = signed ? `((_ fp.to_sbv ${String(gprW)}) RTZ ${xFp})` : `((_ fp.to_ubv ${String(gprW)}) RTZ ${xFp})`;
    const resBv = ctx.bindBv(gprW, `(ite (fp.isNaN ${xFp}) ${zeroLit} (ite ${loCmp} ${loSat} (ite (fp.geq ${xFp} ${hiLit}) ${hiSat} ${conv})))`);
    return ctx.writeGprIdx(rd, resBv, sf)
      ? { handled: true, ok: true }
      : { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot write ${op}` };
  }

  // --- 7. NEON Vector FP 3-same (fadd, fsub, fmul, fdiv, fmin, fmax, fminnm, fmaxnm, fmla, fmls) ---
  // Encoding: bit[31]=0, bit[28:24]=0x0e, bit[21]=1, bit[10]=1
  if (
    arm64Bit(word, 31) === 0 &&
    arm64Bits(word, 28, 24) === 0x0e &&
    arm64Bit(word, 21) === 1 &&
    arm64Bit(word, 10) === 1 &&
    (op === "fadd" || op === "fsub" || op === "fmul" || op === "fdiv" ||
      op === "fmin" || op === "fmax" || op === "fminnm" || op === "fmaxnm" ||
      op === "fmla" || op === "fmls")
  ) {
    const q = arm64Bit(word, 30) === 1;
    const sz = arm64Bit(word, 22) === 1; // 0 = f32 (2s/4s), 1 = f64 (2d)
    if (sz && !q) return { handled: false }; // 1D vector invalid
    const sort: FpSort = sz ? "f64" : "f32";
    const laneBits = sz ? 64 : 32;
    const totalBits: 64 | 128 = q ? 128 : 64;
    const nLanes = totalBits / laneBits;
    const rm = arm64Bits(word, 20, 16);
    const rn = arm64Bits(word, 9, 5);
    const rd = arm64Bits(word, 4, 0);
    const vn = ctx.readVecIdx(rn);
    const vm = ctx.readVecIdx(rm);
    const vd = op === "fmla" || op === "fmls" ? ctx.readVecIdx(rd) : null;
    if (vn === null || vm === null || ((op === "fmla" || op === "fmls") && vd === null)) {
      return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read NEON ${op}` };
    }
    const parts: string[] = [];
    for (let i = nLanes - 1; i >= 0; i--) {
      const hi = (i + 1) * laneBits - 1;
      const lo = i * laneBits;
      const aBv = `((_ extract ${String(hi)} ${String(lo)}) ${vn})`;
      const bBv = `((_ extract ${String(hi)} ${String(lo)}) ${vm})`;
      let res: string | null;
      if (op === "fmla" || op === "fmls") {
        const nanSym = freshNan(ctx.freshBv, sort);
        if (nanSym === null) return { handled: true, ok: false, code: "prove-term-budget", message: `NEON ${op} term budget exceeded` };
        const dBv = `((_ extract ${String(hi)} ${String(lo)}) ${vd as string})`;
        const aFp = fpFromBvSmt(sort, aBv);
        const bFp = fpFromBvSmt(sort, bBv);
        const dFp = fpFromBvSmt(sort, dBv);
        const smtRm = fpRoundingToSmt(ctx.rm);
        const fmaFp = op === "fmla" ? `(fp.fma ${smtRm} ${aFp} ${bFp} ${dFp})` : `(fp.fma ${smtRm} (fp.neg ${aFp}) ${bFp} ${dFp})`;
        res = fpToBvSmt(sort, fmaFp, nanSym);
      } else {
        res = evalScalarArm64Bin(op, sort, aBv, bBv, ctx);
      }
      if (res === null) return { handled: true, ok: false, code: "prove-term-budget", message: `NEON ${op} term budget exceeded` };
      parts.push(ctx.bindBv(laneBits, res));
    }
    let packed = parts[0] as string;
    for (let i = 1; i < parts.length; i++) packed = `(concat ${packed} ${parts[i] as string})`;
    return ctx.writeVecNarrowIdx(rd, ctx.bindBv(totalBits, packed), totalBits)
      ? { handled: true, ok: true }
      : { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot write NEON ${op}` };
  }

  // --- 8. NEON Vector FP 2-reg misc: fabs, fneg, fsqrt, frintn/p/m/z ---
  if (
    arm64Bit(word, 31) === 0 &&
    arm64Bits(word, 28, 24) === 0x0e &&
    arm64Bits(word, 21, 17) === 0x10 &&
    arm64Bits(word, 11, 10) === 2 &&
    (op === "fabs" || op === "fneg" || op === "fsqrt" ||
      op === "frintn" || op === "frintp" || op === "frintm" || op === "frintz")
  ) {
    const q = arm64Bit(word, 30) === 1;
    const sz = arm64Bit(word, 22) === 1;
    if (sz && !q) return { handled: false };
    const sort: FpSort = sz ? "f64" : "f32";
    const laneBits = sz ? 64 : 32;
    const totalBits: 64 | 128 = q ? 128 : 64;
    const nLanes = totalBits / laneBits;
    const rn = arm64Bits(word, 9, 5);
    const rd = arm64Bits(word, 4, 0);
    const vn = ctx.readVecIdx(rn);
    if (vn === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read NEON ${op}` };
    const parts: string[] = [];
    for (let i = nLanes - 1; i >= 0; i--) {
      const hi = (i + 1) * laneBits - 1;
      const lo = i * laneBits;
      const aBv = `((_ extract ${String(hi)} ${String(lo)}) ${vn})`;
      const res = evalScalarArm64Un(op, sort, aBv, ctx);
      if (res === null) return { handled: true, ok: false, code: "prove-term-budget", message: `NEON ${op} term budget exceeded` };
      parts.push(ctx.bindBv(laneBits, res));
    }
    let packed = parts[0] as string;
    for (let i = 1; i < parts.length; i++) packed = `(concat ${packed} ${parts[i] as string})`;
    return ctx.writeVecNarrowIdx(rd, ctx.bindBv(totalBits, packed), totalBits)
      ? { handled: true, ok: true }
      : { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot write NEON ${op}` };
  }

  return { handled: false };
}
