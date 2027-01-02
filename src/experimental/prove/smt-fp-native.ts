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
  fpToBvWitnessConstraint,
  fpUnOpToSmt,
} from "./fp-smt.ts";

// ---------------------------------------------------------------------------
// Supported instruction catalogs
// ---------------------------------------------------------------------------

export const X64_SSE_FP_MNEMONICS: readonly string[] = [
  // Scalar f32 (SSE / SSE4.1)
  "movss", "addss", "subss", "mulss", "divss", "sqrtss", "minss", "maxss", "ucomiss", "comiss", "cmpss", "roundss",
  // Scalar f64 (SSE2 / SSE4.1)
  "movsd", "addsd", "subsd", "mulsd", "divsd", "sqrtsd", "minsd", "maxsd", "ucomisd", "comisd", "cmpsd", "roundsd",
  // Packed f32 / f64 (SSE / SSE2 / SSE3 / SSE4.1)
  "addps", "subps", "mulps", "divps", "sqrtps", "minps", "maxps", "cmpps", "roundps",
  "addpd", "subpd", "mulpd", "divpd", "sqrtpd", "minpd", "maxpd", "cmppd", "roundpd",
  "xorps", "xorpd", "andps", "andpd", "andnps", "andnpd", "orps", "orpd",
  "movaps", "movups", "movapd", "movupd", "movsldup", "movshdup", "movddup",
  "unpcklps", "unpckhps", "unpcklpd", "unpckhpd", "shufps", "shufpd", "movmskps", "movmskpd",
  // Scalar & packed conversions (SSE / SSE2)
  "cvtss2sd", "cvtsd2ss", "cvtsi2ss", "cvtsi2sd", "cvttss2si", "cvttsd2si", "cvtss2si", "cvtsd2si",
  "cvtdq2ps", "cvtps2dq", "cvttps2dq", "cvtps2pd", "cvtpd2ps", "cvtdq2pd", "cvtpd2dq", "cvttpd2dq",
  // VEX AVX / AVX2 & EVEX AVX-512 FP moves, bitwise, comparisons, arithmetic, rounding, conversions, shuffles
  "vmovss", "vmovsd", "vmovaps", "vmovups", "vmovapd", "vmovupd", "vmovsldup", "vmovshdup", "vmovddup",
  "vaddss", "vsubss", "vmulss", "vdivss", "vsqrtss", "vminss", "vmaxss", "vucomiss", "vcomiss", "vcmpss", "vroundss",
  "vaddsd", "vsubsd", "vmulsd", "vdivsd", "vsqrtsd", "vminsd", "vmaxsd", "vucomisd", "vcomisd", "vcmpsd", "vroundsd",
  "vaddps", "vsubps", "vmulps", "vdivps", "vsqrtps", "vminps", "vmaxps", "vcmpps", "vroundps",
  "vaddpd", "vsubpd", "vmulpd", "vdivpd", "vsqrtpd", "vminpd", "vmaxpd", "vcmppd", "vroundpd",
  "vxorps", "vxorpd", "vandps", "vandpd", "vandnps", "vandnpd", "vorps", "vorpd",
  "vunpcklps", "vunpckhps", "vunpcklpd", "vunpckhpd", "vshufps", "vshufpd", "vmovmskps", "vmovmskpd",
  "vbroadcastss", "vbroadcastsd", "vbroadcastf128",
  "vblendps", "vblendpd", "vblendvps", "vblendvpd", "vpblendd",
  "vpermilps", "vpermilpd", "vpermpd", "vperm2f128", "vinsertf128", "vextractf128",
  "vcvtss2sd", "vcvtsd2ss", "vcvtsi2ss", "vcvtsi2sd", "vcvttss2si", "vcvttsd2si", "vcvtss2si", "vcvtsd2si",
  "vcvtdq2ps", "vcvtps2dq", "vcvttps2dq", "vcvtps2pd", "vcvtpd2ps", "vcvtdq2pd", "vcvtpd2dq", "vcvttpd2dq",
  "vcvtph2ps",
  // FMA3 (VEX & EVEX) scalar and packed fused multiply-add/subtract
  "vfmadd132ps", "vfmadd132pd", "vfmadd132ss", "vfmadd132sd",
  "vfmadd213ps", "vfmadd213pd", "vfmadd213ss", "vfmadd213sd",
  "vfmadd231ps", "vfmadd231pd", "vfmadd231ss", "vfmadd231sd",
  "vfmsub132ps", "vfmsub132pd", "vfmsub132ss", "vfmsub132sd",
  "vfmsub213ps", "vfmsub213pd", "vfmsub213ss", "vfmsub213sd",
  "vfmsub231ps", "vfmsub231pd", "vfmsub231ss", "vfmsub231sd",
  "vfnmadd132ps", "vfnmadd132pd", "vfnmadd132ss", "vfnmadd132sd",
  "vfnmadd213ps", "vfnmadd213pd", "vfnmadd213ss", "vfnmadd213sd",
  "vfnmadd231ps", "vfnmadd231pd", "vfnmadd231ss", "vfnmadd231sd",
  "vfnmsub132ps", "vfnmsub132pd", "vfnmsub132ss", "vfnmsub132sd",
  "vfnmsub213ps", "vfnmsub213pd", "vfnmsub213ss", "vfnmsub213sd",
  "vfnmsub231ps", "vfnmsub231pd", "vfnmsub231ss", "vfnmsub231sd",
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

type FreshBvFn = (bits: 32 | 64, constraint: (sym: string) => string, exact?: boolean) => string | null;

function freshNan(freshBv: FreshBvFn, sort: FpSort): string | null {
  return freshBv(sort === "f32" ? 32 : 64, (sym) => fpNanBvConstraint(sort, sym), false);
}

/**
 * Lowers `fpTerm : (_ FloatingPoint eb sb)` into a fresh bit-vector witness `w : (_ BitVec 32|64)`
 * constrained by standard SMT-LIB2 `(= ((_ to_fp eb sb) w) fpTerm)` (never Z3's `fp.to_ieee_bv`).
 * Pass `exact = true` only when `fpTerm` is mathematically guaranteed non-NaN (e.g. int->FP).
 */
function fpToBv(freshBv: FreshBvFn, sort: FpSort, fpTerm: string, exact: boolean = false): string | null {
  return freshBv(sort === "f32" ? 32 : 64, (sym) => fpToBvWitnessConstraint(sort, sym, fpTerm), exact);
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
  freshBv: FreshBvFn,
): string | null {
  const nanSym = freshNan(freshBv, sort);
  if (nanSym === null) return null;
  const aFp = fpFromBvSmt(sort, aBv);
  const bFp = fpFromBvSmt(sort, bBv);
  const aSNaN = isSignalingNaNBv(sort, aBv);
  const bSNaN = isSignalingNaNBv(sort, bBv);
  const aQNaN = isQuietNaNBv(sort, aBv);
  const bQNaN = isQuietNaNBv(sort, bBv);
  const normalMin = fpToBv(freshBv, sort, fpBinOpToSmt("fp_min", aFp, bFp, "RNE"));
  if (normalMin === null) return null;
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
  freshBv: FreshBvFn,
): string | null {
  const nanSym = freshNan(freshBv, sort);
  if (nanSym === null) return null;
  const aFp = fpFromBvSmt(sort, aBv);
  const bFp = fpFromBvSmt(sort, bBv);
  const aSNaN = isSignalingNaNBv(sort, aBv);
  const bSNaN = isSignalingNaNBv(sort, bBv);
  const aQNaN = isQuietNaNBv(sort, aBv);
  const bQNaN = isQuietNaNBv(sort, bBv);
  const normalMax = fpToBv(freshBv, sort, fpBinOpToSmt("fp_max", aFp, bFp, "RNE"));
  if (normalMax === null) return null;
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
  /** Reads an AVX-512 opmask register `k1..k7` as a 64-bit bit-vector, when available. */
  readKmask?(kIdx: number): string | null;
  /** Loads `byteWidth` (4, 8, 16, 32, or 64) bytes from the decoded memory operand of `ins`. */
  loadMemOperand(ins: X64DecodedInsn, byteWidth: 4 | 8 | 16 | 32 | 64, elemBytes?: number): string | null;
  /** Stores `valTerm` (`byteWidth * 8` bits) to the decoded memory operand of `ins`. */
  storeMemOperand(ins: X64DecodedInsn, valTerm: string, byteWidth: 4 | 8 | 16 | 32 | 64, elemBytes?: number): boolean;
  /** Sets x86-64 arithmetic/comparison flags for `ucomiss` / `ucomisd` / `vucomiss` / `vucomisd`. */
  setFlags(zf: string, cf: string, pf: string, sf: string, of: string): void;
  /** Declares a fresh symbolic bit-vector with an assertion constraint. */
  freshBv(bits: 32 | 64, constraint: (sym: string) => string, exact?: boolean): string | null;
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

function readVecSlice(regName: string, bits: number, ctx: X64FpStepContext): string | null {
  const full = ctx.readXmm(regName);
  if (full === null || bits > ctx.vecBits) return null;
  return bits === ctx.vecBits ? full : `((_ extract ${String(bits - 1)} 0) ${full})`;
}

function writeX64VecDst(
  dstReg: string,
  valTerm: string,
  writtenBits: number,
  isVex: boolean,
  ctx: X64FpStepContext,
): NativeFpStepResult {
  let nextVal: string;
  if (isVex) {
    nextVal = zeroExtendToVec(valTerm, writtenBits, ctx.vecBits);
  } else {
    const dv = ctx.readXmm(dstReg);
    if (dv === null) {
      return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${dstReg}` };
    }
    nextVal = replaceLowBits(dv, ctx.vecBits, valTerm, writtenBits);
  }
  return ctx.writeXmm(dstReg, nextVal)
    ? { handled: true, ok: true }
    : { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot write ${dstReg}` };
}

function packLanesMsbToLsb(parts: readonly string[]): string {
  let acc = parts[0] as string;
  for (let i = 1; i < parts.length; i++) {
    acc = `(concat ${acc} ${parts[i] as string})`;
  }
  return acc;
}

function applyEvexLaneMask(
  ins: X64DecodedInsn,
  lanePartsMsbToLsb: readonly string[],
  laneBits: number,
  dstReg: string,
  ctx: X64FpStepContext,
): { ok: true; packed: string } | { ok: false; code: string; message: string } {
  const maskIdx = ins.evexMask;
  if (maskIdx === undefined || maskIdx === 0) {
    return { ok: true, packed: packLanesMsbToLsb(lanePartsMsbToLsb) };
  }
  if (ctx.readKmask === undefined) {
    return { ok: false, code: "prove-unmodeled-insn", message: `${ins.opName} EVEX mask k${String(maskIdx)} unavailable` };
  }
  const kTerm = ctx.readKmask(maskIdx);
  if (kTerm === null) {
    return { ok: false, code: "prove-unmodeled-insn", message: `${ins.opName} cannot read EVEX mask k${String(maskIdx)}` };
  }
  const zeroing = ins.evexZeroing === true;
  const oldDst = zeroing ? null : ctx.readXmm(dstReg);
  if (!zeroing && oldDst === null) {
    return { ok: false, code: "prove-unmodeled-insn", message: `${ins.opName} cannot read merge dst ${dstReg}` };
  }
  const nLanes = lanePartsMsbToLsb.length;
  const zeroLane = bvZeroHex(laneBits);
  const maskedParts: string[] = [];
  for (let p = 0; p < nLanes; p++) {
    const laneIdx = nLanes - 1 - p;
    const bitCond = `(= ((_ extract ${String(laneIdx)} ${String(laneIdx)}) ${kTerm}) #b1)`;
    const fallback = zeroing
      ? zeroLane
      : `((_ extract ${String((laneIdx + 1) * laneBits - 1)} ${String(laneIdx * laneBits)}) ${oldDst as string})`;
    maskedParts.push(ctx.bindBv(laneBits, `(ite ${bitCond} ${lanePartsMsbToLsb[p] as string} ${fallback})`));
  }
  return { ok: true, packed: packLanesMsbToLsb(maskedParts) };
}

/** Intel SDM Vol. 2B `ROUND*`/`VROUND*` imm8[2:0] -> effective IEEE-754 rounding mode. */
function x86RoundImmToRm(imm8: number, mxcsrRm: FpRoundingMode): FpRoundingMode {
  if ((imm8 & 4) !== 0) return mxcsrRm;
  const rc = imm8 & 3;
  if (rc === 1) return "RTN";
  if (rc === 2) return "RTP";
  if (rc === 3) return "RTZ";
  return "RNE";
}

/** Intel SDM Vol. 2A Table 3-1 `CMP*`/`VCMP*` predicate decoding (0..7 legacy SSE, 0..31 VEX AVX). */
function evalX86FpCmpPred(sort: FpSort, aBv: string, bBv: string, imm8: number, isVex: boolean): string {
  const pred = isVex ? (imm8 & 31) : (imm8 & 7);
  const aFp = fpFromBvSmt(sort, aBv);
  const bFp = fpFromBvSmt(sort, bBv);
  const unord = `(or (fp.isNaN ${aFp}) (fp.isNaN ${bFp}))`;
  const ord = `(not ${unord})`;
  switch (pred & 15) {
    case 0: return `(fp.eq ${aFp} ${bFp})`;
    case 1: return `(fp.lt ${aFp} ${bFp})`;
    case 2: return `(fp.leq ${aFp} ${bFp})`;
    case 3: return unord;
    case 4: return `(not (fp.eq ${aFp} ${bFp}))`;
    case 5: return `(not (fp.lt ${aFp} ${bFp}))`;
    case 6: return `(not (fp.leq ${aFp} ${bFp}))`;
    case 7: return ord;
    case 8: return `(or ${unord} (fp.eq ${aFp} ${bFp}))`;
    case 9: return `(not (fp.geq ${aFp} ${bFp}))`;
    case 10: return `(not (fp.gt ${aFp} ${bFp}))`;
    case 11: return "false";
    case 12: return `(and ${ord} (not (fp.eq ${aFp} ${bFp})))`;
    case 13: return `(fp.geq ${aFp} ${bFp})`;
    case 14: return `(fp.gt ${aFp} ${bFp})`;
    default: return "true";
  }
}

/**
 * Exact x86-64 FP -> signed integer conversion (Intel SDM Vol. 2A `CVT*2SI`/`CVT*2DQ`):
 * Rounds `xFp` to an integral IEEE-754 value under `rm` first; if the integral value is NaN or
 * outside `[-2^(dstBits-1), 2^(dstBits-1) - 1]`, returns integer indefinite (`0x8000...`).
 */
function x86FpToSignedIntBv(fromSort: FpSort, xFp: string, dstBits: 32 | 64, rm: FpRoundingMode): string {
  const smtRm = fpRoundingToSmt(rm);
  const rFp = `(fp.roundToIntegral ${smtRm} ${xFp})`;
  const indef = dstBits === 64 ? "#x8000000000000000" : "#x80000000";
  const loExact =
    fromSort === "f32"
      ? (dstBits === 64 ? "((_ to_fp 8 24) #xdf000000)" : "((_ to_fp 8 24) #xcf000000)")
      : (dstBits === 64 ? "((_ to_fp 11 53) #xc3e0000000000000)" : "((_ to_fp 11 53) #xc1e0000000000000)");
  const hiExact =
    fromSort === "f32"
      ? (dstBits === 64 ? "((_ to_fp 8 24) #x5f000000)" : "((_ to_fp 8 24) #x4f000000)")
      : (dstBits === 64 ? "((_ to_fp 11 53) #x43e0000000000000)" : "((_ to_fp 11 53) #x41e0000000000000)");
  const oob = `(or (fp.isNaN ${rFp}) (fp.lt ${rFp} ${loExact}) (fp.geq ${rFp} ${hiExact}))`;
  const conv = `((_ fp.to_sbv ${String(dstBits)}) ${smtRm} ${xFp})`;
  return `(ite ${oob} ${indef} ${conv})`;
}

/**
 * Parses an x86-64 FMA3 mnemonic (`vfmadd`/`vfmsub`/`vfnmadd`/`vfnmsub` × `132`/`213`/`231` × `ps`/`pd`/`ss`/`sd`).
 */
function parseX64Fma3Mnemonic(op: string): {
  kind: "madd" | "msub" | "nmadd" | "nmsub";
  order: "132" | "213" | "231";
  suffix: "ps" | "pd" | "ss" | "sd";
} | null {
  let kind: "madd" | "msub" | "nmadd" | "nmsub";
  let rest: string;
  if (op.startsWith("vfmadd")) {
    kind = "madd";
    rest = op.slice(6);
  } else if (op.startsWith("vfmsub")) {
    kind = "msub";
    rest = op.slice(6);
  } else if (op.startsWith("vfnmadd")) {
    kind = "nmadd";
    rest = op.slice(7);
  } else if (op.startsWith("vfnmsub")) {
    kind = "nmsub";
    rest = op.slice(7);
  } else {
    return null;
  }
  if (rest.length !== 5) return null;
  const ord = rest.slice(0, 3);
  const suf = rest.slice(3);
  if (ord !== "132" && ord !== "213" && ord !== "231") return null;
  if (suf !== "ps" && suf !== "pd" && suf !== "ss" && suf !== "sd") return null;
  return { kind, order: ord, suffix: suf };
}

function evalFma3Lane(
  kind: "madd" | "msub" | "nmadd" | "nmsub",
  order: "132" | "213" | "231",
  sort: FpSort,
  op1Bv: string,
  op2Bv: string,
  op3Bv: string,
  ctx: X64FpStepContext,
): string | null {
  const o1 = fpFromBvSmt(sort, op1Bv);
  const o2 = fpFromBvSmt(sort, op2Bv);
  const o3 = fpFromBvSmt(sort, op3Bv);
  const mulA = order === "132" ? o1 : o2;
  const mulB = order === "213" ? o1 : o3;
  const addC = order === "132" ? o2 : order === "213" ? o3 : o1;
  const smtRm = fpRoundingToSmt(ctx.rm);
  const aTerm = kind === "nmadd" || kind === "nmsub" ? `(fp.neg ${mulA})` : mulA;
  const cTerm = kind === "msub" || kind === "nmsub" ? `(fp.neg ${addC})` : addC;
  return fpToBv(ctx.freshBv, sort, `(fp.fma ${smtRm} ${aTerm} ${mulB} ${cTerm})`);
}

/**
 * Symbolically steps one x86-64 SSE/SSE2/SSE4.1/AVX/AVX2/FMA3/AVX-512 floating-point instruction
 * using `QF_FPBV` with conservative NaN payload semantics.
 */
export function stepX64FpInsn(ins: X64DecodedInsn, ctx: X64FpStepContext): NativeFpStepResult {
  const op = ins.opName;
  if (!isX64FpMnemonic(op)) return { handled: false };

  const isVex = op.startsWith("v");
  const baseOp = isVex ? op.slice(1) : op;
  const hasMem = ins.memAccess.length > 0;
  const dstReg = ins.dstReg;
  const srcReg = ins.srcReg;
  const srcReg2 = ins.srcReg2;

  // --- 0. FMA3 (VEX & EVEX): vfmadd/vfmsub/vfnmadd/vfnmsub {132,213,231} {ps,pd,ss,sd} ---
  const fma = parseX64Fma3Mnemonic(op);
  if (fma !== null) {
    if (!isXmmName(dstReg) || !isXmmName(srcReg)) {
      return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires vector dst and src1` };
    }
    const sort: FpSort = fma.suffix === "ps" || fma.suffix === "ss" ? "f32" : "f64";
    const laneBits = sort === "f32" ? 32 : 64;
    if (fma.suffix === "ss" || fma.suffix === "sd") {
      const bw: 4 | 8 = sort === "f32" ? 4 : 8;
      const d128 = readVecSlice(dstReg, 128, ctx);
      const s1 = readVecSlice(srcReg, 128, ctx);
      if (d128 === null || s1 === null) {
        return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} operands` };
      }
      const op1Bv = `((_ extract ${String(laneBits - 1)} 0) ${d128})`;
      const op2Bv = `((_ extract ${String(laneBits - 1)} 0) ${s1})`;
      let op3Bv: string | null = null;
      if (hasMem) {
        op3Bv = ctx.loadMemOperand(ins, bw);
      } else if (isXmmName(srcReg2)) {
        op3Bv = readVecSlice(srcReg2, laneBits, ctx);
      }
      if (op3Bv === null) {
        return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} src2` };
      }
      const resBv = evalFma3Lane(fma.kind, fma.order, sort, op1Bv, op2Bv, op3Bv, ctx);
      if (resBv === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${op} term budget exceeded` };
      const bound = ctx.bindBv(laneBits, resBv);
      // Intel SDM Vol. 2C: scalar VFMADD*SS/SD preserves DEST[127:32/64] from old DEST and zeroes [MAXVL-1:128].
      const low128 = replaceLowBits(d128, 128, bound, laneBits);
      return writeX64VecDst(dstReg, low128, 128, true, ctx);
    }
    const w = ins.opWidth === 512 ? 512 : ins.opWidth === 256 ? 256 : 128;
    const bw: 16 | 32 | 64 = w === 512 ? 64 : w === 256 ? 32 : 16;
    const elemBytes = laneBits / 8;
    const nLanes = w / laneBits;
    const op1Vec = readVecSlice(dstReg, w, ctx);
    const op2Vec = readVecSlice(srcReg, w, ctx);
    let op3Vec: string | null = null;
    if (hasMem) {
      op3Vec = ctx.loadMemOperand(ins, bw, elemBytes);
    } else if (isXmmName(srcReg2)) {
      op3Vec = readVecSlice(srcReg2, w, ctx);
    }
    if (op1Vec === null || op2Vec === null || op3Vec === null) {
      return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} vector operands` };
    }
    const hasEvexMask = ins.evexMask !== undefined && ins.evexMask !== 0;
    const parts: string[] = [];
    for (let i = nLanes - 1; i >= 0; i--) {
      const hi = (i + 1) * laneBits - 1;
      const lo = i * laneBits;
      const resBv = evalFma3Lane(
        fma.kind,
        fma.order,
        sort,
        `((_ extract ${String(hi)} ${String(lo)}) ${op1Vec})`,
        `((_ extract ${String(hi)} ${String(lo)}) ${op2Vec})`,
        `((_ extract ${String(hi)} ${String(lo)}) ${op3Vec})`,
        ctx,
      );
      if (resBv === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${op} term budget exceeded` };
      parts.push(hasEvexMask ? resBv : ctx.bindBv(laneBits, resBv));
    }
    const masked = applyEvexLaneMask(ins, parts, laneBits, dstReg, ctx);
    if (!masked.ok) return { handled: true, ok: false, code: masked.code, message: masked.message };
    return writeX64VecDst(dstReg, ctx.bindBv(w, masked.packed), w, true, ctx);
  }

  // --- 1. Scalar moves: movss / movsd / vmovss / vmovsd ---
  if (baseOp === "movss" || baseOp === "movsd") {
    const bw: 4 | 8 = baseOp === "movss" ? 4 : 8;
    const bits = bw * 8;
    if (hasMem && dstReg === null && isXmmName(srcReg)) {
      const low = readVecSlice(srcReg, bits, ctx);
      if (low === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${srcReg}` };
      if (!ctx.storeMemOperand(ins, low, bw)) {
        return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot store ${op}` };
      }
      return { handled: true, ok: true };
    }
    if (isXmmName(dstReg)) {
      if (hasMem) {
        const loaded = ctx.loadMemOperand(ins, bw);
        if (loaded === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot load ${op}` };
        const low128 = zeroExtendToVec(loaded, bits, 128);
        return writeX64VecDst(dstReg, low128, 128, isVex, ctx);
      }
      if (isVex && isXmmName(srcReg) && isXmmName(srcReg2)) {
        const s1 = readVecSlice(srcReg, 128, ctx);
        const s2 = readVecSlice(srcReg2, bits, ctx);
        if (s1 === null || s2 === null) {
          return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} operands` };
        }
        const low128 = replaceLowBits(s1, 128, s2, bits);
        return writeX64VecDst(dstReg, low128, 128, true, ctx);
      }
      if (!isVex && isXmmName(srcReg)) {
        const low = readVecSlice(srcReg, bits, ctx);
        if (low === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} operands` };
        return writeX64VecDst(dstReg, low, bits, false, ctx);
      }
    }
    return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `unsupported ${op} operand form` };
  }

  // --- 2. Packed moves: movaps/movups/movapd/movupd & vmov* (128/256/512) ---
  if (baseOp === "movaps" || baseOp === "movups" || baseOp === "movapd" || baseOp === "movupd") {
    const w = isVex ? (ins.opWidth === 512 ? 512 : ins.opWidth === 256 ? 256 : 128) : 128;
    const bw: 16 | 32 | 64 = w === 512 ? 64 : w === 256 ? 32 : 16;
    const elemBytes = baseOp.endsWith("ps") ? 4 : 8;
    if (hasMem && dstReg === null && isXmmName(srcReg)) {
      const sv = readVecSlice(srcReg, w, ctx);
      if (sv === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${srcReg}` };
      return ctx.storeMemOperand(ins, sv, bw, elemBytes)
        ? { handled: true, ok: true }
        : { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot store ${op}` };
    }
    if (isXmmName(dstReg)) {
      let srcVec: string | null = null;
      if (hasMem) {
        srcVec = ctx.loadMemOperand(ins, bw, elemBytes);
      } else if (isXmmName(srcReg)) {
        srcVec = readVecSlice(srcReg, w, ctx);
      }
      if (srcVec === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} source` };
      if (ins.evexMask !== undefined && ins.evexMask !== 0) {
        const laneBits = elemBytes * 8;
        const nLanes = w / laneBits;
        const parts: string[] = [];
        for (let i = nLanes - 1; i >= 0; i--) {
          parts.push(`((_ extract ${String((i + 1) * laneBits - 1)} ${String(i * laneBits)}) ${srcVec})`);
        }
        const masked = applyEvexLaneMask(ins, parts, laneBits, dstReg, ctx);
        if (!masked.ok) return { handled: true, ok: false, code: masked.code, message: masked.message };
        srcVec = ctx.bindBv(w, masked.packed);
      }
      return writeX64VecDst(dstReg, srcVec, w, isVex, ctx);
    }
    return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `unsupported ${op} operand form` };
  }

  // --- 2b. Duplicating loads/moves: movsldup/movshdup/movddup & v* ---
  if (baseOp === "movsldup" || baseOp === "movshdup" || baseOp === "movddup") {
    if (!isXmmName(dstReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires vec dst` };
    const w = isVex ? (ins.opWidth === 256 ? 256 : 128) : 128;
    if (baseOp === "movddup") {
      const memBw: 8 | 32 = w === 256 ? 32 : 8;
      let srcVal: string | null = null;
      if (hasMem) {
        srcVal = ctx.loadMemOperand(ins, memBw);
      } else if (isXmmName(srcReg)) {
        srcVal = readVecSlice(srcReg, w, ctx);
      }
      if (srcVal === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} source` };
      let res: string;
      if (w === 128) {
        const lo64 = hasMem ? srcVal : `((_ extract 63 0) ${srcVal})`;
        res = ctx.bindBv(128, `(concat ${lo64} ${lo64})`);
      } else {
        const l0 = `((_ extract 63 0) ${srcVal})`;
        const l2 = `((_ extract 191 128) ${srcVal})`;
        res = ctx.bindBv(256, `(concat (concat ${l2} ${l2}) (concat ${l0} ${l0}))`);
      }
      return writeX64VecDst(dstReg, res, w, isVex, ctx);
    }
    const bw: 16 | 32 = w === 256 ? 32 : 16;
    let srcVec: string | null = null;
    if (hasMem) {
      srcVec = ctx.loadMemOperand(ins, bw);
    } else if (isXmmName(srcReg)) {
      srcVec = readVecSlice(srcReg, w, ctx);
    }
    if (srcVec === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} source` };
    const nPairs = w / 64;
    const isHigh = baseOp === "movshdup";
    const parts: string[] = [];
    for (let p = nPairs - 1; p >= 0; p--) {
      const laneIdx = p * 2 + (isHigh ? 1 : 0);
      const lane = `((_ extract ${String(laneIdx * 32 + 31)} ${String(laneIdx * 32)}) ${srcVec})`;
      parts.push(lane, lane);
    }
    return writeX64VecDst(dstReg, ctx.bindBv(w, packLanesMsbToLsb(parts)), w, isVex, ctx);
  }

  // --- 2c. Broadcasts: vbroadcastss, vbroadcastsd, vbroadcastf128 ---
  if (op === "vbroadcastss" || op === "vbroadcastsd" || op === "vbroadcastf128") {
    if (!isXmmName(dstReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires vec dst` };
    const w = ins.opWidth === 512 ? 512 : ins.opWidth === 256 ? 256 : 128;
    const elemBw: 4 | 8 | 16 = op === "vbroadcastss" ? 4 : op === "vbroadcastsd" ? 8 : 16;
    const elemBits = elemBw * 8;
    let elemVal: string | null = null;
    if (hasMem) {
      elemVal = ctx.loadMemOperand(ins, elemBw);
    } else if (isXmmName(srcReg)) {
      elemVal = readVecSlice(srcReg, elemBits, ctx);
    }
    if (elemVal === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} source` };
    const count = w / elemBits;
    const parts: string[] = [];
    for (let i = 0; i < count; i++) parts.push(elemVal);
    return writeX64VecDst(dstReg, ctx.bindBv(w, packLanesMsbToLsb(parts)), w, true, ctx);
  }

  // --- 3. Packed bitwise: xor/and/andn/or (ps/pd) & v* (128/256/512) ---
  if (
    baseOp === "xorps" || baseOp === "xorpd" ||
    baseOp === "andps" || baseOp === "andpd" ||
    baseOp === "andnps" || baseOp === "andnpd" ||
    baseOp === "orps" || baseOp === "orpd"
  ) {
    if (!isXmmName(dstReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires vec dst` };
    const w = isVex ? (ins.opWidth === 512 ? 512 : ins.opWidth === 256 ? 256 : 128) : 128;
    const bw: 16 | 32 | 64 = w === 512 ? 64 : w === 256 ? 32 : 16;
    const lhsReg = isVex ? srcReg : dstReg;
    const rhsReg = isVex ? srcReg2 : srcReg;
    if (!isXmmName(lhsReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} lhs` };
    const aVec = readVecSlice(lhsReg, w, ctx);
    let bVec: string | null = null;
    if (hasMem) {
      bVec = ctx.loadMemOperand(ins, bw);
    } else if (isXmmName(rhsReg)) {
      bVec = readVecSlice(rhsReg, w, ctx);
    }
    if (aVec === null || bVec === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} operands` };
    let resExpr: string;
    if (baseOp.startsWith("andn")) {
      resExpr = `(bvand (bvnot ${aVec}) ${bVec})`;
    } else {
      const bvOp = baseOp.startsWith("xor") ? "bvxor" : baseOp.startsWith("and") ? "bvand" : "bvor";
      resExpr = `(${bvOp} ${aVec} ${bVec})`;
    }
    return writeX64VecDst(dstReg, ctx.bindBv(w, resExpr), w, isVex, ctx);
  }

  // --- 3b. Shuffles, unpacks, blends, permutes, insert/extract, movmsk ---
  if (baseOp === "shufps" || baseOp === "shufpd") {
    if (!isXmmName(dstReg) || ins.immediate === null) {
      return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires vec dst and imm8` };
    }
    const w = isVex ? (ins.opWidth === 256 ? 256 : 128) : 128;
    const bw: 16 | 32 = w === 256 ? 32 : 16;
    const lhsReg = isVex ? srcReg : dstReg;
    const rhsReg = isVex ? srcReg2 : srcReg;
    if (!isXmmName(lhsReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} lhs` };
    const aVec = readVecSlice(lhsReg, w, ctx);
    let bVec: string | null = null;
    if (hasMem) {
      bVec = ctx.loadMemOperand(ins, bw);
    } else if (isXmmName(rhsReg)) {
      bVec = readVecSlice(rhsReg, w, ctx);
    }
    if (aVec === null || bVec === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} operands` };
    const imm = ins.immediate & 0xff;
    const blocks = w / 128;
    const blockParts: string[] = [];
    for (let blk = blocks - 1; blk >= 0; blk--) {
      const baseBit = blk * 128;
      if (baseOp === "shufps") {
        const pick32 = (vec: string, lane: number): string =>
          `((_ extract ${String(baseBit + lane * 32 + 31)} ${String(baseBit + lane * 32)}) ${vec})`;
        const l0 = pick32(aVec, imm & 3);
        const l1 = pick32(aVec, (imm >>> 2) & 3);
        const l2 = pick32(bVec, (imm >>> 4) & 3);
        const l3 = pick32(bVec, (imm >>> 6) & 3);
        blockParts.push(`(concat (concat ${l3} ${l2}) (concat ${l1} ${l0}))`);
      } else {
        const bitBase = blk * 2;
        const pick64 = (vec: string, lane: number): string =>
          `((_ extract ${String(baseBit + lane * 64 + 63)} ${String(baseBit + lane * 64)}) ${vec})`;
        const l0 = pick64(aVec, (imm >>> bitBase) & 1);
        const l1 = pick64(bVec, (imm >>> (bitBase + 1)) & 1);
        blockParts.push(`(concat ${l1} ${l0})`);
      }
    }
    return writeX64VecDst(dstReg, ctx.bindBv(w, packLanesMsbToLsb(blockParts)), w, isVex, ctx);
  }

  if (baseOp === "unpcklps" || baseOp === "unpckhps" || baseOp === "unpcklpd" || baseOp === "unpckhpd") {
    if (!isXmmName(dstReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires vec dst` };
    const w = isVex ? (ins.opWidth === 256 ? 256 : 128) : 128;
    const bw: 16 | 32 = w === 256 ? 32 : 16;
    const lhsReg = isVex ? srcReg : dstReg;
    const rhsReg = isVex ? srcReg2 : srcReg;
    if (!isXmmName(lhsReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} lhs` };
    const aVec = readVecSlice(lhsReg, w, ctx);
    let bVec: string | null = null;
    if (hasMem) {
      bVec = ctx.loadMemOperand(ins, bw);
    } else if (isXmmName(rhsReg)) {
      bVec = readVecSlice(rhsReg, w, ctx);
    }
    if (aVec === null || bVec === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} operands` };
    const isPs = baseOp.endsWith("ps");
    const isHi = baseOp.includes("hps") || baseOp.includes("hpd");
    const blocks = w / 128;
    const blockParts: string[] = [];
    for (let blk = blocks - 1; blk >= 0; blk--) {
      const baseBit = blk * 128;
      if (isPs) {
        const off = isHi ? 2 : 0;
        const pick = (vec: string, lane: number): string =>
          `((_ extract ${String(baseBit + lane * 32 + 31)} ${String(baseBit + lane * 32)}) ${vec})`;
        blockParts.push(`(concat (concat ${pick(bVec, off + 1)} ${pick(aVec, off + 1)}) (concat ${pick(bVec, off)} ${pick(aVec, off)}))`);
      } else {
        const lane = isHi ? 1 : 0;
        const pick = (vec: string): string =>
          `((_ extract ${String(baseBit + lane * 64 + 63)} ${String(baseBit + lane * 64)}) ${vec})`;
        blockParts.push(`(concat ${pick(bVec)} ${pick(aVec)})`);
      }
    }
    return writeX64VecDst(dstReg, ctx.bindBv(w, packLanesMsbToLsb(blockParts)), w, isVex, ctx);
  }

  if (op === "vblendps" || op === "vblendpd" || op === "vpblendd") {
    if (!isXmmName(dstReg) || !isXmmName(srcReg) || ins.immediate === null) {
      return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires vec operands and imm8` };
    }
    const w = ins.opWidth === 256 ? 256 : 128;
    const bw: 16 | 32 = w === 256 ? 32 : 16;
    const laneBits = op === "vblendpd" ? 64 : 32;
    const nLanes = w / laneBits;
    const aVec = readVecSlice(srcReg, w, ctx);
    let bVec: string | null = null;
    if (hasMem) bVec = ctx.loadMemOperand(ins, bw);
    else if (isXmmName(srcReg2)) bVec = readVecSlice(srcReg2, w, ctx);
    if (aVec === null || bVec === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} operands` };
    const imm = ins.immediate & 0xff;
    const parts: string[] = [];
    for (let i = nLanes - 1; i >= 0; i--) {
      const src = ((imm >>> i) & 1) !== 0 ? bVec : aVec;
      parts.push(`((_ extract ${String((i + 1) * laneBits - 1)} ${String(i * laneBits)}) ${src})`);
    }
    return writeX64VecDst(dstReg, ctx.bindBv(w, packLanesMsbToLsb(parts)), w, true, ctx);
  }

  if (op === "vblendvps" || op === "vblendvpd") {
    const ctrlReg = ins.ctrlReg ?? null;
    if (!isXmmName(dstReg) || !isXmmName(srcReg) || !isXmmName(ctrlReg)) {
      return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires vec operands and ctrl reg` };
    }
    const w = ins.opWidth === 256 ? 256 : 128;
    const bw: 16 | 32 = w === 256 ? 32 : 16;
    const laneBits = op === "vblendvpd" ? 64 : 32;
    const nLanes = w / laneBits;
    const aVec = readVecSlice(srcReg, w, ctx);
    const cVec = readVecSlice(ctrlReg, w, ctx);
    let bVec: string | null = null;
    if (hasMem) bVec = ctx.loadMemOperand(ins, bw);
    else if (isXmmName(srcReg2)) bVec = readVecSlice(srcReg2, w, ctx);
    if (aVec === null || bVec === null || cVec === null) {
      return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} operands` };
    }
    const parts: string[] = [];
    for (let i = nLanes - 1; i >= 0; i--) {
      const hi = (i + 1) * laneBits - 1;
      const lo = i * laneBits;
      const aLane = `((_ extract ${String(hi)} ${String(lo)}) ${aVec})`;
      const bLane = `((_ extract ${String(hi)} ${String(lo)}) ${bVec})`;
      const signBit = `(= ((_ extract ${String(hi)} ${String(hi)}) ${cVec}) #b1)`;
      parts.push(ctx.bindBv(laneBits, `(ite ${signBit} ${bLane} ${aLane})`));
    }
    return writeX64VecDst(dstReg, ctx.bindBv(w, packLanesMsbToLsb(parts)), w, true, ctx);
  }

  if (op === "vpermilps" || op === "vpermilpd" || op === "vpermpd") {
    if (!isXmmName(dstReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires vec dst` };
    const w = ins.opWidth === 256 ? 256 : 128;
    const bw: 16 | 32 = w === 256 ? 32 : 16;
    if (ins.immediate !== null) {
      let srcVec: string | null = null;
      if (hasMem) srcVec = ctx.loadMemOperand(ins, bw);
      else if (isXmmName(srcReg)) srcVec = readVecSlice(srcReg, w, ctx);
      if (srcVec === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} src` };
      const imm = ins.immediate & 0xff;
      if (op === "vpermpd") {
        const parts: string[] = [];
        for (let i = 3; i >= 0; i--) {
          const sel = (imm >>> (i * 2)) & 3;
          parts.push(`((_ extract ${String(sel * 64 + 63)} ${String(sel * 64)}) ${srcVec})`);
        }
        return writeX64VecDst(dstReg, ctx.bindBv(256, packLanesMsbToLsb(parts)), 256, true, ctx);
      }
      const blocks = w / 128;
      const blockParts: string[] = [];
      for (let blk = blocks - 1; blk >= 0; blk--) {
        const baseBit = blk * 128;
        if (op === "vpermilps") {
          const pick = (lane: number): string =>
            `((_ extract ${String(baseBit + lane * 32 + 31)} ${String(baseBit + lane * 32)}) ${srcVec})`;
          blockParts.push(
            `(concat (concat ${pick((imm >>> 6) & 3)} ${pick((imm >>> 4) & 3)}) (concat ${pick((imm >>> 2) & 3)} ${pick(imm & 3)}))`,
          );
        } else {
          const bitBase = blk * 2;
          const pick = (lane: number): string =>
            `((_ extract ${String(baseBit + lane * 64 + 63)} ${String(baseBit + lane * 64)}) ${srcVec})`;
          blockParts.push(`(concat ${pick((imm >>> (bitBase + 1)) & 1)} ${pick((imm >>> bitBase) & 1)})`);
        }
      }
      return writeX64VecDst(dstReg, ctx.bindBv(w, packLanesMsbToLsb(blockParts)), w, true, ctx);
    }
    // Variable-control vpermilps/vpermilpd (vec3)
    if (!isXmmName(srcReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} src1` };
    const aVec = readVecSlice(srcReg, w, ctx);
    let cVec: string | null = null;
    if (hasMem) cVec = ctx.loadMemOperand(ins, bw);
    else if (isXmmName(srcReg2)) cVec = readVecSlice(srcReg2, w, ctx);
    if (aVec === null || cVec === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} operands` };
    const blocks = w / 128;
    const blockParts: string[] = [];
    for (let blk = blocks - 1; blk >= 0; blk--) {
      const baseBit = blk * 128;
      if (op === "vpermilps") {
        const lanes: string[] = [];
        for (let l = 3; l >= 0; l--) {
          const sel = `((_ extract ${String(baseBit + l * 32 + 1)} ${String(baseBit + l * 32)}) ${cVec})`;
          const e0 = `((_ extract ${String(baseBit + 31)} ${String(baseBit)}) ${aVec})`;
          const e1 = `((_ extract ${String(baseBit + 63)} ${String(baseBit + 32)}) ${aVec})`;
          const e2 = `((_ extract ${String(baseBit + 95)} ${String(baseBit + 64)}) ${aVec})`;
          const e3 = `((_ extract ${String(baseBit + 127)} ${String(baseBit + 96)}) ${aVec})`;
          lanes.push(ctx.bindBv(32, `(ite (= ${sel} #b00) ${e0} (ite (= ${sel} #b01) ${e1} (ite (= ${sel} #b10) ${e2} ${e3})))`));
        }
        blockParts.push(packLanesMsbToLsb(lanes));
      } else {
        const lanes: string[] = [];
        for (let l = 1; l >= 0; l--) {
          const sel = `((_ extract ${String(baseBit + l * 64 + 1)} ${String(baseBit + l * 64 + 1)}) ${cVec})`;
          const e0 = `((_ extract ${String(baseBit + 63)} ${String(baseBit)}) ${aVec})`;
          const e1 = `((_ extract ${String(baseBit + 127)} ${String(baseBit + 64)}) ${aVec})`;
          lanes.push(ctx.bindBv(64, `(ite (= ${sel} #b0) ${e0} ${e1})`));
        }
        blockParts.push(packLanesMsbToLsb(lanes));
      }
    }
    return writeX64VecDst(dstReg, ctx.bindBv(w, packLanesMsbToLsb(blockParts)), w, true, ctx);
  }

  if (op === "vperm2f128") {
    if (!isXmmName(dstReg) || !isXmmName(srcReg) || ins.immediate === null) {
      return { handled: true, ok: false, code: "prove-unmodeled-insn", message: "vperm2f128 requires ymm operands and imm8" };
    }
    const aVec = readVecSlice(srcReg, 256, ctx);
    let bVec: string | null = null;
    if (hasMem) bVec = ctx.loadMemOperand(ins, 32);
    else if (isXmmName(srcReg2)) bVec = readVecSlice(srcReg2, 256, ctx);
    if (aVec === null || bVec === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: "cannot read vperm2f128 operands" };
    const pick128 = (ctrl: number): string => {
      if ((ctrl & 8) !== 0) return bvZeroHex(128);
      const sel = ctrl & 3;
      if (sel === 0) return `((_ extract 127 0) ${aVec})`;
      if (sel === 1) return `((_ extract 255 128) ${aVec})`;
      if (sel === 2) return `((_ extract 127 0) ${bVec})`;
      return `((_ extract 255 128) ${bVec})`;
    };
    const imm = ins.immediate & 0xff;
    const res = ctx.bindBv(256, `(concat ${pick128(imm >>> 4)} ${pick128(imm)})`);
    return writeX64VecDst(dstReg, res, 256, true, ctx);
  }

  if (op === "vinsertf128") {
    if (!isXmmName(dstReg) || !isXmmName(srcReg) || ins.immediate === null) {
      return { handled: true, ok: false, code: "prove-unmodeled-insn", message: "vinsertf128 requires ymm dst/src1 and imm8" };
    }
    const aVec = readVecSlice(srcReg, 256, ctx);
    let ins128: string | null = null;
    if (hasMem) ins128 = ctx.loadMemOperand(ins, 16);
    else if (isXmmName(srcReg2)) ins128 = readVecSlice(srcReg2, 128, ctx);
    if (aVec === null || ins128 === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: "cannot read vinsertf128 operands" };
    const hiHalf = (ins.immediate & 1) === 1;
    const res = ctx.bindBv(
      256,
      hiHalf
        ? `(concat ${ins128} ((_ extract 127 0) ${aVec}))`
        : `(concat ((_ extract 255 128) ${aVec}) ${ins128})`,
    );
    return writeX64VecDst(dstReg, res, 256, true, ctx);
  }

  if (op === "vextractf128") {
    if (!isXmmName(srcReg) || ins.immediate === null) {
      return { handled: true, ok: false, code: "prove-unmodeled-insn", message: "vextractf128 requires ymm src and imm8" };
    }
    const sVec = readVecSlice(srcReg, 256, ctx);
    if (sVec === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: "cannot read vextractf128 src" };
    const half = (ins.immediate & 1) === 1 ? `((_ extract 255 128) ${sVec})` : `((_ extract 127 0) ${sVec})`;
    if (hasMem && dstReg === null) {
      return ctx.storeMemOperand(ins, half, 16)
        ? { handled: true, ok: true }
        : { handled: true, ok: false, code: "prove-unmodeled-insn", message: "cannot store vextractf128" };
    }
    if (!isXmmName(dstReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: "vextractf128 requires xmm/m128 dst" };
    return writeX64VecDst(dstReg, half, 128, true, ctx);
  }

  if (baseOp === "movmskps" || baseOp === "movmskpd") {
    if (dstReg === null || !isXmmName(srcReg)) {
      return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires gpr dst and vec src` };
    }
    const w = isVex && ins.srcWidth === 256 ? 256 : 128;
    const laneBits = baseOp.endsWith("ps") ? 32 : 64;
    const nLanes = w / laneBits;
    const sVec = readVecSlice(srcReg, w, ctx);
    if (sVec === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} src` };
    const bitParts: string[] = [];
    for (let i = nLanes - 1; i >= 0; i--) {
      const signIdx = (i + 1) * laneBits - 1;
      bitParts.push(`((_ extract ${String(signIdx)} ${String(signIdx)}) ${sVec})`);
    }
    const lowMask = packLanesMsbToLsb(bitParts);
    const res32 = ctx.bindBv(32, `((_ zero_extend ${String(32 - nLanes)}) ${lowMask})`);
    return ctx.writeGpr(dstReg, res32)
      ? { handled: true, ok: true }
      : { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot write ${dstReg}` };
  }

  // --- 4. Scalar comparisons: ucomiss/comiss/ucomisd/comisd & v* ---
  if (baseOp === "ucomiss" || baseOp === "comiss" || baseOp === "ucomisd" || baseOp === "comisd") {
    const sort: FpSort = baseOp.endsWith("ss") ? "f32" : "f64";
    const bw: 4 | 8 = sort === "f32" ? 4 : 8;
    const bits = bw * 8;
    const lhsReg = dstReg ?? (ins.readsRegs[0] ?? null);
    if (!isXmmName(lhsReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} missing lhs xmm` };
    const aBv = readVecSlice(lhsReg, bits, ctx);
    if (aBv === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${lhsReg}` };
    let bBv: string | null = null;
    if (hasMem) {
      bBv = ctx.loadMemOperand(ins, bw);
    } else if (isXmmName(srcReg)) {
      bBv = readVecSlice(srcReg, bits, ctx);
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

  // --- 4b. Scalar & packed predicate compares: cmp* / vcmp* ---
  if (baseOp === "cmpss" || baseOp === "cmpsd" || baseOp === "cmpps" || baseOp === "cmppd") {
    if (!isXmmName(dstReg) || ins.immediate === null) {
      return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires vec dst and imm8` };
    }
    const isScalar = baseOp === "cmpss" || baseOp === "cmpsd";
    const sort: FpSort = baseOp.endsWith("ss") || baseOp.endsWith("ps") ? "f32" : "f64";
    const laneBits = sort === "f32" ? 32 : 64;
    const allOnes = laneBits === 32 ? "#xffffffff" : "#xffffffffffffffff";
    const allZeros = bvZeroHex(laneBits);
    const lhsReg = isVex ? srcReg : dstReg;
    const rhsReg = isVex ? srcReg2 : srcReg;
    if (!isXmmName(lhsReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} lhs` };
    if (isScalar) {
      const bw: 4 | 8 = sort === "f32" ? 4 : 8;
      const lhs128 = readVecSlice(lhsReg, 128, ctx);
      if (lhs128 === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} lhs` };
      const aBv = `((_ extract ${String(laneBits - 1)} 0) ${lhs128})`;
      let bBv: string | null = null;
      if (hasMem) bBv = ctx.loadMemOperand(ins, bw);
      else if (isXmmName(rhsReg)) bBv = readVecSlice(rhsReg, laneBits, ctx);
      if (bBv === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} rhs` };
      const pred = evalX86FpCmpPred(sort, aBv, bBv, ins.immediate, isVex);
      const bound = ctx.bindBv(laneBits, `(ite ${pred} ${allOnes} ${allZeros})`);
      if (isVex) {
        return writeX64VecDst(dstReg, replaceLowBits(lhs128, 128, bound, laneBits), 128, true, ctx);
      }
      return writeX64VecDst(dstReg, bound, laneBits, false, ctx);
    }
    const w = isVex ? (ins.opWidth === 256 ? 256 : 128) : 128;
    const bw: 16 | 32 = w === 256 ? 32 : 16;
    const nLanes = w / laneBits;
    const aVec = readVecSlice(lhsReg, w, ctx);
    let bVec: string | null = null;
    if (hasMem) bVec = ctx.loadMemOperand(ins, bw);
    else if (isXmmName(rhsReg)) bVec = readVecSlice(rhsReg, w, ctx);
    if (aVec === null || bVec === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} operands` };
    const parts: string[] = [];
    for (let i = nLanes - 1; i >= 0; i--) {
      const hi = (i + 1) * laneBits - 1;
      const lo = i * laneBits;
      const pred = evalX86FpCmpPred(
        sort,
        `((_ extract ${String(hi)} ${String(lo)}) ${aVec})`,
        `((_ extract ${String(hi)} ${String(lo)}) ${bVec})`,
        ins.immediate,
        isVex,
      );
      parts.push(ctx.bindBv(laneBits, `(ite ${pred} ${allOnes} ${allZeros})`));
    }
    return writeX64VecDst(dstReg, ctx.bindBv(w, packLanesMsbToLsb(parts)), w, isVex, ctx);
  }

  // --- 5. Scalar arithmetic & rounding: add/sub/mul/div/sqrt/min/max/round (ss / sd) & v* ---
  if (
    baseOp === "addss" || baseOp === "subss" || baseOp === "mulss" || baseOp === "divss" ||
    baseOp === "sqrtss" || baseOp === "minss" || baseOp === "maxss" || baseOp === "roundss" ||
    baseOp === "addsd" || baseOp === "subsd" || baseOp === "mulsd" || baseOp === "divsd" ||
    baseOp === "sqrtsd" || baseOp === "minsd" || baseOp === "maxsd" || baseOp === "roundsd"
  ) {
    if (!isXmmName(dstReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires xmm dst` };
    const sort: FpSort = baseOp.endsWith("ss") ? "f32" : "f64";
    const bw: 4 | 8 = sort === "f32" ? 4 : 8;
    const bits = bw * 8;
    const stem = baseOp.slice(0, baseOp.length - 2);
    if (stem === "round" && ins.immediate === null) {
      return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires imm8` };
    }
    const lhsReg = isVex ? srcReg : dstReg;
    const rhsReg = isVex ? srcReg2 : srcReg;
    if (!isXmmName(lhsReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} lhs` };
    const lhs128 = readVecSlice(lhsReg, 128, ctx);
    if (lhs128 === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${lhsReg}` };
    const aBv = `((_ extract ${String(bits - 1)} 0) ${lhs128})`;
    let bBv: string | null = null;
    if (hasMem) {
      bBv = ctx.loadMemOperand(ins, bw);
    } else if (isXmmName(rhsReg)) {
      bBv = readVecSlice(rhsReg, bits, ctx);
    }
    if (bBv === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} src` };
    let resBv: string;
    if (stem === "min") {
      resBv = x86MinBv(sort, aBv, bBv);
    } else if (stem === "max") {
      resBv = x86MaxBv(sort, aBv, bBv);
    } else if (stem === "sqrt") {
      const w = fpToBv(ctx.freshBv, sort, fpUnOpToSmt("fp_sqrt", fpFromBvSmt(sort, bBv), ctx.rm));
      if (w === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${op} term budget exceeded` };
      resBv = w;
    } else if (stem === "round") {
      const effRm = x86RoundImmToRm(ins.immediate as number, ctx.rm);
      const w = fpToBv(ctx.freshBv, sort, fpRoundToIntegralSmt(fpFromBvSmt(sort, bBv), effRm));
      if (w === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${op} term budget exceeded` };
      resBv = w;
    } else {
      const fpOp =
        stem === "add" ? "fp_add" : stem === "sub" ? "fp_sub" : stem === "mul" ? "fp_mul" : "fp_div";
      const w = fpToBv(ctx.freshBv, sort, fpBinOpToSmt(fpOp, fpFromBvSmt(sort, aBv), fpFromBvSmt(sort, bBv), ctx.rm));
      if (w === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${op} term budget exceeded` };
      resBv = w;
    }
    const bound = ctx.bindBv(bits, resBv);
    if (isVex) {
      return writeX64VecDst(dstReg, replaceLowBits(lhs128, 128, bound, bits), 128, true, ctx);
    }
    return writeX64VecDst(dstReg, bound, bits, false, ctx);
  }

  // --- 6. Packed arithmetic & rounding: add/sub/mul/div/sqrt/min/max/round (ps / pd) & v* (128/256/512 + EVEX mask) ---
  if (
    baseOp === "addps" || baseOp === "subps" || baseOp === "mulps" || baseOp === "divps" ||
    baseOp === "sqrtps" || baseOp === "minps" || baseOp === "maxps" || baseOp === "roundps" ||
    baseOp === "addpd" || baseOp === "subpd" || baseOp === "mulpd" || baseOp === "divpd" ||
    baseOp === "sqrtpd" || baseOp === "minpd" || baseOp === "maxpd" || baseOp === "roundpd"
  ) {
    if (!isXmmName(dstReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires vec dst` };
    const sort: FpSort = baseOp.endsWith("ps") ? "f32" : "f64";
    const laneBits = sort === "f32" ? 32 : 64;
    const elemBytes = laneBits / 8;
    const w = isVex ? (ins.opWidth === 512 ? 512 : ins.opWidth === 256 ? 256 : 128) : 128;
    const bw: 16 | 32 | 64 = w === 512 ? 64 : w === 256 ? 32 : 16;
    const nLanes = w / laneBits;
    const stem = baseOp.slice(0, baseOp.length - 2);
    const isUnary = stem === "sqrt" || stem === "round";
    if (stem === "round" && ins.immediate === null) {
      return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires imm8` };
    }
    let aVec: string | null = null;
    let bVec: string | null = null;
    if (isUnary) {
      if (hasMem) {
        bVec = ctx.loadMemOperand(ins, bw, elemBytes);
      } else if (isXmmName(srcReg)) {
        bVec = readVecSlice(srcReg, w, ctx);
      }
      if (bVec === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} src` };
    } else {
      const lhsReg = isVex ? srcReg : dstReg;
      const rhsReg = isVex ? srcReg2 : srcReg;
      if (!isXmmName(lhsReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} lhs` };
      aVec = readVecSlice(lhsReg, w, ctx);
      if (hasMem) {
        bVec = ctx.loadMemOperand(ins, bw, elemBytes);
      } else if (isXmmName(rhsReg)) {
        bVec = readVecSlice(rhsReg, w, ctx);
      }
      if (aVec === null || bVec === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} operands` };
    }
    const hasEvexMask = ins.evexMask !== undefined && ins.evexMask !== 0;
    const effRoundRm = stem === "round" ? x86RoundImmToRm(ins.immediate as number, ctx.rm) : ctx.rm;
    const laneParts: string[] = [];
    for (let i = nLanes - 1; i >= 0; i--) {
      const hi = (i + 1) * laneBits - 1;
      const lo = i * laneBits;
      const bBv = `((_ extract ${String(hi)} ${String(lo)}) ${bVec})`;
      let resBv: string;
      if (stem === "sqrt") {
        const w = fpToBv(ctx.freshBv, sort, fpUnOpToSmt("fp_sqrt", fpFromBvSmt(sort, bBv), ctx.rm));
        if (w === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${op} term budget exceeded` };
        resBv = w;
      } else if (stem === "round") {
        const w = fpToBv(ctx.freshBv, sort, fpRoundToIntegralSmt(fpFromBvSmt(sort, bBv), effRoundRm));
        if (w === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${op} term budget exceeded` };
        resBv = w;
      } else {
        const aBv = `((_ extract ${String(hi)} ${String(lo)}) ${aVec as string})`;
        if (stem === "min") {
          resBv = x86MinBv(sort, aBv, bBv);
        } else if (stem === "max") {
          resBv = x86MaxBv(sort, aBv, bBv);
        } else {
          const fpOp =
            stem === "add" ? "fp_add" : stem === "sub" ? "fp_sub" : stem === "mul" ? "fp_mul" : "fp_div";
          const w = fpToBv(ctx.freshBv, sort, fpBinOpToSmt(fpOp, fpFromBvSmt(sort, aBv), fpFromBvSmt(sort, bBv), ctx.rm));
          if (w === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${op} term budget exceeded` };
          resBv = w;
        }
      }
      laneParts.push(hasEvexMask ? resBv : ctx.bindBv(laneBits, resBv));
    }
    const masked = applyEvexLaneMask(ins, laneParts, laneBits, dstReg, ctx);
    if (!masked.ok) return { handled: true, ok: false, code: masked.code, message: masked.message };
    return writeX64VecDst(dstReg, ctx.bindBv(w, masked.packed), w, isVex, ctx);
  }

  // --- 7. Scalar conversions: cvtss2sd, cvtsd2ss, cvtsi2ss, cvtsi2sd, cvttss2si, cvttsd2si, cvtss2si, cvtsd2si & v* ---
  if (baseOp === "cvtss2sd" || baseOp === "cvtsd2ss") {
    if (!isXmmName(dstReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires xmm dst` };
    const fromSort: FpSort = baseOp === "cvtss2sd" ? "f32" : "f64";
    const toSort: FpSort = baseOp === "cvtss2sd" ? "f64" : "f32";
    const srcBw: 4 | 8 = fromSort === "f32" ? 4 : 8;
    const dstBits = toSort === "f32" ? 32 : 64;
    const mergeReg = isVex ? srcReg : dstReg;
    const rhsReg = isVex ? srcReg2 : srcReg;
    if (!isXmmName(mergeReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} merge src` };
    const merge128 = readVecSlice(mergeReg, 128, ctx);
    if (merge128 === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${mergeReg}` };
    let srcBv: string | null = null;
    if (hasMem) {
      srcBv = ctx.loadMemOperand(ins, srcBw);
    } else if (isXmmName(rhsReg)) {
      srcBv = readVecSlice(rhsReg, srcBw * 8, ctx);
    }
    if (srcBv === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} src` };
    const eb = toSort === "f32" ? "8 24" : "11 53";
    const smtRm = fpRoundingToSmt(ctx.rm);
    const w = fpToBv(ctx.freshBv, toSort, `((_ to_fp ${eb}) ${smtRm} ${fpFromBvSmt(fromSort, srcBv)})`);
    if (w === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${op} term budget exceeded` };
    const resBv = ctx.bindBv(dstBits, w);
    if (isVex) {
      return writeX64VecDst(dstReg, replaceLowBits(merge128, 128, resBv, dstBits), 128, true, ctx);
    }
    return writeX64VecDst(dstReg, resBv, dstBits, false, ctx);
  }
  if (baseOp === "cvtsi2ss" || baseOp === "cvtsi2sd") {
    const mergeReg = isVex ? srcReg : dstReg;
    const gprSrc = isVex ? srcReg2 : srcReg;
    if (!isXmmName(dstReg) || !isXmmName(mergeReg) || (!hasMem && gprSrc === null)) {
      return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires xmm dst and gpr/mem src` };
    }
    const toSort: FpSort = baseOp === "cvtsi2ss" ? "f32" : "f64";
    const dstBits = toSort === "f32" ? 32 : 64;
    const merge128 = readVecSlice(mergeReg, 128, ctx);
    const gprBw: 4 | 8 = ins.srcWidth === 64 ? 8 : 4;
    const gv = hasMem ? ctx.loadMemOperand(ins, gprBw) : ctx.readGpr(gprSrc as string);
    if (merge128 === null || gv === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} operands` };
    const eb = toSort === "f32" ? "8 24" : "11 53";
    const smtRm = fpRoundingToSmt(ctx.rm);
    // Integer conversions never produce NaN, so the witness constraint is an exact 1-to-1 bijection.
    const w = fpToBv(ctx.freshBv, toSort, `((_ to_fp ${eb}) ${smtRm} ${gv})`, true);
    if (w === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${op} term budget exceeded` };
    const resBv = ctx.bindBv(dstBits, w);
    if (isVex) {
      return writeX64VecDst(dstReg, replaceLowBits(merge128, 128, resBv, dstBits), 128, true, ctx);
    }
    return writeX64VecDst(dstReg, resBv, dstBits, false, ctx);
  }
  if (baseOp === "cvttss2si" || baseOp === "cvttsd2si" || baseOp === "cvtss2si" || baseOp === "cvtsd2si") {
    if (dstReg === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires gpr dst` };
    const isTrunc = baseOp.startsWith("cvtt");
    const fromSort: FpSort = baseOp.endsWith("ss2si") ? "f32" : "f64";
    const srcBw: 4 | 8 = fromSort === "f32" ? 4 : 8;
    const dstBits: 32 | 64 = ins.opWidth === 64 ? 64 : 32;
    let srcBv: string | null = null;
    if (hasMem) {
      srcBv = ctx.loadMemOperand(ins, srcBw);
    } else if (isXmmName(srcReg)) {
      srcBv = readVecSlice(srcReg, srcBw * 8, ctx);
    }
    if (srcBv === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} src` };
    const xFp = fpFromBvSmt(fromSort, srcBv);
    const effRm: FpRoundingMode = isTrunc ? "RTZ" : ctx.rm;
    const resBv = ctx.bindBv(dstBits, x86FpToSignedIntBv(fromSort, xFp, dstBits, effRm));
    return ctx.writeGpr(dstReg, resBv)
      ? { handled: true, ok: true }
      : { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot write ${dstReg}` };
  }

  // --- 8. Packed conversions: cvtdq2ps, cvtps2dq, cvttps2dq, cvtps2pd, cvtpd2ps, cvtdq2pd, cvtpd2dq, cvttpd2dq, vcvtph2ps ---
  if (baseOp === "cvtdq2ps" || baseOp === "cvtps2dq" || baseOp === "cvttps2dq") {
    if (!isXmmName(dstReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires vec dst` };
    const w = isVex ? (ins.opWidth === 512 ? 512 : ins.opWidth === 256 ? 256 : 128) : 128;
    const bw: 16 | 32 | 64 = w === 512 ? 64 : w === 256 ? 32 : 16;
    const nLanes = w / 32;
    let srcVec: string | null = null;
    if (hasMem) srcVec = ctx.loadMemOperand(ins, bw, 4);
    else if (isXmmName(srcReg)) srcVec = readVecSlice(srcReg, w, ctx);
    if (srcVec === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} src` };
    const smtRm = fpRoundingToSmt(ctx.rm);
    const parts: string[] = [];
    for (let i = nLanes - 1; i >= 0; i--) {
      const lane = `((_ extract ${String(i * 32 + 31)} ${String(i * 32)}) ${srcVec})`;
      if (baseOp === "cvtdq2ps") {
        const wLane = fpToBv(ctx.freshBv, "f32", `((_ to_fp 8 24) ${smtRm} ${lane})`, true);
        if (wLane === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${op} term budget exceeded` };
        parts.push(ctx.bindBv(32, wLane));
      } else {
        const effRm: FpRoundingMode = baseOp === "cvttps2dq" ? "RTZ" : ctx.rm;
        parts.push(ctx.bindBv(32, x86FpToSignedIntBv("f32", fpFromBvSmt("f32", lane), 32, effRm)));
      }
    }
    const masked = applyEvexLaneMask(ins, parts, 32, dstReg, ctx);
    if (!masked.ok) return { handled: true, ok: false, code: masked.code, message: masked.message };
    return writeX64VecDst(dstReg, ctx.bindBv(w, masked.packed), w, isVex, ctx);
  }

  if (baseOp === "cvtps2pd" || baseOp === "cvtdq2pd") {
    if (!isXmmName(dstReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires vec dst` };
    const dstW = isVex && ins.opWidth === 256 ? 256 : 128;
    const nLanes = dstW / 64; // 2 or 4
    const srcBw: 8 | 16 = nLanes === 4 ? 16 : 8;
    let srcVec: string | null = null;
    if (hasMem) srcVec = ctx.loadMemOperand(ins, srcBw);
    else if (isXmmName(srcReg)) srcVec = readVecSlice(srcReg, srcBw * 8, ctx);
    if (srcVec === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} src` };
    const smtRm = fpRoundingToSmt(ctx.rm);
    const parts: string[] = [];
    for (let i = nLanes - 1; i >= 0; i--) {
      const lane32 = `((_ extract ${String(i * 32 + 31)} ${String(i * 32)}) ${srcVec})`;
      if (baseOp === "cvtdq2pd") {
        const wLane = fpToBv(ctx.freshBv, "f64", `((_ to_fp 11 53) ${smtRm} ${lane32})`, true);
        if (wLane === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${op} term budget exceeded` };
        parts.push(ctx.bindBv(64, wLane));
      } else {
        const wLane = fpToBv(ctx.freshBv, "f64", `((_ to_fp 11 53) ${smtRm} ${fpFromBvSmt("f32", lane32)})`);
        if (wLane === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${op} term budget exceeded` };
        parts.push(ctx.bindBv(64, wLane));
      }
    }
    return writeX64VecDst(dstReg, ctx.bindBv(dstW, packLanesMsbToLsb(parts)), dstW, isVex, ctx);
  }

  if (baseOp === "cvtpd2ps" || baseOp === "cvtpd2dq" || baseOp === "cvttpd2dq") {
    if (!isXmmName(dstReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `${op} requires xmm dst` };
    const srcW = isVex && ins.srcWidth === 256 ? 256 : 128;
    const srcBw: 16 | 32 = srcW === 256 ? 32 : 16;
    const nLanes = srcW / 64; // 2 or 4
    let srcVec: string | null = null;
    if (hasMem) srcVec = ctx.loadMemOperand(ins, srcBw);
    else if (isXmmName(srcReg)) srcVec = readVecSlice(srcReg, srcW, ctx);
    if (srcVec === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: `cannot read ${op} src` };
    const smtRm = fpRoundingToSmt(ctx.rm);
    const parts: string[] = [];
    for (let i = nLanes - 1; i >= 0; i--) {
      const lane64 = `((_ extract ${String(i * 64 + 63)} ${String(i * 64)}) ${srcVec})`;
      if (baseOp === "cvtpd2ps") {
        const wLane = fpToBv(ctx.freshBv, "f32", `((_ to_fp 8 24) ${smtRm} ${fpFromBvSmt("f64", lane64)})`);
        if (wLane === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${op} term budget exceeded` };
        parts.push(ctx.bindBv(32, wLane));
      } else {
        const effRm: FpRoundingMode = baseOp === "cvttpd2dq" ? "RTZ" : ctx.rm;
        parts.push(ctx.bindBv(32, x86FpToSignedIntBv("f64", fpFromBvSmt("f64", lane64), 32, effRm)));
      }
    }
    const packed = packLanesMsbToLsb(parts);
    const low128 = nLanes === 2 ? zeroExtendToVec(packed, 64, 128) : packed;
    return writeX64VecDst(dstReg, ctx.bindBv(128, low128), 128, isVex, ctx);
  }

  if (op === "vcvtph2ps") {
    if (!isXmmName(dstReg)) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: "vcvtph2ps requires vec dst" };
    const dstW = ins.opWidth === 512 ? 512 : ins.opWidth === 256 ? 256 : 128;
    const nLanes = dstW / 32; // 4, 8, or 16
    const srcBw: 8 | 16 | 32 = dstW === 512 ? 32 : dstW === 256 ? 16 : 8;
    let srcVec: string | null = null;
    if (hasMem) srcVec = ctx.loadMemOperand(ins, srcBw, 2);
    else if (isXmmName(srcReg)) srcVec = readVecSlice(srcReg, srcBw * 8, ctx);
    if (srcVec === null) return { handled: true, ok: false, code: "prove-unmodeled-insn", message: "cannot read vcvtph2ps src" };
    const parts: string[] = [];
    for (let i = nLanes - 1; i >= 0; i--) {
      const lane16 = `((_ extract ${String(i * 16 + 15)} ${String(i * 16)}) ${srcVec})`;
      const f16Fp = `((_ to_fp 5 11) ${lane16})`;
      const wLane = fpToBv(ctx.freshBv, "f32", `((_ to_fp 8 24) RNE ${f16Fp})`);
      if (wLane === null) return { handled: true, ok: false, code: "prove-term-budget", message: "vcvtph2ps term budget exceeded" };
      parts.push(ctx.bindBv(32, wLane));
    }
    const masked = applyEvexLaneMask(ins, parts, 32, dstReg, ctx);
    if (!masked.ok) return { handled: true, ok: false, code: masked.code, message: masked.message };
    return writeX64VecDst(dstReg, ctx.bindBv(dstW, masked.packed), dstW, true, ctx);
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
  freshBv(bits: 32 | 64, constraint: (sym: string) => string, exact?: boolean): string | null;
  bindBv(bits: number, expr: string): string;
};

function arm64Bits(word: number, hi: number, lo: number): number {
  const width = hi - lo + 1;
  return (word >>> lo) & (width === 32 ? 0xffffffff : (1 << width) - 1);
}

function arm64Bit(word: number, pos: number): number {
  return (word >>> pos) & 1;
}

/**
 * Exact Arm DDI 0487 `VFPExpandImm(imm8, 32)` / `AdvSIMDExpandImm` (cmode=15, op=0):
 * `a : NOT(b) : Replicate(b, 5) : c : d : e : f : g : h : Zeros(19)`.
 */
export function expandArm64FpImm32(imm8: number): number {
  const v = imm8 & 0xff;
  const a = (v >>> 7) & 1;
  const b = (v >>> 6) & 1;
  const notB = b ^ 1;
  const repB5 = b !== 0 ? 0x1f : 0;
  const cdefgh = v & 0x3f;
  return (((a << 31) | (notB << 30) | (repB5 << 25) | (cdefgh << 19)) >>> 0);
}

/**
 * Exact high 32 bits of Arm DDI 0487 `VFPExpandImm(imm8, 64)` / `AdvSIMDExpandImm` (cmode=15, op=1, Q=1):
 * `a : NOT(b) : Replicate(b, 8) : c : d : e : f : g : h : Zeros(48)` (low 32 bits are always 0).
 */
export function expandArm64FpImm64Hi(imm8: number): number {
  const v = imm8 & 0xff;
  const a = (v >>> 7) & 1;
  const b = (v >>> 6) & 1;
  const notB = b ^ 1;
  const repB8 = b !== 0 ? 0xff : 0;
  const cdefgh = v & 0x3f;
  return (((a << 31) | (notB << 30) | (repB8 << 22) | (cdefgh << 16)) >>> 0);
}

function hexPad8(u32: number): string {
  const s = (u32 >>> 0).toString(16);
  let pad = "";
  for (let i = s.length; i < 8; i++) pad += "0";
  return pad + s;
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
  const aFp = fpFromBvSmt(sort, aBv);
  const bFp = fpFromBvSmt(sort, bBv);
  const smtRm = fpRoundingToSmt(ctx.rm);
  if (op === "fnmul") {
    return fpToBv(ctx.freshBv, sort, `(fp.neg (fp.mul ${smtRm} ${aFp} ${bFp}))`);
  }
  const fpOp =
    op === "fadd" ? "fp_add"
    : op === "fsub" ? "fp_sub"
    : op === "fmul" ? "fp_mul"
    : op === "fdiv" ? "fp_div"
    : op === "fmin" ? "fp_min"
    : "fp_max";
  return fpToBv(ctx.freshBv, sort, fpBinOpToSmt(fpOp, aFp, bFp, ctx.rm));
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
  const aFp = fpFromBvSmt(sort, aBv);
  if (op === "fsqrt") return fpToBv(ctx.freshBv, sort, fpUnOpToSmt("fp_sqrt", aFp, ctx.rm));
  const rm: FpRoundingMode =
    op === "frintp" ? "RTP" : op === "frintm" ? "RTN" : op === "frintz" ? "RTZ" : "RNE";
  return fpToBv(ctx.freshBv, sort, fpRoundToIntegralSmt(aFp, rm));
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
    op === "fmov" &&
    arm64Bit(word, 31) === 0 &&
    arm64Bits(word, 30, 24) === 0x1e &&
    arm64Bit(word, 21) === 1 &&
    arm64Bits(word, 12, 10) === 4 &&
    arm64Bits(word, 9, 5) === 0
  ) {
    // Scalar FP immediate: fmov sRd/dRd, #imm8 (Arm DDI 0487 C6.2.104 VFPExpandImm)
    const ftype = arm64Bits(word, 23, 22);
    if (ftype !== 0 && ftype !== 1) return { handled: false };
    const imm8 = arm64Bits(word, 20, 13);
    const rd = arm64Bits(word, 4, 0);
    if (ftype === 0) {
      const lit = "#x" + hexPad8(expandArm64FpImm32(imm8));
      return ctx.writeVecNarrowIdx(rd, lit, 32)
        ? { handled: true, ok: true }
        : { handled: true, ok: false, code: "prove-unmodeled-insn", message: "cannot write fmov imm" };
    }
    const lit = "#x" + hexPad8(expandArm64FpImm64Hi(imm8)) + "00000000";
    return ctx.writeVecNarrowIdx(rd, lit, 64)
      ? { handled: true, ok: true }
      : { handled: true, ok: false, code: "prove-unmodeled-insn", message: "cannot write fmov imm" };
  }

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
    const w = fpToBv(ctx.freshBv, sort, fmaFp);
    if (w === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${op} term budget exceeded` };
    const resBv = ctx.bindBv(width, w);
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
      // Only model single <-> double (`opcode=5, ftype=0`: S->D; `opcode=4, ftype=1`: D->S).
      // Half-precision conversions (`opcode=7`: S->H / D->H; `ftype=3`: H->S / H->D) must fail
      // closed until IEEE binary16 symbolic semantics are modeled.
      const opcode = arm64Bits(word, 20, 15);
      if (
        !((ftype === 0 && opcode === 5) || (ftype === 1 && opcode === 4)) ||
        ins.opWidth === 16 ||
        ins.srcWidth === 16
      ) {
        return { handled: false };
      }
      const fromSort: FpSort = ftype === 0 ? "f32" : "f64";
      const toSort: FpSort = ftype === 0 ? "f64" : "f32";
      const fromW = ftype === 0 ? 32 : 64;
      const toW: 32 | 64 = ftype === 0 ? 64 : 32;
      const eb = toSort === "f32" ? "8 24" : "11 53";
      const smtRm = fpRoundingToSmt(ctx.rm);
      const srcFp = fpFromBvSmt(fromSort, `((_ extract ${String(fromW - 1)} 0) ${vn})`);
      const w = fpToBv(ctx.freshBv, toSort, `((_ to_fp ${eb}) ${smtRm} ${srcFp})`);
      if (w === null) return { handled: true, ok: false, code: "prove-term-budget", message: "fcvt term budget exceeded" };
      const resBv = ctx.bindBv(toW, w);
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
      // Integer conversions never produce NaN, so the witness constraint is an exact 1-to-1 bijection.
      const w = fpToBv(ctx.freshBv, sort, convFp, true);
      if (w === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${op} term budget exceeded` };
      return ctx.writeVecNarrowIdx(rd, ctx.bindBv(fpW, w), fpW)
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
        const dBv = `((_ extract ${String(hi)} ${String(lo)}) ${vd as string})`;
        const aFp = fpFromBvSmt(sort, aBv);
        const bFp = fpFromBvSmt(sort, bBv);
        const dFp = fpFromBvSmt(sort, dBv);
        const smtRm = fpRoundingToSmt(ctx.rm);
        const fmaFp = op === "fmla" ? `(fp.fma ${smtRm} ${aFp} ${bFp} ${dFp})` : `(fp.fma ${smtRm} (fp.neg ${aFp}) ${bFp} ${dFp})`;
        res = fpToBv(ctx.freshBv, sort, fmaFp);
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
