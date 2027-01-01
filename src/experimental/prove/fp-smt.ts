/**
 * SMT-LIB2 `QF_FPBV` / `QF_ABVFP` floating-point theory lowering, logic selection,
 * and caller FP-environment (`MXCSR` / `FPCR` / `wasm-canonical`) assumptions (`P4.3a`).
 *
 * Consumed by `solver.ts` (`QF_FPBV` routing bypassing `QF_AUFLIA`) and designed as the
 * shared foundation for ISA `PR 3.5` and Tools `P4.3b` per-target FP wiring.
 */
import type { FpRoundingMode, FpSort } from "./fp-ieee.ts";
import type { SpecExpr, SpecSort } from "./types.ts";

export type FpEnvRegister = "MXCSR" | "FPCR" | "wasm-canonical";

/** Explicit caller floating-point control environment assumed by a `QF_FPBV` proof. */
export type FpEnvAssumption = {
  readonly register: FpEnvRegister;
  readonly rounding_mode: FpRoundingMode;
  readonly flush_to_zero: boolean;
  readonly denormals_are_zero: boolean;
  readonly exceptions_masked: boolean;
};

export const DEFAULT_X64_FP_ENV: FpEnvAssumption = {
  register: "MXCSR",
  rounding_mode: "RNE",
  flush_to_zero: false,
  denormals_are_zero: false,
  exceptions_masked: true,
};

export const DEFAULT_ARM64_FP_ENV: FpEnvAssumption = {
  register: "FPCR",
  rounding_mode: "RNE",
  flush_to_zero: false,
  denormals_are_zero: false,
  exceptions_masked: true,
};

export const DEFAULT_WASM_FP_ENV: FpEnvAssumption = {
  register: "wasm-canonical",
  rounding_mode: "RNE",
  flush_to_zero: false,
  denormals_are_zero: false,
  exceptions_masked: true,
};

export function defaultFpEnvForTarget(target: string): FpEnvAssumption {
  if (target === "linux-aarch64") return DEFAULT_ARM64_FP_ENV;
  if (target === "linux-x86_64") return DEFAULT_X64_FP_ENV;
  return DEFAULT_WASM_FP_ENV;
}

/** Human- and machine-readable assumption strings embedded into proof receipts when FP is used. */
export function formatFpEnvAssumptions(env: FpEnvAssumption): string[] {
  const out: string[] = [
    `fp_env.register=${env.register}`,
    `fp_env.rounding_mode=${env.rounding_mode}`,
    `fp_env.flush_to_zero=${String(env.flush_to_zero)}`,
    `fp_env.denormals_are_zero=${String(env.denormals_are_zero)}`,
    `fp_env.exceptions_masked=${String(env.exceptions_masked)}`,
  ];
  if (env.register === "MXCSR") {
    out.push("caller MXCSR matches declared rounding mode, FTZ=0, DAZ=0, and masked FP exceptions");
  } else if (env.register === "FPCR") {
    out.push("caller FPCR matches declared RMode, FZ=0, and DN=0 (non-flushing IEEE-754 mode)");
  }
  return out;
}

/** Deterministic cache-key tag binding proof cache entries to the exact assumed FP environment. */
export function fpEnvCacheTag(env: FpEnvAssumption): string {
  return (
    "fp_env:" +
    env.register +
    ":" +
    env.rounding_mode +
    ":ftz=" +
    (env.flush_to_zero ? "1" : "0") +
    ":daz=" +
    (env.denormals_are_zero ? "1" : "0") +
    ":mask=" +
    (env.exceptions_masked ? "1" : "0")
  );
}

export function fpSortToSmt(sort: FpSort): string {
  return sort === "f32" ? "(_ FloatingPoint 8 24)" : "(_ FloatingPoint 11 53)";
}

export function fpRoundingToSmt(rm: FpRoundingMode): string {
  switch (rm) {
    case "RNE": return "RNE";
    case "RTZ": return "RTZ";
    case "RTP": return "RTP";
    case "RTN": return "RTN";
  }
}

function toBinPadded(val: number, width: number): string {
  let out = "";
  for (let i = width - 1; i >= 0; i--) {
    out += ((val >>> i) & 1) === 1 ? "1" : "0";
  }
  return out;
}

/** Exact SMT-LIB2 `(fp #b<sign> #b<exp> #b<frac>)` literal from IEEE-754 `(lo, hi)` bit patterns. */
export function fpBitsToSmtLit(sort: FpSort, lo: number, hi: number): string {
  if (sort === "f32") {
    const raw = lo >>> 0;
    const s = (raw >>> 31) & 1;
    const e = (raw >>> 23) & 0xff;
    const f = raw & 0x7fffff;
    return `(fp #b${String(s)} #b${toBinPadded(e, 8)} #b${toBinPadded(f, 23)})`;
  }
  const h = hi >>> 0;
  const l = lo >>> 0;
  const s = (h >>> 31) & 1;
  const e = (h >>> 20) & 0x7ff;
  const fHi = h & 0xfffff;
  return `(fp #b${String(s)} #b${toBinPadded(e, 11)} #b${toBinPadded(fHi, 20)}${toBinPadded(l, 32)})`;
}

/** Bit-vector -> IEEE-754 floating-point reinterpretation (`((_ to_fp eb sb) bv)`). */
export function fpFromBvSmt(sort: FpSort, bvTerm: string): string {
  return sort === "f32" ? `((_ to_fp 8 24) ${bvTerm})` : `((_ to_fp 11 53) ${bvTerm})`;
}

/**
 * Floating-point -> bit-vector reinterpretation for non-NaN values (conservative NaN payload per ISA §4.3).
 *
 * For every non-NaN value (finite, signed zeros, infinities), the IEEE-754 bit encoding is uniquely
 * determined by `(fp.to_ieee_bv x)`. For NaN, returns the caller-supplied NaN bit-vector placeholder
 * so proofs never assume a single canonical NaN payload.
 */
export function fpToBvSmt(_sort: FpSort, fpTerm: string, nanBvSym: string): string {
  return `(ite (fp.isNaN ${fpTerm}) ${nanBvSym} (fp.to_ieee_bv ${fpTerm}))`;
}

/**
 * Lowers an IEEE-754 binary FP operation to SMT-LIB2 `QF_FPBV`.
 *
 * `fp_min` and `fp_max` lower explicitly to match `fpMin` / `fpMax` IEEE-754-2019 minimum/maximum
 * semantics (propagating NaN if either operand is NaN, and ordering `-0.0 < +0.0` deterministically
 * instead of leaving opposite signed zeros solver-unspecified as SMT-LIB2 `fp.min`/`fp.max` do).
 */
export function fpBinOpToSmt(
  op: "fp_add" | "fp_sub" | "fp_mul" | "fp_div" | "fp_min" | "fp_max",
  a: string,
  b: string,
  rm: FpRoundingMode = "RNE",
): string {
  const r = fpRoundingToSmt(rm);
  switch (op) {
    case "fp_add": return `(fp.add ${r} ${a} ${b})`;
    case "fp_sub": return `(fp.sub ${r} ${a} ${b})`;
    case "fp_mul": return `(fp.mul ${r} ${a} ${b})`;
    case "fp_div": return `(fp.div ${r} ${a} ${b})`;
    case "fp_min":
      return `(ite (fp.isNaN ${a}) ${a} (ite (fp.isNaN ${b}) ${b} (ite (and (fp.isZero ${a}) (fp.isZero ${b})) (ite (fp.isNegative ${a}) ${a} ${b}) (ite (fp.leq ${a} ${b}) ${a} ${b}))))`;
    case "fp_max":
      return `(ite (fp.isNaN ${a}) ${a} (ite (fp.isNaN ${b}) ${b} (ite (and (fp.isZero ${a}) (fp.isZero ${b})) (ite (fp.isPositive ${a}) ${a} ${b}) (ite (fp.geq ${a} ${b}) ${a} ${b}))))`;
  }
}

/** Lowers exact single-round IEEE-754 FMA `(fp.fma rm a b c)` to SMT-LIB2 `QF_FPBV`. */
export function fpFmaToSmt(a: string, b: string, c: string, rm: FpRoundingMode = "RNE"): string {
  return `(fp.fma ${fpRoundingToSmt(rm)} ${a} ${b} ${c})`;
}

/** Lowers an IEEE-754 unary FP operation to SMT-LIB2 `QF_FPBV`. */
export function fpUnOpToSmt(
  op: "fp_neg" | "fp_abs" | "fp_sqrt",
  a: string,
  rm: FpRoundingMode = "RNE",
): string {
  switch (op) {
    case "fp_neg": return `(fp.neg ${a})`;
    case "fp_abs": return `(fp.abs ${a})`;
    case "fp_sqrt": return `(fp.sqrt ${fpRoundingToSmt(rm)} ${a})`;
  }
}

/**
 * Exact raw IEEE-754 bit-pattern equality over bit-vector terms (preserving distinct NaN payloads
 * as well as identical NaN encodings and `-0.0` vs `+0.0`).
 */
export function fpBitEqBvToSmt(aBv: string, bBv: string): string {
  return `(= ${aBv} ${bBv})`;
}

/**
 * Lowers an IEEE-754 numeric comparison (`fp_eq`, `fp_lt`, `fp_le`, `fp_gt`, `fp_ge`) to an
 * SMT-LIB2 `QF_FPBV` Bool term.
 *
 * Raw IEEE-754 bit-pattern equality (`fp_bit_eq`) requires bit-vector operands and is lowered
 * exclusively via `fpBitEqBvToSmt(aBv, bBv)` so NaN payload semantics match concrete `fpBitEq`
 * for both identical and distinct NaN encodings.
 */
export function fpCmpToSmt(
  op: "fp_eq" | "fp_lt" | "fp_le" | "fp_gt" | "fp_ge",
  a: string,
  b: string,
): string {
  switch (op) {
    case "fp_eq": return `(fp.eq ${a} ${b})`;
    case "fp_lt": return `(fp.lt ${a} ${b})`;
    case "fp_le": return `(fp.leq ${a} ${b})`;
    case "fp_gt": return `(fp.gt ${a} ${b})`;
    case "fp_ge": return `(fp.geq ${a} ${b})`;
  }
}

/** Lowers an IEEE-754 classification predicate to SMT-LIB2 `QF_FPBV` Bool term. */
export function fpPredToSmt(
  pred: "is_nan" | "is_inf" | "is_zero" | "is_normal" | "is_subnormal" | "is_finite",
  a: string,
): string {
  switch (pred) {
    case "is_nan": return `(fp.isNaN ${a})`;
    case "is_inf": return `(fp.isInfinite ${a})`;
    case "is_zero": return `(fp.isZero ${a})`;
    case "is_normal": return `(fp.isNormal ${a})`;
    case "is_subnormal": return `(fp.isSubnormal ${a})`;
    case "is_finite": return `(and (not (fp.isNaN ${a})) (not (fp.isInfinite ${a})))`;
  }
}

/** Returns true if an SMT-LIB2 script uses IEEE-754 floating-point theory symbols or logics. */
export function smtUsesFloatingPointTheory(smt2: string): boolean {
  return (
    smt2.indexOf("FloatingPoint") >= 0 ||
    smt2.indexOf("Float32") >= 0 ||
    smt2.indexOf("Float64") >= 0 ||
    smt2.indexOf("(fp ") >= 0 ||
    smt2.indexOf("(fp.") >= 0 ||
    smt2.indexOf("to_fp") >= 0 ||
    smt2.indexOf("QF_FP") >= 0 ||
    smt2.indexOf("QF_ABVFP") >= 0 ||
    smt2.indexOf("QF_AUFBVFP") >= 0
  );
}

/** Selects the narrowest SMT-LIB2 logic covering FP + BV (+ Arrays / UFs / quantifiers). */
export function selectFpSmtLogic(smt2: string): "QF_FPBV" | "QF_ABVFP" | "QF_AUFBVFP" | "ALL" {
  if (smt2.indexOf("(forall ") >= 0 || smt2.indexOf("(exists ") >= 0) {
    return "ALL";
  }
  const hasArray = smt2.indexOf("(Array ") >= 0 || smt2.indexOf("(select ") >= 0 || smt2.indexOf("(store ") >= 0;
  const hasUf = smt2.indexOf("(declare-fun ") >= 0;
  if (hasArray && hasUf) return "QF_AUFBVFP";
  if (hasArray) return "QF_ABVFP";
  return "QF_FPBV";
}

/**
 * Upgrades an SMT-LIB2 script's `(set-logic ...)` declaration to the narrowest FP-capable logic
 * whenever the script references IEEE-754 floating-point theory symbols. Non-FP scripts are
 * returned completely unchanged.
 */
export function upgradeSmtLogicForFp(smt2: string): string {
  if (!smtUsesFloatingPointTheory(smt2)) return smt2;
  const targetLogic = selectFpSmtLogic(smt2);
  const idx = smt2.indexOf("(set-logic ");
  if (idx < 0) return `(set-logic ${targetLogic})\n${smt2}`;
  const closeIdx = smt2.indexOf(")", idx);
  if (closeIdx < 0) return smt2;
  const existing = smt2.slice(idx + "(set-logic ".length, closeIdx).trim();
  if (
    existing === "QF_FPBV" ||
    existing === "QF_ABVFP" ||
    existing === "QF_AUFBVFP" ||
    existing === "ALL"
  ) {
    return smt2;
  }
  return smt2.slice(0, idx) + `(set-logic ${targetLogic})` + smt2.slice(closeIdx + 1);
}

/** Bit width of an IEEE-754 sort (`f32` -> 32, `f64` -> 64). */
export function fpSortBits(sort: FpSort): 32 | 64 {
  return sort === "f32" ? 32 : 64;
}

/** Constraint forcing a conservative fresh NaN bit-vector symbol to represent a valid IEEE-754 NaN. */
export function fpNanBvConstraint(sort: FpSort, nanBvSym: string): string {
  return `(fp.isNaN ${fpFromBvSmt(sort, nanBvSym)})`;
}

/** Bit-exact IEEE-754 `abs` over raw bit-vectors (clears sign bit, preserving all NaN payload bits). */
export function fpBitwiseAbsSmt(sort: FpSort, bv: string): string {
  return sort === "f32"
    ? `(bvand ${bv} #x7fffffff)`
    : `(bvand ${bv} #x7fffffffffffffff)`;
}

/** Bit-exact IEEE-754 `neg` over raw bit-vectors (flips sign bit, preserving all NaN payload bits). */
export function fpBitwiseNegSmt(sort: FpSort, bv: string): string {
  return sort === "f32"
    ? `(bvxor ${bv} #x80000000)`
    : `(bvxor ${bv} #x8000000000000000)`;
}

/**
 * Recursively flattens a top-level SMT-LIB2 `(and ...)` goal string into its
 * individual conjunct strings, matching `flattenAndConjuncts` in `reduction-check.ts`.
 */
export function splitSmtTopAndClauses(expr: string): string[] {
  const s = expr.trim();
  if (!s.startsWith("(and ") || !s.endsWith(")")) return [s];
  // Verify the opening '(' matches the final ')'
  let depth = 0;
  for (let i = 0; i < s.length; i++) {
    const ch = s.charCodeAt(i);
    if (ch === 0x28) depth += 1;
    else if (ch === 0x29) {
      depth -= 1;
      if (depth === 0 && i !== s.length - 1) return [s];
    }
  }
  if (depth !== 0) return [s];
  const out: string[] = [];
  let i = 5; // right after "(and "
  const end = s.length - 1;
  while (i < end) {
    while (i < end && s.charCodeAt(i) <= 0x20) i += 1;
    if (i >= end) break;
    const start = i;
    if (s.charCodeAt(i) === 0x28) {
      let d = 0;
      while (i < end) {
        const c = s.charCodeAt(i);
        if (c === 0x28) d += 1;
        else if (c === 0x29) {
          d -= 1;
          i += 1;
          if (d === 0) break;
          continue;
        }
        i += 1;
      }
    } else {
      while (i < end && s.charCodeAt(i) > 0x20) i += 1;
    }
    const piece = s.slice(start, i).trim();
    if (piece.length > 0) {
      const sub = splitSmtTopAndClauses(piece);
      for (let j = 0; j < sub.length; j++) out.push(sub[j] as string);
    }
  }
  return out.length > 0 ? out : [s];
}

/** Bit-exact IEEE-754 `copysign(a, b)` over raw bit-vectors (preserving all NaN payload bits). */
export function fpBitwiseCopysignSmt(sort: FpSort, aBv: string, bBv: string): string {
  return sort === "f32"
    ? `(bvor (bvand ${aBv} #x7fffffff) (bvand ${bBv} #x80000000))`
    : `(bvor (bvand ${aBv} #x7fffffffffffffff) (bvand ${bBv} #x8000000000000000))`;
}

/** IEEE-754 round-to-integral (`ceil`=RTP, `floor`=RTN, `trunc`=RTZ, `nearest`=RNE). */
export function fpRoundToIntegralSmt(fpTerm: string, rm: FpRoundingMode): string {
  return `(fp.roundToIntegral ${fpRoundingToSmt(rm)} ${fpTerm})`;
}

/**
 * Lowers an IEEE-754 float-to-float or int-to-float conversion returning an SMT `FloatingPoint` term.
 */
export function fpCastToFpTermSmt(
  fromSort: SpecSort,
  toSort: FpSort,
  srcBv: string,
  rm: FpRoundingMode,
  signedInt: boolean = true,
): string | null {
  const eb = toSort === "f32" ? 8 : 11;
  const sb = toSort === "f32" ? 24 : 53;
  const r = fpRoundingToSmt(rm);
  if (fromSort === "f32" || fromSort === "f64") {
    const srcFp = fpFromBvSmt(fromSort, srcBv);
    if (fromSort === toSort) return srcFp;
    return `((_ to_fp ${String(eb)} ${String(sb)}) ${r} ${srcFp})`;
  }
  if (fromSort === "u8" || fromSort === "u32" || fromSort === "u64") {
    return signedInt
      ? `((_ to_fp ${String(eb)} ${String(sb)}) ${r} ${srcBv})`
      : `((_ to_fp_unsigned ${String(eb)} ${String(sb)}) ${r} ${srcBv})`;
  }
  return null;
}

/**
 * Shared lowering of all 6 FP `SpecExpr` nodes (`fp_bin`, `fp_fma`, `fp_un`, `fp_cmp`, `fp_pred`,
 * `fp_cast`) over raw IEEE-754 bit-vector representations (`(_ BitVec 32)` for `f32`,
 * `(_ BitVec 64)` for `f64`), used uniformly across WASM, x86-64, and AArch64 provers.
 *
 * Uses `freshNanBv(sort)` whenever an IEEE-754 arithmetic result may be NaN so proofs stay
 * conservative on NaN payloads per ISA §4.3.
 */
export function lowerFpSpecExprToSmt(
  expr: SpecExpr,
  lowerChild: (child: SpecExpr) => string | null,
  freshNanBv: (sort: FpSort) => string,
): string | null {
  switch (expr.op) {
    case "fp_bin": {
      const aBv = lowerChild(expr.a);
      const bBv = lowerChild(expr.b);
      if (aBv === null || bBv === null) return null;
      const aFp = fpFromBvSmt(expr.sort, aBv);
      const bFp = fpFromBvSmt(expr.sort, bBv);
      const resFp = fpBinOpToSmt(expr.fpOp, aFp, bFp, expr.rm);
      return fpToBvSmt(expr.sort, resFp, freshNanBv(expr.sort));
    }
    case "fp_fma": {
      const aBv = lowerChild(expr.a);
      const bBv = lowerChild(expr.b);
      const cBv = lowerChild(expr.c);
      if (aBv === null || bBv === null || cBv === null) return null;
      const resFp = fpFmaToSmt(
        fpFromBvSmt(expr.sort, aBv),
        fpFromBvSmt(expr.sort, bBv),
        fpFromBvSmt(expr.sort, cBv),
        expr.rm,
      );
      return fpToBvSmt(expr.sort, resFp, freshNanBv(expr.sort));
    }
    case "fp_un": {
      const xBv = lowerChild(expr.x);
      if (xBv === null) return null;
      if (expr.fpOp === "fp_abs") return fpBitwiseAbsSmt(expr.sort, xBv);
      if (expr.fpOp === "fp_neg") return fpBitwiseNegSmt(expr.sort, xBv);
      const resFp = fpUnOpToSmt(expr.fpOp, fpFromBvSmt(expr.sort, xBv), expr.rm);
      return fpToBvSmt(expr.sort, resFp, freshNanBv(expr.sort));
    }
    case "fp_cmp": {
      const aBv = lowerChild(expr.a);
      const bBv = lowerChild(expr.b);
      if (aBv === null || bBv === null) return null;
      if (expr.cmpOp === "fp_bit_eq") {
        return fpBitEqBvToSmt(aBv, bBv);
      }
      return fpCmpToSmt(expr.cmpOp, fpFromBvSmt(expr.sort, aBv), fpFromBvSmt(expr.sort, bBv));
    }
    case "fp_pred": {
      const xBv = lowerChild(expr.x);
      if (xBv === null) return null;
      return fpPredToSmt(expr.pred, fpFromBvSmt(expr.sort, xBv));
    }
    case "fp_cast": {
      const xBv = lowerChild(expr.x);
      if (xBv === null) return null;
      if (expr.kind === "from_bv" || expr.kind === "to_bv") {
        // Bit-reinterpretation between u32<->f32 or u64<->f64 is an identity on raw IEEE-754 BVs.
        return xBv;
      }
      if (expr.toSort === "f32" || expr.toSort === "f64") {
        const resFp = fpCastToFpTermSmt(expr.fromSort, expr.toSort, xBv, expr.rm, false);
        if (resFp === null) return null;
        return fpToBvSmt(expr.toSort, resFp, freshNanBv(expr.toSort));
      }
      return null;
    }
    default:
      return null;
  }
}
