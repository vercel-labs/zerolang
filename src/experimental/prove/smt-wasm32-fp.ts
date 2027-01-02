/**
 * Complete WebAssembly 2.0 scalar floating-point (68 core + 8 saturating trunc) and Fixed-Width
 * SIMD128 floating-point (58 ops -> 236 / 236 SIMD128 total with `smt-wasm32-simd.ts`) SMT-LIB2
 * symbolic step engine (`P4.3b`).
 *
 * Soundness & portability invariants:
 * - Zero `BigInt`; compiles statically under `scriptc --strict`.
 * - Conservative NaN payload semantics (ISA §4.3): bitwise sign ops (`abs`, `neg`, `copysign`)
 *   preserve all NaN payload bits exactly; arithmetic ops return a fresh unconstrained NaN
 *   bit-vector whenever the IEEE-754 result is NaN (never assuming a single canonical payload).
 * - Exact IEEE-754-2019 `min`/`max` (NaN propagation + `-0.0 < +0.0`), exact WebAssembly `pmin`
 *   (`b < a ? b : a`) and `pmax` (`a < b ? b : a`), and exact trapping / saturating float-to-int
 *   truncation boundaries.
 */
import type { WasmInsn } from "../../wasm/decode.ts";
import type { FpRoundingMode, FpSort } from "./fp-ieee.ts";
import {
  fpBinOpToSmt,
  fpBitsToSmtLit,
  fpBitwiseAbsSmt,
  fpBitwiseCopysignSmt,
  fpBitwiseNegSmt,
  fpCmpToSmt,
  fpFromBvSmt,
  fpRoundToIntegralSmt,
  fpToBvWitnessConstraint,
  fpUnOpToSmt,
} from "./fp-smt.ts";
import type { WasmSimdStackVal, WasmSimdStepResult } from "./smt-wasm32-simd.ts";

/** All 68 core + 8 saturating-trunc WebAssembly scalar floating-point mnemonics. */
export const WASM_SCALAR_FP_MNEMONICS: readonly string[] = [
  // Const, memory, reinterpret (10; handled directly in smt-wasm32.ts)
  "f32.const", "f64.const", "f32.load", "f64.load", "f32.store", "f64.store",
  "i32.reinterpret_f32", "i64.reinterpret_f64", "f32.reinterpret_i32", "f64.reinterpret_i64",
  // f32 unary (7) + binary (7) + cmp (6)
  "f32.abs", "f32.neg", "f32.ceil", "f32.floor", "f32.trunc", "f32.nearest", "f32.sqrt",
  "f32.add", "f32.sub", "f32.mul", "f32.div", "f32.min", "f32.max", "f32.copysign",
  "f32.eq", "f32.ne", "f32.lt", "f32.gt", "f32.le", "f32.ge",
  // f64 unary (7) + binary (7) + cmp (6)
  "f64.abs", "f64.neg", "f64.ceil", "f64.floor", "f64.trunc", "f64.nearest", "f64.sqrt",
  "f64.add", "f64.sub", "f64.mul", "f64.div", "f64.min", "f64.max", "f64.copysign",
  "f64.eq", "f64.ne", "f64.lt", "f64.gt", "f64.le", "f64.ge",
  // Conversions & trapping / saturating truncations (26)
  "f32.demote_f64", "f64.promote_f32",
  "f32.convert_i32_s", "f32.convert_i32_u", "f32.convert_i64_s", "f32.convert_i64_u",
  "f64.convert_i32_s", "f64.convert_i32_u", "f64.convert_i64_s", "f64.convert_i64_u",
  "i32.trunc_f32_s", "i32.trunc_f32_u", "i32.trunc_f64_s", "i32.trunc_f64_u",
  "i64.trunc_f32_s", "i64.trunc_f32_u", "i64.trunc_f64_s", "i64.trunc_f64_u",
  "i32.trunc_sat_f32_s", "i32.trunc_sat_f32_u", "i32.trunc_sat_f64_s", "i32.trunc_sat_f64_u",
  "i64.trunc_sat_f32_s", "i64.trunc_sat_f32_u", "i64.trunc_sat_f64_s", "i64.trunc_sat_f64_u",
];

/** All 58 WebAssembly 2.0 Fixed-Width SIMD128 floating-point mnemonics (`178 + 58 = 236 / 236`). */
export const WASM_SIMD128_FP_MNEMONICS: readonly string[] = [
  // Splat / extract / replace lane (6; handled directly in smt-wasm32.ts)
  "f32x4.splat", "f32x4.extract_lane", "f32x4.replace_lane",
  "f64x2.splat", "f64x2.extract_lane", "f64x2.replace_lane",
  // f32x4 unary (7) + binary (8) + cmp (6)
  "f32x4.abs", "f32x4.neg", "f32x4.sqrt", "f32x4.ceil", "f32x4.floor", "f32x4.trunc", "f32x4.nearest",
  "f32x4.add", "f32x4.sub", "f32x4.mul", "f32x4.div", "f32x4.min", "f32x4.max", "f32x4.pmin", "f32x4.pmax",
  "f32x4.eq", "f32x4.ne", "f32x4.lt", "f32x4.gt", "f32x4.le", "f32x4.ge",
  // f64x2 unary (7) + binary (8) + cmp (6)
  "f64x2.abs", "f64x2.neg", "f64x2.sqrt", "f64x2.ceil", "f64x2.floor", "f64x2.trunc", "f64x2.nearest",
  "f64x2.add", "f64x2.sub", "f64x2.mul", "f64x2.div", "f64x2.min", "f64x2.max", "f64x2.pmin", "f64x2.pmax",
  "f64x2.eq", "f64x2.ne", "f64x2.lt", "f64x2.gt", "f64x2.le", "f64x2.ge",
  // SIMD FP <-> int & f32 <-> f64 conversions (10)
  "i32x4.trunc_sat_f32x4_s", "i32x4.trunc_sat_f32x4_u",
  "f32x4.convert_i32x4_s", "f32x4.convert_i32x4_u",
  "i32x4.trunc_sat_f64x2_s_zero", "i32x4.trunc_sat_f64x2_u_zero",
  "f64x2.convert_low_i32x4_s", "f64x2.convert_low_i32x4_u",
  "f32x4.demote_f64x2_zero", "f64x2.promote_low_f32x4",
];

export type WasmFpStepContext = {
  readonly stack: WasmSimdStackVal[];
  /** Declares a fresh symbolic bit-vector of `width` bits (and optionally asserts a constraint). */
  freshBv(width: 32 | 64, constraint?: (sym: string) => string, exact?: boolean): string | null;
  /** Emits a trap condition that must be proved unreachable (unsat). */
  pushTrapCheck(cond: string): void;
  /** Extracts the 16 8-bit lane terms of a `v128` stack value. */
  lanesOf(v: WasmSimdStackVal): string[];
  /** Builds a `v128` stack value from 16 8-bit lane terms. */
  makeV128FromLanes(lanes: string[]): WasmSimdStackVal;
  /** Builds a `v128` stack value preserving 4 32-bit lane terms without 8-bit shattering. */
  makeV128FromLanes32?(lanes32: string[]): WasmSimdStackVal;
};

/**
 * Lowers `fpTerm : (_ FloatingPoint eb sb)` into a fresh bit-vector witness `w : (_ BitVec 32|64)`
 * constrained by standard SMT-LIB2 `(= ((_ to_fp eb sb) w) fpTerm)` (never Z3's `fp.to_ieee_bv`).
 * Pass `exact = true` only when `fpTerm` is mathematically guaranteed non-NaN (e.g. int->FP).
 */
function fpToBv(ctx: WasmFpStepContext, sort: FpSort, fpTerm: string, exact: boolean = false): string | null {
  return ctx.freshBv(sort === "f32" ? 32 : 64, (sym) => fpToBvWitnessConstraint(sort, sym, fpTerm), exact);
}

function parseUnsignedDec(s: string): number {
  if (s.length === 0) return -1;
  let val = 0;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 48 || c > 57) return -1;
    val = val * 10 + (c - 48);
  }
  return val;
}

/**
 * Packs `count` little-endian 8-bit lane terms into a `count * 8`-bit bit-vector.
 * Collapses consecutive 8-bit extracts of the same source term `X` into a single
 * width-exact `((_ extract hi lo) X)` (always preserving exact `count * 8` bit width
 * regardless of `X`'s total width).
 */
export function packBytesLeCompact(bytes: readonly string[], base: number, count: number): string {
  const prefix = "((_ extract ";
  const first = bytes[base] as string;
  if (first.startsWith(prefix) && first.endsWith(")")) {
    const closeIdx = first.indexOf(") ", prefix.length);
    if (closeIdx > prefix.length) {
      const rangePart = first.slice(prefix.length, closeIdx);
      const spIdx = rangePart.indexOf(" ");
      if (spIdx > 0) {
        const hi0 = parseUnsignedDec(rangePart.slice(0, spIdx));
        const lo0 = parseUnsignedDec(rangePart.slice(spIdx + 1));
        const inner = first.slice(closeIdx + 2, first.length - 1);
        if (hi0 >= 0 && lo0 >= 0 && hi0 === lo0 + 7 && inner.length > 0) {
          let allMatch = true;
          for (let i = 1; i < count; i++) {
            const expected = "((_ extract " + String(lo0 + 8 * i + 7) + " " + String(lo0 + 8 * i) + ") " + inner + ")";
            if (bytes[base + i] !== expected) {
              allMatch = false;
              break;
            }
          }
          if (allMatch) {
            return "((_ extract " + String(lo0 + 8 * count - 1) + " " + String(lo0) + ") " + inner + ")";
          }
        }
      }
    }
  }
  let acc = bytes[base + count - 1] as string;
  for (let i = count - 2; i >= 0; i--) {
    acc = "(concat " + acc + " " + (bytes[base + i] as string) + ")";
  }
  return acc;
}

function packBytesLe(bytes: readonly string[], base: number, count: number): string {
  return packBytesLeCompact(bytes, base, count);
}

function unpackBvToBytesLe(bv: string, count: number, out: string[]): void {
  for (let i = 0; i < count; i++) {
    out.push("((_ extract " + String(8 * i + 7) + " " + String(8 * i) + ") " + bv + ")");
  }
}

function roundingForMnemonic(m: string): FpRoundingMode {
  if (m.endsWith(".ceil")) return "RTP";
  if (m.endsWith(".floor")) return "RTN";
  if (m.endsWith(".trunc")) return "RTZ";
  return "RNE";
}

function lowerFloatTruncToInt(
  srcSort: FpSort,
  dstBits: 32 | 64,
  signed: boolean,
  saturating: boolean,
  srcBv: string,
  ctx: WasmFpStepContext,
): string {
  const xFp = fpFromBvSmt(srcSort, srcBv);
  let loCheck: string;
  let hiCheck: string;
  let loSat: string;
  let hiSat: string;
  if (srcSort === "f32" && dstBits === 32 && signed) {
    const lo = fpBitsToSmtLit("f32", 0xcf000000, 0); // -2^31 (exact)
    const hi = fpBitsToSmtLit("f32", 0x4f000000, 0); // +2^31 (exact)
    loCheck = `(fp.lt ${xFp} ${lo})`;
    hiCheck = `(fp.geq ${xFp} ${hi})`;
    loSat = "#x80000000";
    hiSat = "#x7fffffff";
  } else if (srcSort === "f32" && dstBits === 32 && !signed) {
    const lo = fpBitsToSmtLit("f32", 0xbf800000, 0); // -1.0 (exact)
    const hi = fpBitsToSmtLit("f32", 0x4f800000, 0); // +2^32 (exact)
    loCheck = `(fp.leq ${xFp} ${lo})`;
    hiCheck = `(fp.geq ${xFp} ${hi})`;
    loSat = "#x00000000";
    hiSat = "#xffffffff";
  } else if (srcSort === "f64" && dstBits === 32 && signed) {
    const lo = fpBitsToSmtLit("f64", 0x00200000, 0xc1e00000); // -2147483649.0 (exact)
    const hi = fpBitsToSmtLit("f64", 0x00000000, 0x41e00000); // +2147483648.0 (exact)
    loCheck = `(fp.leq ${xFp} ${lo})`;
    hiCheck = `(fp.geq ${xFp} ${hi})`;
    loSat = "#x80000000";
    hiSat = "#x7fffffff";
  } else if (srcSort === "f64" && dstBits === 32 && !signed) {
    const lo = fpBitsToSmtLit("f64", 0x00000000, 0xbff00000); // -1.0 (exact)
    const hi = fpBitsToSmtLit("f64", 0x00000000, 0x41f00000); // +4294967296.0 (exact)
    loCheck = `(fp.leq ${xFp} ${lo})`;
    hiCheck = `(fp.geq ${xFp} ${hi})`;
    loSat = "#x00000000";
    hiSat = "#xffffffff";
  } else if (srcSort === "f32" && dstBits === 64 && signed) {
    const lo = fpBitsToSmtLit("f32", 0xdf000000, 0); // -2^63 (exact)
    const hi = fpBitsToSmtLit("f32", 0x5f000000, 0); // +2^63 (exact)
    loCheck = `(fp.lt ${xFp} ${lo})`;
    hiCheck = `(fp.geq ${xFp} ${hi})`;
    loSat = "#x8000000000000000";
    hiSat = "#x7fffffffffffffff";
  } else if (srcSort === "f32" && dstBits === 64 && !signed) {
    const lo = fpBitsToSmtLit("f32", 0xbf800000, 0); // -1.0 (exact)
    const hi = fpBitsToSmtLit("f32", 0x5f800000, 0); // +2^64 (exact)
    loCheck = `(fp.leq ${xFp} ${lo})`;
    hiCheck = `(fp.geq ${xFp} ${hi})`;
    loSat = "#x0000000000000000";
    hiSat = "#xffffffffffffffff";
  } else if (srcSort === "f64" && dstBits === 64 && signed) {
    const lo = fpBitsToSmtLit("f64", 0x00000000, 0xc3e00000); // -2^63 (exact)
    const hi = fpBitsToSmtLit("f64", 0x00000000, 0x43e00000); // +2^63 (exact)
    loCheck = `(fp.lt ${xFp} ${lo})`;
    hiCheck = `(fp.geq ${xFp} ${hi})`;
    loSat = "#x8000000000000000";
    hiSat = "#x7fffffffffffffff";
  } else {
    const lo = fpBitsToSmtLit("f64", 0x00000000, 0xbff00000); // -1.0 (exact)
    const hi = fpBitsToSmtLit("f64", 0x00000000, 0x43f00000); // +2^64 (exact)
    loCheck = `(fp.leq ${xFp} ${lo})`;
    hiCheck = `(fp.geq ${xFp} ${hi})`;
    loSat = "#x0000000000000000";
    hiSat = "#xffffffffffffffff";
  }
  const zeroLit = dstBits === 32 ? "#x00000000" : "#x0000000000000000";
  const conv = signed
    ? `((_ fp.to_sbv ${String(dstBits)}) RTZ ${xFp})`
    : `((_ fp.to_ubv ${String(dstBits)}) RTZ ${xFp})`;

  if (!saturating) {
    ctx.pushTrapCheck(`(not (or (fp.isNaN ${xFp}) ${loCheck} ${hiCheck}))`);
    return conv;
  }
  return `(ite (fp.isNaN ${xFp}) ${zeroLit} (ite ${loCheck} ${loSat} (ite ${hiCheck} ${hiSat} ${conv})))`;
}

function lowerScalarFpOp(
  sort: FpSort,
  kind: "add" | "sub" | "mul" | "div" | "min" | "max" | "pmin" | "pmax",
  aBv: string,
  bBv: string,
  ctx: WasmFpStepContext,
): string | null {
  const aFp = fpFromBvSmt(sort, aBv);
  const bFp = fpFromBvSmt(sort, bBv);
  if (kind === "pmin") {
    // WebAssembly SIMD pmin(a, b) = (b < a) ? b : a (preserves exact operand bits, including NaN!)
    return `(ite (fp.lt ${bFp} ${aFp}) ${bBv} ${aBv})`;
  }
  if (kind === "pmax") {
    // WebAssembly SIMD pmax(a, b) = (a < b) ? b : a (preserves exact operand bits, including NaN!)
    return `(ite (fp.lt ${aFp} ${bFp}) ${bBv} ${aBv})`;
  }
  const opMap =
    kind === "add" ? "fp_add"
    : kind === "sub" ? "fp_sub"
    : kind === "mul" ? "fp_mul"
    : kind === "div" ? "fp_div"
    : kind === "min" ? "fp_min"
    : "fp_max";
  return fpToBv(ctx, sort, fpBinOpToSmt(opMap, aFp, bFp, "RNE"));
}

function lowerScalarFpCmpBool(
  sort: FpSort,
  cmp: "eq" | "ne" | "lt" | "gt" | "le" | "ge",
  aBv: string,
  bBv: string,
): string {
  const aFp = fpFromBvSmt(sort, aBv);
  const bFp = fpFromBvSmt(sort, bBv);
  if (cmp === "ne") return `(not (fp.eq ${aFp} ${bFp}))`;
  const opMap =
    cmp === "eq" ? "fp_eq"
    : cmp === "lt" ? "fp_lt"
    : cmp === "gt" ? "fp_gt"
    : cmp === "le" ? "fp_le"
    : "fp_ge";
  return fpCmpToSmt(opMap, aFp, bFp);
}

function lowerScalarFpUnary(
  sort: FpSort,
  kind: "abs" | "neg" | "sqrt" | "ceil" | "floor" | "trunc" | "nearest",
  aBv: string,
  ctx: WasmFpStepContext,
): string | null {
  if (kind === "abs") return fpBitwiseAbsSmt(sort, aBv);
  if (kind === "neg") return fpBitwiseNegSmt(sort, aBv);
  const aFp = fpFromBvSmt(sort, aBv);
  if (kind === "sqrt") {
    return fpToBv(ctx, sort, fpUnOpToSmt("fp_sqrt", aFp, "RNE"));
  }
  const rm = roundingForMnemonic("." + kind);
  return fpToBv(ctx, sort, fpRoundToIntegralSmt(aFp, rm));
}

/**
 * Symbolically steps one WebAssembly scalar or Fixed-Width SIMD128 floating-point instruction.
 * Returns `{ handled: false }` for non-FP or Relaxed-SIMD instructions.
 */
export function stepWasmFpInsn(ins: WasmInsn, ctx: WasmFpStepContext): WasmSimdStepResult {
  const m = ins.mnemonic;

  // --- 1. Scalar unary f32 / f64 ---
  if (
    m === "f32.abs" || m === "f32.neg" || m === "f32.sqrt" ||
    m === "f32.ceil" || m === "f32.floor" || m === "f32.trunc" || m === "f32.nearest" ||
    m === "f64.abs" || m === "f64.neg" || m === "f64.sqrt" ||
    m === "f64.ceil" || m === "f64.floor" || m === "f64.trunc" || m === "f64.nearest"
  ) {
    const a = ctx.stack.pop();
    if (!a) return { handled: true, ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const sort: FpSort = m.startsWith("f32.") ? "f32" : "f64";
    const kind = m.slice(4) as "abs" | "neg" | "sqrt" | "ceil" | "floor" | "trunc" | "nearest";
    const res = lowerScalarFpUnary(sort, kind, a.expr, ctx);
    if (res === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${m} term budget exceeded` };
    ctx.stack.push({ type: sort, expr: res });
    return { handled: true, ok: true };
  }

  // --- 2. Scalar binary f32 / f64 ---
  if (
    m === "f32.add" || m === "f32.sub" || m === "f32.mul" || m === "f32.div" ||
    m === "f32.min" || m === "f32.max" || m === "f32.copysign" ||
    m === "f64.add" || m === "f64.sub" || m === "f64.mul" || m === "f64.div" ||
    m === "f64.min" || m === "f64.max" || m === "f64.copysign"
  ) {
    const b = ctx.stack.pop();
    const a = ctx.stack.pop();
    if (!a || !b) return { handled: true, ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const sort: FpSort = m.startsWith("f32.") ? "f32" : "f64";
    const op = m.slice(4);
    const res =
      op === "copysign"
        ? fpBitwiseCopysignSmt(sort, a.expr, b.expr)
        : lowerScalarFpOp(sort, op as "add" | "sub" | "mul" | "div" | "min" | "max", a.expr, b.expr, ctx);
    if (res === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${m} term budget exceeded` };
    ctx.stack.push({ type: sort, expr: res });
    return { handled: true, ok: true };
  }

  // --- 3. Scalar comparisons f32 / f64 -> i32 (0/1) ---
  if (
    m === "f32.eq" || m === "f32.ne" || m === "f32.lt" || m === "f32.gt" || m === "f32.le" || m === "f32.ge" ||
    m === "f64.eq" || m === "f64.ne" || m === "f64.lt" || m === "f64.gt" || m === "f64.le" || m === "f64.ge"
  ) {
    const b = ctx.stack.pop();
    const a = ctx.stack.pop();
    if (!a || !b) return { handled: true, ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const sort: FpSort = m.startsWith("f32.") ? "f32" : "f64";
    const cmp = m.slice(4) as "eq" | "ne" | "lt" | "gt" | "le" | "ge";
    const cond = lowerScalarFpCmpBool(sort, cmp, a.expr, b.expr);
    ctx.stack.push({ type: "i32", expr: `(ite ${cond} #x00000001 #x00000000)` });
    return { handled: true, ok: true };
  }

  // --- 4. Scalar float <-> float & int -> float conversions ---
  if (m === "f32.demote_f64" || m === "f64.promote_f32") {
    const a = ctx.stack.pop();
    if (!a) return { handled: true, ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const fromSort: FpSort = m === "f32.demote_f64" ? "f64" : "f32";
    const toSort: FpSort = m === "f32.demote_f64" ? "f32" : "f64";
    const eb = toSort === "f32" ? "8 24" : "11 53";
    const convFp = `((_ to_fp ${eb}) RNE ${fpFromBvSmt(fromSort, a.expr)})`;
    const w = fpToBv(ctx, toSort, convFp);
    if (w === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${m} term budget exceeded` };
    ctx.stack.push({ type: toSort, expr: w });
    return { handled: true, ok: true };
  }
  if (
    m === "f32.convert_i32_s" || m === "f32.convert_i32_u" || m === "f32.convert_i64_s" || m === "f32.convert_i64_u" ||
    m === "f64.convert_i32_s" || m === "f64.convert_i32_u" || m === "f64.convert_i64_s" || m === "f64.convert_i64_u"
  ) {
    const a = ctx.stack.pop();
    if (!a) return { handled: true, ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const toSort: FpSort = m.startsWith("f32.") ? "f32" : "f64";
    const signed = m.endsWith("_s");
    const eb = toSort === "f32" ? "8 24" : "11 53";
    const convFp = signed
      ? `((_ to_fp ${eb}) RNE ${a.expr})`
      : `((_ to_fp_unsigned ${eb}) RNE ${a.expr})`;
    // Integer conversions never produce NaN, so the witness constraint is an exact 1-to-1 bijection.
    const w = fpToBv(ctx, toSort, convFp, true);
    if (w === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${m} term budget exceeded` };
    ctx.stack.push({ type: toSort, expr: w });
    return { handled: true, ok: true };
  }

  // --- 5. Scalar float -> int truncations (both trapping and saturating) ---
  if (
    m === "i32.trunc_f32_s" || m === "i32.trunc_f32_u" || m === "i32.trunc_f64_s" || m === "i32.trunc_f64_u" ||
    m === "i64.trunc_f32_s" || m === "i64.trunc_f32_u" || m === "i64.trunc_f64_s" || m === "i64.trunc_f64_u" ||
    m === "i32.trunc_sat_f32_s" || m === "i32.trunc_sat_f32_u" || m === "i32.trunc_sat_f64_s" || m === "i32.trunc_sat_f64_u" ||
    m === "i64.trunc_sat_f32_s" || m === "i64.trunc_sat_f32_u" || m === "i64.trunc_sat_f64_s" || m === "i64.trunc_sat_f64_u"
  ) {
    const a = ctx.stack.pop();
    if (!a) return { handled: true, ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const dstBits: 32 | 64 = m.startsWith("i32.") ? 32 : 64;
    const srcSort: FpSort = m.indexOf("_f32_") >= 0 ? "f32" : "f64";
    const signed = m.endsWith("_s");
    const sat = m.indexOf("trunc_sat_") >= 0;
    const res = lowerFloatTruncToInt(srcSort, dstBits, signed, sat, a.expr, ctx);
    ctx.stack.push({ type: dstBits === 32 ? "i32" : "i64", expr: res });
    return { handled: true, ok: true };
  }

  // --- 6. SIMD128 f32x4 / f64x2 unary (14 ops) ---
  if (
    m === "f32x4.abs" || m === "f32x4.neg" || m === "f32x4.sqrt" ||
    m === "f32x4.ceil" || m === "f32x4.floor" || m === "f32x4.trunc" || m === "f32x4.nearest" ||
    m === "f64x2.abs" || m === "f64x2.neg" || m === "f64x2.sqrt" ||
    m === "f64x2.ceil" || m === "f64x2.floor" || m === "f64x2.trunc" || m === "f64x2.nearest"
  ) {
    const a = ctx.stack.pop();
    if (!a) return { handled: true, ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const is32 = m.startsWith("f32x4.");
    const sort: FpSort = is32 ? "f32" : "f64";
    const laneBytes = is32 ? 4 : 8;
    const laneCount = is32 ? 4 : 2;
    const kind = m.slice(6) as "abs" | "neg" | "sqrt" | "ceil" | "floor" | "trunc" | "nearest";
    if (is32 && ctx.makeV128FromLanes32 !== undefined) {
      const la = a.lanes32 !== undefined && a.lanes32.length === 4 ? null : ctx.lanesOf(a);
      const out32: string[] = [];
      for (let i = 0; i < 4; i++) {
        const lBv = la === null ? (a.lanes32![i] as string) : packBytesLe(la, i * 4, 4);
        const res = lowerScalarFpUnary("f32", kind, lBv, ctx);
        if (res === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${m} term budget exceeded` };
        out32.push(res);
      }
      ctx.stack.push(ctx.makeV128FromLanes32(out32));
      return { handled: true, ok: true };
    }
    const la = ctx.lanesOf(a);
    const outBytes: string[] = [];
    for (let i = 0; i < laneCount; i++) {
      const lBv = packBytesLe(la, i * laneBytes, laneBytes);
      const res = lowerScalarFpUnary(sort, kind, lBv, ctx);
      if (res === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${m} term budget exceeded` };
      unpackBvToBytesLe(res, laneBytes, outBytes);
    }
    ctx.stack.push(ctx.makeV128FromLanes(outBytes));
    return { handled: true, ok: true };
  }

  // --- 7. SIMD128 f32x4 / f64x2 binary (16 ops) ---
  if (
    m === "f32x4.add" || m === "f32x4.sub" || m === "f32x4.mul" || m === "f32x4.div" ||
    m === "f32x4.min" || m === "f32x4.max" || m === "f32x4.pmin" || m === "f32x4.pmax" ||
    m === "f64x2.add" || m === "f64x2.sub" || m === "f64x2.mul" || m === "f64x2.div" ||
    m === "f64x2.min" || m === "f64x2.max" || m === "f64x2.pmin" || m === "f64x2.pmax"
  ) {
    const b = ctx.stack.pop();
    const a = ctx.stack.pop();
    if (!a || !b) return { handled: true, ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const is32 = m.startsWith("f32x4.");
    const sort: FpSort = is32 ? "f32" : "f64";
    const laneBytes = is32 ? 4 : 8;
    const laneCount = is32 ? 4 : 2;
    const kind = m.slice(6) as "add" | "sub" | "mul" | "div" | "min" | "max" | "pmin" | "pmax";
    if (is32 && ctx.makeV128FromLanes32 !== undefined) {
      const la = a.lanes32 !== undefined && a.lanes32.length === 4 ? null : ctx.lanesOf(a);
      const lb = b.lanes32 !== undefined && b.lanes32.length === 4 ? null : ctx.lanesOf(b);
      const out32: string[] = [];
      for (let i = 0; i < 4; i++) {
        const aBv = la === null ? (a.lanes32![i] as string) : packBytesLe(la, i * 4, 4);
        const bBv = lb === null ? (b.lanes32![i] as string) : packBytesLe(lb, i * 4, 4);
        const res = lowerScalarFpOp("f32", kind, aBv, bBv, ctx);
        if (res === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${m} term budget exceeded` };
        out32.push(res);
      }
      ctx.stack.push(ctx.makeV128FromLanes32(out32));
      return { handled: true, ok: true };
    }
    const la = ctx.lanesOf(a);
    const lb = ctx.lanesOf(b);
    const outBytes: string[] = [];
    for (let i = 0; i < laneCount; i++) {
      const aBv = packBytesLe(la, i * laneBytes, laneBytes);
      const bBv = packBytesLe(lb, i * laneBytes, laneBytes);
      const res = lowerScalarFpOp(sort, kind, aBv, bBv, ctx);
      if (res === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${m} term budget exceeded` };
      unpackBvToBytesLe(res, laneBytes, outBytes);
    }
    ctx.stack.push(ctx.makeV128FromLanes(outBytes));
    return { handled: true, ok: true };
  }

  // --- 8. SIMD128 f32x4 / f64x2 lane comparisons (12 ops) ---
  if (
    m === "f32x4.eq" || m === "f32x4.ne" || m === "f32x4.lt" || m === "f32x4.gt" || m === "f32x4.le" || m === "f32x4.ge" ||
    m === "f64x2.eq" || m === "f64x2.ne" || m === "f64x2.lt" || m === "f64x2.gt" || m === "f64x2.le" || m === "f64x2.ge"
  ) {
    const b = ctx.stack.pop();
    const a = ctx.stack.pop();
    if (!a || !b) return { handled: true, ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const is32 = m.startsWith("f32x4.");
    const sort: FpSort = is32 ? "f32" : "f64";
    const laneBytes = is32 ? 4 : 8;
    const laneCount = is32 ? 4 : 2;
    const cmp = m.slice(6) as "eq" | "ne" | "lt" | "gt" | "le" | "ge";
    const la = ctx.lanesOf(a);
    const lb = ctx.lanesOf(b);
    const outBytes: string[] = [];
    for (let i = 0; i < laneCount; i++) {
      const aBv = packBytesLe(la, i * laneBytes, laneBytes);
      const bBv = packBytesLe(lb, i * laneBytes, laneBytes);
      const cond = lowerScalarFpCmpBool(sort, cmp, aBv, bBv);
      const byteTerm = `(ite ${cond} #xff #x00)`;
      for (let k = 0; k < laneBytes; k++) outBytes.push(byteTerm);
    }
    ctx.stack.push(ctx.makeV128FromLanes(outBytes));
    return { handled: true, ok: true };
  }

  // --- 9. SIMD128 FP <-> int & f32 <-> f64 conversions (10 ops) ---
  if (m === "i32x4.trunc_sat_f32x4_s" || m === "i32x4.trunc_sat_f32x4_u") {
    const a = ctx.stack.pop();
    if (!a) return { handled: true, ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const signed = m.endsWith("_s");
    const la = ctx.lanesOf(a);
    const outBytes: string[] = [];
    for (let i = 0; i < 4; i++) {
      const res = lowerFloatTruncToInt("f32", 32, signed, true, packBytesLe(la, i * 4, 4), ctx);
      unpackBvToBytesLe(res, 4, outBytes);
    }
    ctx.stack.push(ctx.makeV128FromLanes(outBytes));
    return { handled: true, ok: true };
  }
  if (m === "f32x4.convert_i32x4_s" || m === "f32x4.convert_i32x4_u") {
    const a = ctx.stack.pop();
    if (!a) return { handled: true, ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const signed = m.endsWith("_s");
    const la = ctx.lanesOf(a);
    const outBytes: string[] = [];
    for (let i = 0; i < 4; i++) {
      const laneBv = packBytesLe(la, i * 4, 4);
      const convFp = signed ? `((_ to_fp 8 24) RNE ${laneBv})` : `((_ to_fp_unsigned 8 24) RNE ${laneBv})`;
      const w = fpToBv(ctx, "f32", convFp, true);
      if (w === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${m} term budget exceeded` };
      unpackBvToBytesLe(w, 4, outBytes);
    }
    ctx.stack.push(ctx.makeV128FromLanes(outBytes));
    return { handled: true, ok: true };
  }
  if (m === "i32x4.trunc_sat_f64x2_s_zero" || m === "i32x4.trunc_sat_f64x2_u_zero") {
    const a = ctx.stack.pop();
    if (!a) return { handled: true, ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const signed = m.indexOf("_s_zero") >= 0;
    const la = ctx.lanesOf(a);
    const outBytes: string[] = [];
    for (let i = 0; i < 2; i++) {
      const res = lowerFloatTruncToInt("f64", 32, signed, true, packBytesLe(la, i * 8, 8), ctx);
      unpackBvToBytesLe(res, 4, outBytes);
    }
    for (let k = 0; k < 8; k++) outBytes.push("#x00");
    ctx.stack.push(ctx.makeV128FromLanes(outBytes));
    return { handled: true, ok: true };
  }
  if (m === "f64x2.convert_low_i32x4_s" || m === "f64x2.convert_low_i32x4_u") {
    const a = ctx.stack.pop();
    if (!a) return { handled: true, ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const signed = m.endsWith("_s");
    const la = ctx.lanesOf(a);
    const outBytes: string[] = [];
    for (let i = 0; i < 2; i++) {
      const laneBv = packBytesLe(la, i * 4, 4);
      const convFp = signed ? `((_ to_fp 11 53) RNE ${laneBv})` : `((_ to_fp_unsigned 11 53) RNE ${laneBv})`;
      const w = fpToBv(ctx, "f64", convFp, true);
      if (w === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${m} term budget exceeded` };
      unpackBvToBytesLe(w, 8, outBytes);
    }
    ctx.stack.push(ctx.makeV128FromLanes(outBytes));
    return { handled: true, ok: true };
  }
  if (m === "f32x4.demote_f64x2_zero") {
    const a = ctx.stack.pop();
    if (!a) return { handled: true, ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const la = ctx.lanesOf(a);
    const outBytes: string[] = [];
    for (let i = 0; i < 2; i++) {
      const laneFp = fpFromBvSmt("f64", packBytesLe(la, i * 8, 8));
      const res = fpToBv(ctx, "f32", `((_ to_fp 8 24) RNE ${laneFp})`);
      if (res === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${m} term budget exceeded` };
      unpackBvToBytesLe(res, 4, outBytes);
    }
    for (let k = 0; k < 8; k++) outBytes.push("#x00");
    ctx.stack.push(ctx.makeV128FromLanes(outBytes));
    return { handled: true, ok: true };
  }
  if (m === "f64x2.promote_low_f32x4") {
    const a = ctx.stack.pop();
    if (!a) return { handled: true, ok: false, code: "prove-decode-failed", message: `${m} underflow` };
    const la = ctx.lanesOf(a);
    const outBytes: string[] = [];
    for (let i = 0; i < 2; i++) {
      const laneFp = fpFromBvSmt("f32", packBytesLe(la, i * 4, 4));
      const res = fpToBv(ctx, "f64", `((_ to_fp 11 53) RNE ${laneFp})`);
      if (res === null) return { handled: true, ok: false, code: "prove-term-budget", message: `${m} term budget exceeded` };
      unpackBvToBytesLe(res, 8, outBytes);
    }
    ctx.stack.push(ctx.makeV128FromLanes(outBytes));
    return { handled: true, ok: true };
  }

  return { handled: false };
}
