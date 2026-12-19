/**
 * Symbolic multivariate polynomial and ratio utilities for catalog static verification.
 *
 * Every polynomial represents an exact integer linear combination of monomials over
 * non-negative integer variables (routine parameters and verified positive runtime
 * quantities). All arithmetic checks JavaScript safe-integer bounds and term caps,
 * failing closed (returning null) on any overflow or cap exceeded.
 */
import type { SpanExpr } from "./schema.ts";

export type PolyTerm = {
  coeff: number;
  /** Sorted variable names (duplicates represent powers, e.g. ["r8", "r8"] = r8^2). */
  vars: readonly string[];
};

/** Canonical polynomial: sorted by monomial key, zero-coefficient terms omitted. */
export type Poly = readonly PolyTerm[];

/** A proven non-negative polynomial fact: `poly >= 0`, i.e., `rhs - lhs >= 0` for `lhs <= rhs`. */
export type PolyIneq = {
  /** Monomials representing `upper - lower >= 0`. */
  diff: Poly;
};

const MAX_POLY_TERMS = 16;
const MAX_POLY_DEGREE = 6;
const MAX_POLY_COEFF = 1099511627776; // 2^40, leaves huge margin below 2^53

function compareVars(a: readonly string[], b: readonly string[]): number {
  if (a.length !== b.length) return a.length - b.length;
  for (let i = 0; i < a.length; i++) {
    const va = a[i] as string;
    const vb = b[i] as string;
    if (va < vb) return -1;
    if (va > vb) return 1;
  }
  return 0;
}

function sameVars(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export function polyConst(c: number): Poly | null {
  if (!Number.isSafeInteger(c) || Math.abs(c) > MAX_POLY_COEFF) return null;
  if (c === 0) return [];
  return [{ coeff: c, vars: [] }];
}

export function polyVar(name: string, coeff: number = 1): Poly | null {
  if (!Number.isSafeInteger(coeff) || Math.abs(coeff) > MAX_POLY_COEFF) return null;
  if (coeff === 0) return [];
  return [{ coeff, vars: [name] }];
}

export function polyEqual(a: Poly | null, b: Poly | null): boolean {
  if (a === null || b === null) return a === b;
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    const ta = a[i] as PolyTerm;
    const tb = b[i] as PolyTerm;
    if (ta.coeff !== tb.coeff || !sameVars(ta.vars, tb.vars)) return false;
  }
  return true;
}

export function polyAdd(a: Poly, b: Poly): Poly | null {
  const out: PolyTerm[] = [];
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const ta = a[i] as PolyTerm;
    const tb = b[j] as PolyTerm;
    const cmp = compareVars(ta.vars, tb.vars);
    if (cmp < 0) {
      out.push(ta);
      i += 1;
    } else if (cmp > 0) {
      out.push(tb);
      j += 1;
    } else {
      const sum = ta.coeff + tb.coeff;
      if (!Number.isSafeInteger(sum) || Math.abs(sum) > MAX_POLY_COEFF) return null;
      if (sum !== 0) {
        out.push({ coeff: sum, vars: ta.vars });
      }
      i += 1;
      j += 1;
    }
    if (out.length > MAX_POLY_TERMS) return null;
  }
  while (i < a.length) {
    out.push(a[i] as PolyTerm);
    i += 1;
    if (out.length > MAX_POLY_TERMS) return null;
  }
  while (j < b.length) {
    out.push(b[j] as PolyTerm);
    j += 1;
    if (out.length > MAX_POLY_TERMS) return null;
  }
  return out;
}

export function polyScale(p: Poly, k: number): Poly | null {
  if (!Number.isSafeInteger(k) || Math.abs(k) > MAX_POLY_COEFF) return null;
  if (k === 0) return [];
  const out: PolyTerm[] = [];
  for (let i = 0; i < p.length; i++) {
    const t = p[i] as PolyTerm;
    const c = t.coeff * k;
    if (!Number.isSafeInteger(c) || Math.abs(c) > MAX_POLY_COEFF) return null;
    out.push({ coeff: c, vars: t.vars });
  }
  return out;
}

export function polySub(a: Poly, b: Poly): Poly | null {
  const negB = polyScale(b, -1);
  if (negB === null) return null;
  return polyAdd(a, negB);
}

export function polyAddConst(p: Poly, c: number): Poly | null {
  const cp = polyConst(c);
  if (cp === null) return null;
  return polyAdd(p, cp);
}

function mergeVars(a: readonly string[], b: readonly string[]): string[] | null {
  if (a.length + b.length > MAX_POLY_DEGREE) return null;
  const out: string[] = [];
  let i = 0;
  let j = 0;
  while (i < a.length && j < b.length) {
    const va = a[i] as string;
    const vb = b[j] as string;
    if (va <= vb) {
      out.push(va);
      i += 1;
    } else {
      out.push(vb);
      j += 1;
    }
  }
  while (i < a.length) {
    out.push(a[i] as string);
    i += 1;
  }
  while (j < b.length) {
    out.push(b[j] as string);
    j += 1;
  }
  return out;
}

export function polyMul(a: Poly, b: Poly): Poly | null {
  if (a.length === 0 || b.length === 0) return [];
  let acc: Poly = [];
  for (let i = 0; i < a.length; i++) {
    const ta = a[i] as PolyTerm;
    for (let j = 0; j < b.length; j++) {
      const tb = b[j] as PolyTerm;
      const c = ta.coeff * tb.coeff;
      if (!Number.isSafeInteger(c) || Math.abs(c) > MAX_POLY_COEFF) return null;
      const vars = mergeVars(ta.vars, tb.vars);
      if (vars === null) return null;
      const next = polyAdd(acc, [{ coeff: c, vars }]);
      if (next === null) return null;
      acc = next;
    }
  }
  return acc;
}

/** Converts a contract `SpanExpr` into a canonical polynomial over parameter registers. */
export function spanExprToPoly(expr: SpanExpr): Poly | null {
  if (expr.op === "const") {
    return polyConst(expr.value);
  }
  if (expr.op === "param") {
    return polyVar(expr.reg, 1);
  }
  if (expr.op === "add") {
    const a = spanExprToPoly(expr.a);
    const b = spanExprToPoly(expr.b);
    if (a === null || b === null) return null;
    return polyAdd(a, b);
  }
  if (expr.op === "mul") {
    const a = spanExprToPoly(expr.a);
    const b = spanExprToPoly(expr.b);
    if (a === null || b === null) return null;
    return polyMul(a, b);
  }
  return null;
}

/** True when `p` mentions `varName`. */
export function polyUsesVar(p: Poly, varName: string): boolean {
  for (let i = 0; i < p.length; i++) {
    const vars = (p[i] as PolyTerm).vars;
    for (let j = 0; j < vars.length; j++) {
      if (vars[j] === varName) return true;
    }
  }
  return false;
}

/** Substitutes `varName -> replacement` in polynomial `p`. */
export function polySubst(p: Poly, varName: string, replacement: Poly): Poly | null {
  let acc: Poly = [];
  for (let i = 0; i < p.length; i++) {
    const t = p[i] as PolyTerm;
    let count = 0;
    const rest: string[] = [];
    for (let j = 0; j < t.vars.length; j++) {
      const v = t.vars[j] as string;
      if (v === varName) count += 1;
      else rest.push(v);
    }
    let term: Poly = [{ coeff: t.coeff, vars: rest }];
    for (let k = 0; k < count; k++) {
      const next = polyMul(term, replacement);
      if (next === null) return null;
      term = next;
    }
    const sum = polyAdd(acc, term);
    if (sum === null) return null;
    acc = sum;
  }
  return acc;
}

/**
 * Evaluates a sound lower bound on `p` given lower bounds for variables (`varMins`, default 0).
 * Only returns a guaranteed `>= 0` verdict when every negative term is strictly dominated by
 * positive constant/monomial terms under `var >= varMin >= 0`.
 */
export function polyGuaranteedNonNeg(
  p: Poly,
  varMins: ReadonlyMap<string, number>,
): boolean {
  // Fast path: all coefficients non-negative (since all variables are >= 0).
  let allNonNeg = true;
  for (let i = 0; i < p.length; i++) {
    if ((p[i] as PolyTerm).coeff < 0) {
      allNonNeg = false;
      break;
    }
  }
  if (allNonNeg) return true;

  // Try shifting each variable `v` by `v = v' + min(v)` with `v' >= 0` when `min(v) > 0`.
  let shifted: Poly = p;
  for (const [varName, minVal] of varMins.entries()) {
    if (minVal <= 0 || !polyUsesVar(shifted, varName)) continue;
    const rep = polyAdd([{ coeff: 1, vars: [varName] }], [{ coeff: minVal, vars: [] }]);
    if (rep === null) return false;
    const next = polySubst(shifted, varName, rep);
    if (next === null) return false;
    shifted = next;
  }
  for (let i = 0; i < shifted.length; i++) {
    if ((shifted[i] as PolyTerm).coeff < 0) return false;
  }
  return true;
}

/**
 * Proves `lhs <= rhs` under non-negative variables with lower bounds `varMins` and
 * known inequalities `ineqs` (each representing `diff >= 0`).
 *
 * Also checks positive constant multiples of a single inequality `k * ineq.diff`, e.g.,
 * `16 * r9 - 16 * s0 * s1 >= 0` from `r9 - s0 * s1 >= 0`.
 */
export function polyProvesLeq(
  lhs: Poly,
  rhs: Poly,
  varMins: ReadonlyMap<string, number>,
  ineqs: readonly PolyIneq[],
): boolean {
  const initialDiff = polySub(rhs, lhs);
  if (initialDiff === null) return false;
  if (polyGuaranteedNonNeg(initialDiff, varMins)) return true;

  // Greedily eliminate negative terms using positive multiples of known non-negative
  // inequalities `d >= 0` (up to 4 chained eliminations, e.g. `L40*L43 <= r9 <= 16777216 <= 2^32-1`).
  let diff: Poly = initialDiff;
  for (let step = 0; step < 4; step++) {
    let reduced = false;
    outer: for (let i = 0; i < ineqs.length; i++) {
      const ineq = ineqs[i] as PolyIneq;
      if (ineq.diff.length === 0) continue;
      for (let j = 0; j < diff.length; j++) {
        const dt = diff[j] as PolyTerm;
        if (dt.coeff >= 0) continue;
        for (let m = 0; m < ineq.diff.length; m++) {
          const it = ineq.diff[m] as PolyTerm;
          if (it.coeff < 0 && sameVars(dt.vars, it.vars) && (-dt.coeff) % (-it.coeff) === 0) {
            const k = (-dt.coeff) / (-it.coeff);
            const scaled = polyScale(ineq.diff, k);
            if (scaled === null) continue;
            const rem = polySub(diff, scaled);
            if (rem === null) continue;
            if (polyGuaranteedNonNeg(rem, varMins)) return true;
            // Accept reduction if it eliminated this negative term without introducing more negative terms.
            let negBefore = 0;
            for (const t of diff) if (t.coeff < 0) negBefore += 1;
            let negAfter = 0;
            for (const t of rem) if (t.coeff < 0) negAfter += 1;
            if (negAfter <= negBefore && !polyEqual(rem, diff)) {
              diff = rem;
              reduced = true;
              break outer;
            }
          }
        }
      }
    }
    if (!reduced) break;
  }
  return false;
}

/**
 * Sound upper bound on a polynomial if every variable is strictly upper-bounded,
 * or exact evaluation when `p` is constant.
 */
export function polyConstValue(p: Poly): number | null {
  if (p.length === 0) return 0;
  if (p.length === 1 && (p[0] as PolyTerm).vars.length === 0) {
    return (p[0] as PolyTerm).coeff;
  }
  return null;
}

/** Maximum number of base-10 digits for an unsigned integer `<= hi` (0 -> 0, 1..9 -> 1, etc.). */
export function maxDigits10(hi: number): number {
  if (hi <= 0) return 0;
  let d = 0;
  let v = hi;
  while (v > 0) {
    d += 1;
    v = Math.floor(v / 10);
  }
  return d;
}

/**
 * Rational upper bound `val <= (num / den) * base` where `base` is an abstract register
 * snapshot ID (e.g. a 64-bit unsigned value at loop entry). Used to soundly prove
 * shift-and-add / magic-multiplier division by 10 (`val <= floor(base / 10)`).
 */
export type RatioBound = {
  baseId: number;
  /** Exact rational upper bound `num / den` (kept reduced / bounded). */
  num: number;
  den: number;
};

const MAX_RATIO_INT = 67108864; // 2^26, keeps products < 2^52

function gcd(a: number, b: number): number {
  let x = Math.abs(a);
  let y = Math.abs(b);
  while (y !== 0) {
    const t = x % y;
    x = y;
    y = t;
  }
  return x === 0 ? 1 : x;
}

/**
 * Normalizes a rational upper bound `num / den`. If `den` grows too large, rounds UP
 * conservatively to a smaller denominator so `num / den` remains a sound upper bound.
 */
export function makeRatio(baseId: number, num: number, den: number): RatioBound | null {
  if (num < 0 || den <= 0 || !Number.isFinite(num) || !Number.isFinite(den)) return null;
  if (num === 0) return { baseId, num: 0, den: 1 };
  const g = gcd(num, den);
  let rn = Math.round(num / g);
  let rd = Math.round(den / g);
  if (rn <= MAX_RATIO_INT && rd <= MAX_RATIO_INT) {
    return { baseId, num: rn, den: rd };
  }
  // Conservative upward rounding with denominator 1000000 (keeps exactness for 4/5 and 1/10!)
  const targetDen = 1000000;
  const targetNum = Math.ceil((num / den) * targetDen);
  if (targetNum > MAX_RATIO_INT) return null;
  const g2 = gcd(targetNum, targetDen);
  return { baseId, num: targetNum / g2, den: targetDen / g2 };
}

export function ratioAdd(a: RatioBound, b: RatioBound): RatioBound | null {
  if (a.baseId !== b.baseId) return null;
  // Use floating-point safe cross multiplication when small, else round up to denominator 1000000.
  const g = gcd(a.den, b.den);
  const da = a.den / g;
  const db = b.den / g;
  const num = a.num * db + b.num * da;
  const den = da * b.den;
  if (Number.isSafeInteger(num) && Number.isSafeInteger(den) && num <= MAX_RATIO_INT && den <= MAX_RATIO_INT) {
    return makeRatio(a.baseId, num, den);
  }
  const targetDen = 1000000;
  const sumNum = Math.ceil(((a.num / a.den) + (b.num / b.den)) * targetDen);
  if (sumNum > MAX_RATIO_INT) return null;
  return makeRatio(a.baseId, sumNum, targetDen);
}

export function ratioShr(a: RatioBound, shift: number): RatioBound | null {
  if (shift < 0 || shift > 63) return null;
  if (shift === 0) return a;
  if (shift <= 20) {
    const f = Math.pow(2, shift);
    if (a.den * f <= MAX_RATIO_INT) {
      return makeRatio(a.baseId, a.num, a.den * f);
    }
  }
  // Conservative upward bound
  const val = (a.num / a.den) / Math.pow(2, shift);
  const targetDen = 1000000;
  const targetNum = Math.ceil(val * targetDen);
  if (targetNum > MAX_RATIO_INT) return null;
  return makeRatio(a.baseId, targetNum, targetDen);
}
