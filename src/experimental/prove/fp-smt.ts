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
 * Standard SMT-LIB2 FloatingPoint -> BitVec witness constraint (`(= ((_ to_fp eb sb) w) fpTerm)`).
 *
 * Precedent: Brain, Tinelli, Rümmer, Wahl (IEEE ARITH 2015, "An Automatable Formal Semantics for
 * IEEE-754 Floating-Point Arithmetic") and the official SMT-LIB2 FloatingPoint theory (`QF_BVFP`,
 * `QF_ABVFP`, `QF_AUFBVFP`), also used by SymFPU / Bitwuzla / cvc5 (Brain et al., CAV 2019).
 *
 * Soundness properties:
 * - `((_ to_fp eb sb) ·)` is total and surjective onto `(_ FloatingPoint eb sb)`, so asserting
 *   `(= ((_ to_fp eb sb) w) fpTerm)` for a fresh bit-vector witness `w` is a conservative extension
 *   that cannot introduce spurious vacuity or unsoundly discharge a false VC.
 * - On every non-NaN value (normal, subnormal, `+0.0`, `-0.0`, `+oo`, `-oo`), `to_fp` is a bijection
 *   under SMT-LIB2 structural equality `=`, fixing `w` to the exact IEEE-754 bit pattern and
 *   strictly distinguishing `-0.0` from `+0.0`.
 * - On `NaN`, every valid IEEE-754 NaN bit pattern maps to the single abstract `NaN` value, so `w`
 *   ranges freely over all NaN encodings (conservative NaN payload semantics per ISA §4.3).
 */
export function fpToBvWitnessConstraint(sort: FpSort, witnessSym: string, fpTerm: string): string {
  return `(= ${fpFromBvSmt(sort, witnessSym)} ${fpTerm})`;
}

/**
 * 2-copy relational constraint for shared FP-to-BV witnesses in Relaxed SIMD divergence checks:
 * ties arbitrary NaN payload bits together when BOTH copies produce NaN (preventing spurious
 * payload-only divergence), while leaving non-NaN outcomes and NaN-vs-non-NaN outcomes completely
 * unconstrained so any semantic divergence is detected.
 */
export function fpSharedNanWitnessConstraint(sort: FpSort, symA: string, symB: string): string {
  return `(=> (and (fp.isNaN ${fpFromBvSmt(sort, symA)}) (fp.isNaN ${fpFromBvSmt(sort, symB)})) (= ${symA} ${symB}))`;
}

export type FpWitnessBoundVar = {
  readonly smtVar: string;
  readonly smtSort: string;
  /** Optional domain guard (e.g. `(bvult fn_0 cnt)` for a fold step) restricting the Skolem forall. */
  readonly guard?: string;
};

export type EmittedFpBvWitness = {
  readonly decl: string;
  readonly constraint: string;
  readonly term: string;
};

function termReferencesIdent(term: string, ident: string): boolean {
  let pos = 0;
  while ((pos = term.indexOf(ident, pos)) >= 0) {
    const before = pos > 0 ? term.charCodeAt(pos - 1) : 0x20;
    const afterPos = pos + ident.length;
    const after = afterPos < term.length ? term.charCodeAt(afterPos) : 0x20;
    const beforeOk = before === 0x20 || before === 0x09 || before === 0x0a || before === 0x0d || before === 0x28;
    const afterOk = after === 0x20 || after === 0x09 || after === 0x0a || after === 0x0d || after === 0x29;
    if (beforeOk && afterOk) return true;
    pos = afterPos;
  }
  return false;
}

/**
 * Builds the standard SMT-LIB2 declaration, witness constraint, and bit-vector term for converting
 * `fpTerm : (_ FloatingPoint eb sb)` into `(_ BitVec 32|64)` without Z3's `fp.to_ieee_bv` extension.
 *
 * Outside quantifiers (or when `fpTerm` references no enclosing bound variable), emits a quantifier-free
 * `(declare-const w (_ BitVec 32|64))` + `(= ((_ to_fp eb sb) w) fpTerm)` suitable for Bitwuzla, cvc5,
 * and Z3. Inside quantifiers where `fpTerm` depends on bound variable(s), Skolemizes to a total witness
 * function `(declare-fun w (Sorts...) (_ BitVec 32|64))` + `(forall (...) (= ((_ to_fp eb sb) (w ...)) fpTerm))`,
 * which remains a conservative extension by surjectivity of `to_fp` and valid standard SMT-LIB2.
 */
export function buildFpToBvWitness(
  sort: FpSort,
  sym: string,
  fpTerm: string,
  boundVars: readonly FpWitnessBoundVar[] = [],
): EmittedFpBvWitness {
  const bvSort = sort === "f32" ? "(_ BitVec 32)" : "(_ BitVec 64)";
  const included: boolean[] = [];
  for (let i = 0; i < boundVars.length; i++) {
    const bv = boundVars[i] as FpWitnessBoundVar;
    included.push(termReferencesIdent(fpTerm, bv.smtVar));
  }
  // Transitive closure over guard dependencies: if an included inner quantifier's guard
  // references an outer bound variable not directly named in `fpTerm`, include that outer
  // variable too so no guard ever emits an unbound symbol.
  let changed = true;
  while (changed) {
    changed = false;
    for (let i = 0; i < boundVars.length; i++) {
      if (!included[i]) continue;
      const g = (boundVars[i] as FpWitnessBoundVar).guard;
      if (g === undefined || g.length === 0 || g === "true") continue;
      for (let j = 0; j < boundVars.length; j++) {
        if (included[j]) continue;
        const other = boundVars[j] as FpWitnessBoundVar;
        if (termReferencesIdent(g, other.smtVar)) {
          included[j] = true;
          changed = true;
        }
      }
    }
  }
  const used: FpWitnessBoundVar[] = [];
  for (let i = 0; i < boundVars.length; i++) {
    if (included[i]) {
      used.push(boundVars[i] as FpWitnessBoundVar);
    }
  }
  if (used.length === 0) {
    return {
      decl: `(declare-const ${sym} ${bvSort})`,
      constraint: fpToBvWitnessConstraint(sort, sym, fpTerm),
      term: sym,
    };
  }
  const argSorts: string[] = [];
  const argNames: string[] = [];
  const binders: string[] = [];
  const guards: string[] = [];
  for (let i = 0; i < used.length; i++) {
    const bv = used[i] as FpWitnessBoundVar;
    argSorts.push(bv.smtSort);
    argNames.push(bv.smtVar);
    binders.push(`(${bv.smtVar} ${bv.smtSort})`);
    if (bv.guard !== undefined && bv.guard.length > 0 && bv.guard !== "true") {
      guards.push(bv.guard);
    }
  }
  const app = `(${sym} ${argNames.join(" ")})`;
  const body = fpToBvWitnessConstraint(sort, app, fpTerm);
  const guardedBody =
    guards.length === 0
      ? body
      : guards.length === 1
        ? `(=> ${guards[0] as string} ${body})`
        : `(=> (and ${guards.join(" ")}) ${body})`;
  return {
    decl: `(declare-fun ${sym} (${argSorts.join(" ")}) ${bvSort})`,
    constraint: `(forall (${binders.join(" ")}) ${guardedBody})`,
    term: app,
  };
}

const INTERNAL_FP_WITNESS_RE = /^(?:[A-Za-z0-9_]+_)?(?:fp|fpbv|spec_fpbv)_[0-9]+(?:__a|__b)?$/;
const WITNESS_DECL_RE = /^\(declare-const ([A-Za-z0-9_]+) \(_ BitVec (32|64)\)\)$/;
const WITNESS_DEF_RE = /^\(assert \(= \(\(_ to_fp (?:8 24|11 53)\) ([A-Za-z0-9_]+)\) (.+)\)\)$/;
const WITNESS_NAN_TIE_RE =
  /^\(assert \(=> \(and \(fp\.isNaN \(\(_ to_fp (?:8 24|11 53)\) ([A-Za-z0-9_]+)\)\) \(fp\.isNaN \(\(_ to_fp (?:8 24|11 53)\) ([A-Za-z0-9_]+)\)\)\) \(= ([A-Za-z0-9_]+) ([A-Za-z0-9_]+)\)\)\)$/;

function collectLineIdents(line: string, out: Set<string>): void {
  let i = 0;
  const n = line.length;
  while (i < n) {
    const c = line.charCodeAt(i);
    const isStart =
      (c >= 65 && c <= 90) ||
      (c >= 97 && c <= 122) ||
      c === 95;
    if (!isStart) {
      i += 1;
      continue;
    }
    const start = i;
    i += 1;
    while (i < n) {
      const k = line.charCodeAt(i);
      if (
        (k >= 65 && k <= 90) ||
        (k >= 97 && k <= 122) ||
        (k >= 48 && k <= 57) ||
        k === 95
      ) {
        i += 1;
      } else {
        break;
      }
    }
    out.add(line.slice(start, i));
  }
}

/**
 * Sound fixed-point cone-of-influence pruning of dead internal FP-to-BV witness variables.
 *
 * Precedent: KLEE independent constraint slicing (Cadar et al., OSDI 2008) and cone-of-influence
 * reduction (Clarke, Grumberg, Peled, *Model Checking*).
 *
 * Soundness: for every internal witness `w` whose sole constraint is `(= ((_ to_fp eb sb) w) rhs)`
 * (acyclic, `w` not in `rhs`) and optionally one 2-copy NaN-payload tie
 * `(=> (and (fp.isNaN (to_fp wA)) (fp.isNaN (to_fp wB))) (= wA wB))`, surjectivity of `to_fp`
 * guarantees `exists w. (= (to_fp w) rhs)` is a tautology (and for a dead pair `(wA, wB)`, choosing
 * identical canonical NaNs when both are NaN satisfies the tie). Thus omitting dead internal
 * witnesses is strictly equisatisfiable (preserving both `sat` and `unsat` identically) while
 * avoiding bit-blasting dead SIMD lanes.
 */
export function pruneDeadFpWitnesses(
  lines: readonly string[],
  pinnedLines: readonly string[] = [],
): string[] {
  const declIdx = new Map<string, number>();
  const defIdx = new Map<string, number>();
  const defCount = new Map<string, number>();
  const cyclic = new Set<string>();
  const tieLines = new Map<number, { a: string; b: string }>();
  const symToTieLines = new Map<string, number[]>();

  for (let i = 0; i < lines.length; i++) {
    const line = (lines[i] as string).trim();
    let m = WITNESS_DECL_RE.exec(line);
    if (m !== null) {
      const sym = m[1] as string;
      if (INTERNAL_FP_WITNESS_RE.test(sym) && !declIdx.has(sym)) {
        declIdx.set(sym, i);
      }
      continue;
    }
    m = WITNESS_DEF_RE.exec(line);
    if (m !== null) {
      const sym = m[1] as string;
      const rhs = m[2] as string;
      if (INTERNAL_FP_WITNESS_RE.test(sym)) {
        defCount.set(sym, (defCount.get(sym) ?? 0) + 1);
        defIdx.set(sym, i);
        if (termReferencesIdent(rhs, sym)) {
          cyclic.add(sym);
        }
      }
      continue;
    }
    m = WITNESS_NAN_TIE_RE.exec(line);
    if (m !== null && m[1] === m[3] && m[2] === m[4]) {
      const a = m[1] as string;
      const b = m[2] as string;
      tieLines.set(i, { a, b });
      let listA = symToTieLines.get(a);
      if (listA === undefined) {
        listA = [];
        symToTieLines.set(a, listA);
      }
      listA.push(i);
      let listB = symToTieLines.get(b);
      if (listB === undefined) {
        listB = [];
        symToTieLines.set(b, listB);
      }
      listB.push(i);
    }
  }

  const candidates = new Set<string>();
  for (const sym of declIdx.keys()) {
    if (defCount.get(sym) === 1 && defIdx.has(sym) && !cyclic.has(sym)) {
      candidates.add(sym);
    }
  }
  if (candidates.size === 0) return lines.slice();

  const pinnedIdents = new Set<string>();
  for (let i = 0; i < pinnedLines.length; i++) {
    collectLineIdents(pinnedLines[i] as string, pinnedIdents);
  }
  for (const sym of pinnedIdents) {
    candidates.delete(sym);
  }
  if (candidates.size === 0) return lines.slice();

  const lineIdents: Set<string>[] = [];
  for (let i = 0; i < lines.length; i++) {
    const s = new Set<string>();
    collectLineIdents(lines[i] as string, s);
    lineIdents.push(s);
  }

  const dropped = new Set<number>();
  let changed = true;
  while (changed && candidates.size > 0) {
    changed = false;
    const extUse = new Set<string>();
    for (let i = 0; i < lines.length; i++) {
      if (dropped.has(i)) continue;
      if (tieLines.has(i)) continue;
      const idents = lineIdents[i] as Set<string>;
      for (const id of idents) {
        if (!candidates.has(id)) continue;
        if (declIdx.get(id) === i || defIdx.get(id) === i) continue;
        extUse.add(id);
      }
    }

    const toDrop: string[] = [];
    for (const sym of candidates) {
      if (extUse.has(sym)) continue;
      const ties = symToTieLines.get(sym);
      let okToDrop = true;
      if (ties !== undefined) {
        for (let k = 0; k < ties.length; k++) {
          const ti = ties[k] as number;
          if (dropped.has(ti)) continue;
          const pair = tieLines.get(ti) as { a: string; b: string };
          const partner = pair.a === sym ? pair.b : pair.a;
          if (!candidates.has(partner) || extUse.has(partner)) {
            okToDrop = false;
            break;
          }
        }
      }
      if (okToDrop) toDrop.push(sym);
    }

    for (let k = 0; k < toDrop.length; k++) {
      const sym = toDrop[k] as string;
      candidates.delete(sym);
      const di = declIdx.get(sym);
      const fi = defIdx.get(sym);
      if (di !== undefined) dropped.add(di);
      if (fi !== undefined) dropped.add(fi);
      const ties = symToTieLines.get(sym);
      if (ties !== undefined) {
        for (let j = 0; j < ties.length; j++) {
          dropped.add(ties[j] as number);
        }
      }
      changed = true;
    }
  }

  if (dropped.size === 0) return lines.slice();
  const out: string[] = [];
  for (let i = 0; i < lines.length; i++) {
    if (!dropped.has(i)) out.push(lines[i] as string);
  }
  return out;
}

/**
 * Lowers an IEEE-754 binary FP operation to SMT-LIB2 `QF_BVFP`.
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
    smt2.indexOf("QF_BVFP") >= 0 ||
    smt2.indexOf("QF_ABVFP") >= 0 ||
    smt2.indexOf("QF_AUFBVFP") >= 0
  );
}

/** Selects the narrowest standard SMT-LIB2 logic covering FP + BV (+ Arrays / UFs / quantifiers). */
export function selectFpSmtLogic(smt2: string): "QF_BVFP" | "QF_ABVFP" | "QF_AUFBVFP" | "ALL" {
  if (smt2.indexOf("(forall ") >= 0 || smt2.indexOf("(exists ") >= 0) {
    return "ALL";
  }
  const hasArray = smt2.indexOf("(Array ") >= 0 || smt2.indexOf("(select ") >= 0 || smt2.indexOf("(store ") >= 0;
  const hasUf = smt2.indexOf("(declare-fun ") >= 0;
  if (hasArray && hasUf) return "QF_AUFBVFP";
  if (hasArray) return "QF_ABVFP";
  return "QF_BVFP";
}

/**
 * Upgrades an SMT-LIB2 script's `(set-logic ...)` declaration to the narrowest standard FP-capable
 * logic (`QF_BVFP`, `QF_ABVFP`, `QF_AUFBVFP`, or `ALL`) whenever the script references IEEE-754
 * floating-point theory symbols. Also normalizes Z3's non-standard `QF_FPBV` alias to the standard
 * SMT-LIB2 logic accepted by Z3, Bitwuzla, and cvc5. Non-FP scripts are returned unchanged.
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
    existing === "QF_BVFP" ||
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
 * Uses `freshFpToBvWitness(sort, fpTerm)` to emit standard SMT-LIB2 `(= ((_ to_fp eb sb) w) fpTerm)`
 * bit-vector witnesses (no Z3-only `fp.to_ieee_bv`), preserving exact non-NaN bit encodings and
 * conservative NaN payload semantics per ISA §4.3.
 */
export function lowerFpSpecExprToSmt(
  expr: SpecExpr,
  lowerChild: (child: SpecExpr) => string | null,
  freshFpToBvWitness: (sort: FpSort, fpTerm: string) => string | null,
): string | null {
  switch (expr.op) {
    case "fp_bin": {
      const aBv = lowerChild(expr.a);
      const bBv = lowerChild(expr.b);
      if (aBv === null || bBv === null) return null;
      const aFp = fpFromBvSmt(expr.sort, aBv);
      const bFp = fpFromBvSmt(expr.sort, bBv);
      const resFp = fpBinOpToSmt(expr.fpOp, aFp, bFp, expr.rm);
      return freshFpToBvWitness(expr.sort, resFp);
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
      return freshFpToBvWitness(expr.sort, resFp);
    }
    case "fp_un": {
      const xBv = lowerChild(expr.x);
      if (xBv === null) return null;
      if (expr.fpOp === "fp_abs") return fpBitwiseAbsSmt(expr.sort, xBv);
      if (expr.fpOp === "fp_neg") return fpBitwiseNegSmt(expr.sort, xBv);
      const resFp = fpUnOpToSmt(expr.fpOp, fpFromBvSmt(expr.sort, xBv), expr.rm);
      return freshFpToBvWitness(expr.sort, resFp);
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
        return freshFpToBvWitness(expr.toSort, resFp);
      }
      return null;
    }
    default:
      return null;
  }
}
