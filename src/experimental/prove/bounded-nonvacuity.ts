/**
 * Concrete bounded-parameter non-vacuity (`SAT`) witness checker (`FB2-13`).
 *
 * For ground witness predicates and universally quantified preconditions of the bounded form
 * `forall j in [start, end): P(j, scalars, arrays)` (including relational array preconditions
 * such as `a[j] < a[j + 1]` and witnesses with length > 4096), verifies concrete satisfiability
 * by total, fail-closed concrete evaluation over the supplied witness scalars and arrays up to
 * `maxBoundCap`, eliminating vacuous specs without trusting an unchecked solver `SAT` claim.
 *
 * Precedent: concrete model checking / witness replay in SMT and software verification
 * (Z3 concrete model evaluation, CBMC concrete witness verification, Boogie/Dafny concrete
 * witness checking) evaluates arbitrary ground/bounded quantifier-free predicates directly
 * against concrete witness values in linear `O(N)` time with zero solver trust.
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import { createHash } from "node:crypto";

export const DEFAULT_NONVACUITY_BOUND_CAP = 1_048_576;
const MAX_EXPR_DEPTH = 64;
const MAX_SHIFT_BITS = 256n;

export type WitnessIntBinOp =
  | "add"
  | "sub"
  | "mul"
  | "div"
  | "mod"
  | "bitand"
  | "bitor"
  | "bitxor"
  | "shl"
  | "shr";

export type WitnessCmpOp = "eq" | "ne" | "lt" | "le" | "gt" | "ge";

export type WitnessIntExpr =
  | { readonly kind: "const"; readonly value: bigint }
  | { readonly kind: "scalar"; readonly name: string }
  | { readonly kind: "index"; readonly name: string }
  | { readonly kind: "array_len"; readonly arrayName: string }
  | { readonly kind: "array_at"; readonly arrayName: string; readonly index: WitnessIntExpr }
  | { readonly kind: "neg"; readonly arg: WitnessIntExpr }
  | { readonly kind: "bin"; readonly op: WitnessIntBinOp; readonly lhs: WitnessIntExpr; readonly rhs: WitnessIntExpr }
  | { readonly kind: "ite"; readonly cond: WitnessBoolExpr; readonly thenExpr: WitnessIntExpr; readonly elseExpr: WitnessIntExpr };

export type WitnessBoolExpr =
  | { readonly kind: "bool_const"; readonly value: boolean }
  | { readonly kind: "cmp"; readonly op: WitnessCmpOp; readonly lhs: WitnessIntExpr; readonly rhs: WitnessIntExpr }
  | { readonly kind: "and"; readonly args: readonly WitnessBoolExpr[] }
  | { readonly kind: "or"; readonly args: readonly WitnessBoolExpr[] }
  | { readonly kind: "not"; readonly arg: WitnessBoolExpr }
  | { readonly kind: "implies"; readonly antecedent: WitnessBoolExpr; readonly consequent: WitnessBoolExpr };

export type GroundPredicateSpec = {
  readonly id: string;
  readonly expr: WitnessBoolExpr;
};

export type ScalarConstraint =
  | { readonly kind: "range"; readonly varName: string; readonly min: bigint; readonly max: bigint }
  | { readonly kind: "eq"; readonly varName: string; readonly value: bigint }
  | { readonly kind: "lt_var"; readonly lhs: string; readonly rhs: string }
  | { readonly kind: "le_var"; readonly lhs: string; readonly rhs: string }
  | { readonly kind: "ne_zero"; readonly varName: string };

export type BoundedForallSpec = {
  readonly id: string;
  readonly boundVar?: string;
  readonly arrayName?: string;
  readonly elemMin?: bigint;
  readonly elemMax?: bigint;
  readonly elemNotEqual?: bigint;
  readonly requireNonEmpty?: boolean;
  readonly indexVar?: string;
  readonly startExpr?: WitnessIntExpr;
  readonly endExpr?: WitnessIntExpr;
  readonly predicate?: WitnessBoolExpr;
};

export type BoundedNonVacuityProblem = {
  readonly scalarConstraints: readonly ScalarConstraint[];
  readonly boundedForalls: readonly BoundedForallSpec[];
  readonly groundPredicates?: readonly GroundPredicateSpec[];
};

export type BoundedNonVacuityWitness = {
  readonly scalars: Readonly<Record<string, bigint>>;
  readonly arrays: Readonly<Record<string, readonly bigint[]>>;
};

export type NonVacuityFailureCode =
  | "nonvacuity-missing-var"
  | "nonvacuity-scalar-unsat"
  | "nonvacuity-bound-invalid"
  | "nonvacuity-bound-exceeds-cap"
  | "nonvacuity-empty-domain"
  | "nonvacuity-missing-array"
  | "nonvacuity-array-short"
  | "nonvacuity-forall-unsat"
  | "nonvacuity-predicate-unsat"
  | "nonvacuity-eval-error";

export type BoundedNonVacuityResult =
  | {
      readonly ok: true;
      readonly checkedScalars: number;
      readonly checkedPredicates: number;
      readonly checkedIterations: number;
      readonly witnessSha256: string;
    }
  | {
      readonly ok: false;
      readonly code: NonVacuityFailureCode;
      readonly detail: string;
    };

export type WitnessIntEvalResult =
  | { readonly ok: true; readonly value: bigint }
  | { readonly ok: false; readonly code: NonVacuityFailureCode; readonly detail: string };

export type WitnessBoolEvalResult =
  | { readonly ok: true; readonly value: boolean }
  | { readonly ok: false; readonly code: NonVacuityFailureCode; readonly detail: string };

function readScalar(scalars: Readonly<Record<string, bigint>>, name: string): bigint | undefined {
  if (!Object.prototype.hasOwnProperty.call(scalars, name)) return undefined;
  const v = scalars[name];
  return typeof v === "bigint" ? v : undefined;
}

function readArray(
  arrays: Readonly<Record<string, readonly bigint[]>>,
  name: string,
  cache?: Map<string, readonly bigint[] | null>,
): readonly bigint[] | undefined {
  if (cache !== undefined && cache.has(name)) {
    const cached = cache.get(name);
    return cached === null ? undefined : cached;
  }
  if (!Object.prototype.hasOwnProperty.call(arrays, name)) {
    if (cache !== undefined) cache.set(name, null);
    return undefined;
  }
  const a = arrays[name];
  if (!Array.isArray(a)) {
    if (cache !== undefined) cache.set(name, null);
    return undefined;
  }
  for (let i = 0; i < a.length; i++) {
    if (typeof a[i] !== "bigint") {
      if (cache !== undefined) cache.set(name, null);
      return undefined;
    }
  }
  if (cache !== undefined) cache.set(name, a);
  return a;
}

function computeWitnessDigest(witness: BoundedNonVacuityWitness): string {
  const scalarKeys = Object.keys(witness.scalars).sort();
  const arrayKeys = Object.keys(witness.arrays).sort();
  const h = createHash("sha256");
  h.update("zerolang-nonvacuity-witness-v1\n", "utf8");
  for (let i = 0; i < scalarKeys.length; i++) {
    const k = scalarKeys[i]!;
    h.update(`s:${JSON.stringify([k, String(witness.scalars[k])])}\n`, "utf8");
  }
  for (let i = 0; i < arrayKeys.length; i++) {
    const k = arrayKeys[i]!;
    const arr = witness.arrays[k]!;
    h.update(`a:${JSON.stringify([k, arr.map((x) => String(x))])}\n`, "utf8");
  }
  return "sha256:" + h.digest("hex");
}

function evalIntExpr(
  expr: WitnessIntExpr,
  witness: BoundedNonVacuityWitness,
  indexEnv: ReadonlyMap<string, bigint>,
  depth: number,
  validatedArrays: Map<string, readonly bigint[] | null>,
): WitnessIntEvalResult {
  if (depth > MAX_EXPR_DEPTH) {
    return { ok: false, code: "nonvacuity-eval-error", detail: "witness expression nesting exceeds depth limit" };
  }
  switch (expr.kind) {
    case "const":
      if (typeof expr.value !== "bigint") {
        return { ok: false, code: "nonvacuity-eval-error", detail: "non-bigint constant in witness expression" };
      }
      return { ok: true, value: expr.value };
    case "scalar": {
      const v = readScalar(witness.scalars, expr.name);
      if (v === undefined) {
        return { ok: false, code: "nonvacuity-missing-var", detail: `missing witness scalar '${expr.name}'` };
      }
      return { ok: true, value: v };
    }
    case "index": {
      const v = indexEnv.get(expr.name);
      if (v === undefined) {
        return { ok: false, code: "nonvacuity-missing-var", detail: `unbound quantifier index '${expr.name}'` };
      }
      return { ok: true, value: v };
    }
    case "array_len": {
      const arr = readArray(witness.arrays, expr.arrayName, validatedArrays);
      if (arr === undefined) {
        return { ok: false, code: "nonvacuity-missing-array", detail: `missing witness array '${expr.arrayName}'` };
      }
      return { ok: true, value: BigInt(arr.length) };
    }
    case "array_at": {
      const arr = readArray(witness.arrays, expr.arrayName, validatedArrays);
      if (arr === undefined) {
        return { ok: false, code: "nonvacuity-missing-array", detail: `missing witness array '${expr.arrayName}'` };
      }
      const idxRes = evalIntExpr(expr.index, witness, indexEnv, depth + 1, validatedArrays);
      if (!idxRes.ok) return idxRes;
      if (idxRes.value < 0n) {
        return {
          ok: false,
          code: "nonvacuity-bound-invalid",
          detail: `negative index ${String(idxRes.value)} into witness array '${expr.arrayName}'`,
        };
      }
      if (idxRes.value >= BigInt(arr.length)) {
        return {
          ok: false,
          code: "nonvacuity-array-short",
          detail: `index ${String(idxRes.value)} out of bounds for witness array '${expr.arrayName}' (length ${String(arr.length)})`,
        };
      }
      return { ok: true, value: arr[Number(idxRes.value)]! };
    }
    case "neg": {
      const a = evalIntExpr(expr.arg, witness, indexEnv, depth + 1, validatedArrays);
      if (!a.ok) return a;
      return { ok: true, value: -a.value };
    }
    case "ite": {
      const c = evalBoolExpr(expr.cond, witness, indexEnv, depth + 1, validatedArrays);
      if (!c.ok) return c;
      return c.value
        ? evalIntExpr(expr.thenExpr, witness, indexEnv, depth + 1, validatedArrays)
        : evalIntExpr(expr.elseExpr, witness, indexEnv, depth + 1, validatedArrays);
    }
    case "bin": {
      const l = evalIntExpr(expr.lhs, witness, indexEnv, depth + 1, validatedArrays);
      if (!l.ok) return l;
      const r = evalIntExpr(expr.rhs, witness, indexEnv, depth + 1, validatedArrays);
      if (!r.ok) return r;
      switch (expr.op) {
        case "add":
          return { ok: true, value: l.value + r.value };
        case "sub":
          return { ok: true, value: l.value - r.value };
        case "mul":
          return { ok: true, value: l.value * r.value };
        case "div":
          if (r.value === 0n) {
            return { ok: false, code: "nonvacuity-eval-error", detail: "division by zero in witness expression" };
          }
          return { ok: true, value: l.value / r.value };
        case "mod":
          if (r.value === 0n) {
            return { ok: false, code: "nonvacuity-eval-error", detail: "modulo by zero in witness expression" };
          }
          return { ok: true, value: l.value % r.value };
        case "bitand":
          return { ok: true, value: l.value & r.value };
        case "bitor":
          return { ok: true, value: l.value | r.value };
        case "bitxor":
          return { ok: true, value: l.value ^ r.value };
        case "shl":
          if (r.value < 0n || r.value > MAX_SHIFT_BITS) {
            return { ok: false, code: "nonvacuity-eval-error", detail: `invalid shift amount ${String(r.value)}` };
          }
          return { ok: true, value: l.value << r.value };
        case "shr":
          if (r.value < 0n || r.value > MAX_SHIFT_BITS) {
            return { ok: false, code: "nonvacuity-eval-error", detail: `invalid shift amount ${String(r.value)}` };
          }
          return { ok: true, value: l.value >> r.value };
      }
    }
  }
}

function evalBoolExpr(
  expr: WitnessBoolExpr,
  witness: BoundedNonVacuityWitness,
  indexEnv: ReadonlyMap<string, bigint>,
  depth: number,
  validatedArrays: Map<string, readonly bigint[] | null>,
): WitnessBoolEvalResult {
  if (depth > MAX_EXPR_DEPTH) {
    return { ok: false, code: "nonvacuity-eval-error", detail: "witness expression nesting exceeds depth limit" };
  }
  switch (expr.kind) {
    case "bool_const":
      return { ok: true, value: expr.value };
    case "cmp": {
      const l = evalIntExpr(expr.lhs, witness, indexEnv, depth + 1, validatedArrays);
      if (!l.ok) return l;
      const r = evalIntExpr(expr.rhs, witness, indexEnv, depth + 1, validatedArrays);
      if (!r.ok) return r;
      switch (expr.op) {
        case "eq":
          return { ok: true, value: l.value === r.value };
        case "ne":
          return { ok: true, value: l.value !== r.value };
        case "lt":
          return { ok: true, value: l.value < r.value };
        case "le":
          return { ok: true, value: l.value <= r.value };
        case "gt":
          return { ok: true, value: l.value > r.value };
        case "ge":
          return { ok: true, value: l.value >= r.value };
      }
    }
    case "not": {
      const a = evalBoolExpr(expr.arg, witness, indexEnv, depth + 1, validatedArrays);
      if (!a.ok) return a;
      return { ok: true, value: !a.value };
    }
    case "and": {
      for (let i = 0; i < expr.args.length; i++) {
        const a = evalBoolExpr(expr.args[i]!, witness, indexEnv, depth + 1, validatedArrays);
        if (!a.ok) return a;
        if (!a.value) return { ok: true, value: false };
      }
      return { ok: true, value: true };
    }
    case "or": {
      for (let i = 0; i < expr.args.length; i++) {
        const a = evalBoolExpr(expr.args[i]!, witness, indexEnv, depth + 1, validatedArrays);
        if (!a.ok) return a;
        if (a.value) return { ok: true, value: true };
      }
      return { ok: true, value: false };
    }
    case "implies": {
      const ant = evalBoolExpr(expr.antecedent, witness, indexEnv, depth + 1, validatedArrays);
      if (!ant.ok) return ant;
      if (!ant.value) return { ok: true, value: true };
      return evalBoolExpr(expr.consequent, witness, indexEnv, depth + 1, validatedArrays);
    }
  }
}

/**
 * Concretely evaluates an arbitrary ground integer expression against a `BoundedNonVacuityWitness`.
 */
export function evaluateGroundWitnessInt(
  expr: WitnessIntExpr,
  witness: BoundedNonVacuityWitness,
  indexEnv: ReadonlyMap<string, bigint> = new Map<string, bigint>(),
): WitnessIntEvalResult {
  return evalIntExpr(expr, witness, indexEnv, 0, new Map<string, readonly bigint[] | null>());
}

/**
 * Concretely evaluates an arbitrary ground boolean predicate against a `BoundedNonVacuityWitness`.
 */
export function evaluateGroundWitnessBool(
  expr: WitnessBoolExpr,
  witness: BoundedNonVacuityWitness,
  indexEnv: ReadonlyMap<string, bigint> = new Map<string, bigint>(),
): WitnessBoolEvalResult {
  return evalBoolExpr(expr, witness, indexEnv, 0, new Map<string, readonly bigint[] | null>());
}

/**
 * Concretely verifies a `BoundedNonVacuityWitness` against every scalar constraint, every ground
 * witness predicate, and every bounded universal precondition `forall j in [start, end): P(j)`.
 * Fails closed on missing variables, contradictory/unsatisfied constraints, negative or
 * over-cap bounds, out-of-bounds array accesses, division by zero, or short arrays.
 */
export function verifyBoundedNonVacuity(
  problem: BoundedNonVacuityProblem,
  witness: BoundedNonVacuityWitness,
  maxBoundCap: number = DEFAULT_NONVACUITY_BOUND_CAP,
): BoundedNonVacuityResult {
  if (!Number.isSafeInteger(maxBoundCap) || maxBoundCap < 0) {
    return { ok: false, code: "nonvacuity-bound-invalid", detail: `invalid maxBoundCap ${String(maxBoundCap)}` };
  }

  for (let i = 0; i < problem.scalarConstraints.length; i++) {
    const c = problem.scalarConstraints[i]!;
    if (c.kind === "range") {
      const v = readScalar(witness.scalars, c.varName);
      if (v === undefined) {
        return { ok: false, code: "nonvacuity-missing-var", detail: `missing witness scalar '${c.varName}'` };
      }
      if (v < c.min || v > c.max) {
        return {
          ok: false,
          code: "nonvacuity-scalar-unsat",
          detail: `scalar '${c.varName}'=${String(v)} outside [${String(c.min)}, ${String(c.max)}]`,
        };
      }
    } else if (c.kind === "eq") {
      const v = readScalar(witness.scalars, c.varName);
      if (v === undefined) {
        return { ok: false, code: "nonvacuity-missing-var", detail: `missing witness scalar '${c.varName}'` };
      }
      if (v !== c.value) {
        return {
          ok: false,
          code: "nonvacuity-scalar-unsat",
          detail: `scalar '${c.varName}'=${String(v)} != ${String(c.value)}`,
        };
      }
    } else if (c.kind === "ne_zero") {
      const v = readScalar(witness.scalars, c.varName);
      if (v === undefined) {
        return { ok: false, code: "nonvacuity-missing-var", detail: `missing witness scalar '${c.varName}'` };
      }
      if (v === 0n) {
        return {
          ok: false,
          code: "nonvacuity-scalar-unsat",
          detail: `scalar '${c.varName}' must be non-zero`,
        };
      }
    } else {
      const lv = readScalar(witness.scalars, c.lhs);
      const rv = readScalar(witness.scalars, c.rhs);
      if (lv === undefined) {
        return { ok: false, code: "nonvacuity-missing-var", detail: `missing witness scalar '${c.lhs}'` };
      }
      if (rv === undefined) {
        return { ok: false, code: "nonvacuity-missing-var", detail: `missing witness scalar '${c.rhs}'` };
      }
      const holds = c.kind === "lt_var" ? lv < rv : lv <= rv;
      if (!holds) {
        return {
          ok: false,
          code: "nonvacuity-scalar-unsat",
          detail: `constraint '${c.lhs}' (${String(lv)}) ${c.kind} '${c.rhs}' (${String(rv)}) failed`,
        };
      }
    }
  }

  const emptyEnv = new Map<string, bigint>();
  const validatedArrays = new Map<string, readonly bigint[] | null>();
  const groundPreds = problem.groundPredicates ?? [];
  for (let i = 0; i < groundPreds.length; i++) {
    const gp = groundPreds[i]!;
    const res = evalBoolExpr(gp.expr, witness, emptyEnv, 0, validatedArrays);
    if (!res.ok) return res;
    if (!res.value) {
      return {
        ok: false,
        code: "nonvacuity-predicate-unsat",
        detail: `ground predicate '${gp.id}' evaluated to false on witness`,
      };
    }
  }

  let checkedIterations = 0;
  const maxCapBig = BigInt(maxBoundCap);
  for (let i = 0; i < problem.boundedForalls.length; i++) {
    const f = problem.boundedForalls[i]!;
    let startBig = 0n;
    if (f.startExpr !== undefined) {
      const sRes = evalIntExpr(f.startExpr, witness, emptyEnv, 0, validatedArrays);
      if (!sRes.ok) return sRes;
      startBig = sRes.value;
    }
    if (startBig < 0n) {
      return {
        ok: false,
        code: "nonvacuity-bound-invalid",
        detail: `negative start bound ${String(startBig)} for forall '${f.id}'`,
      };
    }
    let endBig: bigint;
    if (f.endExpr !== undefined) {
      const eRes = evalIntExpr(f.endExpr, witness, emptyEnv, 0, validatedArrays);
      if (!eRes.ok) return eRes;
      endBig = eRes.value;
    } else if (f.boundVar !== undefined) {
      const boundVal = readScalar(witness.scalars, f.boundVar);
      if (boundVal === undefined) {
        return {
          ok: false,
          code: "nonvacuity-missing-var",
          detail: `missing bound variable '${f.boundVar}' for forall '${f.id}'`,
        };
      }
      endBig = boundVal;
    } else {
      return {
        ok: false,
        code: "nonvacuity-bound-invalid",
        detail: `forall '${f.id}' requires either boundVar or endExpr`,
      };
    }
    if (endBig < 0n || endBig < startBig) {
      return {
        ok: false,
        code: "nonvacuity-bound-invalid",
        detail: `invalid range [${String(startBig)}, ${String(endBig)}) for forall '${f.id}'`,
      };
    }
    const spanBig = endBig - startBig;
    if (spanBig > maxCapBig) {
      return {
        ok: false,
        code: "nonvacuity-bound-exceeds-cap",
        detail: `bound span ${String(spanBig)} for forall '${f.id}' exceeds cap ${String(maxBoundCap)}`,
      };
    }
    if (f.requireNonEmpty === true && spanBig === 0n) {
      return {
        ok: false,
        code: "nonvacuity-empty-domain",
        detail: `forall '${f.id}' requires non-empty domain (span=0)`,
      };
    }

    const usesElemChecks =
      f.elemMin !== undefined || f.elemMax !== undefined || f.elemNotEqual !== undefined || f.predicate === undefined;
    let arr: readonly bigint[] | undefined = undefined;
    if (f.arrayName !== undefined) {
      arr = readArray(witness.arrays, f.arrayName, validatedArrays);
      if (arr === undefined) {
        return {
          ok: false,
          code: "nonvacuity-missing-array",
          detail: `missing witness array '${f.arrayName}' for forall '${f.id}'`,
        };
      }
      if (BigInt(arr.length) < endBig) {
        return {
          ok: false,
          code: "nonvacuity-array-short",
          detail: `witness array '${f.arrayName}' length ${String(arr.length)} < bound ${String(endBig)}`,
        };
      }
    } else if (usesElemChecks) {
      return {
        ok: false,
        code: "nonvacuity-missing-array",
        detail: `forall '${f.id}' requires arrayName for element checks`,
      };
    }

    const idxName = f.indexVar ?? "j";
    const loopEnv = new Map<string, bigint>();
    for (let jBig = startBig; jBig < endBig; jBig += 1n) {
      if (arr !== undefined) {
        const elem = arr[Number(jBig)]!;
        if (f.elemMin !== undefined && elem < f.elemMin) {
          return {
            ok: false,
            code: "nonvacuity-forall-unsat",
            detail: `forall '${f.id}' failed at j=${String(jBig)}: ${String(elem)} < ${String(f.elemMin)}`,
          };
        }
        if (f.elemMax !== undefined && elem > f.elemMax) {
          return {
            ok: false,
            code: "nonvacuity-forall-unsat",
            detail: `forall '${f.id}' failed at j=${String(jBig)}: ${String(elem)} > ${String(f.elemMax)}`,
          };
        }
        if (f.elemNotEqual !== undefined && elem === f.elemNotEqual) {
          return {
            ok: false,
            code: "nonvacuity-forall-unsat",
            detail: `forall '${f.id}' failed at j=${String(jBig)}: element equals forbidden ${String(f.elemNotEqual)}`,
          };
        }
      }
      if (f.predicate !== undefined) {
        loopEnv.set(idxName, jBig);
        const predRes = evalBoolExpr(f.predicate, witness, loopEnv, 0, validatedArrays);
        if (!predRes.ok) return predRes;
        if (!predRes.value) {
          return {
            ok: false,
            code: "nonvacuity-forall-unsat",
            detail: `forall '${f.id}' predicate failed at ${idxName}=${String(jBig)}`,
          };
        }
      }
      checkedIterations += 1;
    }
  }

  return {
    ok: true,
    checkedScalars: problem.scalarConstraints.length,
    checkedPredicates: groundPreds.length,
    checkedIterations,
    witnessSha256: computeWitnessDigest(witness),
  };
}
