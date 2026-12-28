/**
 * Concrete bounded-parameter non-vacuity (`SAT`) witness checker (`FB2-13`).
 *
 * For universally quantified preconditions of the bounded form `forall j in [0, len): P(j)`,
 * verifies concrete satisfiability by explicit bounded enumeration up to `maxBoundCap`,
 * eliminating vacuous specs without trusting an unchecked solver `SAT` claim.
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import { createHash } from "node:crypto";

export const DEFAULT_NONVACUITY_BOUND_CAP = 4096;

export type ScalarConstraint =
  | { readonly kind: "range"; readonly varName: string; readonly min: bigint; readonly max: bigint }
  | { readonly kind: "eq"; readonly varName: string; readonly value: bigint }
  | { readonly kind: "lt_var"; readonly lhs: string; readonly rhs: string }
  | { readonly kind: "le_var"; readonly lhs: string; readonly rhs: string }
  | { readonly kind: "ne_zero"; readonly varName: string };

export type BoundedForallSpec = {
  readonly id: string;
  readonly boundVar: string;
  readonly arrayName: string;
  readonly elemMin?: bigint;
  readonly elemMax?: bigint;
  readonly elemNotEqual?: bigint;
  readonly requireNonEmpty?: boolean;
};

export type BoundedNonVacuityProblem = {
  readonly scalarConstraints: readonly ScalarConstraint[];
  readonly boundedForalls: readonly BoundedForallSpec[];
};

export type BoundedNonVacuityWitness = {
  readonly scalars: Readonly<Record<string, bigint>>;
  readonly arrays: Readonly<Record<string, readonly bigint[]>>;
};

export type BoundedNonVacuityResult =
  | {
      readonly ok: true;
      readonly checkedScalars: number;
      readonly checkedIterations: number;
      readonly witnessSha256: string;
    }
  | {
      readonly ok: false;
      readonly code:
        | "nonvacuity-missing-var"
        | "nonvacuity-scalar-unsat"
        | "nonvacuity-bound-invalid"
        | "nonvacuity-bound-exceeds-cap"
        | "nonvacuity-empty-domain"
        | "nonvacuity-missing-array"
        | "nonvacuity-array-short"
        | "nonvacuity-forall-unsat";
      readonly detail: string;
    };

function readScalar(scalars: Readonly<Record<string, bigint>>, name: string): bigint | undefined {
  if (!Object.prototype.hasOwnProperty.call(scalars, name)) return undefined;
  const v = scalars[name];
  return typeof v === "bigint" ? v : undefined;
}

function readArray(
  arrays: Readonly<Record<string, readonly bigint[]>>,
  name: string,
): readonly bigint[] | undefined {
  if (!Object.prototype.hasOwnProperty.call(arrays, name)) return undefined;
  const a = arrays[name];
  if (!Array.isArray(a)) return undefined;
  for (let i = 0; i < a.length; i++) {
    if (typeof a[i] !== "bigint") return undefined;
  }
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

/**
 * Concretely verifies a `BoundedNonVacuityWitness` against every scalar constraint and
 * every bounded universal precondition `forall j in [0, bound): P(array[j])`.
 * Fails closed on missing variables, contradictory/unsatisfied constraints, negative or
 * over-cap bounds, or short arrays.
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

  let checkedIterations = 0;
  for (let i = 0; i < problem.boundedForalls.length; i++) {
    const f = problem.boundedForalls[i]!;
    const boundBig = readScalar(witness.scalars, f.boundVar);
    if (boundBig === undefined) {
      return {
        ok: false,
        code: "nonvacuity-missing-var",
        detail: `missing bound variable '${f.boundVar}' for forall '${f.id}'`,
      };
    }
    if (boundBig < 0n) {
      return {
        ok: false,
        code: "nonvacuity-bound-invalid",
        detail: `negative bound ${String(boundBig)} for forall '${f.id}'`,
      };
    }
    if (boundBig > BigInt(maxBoundCap)) {
      return {
        ok: false,
        code: "nonvacuity-bound-exceeds-cap",
        detail: `bound ${String(boundBig)} for forall '${f.id}' exceeds cap ${String(maxBoundCap)}`,
      };
    }
    const bound = Number(boundBig);
    if (f.requireNonEmpty === true && bound === 0) {
      return {
        ok: false,
        code: "nonvacuity-empty-domain",
        detail: `forall '${f.id}' requires non-empty domain (bound=0)`,
      };
    }
    const arr = readArray(witness.arrays, f.arrayName);
    if (arr === undefined) {
      return {
        ok: false,
        code: "nonvacuity-missing-array",
        detail: `missing witness array '${f.arrayName}' for forall '${f.id}'`,
      };
    }
    if (arr.length < bound) {
      return {
        ok: false,
        code: "nonvacuity-array-short",
        detail: `witness array '${f.arrayName}' length ${String(arr.length)} < bound ${String(bound)}`,
      };
    }
    for (let j = 0; j < bound; j++) {
      const elem = arr[j]!;
      if (f.elemMin !== undefined && elem < f.elemMin) {
        return {
          ok: false,
          code: "nonvacuity-forall-unsat",
          detail: `forall '${f.id}' failed at j=${String(j)}: ${String(elem)} < ${String(f.elemMin)}`,
        };
      }
      if (f.elemMax !== undefined && elem > f.elemMax) {
        return {
          ok: false,
          code: "nonvacuity-forall-unsat",
          detail: `forall '${f.id}' failed at j=${String(j)}: ${String(elem)} > ${String(f.elemMax)}`,
        };
      }
      if (f.elemNotEqual !== undefined && elem === f.elemNotEqual) {
        return {
          ok: false,
          code: "nonvacuity-forall-unsat",
          detail: `forall '${f.id}' failed at j=${String(j)}: element equals forbidden ${String(f.elemNotEqual)}`,
        };
      }
      checkedIterations += 1;
    }
  }

  return {
    ok: true,
    checkedScalars: problem.scalarConstraints.length,
    checkedIterations,
    witnessSha256: computeWitnessDigest(witness),
  };
}
