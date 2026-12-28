/**
 * Standalone, fail-closed array read-over-write (`select`/`store`) expansion and
 * Ackermannization certificate checker (`P1.1` / `A2-14`, `FB2-11`).
 *
 * Verifies every producer-supplied array elimination step against the McCarthy array axioms:
 * - `row_eq`: `(select (store A i v) j)` -> `v` with mandatory side-condition `(= i j)`.
 * - `row_neq`: `(select (store A i v) j)` -> `(select A j)` with mandatory side-condition `(not (= i j))`.
 * - `ackermann`: `(select A i)` -> fresh scalar `freshSymbol` (where `A` is a base array atom)
 *   with mandatory pairwise congruence axioms `(=> (= i_p i_q) (= sym_p sym_q))` for every pair
 *   of eliminated reads on the same base array `A`.
 *
 * Fails closed on any unsupported binder, malformed S-expression, mismatched rewrite result,
 * non-fresh Ackermann symbol, missing side-condition/congruence obligation, or residual
 * `select`/`store` in the reduced ground formula.
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import { createHash } from "node:crypto";

import { formatSExpr, parseStrictSExpr, type SExpr } from "./ground-instances.ts";

export type ArrayReductionStep =
  | { readonly kind: "row_eq"; readonly target: string; readonly result: string }
  | { readonly kind: "row_neq"; readonly target: string; readonly result: string }
  | {
      readonly kind: "ackermann";
      readonly baseArray: string;
      readonly index: string;
      readonly freshSymbol: string;
    };

export type ArrayReductionCertificate = {
  readonly originalSmt2: string;
  readonly steps: readonly ArrayReductionStep[];
  readonly reducedSmt2: string;
  readonly claimedObligations: readonly string[];
};

export type ArrayReductionCheckResult =
  | {
      readonly ok: true;
      readonly stepsVerified: number;
      readonly requiredObligations: readonly string[];
      readonly certificateSha256: string;
    }
  | {
      readonly ok: false;
      readonly code:
        | "array-parse-error"
        | "array-unsupported-binder"
        | "array-invalid-step"
        | "array-target-not-found"
        | "array-symbol-not-fresh"
        | "array-residual-op"
        | "array-reduced-mismatch"
        | "array-missing-obligation";
      readonly message: string;
    };

const FORBIDDEN_BINDERS: ReadonlySet<string> = new Set([
  "forall",
  "exists",
  "let",
  "match",
  "lambda",
]);

const SIMPLE_SYMBOL_RE = /^[A-Za-z~!@$%^&*_+=<>.?/-][A-Za-z0-9~!@$%^&*_+=<>.?/-]*$/;

function containsBinder(expr: SExpr): boolean {
  if (expr.kind === "atom") return false;
  if (expr.items.length > 0 && expr.items[0]!.kind === "atom" && FORBIDDEN_BINDERS.has(expr.items[0]!.value)) {
    return true;
  }
  for (let i = 0; i < expr.items.length; i++) {
    if (containsBinder(expr.items[i]!)) return true;
  }
  return false;
}

function collectAtoms(expr: SExpr, out: Set<string>): void {
  if (expr.kind === "atom") {
    out.add(expr.value);
    return;
  }
  for (let i = 0; i < expr.items.length; i++) {
    collectAtoms(expr.items[i]!, out);
  }
}

function containsArrayOp(expr: SExpr): boolean {
  if (expr.kind === "atom") {
    return expr.value === "select" || expr.value === "store";
  }
  for (let i = 0; i < expr.items.length; i++) {
    if (containsArrayOp(expr.items[i]!)) return true;
  }
  return false;
}

function exprEqual(a: SExpr, b: SExpr): boolean {
  if (a.kind !== b.kind) return false;
  if (a.kind === "atom" && b.kind === "atom") return a.value === b.value;
  if (a.kind === "list" && b.kind === "list") {
    if (a.items.length !== b.items.length) return false;
    for (let i = 0; i < a.items.length; i++) {
      if (!exprEqual(a.items[i]!, b.items[i]!)) return false;
    }
    return true;
  }
  return false;
}

function replaceExpr(
  root: SExpr,
  target: SExpr,
  replacement: SExpr,
): { readonly expr: SExpr; readonly replacedCount: number } {
  if (exprEqual(root, target)) {
    return { expr: replacement, replacedCount: 1 };
  }
  if (root.kind === "atom") {
    return { expr: root, replacedCount: 0 };
  }
  let total = 0;
  const items: SExpr[] = [];
  for (let i = 0; i < root.items.length; i++) {
    const r = replaceExpr(root.items[i]!, target, replacement);
    items.push(r.expr);
    total += r.replacedCount;
  }
  return { expr: { kind: "list", items }, replacedCount: total };
}

function parseSelectOfStore(
  expr: SExpr,
): { readonly arr: SExpr; readonly storeIdx: SExpr; readonly storeVal: SExpr; readonly readIdx: SExpr } | null {
  if (expr.kind !== "list" || expr.items.length !== 3) return null;
  const head = expr.items[0]!;
  if (head.kind !== "atom" || head.value !== "select") return null;
  const inner = expr.items[1]!;
  if (inner.kind !== "list" || inner.items.length !== 4) return null;
  const storeHead = inner.items[0]!;
  if (storeHead.kind !== "atom" || storeHead.value !== "store") return null;
  return {
    arr: inner.items[1]!,
    storeIdx: inner.items[2]!,
    storeVal: inner.items[3]!,
    readIdx: expr.items[2]!,
  };
}

function compareCodeUnits(a: string, b: string): number {
  return a < b ? -1 : a > b ? 1 : 0;
}

/**
 * Verifies a complete read-over-write + Ackermannization certificate end-to-end.
 */
export function verifyArrayReductionCertificate(
  cert: ArrayReductionCertificate,
): ArrayReductionCheckResult {
  const origAst = parseStrictSExpr(cert.originalSmt2);
  if (origAst === null) {
    return { ok: false, code: "array-parse-error", message: "failed to parse originalSmt2" };
  }
  const claimedReducedAst = parseStrictSExpr(cert.reducedSmt2);
  if (claimedReducedAst === null) {
    return { ok: false, code: "array-parse-error", message: "failed to parse reducedSmt2" };
  }
  if (containsBinder(origAst) || containsBinder(claimedReducedAst)) {
    return {
      ok: false,
      code: "array-unsupported-binder",
      message: "array reduction checker accepts ground quantifier/binder-free formulas only",
    };
  }

  const usedAtoms = new Set<string>();
  collectAtoms(origAst, usedAtoms);

  let current: SExpr = origAst;
  const requiredObligationSet = new Set<string>();
  const ackByArray = new Map<string, Array<{ readonly index: SExpr; readonly symbol: string }>>();

  for (let i = 0; i < cert.steps.length; i++) {
    const step = cert.steps[i]!;
    if (step.kind === "row_eq" || step.kind === "row_neq") {
      const targetAst = parseStrictSExpr(step.target);
      const resultAst = parseStrictSExpr(step.result);
      if (targetAst === null || resultAst === null) {
        return {
          ok: false,
          code: "array-parse-error",
          message: `failed to parse step[${String(i)}] target/result`,
        };
      }
      if (containsBinder(targetAst) || containsBinder(resultAst)) {
        return {
          ok: false,
          code: "array-unsupported-binder",
          message: `step[${String(i)}] contains forbidden binder`,
        };
      }
      const decomposed = parseSelectOfStore(targetAst);
      if (decomposed === null) {
        return {
          ok: false,
          code: "array-invalid-step",
          message: `step[${String(i)}] target must have exact shape (select (store A i v) j)`,
        };
      }
      const expectedResult: SExpr =
        step.kind === "row_eq"
          ? decomposed.storeVal
          : { kind: "list", items: [{ kind: "atom", value: "select" }, decomposed.arr, decomposed.readIdx] };
      if (!exprEqual(resultAst, expectedResult)) {
        return {
          ok: false,
          code: "array-invalid-step",
          message: `step[${String(i)}] (${step.kind}) result does not match McCarthy array axiom`,
        };
      }
      const rep = replaceExpr(current, targetAst, expectedResult);
      if (rep.replacedCount === 0) {
        return {
          ok: false,
          code: "array-target-not-found",
          message: `step[${String(i)}] target did not match any subexpression`,
        };
      }
      current = rep.expr;
      const eqExpr: SExpr = {
        kind: "list",
        items: [{ kind: "atom", value: "=" }, decomposed.storeIdx, decomposed.readIdx],
      };
      const obligation: SExpr =
        step.kind === "row_eq"
          ? eqExpr
          : { kind: "list", items: [{ kind: "atom", value: "not" }, eqExpr] };
      requiredObligationSet.add(formatSExpr(obligation));
    } else {
      const arrAst = parseStrictSExpr(step.baseArray);
      const idxAst = parseStrictSExpr(step.index);
      if (
        arrAst === null ||
        arrAst.kind !== "atom" ||
        !SIMPLE_SYMBOL_RE.test(arrAst.value) ||
        arrAst.value === "select" ||
        arrAst.value === "store" ||
        FORBIDDEN_BINDERS.has(arrAst.value)
      ) {
        return {
          ok: false,
          code: "array-invalid-step",
          message: `step[${String(i)}] baseArray must be a base array symbol atom`,
        };
      }
      if (idxAst === null || containsBinder(idxAst) || containsArrayOp(idxAst)) {
        return {
          ok: false,
          code: "array-invalid-step",
          message: `step[${String(i)}] ackermann index must be a ground array-free term`,
        };
      }
      if (
        !SIMPLE_SYMBOL_RE.test(step.freshSymbol) ||
        step.freshSymbol === "select" ||
        step.freshSymbol === "store" ||
        FORBIDDEN_BINDERS.has(step.freshSymbol) ||
        usedAtoms.has(step.freshSymbol)
      ) {
        return {
          ok: false,
          code: "array-symbol-not-fresh",
          message: `step[${String(i)}] freshSymbol '${step.freshSymbol}' is invalid or already used`,
        };
      }
      const targetAst: SExpr = {
        kind: "list",
        items: [{ kind: "atom", value: "select" }, arrAst, idxAst],
      };
      const freshAst: SExpr = { kind: "atom", value: step.freshSymbol };
      const rep = replaceExpr(current, targetAst, freshAst);
      if (rep.replacedCount === 0) {
        return {
          ok: false,
          code: "array-target-not-found",
          message: `step[${String(i)}] (select ${arrAst.value} ...) did not match any subexpression`,
        };
      }
      current = rep.expr;
      usedAtoms.add(step.freshSymbol);
      let list = ackByArray.get(arrAst.value);
      if (list === undefined) {
        list = [];
        ackByArray.set(arrAst.value, list);
      }
      for (let p = 0; p < list.length; p++) {
        const prev = list[p]!;
        const cong: SExpr = {
          kind: "list",
          items: [
            { kind: "atom", value: "=>" },
            { kind: "list", items: [{ kind: "atom", value: "=" }, prev.index, idxAst] },
            {
              kind: "list",
              items: [
                { kind: "atom", value: "=" },
                { kind: "atom", value: prev.symbol },
                { kind: "atom", value: step.freshSymbol },
              ],
            },
          ],
        };
        requiredObligationSet.add(formatSExpr(cong));
      }
      list.push({ index: idxAst, symbol: step.freshSymbol });
    }
  }

  if (containsArrayOp(current)) {
    return {
      ok: false,
      code: "array-residual-op",
      message: "reduced formula still contains uneliminated select/store array operations",
    };
  }
  if (!exprEqual(current, claimedReducedAst)) {
    return {
      ok: false,
      code: "array-reduced-mismatch",
      message: "claimed reducedSmt2 does not match verified reduction result",
    };
  }

  const claimedSet = new Set<string>();
  for (let i = 0; i < cert.claimedObligations.length; i++) {
    const obAst = parseStrictSExpr(cert.claimedObligations[i]!);
    if (obAst === null) {
      return {
        ok: false,
        code: "array-parse-error",
        message: `failed to parse claimedObligations[${String(i)}]`,
      };
    }
    claimedSet.add(formatSExpr(obAst));
  }

  const requiredObligations = [...requiredObligationSet].sort(compareCodeUnits);
  for (let i = 0; i < requiredObligations.length; i++) {
    const req = requiredObligations[i]!;
    if (!claimedSet.has(req)) {
      return {
        ok: false,
        code: "array-missing-obligation",
        message: `missing mandatory array reduction obligation: ${req}`,
      };
    }
  }

  const digestPayload = JSON.stringify({
    original: formatSExpr(origAst),
    reduced: formatSExpr(current),
    obligations: requiredObligations,
  });
  const certificateSha256 = "sha256:" + createHash("sha256").update(digestPayload, "utf8").digest("hex");

  return {
    ok: true,
    stepsVerified: cert.steps.length,
    requiredObligations,
    certificateSha256,
  };
}
