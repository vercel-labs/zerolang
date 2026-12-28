/**
 * Standalone, fail-closed array read-over-write (`select`/`store`) expansion and
 * Ackermannization certificate checker (`P1.1` / `A2-14`, `FB2-11`).
 *
 * Every reduction step is strictly equivalence-preserving under McCarthy's theory of arrays
 * (zero dropped branches, zero unproved side-conditions smuggled into axioms):
 * - `row_ite`: `(select (store A i v) j)` -> `(ite (= i j) v (select A j))` (unconditional).
 * - `row_eq`: `(select (store A i v) j)` -> `v` ONLY when `i` and `j` are syntactically
 *   identical or equal concrete BV/numeral literals.
 * - `row_neq`: `(select (store A i v) j)` -> `(select A j)` ONLY when `i` and `j` are
 *   distinct concrete same-width BV literals or distinct decimal integer numerals.
 * - `ackermann`: `(select A i)` -> fresh uninterpreted scalar `freshSymbol` (never an
 *   SMT-LIB interpreted constant/operator/keyword, and not previously used) emitting ONLY
 *   valid functional-congruence axioms `(=> (= i_p i_q) (= sym_p sym_q))`.
 *
 * Fails closed on binders (including quoted aliases), malformed S-expressions, unsound
 * symbolic `row_eq`/`row_neq`, reserved/interpreted or non-fresh Ackermann symbols,
 * missing congruence axioms, residual `select`/`store`/`const`, or AST node/depth/step
 * budget overflow (preventing exponential `row_ite` duplication blowup).
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import { createHash } from "node:crypto";

import { formatSExpr, parseStrictSExpr, type SExpr } from "./ground-instances.ts";

const MAX_FORMULA_BYTES = 1024 * 1024;
const MAX_STEPS = 512;
const MAX_AST_DEPTH = 256;
const MAX_AST_NODES = 16_384;
const MAX_OBLIGATIONS = 4096;

export type ArrayReductionStep =
  | { readonly kind: "row_ite"; readonly target: string; readonly result: string }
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
        | "array-budget-exceeded"
        | "array-parse-error"
        | "array-unsupported-binder"
        | "array-invalid-step"
        | "array-unsound-row-eq"
        | "array-unsound-row-neq"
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

const ARRAY_OP_ATOMS: ReadonlySet<string> = new Set([
  "select",
  "store",
  "const",
]);

const RESERVED_OR_INTERPRETED_SYMBOLS: ReadonlySet<string> = new Set([
  // SMT-LIB reserved words & core theory constants/operators
  "true",
  "false",
  "not",
  "and",
  "or",
  "xor",
  "ite",
  "distinct",
  "=",
  "=>",
  "as",
  "let",
  "forall",
  "exists",
  "match",
  "lambda",
  "par",
  "_",
  "!",
  "BINARY",
  "DECIMAL",
  "HEXADECIMAL",
  "NUMERAL",
  "STRING",
  // Standard sorts & rounding modes
  "Bool",
  "Int",
  "Real",
  "String",
  "RegLan",
  "Array",
  "BitVec",
  "RoundingMode",
  "FloatingPoint",
  "Float16",
  "Float32",
  "Float64",
  "Float128",
  "RNE",
  "RNA",
  "RTP",
  "RTN",
  "RTZ",
  "roundNearestTiesToEven",
  "roundNearestTiesToAway",
  "roundTowardPositive",
  "roundTowardNegative",
  "roundTowardZero",
  // Array theory
  "select",
  "store",
  "const",
  // Fixed-size bit-vector theory
  "concat",
  "extract",
  "bvnot",
  "bvand",
  "bvor",
  "bvxor",
  "bvneg",
  "bvadd",
  "bvsub",
  "bvmul",
  "bvudiv",
  "bvurem",
  "bvsdiv",
  "bvsrem",
  "bvsmod",
  "bvshl",
  "bvlshr",
  "bvashr",
  "bvult",
  "bvule",
  "bvugt",
  "bvuge",
  "bvslt",
  "bvsle",
  "bvsgt",
  "bvsge",
  "bvcomp",
  "bvnand",
  "bvnor",
  "bvxnor",
  "sign_extend",
  "zero_extend",
  "repeat",
  "rotate_left",
  "rotate_right",
  "int2bv",
  "bv2nat",
  "ubv_to_int",
  "sbv_to_int",
  // Int / Real arithmetic
  "div",
  "mod",
  "abs",
  "to_real",
  "to_int",
  "is_int",
  "+",
  "-",
  "*",
  "/",
  "<",
  "<=",
  ">",
  ">=",
  // SMT-LIB commands
  "assert",
  "check-sat",
  "check-sat-assuming",
  "declare-const",
  "declare-datatype",
  "declare-datatypes",
  "declare-fun",
  "declare-sort",
  "define-fun",
  "define-fun-rec",
  "define-funs-rec",
  "define-sort",
  "echo",
  "exit",
  "get-assertions",
  "get-assignment",
  "get-info",
  "get-model",
  "get-option",
  "get-proof",
  "get-unsat-assumptions",
  "get-unsat-core",
  "get-value",
  "pop",
  "push",
  "reset",
  "reset-assertions",
  "set-info",
  "set-logic",
  "set-option",
]);

const SIMPLE_SYMBOL_RE = /^[A-Za-z~!@$%^&*_+=<>.?/-][A-Za-z0-9~!@$%^&*_+=<>.?/-]*$/;

/**
 * Positive allowlist for fresh uninterpreted Ackermann scalar symbols:
 * strictly ASCII alphanumeric/underscore within dedicated uninterpreted prefixes
 * (`ack_`, `arr_`, `mem_`, `sel_`), disjoint from every SMT-LIB interpreted constant
 * or theory operator of any sort (Core, BV, Array, FP, Int, Real, String, RegLan, Seq, Set, Bag).
 */
const FRESH_ACKERMANN_SYMBOL_RE = /^(?:ack|arr|mem|sel)_[A-Za-z0-9_]+$/;

function unquoteSymbol(atom: string): string {
  if (atom.length >= 2 && atom[0] === "|" && atom[atom.length - 1] === "|") {
    return atom.slice(1, -1);
  }
  return atom;
}

function isReservedOrInterpretedSymbol(sym: string): boolean {
  const u = unquoteSymbol(sym);
  if (RESERVED_OR_INTERPRETED_SYMBOLS.has(sym) || RESERVED_OR_INTERPRETED_SYMBOLS.has(u)) {
    return true;
  }
  if (/^bv[0-9]+$/.test(u) || /^[A-Za-z]+\./.test(u) || /^#/.test(u) || /^[0-9]/.test(u)) {
    return true;
  }
  return false;
}

function isAllowedFreshAckermannSymbol(sym: string): boolean {
  return FRESH_ACKERMANN_SYMBOL_RE.test(sym) && !isReservedOrInterpretedSymbol(sym);
}

function checkAstLimits(
  expr: SExpr,
  maxDepth: number,
  budget: { remainingNodes: number },
  depth: number = 0,
): boolean {
  if (depth > maxDepth) return false;
  budget.remainingNodes -= 1;
  if (budget.remainingNodes < 0) return false;
  if (expr.kind === "atom") return true;
  for (let i = 0; i < expr.items.length; i++) {
    if (!checkAstLimits(expr.items[i]!, maxDepth, budget, depth + 1)) return false;
  }
  return true;
}

function astWithinLimits(expr: SExpr): boolean {
  return checkAstLimits(expr, MAX_AST_DEPTH, { remainingNodes: MAX_AST_NODES }, 0);
}

function containsBinder(expr: SExpr): boolean {
  if (expr.kind === "atom") {
    return FORBIDDEN_BINDERS.has(unquoteSymbol(expr.value));
  }
  for (let i = 0; i < expr.items.length; i++) {
    if (containsBinder(expr.items[i]!)) return true;
  }
  return false;
}

function collectAtoms(expr: SExpr, out: Set<string>): void {
  if (expr.kind === "atom") {
    out.add(expr.value);
    out.add(unquoteSymbol(expr.value));
    return;
  }
  for (let i = 0; i < expr.items.length; i++) {
    collectAtoms(expr.items[i]!, out);
  }
}

function containsArrayOp(expr: SExpr): boolean {
  if (expr.kind === "atom") {
    return ARRAY_OP_ATOMS.has(unquoteSymbol(expr.value));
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

type ConcreteLiteral =
  | { readonly kind: "bv"; readonly width: number; readonly value: bigint }
  | { readonly kind: "int"; readonly value: bigint };

function parseConcreteLiteral(expr: SExpr): ConcreteLiteral | null {
  if (expr.kind !== "atom") return null;
  const s = expr.value;
  if (/^#x[0-9a-fA-F]+$/.test(s)) {
    const hex = s.slice(2);
    return { kind: "bv", width: hex.length * 4, value: BigInt("0x" + hex) };
  }
  if (/^#b[01]+$/.test(s)) {
    const bin = s.slice(2);
    return { kind: "bv", width: bin.length, value: BigInt("0b" + bin) };
  }
  if (/^(?:0|[1-9][0-9]*)$/.test(s)) {
    return { kind: "int", value: BigInt(s) };
  }
  return null;
}

function areProvablyEqualIndices(a: SExpr, b: SExpr): boolean {
  if (exprEqual(a, b)) return true;
  const la = parseConcreteLiteral(a);
  const lb = parseConcreteLiteral(b);
  if (la === null || lb === null || la.kind !== lb.kind) return false;
  if (la.kind === "bv" && lb.kind === "bv") {
    return la.width === lb.width && la.value === lb.value;
  }
  return la.value === lb.value;
}

function areProvablyDistinctIndices(a: SExpr, b: SExpr): boolean {
  const la = parseConcreteLiteral(a);
  const lb = parseConcreteLiteral(b);
  if (la === null || lb === null || la.kind !== lb.kind) return false;
  if (la.kind === "bv" && lb.kind === "bv") {
    return la.width === lb.width && la.value !== lb.value;
  }
  return la.value !== lb.value;
}

function replaceExprBounded(
  root: SExpr,
  target: SExpr,
  replacement: SExpr,
  replacementNodes: number,
  budget: { remainingNodes: number; exceeded: boolean },
  depth: number = 0,
): { readonly expr: SExpr; readonly replacedCount: number } {
  if (budget.exceeded || depth > MAX_AST_DEPTH) {
    budget.exceeded = true;
    return { expr: root, replacedCount: 0 };
  }
  if (exprEqual(root, target)) {
    budget.remainingNodes -= replacementNodes;
    if (budget.remainingNodes < 0) {
      budget.exceeded = true;
      return { expr: root, replacedCount: 0 };
    }
    return { expr: replacement, replacedCount: 1 };
  }
  budget.remainingNodes -= 1;
  if (budget.remainingNodes < 0) {
    budget.exceeded = true;
    return { expr: root, replacedCount: 0 };
  }
  if (root.kind === "atom") {
    return { expr: root, replacedCount: 0 };
  }
  let total = 0;
  const items: SExpr[] = [];
  for (let i = 0; i < root.items.length; i++) {
    const r = replaceExprBounded(root.items[i]!, target, replacement, replacementNodes, budget, depth + 1);
    if (budget.exceeded) return { expr: root, replacedCount: 0 };
    items.push(r.expr);
    total += r.replacedCount;
  }
  return { expr: { kind: "list", items }, replacedCount: total };
}

function countNodesExact(expr: SExpr): number {
  const b = { remainingNodes: MAX_AST_NODES };
  if (!checkAstLimits(expr, MAX_AST_DEPTH, b, 0)) return MAX_AST_NODES + 1;
  return MAX_AST_NODES - b.remainingNodes;
}

function parseSelectOfStore(
  expr: SExpr,
): { readonly arr: SExpr; readonly storeIdx: SExpr; readonly storeVal: SExpr; readonly readIdx: SExpr } | null {
  if (expr.kind !== "list" || expr.items.length !== 3) return null;
  const head = expr.items[0]!;
  if (head.kind !== "atom" || unquoteSymbol(head.value) !== "select") return null;
  const inner = expr.items[1]!;
  if (inner.kind !== "list" || inner.items.length !== 4) return null;
  const storeHead = inner.items[0]!;
  if (storeHead.kind !== "atom" || unquoteSymbol(storeHead.value) !== "store") return null;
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
 * Verifies a complete equivalence-preserving read-over-write + Ackermannization certificate.
 */
export function verifyArrayReductionCertificate(
  cert: ArrayReductionCertificate,
): ArrayReductionCheckResult {
  if (
    Buffer.byteLength(cert.originalSmt2, "utf8") > MAX_FORMULA_BYTES ||
    Buffer.byteLength(cert.reducedSmt2, "utf8") > MAX_FORMULA_BYTES ||
    cert.steps.length > MAX_STEPS ||
    cert.claimedObligations.length > MAX_OBLIGATIONS
  ) {
    return {
      ok: false,
      code: "array-budget-exceeded",
      message: "array reduction certificate exceeds formula size, step count, or obligation cap",
    };
  }

  const origAst = parseStrictSExpr(cert.originalSmt2);
  if (origAst === null) {
    return { ok: false, code: "array-parse-error", message: "failed to parse originalSmt2" };
  }
  const claimedReducedAst = parseStrictSExpr(cert.reducedSmt2);
  if (claimedReducedAst === null) {
    return { ok: false, code: "array-parse-error", message: "failed to parse reducedSmt2" };
  }
  if (!astWithinLimits(origAst) || !astWithinLimits(claimedReducedAst)) {
    return {
      ok: false,
      code: "array-budget-exceeded",
      message: `formula AST exceeds depth (${String(MAX_AST_DEPTH)}) or node (${String(MAX_AST_NODES)}) cap`,
    };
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
    if (step.kind === "row_ite" || step.kind === "row_eq" || step.kind === "row_neq") {
      if (
        Buffer.byteLength(step.target, "utf8") > MAX_FORMULA_BYTES ||
        Buffer.byteLength(step.result, "utf8") > MAX_FORMULA_BYTES
      ) {
        return {
          ok: false,
          code: "array-budget-exceeded",
          message: `step[${String(i)}] exceeds formula byte cap`,
        };
      }
      const targetAst = parseStrictSExpr(step.target);
      const resultAst = parseStrictSExpr(step.result);
      if (targetAst === null || resultAst === null) {
        return {
          ok: false,
          code: "array-parse-error",
          message: `failed to parse step[${String(i)}] target/result`,
        };
      }
      if (!astWithinLimits(targetAst) || !astWithinLimits(resultAst)) {
        return {
          ok: false,
          code: "array-budget-exceeded",
          message: `step[${String(i)}] exceeds AST depth or node cap`,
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

      let expectedResult: SExpr;
      if (step.kind === "row_ite") {
        expectedResult = {
          kind: "list",
          items: [
            { kind: "atom", value: "ite" },
            { kind: "list", items: [{ kind: "atom", value: "=" }, decomposed.storeIdx, decomposed.readIdx] },
            decomposed.storeVal,
            { kind: "list", items: [{ kind: "atom", value: "select" }, decomposed.arr, decomposed.readIdx] },
          ],
        };
      } else if (step.kind === "row_eq") {
        if (!areProvablyEqualIndices(decomposed.storeIdx, decomposed.readIdx)) {
          return {
            ok: false,
            code: "array-unsound-row-eq",
            message: `step[${String(i)}] row_eq requires provably equal indices; use row_ite for symbolic indices`,
          };
        }
        expectedResult = decomposed.storeVal;
      } else {
        if (!areProvablyDistinctIndices(decomposed.storeIdx, decomposed.readIdx)) {
          return {
            ok: false,
            code: "array-unsound-row-neq",
            message: `step[${String(i)}] row_neq requires distinct concrete literals; use row_ite for symbolic indices`,
          };
        }
        expectedResult = {
          kind: "list",
          items: [{ kind: "atom", value: "select" }, decomposed.arr, decomposed.readIdx],
        };
      }

      const repNodes = countNodesExact(expectedResult);
      if (repNodes > MAX_AST_NODES) {
        return {
          ok: false,
          code: "array-budget-exceeded",
          message: `step[${String(i)}] expansion exceeds AST node cap ${String(MAX_AST_NODES)}`,
        };
      }
      if (!exprEqual(resultAst, expectedResult)) {
        return {
          ok: false,
          code: "array-invalid-step",
          message: `step[${String(i)}] (${step.kind}) result does not match McCarthy array axiom`,
        };
      }
      const budget = { remainingNodes: MAX_AST_NODES, exceeded: false };
      const rep = replaceExprBounded(current, targetAst, expectedResult, repNodes, budget, 0);
      if (budget.exceeded) {
        return {
          ok: false,
          code: "array-budget-exceeded",
          message: `step[${String(i)}] rewrite exceeded AST node cap ${String(MAX_AST_NODES)}`,
        };
      }
      if (rep.replacedCount === 0) {
        return {
          ok: false,
          code: "array-target-not-found",
          message: `step[${String(i)}] target did not match any subexpression`,
        };
      }
      if (!astWithinLimits(rep.expr)) {
        return {
          ok: false,
          code: "array-budget-exceeded",
          message: `step[${String(i)}] caused AST depth or node overflow`,
        };
      }
      current = rep.expr;
    } else {
      const arrAst = parseStrictSExpr(step.baseArray);
      const idxAst = parseStrictSExpr(step.index);
      if (
        arrAst === null ||
        arrAst.kind !== "atom" ||
        !SIMPLE_SYMBOL_RE.test(arrAst.value) ||
        isReservedOrInterpretedSymbol(arrAst.value)
      ) {
        return {
          ok: false,
          code: "array-invalid-step",
          message: `step[${String(i)}] baseArray must be an uninterpreted base array symbol atom`,
        };
      }
      if (idxAst === null || !astWithinLimits(idxAst) || containsBinder(idxAst) || containsArrayOp(idxAst)) {
        return {
          ok: false,
          code: "array-invalid-step",
          message: `step[${String(i)}] ackermann index must be a bounded ground array-free term`,
        };
      }
      if (
        !isAllowedFreshAckermannSymbol(step.freshSymbol) ||
        usedAtoms.has(step.freshSymbol)
      ) {
        return {
          ok: false,
          code: "array-symbol-not-fresh",
          message: `step[${String(i)}] freshSymbol '${step.freshSymbol}' must be an unused uninterpreted fresh identifier matching /^(?:ack|arr|mem|sel)_[A-Za-z0-9_]+$/`,
        };
      }
      const targetAst: SExpr = {
        kind: "list",
        items: [{ kind: "atom", value: "select" }, arrAst, idxAst],
      };
      const freshAst: SExpr = { kind: "atom", value: step.freshSymbol };
      const budget = { remainingNodes: MAX_AST_NODES, exceeded: false };
      const rep = replaceExprBounded(current, targetAst, freshAst, 1, budget, 0);
      if (budget.exceeded) {
        return {
          ok: false,
          code: "array-budget-exceeded",
          message: `step[${String(i)}] rewrite exceeded AST node cap ${String(MAX_AST_NODES)}`,
        };
      }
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
        if (requiredObligationSet.size >= MAX_OBLIGATIONS) {
          return {
            ok: false,
            code: "array-budget-exceeded",
            message: `Ackermann congruence axioms exceed cap ${String(MAX_OBLIGATIONS)}`,
          };
        }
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
      message: "reduced formula still contains uneliminated select/store/const array operations",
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
        message: `missing mandatory Ackermann congruence axiom: ${req}`,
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
