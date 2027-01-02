/**
 * Standalone, fail-closed array read-over-write (`select`/`store`) expansion and
 * Ackermannization certificate checker.
 *
 * Every reduction step is strictly equivalence-preserving under McCarthy's theory of arrays
 * (zero dropped branches, zero unproved side-conditions smuggled into axioms):
 * - `row_ite`: `(select (store A i v) j)` -> `(ite (= i j) v (select A j))` (unconditional).
 * - `row_eq`: `(select (store A i v) j)` -> `v` ONLY when `i` and `j` are syntactically
 *   identical or equal concrete BV/numeral literals.
 * - `row_neq`: `(select (store A i v) j)` -> `(select A j)` when `i` and `j` are:
 *   (a) distinct concrete same-width BV literals or distinct decimal integer numerals, OR
 *   (b) symbolic indices whose explicit `(not (= i j))` side-obligation lemma is claimed in
 *       the certificate AND independently discharged (`unsat` for `(= i j)`) under the exact
 *       same SMT-LIB2 VC context containing `originalSmt2` (and referencing zero fresh
 *       Ackermann symbols).
 * - `ackermann`: `(select A i)` -> fresh uninterpreted scalar `freshSymbol` (never an
 *   SMT-LIB interpreted constant/operator/keyword, and not previously used) emitting ONLY
 *   valid functional-congruence axioms `(=> (= i_p i_q) (= sym_p sym_q))`.
 *
 * Fails closed on binders (including quoted aliases), malformed S-expressions, unsound
 * symbolic `row_eq`, undischarged or unverified symbolic `row_neq`, VC context mismatch,
 * reserved/interpreted or non-fresh Ackermann symbols, missing congruence or side-obligation
 * claims, residual `select`/`store`/`const`, or AST node/depth/step budget overflow.
 *
 * Zero `BigInt` and plain erasable TypeScript for Node 24 and `scriptc --strict`.
 */
import { createHash } from "node:crypto";

import { formatSExpr, parseStrictSExpr, type SExpr } from "./ground-instances.ts";
import {
  runCvc5CarcaraCheck,
  type AletheGranularity,
} from "./independent-check.ts";
import { parseSmtScript, type SExpr as ReductionSExpr } from "./reduction-check.ts";
import {
  resolveSolverExecutable,
  runSmt2,
  runSmt2Trusted,
  type ActiveSolver,
} from "./solver.ts";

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

export type RowNeqObligationRequest = {
  readonly stepIndex: number;
  readonly storeIndex: string;
  readonly readIndex: string;
  readonly lemmaSmt2: string;
  readonly querySmt2: string;
  readonly querySha256: string;
  readonly vcContextSha256: string;
};

export type RowNeqSideObligation = RowNeqObligationRequest & {
  readonly dischargedBy: string;
  readonly proofSha256?: string;
};

export type RowNeqDischargeResult =
  | {
      readonly ok: true;
      readonly dischargedBy: string;
      readonly proofSha256?: string;
    }
  | {
      readonly ok: false;
      readonly code:
        | "row-neq-sat"
        | "row-neq-unknown"
        | "row-neq-timeout"
        | "row-neq-holey"
        | "row-neq-invalid"
        | "row-neq-unavailable"
        | "row-neq-error";
      readonly message: string;
    };

export type RowNeqObligationDischarger = (req: RowNeqObligationRequest) => RowNeqDischargeResult;

export type VerifyArrayReductionOptions = {
  /** Exact SMT-LIB2 VC context script containing `cert.originalSmt2`. Required for symbolic `row_neq` steps. */
  readonly vcContextSmt2?: string;
  /** Independent discharger proving each symbolic `row_neq` lemma `(not (= i j))` under `vcContextSmt2`. */
  readonly dischargeRowNeq?: RowNeqObligationDischarger;
};

export type IndependentRowNeqDischargerOptions = {
  readonly mode?: "cvc5-carcara" | "dual-solver" | "solver";
  readonly solver?: ActiveSolver;
  readonly secondarySolver?: ActiveSolver;
  readonly timeoutMs?: number;
  readonly rlimit?: number | null;
  readonly seed?: number;
  readonly requireTrusted?: boolean;
  readonly granularity?: AletheGranularity;
  readonly rareFile?: string | null;
  readonly cvc5Path?: string | null;
  readonly carcaraPath?: string | null;
  readonly carcaraSha256?: string | null;
};

export type RowNeqQueryBuildResult =
  | {
      readonly ok: true;
      readonly lemmaSmt2: string;
      readonly querySmt2: string;
      readonly querySha256: string;
      readonly vcContextSha256: string;
    }
  | {
      readonly ok: false;
      readonly code:
        | "array-budget-exceeded"
        | "array-parse-error"
        | "array-unsupported-binder"
        | "array-context-invalid"
        | "array-context-mismatch";
      readonly message: string;
    };

export type ArrayReductionCheckResult =
  | {
      readonly ok: true;
      readonly stepsVerified: number;
      readonly requiredObligations: readonly string[];
      readonly rowNeqObligations: readonly string[];
      readonly rowNeqSideObligations: readonly RowNeqSideObligation[];
      readonly vcContextSha256: string | null;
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
        | "array-context-invalid"
        | "array-context-mismatch"
        | "array-row-neq-not-discharged"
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

const HEX_NIBBLE_TO_BITS: Readonly<Record<string, string>> = {
  "0": "0000",
  "1": "0001",
  "2": "0010",
  "3": "0011",
  "4": "0100",
  "5": "0101",
  "6": "0110",
  "7": "0111",
  "8": "1000",
  "9": "1001",
  a: "1010",
  b: "1011",
  c: "1100",
  d: "1101",
  e: "1110",
  f: "1111",
};

type ConcreteLiteral =
  | { readonly kind: "bv"; readonly width: number; readonly bits: string }
  | { readonly kind: "int"; readonly decimal: string };

function parseConcreteLiteral(expr: SExpr): ConcreteLiteral | null {
  if (expr.kind !== "atom") return null;
  const s = expr.value;
  if (/^#x[0-9a-fA-F]+$/.test(s)) {
    const hex = s.slice(2).toLowerCase();
    let bits = "";
    for (let i = 0; i < hex.length; i++) {
      const n = HEX_NIBBLE_TO_BITS[hex.charAt(i)];
      if (n === undefined) return null;
      bits += n;
    }
    return { kind: "bv", width: bits.length, bits };
  }
  if (/^#b[01]+$/.test(s)) {
    const bits = s.slice(2);
    return { kind: "bv", width: bits.length, bits };
  }
  if (/^(?:0|[1-9][0-9]*)$/.test(s)) {
    return { kind: "int", decimal: s };
  }
  return null;
}

function areProvablyEqualIndices(a: SExpr, b: SExpr): boolean {
  if (exprEqual(a, b)) return true;
  const la = parseConcreteLiteral(a);
  const lb = parseConcreteLiteral(b);
  if (la === null || lb === null || la.kind !== lb.kind) return false;
  if (la.kind === "bv" && lb.kind === "bv") {
    return la.width === lb.width && la.bits === lb.bits;
  }
  if (la.kind === "int" && lb.kind === "int") {
    return la.decimal === lb.decimal;
  }
  return false;
}

function areProvablyDistinctIndices(a: SExpr, b: SExpr): boolean {
  const la = parseConcreteLiteral(a);
  const lb = parseConcreteLiteral(b);
  if (la === null || lb === null || la.kind !== lb.kind) return false;
  if (la.kind === "bv" && lb.kind === "bv") {
    return la.width === lb.width && la.bits !== lb.bits;
  }
  if (la.kind === "int" && lb.kind === "int") {
    return la.decimal !== lb.decimal;
  }
  return false;
}

const ALLOWED_VC_CONTEXT_COMMANDS: ReadonlySet<string> = new Set([
  "set-logic",
  "set-option",
  "declare-const",
  "declare-fun",
  "define-fun",
  "assert",
  "check-sat",
  "exit",
]);

function sha256Prefixed(text: string): string {
  return "sha256:" + createHash("sha256").update(text, "utf8").digest("hex");
}

function formatReductionExpr(expr: ReductionSExpr): string {
  if (expr.kind === "atom") return expr.text;
  const out: string[] = [];
  for (let i = 0; i < expr.items.length; i++) {
    out.push(formatReductionExpr(expr.items[i]!));
  }
  return "(" + out.join(" ") + ")";
}

function reductionMatchesGround(r: ReductionSExpr, g: SExpr): boolean {
  if (r.kind === "atom" && g.kind === "atom") {
    return r.text === g.value;
  }
  if (r.kind === "list" && g.kind === "list") {
    if (r.items.length !== g.items.length) return false;
    for (let i = 0; i < r.items.length; i++) {
      if (!reductionMatchesGround(r.items[i]!, g.items[i]!)) return false;
    }
    return true;
  }
  return false;
}

function reductionContainsGround(haystack: ReductionSExpr, needle: SExpr, depth: number = 0): boolean {
  if (depth > MAX_AST_DEPTH) return false;
  if (reductionMatchesGround(haystack, needle)) return true;
  if (haystack.kind === "atom") return false;
  for (let i = 0; i < haystack.items.length; i++) {
    if (reductionContainsGround(haystack.items[i]!, needle, depth + 1)) return true;
  }
  return false;
}

function exprContainsAnyAtom(expr: SExpr, forbidden: ReadonlySet<string>): boolean {
  if (expr.kind === "atom") {
    return forbidden.has(expr.value) || forbidden.has(unquoteSymbol(expr.value));
  }
  for (let i = 0; i < expr.items.length; i++) {
    if (exprContainsAnyAtom(expr.items[i]!, forbidden)) return true;
  }
  return false;
}

function findUndeclaredUserSymbol(expr: SExpr, declared: ReadonlySet<string>): string | null {
  if (expr.kind === "atom") {
    const v = expr.value;
    if (isReservedOrInterpretedSymbol(v) || parseConcreteLiteral(expr) !== null || v.startsWith(":")) {
      return null;
    }
    return declared.has(v) ? null : v;
  }
  for (let i = 0; i < expr.items.length; i++) {
    const missing = findUndeclaredUserSymbol(expr.items[i]!, declared);
    if (missing !== null) return missing;
  }
  return null;
}

type ParsedVcContext = {
  readonly vcContextSha256: string;
  readonly prefixLines: readonly string[];
  readonly declaredSymbols: ReadonlySet<string>;
  readonly assertionForms: readonly ReductionSExpr[];
};

function parseAndValidateVcContext(
  vcContextSmt2: string,
  origAst: SExpr,
):
  | { readonly ok: true; readonly context: ParsedVcContext }
  | {
      readonly ok: false;
      readonly code: "array-budget-exceeded" | "array-context-invalid" | "array-context-mismatch";
      readonly message: string;
    } {
  if (Buffer.byteLength(vcContextSmt2, "utf8") > MAX_FORMULA_BYTES) {
    return {
      ok: false,
      code: "array-budget-exceeded",
      message: "vcContextSmt2 exceeds formula byte cap",
    };
  }
  const parsed = parseSmtScript(vcContextSmt2);
  if (parsed.ok === false) {
    return {
      ok: false,
      code: "array-context-invalid",
      message: `failed to parse vcContextSmt2: ${parsed.message}`,
    };
  }
  if (parsed.forms.length === 0) {
    return {
      ok: false,
      code: "array-context-invalid",
      message: "vcContextSmt2 is empty",
    };
  }

  const declaredSymbols = new Set<string>();
  const assertionForms: ReductionSExpr[] = [];
  const prefixLines: string[] = [];
  let seenCheckSat = false;

  for (let i = 0; i < parsed.forms.length; i++) {
    const cmd = parsed.forms[i]!;
    if (cmd.kind !== "list" || cmd.items.length === 0 || cmd.items[0]!.kind !== "atom") {
      return {
        ok: false,
        code: "array-context-invalid",
        message: `vcContextSmt2 form[${String(i)}] is not a valid SMT-LIB2 command`,
      };
    }
    const head = cmd.items[0]!.text;
    if (!ALLOWED_VC_CONTEXT_COMMANDS.has(head)) {
      return {
        ok: false,
        code: "array-context-invalid",
        message: `disallowed command '${head}' in vcContextSmt2`,
      };
    }
    if (seenCheckSat && head !== "exit") {
      return {
        ok: false,
        code: "array-context-invalid",
        message: `unexpected command '${head}' after (check-sat) in vcContextSmt2`,
      };
    }
    if (head === "check-sat") {
      if (cmd.items.length !== 1) {
        return { ok: false, code: "array-context-invalid", message: "malformed (check-sat) in vcContextSmt2" };
      }
      seenCheckSat = true;
      continue;
    }
    if (head === "exit") {
      if (cmd.items.length !== 1) {
        return { ok: false, code: "array-context-invalid", message: "malformed (exit) in vcContextSmt2" };
      }
      continue;
    }
    if (head === "declare-const") {
      if (cmd.items.length !== 3 || cmd.items[1]!.kind !== "atom") {
        return { ok: false, code: "array-context-invalid", message: "malformed (declare-const ...) in vcContextSmt2" };
      }
      declaredSymbols.add(cmd.items[1]!.text);
    } else if (head === "declare-fun") {
      if (cmd.items.length !== 4 || cmd.items[1]!.kind !== "atom" || cmd.items[2]!.kind !== "list") {
        return { ok: false, code: "array-context-invalid", message: "malformed (declare-fun ...) in vcContextSmt2" };
      }
      declaredSymbols.add(cmd.items[1]!.text);
    } else if (head === "define-fun") {
      if (cmd.items.length !== 5 || cmd.items[1]!.kind !== "atom" || cmd.items[2]!.kind !== "list") {
        return { ok: false, code: "array-context-invalid", message: "malformed (define-fun ...) in vcContextSmt2" };
      }
      declaredSymbols.add(cmd.items[1]!.text);
    } else if (head === "assert") {
      if (cmd.items.length !== 2) {
        return { ok: false, code: "array-context-invalid", message: "malformed (assert ...) in vcContextSmt2" };
      }
      assertionForms.push(cmd.items[1]!);
    }
    prefixLines.push(formatReductionExpr(cmd));
  }

  if (assertionForms.length === 0) {
    return {
      ok: false,
      code: "array-context-invalid",
      message: "vcContextSmt2 contains no assertions",
    };
  }

  let foundOriginal = false;
  for (let i = 0; i < assertionForms.length; i++) {
    if (reductionContainsGround(assertionForms[i]!, origAst, 0)) {
      foundOriginal = true;
      break;
    }
  }
  if (!foundOriginal) {
    return {
      ok: false,
      code: "array-context-mismatch",
      message: "originalSmt2 does not appear in any assertion of vcContextSmt2",
    };
  }

  return {
    ok: true,
    context: {
      vcContextSha256: sha256Prefixed(vcContextSmt2),
      prefixLines,
      declaredSymbols,
      assertionForms,
    },
  };
}

function buildRowNeqQueryFromContext(
  ctx: ParsedVcContext,
  storeIdx: SExpr,
  readIdx: SExpr,
): { readonly lemmaSmt2: string; readonly querySmt2: string; readonly querySha256: string } {
  const eqExpr: SExpr = {
    kind: "list",
    items: [{ kind: "atom", value: "=" }, storeIdx, readIdx],
  };
  const lemmaExpr: SExpr = {
    kind: "list",
    items: [{ kind: "atom", value: "not" }, eqExpr],
  };
  const lemmaSmt2 = formatSExpr(lemmaExpr);
  const querySmt2 = [...ctx.prefixLines, `(assert ${formatSExpr(eqExpr)})`, "(check-sat)"].join("\n") + "\n";
  return {
    lemmaSmt2,
    querySmt2,
    querySha256: sha256Prefixed(querySmt2),
  };
}

/**
 * Builds the exact `(not (= i j))` side-obligation lemma and refutation SMT-LIB2 query
 * (`vcContextSmt2` assertions + `(assert (= i j))` + `(check-sat)`) bound to `vcContextSmt2`.
 * Fails closed on malformed input, binders, undeclared symbols, or VC context mismatch.
 */
export function buildRowNeqSideObligationQuery(
  vcContextSmt2: string,
  originalFormulaSmt2: string,
  storeIndexSmt2: string,
  readIndexSmt2: string,
): RowNeqQueryBuildResult {
  const origAst = parseStrictSExpr(originalFormulaSmt2);
  if (origAst === null) {
    return { ok: false, code: "array-parse-error", message: "failed to parse originalFormulaSmt2" };
  }
  const storeAst = parseStrictSExpr(storeIndexSmt2);
  const readAst = parseStrictSExpr(readIndexSmt2);
  if (storeAst === null || readAst === null) {
    return { ok: false, code: "array-parse-error", message: "failed to parse storeIndexSmt2 or readIndexSmt2" };
  }
  if (!astWithinLimits(origAst) || !astWithinLimits(storeAst) || !astWithinLimits(readAst)) {
    return { ok: false, code: "array-budget-exceeded", message: "index or formula AST exceeds depth/node cap" };
  }
  if (containsBinder(origAst) || containsBinder(storeAst) || containsBinder(readAst)) {
    return { ok: false, code: "array-unsupported-binder", message: "row_neq side-obligation indices must be binder-free" };
  }

  const ctxRes = parseAndValidateVcContext(vcContextSmt2, origAst);
  if (ctxRes.ok === false) return ctxRes;

  const missingStore = findUndeclaredUserSymbol(storeAst, ctxRes.context.declaredSymbols);
  if (missingStore !== null) {
    return {
      ok: false,
      code: "array-context-mismatch",
      message: `row_neq store index symbol '${missingStore}' is not declared in vcContextSmt2`,
    };
  }
  const missingRead = findUndeclaredUserSymbol(readAst, ctxRes.context.declaredSymbols);
  if (missingRead !== null) {
    return {
      ok: false,
      code: "array-context-mismatch",
      message: `row_neq read index symbol '${missingRead}' is not declared in vcContextSmt2`,
    };
  }

  const built = buildRowNeqQueryFromContext(ctxRes.context, storeAst, readAst);
  return {
    ok: true,
    lemmaSmt2: built.lemmaSmt2,
    querySmt2: built.querySmt2,
    querySha256: built.querySha256,
    vcContextSha256: ctxRes.context.vcContextSha256,
  };
}

/**
 * Creates a fail-closed independent discharger for symbolic `row_neq` side-obligation lemmas
 * `(not (= i j))` under the exact VC context:
 * - `"cvc5-carcara"` (default): hole-free `cvc5` Alethe proof generation + Carcara replay bound
 *   to the exact obligation query.
 * - `"dual-solver"`: requires two distinct independent SMT solvers (`z3`, `cvc5`, or `bitwuzla`)
 *   to both return `unsat` (never falls back to one solver).
 * - `"solver"`: single specified `ActiveSolver` (`"z3" | "bitwuzla" | "cvc5"`), respecting
 *   `requireTrusted` for attested solver pins under `deployed-execution`.
 */
export function createIndependentRowNeqDischarger(
  options: IndependentRowNeqDischargerOptions = {},
): RowNeqObligationDischarger {
  const mode = options.mode ?? "cvc5-carcara";
  const timeoutMs = options.timeoutMs ?? 15_000;
  const rlimit = options.rlimit ?? null;
  const requireTrusted = options.requireTrusted === true;

  return (req: RowNeqObligationRequest): RowNeqDischargeResult => {
    if (mode === "cvc5-carcara") {
      const res = runCvc5CarcaraCheck(req.querySmt2, {
        granularity: options.granularity ?? "theory-rewrite",
        rareFile: options.rareFile ?? null,
        timeoutMs,
        rlimit,
        seed: options.seed,
        requireTrusted,
        cvc5Path: options.cvc5Path,
        carcaraPath: options.carcaraPath,
        carcaraSha256: options.carcaraSha256,
      });
      if (
        res.ok &&
        res.holeFree &&
        res.cvc5Status === "unsat" &&
        res.carcaraVerdict === "valid" &&
        res.bindingVerified
      ) {
        return {
          ok: true,
          dischargedBy: "cvc5+carcara",
          ...(res.proofSha256 !== null ? { proofSha256: res.proofSha256 } : {}),
        };
      }
      if (res.cvc5Status === "sat") {
        return { ok: false, code: "row-neq-sat", message: `side-obligation ${req.lemmaSmt2} refuted (sat): ${res.detail}` };
      }
      if (res.cvc5Status === "timeout" || res.carcaraVerdict === "timeout") {
        return { ok: false, code: "row-neq-timeout", message: `side-obligation ${req.lemmaSmt2} timed out: ${res.detail}` };
      }
      if (res.carcaraVerdict === "holey") {
        return { ok: false, code: "row-neq-holey", message: `side-obligation ${req.lemmaSmt2} proof was holey: ${res.detail}` };
      }
      if (res.cvc5Status === "unavailable" || res.carcaraVerdict === "unavailable") {
        return { ok: false, code: "row-neq-unavailable", message: `independent replay tool unavailable: ${res.detail}` };
      }
      if (res.carcaraVerdict === "invalid") {
        return { ok: false, code: "row-neq-invalid", message: `side-obligation ${req.lemmaSmt2} proof invalid: ${res.detail}` };
      }
      if (res.cvc5Status === "unknown") {
        return { ok: false, code: "row-neq-unknown", message: `side-obligation ${req.lemmaSmt2} returned unknown: ${res.detail}` };
      }
      return { ok: false, code: "row-neq-error", message: `side-obligation ${req.lemmaSmt2} check failed: ${res.detail}` };
    }

    const runOne = (solver: ActiveSolver): { ok: true } | { ok: false; code: RowNeqDischargeResult extends infer R ? R extends { ok: false; code: infer C } ? C : never : never; message: string } => {
      const bin = resolveSolverExecutable(solver, { requireTrusted });
      if (bin === null) {
        return {
          ok: false,
          code: "row-neq-unavailable",
          message: requireTrusted
            ? `no attested/pinned ${solver} binary available under requireTrusted`
            : `${solver} is not installed on PATH`,
        };
      }
      const res = requireTrusted
        ? runSmt2Trusted(solver, req.querySmt2, timeoutMs, rlimit)
        : runSmt2(solver, req.querySmt2, timeoutMs, rlimit);
      if (res.status === "unsat") return { ok: true };
      if (res.status === "sat") {
        return { ok: false, code: "row-neq-sat", message: `${solver} refuted ${req.lemmaSmt2} (indices may be equal)` };
      }
      if (res.status === "timeout") {
        return { ok: false, code: "row-neq-timeout", message: `${solver} timed out discharging ${req.lemmaSmt2}` };
      }
      if (res.status === "unknown") {
        return { ok: false, code: "row-neq-unknown", message: `${solver} returned unknown discharging ${req.lemmaSmt2}` };
      }
      return { ok: false, code: "row-neq-error", message: `${solver} failed discharging ${req.lemmaSmt2}: ${res.detail ?? res.status}` };
    };

    if (mode === "dual-solver") {
      const primary: ActiveSolver = options.solver ?? "z3";
      const secondary: ActiveSolver = options.secondarySolver ?? (primary === "cvc5" ? "z3" : "cvc5");
      if (primary === secondary) {
        return {
          ok: false,
          code: "row-neq-error",
          message: "dual-solver row_neq discharger requires two distinct solvers",
        };
      }
      const r1 = runOne(primary);
      if (r1.ok === false) return r1;
      const r2 = runOne(secondary);
      if (r2.ok === false) return r2;
      return { ok: true, dischargedBy: `dual-solver:${primary}+${secondary}` };
    }

    const single: ActiveSolver = options.solver ?? "cvc5";
    const r = runOne(single);
    if (r.ok === false) return r;
    return { ok: true, dischargedBy: `solver:${single}` };
  };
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
 *
 * Concrete `row_neq` steps (distinct same-width BV literals or distinct decimal numerals) require
 * no external context. Symbolic `row_neq` steps require BOTH:
 *  - `options.vcContextSmt2`: the exact SMT-LIB2 VC context script containing `cert.originalSmt2`,
 *  - `options.dischargeRowNeq`: an independent discharger proving `(not (= i j))` (`(= i j)` unsat)
 *    under that exact VC context, AND
 *  - the explicit lemma `(not (= i j))` listed in `cert.claimedObligations`.
 */
export function verifyArrayReductionCertificate(
  cert: ArrayReductionCertificate,
  options?: VerifyArrayReductionOptions,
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
  const freshAckSymbols = new Set<string>();

  let current: SExpr = origAst;
  const requiredObligationSet = new Set<string>();
  const rowNeqObligationSet = new Set<string>();
  const pendingRowNeqRequests: RowNeqObligationRequest[] = [];
  let validatedVcContext: ParsedVcContext | null = null;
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
          if (options?.vcContextSmt2 === undefined || options?.dischargeRowNeq === undefined) {
            return {
              ok: false,
              code: "array-unsound-row-neq",
              message: `step[${String(i)}] symbolic row_neq requires vcContextSmt2 and an independent dischargeRowNeq verifier`,
            };
          }
          if (
            exprContainsAnyAtom(decomposed.storeIdx, freshAckSymbols) ||
            exprContainsAnyAtom(decomposed.readIdx, freshAckSymbols)
          ) {
            return {
              ok: false,
              code: "array-unsound-row-neq",
              message: `step[${String(i)}] symbolic row_neq indices must not reference reduction-introduced Ackermann symbols`,
            };
          }
          if (validatedVcContext === null) {
            const ctxRes = parseAndValidateVcContext(options.vcContextSmt2, origAst);
            if (ctxRes.ok === false) return ctxRes;
            validatedVcContext = ctxRes.context;
          }
          const missingStore = findUndeclaredUserSymbol(decomposed.storeIdx, validatedVcContext.declaredSymbols);
          if (missingStore !== null) {
            return {
              ok: false,
              code: "array-context-mismatch",
              message: `step[${String(i)}] row_neq store index symbol '${missingStore}' is not declared in vcContextSmt2`,
            };
          }
          const missingRead = findUndeclaredUserSymbol(decomposed.readIdx, validatedVcContext.declaredSymbols);
          if (missingRead !== null) {
            return {
              ok: false,
              code: "array-context-mismatch",
              message: `step[${String(i)}] row_neq read index symbol '${missingRead}' is not declared in vcContextSmt2`,
            };
          }
          if (pendingRowNeqRequests.length >= MAX_OBLIGATIONS) {
            return {
              ok: false,
              code: "array-budget-exceeded",
              message: `symbolic row_neq side-obligations exceed cap ${String(MAX_OBLIGATIONS)}`,
            };
          }
          const built = buildRowNeqQueryFromContext(validatedVcContext, decomposed.storeIdx, decomposed.readIdx);
          rowNeqObligationSet.add(built.lemmaSmt2);
          pendingRowNeqRequests.push({
            stepIndex: i,
            storeIndex: formatSExpr(decomposed.storeIdx),
            readIndex: formatSExpr(decomposed.readIdx),
            lemmaSmt2: built.lemmaSmt2,
            querySmt2: built.querySmt2,
            querySha256: built.querySha256,
            vcContextSha256: validatedVcContext.vcContextSha256,
          });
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
      freshAckSymbols.add(step.freshSymbol);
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

  const rowNeqObligations = [...rowNeqObligationSet].sort(compareCodeUnits);
  for (let i = 0; i < rowNeqObligations.length; i++) {
    const req = rowNeqObligations[i]!;
    if (!claimedSet.has(req)) {
      return {
        ok: false,
        code: "array-missing-obligation",
        message: `missing mandatory row_neq side-obligation lemma: ${req}`,
      };
    }
  }

  // Independently discharge every symbolic row_neq side-obligation under the exact same VC context.
  const rowNeqSideObligations: RowNeqSideObligation[] = [];
  if (pendingRowNeqRequests.length > 0) {
    const discharger = options?.dischargeRowNeq;
    if (discharger === undefined || validatedVcContext === null) {
      return {
        ok: false,
        code: "array-unsound-row-neq",
        message: "symbolic row_neq side-obligations require vcContextSmt2 and dischargeRowNeq",
      };
    }
    const cache = new Map<string, { readonly dischargedBy: string; readonly proofSha256?: string }>();
    for (let i = 0; i < pendingRowNeqRequests.length; i++) {
      const req = pendingRowNeqRequests[i]!;
      let resolved = cache.get(req.querySha256);
      if (resolved === undefined) {
        const res = discharger(req);
        if (res.ok === false) {
          return {
            ok: false,
            code: "array-row-neq-not-discharged",
            message: `step[${String(req.stepIndex)}] row_neq side-obligation ${req.lemmaSmt2} not discharged (${res.code}): ${res.message}`,
          };
        }
        if (typeof res.dischargedBy !== "string" || res.dischargedBy.trim().length === 0) {
          return {
            ok: false,
            code: "array-row-neq-not-discharged",
            message: `step[${String(req.stepIndex)}] discharger returned empty dischargedBy identifier`,
          };
        }
        resolved = {
          dischargedBy: res.dischargedBy,
          ...(res.proofSha256 !== undefined ? { proofSha256: res.proofSha256 } : {}),
        };
        cache.set(req.querySha256, resolved);
      }
      rowNeqSideObligations.push({
        ...req,
        dischargedBy: resolved.dischargedBy,
        ...(resolved.proofSha256 !== undefined ? { proofSha256: resolved.proofSha256 } : {}),
      });
    }
  }

  const vcContextSha256 = validatedVcContext !== null ? validatedVcContext.vcContextSha256 : null;
  const digestPayload =
    rowNeqSideObligations.length === 0
      ? JSON.stringify({
          original: formatSExpr(origAst),
          reduced: formatSExpr(current),
          obligations: requiredObligations,
        })
      : JSON.stringify({
          original: formatSExpr(origAst),
          reduced: formatSExpr(current),
          obligations: requiredObligations,
          vcContextSha256,
          rowNeqObligations: rowNeqSideObligations.map((o) => ({
            lemma: o.lemmaSmt2,
            querySha256: o.querySha256,
            dischargedBy: o.dischargedBy,
            ...(o.proofSha256 !== undefined ? { proofSha256: o.proofSha256 } : {}),
          })),
        });
  const certificateSha256 = "sha256:" + createHash("sha256").update(digestPayload, "utf8").digest("hex");

  return {
    ok: true,
    stepsVerified: cert.steps.length,
    requiredObligations,
    rowNeqObligations,
    rowNeqSideObligations,
    vcContextSha256,
    certificateSha256,
  };
}
