/**
 * Standalone, fail-closed ground quantifier instantiation checker (`P1.1` / `FB2-11`, `A2-14`).
 *
 * Given a universally quantified SMT-LIB formula `(forall ((x1 S1) ... (xk Sk)) body)`
 * and a producer-supplied list of ground term substitutions `{ x1 -> t1, ..., xk -> tk }`:
 *   1. Parses the quantified formula and every ground term with a strict full-consumption
 *      S-expression parser (rejecting trailing tokens, unclosed parens, or malformed atoms).
 *   2. Verifies every substitution binds ALL and ONLY the quantified variables (no missing,
 *      no extra, no duplicate binders).
 *   3. Verifies every supplied term is strictly ground with respect to all quantified binders
 *      and contains no nested `forall`/`exists`/`let` shadow injections.
 *   4. Performs capture-avoiding substitution and emits the canonical SMT-LIB ground
 *      conjunction + SHA-256 digest (`ground_conjunction_sha256`).
 */
import { createHash } from "node:crypto";

export type SExpr =
  | { readonly kind: "atom"; readonly value: string }
  | { readonly kind: "list"; readonly items: readonly SExpr[] };

export type GroundSubstitution = Readonly<Record<string, string>>;

export type VerifiedGroundInstantiation =
  | {
      readonly ok: true;
      readonly bound_vars: readonly string[];
      readonly instance_count: number;
      readonly ground_assertions: readonly string[];
      readonly ground_conjunction_smt2: string;
      readonly ground_conjunction_sha256: string;
    }
  | {
      readonly ok: false;
      readonly code:
        | "malformed-sexpr"
        | "not-universal-quantifier"
        | "invalid-binders"
        | "empty-instances"
        | "missing-binding"
        | "unexpected-binding"
        | "non-ground-term"
        | "nested-quantifier-disallowed";
      readonly message: string;
    };

const HEX_LITERAL_RE = /^#x[0-9a-fA-F]+$/;
const BIN_LITERAL_RE = /^#b[01]+$/;
const NUMERAL_OR_DECIMAL_RE = /^(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$/;
const SIMPLE_SYMBOL_RE = /^[A-Za-z~!@$%^&*+=<>.?/_-][A-Za-z0-9~!@$%^&*+=<>.?/_-]*$/;
const KEYWORD_RE = /^:[A-Za-z0-9~!@$%^&*+=<>.?/_-]+$/;

function isValidSmtAtom(tok: string): boolean {
  if (tok.startsWith("#")) {
    return HEX_LITERAL_RE.test(tok) || BIN_LITERAL_RE.test(tok);
  }
  if (tok.startsWith(":")) {
    return KEYWORD_RE.test(tok);
  }
  const first = tok.charCodeAt(0);
  if (first >= 48 && first <= 57) {
    return NUMERAL_OR_DECIMAL_RE.test(tok);
  }
  return SIMPLE_SYMBOL_RE.test(tok);
}

function tokenizeSExpr(src: string): string[] | null {
  const out: string[] = [];
  let i = 0;
  while (i < src.length) {
    const ch = src[i]!;
    if (ch === " " || ch === "\t" || ch === "\n" || ch === "\r") {
      i += 1;
      continue;
    }
    if (ch === ";") {
      while (i < src.length && src[i] !== "\n") i += 1;
      continue;
    }
    if (ch === "(" || ch === ")") {
      out.push(ch);
      i += 1;
      continue;
    }
    if (ch === "|" || ch === '"') {
      // Quoted SMT-LIB symbols/strings rejected in minimal strict kernel to prevent ambiguity.
      return null;
    }
    let end = i + 1;
    while (end < src.length) {
      const c = src[end]!;
      if (c === " " || c === "\t" || c === "\n" || c === "\r" || c === "(" || c === ")" || c === ";") {
        break;
      }
      if (c === "|" || c === '"') return null;
      end += 1;
    }
    const atom = src.slice(i, end);
    if (!isValidSmtAtom(atom)) return null;
    out.push(atom);
    i = end;
  }
  return out;
}

export function parseStrictSExpr(src: string): SExpr | null {
  const tokens = tokenizeSExpr(src);
  if (tokens === null || tokens.length === 0) return null;
  let pos = 0;

  function parseOne(depth: number): SExpr | null {
    if (depth > 128 || pos >= tokens!.length) return null;
    const tok = tokens![pos]!;
    if (tok === ")") return null;
    if (tok === "(") {
      pos += 1;
      const items: SExpr[] = [];
      while (pos < tokens!.length && tokens![pos] !== ")") {
        const child = parseOne(depth + 1);
        if (child === null) return null;
        items.push(child);
      }
      if (pos >= tokens!.length || tokens![pos] !== ")") return null;
      pos += 1;
      return { kind: "list", items };
    }
    pos += 1;
    return { kind: "atom", value: tok };
  }

  const root = parseOne(0);
  if (root === null || pos !== tokens.length) return null;
  return root;
}

export function formatSExpr(expr: SExpr): string {
  if (expr.kind === "atom") return expr.value;
  return "(" + expr.items.map(formatSExpr).join(" ") + ")";
}

function containsQuantifierOrLet(expr: SExpr): boolean {
  if (expr.kind === "atom") {
    return (
      expr.value === "forall" ||
      expr.value === "exists" ||
      expr.value === "let" ||
      expr.value === "match" ||
      expr.value === "lambda"
    );
  }
  for (let i = 0; i < expr.items.length; i++) {
    if (containsQuantifierOrLet(expr.items[i]!)) return true;
  }
  return false;
}

function containsAnySymbol(expr: SExpr, forbidden: ReadonlySet<string>): string | null {
  if (expr.kind === "atom") {
    return forbidden.has(expr.value) ? expr.value : null;
  }
  for (let i = 0; i < expr.items.length; i++) {
    const hit = containsAnySymbol(expr.items[i]!, forbidden);
    if (hit !== null) return hit;
  }
  return null;
}

function substituteSExpr(expr: SExpr, env: ReadonlyMap<string, SExpr>): SExpr {
  if (expr.kind === "atom") {
    const repl = env.get(expr.value);
    return repl !== undefined ? repl : expr;
  }
  const next: SExpr[] = [];
  for (let i = 0; i < expr.items.length; i++) {
    next.push(substituteSExpr(expr.items[i]!, env));
  }
  return { kind: "list", items: next };
}

const VALID_VAR_RE = /^[A-Za-z_][A-Za-z0-9_.-]*$/;

export function verifyGroundInstantiations(
  quantifiedFormulaSmt2: string,
  instances: readonly GroundSubstitution[],
  freeVariableBlacklist: readonly string[] = [],
): VerifiedGroundInstantiation {
  const root = parseStrictSExpr(quantifiedFormulaSmt2);
  if (root === null) {
    return { ok: false, code: "malformed-sexpr", message: "quantified formula failed strict S-expression parsing" };
  }
  if (root.kind !== "list" || root.items.length !== 3 || root.items[0]!.kind !== "atom" || root.items[0]!.value !== "forall") {
    return {
      ok: false,
      code: "not-universal-quantifier",
      message: "formula must have exact shape (forall ((x1 S1) ...) body)",
    };
  }
  const binderList = root.items[1]!;
  const body = root.items[2]!;
  if (binderList.kind !== "list" || binderList.items.length === 0) {
    return { ok: false, code: "invalid-binders", message: "forall binder list must be non-empty" };
  }
  if (containsQuantifierOrLet(body)) {
    return {
      ok: false,
      code: "nested-quantifier-disallowed",
      message: "nested quantifiers or let-binders inside certified ground instantiation body are refused",
    };
  }

  const boundVars: string[] = [];
  const boundSet = new Set<string>();
  for (let i = 0; i < binderList.items.length; i++) {
    const pair = binderList.items[i]!;
    if (pair.kind !== "list" || pair.items.length !== 2 || pair.items[0]!.kind !== "atom") {
      return { ok: false, code: "invalid-binders", message: `binder #${String(i)} must be (var Sort)` };
    }
    const vName = pair.items[0]!.value;
    if (!VALID_VAR_RE.test(vName) || boundSet.has(vName)) {
      return { ok: false, code: "invalid-binders", message: `invalid or duplicate binder name '${vName}'` };
    }
    boundVars.push(vName);
    boundSet.add(vName);
  }

  if (instances.length === 0) {
    return { ok: false, code: "empty-instances", message: "producer supplied zero ground instances" };
  }

  const forbiddenInTerm = new Set<string>(boundVars);
  for (let i = 0; i < freeVariableBlacklist.length; i++) {
    forbiddenInTerm.add(freeVariableBlacklist[i]!);
  }

  const assertions: string[] = [];
  for (let idx = 0; idx < instances.length; idx++) {
    const sub = instances[idx]!;
    const keys = Object.keys(sub);
    for (let k = 0; k < keys.length; k++) {
      if (!boundSet.has(keys[k]!)) {
        return {
          ok: false,
          code: "unexpected-binding",
          message: `instance #${String(idx)} binds undeclared variable '${keys[k]!}'`,
        };
      }
    }
    const env = new Map<string, SExpr>();
    for (let b = 0; b < boundVars.length; b++) {
      const vName = boundVars[b]!;
      const rawTerm = sub[vName];
      if (typeof rawTerm !== "string" || rawTerm.trim().length === 0) {
        return {
          ok: false,
          code: "missing-binding",
          message: `instance #${String(idx)} is missing ground term for binder '${vName}'`,
        };
      }
      const parsedTerm = parseStrictSExpr(rawTerm);
      if (parsedTerm === null) {
        return {
          ok: false,
          code: "malformed-sexpr",
          message: `instance #${String(idx)} term for '${vName}' failed strict S-expression parsing`,
        };
      }
      if (containsQuantifierOrLet(parsedTerm)) {
        return {
          ok: false,
          code: "nested-quantifier-disallowed",
          message: `instance #${String(idx)} term for '${vName}' contains quantifier or let`,
        };
      }
      const badSym = containsAnySymbol(parsedTerm, forbiddenInTerm);
      if (badSym !== null) {
        return {
          ok: false,
          code: "non-ground-term",
          message: `instance #${String(idx)} term for '${vName}' references non-ground variable '${badSym}'`,
        };
      }
      env.set(vName, parsedTerm);
    }

    const instantiated = substituteSExpr(body, env);
    assertions.push(`(assert ${formatSExpr(instantiated)})`);
  }

  const conjunction = assertions.join("\n") + "\n";
  const digest = createHash("sha256").update(conjunction, "utf8").digest("hex");
  return {
    ok: true,
    bound_vars: boundVars,
    instance_count: assertions.length,
    ground_assertions: assertions,
    ground_conjunction_smt2: conjunction,
    ground_conjunction_sha256: digest,
  };
}
