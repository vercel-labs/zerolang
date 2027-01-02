/**
 * Standalone SMT-LIB2 reduction checker for `--experimental=prove` (Gate 0).
 *
 * Intentionally independent of `smt-x64.ts` and `smt-wasm32.ts`: parses raw SMT-LIB2
 * scripts directly and checks that a reduced or split part sequence `P_1 .. P_m`
 * mathematically implies the original proof VC `V` before any part verdict is trusted.
 *
 * Enforced reduction rules (fail-closed):
 * 1. Only safe declaration/assertion commands are admitted (`set-logic`, `set-option`,
 *    `declare-const`, `declare-fun`, `define-fun`, `assert`, final `check-sat`).
 * 2. Every symbol already declared in `V` keeps its verbatim signature in every `P_i`.
 * 3. Every non-goal hypothesis in each `P_i` is one of:
 *    - a verbatim hypothesis from `V` (or direct top-level conjunct of a verbatim `(and ...)`
 *      hypothesis in `V`),
 *    - a verbatim ground instantiation of a positive top-level `(forall ...)` hypothesis in `V`
 *      (either `(let ((v t) ...) body)` or capture-avoiding direct substitution),
 *    - an earlier proved part's goal `G_j` (`j < i`, or direct top-level conjunct of `G_j`), or
 *    - a single acyclic conservative definition of a fresh symbol not declared in `V`
 *      (`(= fresh expr)` / `(= expr fresh)` or `(define-fun fresh ...)`).
 * 4. Every top-level conjunct of `V`'s goal `G` is proved by some part goal `G_i`.
 *
 * Uses zero `BigInt`, iterative S-expression parsing, and erasable TypeScript so Node 24
 * and `scriptc --strict` share identical behavior.
 */

export type SExpr =
  | { kind: "atom"; text: string }
  | { kind: "list"; items: SExpr[] };

export type ParseSmtResult =
  | { ok: true; forms: SExpr[] }
  | { ok: false; code: string; message: string };

export type ReductionCheckResult =
  | {
      ok: true;
      partCount: number;
      originalGoalConjuncts: number;
      provedGoalCount: number;
      instantiationsChecked: number;
      freshDefsChecked: number;
      chainedGoalsUsed: number;
    }
  | {
      ok: false;
      code: string;
      message: string;
      partIndex: number | null;
    };

const MAX_SEXPR_DEPTH = 512;
const MAX_SEXPR_NODES = 250_000;
const MAX_CANON_DEPTH = 512;
const MAX_CANON_STEPS = 40_000_000;
const MAX_CANON_TREE_NODES = 65_536;
const MAX_CANON_INTERNED_NODES = 1_000_000;
const MAX_CANON_LIN_TERMS = 1024;

const ALLOWED_COMMANDS = new Set<string>([
  "set-logic",
  "set-option",
  "declare-const",
  "declare-fun",
  "define-fun",
  "assert",
  "check-sat",
]);

const SMT_BUILTINS = new Set<string>([
  "true",
  "false",
  "not",
  "and",
  "or",
  "xor",
  "=>",
  "=",
  "distinct",
  "ite",
  "let",
  "forall",
  "exists",
  "!",
  "_",
  "as",
  "Bool",
  "Int",
  "Real",
  "BitVec",
  "Array",
  "select",
  "store",
  "const",
  "bvadd",
  "bvsub",
  "bvmul",
  "bvudiv",
  "bvurem",
  "bvsdiv",
  "bvsrem",
  "bvsmod",
  "bvand",
  "bvor",
  "bvxor",
  "bvnot",
  "bvneg",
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
  "concat",
  "extract",
  "zero_extend",
  "sign_extend",
  "rotate_left",
  "rotate_right",
  "repeat",
  "+",
  "-",
  "*",
  "div",
  "mod",
  "abs",
  "<",
  "<=",
  ">",
  ">=",
  ":pattern",
  ":named",
  ":weight",
  // SMT-LIB2 FloatingPoint theory builtins
  "FloatingPoint",
  "RoundingMode",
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
  "fp",
  "to_fp",
  "to_fp_unsigned",
  "fp.abs",
  "fp.neg",
  "fp.add",
  "fp.sub",
  "fp.mul",
  "fp.div",
  "fp.fma",
  "fp.sqrt",
  "fp.rem",
  "fp.roundToIntegral",
  "fp.min",
  "fp.max",
  "fp.leq",
  "fp.lt",
  "fp.geq",
  "fp.gt",
  "fp.eq",
  "fp.isNormal",
  "fp.isSubnormal",
  "fp.isZero",
  "fp.isInfinite",
  "fp.isNaN",
  "fp.isNegative",
  "fp.isPositive",
  "fp.to_ubv",
  "fp.to_sbv",
  "fp.to_real",
  "fp.to_ieee_bv",
  "+oo",
  "-oo",
  "+zero",
  "-zero",
  "NaN",
]);

function isWs(c: number): boolean {
  return c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d;
}

function isSimpleSmtSymbol(s: string): boolean {
  if (s.length === 0) return false;
  const c0 = s.charCodeAt(0);
  // Simple symbols cannot start with a digit
  if (c0 >= 0x30 && c0 <= 0x39) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    const ok =
      (c >= 0x41 && c <= 0x5a) ||
      (c >= 0x61 && c <= 0x7a) ||
      (c >= 0x30 && c <= 0x39) ||
      c === 0x7e || c === 0x21 || c === 0x40 || c === 0x24 || c === 0x25 ||
      c === 0x5e || c === 0x26 || c === 0x2a || c === 0x5f || c === 0x2d ||
      c === 0x2b || c === 0x3d || c === 0x3c || c === 0x3e || c === 0x2e ||
      c === 0x3f || c === 0x2f;
    if (!ok) return false;
  }
  return true;
}

/**
 * SMT-LIB2 §3.1 canonicalization: `|sym|` denotes the exact same symbol as `sym`
 * whenever `sym` is a simple symbol, preventing quoted-alias smuggling.
 */
function canonicalizeQuotedAtom(rawQuoted: string): string {
  const inner = rawQuoted.slice(1, rawQuoted.length - 1);
  return isSimpleSmtSymbol(inner) ? inner : rawQuoted;
}

function isAtomStop(c: number): boolean {
  return isWs(c) || c === 0x28 || c === 0x29 || c === 0x3b;
}

/**
 * Iterative SMT-LIB2 S-expression parser with strict depth and node caps.
 */
export function parseSmtScript(text: string): ParseSmtResult {
  const n = text.length;
  let pos = 0;
  let nodeCount = 0;
  const root: SExpr[] = [];
  const stack: SExpr[][] = [root];

  while (pos < n) {
    const c = text.charCodeAt(pos);
    if (isWs(c)) {
      pos += 1;
      continue;
    }
    if (c === 0x3b) {
      // ';' line comment
      while (pos < n && text.charCodeAt(pos) !== 0x0a) pos += 1;
      continue;
    }
    if (c === 0x28) {
      // '('
      if (stack.length >= MAX_SEXPR_DEPTH) {
        return { ok: false, code: "reduction-parse-error", message: "SMT-LIB2 nesting depth limit exceeded" };
      }
      nodeCount += 1;
      if (nodeCount > MAX_SEXPR_NODES) {
        return { ok: false, code: "reduction-parse-error", message: "SMT-LIB2 node limit exceeded" };
      }
      const listNode: SExpr = { kind: "list", items: [] };
      const top = stack[stack.length - 1] as SExpr[];
      top.push(listNode);
      stack.push(listNode.items);
      pos += 1;
      continue;
    }
    if (c === 0x29) {
      // ')'
      if (stack.length <= 1) {
        return { ok: false, code: "reduction-parse-error", message: "unmatched ')' in SMT-LIB2 input" };
      }
      stack.pop();
      pos += 1;
      continue;
    }
    if (c === 0x7c) {
      // '|...|' quoted symbol
      const start = pos;
      pos += 1;
      while (pos < n && text.charCodeAt(pos) !== 0x7c) {
        if (text.charCodeAt(pos) === 0x5c) {
          return { ok: false, code: "reduction-parse-error", message: "backslash inside quoted SMT-LIB2 symbol" };
        }
        pos += 1;
      }
      if (pos >= n) {
        return { ok: false, code: "reduction-parse-error", message: "unterminated quoted SMT-LIB2 symbol" };
      }
      pos += 1;
      nodeCount += 1;
      if (nodeCount > MAX_SEXPR_NODES) {
        return { ok: false, code: "reduction-parse-error", message: "SMT-LIB2 node limit exceeded" };
      }
      const rawQuoted = text.slice(start, pos);
      (stack[stack.length - 1] as SExpr[]).push({ kind: "atom", text: canonicalizeQuotedAtom(rawQuoted) });
      continue;
    }
    if (c === 0x22) {
      // '"..."' string literal
      const start = pos;
      pos += 1;
      let closed = false;
      while (pos < n) {
        if (text.charCodeAt(pos) === 0x22) {
          if (pos + 1 < n && text.charCodeAt(pos + 1) === 0x22) {
            pos += 2;
            continue;
          }
          pos += 1;
          closed = true;
          break;
        }
        pos += 1;
      }
      if (!closed) {
        return { ok: false, code: "reduction-parse-error", message: "unterminated SMT-LIB2 string literal" };
      }
      nodeCount += 1;
      if (nodeCount > MAX_SEXPR_NODES) {
        return { ok: false, code: "reduction-parse-error", message: "SMT-LIB2 node limit exceeded" };
      }
      (stack[stack.length - 1] as SExpr[]).push({ kind: "atom", text: text.slice(start, pos) });
      continue;
    }
    const start = pos;
    while (pos < n && !isAtomStop(text.charCodeAt(pos))) pos += 1;
    nodeCount += 1;
    if (nodeCount > MAX_SEXPR_NODES) {
      return { ok: false, code: "reduction-parse-error", message: "SMT-LIB2 node limit exceeded" };
    }
    (stack[stack.length - 1] as SExpr[]).push({ kind: "atom", text: text.slice(start, pos) });
  }

  if (stack.length !== 1) {
    return { ok: false, code: "reduction-parse-error", message: "unclosed '(' in SMT-LIB2 input" };
  }
  return { ok: true, forms: root };
}

/**
 * Deterministic canonical S-expression serialization (whitespace-normalized).
 */
export function sexprKey(node: SExpr): string {
  if (node.kind === "atom") return node.text;
  const parts: string[] = [];
  for (let i = 0; i < node.items.length; i++) {
    parts.push(sexprKey(node.items[i] as SExpr));
  }
  return "(" + parts.join(" ") + ")";
}

export function sexprEquals(a: SExpr, b: SExpr): boolean {
  if (a.kind !== b.kind) return false;
  if (a.kind === "atom") return a.text === (b as { kind: "atom"; text: string }).text;
  const bItems = (b as { kind: "list"; items: SExpr[] }).items;
  if (a.items.length !== bItems.length) return false;
  for (let i = 0; i < a.items.length; i++) {
    if (!sexprEquals(a.items[i] as SExpr, bItems[i] as SExpr)) return false;
  }
  return true;
}

function isAtom(node: SExpr | undefined, text?: string): node is { kind: "atom"; text: string } {
  if (node === undefined || node.kind !== "atom") return false;
  return text === undefined ? true : node.text === text;
}

function isList(node: SExpr | undefined): node is { kind: "list"; items: SExpr[] } {
  return node !== undefined && node.kind === "list";
}

function isSmtLiteralOrKeyword(tok: string): boolean {
  if (tok.length === 0) return false;
  const c0 = tok.charCodeAt(0);
  if (c0 >= 0x30 && c0 <= 0x39) return true; // numeral / decimal
  if (tok.startsWith("#x") || tok.startsWith("#b") || tok.startsWith(":") || tok.startsWith('"')) return true;
  return false;
}

/**
 * Collects all free symbol names referenced by `expr` (excluding SMT builtins, literals,
 * and locally bound variables from `let`, `forall`, and `exists`).
 */
function collectFreeSymbols(expr: SExpr, bound: Set<string>, out: Set<string>): void {
  if (expr.kind === "atom") {
    const t = expr.text;
    if (!bound.has(t) && !SMT_BUILTINS.has(t) && !isSmtLiteralOrKeyword(t)) {
      out.add(t);
    }
    return;
  }
  const items = expr.items;
  if (items.length === 0) return;
  const head = items[0] as SExpr;
  if (isAtom(head, "let") && items.length === 3 && isList(items[1])) {
    const nextBound = new Set<string>(bound);
    const bindings = items[1].items;
    for (let i = 0; i < bindings.length; i++) {
      const b = bindings[i] as SExpr;
      if (isList(b) && b.items.length === 2 && isAtom(b.items[0])) {
        collectFreeSymbols(b.items[1] as SExpr, bound, out);
        nextBound.add(b.items[0].text);
      }
    }
    collectFreeSymbols(items[2] as SExpr, nextBound, out);
    return;
  }
  if ((isAtom(head, "forall") || isAtom(head, "exists")) && items.length === 3 && isList(items[1])) {
    const nextBound = new Set<string>(bound);
    const vars = items[1].items;
    for (let i = 0; i < vars.length; i++) {
      const v = vars[i] as SExpr;
      if (isList(v) && v.items.length === 2 && isAtom(v.items[0])) {
        nextBound.add(v.items[0].text);
      }
    }
    collectFreeSymbols(items[2] as SExpr, nextBound, out);
    return;
  }
  if (isAtom(head, "!") && items.length >= 2) {
    // Strip attributes (`:pattern`, `:named`, etc.) from free-symbol scan of the main term
    collectFreeSymbols(items[1] as SExpr, bound, out);
    return;
  }
  if (isAtom(head, "_") && items.length >= 2) {
    // Indexed operator such as `(_ extract 7 0)` or `(_ zero_extend 56)`
    return;
  }
  for (let i = 0; i < items.length; i++) {
    collectFreeSymbols(items[i] as SExpr, bound, out);
  }
}

function stripAnnotation(expr: SExpr): SExpr {
  let cur = expr;
  while (isList(cur) && cur.items.length >= 2 && isAtom(cur.items[0], "!")) {
    cur = cur.items[1] as SExpr;
  }
  return cur;
}

type ForallTemplate = {
  vars: string[];
  varSorts: string[];
  body: SExpr;
};

type SortSig = {
  paramSorts: string[];
  retSort: string;
};

type ExtractedDecl = {
  kind: "declare-const" | "declare-fun" | "define-fun";
  name: string;
  sigKey: string;
  paramSorts: string[];
  retSort: string;
  defineParams?: string[];
  defineBody?: SExpr;
};

type ExtractedVc = {
  decls: Map<string, ExtractedDecl>;
  declOrder: ExtractedDecl[];
  hypotheses: SExpr[];
  goal: SExpr;
};

function extractProofVc(
  smt2: string,
  label: string,
  partIndex: number | null,
): { ok: true; vc: ExtractedVc } | { ok: false; code: string; message: string; partIndex: number | null } {
  const parsed = parseSmtScript(smt2);
  if (!parsed.ok) {
    return { ok: false, code: parsed.code, message: `${label}: ${parsed.message}`, partIndex };
  }
  const forms = parsed.forms;
  if (forms.length === 0) {
    return { ok: false, code: "reduction-parse-error", message: `${label}: empty SMT-LIB2 script`, partIndex };
  }

  const decls = new Map<string, ExtractedDecl>();
  const declOrder: ExtractedDecl[] = [];
  const assertions: SExpr[] = [];
  let sawCheckSat = false;

  for (let i = 0; i < forms.length; i++) {
    const form = forms[i] as SExpr;
    if (!isList(form) || form.items.length === 0 || !isAtom(form.items[0])) {
      return { ok: false, code: "reduction-parse-error", message: `${label}: malformed top-level command at index ${String(i)}`, partIndex };
    }
    const cmd = form.items[0].text;
    if (!ALLOWED_COMMANDS.has(cmd)) {
      return { ok: false, code: "reduction-disallowed-command", message: `${label}: disallowed SMT-LIB2 command '${cmd}'`, partIndex };
    }
    if (sawCheckSat) {
      return { ok: false, code: "reduction-disallowed-command", message: `${label}: unexpected command '${cmd}' after (check-sat)`, partIndex };
    }
    if (cmd === "check-sat") {
      if (form.items.length !== 1) {
        return { ok: false, code: "reduction-parse-error", message: `${label}: (check-sat) takes no arguments`, partIndex };
      }
      sawCheckSat = true;
      continue;
    }
    if (cmd === "set-logic") {
      if (form.items.length !== 2 || !isAtom(form.items[1])) {
        return { ok: false, code: "reduction-parse-error", message: `${label}: malformed set-logic`, partIndex };
      }
      continue;
    }
    if (cmd === "set-option") {
      if (form.items.length !== 3 || !isAtom(form.items[1]) || !isAtom(form.items[2])) {
        return { ok: false, code: "reduction-disallowed-command", message: `${label}: malformed set-option`, partIndex };
      }
      const optKey = form.items[1].text;
      const optVal = form.items[2].text;
      const optOk =
        (optKey === ":produce-models" && optVal === "false") ||
        optKey === ":rlimit" ||
        optKey === ":random-seed";
      if (!optOk) {
        return { ok: false, code: "reduction-disallowed-command", message: `${label}: disallowed set-option '${optKey}'`, partIndex };
      }
      continue;
    }
    if (cmd === "declare-const") {
      if (form.items.length !== 3 || !isAtom(form.items[1])) {
        return { ok: false, code: "reduction-parse-error", message: `${label}: malformed declare-const`, partIndex };
      }
      const name = form.items[1].text;
      if (decls.has(name)) {
        return { ok: false, code: "reduction-decl-mismatch", message: `${label}: duplicate declaration '${name}'`, partIndex };
      }
      const d: ExtractedDecl = {
        kind: "declare-const",
        name,
        sigKey: sexprKey(form),
        paramSorts: [],
        retSort: sexprKey(form.items[2] as SExpr),
      };
      decls.set(name, d);
      declOrder.push(d);
      continue;
    }
    if (cmd === "declare-fun") {
      if (form.items.length !== 4 || !isAtom(form.items[1]) || !isList(form.items[2])) {
        return { ok: false, code: "reduction-parse-error", message: `${label}: malformed declare-fun`, partIndex };
      }
      const name = form.items[1].text;
      if (decls.has(name)) {
        return { ok: false, code: "reduction-decl-mismatch", message: `${label}: duplicate declaration '${name}'`, partIndex };
      }
      const pSorts: string[] = [];
      for (let k = 0; k < form.items[2].items.length; k++) {
        pSorts.push(sexprKey(form.items[2].items[k] as SExpr));
      }
      const d: ExtractedDecl = {
        kind: "declare-fun",
        name,
        sigKey: sexprKey(form),
        paramSorts: pSorts,
        retSort: sexprKey(form.items[3] as SExpr),
      };
      decls.set(name, d);
      declOrder.push(d);
      continue;
    }
    if (cmd === "define-fun") {
      if (form.items.length !== 5 || !isAtom(form.items[1]) || !isList(form.items[2])) {
        return { ok: false, code: "reduction-parse-error", message: `${label}: malformed define-fun`, partIndex };
      }
      const name = form.items[1].text;
      if (decls.has(name)) {
        return { ok: false, code: "reduction-decl-mismatch", message: `${label}: duplicate definition '${name}'`, partIndex };
      }
      const params: string[] = [];
      const pSorts: string[] = [];
      const pItems = form.items[2].items;
      for (let k = 0; k < pItems.length; k++) {
        const p = pItems[k] as SExpr;
        if (!isList(p) || p.items.length !== 2 || !isAtom(p.items[0])) {
          return { ok: false, code: "reduction-parse-error", message: `${label}: malformed define-fun parameter in '${name}'`, partIndex };
        }
        params.push(p.items[0].text);
        pSorts.push(sexprKey(p.items[1] as SExpr));
      }
      const d: ExtractedDecl = {
        kind: "define-fun",
        name,
        sigKey: sexprKey(form),
        paramSorts: pSorts,
        retSort: sexprKey(form.items[3] as SExpr),
        defineParams: params,
        defineBody: form.items[4] as SExpr,
      };
      decls.set(name, d);
      declOrder.push(d);
      continue;
    }
    if (cmd === "assert") {
      if (form.items.length !== 2) {
        return { ok: false, code: "reduction-parse-error", message: `${label}: malformed assert`, partIndex };
      }
      assertions.push(form.items[1] as SExpr);
    }
  }

  if (!sawCheckSat) {
    return { ok: false, code: "reduction-parse-error", message: `${label}: missing final (check-sat)`, partIndex };
  }
  if (assertions.length === 0) {
    return { ok: false, code: "reduction-missing-negated-goal", message: `${label}: no assertions found`, partIndex };
  }
  const last = assertions[assertions.length - 1] as SExpr;
  if (!isList(last) || last.items.length !== 2 || !isAtom(last.items[0], "not")) {
    return {
      ok: false,
      code: "reduction-missing-negated-goal",
      message: `${label}: final assertion must be negated goal (assert (not G))`,
      partIndex,
    };
  }
  const hypotheses = assertions.slice(0, assertions.length - 1);
  return { ok: true, vc: { decls, declOrder, hypotheses, goal: last.items[1] as SExpr } };
}

function flattenAndConjuncts(expr: SExpr, out: SExpr[]): void {
  if (isList(expr) && expr.items.length >= 2 && isAtom(expr.items[0], "and")) {
    for (let i = 1; i < expr.items.length; i++) {
      flattenAndConjuncts(expr.items[i] as SExpr, out);
    }
    return;
  }
  out.push(expr);
}

function allSymbolsInScope(expr: SExpr, allowed: Set<string>): boolean {
  const free = new Set<string>();
  collectFreeSymbols(expr, new Set<string>(), free);
  for (const sym of free) {
    if (!allowed.has(sym)) return false;
  }
  return true;
}

function parseBvWidth(sortKey: string): number | null {
  if (!sortKey.startsWith("(_ BitVec ") || !sortKey.endsWith(")")) return null;
  const numStr = sortKey.slice("(_ BitVec ".length, sortKey.length - 1);
  if (!/^[1-9][0-9]*$/.test(numStr)) return null;
  const w = Number(numStr);
  return Number.isSafeInteger(w) && w > 0 ? w : null;
}

function parseArraySort(sortKey: string): { idxSort: string; elemSort: string } | null {
  if (!sortKey.startsWith("(Array ") || !sortKey.endsWith(")")) return null;
  const parsed = parseSmtScript(sortKey);
  if (!parsed.ok || parsed.forms.length !== 1) return null;
  const f = parsed.forms[0] as SExpr;
  if (!isList(f) || f.items.length !== 3 || !isAtom(f.items[0], "Array")) return null;
  return { idxSort: sexprKey(f.items[1] as SExpr), elemSort: sexprKey(f.items[2] as SExpr) };
}

/**
 * Exact fail-closed SMT-LIB2 sort inference for checking quantifier-instantiation terms.
 * Returns canonical sort key (e.g. `"Bool"`, `"Int"`, `"(_ BitVec 64)"`) or `null` if
 * any operand sort is unknown or mismatched.
 */
function inferSmtSort(
  expr: SExpr,
  sortEnv: Map<string, SortSig>,
  localSorts: Map<string, string>,
): string | null {
  if (expr.kind === "atom") {
    const t = expr.text;
    if (t === "true" || t === "false") return "Bool";
    if (t.startsWith("#x") && t.length > 2 && /^#x[0-9a-fA-F]+$/.test(t)) {
      return "(_ BitVec " + String((t.length - 2) * 4) + ")";
    }
    if (t.startsWith("#b") && t.length > 2 && /^#b[01]+$/.test(t)) {
      return "(_ BitVec " + String(t.length - 2) + ")";
    }
    if (/^[0-9]+$/.test(t)) return "Int";
    const loc = localSorts.get(t);
    if (loc !== undefined) return loc;
    const sig = sortEnv.get(t);
    if (sig !== undefined && sig.paramSorts.length === 0) return sig.retSort;
    return null;
  }

  const items = expr.items;
  if (items.length === 0) return null;
  const head = items[0] as SExpr;

  if (isAtom(head, "!") && items.length >= 2) {
    return inferSmtSort(items[1] as SExpr, sortEnv, localSorts);
  }
  if (isAtom(head, "let") && items.length === 3 && isList(items[1])) {
    const nextLoc = new Map<string, string>(localSorts);
    for (let i = 0; i < items[1].items.length; i++) {
      const b = items[1].items[i] as SExpr;
      if (!isList(b) || b.items.length !== 2 || !isAtom(b.items[0])) return null;
      const bs = inferSmtSort(b.items[1] as SExpr, sortEnv, localSorts);
      if (bs === null) return null;
      nextLoc.set(b.items[0].text, bs);
    }
    return inferSmtSort(items[2] as SExpr, sortEnv, nextLoc);
  }
  if ((isAtom(head, "forall") || isAtom(head, "exists")) && items.length === 3 && isList(items[1])) {
    const nextLoc = new Map<string, string>(localSorts);
    for (let i = 0; i < items[1].items.length; i++) {
      const v = items[1].items[i] as SExpr;
      if (!isList(v) || v.items.length !== 2 || !isAtom(v.items[0])) return null;
      nextLoc.set(v.items[0].text, sexprKey(v.items[1] as SExpr));
    }
    return inferSmtSort(items[2] as SExpr, sortEnv, nextLoc) === "Bool" ? "Bool" : null;
  }

  // Indexed operators: `((_ extract hi lo) x)`, `((_ zero_extend k) x)`, `((_ sign_extend k) x)`, `((_ repeat n) x)`
  if (isList(head) && head.items.length >= 3 && isAtom(head.items[0], "_") && isAtom(head.items[1])) {
    const op = head.items[1].text;
    if (op === "extract" && head.items.length === 4 && items.length === 2 && isAtom(head.items[2]) && isAtom(head.items[3])) {
      const hi = Number(head.items[2].text);
      const lo = Number(head.items[3].text);
      const argS = inferSmtSort(items[1] as SExpr, sortEnv, localSorts);
      const w = argS === null ? null : parseBvWidth(argS);
      if (w === null || !Number.isInteger(hi) || !Number.isInteger(lo) || lo < 0 || hi < lo || hi >= w) return null;
      return "(_ BitVec " + String(hi - lo + 1) + ")";
    }
    if ((op === "zero_extend" || op === "sign_extend") && head.items.length === 3 && items.length === 2 && isAtom(head.items[2])) {
      const ext = Number(head.items[2].text);
      const argS = inferSmtSort(items[1] as SExpr, sortEnv, localSorts);
      const w = argS === null ? null : parseBvWidth(argS);
      if (w === null || !Number.isInteger(ext) || ext < 0) return null;
      return "(_ BitVec " + String(w + ext) + ")";
    }
    if (op === "repeat" && head.items.length === 3 && items.length === 2 && isAtom(head.items[2])) {
      const rep = Number(head.items[2].text);
      const argS = inferSmtSort(items[1] as SExpr, sortEnv, localSorts);
      const w = argS === null ? null : parseBvWidth(argS);
      if (w === null || !Number.isInteger(rep) || rep < 1) return null;
      return "(_ BitVec " + String(w * rep) + ")";
    }
    if ((op === "rotate_left" || op === "rotate_right") && head.items.length === 3 && items.length === 2) {
      const argS = inferSmtSort(items[1] as SExpr, sortEnv, localSorts);
      return argS !== null && parseBvWidth(argS) !== null ? argS : null;
    }
    return null;
  }

  if (!isAtom(head)) return null;
  const op = head.text;

  if (op === "not" && items.length === 2) {
    return inferSmtSort(items[1] as SExpr, sortEnv, localSorts) === "Bool" ? "Bool" : null;
  }
  if ((op === "and" || op === "or" || op === "xor" || op === "=>") && items.length >= 2) {
    for (let i = 1; i < items.length; i++) {
      if (inferSmtSort(items[i] as SExpr, sortEnv, localSorts) !== "Bool") return null;
    }
    return "Bool";
  }
  if ((op === "=" || op === "distinct") && items.length >= 3) {
    const s0 = inferSmtSort(items[1] as SExpr, sortEnv, localSorts);
    if (s0 === null) return null;
    for (let i = 2; i < items.length; i++) {
      if (inferSmtSort(items[i] as SExpr, sortEnv, localSorts) !== s0) return null;
    }
    return "Bool";
  }
  if (op === "ite" && items.length === 4) {
    if (inferSmtSort(items[1] as SExpr, sortEnv, localSorts) !== "Bool") return null;
    const s1 = inferSmtSort(items[2] as SExpr, sortEnv, localSorts);
    const s2 = inferSmtSort(items[3] as SExpr, sortEnv, localSorts);
    return s1 !== null && s1 === s2 ? s1 : null;
  }
  if (op === "select" && items.length === 3) {
    const arrS = inferSmtSort(items[1] as SExpr, sortEnv, localSorts);
    const idxS = inferSmtSort(items[2] as SExpr, sortEnv, localSorts);
    const arr = arrS === null ? null : parseArraySort(arrS);
    return arr !== null && idxS === arr.idxSort ? arr.elemSort : null;
  }
  if (op === "store" && items.length === 4) {
    const arrS = inferSmtSort(items[1] as SExpr, sortEnv, localSorts);
    const idxS = inferSmtSort(items[2] as SExpr, sortEnv, localSorts);
    const valS = inferSmtSort(items[3] as SExpr, sortEnv, localSorts);
    const arr = arrS === null ? null : parseArraySort(arrS);
    return arr !== null && idxS === arr.idxSort && valS === arr.elemSort ? arrS : null;
  }
  if (op === "concat" && items.length >= 3) {
    let totalW = 0;
    for (let i = 1; i < items.length; i++) {
      const s = inferSmtSort(items[i] as SExpr, sortEnv, localSorts);
      const w = s === null ? null : parseBvWidth(s);
      if (w === null) return null;
      totalW += w;
    }
    return "(_ BitVec " + String(totalW) + ")";
  }
  if ((op === "bvnot" || op === "bvneg") && items.length === 2) {
    const s = inferSmtSort(items[1] as SExpr, sortEnv, localSorts);
    return s !== null && parseBvWidth(s) !== null ? s : null;
  }
  if (
    (op === "bvadd" || op === "bvsub" || op === "bvmul" || op === "bvudiv" || op === "bvurem" ||
      op === "bvsdiv" || op === "bvsrem" || op === "bvsmod" || op === "bvand" || op === "bvor" ||
      op === "bvxor" || op === "bvshl" || op === "bvlshr" || op === "bvashr") &&
    items.length >= 3
  ) {
    const s0 = inferSmtSort(items[1] as SExpr, sortEnv, localSorts);
    if (s0 === null || parseBvWidth(s0) === null) return null;
    for (let i = 2; i < items.length; i++) {
      if (inferSmtSort(items[i] as SExpr, sortEnv, localSorts) !== s0) return null;
    }
    return s0;
  }
  if (op === "bvcomp" && items.length === 3) {
    const s0 = inferSmtSort(items[1] as SExpr, sortEnv, localSorts);
    const s1 = inferSmtSort(items[2] as SExpr, sortEnv, localSorts);
    return s0 !== null && s0 === s1 && parseBvWidth(s0) !== null ? "(_ BitVec 1)" : null;
  }
  if (
    (op === "bvult" || op === "bvule" || op === "bvugt" || op === "bvuge" ||
      op === "bvslt" || op === "bvsle" || op === "bvsgt" || op === "bvsge") &&
    items.length === 3
  ) {
    const s0 = inferSmtSort(items[1] as SExpr, sortEnv, localSorts);
    const s1 = inferSmtSort(items[2] as SExpr, sortEnv, localSorts);
    return s0 !== null && s0 === s1 && parseBvWidth(s0) !== null ? "Bool" : null;
  }
  if ((op === "+" || op === "-" || op === "*" || op === "div" || op === "mod" || op === "abs") && items.length >= 2) {
    for (let i = 1; i < items.length; i++) {
      if (inferSmtSort(items[i] as SExpr, sortEnv, localSorts) !== "Int") return null;
    }
    return "Int";
  }
  if ((op === "<" || op === "<=" || op === ">" || op === ">=") && items.length === 3) {
    return inferSmtSort(items[1] as SExpr, sortEnv, localSorts) === "Int" &&
      inferSmtSort(items[2] as SExpr, sortEnv, localSorts) === "Int"
      ? "Bool"
      : null;
  }

  // Declared / defined function application
  const sig = sortEnv.get(op);
  if (sig !== undefined && sig.paramSorts.length === items.length - 1) {
    for (let i = 0; i < sig.paramSorts.length; i++) {
      if (inferSmtSort(items[i + 1] as SExpr, sortEnv, localSorts) !== sig.paramSorts[i]) return null;
    }
    return sig.retSort;
  }
  return null;
}

/**
 * Pattern-matches `candidate` against a `forall` template body `pattern` with bound variables
 * `boundVars`, ensuring every occurrence of each bound variable maps to the exact same
 * closed term and no inner binder captures free variables of a substituted term (even on
 * repeated occurrences).
 */
function matchForallSubstitution(
  pattern: SExpr,
  candidate: SExpr,
  boundVars: Set<string>,
  shadowed: Set<string>,
  subst: Map<string, SExpr>,
): boolean {
  if (pattern.kind === "atom") {
    if (boundVars.has(pattern.text) && !shadowed.has(pattern.text)) {
      // Prevent variable capture by any enclosing binder in `shadowed` on EVERY occurrence
      // (both the first and all repeated occurrences of `pattern.text`).
      if (shadowed.size > 0) {
        const freeInCand = new Set<string>();
        collectFreeSymbols(candidate, new Set<string>(), freeInCand);
        for (const s of shadowed) {
          if (freeInCand.has(s)) return false;
        }
      }
      const existing = subst.get(pattern.text);
      if (existing !== undefined) {
        return sexprEquals(existing, candidate);
      }
      subst.set(pattern.text, candidate);
      return true;
    }
    return candidate.kind === "atom" && candidate.text === pattern.text;
  }
  if (candidate.kind !== "list") return false;
  if (pattern.items.length !== candidate.items.length) return false;
  if (pattern.items.length === 0) return true;

  const pHead = pattern.items[0] as SExpr;
  if (isAtom(pHead, "let") && pattern.items.length === 3 && isList(pattern.items[1]) && isList(candidate.items[1])) {
    if (!isAtom(candidate.items[0], "let")) return false;
    const pBinds = pattern.items[1].items;
    const cBinds = candidate.items[1].items;
    if (pBinds.length !== cBinds.length) return false;
    const nextShadow = new Set<string>(shadowed);
    for (let i = 0; i < pBinds.length; i++) {
      const pb = pBinds[i] as SExpr;
      const cb = cBinds[i] as SExpr;
      if (!isList(pb) || !isList(cb) || pb.items.length !== 2 || cb.items.length !== 2) return false;
      if (!isAtom(pb.items[0]) || !isAtom(cb.items[0]) || pb.items[0].text !== cb.items[0].text) return false;
      if (!matchForallSubstitution(pb.items[1] as SExpr, cb.items[1] as SExpr, boundVars, shadowed, subst)) return false;
      nextShadow.add(pb.items[0].text);
    }
    return matchForallSubstitution(pattern.items[2] as SExpr, candidate.items[2] as SExpr, boundVars, nextShadow, subst);
  }

  if ((isAtom(pHead, "forall") || isAtom(pHead, "exists")) && pattern.items.length === 3 && isList(pattern.items[1]) && isList(candidate.items[1])) {
    if (!isAtom(candidate.items[0], pHead.text)) return false;
    const pVars = pattern.items[1].items;
    const cVars = candidate.items[1].items;
    if (pVars.length !== cVars.length) return false;
    const nextShadow = new Set<string>(shadowed);
    for (let i = 0; i < pVars.length; i++) {
      const pv = pVars[i] as SExpr;
      const cv = cVars[i] as SExpr;
      if (!sexprEquals(pv, cv)) return false;
      if (isList(pv) && pv.items.length === 2 && isAtom(pv.items[0])) {
        nextShadow.add(pv.items[0].text);
      }
    }
    return matchForallSubstitution(pattern.items[2] as SExpr, candidate.items[2] as SExpr, boundVars, nextShadow, subst);
  }

  for (let i = 0; i < pattern.items.length; i++) {
    if (!matchForallSubstitution(pattern.items[i] as SExpr, candidate.items[i] as SExpr, boundVars, shadowed, subst)) {
      return false;
    }
  }
  return true;
}

function matchesForallInstantiation(
  hyp: SExpr,
  foralls: readonly ForallTemplate[],
  allowedSymbols: Set<string>,
  sortEnv: Map<string, SortSig>,
): boolean {
  const emptyLocals = new Map<string, string>();
  for (let f = 0; f < foralls.length; f++) {
    const tmpl = foralls[f] as ForallTemplate;
    // Form A: `(let ((v1 t1) ... (vn tn)) body)` matching `(forall ((v1 S1) ...) body)`
    if (isList(hyp) && hyp.items.length === 3 && isAtom(hyp.items[0], "let") && isList(hyp.items[1])) {
      const binds = hyp.items[1].items;
      if (binds.length === tmpl.vars.length) {
        let bindsOk = true;
        for (let b = 0; b < binds.length; b++) {
          const pair = binds[b] as SExpr;
          if (!isList(pair) || pair.items.length !== 2 || !isAtom(pair.items[0])) {
            bindsOk = false;
            break;
          }
          if (pair.items[0].text !== tmpl.vars[b]) {
            bindsOk = false;
            break;
          }
          const term = pair.items[1] as SExpr;
          if (!allSymbolsInScope(term, allowedSymbols)) {
            bindsOk = false;
            break;
          }
          if (inferSmtSort(term, sortEnv, emptyLocals) !== tmpl.varSorts[b]) {
            bindsOk = false;
            break;
          }
        }
        if (bindsOk && sexprEquals(stripAnnotation(hyp.items[2] as SExpr), tmpl.body)) {
          return true;
        }
      }
    }

    // Form B: direct capture-avoiding substitution `body[v1 := t1, ...]`
    const boundVars = new Set<string>(tmpl.vars);
    const varSortByName = new Map<string, string>();
    for (let v = 0; v < tmpl.vars.length; v++) {
      varSortByName.set(tmpl.vars[v] as string, tmpl.varSorts[v] as string);
    }
    const subst = new Map<string, SExpr>();
    if (matchForallSubstitution(tmpl.body, stripAnnotation(hyp), boundVars, new Set<string>(), subst)) {
      let termsOk = true;
      for (const [vName, term] of subst.entries()) {
        if (!allSymbolsInScope(term, allowedSymbols)) {
          termsOk = false;
          break;
        }
        const expectedSort = varSortByName.get(vName);
        if (expectedSort === undefined || inferSmtSort(term, sortEnv, emptyLocals) !== expectedSort) {
          termsOk = false;
          break;
        }
      }
      if (termsOk) return true;
    }
  }
  return false;
}

function parseForallExpr(c: SExpr): ForallTemplate | null {
  if (!isList(c) || c.items.length !== 3 || !isAtom(c.items[0], "forall") || !isList(c.items[1])) return null;
  const varNames: string[] = [];
  const varSorts: string[] = [];
  for (let v = 0; v < c.items[1].items.length; v++) {
    const vSpec = c.items[1].items[v] as SExpr;
    if (!isList(vSpec) || vSpec.items.length !== 2 || !isAtom(vSpec.items[0])) return null;
    varNames.push(vSpec.items[0].text);
    varSorts.push(sexprKey(vSpec.items[1] as SExpr));
  }
  if (varNames.length === 0) return null;
  return { vars: varNames, varSorts, body: stripAnnotation(c.items[2] as SExpr) };
}

function parseExistsExpr(c: SExpr): ForallTemplate | null {
  if (!isList(c) || c.items.length !== 3 || !isAtom(c.items[0], "exists") || !isList(c.items[1])) return null;
  const varNames: string[] = [];
  const varSorts: string[] = [];
  for (let v = 0; v < c.items[1].items.length; v++) {
    const vSpec = c.items[1].items[v] as SExpr;
    if (!isList(vSpec) || vSpec.items.length !== 2 || !isAtom(vSpec.items[0])) return null;
    varNames.push(vSpec.items[0].text);
    varSorts.push(sexprKey(vSpec.items[1] as SExpr));
  }
  if (varNames.length === 0) return null;
  return { vars: varNames, varSorts, body: stripAnnotation(c.items[2] as SExpr) };
}

function substSexprVars(expr: SExpr, subst: Map<string, SExpr>, shadowed: Set<string>): SExpr {
  if (expr.kind === "atom") {
    if (!shadowed.has(expr.text)) {
      const repl = subst.get(expr.text);
      if (repl !== undefined) return repl;
    }
    return expr;
  }
  const items = expr.items;
  if (items.length === 0) return expr;
  const head = items[0] as SExpr;
  if (isAtom(head, "let") && items.length === 3 && isList(items[1])) {
    const nextShadow = new Set<string>(shadowed);
    const newBinds: SExpr[] = [];
    for (let i = 0; i < items[1].items.length; i++) {
      const b = items[1].items[i] as SExpr;
      if (isList(b) && b.items.length === 2 && isAtom(b.items[0])) {
        newBinds.push({ kind: "list", items: [b.items[0], substSexprVars(b.items[1] as SExpr, subst, shadowed)] });
        nextShadow.add(b.items[0].text);
      } else {
        newBinds.push(substSexprVars(b, subst, shadowed));
      }
    }
    return {
      kind: "list",
      items: [head, { kind: "list", items: newBinds }, substSexprVars(items[2] as SExpr, subst, nextShadow)],
    };
  }
  if ((isAtom(head, "forall") || isAtom(head, "exists")) && items.length === 3 && isList(items[1])) {
    const nextShadow = new Set<string>(shadowed);
    for (let i = 0; i < items[1].items.length; i++) {
      const v = items[1].items[i] as SExpr;
      if (isList(v) && v.items.length === 2 && isAtom(v.items[0])) nextShadow.add(v.items[0].text);
    }
    return {
      kind: "list",
      items: [head, items[1], substSexprVars(items[2] as SExpr, subst, nextShadow)],
    };
  }
  const newItems: SExpr[] = [];
  for (let i = 0; i < items.length; i++) {
    newItems.push(substSexprVars(items[i] as SExpr, subst, shadowed));
  }
  return { kind: "list", items: newItems };
}

function parseHex64(tok: string): { hi: number; lo: number } | null {
  if (!/^#x[0-9a-fA-F]{16}$/.test(tok)) return null;
  return {
    hi: parseInt(tok.slice(2, 10), 16) >>> 0,
    lo: parseInt(tok.slice(10, 18), 16) >>> 0,
  };
}

function formatHex64(hi: number, lo: number): string {
  const h = (hi >>> 0).toString(16).padStart(8, "0");
  const l = (lo >>> 0).toString(16).padStart(8, "0");
  return "#x" + h + l;
}

type U64 = { hi: number; lo: number };
const U64_ZERO: U64 = { hi: 0, lo: 0 };
const U64_ONE: U64 = { hi: 0, lo: 1 };

function isZeroU64(a: U64): boolean {
  return a.hi === 0 && a.lo === 0;
}

function isOneU64(a: U64): boolean {
  return a.hi === 0 && a.lo === 1;
}

function addU64(a: U64, b: U64): U64 {
  const loSum = (a.lo >>> 0) + (b.lo >>> 0);
  const carry = loSum >= 0x100000000 ? 1 : 0;
  return { hi: ((a.hi >>> 0) + (b.hi >>> 0) + carry) >>> 0, lo: loSum >>> 0 };
}

function subU64(a: U64, b: U64): U64 {
  const borrow = (a.lo >>> 0) < (b.lo >>> 0) ? 1 : 0;
  return { hi: ((a.hi >>> 0) - (b.hi >>> 0) - borrow) >>> 0, lo: ((a.lo >>> 0) - (b.lo >>> 0)) >>> 0 };
}

function exprContainsAnySymbol(expr: SExpr, syms: Set<string>, shadowed: Set<string>): boolean {
  if (expr.kind === "atom") return !shadowed.has(expr.text) && syms.has(expr.text);
  const items = expr.items;
  if (items.length === 0) return false;
  const head = items[0] as SExpr;
  if (isAtom(head, "let") && items.length === 3 && isList(items[1])) {
    const nextShadow = new Set<string>(shadowed);
    for (let i = 0; i < items[1].items.length; i++) {
      const b = items[1].items[i] as SExpr;
      if (isList(b) && b.items.length === 2 && isAtom(b.items[0])) {
        if (exprContainsAnySymbol(b.items[1] as SExpr, syms, shadowed)) return true;
        nextShadow.add(b.items[0].text);
      }
    }
    return exprContainsAnySymbol(items[2] as SExpr, syms, nextShadow);
  }
  if ((isAtom(head, "forall") || isAtom(head, "exists")) && items.length === 3 && isList(items[1])) {
    const nextShadow = new Set<string>(shadowed);
    for (let i = 0; i < items[1].items.length; i++) {
      const v = items[1].items[i] as SExpr;
      if (isList(v) && v.items.length === 2 && isAtom(v.items[0])) nextShadow.add(v.items[0].text);
    }
    return exprContainsAnySymbol(items[2] as SExpr, syms, nextShadow);
  }
  for (let i = 0; i < items.length; i++) {
    if (exprContainsAnySymbol(items[i] as SExpr, syms, shadowed)) return true;
  }
  return false;
}

function exprContainsQuantifier(expr: SExpr): boolean {
  if (expr.kind === "atom") return false;
  if (expr.items.length === 0) return false;
  const head = expr.items[0] as SExpr;
  if (isAtom(head, "forall") || isAtom(head, "exists")) return true;
  for (let i = 0; i < expr.items.length; i++) {
    if (exprContainsQuantifier(expr.items[i] as SExpr)) return true;
  }
  return false;
}

const CANON_OVERFLOW_EXPR: SExpr = { kind: "atom", text: "__canon_overflow" };

type CanonBudget = {
  stepsRemaining: number;
  internedNodes: number;
  exceeded: boolean;
  reason: string;
};

type SExprInterner = {
  atoms: Map<string, SExpr>;
  lists: Map<string, SExpr>;
  ids: Map<SExpr, number>;
  treeSizes: Map<SExpr, number>;
  nextId: number;
};

type CanonShared = {
  interner: SExprInterner;
  budget: CanonBudget;
};

type Bv64LinearForm = {
  c: U64;
  terms: Map<number, { coef: U64; expr: SExpr }>;
};

type CanonEnv = {
  expandDefs: Map<string, SExpr>;
  bv64LinearDefs: Map<string, SExpr>;
  sortEnv: Map<string, SortSig>;
  shared: CanonShared;
  symCanonMemo: Map<string, SExpr>;
  symLinearMemo: Map<string, Bv64LinearForm>;
  nodeCanonMemo: Map<SExpr, SExpr>;
  nodeLinearMemo: Map<SExpr, Bv64LinearForm>;
  activeSyms: Set<string>;
};

function createCanonShared(): CanonShared {
  return {
    interner: {
      atoms: new Map<string, SExpr>(),
      lists: new Map<string, SExpr>(),
      ids: new Map<SExpr, number>(),
      treeSizes: new Map<SExpr, number>(),
      nextId: 1,
    },
    budget: {
      stepsRemaining: MAX_CANON_STEPS,
      internedNodes: 0,
      exceeded: false,
      reason: "",
    },
  };
}

function createCanonEnv(
  expandDefs: Map<string, SExpr>,
  bv64LinearDefs: Map<string, SExpr>,
  sortEnv: Map<string, SortSig>,
  shared: CanonShared,
): CanonEnv {
  return {
    expandDefs,
    bv64LinearDefs,
    sortEnv,
    shared,
    symCanonMemo: new Map<string, SExpr>(),
    symLinearMemo: new Map<string, Bv64LinearForm>(),
    nodeCanonMemo: new Map<SExpr, SExpr>(),
    nodeLinearMemo: new Map<SExpr, Bv64LinearForm>(),
    activeSyms: new Set<string>(),
  };
}

function failCanonBudget(budget: CanonBudget, reason: string): void {
  if (!budget.exceeded) {
    budget.exceeded = true;
    budget.reason = reason;
  }
}

function chargeCanonStep(budget: CanonBudget): boolean {
  if (budget.exceeded) return false;
  budget.stepsRemaining -= 1;
  if (budget.stepsRemaining < 0) {
    failCanonBudget(budget, "reduction canonicalization step budget exceeded");
    return false;
  }
  return true;
}

function internAtom(shared: CanonShared, text: string): SExpr {
  const existing = shared.interner.atoms.get(text);
  if (existing !== undefined) return existing;
  if (shared.budget.internedNodes >= MAX_CANON_INTERNED_NODES) {
    failCanonBudget(shared.budget, "reduction canonicalization node limit exceeded");
    return CANON_OVERFLOW_EXPR;
  }
  const node: SExpr = { kind: "atom", text };
  const id = shared.interner.nextId;
  shared.interner.nextId += 1;
  shared.interner.atoms.set(text, node);
  shared.interner.ids.set(node, id);
  shared.interner.treeSizes.set(node, 1);
  shared.budget.internedNodes += 1;
  return node;
}

function internSexpr(shared: CanonShared, expr: SExpr, depth: number): SExpr {
  if (shared.budget.exceeded) return CANON_OVERFLOW_EXPR;
  const knownId = shared.interner.ids.get(expr);
  if (knownId !== undefined) return expr;
  if (depth > MAX_CANON_DEPTH) {
    failCanonBudget(shared.budget, "reduction canonicalization depth limit exceeded");
    return CANON_OVERFLOW_EXPR;
  }
  if (!chargeCanonStep(shared.budget)) return CANON_OVERFLOW_EXPR;
  if (expr.kind === "atom") return internAtom(shared, expr.text);
  const internedItems: SExpr[] = [];
  for (let i = 0; i < expr.items.length; i++) {
    const it = internSexpr(shared, expr.items[i] as SExpr, depth + 1);
    if (shared.budget.exceeded) return CANON_OVERFLOW_EXPR;
    internedItems.push(it);
  }
  return internList(shared, internedItems);
}

function internList(shared: CanonShared, items: SExpr[]): SExpr {
  if (shared.budget.exceeded) return CANON_OVERFLOW_EXPR;
  let totalSize = 1;
  const childIds: string[] = [];
  const normItems: SExpr[] = [];
  for (let i = 0; i < items.length; i++) {
    let it = items[i] as SExpr;
    let cid = shared.interner.ids.get(it);
    if (cid === undefined) {
      it = internSexpr(shared, it, 0);
      if (shared.budget.exceeded) return CANON_OVERFLOW_EXPR;
      cid = shared.interner.ids.get(it);
    }
    const csz = shared.interner.treeSizes.get(it) ?? 1;
    totalSize += csz;
    if (totalSize > MAX_CANON_TREE_NODES) {
      failCanonBudget(shared.budget, "reduction canonicalized expression size limit exceeded");
      return CANON_OVERFLOW_EXPR;
    }
    childIds.push(String(cid ?? 0));
    normItems.push(it);
  }
  const key = childIds.join(",");
  const existing = shared.interner.lists.get(key);
  if (existing !== undefined) return existing;
  if (shared.budget.internedNodes >= MAX_CANON_INTERNED_NODES) {
    failCanonBudget(shared.budget, "reduction canonicalization node limit exceeded");
    return CANON_OVERFLOW_EXPR;
  }
  const node: SExpr = { kind: "list", items: normItems };
  const id = shared.interner.nextId;
  shared.interner.nextId += 1;
  shared.interner.lists.set(key, node);
  shared.interner.ids.set(node, id);
  shared.interner.treeSizes.set(node, totalSize);
  shared.budget.internedNodes += 1;
  return node;
}

const EMPTY_LINEAR_FORM: Bv64LinearForm = { c: U64_ZERO, terms: new Map<number, { coef: U64; expr: SExpr }>() };

function combineLinearForms(
  lhs: Bv64LinearForm,
  rhs: Bv64LinearForm,
  isSub: boolean,
  budget: CanonBudget,
): Bv64LinearForm {
  if (budget.exceeded) return EMPTY_LINEAR_FORM;
  const c = isSub ? subU64(lhs.c, rhs.c) : addU64(lhs.c, rhs.c);
  const terms = new Map<number, { coef: U64; expr: SExpr }>();
  for (const [id, entry] of lhs.terms.entries()) {
    if (!chargeCanonStep(budget)) return EMPTY_LINEAR_FORM;
    terms.set(id, { coef: entry.coef, expr: entry.expr });
  }
  for (const [id, entry] of rhs.terms.entries()) {
    if (!chargeCanonStep(budget)) return EMPTY_LINEAR_FORM;
    const cur = terms.get(id);
    const nextCoef = isSub
      ? subU64(cur !== undefined ? cur.coef : U64_ZERO, entry.coef)
      : addU64(cur !== undefined ? cur.coef : U64_ZERO, entry.coef);
    if (isZeroU64(nextCoef)) {
      terms.delete(id);
    } else {
      terms.set(id, { coef: nextCoef, expr: entry.expr });
      if (terms.size > MAX_CANON_LIN_TERMS) {
        failCanonBudget(budget, "reduction linear canonicalization term limit exceeded");
        return EMPTY_LINEAR_FORM;
      }
    }
  }
  return { c, terms };
}

function collectLinearWithEnv(
  node: SExpr,
  env: CanonEnv,
  localSorts: Map<string, string>,
  depth: number,
): Bv64LinearForm {
  const budget = env.shared.budget;
  if (!chargeCanonStep(budget)) return EMPTY_LINEAR_FORM;
  if (depth > MAX_CANON_DEPTH) {
    failCanonBudget(budget, "reduction canonicalization depth limit exceeded");
    return EMPTY_LINEAR_FORM;
  }
  if (localSorts.size === 0) {
    const cachedNode = env.nodeLinearMemo.get(node);
    if (cachedNode !== undefined) return cachedNode;
  }
  const st = stripAnnotation(node);
  if (st.kind === "atom") {
    const h64 = parseHex64(st.text);
    if (h64 !== null) {
      return { c: h64, terms: new Map<number, { coef: U64; expr: SExpr }>() };
    }
    if (!localSorts.has(st.text)) {
      const def = env.expandDefs.get(st.text) ?? env.bv64LinearDefs.get(st.text);
      if (def !== undefined && !env.activeSyms.has(st.text)) {
        if (localSorts.size === 0) {
          const cachedSym = env.symLinearMemo.get(st.text);
          if (cachedSym !== undefined) return cachedSym;
        }
        env.activeSyms.add(st.text);
        const res = collectLinearWithEnv(def, env, localSorts, depth + 1);
        env.activeSyms.delete(st.text);
        if (!budget.exceeded && localSorts.size === 0) {
          env.symLinearMemo.set(st.text, res);
        }
        return res;
      }
    }
    const atomNode = internAtom(env.shared, st.text);
    if (budget.exceeded) return EMPTY_LINEAR_FORM;
    const atomId = env.shared.interner.ids.get(atomNode) as number;
    const terms = new Map<number, { coef: U64; expr: SExpr }>();
    terms.set(atomId, { coef: U64_ONE, expr: atomNode });
    return { c: U64_ZERO, terms };
  }
  if (st.items.length === 3 && (isAtom(st.items[0], "bvadd") || isAtom(st.items[0], "bvsub"))) {
    const isSub = isAtom(st.items[0], "bvsub");
    const lhs = collectLinearWithEnv(st.items[1] as SExpr, env, localSorts, depth + 1);
    if (budget.exceeded) return EMPTY_LINEAR_FORM;
    const rhs = collectLinearWithEnv(st.items[2] as SExpr, env, localSorts, depth + 1);
    if (budget.exceeded) return EMPTY_LINEAR_FORM;
    const combined = combineLinearForms(lhs, rhs, isSub, budget);
    if (!budget.exceeded && localSorts.size === 0) {
      env.nodeLinearMemo.set(node, combined);
    }
    return combined;
  }
  const canonSub = canonicalizeExprWithEnv(st, env, localSorts, depth + 1);
  if (budget.exceeded) return EMPTY_LINEAR_FORM;
  const subId = env.shared.interner.ids.get(canonSub) as number;
  const terms = new Map<number, { coef: U64; expr: SExpr }>();
  terms.set(subId, { coef: U64_ONE, expr: canonSub });
  const res: Bv64LinearForm = { c: U64_ZERO, terms };
  if (!budget.exceeded && localSorts.size === 0) {
    env.nodeLinearMemo.set(node, res);
  }
  return res;
}

function linearFormToSexpr(lf: Bv64LinearForm, shared: CanonShared): SExpr {
  if (shared.budget.exceeded) return CANON_OVERFLOW_EXPR;
  const nonZero: Array<{ id: number; coef: U64; expr: SExpr }> = [];
  for (const [id, entry] of lf.terms.entries()) {
    if (!isZeroU64(entry.coef)) nonZero.push({ id, coef: entry.coef, expr: entry.expr });
  }
  nonZero.sort((a, b) => a.id - b.id);
  if (nonZero.length === 0) {
    return internAtom(shared, formatHex64(lf.c.hi, lf.c.lo));
  }
  if (nonZero.length === 1 && isOneU64((nonZero[0] as (typeof nonZero)[number]).coef) && isZeroU64(lf.c)) {
    return (nonZero[0] as (typeof nonZero)[number]).expr;
  }
  const linItems: SExpr[] = [
    internAtom(shared, "__bv64_lin"),
    internAtom(shared, formatHex64(lf.c.hi, lf.c.lo)),
  ];
  for (let i = 0; i < nonZero.length; i++) {
    const nz = nonZero[i] as (typeof nonZero)[number];
    const pair = internList(shared, [internAtom(shared, formatHex64(nz.coef.hi, nz.coef.lo)), nz.expr]);
    if (shared.budget.exceeded) return CANON_OVERFLOW_EXPR;
    linItems.push(pair);
  }
  return internList(shared, linItems);
}

/**
 * Exact canonicalization modulo conservative fresh definitions and the abelian group
 * `(Z/2^64Z, bvadd, bvsub, #x0)` (plus acyclic linear BV64 SSA definitions from `orig`).
 * Memoizes shared symbol/subterm expansions, hash-conses results, and fails closed on caps.
 */
function canonicalizeExprWithEnv(
  expr: SExpr,
  env: CanonEnv,
  localSorts: Map<string, string>,
  depth: number,
): SExpr {
  const budget = env.shared.budget;
  if (!chargeCanonStep(budget)) return CANON_OVERFLOW_EXPR;
  if (depth > MAX_CANON_DEPTH) {
    failCanonBudget(budget, "reduction canonicalization depth limit exceeded");
    return CANON_OVERFLOW_EXPR;
  }
  if (localSorts.size === 0) {
    const cachedNode = env.nodeCanonMemo.get(expr);
    if (cachedNode !== undefined) return cachedNode;
  }
  const stripped = stripAnnotation(expr);
  if (stripped.kind === "atom") {
    if (!localSorts.has(stripped.text)) {
      const def = env.expandDefs.get(stripped.text) ?? env.bv64LinearDefs.get(stripped.text);
      if (def !== undefined && !env.activeSyms.has(stripped.text)) {
        if (localSorts.size === 0) {
          const cachedSym = env.symCanonMemo.get(stripped.text);
          if (cachedSym !== undefined) return cachedSym;
        }
        env.activeSyms.add(stripped.text);
        const res = canonicalizeExprWithEnv(def, env, localSorts, depth + 1);
        env.activeSyms.delete(stripped.text);
        if (!budget.exceeded && localSorts.size === 0) {
          env.symCanonMemo.set(stripped.text, res);
          env.nodeCanonMemo.set(expr, res);
        }
        return res;
      }
    }
    const atom = internAtom(env.shared, stripped.text);
    if (!budget.exceeded && localSorts.size === 0) env.nodeCanonMemo.set(expr, atom);
    return atom;
  }
  const items = stripped.items;
  if (items.length === 0) return internList(env.shared, []);
  const head = items[0] as SExpr;
  if (isAtom(head, "let") && items.length === 3 && isList(items[1])) {
    const nextLoc = new Map<string, string>(localSorts);
    const newBinds: SExpr[] = [];
    for (let i = 0; i < items[1].items.length; i++) {
      const b = items[1].items[i] as SExpr;
      if (isList(b) && b.items.length === 2 && isAtom(b.items[0])) {
        const rhs = canonicalizeExprWithEnv(b.items[1] as SExpr, env, localSorts, depth + 1);
        if (budget.exceeded) return CANON_OVERFLOW_EXPR;
        const s = inferSmtSort(b.items[1] as SExpr, env.sortEnv, localSorts);
        if (s !== null) nextLoc.set(b.items[0].text, s);
        newBinds.push(internList(env.shared, [internAtom(env.shared, b.items[0].text), rhs]));
      }
    }
    const body = canonicalizeExprWithEnv(items[2] as SExpr, env, nextLoc, depth + 1);
    if (budget.exceeded) return CANON_OVERFLOW_EXPR;
    const res = internList(env.shared, [internAtom(env.shared, "let"), internList(env.shared, newBinds), body]);
    if (!budget.exceeded && localSorts.size === 0) env.nodeCanonMemo.set(expr, res);
    return res;
  }
  if ((isAtom(head, "forall") || isAtom(head, "exists")) && items.length === 3 && isList(items[1])) {
    const nextLoc = new Map<string, string>(localSorts);
    for (let i = 0; i < items[1].items.length; i++) {
      const v = items[1].items[i] as SExpr;
      if (isList(v) && v.items.length === 2 && isAtom(v.items[0])) {
        nextLoc.set(v.items[0].text, sexprKey(v.items[1] as SExpr));
      }
    }
    const body = canonicalizeExprWithEnv(items[2] as SExpr, env, nextLoc, depth + 1);
    if (budget.exceeded) return CANON_OVERFLOW_EXPR;
    const binders = internSexpr(env.shared, items[1], depth + 1);
    const res = internList(env.shared, [internAtom(env.shared, head.text), binders, body]);
    if (!budget.exceeded && localSorts.size === 0) env.nodeCanonMemo.set(expr, res);
    return res;
  }
  if ((isAtom(head, "bvadd") || isAtom(head, "bvsub")) && items.length === 3) {
    const exprSort = inferSmtSort(stripped, env.sortEnv, localSorts);
    if (exprSort === "(_ BitVec 64)") {
      const lf = collectLinearWithEnv(stripped, env, localSorts, depth);
      if (budget.exceeded) return CANON_OVERFLOW_EXPR;
      const res = linearFormToSexpr(lf, env.shared);
      if (!budget.exceeded && localSorts.size === 0) env.nodeCanonMemo.set(expr, res);
      return res;
    }
  }
  const outItems: SExpr[] = [];
  for (let i = 0; i < items.length; i++) {
    const sub = canonicalizeExprWithEnv(items[i] as SExpr, env, localSorts, depth + 1);
    if (budget.exceeded) return CANON_OVERFLOW_EXPR;
    outItems.push(sub);
  }
  const res = internList(env.shared, outItems);
  if (!budget.exceeded && localSorts.size === 0) env.nodeCanonMemo.set(expr, res);
  return res;
}

function canonicalizeExpr(
  expr: SExpr,
  expandDefs: Map<string, SExpr>,
  bv64LinearDefs: Map<string, SExpr>,
  sortEnv: Map<string, SortSig>,
  localSorts: Map<string, string>,
  depth: number,
  shared?: CanonShared,
): SExpr {
  const env = createCanonEnv(expandDefs, bv64LinearDefs, sortEnv, shared ?? createCanonShared());
  return canonicalizeExprWithEnv(expr, env, localSorts, depth);
}

function matchForallSubstitutionRelaxed(
  pattern: SExpr,
  candidate: SExpr,
  boundVars: Set<string>,
  shadowed: Set<string>,
  subst: Map<string, SExpr>,
  deferredBv64: Array<{ pat: SExpr; cand: SExpr }>,
): boolean {
  if (pattern.kind === "atom") {
    if (boundVars.has(pattern.text) && !shadowed.has(pattern.text)) {
      if (shadowed.size > 0) {
        const freeInCand = new Set<string>();
        collectFreeSymbols(candidate, new Set<string>(), freeInCand);
        for (const s of shadowed) {
          if (freeInCand.has(s)) return false;
        }
      }
      const existing = subst.get(pattern.text);
      if (existing !== undefined) {
        if (sexprEquals(existing, candidate)) return true;
        deferredBv64.push({ pat: pattern, cand: candidate });
        return true;
      }
      subst.set(pattern.text, candidate);
      return true;
    }
    if (candidate.kind === "atom" && candidate.text === pattern.text) return true;
    if (shadowed.size === 0) {
      deferredBv64.push({ pat: pattern, cand: candidate });
      return true;
    }
    return false;
  }
  if (candidate.kind !== "list") {
    if (shadowed.size === 0 && isList(pattern) && pattern.items.length === 3 && (isAtom(pattern.items[0], "bvadd") || isAtom(pattern.items[0], "bvsub"))) {
      deferredBv64.push({ pat: pattern, cand: candidate });
      return true;
    }
    return false;
  }
  const pHead = pattern.items[0] as SExpr;
  if (
    shadowed.size === 0 &&
    pattern.items.length === 3 &&
    (isAtom(pHead, "bvadd") || isAtom(pHead, "bvsub")) &&
    exprContainsAnySymbol(pattern, boundVars, shadowed)
  ) {
    // Allow exact Z/2^64Z linear rewrites (e.g. `(bvadd rangeBase vr_70)` vs `(bvadd primaryPtr sk_0)`).
    deferredBv64.push({ pat: pattern, cand: candidate });
    return true;
  }
  if (pattern.items.length !== candidate.items.length) return false;
  if (pattern.items.length === 0) return true;
  if (isAtom(pHead, "let") && pattern.items.length === 3 && isList(pattern.items[1]) && isList(candidate.items[1])) {
    if (!isAtom(candidate.items[0], "let")) return false;
    const pBinds = pattern.items[1].items;
    const cBinds = candidate.items[1].items;
    if (pBinds.length !== cBinds.length) return false;
    const nextShadow = new Set<string>(shadowed);
    for (let i = 0; i < pBinds.length; i++) {
      const pb = pBinds[i] as SExpr;
      const cb = cBinds[i] as SExpr;
      if (!isList(pb) || !isList(cb) || pb.items.length !== 2 || cb.items.length !== 2) return false;
      if (!isAtom(pb.items[0]) || !isAtom(cb.items[0]) || pb.items[0].text !== cb.items[0].text) return false;
      if (!matchForallSubstitutionRelaxed(pb.items[1] as SExpr, cb.items[1] as SExpr, boundVars, shadowed, subst, deferredBv64)) return false;
      nextShadow.add(pb.items[0].text);
    }
    return matchForallSubstitutionRelaxed(pattern.items[2] as SExpr, candidate.items[2] as SExpr, boundVars, nextShadow, subst, deferredBv64);
  }
  if ((isAtom(pHead, "forall") || isAtom(pHead, "exists")) && pattern.items.length === 3 && isList(pattern.items[1]) && isList(candidate.items[1])) {
    if (!isAtom(candidate.items[0], pHead.text)) return false;
    const pVars = pattern.items[1].items;
    const cVars = candidate.items[1].items;
    if (pVars.length !== cVars.length) return false;
    const nextShadow = new Set<string>(shadowed);
    for (let i = 0; i < pVars.length; i++) {
      const pv = pVars[i] as SExpr;
      const cv = cVars[i] as SExpr;
      if (!sexprEquals(pv, cv)) return false;
      if (isList(pv) && pv.items.length === 2 && isAtom(pv.items[0])) nextShadow.add(pv.items[0].text);
    }
    return matchForallSubstitutionRelaxed(pattern.items[2] as SExpr, candidate.items[2] as SExpr, boundVars, nextShadow, subst, deferredBv64);
  }
  for (let i = 0; i < pattern.items.length; i++) {
    if (!matchForallSubstitutionRelaxed(pattern.items[i] as SExpr, candidate.items[i] as SExpr, boundVars, shadowed, subst, deferredBv64)) {
      return false;
    }
  }
  return true;
}

function matchesForallTemplateModLinear(
  hyp: SExpr,
  tmpl: ForallTemplate,
  allowedSymbols: Set<string>,
  sortEnv: Map<string, SortSig>,
  expandDefs: Map<string, SExpr>,
  bv64LinearDefs: Map<string, SExpr>,
  shared?: CanonShared,
): boolean {
  const emptyLocals = new Map<string, string>();
  const boundVars = new Set<string>(tmpl.vars);
  const varSortByName = new Map<string, string>();
  for (let v = 0; v < tmpl.vars.length; v++) {
    varSortByName.set(tmpl.vars[v] as string, tmpl.varSorts[v] as string);
  }
  const subst = new Map<string, SExpr>();
  const deferred: Array<{ pat: SExpr; cand: SExpr }> = [];
  if (!matchForallSubstitutionRelaxed(tmpl.body, stripAnnotation(hyp), boundVars, new Set<string>(), subst, deferred)) {
    return false;
  }
  if (subst.size !== tmpl.vars.length) {
    // Allow unused bound variables only if they do not appear in deferred items
    for (let v = 0; v < tmpl.vars.length; v++) {
      const vn = tmpl.vars[v] as string;
      if (!subst.has(vn)) {
        const single = new Set<string>([vn]);
        for (let d = 0; d < deferred.length; d++) {
          if (exprContainsAnySymbol((deferred[d] as { pat: SExpr }).pat, single, new Set<string>())) return false;
        }
      }
    }
  }
  for (const [vName, term] of subst.entries()) {
    if (!allSymbolsInScope(term, allowedSymbols)) return false;
    const expectedSort = varSortByName.get(vName);
    if (expectedSort === undefined || inferSmtSort(term, sortEnv, emptyLocals) !== expectedSort) return false;
  }
  const cShared = shared ?? createCanonShared();
  const cEnv = createCanonEnv(expandDefs, bv64LinearDefs, sortEnv, cShared);
  for (let d = 0; d < deferred.length; d++) {
    const pair = deferred[d] as { pat: SExpr; cand: SExpr };
    const instPat = substSexprVars(pair.pat, subst, new Set<string>());
    const pSort = inferSmtSort(instPat, sortEnv, emptyLocals);
    const cSort = inferSmtSort(pair.cand, sortEnv, emptyLocals);
    if (pSort !== "(_ BitVec 64)" || cSort !== "(_ BitVec 64)") return false;
    const cp = canonicalizeExprWithEnv(instPat, cEnv, emptyLocals, 0);
    const cc = canonicalizeExprWithEnv(pair.cand, cEnv, emptyLocals, 0);
    if (cShared.budget.exceeded) return false;
    if (!sexprEquals(cp, cc)) return false;
  }
  return true;
}

function isExactComplementBool(a: SExpr, b: SExpr): boolean {
  if (isList(a) && a.items.length === 2 && isAtom(a.items[0], "not") && sexprEquals(a.items[1] as SExpr, b)) return true;
  if (isList(b) && b.items.length === 2 && isAtom(b.items[0], "not") && sexprEquals(b.items[1] as SExpr, a)) return true;
  if (isList(a) && isList(b) && a.items.length === 3 && b.items.length === 3 && isAtom(a.items[0]) && isAtom(b.items[0])) {
    const opA = a.items[0].text;
    const opB = b.items[0].text;
    if (sexprEquals(a.items[1] as SExpr, b.items[1] as SExpr) && sexprEquals(a.items[2] as SExpr, b.items[2] as SExpr)) {
      if ((opA === "bvult" && opB === "bvuge") || (opA === "bvuge" && opB === "bvult")) return true;
      if ((opA === "bvule" && opB === "bvugt") || (opA === "bvugt" && opB === "bvule")) return true;
      if ((opA === "bvslt" && opB === "bvsge") || (opA === "bvsge" && opB === "bvslt")) return true;
      if ((opA === "bvsle" && opB === "bvsgt") || (opA === "bvsgt" && opB === "bvsle")) return true;
    }
  }
  return false;
}

function extractBv64OffsetFromDone(
  term: SExpr,
  doneExpr: SExpr,
  sortEnv: Map<string, SortSig>,
  shared?: CanonShared,
): number | null {
  if (sexprEquals(term, doneExpr)) return 0;
  // Support already-canonicalized `(__bv64_lin #xCONST (#xCOEF term) ...)` expressions directly.
  const toLinear = (e: SExpr): { c: U64; coeffs: Map<string, U64> } | null => {
    if (isList(e) && e.items.length >= 2 && isAtom(e.items[0], "__bv64_lin") && isAtom(e.items[1])) {
      const c = parseHex64(e.items[1].text);
      if (c === null) return null;
      const coeffs = new Map<string, U64>();
      for (let i = 2; i < e.items.length; i++) {
        const it = e.items[i] as SExpr;
        if (!isList(it) || it.items.length !== 2 || !isAtom(it.items[0])) return null;
        const coef = parseHex64(it.items[0].text);
        if (coef === null) return null;
        const k = sexprKey(it.items[1] as SExpr);
        const cur = coeffs.get(k) ?? U64_ZERO;
        coeffs.set(k, addU64(cur, coef));
      }
      return { c, coeffs };
    }
    if (e.kind === "atom") {
      const h = parseHex64(e.text);
      if (h !== null) return { c: h, coeffs: new Map<string, U64>() };
      return { c: U64_ZERO, coeffs: new Map<string, U64>([[e.text, U64_ONE]]) };
    }
    return { c: U64_ZERO, coeffs: new Map<string, U64>([[sexprKey(e), U64_ONE]]) };
  };
  const lt = toLinear(term);
  const ld = toLinear(doneExpr);
  if (lt !== null && ld !== null) {
    let sameCoeffs = true;
    const allKeys = new Set<string>([...lt.coeffs.keys(), ...ld.coeffs.keys()]);
    for (const k of allKeys) {
      const a = lt.coeffs.get(k) ?? U64_ZERO;
      const b = ld.coeffs.get(k) ?? U64_ZERO;
      if (a.hi !== b.hi || a.lo !== b.lo) {
        sameCoeffs = false;
        break;
      }
    }
    if (sameCoeffs) {
      const diff = subU64(lt.c, ld.c);
      if (diff.hi === 0 && diff.lo >= 0 && diff.lo <= 64) return diff.lo;
    }
  }
  const emptyLocals = new Map<string, string>();
  const emptyMap = new Map<string, SExpr>();
  const diff: SExpr = { kind: "list", items: [{ kind: "atom", text: "bvsub" }, term, doneExpr] };
  const cShared = shared ?? createCanonShared();
  const canon = canonicalizeExpr(diff, emptyMap, emptyMap, sortEnv, emptyLocals, 0, cShared);
  if (cShared.budget.exceeded) return null;
  if (canon.kind === "atom") {
    const h = parseHex64(canon.text);
    if (h !== null && h.hi === 0 && h.lo >= 0 && h.lo <= 64) return h.lo;
  }
  return null;
}

function replaceSubexprExact(expr: SExpr, target: SExpr, repl: SExpr): SExpr {
  if (sexprEquals(expr, target)) return repl;
  if (expr.kind === "atom") return expr;
  const out: SExpr[] = [];
  for (let i = 0; i < expr.items.length; i++) {
    out.push(replaceSubexprExact(expr.items[i] as SExpr, target, repl));
  }
  return { kind: "list", items: out };
}

/**
 * Checks that solving `partSmt2s` (all `unsat`) soundly implies `originalSmt2` is `unsat`.
 */
export function checkVcReduction(originalSmt2: string, partSmt2s: readonly string[]): ReductionCheckResult {
  if (partSmt2s.length === 0) {
    return {
      ok: false,
      code: "reduction-empty-parts",
      message: "reduction requires at least one part query",
      partIndex: null,
    };
  }

  const origRes = extractProofVc(originalSmt2, "original VC", null);
  if (!origRes.ok) return origRes;
  const orig = origRes.vc;

  const origDeclNames = new Set<string>(orig.decls.keys());
  const origSortEnv = new Map<string, SortSig>();
  for (const [k, od] of orig.decls.entries()) {
    origSortEnv.set(k, { paramSorts: od.paramSorts, retSort: od.retSort });
  }
  const emptyLocals = new Map<string, string>();
  const emptyDefs = new Map<string, SExpr>();

  const origAssertKeys = new Set<string>();
  const origConjunctExprs: SExpr[] = [];
  const origForalls: ForallTemplate[] = [];
  const origTrueBools = new Set<string>();
  const origFalseBools = new Set<string>();
  const origBoolEqs: Array<{ flag: SExpr; flagAtom: string | null; rhs: SExpr }> = [];
  const origImplications: Array<{ cond: SExpr; conseq: SExpr }> = [];
  const origOrHypotheses: SExpr[][] = [];
  const origBv64LinearDefs = new Map<string, SExpr>();

  const registerOrigConjunct = (c: SExpr): void => {
    origAssertKeys.add(sexprKey(c));
    origConjunctExprs.push(c);
    if (c.kind === "atom" && origSortEnv.get(c.text)?.retSort === "Bool") {
      origTrueBools.add(c.text);
    }
    if (isList(c) && c.items.length === 2 && isAtom(c.items[0], "not")) {
      const inner = c.items[1] as SExpr;
      if (inner.kind === "atom" && origSortEnv.get(inner.text)?.retSort === "Bool") {
        origFalseBools.add(inner.text);
      } else if (isList(inner) && inner.items.length === 2 && isAtom(inner.items[0], "not") && inner.items[1]?.kind === "atom") {
        if (origSortEnv.get(inner.items[1].text)?.retSort === "Bool") origTrueBools.add(inner.items[1].text);
      }
    }
    const fa = parseForallExpr(c);
    if (fa !== null) origForalls.push(fa);
    if (isList(c) && c.items.length === 3 && isAtom(c.items[0], "=")) {
      const lhs = c.items[1] as SExpr;
      const rhs = c.items[2] as SExpr;
      // Record acyclic BV64 linear SSA definitions `(= t_K (bvadd ...))` / `(= t_K (bvsub ...))`.
      if (
        isAtom(lhs) &&
        origSortEnv.get(lhs.text)?.retSort === "(_ BitVec 64)" &&
        !origBv64LinearDefs.has(lhs.text) &&
        isList(rhs) &&
        rhs.items.length === 3 &&
        (isAtom(rhs.items[0], "bvadd") || isAtom(rhs.items[0], "bvsub")) &&
        !exprContainsAnySymbol(rhs, new Set<string>([lhs.text]), new Set<string>())
      ) {
        origBv64LinearDefs.set(lhs.text, rhs);
      }
      if (parseForallExpr(rhs) !== null || (isList(rhs) && isAtom(rhs.items[0], "and"))) {
        origBoolEqs.push({ flag: lhs, flagAtom: lhs.kind === "atom" ? lhs.text : null, rhs });
      } else if (parseForallExpr(lhs) !== null || (isList(lhs) && isAtom(lhs.items[0], "and"))) {
        origBoolEqs.push({ flag: rhs, flagAtom: rhs.kind === "atom" ? rhs.text : null, rhs: lhs });
      }
    }
    if (isList(c) && c.items.length === 3 && isAtom(c.items[0], "=>")) {
      origImplications.push({ cond: c.items[1] as SExpr, conseq: c.items[2] as SExpr });
    }
    if (isList(c) && c.items.length >= 3 && isAtom(c.items[0], "or")) {
      origOrHypotheses.push(c.items.slice(1));
    }
  };

  for (let i = 0; i < orig.hypotheses.length; i++) {
    const h = orig.hypotheses[i] as SExpr;
    origAssertKeys.add(sexprKey(h));
    const flat: SExpr[] = [];
    flattenAndConjuncts(h, flat);
    for (let j = 0; j < flat.length; j++) {
      registerOrigConjunct(flat[j] as SExpr);
    }
  }

  // Extract boolean-bound `(= b (and ...))` and `(= b (forall ...))` when `b` is asserted true in `orig`.
  const origBoolForallEqs: Array<{ flag: SExpr; flagAtom: string | null; tmpl: ForallTemplate; flagTrue: boolean; flagFalse: boolean }> = [];
  for (let i = 0; i < origBoolEqs.length; i++) {
    const eq = origBoolEqs[i] as (typeof origBoolEqs)[number];
    const flagTrue = eq.flagAtom !== null && origTrueBools.has(eq.flagAtom);
    const flagFalse = eq.flagAtom !== null && origFalseBools.has(eq.flagAtom);
    const fa = parseForallExpr(eq.rhs);
    if (fa !== null) {
      origBoolForallEqs.push({ flag: eq.flag, flagAtom: eq.flagAtom, tmpl: fa, flagTrue, flagFalse });
      if (flagTrue) origForalls.push(fa);
    } else if (flagTrue && isList(eq.rhs) && isAtom(eq.rhs.items[0], "and")) {
      const sub: SExpr[] = [];
      flattenAndConjuncts(eq.rhs, sub);
      for (let j = 0; j < sub.length; j++) registerOrigConjunct(sub[j] as SExpr);
    } else if (flagFalse && isList(eq.rhs) && isAtom(eq.rhs.items[0], "and")) {
      // De Morgan: `not (and C1 ... Ck)` implies `(or (not C1) ... (not Ck))`.
      const sub: SExpr[] = [];
      flattenAndConjuncts(eq.rhs, sub);
      const negDisj: SExpr[] = [];
      for (let j = 0; j < sub.length; j++) {
        const sc = sub[j] as SExpr;
        if (isList(sc) && sc.items.length === 2 && isAtom(sc.items[0], "not")) {
          negDisj.push(sc.items[1] as SExpr);
        } else {
          negDisj.push({ kind: "list", items: [{ kind: "atom", text: "not" }, sc] });
        }
      }
      if (negDisj.length >= 2) origOrHypotheses.push(negDisj);
    }
  }

  const canonShared = createCanonShared();
  const origCanonEnv = createCanonEnv(emptyDefs, origBv64LinearDefs, origSortEnv, canonShared);
  const canonOrig = (e: SExpr): SExpr => canonicalizeExprWithEnv(e, origCanonEnv, emptyLocals, 0);

  // Canonical keys for original assertions (modulo `origBv64LinearDefs` + Z/2^64Z).
  const origCanonAssertKeys = new Set<string>();
  for (let i = 0; i < orig.hypotheses.length; i++) {
    const flat: SExpr[] = [];
    flattenAndConjuncts(orig.hypotheses[i] as SExpr, flat);
    for (let j = 0; j < flat.length; j++) {
      const c = flat[j] as SExpr;
      const cc = canonOrig(c);
      if (canonShared.budget.exceeded) {
        return {
          ok: false,
          code: "reduction-budget-exceeded",
          message: canonShared.budget.reason,
          partIndex: null,
        };
      }
      origCanonAssertKeys.add(sexprKey(cc));
    }
  }

  // Extract any `(ite (exists ((v T)) P(v)) T E)` goal conjuncts for sound witness/negation branch checking.
  const origGoalConjunctsAll: SExpr[] = [];
  flattenAndConjuncts(orig.goal, origGoalConjunctsAll);
  const origIteExistsGoals: Array<{
    goalKey: string;
    existsTmpl: ForallTemplate;
    thenExpr: SExpr;
    elseExpr: SExpr;
  }> = [];
  for (let g = 0; g < origGoalConjunctsAll.length; g++) {
    const gc = origGoalConjunctsAll[g] as SExpr;
    if (isList(gc) && gc.items.length === 4 && isAtom(gc.items[0], "ite")) {
      const ex = parseExistsExpr(gc.items[1] as SExpr);
      if (ex !== null && ex.vars.length === 1) {
        origIteExistsGoals.push({
          goalKey: sexprKey(gc),
          existsTmpl: ex,
          thenExpr: gc.items[2] as SExpr,
          elseExpr: gc.items[3] as SExpr,
        });
      }
    }
  }

  // Unconditionally proved goals (verbatim key + canonicalized key + raw expr + Skolem metadata).
  const provedGoalKeys = new Set<string>();
  const provedCanonGoalKeys = new Set<string>();
  const provedLemmaCanonKeys = new Set<string>();
  const provedLemmaExprs: Array<{ expanded: SExpr; canon: SExpr }> = [];
  const provedSubstitutedLemmas: SExpr[] = [];
  const provedEqPairs: Array<{ lhsExp: SExpr; rhsExp: SExpr; lhsCanon: SExpr; rhsCanon: SExpr }> = [];
  const provedConstEqs = new Map<string, SExpr>();
  const provedSkolemGoals: Array<{ skName: string; skSort: string; expr: SExpr; canonExpr: SExpr; usedFreshDefs: boolean }> = [];
  const provedSkolemForalls: ForallTemplate[] = [];
  const provedPlainGoals: Array<{ expr: SExpr; canonExpr: SExpr; witnessSorts: Map<string, string> }> = [];

  // Conditional goals proved under pending case assumptions.
  type IteExistsTag = {
    goalKey: string;
    branch: "then" | "else";
    branchAssumpCanonKey: string;
    witnessName?: string;
  };
  type PendingCase = {
    partIndex: number;
    assumptions: Array<{ expr: SExpr; canonExpr: SExpr; key: string; canonKey: string }>;
    goalExpr: SExpr;
    goalExpanded: SExpr;
    goalCanonExpr: SExpr;
    goalKey: string;
    goalCanonKey: string;
    skolems: Array<{ name: string; sort: string }>;
    consumedPendingIndices: number[];
    iteExistsTag: IteExistsTag | null;
    discharged: boolean;
  };
  const pendingCases: PendingCase[] = [];

  const exprMentionsSymbolFree = (expr: SExpr, sym: string): boolean => {
    const free = new Set<string>();
    collectFreeSymbols(expr, new Set<string>(), free);
    return free.has(sym);
  };

  const sexprHasBinderName = (node: SExpr, name: string): boolean => {
    if (node.kind === "atom") return false;
    const items = node.items;
    if (
      items.length === 3 &&
      isList(items[1]) &&
      (isAtom(items[0], "forall") || isAtom(items[0], "exists") || isAtom(items[0], "let"))
    ) {
      for (let i = 0; i < items[1].items.length; i++) {
        const b = items[1].items[i] as SExpr;
        if (isList(b) && b.items.length === 2 && isAtom(b.items[0], name)) return true;
      }
    }
    for (let i = 0; i < items.length; i++) {
      if (sexprHasBinderName(items[i] as SExpr, name)) return true;
    }
    return false;
  };

  const skolemsMatch = (
    a: readonly { name: string; sort: string }[],
    b: readonly { name: string; sort: string }[],
  ): boolean => {
    if (a.length !== b.length) return false;
    for (let i = 0; i < a.length; i++) {
      const sa = a[i] as { name: string; sort: string };
      const sb = b[i] as { name: string; sort: string };
      if (sa.name !== sb.name || sa.sort !== sb.sort) return false;
    }
    return true;
  };

  const skolemsSig = (sks: readonly { name: string; sort: string }[]): string => {
    if (sks.length === 0) return "";
    const parts: string[] = [];
    for (let i = 0; i < sks.length; i++) {
      const s = sks[i] as { name: string; sort: string };
      parts.push(s.name + ":" + s.sort);
    }
    return parts.join(",");
  };

  const sameIteExistsTag = (a: IteExistsTag | null, b: IteExistsTag | null): IteExistsTag | null => {
    if (a === null || b === null) return null;
    if (
      a.goalKey === b.goalKey &&
      a.branch === b.branch &&
      a.branchAssumpCanonKey === b.branchAssumpCanonKey &&
      a.witnessName === b.witnessName
    ) {
      return a;
    }
    return null;
  };

  const expandOnly = (expr: SExpr, defs: Map<string, SExpr>, depth: number): SExpr => {
    const symMemo = new Map<string, SExpr>();
    const activeSyms = new Set<string>();
    const run = (node: SExpr, curDefs: Map<string, SExpr>, isRootDefs: boolean, d: number): SExpr => {
      if (!chargeCanonStep(canonShared.budget)) return CANON_OVERFLOW_EXPR;
      if (d > MAX_CANON_DEPTH) {
        failCanonBudget(canonShared.budget, "reduction expansion depth limit exceeded");
        return CANON_OVERFLOW_EXPR;
      }
      if (node.kind === "atom") {
        const def = curDefs.get(node.text);
        if (def !== undefined && !activeSyms.has(node.text)) {
          if (isRootDefs) {
            const cached = symMemo.get(node.text);
            if (cached !== undefined) return cached;
          }
          activeSyms.add(node.text);
          const expanded = run(def, curDefs, isRootDefs, d + 1);
          activeSyms.delete(node.text);
          if (!canonShared.budget.exceeded && isRootDefs) symMemo.set(node.text, expanded);
          return expanded;
        }
        return internAtom(canonShared, node.text);
      }
      if (node.items.length === 0) return internList(canonShared, []);
      const head = node.items[0] as SExpr;
      if ((isAtom(head, "forall") || isAtom(head, "exists") || isAtom(head, "let")) && node.items.length === 3 && isList(node.items[1])) {
        const nextDefs = new Map<string, SExpr>(curDefs);
        for (let i = 0; i < node.items[1].items.length; i++) {
          const b = node.items[1].items[i] as SExpr;
          if (isList(b) && b.items.length === 2 && isAtom(b.items[0])) nextDefs.delete(b.items[0].text);
        }
        if (isAtom(head, "let")) {
          const newBinds: SExpr[] = [];
          for (let i = 0; i < node.items[1].items.length; i++) {
            const b = node.items[1].items[i] as SExpr;
            if (isList(b) && b.items.length === 2) {
              const rhs = run(b.items[1] as SExpr, curDefs, isRootDefs, d + 1);
              if (canonShared.budget.exceeded) return CANON_OVERFLOW_EXPR;
              newBinds.push(internList(canonShared, [internSexpr(canonShared, b.items[0] as SExpr, d + 1), rhs]));
            }
          }
          const body = run(node.items[2] as SExpr, nextDefs, false, d + 1);
          if (canonShared.budget.exceeded) return CANON_OVERFLOW_EXPR;
          return internList(canonShared, [internAtom(canonShared, "let"), internList(canonShared, newBinds), body]);
        }
        const body = run(node.items[2] as SExpr, nextDefs, false, d + 1);
        if (canonShared.budget.exceeded) return CANON_OVERFLOW_EXPR;
        return internList(canonShared, [internSexpr(canonShared, head, d + 1), internSexpr(canonShared, node.items[1], d + 1), body]);
      }
      const out: SExpr[] = [];
      for (let i = 0; i < node.items.length; i++) {
        const sub = run(node.items[i] as SExpr, curDefs, isRootDefs, d + 1);
        if (canonShared.budget.exceeded) return CANON_OVERFLOW_EXPR;
        out.push(sub);
      }
      return internList(canonShared, out);
    };
    return run(expr, defs, true, depth);
  };

  const recordUnconditionalGoal = (
    gExpr: SExpr,
    gExpanded: SExpr,
    gCanonExpr: SExpr,
    skolems: Array<{ name: string; sort: string }>,
    allowExpandedDirectGoal: boolean,
    witnessSorts: Map<string, string>,
  ): void => {
    const gKey = sexprKey(gExpr);
    const gcKey = sexprKey(gCanonExpr);
    const allowedWithWits = new Set<string>(origDeclNames);
    for (const w of witnessSorts.keys()) allowedWithWits.add(w);
    const recordLemmaAndLeibniz = (lemExpanded: SExpr, lemCanon: SExpr): void => {
      const lk = sexprKey(lemCanon);
      if (!provedLemmaCanonKeys.has(lk)) {
        provedLemmaCanonKeys.add(lk);
        provedLemmaExprs.push({ expanded: lemExpanded, canon: lemCanon });
      }
      const addSubstituted = (baseExp: SExpr, lhsExp: SExpr, rhsExp: SExpr, baseCanon: SExpr, lhsCanon: SExpr, rhsCanon: SExpr): void => {
        const re = replaceSubexprExact(baseExp, lhsExp, rhsExp);
        if (!sexprEquals(re, baseExp)) {
          provedLemmaCanonKeys.add(sexprKey(canonOrig(re)));
        }
        const rc = replaceSubexprExact(baseCanon, lhsCanon, rhsCanon);
        if (!sexprEquals(rc, baseCanon)) provedLemmaCanonKeys.add(sexprKey(rc));
      };
      const registerEqPair = (lhsExp: SExpr, rhsExp: SExpr, lhsCanon: SExpr, rhsCanon: SExpr): void => {
        provedEqPairs.push({ lhsExp, rhsExp, lhsCanon, rhsCanon });
        const curLen = provedLemmaExprs.length;
        for (let i = 0; i < curLen; i++) {
          const prev = provedLemmaExprs[i] as { expanded: SExpr; canon: SExpr };
          addSubstituted(prev.expanded, lhsExp, rhsExp, prev.canon, lhsCanon, rhsCanon);
          addSubstituted(prev.expanded, rhsExp, lhsExp, prev.canon, rhsCanon, lhsCanon);
        }
      };
      if (provedEqPairs.length > 0) {
        let curExp = lemExpanded;
        for (let i = 0; i < provedEqPairs.length; i++) {
          const eq = provedEqPairs[i] as (typeof provedEqPairs)[number];
          addSubstituted(lemExpanded, eq.lhsExp, eq.rhsExp, lemCanon, eq.lhsCanon, eq.rhsCanon);
          addSubstituted(lemExpanded, eq.rhsExp, eq.lhsExp, lemCanon, eq.rhsCanon, eq.lhsCanon);
          const stepExp = replaceSubexprExact(curExp, eq.lhsExp, eq.rhsExp);
          if (!sexprEquals(stepExp, curExp)) {
            curExp = stepExp;
            provedSubstitutedLemmas.push(curExp);
            provedLemmaCanonKeys.add(sexprKey(canonOrig(curExp)));
          }
        }
      }
      if (isList(lemExpanded) && lemExpanded.items.length === 3 && isAtom(lemExpanded.items[0], "=") && isList(lemCanon) && lemCanon.items.length === 3 && isAtom(lemCanon.items[0], "=")) {
        const lhsExp = lemExpanded.items[1] as SExpr;
        const rhsExp = lemExpanded.items[2] as SExpr;
        const lhsCanon = lemCanon.items[1] as SExpr;
        const rhsCanon = lemCanon.items[2] as SExpr;
        if (isAtom(lhsExp) && origDeclNames.has(lhsExp.text) && isAtom(rhsExp) && (rhsExp.text.startsWith("#x") || rhsExp.text.startsWith("#b") || rhsExp.text === "true" || rhsExp.text === "false")) {
          provedConstEqs.set(lhsExp.text, rhsExp);
        } else if (isAtom(rhsExp) && origDeclNames.has(rhsExp.text) && isAtom(lhsExp) && (lhsExp.text.startsWith("#x") || lhsExp.text.startsWith("#b") || lhsExp.text === "true" || lhsExp.text === "false")) {
          provedConstEqs.set(rhsExp.text, lhsExp);
        }
        registerEqPair(lhsExp, rhsExp, lhsCanon, rhsCanon);
        // Exact BV64 ring identity: `(= A (bvadd B C))` <=> `(= C (bvsub A B))`.
        if (isList(rhsExp) && rhsExp.items.length === 3 && isAtom(rhsExp.items[0], "bvadd") && inferSmtSort(lhsExp, origSortEnv, emptyLocals) === "(_ BitVec 64)") {
          const cExp = rhsExp.items[2] as SExpr;
          const diffExp: SExpr = { kind: "list", items: [{ kind: "atom", text: "bvsub" }, lhsExp, rhsExp.items[1] as SExpr] };
          const cCanon = canonOrig(cExp);
          const diffCanon = canonOrig(diffExp);
          registerEqPair(cExp, diffExp, cCanon, diffCanon);
        }
      }
    };
    if (skolems.length === 0) {
      const directOrig = allSymbolsInScope(gExpr, origDeclNames);
      const expandedOrig = allSymbolsInScope(gExpanded, origDeclNames);
      const expandedWithWits = allSymbolsInScope(gExpanded, allowedWithWits);
      if (directOrig) provedGoalKeys.add(gKey);
      if (expandedOrig) {
        recordLemmaAndLeibniz(gExpanded, gCanonExpr);
      }
      if ((directOrig || allowExpandedDirectGoal) && expandedOrig) {
        provedCanonGoalKeys.add(gcKey);
        provedPlainGoals.push({ expr: gExpanded, canonExpr: gCanonExpr, witnessSorts });
      } else if (witnessSorts.size > 0 && expandedWithWits) {
        provedPlainGoals.push({ expr: gExpanded, canonExpr: gCanonExpr, witnessSorts });
      }
      const cjs: SExpr[] = [];
      flattenAndConjuncts(gExpr, cjs);
      for (let i = 0; i < cjs.length; i++) {
        const cj = cjs[i] as SExpr;
        if (allSymbolsInScope(cj, origDeclNames)) provedGoalKeys.add(sexprKey(cj));
      }
      const ecjs: SExpr[] = [];
      flattenAndConjuncts(gExpanded, ecjs);
      const ccjs: SExpr[] = [];
      flattenAndConjuncts(gCanonExpr, ccjs);
      for (let i = 0; i < ccjs.length; i++) {
        const cj = ccjs[i] as SExpr;
        const ej = ecjs[i] ?? gExpanded;
        if (allSymbolsInScope(ej, origDeclNames)) {
          recordLemmaAndLeibniz(ej, cj);
          if (directOrig || allowExpandedDirectGoal) {
            provedCanonGoalKeys.add(sexprKey(cj));
            provedPlainGoals.push({ expr: ej, canonExpr: cj, witnessSorts });
          }
        } else if (witnessSorts.size > 0 && allSymbolsInScope(ej, allowedWithWits)) {
          provedPlainGoals.push({ expr: ej, canonExpr: cj, witnessSorts });
        }
      }
    } else if (skolems.length >= 1) {
      const allowedWithSks = new Set<string>(origDeclNames);
      for (let s = 0; s < skolems.length; s++) allowedWithSks.add((skolems[s] as { name: string }).name);
      if (allSymbolsInScope(gExpanded, allowedWithSks)) {
        if (skolems.length === 1) {
          const sk = skolems[0] as { name: string; sort: string };
          provedSkolemGoals.push({
            skName: sk.name,
            skSort: sk.sort,
            expr: gExpanded,
            canonExpr: gCanonExpr,
            usedFreshDefs: false,
          });
        }
        provedSkolemForalls.push({
          vars: skolems.map((s) => s.name),
          varSorts: skolems.map((s) => s.sort),
          body: gExpanded,
        });
      }
    }
  };

  let instantiationsChecked = 0;
  let freshDefsChecked = 0;
  let chainedGoalsUsed = 0;

  for (let p = 0; p < partSmt2s.length; p++) {
    const partRes = extractProofVc(partSmt2s[p] as string, `part[${String(p)}]`, p);
    if (!partRes.ok) return partRes;
    const part = partRes.vc;

    // 1. Validate declarations: existing symbols keep exact signature; fresh symbols tracked.
    const partFreshConsts = new Map<string, string>();
    const partDefinedSymbols = new Set<string>(origDeclNames);
    const partSortEnv = new Map<string, SortSig>();
    const partFreshDefs = new Map<string, SExpr>();
    for (const [k, od] of orig.decls.entries()) {
      partSortEnv.set(k, { paramSorts: od.paramSorts, retSort: od.retSort });
    }

    for (let d = 0; d < part.declOrder.length; d++) {
      const decl = part.declOrder[d] as ExtractedDecl;
      const origDecl = orig.decls.get(decl.name);
      if (origDecl !== undefined) {
        if (origDecl.sigKey !== decl.sigKey) {
          return {
            ok: false,
            code: "reduction-decl-mismatch",
            message: `part[${String(p)}] redeclares '${decl.name}' with mismatched signature`,
            partIndex: p,
          };
        }
        continue;
      }
      if (SMT_BUILTINS.has(decl.name) || isSmtLiteralOrKeyword(decl.name)) {
        return {
          ok: false,
          code: "reduction-decl-mismatch",
          message: `part[${String(p)}] fresh declaration '${decl.name}' collides with SMT builtin or literal`,
          partIndex: p,
        };
      }
      if (decl.kind === "define-fun") {
        const allowed = new Set<string>(partDefinedSymbols);
        const params = decl.defineParams ?? [];
        for (let k = 0; k < params.length; k++) {
          const paramName = params[k] as string;
          if (SMT_BUILTINS.has(paramName) || isSmtLiteralOrKeyword(paramName)) {
            return {
              ok: false,
              code: "reduction-decl-mismatch",
              message: `part[${String(p)}] fresh define-fun '${decl.name}' parameter '${paramName}' collides with SMT builtin or literal`,
              partIndex: p,
            };
          }
          allowed.add(paramName);
        }
        if (decl.defineBody === undefined || !allSymbolsInScope(decl.defineBody, allowed)) {
          return {
            ok: false,
            code: "reduction-unchecked-assertion",
            message: `part[${String(p)}] fresh define-fun '${decl.name}' references out-of-scope or cyclic symbol`,
            partIndex: p,
          };
        }
        partDefinedSymbols.add(decl.name);
        partSortEnv.set(decl.name, { paramSorts: decl.paramSorts, retSort: decl.retSort });
        if (params.length === 0) partFreshDefs.set(decl.name, decl.defineBody);
        freshDefsChecked += 1;
        continue;
      }
      if (decl.kind === "declare-const") {
        partFreshConsts.set(decl.name, decl.retSort);
        partSortEnv.set(decl.name, { paramSorts: [], retSort: decl.retSort });
        continue;
      }
      return {
        ok: false,
        code: "reduction-decl-mismatch",
        message: `part[${String(p)}] introduces fresh uninterpreted function '${decl.name}'`,
        partIndex: p,
      };
    }

    // Fresh symbols available for quantifier instantiation (defined symbols + declared fresh consts).
    const partAllInScope = new Set<string>(partDefinedSymbols);
    for (const fc of partFreshConsts.keys()) partAllInScope.add(fc);

    const definedFreshConsts = new Set<string>();
    const usedWitnessConsts = new Set<string>();
    const referencedFreshConsts = new Set<string>();
    const partAbsSubst = new Map<string, SExpr>();
    const partCaseAssumps: Array<{ expr: SExpr; canonExpr: SExpr; key: string; canonKey: string }> = [];
    const partConsumedPendingIndices: number[] = [];
    let partIteTag: IteExistsTag | null = null;
    const partLocalForalls: ForallTemplate[] = [];

    let partCanonEnvCache: CanonEnv | null = null;
    let partCanonDefsCacheSize = -1;
    let partCanonAbsCacheSize = -1;
    let partCanonSortCacheSize = -1;
    const getPartCanonEnv = (): CanonEnv => {
      if (partFreshDefs.size === 0 && partAbsSubst.size === 0 && partSortEnv.size === origSortEnv.size) {
        return origCanonEnv;
      }
      if (
        partCanonEnvCache !== null &&
        partCanonDefsCacheSize === partFreshDefs.size &&
        partCanonAbsCacheSize === partAbsSubst.size &&
        partCanonSortCacheSize === partSortEnv.size
      ) {
        return partCanonEnvCache;
      }
      const defs = partAbsSubst.size === 0 ? partFreshDefs : new Map<string, SExpr>([...partFreshDefs.entries(), ...partAbsSubst.entries()]);
      partCanonEnvCache = createCanonEnv(defs, origBv64LinearDefs, partSortEnv, canonShared);
      partCanonDefsCacheSize = partFreshDefs.size;
      partCanonAbsCacheSize = partAbsSubst.size;
      partCanonSortCacheSize = partSortEnv.size;
      return partCanonEnvCache;
    };

    const checkSingleHyp = (hyp: SExpr, hIdx: number, allowCaseSplit: boolean): { ok: true } | { ok: false; code: string; message: string } => {
      const hKey = sexprKey(hyp);

      // (a) Verbatim original assertion (or direct conjunct of original `and`).
      if (origAssertKeys.has(hKey)) return { ok: true };

      // (a') Original assertion modulo conservative fresh definitions + subterm abstractions + exact Z/2^64Z linear identities + proved constant equalities.
      const partCanonDefs = partAbsSubst.size === 0 ? partFreshDefs : new Map<string, SExpr>([...partFreshDefs.entries(), ...partAbsSubst.entries()]);
      const hCanon = canonicalizeExprWithEnv(hyp, getPartCanonEnv(), emptyLocals, 0);
      if (canonShared.budget.exceeded) return { ok: false, code: "reduction-budget-exceeded", message: canonShared.budget.reason };
      const hCanonKey = sexprKey(hCanon);
      if (origCanonAssertKeys.has(hCanonKey)) return { ok: true };
      if (provedConstEqs.size > 0) {
        const combinedDefs = new Map<string, SExpr>(provedConstEqs);
        for (const [k, v] of partCanonDefs.entries()) combinedDefs.set(k, v);
        const hConstCanon = canonicalizeExpr(hyp, combinedDefs, origBv64LinearDefs, partSortEnv, emptyLocals, 0, canonShared);
        if (canonShared.budget.exceeded) return { ok: false, code: "reduction-budget-exceeded", message: canonShared.budget.reason };
        const hConstCanonKey = sexprKey(hConstCanon);
        for (let oi = 0; oi < orig.hypotheses.length; oi++) {
          const flat: SExpr[] = [];
          flattenAndConjuncts(orig.hypotheses[oi] as SExpr, flat);
          for (let oj = 0; oj < flat.length; oj++) {
            const ocExpr = canonicalizeExpr(flat[oj] as SExpr, provedConstEqs, origBv64LinearDefs, origSortEnv, emptyLocals, 0, canonShared);
            if (canonShared.budget.exceeded) return { ok: false, code: "reduction-budget-exceeded", message: canonShared.budget.reason };
            const oc = sexprKey(ocExpr);
            if (oc === hConstCanonKey) return { ok: true };
          }
        }
      }

      // (b) Earlier proved unconditional goal (verbatim or expanded modulo fresh defs / Z/2^64Z).
      if (provedGoalKeys.has(hKey) || provedCanonGoalKeys.has(hCanonKey) || provedLemmaCanonKeys.has(hCanonKey)) {
        chainedGoalsUsed += 1;
        return { ok: true };
      }

      // (b') Earlier proved conditional goal whose case assumptions are a subset of this part's case assumptions,
      //      OR implication transitivity `(P => Q)` + `(Q => R)` => `(P => R)`.
      if (partCaseAssumps.length > 0) {
        const curAssumpSet = new Set<string>(partCaseAssumps.map((a) => a.canonKey));
        const isChainablePendingCase = (pc: PendingCase): boolean => {
          if (!pc.assumptions.every((a) => curAssumpSet.has(a.canonKey))) return false;
          const allowedChainSyms = new Set<string>(origDeclNames);
          for (let ai = 0; ai < pc.assumptions.length; ai++) {
            const a = pc.assumptions[ai] as PendingCase["assumptions"][number];
            collectFreeSymbols(a.expr, new Set<string>(), allowedChainSyms);
          }
          for (let si = 0; si < pc.skolems.length; si++) {
            const sk = pc.skolems[si] as { name: string; sort: string };
            if (!allowedChainSyms.has(sk.name)) {
              if (partSortEnv.get(sk.name)?.retSort !== sk.sort) return false;
              allowedChainSyms.add(sk.name);
            }
          }
          return allSymbolsInScope(pc.goalExpanded, allowedChainSyms);
        };
        for (let ci = 0; ci < pendingCases.length; ci++) {
          const pc = pendingCases[ci] as PendingCase;
          if (!isChainablePendingCase(pc)) continue;
          const pcExpKey = sexprKey(pc.goalExpanded);
          if (pc.goalCanonKey === hCanonKey || pcExpKey === hKey) {
            partConsumedPendingIndices.push(ci);
            chainedGoalsUsed += 1;
            return { ok: true };
          }
        }
        if (isList(hCanon) && hCanon.items.length === 3 && isAtom(hCanon.items[0], "=>")) {
          const pKey = sexprKey(hCanon.items[1] as SExpr);
          const rKey = sexprKey(hCanon.items[2] as SExpr);
          const availableImps: Array<{ aKey: string; bKey: string; pendingIdx: number | null }> = [];
          for (let gi = 0; gi < provedPlainGoals.length; gi++) {
            const g = (provedPlainGoals[gi] as { canonExpr: SExpr }).canonExpr;
            if (isList(g) && g.items.length === 3 && isAtom(g.items[0], "=>")) {
              availableImps.push({ aKey: sexprKey(g.items[1] as SExpr), bKey: sexprKey(g.items[2] as SExpr), pendingIdx: null });
            }
          }
          for (let gi = 0; gi < provedSkolemGoals.length; gi++) {
            const sg = provedSkolemGoals[gi] as (typeof provedSkolemGoals)[number];
            if (partSortEnv.get(sg.skName)?.retSort !== sg.skSort) continue;
            const g = sg.canonExpr;
            if (isList(g) && g.items.length === 3 && isAtom(g.items[0], "=>")) {
              availableImps.push({ aKey: sexprKey(g.items[1] as SExpr), bKey: sexprKey(g.items[2] as SExpr), pendingIdx: null });
            }
          }
          for (let ci = 0; ci < pendingCases.length; ci++) {
            const pc = pendingCases[ci] as PendingCase;
            if (!isChainablePendingCase(pc)) continue;
            const g = pc.goalCanonExpr;
            if (isList(g) && g.items.length === 3 && isAtom(g.items[0], "=>")) {
              availableImps.push({ aKey: sexprKey(g.items[1] as SExpr), bKey: sexprKey(g.items[2] as SExpr), pendingIdx: ci });
            }
          }
          for (let i1 = 0; i1 < availableImps.length; i1++) {
            const imp1 = availableImps[i1] as { aKey: string; bKey: string; pendingIdx: number | null };
            if (imp1.aKey !== pKey) continue;
            for (let i2 = 0; i2 < availableImps.length; i2++) {
              const imp2 = availableImps[i2] as { aKey: string; bKey: string; pendingIdx: number | null };
              if (imp2.aKey === imp1.bKey && imp2.bKey === rKey) {
                if (imp1.pendingIdx !== null) partConsumedPendingIndices.push(imp1.pendingIdx);
                if (imp2.pendingIdx !== null) partConsumedPendingIndices.push(imp2.pendingIdx);
                chainedGoalsUsed += 1;
                return { ok: true };
              }
            }
          }
        }
      }

      // (b'') Uniform Substitution (subterm abstraction) checked BEFORE conservative fresh definitions
      //       so `(= origSym fresh)` matching `(= origSym compoundExpr)` in `orig` binds `fresh -> compoundExpr`
      //       rather than treating `fresh := origSym`.
      {
        const hypExp = expandOnly(hyp, partFreshDefs, 0);
        if (canonShared.budget.exceeded) return { ok: false, code: "reduction-budget-exceeded", message: canonShared.budget.reason };
        const hypFree = new Set<string>();
        collectFreeSymbols(hypExp, new Set<string>(), hypFree);
        const absVars = new Set<string>();
        for (const sym of hypFree) {
          if (partFreshConsts.has(sym) && !definedFreshConsts.has(sym) && !usedWitnessConsts.has(sym)) {
            absVars.add(sym);
          }
        }
        if (absVars.size > 0) {
          const tryMatchPool = (pool: readonly SExpr[]): boolean => {
            for (let ti = 0; ti < pool.length; ti++) {
              const target = pool[ti] as SExpr;
              const candSubst = new Map<string, SExpr>(partAbsSubst);
              if (!matchForallSubstitution(hypExp, target, absVars, new Set<string>(), candSubst)) continue;
              let valid = true;
              for (const u of absVars) {
                const boundTerm = candSubst.get(u);
                if (
                  boundTerm === undefined ||
                  boundTerm.kind !== "list" ||
                  !allSymbolsInScope(boundTerm, origDeclNames) ||
                  inferSmtSort(boundTerm, origSortEnv, emptyLocals) !== partFreshConsts.get(u)
                ) {
                  valid = false;
                  break;
                }
              }
              if (valid) {
                for (const [k, v] of candSubst.entries()) partAbsSubst.set(k, v);
                return true;
              }
            }
            return false;
          };
          const lemmaPool: SExpr[] = [...provedSubstitutedLemmas];
          for (let li = 0; li < provedLemmaExprs.length; li++) {
            lemmaPool.push((provedLemmaExprs[li] as { expanded: SExpr }).expanded);
          }
          if (tryMatchPool(origConjunctExprs) || tryMatchPool(lemmaPool)) {
            chainedGoalsUsed += 1;
            return { ok: true };
          }
        }
      }

      // (c) Single acyclic conservative definition of a fresh constant `(= fresh expr)` or `(= expr fresh)`,
      //     or bijective BV64 `(= base (bvadd p fresh))` (equivalent to `(= fresh (bvsub base p))`).
      if (isList(hyp) && hyp.items.length === 3 && isAtom(hyp.items[0], "=")) {
        const lhs = hyp.items[1] as SExpr;
        const rhs = hyp.items[2] as SExpr;
        const touchesPreRefFresh =
          (isAtom(lhs) && referencedFreshConsts.has(lhs.text)) ||
          (isAtom(rhs) && referencedFreshConsts.has(rhs.text));
        let freshName: string | null = null;
        let defExpr: SExpr | null = null;
        if (!touchesPreRefFresh) {
          if (isAtom(lhs) && partFreshConsts.has(lhs.text)) {
            freshName = lhs.text;
            defExpr = rhs;
          } else if (isAtom(rhs) && partFreshConsts.has(rhs.text)) {
            freshName = rhs.text;
            defExpr = lhs;
          } else if (isList(rhs) && rhs.items.length === 3 && isAtom(rhs.items[0], "bvadd")) {
            if (isAtom(rhs.items[2]) && partFreshConsts.get(rhs.items[2].text) === "(_ BitVec 64)" && !definedFreshConsts.has(rhs.items[2].text) && !referencedFreshConsts.has(rhs.items[2].text)) {
              freshName = rhs.items[2].text;
              defExpr = { kind: "list", items: [{ kind: "atom", text: "bvsub" }, lhs, rhs.items[1] as SExpr] };
            } else if (isAtom(rhs.items[1]) && partFreshConsts.get(rhs.items[1].text) === "(_ BitVec 64)" && !definedFreshConsts.has(rhs.items[1].text) && !referencedFreshConsts.has(rhs.items[1].text)) {
              freshName = rhs.items[1].text;
              defExpr = { kind: "list", items: [{ kind: "atom", text: "bvsub" }, lhs, rhs.items[2] as SExpr] };
            }
          }
        }
        if (freshName !== null && defExpr !== null) {
          if (definedFreshConsts.has(freshName) || usedWitnessConsts.has(freshName)) {
            return {
              ok: false,
              code: "reduction-duplicate-fresh-def",
              message: `part[${String(p)}] defines fresh symbol '${freshName}' more than once`,
            };
          }
          const defAllowed = partAbsSubst.size === 0 ? partDefinedSymbols : new Set<string>([...partDefinedSymbols, ...partAbsSubst.keys()]);
          if (!allSymbolsInScope(defExpr, defAllowed)) {
            if (exprContainsAnySymbol(defExpr, new Set<string>([freshName]), new Set<string>())) {
              return {
                ok: false,
                code: "reduction-unchecked-assertion",
                message: `part[${String(p)}] fresh definition '${freshName}' is cyclic or uses undefined symbol`,
              };
            }
            freshName = null;
            defExpr = null;
          }
          if (freshName !== null && defExpr !== null) {
            definedFreshConsts.add(freshName);
            partDefinedSymbols.add(freshName);
            partFreshDefs.set(freshName, defExpr);
            freshDefsChecked += 1;
            return { ok: true };
          }
        }
      }

      // (d) Conjunction decomposition `(and A1 ... Ak)`: valid if every conjunct is valid.
      //     If `allowCaseSplit` is true and a conjunct fails, fall through so `(and ...)` may still
      //     serve as a branch of an original `(or (and ...) ...)` case split.
      if (isList(hyp) && hyp.items.length >= 2 && isAtom(hyp.items[0], "and")) {
        let allCjsOk = true;
        let firstErr: { ok: false; code: string; message: string } | null = null;
        for (let ci = 1; ci < hyp.items.length; ci++) {
          const subRes = checkSingleHyp(hyp.items[ci] as SExpr, hIdx, false);
          if (!subRes.ok) {
            allCjsOk = false;
            firstErr = subRes;
            break;
          }
        }
        if (allCjsOk) return { ok: true };
        if (!allowCaseSplit && firstErr !== null) return firstErr;
      }

      // (e) Verbatim (or mod linear BV64) ground instantiation of a positive top-level `forall` in `orig`, `partLocalForalls`, or earlier proved Skolem theorems.
      const activeForalls =
        partLocalForalls.length === 0 && provedSkolemForalls.length === 0
          ? origForalls
          : [...origForalls, ...partLocalForalls, ...provedSkolemForalls];
      if (matchesForallInstantiation(hyp, activeForalls, partAllInScope, partSortEnv)) {
        instantiationsChecked += 1;
        return { ok: true };
      }
      for (let f = 0; f < activeForalls.length; f++) {
        if (matchesForallTemplateModLinear(hyp, activeForalls[f] as ForallTemplate, partAllInScope, partSortEnv, partCanonDefs, origBv64LinearDefs, canonShared)) {
          instantiationsChecked += 1;
          return { ok: true };
        }
        if (canonShared.budget.exceeded) return { ok: false, code: "reduction-budget-exceeded", message: canonShared.budget.reason };
      }

      // (e') 2-step modus ponens for proved range-disjointness lemmas:
      //      If `origForalls` has `∀fa. (Guard(fa) => Conseq(fa))` matching `hyp` at `fa := addr`,
      //      and `provedSkolemForalls` has `∀sk. ((bvult sk #xN) => Guard(base + sk))` (1 <= N <= 256)
      //      such that `addr === base + k` (mod Z/2^64Z) for some `0 <= k < N`, then `hyp` is proved!
      if (provedSkolemForalls.length > 0 && origForalls.length > 0) {
        for (let fi = 0; fi < origForalls.length; fi++) {
          const ofa = origForalls[fi] as ForallTemplate;
          if (ofa.vars.length !== 1 || ofa.varSorts[0] !== "(_ BitVec 64)") continue;
          if (!isList(ofa.body) || ofa.body.items.length !== 3 || !isAtom(ofa.body.items[0], "=>")) continue;
          const faGuard = ofa.body.items[1] as SExpr;
          const faConseq = ofa.body.items[2] as SExpr;
          const faSubst = new Map<string, SExpr>();
          if (!matchForallSubstitution(faConseq, stripAnnotation(hyp), new Set<string>(ofa.vars), new Set<string>(), faSubst)) continue;
          const addrTerm = faSubst.get(ofa.vars[0] as string);
          if (addrTerm === undefined || !allSymbolsInScope(addrTerm, partAllInScope)) continue;
          const guardAtAddr = substSexprVars(faGuard, faSubst, new Set<string>());
          for (let si = 0; si < provedSkolemForalls.length; si++) {
            const psk = provedSkolemForalls[si] as ForallTemplate;
            if (psk.vars.length !== 1 || psk.varSorts[0] !== "(_ BitVec 64)") continue;
            if (!isList(psk.body) || psk.body.items.length !== 3 || !isAtom(psk.body.items[0], "=>")) continue;
            const skAnt = psk.body.items[1] as SExpr;
            const skConseq = psk.body.items[2] as SExpr;
            const skVar = psk.vars[0] as string;
            if (!isList(skAnt) || skAnt.items.length !== 3 || !isAtom(skAnt.items[0], "bvult") || !isAtom(skAnt.items[1], skVar) || !isAtom(skAnt.items[2])) continue;
            const boundH = parseHex64(skAnt.items[2].text);
            if (boundH === null || boundH.hi !== 0 || boundH.lo < 1 || boundH.lo > 256) continue;
            const guardAtAddrCanon = canonicalizeExpr(guardAtAddr, partCanonDefs, origBv64LinearDefs, partSortEnv, emptyLocals, 0, canonShared);
            if (canonShared.budget.exceeded) return { ok: false, code: "reduction-budget-exceeded", message: canonShared.budget.reason };
            for (let k = 0; k < boundH.lo; k++) {
              const kAtom: SExpr = { kind: "atom", text: formatHex64(0, k) };
              const instGuard = substSexprVars(skConseq, new Map<string, SExpr>([[skVar, kAtom]]), new Set<string>());
              const instGuardCanon = canonicalizeExpr(instGuard, partCanonDefs, origBv64LinearDefs, partSortEnv, emptyLocals, 0, canonShared);
              if (canonShared.budget.exceeded) return { ok: false, code: "reduction-budget-exceeded", message: canonShared.budget.reason };
              if (sexprEquals(instGuardCanon, guardAtAddrCanon)) {
                instantiationsChecked += 1;
                return { ok: true };
              }
            }
          }
        }
      }

      // (f) Consequences of `(= P (forall ((v T)) Body))` in `orig`:
      //     - `(=> P Body[v := t])` (always sound)
      //     - `(= P Body[v := t])` when `P` is asserted true in `orig`
      //     - `(= P false)` when `P` is asserted false in `orig`
      //     - `(not Body[v := wh])` when `P` is asserted false in `orig`, for ONE fresh witness `wh`
      //     - `(=> (not P) (not Body[v := wh]))` for ONE fresh witness `wh`
      for (let ei = 0; ei < origBoolForallEqs.length; ei++) {
        const bfe = origBoolForallEqs[ei] as (typeof origBoolForallEqs)[number];
        // `(= P false)` when `P` is false in orig
        if (bfe.flagFalse && isList(hyp) && hyp.items.length === 3 && isAtom(hyp.items[0], "=") && sexprEquals(hyp.items[1] as SExpr, bfe.flag) && isAtom(hyp.items[2], "false")) {
          return { ok: true };
        }
        // `(=> P Body[v := t])`
        if (isList(hyp) && hyp.items.length === 3 && isAtom(hyp.items[0], "=>") && sexprEquals(hyp.items[1] as SExpr, bfe.flag)) {
          if (matchesForallTemplateModLinear(hyp.items[2] as SExpr, bfe.tmpl, partAllInScope, partSortEnv, partFreshDefs, origBv64LinearDefs, canonShared)) {
            instantiationsChecked += 1;
            return { ok: true };
          }
          if (canonShared.budget.exceeded) return { ok: false, code: "reduction-budget-exceeded", message: canonShared.budget.reason };
        }
        // `(= P Body[v := t])` when `P` is asserted true in `orig`
        if (bfe.flagTrue && isList(hyp) && hyp.items.length === 3 && isAtom(hyp.items[0], "=") && sexprEquals(hyp.items[1] as SExpr, bfe.flag)) {
          if (matchesForallTemplateModLinear(hyp.items[2] as SExpr, bfe.tmpl, partAllInScope, partSortEnv, partFreshDefs, origBv64LinearDefs, canonShared)) {
            instantiationsChecked += 1;
            return { ok: true };
          }
          if (canonShared.budget.exceeded) return { ok: false, code: "reduction-budget-exceeded", message: canonShared.budget.reason };
        }
        // Existential witness elimination: `(not Body[v := wh])` (if `flagFalse`) or `(=> (not P) (not Body[v := wh]))`
        let negBodyCandidate: SExpr | null = null;
        if (bfe.flagFalse && isList(hyp) && hyp.items.length === 2 && isAtom(hyp.items[0], "not")) {
          negBodyCandidate = hyp.items[1] as SExpr;
        } else if (
          isList(hyp) &&
          hyp.items.length === 3 &&
          isAtom(hyp.items[0], "=>") &&
          isList(hyp.items[1]) &&
          hyp.items[1].items.length === 2 &&
          isAtom(hyp.items[1].items[0], "not") &&
          sexprEquals(hyp.items[1].items[1] as SExpr, bfe.flag) &&
          isList(hyp.items[2]) &&
          hyp.items[2].items.length === 2 &&
          isAtom(hyp.items[2].items[0], "not")
        ) {
          negBodyCandidate = hyp.items[2].items[1] as SExpr;
        }
        if (negBodyCandidate !== null && bfe.tmpl.vars.length === 1) {
          const subst = new Map<string, SExpr>();
          const bound = new Set<string>(bfe.tmpl.vars);
          if (matchForallSubstitution(bfe.tmpl.body, stripAnnotation(negBodyCandidate), bound, new Set<string>(), subst)) {
            const wit = subst.get(bfe.tmpl.vars[0] as string);
            if (
              wit !== undefined &&
              isAtom(wit) &&
              partFreshConsts.get(wit.text) === bfe.tmpl.varSorts[0] &&
              !definedFreshConsts.has(wit.text) &&
              !usedWitnessConsts.has(wit.text) &&
              !partAbsSubst.has(wit.text)
            ) {
              usedWitnessConsts.add(wit.text);
              partDefinedSymbols.add(wit.text);
              instantiationsChecked += 1;
              return { ok: true };
            }
          }
        }
      }

      // (g) Weakening of original implications `(=> Cond (and C1 ... Ck))` (e.g. `bsf` guards):
      //     implies `(=> Cond Ci)` and `(=> Cond (and ... Body[v := t]))`.
      if (isList(hyp) && hyp.items.length === 3 && isAtom(hyp.items[0], "=>")) {
        const hCond = hyp.items[1] as SExpr;
        const hConseq = hyp.items[2] as SExpr;
        for (let ii = 0; ii < origImplications.length; ii++) {
          const oi = origImplications[ii] as { cond: SExpr; conseq: SExpr };
          if (!sexprEquals(hCond, oi.cond)) continue;
          const origCjs: SExpr[] = [];
          flattenAndConjuncts(oi.conseq, origCjs);
          const origCjKeys = new Set<string>(origCjs.map((x) => sexprKey(x)));
          const origCjForalls: ForallTemplate[] = [];
          for (let k = 0; k < origCjs.length; k++) {
            const fa = parseForallExpr(origCjs[k] as SExpr);
            if (fa !== null) origCjForalls.push(fa);
          }
          const candCjs: SExpr[] = [];
          flattenAndConjuncts(hConseq, candCjs);
          let allOk = true;
          for (let k = 0; k < candCjs.length; k++) {
            const cc = candCjs[k] as SExpr;
            if (isAtom(cc, "true") || origCjKeys.has(sexprKey(cc))) continue;
            let matchedFa = false;
            for (let f = 0; f < origCjForalls.length; f++) {
              if (matchesForallTemplateModLinear(cc, origCjForalls[f] as ForallTemplate, partAllInScope, partSortEnv, partFreshDefs, origBv64LinearDefs, canonShared)) {
                matchedFa = true;
                break;
              }
            }
            if (!matchedFa) {
              allOk = false;
              break;
            }
          }
          if (allOk) {
            instantiationsChecked += 1;
            return { ok: true };
          }
        }
      }

      // (h) Branch assumption of an `(ite (exists ((v T)) P(v)) T E)` goal conjunct:
      if (allowCaseSplit && origIteExistsGoals.length > 0 && partIteTag === null) {
        for (let gi = 0; gi < origIteExistsGoals.length; gi++) {
          const ig = origIteExistsGoals[gi] as (typeof origIteExistsGoals)[number];
          // Then-branch: `P(ew)` with fresh unconstrained witness `ew` of sort `T`
          const subst = new Map<string, SExpr>();
          const bound = new Set<string>(ig.existsTmpl.vars);
          if (matchForallSubstitution(ig.existsTmpl.body, stripAnnotation(hyp), bound, new Set<string>(), subst)) {
            const ew = subst.get(ig.existsTmpl.vars[0] as string);
            if (
              ew !== undefined &&
              isAtom(ew) &&
              partFreshConsts.get(ew.text) === ig.existsTmpl.varSorts[0] &&
              !definedFreshConsts.has(ew.text) &&
              !usedWitnessConsts.has(ew.text) &&
              !partAbsSubst.has(ew.text)
            ) {
              usedWitnessConsts.add(ew.text);
              partDefinedSymbols.add(ew.text);
              partIteTag = { goalKey: ig.goalKey, branch: "then", branchAssumpCanonKey: hCanonKey, witnessName: ew.text };
              partCaseAssumps.push({ expr: hyp, canonExpr: hCanon, key: hKey, canonKey: hCanonKey });
              return { ok: true };
            }
          }
          // Else-branch: `(forall ((v T)) (not P(v)))`
          const fa = parseForallExpr(hyp);
          if (
            fa !== null &&
            fa.vars.length === 1 &&
            fa.varSorts[0] === ig.existsTmpl.varSorts[0] &&
            isList(fa.body) &&
            fa.body.items.length === 2 &&
            isAtom(fa.body.items[0], "not")
          ) {
            const alphaSubst = new Map<string, SExpr>([[ig.existsTmpl.vars[0] as string, { kind: "atom", text: fa.vars[0] as string }]]);
            const expectedBody = substSexprVars(ig.existsTmpl.body, alphaSubst, new Set<string>());
            if (sexprEquals(fa.body.items[1] as SExpr, expectedBody)) {
              partIteTag = { goalKey: ig.goalKey, branch: "else", branchAssumpCanonKey: hCanonKey };
              partLocalForalls.push(fa);
              partCaseAssumps.push({ expr: hyp, canonExpr: hCanon, key: hKey, canonKey: hCanonKey });
              return { ok: true };
            }
          }
        }
      }

      // (i) Pending case-split assumption (MUST be discharged by a closed case-split across parts,
      //     otherwise fails closed with `reduction-unchecked-assertion`!).
      if (
        allowCaseSplit &&
        !isAtom(hyp, "false") &&
        !isAtom(hyp, "true") &&
        !exprContainsQuantifier(hyp) &&
        allSymbolsInScope(hyp, partAllInScope) &&
        inferSmtSort(hyp, partSortEnv, emptyLocals) === "Bool"
      ) {
        partCaseAssumps.push({ expr: hyp, canonExpr: hCanon, key: hKey, canonKey: hCanonKey });
        return { ok: true };
      }

      return {
        ok: false,
        code: "reduction-unchecked-assertion",
        message: `part[${String(p)}] assertion[${String(hIdx)}] is not a verbatim original assertion, earlier goal, fresh definition, or forall instantiation`,
      };
    };

    for (let h = 0; h < part.hypotheses.length; h++) {
      const hyp = part.hypotheses[h] as SExpr;
      const res = checkSingleHyp(hyp, h, true);
      if (!res.ok) {
        return { ok: false, code: res.code, message: res.message, partIndex: p };
      }
      const hFree = new Set<string>();
      collectFreeSymbols(hyp, new Set<string>(), hFree);
      for (const sym of hFree) {
        if (partFreshConsts.has(sym) && !definedFreshConsts.has(sym)) {
          referencedFreshConsts.add(sym);
        }
      }
    }

    // Identify unconstrained fresh Skolem constants that actually occur free in the part's goal.
    const combinedGoalDefs = new Map<string, SExpr>(partFreshDefs);
    for (const [k, v] of partAbsSubst.entries()) combinedGoalDefs.set(k, v);
    const goalExpanded = expandOnly(part.goal, combinedGoalDefs, 0);
    if (canonShared.budget.exceeded) {
      return { ok: false, code: "reduction-budget-exceeded", message: canonShared.budget.reason, partIndex: p };
    }
    const goalCanon = canonicalizeExprWithEnv(part.goal, getPartCanonEnv(), emptyLocals, 0);
    if (canonShared.budget.exceeded) {
      return { ok: false, code: "reduction-budget-exceeded", message: canonShared.budget.reason, partIndex: p };
    }
    const goalFree = new Set<string>();
    collectFreeSymbols(goalExpanded, new Set<string>(), goalFree);
    const usedSkolems: Array<{ name: string; sort: string }> = [];
    for (const [fc, fSort] of partFreshConsts.entries()) {
      if (!definedFreshConsts.has(fc) && !usedWitnessConsts.has(fc) && !partAbsSubst.has(fc) && goalFree.has(fc)) {
        usedSkolems.push({ name: fc, sort: fSort });
      }
    }

    const partWitnessSorts = new Map<string, string>();
    for (const wn of usedWitnessConsts) {
      const ws = partFreshConsts.get(wn);
      if (ws !== undefined) partWitnessSorts.set(wn, ws);
    }

    if (partCaseAssumps.length === 0) {
      recordUnconditionalGoal(part.goal, goalExpanded, goalCanon, usedSkolems, partAbsSubst.size > 0, partWitnessSorts);
    } else {
      pendingCases.push({
        partIndex: p,
        assumptions: partCaseAssumps,
        goalExpr: part.goal,
        goalExpanded,
        goalCanonExpr: goalCanon,
        goalKey: sexprKey(part.goal),
        goalCanonKey: sexprKey(goalCanon),
        skolems: usedSkolems,
        consumedPendingIndices: partConsumedPendingIndices,
        iteExistsTag: partIteTag,
        discharged: false,
      });
    }
  }

  // 2b. Discharge closed case-splits across parts (Excluded Middle, original OR-elimination,
  //     exhaustive BV64 stride partition, and `(ite (exists ...) T E)`).
  // Canonicalize original OR-hypotheses for OR-elimination.
  const origOrCanonGroups: Set<string>[] = [];
  for (let i = 0; i < origOrHypotheses.length; i++) {
    const grp = origOrHypotheses[i] as SExpr[];
    const keys = new Set<string>();
    for (let j = 0; j < grp.length; j++) {
      keys.add(sexprKey(canonOrig(grp[j] as SExpr)));
    }
    if (keys.size >= 2) origOrCanonGroups.push(keys);
  }

  // Iteratively collapse case splits by grouping pending cases that share the same goal + skolem.
  type AssumpEntry = { expr: SExpr; canonExpr: SExpr };
  type CaseRecord = {
    assumps: Map<string, AssumpEntry>;
    goalExpr: SExpr;
    goalExpanded: SExpr;
    goalCanonExpr: SExpr;
    goalCanonKey: string;
    skolems: Array<{ name: string; sort: string }>;
    iteExistsTag: IteExistsTag | null;
    sourceIndices: number[];
  };
  const activeRecords: CaseRecord[] = [];
  for (let i = 0; i < pendingCases.length; i++) {
    const pc = pendingCases[i] as PendingCase;
    if (pc.discharged) continue;
    const m = new Map<string, AssumpEntry>();
    for (let j = 0; j < pc.assumptions.length; j++) {
      const a = pc.assumptions[j] as PendingCase["assumptions"][number];
      m.set(a.canonKey, { expr: a.expr, canonExpr: a.canonExpr });
    }
    activeRecords.push({
      assumps: m,
      goalExpr: pc.goalExpr,
      goalExpanded: pc.goalExpanded,
      goalCanonExpr: pc.goalCanonExpr,
      goalCanonKey: pc.goalCanonKey,
      skolems: pc.skolems,
      iteExistsTag: pc.iteExistsTag,
      sourceIndices: [i],
    });
  }

  // Mark chained helper lemmas (proved under assumption A and consumed by another pending case under A)
  // as discharged once the consuming case is discharged!
  const helperLemmaSources = new Map<number, number[]>();
  for (let i = 0; i < pendingCases.length; i++) {
    const pc = pendingCases[i] as PendingCase;
    if (pc.discharged) continue;
    const aKeys = new Set<string>(pc.assumptions.map((a) => a.canonKey));
    for (let j = i + 1; j < pendingCases.length; j++) {
      const later = pendingCases[j] as PendingCase;
      const laterKeys = new Set<string>(later.assumptions.map((a) => a.canonKey));
      let subset = true;
      for (const k of aKeys) if (!laterKeys.has(k)) { subset = false; break; }
      if (subset) {
        const list = helperLemmaSources.get(j) ?? [];
        list.push(i);
        helperLemmaSources.set(j, list);
      }
    }
  }

  let progress = true;
  let iterGuard = 0;
  while (progress && iterGuard < 32) {
    progress = false;
    iterGuard += 1;

    // Group activeRecords by goalCanonKey
    const byGoal = new Map<string, CaseRecord[]>();
    for (let i = 0; i < activeRecords.length; i++) {
      const r = activeRecords[i] as CaseRecord;
      if (r.assumps.size === 0) continue;
      const list = byGoal.get(r.goalCanonKey) ?? [];
      list.push(r);
      byGoal.set(r.goalCanonKey, list);
    }

    const added: CaseRecord[] = [];
    const seenMergedKey = new Set<string>();
    const sigOf = (
      gk: string,
      m: Map<string, AssumpEntry>,
      sks: readonly { name: string; sort: string }[],
      tag: IteExistsTag | null,
    ): string => {
      const ks = Array.from(m.keys()).sort();
      const tagKey = tag === null ? "" : tag.goalKey + ":" + tag.branch + ":" + (tag.witnessName ?? "");
      return gk + "||" + skolemsSig(sks) + "||" + tagKey + "||" + ks.join("&&");
    };
    for (let i = 0; i < activeRecords.length; i++) {
      const r = activeRecords[i] as CaseRecord;
      seenMergedKey.add(sigOf(r.goalCanonKey, r.assumps, r.skolems, r.iteExistsTag));
    }

    for (const [gk, list] of byGoal.entries()) {
      // (1) 2-way Excluded Middle: same remaining assumptions, same Skolems, one has C and the other has !C.
      for (let i = 0; i < list.length; i++) {
        const r1 = list[i] as CaseRecord;
        for (let j = i + 1; j < list.length; j++) {
          const r2 = list[j] as CaseRecord;
          if (r1.assumps.size !== r2.assumps.size) continue;
          if (!skolemsMatch(r1.skolems, r2.skolems)) continue;
          const diff1: Array<[string, AssumpEntry]> = [];
          const diff2: Array<[string, AssumpEntry]> = [];
          for (const [k, e] of r1.assumps.entries()) if (!r2.assumps.has(k)) diff1.push([k, e]);
          for (const [k, e] of r2.assumps.entries()) if (!r1.assumps.has(k)) diff2.push([k, e]);
          if (
            diff1.length === 1 &&
            diff2.length === 1 &&
            isExactComplementBool(
              (diff1[0] as [string, AssumpEntry])[1].canonExpr,
              (diff2[0] as [string, AssumpEntry])[1].canonExpr,
            )
          ) {
            const nextMap = new Map<string, AssumpEntry>(r1.assumps);
            nextMap.delete((diff1[0] as [string, AssumpEntry])[0]);
            const sharedTag = sameIteExistsTag(r1.iteExistsTag, r2.iteExistsTag);
            const nextTag = sharedTag !== null && nextMap.has(sharedTag.branchAssumpCanonKey) ? sharedTag : null;
            const mergedSig = sigOf(gk, nextMap, r1.skolems, nextTag);
            if (!seenMergedKey.has(mergedSig)) {
              seenMergedKey.add(mergedSig);
              const srcs = Array.from(new Set<number>([...r1.sourceIndices, ...r2.sourceIndices]));
              added.push({
                assumps: nextMap,
                goalExpr: r1.goalExpr,
                goalExpanded: r1.goalExpanded,
                goalCanonExpr: r1.goalCanonExpr,
                goalCanonKey: gk,
                skolems: r1.skolems,
                iteExistsTag: nextTag,
                sourceIndices: srcs,
              });
              progress = true;
            }
          }
        }
      }

      // (2) Original OR-elimination: for each `origOrCanonGroups`, check if all disjuncts exist with the same base assumptions + Skolems.
      for (let oi = 0; oi < origOrCanonGroups.length; oi++) {
        const orSet = origOrCanonGroups[oi] as Set<string>;
        // Group records in `list` by their assumption map minus any key in `orSet` (plus Skolem signature).
        const byBase = new Map<string, { baseMap: Map<string, AssumpEntry>; covered: Set<string>; srcs: number[]; sample: CaseRecord; sharedTag: IteExistsTag | null }>();
        for (let i = 0; i < list.length; i++) {
          const r = list[i] as CaseRecord;
          let matchedKey: string | null = null;
          for (const k of r.assumps.keys()) {
            if (orSet.has(k)) {
              matchedKey = k;
              break;
            }
          }
          if (matchedKey === null) continue;
          const baseMap = new Map<string, AssumpEntry>(r.assumps);
          baseMap.delete(matchedKey);
          const recTag = r.iteExistsTag !== null && baseMap.has(r.iteExistsTag.branchAssumpCanonKey) ? r.iteExistsTag : null;
          const bSig = sigOf(gk, baseMap, r.skolems, recTag);
          let entry = byBase.get(bSig);
          if (entry === undefined) {
            entry = { baseMap, covered: new Set<string>(), srcs: [], sample: r, sharedTag: recTag };
            byBase.set(bSig, entry);
          }
          entry.covered.add(matchedKey);
          for (let s = 0; s < r.sourceIndices.length; s++) entry.srcs.push(r.sourceIndices[s] as number);
        }
        for (const entry of byBase.values()) {
          if (entry.covered.size === orSet.size) {
            const mergedSig = sigOf(gk, entry.baseMap, entry.sample.skolems, entry.sharedTag);
            if (!seenMergedKey.has(mergedSig)) {
              seenMergedKey.add(mergedSig);
              added.push({
                assumps: entry.baseMap,
                goalExpr: entry.sample.goalExpr,
                goalExpanded: entry.sample.goalExpanded,
                goalCanonExpr: entry.sample.goalCanonExpr,
                goalCanonKey: gk,
                skolems: entry.sample.skolems,
                iteExistsTag: entry.sharedTag,
                sourceIndices: Array.from(new Set<number>(entry.srcs)),
              });
              progress = true;
            }
          }
        }
      }

      // (3) Exhaustive BV64 stride partition on a Skolem constant `sk`:
      //     `sk < done`, `sk == done + 0 .. done + (K-1)`, plus either `sk >= done + K`
      //     or antecedent `(bvult sk (bvadd done K))` in the goal itself.
      const singleRecs = list.filter((r) => r.assumps.size === 1 && r.skolems.length === 1);
      if (singleRecs.length >= 2) {
        for (let i = 0; i < singleRecs.length; i++) {
          const loRec = singleRecs[i] as CaseRecord;
          const loExpr = (Array.from(loRec.assumps.values())[0] as AssumpEntry).canonExpr;
          const skName = (loRec.skolems[0] as { name: string }).name;
          if (!isList(loExpr) || loExpr.items.length !== 3 || !isAtom(loExpr.items[0], "bvult") || !isAtom(loExpr.items[1], skName)) {
            continue;
          }
          const doneExpr = loExpr.items[2] as SExpr;
          if (!allSymbolsInScope(doneExpr, origDeclNames)) continue;
          const offsets = new Map<number, CaseRecord>();
          const geBounds = new Map<number, CaseRecord>();
          for (let j = 0; j < singleRecs.length; j++) {
            const rr = singleRecs[j] as CaseRecord;
            if (!skolemsMatch(loRec.skolems, rr.skolems)) continue;
            const e = (Array.from(rr.assumps.values())[0] as AssumpEntry).canonExpr;
            if (isList(e) && e.items.length === 3 && isAtom(e.items[0], "=")) {
              const other = isAtom(e.items[1], skName) ? (e.items[2] as SExpr) : isAtom(e.items[2], skName) ? (e.items[1] as SExpr) : null;
              if (other !== null) {
                const off = extractBv64OffsetFromDone(other, doneExpr, origSortEnv, canonShared);
                if (off !== null) offsets.set(off, rr);
              }
            } else if (isList(e) && e.items.length === 3 && isAtom(e.items[0], "bvuge") && isAtom(e.items[1], skName)) {
              const off = extractBv64OffsetFromDone(e.items[2] as SExpr, doneExpr, origSortEnv, canonShared);
              if (off !== null && off >= 1) geBounds.set(off, rr);
            }
          }
          let K = 0;
          while (offsets.has(K) && K <= 64) K += 1;
          if (K >= 1) {
            const geRec = geBounds.get(K);
            let vacuousHi = false;
            if (geRec === undefined && isList(loRec.goalCanonExpr) && loRec.goalCanonExpr.items.length === 3 && isAtom(loRec.goalCanonExpr.items[0], "=>")) {
              const antCjs: SExpr[] = [];
              flattenAndConjuncts(loRec.goalCanonExpr.items[1] as SExpr, antCjs);
              for (let a = 0; a < antCjs.length; a++) {
                const ac = antCjs[a] as SExpr;
                if (isList(ac) && ac.items.length === 3 && isAtom(ac.items[0], "bvult") && isAtom(ac.items[1], skName)) {
                  if (extractBv64OffsetFromDone(ac.items[2] as SExpr, doneExpr, origSortEnv, canonShared) === K) {
                    vacuousHi = true;
                    break;
                  }
                }
              }
            }
            if (geRec !== undefined || vacuousHi) {
              const emptyMap = new Map<string, AssumpEntry>();
              const mergedSig = sigOf(gk, emptyMap, loRec.skolems, null);
              if (!seenMergedKey.has(mergedSig)) {
                seenMergedKey.add(mergedSig);
                const srcs = new Set<number>(loRec.sourceIndices);
                for (let k = 0; k < K; k++) {
                  const rec = offsets.get(k) as CaseRecord;
                  for (let s = 0; s < rec.sourceIndices.length; s++) srcs.add(rec.sourceIndices[s] as number);
                }
                if (geRec !== undefined) {
                  for (let s = 0; s < geRec.sourceIndices.length; s++) srcs.add(geRec.sourceIndices[s] as number);
                }
                added.push({
                  assumps: emptyMap,
                  goalExpr: loRec.goalExpr,
                  goalExpanded: loRec.goalExpanded,
                  goalCanonExpr: loRec.goalCanonExpr,
                  goalCanonKey: gk,
                  skolems: loRec.skolems,
                  iteExistsTag: null,
                  sourceIndices: Array.from(srcs),
                });
                progress = true;
              }
            }
          }
        }
      }
    }

    for (let i = 0; i < added.length; i++) {
      const rec = added[i] as CaseRecord;
      activeRecords.push(rec);
      if (rec.assumps.size === 0) {
        recordUnconditionalGoal(rec.goalExpr, rec.goalExpanded, rec.goalCanonExpr, rec.skolems, true, new Map<string, string>());
        const markQueue = [...rec.sourceIndices];
        while (markQueue.length > 0) {
          const idx = markQueue.pop() as number;
          const pc = pendingCases[idx];
          if (pc === undefined || pc.discharged) continue;
          pc.discharged = true;
          const helpers = helperLemmaSources.get(idx);
          if (helpers !== undefined) {
            for (let h = 0; h < helpers.length; h++) markQueue.push(helpers[h] as number);
          }
        }
      }
    }
  }

  // Discharge `(ite (exists ...) T E)` goals using only records whose sole remaining assumption
  // is the matching branch assumption (no extra undischarged assumptions) and with strict
  // eigenvariable freshness on universal introduction.
  for (let gi = 0; gi < origIteExistsGoals.length; gi++) {
    const ig = origIteExistsGoals[gi] as (typeof origIteExistsGoals)[number];
    const isEligibleIteRecord = (r: CaseRecord, branch: "then" | "else"): boolean => {
      const tag = r.iteExistsTag;
      if (tag === null || tag.goalKey !== ig.goalKey || tag.branch !== branch) return false;
      return r.assumps.size === 1 && r.assumps.has(tag.branchAssumpCanonKey);
    };
    const thenRecords = activeRecords.filter((r) => isEligibleIteRecord(r, "then"));
    const elseRecords = activeRecords.filter((r) => isEligibleIteRecord(r, "else"));
    if (thenRecords.length === 0 && elseRecords.length === 0) continue;

    const thenCjs: SExpr[] = [];
    flattenAndConjuncts(ig.thenExpr, thenCjs);
    const elseCjs: SExpr[] = [];
    flattenAndConjuncts(ig.elseExpr, elseCjs);
    const matchedRecords: CaseRecord[] = [];

    const matchesCaseCj = (tc: SExpr, records: readonly CaseRecord[]): boolean => {
      const tcRawKey = sexprKey(tc);
      const tck = sexprKey(canonOrig(tc));
      if (provedGoalKeys.has(tcRawKey) || provedCanonGoalKeys.has(tck)) return true;
      for (let ci = 0; ci < records.length; ci++) {
        const r = records[ci] as CaseRecord;
        if (r.skolems.length !== 0) continue;
        if (!allSymbolsInScope(r.goalExpanded, origDeclNames)) continue;
        if (r.goalCanonKey === tck || sexprKey(r.goalExpanded) === tcRawKey) {
          matchedRecords.push(r);
          return true;
        }
      }
      const fa = parseForallExpr(tc);
      if (fa !== null && fa.vars.length === 1) {
        // Also allow an unconditionally proved Skolem goal to cover a branch `forall`.
        for (let i = 0; i < provedSkolemGoals.length; i++) {
          const sg = provedSkolemGoals[i] as (typeof provedSkolemGoals)[number];
          if (sg.skSort !== fa.varSorts[0]) continue;
          if (sexprHasBinderName(fa.body, sg.skName)) continue;
          const skSortEnv = new Map<string, SortSig>(origSortEnv);
          skSortEnv.set(sg.skName, { paramSorts: [], retSort: sg.skSort });
          const skSubst = new Map<string, SExpr>([[fa.vars[0] as string, { kind: "atom", text: sg.skName }]]);
          const instBody = substSexprVars(fa.body, skSubst, new Set<string>());
          const instCanon = canonicalizeExpr(instBody, emptyDefs, origBv64LinearDefs, skSortEnv, emptyLocals, 0, canonShared);
          if (canonShared.budget.exceeded) return false;
          if (sexprEquals(instCanon, sg.canonExpr)) return true;
        }
        for (let ci = 0; ci < records.length; ci++) {
          const r = records[ci] as CaseRecord;
          if (r.skolems.length !== 1) continue;
          const sk = r.skolems[0] as { name: string; sort: string };
          if (sk.sort !== fa.varSorts[0]) continue;
          // Eigenvariable freshness: `sk` must not be the branch witness, must not occur free in
          // any remaining assumption of `r`, must not be captured by an inner binder of `fa.body`,
          // and `r.goalExpanded` must only reference `origDeclNames ∪ {sk.name}`.
          if (r.iteExistsTag?.witnessName === sk.name) continue;
          if (sexprHasBinderName(fa.body, sk.name)) continue;
          let skFreeInAssump = false;
          for (const a of r.assumps.values()) {
            if (exprMentionsSymbolFree(a.expr, sk.name) || exprMentionsSymbolFree(a.canonExpr, sk.name)) {
              skFreeInAssump = true;
              break;
            }
          }
          if (skFreeInAssump) continue;
          const allowedWithSk = new Set<string>(origDeclNames);
          allowedWithSk.add(sk.name);
          if (!allSymbolsInScope(r.goalExpanded, allowedWithSk)) continue;
          const skSortEnv = new Map<string, SortSig>(origSortEnv);
          skSortEnv.set(sk.name, { paramSorts: [], retSort: sk.sort });
          const skSubst = new Map<string, SExpr>([[fa.vars[0] as string, { kind: "atom", text: sk.name }]]);
          const instBody = substSexprVars(fa.body, skSubst, new Set<string>());
          const instCanon = canonicalizeExpr(instBody, emptyDefs, origBv64LinearDefs, skSortEnv, emptyLocals, 0, canonShared);
          if (canonShared.budget.exceeded) return false;
          if (sexprEquals(instCanon, r.goalCanonExpr)) {
            matchedRecords.push(r);
            return true;
          }
        }
      }
      return false;
    };

    if (
      thenCjs.every((tc) => matchesCaseCj(tc, thenRecords)) &&
      elseCjs.every((ec) => matchesCaseCj(ec, elseRecords)) &&
      matchedRecords.length > 0
    ) {
      provedGoalKeys.add(ig.goalKey);
      // Discharge ONLY the pending cases that actually proved a branch conjunct (plus any helper
      // lemmas they consumed via `(b')`).
      const markQueue: number[] = [];
      for (let m = 0; m < matchedRecords.length; m++) {
        const rec = matchedRecords[m] as CaseRecord;
        for (let s = 0; s < rec.sourceIndices.length; s++) {
          markQueue.push(rec.sourceIndices[s] as number);
        }
      }
      while (markQueue.length > 0) {
        const idx = markQueue.pop() as number;
        const pc = pendingCases[idx];
        if (pc === undefined || pc.discharged) continue;
        pc.discharged = true;
        for (let h = 0; h < pc.consumedPendingIndices.length; h++) {
          markQueue.push(pc.consumedPendingIndices[h] as number);
        }
      }
    }
  }

  // Discharge bounded finite-domain existential OR-elimination (`slim_teddy_4b_avx512` hit exit):
  // If `orig` goal has `(= F (exists ((v BV64)) (and (0 <= v < N) Body)))`, `F` is proved unconditionally,
  // and for every disjunct `C_j` of an `origOrCanonGroups` group some pending case under `{C_j}` proves
  // `Body[v := k]` for some `k in [0, N)`, then all those pending cases discharge and the goal conjunct is proved.
  for (let g = 0; g < origGoalConjunctsAll.length; g++) {
    const gc = origGoalConjunctsAll[g] as SExpr;
    if (!isList(gc) || gc.items.length !== 3 || !isAtom(gc.items[0], "=")) continue;
    const fExpr = gc.items[1] as SExpr;
    const qEx = parseExistsExpr(gc.items[2] as SExpr);
    if (qEx === null || qEx.vars.length !== 1 || qEx.varSorts[0] !== "(_ BitVec 64)") continue;
    if (!isList(qEx.body) || qEx.body.items.length !== 3 || !isAtom(qEx.body.items[0], "and")) continue;
    const fCanonKey = sexprKey(canonOrig(fExpr));
    if (!provedGoalKeys.has(sexprKey(fExpr)) && !provedCanonGoalKeys.has(fCanonKey)) continue;
    const rangeCjs: SExpr[] = [];
    flattenAndConjuncts(qEx.body.items[1] as SExpr, rangeCjs);
    let boundN: number | null = null;
    const vName = qEx.vars[0] as string;
    for (let r = 0; r < rangeCjs.length; r++) {
      const rc = rangeCjs[r] as SExpr;
      if (isList(rc) && rc.items.length === 3 && isAtom(rc.items[0], "bvult") && isAtom(rc.items[1], vName) && isAtom(rc.items[2])) {
        const h = parseHex64(rc.items[2].text);
        if (h !== null && h.hi === 0 && h.lo >= 1 && h.lo <= 64) boundN = h.lo;
      }
    }
    if (boundN === null) continue;
    const innerBody = qEx.body.items[2] as SExpr;
    const validInstanceCanonKeys = new Set<string>();
    for (let k = 0; k < boundN; k++) {
      const kSubst = new Map<string, SExpr>([[vName, { kind: "atom", text: formatHex64(0, k) }]]);
      const inst = substSexprVars(innerBody, kSubst, new Set<string>());
      validInstanceCanonKeys.add(sexprKey(canonOrig(inst)));
    }
    for (let oi = 0; oi < origOrCanonGroups.length; oi++) {
      const orSet = origOrCanonGroups[oi] as Set<string>;
      const matchedIndices: number[] = [];
      const covered = new Set<string>();
      for (let pi = 0; pi < pendingCases.length; pi++) {
        const pc = pendingCases[pi] as PendingCase;
        if (pc.discharged || pc.assumptions.length !== 1) continue;
        const aKey = (pc.assumptions[0] as PendingCase["assumptions"][number]).canonKey;
        if (orSet.has(aKey) && validInstanceCanonKeys.has(pc.goalCanonKey)) {
          covered.add(aKey);
          matchedIndices.push(pi);
        }
      }
      if (covered.size === orSet.size) {
        provedGoalKeys.add(sexprKey(gc));
        for (let m = 0; m < matchedIndices.length; m++) {
          (pendingCases[matchedIndices[m] as number] as PendingCase).discharged = true;
        }
        break;
      }
    }
  }

  // Fail closed if ANY part had an undischarged case-split assumption!
  for (let i = 0; i < pendingCases.length; i++) {
    const pc = pendingCases[i] as PendingCase;
    if (!pc.discharged) {
      return {
        ok: false,
        code: "reduction-unchecked-assertion",
        message: `part[${String(pc.partIndex)}] contains an undischarged assumption '${sexprKey((pc.assumptions[0] as PendingCase["assumptions"][number]).expr)}'`,
        partIndex: pc.partIndex,
      };
    }
  }

  // 3. Verify that proved part goals cover original goal `G`.
  const isConjunctProved = (req: SExpr): boolean => {
    if (canonShared.budget.exceeded) return false;
    const reqKey = sexprKey(req);
    if (provedGoalKeys.has(reqKey)) return true;
    const reqCanon = canonOrig(req);
    if (canonShared.budget.exceeded) return false;
    const reqCanonKey = sexprKey(reqCanon);
    if (provedCanonGoalKeys.has(reqCanonKey)) return true;

    // (a) Universal Introduction `∀I`: `(forall ((v T)) Body)` covered by Skolemized `Body[v := sk]`.
    const fa = parseForallExpr(req);
    if (fa !== null && fa.vars.length === 1) {
      for (let i = 0; i < provedSkolemGoals.length; i++) {
        const sg = provedSkolemGoals[i] as (typeof provedSkolemGoals)[number];
        if (sg.skSort !== fa.varSorts[0]) continue;
        if (sexprHasBinderName(fa.body, sg.skName)) continue;
        const skSortEnv = new Map<string, SortSig>(origSortEnv);
        skSortEnv.set(sg.skName, { paramSorts: [], retSort: sg.skSort });
        const skSubst = new Map<string, SExpr>([[fa.vars[0] as string, { kind: "atom", text: sg.skName }]]);
        const instBody = substSexprVars(fa.body, skSubst, new Set<string>());
        const instCanon = canonicalizeExpr(instBody, emptyDefs, origBv64LinearDefs, skSortEnv, emptyLocals, 0, canonShared);
        if (canonShared.budget.exceeded) return false;
        if (sexprEquals(instCanon, sg.canonExpr)) return true;
      }
    }

    // (a') Sound `ite` goal case-split: `(ite C T E)` holds iff every conjunct of `T` holds under `C`
    //      and every conjunct of `E` holds under `(not C)`.
    if (isList(req) && req.items.length === 4 && isAtom(req.items[0], "ite")) {
      const cExpr = req.items[1] as SExpr;
      const tExpr = req.items[2] as SExpr;
      const eExpr = req.items[3] as SExpr;
      const notC: SExpr = { kind: "list", items: [{ kind: "atom", text: "not" }, cExpr] };
      const tCjs: SExpr[] = [];
      const eCjs: SExpr[] = [];
      flattenAndConjuncts(tExpr, tCjs);
      flattenAndConjuncts(eExpr, eCjs);
      const wrapImpExpr = (ant: SExpr, cons: SExpr): SExpr => {
        const cFa = parseForallExpr(cons);
        if (cFa !== null && cFa.vars.length === 1) {
          const antFree = new Set<string>();
          collectFreeSymbols(ant, new Set<string>(), antFree);
          if (!antFree.has(cFa.vars[0] as string)) {
            return {
              kind: "list",
              items: [
                { kind: "atom", text: "forall" },
                (cons as { kind: "list"; items: SExpr[] }).items[1] as SExpr,
                { kind: "list", items: [{ kind: "atom", text: "=>" }, ant, cFa.body] },
              ],
            };
          }
        }
        return { kind: "list", items: [{ kind: "atom", text: "=>" }, ant, cons] };
      };
      if (
        tCjs.every((tc) => isConjunctProved(wrapImpExpr(cExpr, tc))) &&
        eCjs.every((ec) => isConjunctProved(wrapImpExpr(notC, ec)))
      ) {
        return true;
      }
    }

    // (b) Disjunction weakening: `(or D1 D2)` covered if any disjunct (or all its conjuncts) is proved.
    if (isList(req) && req.items.length >= 3 && isAtom(req.items[0], "or")) {
      for (let di = 1; di < req.items.length; di++) {
        const dCjs: SExpr[] = [];
        flattenAndConjuncts(req.items[di] as SExpr, dCjs);
        if (dCjs.every((dc) => isConjunctProved(dc))) return true;
      }
    }

    // (c) Equivalence with Quantifier `(= F (forall ((v T)) B))` or `(= F (exists ((v T)) B))`:
    if (isList(req) && req.items.length === 3 && isAtom(req.items[0], "=")) {
      const fExpr = req.items[1] as SExpr;
      const qExpr = req.items[2] as SExpr;
      const qFa = parseForallExpr(qExpr);
      if (qFa !== null && qFa.vars.length === 1) {
        // Need BOTH: (1) `F => B[v := sk]` (via fresh Skolem) AND (2) `F` OR `(=> (not F) (not (and B[w_1] ... B[w_k])))`
        let posOk = false;
        for (let i = 0; i < provedSkolemGoals.length; i++) {
          const sg = provedSkolemGoals[i] as (typeof provedSkolemGoals)[number];
          if (sg.skSort !== qFa.varSorts[0]) continue;
          if (sexprHasBinderName(qFa.body, sg.skName)) continue;
          const skSortEnv = new Map<string, SortSig>(origSortEnv);
          skSortEnv.set(sg.skName, { paramSorts: [], retSort: sg.skSort });
          const skSubst = new Map<string, SExpr>([[qFa.vars[0] as string, { kind: "atom", text: sg.skName }]]);
          const expectedImp: SExpr = { kind: "list", items: [{ kind: "atom", text: "=>" }, fExpr, substSexprVars(qFa.body, skSubst, new Set<string>())] };
          const expCanon = canonicalizeExpr(expectedImp, emptyDefs, origBv64LinearDefs, skSortEnv, emptyLocals, 0, canonShared);
          if (canonShared.budget.exceeded) return false;
          if (sexprEquals(expCanon, sg.canonExpr)) { posOk = true; break; }
        }
        if (posOk) {
          if (isAtom(fExpr, "true") || isConjunctProved(fExpr)) return true;
          const notF: SExpr = { kind: "list", items: [{ kind: "atom", text: "not" }, fExpr] };
          const notFCanon = canonOrig(notF);
          if (canonShared.budget.exceeded) return false;
          for (let i = 0; i < provedPlainGoals.length; i++) {
            const pg = provedPlainGoals[i] as { expr: SExpr; canonExpr: SExpr; witnessSorts: Map<string, string> };
            const g = pg.expr;
            const gCand = isList(g) && g.items.length === 3 && isAtom(g.items[0], "=>") ? g : pg.canonExpr;
            if (!isList(gCand) || gCand.items.length !== 3 || !isAtom(gCand.items[0], "=>")) continue;
            const lhsCanon = canonOrig(gCand.items[1] as SExpr);
            if (canonShared.budget.exceeded) return false;
            if (!sexprEquals(lhsCanon, notFCanon)) continue;
            const rhs = gCand.items[2] as SExpr;
            // `(not (and B(w1) ... B(wk)))` or `(not B(w1))` or `(or (not B(w1)) ...)`
            let witItems: SExpr[] = [];
            if (isList(rhs) && rhs.items.length === 2 && isAtom(rhs.items[0], "not")) {
              const inner = rhs.items[1] as SExpr;
              if (isList(inner) && isAtom(inner.items[0], "and")) witItems = inner.items.slice(1);
              else witItems = [inner];
            } else if (isList(rhs) && isAtom(rhs.items[0], "or")) {
              for (let k = 1; k < rhs.items.length; k++) {
                const it = rhs.items[k] as SExpr;
                if (isList(it) && it.items.length === 2 && isAtom(it.items[0], "not")) witItems.push(it.items[1] as SExpr);
                else { witItems = []; break; }
              }
            }
            const allowedW = new Set<string>(origDeclNames);
            const sortEnvW = new Map<string, SortSig>(origSortEnv);
            for (const [wn, ws] of pg.witnessSorts.entries()) {
              allowedW.add(wn);
              sortEnvW.set(wn, { paramSorts: [], retSort: ws });
            }
            if (witItems.length > 0 && witItems.every((w) => matchesForallTemplateModLinear(w, qFa, allowedW, sortEnvW, emptyDefs, origBv64LinearDefs, canonShared))) {
              return true;
            }
          }
        }
      }

      const qEx = parseExistsExpr(qExpr);
      if (qEx !== null && qEx.vars.length === 1) {
        // Check bounded finite-domain `[0, N)` exhaustion (`N <= 64`):
        // `(= F (exists ((v BV64)) (and (and (bvule #x0 v) (bvult v #xN)) Body)))`
        if (qEx.varSorts[0] === "(_ BitVec 64)" && isList(qEx.body) && qEx.body.items.length === 3 && isAtom(qEx.body.items[0], "and")) {
          const rangeCjs: SExpr[] = [];
          flattenAndConjuncts(qEx.body.items[1] as SExpr, rangeCjs);
          let boundN: number | null = null;
          const vName = qEx.vars[0] as string;
          for (let r = 0; r < rangeCjs.length; r++) {
            const rc = rangeCjs[r] as SExpr;
            if (isList(rc) && rc.items.length === 3 && isAtom(rc.items[0], "bvult") && isAtom(rc.items[1], vName) && isAtom(rc.items[2])) {
              const h = parseHex64(rc.items[2].text);
              if (h !== null && h.hi === 0 && h.lo >= 1 && h.lo <= 64) boundN = h.lo;
            }
          }
          const innerBody = qEx.body.items[2] as SExpr;
          const notF: SExpr = { kind: "list", items: [{ kind: "atom", text: "not" }, fExpr] };
          if (boundN !== null && isConjunctProved(notF)) {
            let allNegProved = true;
            for (let k = 0; k < boundN; k++) {
              const kSubst = new Map<string, SExpr>([[vName, { kind: "atom", text: formatHex64(0, k) }]]);
              const negInst: SExpr = { kind: "list", items: [{ kind: "atom", text: "not" }, substSexprVars(innerBody, kSubst, new Set<string>())] };
              const posInst = substSexprVars(innerBody, kSubst, new Set<string>());
              // Also accept `(not (= X #x00))` vs `(= X #x00)` when `innerBody` is `(not (= X #x00))`!
              let kOk = isConjunctProved(negInst);
              if (!kOk && isList(posInst) && posInst.items.length === 2 && isAtom(posInst.items[0], "not")) {
                kOk = isConjunctProved(posInst.items[1] as SExpr);
              }
              if (!kOk) { allNegProved = false; break; }
            }
            if (allNegProved) return true;
          }
        }
        // General `(= F (exists ((v T)) B))`:
        // Need BOTH: `(=> (not F) (not B[v := sk]))` AND (`(not F)` OR `(=> F (not (and (not B(w1)) ...)))`)
        let negOk = false;
        const notF: SExpr = { kind: "list", items: [{ kind: "atom", text: "not" }, fExpr] };
        for (let i = 0; i < provedSkolemGoals.length; i++) {
          const sg = provedSkolemGoals[i] as (typeof provedSkolemGoals)[number];
          if (sg.skSort !== qEx.varSorts[0]) continue;
          if (sexprHasBinderName(qEx.body, sg.skName)) continue;
          const skSortEnv = new Map<string, SortSig>(origSortEnv);
          skSortEnv.set(sg.skName, { paramSorts: [], retSort: sg.skSort });
          const skSubst = new Map<string, SExpr>([[qEx.vars[0] as string, { kind: "atom", text: sg.skName }]]);
          const expectedImp: SExpr = {
            kind: "list",
            items: [{ kind: "atom", text: "=>" }, notF, { kind: "list", items: [{ kind: "atom", text: "not" }, substSexprVars(qEx.body, skSubst, new Set<string>())] }],
          };
          const expCanon = canonicalizeExpr(expectedImp, emptyDefs, origBv64LinearDefs, skSortEnv, emptyLocals, 0, canonShared);
          if (canonShared.budget.exceeded) return false;
          if (sexprEquals(expCanon, sg.canonExpr)) { negOk = true; break; }
        }
        if (!negOk) {
          // Also accept exhaustive `(g1)` BV range split on `sk`:
          // `(=> (= sk k) (=> (not F) (not B[v := sk])))` for `0 <= k < W` and `(=> (bvuge sk W) ...)`.
          const eqVals = new Set<number>();
          const geVals: number[] = [];
          for (let i = 0; i < provedSkolemGoals.length; i++) {
            const sg = provedSkolemGoals[i] as (typeof provedSkolemGoals)[number];
            if (sg.skSort !== qEx.varSorts[0]) continue;
            if (sexprHasBinderName(qEx.body, sg.skName)) continue;
            if (!isList(sg.expr) || sg.expr.items.length !== 3 || !isAtom(sg.expr.items[0], "=>")) continue;
            const cond = sg.expr.items[1] as SExpr;
            const body = sg.expr.items[2] as SExpr;
            if (!isList(cond) || cond.items.length !== 3 || !isAtom(cond.items[1], sg.skName)) continue;
            const rhs = cond.items[2] as SExpr;
            if (rhs.kind !== "atom" || !rhs.text.startsWith("#x")) continue;
            const val = Number.parseInt(rhs.text.slice(2), 16);
            if (!Number.isSafeInteger(val) || val < 0 || val > 64) continue;
            const skSortEnv = new Map<string, SortSig>(origSortEnv);
            skSortEnv.set(sg.skName, { paramSorts: [], retSort: sg.skSort });
            const skSubst = new Map<string, SExpr>([[qEx.vars[0] as string, { kind: "atom", text: sg.skName }]]);
            const expectedImp: SExpr = {
              kind: "list",
              items: [{ kind: "atom", text: "=>" }, notF, { kind: "list", items: [{ kind: "atom", text: "not" }, substSexprVars(qEx.body, skSubst, new Set<string>())] }],
            };
            const expCanon = canonicalizeExpr(expectedImp, emptyDefs, origBv64LinearDefs, skSortEnv, emptyLocals, 0, canonShared);
            const bodyCanon = canonicalizeExpr(body, emptyDefs, origBv64LinearDefs, skSortEnv, emptyLocals, 0, canonShared);
            if (canonShared.budget.exceeded) return false;
            if (!sexprEquals(expCanon, bodyCanon)) continue;
            if (isAtom(cond.items[0], "=") && val < 64) eqVals.add(val);
            else if (isAtom(cond.items[0], "bvuge") && val >= 1 && val <= 64) geVals.push(val);
          }
          for (let wi = 0; wi < geVals.length; wi++) {
            const w = geVals[wi] as number;
            let all = true;
            for (let k = 0; k < w; k++) {
              if (!eqVals.has(k)) { all = false; break; }
            }
            if (all) { negOk = true; break; }
          }
        }
        if (negOk) {
          if (isAtom(fExpr, "false") || isConjunctProved(notF)) return true;
          const fCanon = canonOrig(fExpr);
          if (canonShared.budget.exceeded) return false;
          const checkExPosGoal = (g: SExpr, gCanon: SExpr, extraSorts: Map<string, string>): boolean => {
            const gCand = isList(g) && g.items.length === 3 && isAtom(g.items[0], "=>") ? g : gCanon;
            if (!isList(gCand) || gCand.items.length !== 3 || !isAtom(gCand.items[0], "=>")) return false;
            const lhsCanon = canonOrig(gCand.items[1] as SExpr);
            if (canonShared.budget.exceeded) return false;
            if (!sexprEquals(lhsCanon, fCanon)) return false;
            const rhs = gCand.items[2] as SExpr;
            let witItems: SExpr[] = [];
            if (isList(rhs) && rhs.items.length === 2 && isAtom(rhs.items[0], "not") && isList(rhs.items[1]) && isAtom(rhs.items[1].items[0], "and")) {
              for (let k = 1; k < rhs.items[1].items.length; k++) {
                const it = rhs.items[1].items[k] as SExpr;
                if (isList(it) && it.items.length === 2 && isAtom(it.items[0], "not")) witItems.push(it.items[1] as SExpr);
                else { witItems = []; break; }
              }
            } else if (isList(rhs) && isAtom(rhs.items[0], "or")) {
              witItems = rhs.items.slice(1);
            } else {
              witItems = [rhs];
            }
            const allowedW = new Set<string>(origDeclNames);
            const sortEnvW = new Map<string, SortSig>(origSortEnv);
            for (const [wn, ws] of extraSorts.entries()) {
              allowedW.add(wn);
              sortEnvW.set(wn, { paramSorts: [], retSort: ws });
            }
            return witItems.length > 0 && witItems.every((w) => matchesForallTemplateModLinear(w, qEx, allowedW, sortEnvW, emptyDefs, origBv64LinearDefs, canonShared));
          };
          for (let i = 0; i < provedPlainGoals.length; i++) {
            const pg = provedPlainGoals[i] as { expr: SExpr; canonExpr: SExpr; witnessSorts: Map<string, string> };
            if (checkExPosGoal(pg.expr, pg.canonExpr, pg.witnessSorts)) return true;
          }
          for (let i = 0; i < provedSkolemGoals.length; i++) {
            const sg = provedSkolemGoals[i] as (typeof provedSkolemGoals)[number];
            const skMap = new Map<string, string>([[sg.skName, sg.skSort]]);
            if (checkExPosGoal(sg.expr, sg.canonExpr, skMap)) return true;
          }
          // Exhaustive non-zero bitmask split (`(g3)`) on `(=> F (exists ...))`:
          // `(=> (= M #x0..0) (=> F body_0))` + `(=> (= ((_ extract k k) M) #b1) (=> F body_k))` for all `0 <= k < W`.
          const byMaskEx = new Map<string, { zeroWidth: number | null; bits: Set<number> }>();
          const getMaskEx = (mk: string): { zeroWidth: number | null; bits: Set<number> } => {
            let e = byMaskEx.get(mk);
            if (e === undefined) { e = { zeroWidth: null, bits: new Set<number>() }; byMaskEx.set(mk, e); }
            return e;
          };
          for (let i = 0; i < provedPlainGoals.length; i++) {
            const pg = provedPlainGoals[i] as { expr: SExpr; canonExpr: SExpr; witnessSorts: Map<string, string> };
            if (!isList(pg.expr) || pg.expr.items.length !== 3 || !isAtom(pg.expr.items[0], "=>")) continue;
            const cond = pg.expr.items[1] as SExpr;
            const body = pg.expr.items[2] as SExpr;
            if (!isList(cond) || cond.items.length !== 3 || !isAtom(cond.items[0], "=")) continue;
            if (!checkExPosGoal(body, body, pg.witnessSorts)) continue;
            const lhs = cond.items[1] as SExpr;
            const rhs = cond.items[2] as SExpr;
            if (rhs.kind === "atom" && /^#x0+$/.test(rhs.text)) {
              const w = (rhs.text.length - 2) * 4;
              if ((w === 16 || w === 32 || w === 64) && allSymbolsInScope(lhs, origDeclNames)) {
                if (inferSmtSort(lhs, origSortEnv, emptyLocals) === "(_ BitVec " + String(w) + ")") {
                  getMaskEx(sexprKey(lhs) + "\u0000" + String(w)).zeroWidth = w;
                }
              }
            } else if (rhs.kind === "atom" && rhs.text === "#b1" && isList(lhs) && lhs.items.length === 2) {
              const op = lhs.items[0] as SExpr;
              const mExpr = lhs.items[1] as SExpr;
              if (
                isList(op) && op.items.length === 4 &&
                isAtom(op.items[0], "_") && isAtom(op.items[1], "extract") &&
                (op.items[2] as SExpr).kind === "atom" && (op.items[3] as SExpr).kind === "atom" &&
                allSymbolsInScope(mExpr, origDeclNames)
              ) {
                const hiStr = (op.items[2] as { kind: "atom"; text: string }).text;
                const loStr = (op.items[3] as { kind: "atom"; text: string }).text;
                const mSort = inferSmtSort(mExpr, origSortEnv, emptyLocals);
                const mW = mSort === "(_ BitVec 16)" ? 16 : mSort === "(_ BitVec 32)" ? 32 : mSort === "(_ BitVec 64)" ? 64 : null;
                if (mW !== null && hiStr === loStr && /^\d+$/.test(hiStr)) {
                  const bit = Number(hiStr);
                  if (bit >= 0 && bit < mW) getMaskEx(sexprKey(mExpr) + "\u0000" + String(mW)).bits.add(bit);
                }
              }
            }
          }
          for (const ent of byMaskEx.values()) {
            if (ent.zeroWidth === null) continue;
            let allBits = true;
            for (let k = 0; k < ent.zeroWidth; k++) {
              if (!ent.bits.has(k)) { allBits = false; break; }
            }
            if (allBits) return true;
          }
        }
      }
    }

    // (d) Existential Introduction `∃I` in positive position (bare `(exists ...)` or inside `and`/`or`/`ite`-then/else):
    const matchesExistsWeakening = (
      origNode: SExpr,
      candNode: SExpr,
      allowedW: Set<string>,
      sortEnvW: Map<string, SortSig>,
    ): boolean => {
      if (sexprEquals(origNode, candNode)) return true;
      const ex = parseExistsExpr(origNode);
      if (ex !== null && ex.vars.length === 1) {
        if (isAtom(candNode, "false")) return true;
        const cands = isList(candNode) && isAtom(candNode.items[0], "or") ? candNode.items.slice(1) : [candNode];
        return cands.length > 0 && cands.every((w) => matchesForallTemplateModLinear(w, ex, allowedW, sortEnvW, emptyDefs, origBv64LinearDefs, canonShared));
      }
      if (!isList(origNode) || !isList(candNode) || origNode.items.length !== candNode.items.length || origNode.items.length === 0) return false;
      const head = origNode.items[0] as SExpr;
      if (!sexprEquals(head, candNode.items[0] as SExpr)) return false;
      if (isAtom(head, "and") || isAtom(head, "or")) {
        for (let i = 1; i < origNode.items.length; i++) {
          if (!matchesExistsWeakening(origNode.items[i] as SExpr, candNode.items[i] as SExpr, allowedW, sortEnvW)) return false;
        }
        return true;
      }
      if (isAtom(head, "ite") && origNode.items.length === 4) {
        return (
          sexprEquals(origNode.items[1] as SExpr, candNode.items[1] as SExpr) &&
          matchesExistsWeakening(origNode.items[2] as SExpr, candNode.items[2] as SExpr, allowedW, sortEnvW) &&
          matchesExistsWeakening(origNode.items[3] as SExpr, candNode.items[3] as SExpr, allowedW, sortEnvW)
        );
      }
      return false;
    };
    if (exprContainsQuantifier(req)) {
      for (let i = 0; i < provedPlainGoals.length; i++) {
        const pg = provedPlainGoals[i] as { expr: SExpr; canonExpr: SExpr; witnessSorts: Map<string, string> };
        const allowedW = new Set<string>(origDeclNames);
        const sortEnvW = new Map<string, SortSig>(origSortEnv);
        for (const [wn, ws] of pg.witnessSorts.entries()) {
          allowedW.add(wn);
          sortEnvW.set(wn, { paramSorts: [], retSort: ws });
        }
        if (matchesExistsWeakening(req, pg.expr, allowedW, sortEnvW)) return true;
      }
    }

    // (g1) Exhaustive BV range case split on a plain goal `req`:
    // If parts prove `(=> (= X k) req)` for every `0 <= k < W` and `(=> (bvuge X W) req)`
    // for the same bitvector term `X` and `1 <= W <= 64`, then `req` holds unconditionally.
    {
      const parseBvHexConst = (e: SExpr): { val: number; bits: number } | null => {
        if (e.kind !== "atom" || !e.text.startsWith("#x")) return null;
        const hex = e.text.slice(2);
        if (hex.length === 0 || hex.length > 16 || !/^[0-9a-fA-F]+$/.test(hex)) return null;
        const val = Number.parseInt(hex, 16);
        if (!Number.isSafeInteger(val) || val < 0) return null;
        return { val, bits: hex.length * 4 };
      };
      const eqByTerm = new Map<string, { bits: number; vals: Set<number> }>();
      const geByTerm = new Map<string, { bits: number; vals: number[] }>();
      for (let i = 0; i < provedPlainGoals.length; i++) {
        const pg = provedPlainGoals[i] as { expr: SExpr; canonExpr: SExpr; witnessSorts: Map<string, string> };
        const g = pg.expr;
        if (!isList(g) || g.items.length !== 3 || !isAtom(g.items[0], "=>")) continue;
        const conseq = g.items[2] as SExpr;
        if (!sexprEquals(conseq, req)) {
          const conseqCanon = canonOrig(conseq);
          if (canonShared.budget.exceeded) return false;
          if (!sexprEquals(conseqCanon, reqCanon)) continue;
        }
        const cond = g.items[1] as SExpr;
        if (!isList(cond) || cond.items.length !== 3) continue;
        if (isAtom(cond.items[0], "=")) {
          const lhs = cond.items[1] as SExpr;
          const rhs = cond.items[2] as SExpr;
          const cR = parseBvHexConst(rhs);
          if (
            cR !== null &&
            cR.val < 64 &&
            allSymbolsInScope(lhs, origDeclNames) &&
            allSymbolsInScope(conseq, origDeclNames) &&
            inferSmtSort(lhs, origSortEnv, emptyLocals) === "(_ BitVec " + String(cR.bits) + ")"
          ) {
            const xKey = sexprKey(lhs);
            let ent = eqByTerm.get(xKey);
            if (ent === undefined) { ent = { bits: cR.bits, vals: new Set<number>() }; eqByTerm.set(xKey, ent); }
            if (ent.bits === cR.bits) ent.vals.add(cR.val);
          }
        } else if (isAtom(cond.items[0], "bvuge")) {
          const lhs = cond.items[1] as SExpr;
          const rhs = cond.items[2] as SExpr;
          const cR = parseBvHexConst(rhs);
          if (
            cR !== null &&
            cR.val >= 1 &&
            cR.val <= 64 &&
            allSymbolsInScope(lhs, origDeclNames) &&
            allSymbolsInScope(conseq, origDeclNames) &&
            inferSmtSort(lhs, origSortEnv, emptyLocals) === "(_ BitVec " + String(cR.bits) + ")"
          ) {
            const xKey = sexprKey(lhs);
            let ent = geByTerm.get(xKey);
            if (ent === undefined) { ent = { bits: cR.bits, vals: [] }; geByTerm.set(xKey, ent); }
            if (ent.bits === cR.bits) ent.vals.push(cR.val);
          }
        }
      }
      for (const [xKey, geEnt] of geByTerm.entries()) {
        const eqEnt = eqByTerm.get(xKey);
        if (eqEnt === undefined || eqEnt.bits !== geEnt.bits) continue;
        for (let wIdx = 0; wIdx < geEnt.vals.length; wIdx++) {
          const w = geEnt.vals[wIdx] as number;
          let allCovered = true;
          for (let k = 0; k < w; k++) {
            if (!eqEnt.vals.has(k)) { allCovered = false; break; }
          }
          if (allCovered) return true;
        }
      }
    }

    // (g2) Exhaustive 64-bit interval partition for Skolemized `forall ((v (_ BitVec 64))) Body`:
    // For fixed 64-bit expressions `(A, B)` and `1 <= W <= 64`, if parts prove:
    //   `(=> (bvult A B) Body[v:=sk])`
    //   `(=> (= A (bvadd B k)) Body[v:=sk])` for all `0 <= k < W` (or `(= A B)` for `k = 0`)
    //   `(=> (and (bvuge A B) (bvuge (bvsub A B) W)) Body[v:=sk])`
    // then `Body[v:=sk]` holds for all 64-bit `sk`, discharging the `forall`.
    if (fa !== null && fa.vars.length === 1 && fa.varSorts[0] === "(_ BitVec 64)") {
      const parseBv64Const = (e: SExpr): number | null => {
        if (e.kind !== "atom" || !e.text.startsWith("#x") || e.text.length !== 18) return null;
        const val = Number.parseInt(e.text.slice(2), 16);
        return Number.isSafeInteger(val) && val >= 0 && val <= 128 ? val : null;
      };
      type IntPart = { hasLt: boolean; eqs: Set<number>; ges: number[] };
      const byPair = new Map<string, IntPart>();
      const getPart = (aKey: string, bKey: string): IntPart => {
        const pk = aKey + "\u0000" + bKey;
        let ent = byPair.get(pk);
        if (ent === undefined) { ent = { hasLt: false, eqs: new Set<number>(), ges: [] }; byPair.set(pk, ent); }
        return ent;
      };
      // Structural collision-proof key: encodes only free occurrences of the part's fresh
      // Skolem constant `skName` as `"\u0001SK"` and every other atom as `"A:<len>:<text>"`,
      // so no original-VC symbol (even one literally named `__SK__`) can collide with the Skolem slot.
      const keyWithSkolem = (e: SExpr, skName: string, bound: Set<string>): string => {
        if (e.kind === "atom") {
          if (e.text === skName && !bound.has(skName)) return "\u0001SK";
          return "A:" + String(e.text.length) + ":" + e.text;
        }
        const items = e.items;
        if (items.length === 3 && (isAtom(items[0], "forall") || isAtom(items[0], "exists")) && isList(items[1])) {
          const inner = new Set<string>(bound);
          for (let bi = 0; bi < items[1].items.length; bi++) {
            const bItem = items[1].items[bi] as SExpr;
            if (isList(bItem) && bItem.items.length === 2 && (bItem.items[0] as SExpr).kind === "atom") {
              inner.add((bItem.items[0] as { kind: "atom"; text: string }).text);
            }
          }
          return (
            "(" +
            keyWithSkolem(items[0] as SExpr, skName, bound) +
            " " +
            keyWithSkolem(items[1] as SExpr, skName, bound) +
            " " +
            keyWithSkolem(items[2] as SExpr, skName, inner) +
            ")"
          );
        }
        if (items.length === 3 && isAtom(items[0], "let") && isList(items[1])) {
          const inner = new Set<string>(bound);
          const bParts: string[] = [];
          for (let bi = 0; bi < items[1].items.length; bi++) {
            const bItem = items[1].items[bi] as SExpr;
            if (isList(bItem) && bItem.items.length === 2 && (bItem.items[0] as SExpr).kind === "atom") {
              const bn = (bItem.items[0] as { kind: "atom"; text: string }).text;
              bParts.push("(" + keyWithSkolem(bItem.items[0] as SExpr, skName, inner) + " " + keyWithSkolem(bItem.items[1] as SExpr, skName, bound) + ")");
              inner.add(bn);
            } else {
              bParts.push(keyWithSkolem(bItem, skName, bound));
            }
          }
          return "(let (" + bParts.join(" ") + ") " + keyWithSkolem(items[2] as SExpr, skName, inner) + ")";
        }
        const parts: string[] = [];
        for (let ii = 0; ii < items.length; ii++) parts.push(keyWithSkolem(items[ii] as SExpr, skName, bound));
        return "(" + parts.join(" ") + ")";
      };
      const emptyBound = new Set<string>();
      for (let i = 0; i < provedSkolemGoals.length; i++) {
        const sg = provedSkolemGoals[i] as (typeof provedSkolemGoals)[number];
        if (sg.skSort !== "(_ BitVec 64)") continue;
        if (sexprHasBinderName(fa.body, sg.skName)) continue;
        const g = sg.expr;
        if (!isList(g) || g.items.length !== 3 || !isAtom(g.items[0], "=>")) continue;
        const conseq = g.items[2] as SExpr;
        const skSortEnv = new Map<string, SortSig>(origSortEnv);
        skSortEnv.set(sg.skName, { paramSorts: [], retSort: sg.skSort });
        const skSubst = new Map<string, SExpr>([[fa.vars[0] as string, { kind: "atom", text: sg.skName }]]);
        const instBody = substSexprVars(fa.body, skSubst, new Set<string>());
        const instCanon = canonicalizeExpr(instBody, emptyDefs, origBv64LinearDefs, skSortEnv, emptyLocals, 0, canonShared);
        if (canonShared.budget.exceeded) return false;
        const conseqCanon = canonicalizeExpr(conseq, emptyDefs, origBv64LinearDefs, skSortEnv, emptyLocals, 0, canonShared);
        if (canonShared.budget.exceeded) return false;
        if (!sexprEquals(instCanon, conseqCanon)) continue;
        const cond = g.items[1] as SExpr;
        if (!isList(cond) || cond.items.length !== 3) continue;
        const origAndSk = new Set<string>(origDeclNames);
        origAndSk.add(sg.skName);
        if (!allSymbolsInScope(cond, origAndSk) || !allSymbolsInScope(conseq, origAndSk)) continue;
        if (isAtom(cond.items[0], "bvult")) {
          const aExpr = cond.items[1] as SExpr;
          const bExpr = cond.items[2] as SExpr;
          if (inferSmtSort(aExpr, skSortEnv, emptyLocals) !== "(_ BitVec 64)" || inferSmtSort(bExpr, skSortEnv, emptyLocals) !== "(_ BitVec 64)") continue;
          getPart(keyWithSkolem(aExpr, sg.skName, emptyBound), keyWithSkolem(bExpr, sg.skName, emptyBound)).hasLt = true;
        } else if (isAtom(cond.items[0], "=")) {
          const aExpr = cond.items[1] as SExpr;
          if (inferSmtSort(aExpr, skSortEnv, emptyLocals) !== "(_ BitVec 64)") continue;
          const aKey = keyWithSkolem(aExpr, sg.skName, emptyBound);
          const rhs = cond.items[2] as SExpr;
          if (isList(rhs) && rhs.items.length === 3 && isAtom(rhs.items[0], "bvadd")) {
            const k = parseBv64Const(rhs.items[2] as SExpr);
            const bExpr = rhs.items[1] as SExpr;
            if (k !== null && k < 128 && inferSmtSort(bExpr, skSortEnv, emptyLocals) === "(_ BitVec 64)") {
              getPart(aKey, keyWithSkolem(bExpr, sg.skName, emptyBound)).eqs.add(k);
            }
          } else if (inferSmtSort(rhs, skSortEnv, emptyLocals) === "(_ BitVec 64)") {
            getPart(aKey, keyWithSkolem(rhs, sg.skName, emptyBound)).eqs.add(0);
          }
        } else if (isAtom(cond.items[0], "and")) {
          const c1 = cond.items[1] as SExpr;
          const c2 = cond.items[2] as SExpr;
          const c2Sub = isList(c2) && c2.items.length === 3 ? (c2.items[1] as SExpr) : null;
          if (
            isList(c1) && c1.items.length === 3 && isAtom(c1.items[0], "bvuge") &&
            isList(c2) && c2.items.length === 3 && isAtom(c2.items[0], "bvuge") &&
            c2Sub !== null && isList(c2Sub) && c2Sub.items.length === 3 &&
            isAtom(c2Sub.items[0], "bvsub")
          ) {
            const subItems = c2Sub.items;
            const w = parseBv64Const(c2.items[2] as SExpr);
            const aExpr = c1.items[1] as SExpr;
            const bExpr = c1.items[2] as SExpr;
            if (
              w !== null && w >= 1 && w <= 128 &&
              sexprEquals(aExpr, subItems[1] as SExpr) &&
              sexprEquals(bExpr, subItems[2] as SExpr) &&
              inferSmtSort(aExpr, skSortEnv, emptyLocals) === "(_ BitVec 64)" &&
              inferSmtSort(bExpr, skSortEnv, emptyLocals) === "(_ BitVec 64)"
            ) {
              getPart(keyWithSkolem(aExpr, sg.skName, emptyBound), keyWithSkolem(bExpr, sg.skName, emptyBound)).ges.push(w);
            }
          }
        }
      }
      for (const ent of byPair.values()) {
        if (!ent.hasLt) continue;
        for (let wIdx = 0; wIdx < ent.ges.length; wIdx++) {
          const w = ent.ges[wIdx] as number;
          let allCovered = true;
          for (let k = 0; k < w; k++) {
            if (!ent.eqs.has(k)) { allCovered = false; break; }
          }
          if (allCovered) return true;
        }
      }
    }

    // (g3) Exhaustive non-zero bitvector mask split on a plain or existentially-weakened goal `req`:
    // If parts prove `(=> (= M #x0..0) req_0)` (where `M` has width `W` in {16, 32, 64}) AND
    // `(=> (= ((_ extract k k) M) #b1) req_k)` for every bit `0 <= k < W`, where each `req_i`
    // matches `req` directly or via sound `matchesExistsWeakening`, then `req` holds unconditionally
    // because `M = 0 \/ exists k in [0, W). bit_k(M) = 1` is a bitvector tautology.
    {
      const byMask = new Map<string, { zeroWidth: number | null; bits: Set<number> }>();
      const getMask = (k: string): { zeroWidth: number | null; bits: Set<number> } => {
        let e = byMask.get(k);
        if (e === undefined) {
          e = { zeroWidth: null, bits: new Set<number>() };
          byMask.set(k, e);
        }
        return e;
      };
      for (let pi = 0; pi < provedPlainGoals.length; pi++) {
        const pg = provedPlainGoals[pi] as { expr: SExpr; canonExpr: SExpr; witnessSorts: Map<string, string> };
        if (!isList(pg.expr) || pg.expr.items.length !== 3 || !isAtom(pg.expr.items[0], "=>")) continue;
        const cond = pg.expr.items[1] as SExpr;
        const body = pg.expr.items[2] as SExpr;
        if (!isList(cond) || cond.items.length !== 3 || !isAtom(cond.items[0], "=")) continue;
        const bodyCanon =
          isList(pg.canonExpr) && pg.canonExpr.items.length === 3 && isAtom(pg.canonExpr.items[0], "=>")
            ? (pg.canonExpr.items[2] as SExpr)
            : body;
        const allowedW = new Set<string>(origDeclNames);
        const sortEnvW = new Map<string, SortSig>(origSortEnv);
        for (const [wn, ws] of pg.witnessSorts.entries()) {
          allowedW.add(wn);
          sortEnvW.set(wn, { paramSorts: [], retSort: ws });
        }
        const bodyMatches =
          sexprEquals(body, req) ||
          sexprEquals(bodyCanon, reqCanon) ||
          matchesExistsWeakening(req, body, allowedW, sortEnvW);
        if (!bodyMatches) continue;
        const lhs = cond.items[1] as SExpr;
        const rhs = cond.items[2] as SExpr;
        // Case 1: `(= M #x0000...0)` — `M` MUST use only original VC symbols (never part-local aliases or existential witnesses).
        if (rhs.kind === "atom" && /^#x0+$/.test(rhs.text)) {
          const w = (rhs.text.length - 2) * 4;
          if ((w === 16 || w === 32 || w === 64) && allSymbolsInScope(lhs, origDeclNames)) {
            const mSort = inferSmtSort(lhs, origSortEnv, emptyLocals);
            if (mSort === "(_ BitVec " + String(w) + ")") {
              getMask(sexprKey(lhs) + "\u0000" + String(w)).zeroWidth = w;
            }
          }
          continue;
        }
        // Case 2: `(= ((_ extract k k) M) #b1)` — `M` MUST use only original VC symbols and match width `mW`.
        if (
          rhs.kind === "atom" && rhs.text === "#b1" &&
          isList(lhs) && lhs.items.length === 2
        ) {
          const op = lhs.items[0] as SExpr;
          const mExpr = lhs.items[1] as SExpr;
          if (
            isList(op) && op.items.length === 4 &&
            isAtom(op.items[0], "_") && isAtom(op.items[1], "extract") &&
            (op.items[2] as SExpr).kind === "atom" && (op.items[3] as SExpr).kind === "atom" &&
            allSymbolsInScope(mExpr, origDeclNames)
          ) {
            const hiStr = (op.items[2] as { kind: "atom"; text: string }).text;
            const loStr = (op.items[3] as { kind: "atom"; text: string }).text;
            const mSort = inferSmtSort(mExpr, origSortEnv, emptyLocals);
            const mW = mSort === "(_ BitVec 16)" ? 16 : mSort === "(_ BitVec 32)" ? 32 : mSort === "(_ BitVec 64)" ? 64 : null;
            if (mW !== null && hiStr === loStr && /^\d+$/.test(hiStr)) {
              const bit = Number(hiStr);
              if (bit >= 0 && bit < mW) {
                getMask(sexprKey(mExpr) + "\u0000" + String(mW)).bits.add(bit);
              }
            }
          }
        }
      }
      for (const ent of byMask.values()) {
        if (ent.zeroWidth === null) continue;
        let allBits = true;
        for (let k = 0; k < ent.zeroWidth; k++) {
          if (!ent.bits.has(k)) { allBits = false; break; }
        }
        if (allBits) return true;
      }
    }

    return false;
  };

  const origGoalConjuncts: SExpr[] = [];
  flattenAndConjuncts(orig.goal, origGoalConjuncts);
  if (!isConjunctProved(orig.goal)) {
    for (let g = 0; g < origGoalConjuncts.length; g++) {
      const req = origGoalConjuncts[g] as SExpr;
      if (!isConjunctProved(req)) {
        if (canonShared.budget.exceeded) {
          return {
            ok: false,
            code: "reduction-budget-exceeded",
            message: canonShared.budget.reason,
            partIndex: null,
          };
        }
        return {
          ok: false,
          code: "reduction-incomplete-goal",
          message: `part goals do not cover original goal conjunct[${String(g)}]`,
          partIndex: null,
        };
      }
    }
  }

  if (canonShared.budget.exceeded) {
    return {
      ok: false,
      code: "reduction-budget-exceeded",
      message: canonShared.budget.reason,
      partIndex: null,
    };
  }

  return {
    ok: true,
    partCount: partSmt2s.length,
    originalGoalConjuncts: origGoalConjuncts.length,
    provedGoalCount: provedGoalKeys.size + provedSkolemGoals.length,
    instantiationsChecked,
    freshDefsChecked,
    chainedGoalsUsed,
  };
}

// ============================================================================
// Standalone Gate 0 verifiers for BV concat simplification & QF_AUFBV -> QF_AUFLIA
// (Intentionally independent of `lia-translate.ts`.)
// ============================================================================

export type ConcatSimplifyCheckResult =
  | {
      ok: true;
      eliminatedVars: number;
      rewrittenAssertions: number;
    }
  | {
      ok: false;
      code: string;
      message: string;
    };

export type TheoryTranslationCheckResult =
  | {
      ok: true;
      sourceAssertions: number;
      translatedAssertions: number;
      rangeAssertions: number;
      helpersVerified: number;
    }
  | {
      ok: false;
      code: string;
      message: string;
    };

const LIA_SUPPORTED_WIDTHS = [8, 16, 32, 64, 65] as const;

const LIA_MOD_DEC: Record<number, string> = {
  8: "256",
  16: "65536",
  32: "4294967296",
  64: "18446744073709551616",
  65: "36893488147419103232",
};

const LIA_MAX_DEC: Record<number, string> = {
  8: "255",
  16: "65535",
  32: "4294967295",
  64: "18446744073709551615",
  65: "36893488147419103231",
};

const LIA_MOD_NAME: Record<number, string> = {
  8: "M8",
  16: "M16",
  32: "M32",
  64: "M64",
  65: "M65",
};

const LIA_UADD_NAME: Record<number, string> = {
  8: "uadd8",
  16: "uadd16",
  32: "uadd32",
  64: "uadd64",
  65: "uadd65",
};

const LIA_USUB_NAME: Record<number, string> = {
  8: "usub8",
  16: "usub16",
  32: "usub32",
  64: "usub64",
  65: "usub65",
};

const RESERVED_LIA_HELPERS = new Set<string>([
  "M8",
  "uadd8",
  "usub8",
  "M16",
  "uadd16",
  "usub16",
  "M32",
  "uadd32",
  "usub32",
  "M64",
  "uadd64",
  "usub64",
  "M65",
  "uadd65",
  "usub65",
  "bvor1",
]);

const MAX_TRANSLATION_CHECK_CHARS = 2_000_000;

function isSupportedLiaBvWidth(w: number): boolean {
  return w === 8 || w === 16 || w === 32 || w === 64 || w === 65;
}

function chkPow2Dec(exp: number): string {
  const dec: number[] = [1];
  for (let k = 0; k < exp; k++) {
    let carry = 0;
    for (let j = 0; j < dec.length; j++) {
      const v = (dec[j] as number) * 2 + carry;
      dec[j] = v % 10;
      carry = Math.floor(v / 10);
    }
    if (carry > 0) dec.push(carry);
  }
  let out = "";
  for (let j = dec.length - 1; j >= 0; j--) out += String(dec[j] as number);
  return out;
}

function chkBitsToDec(bits: string): string | null {
  if (bits.length === 0) return null;
  const dec: number[] = [0];
  for (let i = 0; i < bits.length; i++) {
    const c = bits.charCodeAt(i);
    if (c !== 0x30 && c !== 0x31) return null;
    let carry = c === 0x31 ? 1 : 0;
    for (let j = 0; j < dec.length; j++) {
      const v = (dec[j] as number) * 2 + carry;
      dec[j] = v % 10;
      carry = Math.floor(v / 10);
    }
    while (carry > 0) {
      dec.push(carry % 10);
      carry = Math.floor(carry / 10);
    }
  }
  let out = "";
  for (let j = dec.length - 1; j >= 0; j--) out += String(dec[j] as number);
  return out;
}

function chkParseBvLit(tok: string): { width: number; bits: string } | null {
  if (tok.startsWith("#x")) {
    const hexLen = tok.length - 2;
    if (hexLen <= 0 || hexLen > 16) return null;
    let bits = "";
    for (let i = 2; i < tok.length; i++) {
      const ch = tok.charCodeAt(i);
      let nibble = -1;
      if (ch >= 0x30 && ch <= 0x39) nibble = ch - 0x30;
      else if (ch >= 0x61 && ch <= 0x66) nibble = 10 + (ch - 0x61);
      else if (ch >= 0x41 && ch <= 0x46) nibble = 10 + (ch - 0x41);
      if (nibble < 0) return null;
      bits +=
        ((nibble >> 3) & 1 ? "1" : "0") +
        ((nibble >> 2) & 1 ? "1" : "0") +
        ((nibble >> 1) & 1 ? "1" : "0") +
        (nibble & 1 ? "1" : "0");
    }
    return { width: hexLen * 4, bits };
  }
  if (tok.startsWith("#b")) {
    const binLen = tok.length - 2;
    if (binLen <= 0 || binLen > 65) return null;
    for (let i = 2; i < tok.length; i++) {
      const c = tok.charCodeAt(i);
      if (c !== 0x30 && c !== 0x31) return null;
    }
    return { width: binLen, bits: tok.slice(2) };
  }
  return null;
}

function chkDecimalToBvBits(nStr: string, width: number): string | null {
  if (nStr.length === 0 || width <= 0 || width > 65) return null;
  const digits: number[] = [];
  for (let i = 0; i < nStr.length; i++) {
    const d = nStr.charCodeAt(i) - 0x30;
    if (d < 0 || d > 9) return null;
    digits.push(d);
  }
  const bits: string[] = [];
  for (let b = 0; b < width; b++) {
    let rem = 0;
    let nonZero = false;
    for (let i = 0; i < digits.length; i++) {
      const cur = rem * 10 + (digits[i] as number);
      const q = Math.floor(cur / 2);
      rem = cur % 2;
      digits[i] = q;
      if (q !== 0) nonZero = true;
    }
    bits.push(rem === 1 ? "1" : "0");
    if (!nonZero) {
      for (let z = b + 1; z < width; z++) bits.push("0");
      break;
    }
  }
  for (let i = 0; i < digits.length; i++) {
    if ((digits[i] as number) !== 0) return null;
  }
  bits.reverse();
  return bits.join("");
}

function chkParseIndexedBvLit(bvTok: string, widthTok: string): { width: number; dec: string; bits: string } | null {
  if (!bvTok.startsWith("bv")) return null;
  const nStr = bvTok.slice(2);
  if (!/^(?:0|[1-9][0-9]*)$/.test(nStr)) return null;
  if (!/^[1-9][0-9]*$/.test(widthTok)) return null;
  const w = Number(widthTok);
  if (!Number.isSafeInteger(w) || w < 1 || w > 65) return null;
  const bits = chkDecimalToBvBits(nStr, w);
  if (bits === null) return null;
  return { width: w, dec: nStr, bits };
}

function chkParseBvLitExpr(node: SExpr): { width: number; bits: string } | null {
  if (node.kind === "atom") return chkParseBvLit(node.text);
  if (
    node.items.length === 3 &&
    isAtom(node.items[0], "_") &&
    node.items[1]?.kind === "atom" &&
    node.items[2]?.kind === "atom"
  ) {
    const idx = chkParseIndexedBvLit(node.items[1].text, node.items[2].text);
    return idx !== null ? { width: idx.width, bits: idx.bits } : null;
  }
  return null;
}

function chkFormatBvBits(bits: string): string {
  if (bits.length % 4 === 0) {
    let hex = "#x";
    const HEX = "0123456789abcdef";
    for (let i = 0; i < bits.length; i += 4) {
      const v =
        (bits.charCodeAt(i) === 0x31 ? 8 : 0) +
        (bits.charCodeAt(i + 1) === 0x31 ? 4 : 0) +
        (bits.charCodeAt(i + 2) === 0x31 ? 2 : 0) +
        (bits.charCodeAt(i + 3) === 0x31 ? 1 : 0);
      hex += HEX.charAt(v);
    }
    return hex;
  }
  return "#b" + bits;
}

function chkMatchPow2AlignMask(bits: string): number | null {
  let seenZero = false;
  let zeros = 0;
  for (let i = 0; i < bits.length; i++) {
    const ch = bits.charCodeAt(i);
    if (ch === 0x31) {
      if (seenZero) return null;
    } else if (ch === 0x30) {
      seenZero = true;
      zeros += 1;
    } else {
      return null;
    }
  }
  return zeros > 0 && zeros < bits.length ? zeros : null;
}

function chkMatchPow2Mask(bits: string): number | null {
  let firstOne = -1;
  for (let i = 0; i < bits.length; i++) {
    if (bits.charCodeAt(i) === 0x31) {
      firstOne = i;
      break;
    }
  }
  if (firstOne < 0) return null;
  for (let i = firstOne; i < bits.length; i++) {
    if (bits.charCodeAt(i) !== 0x31) return null;
  }
  const k = bits.length - firstOne;
  return k > 0 && k < bits.length ? k : null;
}

function chkSmallUnsigned(bits: string, maxVal: number): number | null {
  let acc = 0;
  for (let i = 0; i < bits.length; i++) {
    acc = acc * 2 + (bits.charCodeAt(i) === 0x31 ? 1 : 0);
    if (acc > maxVal) return null;
  }
  return acc;
}

function chkFlattenByteConcat(node: SExpr, sortEnv: Map<string, SortSig>, emptyLocals: Map<string, string>): SExpr[] | null {
  if (isList(node) && node.items.length === 3 && isAtom(node.items[0], "concat")) {
    const hi = chkFlattenByteConcat(node.items[1] as SExpr, sortEnv, emptyLocals);
    const lo = chkFlattenByteConcat(node.items[2] as SExpr, sortEnv, emptyLocals);
    if (hi === null || lo === null) return null;
    const merged: SExpr[] = [];
    for (let i = 0; i < lo.length; i++) merged.push(lo[i] as SExpr);
    for (let i = 0; i < hi.length; i++) merged.push(hi[i] as SExpr);
    return merged;
  }
  const s = inferSmtSort(node, sortEnv, emptyLocals);
  return s === "(_ BitVec 8)" ? [node] : null;
}

function chkHasAnyBoundSymbol(node: SExpr, bound: Set<string>): boolean {
  if (bound.size === 0) return false;
  if (node.kind === "atom") return bound.has(node.text);
  for (let i = 0; i < node.items.length; i++) {
    if (chkHasAnyBoundSymbol(node.items[i] as SExpr, bound)) return true;
  }
  return false;
}

function chkIsAllZeroBv(node: SExpr | undefined, expectedWidth: number): boolean {
  if (node === undefined || node.kind !== "atom") return false;
  const lit = chkParseBvLit(node.text);
  if (lit === null || lit.width !== expectedWidth) return false;
  for (let i = 0; i < lit.bits.length; i++) {
    if (lit.bits.charCodeAt(i) !== 0x30) return false;
  }
  return true;
}

function chkNormalizeExpr(
  node: SExpr,
  concatMap: Map<string, SExpr[]>,
  bound: Set<string>,
  concatSubMap?: Map<string, { lhs: SExpr[]; rhs: SExpr[]; width: number }>,
): SExpr {
  if (node.kind === "atom") return node;
  const items = node.items;
  if (items.length === 0) return node;
  const head = items[0] as SExpr;

  if (isAtom(head, "let") && items.length === 3 && isList(items[1])) {
    const nextBound = new Set<string>(bound);
    const bs: SExpr[] = [];
    for (let i = 0; i < items[1].items.length; i++) {
      const b = items[1].items[i] as SExpr;
      if (isList(b) && b.items.length === 2 && b.items[0]?.kind === "atom") {
        bs.push({ kind: "list", items: [b.items[0], chkNormalizeExpr(b.items[1] as SExpr, concatMap, bound, concatSubMap)] });
        nextBound.add(b.items[0].text);
      } else {
        bs.push(b);
      }
    }
    return { kind: "list", items: [head, { kind: "list", items: bs }, chkNormalizeExpr(items[2] as SExpr, concatMap, nextBound, concatSubMap)] };
  }
  if ((isAtom(head, "forall") || isAtom(head, "exists")) && items.length === 3 && isList(items[1])) {
    const nextBound = new Set<string>(bound);
    for (let i = 0; i < items[1].items.length; i++) {
      const v = items[1].items[i] as SExpr;
      if (isList(v) && v.items.length === 2 && v.items[0]?.kind === "atom") nextBound.add(v.items[0].text);
    }
    return { kind: "list", items: [head, items[1], chkNormalizeExpr(items[2] as SExpr, concatMap, nextBound, concatSubMap)] };
  }
  if (
    items.length === 2 &&
    isList(head) &&
    head.items.length === 4 &&
    isAtom(head.items[0], "_") &&
    isAtom(head.items[1], "extract") &&
    head.items[2]?.kind === "atom" &&
    head.items[3]?.kind === "atom" &&
    items[1]?.kind === "atom" &&
    !bound.has(items[1].text)
  ) {
    const bytes = concatMap.get(items[1].text);
    if (bytes !== undefined && /^[0-9]+$/.test(head.items[2].text) && /^[0-9]+$/.test(head.items[3].text)) {
      const hi = Number(head.items[2].text);
      const lo = Number(head.items[3].text);
      if (lo % 8 === 0 && hi === lo + 7) {
        const idx = lo / 8;
        if (idx >= 0 && idx < bytes.length) {
          const byteExpr = bytes[idx] as SExpr;
          if (!chkHasAnyBoundSymbol(byteExpr, bound)) {
            return chkNormalizeExpr(byteExpr, concatMap, bound, concatSubMap);
          }
        }
      }
    }
  }
  if (
    isAtom(head, "=") &&
    items.length === 3 &&
    items[1]?.kind === "atom" &&
    items[2]?.kind === "atom"
  ) {
    if (concatSubMap !== undefined) {
      let pair: { lhs: SExpr[]; rhs: SExpr[]; width: number } | undefined = undefined;
      if (!bound.has(items[1].text)) {
        const p1 = concatSubMap.get(items[1].text);
        if (p1 !== undefined && chkIsAllZeroBv(items[2], p1.width)) pair = p1;
      }
      if (pair === undefined && !bound.has(items[2].text)) {
        const p2 = concatSubMap.get(items[2].text);
        if (p2 !== undefined && chkIsAllZeroBv(items[1], p2.width)) pair = p2;
      }
      if (pair !== undefined) {
        let safe = true;
        for (let i = 0; i < pair.lhs.length; i++) {
          if (chkHasAnyBoundSymbol(pair.lhs[i] as SExpr, bound) || chkHasAnyBoundSymbol(pair.rhs[i] as SExpr, bound)) {
            safe = false;
            break;
          }
        }
        if (safe) {
          const conjItems: SExpr[] = [{ kind: "atom", text: "and" }];
          for (let i = 0; i < pair.lhs.length; i++) {
            const lhsB = chkNormalizeExpr(pair.lhs[i] as SExpr, concatMap, bound, concatSubMap);
            const rhsB = chkNormalizeExpr(pair.rhs[i] as SExpr, concatMap, bound, concatSubMap);
            conjItems.push({ kind: "list", items: [{ kind: "atom", text: "=" }, lhsB, rhsB] });
          }
          return { kind: "list", items: conjItems };
        }
      }
    }
    if (!bound.has(items[1].text) && !bound.has(items[2].text)) {
      const b1 = concatMap.get(items[1].text);
      const b2 = concatMap.get(items[2].text);
      if (b1 !== undefined && b2 !== undefined && b1.length === b2.length && b1.length >= 2) {
        let safe = true;
        for (let i = 0; i < b1.length; i++) {
          if (chkHasAnyBoundSymbol(b1[i] as SExpr, bound) || chkHasAnyBoundSymbol(b2[i] as SExpr, bound)) {
            safe = false;
            break;
          }
        }
        if (safe) {
          const conjItems: SExpr[] = [{ kind: "atom", text: "and" }];
          for (let i = 0; i < b1.length; i++) {
            const lhsB = chkNormalizeExpr(b1[i] as SExpr, concatMap, bound, concatSubMap);
            const rhsB = chkNormalizeExpr(b2[i] as SExpr, concatMap, bound, concatSubMap);
            conjItems.push({ kind: "list", items: [{ kind: "atom", text: "=" }, lhsB, rhsB] });
          }
          return { kind: "list", items: conjItems };
        }
      }
    }
  }
  if (isAtom(head, "bvand") && items.length === 3 && items[1]?.kind === "atom" && items[2]?.kind === "atom") {
    const l1 = chkParseBvLit(items[1].text);
    const l2 = chkParseBvLit(items[2].text);
    if (l1 !== null && l2 !== null && l1.width === l2.width) {
      let res = "";
      for (let i = 0; i < l1.width; i++) {
        res += l1.bits.charCodeAt(i) === 0x31 && l2.bits.charCodeAt(i) === 0x31 ? "1" : "0";
      }
      return { kind: "atom", text: chkFormatBvBits(res) };
    }
  }
  const outItems: SExpr[] = [];
  for (let i = 0; i < items.length; i++) outItems.push(chkNormalizeExpr(items[i] as SExpr, concatMap, bound, concatSubMap));
  return { kind: "list", items: outItems };
}

function chkHasSymbol(node: SExpr, name: string): boolean {
  if (node.kind === "atom") return node.text === name;
  for (let i = 0; i < node.items.length; i++) {
    if (chkHasSymbol(node.items[i] as SExpr, name)) return true;
  }
  return false;
}

/**
 * Independently verifies that `simpBvSmt2` is a sound `unsat`-preserving simplification of
 * `origBvSmt2` obtained solely by substituting aligned byte extracts `((_ extract 8i+7 8i) t_k)`
 * using original `(= t_k (concat b_{n-1} ... b_0))` equalities, folding constant `(bvand c1 c2)`,
 * and dropping dead `t_k` declarations/definitions.
 */
export function checkConcatExtractSimplification(origBvSmt2: string, simpBvSmt2: string): ConcatSimplifyCheckResult {
  if (origBvSmt2 === simpBvSmt2) {
    return { ok: true, eliminatedVars: 0, rewrittenAssertions: 0 };
  }
  const origParsed = parseSmtScript(origBvSmt2);
  if (!origParsed.ok) return { ok: false, code: "simplify-parse-error", message: origParsed.message };
  const simpParsed = parseSmtScript(simpBvSmt2);
  if (!simpParsed.ok) return { ok: false, code: "simplify-parse-error", message: simpParsed.message };

  const origDecls = new Map<string, string>();
  const origSortEnv = new Map<string, SortSig>();
  const origAsserts: SExpr[] = [];
  let origCheckSat = 0;
  for (let i = 0; i < origParsed.forms.length; i++) {
    const f = origParsed.forms[i] as SExpr;
    if (!isList(f) || f.items.length === 0 || f.items[0]?.kind !== "atom") {
      return { ok: false, code: "simplify-bad-form", message: "malformed top-level form in original BV script" };
    }
    const cmd = f.items[0].text;
    if (cmd === "declare-const" && f.items.length === 3 && f.items[1]?.kind === "atom") {
      const nm = f.items[1].text;
      const rs = sexprKey(f.items[2] as SExpr);
      origDecls.set(nm, sexprKey(f));
      origSortEnv.set(nm, { paramSorts: [], retSort: rs });
    } else if (cmd === "declare-fun" && f.items.length === 4 && f.items[1]?.kind === "atom" && isList(f.items[2])) {
      const nm = f.items[1].text;
      const ps = f.items[2].items.map(sexprKey);
      const rs = sexprKey(f.items[3] as SExpr);
      origDecls.set(nm, sexprKey(f));
      origSortEnv.set(nm, { paramSorts: ps, retSort: rs });
    } else if (cmd === "assert" && f.items.length === 2) {
      origAsserts.push(f.items[1] as SExpr);
    } else if (cmd === "check-sat") {
      origCheckSat += 1;
    } else if (cmd !== "set-logic" && cmd !== "set-option") {
      return { ok: false, code: "simplify-forbidden-command", message: `unsupported command '${cmd}' in original script` };
    }
  }
  if (origCheckSat !== 1) return { ok: false, code: "simplify-bad-form", message: "original script must contain 1 check-sat" };

  // Collect verified byte-concat definitions from original assertions
  const emptyLocals = new Map<string, string>();
  const concatMap = new Map<string, SExpr[]>();
  const concatSubMap = new Map<string, { lhs: SExpr[]; rhs: SExpr[]; width: number }>();
  const chkResolveConcat = (expr: SExpr, expectedWidth: number): SExpr[] | null => {
    if (expr.kind === "atom") {
      const b = concatMap.get(expr.text);
      return b !== undefined && b.length * 8 === expectedWidth ? b : null;
    }
    const flat = chkFlattenByteConcat(expr, origSortEnv, emptyLocals);
    return flat !== null && flat.length >= 2 && flat.length * 8 === expectedWidth ? flat : null;
  };
  for (let i = 0; i < origAsserts.length; i++) {
    const a = origAsserts[i] as SExpr;
    if (isList(a) && a.items.length === 3 && isAtom(a.items[0], "=") && a.items[1]?.kind === "atom") {
      const nm = a.items[1].text;
      const sig = origSortEnv.get(nm);
      if (sig !== undefined && sig.paramSorts.length === 0 && !concatMap.has(nm)) {
        const w = parseBvWidth(sig.retSort);
        const bytes = w !== null ? chkFlattenByteConcat(a.items[2] as SExpr, origSortEnv, emptyLocals) : null;
        if (bytes !== null && bytes.length >= 2 && bytes.length * 8 === w) {
          let cyclic = false;
          for (let b = 0; b < bytes.length; b++) {
            if (chkHasSymbol(bytes[b] as SExpr, nm)) {
              cyclic = true;
              break;
            }
          }
          if (!cyclic) concatMap.set(nm, bytes);
        } else if (
          w !== null &&
          !concatSubMap.has(nm) &&
          isList(a.items[2]) &&
          a.items[2].items.length === 3 &&
          isAtom(a.items[2].items[0], "bvsub")
        ) {
          const bLhs = chkResolveConcat(a.items[2].items[1] as SExpr, w);
          const bRhs = chkResolveConcat(a.items[2].items[2] as SExpr, w);
          if (bLhs !== null && bRhs !== null && bLhs.length === bRhs.length) {
            let cyclic = false;
            for (let b = 0; b < bLhs.length; b++) {
              if (chkHasSymbol(bLhs[b] as SExpr, nm) || chkHasSymbol(bRhs[b] as SExpr, nm)) {
                cyclic = true;
                break;
              }
            }
            if (!cyclic) concatSubMap.set(nm, { lhs: bLhs, rhs: bRhs, width: w });
          }
        }
      }
    }
  }

  // Build set of sound normalized original assertion keys (both verbatim and normalized)
  const emptyBound = new Set<string>();
  const allowedAssertKeys = new Set<string>();
  const normalizedChanged = new Set<string>();
  for (let i = 0; i < origAsserts.length; i++) {
    const a = origAsserts[i] as SExpr;
    const rawKey = sexprKey(a);
    allowedAssertKeys.add(rawKey);
    const normKey = sexprKey(chkNormalizeExpr(a, concatMap, emptyBound, concatSubMap));
    allowedAssertKeys.add(normKey);
    if (normKey !== rawKey) normalizedChanged.add(normKey);
  }

  // Validate simplified script: every declaration must exist verbatim in original; every assertion must be in allowedAssertKeys
  const simpDecls = new Set<string>();
  let simpCheckSat = 0;
  let rewrittenAssertions = 0;
  for (let i = 0; i < simpParsed.forms.length; i++) {
    const f = simpParsed.forms[i] as SExpr;
    if (!isList(f) || f.items.length === 0 || f.items[0]?.kind !== "atom") {
      return { ok: false, code: "simplify-bad-form", message: "malformed top-level form in simplified BV script" };
    }
    const cmd = f.items[0].text;
    if (cmd === "declare-const" || cmd === "declare-fun") {
      if (f.items[1]?.kind !== "atom") return { ok: false, code: "simplify-bad-decl", message: "malformed declaration" };
      const nm = f.items[1].text;
      if (origDecls.get(nm) !== sexprKey(f)) {
        return { ok: false, code: "simplify-decl-mismatch", message: `declaration '${nm}' does not match original` };
      }
      simpDecls.add(nm);
    } else if (cmd === "assert" && f.items.length === 2) {
      const aKey = sexprKey(f.items[1] as SExpr);
      if (!allowedAssertKeys.has(aKey)) {
        return { ok: false, code: "simplify-unchecked-assertion", message: `simplified assertion[${String(i)}] is not a verified rewrite of original` };
      }
      if (normalizedChanged.has(aKey)) rewrittenAssertions += 1;
    } else if (cmd === "check-sat") {
      simpCheckSat += 1;
    } else if (cmd !== "set-logic" && cmd !== "set-option") {
      return { ok: false, code: "simplify-forbidden-command", message: `unsupported command '${cmd}' in simplified script` };
    }
  }
  if (simpCheckSat !== 1) return { ok: false, code: "simplify-bad-form", message: "simplified script must contain 1 check-sat" };

  // Any declaration omitted in `simpBvSmt2` must not be referenced anywhere in `simpBvSmt2`.
  // Dropping unused declarations and their assertions only weakens the conjunction, so
  // `unsat(simpBvSmt2) ==> unsat(origBvSmt2)` holds unconditionally as long as no assertion
  // was added or altered outside verified rewrites and every remaining symbol is declared.
  let eliminatedVars = 0;
  for (const nm of origDecls.keys()) {
    if (!simpDecls.has(nm)) {
      for (let i = 0; i < simpParsed.forms.length; i++) {
        if (chkHasSymbol(simpParsed.forms[i] as SExpr, nm)) {
          return { ok: false, code: "simplify-dangling-ref", message: `dropped declaration '${nm}' is still referenced` };
        }
      }
      eliminatedVars += 1;
    }
  }

  return { ok: true, eliminatedVars, rewrittenAssertions };
}

function mapBvSortToLiaKey(bvSortKey: string): string | null {
  if (bvSortKey === "Bool") return "Bool";
  const w = parseBvWidth(bvSortKey);
  if (w !== null) return isSupportedLiaBvWidth(w) ? "Int" : null;
  const arr = parseArraySort(bvSortKey);
  if (arr !== null) {
    const w1 = parseBvWidth(arr.idxSort);
    const w2 = parseBvWidth(arr.elemSort);
    if (w1 !== null && w2 !== null && isSupportedLiaBvWidth(w1) && isSupportedLiaBvWidth(w2)) {
      return "(Array Int Int)";
    }
  }
  return null;
}

function checkAllowedLiaHelper(form: SExpr, definedHelpers: Set<string>): { ok: true; name: string } | { ok: false; message: string } {
  if (!isList(form) || form.items.length !== 5 || !isAtom(form.items[0], "define-fun")) {
    return { ok: false, message: "malformed define-fun in QF_AUFLIA target" };
  }
  const nameExpr = form.items[1] as SExpr;
  const paramsExpr = form.items[2] as SExpr;
  const retExpr = form.items[3] as SExpr;
  const bodyExpr = form.items[4] as SExpr;
  if (nameExpr.kind !== "atom" || !isList(paramsExpr) || !isAtom(retExpr, "Int")) {
    return { ok: false, message: "define-fun in QF_AUFLIA target must return Int" };
  }
  const name = nameExpr.text;
  if (!RESERVED_LIA_HELPERS.has(name)) {
    return { ok: false, message: `unexpected define-fun '${name}' in QF_AUFLIA target` };
  }

  if (name === "bvor1") {
    if (paramsExpr.items.length !== 1) return { ok: false, message: "helper 'bvor1' must take 1 Int parameter" };
    const p0 = paramsExpr.items[0] as SExpr;
    if (!isList(p0) || p0.items.length !== 2 || p0.items[0]?.kind !== "atom" || !isAtom(p0.items[1] as SExpr, "Int")) {
      return { ok: false, message: "helper 'bvor1' parameter must have sort Int" };
    }
    const a = p0.items[0].text;
    const bodyKey = sexprKey(bodyExpr);
    if (
      bodyKey === `(ite (= (mod ${a} 2) 0) (+ ${a} 1) ${a})` ||
      bodyKey === `(+ ${a} (- 1 (mod ${a} 2)))`
    ) {
      return { ok: true, name };
    }
    return { ok: false, message: "invalid bvor1 helper body" };
  }

  for (const w of LIA_SUPPORTED_WIDTHS) {
    const mName = LIA_MOD_NAME[w] as string;
    const mDec = LIA_MOD_DEC[w] as string;
    if (name === mName) {
      if (paramsExpr.items.length === 0 && isAtom(bodyExpr, mDec)) return { ok: true, name };
      return { ok: false, message: `invalid modulus helper '${name}': expected constant ${mDec}` };
    }
    const addName = LIA_UADD_NAME[w] as string;
    const subName = LIA_USUB_NAME[w] as string;
    if (name === addName || name === subName) {
      if (paramsExpr.items.length !== 2) return { ok: false, message: `helper '${name}' must take 2 Int parameters` };
      const p0 = paramsExpr.items[0] as SExpr;
      const p1 = paramsExpr.items[1] as SExpr;
      if (
        !isList(p0) ||
        p0.items.length !== 2 ||
        p0.items[0]?.kind !== "atom" ||
        !isAtom(p0.items[1] as SExpr, "Int") ||
        !isList(p1) ||
        p1.items.length !== 2 ||
        p1.items[0]?.kind !== "atom" ||
        !isAtom(p1.items[1] as SExpr, "Int")
      ) {
        return { ok: false, message: `helper '${name}' parameters must both have sort Int` };
      }
      const a = p0.items[0].text;
      const b = p1.items[0].text;
      if (a === b) return { ok: false, message: `helper '${name}' has duplicate parameter '${a}'` };
      const modTokens: string[] = [mDec];
      if (definedHelpers.has(mName)) modTokens.push(mName);
      const bodyKey = sexprKey(bodyExpr);
      for (let k = 0; k < modTokens.length; k++) {
        const mt = modTokens[k] as string;
        const expected =
          name === addName
            ? `(ite (< (+ ${a} ${b}) ${mt}) (+ ${a} ${b}) (- (+ ${a} ${b}) ${mt}))`
            : `(ite (>= ${a} ${b}) (- ${a} ${b}) (+ (- ${a} ${b}) ${mt}))`;
        if (bodyKey === expected) return { ok: true, name };
      }
      return { ok: false, message: `helper '${name}' body does not match exact mod-2^${String(w)} arithmetic` };
    }
  }
  return { ok: false, message: `unsupported define-fun '${name}'` };
}

type BvTranslateTermResult =
  | { ok: true; bvSort: string; liaExpr: SExpr }
  | { ok: false; code: string; message: string };

function translateBvExprToLiaForCheck(
  expr: SExpr,
  bvSortEnv: Map<string, SortSig>,
  localSorts: Map<string, string>,
  definedHelpers: Set<string>,
  validBvTermsByLiaKey: Map<string, number>,
): BvTranslateTermResult {
  const recordTerm = (bvSort: string, liaExpr: SExpr): BvTranslateTermResult => {
    const w = parseBvWidth(bvSort);
    if (localSorts.size === 0 && w !== null && isSupportedLiaBvWidth(w)) {
      const k = sexprKey(liaExpr);
      const prev = validBvTermsByLiaKey.get(k);
      if (prev === undefined || w < prev) validBvTermsByLiaKey.set(k, w);
    }
    return { ok: true, bvSort, liaExpr };
  };

  if (expr.kind === "atom") {
    const t = expr.text;
    if (t === "true" || t === "false") return { ok: true, bvSort: "Bool", liaExpr: { kind: "atom", text: t } };
    const lit = chkParseBvLit(t);
    if (lit !== null) {
      if (!isSupportedLiaBvWidth(lit.width)) {
        return { ok: false, code: "translation-unsupported-width", message: `unsupported literal width ${String(lit.width)}` };
      }
      const dec = chkBitsToDec(lit.bits);
      if (dec === null) return { ok: false, code: "translation-invalid-literal", message: `invalid literal '${t}'` };
      return recordTerm(`(_ BitVec ${String(lit.width)})`, { kind: "atom", text: dec });
    }
    const loc = localSorts.get(t);
    if (loc !== undefined) return recordTerm(loc, { kind: "atom", text: t });
    const sig = bvSortEnv.get(t);
    if (sig !== undefined && sig.paramSorts.length === 0) return recordTerm(sig.retSort, { kind: "atom", text: t });
    return { ok: false, code: "translation-unknown-symbol", message: `unknown symbol '${t}' in BV source` };
  }

  const items = expr.items;
  if (items.length === 0) return { ok: false, code: "translation-empty-list", message: "empty list in BV source" };
  const head = items[0] as SExpr;

  if (isList(head) && head.items.length >= 3 && isAtom(head.items[0], "_")) {
    if (isAtom(head.items[1], "zero_extend") && head.items.length === 3 && items.length === 2) {
      const kAtom = head.items[2] as SExpr;
      if (kAtom.kind !== "atom" || !/^[0-9]+$/.test(kAtom.text)) {
        return { ok: false, code: "translation-invalid-op", message: "invalid zero_extend width" };
      }
      const k = Number(kAtom.text);
      const arg = translateBvExprToLiaForCheck(items[1] as SExpr, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
      if (!arg.ok) return arg;
      const w = parseBvWidth(arg.bvSort);
      if (w === null || !isSupportedLiaBvWidth(w) || !isSupportedLiaBvWidth(w + k)) {
        return { ok: false, code: "translation-unsupported-width", message: `unsupported zero_extend width ${String(w)}+${String(k)}` };
      }
      return recordTerm(`(_ BitVec ${String(w + k)})`, arg.liaExpr);
    }
    if (isAtom(head.items[1], "extract") && head.items.length === 4 && items.length === 2) {
      const hiAtom = head.items[2] as SExpr;
      const loAtom = head.items[3] as SExpr;
      if (
        hiAtom.kind !== "atom" ||
        loAtom.kind !== "atom" ||
        !/^[0-9]+$/.test(hiAtom.text) ||
        !/^[0-9]+$/.test(loAtom.text)
      ) {
        return { ok: false, code: "translation-unsupported-op", message: "extract indices must be non-negative integers" };
      }
      const hi = Number(hiAtom.text);
      const lo = Number(loAtom.text);
      if (lo > hi) {
        return { ok: false, code: "translation-unsupported-op", message: "extract lo > hi" };
      }
      const outW = hi - lo + 1;
      const arg = translateBvExprToLiaForCheck(items[1] as SExpr, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
      if (!arg.ok) return arg;
      const inW = parseBvWidth(arg.bvSort);
      if (inW === null || !isSupportedLiaBvWidth(inW) || !isSupportedLiaBvWidth(outW) || hi >= inW) {
        return { ok: false, code: "translation-unsupported-width", message: `unsupported extract(${String(hi)}, ${String(lo)}) from bv${String(inW)}` };
      }
      if (lo === 0) {
        if (outW === inW) return recordTerm(`(_ BitVec ${String(outW)})`, arg.liaExpr);
        return recordTerm(`(_ BitVec ${String(outW)})`, {
          kind: "list",
          items: [{ kind: "atom", text: "mod" }, arg.liaExpr, { kind: "atom", text: chkPow2Dec(outW) }],
        });
      }
      return recordTerm(`(_ BitVec ${String(outW)})`, {
        kind: "list",
        items: [
          { kind: "atom", text: "mod" },
          { kind: "list", items: [{ kind: "atom", text: "div" }, arg.liaExpr, { kind: "atom", text: chkPow2Dec(lo) }] },
          { kind: "atom", text: chkPow2Dec(outW) },
        ],
      });
    }
    return { ok: false, code: "translation-unsupported-op", message: `unsupported indexed operator '${sexprKey(head)}'` };
  }

  if (head.kind !== "atom") return { ok: false, code: "translation-unsupported-op", message: "non-atomic head" };
  const op = head.text;
  if (op === "_" && items.length === 3 && items[1]?.kind === "atom" && items[2]?.kind === "atom") {
    const idxLit = chkParseIndexedBvLit(items[1].text, items[2].text);
    if (idxLit === null) {
      return { ok: false, code: "translation-invalid-literal", message: `invalid indexed BV literal '${sexprKey(expr)}'` };
    }
    if (!isSupportedLiaBvWidth(idxLit.width)) {
      return { ok: false, code: "translation-unsupported-width", message: `unsupported literal width ${String(idxLit.width)}` };
    }
    return recordTerm(`(_ BitVec ${String(idxLit.width)})`, { kind: "atom", text: idxLit.dec });
  }
  if (op === "forall" || op === "exists") {
    return { ok: false, code: "translation-quantifier-forbidden", message: "quantifiers are forbidden" };
  }

  if (op === "let" && items.length === 3 && isList(items[1])) {
    const nextLoc = new Map<string, string>(localSorts);
    const outBindings: SExpr[] = [];
    for (let i = 0; i < items[1].items.length; i++) {
      const b = items[1].items[i] as SExpr;
      if (!isList(b) || b.items.length !== 2 || b.items[0]?.kind !== "atom") {
        return { ok: false, code: "translation-malformed-let", message: "malformed let binding" };
      }
      const vName = b.items[0].text;
      if (RESERVED_LIA_HELPERS.has(vName)) {
        return { ok: false, code: "translation-reserved-symbol", message: `let var '${vName}' shadows helper` };
      }
      const val = translateBvExprToLiaForCheck(b.items[1] as SExpr, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
      if (!val.ok) return val;
      nextLoc.set(vName, val.bvSort);
      outBindings.push({ kind: "list", items: [{ kind: "atom", text: vName }, val.liaExpr] });
    }
    const body = translateBvExprToLiaForCheck(items[2] as SExpr, bvSortEnv, nextLoc, definedHelpers, validBvTermsByLiaKey);
    if (!body.ok) return body;
    return recordTerm(body.bvSort, { kind: "list", items: [{ kind: "atom", text: "let" }, { kind: "list", items: outBindings }, body.liaExpr] });
  }

  if (op === "not" && items.length === 2) {
    const a = translateBvExprToLiaForCheck(items[1] as SExpr, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
    if (!a.ok) return a;
    if (a.bvSort !== "Bool") return { ok: false, code: "translation-sort-mismatch", message: "not requires Bool" };
    return { ok: true, bvSort: "Bool", liaExpr: { kind: "list", items: [{ kind: "atom", text: "not" }, a.liaExpr] } };
  }
  if ((op === "and" || op === "or" || op === "=>" || op === "xor") && items.length >= 2) {
    const outItems: SExpr[] = [{ kind: "atom", text: op }];
    for (let i = 1; i < items.length; i++) {
      const a = translateBvExprToLiaForCheck(items[i] as SExpr, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
      if (!a.ok) return a;
      if (a.bvSort !== "Bool") return { ok: false, code: "translation-sort-mismatch", message: `${op} requires Bool` };
      outItems.push(a.liaExpr);
    }
    return { ok: true, bvSort: "Bool", liaExpr: { kind: "list", items: outItems } };
  }
  if ((op === "=" || op === "distinct") && items.length >= 3) {
    const first = translateBvExprToLiaForCheck(items[1] as SExpr, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
    if (!first.ok) return first;
    const outItems: SExpr[] = [{ kind: "atom", text: op }, first.liaExpr];
    for (let i = 2; i < items.length; i++) {
      const a = translateBvExprToLiaForCheck(items[i] as SExpr, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
      if (!a.ok) return a;
      if (a.bvSort !== first.bvSort) return { ok: false, code: "translation-sort-mismatch", message: `${op} sort mismatch` };
      outItems.push(a.liaExpr);
    }
    return { ok: true, bvSort: "Bool", liaExpr: { kind: "list", items: outItems } };
  }
  if (op === "ite" && items.length === 4) {
    const c = translateBvExprToLiaForCheck(items[1] as SExpr, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
    if (!c.ok) return c;
    if (c.bvSort !== "Bool") return { ok: false, code: "translation-sort-mismatch", message: "ite cond must be Bool" };
    const t = translateBvExprToLiaForCheck(items[2] as SExpr, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
    if (!t.ok) return t;
    const e = translateBvExprToLiaForCheck(items[3] as SExpr, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
    if (!e.ok) return e;
    if (t.bvSort !== e.bvSort) return { ok: false, code: "translation-sort-mismatch", message: "ite branch sort mismatch" };
    return recordTerm(t.bvSort, { kind: "list", items: [{ kind: "atom", text: "ite" }, c.liaExpr, t.liaExpr, e.liaExpr] });
  }
  if ((op === "bvadd" || op === "bvsub") && items.length >= 3) {
    const first = translateBvExprToLiaForCheck(items[1] as SExpr, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
    if (!first.ok) return first;
    const w = parseBvWidth(first.bvSort);
    if (w === null || !isSupportedLiaBvWidth(w)) return { ok: false, code: "translation-unsupported-width", message: `unsupported ${op} width` };
    const helper = op === "bvadd" ? (LIA_UADD_NAME[w] as string) : (LIA_USUB_NAME[w] as string);
    if (!definedHelpers.has(helper)) return { ok: false, code: "translation-missing-helper", message: `missing helper '${helper}'` };
    let acc: SExpr = first.liaExpr;
    for (let i = 2; i < items.length; i++) {
      const a = translateBvExprToLiaForCheck(items[i] as SExpr, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
      if (!a.ok) return a;
      if (a.bvSort !== first.bvSort) return { ok: false, code: "translation-sort-mismatch", message: `${op} sort mismatch` };
      acc = { kind: "list", items: [{ kind: "atom", text: helper }, acc, a.liaExpr] };
    }
    return recordTerm(first.bvSort, acc);
  }
  if ((op === "bvult" || op === "bvule" || op === "bvugt" || op === "bvuge") && items.length === 3) {
    const a = translateBvExprToLiaForCheck(items[1] as SExpr, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
    if (!a.ok) return a;
    const b = translateBvExprToLiaForCheck(items[2] as SExpr, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
    if (!b.ok) return b;
    const w = parseBvWidth(a.bvSort);
    if (w === null || !isSupportedLiaBvWidth(w) || a.bvSort !== b.bvSort) {
      return { ok: false, code: "translation-sort-mismatch", message: `${op} sort mismatch` };
    }
    const cmpOp = op === "bvult" ? "<" : op === "bvule" ? "<=" : op === "bvugt" ? ">" : ">=";
    return { ok: true, bvSort: "Bool", liaExpr: { kind: "list", items: [{ kind: "atom", text: cmpOp }, a.liaExpr, b.liaExpr] } };
  }
  if (op === "bvand" && items.length === 3) {
    const n1 = items[1] as SExpr;
    const n2 = items[2] as SExpr;
    const l2 = chkParseBvLitExpr(n2);
    const l1 = chkParseBvLitExpr(n1);
    if (l2 !== null && isSupportedLiaBvWidth(l2.width)) {
      const k = chkMatchPow2Mask(l2.bits);
      if (k !== null) {
        const a = translateBvExprToLiaForCheck(n1, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
        if (!a.ok) return a;
        if (a.bvSort !== `(_ BitVec ${String(l2.width)})`) return { ok: false, code: "translation-sort-mismatch", message: "bvand sort mismatch" };
        return recordTerm(a.bvSort, { kind: "list", items: [{ kind: "atom", text: "mod" }, a.liaExpr, { kind: "atom", text: chkPow2Dec(k) }] });
      }
      const ak = chkMatchPow2AlignMask(l2.bits);
      if (ak !== null) {
        const a = translateBvExprToLiaForCheck(n1, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
        if (!a.ok) return a;
        if (a.bvSort !== `(_ BitVec ${String(l2.width)})`) return { ok: false, code: "translation-sort-mismatch", message: "bvand sort mismatch" };
        const pAtom: SExpr = { kind: "atom", text: chkPow2Dec(ak) };
        return recordTerm(a.bvSort, {
          kind: "list",
          items: [
            { kind: "atom", text: "*" },
            pAtom,
            { kind: "list", items: [{ kind: "atom", text: "div" }, a.liaExpr, pAtom] },
          ],
        });
      }
    }
    if (l1 !== null && isSupportedLiaBvWidth(l1.width)) {
      const k = chkMatchPow2Mask(l1.bits);
      if (k !== null) {
        const a = translateBvExprToLiaForCheck(n2, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
        if (!a.ok) return a;
        if (a.bvSort !== `(_ BitVec ${String(l1.width)})`) return { ok: false, code: "translation-sort-mismatch", message: "bvand sort mismatch" };
        return recordTerm(a.bvSort, { kind: "list", items: [{ kind: "atom", text: "mod" }, a.liaExpr, { kind: "atom", text: chkPow2Dec(k) }] });
      }
      const ak = chkMatchPow2AlignMask(l1.bits);
      if (ak !== null) {
        const a = translateBvExprToLiaForCheck(n2, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
        if (!a.ok) return a;
        if (a.bvSort !== `(_ BitVec ${String(l1.width)})`) return { ok: false, code: "translation-sort-mismatch", message: "bvand sort mismatch" };
        const pAtom: SExpr = { kind: "atom", text: chkPow2Dec(ak) };
        return recordTerm(a.bvSort, {
          kind: "list",
          items: [
            { kind: "atom", text: "*" },
            pAtom,
            { kind: "list", items: [{ kind: "atom", text: "div" }, a.liaExpr, pAtom] },
          ],
        });
      }
    }
    return { ok: false, code: "translation-unsupported-op", message: "bvand only supported for constant power-of-2 masks (2^k - 1) or alignment masks (~(2^k - 1))" };
  }
  if (op === "bvor" && items.length === 3) {
    const n1 = items[1] as SExpr;
    const n2 = items[2] as SExpr;
    const l2 = chkParseBvLitExpr(n2);
    const l1 = chkParseBvLitExpr(n1);
    const pick =
      l2 !== null && isSupportedLiaBvWidth(l2.width) && chkSmallUnsigned(l2.bits, 1) === 1
        ? { node: n1, w: l2.width }
        : l1 !== null && isSupportedLiaBvWidth(l1.width) && chkSmallUnsigned(l1.bits, 1) === 1
          ? { node: n2, w: l1.width }
          : null;
    if (pick !== null) {
      if (!definedHelpers.has("bvor1")) {
        return { ok: false, code: "translation-missing-helper", message: "missing helper 'bvor1'" };
      }
      const a = translateBvExprToLiaForCheck(pick.node, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
      if (!a.ok) return a;
      if (a.bvSort !== `(_ BitVec ${String(pick.w)})`) return { ok: false, code: "translation-sort-mismatch", message: "bvor sort mismatch" };
      return recordTerm(a.bvSort, {
        kind: "list",
        items: [{ kind: "atom", text: "bvor1" }, a.liaExpr],
      });
    }
    return { ok: false, code: "translation-unsupported-op", message: "bvor only supported for constant 1" };
  }
  if (op === "bvshl" && items.length === 3) {
    const l2 = chkParseBvLitExpr(items[2] as SExpr);
    if (l2 !== null && isSupportedLiaBvWidth(l2.width)) {
      const a = translateBvExprToLiaForCheck(items[1] as SExpr, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
      if (!a.ok) return a;
      if (a.bvSort !== `(_ BitVec ${String(l2.width)})`) return { ok: false, code: "translation-sort-mismatch", message: "bvshl sort mismatch" };
      const sh = chkSmallUnsigned(l2.bits, l2.width);
      if (sh === null || sh >= l2.width) return recordTerm(a.bvSort, { kind: "atom", text: "0" });
      if (sh === 0) return a;
      const mName = LIA_MOD_NAME[l2.width] as string;
      if (!definedHelpers.has(mName)) return { ok: false, code: "translation-missing-helper", message: `missing helper '${mName}'` };
      return recordTerm(a.bvSort, {
        kind: "list",
        items: [
          { kind: "atom", text: "mod" },
          { kind: "list", items: [{ kind: "atom", text: "*" }, { kind: "atom", text: chkPow2Dec(sh) }, a.liaExpr] },
          { kind: "atom", text: mName },
        ],
      });
    }
    return { ok: false, code: "translation-unsupported-op", message: "bvshl requires constant shift amount" };
  }
  if (op === "bvlshr" && items.length === 3) {
    const l2 = chkParseBvLitExpr(items[2] as SExpr);
    if (l2 !== null && isSupportedLiaBvWidth(l2.width)) {
      const a = translateBvExprToLiaForCheck(items[1] as SExpr, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
      if (!a.ok) return a;
      if (a.bvSort !== `(_ BitVec ${String(l2.width)})`) return { ok: false, code: "translation-sort-mismatch", message: "bvlshr sort mismatch" };
      const sh = chkSmallUnsigned(l2.bits, l2.width);
      if (sh === null || sh >= l2.width) return recordTerm(a.bvSort, { kind: "atom", text: "0" });
      if (sh === 0) return a;
      return recordTerm(a.bvSort, {
        kind: "list",
        items: [{ kind: "atom", text: "div" }, a.liaExpr, { kind: "atom", text: chkPow2Dec(sh) }],
      });
    }
    return { ok: false, code: "translation-unsupported-op", message: "bvlshr requires constant shift amount" };
  }
  if (op === "bvmul" && items.length === 3) {
    const n1 = items[1] as SExpr;
    const n2 = items[2] as SExpr;
    const l2 = chkParseBvLitExpr(n2);
    const l1 = chkParseBvLitExpr(n1);
    const pick =
      l2 !== null && isSupportedLiaBvWidth(l2.width)
        ? { node: n1, lit: l2 }
        : l1 !== null && isSupportedLiaBvWidth(l1.width)
          ? { node: n2, lit: l1 }
          : null;
    if (pick !== null) {
      const dec = chkBitsToDec(pick.lit.bits);
      const a = translateBvExprToLiaForCheck(pick.node, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
      if (!a.ok) return a;
      if (dec === null || a.bvSort !== `(_ BitVec ${String(pick.lit.width)})`) {
        return { ok: false, code: "translation-sort-mismatch", message: "bvmul sort mismatch" };
      }
      const mName = LIA_MOD_NAME[pick.lit.width] as string;
      if (!definedHelpers.has(mName)) return { ok: false, code: "translation-missing-helper", message: `missing helper '${mName}'` };
      return recordTerm(a.bvSort, {
        kind: "list",
        items: [
          { kind: "atom", text: "mod" },
          { kind: "list", items: [{ kind: "atom", text: "*" }, { kind: "atom", text: dec }, a.liaExpr] },
          { kind: "atom", text: mName },
        ],
      });
    }
    return { ok: false, code: "translation-unsupported-op", message: "bvmul requires constant multiplier" };
  }
  if (op === "concat" && items.length === 3) {
    const hiNode = items[1] as SExpr;
    const hi: BvTranslateTermResult =
      hiNode.kind === "atom" && (hiNode.text === "#b0" || hiNode.text === "#b1")
        ? { ok: true, bvSort: "(_ BitVec 1)", liaExpr: { kind: "atom", text: hiNode.text === "#b1" ? "1" : "0" } }
        : translateBvExprToLiaForCheck(hiNode, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
    if (!hi.ok) return hi;
    const lo = translateBvExprToLiaForCheck(items[2] as SExpr, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
    if (!lo.ok) return lo;
    const wHi = parseBvWidth(hi.bvSort);
    const wLo = parseBvWidth(lo.bvSort);
    if (wHi === null || wLo === null || wHi + wLo > 65) {
      return { ok: false, code: "translation-unsupported-width", message: `unsupported concat width ${String(wHi)}+${String(wLo)}` };
    }
    return recordTerm(`(_ BitVec ${String(wHi + wLo)})`, {
      kind: "list",
      items: [
        { kind: "atom", text: "+" },
        { kind: "list", items: [{ kind: "atom", text: "*" }, { kind: "atom", text: chkPow2Dec(wLo) }, hi.liaExpr] },
        lo.liaExpr,
      ],
    });
  }
  if (op === "select" && items.length === 3) {
    const arr = translateBvExprToLiaForCheck(items[1] as SExpr, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
    if (!arr.ok) return arr;
    const idx = translateBvExprToLiaForCheck(items[2] as SExpr, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
    if (!idx.ok) return idx;
    const parsedArr = parseArraySort(arr.bvSort);
    if (parsedArr === null || idx.bvSort !== parsedArr.idxSort) {
      return { ok: false, code: "translation-sort-mismatch", message: "select sort mismatch" };
    }
    return recordTerm(parsedArr.elemSort, { kind: "list", items: [{ kind: "atom", text: "select" }, arr.liaExpr, idx.liaExpr] });
  }
  if (op === "store" && items.length === 4) {
    const arr = translateBvExprToLiaForCheck(items[1] as SExpr, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
    if (!arr.ok) return arr;
    const idx = translateBvExprToLiaForCheck(items[2] as SExpr, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
    if (!idx.ok) return idx;
    const val = translateBvExprToLiaForCheck(items[3] as SExpr, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
    if (!val.ok) return val;
    const parsedArr = parseArraySort(arr.bvSort);
    if (parsedArr === null || idx.bvSort !== parsedArr.idxSort || val.bvSort !== parsedArr.elemSort) {
      return { ok: false, code: "translation-sort-mismatch", message: "store sort mismatch" };
    }
    return { ok: true, bvSort: arr.bvSort, liaExpr: { kind: "list", items: [{ kind: "atom", text: "store" }, arr.liaExpr, idx.liaExpr, val.liaExpr] } };
  }

  const sig = bvSortEnv.get(op);
  if (sig !== undefined && sig.paramSorts.length === items.length - 1) {
    const outItems: SExpr[] = [{ kind: "atom", text: op }];
    for (let i = 0; i < sig.paramSorts.length; i++) {
      const arg = translateBvExprToLiaForCheck(items[i + 1] as SExpr, bvSortEnv, localSorts, definedHelpers, validBvTermsByLiaKey);
      if (!arg.ok) return arg;
      if (arg.bvSort !== sig.paramSorts[i]) return { ok: false, code: "translation-sort-mismatch", message: `UF '${op}' arg sort mismatch` };
      outItems.push(arg.liaExpr);
    }
    return recordTerm(sig.retSort, { kind: "list", items: outItems });
  }
  return { ok: false, code: "translation-unsupported-op", message: `unsupported BV operator '${op}'` };
}

function isValidSingleBvRangeBound(
  expr: SExpr,
  validBvTermsByLiaKey: Map<string, number>,
  definedHelpers: Set<string>,
): boolean {
  if (!isList(expr) || expr.items.length !== 3 || expr.items[0]?.kind !== "atom") return false;
  const op = expr.items[0].text;
  const lhs = expr.items[1] as SExpr;
  const rhs = expr.items[2] as SExpr;
  if (op === "<=" && isAtom(lhs, "0")) return validBvTermsByLiaKey.has(sexprKey(rhs));
  if (op === ">=" && isAtom(rhs, "0")) return validBvTermsByLiaKey.has(sexprKey(lhs));
  if (op === "<" && rhs.kind === "atom") {
    const minW = validBvTermsByLiaKey.get(sexprKey(lhs));
    if (minW === undefined) return false;
    for (const w of LIA_SUPPORTED_WIDTHS) {
      if (w < minW) continue;
      const modDec = LIA_MOD_DEC[w] as string;
      const modName = LIA_MOD_NAME[w] as string;
      if (rhs.text === modDec || (definedHelpers.has(modName) && rhs.text === modName)) return true;
    }
    return false;
  }
  if (op === "<=" && rhs.kind === "atom") {
    const minW = validBvTermsByLiaKey.get(sexprKey(lhs));
    if (minW === undefined) return false;
    for (const w of LIA_SUPPORTED_WIDTHS) {
      if (w < minW) continue;
      if (rhs.text === (LIA_MAX_DEC[w] as string)) return true;
    }
    return false;
  }
  return false;
}

function isValidBvRangeAssertion(
  expr: SExpr,
  validBvTermsByLiaKey: Map<string, number>,
  definedHelpers: Set<string>,
): boolean {
  if (isValidSingleBvRangeBound(expr, validBvTermsByLiaKey, definedHelpers)) return true;
  if (isList(expr) && expr.items.length >= 2 && isAtom(expr.items[0], "and")) {
    for (let i = 1; i < expr.items.length; i++) {
      if (!isValidSingleBvRangeBound(expr.items[i] as SExpr, validBvTermsByLiaKey, definedHelpers)) return false;
    }
    return true;
  }
  return false;
}

/**
 * Standalone Gate 0 verifier for `QF_AUFBV -> QF_AUFLIA` theory translation.
 * Verifies `M |= bvSmt2 ==> M' |= liaSmt2`, so `unsat(liaSmt2)` implies `unsat(bvSmt2)`.
 */
export function checkBvToAufliaTranslation(bvSmt2: string, liaSmt2: string): TheoryTranslationCheckResult {
  if (bvSmt2.length > MAX_TRANSLATION_CHECK_CHARS || liaSmt2.length > MAX_TRANSLATION_CHECK_CHARS) {
    return { ok: false, code: "translation-size-limit", message: "translation input exceeds size budget" };
  }
  const bvParsed = parseSmtScript(bvSmt2);
  if (!bvParsed.ok) return { ok: false, code: "translation-parse-error", message: bvParsed.message };
  const liaParsed = parseSmtScript(liaSmt2);
  if (!liaParsed.ok) return { ok: false, code: "translation-parse-error", message: liaParsed.message };

  let bvLogic: string | null = null;
  let bvCheckSat = 0;
  const bvDecls = new Map<string, SortSig>();
  const bvAsserts: SExpr[] = [];
  for (let i = 0; i < bvParsed.forms.length; i++) {
    const form = bvParsed.forms[i] as SExpr;
    if (!isList(form) || form.items.length === 0 || form.items[0]?.kind !== "atom") {
      return { ok: false, code: "translation-bad-form", message: "malformed top-level form in BV source" };
    }
    const cmd = form.items[0].text;
    if (cmd === "set-logic") {
      if (form.items.length !== 2 || form.items[1]?.kind !== "atom" || bvLogic !== null) {
        return { ok: false, code: "translation-bad-logic", message: "invalid set-logic in BV source" };
      }
      bvLogic = form.items[1].text;
      if (bvLogic !== "QF_AUFBV" && bvLogic !== "QF_ABV" && bvLogic !== "QF_UFBV" && bvLogic !== "QF_BV") {
        return { ok: false, code: "translation-unsupported-logic", message: `unsupported BV source logic '${bvLogic}'` };
      }
    } else if (cmd === "set-option") {
      if (form.items.length !== 3 || form.items[1]?.kind !== "atom" || form.items[1].text !== ":produce-models") {
        return { ok: false, code: "translation-forbidden-command", message: "unsupported set-option in BV source" };
      }
    } else if (cmd === "declare-const") {
      if (form.items.length !== 3 || form.items[1]?.kind !== "atom") {
        return { ok: false, code: "translation-bad-decl", message: "malformed declare-const in BV source" };
      }
      const name = form.items[1].text;
      if (RESERVED_LIA_HELPERS.has(name)) return { ok: false, code: "translation-reserved-symbol", message: `reserved symbol '${name}'` };
      if (bvDecls.has(name)) return { ok: false, code: "translation-duplicate-decl", message: `duplicate decl '${name}'` };
      const retSort = sexprKey(form.items[2] as SExpr);
      if (mapBvSortToLiaKey(retSort) === null) return { ok: false, code: "translation-unsupported-sort", message: `unsupported sort '${retSort}'` };
      bvDecls.set(name, { paramSorts: [], retSort });
    } else if (cmd === "declare-fun") {
      if (form.items.length !== 4 || form.items[1]?.kind !== "atom" || !isList(form.items[2])) {
        return { ok: false, code: "translation-bad-decl", message: "malformed declare-fun in BV source" };
      }
      const name = form.items[1].text;
      if (RESERVED_LIA_HELPERS.has(name)) return { ok: false, code: "translation-reserved-symbol", message: `reserved symbol '${name}'` };
      if (bvDecls.has(name)) return { ok: false, code: "translation-duplicate-decl", message: `duplicate decl '${name}'` };
      const paramSorts: string[] = [];
      for (let p = 0; p < form.items[2].items.length; p++) {
        const ps = sexprKey(form.items[2].items[p] as SExpr);
        if (mapBvSortToLiaKey(ps) === null) return { ok: false, code: "translation-unsupported-sort", message: `unsupported param sort '${ps}'` };
        paramSorts.push(ps);
      }
      const retSort = sexprKey(form.items[3] as SExpr);
      if (mapBvSortToLiaKey(retSort) === null) return { ok: false, code: "translation-unsupported-sort", message: `unsupported return sort '${retSort}'` };
      bvDecls.set(name, { paramSorts, retSort });
    } else if (cmd === "assert" && form.items.length === 2) {
      bvAsserts.push(form.items[1] as SExpr);
    } else if (cmd === "check-sat" && form.items.length === 1) {
      bvCheckSat += 1;
    } else {
      return { ok: false, code: "translation-forbidden-command", message: `unsupported command '${cmd}' in BV source` };
    }
  }
  if (bvCheckSat !== 1) return { ok: false, code: "translation-bad-form", message: "BV source must have 1 check-sat" };

  let liaLogic: string | null = null;
  let liaCheckSat = 0;
  const definedHelpers = new Set<string>();
  const liaDecls = new Map<string, string>();
  const liaAsserts: SExpr[] = [];
  for (let i = 0; i < liaParsed.forms.length; i++) {
    const form = liaParsed.forms[i] as SExpr;
    if (!isList(form) || form.items.length === 0 || form.items[0]?.kind !== "atom") {
      return { ok: false, code: "translation-bad-form", message: "malformed top-level form in LIA target" };
    }
    const cmd = form.items[0].text;
    if (cmd === "set-logic") {
      if (form.items.length !== 2 || form.items[1]?.kind !== "atom" || liaLogic !== null) {
        return { ok: false, code: "translation-bad-logic", message: "invalid set-logic in LIA target" };
      }
      liaLogic = form.items[1].text;
      if (liaLogic !== "QF_AUFLIA" && liaLogic !== "QF_ALIA" && liaLogic !== "QF_UFLIA" && liaLogic !== "QF_LIA") {
        return { ok: false, code: "translation-unsupported-logic", message: `unsupported LIA target logic '${liaLogic}'` };
      }
    } else if (cmd === "set-option") {
      if (form.items.length !== 3 || form.items[1]?.kind !== "atom" || form.items[1].text !== ":produce-models") {
        return { ok: false, code: "translation-forbidden-command", message: "unsupported set-option in LIA target" };
      }
    } else if (cmd === "define-fun") {
      const hRes = checkAllowedLiaHelper(form, definedHelpers);
      if (!hRes.ok) return { ok: false, code: "translation-helper-mismatch", message: hRes.message };
      if (definedHelpers.has(hRes.name)) return { ok: false, code: "translation-duplicate-decl", message: `duplicate helper '${hRes.name}'` };
      definedHelpers.add(hRes.name);
    } else if (cmd === "declare-const" && form.items.length === 3 && form.items[1]?.kind === "atom") {
      const name = form.items[1].text;
      if (liaDecls.has(name) || definedHelpers.has(name)) return { ok: false, code: "translation-duplicate-decl", message: `duplicate decl '${name}'` };
      liaDecls.set(name, "() -> " + sexprKey(form.items[2] as SExpr));
    } else if (cmd === "declare-fun" && form.items.length === 4 && form.items[1]?.kind === "atom" && isList(form.items[2])) {
      const name = form.items[1].text;
      if (liaDecls.has(name) || definedHelpers.has(name)) return { ok: false, code: "translation-duplicate-decl", message: `duplicate decl '${name}'` };
      const pKeys = form.items[2].items.map(sexprKey);
      liaDecls.set(name, "(" + pKeys.join(" ") + ") -> " + sexprKey(form.items[3] as SExpr));
    } else if (cmd === "assert" && form.items.length === 2) {
      liaAsserts.push(form.items[1] as SExpr);
    } else if (cmd === "check-sat" && form.items.length === 1) {
      liaCheckSat += 1;
    } else {
      return { ok: false, code: "translation-forbidden-command", message: `unsupported command '${cmd}' in LIA target` };
    }
  }
  if (liaCheckSat !== 1) return { ok: false, code: "translation-bad-form", message: "LIA target must have 1 check-sat" };

  const validBvTermsByLiaKey = new Map<string, number>();
  for (const [name, sig] of bvDecls) {
    const mappedParams = sig.paramSorts.map((ps) => mapBvSortToLiaKey(ps) as string);
    const mappedRet = mapBvSortToLiaKey(sig.retSort) as string;
    const expectedSig = "(" + mappedParams.join(" ") + ") -> " + mappedRet;
    if (liaDecls.get(name) !== expectedSig) {
      return { ok: false, code: "translation-decl-mismatch", message: `declaration mismatch for '${name}'` };
    }
    if (sig.paramSorts.length === 0) {
      const w = parseBvWidth(sig.retSort);
      if (w !== null && isSupportedLiaBvWidth(w)) validBvTermsByLiaKey.set(name, w);
    }
  }
  for (const name of liaDecls.keys()) {
    if (!bvDecls.has(name)) return { ok: false, code: "translation-extra-decl", message: `extra LIA decl '${name}'` };
  }

  const expectedAssertKeys = new Set<string>();
  const emptyLocals = new Map<string, string>();
  for (let i = 0; i < bvAsserts.length; i++) {
    const tr = translateBvExprToLiaForCheck(bvAsserts[i] as SExpr, bvDecls, emptyLocals, definedHelpers, validBvTermsByLiaKey);
    if (!tr.ok) return tr;
    if (tr.bvSort !== "Bool") return { ok: false, code: "translation-sort-mismatch", message: `assert[${String(i)}] not Bool` };
    expectedAssertKeys.add(sexprKey(tr.liaExpr));
  }

  let translatedAssertions = 0;
  let rangeAssertions = 0;
  for (let i = 0; i < liaAsserts.length; i++) {
    const a = liaAsserts[i] as SExpr;
    if (expectedAssertKeys.has(sexprKey(a))) {
      translatedAssertions += 1;
      continue;
    }
    if (isValidBvRangeAssertion(a, validBvTermsByLiaKey, definedHelpers)) {
      rangeAssertions += 1;
      continue;
    }
    return { ok: false, code: "translation-unchecked-assertion", message: `unchecked LIA assert[${String(i)}]` };
  }
  if (bvAsserts.length > 0 && translatedAssertions === 0) {
    return { ok: false, code: "translation-empty-target", message: "LIA target omits all source assertions" };
  }

  return {
    ok: true,
    sourceAssertions: bvAsserts.length,
    translatedAssertions,
    rangeAssertions,
    helpersVerified: definedHelpers.size,
  };
}
