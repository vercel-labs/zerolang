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
const MAX_CANON_STEPS = 4_000_000;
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
  type PendingCase = {
    partIndex: number;
    assumptions: Array<{ expr: SExpr; canonExpr: SExpr; key: string; canonKey: string }>;
    goalExpr: SExpr;
    goalExpanded: SExpr;
    goalCanonExpr: SExpr;
    goalKey: string;
    goalCanonKey: string;
    skolems: Array<{ name: string; sort: string }>;
    iteExistsTag: { goalKey: string; branch: "then" | "else"; witnessName?: string } | null;
    discharged: boolean;
  };
  const pendingCases: PendingCase[] = [];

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
        provedPlainGoals.push({ expr: gExpr, canonExpr: gCanonExpr, witnessSorts });
      } else if (witnessSorts.size > 0 && expandedWithWits) {
        provedPlainGoals.push({ expr: gExpr, canonExpr: gCanonExpr, witnessSorts });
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
            provedPlainGoals.push({ expr: cjs[i] ?? cj, canonExpr: cj, witnessSorts });
          }
        } else if (witnessSorts.size > 0 && allSymbolsInScope(ej, allowedWithWits)) {
          provedPlainGoals.push({ expr: cjs[i] ?? cj, canonExpr: cj, witnessSorts });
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
            expr: gExpr,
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
    let partIteTag: { goalKey: string; branch: "then" | "else"; witnessName?: string } | null = null;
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
        for (let ci = 0; ci < pendingCases.length; ci++) {
          const pc = pendingCases[ci] as PendingCase;
          if (pc.assumptions.every((a) => curAssumpSet.has(a.canonKey))) {
            if (pc.goalCanonKey === hCanonKey || pc.goalKey === hKey) {
              chainedGoalsUsed += 1;
              return { ok: true };
            }
          }
        }
        if (isList(hCanon) && hCanon.items.length === 3 && isAtom(hCanon.items[0], "=>")) {
          const pKey = sexprKey(hCanon.items[1] as SExpr);
          const rKey = sexprKey(hCanon.items[2] as SExpr);
          const availableImps: Array<{ aKey: string; bKey: string }> = [];
          for (let gi = 0; gi < provedPlainGoals.length; gi++) {
            const g = (provedPlainGoals[gi] as { canonExpr: SExpr }).canonExpr;
            if (isList(g) && g.items.length === 3 && isAtom(g.items[0], "=>")) {
              availableImps.push({ aKey: sexprKey(g.items[1] as SExpr), bKey: sexprKey(g.items[2] as SExpr) });
            }
          }
          for (let gi = 0; gi < provedSkolemGoals.length; gi++) {
            const g = (provedSkolemGoals[gi] as { canonExpr: SExpr }).canonExpr;
            if (isList(g) && g.items.length === 3 && isAtom(g.items[0], "=>")) {
              availableImps.push({ aKey: sexprKey(g.items[1] as SExpr), bKey: sexprKey(g.items[2] as SExpr) });
            }
          }
          for (let ci = 0; ci < pendingCases.length; ci++) {
            const pc = pendingCases[ci] as PendingCase;
            if (!pc.assumptions.every((a) => curAssumpSet.has(a.canonKey))) continue;
            const g = pc.goalCanonExpr;
            if (isList(g) && g.items.length === 3 && isAtom(g.items[0], "=>")) {
              availableImps.push({ aKey: sexprKey(g.items[1] as SExpr), bKey: sexprKey(g.items[2] as SExpr) });
            }
          }
          for (let i1 = 0; i1 < availableImps.length; i1++) {
            const imp1 = availableImps[i1] as { aKey: string; bKey: string };
            if (imp1.aKey !== pKey) continue;
            for (let i2 = 0; i2 < availableImps.length; i2++) {
              const imp2 = availableImps[i2] as { aKey: string; bKey: string };
              if (imp2.aKey === imp1.bKey && imp2.bKey === rKey) {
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
              !usedWitnessConsts.has(wit.text)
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
              !usedWitnessConsts.has(ew.text)
            ) {
              usedWitnessConsts.add(ew.text);
              partDefinedSymbols.add(ew.text);
              partIteTag = { goalKey: ig.goalKey, branch: "then", witnessName: ew.text };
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
              partIteTag = { goalKey: ig.goalKey, branch: "else" };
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
        iteExistsTag: partIteTag,
        discharged: false,
      });
    }
  }

  // 2b. Discharge closed case-splits across parts (Excluded Middle, original OR-elimination,
  //     exhaustive BV64 stride partition, and `(ite (exists ...) T E)`).
  // First: `(ite (exists ...) T E)` discharge.
  for (let gi = 0; gi < origIteExistsGoals.length; gi++) {
    const ig = origIteExistsGoals[gi] as (typeof origIteExistsGoals)[number];
    const thenCjs: SExpr[] = [];
    flattenAndConjuncts(ig.thenExpr, thenCjs);
    const thenCases = pendingCases.filter((pc) => pc.iteExistsTag?.goalKey === ig.goalKey && pc.iteExistsTag.branch === "then");
    const elseCases = pendingCases.filter((pc) => pc.iteExistsTag?.goalKey === ig.goalKey && pc.iteExistsTag.branch === "else");
    if (thenCases.length > 0 && elseCases.length > 0) {
      const thenProvedKeys = new Set<string>(thenCases.map((pc) => pc.goalCanonKey));
      const elseProvedKeys = new Set<string>(elseCases.map((pc) => pc.goalCanonKey));
      const elseCanonKey = sexprKey(canonOrig(ig.elseExpr));
      const allThenOk = thenCjs.every((tc) => {
        const tck = sexprKey(canonOrig(tc));
        return thenProvedKeys.has(tck) || thenCases.some((pc) => pc.goalKey === sexprKey(tc));
      });
      if (allThenOk && (elseProvedKeys.has(elseCanonKey) || elseCases.some((pc) => pc.goalKey === sexprKey(ig.elseExpr)))) {
        provedGoalKeys.add(ig.goalKey);
        for (let k = 0; k < thenCases.length; k++) (thenCases[k] as PendingCase).discharged = true;
        for (let k = 0; k < elseCases.length; k++) (elseCases[k] as PendingCase).discharged = true;
      }
    }
  }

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
  type CaseRecord = {
    assumps: Map<string, SExpr>;
    goalExpr: SExpr;
    goalExpanded: SExpr;
    goalCanonExpr: SExpr;
    goalCanonKey: string;
    skolems: Array<{ name: string; sort: string }>;
    sourceIndices: number[];
  };
  const activeRecords: CaseRecord[] = [];
  for (let i = 0; i < pendingCases.length; i++) {
    const pc = pendingCases[i] as PendingCase;
    if (pc.discharged) continue;
    const m = new Map<string, SExpr>();
    for (let j = 0; j < pc.assumptions.length; j++) {
      const a = pc.assumptions[j] as PendingCase["assumptions"][number];
      m.set(a.canonKey, a.canonExpr);
    }
    activeRecords.push({
      assumps: m,
      goalExpr: pc.goalExpr,
      goalExpanded: pc.goalExpanded,
      goalCanonExpr: pc.goalCanonExpr,
      goalCanonKey: pc.goalCanonKey,
      skolems: pc.skolems,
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
    const sigOf = (gk: string, m: Map<string, SExpr>): string => {
      const ks = Array.from(m.keys()).sort();
      return gk + "||" + ks.join("&&");
    };
    for (let i = 0; i < activeRecords.length; i++) {
      const r = activeRecords[i] as CaseRecord;
      seenMergedKey.add(sigOf(r.goalCanonKey, r.assumps));
    }

    for (const [gk, list] of byGoal.entries()) {
      // (1) 2-way Excluded Middle: same remaining assumptions, one has C and the other has !C.
      for (let i = 0; i < list.length; i++) {
        const r1 = list[i] as CaseRecord;
        for (let j = i + 1; j < list.length; j++) {
          const r2 = list[j] as CaseRecord;
          if (r1.assumps.size !== r2.assumps.size) continue;
          const diff1: Array<[string, SExpr]> = [];
          const diff2: Array<[string, SExpr]> = [];
          for (const [k, e] of r1.assumps.entries()) if (!r2.assumps.has(k)) diff1.push([k, e]);
          for (const [k, e] of r2.assumps.entries()) if (!r1.assumps.has(k)) diff2.push([k, e]);
          if (diff1.length === 1 && diff2.length === 1 && isExactComplementBool((diff1[0] as [string, SExpr])[1], (diff2[0] as [string, SExpr])[1])) {
            const nextMap = new Map<string, SExpr>(r1.assumps);
            nextMap.delete((diff1[0] as [string, SExpr])[0]);
            const mergedSig = sigOf(gk, nextMap);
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
                sourceIndices: srcs,
              });
              progress = true;
            }
          }
        }
      }

      // (2) Original OR-elimination: for each `origOrCanonGroups`, check if all disjuncts exist with the same base assumptions.
      for (let oi = 0; oi < origOrCanonGroups.length; oi++) {
        const orSet = origOrCanonGroups[oi] as Set<string>;
        // Group records in `list` by their assumption map minus any key in `orSet`.
        const byBase = new Map<string, { baseMap: Map<string, SExpr>; covered: Set<string>; srcs: number[]; sample: CaseRecord }>();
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
          const baseMap = new Map<string, SExpr>(r.assumps);
          baseMap.delete(matchedKey);
          const bSig = sigOf(gk, baseMap);
          let entry = byBase.get(bSig);
          if (entry === undefined) {
            entry = { baseMap, covered: new Set<string>(), srcs: [], sample: r };
            byBase.set(bSig, entry);
          }
          entry.covered.add(matchedKey);
          for (let s = 0; s < r.sourceIndices.length; s++) entry.srcs.push(r.sourceIndices[s] as number);
        }
        for (const entry of byBase.values()) {
          if (entry.covered.size === orSet.size) {
            const mergedSig = sigOf(gk, entry.baseMap);
            if (!seenMergedKey.has(mergedSig)) {
              seenMergedKey.add(mergedSig);
              added.push({
                assumps: entry.baseMap,
                goalExpr: entry.sample.goalExpr,
                goalExpanded: entry.sample.goalExpanded,
                goalCanonExpr: entry.sample.goalCanonExpr,
                goalCanonKey: gk,
                skolems: entry.sample.skolems,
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
          const loExpr = Array.from(loRec.assumps.values())[0] as SExpr;
          const skName = (loRec.skolems[0] as { name: string }).name;
          if (!isList(loExpr) || loExpr.items.length !== 3 || !isAtom(loExpr.items[0], "bvult") || !isAtom(loExpr.items[1], skName)) {
            continue;
          }
          const doneExpr = loExpr.items[2] as SExpr;
          const offsets = new Map<number, CaseRecord>();
          const geBounds = new Map<number, CaseRecord>();
          for (let j = 0; j < singleRecs.length; j++) {
            const rr = singleRecs[j] as CaseRecord;
            const e = Array.from(rr.assumps.values())[0] as SExpr;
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
              const emptyMap = new Map<string, SExpr>();
              const mergedSig = sigOf(gk, emptyMap);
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
        const skSortEnv = new Map<string, SortSig>(origSortEnv);
        skSortEnv.set(sg.skName, { paramSorts: [], retSort: sg.skSort });
        const skSubst = new Map<string, SExpr>([[fa.vars[0] as string, { kind: "atom", text: sg.skName }]]);
        const instBody = substSexprVars(fa.body, skSubst, new Set<string>());
        const instCanon = canonicalizeExpr(instBody, emptyDefs, origBv64LinearDefs, skSortEnv, emptyLocals, 0, canonShared);
        if (canonShared.budget.exceeded) return false;
        if (sexprEquals(instCanon, sg.canonExpr)) return true;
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
