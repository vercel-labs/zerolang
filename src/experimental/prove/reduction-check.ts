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
  const origAssertKeys = new Set<string>();
  const origForalls: ForallTemplate[] = [];

  for (let i = 0; i < orig.hypotheses.length; i++) {
    const h = orig.hypotheses[i] as SExpr;
    origAssertKeys.add(sexprKey(h));
    const flat: SExpr[] = [];
    flattenAndConjuncts(h, flat);
    for (let j = 0; j < flat.length; j++) {
      const c = flat[j] as SExpr;
      origAssertKeys.add(sexprKey(c));
      if (isList(c) && c.items.length === 3 && isAtom(c.items[0], "forall") && isList(c.items[1])) {
        const varNames: string[] = [];
        const varSorts: string[] = [];
        let okVars = true;
        for (let v = 0; v < c.items[1].items.length; v++) {
          const vSpec = c.items[1].items[v] as SExpr;
          if (!isList(vSpec) || vSpec.items.length !== 2 || !isAtom(vSpec.items[0])) {
            okVars = false;
            break;
          }
          varNames.push(vSpec.items[0].text);
          varSorts.push(sexprKey(vSpec.items[1] as SExpr));
        }
        if (okVars && varNames.length > 0) {
          origForalls.push({ vars: varNames, varSorts, body: stripAnnotation(c.items[2] as SExpr) });
        }
      }
    }
  }

  const provedGoalKeys = new Set<string>();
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
        freshDefsChecked += 1;
        continue;
      }
      if (decl.kind === "declare-const") {
        partFreshConsts.set(decl.name, decl.retSort);
        continue;
      }
      // Fresh `declare-fun` with parameters is not a conservative definition unless `define-fun`.
      return {
        ok: false,
        code: "reduction-decl-mismatch",
        message: `part[${String(p)}] introduces fresh uninterpreted function '${decl.name}'`,
        partIndex: p,
      };
    }

    // 2. Validate every hypothesis in part `p`.
    const definedFreshConsts = new Set<string>();
    for (let h = 0; h < part.hypotheses.length; h++) {
      const hyp = part.hypotheses[h] as SExpr;
      const hKey = sexprKey(hyp);

      // (a) Verbatim original assertion (or direct conjunct of original `and`).
      if (origAssertKeys.has(hKey)) {
        continue;
      }

      // (b) Earlier proved part's goal `G_j` (`j < p`).
      if (provedGoalKeys.has(hKey)) {
        chainedGoalsUsed += 1;
        continue;
      }

      // (c) Single acyclic conservative definition of a fresh constant `(= fresh expr)` or `(= expr fresh)`.
      if (isList(hyp) && hyp.items.length === 3 && isAtom(hyp.items[0], "=")) {
        const lhs = hyp.items[1] as SExpr;
        const rhs = hyp.items[2] as SExpr;
        let freshName: string | null = null;
        let defExpr: SExpr | null = null;
        if (isAtom(lhs) && partFreshConsts.has(lhs.text)) {
          freshName = lhs.text;
          defExpr = rhs;
        } else if (isAtom(rhs) && partFreshConsts.has(rhs.text)) {
          freshName = rhs.text;
          defExpr = lhs;
        }
        if (freshName !== null && defExpr !== null) {
          if (definedFreshConsts.has(freshName)) {
            return {
              ok: false,
              code: "reduction-duplicate-fresh-def",
              message: `part[${String(p)}] defines fresh symbol '${freshName}' more than once`,
              partIndex: p,
            };
          }
          if (!allSymbolsInScope(defExpr, partDefinedSymbols)) {
            return {
              ok: false,
              code: "reduction-unchecked-assertion",
              message: `part[${String(p)}] fresh definition '${freshName}' is cyclic or uses undefined symbol`,
              partIndex: p,
            };
          }
          const freshSort = partFreshConsts.get(freshName) as string;
          definedFreshConsts.add(freshName);
          partDefinedSymbols.add(freshName);
          partSortEnv.set(freshName, { paramSorts: [], retSort: freshSort });
          freshDefsChecked += 1;
          continue;
        }
      }

      // (d) Verbatim ground instantiation of a positive top-level `forall` in `V`.
      if (matchesForallInstantiation(hyp, origForalls, partDefinedSymbols, partSortEnv)) {
        instantiationsChecked += 1;
        continue;
      }

      return {
        ok: false,
        code: "reduction-unchecked-assertion",
        message: `part[${String(p)}] assertion[${String(h)}] is not a verbatim original assertion, earlier goal, fresh definition, or forall instantiation`,
        partIndex: p,
      };
    }

    // Record proved goal `G_p` (and its direct top-level `and` conjuncts) ONLY if its free symbols
    // belong to the original vocabulary (or only use original symbols once expanded).
    const partGoalConjuncts: SExpr[] = [];
    flattenAndConjuncts(part.goal, partGoalConjuncts);
    if (allSymbolsInScope(part.goal, origDeclNames)) {
      provedGoalKeys.add(sexprKey(part.goal));
    }
    for (let g = 0; g < partGoalConjuncts.length; g++) {
      const gc = partGoalConjuncts[g] as SExpr;
      if (allSymbolsInScope(gc, origDeclNames)) {
        provedGoalKeys.add(sexprKey(gc));
      }
    }
  }

  // 3. Verify that proved part goals cover original goal `G`.
  const origGoalConjuncts: SExpr[] = [];
  flattenAndConjuncts(orig.goal, origGoalConjuncts);
  const fullGoalKey = sexprKey(orig.goal);
  if (!provedGoalKeys.has(fullGoalKey)) {
    for (let g = 0; g < origGoalConjuncts.length; g++) {
      const req = origGoalConjuncts[g] as SExpr;
      if (!provedGoalKeys.has(sexprKey(req))) {
        return {
          ok: false,
          code: "reduction-incomplete-goal",
          message: `part goals do not cover original goal conjunct[${String(g)}]`,
          partIndex: null,
        };
      }
    }
  }

  return {
    ok: true,
    partCount: partSmt2s.length,
    originalGoalConjuncts: origGoalConjuncts.length,
    provedGoalCount: provedGoalKeys.size,
    instantiationsChecked,
    freshDefsChecked,
    chainedGoalsUsed,
  };
}
