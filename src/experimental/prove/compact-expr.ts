/**
 * Deterministic, bijective compact expression syntax for `zerolang-spec-v1` (`spec-fmt --compact`
 * and `spec-parse`).
 *
 * Every `SpecExpr` formats to a single compact infix string (`formatCompactExpr`) and parses back
 * 1-for-1 (`parseCompactExpr`) into the exact same `SpecExpr` AST and canonical `zerolang-spec-v1`
 * JSON object without losing literal sorts, register widths, n-ary `and`/`or` arity, or identifier
 * kinds. Hard input-length, token-count, and recursion-depth caps keep parsing bounded and
 * fail-closed on untrusted input.
 */
import { MAX_JSON_CHARS, asArr, asObj, asString, objGet, parseJson, type JsonObject, type JsonValue } from "../../catalog/json.ts";
import { fitsSort, parseU128HexString, parseU65String, u65Zero } from "./schema.ts";
import {
  MAX_SPEC_DEPTH,
  loadExprSort,
  type RoutineSpec,
  type SpecBinaryOp,
  type SpecCmpOp,
  type SpecExpr,
  type SpecFrameRegion,
  type SpecLoadSort,
  type SpecRegSort,
  type SpecSort,
  type U65,
} from "./types.ts";

export const MAX_COMPACT_EXPR_CHARS = 32_768;
export const MAX_COMPACT_TOKENS = 8_192;
export const MAX_COMPACT_DEPTH = 160;

export type CompactExprScope = {
  params: ReadonlySet<string>;
  lets: ReadonlySet<string>;
  folds: ReadonlySet<string>;
  vars: ReadonlySet<string>;
};

export type CompactExprParseResult =
  | { ok: true; expr: SpecExpr }
  | { ok: false; code: string; message: string };

export type CompactSpecRoundtripResult =
  | { ok: true; json: string }
  | { ok: false; code: string; message: string };

export function emptyCompactScope(): CompactExprScope {
  return {
    params: new Set<string>(),
    lets: new Set<string>(),
    folds: new Set<string>(),
    vars: new Set<string>(),
  };
}

export function scopeFromSpec(spec: RoutineSpec): CompactExprScope {
  const params = new Set<string>();
  const lets = new Set<string>();
  const folds = new Set<string>();
  for (let i = 0; i < spec.params.length; i++) params.add(spec.params[i]!.name);
  for (let i = 0; i < spec.lets.length; i++) lets.add(spec.lets[i]!.name);
  for (let i = 0; i < spec.folds.length; i++) folds.add(spec.folds[i]!.name);
  return { params, lets, folds, vars: new Set<string>() };
}

function binSymbol(op: SpecBinaryOp): string {
  switch (op) {
    case "add": return "+";
    case "sub": return "-";
    case "mul": return "*";
    case "udiv": return "/";
    case "urem": return "%";
    case "sdiv": return "/s";
    case "srem": return "%s";
    case "bitand": return "&";
    case "bitor": return "|";
    case "bitxor": return "^";
    case "shl": return "<<";
    case "lshr": return ">>";
    case "ashr": return ">>s";
  }
}

function cmpSymbol(op: SpecCmpOp): string {
  switch (op) {
    case "eq": return "==";
    case "ne": return "!=";
    case "ult": return "<";
    case "ule": return "<=";
    case "ugt": return ">";
    case "uge": return ">=";
    case "slt": return "<s";
    case "sle": return "<=s";
    case "sgt": return ">s";
    case "sge": return ">=s";
  }
}

/**
 * Formats any `SpecExpr` into its deterministic, bijective compact infix string.
 */
export function formatCompactExpr(expr: SpecExpr): string {
  switch (expr.op) {
    case "param":
      return "param." + expr.name;
    case "result":
      return "result." + expr.name;
    case "var":
      return "var." + expr.name;
    case "let":
      return "let." + expr.name;
    case "acc":
      return "acc";
    case "elem":
      return "elem";
    case "elem2":
      return "elem2";
    case "idx":
      return "idx";
    case "lit":
      if (expr.sort === "bool") return expr.boolValue ? "true" : "false";
      return expr.raw + "_" + expr.sort;
    case "bin":
      return "(" + formatCompactExpr(expr.a) + " " + binSymbol(expr.binOp) + " " + formatCompactExpr(expr.b) + ")";
    case "bitnot":
      return "(~" + formatCompactExpr(expr.x) + ")";
    case "zext":
      return "zext_" + expr.target + "(" + formatCompactExpr(expr.x) + ")";
    case "sext":
      return "sext_" + expr.target + "(" + formatCompactExpr(expr.x) + ")";
    case "trunc":
      return "trunc_" + expr.target + "(" + formatCompactExpr(expr.x) + ")";
    case "cmp":
      return "(" + formatCompactExpr(expr.a) + " " + cmpSymbol(expr.cmpOp) + " " + formatCompactExpr(expr.b) + ")";
    case "and": {
      if (expr.args.length === 1) return "and(" + formatCompactExpr(expr.args[0]!) + ")";
      const parts: string[] = [];
      for (let i = 0; i < expr.args.length; i++) parts.push(formatCompactExpr(expr.args[i]!));
      return "(" + parts.join(" && ") + ")";
    }
    case "or": {
      if (expr.args.length === 1) return "or(" + formatCompactExpr(expr.args[0]!) + ")";
      const parts: string[] = [];
      for (let i = 0; i < expr.args.length; i++) parts.push(formatCompactExpr(expr.args[i]!));
      return "(" + parts.join(" || ") + ")";
    }
    case "not":
      return "(!" + formatCompactExpr(expr.x) + ")";
    case "ite":
      return "(if " + formatCompactExpr(expr.cond) + " then " + formatCompactExpr(expr.thenExpr) + " else " + formatCompactExpr(expr.elseExpr) + ")";
    case "load":
      return loadExprSort(expr) + "_" + expr.mem + "(" + expr.ptr + ", " + formatCompactExpr(expr.off) + ")";
    case "quant":
      return "(" + expr.quant + " " + expr.varName + " in [" + formatCompactExpr(expr.lo) + ", " + formatCompactExpr(expr.hi) + "): " + formatCompactExpr(expr.body) + ")";
    case "fold_at":
      return "fold." + expr.name + "(" + formatCompactExpr(expr.index) + ")";
    case "mem_unchanged_all":
      return "mem_unchanged_all()";
    case "frame_outside":
      return "frame_outside(" + expr.ptr + ", " + formatCompactExpr(expr.off) + ", " + formatCompactExpr(expr.len) + ")";
    case "frame_outside_many": {
      const rParts: string[] = [];
      for (let i = 0; i < expr.regions.length; i++) {
        const reg = expr.regions[i]!;
        rParts.push("(" + reg.ptr + ", " + formatCompactExpr(reg.off) + ", " + formatCompactExpr(reg.len) + ")");
      }
      return "frame_outside_many(" + rParts.join(", ") + ")";
    }
    case "reg":
      return "reg(" + expr.name + ":" + expr.sort + ")";
    case "entry_reg":
      return "entry(" + expr.name + ":" + expr.sort + ")";
    case "flag":
      return "flag(" + expr.name + ")";
    case "vec_broadcast_eq":
      return "vec_broadcast_eq(" + expr.reg + ", " + formatCompactExpr(expr.value) + ")";
    case "vec_eq":
      return "vec_eq(" + expr.reg + ", 0x" + expr.hex + ")";
    case "vec_lane":
      return "vec_lane(" + expr.reg + ", " + String(expr.laneBits) + ", " + String(expr.index) + ")";
    case "vec_lane_sum":
      return "vec_lane_sum(" + expr.reg + ", " + String(expr.laneBits) + ")";
    case "fp_bin":
      return expr.fpOp + "(" + formatCompactExpr(expr.a) + ", " + formatCompactExpr(expr.b) + ")";
    case "fp_fma":
      return "fp_fma(" + formatCompactExpr(expr.a) + ", " + formatCompactExpr(expr.b) + ", " + formatCompactExpr(expr.c) + ")";
    case "fp_un":
      return expr.fpOp + "(" + formatCompactExpr(expr.x) + ")";
    case "fp_cmp":
      return expr.cmpOp + "(" + formatCompactExpr(expr.a) + ", " + formatCompactExpr(expr.b) + ")";
    case "fp_pred":
      return "fp_" + expr.pred + "(" + formatCompactExpr(expr.x) + ")";
    case "fp_cast":
      return "fp_" + expr.kind + "(" + formatCompactExpr(expr.x) + ")";
    case "vec4f_lane":
      return "vec4f_lane(" + formatCompactExpr(expr.x) + ", " + String(expr.lane) + ")";
    case "vec2d_lane":
      return "vec2d_lane(" + formatCompactExpr(expr.x) + ", " + String(expr.lane) + ")";
  }
}

const COMPACT_RESERVED_IDENTS = new Set<string>([
  "true",
  "false",
  "acc",
  "elem",
  "elem2",
  "idx",
  "if",
  "then",
  "else",
  "forall",
  "exists",
  "in",
  "param",
  "result",
  "var",
  "let",
  "fold",
  "and",
  "or",
]);

/**
 * Formats a `SpecExpr` into readable compact infix, omitting `param.`/`let.`/`var.` prefixes
 * when unambiguous in `scope` while keeping all sort suffixes intact so `parseCompactExpr`
 * round-trips 1-for-1 against the same `scope`.
 */
export function formatCompactExprInScope(expr: SpecExpr, scope: CompactExprScope): string {
  switch (expr.op) {
    case "param":
      if (
        !COMPACT_RESERVED_IDENTS.has(expr.name) &&
        !scope.vars.has(expr.name) &&
        !scope.lets.has(expr.name) &&
        scope.params.has(expr.name)
      ) {
        return expr.name;
      }
      return "param." + expr.name;
    case "let":
      if (!COMPACT_RESERVED_IDENTS.has(expr.name) && !scope.vars.has(expr.name) && scope.lets.has(expr.name)) {
        return expr.name;
      }
      return "let." + expr.name;
    case "var":
      if (!COMPACT_RESERVED_IDENTS.has(expr.name) && scope.vars.has(expr.name)) return expr.name;
      return "var." + expr.name;
    case "result":
      return "result." + expr.name;
    case "acc":
      return "acc";
    case "elem":
      return "elem";
    case "elem2":
      return "elem2";
    case "idx":
      return "idx";
    case "lit":
      if (expr.sort === "bool") return expr.boolValue ? "true" : "false";
      return expr.raw + "_" + expr.sort;
    case "bin":
      return "(" + formatCompactExprInScope(expr.a, scope) + " " + binSymbol(expr.binOp) + " " + formatCompactExprInScope(expr.b, scope) + ")";
    case "bitnot":
      return "(~" + formatCompactExprInScope(expr.x, scope) + ")";
    case "zext":
      return "zext_" + expr.target + "(" + formatCompactExprInScope(expr.x, scope) + ")";
    case "sext":
      return "sext_" + expr.target + "(" + formatCompactExprInScope(expr.x, scope) + ")";
    case "trunc":
      return "trunc_" + expr.target + "(" + formatCompactExprInScope(expr.x, scope) + ")";
    case "cmp":
      return "(" + formatCompactExprInScope(expr.a, scope) + " " + cmpSymbol(expr.cmpOp) + " " + formatCompactExprInScope(expr.b, scope) + ")";
    case "and": {
      if (expr.args.length === 1) return "and(" + formatCompactExprInScope(expr.args[0]!, scope) + ")";
      const parts: string[] = [];
      for (let i = 0; i < expr.args.length; i++) parts.push(formatCompactExprInScope(expr.args[i]!, scope));
      return "(" + parts.join(" && ") + ")";
    }
    case "or": {
      if (expr.args.length === 1) return "or(" + formatCompactExprInScope(expr.args[0]!, scope) + ")";
      const parts: string[] = [];
      for (let i = 0; i < expr.args.length; i++) parts.push(formatCompactExprInScope(expr.args[i]!, scope));
      return "(" + parts.join(" || ") + ")";
    }
    case "not":
      return "(!" + formatCompactExprInScope(expr.x, scope) + ")";
    case "ite":
      return "(if " + formatCompactExprInScope(expr.cond, scope) + " then " + formatCompactExprInScope(expr.thenExpr, scope) + " else " + formatCompactExprInScope(expr.elseExpr, scope) + ")";
    case "load":
      return loadExprSort(expr) + "_" + expr.mem + "(" + expr.ptr + ", " + formatCompactExprInScope(expr.off, scope) + ")";
    case "quant": {
      const nextVars = new Set<string>(scope.vars);
      nextVars.add(expr.varName);
      const innerScope: CompactExprScope = { params: scope.params, lets: scope.lets, folds: scope.folds, vars: nextVars };
      return "(" + expr.quant + " " + expr.varName + " in [" + formatCompactExprInScope(expr.lo, scope) + ", " + formatCompactExprInScope(expr.hi, scope) + "): " + formatCompactExprInScope(expr.body, innerScope) + ")";
    }
    case "fold_at":
      return "fold." + expr.name + "(" + formatCompactExprInScope(expr.index, scope) + ")";
    case "mem_unchanged_all":
      return "mem_unchanged_all()";
    case "frame_outside":
      return "frame_outside(" + expr.ptr + ", " + formatCompactExprInScope(expr.off, scope) + ", " + formatCompactExprInScope(expr.len, scope) + ")";
    case "frame_outside_many": {
      const rParts: string[] = [];
      for (let i = 0; i < expr.regions.length; i++) {
        const reg = expr.regions[i]!;
        rParts.push("(" + reg.ptr + ", " + formatCompactExprInScope(reg.off, scope) + ", " + formatCompactExprInScope(reg.len, scope) + ")");
      }
      return "frame_outside_many(" + rParts.join(", ") + ")";
    }
    case "reg":
      return "reg(" + expr.name + ":" + expr.sort + ")";
    case "entry_reg":
      return "entry(" + expr.name + ":" + expr.sort + ")";
    case "flag":
      return "flag(" + expr.name + ")";
    case "vec_broadcast_eq":
      return "vec_broadcast_eq(" + expr.reg + ", " + formatCompactExprInScope(expr.value, scope) + ")";
    case "vec_eq":
      return "vec_eq(" + expr.reg + ", 0x" + expr.hex + ")";
    case "vec_lane":
      return "vec_lane(" + expr.reg + ", " + String(expr.laneBits) + ", " + String(expr.index) + ")";
    case "vec_lane_sum":
      return "vec_lane_sum(" + expr.reg + ", " + String(expr.laneBits) + ")";
    case "fp_bin":
      return expr.fpOp + "(" + formatCompactExprInScope(expr.a, scope) + ", " + formatCompactExprInScope(expr.b, scope) + ")";
    case "fp_fma":
      return "fp_fma(" + formatCompactExprInScope(expr.a, scope) + ", " + formatCompactExprInScope(expr.b, scope) + ", " + formatCompactExprInScope(expr.c, scope) + ")";
    case "fp_un":
      return expr.fpOp + "(" + formatCompactExprInScope(expr.x, scope) + ")";
    case "fp_cmp":
      return expr.cmpOp + "(" + formatCompactExprInScope(expr.a, scope) + ", " + formatCompactExprInScope(expr.b, scope) + ")";
    case "fp_pred":
      return "fp_" + expr.pred + "(" + formatCompactExprInScope(expr.x, scope) + ")";
    case "fp_cast":
      return "fp_" + expr.kind + "(" + formatCompactExprInScope(expr.x, scope) + ")";
    case "vec4f_lane":
      return "vec4f_lane(" + formatCompactExprInScope(expr.x, scope) + ", " + String(expr.lane) + ")";
    case "vec2d_lane":
      return "vec2d_lane(" + formatCompactExprInScope(expr.x, scope) + ", " + String(expr.lane) + ")";
  }
}

type TokenKind = "ident" | "num" | "op" | "punct" | "eof";
type Token = { kind: TokenKind; text: string; pos: number };

function isIdentStart(ch: number): boolean {
  return (ch >= 0x41 && ch <= 0x5a) || (ch >= 0x61 && ch <= 0x7a) || ch === 0x5f;
}

function isIdentCont(ch: number): boolean {
  return isIdentStart(ch) || (ch >= 0x30 && ch <= 0x39);
}

function tokenizeCompactExpr(src: string): { ok: true; tokens: Token[] } | { ok: false; code: string; message: string } {
  if (src.length === 0) {
    return { ok: false, code: "spec-parse-empty", message: "compact expression must not be empty" };
  }
  if (src.length > MAX_COMPACT_EXPR_CHARS) {
    return {
      ok: false,
      code: "spec-parse-too-large",
      message: `compact expression exceeds ${String(MAX_COMPACT_EXPR_CHARS)} character limit`,
    };
  }

  const tokens: Token[] = [];
  let i = 0;
  const n = src.length;

  while (i < n) {
    const ch = src.charCodeAt(i);
    if (ch === 0x20 || ch === 0x09 || ch === 0x0a || ch === 0x0d) {
      i += 1;
      continue;
    }
    if (tokens.length >= MAX_COMPACT_TOKENS) {
      return {
        ok: false,
        code: "spec-parse-too-large",
        message: `compact expression exceeds ${String(MAX_COMPACT_TOKENS)} token limit`,
      };
    }

    // Multi-char operators first (signed suffix ops require non-identifier boundary after 's')
    if (
      (src.startsWith(">>s", i) || src.startsWith("<=s", i) || src.startsWith(">=s", i)) &&
      (i + 3 >= n || !isIdentCont(src.charCodeAt(i + 3)))
    ) {
      tokens.push({ kind: "op", text: src.slice(i, i + 3), pos: i });
      i += 3;
      continue;
    }
    if (
      (src.startsWith("/s", i) || src.startsWith("%s", i) || src.startsWith("<s", i) || src.startsWith(">s", i)) &&
      (i + 2 >= n || !isIdentCont(src.charCodeAt(i + 2)))
    ) {
      tokens.push({ kind: "op", text: src.slice(i, i + 2), pos: i });
      i += 2;
      continue;
    }
    if (
      src.startsWith("&&", i) ||
      src.startsWith("||", i) ||
      src.startsWith("==", i) ||
      src.startsWith("!=", i) ||
      src.startsWith("<=", i) ||
      src.startsWith(">=", i) ||
      src.startsWith("<<", i) ||
      src.startsWith(">>", i)
    ) {
      tokens.push({ kind: "op", text: src.slice(i, i + 2), pos: i });
      i += 2;
      continue;
    }

    // Single-char punctuation & operators
    if (
      ch === 0x28 || ch === 0x29 || ch === 0x5b || ch === 0x5d ||
      ch === 0x2c || ch === 0x3a || ch === 0x2e
    ) {
      tokens.push({ kind: "punct", text: src.charAt(i), pos: i });
      i += 1;
      continue;
    }
    if (
      ch === 0x2b || ch === 0x2d || ch === 0x2a || ch === 0x2f || ch === 0x25 ||
      ch === 0x26 || ch === 0x7c || ch === 0x5e || ch === 0x7e || ch === 0x21 ||
      ch === 0x3c || ch === 0x3e
    ) {
      tokens.push({ kind: "op", text: src.charAt(i), pos: i });
      i += 1;
      continue;
    }

    // Numeric literal (decimal or 0x hex, with optional `_u8`/`_u32`/`_u64`/`_u65` suffix)
    if (ch >= 0x30 && ch <= 0x39) {
      const start = i;
      if (src.startsWith("0x", i) || src.startsWith("0X", i)) {
        i += 2;
        while (i < n) {
          const c = src.charCodeAt(i);
          if (
            (c >= 0x30 && c <= 0x39) ||
            (c >= 0x61 && c <= 0x66) ||
            (c >= 0x41 && c <= 0x46)
          ) {
            i += 1;
          } else {
            break;
          }
        }
      } else {
        while (i < n && src.charCodeAt(i) >= 0x30 && src.charCodeAt(i) <= 0x39) i += 1;
      }
      if (i < n && src.charCodeAt(i) === 0x5f) {
        i += 1;
        while (i < n && isIdentCont(src.charCodeAt(i))) i += 1;
      }
      tokens.push({ kind: "num", text: src.slice(start, i), pos: start });
      continue;
    }

    // Identifier
    if (isIdentStart(ch)) {
      const start = i;
      i += 1;
      while (i < n && isIdentCont(src.charCodeAt(i))) i += 1;
      tokens.push({ kind: "ident", text: src.slice(start, i), pos: start });
      continue;
    }

    return {
      ok: false,
      code: "spec-parse-lex",
      message: `unexpected character '${src.charAt(i)}' at offset ${String(i)}`,
    };
  }

  tokens.push({ kind: "eof", text: "", pos: n });
  return { ok: true, tokens };
}

function parseRegSort(s: string): SpecRegSort | null {
  if (s === "u8" || s === "u16" || s === "u32" || s === "u64") return s;
  return null;
}

function parseLitSort(s: string): "u8" | "u16" | "u32" | "u64" | "u65" | "u128" | "v128" | null {
  if (s === "u8" || s === "u16" || s === "u32" || s === "u64" || s === "u65" || s === "u128" || s === "v128") return s;
  return null;
}

function mapBinOp(sym: string): SpecBinaryOp | null {
  switch (sym) {
    case "+": return "add";
    case "-": return "sub";
    case "*": return "mul";
    case "/": return "udiv";
    case "%": return "urem";
    case "/s": return "sdiv";
    case "%s": return "srem";
    case "&": return "bitand";
    case "|": return "bitor";
    case "^": return "bitxor";
    case "<<": return "shl";
    case ">>": return "lshr";
    case ">>s": return "ashr";
    default: return null;
  }
}

function mapCmpOp(sym: string): SpecCmpOp | null {
  switch (sym) {
    case "==": return "eq";
    case "!=": return "ne";
    case "<": return "ult";
    case "<=": return "ule";
    case ">": return "ugt";
    case ">=": return "uge";
    case "<s": return "slt";
    case "<=s": return "sle";
    case ">s": return "sgt";
    case ">=s": return "sge";
    default: return null;
  }
}

/**
 * Parses a compact infix expression string back into a `SpecExpr` AST, enforcing
 * recursion-depth and token-count bounds fail-closed.
 */
export function parseCompactExpr(
  src: string,
  scope?: CompactExprScope,
): CompactExprParseResult {
  const lex = tokenizeCompactExpr(src);
  if (!lex.ok) return lex;
  const tokens = lex.tokens;
  const baseScope: CompactExprScope = scope ?? emptyCompactScope();
  const activeVars: string[] = [];
  for (const v of baseScope.vars) activeVars.push(v);

  let pos = 0;

  function peek(): Token {
    return tokens[pos] as Token;
  }

  function next(): Token {
    const t = tokens[pos] as Token;
    if (pos < tokens.length - 1) pos += 1;
    return t;
  }

  function expect(kind: TokenKind, text: string): { ok: true } | { ok: false; code: string; message: string } {
    const t = peek();
    if (t.kind !== kind || t.text !== text) {
      return {
        ok: false,
        code: "spec-parse-syntax",
        message: `expected '${text}' at offset ${String(t.pos)}, got '${t.text}'`,
      };
    }
    next();
    return { ok: true };
  }

  function hasActiveVar(name: string): boolean {
    for (let i = 0; i < activeVars.length; i++) {
      if (activeVars[i] === name) return true;
    }
    return false;
  }

  function parseExpr(depth: number): CompactExprParseResult {
    if (depth > MAX_COMPACT_DEPTH) {
      return {
        ok: false,
        code: "spec-parse-depth",
        message: `expression nesting exceeds maximum depth (${String(MAX_COMPACT_DEPTH)})`,
      };
    }
    return parseOr(depth);
  }

  function parseOr(depth: number): CompactExprParseResult {
    const first = parseAnd(depth);
    if (!first.ok) return first;
    if (peek().kind !== "op" || peek().text !== "||") return first;
    const args: SpecExpr[] = [first.expr];
    while (peek().kind === "op" && peek().text === "||") {
      next();
      const rhs = parseAnd(depth + 1);
      if (!rhs.ok) return rhs;
      args.push(rhs.expr);
    }
    return { ok: true, expr: { op: "or", args } };
  }

  function parseAnd(depth: number): CompactExprParseResult {
    const first = parseCmp(depth);
    if (!first.ok) return first;
    if (peek().kind !== "op" || peek().text !== "&&") return first;
    const args: SpecExpr[] = [first.expr];
    while (peek().kind === "op" && peek().text === "&&") {
      next();
      const rhs = parseCmp(depth + 1);
      if (!rhs.ok) return rhs;
      args.push(rhs.expr);
    }
    return { ok: true, expr: { op: "and", args } };
  }

  function parseCmp(depth: number): CompactExprParseResult {
    const lhs = parseBitOr(depth);
    if (!lhs.ok) return lhs;
    const t = peek();
    if (t.kind === "op") {
      const cmp = mapCmpOp(t.text);
      if (cmp !== null) {
        next();
        const rhs = parseBitOr(depth + 1);
        if (!rhs.ok) return rhs;
        return { ok: true, expr: { op: "cmp", cmpOp: cmp, a: lhs.expr, b: rhs.expr } };
      }
    }
    return lhs;
  }

  function parseBitOr(depth: number): CompactExprParseResult {
    let cur = parseBitXor(depth);
    if (!cur.ok) return cur;
    while (peek().kind === "op" && peek().text === "|") {
      next();
      const rhs = parseBitXor(depth + 1);
      if (!rhs.ok) return rhs;
      cur = { ok: true, expr: { op: "bin", binOp: "bitor", a: cur.expr, b: rhs.expr } };
    }
    return cur;
  }

  function parseBitXor(depth: number): CompactExprParseResult {
    let cur = parseBitAnd(depth);
    if (!cur.ok) return cur;
    while (peek().kind === "op" && peek().text === "^") {
      next();
      const rhs = parseBitAnd(depth + 1);
      if (!rhs.ok) return rhs;
      cur = { ok: true, expr: { op: "bin", binOp: "bitxor", a: cur.expr, b: rhs.expr } };
    }
    return cur;
  }

  function parseBitAnd(depth: number): CompactExprParseResult {
    let cur = parseShift(depth);
    if (!cur.ok) return cur;
    while (peek().kind === "op" && peek().text === "&") {
      next();
      const rhs = parseShift(depth + 1);
      if (!rhs.ok) return rhs;
      cur = { ok: true, expr: { op: "bin", binOp: "bitand", a: cur.expr, b: rhs.expr } };
    }
    return cur;
  }

  function parseShift(depth: number): CompactExprParseResult {
    let cur = parseAddSub(depth);
    if (!cur.ok) return cur;
    while (peek().kind === "op" && (peek().text === "<<" || peek().text === ">>" || peek().text === ">>s")) {
      const op = mapBinOp(next().text) as SpecBinaryOp;
      const rhs = parseAddSub(depth + 1);
      if (!rhs.ok) return rhs;
      cur = { ok: true, expr: { op: "bin", binOp: op, a: cur.expr, b: rhs.expr } };
    }
    return cur;
  }

  function parseAddSub(depth: number): CompactExprParseResult {
    let cur = parseMulDiv(depth);
    if (!cur.ok) return cur;
    while (peek().kind === "op" && (peek().text === "+" || peek().text === "-")) {
      const op = mapBinOp(next().text) as SpecBinaryOp;
      const rhs = parseMulDiv(depth + 1);
      if (!rhs.ok) return rhs;
      cur = { ok: true, expr: { op: "bin", binOp: op, a: cur.expr, b: rhs.expr } };
    }
    return cur;
  }

  function parseMulDiv(depth: number): CompactExprParseResult {
    let cur = parseUnary(depth);
    if (!cur.ok) return cur;
    while (
      peek().kind === "op" &&
      (peek().text === "*" || peek().text === "/" || peek().text === "%" || peek().text === "/s" || peek().text === "%s")
    ) {
      const op = mapBinOp(next().text) as SpecBinaryOp;
      const rhs = parseUnary(depth + 1);
      if (!rhs.ok) return rhs;
      cur = { ok: true, expr: { op: "bin", binOp: op, a: cur.expr, b: rhs.expr } };
    }
    return cur;
  }

  function parseUnary(depth: number): CompactExprParseResult {
    if (depth > MAX_COMPACT_DEPTH) {
      return {
        ok: false,
        code: "spec-parse-depth",
        message: `expression nesting exceeds maximum depth (${String(MAX_COMPACT_DEPTH)})`,
      };
    }
    const t = peek();
    if (t.kind === "op" && t.text === "!") {
      next();
      const x = parseUnary(depth + 1);
      if (!x.ok) return x;
      return { ok: true, expr: { op: "not", x: x.expr } };
    }
    if (t.kind === "op" && t.text === "~") {
      next();
      const x = parseUnary(depth + 1);
      if (!x.ok) return x;
      return { ok: true, expr: { op: "bitnot", x: x.expr } };
    }
    return parsePrimary(depth);
  }

  function parsePrimary(depth: number): CompactExprParseResult {
    if (depth > MAX_COMPACT_DEPTH) {
      return {
        ok: false,
        code: "spec-parse-depth",
        message: `expression nesting exceeds maximum depth (${String(MAX_COMPACT_DEPTH)})`,
      };
    }
    const t = peek();

    // Parenthesized expression, `(if c then t else e)`, or `(forall/exists v in [lo, hi): body)`
    if (t.kind === "punct" && t.text === "(") {
      next();
      const inner = peek();
      if (inner.kind === "ident" && inner.text === "if") {
        next();
        const c = parseExpr(depth + 1);
        if (!c.ok) return c;
        const th = expect("ident", "then");
        if (!th.ok) return th;
        const thenRes = parseExpr(depth + 1);
        if (!thenRes.ok) return thenRes;
        const el = expect("ident", "else");
        if (!el.ok) return el;
        const elseRes = parseExpr(depth + 1);
        if (!elseRes.ok) return elseRes;
        const rp = expect("punct", ")");
        if (!rp.ok) return rp;
        return { ok: true, expr: { op: "ite", cond: c.expr, thenExpr: thenRes.expr, elseExpr: elseRes.expr } };
      }
      if (inner.kind === "ident" && (inner.text === "forall" || inner.text === "exists")) {
        const quant: "forall" | "exists" = inner.text;
        next();
        const vTok = next();
        if (vTok.kind !== "ident") {
          return { ok: false, code: "spec-parse-syntax", message: `expected quantifier var name at offset ${String(vTok.pos)}` };
        }
        const inTok = expect("ident", "in");
        if (!inTok.ok) return inTok;
        const lb = expect("punct", "[");
        if (!lb.ok) return lb;
        const lo = parseExpr(depth + 1);
        if (!lo.ok) return lo;
        const cm = expect("punct", ",");
        if (!cm.ok) return cm;
        const hi = parseExpr(depth + 1);
        if (!hi.ok) return hi;
        const rpBound = expect("punct", ")");
        if (!rpBound.ok) return rpBound;
        const col = expect("punct", ":");
        if (!col.ok) return col;
        activeVars.push(vTok.text);
        const body = parseExpr(depth + 1);
        activeVars.pop();
        if (!body.ok) return body;
        const rpOuter = expect("punct", ")");
        if (!rpOuter.ok) return rpOuter;
        return { ok: true, expr: { op: "quant", quant, varName: vTok.text, lo: lo.expr, hi: hi.expr, body: body.expr } };
      }
      const sub = parseExpr(depth + 1);
      if (!sub.ok) return sub;
      const rp = expect("punct", ")");
      if (!rp.ok) return rp;
      return sub;
    }

    // Numeric literal with explicit sort suffix (`<raw>_u8`, `<raw>_u16`, `<raw>_u32`, `<raw>_u64`, `<raw>_u65`, `<raw>_u128`, `<raw>_v128`)
    if (t.kind === "num") {
      next();
      const under = t.text.indexOf("_");
      if (under <= 0) {
        return {
          ok: false,
          code: "spec-parse-literal",
          message: `numeric literal '${t.text}' requires an explicit sort suffix (_u8, _u16, _u32, _u64, _u65, _u128, or _v128)`,
        };
      }
      const raw = t.text.slice(0, under);
      const sort = parseLitSort(t.text.slice(under + 1));
      if (sort === null) {
        return { ok: false, code: "spec-parse-literal", message: `invalid literal sort in '${t.text}'` };
      }
      if (sort === "u128" || sort === "v128") {
        const hex128 = parseU128HexString(raw);
        if (hex128 === null) {
          return { ok: false, code: "spec-parse-literal", message: `literal '${raw}' does not fit sort ${sort}` };
        }
        const lo = Number.parseInt(hex128.slice(24, 32), 16) >>> 0;
        const hi = Number.parseInt(hex128.slice(16, 24), 16) >>> 0;
        return { ok: true, expr: { op: "lit", sort, raw, value: { lo, hi, bit64: 0 }, boolValue: false, hex128 } };
      }
      const val: U65 | null = parseU65String(raw);
      if (val === null || !fitsSort(val, sort)) {
        return { ok: false, code: "spec-parse-literal", message: `literal '${raw}' does not fit sort ${sort}` };
      }
      return { ok: true, expr: { op: "lit", sort, raw, value: val, boolValue: false } };
    }

    if (t.kind === "ident") {
      next();
      const name = t.text;
      if (name === "true") {
        return { ok: true, expr: { op: "lit", sort: "bool", raw: "true", value: u65Zero(), boolValue: true } };
      }
      if (name === "false") {
        return { ok: true, expr: { op: "lit", sort: "bool", raw: "false", value: u65Zero(), boolValue: false } };
      }
      if (name === "acc") return { ok: true, expr: { op: "acc" } };
      if (name === "elem") return { ok: true, expr: { op: "elem" } };
      if (name === "elem2") return { ok: true, expr: { op: "elem2" } };
      if (name === "idx") return { ok: true, expr: { op: "idx" } };

      // Explicit qualified forms: `param.x`, `result.r`, `var.i`, `let.k`, `fold.f(idx)`
      if (peek().kind === "punct" && peek().text === ".") {
        next();
        const subTok = next();
        if (subTok.kind !== "ident") {
          return { ok: false, code: "spec-parse-syntax", message: `expected identifier after '${name}.' at offset ${String(subTok.pos)}` };
        }
        if (name === "param") return { ok: true, expr: { op: "param", name: subTok.text } };
        if (name === "result") return { ok: true, expr: { op: "result", name: subTok.text } };
        if (name === "var") return { ok: true, expr: { op: "var", name: subTok.text } };
        if (name === "let") return { ok: true, expr: { op: "let", name: subTok.text } };
        if (name === "fold") {
          const lp = expect("punct", "(");
          if (!lp.ok) return lp;
          const idx = parseExpr(depth + 1);
          if (!idx.ok) return idx;
          const rp = expect("punct", ")");
          if (!rp.ok) return rp;
          return { ok: true, expr: { op: "fold_at", name: subTok.text, index: idx.expr } };
        }
        return { ok: false, code: "spec-parse-syntax", message: `unknown qualifier '${name}.'` };
      }

      // Built-in call forms
      if (peek().kind === "punct" && peek().text === "(") {
        next();
        if (name === "and" || name === "or") {
          const args: SpecExpr[] = [];
          const firstArg = parseExpr(depth + 1);
          if (!firstArg.ok) return firstArg;
          args.push(firstArg.expr);
          while (peek().kind === "punct" && peek().text === ",") {
            next();
            const nextArg = parseExpr(depth + 1);
            if (!nextArg.ok) return nextArg;
            args.push(nextArg.expr);
          }
          const rp = expect("punct", ")");
          if (!rp.ok) return rp;
          return { ok: true, expr: name === "and" ? { op: "and", args } : { op: "or", args } };
        }
        if (name === "mem_unchanged_all") {
          const rp = expect("punct", ")");
          if (!rp.ok) return rp;
          return { ok: true, expr: { op: "mem_unchanged_all" } };
        }
        if (
          name === "zext_u16" ||
          name === "zext_u32" ||
          name === "zext_u64" ||
          name === "zext_u65" ||
          name === "zext_u128"
        ) {
          const target: "u16" | "u32" | "u64" | "u65" | "u128" =
            name === "zext_u16"
              ? "u16"
              : name === "zext_u32"
                ? "u32"
                : name === "zext_u64"
                  ? "u64"
                  : name === "zext_u65"
                    ? "u65"
                    : "u128";
          const x = parseExpr(depth + 1);
          if (!x.ok) return x;
          const rp = expect("punct", ")");
          if (!rp.ok) return rp;
          return { ok: true, expr: { op: "zext", target, x: x.expr } };
        }
        if (
          name === "sext_u16" ||
          name === "sext_u32" ||
          name === "sext_u64" ||
          name === "sext_u65" ||
          name === "sext_u128"
        ) {
          const target: "u16" | "u32" | "u64" | "u65" | "u128" =
            name === "sext_u16"
              ? "u16"
              : name === "sext_u32"
                ? "u32"
                : name === "sext_u64"
                  ? "u64"
                  : name === "sext_u65"
                    ? "u65"
                    : "u128";
          const x = parseExpr(depth + 1);
          if (!x.ok) return x;
          const rp = expect("punct", ")");
          if (!rp.ok) return rp;
          return { ok: true, expr: { op: "sext", target, x: x.expr } };
        }
        if (name === "trunc_u8" || name === "trunc_u16" || name === "trunc_u32" || name === "trunc_u64") {
          const target: "u8" | "u16" | "u32" | "u64" =
            name === "trunc_u8" ? "u8" : name === "trunc_u16" ? "u16" : name === "trunc_u32" ? "u32" : "u64";
          const x = parseExpr(depth + 1);
          if (!x.ok) return x;
          const rp = expect("punct", ")");
          if (!rp.ok) return rp;
          return { ok: true, expr: { op: "trunc", target, x: x.expr } };
        }
        if (
          name === "u8_pre" || name === "u8_post" ||
          name === "u16_pre" || name === "u16_post" ||
          name === "u32_pre" || name === "u32_post" ||
          name === "u64_pre" || name === "u64_post" ||
          name === "f32_pre" || name === "f32_post" ||
          name === "f64_pre" || name === "f64_post"
        ) {
          const mem: "pre" | "post" = name.endsWith("_pre") ? "pre" : "post";
          const tag = name.slice(0, name.indexOf("_")) as SpecLoadSort;
          const width: 1 | 2 | 4 | 8 =
            tag === "u8" ? 1 : tag === "u16" ? 2 : tag === "u32" || tag === "f32" ? 4 : 8;
          const ptrTok = next();
          if (ptrTok.kind !== "ident") {
            return { ok: false, code: "spec-parse-syntax", message: `expected pointer name in ${name}(...)` };
          }
          const cm = expect("punct", ",");
          if (!cm.ok) return cm;
          const off = parseExpr(depth + 1);
          if (!off.ok) return off;
          const rp = expect("punct", ")");
          if (!rp.ok) return rp;
          const loadNode: SpecExpr =
            tag === "u8" || tag === "u64"
              ? { op: "load", width, mem, ptr: ptrTok.text, off: off.expr }
              : { op: "load", width, sort: tag, mem, ptr: ptrTok.text, off: off.expr };
          return { ok: true, expr: loadNode };
        }
        if (name === "frame_outside") {
          const ptrTok = next();
          if (ptrTok.kind !== "ident") {
            return { ok: false, code: "spec-parse-syntax", message: "expected pointer name in frame_outside(...)" };
          }
          const cm1 = expect("punct", ",");
          if (!cm1.ok) return cm1;
          const off = parseExpr(depth + 1);
          if (!off.ok) return off;
          const cm2 = expect("punct", ",");
          if (!cm2.ok) return cm2;
          const len = parseExpr(depth + 1);
          if (!len.ok) return len;
          const rp = expect("punct", ")");
          if (!rp.ok) return rp;
          return { ok: true, expr: { op: "frame_outside", ptr: ptrTok.text, off: off.expr, len: len.expr } };
        }
        if (name === "frame_outside_many") {
          const regions: SpecFrameRegion[] = [];
          while (true) {
            const lpR = expect("punct", "(");
            if (!lpR.ok) return lpR;
            const ptrTok = next();
            if (ptrTok.kind !== "ident") {
              return { ok: false, code: "spec-parse-syntax", message: "expected pointer name in frame_outside_many(...)" };
            }
            const cm1 = expect("punct", ",");
            if (!cm1.ok) return cm1;
            const off = parseExpr(depth + 1);
            if (!off.ok) return off;
            const cm2 = expect("punct", ",");
            if (!cm2.ok) return cm2;
            const len = parseExpr(depth + 1);
            if (!len.ok) return len;
            const rpR = expect("punct", ")");
            if (!rpR.ok) return rpR;
            regions.push({ ptr: ptrTok.text, off: off.expr, len: len.expr });
            if (peek().kind === "punct" && peek().text === ",") {
              next();
              continue;
            }
            break;
          }
          const rp = expect("punct", ")");
          if (!rp.ok) return rp;
          return { ok: true, expr: { op: "frame_outside_many", regions } };
        }
        if (name === "vec2d_lane") {
          const x = parseExpr(depth + 1);
          if (!x.ok) return x;
          const cm = expect("punct", ",");
          if (!cm.ok) return cm;
          const laneTok = next();
          const lane = laneTok.kind === "num" && /^\d+$/.test(laneTok.text) ? Number(laneTok.text) : -1;
          if (lane !== 0 && lane !== 1) {
            return { ok: false, code: "spec-parse-syntax", message: "vec2d_lane lane must be 0 or 1" };
          }
          const rp = expect("punct", ")");
          if (!rp.ok) return rp;
          return { ok: true, expr: { op: "vec2d_lane", x: x.expr, lane } };
        }
        if (name === "reg" || name === "entry") {
          const regTok = next();
          if (regTok.kind !== "ident") {
            return { ok: false, code: "spec-parse-syntax", message: `expected register name in ${name}(...)` };
          }
          const col = expect("punct", ":");
          if (!col.ok) return col;
          const sortTok = next();
          const rs = sortTok.kind === "ident" ? parseRegSort(sortTok.text) : null;
          if (rs === null) {
            return { ok: false, code: "spec-parse-syntax", message: `expected u8|u32|u64 sort in ${name}(...)` };
          }
          const rp = expect("punct", ")");
          if (!rp.ok) return rp;
          return name === "reg"
            ? { ok: true, expr: { op: "reg", name: regTok.text, sort: rs } }
            : { ok: true, expr: { op: "entry_reg", name: regTok.text, sort: rs } };
        }
        if (name === "flag") {
          const fTok = next();
          if (fTok.kind !== "ident") {
            return { ok: false, code: "spec-parse-syntax", message: "expected flag name in flag(...)" };
          }
          const rp = expect("punct", ")");
          if (!rp.ok) return rp;
          return { ok: true, expr: { op: "flag", name: fTok.text } };
        }
        if (name === "vec_broadcast_eq") {
          const rTok = next();
          if (rTok.kind !== "ident") return { ok: false, code: "spec-parse-syntax", message: "expected vec reg" };
          const cm = expect("punct", ",");
          if (!cm.ok) return cm;
          const val = parseExpr(depth + 1);
          if (!val.ok) return val;
          const rp = expect("punct", ")");
          if (!rp.ok) return rp;
          return { ok: true, expr: { op: "vec_broadcast_eq", reg: rTok.text, value: val.expr } };
        }
        if (name === "vec_eq") {
          const rTok = next();
          if (rTok.kind !== "ident") return { ok: false, code: "spec-parse-syntax", message: "expected vec reg" };
          const cm = expect("punct", ",");
          if (!cm.ok) return cm;
          const hexTok = next();
          if (hexTok.kind !== "num" || (!hexTok.text.startsWith("0x") && !hexTok.text.startsWith("0X"))) {
            return { ok: false, code: "spec-parse-syntax", message: "expected 0x hex literal in vec_eq(...)" };
          }
          const rp = expect("punct", ")");
          if (!rp.ok) return rp;
          return { ok: true, expr: { op: "vec_eq", reg: rTok.text, hex: hexTok.text.slice(2) } };
        }
        if (name === "vec_lane") {
          const rTok = next();
          if (rTok.kind !== "ident") return { ok: false, code: "spec-parse-syntax", message: "expected vec reg" };
          const cm1 = expect("punct", ",");
          if (!cm1.ok) return cm1;
          const bitsTok = next();
          const bits = bitsTok.kind === "num" ? Number(bitsTok.text) : -1;
          if (bits !== 8 && bits !== 16 && bits !== 32 && bits !== 64) {
            return { ok: false, code: "spec-parse-syntax", message: "vec_lane bits must be 8, 16, 32, or 64" };
          }
          const cm2 = expect("punct", ",");
          if (!cm2.ok) return cm2;
          const idxTok = next();
          const idx = idxTok.kind === "num" && /^\d+$/.test(idxTok.text) ? Number(idxTok.text) : -1;
          if (!Number.isInteger(idx) || idx < 0) {
            return { ok: false, code: "spec-parse-syntax", message: "vec_lane index must be non-negative integer" };
          }
          const derivedSort: "u8" | "u32" | "u64" = bits === 8 ? "u8" : bits === 64 ? "u64" : "u32";
          if (peek().kind === "punct" && peek().text === ":") {
            next();
            const sortTok = next();
            const rs = sortTok.kind === "ident" ? parseRegSort(sortTok.text) : null;
            if (rs === null || rs !== derivedSort) {
              return { ok: false, code: "spec-parse-syntax", message: `vec_lane sort must match lane_bits (${derivedSort})` };
            }
          }
          const rp = expect("punct", ")");
          if (!rp.ok) return rp;
          return { ok: true, expr: { op: "vec_lane", reg: rTok.text, laneBits: bits, index: idx, sort: derivedSort } };
        }
        if (name === "vec_lane_sum") {
          const rTok = next();
          if (rTok.kind !== "ident") return { ok: false, code: "spec-parse-syntax", message: "expected vec reg" };
          const cm = expect("punct", ",");
          if (!cm.ok) return cm;
          const bitsTok = next();
          const bits = bitsTok.kind === "num" ? Number(bitsTok.text) : -1;
          if (bits !== 8 && bits !== 16 && bits !== 32 && bits !== 64) {
            return { ok: false, code: "spec-parse-syntax", message: "vec_lane_sum bits must be 8, 16, 32, or 64" };
          }
          const rp = expect("punct", ")");
          if (!rp.ok) return rp;
          return { ok: true, expr: { op: "vec_lane_sum", reg: rTok.text, laneBits: bits } };
        }
        if (baseScope.folds.has(name)) {
          const idx = parseExpr(depth + 1);
          if (!idx.ok) return idx;
          const rp = expect("punct", ")");
          if (!rp.ok) return rp;
          return { ok: true, expr: { op: "fold_at", name, index: idx.expr } };
        }
        return { ok: false, code: "spec-parse-unknown-call", message: `unknown function '${name}(...)'` };
      }

      // Unqualified identifier resolved deterministically against scope: var > let > param
      if (hasActiveVar(name)) return { ok: true, expr: { op: "var", name } };
      if (baseScope.lets.has(name)) return { ok: true, expr: { op: "let", name } };
      if (baseScope.params.has(name)) return { ok: true, expr: { op: "param", name } };
      return {
        ok: false,
        code: "spec-parse-unknown-ident",
        message: `unresolved identifier '${name}' (use param.${name}, let.${name}, var.${name}, or pass a spec scope)`,
      };
    }

    return {
      ok: false,
      code: "spec-parse-syntax",
      message: `unexpected token '${t.text}' at offset ${String(t.pos)}`,
    };
  }

  const out = parseExpr(0);
  if (!out.ok) return out;
  if (peek().kind !== "eof") {
    const rem = peek();
    return {
      ok: false,
      code: "spec-parse-trailing",
      message: `unexpected trailing token '${rem.text}' at offset ${String(rem.pos)}`,
    };
  }
  return out;
}

/**
 * Serializes any `SpecExpr` to canonical `zerolang-spec-v1` JSON text.
 */
export function specExprToCanonicalJson(expr: SpecExpr): string {
  switch (expr.op) {
    case "param":
      return `{"op":"param","name":${JSON.stringify(expr.name)}}`;
    case "result":
      return `{"op":"result","name":${JSON.stringify(expr.name)}}`;
    case "var":
      return `{"op":"var","name":${JSON.stringify(expr.name)}}`;
    case "let":
      return `{"op":"let","name":${JSON.stringify(expr.name)}}`;
    case "acc":
      return `{"op":"acc"}`;
    case "elem":
      return `{"op":"elem"}`;
    case "elem2":
      return `{"op":"elem2"}`;
    case "idx":
      return `{"op":"idx"}`;
    case "lit":
      if (expr.sort === "bool") {
        return `{"op":"lit","sort":"bool","v":${expr.boolValue ? "true" : "false"}}`;
      }
      return `{"op":"lit","sort":${JSON.stringify(expr.sort)},"v":${JSON.stringify(expr.raw)}}`;
    case "bin":
      return `{"op":${JSON.stringify(expr.binOp)},"a":${specExprToCanonicalJson(expr.a)},"b":${specExprToCanonicalJson(expr.b)}}`;
    case "bitnot":
      return `{"op":"bitnot","x":${specExprToCanonicalJson(expr.x)}}`;
    case "zext":
      return `{"op":"zext","target":${JSON.stringify(expr.target)},"x":${specExprToCanonicalJson(expr.x)}}`;
    case "sext":
      return `{"op":"sext","target":${JSON.stringify(expr.target)},"x":${specExprToCanonicalJson(expr.x)}}`;
    case "trunc":
      return `{"op":"trunc","target":${JSON.stringify(expr.target)},"x":${specExprToCanonicalJson(expr.x)}}`;
    case "cmp":
      return `{"op":${JSON.stringify(expr.cmpOp)},"a":${specExprToCanonicalJson(expr.a)},"b":${specExprToCanonicalJson(expr.b)}}`;
    case "and":
    case "or": {
      const items: string[] = [];
      for (let i = 0; i < expr.args.length; i++) items.push(specExprToCanonicalJson(expr.args[i]!));
      return `{"op":${JSON.stringify(expr.op)},"args":[${items.join(",")}]}`;
    }
    case "not":
      return `{"op":"not","x":${specExprToCanonicalJson(expr.x)}}`;
    case "ite":
      return `{"op":"ite","cond":${specExprToCanonicalJson(expr.cond)},"then":${specExprToCanonicalJson(expr.thenExpr)},"else":${specExprToCanonicalJson(expr.elseExpr)}}`;
    case "load":
      return `{"op":${JSON.stringify("load_" + loadExprSort(expr))},"mem":${JSON.stringify(expr.mem)},"ptr":${JSON.stringify(expr.ptr)},"off":${specExprToCanonicalJson(expr.off)}}`;
    case "quant":
      return `{"op":${expr.quant === "forall" ? '"forall_u64"' : '"exists_u64"'},"var":${JSON.stringify(expr.varName)},"lo":${specExprToCanonicalJson(expr.lo)},"hi":${specExprToCanonicalJson(expr.hi)},"body":${specExprToCanonicalJson(expr.body)}}`;
    case "fold_at":
      return `{"op":"fold_at","name":${JSON.stringify(expr.name)},"index":${specExprToCanonicalJson(expr.index)}}`;
    case "mem_unchanged_all":
      return `{"op":"mem_unchanged_all"}`;
    case "frame_outside":
      return `{"op":"frame_outside","ptr":${JSON.stringify(expr.ptr)},"off":${specExprToCanonicalJson(expr.off)},"len":${specExprToCanonicalJson(expr.len)}}`;
    case "frame_outside_many": {
      const rItems: string[] = [];
      for (let i = 0; i < expr.regions.length; i++) {
        const reg = expr.regions[i]!;
        rItems.push(`{"ptr":${JSON.stringify(reg.ptr)},"off":${specExprToCanonicalJson(reg.off)},"len":${specExprToCanonicalJson(reg.len)}}`);
      }
      return `{"op":"frame_outside_many","regions":[${rItems.join(",")}]}`;
    }
    case "reg":
      return `{"op":"reg","name":${JSON.stringify(expr.name)},"sort":${JSON.stringify(expr.sort)}}`;
    case "entry_reg":
      return `{"op":"entry_reg","name":${JSON.stringify(expr.name)},"sort":${JSON.stringify(expr.sort)}}`;
    case "flag":
      return `{"op":"flag","name":${JSON.stringify(expr.name)}}`;
    case "vec_broadcast_eq":
      return `{"op":"vec_broadcast_eq","reg":${JSON.stringify(expr.reg)},"value":${specExprToCanonicalJson(expr.value)}}`;
    case "vec_eq":
      return `{"op":"vec_eq","reg":${JSON.stringify(expr.reg)},"hex":${JSON.stringify(expr.hex)}}`;
    case "vec_lane":
      return `{"op":"vec_lane","reg":${JSON.stringify(expr.reg)},"lane_bits":${String(expr.laneBits)},"index":${String(expr.index)}}`;
    case "vec_lane_sum":
      return `{"op":"vec_lane_sum","reg":${JSON.stringify(expr.reg)},"lane_bits":${String(expr.laneBits)}}`;
    case "fp_bin":
      return `{"op":${JSON.stringify(expr.fpOp)},"rm":${JSON.stringify(expr.rm)},"a":${specExprToCanonicalJson(expr.a)},"b":${specExprToCanonicalJson(expr.b)}}`;
    case "fp_fma":
      return `{"op":"fp_fma","rm":${JSON.stringify(expr.rm)},"a":${specExprToCanonicalJson(expr.a)},"b":${specExprToCanonicalJson(expr.b)},"c":${specExprToCanonicalJson(expr.c)}}`;
    case "fp_un":
      return `{"op":${JSON.stringify(expr.fpOp)},"rm":${JSON.stringify(expr.rm)},"x":${specExprToCanonicalJson(expr.x)}}`;
    case "fp_cmp":
      return `{"op":${JSON.stringify(expr.cmpOp)},"a":${specExprToCanonicalJson(expr.a)},"b":${specExprToCanonicalJson(expr.b)}}`;
    case "fp_pred":
      return `{"op":${JSON.stringify("fp_" + expr.pred)},"x":${specExprToCanonicalJson(expr.x)}}`;
    case "fp_cast":
      return `{"op":${JSON.stringify("fp_" + expr.kind)},"to":${JSON.stringify(expr.toSort)},"rm":${JSON.stringify(expr.rm)},"x":${specExprToCanonicalJson(expr.x)}}`;
    case "vec4f_lane":
      return `{"op":"vec4f_lane","x":${specExprToCanonicalJson(expr.x)},"lane":${String(expr.lane)}}`;
    case "vec2d_lane":
      return `{"op":"vec2d_lane","x":${specExprToCanonicalJson(expr.x)},"lane":${String(expr.lane)}}`;
  }
}

function serializeJsonValue(val: JsonValue): string {
  switch (val.kind) {
    case "null":
      return "null";
    case "bool":
      return val.value ? "true" : "false";
    case "num":
      return String(val.value);
    case "str":
      return JSON.stringify(val.value);
    case "arr": {
      const parts: string[] = [];
      for (let i = 0; i < val.items.length; i++) parts.push(serializeJsonValue(val.items[i]!));
      return "[" + parts.join(",") + "]";
    }
    case "obj": {
      const parts: string[] = [];
      for (let i = 0; i < val.keys.length; i++) {
        parts.push(JSON.stringify(val.keys[i]!) + ":" + serializeJsonValue(val.values[i]!));
      }
      return "{" + parts.join(",") + "}";
    }
  }
}

/**
 * Renders a validated `zerolang-spec-v1` JSON document with every expression in `lets`,
 * `folds.{init,step}`, `requires[]`, and `ensures[]` replaced by its compact bijective string.
 */
export function formatCompactSpecJson(rawSpecJson: string, spec: RoutineSpec): CompactSpecRoundtripResult {
  const parsed = parseJson(rawSpecJson, MAX_JSON_CHARS, MAX_SPEC_DEPTH + 16);
  if (!parsed.ok) return { ok: false, code: "spec-parse-json", message: parsed.message };
  const root = asObj(parsed.value);
  if (root === null) return { ok: false, code: "spec-parse-json", message: "spec root must be a JSON object" };

  const scope = scopeFromSpec(spec);
  const letByName = new Map<string, SpecExpr>();
  for (let i = 0; i < spec.lets.length; i++) letByName.set(spec.lets[i]!.name, spec.lets[i]!.expr);
  const foldByName = new Map<string, { init: SpecExpr; step: SpecExpr }>();
  for (let i = 0; i < spec.folds.length; i++) {
    const f = spec.folds[i]!;
    foldByName.set(f.name, { init: f.init, step: f.step });
  }

  const emitExprOrOriginal = (expr: SpecExpr, origVal: JsonValue, exprScope: CompactExprScope): string => {
    const compact = formatCompactExprInScope(expr, exprScope);
    if (compact.length <= MAX_COMPACT_EXPR_CHARS) {
      const check = parseCompactExpr(compact, exprScope);
      if (check.ok) return JSON.stringify(compact);
    }
    return serializeJsonValue(origVal);
  };

  const outPairs: string[] = [];
  for (let i = 0; i < root.keys.length; i++) {
    const key = root.keys[i] as string;
    const val = root.values[i] as JsonValue;
    if (key === "lets" && val.kind === "obj") {
      const lPairs: string[] = [];
      const seenLets = new Set<string>();
      for (let j = 0; j < val.keys.length; j++) {
        const lk = val.keys[j] as string;
        const le = letByName.get(lk);
        if (le !== undefined) {
          const letScope: CompactExprScope = {
            params: scope.params,
            lets: seenLets,
            folds: scope.folds,
            vars: scope.vars,
          };
          lPairs.push(JSON.stringify(lk) + ":" + emitExprOrOriginal(le, val.values[j]!, letScope));
        } else {
          lPairs.push(JSON.stringify(lk) + ":" + serializeJsonValue(val.values[j]!));
        }
        seenLets.add(lk);
      }
      outPairs.push(`"lets":{${lPairs.join(",")}}`);
    } else if (key === "folds" && val.kind === "arr") {
      const fItems: string[] = [];
      for (let j = 0; j < val.items.length; j++) {
        const fObj = asObj(val.items[j]!);
        const fName = fObj !== null ? asString(objGet(fObj, "name")) : null;
        const fInfo = fName !== null ? foldByName.get(fName) : undefined;
        if (fObj !== null && fInfo !== undefined) {
          const fp: string[] = [];
          for (let k = 0; k < fObj.keys.length; k++) {
            const fk = fObj.keys[k] as string;
            if (fk === "init") {
              fp.push(`"init":${emitExprOrOriginal(fInfo.init, fObj.values[k]!, scope)}`);
            } else if (fk === "step") {
              fp.push(`"step":${emitExprOrOriginal(fInfo.step, fObj.values[k]!, scope)}`);
            } else {
              fp.push(JSON.stringify(fk) + ":" + serializeJsonValue(fObj.values[k]!));
            }
          }
          fItems.push(`{${fp.join(",")}}`);
        } else {
          fItems.push(serializeJsonValue(val.items[j]!));
        }
      }
      outPairs.push(`"folds":[${fItems.join(",")}]`);
    } else if (key === "requires" && val.kind === "arr") {
      const reqStrs: string[] = [];
      for (let j = 0; j < spec.requires.length; j++) {
        reqStrs.push(emitExprOrOriginal(spec.requires[j]!, val.items[j]!, scope));
      }
      outPairs.push(`"requires":[${reqStrs.join(",")}]`);
    } else if (key === "ensures" && val.kind === "arr") {
      const ensStrs: string[] = [];
      for (let j = 0; j < spec.ensures.length; j++) {
        ensStrs.push(emitExprOrOriginal(spec.ensures[j]!, val.items[j]!, scope));
      }
      outPairs.push(`"ensures":[${ensStrs.join(",")}]`);
    } else {
      outPairs.push(JSON.stringify(key) + ":" + serializeJsonValue(val));
    }
  }
  return { ok: true, json: `{${outPairs.join(",")}}` };
}

function buildScopeFromRawSpec(root: JsonObject, extraParamNames: readonly string[]): CompactExprScope {
  const params = new Set<string>(extraParamNames);
  const lets = new Set<string>();
  const folds = new Set<string>();

  const pArr = asArr(objGet(root, "params"));
  if (pArr !== null) {
    for (let i = 0; i < pArr.length; i++) {
      const po = asObj(pArr[i]!);
      const pn = po !== null ? asString(objGet(po, "name")) : null;
      if (pn !== null) params.add(pn);
    }
  }
  const fArr = asArr(objGet(root, "folds"));
  if (fArr !== null) {
    for (let i = 0; i < fArr.length; i++) {
      const fo = asObj(fArr[i]!);
      const fn = fo !== null ? asString(objGet(fo, "name")) : null;
      if (fn !== null) folds.add(fn);
    }
  }
  const lObj = asObj(objGet(root, "lets"));
  if (lObj !== null) {
    for (let i = 0; i < lObj.keys.length; i++) lets.add(lObj.keys[i]!);
  }
  return { params, lets, folds, vars: new Set<string>() };
}

/**
 * Expands a compact spec JSON document (whose `lets`, `folds.{init,step}`, `requires[]`, and
 * `ensures[]` entries may be compact infix strings or standard JSON AST objects) back into
 * canonical `zerolang-spec-v1` JSON.
 */
export function parseCompactSpecJson(
  compactJsonText: string,
  extraParamNames: readonly string[] = [],
): CompactSpecRoundtripResult {
  const parsed = parseJson(compactJsonText, MAX_JSON_CHARS, MAX_SPEC_DEPTH + 16);
  if (!parsed.ok) return { ok: false, code: "spec-parse-json", message: parsed.message };
  const root = asObj(parsed.value);
  if (root === null) return { ok: false, code: "spec-parse-json", message: "spec root must be a JSON object" };

  const scope = buildScopeFromRawSpec(root, extraParamNames);

  const expandExprNode = (val: JsonValue, localScope: CompactExprScope, ctx: string): { ok: true; json: string } | { ok: false; code: string; message: string } => {
    if (val.kind === "str") {
      const res = parseCompactExpr(val.value, localScope);
      if (!res.ok) return { ok: false, code: res.code, message: `${ctx}: ${res.message}` };
      return { ok: true, json: specExprToCanonicalJson(res.expr) };
    }
    return { ok: true, json: serializeJsonValue(val) };
  };

  const outPairs: string[] = [];
  for (let i = 0; i < root.keys.length; i++) {
    const key = root.keys[i] as string;
    const val = root.values[i] as JsonValue;
    if (key === "lets" && val.kind === "obj") {
      const lPairs: string[] = [];
      const seenLets = new Set<string>();
      for (let j = 0; j < val.keys.length; j++) {
        const lk = val.keys[j] as string;
        const letScope: CompactExprScope = {
          params: scope.params,
          lets: seenLets,
          folds: scope.folds,
          vars: scope.vars,
        };
        const ex = expandExprNode(val.values[j]!, letScope, `lets['${lk}']`);
        if (!ex.ok) return ex;
        seenLets.add(lk);
        lPairs.push(JSON.stringify(lk) + ":" + ex.json);
      }
      outPairs.push(`"lets":{${lPairs.join(",")}}`);
    } else if (key === "folds" && val.kind === "arr") {
      const fItems: string[] = [];
      for (let j = 0; j < val.items.length; j++) {
        const fObj = asObj(val.items[j]!);
        if (fObj === null) {
          fItems.push(serializeJsonValue(val.items[j]!));
          continue;
        }
        const fp: string[] = [];
        for (let k = 0; k < fObj.keys.length; k++) {
          const fk = fObj.keys[k] as string;
          if (fk === "init" || fk === "step") {
            const ex = expandExprNode(fObj.values[k]!, scope, `folds[${String(j)}].${fk}`);
            if (!ex.ok) return ex;
            fp.push(JSON.stringify(fk) + ":" + ex.json);
          } else {
            fp.push(JSON.stringify(fk) + ":" + serializeJsonValue(fObj.values[k]!));
          }
        }
        fItems.push(`{${fp.join(",")}}`);
      }
      outPairs.push(`"folds":[${fItems.join(",")}]`);
    } else if ((key === "requires" || key === "ensures") && val.kind === "arr") {
      const arrItems: string[] = [];
      for (let j = 0; j < val.items.length; j++) {
        const ex = expandExprNode(val.items[j]!, scope, `${key}[${String(j)}]`);
        if (!ex.ok) return ex;
        arrItems.push(ex.json);
      }
      outPairs.push(`${JSON.stringify(key)}:[${arrItems.join(",")}]`);
    } else {
      outPairs.push(JSON.stringify(key) + ":" + serializeJsonValue(val));
    }
  }
  return { ok: true, json: `{${outPairs.join(",")}}` };
}
