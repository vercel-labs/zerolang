/**
 * Sound specification-strength gate (`ZL-P1-1`) operating on `spec.json` + contract +
 * optional `proof.json` bindings (`reg_bindings`, `ret_bindings`, `ret_exprs`).
 *
 * Implements four orthogonal fail-closed checks:
 *   - S0 (Binding soundness): refuses `ret_exprs` entries containing `quant` (`forall`/`exists`),
 *     `fold_at`, or `load(..., mem: "pre")` so a hints file cannot restate `spec.json` and
 *     award `PROVED` to a stub `ret`.
 *   - S1 (Tautology & domain non-vacuity): rejects empty or syntactically trivial `ensures`,
 *     and under SMT checks `SAT(requires)` (non-vacuous domain) and `SAT(requires ∧ ¬ensures)`
 *     (`UNSAT` => `spec-tautology`; `unknown`/`timeout` fails closed).
 *   - S2 (SMT Determinacy + Reviewed Relational Registry): checks that any two output states
 *     `(ret_1, mem_post_1)` and `(ret_2, mem_post_2)` satisfying `ensures` under identical
 *     `(params, mem_pre)` agree on every return value and every byte in every declared write
 *     span (with per-output queries so a strong output cannot hide an unconstrained sibling).
 *     Accepts exact constant/identity specs (e.g. `result == 32768`), rejects partial specs
 *     unless explicitly marked `--allow-relational` (`reviewed-relational`).
 *   - S3 (Frozen per-pointer memory coupling): deterministic AST classifier following
 *     referenced `lets`, `folds`, and `ret_exprs` — requires every `read`/`readwrite` pointer
 *     to be referenced by a `pre` load or `fold` and every `write`/`readwrite` pointer to be
 *     referenced by a `post` load.
 *
 * Plain erasable TypeScript with zero `BigInt` for Node 24 and `scriptc --strict` parity.
 */
import { createHash } from "node:crypto";

import type { ProofHints } from "./hints.ts";
import {
  resolveSolver,
  runSmt2,
  type ActiveSolver,
  type SmtCheckStatus,
  type SolverChoice,
} from "./solver.ts";
import type {
  RoutineSpec,
  SpecExpr,
  SpecFold,
  SpecLet,
  SpecParam,
  SpecResult,
  SpecSort,
  SpecSpanExpr,
  U65,
} from "./types.ts";

export const SPEC_STRENGTH_SCHEMA = "zerolang-spec-strength-v1";

export type SpecStrengthClassification =
  | "vacuous"
  | "hint-bypass"
  | "safety-only"
  | "memory-coupled"
  | "deterministic-functional"
  | "reviewed-relational"
  | "nondeterministic"
  | "inconclusive";

export type SpecMemoryCouplingReport = {
  readonly readPtrs: readonly string[];
  readonly writePtrs: readonly string[];
  readonly unreferencedReadPtrs: readonly string[];
  readonly unreferencedWritePtrs: readonly string[];
  readonly syntacticTautology: boolean;
  readonly safetyOnly: boolean;
};

export type SpecStrengthQuery = {
  readonly name: string;
  readonly kind: "non_vacuity" | "tautology" | "determinacy" | "determinacy_output";
  readonly expected: "sat" | "unsat";
  readonly smt2: string;
  readonly sha256: string;
};

export type SpecStrengthQueryOutcome = {
  readonly name: string;
  readonly kind: SpecStrengthQuery["kind"];
  readonly expected: "sat" | "unsat";
  readonly status: SmtCheckStatus | "emitted";
  readonly ok: boolean;
  readonly ms: number;
  readonly sha256: string;
  readonly detail: string | null;
};

export type SpecStrengthReport = {
  readonly schema: typeof SPEC_STRENGTH_SCHEMA;
  readonly ok: boolean;
  readonly code: string;
  readonly message: string;
  readonly classification: SpecStrengthClassification;
  readonly allowRelational: boolean;
  readonly solver: string;
  readonly hintBypassErrors: readonly string[];
  readonly coupling: SpecMemoryCouplingReport;
  readonly queries: readonly SpecStrengthQueryOutcome[];
};

function hexPad(n: number, digits: number): string {
  const s = (n >>> 0).toString(16);
  let pad = "";
  for (let i = s.length; i < digits; i++) pad += "0";
  return pad + s;
}

function bv8Hex(n: number): string {
  return "#x" + hexPad(n & 0xff, 2);
}

function bv32Hex(n: number): string {
  return "#x" + hexPad(n >>> 0, 8);
}

function bv64Hex(lo: number, hi: number): string {
  return "#x" + hexPad(hi >>> 0, 8) + hexPad(lo >>> 0, 8);
}

function bv64Int(n: number): string {
  const lo = n >>> 0;
  const hi = Math.floor(n / 4_294_967_296) >>> 0;
  return bv64Hex(lo, hi);
}

function bv65Hex(v: U65): string {
  const b64 = (v.bit64 & 1) === 1 ? "#b1" : "#b0";
  return `(concat ${b64} ${bv64Hex(v.lo, v.hi)})`;
}

function smtSortOf(sort: SpecSort): string {
  if (sort === "bool") return "Bool";
  if (sort === "u8") return "(_ BitVec 8)";
  if (sort === "u32") return "(_ BitVec 32)";
  if (sort === "u64") return "(_ BitVec 64)";
  if (sort === "u65") return "(_ BitVec 65)";
  if (sort === "f32") return "(_ BitVec 32)";
  return "(_ BitVec 64)";
}

function widthOfSort(sort: SpecSort): number {
  if (sort === "u8") return 8;
  if (sort === "u32" || sort === "f32") return 32;
  if (sort === "u64" || sort === "f64") return 64;
  if (sort === "u65") return 65;
  return 0;
}

function sha256Text(text: string): string {
  return "sha256:" + createHash("sha256").update(text, "utf8").digest("hex");
}

function canonicalSpecExprKey(expr: SpecExpr): string {
  switch (expr.op) {
    case "param":
      return `param:${expr.name}`;
    case "result":
      return `result:${expr.name}`;
    case "var":
      return `var:${expr.name}`;
    case "let":
      return `let:${expr.name}`;
    case "acc":
      return "acc";
    case "elem":
      return "elem";
    case "elem2":
      return "elem2";
    case "lit":
      return `lit:${expr.sort}:${expr.sort === "bool" ? (expr.boolValue ? "1" : "0") : `${expr.value.bit64}:${expr.value.hi}:${expr.value.lo}`}`;
    case "bin":
      return `bin:${expr.binOp}(${canonicalSpecExprKey(expr.a)},${canonicalSpecExprKey(expr.b)})`;
    case "bitnot":
      return `bitnot(${canonicalSpecExprKey(expr.x)})`;
    case "zext":
      return `zext:${expr.target}(${canonicalSpecExprKey(expr.x)})`;
    case "sext":
      return `sext:${expr.target}(${canonicalSpecExprKey(expr.x)})`;
    case "trunc":
      return `trunc:${expr.target}(${canonicalSpecExprKey(expr.x)})`;
    case "cmp":
      return `cmp:${expr.cmpOp}(${canonicalSpecExprKey(expr.a)},${canonicalSpecExprKey(expr.b)})`;
    case "and":
      return `and(${expr.args.map((x) => canonicalSpecExprKey(x)).join(",")})`;
    case "or":
      return `or(${expr.args.map((x) => canonicalSpecExprKey(x)).join(",")})`;
    case "not":
      return `not(${canonicalSpecExprKey(expr.x)})`;
    case "ite":
      return `ite(${canonicalSpecExprKey(expr.cond)},${canonicalSpecExprKey(expr.thenExpr)},${canonicalSpecExprKey(expr.elseExpr)})`;
    case "load":
      return `load:${expr.width}:${expr.mem}:${expr.ptr}(${canonicalSpecExprKey(expr.off)})`;
    case "quant":
      return `quant:${expr.quant}:${expr.varName}(${canonicalSpecExprKey(expr.lo)},${canonicalSpecExprKey(expr.hi)},${canonicalSpecExprKey(expr.body)})`;
    case "fold_at":
      return `fold_at:${expr.name}(${canonicalSpecExprKey(expr.index)})`;
    case "mem_unchanged_all":
      return "mem_unchanged_all";
    case "frame_outside":
      return `frame_outside:${expr.ptr}(${canonicalSpecExprKey(expr.off)},${canonicalSpecExprKey(expr.len)})`;
    case "reg":
      return `reg:${expr.sort}:${expr.name}`;
    case "entry_reg":
      return `entry_reg:${expr.sort}:${expr.name}`;
    case "flag":
      return `flag:${expr.name}`;
    default:
      return expr.op;
  }
}

function evalSyntacticConstBool(expr: SpecExpr, depth: number = 0): boolean | null {
  if (depth > 32) return null;
  if (expr.op === "lit" && expr.sort === "bool") return expr.boolValue;
  if (expr.op === "not") {
    const inner = evalSyntacticConstBool(expr.x, depth + 1);
    return inner === null ? null : !inner;
  }
  if (expr.op === "and") {
    let allTrue = true;
    for (let i = 0; i < expr.args.length; i++) {
      const v = evalSyntacticConstBool(expr.args[i]!, depth + 1);
      if (v === false) return false;
      if (v !== true) allTrue = false;
    }
    return allTrue ? true : null;
  }
  if (expr.op === "or") {
    let allFalse = true;
    for (let i = 0; i < expr.args.length; i++) {
      const v = evalSyntacticConstBool(expr.args[i]!, depth + 1);
      if (v === true) return true;
      if (v !== false) allFalse = false;
    }
    // Check `x || !x`
    for (let i = 0; i < expr.args.length; i++) {
      const a = expr.args[i]!;
      if (a.op === "not") {
        const innerKey = canonicalSpecExprKey(a.x);
        for (let j = 0; j < expr.args.length; j++) {
          if (i !== j && canonicalSpecExprKey(expr.args[j]!) === innerKey) return true;
        }
      }
    }
    return allFalse ? false : null;
  }
  if (expr.op === "ite") {
    const c = evalSyntacticConstBool(expr.cond, depth + 1);
    const t = evalSyntacticConstBool(expr.thenExpr, depth + 1);
    const e = evalSyntacticConstBool(expr.elseExpr, depth + 1);
    if (c === true) return t;
    if (c === false) return e;
    if (t !== null && t === e) return t;
    return null;
  }
  if (expr.op === "cmp") {
    if (
      (expr.cmpOp === "eq" || expr.cmpOp === "ule" || expr.cmpOp === "uge") &&
      canonicalSpecExprKey(expr.a) === canonicalSpecExprKey(expr.b)
    ) {
      return true;
    }
    if (
      (expr.cmpOp === "ne" || expr.cmpOp === "ult" || expr.cmpOp === "ugt") &&
      canonicalSpecExprKey(expr.a) === canonicalSpecExprKey(expr.b)
    ) {
      return false;
    }
  }
  return null;
}

/** S0: Detect result-defining `ret_exprs` in `ProofHints` that bypass code execution. */
export function checkHintRetExprSoundness(hints: ProofHints | null | undefined): string[] {
  if (hints === null || hints === undefined || hints.retExprs === undefined || hints.retExprs.length === 0) {
    return [];
  }
  const errors: string[] = [];
  const walk = (expr: SpecExpr, resName: string): void => {
    switch (expr.op) {
      case "quant":
        errors.push(`ret_exprs['${resName}'] uses forbidden quantifier '${expr.quant}'`);
        return;
      case "fold_at":
        errors.push(`ret_exprs['${resName}'] uses forbidden fold_at '${expr.name}'`);
        return;
      case "load":
        if (expr.mem === "pre") {
          errors.push(`ret_exprs['${resName}'] reads entry ('pre') memory from pointer '${expr.ptr}'`);
        }
        walk(expr.off, resName);
        return;
      case "bin":
      case "cmp":
        walk(expr.a, resName);
        walk(expr.b, resName);
        return;
      case "bitnot":
      case "zext":
      case "sext":
      case "trunc":
      case "not":
        walk(expr.x, resName);
        return;
      case "and":
      case "or":
        for (let i = 0; i < expr.args.length; i++) walk(expr.args[i]!, resName);
        return;
      case "ite":
        walk(expr.cond, resName);
        walk(expr.thenExpr, resName);
        walk(expr.elseExpr, resName);
        return;
      case "frame_outside":
        walk(expr.off, resName);
        walk(expr.len, resName);
        return;
      case "fp_bin":
      case "fp_cmp":
        walk(expr.a, resName);
        walk(expr.b, resName);
        return;
      case "fp_fma":
        walk(expr.a, resName);
        walk(expr.b, resName);
        walk(expr.c, resName);
        return;
      case "fp_un":
      case "fp_pred":
      case "fp_cast":
        walk(expr.x, resName);
        return;
      default:
        return;
    }
  };
  for (let i = 0; i < hints.retExprs.length; i++) {
    const re = hints.retExprs[i]!;
    walk(re.expr, re.result);
  }
  return errors;
}

/**
 * S3: Frozen per-pointer memory-coupling classifier over `RoutineSpec` + optional `ProofHints`.
 * Follows referenced `lets`, `folds`, and `hints.retExprs`.
 */
export function classifySpecMemoryCoupling(
  spec: RoutineSpec,
  hints?: ProofHints | null,
): SpecMemoryCouplingReport {
  const readPtrs: string[] = [];
  const writePtrs: string[] = [];
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i]!;
    if (p.kind !== "ptr") continue;
    if (p.access === "read" || p.access === "readwrite") readPtrs.push(p.name);
    if (p.access === "write" || p.access === "readwrite") writePtrs.push(p.name);
  }

  const letMap = new Map<string, SpecLet>();
  for (let i = 0; i < spec.lets.length; i++) {
    const l = spec.lets[i]!;
    letMap.set(l.name, l);
  }
  const foldMap = new Map<string, SpecFold>();
  for (let i = 0; i < spec.folds.length; i++) {
    const f = spec.folds[i]!;
    foldMap.set(f.name, f);
  }

  const prePtrsUsed = new Set<string>();
  const postPtrsUsed = new Set<string>();
  const visitedLets = new Set<string>();
  const visitedFolds = new Set<string>();

  const walk = (expr: SpecExpr): void => {
    switch (expr.op) {
      case "load":
        if (expr.mem === "post") postPtrsUsed.add(expr.ptr);
        else prePtrsUsed.add(expr.ptr);
        walk(expr.off);
        return;
      case "let": {
        if (visitedLets.has(expr.name)) return;
        visitedLets.add(expr.name);
        const l = letMap.get(expr.name);
        if (l !== undefined) walk(l.expr);
        return;
      }
      case "fold_at": {
        walk(expr.index);
        if (visitedFolds.has(expr.name)) return;
        visitedFolds.add(expr.name);
        const f = foldMap.get(expr.name);
        if (f !== undefined) {
          prePtrsUsed.add(f.ptr);
          if (f.ptr2 !== undefined && f.ptr2 !== null && f.ptr2.length > 0) {
            prePtrsUsed.add(f.ptr2);
          }
          walk(f.init);
          walk(f.step);
        }
        return;
      }
      case "bin":
      case "cmp":
        walk(expr.a);
        walk(expr.b);
        return;
      case "bitnot":
      case "zext":
      case "sext":
      case "trunc":
      case "not":
        walk(expr.x);
        return;
      case "and":
      case "or":
        for (let i = 0; i < expr.args.length; i++) walk(expr.args[i]!);
        return;
      case "ite":
        walk(expr.cond);
        walk(expr.thenExpr);
        walk(expr.elseExpr);
        return;
      case "quant":
        walk(expr.lo);
        walk(expr.hi);
        walk(expr.body);
        return;
      case "frame_outside":
        walk(expr.off);
        walk(expr.len);
        return;
      case "fp_bin":
      case "fp_cmp":
        walk(expr.a);
        walk(expr.b);
        return;
      case "fp_fma":
        walk(expr.a);
        walk(expr.b);
        walk(expr.c);
        return;
      case "fp_un":
      case "fp_pred":
      case "fp_cast":
        walk(expr.x);
        return;
      default:
        return;
    }
  };

  let allTrivial = spec.ensures.length > 0;
  for (let i = 0; i < spec.ensures.length; i++) {
    const e = spec.ensures[i]!;
    if (evalSyntacticConstBool(e, 0) !== true) allTrivial = false;
    walk(e);
  }
  const syntacticTautology = spec.ensures.length === 0 || allTrivial;

  // Also credit `post` memory observations inside hints `ret_exprs` (e.g. `count_lf_{sse2,avx2}`).
  if (hints !== null && hints !== undefined && hints.retExprs !== undefined) {
    for (let i = 0; i < hints.retExprs.length; i++) {
      const re = hints.retExprs[i]!;
      const walkPostOnly = (expr: SpecExpr): void => {
        if (expr.op === "load" && expr.mem === "post") {
          postPtrsUsed.add(expr.ptr);
          return;
        }
        if (expr.op === "bin" || expr.op === "cmp") {
          walkPostOnly(expr.a);
          walkPostOnly(expr.b);
        } else if (expr.op === "ite") {
          walkPostOnly(expr.cond);
          walkPostOnly(expr.thenExpr);
          walkPostOnly(expr.elseExpr);
        } else if (expr.op === "and" || expr.op === "or") {
          for (let j = 0; j < expr.args.length; j++) walkPostOnly(expr.args[j]!);
        } else if (expr.op === "zext" || expr.op === "sext" || expr.op === "trunc" || expr.op === "bitnot" || expr.op === "not") {
          walkPostOnly(expr.x);
        }
      };
      walkPostOnly(re.expr);
    }
  }

  const unreferencedReadPtrs: string[] = [];
  for (let i = 0; i < readPtrs.length; i++) {
    const name = readPtrs[i]!;
    if (!prePtrsUsed.has(name) && !postPtrsUsed.has(name)) {
      unreferencedReadPtrs.push(name);
    }
  }
  const unreferencedWritePtrs: string[] = [];
  for (let i = 0; i < writePtrs.length; i++) {
    const name = writePtrs[i]!;
    if (!postPtrsUsed.has(name)) {
      unreferencedWritePtrs.push(name);
    }
  }

  const safetyOnly =
    syntacticTautology || unreferencedReadPtrs.length > 0 || unreferencedWritePtrs.length > 0;

  return {
    readPtrs,
    writePtrs,
    unreferencedReadPtrs,
    unreferencedWritePtrs,
    syntacticTautology,
    safetyOnly,
  };
}

type LowerSpecCtx = {
  readonly spec: RoutineSpec;
  readonly paramMap: ReadonlyMap<string, SpecParam>;
  readonly retMap: ReadonlyMap<string, SpecResult>;
  readonly letMap: ReadonlyMap<string, SpecLet>;
  readonly retPrefix: string;
  readonly postMemName: string;
  readonly vars: ReadonlyMap<string, string>;
  readonly accSym: string | null;
  readonly elemSym: string | null;
  readonly elem2Sym: string | null;
};

function paramSym(name: string): string {
  return "p_" + name;
}

function retSym(prefix: string, name: string): string {
  return prefix + name;
}

function loadLeBytes(memName: string, baseAddr: string, width: 1 | 8): string {
  if (width === 1) return `(select ${memName} ${baseAddr})`;
  let acc = `(select ${memName} (bvadd ${baseAddr} ${bv64Int(7)}))`;
  for (let b = 6; b >= 0; b--) {
    const addr = b === 0 ? baseAddr : `(bvadd ${baseAddr} ${bv64Int(b)})`;
    acc = `(concat ${acc} (select ${memName} ${addr}))`;
  }
  return acc;
}

function inferExprSort(expr: SpecExpr, ctx: LowerSpecCtx): SpecSort {
  switch (expr.op) {
    case "param": {
      const p = ctx.paramMap.get(expr.name);
      if (p === undefined) return "u64";
      return p.kind === "ptr" ? "u64" : p.sort;
    }
    case "result":
      return ctx.retMap.get(expr.name)?.sort ?? "u64";
    case "var":
      return "u64";
    case "let":
      return ctx.letMap.get(expr.name)?.sort ?? "u64";
    case "lit":
      return expr.sort;
    case "bin":
      return inferExprSort(expr.a, ctx);
    case "bitnot":
      return inferExprSort(expr.x, ctx);
    case "zext":
    case "sext":
    case "trunc":
      return expr.target;
    case "cmp":
    case "and":
    case "or":
    case "not":
    case "quant":
    case "mem_unchanged_all":
    case "frame_outside":
    case "fp_cmp":
    case "fp_pred":
      return "bool";
    case "ite":
      return inferExprSort(expr.thenExpr, ctx);
    case "load":
      return expr.width === 1 ? "u8" : "u64";
    case "fold_at": {
      for (let i = 0; i < ctx.spec.folds.length; i++) {
        if (ctx.spec.folds[i]!.name === expr.name) return ctx.spec.folds[i]!.sort;
      }
      return "u64";
    }
    case "fp_bin":
    case "fp_fma":
    case "fp_un":
      return expr.sort;
    case "fp_cast":
      return expr.toSort;
    default:
      return "u64";
  }
}

function lowerSpanExprToBv64(span: SpecSpanExpr, paramMap: ReadonlyMap<string, SpecParam>): string | null {
  switch (span.op) {
    case "const":
      return bv64Int(span.value);
    case "param": {
      const p = paramMap.get(span.name);
      if (p === undefined) return null;
      const sym = paramSym(span.name);
      if (p.kind === "int" && p.sort === "u32") return `((_ zero_extend 32) ${sym})`;
      if (p.kind === "int" && p.sort === "u8") return `((_ zero_extend 56) ${sym})`;
      return sym;
    }
    case "add": {
      const a = lowerSpanExprToBv64(span.a, paramMap);
      const b = lowerSpanExprToBv64(span.b, paramMap);
      return a !== null && b !== null ? `(bvadd ${a} ${b})` : null;
    }
    case "sub": {
      const a = lowerSpanExprToBv64(span.a, paramMap);
      const b = lowerSpanExprToBv64(span.b, paramMap);
      return a !== null && b !== null ? `(bvsub ${a} ${b})` : null;
    }
    case "mul": {
      const a = lowerSpanExprToBv64(span.a, paramMap);
      const b = lowerSpanExprToBv64(span.b, paramMap);
      return a !== null && b !== null ? `(bvmul ${a} ${b})` : null;
    }
  }
}

function lowerPtrSpanBv64(p: Extract<SpecParam, { kind: "ptr" }>, paramMap: ReadonlyMap<string, SpecParam>): string | null {
  if (p.spanExpr !== null) return lowerSpanExprToBv64(p.spanExpr, paramMap);
  if (p.spanParam !== null) return lowerSpanExprToBv64({ op: "param", name: p.spanParam }, paramMap);
  if (p.fixedSpan !== null) return bv64Int(p.fixedSpan);
  return null;
}

function lowerSpecExprToSmt(expr: SpecExpr, ctx: LowerSpecCtx): string | null {
  switch (expr.op) {
    case "param":
      return paramSym(expr.name);
    case "result":
      return retSym(ctx.retPrefix, expr.name);
    case "var":
      return ctx.vars.get(expr.name) ?? null;
    case "let": {
      const l = ctx.letMap.get(expr.name);
      return l !== undefined ? lowerSpecExprToSmt(l.expr, ctx) : null;
    }
    case "acc":
      return ctx.accSym;
    case "elem":
      return ctx.elemSym;
    case "elem2":
      return ctx.elem2Sym;
    case "lit":
      if (expr.sort === "bool") return expr.boolValue ? "true" : "false";
      if (expr.sort === "u8") return bv8Hex(expr.value.lo);
      if (expr.sort === "u32" || expr.sort === "f32") return bv32Hex(expr.value.lo);
      if (expr.sort === "u64" || expr.sort === "f64") return bv64Hex(expr.value.lo, expr.value.hi);
      return bv65Hex(expr.value);
    case "bin": {
      const a = lowerSpecExprToSmt(expr.a, ctx);
      const b = lowerSpecExprToSmt(expr.b, ctx);
      if (a === null || b === null) return null;
      const opMap: Record<typeof expr.binOp, string> = {
        add: "bvadd",
        sub: "bvsub",
        mul: "bvmul",
        udiv: "bvudiv",
        urem: "bvurem",
        bitand: "bvand",
        bitor: "bvor",
        bitxor: "bvxor",
        shl: "bvshl",
        lshr: "bvlshr",
        ashr: "bvashr",
      };
      return `(${opMap[expr.binOp]} ${a} ${b})`;
    }
    case "bitnot": {
      const x = lowerSpecExprToSmt(expr.x, ctx);
      return x !== null ? `(bvnot ${x})` : null;
    }
    case "zext": {
      const x = lowerSpecExprToSmt(expr.x, ctx);
      if (x === null) return null;
      const srcW = widthOfSort(inferExprSort(expr.x, ctx));
      const dstW = widthOfSort(expr.target);
      if (srcW <= 0 || dstW < srcW) return null;
      return srcW === dstW ? x : `((_ zero_extend ${String(dstW - srcW)}) ${x})`;
    }
    case "sext": {
      const x = lowerSpecExprToSmt(expr.x, ctx);
      if (x === null) return null;
      const srcW = widthOfSort(inferExprSort(expr.x, ctx));
      const dstW = widthOfSort(expr.target);
      if (srcW <= 0 || dstW < srcW) return null;
      return srcW === dstW ? x : `((_ sign_extend ${String(dstW - srcW)}) ${x})`;
    }
    case "trunc": {
      const x = lowerSpecExprToSmt(expr.x, ctx);
      if (x === null) return null;
      const dstW = widthOfSort(expr.target);
      if (dstW <= 0) return null;
      return `((_ extract ${String(dstW - 1)} 0) ${x})`;
    }
    case "cmp": {
      const a = lowerSpecExprToSmt(expr.a, ctx);
      const b = lowerSpecExprToSmt(expr.b, ctx);
      if (a === null || b === null) return null;
      if (expr.cmpOp === "eq") return `(= ${a} ${b})`;
      if (expr.cmpOp === "ne") return `(distinct ${a} ${b})`;
      const cmpMap = { ult: "bvult", ule: "bvule", ugt: "bvugt", uge: "bvuge" } as const;
      return `(${cmpMap[expr.cmpOp]} ${a} ${b})`;
    }
    case "and": {
      if (expr.args.length === 0) return "true";
      const parts: string[] = [];
      for (let i = 0; i < expr.args.length; i++) {
        const p = lowerSpecExprToSmt(expr.args[i]!, ctx);
        if (p === null) return null;
        parts.push(p);
      }
      return parts.length === 1 ? parts[0]! : `(and ${parts.join(" ")})`;
    }
    case "or": {
      if (expr.args.length === 0) return "false";
      const parts: string[] = [];
      for (let i = 0; i < expr.args.length; i++) {
        const p = lowerSpecExprToSmt(expr.args[i]!, ctx);
        if (p === null) return null;
        parts.push(p);
      }
      return parts.length === 1 ? parts[0]! : `(or ${parts.join(" ")})`;
    }
    case "not": {
      const x = lowerSpecExprToSmt(expr.x, ctx);
      return x !== null ? `(not ${x})` : null;
    }
    case "ite": {
      const c = lowerSpecExprToSmt(expr.cond, ctx);
      const t = lowerSpecExprToSmt(expr.thenExpr, ctx);
      const e = lowerSpecExprToSmt(expr.elseExpr, ctx);
      return c !== null && t !== null && e !== null ? `(ite ${c} ${t} ${e})` : null;
    }
    case "load": {
      const off = lowerSpecExprToSmt(expr.off, ctx);
      if (off === null) return null;
      const offSort = inferExprSort(expr.off, ctx);
      const off64 =
        offSort === "u32"
          ? `((_ zero_extend 32) ${off})`
          : offSort === "u8"
            ? `((_ zero_extend 56) ${off})`
            : off;
      const memName = expr.mem === "post" ? ctx.postMemName : "mem_pre";
      const addr = `(bvadd ${paramSym(expr.ptr)} ${off64})`;
      return loadLeBytes(memName, addr, expr.width);
    }
    case "quant": {
      const lo = lowerSpecExprToSmt(expr.lo, ctx);
      const hi = lowerSpecExprToSmt(expr.hi, ctx);
      if (lo === null || hi === null) return null;
      const qVar = "q_" + expr.varName;
      const nextVars = new Map(ctx.vars);
      nextVars.set(expr.varName, qVar);
      const body = lowerSpecExprToSmt(expr.body, { ...ctx, vars: nextVars });
      if (body === null) return null;
      const inRange = `(and (bvule ${lo} ${qVar}) (bvult ${qVar} ${hi}))`;
      if (expr.quant === "forall") {
        return `(forall ((${qVar} (_ BitVec 64))) (=> ${inRange} ${body}))`;
      }
      return `(exists ((${qVar} (_ BitVec 64))) (and ${inRange} ${body}))`;
    }
    case "fold_at": {
      const idx = lowerSpecExprToSmt(expr.index, ctx);
      if (idx === null) return null;
      const idxSort = inferExprSort(expr.index, ctx);
      const idx64 = idxSort === "u32" ? `((_ zero_extend 32) ${idx})` : idx;
      return `(fold_${expr.name} ${idx64})`;
    }
    case "mem_unchanged_all":
      return `(= ${ctx.postMemName} mem_pre)`;
    case "frame_outside": {
      const off = lowerSpecExprToSmt(expr.off, ctx);
      const len = lowerSpecExprToSmt(expr.len, ctx);
      if (off === null || len === null) return null;
      const lo = `(bvadd ${paramSym(expr.ptr)} ${off})`;
      const hi = `(bvadd ${lo} ${len})`;
      return `(forall ((fa (_ BitVec 64))) (=> (not (and (bvule ${lo} fa) (bvult fa ${hi}))) (= (select ${ctx.postMemName} fa) (select mem_pre fa))))`;
    }
    default:
      return null;
  }
}

function buildBasePreamble(spec: RoutineSpec, ctx: LowerSpecCtx): { readonly ok: true; readonly lines: string[] } | { readonly ok: false; readonly message: string } {
  const lines: string[] = [];
  lines.push("(set-logic ALL)");
  lines.push("(declare-const mem_pre (Array (_ BitVec 64) (_ BitVec 8)))");

  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i]!;
    const sortStr = p.kind === "ptr" ? "(_ BitVec 64)" : smtSortOf(p.sort);
    lines.push(`(declare-const ${paramSym(p.name)} ${sortStr})`);
    if (p.kind === "int") {
      if (p.min !== null) {
        const minLit =
          p.sort === "u8" ? bv8Hex(p.min.lo) : p.sort === "u32" ? bv32Hex(p.min.lo) : bv64Hex(p.min.lo, p.min.hi);
        lines.push(`(assert (bvuge ${paramSym(p.name)} ${minLit}))`);
      }
      if (p.max !== null) {
        const maxLit =
          p.sort === "u8" ? bv8Hex(p.max.lo) : p.sort === "u32" ? bv32Hex(p.max.lo) : bv64Hex(p.max.lo, p.max.hi);
        lines.push(`(assert (bvule ${paramSym(p.name)} ${maxLit}))`);
      }
    }
  }

  // Fold declarations & guarded axioms (shared by entry mem_pre, independent of outputs)
  for (let i = 0; i < spec.folds.length; i++) {
    const f = spec.folds[i]!;
    lines.push(`(declare-fun fold_${f.name} ((_ BitVec 64)) ${smtSortOf(f.sort)})`);
    const initTerm = lowerSpecExprToSmt(f.init, ctx);
    if (initTerm === null) {
      return { ok: false, message: `cannot lower fold '${f.name}' init expression to SMT` };
    }
    lines.push(`(assert (= (fold_${f.name} ${bv64Int(0)}) ${initTerm}))`);
    const elemW: 1 | 8 = f.elem === "u64le" ? 8 : 1;
    const elemOff = elemW === 1 ? "fn" : `(bvmul fn ${bv64Int(8)})`;
    const elem1 = loadLeBytes("mem_pre", `(bvadd ${paramSym(f.ptr)} ${elemOff})`, elemW);
    const elem2 =
      f.ptr2 !== undefined && f.ptr2 !== null && f.ptr2.length > 0
        ? loadLeBytes("mem_pre", `(bvadd ${paramSym(f.ptr2)} ${elemOff})`, elemW)
        : null;
    const stepTerm = lowerSpecExprToSmt(f.step, {
      ...ctx,
      accSym: `(fold_${f.name} fn)`,
      elemSym: elem1,
      elem2Sym: elem2,
    });
    if (stepTerm === null) {
      return { ok: false, message: `cannot lower fold '${f.name}' step expression to SMT` };
    }
    lines.push(
      `(assert (forall ((fn (_ BitVec 64))) (=> (bvult fn ${bv64Hex(0xffffffff, 0xffffffff)}) (= (fold_${f.name} (bvadd fn ${bv64Int(1)})) ${stepTerm}))))`,
    );
  }

  for (let i = 0; i < spec.requires.length; i++) {
    const reqTerm = lowerSpecExprToSmt(spec.requires[i]!, ctx);
    if (reqTerm === null) {
      return { ok: false, message: `cannot lower requires[${String(i)}] to SMT` };
    }
    lines.push(`(assert ${reqTerm})`);
  }

  return { ok: true, lines };
}

/**
 * Emits S1 (`non_vacuity`, `tautology`) and S2 (`determinacy` + per-output determinacy)
 * SMT-LIB2 queries directly from `RoutineSpec`.
 */
export function buildSpecStrengthQueries(
  spec: RoutineSpec,
): { readonly ok: true; readonly queries: readonly SpecStrengthQuery[] } | { readonly ok: false; readonly message: string } {
  const paramMap = new Map<string, SpecParam>();
  for (let i = 0; i < spec.params.length; i++) paramMap.set(spec.params[i]!.name, spec.params[i]!);
  const retMap = new Map<string, SpecResult>();
  for (let i = 0; i < spec.returns.length; i++) retMap.set(spec.returns[i]!.name, spec.returns[i]!);
  const letMap = new Map<string, SpecLet>();
  for (let i = 0; i < spec.lets.length; i++) letMap.set(spec.lets[i]!.name, spec.lets[i]!);

  const ctx1: LowerSpecCtx = {
    spec,
    paramMap,
    retMap,
    letMap,
    retPrefix: "r1_",
    postMemName: "mem_post_1",
    vars: new Map(),
    accSym: null,
    elemSym: null,
    elem2Sym: null,
  };
  const ctx2: LowerSpecCtx = {
    ...ctx1,
    retPrefix: "r2_",
    postMemName: "mem_post_2",
  };

  const base = buildBasePreamble(spec, ctx1);
  if (!base.ok) return base;

  const queries: SpecStrengthQuery[] = [];
  const pushQ = (name: string, kind: SpecStrengthQuery["kind"], expected: "sat" | "unsat", lines: readonly string[]): void => {
    const smt2 = lines.join("\n") + "\n(check-sat)\n(exit)\n";
    queries.push({ name, kind, expected, smt2, sha256: sha256Text(smt2) });
  };

  // Q1: Admissible domain non-vacuity (`SAT(requires)`)
  pushQ("spec_non_vacuity", "non_vacuity", "sat", base.lines);

  // Lower ensures for output copy 1 and copy 2
  const ens1Parts: string[] = [];
  const ens2Parts: string[] = [];
  for (let i = 0; i < spec.ensures.length; i++) {
    const e1 = lowerSpecExprToSmt(spec.ensures[i]!, ctx1);
    const e2 = lowerSpecExprToSmt(spec.ensures[i]!, ctx2);
    if (e1 === null || e2 === null) {
      return { ok: false, message: `cannot lower ensures[${String(i)}] to SMT` };
    }
    ens1Parts.push(e1);
    ens2Parts.push(e2);
  }
  const ens1 = ens1Parts.length === 0 ? "true" : ens1Parts.length === 1 ? ens1Parts[0]! : `(and ${ens1Parts.join(" ")})`;
  const ens2 = ens2Parts.length === 0 ? "true" : ens2Parts.length === 1 ? ens2Parts[0]! : `(and ${ens2Parts.join(" ")})`;

  const declOutputs = (prefix: string, memName: string): string[] => {
    const out: string[] = [`(declare-const ${memName} (Array (_ BitVec 64) (_ BitVec 8)))`];
    for (let i = 0; i < spec.returns.length; i++) {
      const r = spec.returns[i]!;
      out.push(`(declare-const ${retSym(prefix, r.name)} ${smtSortOf(r.sort)})`);
    }
    return out;
  };

  // Q2: Semantic tautology check (`SAT(requires ∧ ¬ensures)` — UNSAT means tautology!)
  pushQ("spec_non_tautology", "tautology", "sat", [
    ...base.lines,
    ...declOutputs("r1_", "mem_post_1"),
    `(assert (not ${ens1}))`,
  ]);

  // Q3: Determinacy queries (joint + per-output)
  const writePtrs: Extract<SpecParam, { kind: "ptr" }>[] = [];
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i]!;
    if (p.kind === "ptr" && (p.access === "write" || p.access === "readwrite")) {
      writePtrs.push(p);
    }
  }

  const twoOutPreamble = [
    ...base.lines,
    ...declOutputs("r1_", "mem_post_1"),
    ...declOutputs("r2_", "mem_post_2"),
    `(assert ${ens1})`,
    `(assert ${ens2})`,
  ];

  // Per-return determinacy (catches an unconstrained sibling return even when another output is strong)
  const diffDisjuncts: string[] = [];
  const diffDecls: string[] = [];
  for (let i = 0; i < spec.returns.length; i++) {
    const r = spec.returns[i]!;
    const d = `(distinct ${retSym("r1_", r.name)} ${retSym("r2_", r.name)})`;
    diffDisjuncts.push(d);
    if (spec.returns.length + writePtrs.length > 1) {
      pushQ(`spec_determinacy_ret_${r.name}`, "determinacy_output", "unsat", [
        ...twoOutPreamble,
        `(assert ${d})`,
      ]);
    }
  }

  // Per-write-pointer memory determinacy
  for (let i = 0; i < writePtrs.length; i++) {
    const wp = writePtrs[i]!;
    const spanBv = lowerPtrSpanBv64(wp, paramMap);
    const addrVar = `diff_addr_${wp.name}`;
    diffDecls.push(`(declare-const ${addrVar} (_ BitVec 64))`);
    const inSpan =
      spanBv !== null
        ? `(and (bvule ${paramSym(wp.name)} ${addrVar}) (bvult ${addrVar} (bvadd ${paramSym(wp.name)} ${spanBv})))`
        : "true";
    const d = `(and ${inSpan} (distinct (select mem_post_1 ${addrVar}) (select mem_post_2 ${addrVar})))`;
    diffDisjuncts.push(d);
    if (spec.returns.length + writePtrs.length > 1) {
      pushQ(`spec_determinacy_mem_${wp.name}`, "determinacy_output", "unsat", [
        ...twoOutPreamble,
        `(declare-const ${addrVar} (_ BitVec 64))`,
        `(assert ${d})`,
      ]);
    }
  }

  if (diffDisjuncts.length > 0) {
    const anyDiff = diffDisjuncts.length === 1 ? diffDisjuncts[0]! : `(or ${diffDisjuncts.join(" ")})`;
    pushQ("spec_determinacy", "determinacy", "unsat", [
      ...twoOutPreamble,
      ...diffDecls,
      `(assert ${anyDiff})`,
    ]);
  }

  return { ok: true, queries };
}

export type EvaluateSpecStrengthOptions = {
  readonly spec: RoutineSpec;
  readonly hints?: ProofHints | null;
  readonly solver?: SolverChoice;
  readonly timeoutMs?: number;
  readonly rlimit?: number | null;
  readonly allowRelational?: boolean;
};

/**
 * Evaluates full spec strength (S0 + S1 + S2 + S3) on `RoutineSpec` + optional `ProofHints`.
 * When `solver === "none"`, runs S0, S1 syntactic, S3 per-pointer coupling, and emits S1/S2
 * SMT-LIB2 queries cleanly without invoking an external solver.
 */
export function evaluateSpecStrength(opts: EvaluateSpecStrengthOptions): SpecStrengthReport {
  const solverChoice: SolverChoice = opts.solver ?? "none";
  const allowRelational = opts.allowRelational === true;
  const timeoutMs = opts.timeoutMs ?? 15_000;
  const rlimit = opts.rlimit ?? 100_000_000;

  // S0: Hint binding soundness
  const hintBypassErrors = checkHintRetExprSoundness(opts.hints);
  // S3: Frozen per-pointer memory coupling + S1 syntactic tautology
  const coupling = classifySpecMemoryCoupling(opts.spec, opts.hints);

  if (hintBypassErrors.length > 0) {
    return {
      schema: SPEC_STRENGTH_SCHEMA,
      ok: false,
      code: "spec-strength-hint-result-bypass",
      message: hintBypassErrors[0]!,
      classification: "hint-bypass",
      allowRelational,
      solver: solverChoice,
      hintBypassErrors,
      coupling,
      queries: [],
    };
  }

  if (coupling.syntacticTautology) {
    return {
      schema: SPEC_STRENGTH_SCHEMA,
      ok: false,
      code: "spec-tautology",
      message:
        opts.spec.ensures.length === 0
          ? "spec has empty ensures[]"
          : "spec ensures[] reduces syntactically to a tautology",
      classification: "vacuous",
      allowRelational,
      solver: solverChoice,
      hintBypassErrors,
      coupling,
      queries: [],
    };
  }

  const built = buildSpecStrengthQueries(opts.spec);
  if (!built.ok) {
    // If SMT lowering is unavailable for an exotic FP/hint op under --solver none, fall back cleanly on static S3.
    if (solverChoice === "none") {
      const ok = !coupling.safetyOnly || allowRelational;
      return {
        schema: SPEC_STRENGTH_SCHEMA,
        ok,
        code: ok ? "ok" : coupling.unreferencedWritePtrs.length > 0 ? "spec-write-blind" : "spec-read-blind",
        message: ok
          ? "static spec-strength check passed (SMT emission skipped: " + built.message + ")"
          : `safety-only spec: unreferenced read ptrs=[${coupling.unreferencedReadPtrs.join(",")}], write ptrs=[${coupling.unreferencedWritePtrs.join(",")}]`,
        classification: coupling.safetyOnly ? "safety-only" : "memory-coupled",
        allowRelational,
        solver: "none",
        hintBypassErrors,
        coupling,
        queries: [],
      };
    }
    return {
      schema: SPEC_STRENGTH_SCHEMA,
      ok: false,
      code: "spec-strength-lower-failed",
      message: built.message,
      classification: "inconclusive",
      allowRelational,
      solver: solverChoice,
      hintBypassErrors,
      coupling,
      queries: [],
    };
  }

  if (solverChoice === "none") {
    const outcomes: SpecStrengthQueryOutcome[] = built.queries.map((q) => ({
      name: q.name,
      kind: q.kind,
      expected: q.expected,
      status: "emitted",
      ok: true,
      ms: 0,
      sha256: q.sha256,
      detail: null,
    }));
    const ok = !coupling.safetyOnly || allowRelational;
    return {
      schema: SPEC_STRENGTH_SCHEMA,
      ok,
      code: ok ? "ok" : coupling.unreferencedWritePtrs.length > 0 ? "spec-write-blind" : "spec-read-blind",
      message: ok
        ? "static spec-strength checks passed and SMT queries emitted"
        : `safety-only spec: unreferenced read ptrs=[${coupling.unreferencedReadPtrs.join(",")}], write ptrs=[${coupling.unreferencedWritePtrs.join(",")}]`,
      classification: coupling.safetyOnly ? "safety-only" : "memory-coupled",
      allowRelational,
      solver: "none",
      hintBypassErrors,
      coupling,
      queries: outcomes,
    };
  }

  const resolved = resolveSolver(solverChoice);
  if (!resolved.ok) {
    return {
      schema: SPEC_STRENGTH_SCHEMA,
      ok: false,
      code: resolved.code,
      message: resolved.message,
      classification: "inconclusive",
      allowRelational,
      solver: solverChoice,
      hintBypassErrors,
      coupling,
      queries: [],
    };
  }
  const activeSolver: ActiveSolver = resolved.solver;

  const outcomes: SpecStrengthQueryOutcome[] = [];
  let nonVacuityFailed = false;
  let tautologyDetected = false;
  let nondeterministicDetected = false;
  let inconclusiveDetected = false;

  for (let i = 0; i < built.queries.length; i++) {
    const q = built.queries[i]!;
    const res = runSmt2(activeSolver, q.smt2, timeoutMs, rlimit);
    const matched = res.status === q.expected;
    outcomes.push({
      name: q.name,
      kind: q.kind,
      expected: q.expected,
      status: res.status,
      ok: matched || (allowRelational && (q.kind === "determinacy" || q.kind === "determinacy_output") && res.status === "sat"),
      ms: res.ms,
      sha256: q.sha256,
      detail: res.detail.length > 0 ? res.detail : null,
    });
    if (res.status === "unknown" || res.status === "timeout" || res.status === "error") {
      inconclusiveDetected = true;
    } else if (q.kind === "non_vacuity" && res.status !== "sat") {
      nonVacuityFailed = true;
    } else if (q.kind === "tautology" && res.status !== "sat") {
      tautologyDetected = true;
    } else if ((q.kind === "determinacy" || q.kind === "determinacy_output") && res.status !== "unsat") {
      nondeterministicDetected = true;
    }
  }

  if (nonVacuityFailed) {
    return {
      schema: SPEC_STRENGTH_SCHEMA,
      ok: false,
      code: "spec-vacuous-requires",
      message: "spec requires[] is unsatisfiable (empty admissible input domain)",
      classification: "vacuous",
      allowRelational,
      solver: activeSolver,
      hintBypassErrors,
      coupling,
      queries: outcomes,
    };
  }
  if (tautologyDetected) {
    return {
      schema: SPEC_STRENGTH_SCHEMA,
      ok: false,
      code: "spec-tautology",
      message: "spec ensures[] is semantically implied by requires[] alone (tautology)",
      classification: "vacuous",
      allowRelational,
      solver: activeSolver,
      hintBypassErrors,
      coupling,
      queries: outcomes,
    };
  }
  if (inconclusiveDetected) {
    return {
      schema: SPEC_STRENGTH_SCHEMA,
      ok: false,
      code: "spec-strength-solver-inconclusive",
      message: "SMT solver returned unknown/timeout/error on spec-strength query (fail-closed)",
      classification: "inconclusive",
      allowRelational,
      solver: activeSolver,
      hintBypassErrors,
      coupling,
      queries: outcomes,
    };
  }
  if (coupling.safetyOnly && !allowRelational) {
    return {
      schema: SPEC_STRENGTH_SCHEMA,
      ok: false,
      code: coupling.unreferencedWritePtrs.length > 0 ? "spec-write-blind" : "spec-read-blind",
      message: `safety-only spec: unreferenced read ptrs=[${coupling.unreferencedReadPtrs.join(",")}], write ptrs=[${coupling.unreferencedWritePtrs.join(",")}]`,
      classification: "safety-only",
      allowRelational,
      solver: activeSolver,
      hintBypassErrors,
      coupling,
      queries: outcomes,
    };
  }
  if (nondeterministicDetected) {
    if (allowRelational) {
      return {
        schema: SPEC_STRENGTH_SCHEMA,
        ok: true,
        code: "ok",
        message: "spec verified as reviewed-relational (non-tautological, non-vacuous, explicitly relational)",
        classification: "reviewed-relational",
        allowRelational,
        solver: activeSolver,
        hintBypassErrors,
        coupling,
        queries: outcomes,
      };
    }
    return {
      schema: SPEC_STRENGTH_SCHEMA,
      ok: false,
      code: "spec-nondeterministic",
      message: "spec admits two distinct outputs for the same input (not deterministic; pass --allow-relational only for audited relational specs)",
      classification: "nondeterministic",
      allowRelational,
      solver: activeSolver,
      hintBypassErrors,
      coupling,
      queries: outcomes,
    };
  }

  return {
    schema: SPEC_STRENGTH_SCHEMA,
    ok: true,
    code: "ok",
    message: "spec verified as deterministic-functional (non-vacuous, non-tautological, deterministic, memory-coupled)",
    classification: "deterministic-functional",
    allowRelational,
    solver: activeSolver,
    hintBypassErrors,
    coupling,
    queries: outcomes,
  };
}
