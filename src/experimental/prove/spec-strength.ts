/**
 * Sound specification-strength gate (`ZL-P1-1`) operating on `spec.json` + contract +
 * optional `proof.json` bindings (`reg_bindings`, `ret_bindings`, `ret_exprs`).
 *
 * Implements four orthogonal fail-closed checks:
 *   - S0 (Binding soundness): refuses `ret_exprs` entries containing `quant` (`forall`/`exists`),
 *     `fold_at`, or `load` (`mem: "pre"` or `mem: "post"`) so a hints file cannot restate
 *     `spec.json` or substitute memory reads for the return register and award `PROVED` to a stub `ret`.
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

import { collectUsedFoldNames, type ProofHints } from "./hints.ts";
import {
  resolveSolver,
  runSmt2,
  runSmt2Trusted,
  type ActiveSolver,
  type SmtCheckStatus,
  type SolverChoice,
} from "./solver.ts";
import {
  foldElemSort,
  foldElemWidth,
  foldMemKind,
  loadExprSort,
  type RoutineSpec,
  type SpecExpr,
  type SpecFold,
  type SpecLet,
  type SpecParam,
  type SpecResult,
  type SpecSort,
  type SpecSpanExpr,
  type U65,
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
  readonly budgetExceededReason?: string;
};

export type SpecStrengthQuery = {
  readonly name: string;
  readonly kind: "non_vacuity" | "tautology" | "post_satisfiable" | "determinacy" | "determinacy_output";
  readonly expected: "sat" | "unsat";
  readonly smt2: string;
  readonly sha256: string;
};

export const MAX_SPEC_STRENGTH_LOWER_STEPS = 100_000;
export const MAX_SPEC_STRENGTH_SMT_CHARS = 2_000_000;
export const MAX_SPEC_STRENGTH_SYNTACTIC_STEPS = 100_000;
export const MAX_SPEC_STRENGTH_SYNTACTIC_CHARS = 2_000_000;
export const MAX_HINT_BYPASS_ERRORS = 64;
export const MAX_HINT_WALK_STEPS = 50_000;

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

function bv16Hex(n: number): string {
  return "#x" + hexPad(n & 0xffff, 4);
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
  if (sort === "u16") return "(_ BitVec 16)";
  if (sort === "u32") return "(_ BitVec 32)";
  if (sort === "u64") return "(_ BitVec 64)";
  if (sort === "u65") return "(_ BitVec 65)";
  if (sort === "u128" || sort === "v128" || sort === "vec4f" || sort === "vec2d") return "(_ BitVec 128)";
  if (sort === "f32") return "(_ BitVec 32)";
  return "(_ BitVec 64)";
}

function widthOfSort(sort: SpecSort): number {
  if (sort === "u8") return 8;
  if (sort === "u16") return 16;
  if (sort === "u32" || sort === "f32") return 32;
  if (sort === "u64" || sort === "f64") return 64;
  if (sort === "u65") return 65;
  if (sort === "u128" || sort === "v128" || sort === "vec4f" || sort === "vec2d") return 128;
  return 0;
}

function sha256Text(text: string): string {
  return "sha256:" + createHash("sha256").update(text, "utf8").digest("hex");
}

type SyntacticWorkBudget = {
  steps: number;
  readonly maxSteps: number;
  chars: number;
  readonly maxChars: number;
  exceededReason: string | null;
};

function chargeSyntacticBudget(budget: SyntacticWorkBudget, addedChars: number): boolean {
  budget.steps += 1;
  budget.chars += addedChars;
  if (budget.steps > budget.maxSteps) {
    budget.exceededReason = `spec-strength syntactic analysis exceeded work budget (${String(budget.maxSteps)} steps)`;
    return false;
  }
  if (budget.chars > budget.maxChars) {
    budget.exceededReason = `spec-strength syntactic analysis exceeded key size budget (${String(budget.maxChars)} chars)`;
    return false;
  }
  return true;
}

function boundedCanonicalKey(raw: string): string {
  return raw.length <= 128 ? raw : "h:" + createHash("sha256").update(raw, "utf8").digest("hex");
}

function canonicalSpecExprKey(expr: SpecExpr, budget: SyntacticWorkBudget): string | null {
  if (!chargeSyntacticBudget(budget, 8)) return null;
  let out: string;
  switch (expr.op) {
    case "param":
      out = `param:${expr.name}`;
      break;
    case "result":
      out = `result:${expr.name}`;
      break;
    case "var":
      out = `var:${expr.name}`;
      break;
    case "let":
      out = `let:${expr.name}`;
      break;
    case "acc":
      out = "acc";
      break;
    case "elem":
      out = "elem";
      break;
    case "elem2":
      out = "elem2";
      break;
    case "idx":
      out = "idx";
      break;
    case "lit":
      out =
        expr.sort === "bool"
          ? `lit:bool:${expr.boolValue ? "1" : "0"}`
          : expr.hex128 !== undefined
            ? `lit:${expr.sort}:${expr.hex128}`
            : `lit:${expr.sort}:${expr.value.bit64}:${expr.value.hi}:${expr.value.lo}`;
      break;
    case "bin": {
      const a = canonicalSpecExprKey(expr.a, budget);
      if (a === null) return null;
      const b = canonicalSpecExprKey(expr.b, budget);
      if (b === null) return null;
      out = boundedCanonicalKey(`bin:${expr.binOp}(${a},${b})`);
      break;
    }
    case "bitnot": {
      const x = canonicalSpecExprKey(expr.x, budget);
      if (x === null) return null;
      out = boundedCanonicalKey(`bitnot(${x})`);
      break;
    }
    case "zext": {
      const x = canonicalSpecExprKey(expr.x, budget);
      if (x === null) return null;
      out = boundedCanonicalKey(`zext:${expr.target}(${x})`);
      break;
    }
    case "sext": {
      const x = canonicalSpecExprKey(expr.x, budget);
      if (x === null) return null;
      out = boundedCanonicalKey(`sext:${expr.target}(${x})`);
      break;
    }
    case "trunc": {
      const x = canonicalSpecExprKey(expr.x, budget);
      if (x === null) return null;
      out = boundedCanonicalKey(`trunc:${expr.target}(${x})`);
      break;
    }
    case "cmp": {
      const a = canonicalSpecExprKey(expr.a, budget);
      if (a === null) return null;
      const b = canonicalSpecExprKey(expr.b, budget);
      if (b === null) return null;
      out = boundedCanonicalKey(`cmp:${expr.cmpOp}(${a},${b})`);
      break;
    }
    case "and": {
      const parts: string[] = [];
      for (let i = 0; i < expr.args.length; i++) {
        const p = canonicalSpecExprKey(expr.args[i]!, budget);
        if (p === null) return null;
        parts.push(p);
      }
      out = boundedCanonicalKey(`and(${parts.join(",")})`);
      break;
    }
    case "or": {
      const parts: string[] = [];
      for (let i = 0; i < expr.args.length; i++) {
        const p = canonicalSpecExprKey(expr.args[i]!, budget);
        if (p === null) return null;
        parts.push(p);
      }
      out = boundedCanonicalKey(`or(${parts.join(",")})`);
      break;
    }
    case "not": {
      const x = canonicalSpecExprKey(expr.x, budget);
      if (x === null) return null;
      out = boundedCanonicalKey(`not(${x})`);
      break;
    }
    case "ite": {
      const c = canonicalSpecExprKey(expr.cond, budget);
      if (c === null) return null;
      const t = canonicalSpecExprKey(expr.thenExpr, budget);
      if (t === null) return null;
      const e = canonicalSpecExprKey(expr.elseExpr, budget);
      if (e === null) return null;
      out = boundedCanonicalKey(`ite(${c},${t},${e})`);
      break;
    }
    case "load": {
      const off = canonicalSpecExprKey(expr.off, budget);
      if (off === null) return null;
      out = boundedCanonicalKey(`load:${loadExprSort(expr)}:${expr.mem}:${expr.ptr}(${off})`);
      break;
    }
    case "quant": {
      const lo = canonicalSpecExprKey(expr.lo, budget);
      if (lo === null) return null;
      const hi = canonicalSpecExprKey(expr.hi, budget);
      if (hi === null) return null;
      const body = canonicalSpecExprKey(expr.body, budget);
      if (body === null) return null;
      out = boundedCanonicalKey(`quant:${expr.quant}:${expr.varName}(${lo},${hi},${body})`);
      break;
    }
    case "fold_at": {
      const idx = canonicalSpecExprKey(expr.index, budget);
      if (idx === null) return null;
      out = boundedCanonicalKey(`fold_at:${expr.name}(${idx})`);
      break;
    }
    case "mem_unchanged_all":
      out = "mem_unchanged_all";
      break;
    case "frame_outside": {
      const off = canonicalSpecExprKey(expr.off, budget);
      if (off === null) return null;
      const len = canonicalSpecExprKey(expr.len, budget);
      if (len === null) return null;
      out = boundedCanonicalKey(`frame_outside:${expr.ptr}(${off},${len})`);
      break;
    }
    case "frame_outside_many": {
      const rKeys: string[] = [];
      for (let i = 0; i < expr.regions.length; i++) {
        const reg = expr.regions[i]!;
        const off = canonicalSpecExprKey(reg.off, budget);
        if (off === null) return null;
        const len = canonicalSpecExprKey(reg.len, budget);
        if (len === null) return null;
        rKeys.push(`${reg.ptr}(${off},${len})`);
      }
      out = boundedCanonicalKey(`frame_outside_many(${rKeys.join(",")})`);
      break;
    }
    case "reg":
      out = `reg:${expr.sort}:${expr.name}`;
      break;
    case "entry_reg":
      out = `entry_reg:${expr.sort}:${expr.name}`;
      break;
    case "flag":
      out = `flag:${expr.name}`;
      break;
    case "fp_bin": {
      const a = canonicalSpecExprKey(expr.a, budget);
      if (a === null) return null;
      const b = canonicalSpecExprKey(expr.b, budget);
      if (b === null) return null;
      out = boundedCanonicalKey(`fp_bin:${expr.fpOp}:${expr.sort}(${a},${b})`);
      break;
    }
    case "fp_cmp": {
      const a = canonicalSpecExprKey(expr.a, budget);
      if (a === null) return null;
      const b = canonicalSpecExprKey(expr.b, budget);
      if (b === null) return null;
      out = boundedCanonicalKey(`fp_cmp:${expr.cmpOp}:${expr.sort}(${a},${b})`);
      break;
    }
    case "fp_fma": {
      const a = canonicalSpecExprKey(expr.a, budget);
      if (a === null) return null;
      const b = canonicalSpecExprKey(expr.b, budget);
      if (b === null) return null;
      const c = canonicalSpecExprKey(expr.c, budget);
      if (c === null) return null;
      out = boundedCanonicalKey(`fp_fma:${expr.sort}(${a},${b},${c})`);
      break;
    }
    case "fp_un": {
      const x = canonicalSpecExprKey(expr.x, budget);
      if (x === null) return null;
      out = boundedCanonicalKey(`fp_un:${expr.fpOp}:${expr.sort}(${x})`);
      break;
    }
    case "fp_pred": {
      const x = canonicalSpecExprKey(expr.x, budget);
      if (x === null) return null;
      out = boundedCanonicalKey(`fp_pred:${expr.pred}:${expr.sort}(${x})`);
      break;
    }
    case "fp_cast": {
      const x = canonicalSpecExprKey(expr.x, budget);
      if (x === null) return null;
      out = boundedCanonicalKey(`fp_cast:${expr.kind}:${expr.fromSort}:${expr.toSort}(${x})`);
      break;
    }
    case "vec4f_lane": {
      const x = canonicalSpecExprKey(expr.x, budget);
      if (x === null) return null;
      out = boundedCanonicalKey(`vec4f_lane:${String(expr.lane)}(${x})`);
      break;
    }
    case "vec2d_lane": {
      const x = canonicalSpecExprKey(expr.x, budget);
      if (x === null) return null;
      out = boundedCanonicalKey(`vec2d_lane:${String(expr.lane)}(${x})`);
      break;
    }
    default:
      out = expr.op;
      break;
  }
  if (!chargeSyntacticBudget(budget, out.length)) return null;
  return out;
}

function evalSyntacticConstBool(expr: SpecExpr, depth: number, budget: SyntacticWorkBudget): boolean | null {
  if (!chargeSyntacticBudget(budget, 1)) return null;
  if (depth > 32) return null;
  if (expr.op === "lit" && expr.sort === "bool") return expr.boolValue;
  if (expr.op === "not") {
    const inner = evalSyntacticConstBool(expr.x, depth + 1, budget);
    return inner === null ? null : !inner;
  }
  if (expr.op === "and") {
    let allTrue = true;
    for (let i = 0; i < expr.args.length; i++) {
      const v = evalSyntacticConstBool(expr.args[i]!, depth + 1, budget);
      if (budget.exceededReason !== null) return null;
      if (v === false) return false;
      if (v !== true) allTrue = false;
    }
    return allTrue ? true : null;
  }
  if (expr.op === "or") {
    let allFalse = true;
    for (let i = 0; i < expr.args.length; i++) {
      const v = evalSyntacticConstBool(expr.args[i]!, depth + 1, budget);
      if (budget.exceededReason !== null) return null;
      if (v === true) return true;
      if (v !== false) allFalse = false;
    }
    // Check `x || !x` in O(N) by serializing each operand once and doing set lookups.
    const seenKeys = new Set<string>();
    const negatedKeys = new Set<string>();
    for (let i = 0; i < expr.args.length; i++) {
      const a = expr.args[i]!;
      if (a.op === "not") {
        const innerKey = canonicalSpecExprKey(a.x, budget);
        if (innerKey === null) return null;
        if (seenKeys.has(innerKey)) return true;
        negatedKeys.add(innerKey);
        const notKey = boundedCanonicalKey(`not(${innerKey})`);
        if (negatedKeys.has(notKey)) return true;
        seenKeys.add(notKey);
      } else {
        const k = canonicalSpecExprKey(a, budget);
        if (k === null) return null;
        if (negatedKeys.has(k)) return true;
        seenKeys.add(k);
      }
    }
    return allFalse ? false : null;
  }
  if (expr.op === "ite") {
    const c = evalSyntacticConstBool(expr.cond, depth + 1, budget);
    if (budget.exceededReason !== null) return null;
    const t = evalSyntacticConstBool(expr.thenExpr, depth + 1, budget);
    if (budget.exceededReason !== null) return null;
    const e = evalSyntacticConstBool(expr.elseExpr, depth + 1, budget);
    if (budget.exceededReason !== null) return null;
    if (c === true) return t;
    if (c === false) return e;
    if (t !== null && t === e) return t;
    return null;
  }
  if (expr.op === "cmp") {
    if (expr.cmpOp === "eq" || expr.cmpOp === "ule" || expr.cmpOp === "uge") {
      const ka = canonicalSpecExprKey(expr.a, budget);
      if (ka === null) return null;
      const kb = canonicalSpecExprKey(expr.b, budget);
      if (kb === null) return null;
      if (ka === kb) return true;
    } else if (expr.cmpOp === "ne" || expr.cmpOp === "ult" || expr.cmpOp === "ugt") {
      const ka = canonicalSpecExprKey(expr.a, budget);
      if (ka === null) return null;
      const kb = canonicalSpecExprKey(expr.b, budget);
      if (kb === null) return null;
      if (ka === kb) return false;
    }
  }
  return null;
}

/**
 * S0: Detect result-defining `ret_exprs` in `ProofHints` that bypass code execution.
 * Resolves spec-level `let` aliases transitively with single-reason memoization per `let`,
 * a strict walker step budget, and a bounded diagnostic cap so DAG-shaped `lets` run in
 * linear time O(|V| + |E|) with bounded output size.
 */
export function checkHintRetExprSoundness(
  hints: ProofHints | null | undefined,
  spec?: RoutineSpec | null,
  maxSteps: number = MAX_HINT_WALK_STEPS,
): string[] {
  if (hints === null || hints === undefined || hints.retExprs === undefined || hints.retExprs.length === 0) {
    return [];
  }
  const letMap = new Map<string, SpecLet>();
  if (spec !== null && spec !== undefined) {
    for (let i = 0; i < spec.lets.length; i++) {
      const l = spec.lets[i]!;
      letMap.set(l.name, l);
    }
  }
  const errors: string[] = [];
  const seenErrors = new Set<string>();
  const pushErr = (msg: string): void => {
    if (errors.length >= MAX_HINT_BYPASS_ERRORS || seenErrors.has(msg)) return;
    seenErrors.add(msg);
    errors.push(msg);
  };

  // Single representative forbidden reason per let (`null` = verified clean) -> O(|lets|) time & space.
  const letReasonCache = new Map<string, string | null>();
  const letInProgress = new Set<string>();
  let steps = 0;
  let budgetExceeded = false;

  const findFirstForbiddenInExpr = (expr: SpecExpr): string | null => {
    steps += 1;
    if (steps > maxSteps) {
      budgetExceeded = true;
      return `hint soundness walker exceeded step budget (${String(maxSteps)} steps)`;
    }
    switch (expr.op) {
      case "quant":
        return `uses forbidden quantifier '${expr.quant}'`;
      case "fold_at":
        return `uses forbidden fold_at '${expr.name}'`;
      case "load":
        if (expr.mem === "pre") {
          return `reads entry ('pre') memory from pointer '${expr.ptr}'`;
        }
        return `reads exit ('post') memory from pointer '${expr.ptr}'`;
      case "let": {
        const cached = letReasonCache.get(expr.name);
        if (cached !== undefined) return cached;
        const def = letMap.get(expr.name);
        if (def === undefined) {
          const reason = `references unresolved let '${expr.name}'`;
          letReasonCache.set(expr.name, reason);
          return reason;
        }
        if (letInProgress.has(expr.name)) {
          return `contains cyclic let reference '${expr.name}'`;
        }
        letInProgress.add(expr.name);
        const inner = findFirstForbiddenInExpr(def.expr);
        letInProgress.delete(expr.name);
        const reason =
          inner === null ? null : inner.length > 240 ? inner : `via let '${expr.name}': ${inner}`;
        if (!budgetExceeded) {
          letReasonCache.set(expr.name, reason);
        }
        return reason;
      }
      case "bin":
      case "cmp":
      case "fp_bin":
      case "fp_cmp": {
        const a = findFirstForbiddenInExpr(expr.a);
        return a !== null ? a : findFirstForbiddenInExpr(expr.b);
      }
      case "bitnot":
      case "zext":
      case "sext":
      case "trunc":
      case "not":
      case "fp_un":
      case "fp_pred":
      case "fp_cast":
      case "vec4f_lane":
        return findFirstForbiddenInExpr(expr.x);
      case "and":
      case "or":
        for (let i = 0; i < expr.args.length; i++) {
          const r = findFirstForbiddenInExpr(expr.args[i]!);
          if (r !== null) return r;
        }
        return null;
      case "ite": {
        const c = findFirstForbiddenInExpr(expr.cond);
        if (c !== null) return c;
        const t = findFirstForbiddenInExpr(expr.thenExpr);
        return t !== null ? t : findFirstForbiddenInExpr(expr.elseExpr);
      }
      case "frame_outside": {
        const o = findFirstForbiddenInExpr(expr.off);
        return o !== null ? o : findFirstForbiddenInExpr(expr.len);
      }
      case "frame_outside_many": {
        for (let i = 0; i < expr.regions.length; i++) {
          const reg = expr.regions[i]!;
          const o = findFirstForbiddenInExpr(reg.off);
          if (o !== null) return o;
          const l = findFirstForbiddenInExpr(reg.len);
          if (l !== null) return l;
        }
        return null;
      }
      case "fp_fma": {
        const a = findFirstForbiddenInExpr(expr.a);
        if (a !== null) return a;
        const b = findFirstForbiddenInExpr(expr.b);
        return b !== null ? b : findFirstForbiddenInExpr(expr.c);
      }
      default:
        return null;
    }
  };

  for (let i = 0; i < hints.retExprs.length; i++) {
    if (errors.length >= MAX_HINT_BYPASS_ERRORS) break;
    const re = hints.retExprs[i]!;
    const reason = findFirstForbiddenInExpr(re.expr);
    if (reason !== null) {
      pushErr(`ret_exprs['${re.result}'] ${reason}`);
    }
    if (budgetExceeded) break;
  }
  return errors;
}

/**
 * S3: Frozen per-pointer memory-coupling classifier over `RoutineSpec`.
 * Follows referenced `lets` and `folds` in `spec.ensures`.
 */
export function classifySpecMemoryCoupling(
  spec: RoutineSpec,
  hints?: ProofHints | null,
  contractSideEffectClass?: string | null,
  budgetLimits?: { readonly maxSteps?: number; readonly maxChars?: number },
): SpecMemoryCouplingReport {
  const budget: SyntacticWorkBudget = {
    steps: 0,
    maxSteps: budgetLimits?.maxSteps ?? MAX_SPEC_STRENGTH_SYNTACTIC_STEPS,
    chars: 0,
    maxChars: budgetLimits?.maxChars ?? MAX_SPEC_STRENGTH_SYNTACTIC_CHARS,
    exceededReason: null,
  };
  const readPtrs: string[] = [];
  const writePtrs: string[] = [];
  const intAddrParams: string[] = [];
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i]!;
    if (p.kind !== "ptr") {
      if (p.sort === "u32" || p.sort === "u64") intAddrParams.push(p.name);
      continue;
    }
    if (p.access === "read" || p.access === "readwrite") readPtrs.push(p.name);
    if (p.access === "write" || p.access === "readwrite") writePtrs.push(p.name);
  }
  const contractWritesMem =
    contractSideEffectClass === "mem_write" ||
    contractSideEffectClass === "stateful_arena" ||
    contractSideEffectClass === "atomic_wait";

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
    if (!chargeSyntacticBudget(budget, 1)) return;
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
          const dstSet = foldMemKind(f) === "post" ? postPtrsUsed : prePtrsUsed;
          dstSet.add(f.ptr);
          if (f.ptr2 !== undefined && f.ptr2 !== null && f.ptr2.length > 0) {
            dstSet.add(f.ptr2);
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
      case "frame_outside_many":
        for (let i = 0; i < expr.regions.length; i++) {
          const reg = expr.regions[i]!;
          walk(reg.off);
          walk(reg.len);
        }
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
      case "vec4f_lane":
      case "vec2d_lane":
        walk(expr.x);
        return;
      default:
        return;
    }
  };

  let allTrivial = spec.ensures.length > 0;
  for (let i = 0; i < spec.ensures.length; i++) {
    if (budget.exceededReason !== null) break;
    const e = spec.ensures[i]!;
    if (evalSyntacticConstBool(e, 0, budget) !== true) allTrivial = false;
    if (budget.exceededReason !== null) break;
    walk(e);
  }
  const syntacticTautology =
    spec.ensures.length === 0 || (budget.exceededReason === null && allTrivial);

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
  const declaredWritePtrCount = writePtrs.length;
  const unreferencedWritePtrs: string[] = [];
  for (let i = 0; i < writePtrs.length; i++) {
    const name = writePtrs[i]!;
    if (!postPtrsUsed.has(name)) {
      unreferencedWritePtrs.push(name);
    }
  }
  if (contractWritesMem && declaredWritePtrCount === 0) {
    if (intAddrParams.length > 0) {
      for (let i = 0; i < intAddrParams.length; i++) {
        writePtrs.push(intAddrParams[i]!);
        unreferencedWritePtrs.push(intAddrParams[i]!);
      }
    } else {
      writePtrs.push("<linear-memory>");
      unreferencedWritePtrs.push("<linear-memory>");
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
    ...(budget.exceededReason !== null ? { budgetExceededReason: budget.exceededReason } : {}),
  };
}

type LowerWorkBudget = {
  steps: number;
  readonly maxSteps: number;
  chars: number;
  readonly maxChars: number;
  exceededReason: string | null;
};

type LowerSpecCtx = {
  readonly spec: RoutineSpec;
  readonly paramMap: ReadonlyMap<string, SpecParam>;
  readonly retMap: ReadonlyMap<string, SpecResult>;
  readonly letMap: ReadonlyMap<string, SpecLet>;
  readonly letSyms: ReadonlyMap<string, string>;
  readonly retPrefix: string;
  readonly postMemName: string;
  readonly vars: ReadonlyMap<string, string>;
  readonly accSym: string | null;
  readonly elemSym: string | null;
  readonly elem2Sym: string | null;
  readonly idxSym?: string | null;
  readonly accSort?: SpecSort | null;
  readonly elemSort?: SpecSort | null;
  readonly foldPrefixByName?: ReadonlyMap<string, string>;
  readonly budget: LowerWorkBudget;
};

function chargeLowerBudget(budget: LowerWorkBudget, addedChars: number): boolean {
  budget.steps += 1;
  budget.chars += addedChars;
  if (budget.steps > budget.maxSteps) {
    budget.exceededReason = `spec-strength SMT lowering exceeded work budget (${String(budget.maxSteps)} steps)`;
    return false;
  }
  if (budget.chars > budget.maxChars) {
    budget.exceededReason = `spec-strength SMT lowering exceeded output size budget (${String(budget.maxChars)} chars)`;
    return false;
  }
  return true;
}

function exprDependsOnPostState(
  expr: SpecExpr,
  postDependentLets: ReadonlySet<string>,
  postFolds?: ReadonlySet<string>,
): boolean {
  switch (expr.op) {
    case "result":
    case "mem_unchanged_all":
    case "frame_outside":
    case "frame_outside_many":
      return true;
    case "load":
      return expr.mem === "post" || exprDependsOnPostState(expr.off, postDependentLets, postFolds);
    case "let":
      return postDependentLets.has(expr.name);
    case "bin":
    case "cmp":
    case "fp_bin":
    case "fp_cmp":
      return exprDependsOnPostState(expr.a, postDependentLets, postFolds) || exprDependsOnPostState(expr.b, postDependentLets, postFolds);
    case "bitnot":
    case "zext":
    case "sext":
    case "trunc":
    case "not":
    case "fp_un":
    case "fp_pred":
    case "fp_cast":
    case "vec4f_lane":
    case "vec2d_lane":
      return exprDependsOnPostState(expr.x, postDependentLets, postFolds);
    case "and":
    case "or":
      for (let i = 0; i < expr.args.length; i++) {
        if (exprDependsOnPostState(expr.args[i]!, postDependentLets, postFolds)) return true;
      }
      return false;
    case "ite":
      return (
        exprDependsOnPostState(expr.cond, postDependentLets, postFolds) ||
        exprDependsOnPostState(expr.thenExpr, postDependentLets, postFolds) ||
        exprDependsOnPostState(expr.elseExpr, postDependentLets, postFolds)
      );
    case "quant":
      return (
        exprDependsOnPostState(expr.lo, postDependentLets, postFolds) ||
        exprDependsOnPostState(expr.hi, postDependentLets, postFolds) ||
        exprDependsOnPostState(expr.body, postDependentLets, postFolds)
      );
    case "fold_at":
      return (
        (postFolds !== undefined && postFolds.has(expr.name)) ||
        exprDependsOnPostState(expr.index, postDependentLets, postFolds)
      );
    case "fp_fma":
      return (
        exprDependsOnPostState(expr.a, postDependentLets, postFolds) ||
        exprDependsOnPostState(expr.b, postDependentLets, postFolds) ||
        exprDependsOnPostState(expr.c, postDependentLets, postFolds)
      );
    default:
      return false;
  }
}

function paramSym(name: string): string {
  return "p_" + name;
}

function retSym(prefix: string, name: string): string {
  return prefix + name;
}

function loadLeBytes(memName: string, baseAddr: string, width: 1 | 2 | 4 | 8): string {
  if (width === 1) return `(select ${memName} ${baseAddr})`;
  let acc = `(select ${memName} (bvadd ${baseAddr} ${bv64Int(width - 1)}))`;
  for (let b = width - 2; b >= 0; b--) {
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
    case "acc":
      return ctx.accSort ?? "u64";
    case "elem":
    case "elem2":
      return ctx.elemSort ?? "u8";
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
    case "frame_outside_many":
    case "fp_cmp":
    case "fp_pred":
      return "bool";
    case "ite":
      return inferExprSort(expr.thenExpr, ctx);
    case "load":
      return loadExprSort(expr);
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
    case "vec4f_lane":
      return "f32";
    case "vec2d_lane":
      return "f64";
    default:
      return "u64";
  }
}

function shiftMaskForSort(sort: SpecSort): string | null {
  if (sort === "u8") return bv8Hex(7);
  if (sort === "u16") return bv16Hex(15);
  if (sort === "u32") return bv32Hex(31);
  if (sort === "u64") return bv64Int(63);
  if (sort === "u128") return "#x0000000000000000000000000000007f";
  return null;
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
      if (p.kind === "int" && p.sort === "u16") return `((_ zero_extend 48) ${sym})`;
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
  if (!chargeLowerBudget(ctx.budget, 8)) return null;
  let res: string | null = null;
  switch (expr.op) {
    case "param":
      res = paramSym(expr.name);
      break;
    case "result":
      res = retSym(ctx.retPrefix, expr.name);
      break;
    case "var":
      res = ctx.vars.get(expr.name) ?? null;
      break;
    case "let": {
      // O(1) lookup of pre-declared shared SMT let symbol (prevents exponential let expansion DoS).
      const sym = ctx.letSyms.get(expr.name);
      if (sym !== undefined) {
        res = sym;
        break;
      }
      const l = ctx.letMap.get(expr.name);
      res = l !== undefined ? lowerSpecExprToSmt(l.expr, ctx) : null;
      break;
    }
    case "acc":
      res = ctx.accSym;
      break;
    case "elem":
      res = ctx.elemSym;
      break;
    case "elem2":
      res = ctx.elem2Sym;
      break;
    case "idx":
      res = ctx.idxSym ?? null;
      break;
    case "lit":
      if (expr.sort === "bool") res = expr.boolValue ? "true" : "false";
      else if (expr.sort === "u8") res = bv8Hex(expr.value.lo);
      else if (expr.sort === "u16") res = bv16Hex(expr.value.lo);
      else if (expr.sort === "u32" || expr.sort === "f32") res = bv32Hex(expr.value.lo);
      else if (expr.sort === "u64" || expr.sort === "f64") res = bv64Hex(expr.value.lo, expr.value.hi);
      else if ((expr.sort === "u128" || expr.sort === "v128") && expr.hex128 !== undefined) res = "#x" + expr.hex128;
      else res = bv65Hex(expr.value);
      break;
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
        sdiv: "bvsdiv",
        srem: "bvsrem",
        bitand: "bvand",
        bitor: "bvor",
        bitxor: "bvxor",
        shl: "bvshl",
        lshr: "bvlshr",
        ashr: "bvashr",
      };
      if (expr.binOp === "shl" || expr.binOp === "lshr" || expr.binOp === "ashr") {
        // Mask shift counts by (width - 1) to match `spec-eval` and the x64/arm64/wasm32 provers.
        const mask = shiftMaskForSort(inferExprSort(expr.a, ctx));
        if (mask === null) return null;
        res = `(${opMap[expr.binOp]} ${a} (bvand ${b} ${mask}))`;
        break;
      }
      res = `(${opMap[expr.binOp]} ${a} ${b})`;
      break;
    }
    case "bitnot": {
      const x = lowerSpecExprToSmt(expr.x, ctx);
      res = x !== null ? `(bvnot ${x})` : null;
      break;
    }
    case "zext": {
      const x = lowerSpecExprToSmt(expr.x, ctx);
      if (x === null) return null;
      const srcW = widthOfSort(inferExprSort(expr.x, ctx));
      const dstW = widthOfSort(expr.target);
      if (srcW <= 0 || dstW < srcW) return null;
      res = srcW === dstW ? x : `((_ zero_extend ${String(dstW - srcW)}) ${x})`;
      break;
    }
    case "sext": {
      const x = lowerSpecExprToSmt(expr.x, ctx);
      if (x === null) return null;
      const srcW = widthOfSort(inferExprSort(expr.x, ctx));
      const dstW = widthOfSort(expr.target);
      if (srcW <= 0 || dstW < srcW) return null;
      res = srcW === dstW ? x : `((_ sign_extend ${String(dstW - srcW)}) ${x})`;
      break;
    }
    case "trunc": {
      const x = lowerSpecExprToSmt(expr.x, ctx);
      if (x === null) return null;
      const dstW = widthOfSort(expr.target);
      if (dstW <= 0) return null;
      res = `((_ extract ${String(dstW - 1)} 0) ${x})`;
      break;
    }
    case "cmp": {
      const a = lowerSpecExprToSmt(expr.a, ctx);
      const b = lowerSpecExprToSmt(expr.b, ctx);
      if (a === null || b === null) return null;
      if (expr.cmpOp === "eq") res = `(= ${a} ${b})`;
      else if (expr.cmpOp === "ne") res = `(distinct ${a} ${b})`;
      else {
        const cmpMap = {
          ult: "bvult",
          ule: "bvule",
          ugt: "bvugt",
          uge: "bvuge",
          slt: "bvslt",
          sle: "bvsle",
          sgt: "bvsgt",
          sge: "bvsge",
        } as const;
        res = `(${cmpMap[expr.cmpOp]} ${a} ${b})`;
      }
      break;
    }
    case "and": {
      if (expr.args.length === 0) {
        res = "true";
        break;
      }
      const parts: string[] = [];
      for (let i = 0; i < expr.args.length; i++) {
        const p = lowerSpecExprToSmt(expr.args[i]!, ctx);
        if (p === null) return null;
        parts.push(p);
      }
      res = parts.length === 1 ? parts[0]! : `(and ${parts.join(" ")})`;
      break;
    }
    case "or": {
      if (expr.args.length === 0) {
        res = "false";
        break;
      }
      const parts: string[] = [];
      for (let i = 0; i < expr.args.length; i++) {
        const p = lowerSpecExprToSmt(expr.args[i]!, ctx);
        if (p === null) return null;
        parts.push(p);
      }
      res = parts.length === 1 ? parts[0]! : `(or ${parts.join(" ")})`;
      break;
    }
    case "not": {
      const x = lowerSpecExprToSmt(expr.x, ctx);
      res = x !== null ? `(not ${x})` : null;
      break;
    }
    case "ite": {
      const c = lowerSpecExprToSmt(expr.cond, ctx);
      const t = lowerSpecExprToSmt(expr.thenExpr, ctx);
      const e = lowerSpecExprToSmt(expr.elseExpr, ctx);
      res = c !== null && t !== null && e !== null ? `(ite ${c} ${t} ${e})` : null;
      break;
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
      res = loadLeBytes(memName, addr, expr.width);
      break;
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
      res =
        expr.quant === "forall"
          ? `(forall ((${qVar} (_ BitVec 64))) (=> ${inRange} ${body}))`
          : `(exists ((${qVar} (_ BitVec 64))) (and ${inRange} ${body}))`;
      break;
    }
    case "fold_at": {
      const idx = lowerSpecExprToSmt(expr.index, ctx);
      if (idx === null) return null;
      const idxSort = inferExprSort(expr.index, ctx);
      const idx64 = idxSort === "u32" ? `((_ zero_extend 32) ${idx})` : idx;
      const fPrefix = ctx.foldPrefixByName?.get(expr.name) ?? "fold_";
      res = `(${fPrefix}${expr.name} ${idx64})`;
      break;
    }
    case "mem_unchanged_all":
      res = `(= ${ctx.postMemName} mem_pre)`;
      break;
    case "frame_outside": {
      const off = lowerSpecExprToSmt(expr.off, ctx);
      const len = lowerSpecExprToSmt(expr.len, ctx);
      if (off === null || len === null) return null;
      const lo = `(bvadd ${paramSym(expr.ptr)} ${off})`;
      const hi = `(bvadd ${lo} ${len})`;
      res = `(forall ((fa (_ BitVec 64))) (=> (not (and (bvule ${lo} fa) (bvult fa ${hi}))) (= (select ${ctx.postMemName} fa) (select mem_pre fa))))`;
      break;
    }
    case "frame_outside_many": {
      const outParts: string[] = [];
      for (let i = 0; i < expr.regions.length; i++) {
        const reg = expr.regions[i]!;
        const off = lowerSpecExprToSmt(reg.off, ctx);
        const len = lowerSpecExprToSmt(reg.len, ctx);
        if (off === null || len === null) return null;
        const lo = `(bvadd ${paramSym(reg.ptr)} ${off})`;
        const hi = `(bvadd ${lo} ${len})`;
        outParts.push(`(not (and (bvule ${lo} fa) (bvult fa ${hi})))`);
      }
      const guard = outParts.length === 1 ? outParts[0]! : `(and ${outParts.join(" ")})`;
      res = `(forall ((fa (_ BitVec 64))) (=> ${guard} (= (select ${ctx.postMemName} fa) (select mem_pre fa))))`;
      break;
    }
    case "vec4f_lane": {
      const x = lowerSpecExprToSmt(expr.x, ctx);
      if (x === null) return null;
      const hiBit = expr.lane * 32 + 31;
      const loBit = expr.lane * 32;
      res = `((_ extract ${String(hiBit)} ${String(loBit)}) ${x})`;
      break;
    }
    case "vec2d_lane": {
      const x = lowerSpecExprToSmt(expr.x, ctx);
      if (x === null) return null;
      const hiBit = expr.lane * 64 + 63;
      const loBit = expr.lane * 64;
      res = `((_ extract ${String(hiBit)} ${String(loBit)}) ${x})`;
      break;
    }
    default:
      return null;
  }
  if (res !== null && !chargeLowerBudget(ctx.budget, res.length)) return null;
  return res;
}

function buildBasePreamble(
  spec: RoutineSpec,
  ctx: LowerSpecCtx,
  preLetSyms: Map<string, string>,
  postDependentLets: ReadonlySet<string>,
): { readonly ok: true; readonly lines: string[] } | { readonly ok: false; readonly code: string; readonly message: string } {
  const lines: string[] = [];
  lines.push("(set-logic ALL)");
  lines.push("(declare-const mem_pre (Array (_ BitVec 64) (_ BitVec 8)))");

  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i]!;
    const sortStr = p.kind === "ptr" ? "(_ BitVec 64)" : smtSortOf(p.sort);
    lines.push(`(declare-const ${paramSym(p.name)} ${sortStr})`);
    if (p.kind === "int" && p.sort !== "u128") {
      if (p.min !== null) {
        const minLit =
          p.sort === "u8"
            ? bv8Hex(p.min.lo)
            : p.sort === "u16"
              ? bv16Hex(p.min.lo)
              : p.sort === "u32"
                ? bv32Hex(p.min.lo)
                : bv64Hex(p.min.lo, p.min.hi);
        lines.push(`(assert (bvuge ${paramSym(p.name)} ${minLit}))`);
      }
      if (p.max !== null) {
        const maxLit =
          p.sort === "u8"
            ? bv8Hex(p.max.lo)
            : p.sort === "u16"
              ? bv16Hex(p.max.lo)
              : p.sort === "u32"
                ? bv32Hex(p.max.lo)
                : bv64Hex(p.max.lo, p.max.hi);
        lines.push(`(assert (bvule ${paramSym(p.name)} ${maxLit}))`);
      }
    }
  }

  // Fold declarations & guarded axioms for pre-state folds (shared by entry mem_pre); skip unused folds.
  const usedFoldsPre = collectUsedFoldNames(spec, null);
  for (let i = 0; i < spec.folds.length; i++) {
    const f = spec.folds[i]!;
    if (!usedFoldsPre.has(f.name)) continue;
    if (foldMemKind(f) === "post") continue;
    lines.push(`(declare-fun fold_${f.name} ((_ BitVec 64)) ${smtSortOf(f.sort)})`);
    const initTerm = lowerSpecExprToSmt(f.init, ctx);
    if (initTerm === null) {
      if (ctx.budget.exceededReason !== null) {
        return { ok: false, code: "spec-strength-budget-exceeded", message: ctx.budget.exceededReason };
      }
      return { ok: false, code: "spec-strength-lower-error", message: `cannot lower fold '${f.name}' init expression to SMT` };
    }
    lines.push(`(assert (= (fold_${f.name} ${bv64Int(0)}) ${initTerm}))`);
    const elemW = foldElemWidth(f.elem);
    const elemOff = elemW === 1 ? "fn" : `(bvmul fn ${bv64Int(elemW)})`;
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
      idxSym: "fn",
      accSort: f.sort,
      elemSort: foldElemSort(f.elem),
    });
    if (stepTerm === null) {
      if (ctx.budget.exceededReason !== null) {
        return { ok: false, code: "spec-strength-budget-exceeded", message: ctx.budget.exceededReason };
      }
      return { ok: false, code: "spec-strength-lower-error", message: `cannot lower fold '${f.name}' step expression to SMT` };
    }
    lines.push(
      `(assert (forall ((fn (_ BitVec 64))) (=> (bvult fn ${bv64Hex(0xffffffff, 0xffffffff)}) (= (fold_${f.name} (bvadd fn ${bv64Int(1)})) ${stepTerm}))))`,
    );
  }

  // Share pre-state spec.lets once as SMT constants in declaration order (O(|lets|), zero exponential blowup).
  for (let i = 0; i < spec.lets.length; i++) {
    const l = spec.lets[i]!;
    if (postDependentLets.has(l.name)) continue;
    const sym = `let_pre_${String(i)}_${l.name}`;
    const lowered = lowerSpecExprToSmt(l.expr, ctx);
    if (lowered === null) {
      if (ctx.budget.exceededReason !== null) {
        return { ok: false, code: "spec-strength-budget-exceeded", message: ctx.budget.exceededReason };
      }
      return { ok: false, code: "spec-strength-lower-error", message: `cannot lower let '${l.name}' to SMT` };
    }
    lines.push(`(declare-const ${sym} ${smtSortOf(l.sort)})`);
    lines.push(`(assert (= ${sym} ${lowered}))`);
    preLetSyms.set(l.name, sym);
  }

  for (let i = 0; i < spec.requires.length; i++) {
    const reqTerm = lowerSpecExprToSmt(spec.requires[i]!, ctx);
    if (reqTerm === null) {
      if (ctx.budget.exceededReason !== null) {
        return { ok: false, code: "spec-strength-budget-exceeded", message: ctx.budget.exceededReason };
      }
      return { ok: false, code: "spec-strength-lower-error", message: `cannot lower requires[${String(i)}] to SMT` };
    }
    lines.push(`(assert ${reqTerm})`);
  }

  return { ok: true, lines };
}

/**
 * Emits S1 (`non_vacuity`, `tautology`, `post_satisfiable`) and S2 (`determinacy` + per-output determinacy)
 * SMT-LIB2 queries directly from `RoutineSpec`, sharing `lets` via SMT-LIB constants under a strict work budget.
 */
export function buildSpecStrengthQueries(
  spec: RoutineSpec,
  budgetLimits?: { readonly maxSteps?: number; readonly maxChars?: number },
  contractSideEffectClass?: string | null,
):
  | { readonly ok: true; readonly queries: readonly SpecStrengthQuery[] }
  | { readonly ok: false; readonly code: string; readonly message: string } {
  const paramMap = new Map<string, SpecParam>();
  for (let i = 0; i < spec.params.length; i++) paramMap.set(spec.params[i]!.name, spec.params[i]!);
  const retMap = new Map<string, SpecResult>();
  for (let i = 0; i < spec.returns.length; i++) retMap.set(spec.returns[i]!.name, spec.returns[i]!);
  const letMap = new Map<string, SpecLet>();
  for (let i = 0; i < spec.lets.length; i++) letMap.set(spec.lets[i]!.name, spec.lets[i]!);

  // Partition spec.lets into pre-state (shared globally) vs output-dependent (shared once per copy).
  const postFolds = new Set<string>();
  for (let i = 0; i < spec.folds.length; i++) {
    const f = spec.folds[i]!;
    if (foldMemKind(f) === "post") postFolds.add(f.name);
  }
  const postDependentLets = new Set<string>();
  for (let i = 0; i < spec.lets.length; i++) {
    const l = spec.lets[i]!;
    if (exprDependsOnPostState(l.expr, postDependentLets, postFolds)) {
      postDependentLets.add(l.name);
    }
  }

  const budget: LowerWorkBudget = {
    steps: 0,
    maxSteps: budgetLimits?.maxSteps ?? MAX_SPEC_STRENGTH_LOWER_STEPS,
    chars: 0,
    maxChars: budgetLimits?.maxChars ?? MAX_SPEC_STRENGTH_SMT_CHARS,
    exceededReason: null,
  };

  const preLetSyms = new Map<string, string>();
  const ctxPre: LowerSpecCtx = {
    spec,
    paramMap,
    retMap,
    letMap,
    letSyms: preLetSyms,
    retPrefix: "r1_",
    postMemName: "mem_post_1",
    vars: new Map(),
    accSym: null,
    elemSym: null,
    elem2Sym: null,
    budget,
  };

  const base = buildBasePreamble(spec, ctxPre, preLetSyms, postDependentLets);
  if (!base.ok) return base;

  const queries: SpecStrengthQuery[] = [];
  const pushQ = (name: string, kind: SpecStrengthQuery["kind"], expected: "sat" | "unsat", lines: readonly string[]): boolean => {
    const smt2 = lines.join("\n") + "\n(check-sat)\n(exit)\n";
    if (!chargeLowerBudget(budget, smt2.length)) return false;
    queries.push({ name, kind, expected, smt2, sha256: sha256Text(smt2) });
    return true;
  };

  // Q1: Admissible domain non-vacuity (`SAT(requires)`)
  if (!pushQ("spec_non_vacuity", "non_vacuity", "sat", base.lines)) {
    return { ok: false, code: "spec-strength-budget-exceeded", message: budget.exceededReason ?? "budget exceeded" };
  }

  const declOutputsAndPostLets = (
    prefix: string,
    memName: string,
  ):
    | { readonly ok: true; readonly lines: string[]; readonly ctx: LowerSpecCtx }
    | { readonly ok: false; readonly code: string; readonly message: string } => {
    const out: string[] = [`(declare-const ${memName} (Array (_ BitVec 64) (_ BitVec 8)))`];
    for (let i = 0; i < spec.returns.length; i++) {
      const r = spec.returns[i]!;
      out.push(`(declare-const ${retSym(prefix, r.name)} ${smtSortOf(r.sort)})`);
    }
    const copySyms = new Map<string, string>(preLetSyms);
    const foldPrefixByName = new Map<string, string>();
    for (let i = 0; i < spec.folds.length; i++) {
      const f = spec.folds[i]!;
      foldPrefixByName.set(f.name, foldMemKind(f) === "post" ? `fold_${prefix}` : "fold_");
    }
    const copyCtx: LowerSpecCtx = {
      ...ctxPre,
      letSyms: copySyms,
      retPrefix: prefix,
      postMemName: memName,
      foldPrefixByName,
    };
    const usedFoldsCopy = collectUsedFoldNames(spec, null);
    for (let i = 0; i < spec.folds.length; i++) {
      const f = spec.folds[i]!;
      if (!usedFoldsCopy.has(f.name)) continue;
      if (foldMemKind(f) !== "post") continue;
      const fnSym = `fold_${prefix}${f.name}`;
      out.push(`(declare-fun ${fnSym} ((_ BitVec 64)) ${smtSortOf(f.sort)})`);
      const initTerm = lowerSpecExprToSmt(f.init, copyCtx);
      if (initTerm === null) {
        if (budget.exceededReason !== null) {
          return { ok: false, code: "spec-strength-budget-exceeded", message: budget.exceededReason };
        }
        return { ok: false, code: "spec-strength-lower-error", message: `cannot lower post fold '${f.name}' init expression to SMT` };
      }
      out.push(`(assert (= (${fnSym} ${bv64Int(0)}) ${initTerm}))`);
      const elemW = foldElemWidth(f.elem);
      const elemOff = elemW === 1 ? "fn" : `(bvmul fn ${bv64Int(elemW)})`;
      const elem1 = loadLeBytes(memName, `(bvadd ${paramSym(f.ptr)} ${elemOff})`, elemW);
      const elem2 =
        f.ptr2 !== undefined && f.ptr2 !== null && f.ptr2.length > 0
          ? loadLeBytes(memName, `(bvadd ${paramSym(f.ptr2)} ${elemOff})`, elemW)
          : null;
      const stepTerm = lowerSpecExprToSmt(f.step, {
        ...copyCtx,
        accSym: `(${fnSym} fn)`,
        elemSym: elem1,
        elem2Sym: elem2,
        idxSym: "fn",
        accSort: f.sort,
        elemSort: foldElemSort(f.elem),
      });
      if (stepTerm === null) {
        if (budget.exceededReason !== null) {
          return { ok: false, code: "spec-strength-budget-exceeded", message: budget.exceededReason };
        }
        return { ok: false, code: "spec-strength-lower-error", message: `cannot lower post fold '${f.name}' step expression to SMT` };
      }
      out.push(
        `(assert (forall ((fn (_ BitVec 64))) (=> (bvult fn ${bv64Hex(0xffffffff, 0xffffffff)}) (= (${fnSym} (bvadd fn ${bv64Int(1)})) ${stepTerm}))))`,
      );
    }
    for (let i = 0; i < spec.lets.length; i++) {
      const l = spec.lets[i]!;
      if (!postDependentLets.has(l.name)) continue;
      const sym = `let_${prefix}${String(i)}_${l.name}`;
      const lowered = lowerSpecExprToSmt(l.expr, copyCtx);
      if (lowered === null) {
        if (budget.exceededReason !== null) {
          return { ok: false, code: "spec-strength-budget-exceeded", message: budget.exceededReason };
        }
        return { ok: false, code: "spec-strength-lower-error", message: `cannot lower let '${l.name}' to SMT` };
      }
      out.push(`(declare-const ${sym} ${smtSortOf(l.sort)})`);
      out.push(`(assert (= ${sym} ${lowered}))`);
      copySyms.set(l.name, sym);
    }
    return { ok: true, lines: out, ctx: copyCtx };
  };

  const out1 = declOutputsAndPostLets("r1_", "mem_post_1");
  if (!out1.ok) return out1;
  const out2 = declOutputsAndPostLets("r2_", "mem_post_2");
  if (!out2.ok) return out2;

  // Lower ensures for output copy 1 and copy 2
  const ens1Parts: string[] = [];
  const ens2Parts: string[] = [];
  for (let i = 0; i < spec.ensures.length; i++) {
    const e1 = lowerSpecExprToSmt(spec.ensures[i]!, out1.ctx);
    const e2 = lowerSpecExprToSmt(spec.ensures[i]!, out2.ctx);
    if (e1 === null || e2 === null) {
      if (budget.exceededReason !== null) {
        return { ok: false, code: "spec-strength-budget-exceeded", message: budget.exceededReason };
      }
      return { ok: false, code: "spec-strength-lower-error", message: `cannot lower ensures[${String(i)}] to SMT` };
    }
    ens1Parts.push(e1);
    ens2Parts.push(e2);
  }
  const ens1 = ens1Parts.length === 0 ? "true" : ens1Parts.length === 1 ? ens1Parts[0]! : `(and ${ens1Parts.join(" ")})`;
  const ens2 = ens2Parts.length === 0 ? "true" : ens2Parts.length === 1 ? ens2Parts[0]! : `(and ${ens2Parts.join(" ")})`;

  // Q2: Semantic tautology check (`SAT(requires ∧ ¬ensures)` — UNSAT means tautology!)
  if (
    !pushQ("spec_non_tautology", "tautology", "sat", [
      ...base.lines,
      ...out1.lines,
      `(assert (not ${ens1}))`,
    ])
  ) {
    return { ok: false, code: "spec-strength-budget-exceeded", message: budget.exceededReason ?? "budget exceeded" };
  }

  // Q2b: Postcondition satisfiability (`SAT(requires ∧ ensures)` — UNSAT means contradictory/unsatisfiable postcondition!)
  if (
    !pushQ("spec_post_satisfiable", "post_satisfiable", "sat", [
      ...base.lines,
      ...out1.lines,
      `(assert ${ens1})`,
    ])
  ) {
    return { ok: false, code: "spec-strength-budget-exceeded", message: budget.exceededReason ?? "budget exceeded" };
  }

  // Q3: Determinacy queries (joint + per-output)
  const writePtrs: Extract<SpecParam, { kind: "ptr" }>[] = [];
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i]!;
    if (p.kind === "ptr" && (p.access === "write" || p.access === "readwrite")) {
      writePtrs.push(p);
    }
  }
  const contractWritesMem =
    contractSideEffectClass === "mem_write" ||
    contractSideEffectClass === "stateful_arena" ||
    contractSideEffectClass === "atomic_wait";
  const hasUndeclaredMemOutput = contractWritesMem && writePtrs.length === 0;
  const totalOutputs = spec.returns.length + writePtrs.length + (hasUndeclaredMemOutput ? 1 : 0);

  const twoOutPreamble = [
    ...base.lines,
    ...out1.lines,
    ...out2.lines,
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
    if (totalOutputs > 1) {
      if (
        !pushQ(`spec_determinacy_ret_${r.name}`, "determinacy_output", "unsat", [
          ...twoOutPreamble,
          `(assert ${d})`,
        ])
      ) {
        return { ok: false, code: "spec-strength-budget-exceeded", message: budget.exceededReason ?? "budget exceeded" };
      }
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
    if (totalOutputs > 1) {
      if (
        !pushQ(`spec_determinacy_mem_${wp.name}`, "determinacy_output", "unsat", [
          ...twoOutPreamble,
          `(declare-const ${addrVar} (_ BitVec 64))`,
          `(assert ${d})`,
        ])
      ) {
        return { ok: false, code: "spec-strength-budget-exceeded", message: budget.exceededReason ?? "budget exceeded" };
      }
    }
  }

  // Contract-declared memory output with no declared writable pointer (e.g., Wasm integer-typed address params)
  if (hasUndeclaredMemOutput) {
    const addrVar = "diff_addr_linear_memory";
    diffDecls.push(`(declare-const ${addrVar} (_ BitVec 64))`);
    const d = `(distinct (select mem_post_1 ${addrVar}) (select mem_post_2 ${addrVar}))`;
    diffDisjuncts.push(d);
    if (totalOutputs > 1) {
      if (
        !pushQ("spec_determinacy_mem_linear_memory", "determinacy_output", "unsat", [
          ...twoOutPreamble,
          `(declare-const ${addrVar} (_ BitVec 64))`,
          `(assert ${d})`,
        ])
      ) {
        return { ok: false, code: "spec-strength-budget-exceeded", message: budget.exceededReason ?? "budget exceeded" };
      }
    }
  }

  if (diffDisjuncts.length > 0) {
    const anyDiff = diffDisjuncts.length === 1 ? diffDisjuncts[0]! : `(or ${diffDisjuncts.join(" ")})`;
    if (
      !pushQ("spec_determinacy", "determinacy", "unsat", [
        ...twoOutPreamble,
        ...diffDecls,
        `(assert ${anyDiff})`,
      ])
    ) {
      return { ok: false, code: "spec-strength-budget-exceeded", message: budget.exceededReason ?? "budget exceeded" };
    }
  }

  return { ok: true, queries };
}

export type EvaluateSpecStrengthOptions = {
  readonly spec: RoutineSpec;
  readonly hints?: ProofHints | null;
  readonly solver?: SolverChoice;
  readonly requireTrustedSolver?: boolean;
  readonly timeoutMs?: number;
  readonly rlimit?: number | null;
  readonly allowRelational?: boolean;
  readonly budgetLimits?: { readonly maxSteps?: number; readonly maxChars?: number };
  readonly contractSideEffectClass?: string | null;
  readonly contractResultCount?: number | null;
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
  const hintBypassErrors = checkHintRetExprSoundness(opts.hints, opts.spec);
  // S3: Frozen per-pointer memory coupling + S1 syntactic tautology
  const coupling = classifySpecMemoryCoupling(opts.spec, opts.hints, opts.contractSideEffectClass, opts.budgetLimits);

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

  if (
    opts.contractResultCount !== undefined &&
    opts.contractResultCount !== null &&
    opts.spec.returns.length < opts.contractResultCount
  ) {
    return {
      schema: SPEC_STRENGTH_SCHEMA,
      ok: false,
      code: "spec-contract-return-mismatch",
      message: `spec declares ${String(opts.spec.returns.length)} return(s), fewer than contract abi.results (${String(opts.contractResultCount)}); omitted return value is unconstrained`,
      classification: "nondeterministic",
      allowRelational,
      solver: solverChoice,
      hintBypassErrors,
      coupling,
      queries: [],
    };
  }

  if (coupling.budgetExceededReason !== undefined) {
    return {
      schema: SPEC_STRENGTH_SCHEMA,
      ok: false,
      code: "spec-strength-budget-exceeded",
      message: coupling.budgetExceededReason,
      classification: "inconclusive",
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

  const built = buildSpecStrengthQueries(opts.spec, opts.budgetLimits, opts.contractSideEffectClass);
  if (!built.ok) {
    // Budget overflows MUST fail closed even with --solver none.
    if (built.code === "spec-strength-budget-exceeded" || solverChoice !== "none") {
      return {
        schema: SPEC_STRENGTH_SCHEMA,
        ok: false,
        code: built.code,
        message: built.message,
        classification: "inconclusive",
        allowRelational,
        solver: solverChoice,
        hintBypassErrors,
        coupling,
        queries: [],
      };
    }
    // If SMT lowering is unavailable for an exotic FP/hint op under --solver none, fall back cleanly on static S3.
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

  if (solverChoice === "none") {
    const outcomes: SpecStrengthQueryOutcome[] = [];
    for (let i = 0; i < built.queries.length; i++) {
      const q = built.queries[i]!;
      const detail: string | null = null;
      outcomes.push({
        name: q.name,
        kind: q.kind,
        expected: q.expected,
        status: "emitted",
        ok: true,
        ms: 0,
        sha256: q.sha256,
        detail,
      });
    }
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

  const requireTrusted = opts.requireTrustedSolver === true;
  const resolved = resolveSolver(solverChoice, requireTrusted);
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
  let postUnsatDetected = false;
  let nondeterministicDetected = false;
  let inconclusiveDetected = false;

  const runStrengthSmt2 = requireTrusted ? runSmt2Trusted : runSmt2;
  for (let i = 0; i < built.queries.length; i++) {
    const q = built.queries[i]!;
    const res = runStrengthSmt2(activeSolver, q.smt2, timeoutMs, rlimit);
    const matched = res.status === q.expected;
    const detail: string | null = res.detail.length > 0 ? res.detail : null;
    outcomes.push({
      name: q.name,
      kind: q.kind,
      expected: q.expected,
      status: res.status,
      ok: matched || (allowRelational && (q.kind === "determinacy" || q.kind === "determinacy_output") && res.status === "sat"),
      ms: res.ms,
      sha256: q.sha256,
      detail,
    });
    if (res.status === "unknown" || res.status === "timeout" || res.status === "error") {
      inconclusiveDetected = true;
    } else if (q.kind === "non_vacuity" && res.status !== "sat") {
      nonVacuityFailed = true;
    } else if (q.kind === "tautology" && res.status !== "sat") {
      tautologyDetected = true;
    } else if (q.kind === "post_satisfiable" && res.status !== "sat") {
      postUnsatDetected = true;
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
  if (postUnsatDetected) {
    return {
      schema: SPEC_STRENGTH_SCHEMA,
      ok: false,
      code: "spec-unsatisfiable-postcondition",
      message: "spec requires[] && ensures[] is unsatisfiable (no admissible output exists)",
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
