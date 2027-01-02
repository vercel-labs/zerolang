/**
 * Bounded concrete evaluator for `zerolang-spec-v1`.
 *
 * Evaluates `requires`, `lets`, guarded `folds`, `ensures`, bounded `forall_u64` /
 * `exists_u64`, pre/post `load_u8` / `load_u64`, and frame predicates on concrete
 * input/output cases using exact 64/65-bit `(lo, hi, bit64)` unsigned arithmetic
 * (zero `BigInt`, static compilation under `scriptc --strict`).
 *
 * Fails closed on:
 *   - out-of-span memory reads (`out-of-span-load`)
 *   - quantifier or fold iteration cap overflow (`concrete-eval-bound`)
 *   - division or remainder by zero (`eval-div-zero`)
 *   - contract precondition violations (`contract-precondition-failed`)
 *   - `requires` or `ensures` failures (`requires-failed`, `ensures-failed`)
 */
import {
  MAX_JSON_CHARS,
  asArr,
  asBool,
  asObj,
  asSafeInt,
  asString,
  objGet,
  parseJson,
  type JsonObject,
  type JsonValue,
} from "../../catalog/json.ts";
import {
  I64_OK,
  I64_OUT,
  I64_TRAP_DIV_ZERO,
  I64_TRAP_OVERFLOW,
  i64Add,
  i64DivS,
  i64DivU,
  i64Mul,
  i64RemS,
  i64RemU,
  i64Shl,
  i64ShrS,
  i64ShrU,
  i64Sub,
} from "../../wasm/interp/i64.ts";
import { fitsSort, parseU65String, u65FromSafeInt, u65Zero } from "./schema.ts";
import {
  f32BitsFromNumber,
  f64BitsFromNumber,
  fpAbs,
  fpAdd,
  fpCmp,
  fpConvertSort,
  fpDiv,
  fpFma,
  fpMax,
  fpMin,
  fpMul,
  fpNeg,
  fpPred,
  fpSqrt,
  fpSub,
  type FpBits,
} from "./fp-ieee.ts";
import {
  DEFAULT_QUANTIFIER_CAP,
  foldCountSpecExpr,
  foldElemSort,
  foldElemWidth,
  foldMemKind,
  loadExprSort,
  type CaseEvalOutcome,
  type ClauseOutcome,
  type ConcreteEvalCase,
  type EvalBufferCase,
  type EvalScalarBinding,
  type EvalSuiteReport,
  type RoutineSpec,
  type SpecExpr,
  type SpecFold,
  type SpecLoadSort,
  type SpecParam,
  type SpecResult,
  type SpecSort,
  type SpecSpanExpr,
  type U65,
} from "./types.ts";

const DEFAULT_BASE_STEP = 0x10_0000;
const U32_MOD = 4_294_967_296;
const MAX_U64: U65 = { lo: 0xffffffff, hi: 0xffffffff, bit64: 0 };

type WorkBudget = {
  spent: number;
  limit: number;
};

type EvalVal = {
  sort: SpecSort;
  u: U65;
  b: boolean;
};

type EvalResult =
  | { ok: true; val: EvalVal }
  | { ok: false; code: string; message: string };

type RuntimeEnv = {
  spec: RoutineSpec;
  caseData: ConcreteEvalCase;
  lets: { name: string; val: EvalVal }[];
  vars: { name: string; val: EvalVal }[];
  acc: EvalVal | null;
  elem: EvalVal | null;
  elem2: EvalVal | null;
  idx: EvalVal | null;
  budget: WorkBudget;
  spans: { name: string; len: number }[];
};

function chargeSteps(budget: WorkBudget, steps: number, label: string): string | null {
  budget.spent += steps;
  if (budget.spent > budget.limit) {
    return `${label} exceeded shared evaluation work budget (${String(budget.limit)} steps)`;
  }
  return null;
}

function chargeStep(budget: WorkBudget, label: string): string | null {
  return chargeSteps(budget, 1, label);
}

function evalSpanExpr(expr: SpecSpanExpr, scalars: readonly EvalScalarBinding[]): number | null {
  if (expr.op === "const") {
    return expr.value >= 0 && Number.isSafeInteger(expr.value) ? expr.value : null;
  }
  if (expr.op === "param") {
    const sc = findScalar(scalars, expr.name);
    if (sc === null) return null;
    return toSafeNumber(sc.value);
  }
  const a = evalSpanExpr(expr.a, scalars);
  const b = evalSpanExpr(expr.b, scalars);
  if (a === null || b === null) return null;
  let res = 0;
  if (expr.op === "add") res = a + b;
  else if (expr.op === "sub") res = a - b;
  else res = a * b;
  if (!Number.isSafeInteger(res) || res < 0) return null;
  return res;
}

function lookupSpan(spans: readonly { name: string; len: number }[], name: string): number | null {
  for (let i = 0; i < spans.length; i++) {
    const s = spans[i] as { name: string; len: number };
    if (s.name === name) return s.len;
  }
  return null;
}

function okBv(sort: SpecSort, u: U65): EvalResult {
  return { ok: true, val: { sort, u, b: false } };
}

function okBool(b: boolean): EvalResult {
  return { ok: true, val: { sort: "bool", u: u65Zero(), b } };
}

function err(code: string, message: string): EvalResult {
  return { ok: false, code, message };
}

function maskToSort(u: U65, sort: SpecSort): U65 {
  if (sort === "u8") return { lo: u.lo & 0xff, hi: 0, bit64: 0 };
  if (sort === "u16") return { lo: u.lo & 0xffff, hi: 0, bit64: 0 };
  if (sort === "u32") return { lo: u.lo >>> 0, hi: 0, bit64: 0 };
  if (sort === "u64") return { lo: u.lo >>> 0, hi: u.hi >>> 0, bit64: 0 };
  return { lo: u.lo >>> 0, hi: u.hi >>> 0, bit64: u.bit64 & 1 };
}

function signBitOf(sort: SpecSort, u: U65): number {
  if (sort === "u8") return (u.lo >>> 7) & 1;
  if (sort === "u16") return (u.lo >>> 15) & 1;
  if (sort === "u32") return (u.lo >>> 31) & 1;
  if (sort === "u64") return (u.hi >>> 31) & 1;
  return u.bit64 & 1;
}

function cmpSigned(sort: SpecSort, a: U65, b: U65): number {
  const sa = signBitOf(sort, a);
  const sb = signBitOf(sort, b);
  if (sa !== sb) return sa === 1 ? -1 : 1;
  return cmpU65(a, b);
}

function readLeVal(bytes: Uint8Array, off: number, width: 1 | 2 | 4 | 8, sort: SpecLoadSort): EvalVal {
  if (width === 1) {
    return { sort, u: { lo: bytes[off] as number, hi: 0, bit64: 0 }, b: false };
  }
  if (width === 2) {
    const lo = ((bytes[off] as number) | ((bytes[off + 1] as number) << 8)) & 0xffff;
    return { sort, u: { lo: lo >>> 0, hi: 0, bit64: 0 }, b: false };
  }
  if (width === 4) {
    const lo =
      ((bytes[off] as number) |
        ((bytes[off + 1] as number) << 8) |
        ((bytes[off + 2] as number) << 16) |
        ((bytes[off + 3] as number) << 24)) >>> 0;
    return { sort, u: { lo, hi: 0, bit64: 0 }, b: false };
  }
  const lo =
    ((bytes[off] as number) |
      ((bytes[off + 1] as number) << 8) |
      ((bytes[off + 2] as number) << 16) |
      ((bytes[off + 3] as number) << 24)) >>> 0;
  const hi =
    ((bytes[off + 4] as number) |
      ((bytes[off + 5] as number) << 8) |
      ((bytes[off + 6] as number) << 16) |
      ((bytes[off + 7] as number) << 24)) >>> 0;
  return { sort, u: { lo, hi, bit64: 0 }, b: false };
}

export function cmpU65(a: U65, b: U65): number {
  if (a.bit64 !== b.bit64) return a.bit64 < b.bit64 ? -1 : 1;
  const ah = a.hi >>> 0;
  const bh = b.hi >>> 0;
  if (ah !== bh) return ah < bh ? -1 : 1;
  const al = a.lo >>> 0;
  const bl = b.lo >>> 0;
  if (al !== bl) return al < bl ? -1 : 1;
  return 0;
}

function addU65(a: U65, b: U65): U65 {
  const loSum = (a.lo >>> 0) + (b.lo >>> 0);
  const c1 = loSum >= U32_MOD ? 1 : 0;
  const hiSum = (a.hi >>> 0) + (b.hi >>> 0) + c1;
  const c2 = hiSum >= U32_MOD ? 1 : 0;
  return {
    lo: loSum >>> 0,
    hi: hiSum >>> 0,
    bit64: (a.bit64 + b.bit64 + c2) & 1,
  };
}

function subU65(a: U65, b: U65): U65 {
  const al = a.lo >>> 0;
  const bl = b.lo >>> 0;
  const b1 = al < bl ? 1 : 0;
  const lo = (al - bl) >>> 0;
  const ah = a.hi >>> 0;
  const bh = b.hi >>> 0;
  const diffHi = ah - bh - b1;
  const b2 = diffHi < 0 ? 1 : 0;
  return {
    lo,
    hi: diffHi >>> 0,
    bit64: (a.bit64 - b.bit64 - b2) & 1,
  };
}

function toSafeNumber(u: U65): number | null {
  if (u.bit64 !== 0) return null;
  if ((u.hi >>> 0) > 0x1fffff) return null;
  return (u.hi >>> 0) * U32_MOD + (u.lo >>> 0);
}

function findScalar(list: readonly EvalScalarBinding[], name: string): EvalScalarBinding | null {
  for (let i = 0; i < list.length; i++) {
    const item = list[i] as EvalScalarBinding;
    if (item.name === name) return item;
  }
  return null;
}

function findBuffer(list: readonly EvalBufferCase[], name: string): EvalBufferCase | null {
  for (let i = 0; i < list.length; i++) {
    const item = list[i] as EvalBufferCase;
    if (item.name === name) return item;
  }
  return null;
}

function findLetVal(list: readonly { name: string; val: EvalVal }[], name: string): EvalVal | null {
  for (let i = list.length - 1; i >= 0; i--) {
    const item = list[i] as { name: string; val: EvalVal };
    if (item.name === name) return item.val;
  }
  return null;
}

function findFold(list: readonly SpecFold[], name: string): SpecFold | null {
  for (let i = 0; i < list.length; i++) {
    const item = list[i] as SpecFold;
    if (item.name === name) return item;
  }
  return null;
}

function evalBinary(op: string, sort: SpecSort, a: U65, b: U65): EvalResult {
  if (sort === "u128" || sort === "v128") {
    return err("eval-unsupported-expr", `${sort} operator '${op}' is not supported in scalar concrete eval`);
  }
  if (sort === "u65") {
    if (op === "add") return okBv("u65", addU65(a, b));
    if (op === "sub") return okBv("u65", subU65(a, b));
    if (op === "bitand") return okBv("u65", { lo: (a.lo & b.lo) >>> 0, hi: (a.hi & b.hi) >>> 0, bit64: a.bit64 & b.bit64 });
    if (op === "bitor") return okBv("u65", { lo: (a.lo | b.lo) >>> 0, hi: (a.hi | b.hi) >>> 0, bit64: a.bit64 | b.bit64 });
    if (op === "bitxor") return okBv("u65", { lo: (a.lo ^ b.lo) >>> 0, hi: (a.hi ^ b.hi) >>> 0, bit64: a.bit64 ^ b.bit64 });
    return err("eval-unsupported-u65-op", `operator '${op}' is not supported on sort u65 in concrete evaluator`);
  }
  if (sort === "u8" || sort === "u16" || sort === "u32") {
    const mask = sort === "u8" ? 0xff : sort === "u16" ? 0xffff : 0xffffffff;
    const width = sort === "u8" ? 8 : sort === "u16" ? 16 : 32;
    const av = (a.lo & mask) >>> 0;
    const bv = (b.lo & mask) >>> 0;
    const signShift = 32 - width;
    const sa = (av << signShift) >> signShift;
    const sb = (bv << signShift) >> signShift;
    const intMin = width === 32 ? -2147483648 : -(1 << (width - 1));
    let out = 0;
    if (op === "add") out = (av + bv) & mask;
    else if (op === "sub") out = (av - bv) & mask;
    else if (op === "mul") out = Math.imul(av, bv) & mask;
    else if (op === "udiv") {
      if (bv === 0) return err("eval-div-zero", `division by zero in ${sort} udiv`);
      out = Math.floor(av / bv) & mask;
    } else if (op === "urem") {
      if (bv === 0) return err("eval-div-zero", `remainder by zero in ${sort} urem`);
      out = (av % bv) & mask;
    } else if (op === "sdiv") {
      if (sb === 0) return err("eval-div-zero", `division by zero in ${sort} sdiv`);
      if (sa === intMin && sb === -1) return err("eval-sdiv-overflow", `signed division overflow (INT_MIN / -1) in ${sort} sdiv`);
      out = Math.trunc(sa / sb) & mask;
    } else if (op === "srem") {
      if (sb === 0) return err("eval-div-zero", `remainder by zero in ${sort} srem`);
      if (sa === intMin && sb === -1) return err("eval-sdiv-overflow", `signed remainder overflow (INT_MIN % -1) in ${sort} srem`);
      out = (sa % sb) & mask;
    } else if (op === "bitand") out = (av & bv) & mask;
    else if (op === "bitor") out = (av | bv) & mask;
    else if (op === "bitxor") out = (av ^ bv) & mask;
    else if (op === "shl") out = (av << (bv & (width - 1))) & mask;
    else if (op === "lshr") out = (av >>> (bv & (width - 1))) & mask;
    else if (op === "ashr") {
      out = (sa >> (bv & (width - 1))) & mask;
    }
    return okBv(sort, { lo: out >>> 0, hi: 0, bit64: 0 });
  }
  // Exact 64-bit via src/wasm/interp/i64.ts
  if (op === "add") {
    i64Add(a.lo, a.hi, b.lo, b.hi);
    return okBv("u64", { lo: I64_OUT[0] as number, hi: I64_OUT[1] as number, bit64: 0 });
  }
  if (op === "sub") {
    i64Sub(a.lo, a.hi, b.lo, b.hi);
    return okBv("u64", { lo: I64_OUT[0] as number, hi: I64_OUT[1] as number, bit64: 0 });
  }
  if (op === "mul") {
    i64Mul(a.lo, a.hi, b.lo, b.hi);
    return okBv("u64", { lo: I64_OUT[0] as number, hi: I64_OUT[1] as number, bit64: 0 });
  }
  if (op === "udiv") {
    const rc = i64DivU(a.lo, a.hi, b.lo, b.hi);
    if (rc !== I64_OK) return err("eval-div-zero", "division by zero in u64 udiv");
    return okBv("u64", { lo: I64_OUT[0] as number, hi: I64_OUT[1] as number, bit64: 0 });
  }
  if (op === "urem") {
    const rc = i64RemU(a.lo, a.hi, b.lo, b.hi);
    if (rc !== I64_OK) return err("eval-div-zero", "remainder by zero in u64 urem");
    return okBv("u64", { lo: I64_OUT[0] as number, hi: I64_OUT[1] as number, bit64: 0 });
  }
  if (op === "sdiv") {
    const rc = i64DivS(a.lo, a.hi, b.lo, b.hi);
    if (rc === I64_TRAP_DIV_ZERO) return err("eval-div-zero", "division by zero in u64 sdiv");
    if (rc === I64_TRAP_OVERFLOW) return err("eval-sdiv-overflow", "signed division overflow (INT64_MIN / -1) in u64 sdiv");
    return okBv("u64", { lo: I64_OUT[0] as number, hi: I64_OUT[1] as number, bit64: 0 });
  }
  if (op === "srem") {
    if (
      (a.lo >>> 0) === 0 &&
      (a.hi >>> 0) === 0x80000000 &&
      (b.lo >>> 0) === 0xffffffff &&
      (b.hi >>> 0) === 0xffffffff
    ) {
      return err("eval-sdiv-overflow", "signed remainder overflow (INT64_MIN % -1) in u64 srem");
    }
    const rc = i64RemS(a.lo, a.hi, b.lo, b.hi);
    if (rc === I64_TRAP_DIV_ZERO) return err("eval-div-zero", "remainder by zero in u64 srem");
    return okBv("u64", { lo: I64_OUT[0] as number, hi: I64_OUT[1] as number, bit64: 0 });
  }
  if (op === "bitand") return okBv("u64", { lo: (a.lo & b.lo) >>> 0, hi: (a.hi & b.hi) >>> 0, bit64: 0 });
  if (op === "bitor") return okBv("u64", { lo: (a.lo | b.lo) >>> 0, hi: (a.hi | b.hi) >>> 0, bit64: 0 });
  if (op === "bitxor") return okBv("u64", { lo: (a.lo ^ b.lo) >>> 0, hi: (a.hi ^ b.hi) >>> 0, bit64: 0 });
  if (op === "shl") {
    i64Shl(a.lo, a.hi, b.lo);
    return okBv("u64", { lo: I64_OUT[0] as number, hi: I64_OUT[1] as number, bit64: 0 });
  }
  if (op === "lshr") {
    i64ShrU(a.lo, a.hi, b.lo);
    return okBv("u64", { lo: I64_OUT[0] as number, hi: I64_OUT[1] as number, bit64: 0 });
  }
  i64ShrS(a.lo, a.hi, b.lo);
  return okBv("u64", { lo: I64_OUT[0] as number, hi: I64_OUT[1] as number, bit64: 0 });
}

function evalExpr(expr: SpecExpr, env: RuntimeEnv): EvalResult {
  switch (expr.op) {
    case "entry_reg":
      // Concrete evaluation has no entry state; a hints-only entry reference never reaches here.
      return { ok: false, code: "eval-unsupported", message: "entry_reg cannot be evaluated concretely" };
    case "param": {
      const sc = findScalar(env.caseData.scalars, expr.name);
      if (sc !== null) return { ok: true, val: { sort: sc.sort, u: sc.value, b: sc.boolValue } };
      const buf = findBuffer(env.caseData.buffers, expr.name);
      if (buf !== null) return okBv("u64", buf.base);
      return err("eval-missing-input", `missing input value for parameter '${expr.name}'`);
    }
    case "result": {
      const res = findScalar(env.caseData.outputs, expr.name);
      if (res === null) return err("eval-missing-output", `missing output value for result '${expr.name}'`);
      return { ok: true, val: { sort: res.sort, u: res.value, b: res.boolValue } };
    }
    case "var": {
      const v = findLetVal(env.vars, expr.name);
      if (v === null) return err("eval-unbound-var", `unbound variable '${expr.name}'`);
      return { ok: true, val: v };
    }
    case "let": {
      const v = findLetVal(env.lets, expr.name);
      if (v === null) return err("eval-unbound-let", `unbound let '${expr.name}'`);
      return { ok: true, val: v };
    }
    case "acc":
      if (env.acc === null) return err("eval-invalid", "acc outside fold");
      return { ok: true, val: env.acc };
    case "elem":
      if (env.elem === null) return err("eval-invalid", "elem outside fold");
      return { ok: true, val: env.elem };
    case "elem2":
      if (env.elem2 === null) return err("eval-invalid", "elem2 outside two-pointer fold");
      return { ok: true, val: env.elem2 };
    case "idx":
      if (env.idx === null) return err("eval-invalid", "idx outside fold");
      return { ok: true, val: env.idx };
    case "lit":
      if (expr.sort === "u128" || expr.sort === "v128") {
        return err("eval-unsupported-expr", `${expr.sort} literal is not supported in scalar concrete eval`);
      }
      return expr.sort === "bool" ? okBool(expr.boolValue) : okBv(expr.sort, expr.value);
    case "bin": {
      const a = evalExpr(expr.a, env);
      if (!a.ok) return a;
      const b = evalExpr(expr.b, env);
      if (!b.ok) return b;
      return evalBinary(expr.binOp, a.val.sort, a.val.u, b.val.u);
    }
    case "bitnot": {
      const x = evalExpr(expr.x, env);
      if (!x.ok) return x;
      const inv: U65 = { lo: (~x.val.u.lo) >>> 0, hi: (~x.val.u.hi) >>> 0, bit64: x.val.u.bit64 ^ 1 };
      return okBv(x.val.sort, maskToSort(inv, x.val.sort));
    }
    case "zext": {
      const x = evalExpr(expr.x, env);
      if (!x.ok) return x;
      if (expr.target === "u128") return err("eval-unsupported-expr", "zext to u128 is not supported in scalar concrete eval");
      return okBv(expr.target, { lo: x.val.u.lo >>> 0, hi: x.val.u.hi >>> 0, bit64: x.val.u.bit64 });
    }
    case "sext": {
      const x = evalExpr(expr.x, env);
      if (!x.ok) return x;
      if (expr.target === "u128") return err("eval-unsupported-expr", "sext to u128 is not supported in scalar concrete eval");
      const u = x.val.u;
      let ext: U65;
      if (x.val.sort === "u8") {
        const neg = (u.lo & 0x80) !== 0;
        ext = neg ? { lo: (u.lo | 0xffffff00) >>> 0, hi: 0xffffffff, bit64: 1 } : { lo: u.lo & 0xff, hi: 0, bit64: 0 };
      } else if (x.val.sort === "u16") {
        const neg = (u.lo & 0x8000) !== 0;
        ext = neg ? { lo: (u.lo | 0xffff0000) >>> 0, hi: 0xffffffff, bit64: 1 } : { lo: u.lo & 0xffff, hi: 0, bit64: 0 };
      } else if (x.val.sort === "u32") {
        const neg = (u.lo & 0x80000000) !== 0;
        ext = neg ? { lo: u.lo >>> 0, hi: 0xffffffff, bit64: 1 } : { lo: u.lo >>> 0, hi: 0, bit64: 0 };
      } else if (x.val.sort === "u64") {
        const neg = (u.hi & 0x80000000) !== 0;
        ext = { lo: u.lo >>> 0, hi: u.hi >>> 0, bit64: neg ? 1 : 0 };
      } else {
        ext = { lo: u.lo >>> 0, hi: u.hi >>> 0, bit64: u.bit64 };
      }
      return okBv(expr.target, maskToSort(ext, expr.target));
    }
    case "trunc": {
      const x = evalExpr(expr.x, env);
      if (!x.ok) return x;
      return okBv(expr.target, maskToSort(x.val.u, expr.target));
    }
    case "cmp": {
      const a = evalExpr(expr.a, env);
      if (!a.ok) return a;
      const b = evalExpr(expr.b, env);
      if (!b.ok) return b;
      if (a.val.sort === "bool") {
        const eq = a.val.b === b.val.b;
        return okBool(expr.cmpOp === "eq" ? eq : !eq);
      }
      if (expr.cmpOp === "slt" || expr.cmpOp === "sle" || expr.cmpOp === "sgt" || expr.cmpOp === "sge") {
        const cs = cmpSigned(a.val.sort, a.val.u, b.val.u);
        if (expr.cmpOp === "slt") return okBool(cs < 0);
        if (expr.cmpOp === "sle") return okBool(cs <= 0);
        if (expr.cmpOp === "sgt") return okBool(cs > 0);
        return okBool(cs >= 0);
      }
      const c = cmpU65(a.val.u, b.val.u);
      if (expr.cmpOp === "eq") return okBool(c === 0);
      if (expr.cmpOp === "ne") return okBool(c !== 0);
      if (expr.cmpOp === "ult") return okBool(c < 0);
      if (expr.cmpOp === "ule") return okBool(c <= 0);
      if (expr.cmpOp === "ugt") return okBool(c > 0);
      return okBool(c >= 0);
    }
    case "and": {
      for (let i = 0; i < expr.args.length; i++) {
        const item = evalExpr(expr.args[i] as SpecExpr, env);
        if (!item.ok) return item;
        if (!item.val.b) return okBool(false);
      }
      return okBool(true);
    }
    case "or": {
      for (let i = 0; i < expr.args.length; i++) {
        const item = evalExpr(expr.args[i] as SpecExpr, env);
        if (!item.ok) return item;
        if (item.val.b) return okBool(true);
      }
      return okBool(false);
    }
    case "not": {
      const x = evalExpr(expr.x, env);
      if (!x.ok) return x;
      return okBool(!x.val.b);
    }
    case "ite": {
      const c = evalExpr(expr.cond, env);
      if (!c.ok) return c;
      return evalExpr(c.val.b ? expr.thenExpr : expr.elseExpr, env);
    }
    case "load": {
      const buf = findBuffer(env.caseData.buffers, expr.ptr);
      if (buf === null) return err("eval-missing-buffer", `missing buffer '${expr.ptr}'`);
      const offRes = evalExpr(expr.off, env);
      if (!offRes.ok) return offRes;
      const offNum = toSafeNumber(offRes.val.u);
      const bytes = expr.mem === "pre" ? buf.preBytes : buf.postBytes;
      const declSpan = lookupSpan(env.spans, expr.ptr);
      const limit = declSpan !== null && declSpan < bytes.length ? declSpan : bytes.length;
      if (offNum === null || offNum < 0 || offNum + expr.width > limit) {
        return err(
          "out-of-span-load",
          `${expr.mem} load of ${String(expr.width)}B at ${expr.ptr}+${offNum === null ? "overflow" : String(offNum)} exceeds declared span ${String(limit)}`,
        );
      }
      return { ok: true, val: readLeVal(bytes, offNum, expr.width, loadExprSort(expr)) };
    }
    case "quant": {
      const enterErr = chargeStep(env.budget, expr.quant);
      if (enterErr !== null) return err("concrete-eval-bound", enterErr);
      const loRes = evalExpr(expr.lo, env);
      if (!loRes.ok) return loRes;
      const hiRes = evalExpr(expr.hi, env);
      if (!hiRes.ok) return hiRes;
      if (cmpU65(loRes.val.u, hiRes.val.u) >= 0) {
        return okBool(expr.quant === "forall");
      }
      const diff = subU65(hiRes.val.u, loRes.val.u);
      const count = toSafeNumber(diff);
      if (count === null || count > env.budget.limit - env.budget.spent) {
        return err(
          "concrete-eval-bound",
          `${expr.quant} range exceeds shared evaluation work budget (${String(env.budget.limit)} steps)`,
        );
      }
      let cur = loRes.val.u;
      const one = u65FromSafeInt(1);
      for (let step = 0; step < count; step++) {
        const budgetErr = chargeStep(env.budget, expr.quant);
        if (budgetErr !== null) return err("concrete-eval-bound", budgetErr);
        env.vars.push({ name: expr.varName, val: { sort: "u64", u: cur, b: false } });
        const bRes = evalExpr(expr.body, env);
        env.vars.pop();
        if (!bRes.ok) return bRes;
        if (expr.quant === "forall" && !bRes.val.b) return okBool(false);
        if (expr.quant === "exists" && bRes.val.b) return okBool(true);
        cur = addU65(cur, one);
      }
      return okBool(expr.quant === "forall");
    }
    case "fold_at": {
      const enterErr = chargeStep(env.budget, `fold '${expr.name}'`);
      if (enterErr !== null) return err("concrete-eval-bound", enterErr);
      const fold = findFold(env.spec.folds, expr.name);
      if (fold === null) return err("eval-invalid", `unknown fold '${expr.name}'`);
      const buf = findBuffer(env.caseData.buffers, fold.ptr);
      if (buf === null) return err("eval-missing-buffer", `missing fold buffer '${fold.ptr}'`);
      const foldPtr2 = fold.ptr2 ?? null;
      const buf2 = foldPtr2 !== null ? findBuffer(env.caseData.buffers, foldPtr2) : null;
      if (foldPtr2 !== null && buf2 === null) {
        return err("eval-missing-buffer", `missing fold ptr2 buffer '${foldPtr2}'`);
      }
      const cntRes = evalExpr(foldCountSpecExpr(fold), env);
      if (!cntRes.ok) return cntRes;
      if (cmpU65(cntRes.val.u, MAX_U64) >= 0) {
        return err("concrete-eval-bound", `fold '${fold.name}' count must be strictly below 2^64 - 1`);
      }
      const idxRes = evalExpr(expr.index, env);
      if (!idxRes.ok) return idxRes;
      if (cmpU65(idxRes.val.u, cntRes.val.u) > 0) {
        return err("out-of-span-load", `fold '${fold.name}' index exceeds declared fold count`);
      }
      const n = toSafeNumber(idxRes.val.u);
      if (n === null || n > env.budget.limit - env.budget.spent) {
        return err(
          "concrete-eval-bound",
          `fold '${fold.name}' index exceeds shared evaluation work budget (${String(env.budget.limit)} steps)`,
        );
      }
      const elemWidth = foldElemWidth(fold.elem);
      const elemSort = foldElemSort(fold.elem);
      const isPostFold = foldMemKind(fold) === "post";
      const srcBytes = isPostFold ? buf.postBytes : buf.preBytes;
      const declSpan = lookupSpan(env.spans, fold.ptr);
      const spanLimit = declSpan !== null && declSpan < srcBytes.length ? declSpan : srcBytes.length;
      if (n * elemWidth > spanLimit) {
        return err("out-of-span-load", `fold '${fold.name}' reads ${String(n * elemWidth)}B past declared span ${String(spanLimit)}`);
      }
      let srcBytes2: Uint8Array | null = null;
      if (foldPtr2 !== null && buf2 !== null) {
        srcBytes2 = isPostFold ? buf2.postBytes : buf2.preBytes;
        const declSpan2 = lookupSpan(env.spans, foldPtr2);
        const spanLimit2 = declSpan2 !== null && declSpan2 < srcBytes2.length ? declSpan2 : srcBytes2.length;
        if (n * elemWidth > spanLimit2) {
          return err("out-of-span-load", `fold '${fold.name}' ptr2 reads ${String(n * elemWidth)}B past declared span ${String(spanLimit2)}`);
        }
      }
      const initRes = evalExpr(fold.init, env);
      if (!initRes.ok) return initRes;
      let acc = initRes.val;
      const prevAcc = env.acc;
      const prevElem = env.elem;
      const prevElem2 = env.elem2;
      const prevIdx = env.idx;
      for (let i = 0; i < n; i++) {
        const budgetErr = chargeStep(env.budget, `fold '${fold.name}'`);
        if (budgetErr !== null) {
          env.acc = prevAcc;
          env.elem = prevElem;
          env.elem2 = prevElem2;
          env.idx = prevIdx;
          return err("concrete-eval-bound", budgetErr);
        }
        const off = i * elemWidth;
        const elemVal = readLeVal(srcBytes, off, elemWidth, elemSort);
        const elem2Val = srcBytes2 !== null ? readLeVal(srcBytes2, off, elemWidth, elemSort) : null;
        env.acc = acc;
        env.elem = elemVal;
        env.elem2 = elem2Val;
        env.idx = { sort: "u64", u: u65FromSafeInt(i), b: false };
        const stepRes = evalExpr(fold.step, env);
        if (!stepRes.ok) {
          env.acc = prevAcc;
          env.elem = prevElem;
          env.elem2 = prevElem2;
          env.idx = prevIdx;
          return stepRes;
        }
        acc = stepRes.val;
      }
      env.acc = prevAcc;
      env.elem = prevElem;
      env.elem2 = prevElem2;
      env.idx = prevIdx;
      return { ok: true, val: acc };
    }
    case "mem_unchanged_all": {
      const enterErr = chargeStep(env.budget, "mem_unchanged_all");
      if (enterErr !== null) return err("concrete-eval-bound", enterErr);
      for (let i = 0; i < env.caseData.buffers.length; i++) {
        const buf = env.caseData.buffers[i] as EvalBufferCase;
        if (buf.preBytes.length !== buf.postBytes.length) return okBool(false);
        const scanErr = chargeSteps(env.budget, buf.preBytes.length, "mem_unchanged_all");
        if (scanErr !== null) return err("concrete-eval-bound", scanErr);
        for (let j = 0; j < buf.preBytes.length; j++) {
          if (buf.preBytes[j] !== buf.postBytes[j]) return okBool(false);
        }
      }
      return okBool(true);
    }
    case "frame_outside": {
      const enterErr = chargeStep(env.budget, "frame_outside");
      if (enterErr !== null) return err("concrete-eval-bound", enterErr);
      const offRes = evalExpr(expr.off, env);
      if (!offRes.ok) return offRes;
      const lenRes = evalExpr(expr.len, env);
      if (!lenRes.ok) return lenRes;
      const offNum = toSafeNumber(offRes.val.u);
      const lenNum = toSafeNumber(lenRes.val.u);
      if (offNum === null || lenNum === null) {
        return err("concrete-eval-bound", "frame_outside bounds exceed safe integer");
      }
      for (let i = 0; i < env.caseData.buffers.length; i++) {
        const buf = env.caseData.buffers[i] as EvalBufferCase;
        if (buf.preBytes.length !== buf.postBytes.length) return okBool(false);
        const scanErr = chargeSteps(env.budget, buf.preBytes.length, "frame_outside");
        if (scanErr !== null) return err("concrete-eval-bound", scanErr);
        for (let j = 0; j < buf.preBytes.length; j++) {
          const inAllowed = buf.name === expr.ptr && j >= offNum && j < offNum + lenNum;
          if (!inAllowed && buf.preBytes[j] !== buf.postBytes[j]) return okBool(false);
        }
      }
      return okBool(true);
    }
    case "frame_outside_many": {
      const enterErr = chargeStep(env.budget, "frame_outside_many");
      if (enterErr !== null) return err("concrete-eval-bound", enterErr);
      const resolved: { ptr: string; off: number; len: number }[] = [];
      for (let r = 0; r < expr.regions.length; r++) {
        const reg = expr.regions[r]!;
        const offRes = evalExpr(reg.off, env);
        if (!offRes.ok) return offRes;
        const lenRes = evalExpr(reg.len, env);
        if (!lenRes.ok) return lenRes;
        const offNum = toSafeNumber(offRes.val.u);
        const lenNum = toSafeNumber(lenRes.val.u);
        if (offNum === null || lenNum === null) {
          return err("concrete-eval-bound", "frame_outside_many bounds exceed safe integer");
        }
        resolved.push({ ptr: reg.ptr, off: offNum, len: lenNum });
      }
      for (let i = 0; i < env.caseData.buffers.length; i++) {
        const buf = env.caseData.buffers[i] as EvalBufferCase;
        if (buf.preBytes.length !== buf.postBytes.length) return okBool(false);
        const scanErr = chargeSteps(env.budget, buf.preBytes.length, "frame_outside_many");
        if (scanErr !== null) return err("concrete-eval-bound", scanErr);
        for (let j = 0; j < buf.preBytes.length; j++) {
          let inAllowed = false;
          for (let r = 0; r < resolved.length; r++) {
            const reg = resolved[r]!;
            if (buf.name === reg.ptr && j >= reg.off && j < reg.off + reg.len) {
              inAllowed = true;
              break;
            }
          }
          if (!inAllowed && buf.preBytes[j] !== buf.postBytes[j]) return okBool(false);
        }
      }
      return okBool(true);
    }
    case "fp_bin": {
      const a = evalExpr(expr.a, env);
      if (!a.ok) return a;
      const b = evalExpr(expr.b, env);
      if (!b.ok) return b;
      const ab: FpBits = { lo: a.val.u.lo >>> 0, hi: a.val.u.hi >>> 0 };
      const bb: FpBits = { lo: b.val.u.lo >>> 0, hi: b.val.u.hi >>> 0 };
      let res: FpBits;
      switch (expr.fpOp) {
        case "fp_add": res = fpAdd(expr.sort, ab, bb, expr.rm); break;
        case "fp_sub": res = fpSub(expr.sort, ab, bb, expr.rm); break;
        case "fp_mul": res = fpMul(expr.sort, ab, bb, expr.rm); break;
        case "fp_div": res = fpDiv(expr.sort, ab, bb, expr.rm); break;
        case "fp_min": res = fpMin(expr.sort, ab, bb); break;
        case "fp_max": res = fpMax(expr.sort, ab, bb); break;
      }
      return { ok: true, val: { sort: expr.sort, u: { lo: res.lo >>> 0, hi: res.hi >>> 0, bit64: 0 }, b: false } };
    }
    case "fp_fma": {
      const a = evalExpr(expr.a, env);
      if (!a.ok) return a;
      const b = evalExpr(expr.b, env);
      if (!b.ok) return b;
      const c = evalExpr(expr.c, env);
      if (!c.ok) return c;
      const res = fpFma(
        expr.sort,
        { lo: a.val.u.lo >>> 0, hi: a.val.u.hi >>> 0 },
        { lo: b.val.u.lo >>> 0, hi: b.val.u.hi >>> 0 },
        { lo: c.val.u.lo >>> 0, hi: c.val.u.hi >>> 0 },
        expr.rm,
      );
      return { ok: true, val: { sort: expr.sort, u: { lo: res.lo >>> 0, hi: res.hi >>> 0, bit64: 0 }, b: false } };
    }
    case "fp_un": {
      const x = evalExpr(expr.x, env);
      if (!x.ok) return x;
      const xb: FpBits = { lo: x.val.u.lo >>> 0, hi: x.val.u.hi >>> 0 };
      let res: FpBits;
      switch (expr.fpOp) {
        case "fp_neg": res = fpNeg(expr.sort, xb); break;
        case "fp_abs": res = fpAbs(expr.sort, xb); break;
        case "fp_sqrt": res = fpSqrt(expr.sort, xb, expr.rm); break;
      }
      return { ok: true, val: { sort: expr.sort, u: { lo: res.lo >>> 0, hi: res.hi >>> 0, bit64: 0 }, b: false } };
    }
    case "fp_cmp": {
      const a = evalExpr(expr.a, env);
      if (!a.ok) return a;
      const b = evalExpr(expr.b, env);
      if (!b.ok) return b;
      const res = fpCmp(
        expr.sort,
        { lo: a.val.u.lo >>> 0, hi: a.val.u.hi >>> 0 },
        { lo: b.val.u.lo >>> 0, hi: b.val.u.hi >>> 0 },
        expr.cmpOp,
      );
      return { ok: true, val: { sort: "bool", u: u65Zero(), b: res } };
    }
    case "fp_pred": {
      const x = evalExpr(expr.x, env);
      if (!x.ok) return x;
      const res = fpPred(
        expr.sort,
        { lo: x.val.u.lo >>> 0, hi: x.val.u.hi >>> 0 },
        expr.pred,
      );
      return { ok: true, val: { sort: "bool", u: u65Zero(), b: res } };
    }
    case "fp_cast": {
      const x = evalExpr(expr.x, env);
      if (!x.ok) return x;
      if (expr.kind === "from_bv" || expr.kind === "to_bv") {
        const hi = expr.toSort === "u32" || expr.toSort === "f32" ? 0 : (x.val.u.hi >>> 0);
        return { ok: true, val: { sort: expr.toSort, u: { lo: x.val.u.lo >>> 0, hi, bit64: 0 }, b: false } };
      }
      const fromSort = expr.fromSort === "f32" ? "f32" : "f64";
      const toSort = expr.toSort === "f32" ? "f32" : "f64";
      const res = fpConvertSort(
        fromSort,
        toSort,
        { lo: x.val.u.lo >>> 0, hi: x.val.u.hi >>> 0 },
        expr.rm,
      );
      return { ok: true, val: { sort: toSort, u: { lo: res.lo >>> 0, hi: res.hi >>> 0, bit64: 0 }, b: false } };
    }
    case "vec4f_lane":
      return { ok: false, code: "eval-unsupported-expr", message: "vec4f_lane is not supported in scalar concrete eval" };
    case "vec2d_lane":
      return { ok: false, code: "eval-unsupported-expr", message: "vec2d_lane is not supported in scalar concrete eval" };
    case "reg":
    case "flag":
    case "vec_broadcast_eq":
    case "vec_eq":
    case "vec_lane":
    case "vec_lane_sum":
      return err("eval-invalid", "machine register/flag/vector ops are only valid in per-arch proof hints");
  }
}

function checkContractBounds(
  spec: RoutineSpec,
  c: ConcreteEvalCase,
): { ok: true; spans: { name: string; len: number }[] } | { ok: false; fail: ClauseOutcome } {
  const spans: { name: string; len: number }[] = [];
  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    if (p.kind === "int") {
      const sc = findScalar(c.scalars, p.name);
      if (sc === null) {
        return { ok: false, fail: { kind: "requires", index: -1, ok: false, code: "eval-missing-input", message: `missing int parameter '${p.name}'` } };
      }
      if (p.min !== null && cmpU65(sc.value, p.min) < 0) {
        return { ok: false, fail: { kind: "requires", index: -1, ok: false, code: "contract-precondition-failed", message: `parameter '${p.name}' below contract min` } };
      }
      if (p.max !== null && cmpU65(sc.value, p.max) > 0) {
        return { ok: false, fail: { kind: "requires", index: -1, ok: false, code: "contract-precondition-failed", message: `parameter '${p.name}' above contract max` } };
      }
    } else if (p.kind === "float") {
      const sc = findScalar(c.scalars, p.name);
      if (sc === null) {
        return { ok: false, fail: { kind: "requires", index: -1, ok: false, code: "eval-missing-input", message: `missing float parameter '${p.name}'` } };
      }
    } else {
      const buf = findBuffer(c.buffers, p.name);
      if (buf === null) {
        return { ok: false, fail: { kind: "requires", index: -1, ok: false, code: "eval-missing-buffer", message: `missing pointer buffer '${p.name}'` } };
      }
      if (!p.nullable && buf.base.lo === 0 && buf.base.hi === 0 && buf.base.bit64 === 0) {
        return { ok: false, fail: { kind: "requires", index: -1, ok: false, code: "contract-precondition-failed", message: `non-nullable pointer '${p.name}' is null` } };
      }
      let declLen = buf.preBytes.length;
      if (p.spanExpr !== null) {
        const spanVal = evalSpanExpr(p.spanExpr, c.scalars);
        if (spanVal === null) {
          return {
            ok: false,
            fail: {
              kind: "requires",
              index: -1,
              ok: false,
              code: "contract-precondition-failed",
              message: `pointer '${p.name}' span_bytes expression overflowed or could not be evaluated`,
            },
          };
        }
        if (spanVal > buf.preBytes.length) {
          return {
            ok: false,
            fail: {
              kind: "requires",
              index: -1,
              ok: false,
              code: "contract-precondition-failed",
              message: `buffer '${p.name}' length (${String(buf.preBytes.length)}) is smaller than declared span (${String(spanVal)})`,
            },
          };
        }
        declLen = spanVal;
      }
      // Verify pointer span [base, base + declLen) does not wrap 64-bit address space
      const end65 = addU65(buf.base, u65FromSafeInt(declLen));
      if (end65.bit64 !== 0) {
        return {
          ok: false,
          fail: {
            kind: "requires",
            index: -1,
            ok: false,
            code: "contract-precondition-failed",
            message: `pointer '${p.name}' span wraps 64-bit address space`,
          },
        };
      }
      spans.push({ name: p.name, len: declLen });
    }
  }

  // Enforce memory.disjoint_pairs from contract.json
  for (let i = 0; i < spec.disjointPairs.length; i++) {
    const pair = spec.disjointPairs[i] as [string, string];
    const bufA = findBuffer(c.buffers, pair[0]);
    const bufB = findBuffer(c.buffers, pair[1]);
    if (bufA === null || bufB === null) {
      return {
        ok: false,
        fail: {
          kind: "requires",
          index: -1,
          ok: false,
          code: "contract-precondition-failed",
          message: `disjoint_pairs references missing buffer '${pair[0]}' or '${pair[1]}'`,
        },
      };
    }
    const lenA = lookupSpan(spans, pair[0]) ?? bufA.preBytes.length;
    const lenB = lookupSpan(spans, pair[1]) ?? bufB.preBytes.length;
    if (lenA === 0 || lenB === 0) continue;
    const endA = addU65(bufA.base, u65FromSafeInt(lenA));
    const endB = addU65(bufB.base, u65FromSafeInt(lenB));
    const disjoint = cmpU65(endA, bufB.base) <= 0 || cmpU65(endB, bufA.base) <= 0;
    if (!disjoint) {
      return {
        ok: false,
        fail: {
          kind: "requires",
          index: -1,
          ok: false,
          code: "contract-precondition-failed",
          message: `pointer spans '${pair[0]}' and '${pair[1]}' overlap, violating memory.disjoint_pairs`,
        },
      };
    }
  }
  return { ok: true, spans };
}

function evaluateCaseWithBudget(spec: RoutineSpec, c: ConcreteEvalCase, budget: WorkBudget): CaseEvalOutcome {
  const boundRes = checkContractBounds(spec, c);
  if (!boundRes.ok) {
    return { name: c.name, ok: false, code: boundRes.fail.code, message: boundRes.fail.message, failedClause: boundRes.fail };
  }

  const env: RuntimeEnv = {
    spec,
    caseData: c,
    lets: [],
    vars: [],
    acc: null,
    elem: null,
    elem2: null,
    idx: null,
    budget,
    spans: boundRes.spans,
  };

  for (let i = 0; i < spec.lets.length; i++) {
    const l = spec.lets[i] as (typeof spec.lets)[number];
    const r = evalExpr(l.expr, env);
    if (!r.ok) {
      const clause: ClauseOutcome = { kind: "requires", index: -1, ok: false, code: r.code, message: r.message };
      return { name: c.name, ok: false, code: r.code, message: r.message, failedClause: clause };
    }
    env.lets.push({ name: l.name, val: r.val });
  }

  for (let i = 0; i < spec.requires.length; i++) {
    const r = evalExpr(spec.requires[i] as SpecExpr, env);
    if (!r.ok) {
      const clause: ClauseOutcome = { kind: "requires", index: i, ok: false, code: r.code, message: r.message };
      return { name: c.name, ok: false, code: r.code, message: r.message, failedClause: clause };
    }
    if (!r.val.b) {
      const clause: ClauseOutcome = { kind: "requires", index: i, ok: false, code: "requires-failed", message: `requires[${String(i)}] evaluated to false` };
      return { name: c.name, ok: false, code: "requires-failed", message: clause.message, failedClause: clause };
    }
  }

  for (let i = 0; i < spec.ensures.length; i++) {
    const r = evalExpr(spec.ensures[i] as SpecExpr, env);
    if (!r.ok) {
      const clause: ClauseOutcome = { kind: "ensures", index: i, ok: false, code: r.code, message: r.message };
      return { name: c.name, ok: false, code: r.code, message: r.message, failedClause: clause };
    }
    if (!r.val.b) {
      const clause: ClauseOutcome = { kind: "ensures", index: i, ok: false, code: "ensures-failed", message: `ensures[${String(i)}] evaluated to false` };
      return { name: c.name, ok: false, code: "ensures-failed", message: clause.message, failedClause: clause };
    }
  }

  if (spec.secrets !== undefined && spec.secrets !== null && spec.secrets.erase.memory.length > 0) {
    for (let i = 0; i < spec.secrets.erase.memory.length; i++) {
      const em = spec.secrets.erase.memory[i] as (typeof spec.secrets.erase.memory)[number];
      const buf = findBuffer(c.buffers, em.ptr);
      if (buf === null) {
        const msg = `erase.memory[${String(i)}] references missing buffer '${em.ptr}'`;
        const clause: ClauseOutcome = { kind: "ensures", index: -1, ok: false, code: "erase-memory-not-zero", message: msg };
        return { name: c.name, ok: false, code: "erase-memory-not-zero", message: msg, failedClause: clause };
      }
      const offNum = em.offBytes.kind === "const"
        ? em.offBytes.value
        : (() => {
            const sc = findScalar(c.scalars, em.offBytes.name);
            return sc === null || sc.value.bit64 !== 0 || sc.value.hi !== 0 ? null : sc.value.lo;
          })();
      const lenNum = em.lenBytes.kind === "const"
        ? em.lenBytes.value
        : (() => {
            const sc = findScalar(c.scalars, em.lenBytes.name);
            return sc === null || sc.value.bit64 !== 0 || sc.value.hi !== 0 ? null : sc.value.lo;
          })();
      if (offNum === null || lenNum === null) {
        const msg = `erase.memory[${String(i)}] span on '${em.ptr}' could not be resolved to safe integers`;
        const clause: ClauseOutcome = { kind: "ensures", index: -1, ok: false, code: "erase-memory-not-zero", message: msg };
        return { name: c.name, ok: false, code: "erase-memory-not-zero", message: msg, failedClause: clause };
      }
      const declLen = lookupSpan(env.spans, em.ptr) ?? buf.postBytes.length;
      if (offNum + lenNum > declLen || offNum + lenNum > buf.postBytes.length) {
        const msg = `erase.memory[${String(i)}] span [${String(offNum)}, ${String(offNum + lenNum)}) exceeds buffer '${em.ptr}' span (${String(declLen)})`;
        const clause: ClauseOutcome = { kind: "ensures", index: -1, ok: false, code: "out-of-span-load", message: msg };
        return { name: c.name, ok: false, code: "out-of-span-load", message: msg, failedClause: clause };
      }
      for (let b = offNum; b < offNum + lenNum; b++) {
        const stepErr = chargeStep(env.budget, "erase.memory");
        if (stepErr !== null) {
          const clause: ClauseOutcome = { kind: "ensures", index: -1, ok: false, code: "concrete-eval-bound", message: stepErr };
          return { name: c.name, ok: false, code: "concrete-eval-bound", message: stepErr, failedClause: clause };
        }
        if (buf.postBytes[b] !== 0) {
          const msg = `erase.memory[${String(i)}] byte ${String(b)} of '${em.ptr}' is 0x${(buf.postBytes[b] as number).toString(16)}, expected 0x00`;
          const clause: ClauseOutcome = { kind: "ensures", index: -1, ok: false, code: "erase-memory-not-zero", message: msg };
          return { name: c.name, ok: false, code: "erase-memory-not-zero", message: msg, failedClause: clause };
        }
      }
    }
  }

  return { name: c.name, ok: true, code: "ok", message: "all requires and ensures clauses satisfied", failedClause: null };
}

export function evaluateCase(spec: RoutineSpec, c: ConcreteEvalCase, maxIters: number = DEFAULT_QUANTIFIER_CAP): CaseEvalOutcome {
  return evaluateCaseWithBudget(spec, c, { spent: 0, limit: maxIters });
}

function parseHexBytes(hex: string): Uint8Array | null {
  if (hex.length % 2 !== 0) return null;
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    const hi = parseHexNibble(hex.charCodeAt(i * 2));
    const lo = parseHexNibble(hex.charCodeAt(i * 2 + 1));
    if (hi < 0 || lo < 0) return null;
    out[i] = (hi << 4) | lo;
  }
  return out;
}

function parseHexNibble(c: number): number {
  if (c >= 0x30 && c <= 0x39) return c - 0x30;
  if (c >= 0x41 && c <= 0x46) return c - 0x41 + 10;
  if (c >= 0x61 && c <= 0x66) return c - 0x61 + 10;
  return -1;
}

function parseScalarJson(vNode: JsonValue, sort: SpecSort): { ok: true; u: U65; b: boolean } | { ok: false; message: string } {
  if (sort === "bool") {
    const b = asBool(vNode);
    if (b === null) return { ok: false, message: "expected boolean value" };
    return { ok: true, u: u65Zero(), b };
  }
  if (sort === "f32" || sort === "f64") {
    if (vNode.kind === "num") {
      const bits = sort === "f32" ? f32BitsFromNumber(vNode.value) : f64BitsFromNumber(vNode.value);
      return { ok: true, u: { lo: bits.lo, hi: bits.hi, bit64: 0 }, b: false };
    }
    if (vNode.kind === "str") {
      const s = vNode.value.trim();
      if (s.startsWith("0x") || s.startsWith("0X")) {
        const u = parseU65String(s);
        if (u === null || !fitsSort(u, sort)) return { ok: false, message: `hex '${s}' does not fit ${sort}` };
        return { ok: true, u, b: false };
      }
      if (s === "-0" || s === "-0.0") {
        return { ok: true, u: sort === "f32" ? { lo: 0x80000000, hi: 0, bit64: 0 } : { lo: 0, hi: 0x80000000, bit64: 0 }, b: false };
      }
      if (s === "Inf" || s === "+Inf" || s === "Infinity" || s === "+Infinity") {
        return { ok: true, u: sort === "f32" ? { lo: 0x7f800000, hi: 0, bit64: 0 } : { lo: 0, hi: 0x7ff00000, bit64: 0 }, b: false };
      }
      if (s === "-Inf" || s === "-Infinity") {
        return { ok: true, u: sort === "f32" ? { lo: 0xff800000, hi: 0, bit64: 0 } : { lo: 0, hi: 0xfff00000, bit64: 0 }, b: false };
      }
      if (s === "NaN" || s === "+NaN" || s === "-NaN") {
        return { ok: true, u: sort === "f32" ? { lo: 0x7fc00000, hi: 0, bit64: 0 } : { lo: 0, hi: 0x7ff80000, bit64: 0 }, b: false };
      }
      const n = Number(s);
      if (!Number.isFinite(n)) return { ok: false, message: `invalid ${sort} value '${s}'` };
      const bits = sort === "f32" ? f32BitsFromNumber(n) : f64BitsFromNumber(n);
      return { ok: true, u: { lo: bits.lo, hi: bits.hi, bit64: 0 }, b: false };
    }
    return { ok: false, message: `expected ${sort} number or 0x... hex bit pattern` };
  }
  let u: U65 | null = null;
  if (vNode.kind === "num") {
    const n = asSafeInt(vNode);
    if (n === null || n < 0) return { ok: false, message: "expected non-negative safe integer or string" };
    u = u65FromSafeInt(n);
  } else if (vNode.kind === "str") {
    u = parseU65String(vNode.value);
  }
  if (u === null || !fitsSort(u, sort)) {
    return { ok: false, message: `value does not fit sort ${sort}` };
  }
  return { ok: true, u, b: false };
}

function parseOneCase(spec: RoutineSpec, obj: JsonObject, index: number): { ok: true; item: ConcreteEvalCase } | { ok: false; message: string } {
  const name = asString(objGet(obj, "name")) ?? `case_${String(index)}`;
  const inputsObj = asObj(objGet(obj, "inputs"));
  const expectedObj = asObj(objGet(obj, "expected"));
  if (inputsObj === null || expectedObj === null) {
    return { ok: false, message: `case '${name}' requires 'inputs' and 'expected' objects` };
  }

  const scalars: EvalScalarBinding[] = [];
  const buffers: EvalBufferCase[] = [];
  let nextBase = DEFAULT_BASE_STEP;

  for (let i = 0; i < spec.params.length; i++) {
    const p = spec.params[i] as SpecParam;
    if (p.kind === "int" || p.kind === "float") {
      const vNode = objGet(inputsObj, p.name);
      if (vNode === null) return { ok: false, message: `case '${name}' missing input '${p.name}'` };
      const parsed = parseScalarJson(vNode, p.sort);
      if (!parsed.ok) return { ok: false, message: `case '${name}' input '${p.name}': ${parsed.message}` };
      scalars.push({ name: p.name, sort: p.sort, value: parsed.u, boolValue: parsed.b });
    } else {
      const hexStr = asString(objGet(inputsObj, p.name + "_hex"));
      if (hexStr === null) return { ok: false, message: `case '${name}' missing buffer hex '${p.name}_hex'` };
      const preBytes = parseHexBytes(hexStr);
      if (preBytes === null) return { ok: false, message: `case '${name}' invalid hex in '${p.name}_hex'` };
      const postHex = asString(objGet(expectedObj, p.name + "_post_hex"));
      let postBytes = preBytes;
      if (postHex !== null) {
        const parsedPost = parseHexBytes(postHex);
        if (parsedPost === null) return { ok: false, message: `case '${name}' invalid hex in '${p.name}_post_hex'` };
        postBytes = parsedPost;
      }
      const baseNode = objGet(inputsObj, p.name + "_base");
      let base = u65FromSafeInt(nextBase);
      nextBase += DEFAULT_BASE_STEP;
      if (baseNode !== null) {
        const bParsed = parseScalarJson(baseNode, "u64");
        if (!bParsed.ok) return { ok: false, message: `case '${name}' invalid '${p.name}_base': ${bParsed.message}` };
        base = bParsed.u;
      }
      buffers.push({ name: p.name, base, preBytes, postBytes });
    }
  }

  const outputs: EvalScalarBinding[] = [];
  for (let i = 0; i < spec.returns.length; i++) {
    const r = spec.returns[i] as SpecResult;
    const vNode = objGet(expectedObj, r.name);
    if (vNode === null) return { ok: false, message: `case '${name}' missing expected output '${r.name}'` };
    // Convenience: allow `"offset_from": { "ptr": "buf", "offset": N }` or null for pointer returns
    const vObj = asObj(vNode);
    if (r.sort === "u64" && vObj !== null) {
      const ptrName = asString(objGet(vObj, "ptr"));
      const offNode = objGet(vObj, "offset");
      if (ptrName !== null && offNode !== null) {
        const buf = findBuffer(buffers, ptrName);
        if (buf === null) return { ok: false, message: `case '${name}' unknown ptr '${ptrName}' in expected.${r.name}` };
        const offP = parseScalarJson(offNode, "u64");
        if (!offP.ok) return { ok: false, message: `case '${name}' invalid offset in expected.${r.name}` };
        const addr = addU65(buf.base, offP.u);
        outputs.push({ name: r.name, sort: "u64", value: { lo: addr.lo, hi: addr.hi, bit64: 0 }, boolValue: false });
        continue;
      }
    }
    const parsed = parseScalarJson(vNode, r.sort);
    if (!parsed.ok) return { ok: false, message: `case '${name}' expected '${r.name}': ${parsed.message}` };
    outputs.push({ name: r.name, sort: r.sort, value: parsed.u, boolValue: parsed.b });
  }

  return { ok: true, item: { name, scalars, buffers, outputs } };
}

export function evaluateCasesJson(
  spec: RoutineSpec,
  casesText: string,
  maxIters: number = DEFAULT_QUANTIFIER_CAP,
): EvalSuiteReport {
  if (casesText.length > MAX_JSON_CHARS) {
    return { ok: false, code: "cases-too-large", message: `cases file exceeds ${String(MAX_JSON_CHARS)} characters`, total: 0, passed: 0, failed: 0, maxIters, cases: [] };
  }
  const parsed = parseJson(casesText);
  if (!parsed.ok) {
    return { ok: false, code: "cases-parse-error", message: `${parsed.message} at offset ${String(parsed.offset)}`, total: 0, passed: 0, failed: 0, maxIters, cases: [] };
  }
  const root = asObj(parsed.value);
  const arr = root === null ? null : asArr(objGet(root, "cases"));
  if (arr === null) {
    return { ok: false, code: "cases-invalid", message: "cases file must be an object with a 'cases' array", total: 0, passed: 0, failed: 0, maxIters, cases: [] };
  }
  const outcomes: CaseEvalOutcome[] = [];
  const sharedBudget: WorkBudget = { spent: 0, limit: maxIters };
  let passed = 0;
  let failed = 0;
  for (let i = 0; i < arr.length; i++) {
    const cObj = asObj(arr[i] as JsonValue);
    if (cObj === null) {
      return { ok: false, code: "cases-invalid", message: `cases[${String(i)}] must be an object`, total: arr.length, passed, failed, maxIters, cases: outcomes };
    }
    const parsedCase = parseOneCase(spec, cObj, i);
    if (!parsedCase.ok) {
      return { ok: false, code: "cases-invalid", message: parsedCase.message, total: arr.length, passed, failed, maxIters, cases: outcomes };
    }
    const outcome = evaluateCaseWithBudget(spec, parsedCase.item, sharedBudget);
    if (outcome.ok) passed += 1;
    else failed += 1;
    outcomes.push(outcome);
  }
  const allOk = failed === 0;
  return {
    ok: allOk,
    code: allOk ? "ok" : "spec-eval-failed",
    message: allOk ? `${String(passed)}/${String(outcomes.length)} cases satisfied spec` : `${String(failed)}/${String(outcomes.length)} cases failed spec`,
    total: outcomes.length,
    passed,
    failed,
    maxIters,
    cases: outcomes,
  };
}
