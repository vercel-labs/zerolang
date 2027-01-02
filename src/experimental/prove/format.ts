/**
 * Deterministic read-only infix renderer (`spec-fmt`) for `zerolang-spec-v1`.
 *
 * Turns structured JSON AST specs into readable single-screen infix notation
 * for human review and downward intent auditing, in the same spirit as the
 * read-only disassembly lens.
 */
import { computeBindingsSha256, type ProofHints } from "./hints.ts";
import {
  foldCountSpecExpr,
  foldMemKind,
  loadExprSort,
  type RoutineSpec,
  type SpecBinaryOp,
  type SpecByteSpanRef,
  type SpecCmpOp,
  type SpecExpr,
  type SpecParam,
  type SpecResult,
  type SpecSpanExpr,
  type U65,
} from "./types.ts";

function formatU65(v: U65): string {
  if (v.bit64 === 0 && v.hi === 0) return String(v.lo >>> 0);
  const loHex = (v.lo >>> 0).toString(16).padStart(8, "0");
  const hiHex = (v.hi >>> 0).toString(16);
  if (v.bit64 === 1) {
    return "0x1" + hiHex.padStart(8, "0") + loHex;
  }
  return "0x" + hiHex + loHex;
}

function binSymbol(op: SpecBinaryOp): string {
  if (op === "add") return "+";
  if (op === "sub") return "-";
  if (op === "mul") return "*";
  if (op === "udiv") return "/";
  if (op === "urem") return "%";
  if (op === "sdiv") return "/s";
  if (op === "srem") return "%s";
  if (op === "bitand") return "&";
  if (op === "bitor") return "|";
  if (op === "bitxor") return "^";
  if (op === "shl") return "<<";
  if (op === "lshr") return ">>";
  return ">>s";
}

function cmpSymbol(op: SpecCmpOp): string {
  if (op === "eq") return "==";
  if (op === "ne") return "!=";
  if (op === "ult") return "<";
  if (op === "ule") return "<=";
  if (op === "ugt") return ">";
  if (op === "uge") return ">=";
  if (op === "slt") return "<s";
  if (op === "sle") return "<=s";
  if (op === "sgt") return ">s";
  return ">=s";
}

export function formatExpr(expr: SpecExpr): string {
  switch (expr.op) {
    case "entry_reg":
      return "entry." + expr.name;
    case "param":
      return expr.name;
    case "result":
      return "result." + expr.name;
    case "var":
      return expr.name;
    case "let":
      return expr.name;
    case "acc":
      return "acc";
    case "elem":
      return "elem";
    case "elem2":
      return "elem2";
    case "idx":
      return "idx";
    case "lit":
      return expr.sort === "bool" ? (expr.boolValue ? "true" : "false") : expr.raw;
    case "bin":
      return "(" + formatExpr(expr.a) + " " + binSymbol(expr.binOp) + " " + formatExpr(expr.b) + ")";
    case "bitnot":
      return "(~" + formatExpr(expr.x) + ")";
    case "zext":
      return "zext_" + expr.target + "(" + formatExpr(expr.x) + ")";
    case "sext":
      return "sext_" + expr.target + "(" + formatExpr(expr.x) + ")";
    case "trunc":
      return "trunc_" + expr.target + "(" + formatExpr(expr.x) + ")";
    case "cmp":
      return "(" + formatExpr(expr.a) + " " + cmpSymbol(expr.cmpOp) + " " + formatExpr(expr.b) + ")";
    case "and": {
      const parts: string[] = [];
      for (let i = 0; i < expr.args.length; i++) {
        parts.push(formatExpr(expr.args[i] as SpecExpr));
      }
      return "(" + parts.join(" && ") + ")";
    }
    case "or": {
      const parts: string[] = [];
      for (let i = 0; i < expr.args.length; i++) {
        parts.push(formatExpr(expr.args[i] as SpecExpr));
      }
      return "(" + parts.join(" || ") + ")";
    }
    case "not":
      return "(!" + formatExpr(expr.x) + ")";
    case "ite":
      return "(if " + formatExpr(expr.cond) + " then " + formatExpr(expr.thenExpr) + " else " + formatExpr(expr.elseExpr) + ")";
    case "load": {
      const tag = loadExprSort(expr);
      return tag + "_" + expr.mem + "(" + expr.ptr + ", " + formatExpr(expr.off) + ")";
    }
    case "quant":
      return "(" + expr.quant + " " + expr.varName + " in [" + formatExpr(expr.lo) + ", " + formatExpr(expr.hi) + "): " + formatExpr(expr.body) + ")";
    case "fold_at":
      return expr.name + "(" + formatExpr(expr.index) + ")";
    case "mem_unchanged_all":
      return "mem_unchanged_all(outside priv_stack)";
    case "frame_outside":
      return "frame_outside(" + expr.ptr + ", " + formatExpr(expr.off) + ", " + formatExpr(expr.len) + ")";
    case "frame_outside_many": {
      const rParts: string[] = [];
      for (let i = 0; i < expr.regions.length; i++) {
        const reg = expr.regions[i]!;
        rParts.push("(" + reg.ptr + ", " + formatExpr(reg.off) + ", " + formatExpr(reg.len) + ")");
      }
      return "frame_outside_many(" + rParts.join(", ") + ")";
    }
    case "reg":
      return "reg(" + expr.name + ")";
    case "flag":
      return "flag(" + expr.name + ")";
    case "vec_broadcast_eq":
      return "vec_broadcast_eq(" + expr.reg + ", " + formatExpr(expr.value) + ")";
    case "vec_eq":
      return "vec_eq(" + expr.reg + ", 0x" + expr.hex + ")";
    case "vec_lane":
      return "vec_lane(" + expr.reg + ", " + String(expr.laneBits) + ", " + String(expr.index) + ")";
    case "vec_lane_sum":
      return "vec_lane_sum(" + expr.reg + ", " + String(expr.laneBits) + ")";
    case "fp_bin":
      return expr.fpOp + "(" + formatExpr(expr.a) + ", " + formatExpr(expr.b) + ", " + expr.rm + ")";
    case "fp_fma":
      return "fp_fma(" + formatExpr(expr.a) + ", " + formatExpr(expr.b) + ", " + formatExpr(expr.c) + ", " + expr.rm + ")";
    case "fp_un":
      return expr.fpOp + "(" + formatExpr(expr.x) + ", " + expr.rm + ")";
    case "fp_cmp":
      return expr.cmpOp + "(" + formatExpr(expr.a) + ", " + formatExpr(expr.b) + ")";
    case "fp_pred":
      return "fp_" + expr.pred + "(" + formatExpr(expr.x) + ")";
    case "fp_cast":
      return "fp_" + expr.kind + "<" + expr.toSort + ">(" + formatExpr(expr.x) + ")";
    case "vec4f_lane":
      return "vec4f_lane(" + formatExpr(expr.x) + ", " + String(expr.lane) + ")";
    case "vec2d_lane":
      return "vec2d_lane(" + formatExpr(expr.x) + ", " + String(expr.lane) + ")";
  }
}

function formatSpanExpr(expr: SpecSpanExpr): string {
  if (expr.op === "const") return String(expr.value);
  if (expr.op === "param") return expr.name;
  const sym = expr.op === "add" ? "+" : expr.op === "sub" ? "-" : "*";
  return "(" + formatSpanExpr(expr.a) + " " + sym + " " + formatSpanExpr(expr.b) + ")";
}

function formatParam(p: SpecParam): string {
  if (p.kind === "int") {
    let bounds = "";
    if (p.min !== null && p.max !== null) {
      bounds = " in [" + formatU65(p.min) + ", " + formatU65(p.max) + "]";
    }
    return p.name + ": " + p.sort + bounds;
  }
  if (p.kind === "float") {
    return p.name + ": " + p.sort;
  }
  const span = p.spanExpr !== null ? formatSpanExpr(p.spanExpr) : "?";
  const nullTag = p.nullable ? " nullable" : " nonnull";
  return p.name + ": ptr<" + p.elem + ">(" + p.access + ", span=" + span + nullTag + ")";
}

function formatReturn(r: SpecResult): string {
  return r.name + ": " + r.sort;
}

function formatByteSpanRef(ref: SpecByteSpanRef): string {
  return ref.kind === "const" ? String(ref.value) : ref.name;
}

export function formatSpecInfix(spec: RoutineSpec, hints?: ProofHints | null): string {
  const lines: string[] = [];
  const header = spec.contractId !== null ? "spec " + spec.contractId + " (" + spec.schema + ")" : "spec (" + spec.schema + ")";
  lines.push(header);

  const pParts: string[] = [];
  for (let i = 0; i < spec.params.length; i++) {
    pParts.push(formatParam(spec.params[i] as SpecParam));
  }
  const rParts: string[] = [];
  for (let i = 0; i < spec.returns.length; i++) {
    rParts.push(formatReturn(spec.returns[i] as SpecResult));
  }
  lines.push("  params:  " + pParts.join(", "));
  lines.push("  returns: " + rParts.join(", "));
  lines.push("  frame:   priv_stack = [rsp0 - " + String(spec.stackBytes + spec.redZoneBytes) + ", rsp0)");

  if (hints !== undefined && hints !== null) {
    const bSha = computeBindingsSha256(hints);
    if (bSha !== null) {
      lines.push("  bindings (" + hints.target + ", bindings_sha256=" + bSha + "):");
      for (let i = 0; i < hints.regBindings.length; i++) {
        const rb = hints.regBindings[i]!;
        const rhs = rb.minusReg !== undefined && rb.minusReg !== null ? rb.reg + " - " + rb.minusReg : rb.reg;
        lines.push("    param " + rb.param + " <- " + rhs);
      }
      for (let i = 0; i < hints.retBindings.length; i++) {
        const rb = hints.retBindings[i]!;
        const rhs = rb.minusParam !== undefined && rb.minusParam !== null ? rb.loc + " - " + rb.minusParam : rb.loc;
        lines.push("    result " + rb.result + " := " + rhs);
      }
      if (hints.retExprs !== undefined) {
        for (let i = 0; i < hints.retExprs.length; i++) {
          const re = hints.retExprs[i]!;
          lines.push("    result " + re.result + " := " + formatExpr(re.expr));
        }
      }
    }
  }

  if (spec.secrets !== undefined && spec.secrets !== null) {
    const sec = spec.secrets;
    for (let i = 0; i < sec.params.length; i++) {
      const sp = sec.params[i] as (typeof sec.params)[number];
      lines.push("  secret param " + sp.name + ": " + sp.scope);
    }
    for (let i = 0; i < sec.returns.length; i++) {
      const sr = sec.returns[i] as (typeof sec.returns)[number];
      const reasonTag = sr.reason !== null ? " (\"" + sr.reason + "\")" : "";
      lines.push("  secret return " + sr.name + ": " + sr.classification + reasonTag);
    }
    for (let i = 0; i < sec.outputs.length; i++) {
      const so = sec.outputs[i] as (typeof sec.outputs)[number];
      const reasonTag = so.reason !== null ? " (\"" + so.reason + "\")" : "";
      lines.push(
        "  secret output " + so.ptr + "[" + formatByteSpanRef(so.offBytes) + " .. +" + formatByteSpanRef(so.lenBytes) + "]: " + so.classification + reasonTag,
      );
    }
    lines.push(
      "  erase:   registers=" + sec.erase.registers + ", flags=" + String(sec.erase.flags) + ", stack=" + sec.erase.stack,
    );
    for (let i = 0; i < sec.erase.memory.length; i++) {
      const em = sec.erase.memory[i] as (typeof sec.erase.memory)[number];
      lines.push("  erase memory " + em.ptr + "[" + formatByteSpanRef(em.offBytes) + " .. +" + formatByteSpanRef(em.lenBytes) + "]");
    }
  }

  for (let i = 0; i < spec.folds.length; i++) {
    const f = spec.folds[i] as (typeof spec.folds)[number];
    const ptrs = f.ptr2 !== undefined && f.ptr2 !== null ? f.ptr + ", " + f.ptr2 : f.ptr;
    const cntStr = f.count !== null ? f.count : formatExpr(f.rawCountExpr ?? foldCountSpecExpr(f));
    const memTag = foldMemKind(f) === "post" ? ", post" : "";
    lines.push("  fold " + f.name + "(" + ptrs + ", " + cntStr + ", " + f.elem + memTag + "): init=" + formatExpr(f.init) + " step=" + formatExpr(f.step));
  }
  for (let i = 0; i < spec.lets.length; i++) {
    const l = spec.lets[i] as (typeof spec.lets)[number];
    lines.push("  let " + l.name + ": " + l.sort + " = " + formatExpr(l.expr));
  }
  for (let i = 0; i < spec.requires.length; i++) {
    lines.push("  requires[" + String(i) + "]: " + formatExpr(spec.requires[i] as SpecExpr));
  }
  for (let i = 0; i < spec.ensures.length; i++) {
    lines.push("  ensures[" + String(i) + "]:  " + formatExpr(spec.ensures[i] as SpecExpr));
  }
  return lines.join("\n") + "\n";
}
