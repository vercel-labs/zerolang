/**
 * Shared target-parameterized callee ABI helpers for `zero prove --callee` / `--callee-tail`
 * across `linux-x86_64` (SysV) and `linux-aarch64` (AAPCS64).
 */
import { decodeArm64Leaf } from "../../verify/decode-arm64.ts";
import { arm64NormalizeReg } from "../../verify/isa-arm64.ts";
import type { ProofHints } from "./hints.ts";
import type { RoutineSpec, SpecExpr, SpecParam } from "./types.ts";

export type CalleeTargetArch = "linux-x86_64" | "linux-aarch64";

export type CalleeArchAbi = {
  readonly target: CalleeTargetArch;
  readonly argRegs: readonly string[];
  readonly ptrReg: string;
  readonly lenReg: string;
  readonly retReg: string;
  readonly spReg: string;
  readonly linkReg: string | null;
  readonly retAddrSlotBytes: number;
  readonly stackAlignBytes: number;
};

const X64_CALLEE_ABI: CalleeArchAbi = {
  target: "linux-x86_64",
  argRegs: ["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
  ptrReg: "rdi",
  lenReg: "rsi",
  retReg: "rax",
  spReg: "rsp",
  linkReg: null,
  retAddrSlotBytes: 8,
  stackAlignBytes: 1,
};

const ARM64_CALLEE_ABI: CalleeArchAbi = {
  target: "linux-aarch64",
  argRegs: ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
  ptrReg: "x0",
  lenReg: "x1",
  retReg: "x0",
  spReg: "sp",
  linkReg: "x30",
  retAddrSlotBytes: 0,
  stackAlignBytes: 16,
};

export function calleeAbiForTarget(target: CalleeTargetArch): CalleeArchAbi {
  return target === "linux-aarch64" ? ARM64_CALLEE_ABI : X64_CALLEE_ABI;
}

export function resolveParamRegBindingForTarget(
  spec: RoutineSpec,
  hints: ProofHints | null,
  paramName: string,
  target: CalleeTargetArch,
): { ok: true; reg: string; minusReg: string | null } | { ok: false; message: string } {
  const idx = spec.params.findIndex((p) => p.name === paramName);
  if (idx < 0) return { ok: false, message: `undeclared parameter '${paramName}'` };
  const p = spec.params[idx] as SpecParam;
  const hb = hints !== null ? hints.regBindings.find((b) => b.param === paramName) : undefined;
  const abi = calleeAbiForTarget(target);
  let reg: string;
  let minusReg: string | null = null;
  if (p.abiReg !== null && p.abiReg !== undefined) {
    reg = p.abiReg;
  } else if (hb !== undefined) {
    reg = hb.reg;
    minusReg = hb.minusReg ?? null;
  } else if (idx < abi.argRegs.length) {
    reg = abi.argRegs[idx] as string;
  } else {
    return { ok: false, message: `parameter '${paramName}' has no ABI or hint register binding` };
  }
  return { ok: true, reg, minusReg };
}

/**
 * Collects every architectural register written by any decoded instruction in an AArch64 callee
 * routine. Fails closed if the callee bytes do not decode cleanly.
 */
export function collectArm64CalleeClobberRegs(
  bytes: readonly number[],
): { ok: true; clobbers: string[] } | { ok: false; message: string } {
  const dec = decodeArm64Leaf(bytes);
  if (!dec.ok) return { ok: false, message: dec.message };
  const set = new Set<string>();
  for (let i = 0; i < dec.insns.length; i++) {
    const ins = dec.insns[i]!;
    for (let j = 0; j < ins.writesRegs.length; j++) {
      const raw = ins.writesRegs[j] as string;
      const lower = raw.toLowerCase();
      if (lower === "sp" || lower === "xzr" || lower === "wzr" || lower === "zr") continue;
      if (lower === "nzcv" || lower === "flags") {
        set.add("flags");
        continue;
      }
      const norm = arm64NormalizeReg(lower);
      if (norm === "xzr" || norm === "sp") continue;
      set.add(norm);
    }
  }
  set.add("flags");
  return { ok: true, clobbers: Array.from(set) };
}

/**
 * Rewrites a pure scalar callee `SpecExpr` (containing only `lit`, `param`, `result`, `bin`,
 * `bitnot`, `zext`, `trunc`, `cmp`, `and`, `or`, `not`, `ite`) into a caller-context `SpecExpr`
 * where each `param` becomes `{ op: "var", name: "__pre_<calleeParamReg>" }` (or `reg` in `"pre"`
 * mode) and each `result` becomes `{ op: "reg", name: "<retReg>", sort }`.
 * Returns `null` if the expression uses unsupported constructs (loads, folds, quantifiers, etc.).
 */
export function liftPureScalarCalleeExprToCaller(
  expr: SpecExpr,
  calleeSpec: RoutineSpec,
  calleeHints: ProofHints | null,
  target: CalleeTargetArch,
  mode: "pre" | "post",
): SpecExpr | null {
  const abi = calleeAbiForTarget(target);
  const paramExpr = (name: string): SpecExpr | null => {
    const p = calleeSpec.params.find((x) => x.name === name);
    if (p === undefined || p.kind !== "int") return null;
    if (p.sort !== "u8" && p.sort !== "u32" && p.sort !== "u64") return null;
    const b = resolveParamRegBindingForTarget(calleeSpec, calleeHints, name, target);
    if (!b.ok) return null;
    const base: SpecExpr =
      mode === "post"
        ? { op: "var", name: "__pre_" + b.reg }
        : { op: "reg", name: b.reg, sort: p.sort };
    if (b.minusReg !== null) {
      const minus: SpecExpr =
        mode === "post"
          ? { op: "var", name: "__pre_" + b.minusReg }
          : { op: "reg", name: b.minusReg, sort: "u64" };
      return { op: "bin", binOp: "sub", a: base, b: minus };
    }
    return base;
  };
  const visit = (e: SpecExpr): SpecExpr | null => {
    switch (e.op) {
      case "lit":
        return e;
      case "param":
        return paramExpr(e.name);
      case "result": {
        if (mode !== "post") return null;
        const r = calleeSpec.returns.find((x) => x.name === e.name);
        if (r === undefined) return null;
        if (r.sort !== "u8" && r.sort !== "u32" && r.sort !== "u64") return null;
        const hb = calleeHints !== null ? calleeHints.retBindings.find((x) => x.result === e.name) : undefined;
        const loc = r.abiReg ?? hb?.loc ?? abi.retReg;
        return { op: "reg", name: loc, sort: r.sort };
      }
      case "bitnot": {
        const x = visit(e.x);
        return x === null ? null : { op: "bitnot", x };
      }
      case "not": {
        const x = visit(e.x);
        return x === null ? null : { op: "not", x };
      }
      case "zext": {
        const x = visit(e.x);
        return x === null ? null : { op: "zext", target: e.target, x };
      }
      case "trunc": {
        const x = visit(e.x);
        return x === null ? null : { op: "trunc", target: e.target, x };
      }
      case "bin": {
        const a = visit(e.a);
        const b = visit(e.b);
        return a === null || b === null ? null : { op: "bin", binOp: e.binOp, a, b };
      }
      case "cmp": {
        const a = visit(e.a);
        const b = visit(e.b);
        return a === null || b === null ? null : { op: "cmp", cmpOp: e.cmpOp, a, b };
      }
      case "and":
      case "or": {
        const args: SpecExpr[] = [];
        for (let i = 0; i < e.args.length; i++) {
          const v = visit(e.args[i] as SpecExpr);
          if (v === null) return null;
          args.push(v);
        }
        return { op: e.op, args };
      }
      case "ite": {
        const c = visit(e.cond);
        const t = visit(e.thenExpr);
        const el = visit(e.elseExpr);
        return c === null || t === null || el === null ? null : { op: "ite", cond: c, thenExpr: t, elseExpr: el };
      }
      default:
        return null;
    }
  };
  return visit(expr);
}
