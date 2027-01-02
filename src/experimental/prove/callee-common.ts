/**
 * Shared target-parameterized callee ABI helpers for `zero prove --callee` / `--callee-tail`
 * across `linux-x86_64` (SysV) and `linux-aarch64` (AAPCS64).
 */
import { decodeArm64Leaf } from "../../verify/decode-arm64.ts";
import { arm64NormalizeReg } from "../../verify/isa-arm64.ts";
import {
  arm64SubRegForSort,
  canonicalArm64RegBase,
  canonicalX64RegBase,
  subRegForSort,
  validateArm64LocForSort,
  validateRetExprObservation,
  validateX64LocForSort,
  type ProofHints,
} from "./hints.ts";
import type { ProofAssumptionEntry } from "./attestation.ts";
import type { RoutineSpec, SpecExpr, SpecParam, SpecResult, SpecSort } from "./types.ts";

export type CalleeTargetArch = "linux-x86_64" | "linux-aarch64";

/**
 * Maximum transitive `--callee` / `--callee-tail` verification nesting depth
 * (`local engineering choice`, guarded by explicit ancestor cycle detection).
 */
export const MAX_CALLEE_NESTING_DEPTH = 32;

/**
 * Merges two `assumption_ledger` arrays deterministically by `id`.
 * Never upgrades an unattested (`attested: false`) assumption to attested if both lists
 * contain the same `id`.
 */
export function mergeAssumptionLedgers(
  base: readonly ProofAssumptionEntry[],
  extra: readonly ProofAssumptionEntry[],
): ProofAssumptionEntry[] {
  const byId = new Map<string, ProofAssumptionEntry>();
  for (let i = 0; i < base.length; i++) {
    const e = base[i] as ProofAssumptionEntry;
    byId.set(e.id, e);
  }
  for (let i = 0; i < extra.length; i++) {
    const e = extra[i] as ProofAssumptionEntry;
    const prev = byId.get(e.id);
    if (prev === undefined) {
      byId.set(e.id, e);
    } else {
      byId.set(e.id, {
        id: prev.id,
        category: prev.category,
        attested: prev.attested && e.attested,
        summary: prev.summary,
      });
    }
  }
  return Array.from(byId.values()).sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
}

/**
 * Enforces strict conditional-proof isolation (`Astra R2-4`): an unconditional caller MUST
 * NEVER reuse a `CONDITIONAL_PROVED` callee summary (fails closed).
 */
export function refuseConditionalCalleeInUnconditionalCaller(
  calleeVerdict: string,
  callerIsConditional: boolean,
): { readonly ok: true } | { readonly ok: false; readonly code: string; readonly message: string } {
  if (calleeVerdict === "CONDITIONAL_PROVED" && !callerIsConditional) {
    return {
      ok: false,
      code: "prove-conditional-callee-refused",
      message: "cannot reuse a CONDITIONAL_PROVED callee summary inside an unconditional caller proof",
    };
  }
  return { ok: true };
}

export type CalleeArchAbi = {
  readonly target: CalleeTargetArch;
  readonly argRegs: readonly string[];
  readonly retRegs: readonly string[];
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
  retRegs: ["rax", "rdx"],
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
  retRegs: ["x0", "x1"],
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

function canonicalRegBaseForTarget(reg: string, target: CalleeTargetArch): string | null {
  return target === "linux-aarch64" ? canonicalArm64RegBase(reg) : canonicalX64RegBase(reg);
}

function subRegForTarget(base64: string, sort: SpecSort, target: CalleeTargetArch): string {
  return target === "linux-aarch64" ? arm64SubRegForSort(base64, sort) : subRegForSort(base64, sort);
}

function validateGprLocForTarget(loc: string, sort: SpecSort, target: CalleeTargetArch): boolean {
  return target === "linux-aarch64"
    ? validateArm64LocForSort(loc, sort, false).ok
    : validateX64LocForSort(loc, sort, false).ok;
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
  const pSort: SpecSort = p.kind === "ptr" ? "u64" : p.sort;
  const hb = hints !== null ? hints.regBindings.find((b) => b.param === paramName) : undefined;
  const abi = calleeAbiForTarget(target);
  let reg: string;
  let minusReg: string | null = null;
  if (p.abiReg !== null && p.abiReg !== undefined) {
    const cBase = canonicalRegBaseForTarget(p.abiReg, target);
    if (cBase === null) {
      return { ok: false, message: `unsupported contract parameter register '${p.abiReg}' for '${paramName}'` };
    }
    reg = subRegForTarget(cBase, pSort, target);
    if (hb !== undefined) {
      if (hb.minusReg !== undefined && hb.minusReg !== null) {
        return { ok: false, message: `parameter '${paramName}': minus_reg conflicts with contract register '${p.abiReg}'` };
      }
      if (hb.reg !== reg) {
        return { ok: false, message: `parameter '${paramName}': hint register '${hb.reg}' conflicts with contract register '${reg}'` };
      }
    }
  } else if (hb !== undefined) {
    reg = hb.reg;
    minusReg = hb.minusReg ?? null;
  } else if (idx < abi.argRegs.length) {
    reg = subRegForTarget(abi.argRegs[idx] as string, pSort, target);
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
 * `bitnot`, `zext`, `sext`, `trunc`, `cmp`, `and`, `or`, `not`, `ite`) into a caller-context
 * `SpecExpr` using the exact same parameter and result bindings (`ret_exprs`, delta
 * `ret_bindings` with `minus_param`, contract `abiReg`, and positional `ABI_RET_REGS`) that
 * the callee verifier proved.
 * Returns `null` if the expression or binding uses unsupported constructs (loads, flags,
 * stack-slot results, folds, quantifiers, etc.).
 */
export function liftPureScalarCalleeExprToCaller(
  expr: SpecExpr,
  calleeSpec: RoutineSpec,
  calleeHints: ProofHints | null,
  target: CalleeTargetArch,
  mode: "pre" | "post",
): SpecExpr | null {
  const abi = calleeAbiForTarget(target);
  const isForbiddenSpReg = (regName: string): boolean =>
    abi.retAddrSlotBytes > 0 && canonicalRegBaseForTarget(regName, target) === abi.spReg;
  const preRegExpr = (regName: string, sort: "u8" | "u16" | "u32" | "u64"): SpecExpr | null => {
    if (!validateGprLocForTarget(regName, sort, target)) return null;
    if (isForbiddenSpReg(regName)) return null;
    if (mode === "pre") {
      return { op: "reg", name: regName, sort };
    }
    const base = canonicalRegBaseForTarget(regName, target);
    if (base === null) return null;
    const preVar: SpecExpr = { op: "var", name: "__pre_" + base };
    return sort === "u64" ? preVar : { op: "trunc", target: sort, x: preVar };
  };
  const paramExpr = (name: string): SpecExpr | null => {
    const p = calleeSpec.params.find((x) => x.name === name);
    if (p === undefined || p.kind !== "int") return null;
    if (p.sort !== "u8" && p.sort !== "u16" && p.sort !== "u32" && p.sort !== "u64") return null;
    const b = resolveParamRegBindingForTarget(calleeSpec, calleeHints, name, target);
    if (!b.ok) return null;
    const base = preRegExpr(b.reg, p.sort);
    if (base === null) return null;
    if (b.minusReg !== null) {
      if (p.sort !== "u64") return null;
      const minus = preRegExpr(b.minusReg, "u64");
      if (minus === null) return null;
      return { op: "bin", binOp: "sub", a: base, b: minus };
    }
    return base;
  };
  const visit = (e: SpecExpr, allowResult: boolean): SpecExpr | null => {
    switch (e.op) {
      case "lit":
        return e;
      case "param":
        return paramExpr(e.name);
      case "reg": {
        // Appears inside `ret_exprs`: refers to the callee's post-call register.
        // Refuse stack-pointer registers on targets with a return-address slot (x86-64 `rsp`),
        // since callee pre-RET `rsp` differs from caller post-CALL `rsp` by `retAddrSlotBytes`.
        if (mode !== "post" || allowResult) return null;
        if (e.sort !== "u8" && e.sort !== "u16" && e.sort !== "u32" && e.sort !== "u64") return null;
        if (!validateGprLocForTarget(e.name, e.sort, target)) return null;
        if (isForbiddenSpReg(e.name)) return null;
        return { op: "reg", name: e.name, sort: e.sort };
      }
      case "entry_reg": {
        // Appears inside `ret_exprs`: refers to the callee's entry register.
        if (mode !== "post" || allowResult) return null;
        if (e.sort !== "u8" && e.sort !== "u16" && e.sort !== "u32" && e.sort !== "u64") return null;
        return preRegExpr(e.name, e.sort);
      }
      case "result": {
        if (mode !== "post" || !allowResult) return null;
        const rIdx = calleeSpec.returns.findIndex((x) => x.name === e.name);
        if (rIdx < 0) return null;
        const r = calleeSpec.returns[rIdx] as SpecResult;
        if (r.sort !== "u8" && r.sort !== "u16" && r.sort !== "u32" && r.sort !== "u64") return null;
        const re =
          calleeHints !== null && calleeHints.retExprs !== undefined
            ? calleeHints.retExprs.find((x) => x.result === e.name)
            : undefined;
        const hb = calleeHints !== null ? calleeHints.retBindings.find((x) => x.result === e.name) : undefined;
        if (re !== undefined) {
          if (r.abiReg !== undefined || hb !== undefined) return null;
          if (!validateRetExprObservation(re.expr).ok) return null;
          return visit(re.expr, false);
        }
        if (r.abiReg !== undefined) {
          if (hb !== undefined && hb.minusParam !== undefined && hb.minusParam !== null) return null;
          const cBase = canonicalRegBaseForTarget(r.abiReg, target);
          if (cBase === null) return null;
          const expectedLoc = subRegForTarget(cBase, r.sort, target);
          if (hb !== undefined && hb.loc !== expectedLoc) return null;
          if (!validateGprLocForTarget(expectedLoc, r.sort, target)) return null;
          if (isForbiddenSpReg(expectedLoc)) return null;
          return { op: "reg", name: expectedLoc, sort: r.sort };
        }
        if (hb !== undefined) {
          if (!validateGprLocForTarget(hb.loc, r.sort, target)) return null;
          if (isForbiddenSpReg(hb.loc)) return null;
          const regExpr: SpecExpr = { op: "reg", name: hb.loc, sort: r.sort };
          if (hb.minusParam !== undefined && hb.minusParam !== null) {
            if (r.sort !== "u64") return null;
            const mp = paramExpr(hb.minusParam);
            if (mp === null) return null;
            return { op: "bin", binOp: "sub", a: regExpr, b: mp };
          }
          return regExpr;
        }
        if (rIdx < abi.retRegs.length) {
          const chosenLoc = subRegForTarget(abi.retRegs[rIdx] as string, r.sort, target);
          if (!validateGprLocForTarget(chosenLoc, r.sort, target)) return null;
          if (isForbiddenSpReg(chosenLoc)) return null;
          return { op: "reg", name: chosenLoc, sort: r.sort };
        }
        return null;
      }
      case "bitnot": {
        const x = visit(e.x, allowResult);
        return x === null ? null : { op: "bitnot", x };
      }
      case "not": {
        const x = visit(e.x, allowResult);
        return x === null ? null : { op: "not", x };
      }
      case "zext": {
        const x = visit(e.x, allowResult);
        return x === null ? null : { op: "zext", target: e.target, x };
      }
      case "sext": {
        const x = visit(e.x, allowResult);
        return x === null ? null : { op: "sext", target: e.target, x };
      }
      case "trunc": {
        const x = visit(e.x, allowResult);
        return x === null ? null : { op: "trunc", target: e.target, x };
      }
      case "bin": {
        const a = visit(e.a, allowResult);
        const b = visit(e.b, allowResult);
        return a === null || b === null ? null : { op: "bin", binOp: e.binOp, a, b };
      }
      case "cmp": {
        const a = visit(e.a, allowResult);
        const b = visit(e.b, allowResult);
        return a === null || b === null ? null : { op: "cmp", cmpOp: e.cmpOp, a, b };
      }
      case "and":
      case "or": {
        const args: SpecExpr[] = [];
        for (let i = 0; i < e.args.length; i++) {
          const v = visit(e.args[i] as SpecExpr, allowResult);
          if (v === null) return null;
          args.push(v);
        }
        return { op: e.op, args };
      }
      case "ite": {
        const c = visit(e.cond, allowResult);
        const t = visit(e.thenExpr, allowResult);
        const el = visit(e.elseExpr, allowResult);
        return c === null || t === null || el === null ? null : { op: "ite", cond: c, thenExpr: t, elseExpr: el };
      }
      default:
        return null;
    }
  };
  return visit(expr, true);
}
