/**
 * Closed-JSON parser for per-architecture proof hints (`zerolang-proof-hints-v1`).
 *
 * Keeps `spec.json` portable and register-free while giving the x86-64 SMT prover
 * ABI register/flag bindings and loop invariants with termination ranking measures.
 * Uses `src/catalog/json.ts` (strict duplicate-key rejection, zero `JSON.parse`).
 */

import { parseJson, type JsonValue } from "../../catalog/json.ts";
import { parseExprForHints } from "./schema.ts";
import type { RoutineSpec, SpecExpr } from "./types.ts";

export const HINTS_SCHEMA = "zerolang-proof-hints-v1";
export const MAX_CUTPOINTS = 64;

export type RegBinding = {
  param: string;
  reg: string;
};

export type RetBinding = {
  result: string;
  loc: string;
};

export type HintInvariant = {
  label: string | null;
  offset: number;
  expr: SpecExpr;
  ranking: SpecExpr | null;
};

export type ProofHints = {
  schema: "zerolang-proof-hints-v1";
  target: "linux-x86_64";
  regBindings: RegBinding[];
  retBindings: RetBinding[];
  invariants: HintInvariant[];
};

export type HintsParseResult =
  | { ok: true; hints: ProofHints }
  | { ok: false; code: string; message: string };

const ALLOWED_ROOT_KEYS: readonly string[] = [
  "schema", "target", "reg_bindings", "ret_bindings", "invariants",
];

const ALLOWED_INV_KEYS: readonly string[] = [
  "label", "offset", "expr", "ranking",
];

const VALID_X64_REGS: readonly string[] = [
  "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
  "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
  "eax", "ebx", "ecx", "edx", "esi", "edi", "ebp", "esp",
  "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d",
  "ax", "bx", "cx", "dx", "si", "di", "bp", "sp",
  "al", "bl", "cl", "dl", "sil", "dil", "bpl", "spl",
  "ah", "bh", "ch", "dh",
  "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b",
];

const VALID_X64_FLAGS: readonly string[] = ["cf", "zf", "sf", "of"];

export function isValidX64Reg(name: string): boolean {
  return VALID_X64_REGS.indexOf(name) >= 0;
}

export function isValidX64Flag(name: string): boolean {
  return VALID_X64_FLAGS.indexOf(name) >= 0;
}

type JsonObj = { kind: "obj"; keys: string[]; values: JsonValue[] };

function asObj(v: JsonValue): JsonObj | null {
  return v.kind === "obj" ? v : null;
}

function asString(v: JsonValue | null): string | null {
  return v !== null && v.kind === "str" ? v.value : null;
}

function objGet(obj: JsonObj, key: string): JsonValue | null {
  for (let i = 0; i < obj.keys.length; i++) {
    if (obj.keys[i] === key) return obj.values[i] as JsonValue;
  }
  return null;
}

function findUnknownKey(obj: JsonObj, allowed: readonly string[]): string | null {
  for (let i = 0; i < obj.keys.length; i++) {
    const k = obj.keys[i] as string;
    if (allowed.indexOf(k) < 0) return k;
  }
  return null;
}

function parseOffset(v: JsonValue | null): number | null {
  if (v === null) return null;
  if (v.kind === "num") {
    if (!Number.isInteger(v.value) || v.value < 0 || v.value > 0x100_0000) return null;
    return v.value;
  }
  if (v.kind === "str") {
    const s = v.value.trim();
    if (!/^0x[0-9a-fA-F]+$/.test(s)) return null;
    const n = parseInt(s.slice(2), 16);
    if (!Number.isSafeInteger(n) || n < 0 || n > 0x100_0000) return null;
    return n;
  }
  return null;
}

function hasParam(spec: RoutineSpec, name: string): boolean {
  for (let i = 0; i < spec.params.length; i++) {
    if ((spec.params[i] as RoutineSpec["params"][number]).name === name) return true;
  }
  return false;
}

function hasReturn(spec: RoutineSpec, name: string): boolean {
  for (let i = 0; i < spec.returns.length; i++) {
    if ((spec.returns[i] as RoutineSpec["returns"][number]).name === name) return true;
  }
  return false;
}

export function parseProofHints(text: string, spec: RoutineSpec): HintsParseResult {
  const parsed = parseJson(text);
  if (!parsed.ok) {
    return { ok: false, code: "hints-json-invalid", message: parsed.message };
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return { ok: false, code: "hints-invalid", message: "proof hints root must be a JSON object" };
  }
  const unk = findUnknownKey(root, ALLOWED_ROOT_KEYS);
  if (unk !== null) {
    return { ok: false, code: "hints-unknown-key", message: `unknown proof hints key '${unk}'` };
  }
  if (asString(objGet(root, "schema")) !== HINTS_SCHEMA) {
    return { ok: false, code: "hints-schema-mismatch", message: `proof hints schema must be '${HINTS_SCHEMA}'` };
  }
  if (asString(objGet(root, "target")) !== "linux-x86_64") {
    return { ok: false, code: "hints-unsupported-target", message: "proof hints target must be 'linux-x86_64'" };
  }

  const regBindings: RegBinding[] = [];
  const rawRegBindings = objGet(root, "reg_bindings");
  if (rawRegBindings !== null) {
    const rb = asObj(rawRegBindings);
    if (rb === null) {
      return { ok: false, code: "hints-invalid", message: "reg_bindings must be an object" };
    }
    for (let i = 0; i < rb.keys.length; i++) {
      const pname = rb.keys[i] as string;
      const rval = asString(rb.values[i] as JsonValue);
      if (!hasParam(spec, pname)) {
        return { ok: false, code: "hints-unknown-param", message: `reg_bindings names undeclared param '${pname}'` };
      }
      if (rval === null || !isValidX64Reg(rval)) {
        return { ok: false, code: "hints-invalid-reg", message: `reg_bindings['${pname}'] must be a valid x86-64 GPR` };
      }
      regBindings.push({ param: pname, reg: rval });
    }
  }

  const retBindings: RetBinding[] = [];
  const rawRetBindings = objGet(root, "ret_bindings");
  if (rawRetBindings !== null) {
    const retObj = asObj(rawRetBindings);
    if (retObj === null) {
      return { ok: false, code: "hints-invalid", message: "ret_bindings must be an object" };
    }
    for (let i = 0; i < retObj.keys.length; i++) {
      const rname = retObj.keys[i] as string;
      const lval = asString(retObj.values[i] as JsonValue);
      if (!hasReturn(spec, rname)) {
        return { ok: false, code: "hints-unknown-result", message: `ret_bindings names undeclared result '${rname}'` };
      }
      if (lval === null || (!isValidX64Reg(lval) && !isValidX64Flag(lval))) {
        return { ok: false, code: "hints-invalid-reg", message: `ret_bindings['${rname}'] must be a valid x86-64 register or flag` };
      }
      retBindings.push({ result: rname, loc: lval });
    }
  }

  const invariants: HintInvariant[] = [];
  const rawInvs = objGet(root, "invariants");
  if (rawInvs !== null) {
    if (rawInvs.kind !== "arr") {
      return { ok: false, code: "hints-invalid", message: "invariants must be an array" };
    }
    if (rawInvs.items.length > MAX_CUTPOINTS) {
      return { ok: false, code: "hints-invalid", message: `invariants count (${String(rawInvs.items.length)}) exceeds cap of ${String(MAX_CUTPOINTS)}` };
    }
    const seenOffsets = new Set<number>();
    for (let i = 0; i < rawInvs.items.length; i++) {
      const item = asObj(rawInvs.items[i] as JsonValue);
      if (item === null) {
        return { ok: false, code: "hints-invalid", message: `invariants[${String(i)}] must be an object` };
      }
      const iu = findUnknownKey(item, ALLOWED_INV_KEYS);
      if (iu !== null) {
        return { ok: false, code: "hints-unknown-key", message: `unknown key '${iu}' in invariants[${String(i)}]` };
      }
      const off = parseOffset(objGet(item, "offset"));
      if (off === null) {
        return { ok: false, code: "hints-invalid", message: `invariants[${String(i)}].offset must be a non-negative int or 0x hex` };
      }
      if (seenOffsets.has(off)) {
        return { ok: false, code: "hints-invalid", message: `duplicate invariant offset 0x${off.toString(16)}` };
      }
      seenOffsets.add(off);
      let label: string | null = null;
      const rawLabel = objGet(item, "label");
      if (rawLabel !== null && rawLabel.kind !== "null") {
        const ls = asString(rawLabel);
        if (ls === null || ls.length === 0) {
          return { ok: false, code: "hints-invalid", message: `invariants[${String(i)}].label must be a non-empty string` };
        }
        label = ls;
      }
      const rawExpr = objGet(item, "expr");
      if (rawExpr === null) {
        return { ok: false, code: "hints-invalid", message: `invariants[${String(i)}] missing 'expr'` };
      }
      const exprRes = parseExprForHints(rawExpr, spec, "bool");
      if (!exprRes.ok) {
        return { ok: false, code: exprRes.code, message: `invariants[${String(i)}].expr: ${exprRes.message}` };
      }
      let ranking: SpecExpr | null = null;
      const rawRank = objGet(item, "ranking");
      if (rawRank !== null && rawRank.kind !== "null") {
        const rRes = parseExprForHints(rawRank, spec, "u64");
        if (!rRes.ok) {
          return { ok: false, code: rRes.code, message: `invariants[${String(i)}].ranking: ${rRes.message}` };
        }
        ranking = rRes.expr;
      }
      invariants.push({ label, offset: off, expr: exprRes.expr, ranking });
    }
  }

  return {
    ok: true,
    hints: {
      schema: HINTS_SCHEMA,
      target: "linux-x86_64",
      regBindings,
      retBindings,
      invariants,
    },
  };
}
