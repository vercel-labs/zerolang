/**
 * Closed-JSON parser for per-architecture proof hints (`zerolang-proof-hints-v1`).
 *
 * Keeps `spec.json` portable and register-free while giving the x86-64 SMT prover
 * ABI register/flag bindings and loop invariants with termination ranking measures.
 * Uses `src/catalog/json.ts` (strict duplicate-key rejection, zero `JSON.parse`).
 */

import { parseJson, type JsonValue } from "../../catalog/json.ts";
import { parseExprForHints } from "./schema.ts";
import type { RoutineSpec, SpecExpr, SpecSort } from "./types.ts";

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

export type RetExprBinding = {
  result: string;
  expr: SpecExpr;
};

export type VecSplatHint = {
  reg: string;
  byteExpr: SpecExpr;
};

/** Bind a 16-byte lookup table parameter repeated across every 128-bit lane of a vector register (`vpshufb` Teddy LUTs). */
export type VecLut16Hint = {
  reg: string;
  ptrParam: string;
};

export type StackU8Assume = {
  disp: number;
  expr: SpecExpr;
};

/** Verified callee summary bound to a relative call or tail-call branch offset. */
export type CalleeSummaryHint = {
  target: number;
  tailCall: boolean;
  clobbers: string[];
  requires: SpecExpr[];
  ensures: SpecExpr[];
};

export type ProofHints = {
  schema: "zerolang-proof-hints-v1";
  target: "linux-x86_64";
  regBindings: RegBinding[];
  retBindings: RetBinding[];
  retExprs?: RetExprBinding[];
  entryAssumes?: SpecExpr[];
  vecSplats?: VecSplatHint[];
  vecLut16s?: VecLut16Hint[];
  stackU8Assumes?: StackU8Assume[];
  stackBytes?: number;
  exitOffsets?: number[];
  calleeSummaries?: CalleeSummaryHint[];
  invariants: HintInvariant[];
};

export type HintsParseResult =
  | { ok: true; hints: ProofHints }
  | { ok: false; code: string; message: string };

const ALLOWED_ROOT_KEYS: readonly string[] = [
  "schema",
  "target",
  "reg_bindings",
  "ret_bindings",
  "ret_exprs",
  "entry_assumes",
  "vec_splats",
  "vec_lut16",
  "stack_u8_assumes",
  "stack_bytes",
  "exit_offsets",
  "callee_summaries",
  "invariants",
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

export function parseVecRegIndex(name: string): number {
  let numStr = "";
  if (name.startsWith("xmm") || name.startsWith("ymm") || name.startsWith("zmm")) {
    numStr = name.slice(3);
  } else {
    return -1;
  }
  if (numStr.length === 0 || numStr.length > 2) return -1;
  for (let i = 0; i < numStr.length; i++) {
    const c = numStr.charCodeAt(i);
    if (c < 0x30 || c > 0x39) return -1;
  }
  const n = Number(numStr);
  return n >= 0 && n <= 31 ? n : -1;
}

/** Map any supported 64/32/16/8-bit x86-64 GPR spelling to its canonical 64-bit architectural base. */
export function canonicalX64RegBase(name: string): string | null {
  switch (name) {
    case "rax": case "eax": case "ax": case "al": case "ah": return "rax";
    case "rbx": case "ebx": case "bx": case "bl": case "bh": return "rbx";
    case "rcx": case "ecx": case "cx": case "cl": case "ch": return "rcx";
    case "rdx": case "edx": case "dx": case "dl": case "dh": return "rdx";
    case "rsi": case "esi": case "si": case "sil": return "rsi";
    case "rdi": case "edi": case "di": case "dil": return "rdi";
    case "rbp": case "ebp": case "bp": case "bpl": return "rbp";
    case "rsp": case "esp": case "sp": case "spl": return "rsp";
    case "r8": case "r8d": case "r8w": case "r8b": return "r8";
    case "r9": case "r9d": case "r9w": case "r9b": return "r9";
    case "r10": case "r10d": case "r10w": case "r10b": return "r10";
    case "r11": case "r11d": case "r11w": case "r11b": return "r11";
    case "r12": case "r12d": case "r12w": case "r12b": return "r12";
    case "r13": case "r13d": case "r13w": case "r13b": return "r13";
    case "r14": case "r14d": case "r14w": case "r14b": return "r14";
    case "r15": case "r15d": case "r15w": case "r15b": return "r15";
    default: return null;
  }
}

/** Exact ABI subregister spelling of a 64-bit architectural base for a given spec sort. */
export function subRegForSort(base64: string, sort: SpecSort): string {
  if (sort === "u8") {
    if (base64 === "rax") return "al";
    if (base64 === "rbx") return "bl";
    if (base64 === "rcx") return "cl";
    if (base64 === "rdx") return "dl";
    if (base64 === "rsi") return "sil";
    if (base64 === "rdi") return "dil";
    if (base64 === "rbp") return "bpl";
    if (base64 === "rsp") return "spl";
    return base64 + "b";
  }
  if (sort === "u32") {
    if (base64 === "rax") return "eax";
    if (base64 === "rbx") return "ebx";
    if (base64 === "rcx") return "ecx";
    if (base64 === "rdx") return "edx";
    if (base64 === "rsi") return "esi";
    if (base64 === "rdi") return "edi";
    if (base64 === "rbp") return "ebp";
    if (base64 === "rsp") return "esp";
    return base64 + "d";
  }
  return base64;
}

/**
 * Validate that an x86-64 register or flag location matches a spec sort exactly
 * (both bit-width and low-byte subregister spelling; flags are allowed only for `bool` when `allowFlags` is true).
 */
export function validateX64LocForSort(
  loc: string,
  sort: SpecSort,
  allowFlags: boolean,
): { ok: true; key: string } | { ok: false; message: string } {
  if (sort === "bool") {
    if (allowFlags && isValidX64Flag(loc)) {
      return { ok: true, key: "flag:" + loc };
    }
    return {
      ok: false,
      message: allowFlags
        ? `sort 'bool' requires an x86-64 flag (cf, zf, sf, of), got '${loc}'`
        : `sort 'bool' cannot bind to register '${loc}'`,
    };
  }
  if (sort !== "u8" && sort !== "u32" && sort !== "u64") {
    return { ok: false, message: `unsupported x86-64 binding sort '${sort}'` };
  }
  if (isValidX64Flag(loc)) {
    return { ok: false, message: `sort '${sort}' requires an x86-64 GPR, not flag '${loc}'` };
  }
  const base = canonicalX64RegBase(loc);
  if (!isValidX64Reg(loc) || base === null) {
    return { ok: false, message: `'${loc}' is not a valid x86-64 GPR` };
  }
  const expected = subRegForSort(base, sort);
  if (loc !== expected) {
    return {
      ok: false,
      message: `register '${loc}' does not match sort '${sort}' (expected '${expected}' for '${base}')`,
    };
  }
  return { ok: true, key: "reg:" + base };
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

function parseSignedOffset(v: JsonValue | null): number | null {
  if (v === null) return null;
  if (v.kind === "num") {
    return Number.isInteger(v.value) && Math.abs(v.value) <= 0x7fffffff ? v.value : null;
  }
  if (v.kind === "str") {
    let s = v.value.trim();
    let neg = false;
    if (s.startsWith("-")) {
      neg = true;
      s = s.slice(1);
    }
    if (s.startsWith("0x") || s.startsWith("0X")) {
      const hex = s.slice(2);
      if (hex.length === 0 || hex.length > 8) return null;
      let acc = 0;
      for (let i = 0; i < hex.length; i++) {
        const c = hex.charCodeAt(i);
        let d = -1;
        if (c >= 0x30 && c <= 0x39) d = c - 0x30;
        else if (c >= 0x61 && c <= 0x66) d = c - 0x61 + 10;
        else if (c >= 0x41 && c <= 0x46) d = c - 0x41 + 10;
        else return null;
        acc = acc * 16 + d;
      }
      return neg ? -acc : acc;
    }
    const n = Number(v.value.trim());
    return Number.isInteger(n) && Math.abs(n) <= 0x7fffffff ? n : null;
  }
  return null;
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
    const seenParamBase = new Map<string, string>();
    for (let i = 0; i < rb.keys.length; i++) {
      const pname = rb.keys[i] as string;
      const rval = asString(rb.values[i] as JsonValue);
      if (!hasParam(spec, pname)) {
        return { ok: false, code: "hints-unknown-param", message: `reg_bindings names undeclared param '${pname}'` };
      }
      if (rval === null || !isValidX64Reg(rval)) {
        return { ok: false, code: "hints-invalid-reg", message: `reg_bindings['${pname}'] must be a valid x86-64 GPR` };
      }
      const base = canonicalX64RegBase(rval);
      if (base === null) {
        return { ok: false, code: "hints-invalid-reg", message: `reg_bindings['${pname}'] must be a valid x86-64 GPR` };
      }
      const prev = seenParamBase.get(base);
      if (prev !== undefined) {
        return {
          ok: false,
          code: "hints-duplicate-reg",
          message: `reg_bindings maps both '${prev}' and '${pname}' to architectural register '${base}'`,
        };
      }
      for (let j = 0; j < spec.params.length; j++) {
        const sp = spec.params[j] as RoutineSpec["params"][number];
        if (sp.name !== pname) continue;
        const pSort: SpecSort = sp.kind === "int" ? sp.sort : "u64";
        if (sp.abiReg !== undefined) {
          const cBase = canonicalX64RegBase(sp.abiReg);
          const expectedReg = cBase !== null ? subRegForSort(cBase, pSort) : null;
          if (expectedReg !== null && rval !== expectedReg) {
            return {
              ok: false,
              code: "hints-contract-mismatch",
              message: `reg_bindings['${pname}'] = '${rval}' conflicts with contract register '${expectedReg}' (from '${sp.abiReg}')`,
            };
          }
        }
        const sortCheck = validateX64LocForSort(rval, pSort, false);
        if (!sortCheck.ok) {
          return {
            ok: false,
            code: "hints-reg-sort-mismatch",
            message: `reg_bindings['${pname}']: ${sortCheck.message}`,
          };
        }
        break;
      }
      seenParamBase.set(base, pname);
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
    const seenRetLoc = new Map<string, string>();
    for (let i = 0; i < retObj.keys.length; i++) {
      const rname = retObj.keys[i] as string;
      const lval = asString(retObj.values[i] as JsonValue);
      if (!hasReturn(spec, rname)) {
        return { ok: false, code: "hints-unknown-result", message: `ret_bindings names undeclared result '${rname}'` };
      }
      if (lval === null || (!isValidX64Reg(lval) && !isValidX64Flag(lval))) {
        return { ok: false, code: "hints-invalid-reg", message: `ret_bindings['${rname}'] must be a valid x86-64 register or flag` };
      }
      const locKey = isValidX64Flag(lval) ? "flag:" + lval : "reg:" + (canonicalX64RegBase(lval) ?? lval);
      const prevRet = seenRetLoc.get(locKey);
      if (prevRet !== undefined) {
        return {
          ok: false,
          code: "hints-duplicate-reg",
          message: `ret_bindings maps both '${prevRet}' and '${rname}' to '${lval}'`,
        };
      }
      for (let j = 0; j < spec.returns.length; j++) {
        const sr = spec.returns[j] as RoutineSpec["returns"][number];
        if (sr.name !== rname) continue;
        if (sr.abiReg !== undefined) {
          const cBase = canonicalX64RegBase(sr.abiReg);
          const expectedLoc = cBase !== null ? subRegForSort(cBase, sr.sort) : null;
          if (expectedLoc !== null && lval !== expectedLoc) {
            return {
              ok: false,
              code: "hints-contract-mismatch",
              message: `ret_bindings['${rname}'] = '${lval}' conflicts with contract register '${expectedLoc}' (from '${sr.abiReg}')`,
            };
          }
        }
        const sortCheck = validateX64LocForSort(lval, sr.sort, true);
        if (!sortCheck.ok) {
          return {
            ok: false,
            code: "hints-reg-sort-mismatch",
            message: `ret_bindings['${rname}']: ${sortCheck.message}`,
          };
        }
        break;
      }
      seenRetLoc.set(locKey, rname);
      retBindings.push({ result: rname, loc: lval });
    }
  }

  const retExprs: RetExprBinding[] = [];
  const rawRetExprs = objGet(root, "ret_exprs");
  if (rawRetExprs !== null) {
    const reObj = asObj(rawRetExprs);
    if (reObj === null) {
      return { ok: false, code: "hints-invalid", message: "ret_exprs must be an object" };
    }
    for (let i = 0; i < reObj.keys.length; i++) {
      const rname = reObj.keys[i] as string;
      let expectedSort: "u8" | "u32" | "u64" | "u65" | "bool" | null = null;
      for (let j = 0; j < spec.returns.length; j++) {
        if ((spec.returns[j] as RoutineSpec["returns"][number]).name === rname) {
          expectedSort = (spec.returns[j] as RoutineSpec["returns"][number]).sort;
          break;
        }
      }
      if (expectedSort === null) {
        return { ok: false, code: "hints-unknown-result", message: `ret_exprs names undeclared result '${rname}'` };
      }
      const parsed = parseExprForHints(reObj.values[i] as JsonValue, spec, expectedSort);
      if (!parsed.ok) {
        return { ok: false, code: parsed.code, message: `ret_exprs['${rname}']: ${parsed.message}` };
      }
      retExprs.push({ result: rname, expr: parsed.expr });
    }
  }

  const entryAssumes: SpecExpr[] = [];
  const rawEntryAssumes = objGet(root, "entry_assumes");
  if (rawEntryAssumes !== null) {
    if (rawEntryAssumes.kind !== "arr") {
      return { ok: false, code: "hints-invalid", message: "entry_assumes must be an array" };
    }
    for (let i = 0; i < rawEntryAssumes.items.length; i++) {
      const parsed = parseExprForHints(rawEntryAssumes.items[i] as JsonValue, spec, "bool");
      if (!parsed.ok) {
        return { ok: false, code: parsed.code, message: `entry_assumes[${String(i)}]: ${parsed.message}` };
      }
      entryAssumes.push(parsed.expr);
    }
  }

  const vecSplats: VecSplatHint[] = [];
  const rawVecSplats = objGet(root, "vec_splats");
  if (rawVecSplats !== null) {
    const vsObj = asObj(rawVecSplats);
    if (vsObj === null) {
      return { ok: false, code: "hints-invalid", message: "vec_splats must be an object" };
    }
    for (let i = 0; i < vsObj.keys.length; i++) {
      const vreg = vsObj.keys[i] as string;
      if (parseVecRegIndex(vreg) < 0) {
        return { ok: false, code: "hints-invalid-reg", message: `vec_splats key '${vreg}' must be an xmm/ymm/zmm register (0..31)` };
      }
      const parsed = parseExprForHints(vsObj.values[i] as JsonValue, spec, "u8");
      if (!parsed.ok) {
        return { ok: false, code: parsed.code, message: `vec_splats['${vreg}']: ${parsed.message}` };
      }
      vecSplats.push({ reg: vreg, byteExpr: parsed.expr });
    }
  }

  const vecLut16s: VecLut16Hint[] = [];
  const rawLut16 = objGet(root, "vec_lut16");
  if (rawLut16 !== null) {
    const obj = asObj(rawLut16);
    if (obj === null) return { ok: false, code: "hints-invalid", message: "vec_lut16 must be an object mapping vec reg -> ptr param" };
    for (let i = 0; i < obj.keys.length; i++) {
      const reg = obj.keys[i] as string;
      const ptrParam = asString(obj.values[i] as JsonValue);
      if (parseVecRegIndex(reg) < 0) return { ok: false, code: "hints-invalid", message: `vec_lut16 key '${reg}' must be an xmm/ymm/zmm register` };
      if (ptrParam === null || !hasParam(spec, ptrParam)) {
        return { ok: false, code: "hints-unknown-param", message: `vec_lut16['${reg}'] names undeclared param '${String(ptrParam)}'` };
      }
      vecLut16s.push({ reg, ptrParam });
    }
  }

  const stackU8Assumes: StackU8Assume[] = [];
  const rawStackAssumes = objGet(root, "stack_u8_assumes");
  if (rawStackAssumes !== null) {
    if (rawStackAssumes.kind !== "arr") {
      return { ok: false, code: "hints-invalid", message: "stack_u8_assumes must be an array" };
    }
    for (let i = 0; i < rawStackAssumes.items.length; i++) {
      const item = asObj(rawStackAssumes.items[i] as JsonValue);
      if (item === null) {
        return { ok: false, code: "hints-invalid", message: `stack_u8_assumes[${String(i)}] must be an object` };
      }
      const su = findUnknownKey(item, ["disp", "expr"]);
      if (su !== null) {
        return { ok: false, code: "hints-unknown-key", message: `unknown key '${su}' in stack_u8_assumes[${String(i)}]` };
      }
      const dispVal = objGet(item, "disp");
      if (dispVal === null || dispVal.kind !== "num" || !Number.isInteger(dispVal.value) || dispVal.value < -4096 || dispVal.value > 4096) {
        return { ok: false, code: "hints-invalid", message: `stack_u8_assumes[${String(i)}].disp must be an integer in [-4096, 4096]` };
      }
      const exprVal = objGet(item, "expr");
      if (exprVal === null) {
        return { ok: false, code: "hints-invalid", message: `stack_u8_assumes[${String(i)}] missing 'expr'` };
      }
      const parsed = parseExprForHints(exprVal, spec, "u8");
      if (!parsed.ok) {
        return { ok: false, code: parsed.code, message: `stack_u8_assumes[${String(i)}].expr: ${parsed.message}` };
      }
      stackU8Assumes.push({ disp: dispVal.value, expr: parsed.expr });
    }
  }

  let stackBytes = 0;
  const stackBytesRaw = objGet(root, "stack_bytes");
  if (stackBytesRaw !== null) {
    if (stackBytesRaw.kind !== "num" || !Number.isInteger(stackBytesRaw.value) || stackBytesRaw.value < 0 || stackBytesRaw.value > 65536) {
      return { ok: false, code: "hints-invalid", message: "stack_bytes must be an integer in [0, 65536]" };
    }
    stackBytes = stackBytesRaw.value;
  }

  const exitOffsets: number[] = [];
  const rawExits = objGet(root, "exit_offsets");
  if (rawExits !== null) {
    if (rawExits.kind !== "arr") {
      return { ok: false, code: "hints-invalid", message: "exit_offsets must be an array" };
    }
    for (let i = 0; i < rawExits.items.length; i++) {
      const off = parseSignedOffset(rawExits.items[i] as JsonValue);
      if (off === null) {
        return { ok: false, code: "hints-invalid", message: `exit_offsets[${String(i)}] must be a signed int or 0x hex` };
      }
      exitOffsets.push(off);
    }
  }

  const calleeSummaries: CalleeSummaryHint[] = [];
  const rawCallees = objGet(root, "callee_summaries");
  if (rawCallees !== null) {
    if (rawCallees.kind !== "arr") {
      return { ok: false, code: "hints-invalid", message: "callee_summaries must be an array" };
    }
    for (let i = 0; i < rawCallees.items.length; i++) {
      const item = asObj(rawCallees.items[i] as JsonValue);
      if (item === null) return { ok: false, code: "hints-invalid", message: `callee_summaries[${String(i)}] must be an object` };
      const target = parseSignedOffset(objGet(item, "target"));
      if (target === null) return { ok: false, code: "hints-invalid", message: `callee_summaries[${String(i)}].target must be a signed offset` };
      const tcVal = objGet(item, "tail_call");
      const tailCall = tcVal !== null && tcVal.kind === "bool" ? tcVal.value : false;
      const clobbers: string[] = [];
      const clVal = objGet(item, "clobbers");
      if (clVal !== null) {
        if (clVal.kind !== "arr") return { ok: false, code: "hints-invalid", message: `callee_summaries[${String(i)}].clobbers must be an array` };
        for (let j = 0; j < clVal.items.length; j++) {
          const r = asString(clVal.items[j] as JsonValue);
          if (r === null || (!isValidX64Reg(r) && r !== "mem")) {
            return { ok: false, code: "hints-invalid", message: `callee_summaries[${String(i)}].clobbers[${String(j)}] must be a valid GPR or 'mem'` };
          }
          clobbers.push(r);
        }
      }
      const requires: SpecExpr[] = [];
      const rqVal = objGet(item, "requires");
      if (rqVal !== null) {
        if (rqVal.kind !== "arr") return { ok: false, code: "hints-invalid", message: `callee_summaries[${String(i)}].requires must be an array` };
        for (let j = 0; j < rqVal.items.length; j++) {
          const er = parseExprForHints(rqVal.items[j] as JsonValue, spec, "bool");
          if (!er.ok) return er;
          requires.push(er.expr);
        }
      }
      const ensures: SpecExpr[] = [];
      const enVal = objGet(item, "ensures");
      if (enVal !== null) {
        if (enVal.kind !== "arr") return { ok: false, code: "hints-invalid", message: `callee_summaries[${String(i)}].ensures must be an array` };
        for (let j = 0; j < enVal.items.length; j++) {
          const er = parseExprForHints(enVal.items[j] as JsonValue, spec, "bool");
          if (!er.ok) return er;
          ensures.push(er.expr);
        }
      }
      calleeSummaries.push({ target, tailCall, clobbers, requires, ensures });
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
      retExprs,
      entryAssumes,
      vecSplats,
      vecLut16s,
      stackU8Assumes,
      stackBytes,
      exitOffsets,
      calleeSummaries,
      invariants,
    },
  };
}
