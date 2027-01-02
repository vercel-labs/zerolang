/**
 * Closed-JSON parser, static sort checker, and `contract.json` importer for
 * `zerolang-spec-v1`.
 *
 * Uses `src/catalog/json.ts` exclusively so duplicate keys, unknown fields, and
 * oversized inputs fail closed and compile statically under `scriptc --strict`.
 */
import { PROVE_CT_MODEL_IDS, isProofTarget } from "../../arch/targets.ts";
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
import { validateContract, type ContractParam, type ContractReturn, type RoutineContract, type SpanExpr } from "../../catalog/schema.ts";
import { parseProfileSpec } from "../../verify/isa-policy.ts";
import { LEAF_PROFILE } from "../../verify/isa-profile.ts";
import { f32BitsFromNumber, f64BitsFromNumber, type FpRoundingMode } from "./fp-ieee.ts";
import type { FpEnvAssumption, FpEnvRegister } from "./fp-smt.ts";
import {
  MAX_SPEC_DEPTH,
  PROOF_RECEIPT_LEGACY_SCHEMA,
  PROOF_RECEIPT_SCHEMA,
  SPEC_SCHEMA,
  foldElemSort,
  foldMemKind,
  type RoutineSpec,
  type SpecBinaryOp,
  type SpecFpBinOp,
  type SpecFpCmpOp,
  type SpecFpPredOp,
  type SpecFpUnOp,
  type SpecByteSpanRef,
  type SpecCmpOp,
  type SpecExpr,
  type SpecFold,
  type SpecFoldElem,
  type SpecFrameRegion,
  type SpecIntParamSort,
  type SpecLet,
  type SpecLoadSort,
  type SpecParam,
  type SpecParseResult,
  type SpecRegSort,
  type SpecResult,
  type SpecSecretClassification,
  type SpecSecretEraseMemory,
  type SpecSecretOutput,
  type SpecSecretParam,
  type SpecSecretReturn,
  type SpecSecretScope,
  type SpecSecrets,
  type SpecSort,
  type SpecSpanExpr,
  type U65,
} from "./types.ts";

const U32_MOD = 4_294_967_296;
const PROFILE_MAX_TRACKED = 0xffffffff;
const MAX_SPEC_PARAMS = 64;
const MAX_SPEC_RETURNS = 64;
const MAX_SPEC_FOLDS = 64;
const MAX_SPEC_LETS = 256;
const MAX_FRAME_OUTSIDE_REGIONS = 64;

function fail(code: string, message: string): SpecParseResult {
  return { ok: false, code, message };
}

/** Strict ASCII identifier check (`^[A-Za-z_][A-Za-z0-9_]{0,63}$`) for all spec names. */
function isValidSpecIdent(s: string): boolean {
  if (s.length === 0 || s.length > 64) return false;
  const c0 = s.charCodeAt(0);
  const startOk = (c0 >= 0x41 && c0 <= 0x5a) || (c0 >= 0x61 && c0 <= 0x7a) || c0 === 0x5f;
  if (!startOk) return false;
  for (let i = 1; i < s.length; i++) {
    const c = s.charCodeAt(i);
    const ok =
      (c >= 0x41 && c <= 0x5a) ||
      (c >= 0x61 && c <= 0x7a) ||
      (c >= 0x30 && c <= 0x39) ||
      c === 0x5f;
    if (!ok) return false;
  }
  return true;
}

export function u65Zero(): U65 {
  return { lo: 0, hi: 0, bit64: 0 };
}

export function u65FromSafeInt(n: number): U65 {
  const lo = n >>> 0;
  const hi = Math.floor(n / U32_MOD) >>> 0;
  return { lo, hi, bit64: 0 };
}

/** Parses an unsigned integer literal in decimal or `0x...` hex up to 65 bits. */
export function parseU65String(text: string): U65 | null {
  if (text.length === 0) return null;
  let lo = 0;
  let hi = 0;
  let bit64 = 0;
  if (text.startsWith("0x") || text.startsWith("0X")) {
    if (text.length <= 2) return null;
    for (let i = 2; i < text.length; i++) {
      const c = text.charCodeAt(i);
      let d = -1;
      if (c >= 0x30 && c <= 0x39) d = c - 0x30;
      else if (c >= 0x41 && c <= 0x46) d = c - 0x41 + 10;
      else if (c >= 0x61 && c <= 0x66) d = c - 0x61 + 10;
      else return null;
      // Multiply (lo, hi, bit64) by 16 and add d; reject overflow past 65 bits.
      const nextBit64 = bit64 * 16 + (hi >>> 28);
      if (nextBit64 > 1) return null;
      const nextHi = (((hi << 4) >>> 0) | (lo >>> 28)) >>> 0;
      const nextLo = (((lo << 4) >>> 0) | d) >>> 0;
      lo = nextLo;
      hi = nextHi;
      bit64 = nextBit64;
    }
    return { lo, hi, bit64 };
  }
  for (let i = 0; i < text.length; i++) {
    const c = text.charCodeAt(i);
    if (c < 0x30 || c > 0x39) return null;
    const d = c - 0x30;
    const lo10 = lo * 10 + d;
    const carry1 = Math.floor(lo10 / U32_MOD);
    const nextLo = (lo10 - carry1 * U32_MOD) >>> 0;
    const hi10 = hi * 10 + carry1;
    const carry2 = Math.floor(hi10 / U32_MOD);
    const nextHi = (hi10 - carry2 * U32_MOD) >>> 0;
    const nextBit64 = bit64 * 10 + carry2;
    if (nextBit64 > 1) return null;
    lo = nextLo;
    hi = nextHi;
    bit64 = nextBit64;
  }
  return { lo, hi, bit64 };
}

/** Parses an unsigned integer literal in decimal or `0x...` hex up to 128 bits as 32 lowercase hex chars. */
export function parseU128HexString(text: string): string | null {
  if (text.length === 0) return null;
  let w0 = 0;
  let w1 = 0;
  let w2 = 0;
  let w3 = 0;
  if (text.startsWith("0x") || text.startsWith("0X")) {
    if (text.length <= 2) return null;
    for (let i = 2; i < text.length; i++) {
      const c = text.charCodeAt(i);
      let d = -1;
      if (c >= 0x30 && c <= 0x39) d = c - 0x30;
      else if (c >= 0x41 && c <= 0x46) d = c - 0x41 + 10;
      else if (c >= 0x61 && c <= 0x66) d = c - 0x61 + 10;
      else return null;
      if ((w3 >>> 28) !== 0) return null;
      w3 = (((w3 << 4) >>> 0) | (w2 >>> 28)) >>> 0;
      w2 = (((w2 << 4) >>> 0) | (w1 >>> 28)) >>> 0;
      w1 = (((w1 << 4) >>> 0) | (w0 >>> 28)) >>> 0;
      w0 = (((w0 << 4) >>> 0) | d) >>> 0;
    }
  } else {
    for (let i = 0; i < text.length; i++) {
      const c = text.charCodeAt(i);
      if (c < 0x30 || c > 0x39) return null;
      const d = c - 0x30;
      const t0 = w0 * 10 + d;
      const c0 = Math.floor(t0 / U32_MOD);
      w0 = (t0 - c0 * U32_MOD) >>> 0;
      const t1 = w1 * 10 + c0;
      const c1 = Math.floor(t1 / U32_MOD);
      w1 = (t1 - c1 * U32_MOD) >>> 0;
      const t2 = w2 * 10 + c1;
      const c2 = Math.floor(t2 / U32_MOD);
      w2 = (t2 - c2 * U32_MOD) >>> 0;
      const t3 = w3 * 10 + c2;
      const c3 = Math.floor(t3 / U32_MOD);
      if (c3 !== 0) return null;
      w3 = (t3 - c3 * U32_MOD) >>> 0;
    }
  }
  return (
    (w3 >>> 0).toString(16).padStart(8, "0") +
    (w2 >>> 0).toString(16).padStart(8, "0") +
    (w1 >>> 0).toString(16).padStart(8, "0") +
    (w0 >>> 0).toString(16).padStart(8, "0")
  );
}

export function fitsSort(v: U65, sort: SpecSort): boolean {
  if (sort === "bool" || sort === "vec4f" || sort === "vec2d" || sort === "u128" || sort === "v128") return false;
  if (sort === "u8") return v.bit64 === 0 && v.hi === 0 && v.lo <= 0xff;
  if (sort === "u16") return v.bit64 === 0 && v.hi === 0 && v.lo <= 0xffff;
  if (sort === "u32" || sort === "f32") return v.bit64 === 0 && v.hi === 0;
  if (sort === "u64" || sort === "f64") return v.bit64 === 0;
  return v.bit64 === 0 || v.bit64 === 1;
}

function parseSort(raw: string): SpecSort | null {
  if (
    raw === "u8" ||
    raw === "u16" ||
    raw === "u32" ||
    raw === "u64" ||
    raw === "u65" ||
    raw === "u128" ||
    raw === "bool" ||
    raw === "f32" ||
    raw === "f64" ||
    raw === "vec4f" ||
    raw === "vec2d" ||
    raw === "v128"
  ) {
    return raw;
  }
  return null;
}

function isFpSort(sort: SpecSort): sort is "f32" | "f64" {
  return sort === "f32" || sort === "f64";
}

function parseFpRoundingMode(raw: string | null): FpRoundingMode | null {
  if (raw === null || raw === "RNE") return "RNE";
  if (raw === "RTZ" || raw === "RTP" || raw === "RTN") return raw;
  return null;
}

function parseFpLiteralBits(sort: "f32" | "f64", vNode: JsonValue): { ok: true; u: U65; raw: string } | { ok: false; message: string } {
  if (vNode.kind === "num") {
    const bits = sort === "f32" ? f32BitsFromNumber(vNode.value) : f64BitsFromNumber(vNode.value);
    return { ok: true, u: { lo: bits.lo, hi: bits.hi, bit64: 0 }, raw: String(vNode.value) };
  }
  if (vNode.kind === "str") {
    const s = vNode.value.trim();
    if (s.startsWith("0x") || s.startsWith("0X")) {
      const parsed = parseU65String(s);
      if (parsed === null || !fitsSort(parsed, sort)) {
        return { ok: false, message: `hex bit pattern '${s}' does not fit ${sort}` };
      }
      return { ok: true, u: parsed, raw: s };
    }
    if (s === "NaN" || s === "+NaN" || s === "-NaN") {
      return sort === "f32"
        ? { ok: true, u: { lo: 0x7fc00000, hi: 0, bit64: 0 }, raw: s }
        : { ok: true, u: { lo: 0, hi: 0x7ff80000, bit64: 0 }, raw: s };
    }
    if (s === "Inf" || s === "+Inf" || s === "Infinity" || s === "+Infinity") {
      return sort === "f32"
        ? { ok: true, u: { lo: 0x7f800000, hi: 0, bit64: 0 }, raw: s }
        : { ok: true, u: { lo: 0, hi: 0x7ff00000, bit64: 0 }, raw: s };
    }
    if (s === "-Inf" || s === "-Infinity") {
      return sort === "f32"
        ? { ok: true, u: { lo: 0xff800000, hi: 0, bit64: 0 }, raw: s }
        : { ok: true, u: { lo: 0, hi: 0xfff00000, bit64: 0 }, raw: s };
    }
    if (s === "-0" || s === "-0.0") {
      return sort === "f32"
        ? { ok: true, u: { lo: 0x80000000, hi: 0, bit64: 0 }, raw: s }
        : { ok: true, u: { lo: 0, hi: 0x80000000, bit64: 0 }, raw: s };
    }
    const n = Number(s);
    if (!Number.isFinite(n)) {
      return { ok: false, message: `invalid ${sort} literal '${s}'` };
    }
    const bits = sort === "f32" ? f32BitsFromNumber(n) : f64BitsFromNumber(n);
    return { ok: true, u: { lo: bits.lo, hi: bits.hi, bit64: 0 }, raw: s };
  }
  return { ok: false, message: `${sort} literal requires a JSON number, decimal string, or 0x... bit-pattern string` };
}

function checkAllowedKeys(obj: JsonObject, allowed: readonly string[], ctx: string): string | null {
  for (let i = 0; i < obj.keys.length; i++) {
    const k = obj.keys[i] as string;
    if (allowed.indexOf(k) < 0) {
      return `unknown key '${k}' in ${ctx}`;
    }
  }
  return null;
}

function parseContractIntLimit(limit: number | string): U65 {
  if (typeof limit === "number") return u65FromSafeInt(limit);
  if (limit === "profile.max_input_bytes") return u65FromSafeInt(LEAF_PROFILE.maxInputBytes);
  if (limit === "profile.max_copy_bytes") return u65FromSafeInt(LEAF_PROFILE.maxInputBytes);
  if (limit === "profile.max_tracked") return { lo: PROFILE_MAX_TRACKED, hi: 0, bit64: 0 };
  return { lo: 0xffffffff, hi: 0xffffffff, bit64: 0 };
}

function paramSortFromWidth(width: number): "u8" | "u16" | "u32" | "u64" | null {
  if (width === 8) return "u8";
  if (width === 16) return "u16";
  if (width === 32) return "u32";
  if (width === 64) return "u64";
  return null;
}

function findParamNameByReg(params: readonly ContractParam[], reg: string): string | null {
  for (let i = 0; i < params.length; i++) {
    const p = params[i] as ContractParam;
    if (p.reg === reg) return p.name;
  }
  return null;
}

function lowerContractSpan(
  expr: SpanExpr,
  params: readonly ContractParam[],
): { ok: true; span: SpecSpanExpr } | { ok: false; message: string } {
  if (expr.op === "const") {
    return { ok: true, span: { op: "const", value: expr.value } };
  }
  if (expr.op === "param") {
    const name = findParamNameByReg(params, expr.reg);
    if (name === null) {
      return { ok: false, message: `span_bytes references undeclared parameter register '${expr.reg}'` };
    }
    return { ok: true, span: { op: "param", name } };
  }
  if (expr.op === "add" || expr.op === "sub" || expr.op === "mul") {
    const a = lowerContractSpan(expr.a, params);
    if (!a.ok) return a;
    const b = lowerContractSpan(expr.b, params);
    if (!b.ok) return b;
    if (expr.op === "add") return { ok: true, span: { op: "add", a: a.span, b: b.span } };
    if (expr.op === "sub") return { ok: true, span: { op: "sub", a: a.span, b: b.span } };
    return { ok: true, span: { op: "mul", a: a.span, b: b.span } };
  }
  return { ok: false, message: `span_bytes operator '${expr.op}' is not supported in zerolang-spec-v1` };
}

function importContractSignature(
  contract: RoutineContract,
): { ok: true; params: SpecParam[]; returns: SpecResult[]; stackBytes: number; redZoneBytes: number; disjointPairs: [string, string][] } | { ok: false; code: string; message: string } {
  if (contract.memory.side_effect_class.startsWith("syscall:")) {
    return {
      ok: false,
      code: "spec-unsupported-syscall",
      message: `zerolang-spec-v1 refuses syscall side-effect class '${contract.memory.side_effect_class}'`,
    };
  }
  if (contract.abi.params.length > MAX_SPEC_PARAMS) {
    return { ok: false, code: "spec-too-large", message: `contract parameter count (${String(contract.abi.params.length)}) exceeds cap of ${String(MAX_SPEC_PARAMS)}` };
  }
  const params: SpecParam[] = [];
  const seenContractParams = new Set<string>();
  for (let i = 0; i < contract.abi.params.length; i++) {
    const cp = contract.abi.params[i] as ContractParam;
    if (!isValidSpecIdent(cp.name)) {
      return { ok: false, code: "contract-invalid", message: `invalid contract parameter name '${cp.name}'` };
    }
    if (seenContractParams.has(cp.name)) {
      return { ok: false, code: "contract-invalid", message: `duplicate contract parameter name '${cp.name}'` };
    }
    seenContractParams.add(cp.name);
    if (cp.kind === "int") {
      const sort = paramSortFromWidth(cp.width);
      if (sort === null) {
        return { ok: false, code: "spec-type-error", message: `unsupported int parameter width ${String(cp.width)} for '${cp.name}'` };
      }
      params.push({
        name: cp.name,
        kind: "int",
        sort,
        min: cp.min >= 0 ? u65FromSafeInt(cp.min) : u65Zero(),
        max: parseContractIntLimit(cp.max),
        abiReg: cp.reg,
      });
    } else if (cp.kind === "ptr" || cp.kind === "struct_ptr") {
      const lowered = lowerContractSpan(cp.span_bytes, contract.abi.params);
      if (!lowered.ok) {
        return { ok: false, code: "contract-invalid", message: `pointer '${cp.name}': ${lowered.message}` };
      }
      const spanParam = lowered.span.op === "param" ? lowered.span.name : null;
      const fixedSpan = lowered.span.op === "const" ? lowered.span.value : null;
      params.push({
        name: cp.name,
        kind: "ptr",
        elem: "u8",
        access: cp.access,
        spanExpr: lowered.span,
        spanParam,
        fixedSpan,
        nullable: cp.nullable,
        align: cp.align,
        abiReg: cp.reg,
      });
    } else if (cp.kind === "f32" || cp.kind === "f64" || cp.kind === "vec4f") {
      params.push({
        name: cp.name,
        kind: "float",
        sort: cp.kind,
        finiteOnly: cp.finite_only === true,
        abiReg: cp.reg,
      });
    } else {
      return { ok: false, code: "spec-type-error", message: `unsupported parameter kind for '${cp.name}'` };
    }
  }

  if (contract.abi.returns.length > MAX_SPEC_RETURNS) {
    return { ok: false, code: "spec-too-large", message: `contract return count (${String(contract.abi.returns.length)}) exceeds cap of ${String(MAX_SPEC_RETURNS)}` };
  }
  const returns: SpecResult[] = [];
  const seenContractReturns = new Set<string>();
  for (let i = 0; i < contract.abi.returns.length; i++) {
    const cr = contract.abi.returns[i] as ContractReturn;
    if (!isValidSpecIdent(cr.name)) {
      return { ok: false, code: "contract-invalid", message: `invalid contract return name '${cr.name}'` };
    }
    if (seenContractReturns.has(cr.name)) {
      return { ok: false, code: "contract-invalid", message: `duplicate contract return name '${cr.name}'` };
    }
    seenContractReturns.add(cr.name);
    if (cr.kind === "int") {
      const sort = paramSortFromWidth(cr.width);
      if (sort === null) {
        return { ok: false, code: "spec-type-error", message: `unsupported return width ${String(cr.width)} for '${cr.name}'` };
      }
      returns.push({ name: cr.name, sort, abiReg: cr.reg });
    } else if (cr.kind === "ptr" || cr.kind === "ptr_alias") {
      returns.push({ name: cr.name, sort: "u64", abiReg: cr.reg });
    } else if (cr.kind === "f32" || cr.kind === "f64" || cr.kind === "vec4f") {
      returns.push({ name: cr.name, sort: cr.kind, abiReg: cr.reg });
    } else {
      return { ok: false, code: "spec-type-error", message: `unsupported return kind for '${cr.name}'` };
    }
  }

  const disjointPairs: [string, string][] = [];
  for (let i = 0; i < contract.memory.disjoint_pairs.length; i++) {
    const pair = contract.memory.disjoint_pairs[i] as [string, string];
    const a = findParamNameByReg(contract.abi.params, pair[0]) ?? pair[0];
    const b = findParamNameByReg(contract.abi.params, pair[1]) ?? pair[1];
    disjointPairs.push([a, b]);
  }

  const parsedProfile = parseProfileSpec(contract.isa_profile);
  const redZoneBytes =
    parsedProfile !== null && parsedProfile.base === LEAF_PROFILE.id && contract.abi.stack_bytes === 0
      ? LEAF_PROFILE.redZoneBytes
      : 0;
  return {
    ok: true,
    params,
    returns,
    stackBytes: contract.abi.stack_bytes,
    redZoneBytes,
    disjointPairs,
  };
}

function parseStandaloneParams(arrVal: JsonValue): { ok: true; params: SpecParam[] } | { ok: false; code: string; message: string } {
  const arr = asArr(arrVal);
  if (arr === null) return { ok: false, code: "spec-invalid", message: "params must be an array" };
  if (arr.length > MAX_SPEC_PARAMS) {
    return { ok: false, code: "spec-too-large", message: `params count (${String(arr.length)}) exceeds cap of ${String(MAX_SPEC_PARAMS)}` };
  }
  const out: SpecParam[] = [];
  const seenNames = new Set<string>();
  for (let i = 0; i < arr.length; i++) {
    const obj = asObj(arr[i] as JsonValue);
    if (obj === null) return { ok: false, code: "spec-invalid", message: `params[${String(i)}] must be an object` };
    const badKey = checkAllowedKeys(obj, ["name", "kind", "sort", "elem", "access", "span_param", "fixed_span", "nullable", "align"], `params[${String(i)}]`);
    if (badKey !== null) return { ok: false, code: "spec-invalid", message: badKey };
    const name = asString(objGet(obj, "name"));
    const kind = asString(objGet(obj, "kind"));
    if (name === null || !isValidSpecIdent(name)) {
      return { ok: false, code: "spec-invalid", message: `params[${String(i)}].name must be a valid identifier` };
    }
    if (seenNames.has(name)) {
      return { ok: false, code: "spec-invalid", message: `duplicate parameter '${name}'` };
    }
    seenNames.add(name);
    if (kind === "int") {
      const sRaw = asString(objGet(obj, "sort"));
      if (sRaw !== "u8" && sRaw !== "u16" && sRaw !== "u32" && sRaw !== "u64" && sRaw !== "u128") {
        return { ok: false, code: "spec-type-error", message: `int param '${name}' sort must be u8, u16, u32, u64, or u128` };
      }
      out.push({ name, kind: "int", sort: sRaw as SpecIntParamSort, min: null, max: null });
    } else if (kind === "float") {
      const sRaw = asString(objGet(obj, "sort"));
      if (sRaw !== "f32" && sRaw !== "f64" && sRaw !== "vec4f" && sRaw !== "vec2d" && sRaw !== "v128") {
        return { ok: false, code: "spec-type-error", message: `float param '${name}' sort must be f32, f64, vec4f, vec2d, or v128` };
      }
      out.push({ name, kind: "float", sort: sRaw });
    } else if (kind === "ptr") {
      const eRaw = asString(objGet(obj, "elem")) ?? "u8";
      if (eRaw !== "u8" && eRaw !== "u16" && eRaw !== "u32" && eRaw !== "u64" && eRaw !== "f32" && eRaw !== "f64") {
        return { ok: false, code: "spec-type-error", message: `ptr param '${name}' elem must be u8, u16, u32, u64, f32, or f64` };
      }
      const aRaw = asString(objGet(obj, "access")) ?? "read";
      if (aRaw !== "read" && aRaw !== "write" && aRaw !== "readwrite") {
        return { ok: false, code: "spec-invalid", message: `ptr param '${name}' access must be read, write, or readwrite` };
      }
      const spVal = objGet(obj, "span_param");
      const spanParam = spVal === null || spVal.kind === "null" ? null : asString(spVal);
      if (spVal !== null && spVal.kind !== "null" && spanParam === null) {
        return { ok: false, code: "spec-invalid", message: `ptr param '${name}' span_param must be string or null` };
      }
      const fsVal = objGet(obj, "fixed_span");
      const fixedSpan = fsVal === null || fsVal.kind === "null" ? null : asSafeInt(fsVal);
      if (fsVal !== null && fsVal.kind !== "null" && (fixedSpan === null || fixedSpan < 0)) {
        return { ok: false, code: "spec-invalid", message: `ptr param '${name}' fixed_span must be non-negative int or null` };
      }
      if (spanParam !== null && fixedSpan !== null) {
        return { ok: false, code: "spec-invalid", message: `ptr param '${name}' cannot set both 'span_param' and 'fixed_span'` };
      }
      const nullVal = objGet(obj, "nullable");
      const nullable = nullVal === null ? false : (asBool(nullVal) ?? false);
      const alignVal = objGet(obj, "align");
      let align = 1;
      if (alignVal !== null && alignVal.kind !== "null") {
        const a = asSafeInt(alignVal);
        if (a === null || a < 1 || a > 4096 || (a & (a - 1)) !== 0) {
          return { ok: false, code: "spec-invalid", message: `ptr param '${name}' align must be a power of two in [1, 4096]` };
        }
        align = a;
      }
      const spanExpr: SpecSpanExpr | null =
        spanParam !== null ? { op: "param", name: spanParam } : fixedSpan !== null ? { op: "const", value: fixedSpan } : null;
      out.push({ name, kind: "ptr", elem: eRaw, access: aRaw, spanExpr, spanParam, fixedSpan, nullable, align });
    } else {
      return { ok: false, code: "spec-invalid", message: `params[${String(i)}].kind must be 'int', 'float', or 'ptr'` };
    }
  }
  return { ok: true, params: out };
}

function parseStandaloneReturns(arrVal: JsonValue): { ok: true; returns: SpecResult[] } | { ok: false; code: string; message: string } {
  const arr = asArr(arrVal);
  if (arr === null) return { ok: false, code: "spec-invalid", message: "returns must be an array" };
  if (arr.length > MAX_SPEC_RETURNS) {
    return { ok: false, code: "spec-too-large", message: `returns count (${String(arr.length)}) exceeds cap of ${String(MAX_SPEC_RETURNS)}` };
  }
  const out: SpecResult[] = [];
  const seenNames = new Set<string>();
  for (let i = 0; i < arr.length; i++) {
    const obj = asObj(arr[i] as JsonValue);
    if (obj === null) return { ok: false, code: "spec-invalid", message: `returns[${String(i)}] must be an object` };
    const badKey = checkAllowedKeys(obj, ["name", "sort"], `returns[${String(i)}]`);
    if (badKey !== null) return { ok: false, code: "spec-invalid", message: badKey };
    const name = asString(objGet(obj, "name"));
    const sRaw = asString(objGet(obj, "sort"));
    const sort = sRaw === null ? null : parseSort(sRaw);
    if (name === null || !isValidSpecIdent(name) || sort === null) {
      return { ok: false, code: "spec-type-error", message: `returns[${String(i)}] needs valid identifier name and sort` };
    }
    if (seenNames.has(name)) {
      return { ok: false, code: "spec-invalid", message: `duplicate return '${name}'` };
    }
    seenNames.add(name);
    out.push({ name, sort });
  }
  return { ok: true, returns: out };
}

type TypeEnv = {
  params: readonly SpecParam[];
  returns: readonly SpecResult[];
  lets: readonly SpecLet[];
  folds: readonly SpecFold[];
  vars: { name: string; sort: SpecSort }[];
  allowResult: boolean;
  allowPostMem: boolean;
  allowMachineRefs?: boolean;
  allowIdx?: boolean;
  accSort: SpecSort | null;
  elemSort: SpecSort | null;
  elem2Sort?: SpecSort | null;
};

type ExprCheckResult =
  | { ok: true; expr: SpecExpr; sort: SpecSort }
  | { ok: false; code: string; message: string };

function lookupParam(params: readonly SpecParam[], name: string): SpecParam | null {
  for (let i = 0; i < params.length; i++) {
    const p = params[i] as SpecParam;
    if (p.name === name) return p;
  }
  return null;
}

function lookupResult(returns: readonly SpecResult[], name: string): SpecResult | null {
  for (let i = 0; i < returns.length; i++) {
    const r = returns[i] as SpecResult;
    if (r.name === name) return r;
  }
  return null;
}

function lookupLet(lets: readonly SpecLet[], name: string): SpecLet | null {
  for (let i = 0; i < lets.length; i++) {
    const l = lets[i] as SpecLet;
    if (l.name === name) return l;
  }
  return null;
}

function lookupFold(folds: readonly SpecFold[], name: string): SpecFold | null {
  for (let i = 0; i < folds.length; i++) {
    const f = folds[i] as SpecFold;
    if (f.name === name) return f;
  }
  return null;
}

function lookupVar(vars: readonly { name: string; sort: SpecSort }[], name: string): SpecSort | null {
  for (let i = vars.length - 1; i >= 0; i--) {
    const v = vars[i] as { name: string; sort: SpecSort };
    if (v.name === name) return v.sort;
  }
  return null;
}

function isBvSort(sort: SpecSort): boolean {
  return sort === "u8" || sort === "u16" || sort === "u32" || sort === "u64" || sort === "u65" || sort === "u128";
}

function isBitwiseSort(sort: SpecSort): boolean {
  return isBvSort(sort) || sort === "v128";
}

function sortBits(sort: SpecSort): number {
  if (sort === "u8") return 8;
  if (sort === "u16") return 16;
  if (sort === "u32") return 32;
  if (sort === "u64") return 64;
  if (sort === "u65") return 65;
  if (sort === "u128" || sort === "v128") return 128;
  return 1;
}

function isBinaryOp(op: string): op is SpecBinaryOp {
  return (
    op === "add" || op === "sub" || op === "mul" || op === "udiv" || op === "urem" ||
    op === "sdiv" || op === "srem" ||
    op === "bitand" || op === "bitor" || op === "bitxor" || op === "shl" || op === "lshr" || op === "ashr"
  );
}

function isCmpOp(op: string): op is SpecCmpOp {
  return (
    op === "eq" || op === "ne" ||
    op === "ult" || op === "ule" || op === "ugt" || op === "uge" ||
    op === "slt" || op === "sle" || op === "sgt" || op === "sge"
  );
}

function parseAndCheckExpr(val: JsonValue, env: TypeEnv, depth: number): ExprCheckResult {
  if (depth > MAX_SPEC_DEPTH) {
    return { ok: false, code: "spec-depth-exceeded", message: `expression nesting exceeds ${String(MAX_SPEC_DEPTH)}` };
  }
  const obj = asObj(val);
  if (obj === null) {
    return { ok: false, code: "spec-invalid", message: "expression must be an object with 'op'" };
  }
  const op = asString(objGet(obj, "op"));
  if (op === null) {
    return { ok: false, code: "spec-invalid", message: "expression missing string 'op'" };
  }

  if (op === "reg") {
    if (env.allowMachineRefs !== true) {
      return { ok: false, code: "spec-invalid", message: "op 'reg' is allowed only in per-arch proof.json, never in portable spec.json" };
    }
    const bad = checkAllowedKeys(obj, ["op", "name", "sort"], "reg");
    if (bad !== null) return { ok: false, code: "hints-invalid", message: bad };
    const name = asString(objGet(obj, "name"));
    if (name === null || name.length === 0) return { ok: false, code: "hints-invalid", message: "reg.name must be a register string" };
    const rawSortVal = objGet(obj, "sort");
    const rawSort = rawSortVal === null ? null : asString(rawSortVal);
    if (rawSortVal !== null && rawSort !== "u8" && rawSort !== "u16" && rawSort !== "u32" && rawSort !== "u64") {
      return { ok: false, code: "hints-invalid", message: "reg.sort must be u8, u16, u32, or u64" };
    }
    const sort: SpecRegSort = rawSort === "u8" ? "u8" : rawSort === "u16" ? "u16" : rawSort === "u32" ? "u32" : "u64";
    return { ok: true, expr: { op: "reg", name, sort }, sort };
  }

  if (op === "entry_reg") {
    if (env.allowMachineRefs !== true) {
      return { ok: false, code: "spec-invalid", message: "op 'entry_reg' is allowed only in per-arch proof.json, never in portable spec.json" };
    }
    const bad = checkAllowedKeys(obj, ["op", "name", "sort"], "entry_reg");
    if (bad !== null) return { ok: false, code: "hints-invalid", message: bad };
    const name = asString(objGet(obj, "name"));
    if (name === null || name.length === 0) return { ok: false, code: "hints-invalid", message: "entry_reg.name must be a register string" };
    const rawSortVal = objGet(obj, "sort");
    const rawSort = rawSortVal === null ? null : asString(rawSortVal);
    if (rawSortVal !== null && rawSort !== "u8" && rawSort !== "u16" && rawSort !== "u32" && rawSort !== "u64") {
      return { ok: false, code: "hints-invalid", message: "entry_reg.sort must be u8, u16, u32, or u64" };
    }
    const sort: SpecRegSort = rawSort === "u8" ? "u8" : rawSort === "u16" ? "u16" : rawSort === "u32" ? "u32" : "u64";
    return { ok: true, expr: { op: "entry_reg", name, sort }, sort };
  }

  if (op === "vec_broadcast_eq") {
    if (env.allowMachineRefs !== true) {
      return { ok: false, code: "spec-invalid", message: "op 'vec_broadcast_eq' is allowed only in per-arch proof.json, never in portable spec.json" };
    }
    const bad = checkAllowedKeys(obj, ["op", "reg", "value"], "vec_broadcast_eq");
    if (bad !== null) return { ok: false, code: "hints-invalid", message: bad };
    const reg = asString(objGet(obj, "reg"));
    if (reg === null || reg.length === 0) return { ok: false, code: "hints-invalid", message: "vec_broadcast_eq.reg must be a vector register string" };
    const rawVal = objGet(obj, "value");
    if (rawVal === null) return { ok: false, code: "hints-invalid", message: "vec_broadcast_eq missing 'value'" };
    const valRes = parseAndCheckExpr(rawVal, env, depth + 1);
    if (!valRes.ok) return valRes;
    if (valRes.sort !== "u8" && valRes.sort !== "u16" && valRes.sort !== "u32" && valRes.sort !== "u64") {
      return { ok: false, code: "hints-invalid", message: "vec_broadcast_eq.value must have bitvector sort u8, u16, u32, or u64" };
    }
    return { ok: true, expr: { op: "vec_broadcast_eq", reg, value: valRes.expr }, sort: "bool" };
  }

  if (op === "vec_eq") {
    if (env.allowMachineRefs !== true) {
      return { ok: false, code: "spec-invalid", message: "op 'vec_eq' is allowed only in per-arch proof.json, never in portable spec.json" };
    }
    const bad = checkAllowedKeys(obj, ["op", "reg", "hex"], "vec_eq");
    if (bad !== null) return { ok: false, code: "hints-invalid", message: bad };
    const reg = asString(objGet(obj, "reg"));
    const hex = asString(objGet(obj, "hex"));
    if (reg === null || reg.length === 0) return { ok: false, code: "hints-invalid", message: "vec_eq.reg must be a vector register string" };
    if (hex === null || (hex.length !== 32 && hex.length !== 64 && hex.length !== 128) || !/^[0-9a-fA-F]+$/.test(hex)) {
      return { ok: false, code: "hints-invalid", message: "vec_eq.hex must be 32 (128-bit), 64 (256-bit), or 128 (512-bit) hex characters" };
    }
    return { ok: true, expr: { op: "vec_eq", reg, hex: hex.toLowerCase() }, sort: "bool" };
  }

  if (op === "vec_lane") {
    if (env.allowMachineRefs !== true) {
      return { ok: false, code: "spec-invalid", message: "op 'vec_lane' is allowed only in per-arch proof.json, never in portable spec.json" };
    }
    const bad = checkAllowedKeys(obj, ["op", "reg", "lane_bits", "index"], "vec_lane");
    if (bad !== null) return { ok: false, code: "hints-invalid", message: bad };
    const reg = asString(objGet(obj, "reg"));
    const lbVal = objGet(obj, "lane_bits");
    const idxVal = objGet(obj, "index");
    const lb = lbVal !== null && lbVal.kind === "num" ? lbVal.value : -1;
    const idx = idxVal !== null && idxVal.kind === "num" ? idxVal.value : -1;
    if (reg === null || reg.length === 0) return { ok: false, code: "hints-invalid", message: "vec_lane.reg must be a vector register string" };
    if (lb !== 8 && lb !== 16 && lb !== 32 && lb !== 64) {
      return { ok: false, code: "hints-invalid", message: "vec_lane.lane_bits must be 8, 16, 32, or 64" };
    }
    const totalBits = reg.startsWith("zmm") ? 512 : reg.startsWith("ymm") ? 256 : 128;
    const maxLanes = totalBits / lb;
    if (!Number.isInteger(idx) || idx < 0 || idx >= maxLanes) {
      return { ok: false, code: "hints-invalid", message: `vec_lane.index must be in [0, ${String(maxLanes - 1)}]` };
    }
    const sort: "u8" | "u32" | "u64" = lb === 8 ? "u8" : lb === 64 ? "u64" : "u32";
    return { ok: true, expr: { op: "vec_lane", reg, laneBits: lb, index: idx, sort }, sort };
  }

  if (op === "vec_lane_sum") {
    if (env.allowMachineRefs !== true) {
      return { ok: false, code: "spec-invalid", message: "op 'vec_lane_sum' is allowed only in per-arch proof.json, never in portable spec.json" };
    }
    const bad = checkAllowedKeys(obj, ["op", "reg", "lane_bits"], "vec_lane_sum");
    if (bad !== null) return { ok: false, code: "hints-invalid", message: bad };
    const reg = asString(objGet(obj, "reg"));
    const lbVal = objGet(obj, "lane_bits");
    const lb = lbVal !== null && lbVal.kind === "num" ? lbVal.value : -1;
    if (reg === null || reg.length === 0) return { ok: false, code: "hints-invalid", message: "vec_lane_sum.reg must be a vector register string" };
    if (lb !== 8 && lb !== 16 && lb !== 32 && lb !== 64) {
      return { ok: false, code: "hints-invalid", message: "vec_lane_sum.lane_bits must be 8, 16, 32, or 64" };
    }
    return { ok: true, expr: { op: "vec_lane_sum", reg, laneBits: lb }, sort: "u64" };
  }

  if (op === "flag") {
    if (env.allowMachineRefs !== true) {
      return { ok: false, code: "spec-invalid", message: "op 'flag' is allowed only in per-arch proof.json, never in portable spec.json" };
    }
    const bad = checkAllowedKeys(obj, ["op", "name"], "flag");
    if (bad !== null) return { ok: false, code: "hints-invalid", message: bad };
    const name = asString(objGet(obj, "name"));
    if (
      name !== "cf" &&
      name !== "zf" &&
      name !== "sf" &&
      name !== "of" &&
      name !== "nf" &&
      name !== "vf" &&
      name !== "n" &&
      name !== "z" &&
      name !== "c" &&
      name !== "v"
    ) {
      return {
        ok: false,
        code: "hints-invalid",
        message: "flag.name must be one of cf, zf, sf, of (x86-64) or n, z, c, v, nf, zf, cf, vf (aarch64)",
      };
    }
    return { ok: true, expr: { op: "flag", name }, sort: "bool" };
  }

  if (op === "param") {
    const bad = checkAllowedKeys(obj, ["op", "name"], "param");
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    const name = asString(objGet(obj, "name"));
    if (name === null) return { ok: false, code: "spec-invalid", message: "param.name must be string" };
    const p = lookupParam(env.params, name);
    if (p === null) return { ok: false, code: "spec-unknown-ident", message: `unknown parameter '${name}'` };
    return { ok: true, expr: { op: "param", name }, sort: p.kind === "int" || p.kind === "float" ? p.sort : "u64" };
  }

  if (op === "result") {
    const bad = checkAllowedKeys(obj, ["op", "name"], "result");
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    if (!env.allowResult) return { ok: false, code: "spec-invalid", message: "op 'result' is not allowed in requires, lets, or folds" };
    const name = asString(objGet(obj, "name"));
    if (name === null) return { ok: false, code: "spec-invalid", message: "result.name must be string" };
    const r = lookupResult(env.returns, name);
    if (r === null) return { ok: false, code: "spec-unknown-ident", message: `unknown result '${name}'` };
    return { ok: true, expr: { op: "result", name }, sort: r.sort };
  }

  if (op === "var") {
    const bad = checkAllowedKeys(obj, ["op", "name"], "var");
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    const name = asString(objGet(obj, "name"));
    if (name === null) return { ok: false, code: "spec-invalid", message: "var.name must be string" };
    const sort = lookupVar(env.vars, name);
    if (sort === null) return { ok: false, code: "spec-unknown-ident", message: `unbound quantifier variable '${name}'` };
    return { ok: true, expr: { op: "var", name }, sort };
  }

  if (op === "let") {
    const bad = checkAllowedKeys(obj, ["op", "name"], "let");
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    const name = asString(objGet(obj, "name"));
    if (name === null) return { ok: false, code: "spec-invalid", message: "let.name must be string" };
    const l = lookupLet(env.lets, name);
    if (l === null) return { ok: false, code: "spec-unknown-ident", message: `unknown let binding '${name}'` };
    return { ok: true, expr: { op: "let", name }, sort: l.sort };
  }

  if (op === "acc") {
    const bad = checkAllowedKeys(obj, ["op"], "acc");
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    if (env.accSort === null) return { ok: false, code: "spec-invalid", message: "op 'acc' is valid only inside a fold step" };
    return { ok: true, expr: { op: "acc" }, sort: env.accSort };
  }

  if (op === "elem") {
    const bad = checkAllowedKeys(obj, ["op"], "elem");
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    if (env.elemSort === null) return { ok: false, code: "spec-invalid", message: "op 'elem' is valid only inside a fold step" };
    return { ok: true, expr: { op: "elem" }, sort: env.elemSort };
  }

  if (op === "elem2") {
    const bad = checkAllowedKeys(obj, ["op"], "elem2");
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    if (env.elem2Sort === undefined || env.elem2Sort === null) {
      return { ok: false, code: "spec-invalid", message: "op 'elem2' is valid only inside a two-pointer fold step (with ptr2)" };
    }
    return { ok: true, expr: { op: "elem2" }, sort: env.elem2Sort };
  }

  if (op === "idx") {
    const bad = checkAllowedKeys(obj, ["op"], "idx");
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    if (env.allowIdx !== true) {
      return { ok: false, code: "spec-invalid", message: "op 'idx' is valid only inside a fold step" };
    }
    return { ok: true, expr: { op: "idx" }, sort: "u64" };
  }

  if (op === "lit") {
    const bad = checkAllowedKeys(obj, ["op", "sort", "v"], "lit");
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    const sRaw = asString(objGet(obj, "sort"));
    const sort = sRaw === null ? null : parseSort(sRaw);
    if (sort === null || sort === "vec4f" || sort === "vec2d") {
      return { ok: false, code: "spec-type-error", message: "lit.sort must be u8, u16, u32, u64, u65, u128, v128, f32, f64, or bool" };
    }
    const vNode = objGet(obj, "v");
    if (vNode === null) return { ok: false, code: "spec-invalid", message: "lit.v is required" };
    if (sort === "bool") {
      const b = asBool(vNode);
      if (b === null) return { ok: false, code: "spec-type-error", message: "bool literal requires boolean v" };
      return { ok: true, expr: { op: "lit", sort: "bool", raw: b ? "true" : "false", value: u65Zero(), boolValue: b }, sort: "bool" };
    }
    if (isFpSort(sort)) {
      const fpLit = parseFpLiteralBits(sort, vNode);
      if (!fpLit.ok) return { ok: false, code: "spec-type-error", message: fpLit.message };
      return { ok: true, expr: { op: "lit", sort, raw: fpLit.raw, value: fpLit.u, boolValue: false }, sort };
    }
    if (sort === "u128" || sort === "v128") {
      let raw = "";
      let hex128: string | null = null;
      if (vNode.kind === "num") {
        const n = asSafeInt(vNode);
        if (n === null || n < 0) return { ok: false, code: "spec-type-error", message: `${sort} numeric literal must be non-negative safe integer (use string for > 2^53)` };
        raw = String(n);
        hex128 = parseU128HexString(raw);
      } else if (vNode.kind === "str") {
        raw = vNode.value;
        hex128 = parseU128HexString(raw);
      }
      if (hex128 === null) {
        return { ok: false, code: "spec-type-error", message: `literal '${raw}' does not fit sort ${sort}` };
      }
      const lo = Number.parseInt(hex128.slice(24, 32), 16) >>> 0;
      const hi = Number.parseInt(hex128.slice(16, 24), 16) >>> 0;
      return { ok: true, expr: { op: "lit", sort, raw, value: { lo, hi, bit64: 0 }, boolValue: false, hex128 }, sort };
    }
    let parsed: U65 | null = null;
    let raw = "";
    if (vNode.kind === "num") {
      const n = asSafeInt(vNode);
      if (n === null || n < 0) return { ok: false, code: "spec-type-error", message: "numeric literal must be non-negative safe integer (use string for > 2^53)" };
      parsed = u65FromSafeInt(n);
      raw = String(n);
    } else if (vNode.kind === "str") {
      parsed = parseU65String(vNode.value);
      raw = vNode.value;
    }
    if (parsed === null || !fitsSort(parsed, sort)) {
      return { ok: false, code: "spec-type-error", message: `literal '${raw}' does not fit sort ${sort}` };
    }
    return { ok: true, expr: { op: "lit", sort, raw, value: parsed, boolValue: false }, sort };
  }

  if (isBinaryOp(op)) {
    const bad = checkAllowedKeys(obj, ["op", "a", "b"], op);
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    const aVal = objGet(obj, "a");
    const bVal = objGet(obj, "b");
    if (aVal === null || bVal === null) return { ok: false, code: "spec-invalid", message: `${op} requires 'a' and 'b'` };
    const a = parseAndCheckExpr(aVal, env, depth + 1);
    if (!a.ok) return a;
    const b = parseAndCheckExpr(bVal, env, depth + 1);
    if (!b.ok) return b;
    const allowV128 = op === "bitand" || op === "bitor" || op === "bitxor";
    const sortOk = allowV128 ? isBitwiseSort(a.sort) : isBvSort(a.sort);
    if (!sortOk || a.sort !== b.sort) {
      return { ok: false, code: "spec-type-error", message: `${op} requires matching bitvector sorts, got ${a.sort} and ${b.sort}` };
    }
    return { ok: true, expr: { op: "bin", binOp: op, a: a.expr, b: b.expr }, sort: a.sort };
  }

  if (op === "bitnot") {
    const bad = checkAllowedKeys(obj, ["op", "x"], "bitnot");
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    const xVal = objGet(obj, "x");
    if (xVal === null) return { ok: false, code: "spec-invalid", message: "bitnot requires 'x'" };
    const x = parseAndCheckExpr(xVal, env, depth + 1);
    if (!x.ok) return x;
    if (!isBitwiseSort(x.sort)) return { ok: false, code: "spec-type-error", message: `bitnot requires bitvector sort, got ${x.sort}` };
    return { ok: true, expr: { op: "bitnot", x: x.expr }, sort: x.sort };
  }

  if (op === "zext" || op === "sext") {
    const bad = checkAllowedKeys(obj, ["op", "target", "x"], op);
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    const target = asString(objGet(obj, "target"));
    if (target !== "u16" && target !== "u32" && target !== "u64" && target !== "u65" && target !== "u128") {
      return { ok: false, code: "spec-type-error", message: `${op}.target must be u16, u32, u64, u65, or u128` };
    }
    const xVal = objGet(obj, "x");
    if (xVal === null) return { ok: false, code: "spec-invalid", message: `${op} requires 'x'` };
    const x = parseAndCheckExpr(xVal, env, depth + 1);
    if (!x.ok) return x;
    if (!isBvSort(x.sort) || sortBits(x.sort) >= sortBits(target)) {
      return { ok: false, code: "spec-type-error", message: `${op} cannot widen ${x.sort} to ${target}` };
    }
    return { ok: true, expr: op === "zext" ? { op: "zext", target, x: x.expr } : { op: "sext", target, x: x.expr }, sort: target };
  }

  if (op === "trunc") {
    const bad = checkAllowedKeys(obj, ["op", "target", "x"], "trunc");
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    const target = asString(objGet(obj, "target"));
    if (target !== "u8" && target !== "u16" && target !== "u32" && target !== "u64") {
      return { ok: false, code: "spec-type-error", message: "trunc.target must be u8, u16, u32, or u64" };
    }
    const xVal = objGet(obj, "x");
    if (xVal === null) return { ok: false, code: "spec-invalid", message: "trunc requires 'x'" };
    const x = parseAndCheckExpr(xVal, env, depth + 1);
    if (!x.ok) return x;
    if (!isBvSort(x.sort) || sortBits(x.sort) <= sortBits(target)) {
      return { ok: false, code: "spec-type-error", message: `trunc cannot narrow ${x.sort} to ${target}` };
    }
    return { ok: true, expr: { op: "trunc", target, x: x.expr }, sort: target };
  }

  if (isCmpOp(op)) {
    const bad = checkAllowedKeys(obj, ["op", "a", "b"], op);
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    const aVal = objGet(obj, "a");
    const bVal = objGet(obj, "b");
    if (aVal === null || bVal === null) return { ok: false, code: "spec-invalid", message: `${op} requires 'a' and 'b'` };
    const a = parseAndCheckExpr(aVal, env, depth + 1);
    if (!a.ok) return a;
    const b = parseAndCheckExpr(bVal, env, depth + 1);
    if (!b.ok) return b;
    if (a.sort !== b.sort) {
      return { ok: false, code: "spec-type-error", message: `${op} requires matching sorts, got ${a.sort} and ${b.sort}` };
    }
    if ((op !== "eq" && op !== "ne") && !isBvSort(a.sort)) {
      return { ok: false, code: "spec-type-error", message: `${op} requires bitvector sort, got ${a.sort}` };
    }
    return { ok: true, expr: { op: "cmp", cmpOp: op, a: a.expr, b: b.expr }, sort: "bool" };
  }

  if (op === "and" || op === "or") {
    const bad = checkAllowedKeys(obj, ["op", "args"], op);
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    const argsVal = asArr(objGet(obj, "args"));
    if (argsVal === null || argsVal.length === 0) return { ok: false, code: "spec-invalid", message: `${op}.args must be a non-empty array` };
    const args: SpecExpr[] = [];
    for (let i = 0; i < argsVal.length; i++) {
      const item = parseAndCheckExpr(argsVal[i] as JsonValue, env, depth + 1);
      if (!item.ok) return item;
      if (item.sort !== "bool") return { ok: false, code: "spec-type-error", message: `${op}.args[${String(i)}] must be bool, got ${item.sort}` };
      args.push(item.expr);
    }
    return { ok: true, expr: op === "and" ? { op: "and", args } : { op: "or", args }, sort: "bool" };
  }

  if (op === "not") {
    const bad = checkAllowedKeys(obj, ["op", "x"], "not");
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    const xVal = objGet(obj, "x");
    if (xVal === null) return { ok: false, code: "spec-invalid", message: "not requires 'x'" };
    const x = parseAndCheckExpr(xVal, env, depth + 1);
    if (!x.ok) return x;
    if (x.sort !== "bool") return { ok: false, code: "spec-type-error", message: `not requires bool, got ${x.sort}` };
    return { ok: true, expr: { op: "not", x: x.expr }, sort: "bool" };
  }

  if (op === "ite") {
    const bad = checkAllowedKeys(obj, ["op", "cond", "then", "else"], "ite");
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    const cVal = objGet(obj, "cond");
    const tVal = objGet(obj, "then");
    const eVal = objGet(obj, "else");
    if (cVal === null || tVal === null || eVal === null) return { ok: false, code: "spec-invalid", message: "ite requires cond, then, else" };
    const c = parseAndCheckExpr(cVal, env, depth + 1);
    if (!c.ok) return c;
    if (c.sort !== "bool") return { ok: false, code: "spec-type-error", message: `ite.cond must be bool, got ${c.sort}` };
    const t = parseAndCheckExpr(tVal, env, depth + 1);
    if (!t.ok) return t;
    const e = parseAndCheckExpr(eVal, env, depth + 1);
    if (!e.ok) return e;
    if (t.sort !== e.sort) return { ok: false, code: "spec-type-error", message: `ite branches must match, got ${t.sort} and ${e.sort}` };
    return { ok: true, expr: { op: "ite", cond: c.expr, thenExpr: t.expr, elseExpr: e.expr }, sort: t.sort };
  }

  if (
    op === "load_u8" ||
    op === "load_u16" ||
    op === "load_u32" ||
    op === "load_u64" ||
    op === "load_f32" ||
    op === "load_f64"
  ) {
    const bad = checkAllowedKeys(obj, ["op", "mem", "ptr", "off"], op);
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    const mem = asString(objGet(obj, "mem"));
    if (mem !== "pre" && mem !== "post") return { ok: false, code: "spec-invalid", message: `${op}.mem must be 'pre' or 'post'` };
    if (mem === "post" && !env.allowPostMem) return { ok: false, code: "spec-invalid", message: "post-state memory load is allowed only in ensures" };
    const ptr = asString(objGet(obj, "ptr"));
    if (ptr === null) return { ok: false, code: "spec-invalid", message: `${op}.ptr must be parameter name string` };
    const p = lookupParam(env.params, ptr);
    if (p === null || p.kind !== "ptr") return { ok: false, code: "spec-type-error", message: `${op}.ptr '${ptr}' is not a declared pointer parameter` };
    const offVal = objGet(obj, "off");
    if (offVal === null) return { ok: false, code: "spec-invalid", message: `${op}.off is required` };
    const off = parseAndCheckExpr(offVal, env, depth + 1);
    if (!off.ok) return off;
    if (off.sort !== "u64") return { ok: false, code: "spec-type-error", message: `${op}.off must have sort u64, got ${off.sort}` };
    let width: 1 | 2 | 4 | 8;
    let outSort: SpecLoadSort;
    if (op === "load_u8") { width = 1; outSort = "u8"; }
    else if (op === "load_u16") { width = 2; outSort = "u16"; }
    else if (op === "load_u32") { width = 4; outSort = "u32"; }
    else if (op === "load_u64") { width = 8; outSort = "u64"; }
    else if (op === "load_f32") { width = 4; outSort = "f32"; }
    else { width = 8; outSort = "f64"; }
    return { ok: true, expr: { op: "load", width, sort: outSort, mem, ptr, off: off.expr }, sort: outSort };
  }

  if (op === "forall_u64" || op === "exists_u64") {
    const bad = checkAllowedKeys(obj, ["op", "var", "lo", "hi", "body"], op);
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    const varName = asString(objGet(obj, "var"));
    if (varName === null || !isValidSpecIdent(varName)) {
      return { ok: false, code: "spec-invalid", message: `${op}.var must be a valid identifier` };
    }
    for (let i = 0; i < env.vars.length; i++) {
      if ((env.vars[i] as { name: string; sort: SpecSort }).name === varName) {
        return { ok: false, code: "spec-invalid", message: `duplicate quantifier variable '${varName}'` };
      }
    }
    const loVal = objGet(obj, "lo");
    const hiVal = objGet(obj, "hi");
    const bodyVal = objGet(obj, "body");
    if (loVal === null || hiVal === null || bodyVal === null) return { ok: false, code: "spec-invalid", message: `${op} requires var, lo, hi, body` };
    const lo = parseAndCheckExpr(loVal, env, depth + 1);
    if (!lo.ok) return lo;
    const hi = parseAndCheckExpr(hiVal, env, depth + 1);
    if (!hi.ok) return hi;
    if (lo.sort !== "u64" || hi.sort !== "u64") {
      return { ok: false, code: "spec-type-error", message: `${op} bounds must have sort u64` };
    }
    env.vars.push({ name: varName, sort: "u64" });
    const body = parseAndCheckExpr(bodyVal, env, depth + 1);
    env.vars.pop();
    if (!body.ok) return body;
    if (body.sort !== "bool") return { ok: false, code: "spec-type-error", message: `${op}.body must be bool, got ${body.sort}` };
    return {
      ok: true,
      expr: { op: "quant", quant: op === "forall_u64" ? "forall" : "exists", varName, lo: lo.expr, hi: hi.expr, body: body.expr },
      sort: "bool",
    };
  }

  if (op === "fold_at") {
    const bad = checkAllowedKeys(obj, ["op", "name", "index"], "fold_at");
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    const name = asString(objGet(obj, "name"));
    const idxVal = objGet(obj, "index");
    if (name === null || idxVal === null) return { ok: false, code: "spec-invalid", message: "fold_at requires name and index" };
    const fold = lookupFold(env.folds, name);
    if (fold === null) return { ok: false, code: "spec-unknown-ident", message: `unknown fold '${name}'` };
    if (foldMemKind(fold) === "post" && !env.allowPostMem) {
      return { ok: false, code: "spec-invalid", message: `post-state fold '${name}' is allowed only in ensures` };
    }
    const idx = parseAndCheckExpr(idxVal, env, depth + 1);
    if (!idx.ok) return idx;
    if (idx.sort !== "u64" && idx.sort !== "u32") {
      return { ok: false, code: "spec-type-error", message: `fold_at.index must be u32 or u64, got ${idx.sort}` };
    }
    const idxExpr: SpecExpr = idx.sort === "u32" ? { op: "zext", target: "u64", x: idx.expr } : idx.expr;
    return { ok: true, expr: { op: "fold_at", name, index: idxExpr }, sort: fold.sort };
  }

  if (op === "mem_unchanged_all") {
    const bad = checkAllowedKeys(obj, ["op"], "mem_unchanged_all");
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    if (!env.allowPostMem) return { ok: false, code: "spec-invalid", message: "mem_unchanged_all is allowed only in ensures" };
    return { ok: true, expr: { op: "mem_unchanged_all" }, sort: "bool" };
  }

  if (op === "frame_outside" && objGet(obj, "regions") === null) {
    const bad = checkAllowedKeys(obj, ["op", "ptr", "off", "len"], "frame_outside");
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    if (!env.allowPostMem) return { ok: false, code: "spec-invalid", message: "frame_outside is allowed only in ensures" };
    const ptr = asString(objGet(obj, "ptr"));
    if (ptr === null) return { ok: false, code: "spec-invalid", message: "frame_outside.ptr must be string" };
    const p = lookupParam(env.params, ptr);
    if (p === null || p.kind !== "ptr") return { ok: false, code: "spec-type-error", message: `frame_outside.ptr '${ptr}' is not a pointer parameter` };
    const offVal = objGet(obj, "off");
    const lenVal = objGet(obj, "len");
    if (offVal === null || lenVal === null) return { ok: false, code: "spec-invalid", message: "frame_outside requires ptr, off, len" };
    const off = parseAndCheckExpr(offVal, env, depth + 1);
    if (!off.ok) return off;
    const len = parseAndCheckExpr(lenVal, env, depth + 1);
    if (!len.ok) return len;
    if (off.sort !== "u64" || len.sort !== "u64") return { ok: false, code: "spec-type-error", message: "frame_outside off and len must be u64" };
    return { ok: true, expr: { op: "frame_outside", ptr, off: off.expr, len: len.expr }, sort: "bool" };
  }

  if (op === "frame_outside_many" || (op === "frame_outside" && objGet(obj, "regions") !== null)) {
    const bad = checkAllowedKeys(obj, ["op", "regions"], op);
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    if (!env.allowPostMem) return { ok: false, code: "spec-invalid", message: `${op} is allowed only in ensures` };
    const regArr = asArr(objGet(obj, "regions"));
    if (regArr === null || regArr.length === 0) {
      return { ok: false, code: "spec-invalid", message: `${op}.regions must be a non-empty array` };
    }
    if (regArr.length > MAX_FRAME_OUTSIDE_REGIONS) {
      return { ok: false, code: "spec-too-large", message: `${op}.regions count (${String(regArr.length)}) exceeds cap of ${String(MAX_FRAME_OUTSIDE_REGIONS)}` };
    }
    const regions: SpecFrameRegion[] = [];
    for (let i = 0; i < regArr.length; i++) {
      const rObj = asObj(regArr[i] as JsonValue);
      if (rObj === null) return { ok: false, code: "spec-invalid", message: `${op}.regions[${String(i)}] must be an object` };
      const badR = checkAllowedKeys(rObj, ["ptr", "off", "len"], `${op}.regions[${String(i)}]`);
      if (badR !== null) return { ok: false, code: "spec-invalid", message: badR };
      const ptr = asString(objGet(rObj, "ptr"));
      if (ptr === null) return { ok: false, code: "spec-invalid", message: `${op}.regions[${String(i)}].ptr must be string` };
      const p = lookupParam(env.params, ptr);
      if (p === null || p.kind !== "ptr") {
        return { ok: false, code: "spec-type-error", message: `${op}.regions[${String(i)}].ptr '${ptr}' is not a pointer parameter` };
      }
      const offVal = objGet(rObj, "off");
      const lenVal = objGet(rObj, "len");
      if (offVal === null || lenVal === null) {
        return { ok: false, code: "spec-invalid", message: `${op}.regions[${String(i)}] requires ptr, off, len` };
      }
      const off = parseAndCheckExpr(offVal, env, depth + 1);
      if (!off.ok) return off;
      const len = parseAndCheckExpr(lenVal, env, depth + 1);
      if (!len.ok) return len;
      if (off.sort !== "u64" || len.sort !== "u64") {
        return { ok: false, code: "spec-type-error", message: `${op}.regions[${String(i)}] off and len must be u64` };
      }
      regions.push({ ptr, off: off.expr, len: len.expr });
    }
    return { ok: true, expr: { op: "frame_outside_many", regions }, sort: "bool" };
  }

  if (
    op === "fp_add" || op === "fp_sub" || op === "fp_mul" ||
    op === "fp_div" || op === "fp_min" || op === "fp_max"
  ) {
    const bad = checkAllowedKeys(obj, ["op", "a", "b", "rm"], op);
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    const rmNode = objGet(obj, "rm");
    const rmRaw = rmNode === null ? null : asString(rmNode);
    if (rmNode !== null && rmRaw === null) return { ok: false, code: "spec-invalid", message: `${op}.rm must be a string` };
    const rm = parseFpRoundingMode(rmRaw);
    if (rm === null) return { ok: false, code: "spec-invalid", message: `${op}.rm must be RNE, RTZ, RTP, or RTN` };
    const aVal = objGet(obj, "a");
    const bVal = objGet(obj, "b");
    if (aVal === null || bVal === null) return { ok: false, code: "spec-invalid", message: `${op} requires 'a' and 'b'` };
    const a = parseAndCheckExpr(aVal, env, depth + 1);
    if (!a.ok) return a;
    const b = parseAndCheckExpr(bVal, env, depth + 1);
    if (!b.ok) return b;
    if (!isFpSort(a.sort) || a.sort !== b.sort) {
      return { ok: false, code: "spec-type-error", message: `${op} requires matching f32/f64 sorts, got ${a.sort} and ${b.sort}` };
    }
    return { ok: true, expr: { op: "fp_bin", fpOp: op as SpecFpBinOp, sort: a.sort, rm, a: a.expr, b: b.expr }, sort: a.sort };
  }

  if (op === "fp_fma") {
    const bad = checkAllowedKeys(obj, ["op", "a", "b", "c", "rm"], "fp_fma");
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    const rmNode = objGet(obj, "rm");
    const rmRaw = rmNode === null ? null : asString(rmNode);
    if (rmNode !== null && rmRaw === null) return { ok: false, code: "spec-invalid", message: "fp_fma.rm must be a string" };
    const rm = parseFpRoundingMode(rmRaw);
    if (rm === null) return { ok: false, code: "spec-invalid", message: "fp_fma.rm must be RNE, RTZ, RTP, or RTN" };
    const aVal = objGet(obj, "a");
    const bVal = objGet(obj, "b");
    const cVal = objGet(obj, "c");
    if (aVal === null || bVal === null || cVal === null) return { ok: false, code: "spec-invalid", message: "fp_fma requires 'a', 'b', and 'c'" };
    const a = parseAndCheckExpr(aVal, env, depth + 1);
    if (!a.ok) return a;
    const b = parseAndCheckExpr(bVal, env, depth + 1);
    if (!b.ok) return b;
    const c = parseAndCheckExpr(cVal, env, depth + 1);
    if (!c.ok) return c;
    if (!isFpSort(a.sort) || a.sort !== b.sort || a.sort !== c.sort) {
      return { ok: false, code: "spec-type-error", message: `fp_fma requires matching f32/f64 sorts, got ${a.sort}, ${b.sort}, ${c.sort}` };
    }
    return { ok: true, expr: { op: "fp_fma", sort: a.sort, rm, a: a.expr, b: b.expr, c: c.expr }, sort: a.sort };
  }

  if (op === "fp_neg" || op === "fp_abs" || op === "fp_sqrt") {
    const bad = checkAllowedKeys(obj, ["op", "x", "rm"], op);
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    const rmNode = objGet(obj, "rm");
    const rmRaw = rmNode === null ? null : asString(rmNode);
    if (rmNode !== null && rmRaw === null) return { ok: false, code: "spec-invalid", message: `${op}.rm must be a string` };
    const rm = parseFpRoundingMode(rmRaw);
    if (rm === null) return { ok: false, code: "spec-invalid", message: `${op}.rm must be RNE, RTZ, RTP, or RTN` };
    const xVal = objGet(obj, "x");
    if (xVal === null) return { ok: false, code: "spec-invalid", message: `${op} requires 'x'` };
    const x = parseAndCheckExpr(xVal, env, depth + 1);
    if (!x.ok) return x;
    if (!isFpSort(x.sort)) return { ok: false, code: "spec-type-error", message: `${op} requires f32 or f64, got ${x.sort}` };
    return { ok: true, expr: { op: "fp_un", fpOp: op as SpecFpUnOp, sort: x.sort, rm, x: x.expr }, sort: x.sort };
  }

  if (
    op === "fp_eq" || op === "fp_lt" || op === "fp_le" ||
    op === "fp_gt" || op === "fp_ge" || op === "fp_bit_eq"
  ) {
    const bad = checkAllowedKeys(obj, ["op", "a", "b"], op);
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    const aVal = objGet(obj, "a");
    const bVal = objGet(obj, "b");
    if (aVal === null || bVal === null) return { ok: false, code: "spec-invalid", message: `${op} requires 'a' and 'b'` };
    const a = parseAndCheckExpr(aVal, env, depth + 1);
    if (!a.ok) return a;
    const b = parseAndCheckExpr(bVal, env, depth + 1);
    if (!b.ok) return b;
    if (!isFpSort(a.sort) || a.sort !== b.sort) {
      return { ok: false, code: "spec-type-error", message: `${op} requires matching f32/f64 sorts, got ${a.sort} and ${b.sort}` };
    }
    return { ok: true, expr: { op: "fp_cmp", cmpOp: op as SpecFpCmpOp, sort: a.sort, a: a.expr, b: b.expr }, sort: "bool" };
  }

  if (
    op === "fp_is_nan" || op === "fp_is_inf" || op === "fp_is_zero" ||
    op === "fp_is_normal" || op === "fp_is_subnormal" || op === "fp_is_finite"
  ) {
    const bad = checkAllowedKeys(obj, ["op", "x"], op);
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    const xVal = objGet(obj, "x");
    if (xVal === null) return { ok: false, code: "spec-invalid", message: `${op} requires 'x'` };
    const x = parseAndCheckExpr(xVal, env, depth + 1);
    if (!x.ok) return x;
    if (!isFpSort(x.sort)) return { ok: false, code: "spec-type-error", message: `${op} requires f32 or f64, got ${x.sort}` };
    const predMap: Record<string, SpecFpPredOp> = {
      fp_is_nan: "is_nan",
      fp_is_inf: "is_inf",
      fp_is_zero: "is_zero",
      fp_is_normal: "is_normal",
      fp_is_subnormal: "is_subnormal",
      fp_is_finite: "is_finite",
    };
    return { ok: true, expr: { op: "fp_pred", pred: predMap[op] as SpecFpPredOp, sort: x.sort, x: x.expr }, sort: "bool" };
  }

  if (op === "fp_from_bv" || op === "fp_to_bv" || op === "fp_to_fp") {
    const bad = checkAllowedKeys(obj, ["op", "x", "to", "rm"], op);
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    const rmNode = objGet(obj, "rm");
    const rmRaw = rmNode === null ? null : asString(rmNode);
    if (rmNode !== null && rmRaw === null) return { ok: false, code: "spec-invalid", message: `${op}.rm must be a string` };
    const rm = parseFpRoundingMode(rmRaw);
    if (rm === null) return { ok: false, code: "spec-invalid", message: `${op}.rm must be RNE, RTZ, RTP, or RTN` };
    const xVal = objGet(obj, "x");
    if (xVal === null) return { ok: false, code: "spec-invalid", message: `${op} requires 'x'` };
    const x = parseAndCheckExpr(xVal, env, depth + 1);
    if (!x.ok) return x;
    const toRaw = asString(objGet(obj, "to"));
    if (op === "fp_from_bv") {
      if (x.sort !== "u32" && x.sort !== "u64") {
        return { ok: false, code: "spec-type-error", message: `fp_from_bv requires u32 or u64 input, got ${x.sort}` };
      }
      const toSort: "f32" | "f64" = x.sort === "u32" ? "f32" : "f64";
      if (toRaw !== null && toRaw !== toSort) {
        return { ok: false, code: "spec-type-error", message: `fp_from_bv on ${x.sort} must target ${toSort}` };
      }
      return { ok: true, expr: { op: "fp_cast", kind: "from_bv", fromSort: x.sort, toSort, rm, x: x.expr }, sort: toSort };
    }
    if (op === "fp_to_bv") {
      if (!isFpSort(x.sort)) {
        return { ok: false, code: "spec-type-error", message: `fp_to_bv requires f32 or f64 input, got ${x.sort}` };
      }
      const toSort: "u32" | "u64" = x.sort === "f32" ? "u32" : "u64";
      if (toRaw !== null && toRaw !== toSort) {
        return { ok: false, code: "spec-type-error", message: `fp_to_bv on ${x.sort} must target ${toSort}` };
      }
      return { ok: true, expr: { op: "fp_cast", kind: "to_bv", fromSort: x.sort, toSort, rm, x: x.expr }, sort: toSort };
    }
    if (!isFpSort(x.sort)) return { ok: false, code: "spec-type-error", message: `fp_to_fp requires f32 or f64 input, got ${x.sort}` };
    if (toRaw !== "f32" && toRaw !== "f64") return { ok: false, code: "spec-type-error", message: "fp_to_fp requires 'to': 'f32' or 'f64'" };
    return { ok: true, expr: { op: "fp_cast", kind: "to_fp", fromSort: x.sort, toSort: toRaw, rm, x: x.expr }, sort: toRaw };
  }

  if (op === "vec4f_lane") {
    const bad = checkAllowedKeys(obj, ["op", "x", "lane"], "vec4f_lane");
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    const xVal = objGet(obj, "x");
    if (xVal === null) return { ok: false, code: "spec-invalid", message: "vec4f_lane requires 'x'" };
    const lane = asSafeInt(objGet(obj, "lane"));
    if (lane === null || lane < 0 || lane > 3) {
      return { ok: false, code: "spec-invalid", message: "vec4f_lane.lane must be an integer in [0, 3]" };
    }
    const x = parseAndCheckExpr(xVal, env, depth + 1);
    if (!x.ok) return x;
    if (x.sort !== "vec4f") {
      return { ok: false, code: "spec-type-error", message: `vec4f_lane requires vec4f input, got ${x.sort}` };
    }
    return { ok: true, expr: { op: "vec4f_lane", x: x.expr, lane: lane as 0 | 1 | 2 | 3 }, sort: "f32" };
  }

  if (op === "vec2d_lane") {
    const bad = checkAllowedKeys(obj, ["op", "x", "lane"], "vec2d_lane");
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    const xVal = objGet(obj, "x");
    if (xVal === null) return { ok: false, code: "spec-invalid", message: "vec2d_lane requires 'x'" };
    const lane = asSafeInt(objGet(obj, "lane"));
    if (lane === null || lane < 0 || lane > 1) {
      return { ok: false, code: "spec-invalid", message: "vec2d_lane.lane must be an integer in [0, 1]" };
    }
    const x = parseAndCheckExpr(xVal, env, depth + 1);
    if (!x.ok) return x;
    if (x.sort !== "vec2d") {
      return { ok: false, code: "spec-type-error", message: `vec2d_lane requires vec2d input, got ${x.sort}` };
    }
    return { ok: true, expr: { op: "vec2d_lane", x: x.expr, lane: lane as 0 | 1 }, sort: "f64" };
  }

  return { ok: false, code: "spec-invalid", message: `unknown expression op '${op}'` };
}

const MAX_SPEC_SECRET_SPANS = 64;
const MAX_DECLASSIFY_REASON_CHARS = 256;

function isValidReasonString(s: string): boolean {
  if (s.length === 0 || s.length > MAX_DECLASSIFY_REASON_CHARS) return false;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c < 0x20 || c > 0x7e) return false;
  }
  return true;
}

function spanExprUsesParam(expr: SpecSpanExpr | null, name: string): boolean {
  if (expr === null) return false;
  if (expr.op === "const") return false;
  if (expr.op === "param") return expr.name === name;
  return spanExprUsesParam(expr.a, name) || spanExprUsesParam(expr.b, name);
}

function parseByteSpanRef(
  val: JsonValue | null,
  params: readonly SpecParam[],
  label: string,
): { ok: true; ref: SpecByteSpanRef } | { ok: false; code: string; message: string } {
  if (val === null) {
    return { ok: false, code: "spec-secret-invalid-span", message: `${label} is required` };
  }
  const n = asSafeInt(val);
  if (n !== null) {
    if (n < 0 || n > PROFILE_MAX_TRACKED) {
      return { ok: false, code: "spec-secret-invalid-span", message: `${label} integer must be in [0, ${String(PROFILE_MAX_TRACKED)}]` };
    }
    return { ok: true, ref: { kind: "const", value: n } };
  }
  const name = asString(val);
  if (name !== null) {
    const p = lookupParam(params, name);
    if (p === null) {
      return { ok: false, code: "spec-secret-unknown-ident", message: `${label} references unknown parameter '${name}'` };
    }
    if (p.kind !== "int") {
      return { ok: false, code: "spec-secret-invalid-span", message: `${label} parameter '${name}' must be kind 'int', not '${p.kind}'` };
    }
    return { ok: true, ref: { kind: "param", name } };
  }
  return { ok: false, code: "spec-secret-invalid-span", message: `${label} must be a non-negative integer or int parameter name` };
}

function checkByteSpanBounds(
  ptrParam: SpecParam & { kind: "ptr" },
  offBytes: SpecByteSpanRef,
  lenBytes: SpecByteSpanRef,
  label: string,
): { ok: true } | { ok: false; code: string; message: string } {
  if (lenBytes.kind === "const" && lenBytes.value === 0) {
    return { ok: false, code: "spec-secret-invalid-span", message: `${label}.len_bytes must be positive` };
  }
  if (ptrParam.fixedSpan !== null) {
    if (offBytes.kind === "const" && offBytes.value > ptrParam.fixedSpan) {
      return { ok: false, code: "spec-secret-span-out-of-bounds", message: `${label}.off_bytes (${String(offBytes.value)}) exceeds fixed_span (${String(ptrParam.fixedSpan)})` };
    }
    if (lenBytes.kind === "const" && lenBytes.value > ptrParam.fixedSpan) {
      return { ok: false, code: "spec-secret-span-out-of-bounds", message: `${label}.len_bytes (${String(lenBytes.value)}) exceeds fixed_span (${String(ptrParam.fixedSpan)})` };
    }
    if (offBytes.kind === "const" && lenBytes.kind === "const" && offBytes.value + lenBytes.value > ptrParam.fixedSpan) {
      return {
        ok: false,
        code: "spec-secret-span-out-of-bounds",
        message: `${label} span [${String(offBytes.value)}, ${String(offBytes.value + lenBytes.value)}) exceeds fixed_span (${String(ptrParam.fixedSpan)})`,
      };
    }
  }
  return { ok: true };
}

function spansOverlap(
  aOff: SpecByteSpanRef,
  aLen: SpecByteSpanRef,
  bOff: SpecByteSpanRef,
  bLen: SpecByteSpanRef,
): boolean {
  if (aOff.kind === "const" && aLen.kind === "const" && bOff.kind === "const" && bLen.kind === "const") {
    const aEnd = aOff.value + aLen.value;
    const bEnd = bOff.value + bLen.value;
    return aOff.value < bEnd && bOff.value < aEnd;
  }
  // If both start at 0 with symbolic length, or share identical offset, conservatively treat as overlapping.
  if (aOff.kind === "const" && bOff.kind === "const" && aOff.value === bOff.value) {
    return true;
  }
  if (aOff.kind === "param" && bOff.kind === "param" && aOff.name === bOff.name) {
    return true;
  }
  // When one span covers from 0 to a symbolic length on the same ptr, another span on the same ptr may overlap.
  return true;
}

function parseAndValidateSecrets(
  val: JsonValue,
  params: readonly SpecParam[],
  returns: readonly SpecResult[],
): { ok: true; secrets: SpecSecrets } | { ok: false; code: string; message: string } {
  const obj = asObj(val);
  if (obj === null) {
    return { ok: false, code: "spec-invalid", message: "secrets must be a JSON object" };
  }
  const badRoot = checkAllowedKeys(obj, ["params", "returns", "outputs", "erase"], "secrets");
  if (badRoot !== null) {
    return { ok: false, code: "spec-invalid", message: badRoot };
  }

  // 1. secrets.params (required, non-empty)
  const spVal = objGet(obj, "params");
  const spArr = asArr(spVal);
  if (spArr === null) {
    return { ok: false, code: "spec-invalid", message: "secrets.params must be an array" };
  }
  if (spArr.length === 0) {
    return { ok: false, code: "spec-secret-empty", message: "secrets.params must declare at least one secret parameter" };
  }
  if (spArr.length > MAX_SPEC_PARAMS) {
    return { ok: false, code: "spec-too-large", message: `secrets.params count exceeds ${String(MAX_SPEC_PARAMS)}` };
  }
  const secretParams: SpecSecretParam[] = [];
  const seenParams = new Set<string>();
  for (let i = 0; i < spArr.length; i++) {
    const item = asObj(spArr[i] as JsonValue);
    if (item === null) return { ok: false, code: "spec-invalid", message: `secrets.params[${String(i)}] must be an object` };
    const bad = checkAllowedKeys(item, ["name", "scope"], `secrets.params[${String(i)}]`);
    if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
    const name = asString(objGet(item, "name"));
    const scopeRaw = asString(objGet(item, "scope"));
    if (name === null) return { ok: false, code: "spec-invalid", message: `secrets.params[${String(i)}].name must be a string` };
    if (seenParams.has(name)) return { ok: false, code: "spec-secret-duplicate", message: `duplicate secret parameter '${name}'` };
    seenParams.add(name);
    const param = lookupParam(params, name);
    if (param === null) return { ok: false, code: "spec-secret-unknown-ident", message: `secrets.params references unknown parameter '${name}'` };
    if (scopeRaw !== "value" && scopeRaw !== "pointee" && scopeRaw !== "both") {
      return { ok: false, code: "spec-secret-invalid-scope", message: `secrets.params[${String(i)}].scope must be 'value', 'pointee', or 'both'` };
    }
    const scope: SpecSecretScope = scopeRaw;
    if (param.kind === "int") {
      if (scope !== "value") {
        return { ok: false, code: "spec-secret-invalid-scope", message: `int parameter '${name}' supports only scope 'value', got '${scope}'` };
      }
      for (let j = 0; j < params.length; j++) {
        const other = params[j] as SpecParam;
        if (other.kind === "ptr" && (other.spanParam === name || spanExprUsesParam(other.spanExpr, name))) {
          return {
            ok: false,
            code: "spec-secret-span-driver",
            message: `int parameter '${name}' drives the span of pointer '${other.name}' and cannot be marked secret`,
          };
        }
      }
    } else if (param.kind === "ptr") {
      if ((scope === "pointee" || scope === "both") && param.access === "write") {
        return {
          ok: false,
          code: "spec-secret-invalid-scope",
          message: `write-only pointer '${name}' cannot declare input secret scope '${scope}'`,
        };
      }
    }
    secretParams.push({ name, scope });
  }

  // 2. secrets.returns (optional)
  const secretReturns: SpecSecretReturn[] = [];
  const srVal = objGet(obj, "returns");
  if (srVal !== null) {
    const srArr = asArr(srVal);
    if (srArr === null) return { ok: false, code: "spec-invalid", message: "secrets.returns must be an array" };
    if (srArr.length > MAX_SPEC_RETURNS) {
      return { ok: false, code: "spec-too-large", message: `secrets.returns count exceeds ${String(MAX_SPEC_RETURNS)}` };
    }
    const seenRet = new Set<string>();
    for (let i = 0; i < srArr.length; i++) {
      const item = asObj(srArr[i] as JsonValue);
      if (item === null) return { ok: false, code: "spec-invalid", message: `secrets.returns[${String(i)}] must be an object` };
      const bad = checkAllowedKeys(item, ["name", "classification", "reason"], `secrets.returns[${String(i)}]`);
      if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
      const name = asString(objGet(item, "name"));
      const clsRaw = asString(objGet(item, "classification"));
      if (name === null) return { ok: false, code: "spec-invalid", message: `secrets.returns[${String(i)}].name must be a string` };
      if (seenRet.has(name)) return { ok: false, code: "spec-secret-duplicate", message: `duplicate secret return '${name}'` };
      seenRet.add(name);
      if (lookupResult(returns, name) === null) {
        return { ok: false, code: "spec-secret-unknown-ident", message: `secrets.returns references unknown return '${name}'` };
      }
      if (clsRaw !== "public" && clsRaw !== "secret" && clsRaw !== "declassified") {
        return { ok: false, code: "spec-invalid", message: `secrets.returns[${String(i)}].classification must be 'public', 'secret', or 'declassified'` };
      }
      const classification: SpecSecretClassification = clsRaw;
      const reasonVal = objGet(item, "reason");
      let reason: string | null = null;
      if (classification === "declassified") {
        const rs = asString(reasonVal);
        if (rs === null || !isValidReasonString(rs)) {
          return {
            ok: false,
            code: "spec-secret-declassify-missing-reason",
            message: `declassified return '${name}' requires a non-empty printable ASCII reason (1..${String(MAX_DECLASSIFY_REASON_CHARS)} chars)`,
          };
        }
        reason = rs;
      } else if (reasonVal !== null) {
        return { ok: false, code: "spec-invalid", message: `return '${name}' with classification '${classification}' must not include 'reason'` };
      }
      secretReturns.push({ name, classification, reason });
    }
  }

  // 3. secrets.outputs (optional)
  const secretOutputs: SpecSecretOutput[] = [];
  const soVal = objGet(obj, "outputs");
  if (soVal !== null) {
    const soArr = asArr(soVal);
    if (soArr === null) return { ok: false, code: "spec-invalid", message: "secrets.outputs must be an array" };
    if (soArr.length > MAX_SPEC_SECRET_SPANS) {
      return { ok: false, code: "spec-too-large", message: `secrets.outputs count exceeds ${String(MAX_SPEC_SECRET_SPANS)}` };
    }
    for (let i = 0; i < soArr.length; i++) {
      const label = `secrets.outputs[${String(i)}]`;
      const item = asObj(soArr[i] as JsonValue);
      if (item === null) return { ok: false, code: "spec-invalid", message: `${label} must be an object` };
      const bad = checkAllowedKeys(item, ["ptr", "off_bytes", "len_bytes", "classification", "reason"], label);
      if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
      const ptrName = asString(objGet(item, "ptr"));
      if (ptrName === null) return { ok: false, code: "spec-invalid", message: `${label}.ptr must be a string` };
      const ptrParam = lookupParam(params, ptrName);
      if (ptrParam === null) return { ok: false, code: "spec-secret-unknown-ident", message: `${label}.ptr references unknown parameter '${ptrName}'` };
      if (ptrParam.kind !== "ptr" || ptrParam.access === "read") {
        return { ok: false, code: "spec-secret-invalid-span", message: `${label}.ptr '${ptrName}' must be a writable pointer parameter` };
      }
      const offRes = parseByteSpanRef(objGet(item, "off_bytes"), params, `${label}.off_bytes`);
      if (!offRes.ok) return offRes;
      const lenRes = parseByteSpanRef(objGet(item, "len_bytes"), params, `${label}.len_bytes`);
      if (!lenRes.ok) return lenRes;
      const bnd = checkByteSpanBounds(ptrParam, offRes.ref, lenRes.ref, label);
      if (!bnd.ok) return bnd;
      const clsRaw = asString(objGet(item, "classification"));
      if (clsRaw !== "secret" && clsRaw !== "declassified") {
        return { ok: false, code: "spec-invalid", message: `${label}.classification must be 'secret' or 'declassified'` };
      }
      const reasonVal = objGet(item, "reason");
      let reason: string | null = null;
      if (clsRaw === "declassified") {
        const rs = asString(reasonVal);
        if (rs === null || !isValidReasonString(rs)) {
          return { ok: false, code: "spec-secret-declassify-missing-reason", message: `${label} declassified output requires a valid printable ASCII reason` };
        }
        reason = rs;
      } else if (reasonVal !== null) {
        return { ok: false, code: "spec-invalid", message: `${label} with classification 'secret' must not include 'reason'` };
      }
      for (let j = 0; j < secretOutputs.length; j++) {
        const prev = secretOutputs[j] as SpecSecretOutput;
        if (prev.ptr === ptrName && spansOverlap(prev.offBytes, prev.lenBytes, offRes.ref, lenRes.ref)) {
          return { ok: false, code: "spec-secret-span-overlap", message: `${label} overlaps an earlier secrets.outputs span on '${ptrName}'` };
        }
      }
      secretOutputs.push({ ptr: ptrName, offBytes: offRes.ref, lenBytes: lenRes.ref, classification: clsRaw, reason });
    }
  }

  // 4. secrets.erase (required object)
  const erVal = objGet(obj, "erase");
  const erObj = asObj(erVal);
  if (erObj === null) {
    return { ok: false, code: "spec-invalid", message: "secrets.erase must be a JSON object" };
  }
  const badErase = checkAllowedKeys(erObj, ["registers", "flags", "stack", "memory"], "secrets.erase");
  if (badErase !== null) return { ok: false, code: "spec-invalid", message: badErase };

  const regVal = objGet(erObj, "registers");
  if (regVal !== null) {
    const rs = asString(regVal);
    if (rs !== "all_non_return") {
      return { ok: false, code: "spec-secret-erasure-weakened", message: "secrets.erase.registers must be 'all_non_return'" };
    }
  }
  const flagsVal = objGet(erObj, "flags");
  if (flagsVal !== null) {
    const fb = asBool(flagsVal);
    if (fb !== true) {
      return { ok: false, code: "spec-secret-erasure-weakened", message: "secrets.erase.flags must be true" };
    }
  }
  const stackVal = objGet(erObj, "stack");
  if (stackVal !== null) {
    const ss = asString(stackVal);
    if (ss !== "allocated_and_red_zone") {
      return { ok: false, code: "spec-secret-erasure-weakened", message: "secrets.erase.stack must be 'allocated_and_red_zone'" };
    }
  }

  const eraseMemory: SpecSecretEraseMemory[] = [];
  const emVal = objGet(erObj, "memory");
  if (emVal !== null) {
    const emArr = asArr(emVal);
    if (emArr === null) return { ok: false, code: "spec-invalid", message: "secrets.erase.memory must be an array" };
    if (emArr.length > MAX_SPEC_SECRET_SPANS) {
      return { ok: false, code: "spec-too-large", message: `secrets.erase.memory count exceeds ${String(MAX_SPEC_SECRET_SPANS)}` };
    }
    for (let i = 0; i < emArr.length; i++) {
      const label = `secrets.erase.memory[${String(i)}]`;
      const item = asObj(emArr[i] as JsonValue);
      if (item === null) return { ok: false, code: "spec-invalid", message: `${label} must be an object` };
      const bad = checkAllowedKeys(item, ["ptr", "off_bytes", "len_bytes"], label);
      if (bad !== null) return { ok: false, code: "spec-invalid", message: bad };
      const ptrName = asString(objGet(item, "ptr"));
      if (ptrName === null) return { ok: false, code: "spec-invalid", message: `${label}.ptr must be a string` };
      const ptrParam = lookupParam(params, ptrName);
      if (ptrParam === null) return { ok: false, code: "spec-secret-unknown-ident", message: `${label}.ptr references unknown parameter '${ptrName}'` };
      if (ptrParam.kind !== "ptr") {
        return { ok: false, code: "spec-secret-invalid-span", message: `${label}.ptr '${ptrName}' must be a pointer parameter` };
      }
      if (ptrParam.access === "read") {
        return { ok: false, code: "spec-secret-readonly-erase", message: `${label}.ptr '${ptrName}' is read-only and cannot be erased` };
      }
      const offRes = parseByteSpanRef(objGet(item, "off_bytes"), params, `${label}.off_bytes`);
      if (!offRes.ok) return offRes;
      const lenRes = parseByteSpanRef(objGet(item, "len_bytes"), params, `${label}.len_bytes`);
      if (!lenRes.ok) return lenRes;
      const bnd = checkByteSpanBounds(ptrParam, offRes.ref, lenRes.ref, label);
      if (!bnd.ok) return bnd;
      for (let j = 0; j < eraseMemory.length; j++) {
        const prev = eraseMemory[j] as SpecSecretEraseMemory;
        if (prev.ptr === ptrName && spansOverlap(prev.offBytes, prev.lenBytes, offRes.ref, lenRes.ref)) {
          return { ok: false, code: "spec-secret-span-overlap", message: `${label} overlaps an earlier secrets.erase.memory span on '${ptrName}'` };
        }
      }
      for (let j = 0; j < secretOutputs.length; j++) {
        const out = secretOutputs[j] as SpecSecretOutput;
        if (out.ptr === ptrName && spansOverlap(out.offBytes, out.lenBytes, offRes.ref, lenRes.ref)) {
          return { ok: false, code: "spec-secret-conflict", message: `${label} conflicts with secrets.outputs span on '${ptrName}'` };
        }
      }
      eraseMemory.push({ ptr: ptrName, offBytes: offRes.ref, lenBytes: lenRes.ref });
    }
  }

  return {
    ok: true,
    secrets: {
      params: secretParams,
      returns: secretReturns,
      outputs: secretOutputs,
      erase: {
        registers: "all_non_return",
        flags: true,
        stack: "allocated_and_red_zone",
        memory: eraseMemory,
      },
    },
  };
}

/**
 * Parses and statically sort-checks a `zerolang-spec-v1` JSON string.
 * When `contractText` is supplied, imports ABI parameter/result types and contract
 * bounds from `contract.json` and enforces `requires: []` (preconditions belong in
 * `contract.json` until Track E5b checks caller-side `requires`).
 */
export function parseAndValidateSpec(specText: string, contractText: string | null): SpecParseResult {
  if (specText.length > MAX_JSON_CHARS) {
    return fail("spec-too-large", `spec exceeds ${String(MAX_JSON_CHARS)} characters`);
  }
  const parsed = parseJson(specText, MAX_JSON_CHARS, MAX_SPEC_DEPTH + 16);
  if (!parsed.ok) {
    return fail("spec-parse-error", `${parsed.message} at offset ${String(parsed.offset)}`);
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return fail("spec-invalid", "spec root must be a JSON object");
  }
  const badRoot = checkAllowedKeys(root, ["schema", "func", "params", "returns", "lets", "folds", "requires", "ensures", "stack_bytes", "secrets", "fp_env"], "spec root");
  if (badRoot !== null) {
    return fail("spec-invalid", badRoot);
  }
  const funcVal = objGet(root, "func");
  if (funcVal !== null) {
    const funcStr = asString(funcVal);
    if (funcStr === null || funcStr.length === 0 || funcStr.length > 128) {
      return fail("spec-invalid", "func must be a non-empty string of at most 128 characters");
    }
  }
  const schema = asString(objGet(root, "schema"));
  if (schema !== SPEC_SCHEMA) {
    return fail("spec-invalid", `schema must be '${SPEC_SCHEMA}'`);
  }

  let contractId: string | null = null;
  let params: SpecParam[] = [];
  let returns: SpecResult[] = [];
  let stackBytes = 0;
  let redZoneBytes = 0;
  let disjointPairs: [string, string][] = [];
  let contractPreserves: string[] = [];

  if (contractText !== null) {
    const cParsed = parseJson(contractText);
    if (!cParsed.ok) {
      return fail("contract-parse-error", `${cParsed.message} at offset ${String(cParsed.offset)}`);
    }
    const cVal = validateContract(cParsed.value);
    if (!cVal.ok) {
      const msg = cVal.errors.length > 0 ? (cVal.errors[0] as { message: string }).message : "contract validation failed";
      return fail("contract-invalid", msg);
    }
    const imported = importContractSignature(cVal.value);
    if (!imported.ok) {
      return fail(imported.code, imported.message);
    }
    if (objGet(root, "params") !== null || objGet(root, "returns") !== null || objGet(root, "stack_bytes") !== null) {
      return fail("spec-invalid", "when --contract is supplied, params, returns, and stack_bytes are imported from contract.json and must not be duplicated in spec.json");
    }
    contractId = cVal.value.id;
    params = imported.params;
    returns = imported.returns;
    stackBytes = imported.stackBytes;
    redZoneBytes = imported.redZoneBytes;
    disjointPairs = imported.disjointPairs;
    contractPreserves = cVal.value.abi.preserves.slice();
  } else {
    const sbVal = objGet(root, "stack_bytes");
    if (sbVal !== null) {
      if (sbVal.kind !== "num" || !Number.isInteger(sbVal.value) || sbVal.value < 0 || sbVal.value > 65536) {
        return fail("spec-invalid", "stack_bytes must be an integer in [0, 65536]");
      }
      stackBytes = sbVal.value;
    }
    const pVal = objGet(root, "params");
    const rVal = objGet(root, "returns");
    if (pVal === null || rVal === null) {
      return fail("spec-invalid", "standalone spec.json (without --contract) requires 'params' and 'returns'");
    }
    const pRes = parseStandaloneParams(pVal);
    if (!pRes.ok) return fail(pRes.code, pRes.message);
    const rRes = parseStandaloneReturns(rVal);
    if (!rRes.ok) return fail(rRes.code, rRes.message);
    params = pRes.params;
    returns = rRes.returns;
  }

  const lets: SpecLet[] = [];
  const folds: SpecFold[] = [];

  // Parse optional folds
  const foldsVal = objGet(root, "folds");
  if (foldsVal !== null) {
    const fArr = asArr(foldsVal);
    if (fArr === null) return fail("spec-invalid", "folds must be an array");
    if (fArr.length > MAX_SPEC_FOLDS) {
      return fail("spec-too-large", `folds count (${String(fArr.length)}) exceeds cap of ${String(MAX_SPEC_FOLDS)}`);
    }
    const seenFolds = new Set<string>();
    for (let i = 0; i < fArr.length; i++) {
      const fObj = asObj(fArr[i] as JsonValue);
      if (fObj === null) return fail("spec-invalid", `folds[${String(i)}] must be an object`);
      const badF = checkAllowedKeys(fObj, ["name", "elem", "ptr", "ptr2", "mem", "count", "init", "step"], `folds[${String(i)}]`);
      if (badF !== null) return fail("spec-invalid", badF);
      const name = asString(objGet(fObj, "name"));
      const elem = asString(objGet(fObj, "elem"));
      const ptr = asString(objGet(fObj, "ptr"));
      const ptr2Val = objGet(fObj, "ptr2");
      const ptr2 = ptr2Val === null || ptr2Val.kind === "null" ? null : asString(ptr2Val);
      if (ptr2Val !== null && ptr2Val.kind !== "null" && ptr2 === null) {
        return fail("spec-invalid", `fold '${String(name)}' ptr2 must be a pointer parameter name or null`);
      }
      const memVal = objGet(fObj, "mem");
      const memRaw = memVal === null ? "pre" : asString(memVal);
      if (memRaw !== "pre" && memRaw !== "post") {
        return fail("spec-invalid", `fold '${String(name)}' mem must be 'pre' or 'post'`);
      }
      const countVal = objGet(fObj, "count");
      if (name === null || !isValidSpecIdent(name)) return fail("spec-invalid", `folds[${String(i)}].name must be a valid identifier`);
      if (seenFolds.has(name)) {
        return fail("spec-invalid", `duplicate fold '${name}'`);
      }
      seenFolds.add(name);
      if (
        elem !== "u8" &&
        elem !== "u16le" &&
        elem !== "u32le" &&
        elem !== "u64le" &&
        elem !== "f32le" &&
        elem !== "f64le"
      ) {
        return fail("spec-type-error", `fold '${name}' elem must be 'u8', 'u16le', 'u32le', 'u64le', 'f32le', or 'f64le'`);
      }
      if (ptr === null || countVal === null) return fail("spec-invalid", `fold '${name}' requires ptr and count`);
      const pPtr = lookupParam(params, ptr);
      if (pPtr === null || pPtr.kind !== "ptr") return fail("spec-type-error", `fold '${name}' ptr '${ptr}' is not a pointer parameter`);
      if (ptr2 !== null) {
        const pPtr2 = lookupParam(params, ptr2);
        if (pPtr2 === null || pPtr2.kind !== "ptr") {
          return fail("spec-type-error", `fold '${name}' ptr2 '${ptr2}' is not a pointer parameter`);
        }
      }
      const initEnv: TypeEnv = {
        params, returns, lets, folds, vars: [], allowResult: false, allowPostMem: false, accSort: null, elemSort: null, elem2Sort: null,
      };
      let countParam: string | null = null;
      let countExpr: SpecExpr;
      let rawCountExpr: SpecExpr | undefined = undefined;
      if (countVal.kind === "str") {
        const pCnt = lookupParam(params, countVal.value);
        if (pCnt === null || pCnt.kind !== "int" || (pCnt.sort !== "u64" && pCnt.sort !== "u32")) {
          return fail("spec-type-error", `fold '${name}' count '${countVal.value}' must be a u32 or u64 parameter`);
        }
        countParam = countVal.value;
        const pRef: SpecExpr = { op: "param", name: countVal.value };
        countExpr = pCnt.sort === "u32" ? { op: "zext", target: "u64", x: pRef } : pRef;
      } else if (countVal.kind === "obj") {
        const cntRes = parseAndCheckExpr(countVal, initEnv, 0);
        if (!cntRes.ok) return fail(cntRes.code, cntRes.message);
        if (cntRes.sort !== "u64" && cntRes.sort !== "u32") {
          return fail("spec-type-error", `fold '${name}' count expression must have sort u32 or u64, got ${cntRes.sort}`);
        }
        rawCountExpr = cntRes.expr;
        countExpr = cntRes.sort === "u32" ? { op: "zext", target: "u64", x: cntRes.expr } : cntRes.expr;
      } else {
        return fail("spec-invalid", `fold '${name}' count must be a parameter name string or expression object`);
      }
      const initVal = objGet(fObj, "init");
      const stepVal = objGet(fObj, "step");
      if (initVal === null || stepVal === null) return fail("spec-invalid", `fold '${name}' requires init and step`);
      const initRes = parseAndCheckExpr(initVal, initEnv, 0);
      if (!initRes.ok) return fail(initRes.code, initRes.message);
      const elemSort: SpecSort = foldElemSort(elem as SpecFoldElem);
      const stepEnv: TypeEnv = {
        params,
        returns,
        lets,
        folds,
        vars: [],
        allowResult: false,
        allowPostMem: false,
        allowIdx: true,
        accSort: initRes.sort,
        elemSort,
        elem2Sort: ptr2 !== null ? elemSort : null,
      };
      const stepRes = parseAndCheckExpr(stepVal, stepEnv, 0);
      if (!stepRes.ok) return fail(stepRes.code, stepRes.message);
      if (stepRes.sort !== initRes.sort) {
        return fail("spec-type-error", `fold '${name}' step sort (${stepRes.sort}) must match init sort (${initRes.sort})`);
      }
      const foldRec: SpecFold = {
        name,
        elem: elem as SpecFoldElem,
        ptr,
        ptr2,
        mem: memRaw,
        count: countParam,
        countExpr,
        init: initRes.expr,
        step: stepRes.expr,
        sort: initRes.sort,
      };
      if (rawCountExpr !== undefined) foldRec.rawCountExpr = rawCountExpr;
      folds.push(foldRec);
    }
  }

  // Parse optional lets (in declaration order)
  const letsVal = objGet(root, "lets");
  if (letsVal !== null) {
    const lObj = asObj(letsVal);
    if (lObj === null) return fail("spec-invalid", "lets must be an object");
    if (lObj.keys.length > MAX_SPEC_LETS) {
      return fail("spec-too-large", `lets count (${String(lObj.keys.length)}) exceeds cap of ${String(MAX_SPEC_LETS)}`);
    }
    const seenLets = new Set<string>();
    for (let i = 0; i < lObj.keys.length; i++) {
      const name = lObj.keys[i] as string;
      if (!isValidSpecIdent(name)) return fail("spec-invalid", `lets key '${name}' must be a valid identifier`);
      if (seenLets.has(name)) {
        return fail("spec-invalid", `duplicate let '${name}'`);
      }
      seenLets.add(name);
      const exprVal = lObj.values[i] as JsonValue;
      const letEnv: TypeEnv = {
        params, returns, lets, folds, vars: [], allowResult: false, allowPostMem: false, accSort: null, elemSort: null,
      };
      const checked = parseAndCheckExpr(exprVal, letEnv, 0);
      if (!checked.ok) return fail(checked.code, checked.message);
      lets.push({ name, expr: checked.expr, sort: checked.sort });
    }
  }

  // Parse requires (required array; allowed alongside --contract per Hoare 1969 / Dafny:
  // discharged at every verified call site and downgraded to CONDITIONAL_PROVED with an
  // explicit caller premise at top-level ABI entrypoints).
  const reqVal = objGet(root, "requires");
  const reqArr = asArr(reqVal);
  if (reqArr === null) return fail("spec-invalid", "requires must be an array");
  const requires: SpecExpr[] = [];
  for (let i = 0; i < reqArr.length; i++) {
    const reqEnv: TypeEnv = {
      params, returns, lets, folds, vars: [], allowResult: false, allowPostMem: false, accSort: null, elemSort: null,
    };
    const checked = parseAndCheckExpr(reqArr[i] as JsonValue, reqEnv, 0);
    if (!checked.ok) return fail(checked.code, checked.message);
    if (checked.sort !== "bool") return fail("spec-type-error", `requires[${String(i)}] must be bool, got ${checked.sort}`);
    requires.push(checked.expr);
  }

  // Parse ensures (required non-empty array)
  const ensVal = objGet(root, "ensures");
  const ensArr = asArr(ensVal);
  if (ensArr === null || ensArr.length === 0) return fail("spec-invalid", "ensures must be a non-empty array");
  const ensures: SpecExpr[] = [];
  for (let i = 0; i < ensArr.length; i++) {
    const ensEnv: TypeEnv = {
      params, returns, lets, folds, vars: [], allowResult: true, allowPostMem: true, accSort: null, elemSort: null,
    };
    const checked = parseAndCheckExpr(ensArr[i] as JsonValue, ensEnv, 0);
    if (!checked.ok) return fail(checked.code, checked.message);
    if (checked.sort !== "bool") return fail("spec-type-error", `ensures[${String(i)}] must be bool, got ${checked.sort}`);
    ensures.push(checked.expr);
  }

  let secrets: SpecSecrets | null = null;
  const secretsVal = objGet(root, "secrets");
  if (secretsVal !== null) {
    const secRes = parseAndValidateSecrets(secretsVal, params, returns);
    if (!secRes.ok) return fail(secRes.code, secRes.message);
    secrets = secRes.secrets;
  }

  let fpEnv: FpEnvAssumption | null = null;
  const fpEnvVal = objGet(root, "fp_env");
  if (fpEnvVal !== null) {
    const feObj = asObj(fpEnvVal);
    if (feObj === null) return fail("spec-invalid", "fp_env must be an object");
    const badFe = checkAllowedKeys(
      feObj,
      ["register", "rounding_mode", "flush_to_zero", "denormals_are_zero", "exceptions_masked"],
      "fp_env",
    );
    if (badFe !== null) return fail("spec-invalid", badFe);
    const regRaw = asString(objGet(feObj, "register")) ?? "wasm-canonical";
    if (regRaw !== "MXCSR" && regRaw !== "FPCR" && regRaw !== "wasm-canonical") {
      return fail("spec-invalid", "fp_env.register must be 'MXCSR', 'FPCR', or 'wasm-canonical'");
    }
    const rmVal = objGet(feObj, "rounding_mode");
    const rmRaw = rmVal === null ? null : asString(rmVal);
    const rm = parseFpRoundingMode(rmRaw);
    if ((rmVal !== null && rmRaw === null) || rm === null) {
      return fail("spec-invalid", "fp_env.rounding_mode must be 'RNE', 'RTZ', 'RTP', or 'RTN'");
    }
    const ftzVal = objGet(feObj, "flush_to_zero");
    const dazVal = objGet(feObj, "denormals_are_zero");
    const maskVal = objGet(feObj, "exceptions_masked");
    const ftz = ftzVal === null ? false : asBool(ftzVal);
    const daz = dazVal === null ? false : asBool(dazVal);
    const masked = maskVal === null ? true : asBool(maskVal);
    if (ftz === null || daz === null || masked === null) {
      return fail("spec-invalid", "fp_env boolean flags must be booleans");
    }
    if (ftz || daz) {
      return fail("spec-unsupported-fp-env", "QF_FPBV proofs require IEEE-754 non-flushing mode (flush_to_zero=false, denormals_are_zero=false)");
    }
    if (!masked) {
      // The native FP lowering models masked-exception IEEE-754 arithmetic (e.g. `divss` by zero
      // yields ±inf, not a fault); it never emits the trap/fault obligations an unmasked
      // environment would require. Fail closed rather than risk proving trapping FP ops as a
      // normal return under an `exceptions_masked: false` assumption.
      return fail("spec-unsupported-fp-env", "QF_FPBV proofs require masked FP exceptions (exceptions_masked=true)");
    }
    fpEnv = {
      register: regRaw as FpEnvRegister,
      rounding_mode: rm,
      flush_to_zero: ftz,
      denormals_are_zero: daz,
      exceptions_masked: masked,
    };
  }

  return {
    ok: true,
    spec: {
      schema: SPEC_SCHEMA,
      contractId,
      params,
      returns,
      lets,
      folds,
      requires,
      ensures,
      secrets,
      fpEnv,
      stackBytes,
      redZoneBytes,
      disjointPairs,
      contractPreserves,
    },
  };
}

export function parseExprForHintsAnySort(
  val: JsonValue,
  spec: RoutineSpec,
  extraLets?: readonly SpecLet[],
): { ok: true; expr: SpecExpr; sort: SpecSort } | { ok: false; code: string; message: string } {
  const combinedLets: SpecLet[] =
    extraLets !== undefined && extraLets.length > 0 ? [...spec.lets, ...extraLets] : spec.lets;
  const env: TypeEnv = {
    params: spec.params,
    returns: spec.returns,
    lets: combinedLets,
    folds: spec.folds,
    vars: [],
    allowResult: false,
    allowPostMem: true,
    allowMachineRefs: true,
    accSort: null,
    elemSort: null,
  };
  return parseAndCheckExpr(val, env, 0);
}

export function parseExprForHints(
  val: JsonValue,
  spec: RoutineSpec,
  expectedSort: SpecSort,
  extraLets?: readonly SpecLet[],
): { ok: true; expr: SpecExpr } | { ok: false; code: string; message: string } {
  const checked = parseExprForHintsAnySort(val, spec, extraLets);
  if (!checked.ok) return checked;
  if (checked.sort !== expectedSort) {
    return { ok: false, code: "hints-type-error", message: `hint expression has sort '${checked.sort}', expected '${expectedSort}'` };
  }
  return { ok: true, expr: checked.expr };
}

export type ProofReceiptValidationResult =
  | {
      ok: true;
      schema: string;
      legacy: boolean;
      lowering: string | null;
      irSchema: string | null;
      verdict: string;
      vcSetSha256: string;
    }
  | { ok: false; code: string; message: string };

/**
 * Validates a proof receipt JSON string, accepting `zerolang-proof-receipt-v2` (with
 * explicit `lowering` and `ir_schema`), explicitly tagging legacy `zerolang-proof-receipt-v1`
 * or pre-versioned receipts (`legacy: true`), and failing closed on unknown schema versions.
 */
export function parseAndValidateProofReceipt(jsonText: string): ProofReceiptValidationResult {
  const parsed = parseJson(jsonText);
  if (!parsed.ok) {
    return { ok: false, code: "receipt-parse-error", message: `${parsed.message} at offset ${String(parsed.offset)}` };
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return { ok: false, code: "receipt-invalid", message: "proof receipt root must be a JSON object" };
  }
  const rawSchemaVal = objGet(root, "schema");
  const verdict = asString(objGet(root, "verdict"));
  const vcSetSha256 = asString(objGet(root, "vc_set_sha256"));
  if (verdict === null || vcSetSha256 === null) {
    return { ok: false, code: "receipt-invalid", message: "proof receipt requires string fields 'verdict' and 'vc_set_sha256'" };
  }

  // Legacy unversioned or explicit v1 receipt
  if (rawSchemaVal === null) {
    return {
      ok: true,
      schema: PROOF_RECEIPT_LEGACY_SCHEMA,
      legacy: true,
      lowering: null,
      irSchema: null,
      verdict,
      vcSetSha256,
    };
  }
  const schema = asString(rawSchemaVal);
  if (schema === PROOF_RECEIPT_LEGACY_SCHEMA) {
    return {
      ok: true,
      schema: PROOF_RECEIPT_LEGACY_SCHEMA,
      legacy: true,
      lowering: null,
      irSchema: null,
      verdict,
      vcSetSha256,
    };
  }
  if (schema !== PROOF_RECEIPT_SCHEMA) {
    return {
      ok: false,
      code: "receipt-unknown-schema",
      message: `unsupported proof receipt schema '${String(schema)}' (expected '${PROOF_RECEIPT_SCHEMA}')`,
    };
  }

  const lowering = asString(objGet(root, "lowering"));
  const vForLowering = asString(objGet(root, "verdict"));
  const pmForLowering = asString(objGet(root, "proof_mode"));
  const isStaticTaintLowering =
    lowering === "static-taint-v1" &&
    (vForLowering === "SIDE_CHANNEL_PROVED" || vForLowering === "CONDITIONAL_PROVED") &&
    pmForLowering === "side-channel";
  if (
    !isStaticTaintLowering &&
    lowering !== "x64-ir-v1" &&
    lowering !== "arm64-v1" &&
    lowering !== "wasm32-v1" &&
    lowering !== "wasm64-v1" &&
    lowering !== "wasm32-threads-v1" &&
    lowering !== "wasm64-threads-v1"
  ) {
    return {
      ok: false,
      code: "receipt-invalid",
      message: `proof receipt v2 'lowering' must be 'x64-ir-v1', 'arm64-v1', 'wasm32-v1', 'wasm64-v1', 'wasm32-threads-v1', or 'wasm64-threads-v1'`,
    };
  }
  const rawIrSchema = objGet(root, "ir_schema");
  const irSchema = rawIrSchema === null || rawIrSchema.kind === "null" ? null : asString(rawIrSchema);
  if (lowering === "x64-ir-v1" && irSchema !== "zerolang-ir-x64-v1") {
    return {
      ok: false,
      code: "receipt-invalid",
      message: `proof receipt v2 with lowering 'x64-ir-v1' requires ir_schema 'zerolang-ir-x64-v1'`,
    };
  }
  if (
    (lowering === "arm64-v1" ||
      lowering === "wasm32-v1" ||
      lowering === "wasm64-v1" ||
      lowering === "wasm32-threads-v1" ||
      lowering === "wasm64-threads-v1") &&
    irSchema !== null
  ) {
    return {
      ok: false,
      code: "receipt-invalid",
      message: `proof receipt v2 with lowering '${lowering}' requires ir_schema null`,
    };
  }
  return {
    ok: true,
    schema,
    legacy: false,
    lowering,
    irSchema,
    verdict,
    vcSetSha256,
  };
}

export type ProveReportV2ValidationResult =
  | { ok: true; schema: string; verdict: string }
  | { ok: false; code: string; message: string };

const FROZEN_PROOF_RECEIPT_V2_KEYS: readonly string[] = [
  "schema",
  "lowering",
  "ir_schema",
  "ok",
  "verdict",
  "target",
  "code",
  "proof_mode",
  "profile",
  "abi",
  "resolved_bindings",
  "fp_env",
  "caller_stack_window",
  "code_bytes",
  "insn_count",
  "code_sha256",
  "code_va",
  "rodata_va",
  "rodata_offset",
  "rodata_bytes",
  "rodata_pie",
  "rodata_sha256",
  "elf_segment_align",
  "contract_sha256",
  "spec_sha256",
  "hints_sha256",
  "bindings_sha256",
  "vc_set_sha256",
  "solved_query_set_sha256",
  "solver",
  "solver_version",
  "solver_mode",
  "solver_binary_sha256",
  "solver_trusted",
  "solver_provenance",
  "secondary_solver",
  "secondary_solver_version",
  "crosscheck",
  "rlimit",
  "cache",
  "counterexample",
  "vcs",
  "solved_queries",
  "side_channel",
  "subject",
  "path_coverage",
  "seal",
  "message",
  "hint",
  "experimental",
  "concurrency_model",
  "shared_memory",
  "atomics_count",
  "proof_scope",
  "blocking_context",
  "entry_abi_granted",
  "ptr_align",
  "host_memory_model_unverified",
  "ownership_partition_sha256",
  "rely_guarantee_sha256",
  "assumptions",
  "assumed_callees",
  "caller_premises",
  "assumption_ledger",
  "relaxed_divergence",
];

const THREADS_ONLY_RECEIPT_KEYS: readonly string[] = [
  "concurrency_model",
  "shared_memory",
  "atomics_count",
  "proof_scope",
  "blocking_context",
  "entry_abi_granted",
  "ptr_align",
  "host_memory_model_unverified",
  "ownership_partition_sha256",
  "rely_guarantee_sha256",
  "assumptions",
];

function isSha256Digest(s: string | null): boolean {
  return s !== null && /^sha256:[0-9a-f]{64}$/.test(s);
}

function isNullableSha256(val: JsonValue | null): boolean {
  if (val === null) return false;
  if (val.kind === "null") return true;
  return val.kind === "str" && isSha256Digest(val.value);
}

function isNonNegInt(val: JsonValue | null, min: number = 0): boolean {
  return val !== null && val.kind === "num" && Number.isSafeInteger(val.value) && val.value >= min;
}

function isNullableNonNegInt(val: JsonValue | null): boolean {
  if (val === null) return false;
  if (val.kind === "null") return true;
  return isNonNegInt(val, 0);
}

function isNullableString(val: JsonValue | null): boolean {
  if (val === null) return false;
  return val.kind === "null" || val.kind === "str";
}

const VALID_QUERY_ROLES = new Set<string>([
  "non_vacuity",
  "original",
  "reduced_part",
  "lia_fastpath",
  "refute_confirmation",
  "fallback_original",
  "crosscheck",
  "callee_non_vacuity",
  "callee_original",
  "callee_reduced_part",
  "callee_lia_fastpath",
  "callee_refute_confirmation",
  "callee_fallback_original",
  "callee_crosscheck",
  "callee_entailment",
]);

const VALID_CT_MODELS = new Set<string>(PROVE_CT_MODEL_IDS);

/**
 * Validates a frozen `zerolang-proof-receipt-v2` JSON report strictly against the v2
 * contract (closed top-level keys, every required v2 field and type, digest formats,
 * verdict/ok invariants, and unweakened counterexample guarantees).
 */
export function validateProveReportV2(jsonText: string): ProveReportV2ValidationResult {
  const base = parseAndValidateProofReceipt(jsonText);
  if (!base.ok) return base;
  if (base.legacy || base.schema !== PROOF_RECEIPT_SCHEMA) {
    return {
      ok: false,
      code: "receipt-unknown-schema",
      message: `expected frozen schema '${PROOF_RECEIPT_SCHEMA}', got '${base.schema}'`,
    };
  }
  const parsed = parseJson(jsonText);
  if (!parsed.ok || parsed.value.kind !== "obj") {
    return { ok: false, code: "receipt-invalid", message: "proof report must be a JSON object" };
  }
  const root = parsed.value;
  const badKeys = checkAllowedKeys(root, FROZEN_PROOF_RECEIPT_V2_KEYS, "prove report v2");
  if (badKeys !== null) {
    return { ok: false, code: "receipt-invalid", message: badKeys };
  }

  if (objGet(root, "ir_schema") === null) {
    return { ok: false, code: "receipt-invalid", message: "missing required 'ir_schema' field" };
  }

  const okVal = asBool(objGet(root, "ok"));
  const verdict = asString(objGet(root, "verdict"));
  const target = asString(objGet(root, "target"));
  const code = asString(objGet(root, "code"));
  const proofMode = asString(objGet(root, "proof_mode"));
  const profile = asString(objGet(root, "profile"));
  const codeSha = asString(objGet(root, "code_sha256"));
  const specSha = asString(objGet(root, "spec_sha256"));
  const vcSetSha = asString(objGet(root, "vc_set_sha256"));
  const solver = asString(objGet(root, "solver"));
  const solverMode = asString(objGet(root, "solver_mode"));

  if (okVal === null || verdict === null || code === null || code.length === 0 || profile === null || profile.length === 0) {
    return { ok: false, code: "receipt-invalid", message: "missing required boolean/string report fields" };
  }
  if (target === null || !isProofTarget(target)) {
    return { ok: false, code: "receipt-invalid", message: `invalid target '${String(target)}'` };
  }
  if (proofMode !== "full" && proofMode !== "functional" && proofMode !== "side-channel") {
    return { ok: false, code: "receipt-invalid", message: `invalid proof_mode '${String(proofMode)}'` };
  }
  const okVerdicts = new Set<string>(["PROVED", "FUNCTIONAL_PROVED", "SIDE_CHANNEL_PROVED", "CONDITIONAL_PROVED"]);
  const failVerdicts = new Set<string>(["UNPROVED", "EMITTED", "REFUTED", "VACUOUS", "UNKNOWN", "ERROR"]);
  if (okVal && !okVerdicts.has(verdict)) {
    return { ok: false, code: "receipt-invalid", message: `ok=true incompatible with verdict '${verdict}'` };
  }
  if (!okVal && !failVerdicts.has(verdict)) {
    return { ok: false, code: "receipt-invalid", message: `ok=false incompatible with verdict '${verdict}'` };
  }
  const isStaticTaintReceipt =
    proofMode === "side-channel" &&
    (verdict === "SIDE_CHANNEL_PROVED" || verdict === "CONDITIONAL_PROVED") &&
    asString(objGet(root, "lowering")) === "static-taint-v1" &&
    solver === "not_applicable" &&
    solverMode === "not_applicable";
  if (
    okVal &&
    !isStaticTaintReceipt &&
    (verdict === "PROVED" || verdict === "FUNCTIONAL_PROVED" || verdict === "CONDITIONAL_PROVED") &&
    (solver === "none" || solverMode === "none" || solver === "not_applicable" || solverMode === "not_applicable")
  ) {
    return { ok: false, code: "receipt-invalid", message: `verdict '${verdict}' requires an active solver, not '${String(solver)}'` };
  }
  const msgVal = objGet(root, "message");
  if (msgVal !== null && msgVal.kind !== "str") {
    return { ok: false, code: "receipt-invalid", message: "message must be a string" };
  }
  const hintVal = objGet(root, "hint");
  if (hintVal !== null && hintVal.kind !== "str") {
    return { ok: false, code: "receipt-invalid", message: "hint must be a string" };
  }
  if (!isNonNegInt(objGet(root, "code_bytes"), 1)) {
    return { ok: false, code: "receipt-invalid", message: "code_bytes must be an integer >= 1" };
  }
  if (!isNonNegInt(objGet(root, "insn_count"), 0)) {
    return { ok: false, code: "receipt-invalid", message: "insn_count must be an integer >= 0" };
  }
  if (!isSha256Digest(codeSha) || !isSha256Digest(specSha) || !isSha256Digest(vcSetSha)) {
    return { ok: false, code: "receipt-invalid", message: "code_sha256, spec_sha256, and vc_set_sha256 must be sha256:<64 hex>" };
  }
  if (
    !isNullableNonNegInt(objGet(root, "code_va")) ||
    !isNullableNonNegInt(objGet(root, "rodata_va")) ||
    !isNullableNonNegInt(objGet(root, "rodata_offset")) ||
    !isNullableNonNegInt(objGet(root, "rodata_bytes")) ||
    !isNullableNonNegInt(objGet(root, "elf_segment_align"))
  ) {
    return { ok: false, code: "receipt-invalid", message: "missing or invalid nullable layout integer field (code_va, rodata_va, rodata_offset, rodata_bytes, elf_segment_align)" };
  }
  const rodataPieVal = objGet(root, "rodata_pie");
  if (rodataPieVal !== null && rodataPieVal.kind !== "null" && rodataPieVal.kind !== "bool") {
    return { ok: false, code: "receipt-invalid", message: "rodata_pie must be boolean or null when present" };
  }
  if (
    !isNullableSha256(objGet(root, "rodata_sha256")) ||
    !isNullableSha256(objGet(root, "contract_sha256")) ||
    !isNullableSha256(objGet(root, "hints_sha256")) ||
    (objGet(root, "bindings_sha256") !== null && !isNullableSha256(objGet(root, "bindings_sha256"))) ||
    !isNullableSha256(objGet(root, "solved_query_set_sha256"))
  ) {
    return { ok: false, code: "receipt-invalid", message: "missing or invalid nullable digest field" };
  }
  if (
    !isStaticTaintReceipt &&
    solver !== "none" &&
    solver !== "z3" &&
    solver !== "bitwuzla" &&
    solver !== "cvc5" &&
    solver !== "portfolio"
  ) {
    return { ok: false, code: "receipt-invalid", message: `invalid solver '${String(solver)}'` };
  }
  if (!isNullableString(objGet(root, "solver_version"))) {
    return { ok: false, code: "receipt-invalid", message: "solver_version must be a string or null" };
  }
  if (
    !isStaticTaintReceipt &&
    solverMode !== "none" &&
    solverMode !== "single" &&
    solverMode !== "portfolio"
  ) {
    return { ok: false, code: "receipt-invalid", message: `invalid solver_mode '${String(solverMode)}'` };
  }
  const secSolverVal = objGet(root, "secondary_solver");
  if (
    secSolverVal === null ||
    (secSolverVal.kind !== "null" &&
      (secSolverVal.kind !== "str" ||
        (secSolverVal.value !== "z3" && secSolverVal.value !== "bitwuzla" && secSolverVal.value !== "cvc5")))
  ) {
    return { ok: false, code: "receipt-invalid", message: "secondary_solver must be 'z3', 'bitwuzla', 'cvc5', or null" };
  }
  if (!isNullableString(objGet(root, "secondary_solver_version"))) {
    return { ok: false, code: "receipt-invalid", message: "secondary_solver_version must be a string or null" };
  }

  const rlimitVal = objGet(root, "rlimit");
  if (rlimitVal !== null && rlimitVal.kind !== "null" && !isNonNegInt(rlimitVal, 1)) {
    return { ok: false, code: "receipt-invalid", message: "rlimit must be an integer >= 1 or null" };
  }
  const expVal = objGet(root, "experimental");
  if (expVal !== null && (expVal.kind !== "str" || expVal.value !== "prove")) {
    return { ok: false, code: "receipt-invalid", message: "experimental must be 'prove'" };
  }
  const cacheVal = objGet(root, "cache");
  if (cacheVal !== null) {
    const cacheObj = asObj(cacheVal);
    if (cacheObj === null) return { ok: false, code: "receipt-invalid", message: "cache must be an object" };
    const badCache = checkAllowedKeys(cacheObj, ["enabled", "hit", "key"], "cache");
    if (badCache !== null) return { ok: false, code: "receipt-invalid", message: badCache };
    if (
      asBool(objGet(cacheObj, "enabled")) === null ||
      asBool(objGet(cacheObj, "hit")) === null ||
      !isNullableSha256(objGet(cacheObj, "key"))
    ) {
      return { ok: false, code: "receipt-invalid", message: "cache requires boolean enabled, boolean hit, and nullable sha256 key" };
    }
  }

  const vcsArr = asArr(objGet(root, "vcs"));
  const queriesArr = asArr(objGet(root, "solved_queries"));
  const ccObj = asObj(objGet(root, "crosscheck"));
  const scObj = asObj(objGet(root, "side_channel"));
  if (vcsArr === null || queriesArr === null || ccObj === null || scObj === null) {
    return { ok: false, code: "receipt-invalid", message: "vcs, solved_queries, crosscheck, and side_channel are required" };
  }

  const badCc = checkAllowedKeys(ccObj, ["enabled", "agreed", "disagreed", "ineligible"], "crosscheck");
  if (badCc !== null) return { ok: false, code: "receipt-invalid", message: badCc };
  if (
    asBool(objGet(ccObj, "enabled")) === null ||
    !isNonNegInt(objGet(ccObj, "agreed"), 0) ||
    !isNonNegInt(objGet(ccObj, "disagreed"), 0) ||
    !isNonNegInt(objGet(ccObj, "ineligible"), 0)
  ) {
    return { ok: false, code: "receipt-invalid", message: "crosscheck requires enabled (bool) and agreed/disagreed/ineligible (non-negative ints)" };
  }

  const scChecked = asBool(objGet(scObj, "checked"));
  if (scChecked === null) {
    return { ok: false, code: "receipt-invalid", message: "side_channel.checked must be a boolean" };
  }
  if (!scChecked) {
    const badSc = checkAllowedKeys(scObj, ["checked", "skipped_by_mode"], "side_channel");
    if (badSc !== null) return { ok: false, code: "receipt-invalid", message: badSc };
    const skipVal = objGet(scObj, "skipped_by_mode");
    if (skipVal !== null && skipVal.kind !== "bool") {
      return { ok: false, code: "receipt-invalid", message: "side_channel.skipped_by_mode must be a boolean" };
    }
  } else {
    const badSc = checkAllowedKeys(
      scObj,
      [
        "checked",
        "ok",
        "model",
        "assumed_cpu_feature",
        "doitm_list_revision",
        "cpu_timing_mode_attested",
        "host_jit_erasure_unverified",
        "latency_table_sha256",
        "transfer_tables_sha256",
        "constant_time",
        "secret_erasure",
        "declassified",
        "erased_regs_checked",
        "erased_stack_bytes",
        "erased_memory_spans",
      ],
      "side_channel",
    );
    if (badSc !== null) return { ok: false, code: "receipt-invalid", message: badSc };
    const scModel = asString(objGet(scObj, "model"));
    const scErasure = asString(objGet(scObj, "secret_erasure"));
    if (
      asBool(objGet(scObj, "ok")) === null ||
      scModel === null ||
      !VALID_CT_MODELS.has(scModel) ||
      asString(objGet(scObj, "assumed_cpu_feature")) === null ||
      asBool(objGet(scObj, "cpu_timing_mode_attested")) !== false ||
      !isSha256Digest(asString(objGet(scObj, "latency_table_sha256"))) ||
      !isSha256Digest(asString(objGet(scObj, "transfer_tables_sha256"))) ||
      asBool(objGet(scObj, "constant_time")) === null ||
      (scErasure !== "proved" && scErasure !== "pending" && scErasure !== "failed") ||
      asArr(objGet(scObj, "declassified")) === null ||
      !isNonNegInt(objGet(scObj, "erased_regs_checked"), 0) ||
      !isNonNegInt(objGet(scObj, "erased_stack_bytes"), 0) ||
      !isNonNegInt(objGet(scObj, "erased_memory_spans"), 0)
    ) {
      return { ok: false, code: "receipt-invalid", message: "side_channel is missing required checked=true fields or has invalid types" };
    }
  }

  const vcNames = new Set<string>();
  for (let i = 0; i < vcsArr.length; i++) {
    const vObj = asObj(vcsArr[i] as JsonValue);
    if (vObj === null) return { ok: false, code: "receipt-invalid", message: `vcs[${String(i)}] must be an object` };
    const badVc = checkAllowedKeys(
      vObj,
      ["name", "kind", "status", "ms", "steps", "sha256", "reduction_checked", "reduction_status", "solved_query_digests", "detail"],
      `vcs[${String(i)}]`,
    );
    if (badVc !== null) return { ok: false, code: "receipt-invalid", message: badVc };
    const vName = asString(objGet(vObj, "name"));
    const vKind = asString(objGet(vObj, "kind"));
    const vStatus = asString(objGet(vObj, "status"));
    const vSha = asString(objGet(vObj, "sha256"));
    const vRedChecked = asBool(objGet(vObj, "reduction_checked"));
    const vRedStatus = asString(objGet(vObj, "reduction_status"));
    const vDigests = asArr(objGet(vObj, "solved_query_digests"));
    if (
      vName === null ||
      vName.length === 0 ||
      (vKind !== "non_vacuity" && vKind !== "proof") ||
      (vStatus !== "unsat" && vStatus !== "sat" && vStatus !== "unknown" && vStatus !== "timeout" && vStatus !== "error" && vStatus !== "emitted") ||
      !isNonNegInt(objGet(vObj, "ms"), 0) ||
      !isSha256Digest(vSha) ||
      vRedChecked === null ||
      (vRedStatus !== "none" && vRedStatus !== "checked" && vRedStatus !== "rejected" && vRedStatus !== "fallback") ||
      vDigests === null
    ) {
      return { ok: false, code: "receipt-invalid", message: `vcs[${String(i)}] is missing required fields or has invalid types` };
    }
    const vSteps = objGet(vObj, "steps");
    if (vSteps !== null && !isNonNegInt(vSteps, 0)) {
      return { ok: false, code: "receipt-invalid", message: `vcs[${String(i)}].steps must be a non-negative integer` };
    }
    const vDetail = objGet(vObj, "detail");
    if (vDetail !== null && vDetail.kind !== "str") {
      return { ok: false, code: "receipt-invalid", message: `vcs[${String(i)}].detail must be a string` };
    }
    for (let d = 0; d < vDigests.length; d++) {
      if (!isSha256Digest(asString(vDigests[d] as JsonValue))) {
        return { ok: false, code: "receipt-invalid", message: `vcs[${String(i)}].solved_query_digests[${String(d)}] must be a sha256 digest` };
      }
    }
    vcNames.add(vName);
  }

  for (let i = 0; i < queriesArr.length; i++) {
    const qObj = asObj(queriesArr[i] as JsonValue);
    if (qObj === null) return { ok: false, code: "receipt-invalid", message: `solved_queries[${String(i)}] must be an object` };
    const badQ = checkAllowedKeys(
      qObj,
      ["vc_name", "role", "part_index", "query_sha256", "solver", "status", "ms", "steps", "reduction_checked", "callee_target", "detail"],
      `solved_queries[${String(i)}]`,
    );
    if (badQ !== null) return { ok: false, code: "receipt-invalid", message: badQ };
    const qVc = asString(objGet(qObj, "vc_name"));
    const qRole = asString(objGet(qObj, "role"));
    const qSolver = asString(objGet(qObj, "solver"));
    const qStatus = asString(objGet(qObj, "status"));
    if (
      qVc === null ||
      qVc.length === 0 ||
      qRole === null ||
      !VALID_QUERY_ROLES.has(qRole) ||
      !isNullableNonNegInt(objGet(qObj, "part_index")) ||
      !isSha256Digest(asString(objGet(qObj, "query_sha256"))) ||
      (qSolver !== "z3" && qSolver !== "bitwuzla" && qSolver !== "cvc5") ||
      (qStatus !== "unsat" && qStatus !== "sat" && qStatus !== "unknown" && qStatus !== "timeout" && qStatus !== "error") ||
      !isNonNegInt(objGet(qObj, "ms"), 0) ||
      asBool(objGet(qObj, "reduction_checked")) === null ||
      !isNullableString(objGet(qObj, "callee_target"))
    ) {
      return { ok: false, code: "receipt-invalid", message: `solved_queries[${String(i)}] is missing required fields or has invalid types` };
    }
    const qSteps = objGet(qObj, "steps");
    if (qSteps !== null && !isNonNegInt(qSteps, 0)) {
      return { ok: false, code: "receipt-invalid", message: `solved_queries[${String(i)}].steps must be a non-negative integer` };
    }
    const qDetail = objGet(qObj, "detail");
    if (qDetail !== null && qDetail.kind !== "str") {
      return { ok: false, code: "receipt-invalid", message: `solved_queries[${String(i)}].detail must be a string` };
    }
  }

  const ceVal = objGet(root, "counterexample");
  if (ceVal === null) {
    return { ok: false, code: "receipt-invalid", message: "missing required 'counterexample' field (null or object)" };
  }
  if (ceVal.kind !== "null") {
    if (verdict !== "REFUTED") {
      return { ok: false, code: "receipt-invalid", message: `counterexample must be null unless verdict is REFUTED (got '${verdict}')` };
    }
    const ceObj = asObj(ceVal);
    if (ceObj === null) {
      return { ok: false, code: "receipt-invalid", message: "counterexample must be null or an object" };
    }
    const badCeKeys = checkAllowedKeys(
      ceObj,
      ["vc_name", "source", "unweakened", "query_sha256", "solver", "assignments", "truncated"],
      "counterexample",
    );
    if (badCeKeys !== null) {
      return { ok: false, code: "receipt-invalid", message: badCeKeys };
    }
    const ceVc = asString(objGet(ceObj, "vc_name"));
    const ceSrc = asString(objGet(ceObj, "source"));
    const ceUnw = asBool(objGet(ceObj, "unweakened"));
    const ceSha = asString(objGet(ceObj, "query_sha256"));
    const ceSolver = asString(objGet(ceObj, "solver"));
    const ceTrunc = asBool(objGet(ceObj, "truncated"));
    const ceAssigns = asArr(objGet(ceObj, "assignments"));
    if (ceVc === null || !vcNames.has(ceVc)) {
      return { ok: false, code: "receipt-invalid", message: `counterexample.vc_name '${String(ceVc)}' not found in vcs` };
    }
    if (ceSrc !== "original" && ceSrc !== "refute_confirmation") {
      return {
        ok: false,
        code: "receipt-weakened-counterexample",
        message: `counterexample.source must be 'original' or 'refute_confirmation', got '${String(ceSrc)}'`,
      };
    }
    if (ceUnw !== true) {
      return {
        ok: false,
        code: "receipt-weakened-counterexample",
        message: "counterexample.unweakened must be true",
      };
    }
    if (!isSha256Digest(ceSha)) {
      return { ok: false, code: "receipt-invalid", message: "counterexample.query_sha256 must be a sha256 digest" };
    }
    if (ceSolver !== "z3" && ceSolver !== "bitwuzla" && ceSolver !== "cvc5") {
      return { ok: false, code: "receipt-invalid", message: `invalid counterexample.solver '${String(ceSolver)}'` };
    }
    if (ceTrunc === null || ceAssigns === null) {
      return { ok: false, code: "receipt-invalid", message: "counterexample requires boolean 'truncated' and array 'assignments'" };
    }
    for (let i = 0; i < ceAssigns.length; i++) {
      const aObj = asObj(ceAssigns[i] as JsonValue);
      if (aObj === null) {
        return { ok: false, code: "receipt-invalid", message: `counterexample.assignments[${String(i)}] must be an object` };
      }
      const badA = checkAllowedKeys(aObj, ["name", "sort", "value"], `counterexample.assignments[${String(i)}]`);
      if (badA !== null) return { ok: false, code: "receipt-invalid", message: badA };
      if (
        asString(objGet(aObj, "name")) === null ||
        asString(objGet(aObj, "sort")) === null ||
        asString(objGet(aObj, "value")) === null
      ) {
        return { ok: false, code: "receipt-invalid", message: `counterexample.assignments[${String(i)}] requires string name, sort, value` };
      }
    }
  }

  const solverBinSha = objGet(root, "solver_binary_sha256");
  if (solverBinSha !== null && !isNullableSha256(solverBinSha)) {
    return { ok: false, code: "receipt-invalid", message: "solver_binary_sha256 must be sha256:<64 hex> or null" };
  }
  const solverTrustedVal = objGet(root, "solver_trusted");
  if (solverTrustedVal !== null && asBool(solverTrustedVal) === null) {
    return { ok: false, code: "receipt-invalid", message: "solver_trusted must be a boolean" };
  }
  const sealVal = objGet(root, "seal");
  if (sealVal !== null && sealVal.kind !== "null") {
    if (sealVal.kind !== "str" || !/^hmac-sha256:[0-9a-f]{64}$/.test(sealVal.value)) {
      return { ok: false, code: "receipt-invalid", message: "seal must be hmac-sha256:<64 hex> or null" };
    }
  }
  const subjVal = objGet(root, "subject");
  if (subjVal !== null) {
    const subObj = asObj(subjVal);
    if (subObj === null) return { ok: false, code: "receipt-invalid", message: "subject must be an object" };
    const badSub = checkAllowedKeys(
      subObj,
      ["image_sha256", "slice_offset", "slice_length", "wasm_func_index", "fragment_exits"],
      "subject",
    );
    if (badSub !== null) return { ok: false, code: "receipt-invalid", message: badSub };
    const sImg = asString(objGet(subObj, "image_sha256"));
    const sOff = objGet(subObj, "slice_offset");
    const sLen = objGet(subObj, "slice_length");
    const sWasm = objGet(subObj, "wasm_func_index");
    const sExits = asArr(objGet(subObj, "fragment_exits"));
    if (!isSha256Digest(sImg) || !isNonNegInt(sOff, 0) || !isNonNegInt(sLen, 1) || !isNullableNonNegInt(sWasm) || sExits === null) {
      return { ok: false, code: "receipt-invalid", message: "subject has invalid or missing fields" };
    }
    for (let i = 0; i < sExits.length; i++) {
      const ev = sExits[i] ?? null;
      if (ev === null || ev.kind !== "num" || !Number.isSafeInteger(ev.value)) {
        return { ok: false, code: "receipt-invalid", message: `subject.fragment_exits[${String(i)}] must be an integer` };
      }
    }
  }
  const pcVal = objGet(root, "path_coverage");
  if (pcVal !== null) {
    const pcObj = asObj(pcVal);
    if (pcObj === null) return { ok: false, code: "receipt-invalid", message: "path_coverage must be an object" };
    const badPc = checkAllowedKeys(
      pcObj,
      ["mode", "feasible_insns", "feasible_arms", "infeasible_arms", "unknown_arms"],
      "path_coverage",
    );
    if (badPc !== null) return { ok: false, code: "receipt-invalid", message: badPc };
    const pcMode = asString(objGet(pcObj, "mode"));
    if (pcMode !== "routine-only" && pcMode !== "entry-witness") {
      return { ok: false, code: "receipt-invalid", message: "path_coverage.mode must be 'routine-only' or 'entry-witness'" };
    }
    const fInsns = asArr(objGet(pcObj, "feasible_insns"));
    const fArms = asArr(objGet(pcObj, "feasible_arms"));
    const iArms = asArr(objGet(pcObj, "infeasible_arms"));
    const uArms = asArr(objGet(pcObj, "unknown_arms"));
    if (fInsns === null || fArms === null || iArms === null || uArms === null) {
      return { ok: false, code: "receipt-invalid", message: "path_coverage requires array fields feasible_insns, feasible_arms, infeasible_arms, unknown_arms" };
    }
    for (let i = 0; i < fInsns.length; i++) {
      if (!isNonNegInt(fInsns[i] ?? null, 0)) {
        return { ok: false, code: "receipt-invalid", message: `path_coverage.feasible_insns[${String(i)}] must be a non-negative integer` };
      }
    }
    const armLists: readonly { label: string; arr: readonly JsonValue[] }[] = [
      { label: "feasible_arms", arr: fArms },
      { label: "infeasible_arms", arr: iArms },
      { label: "unknown_arms", arr: uArms },
    ];
    for (let li = 0; li < armLists.length; li++) {
      const entry = armLists[li]!;
      for (let i = 0; i < entry.arr.length; i++) {
        const ao = asObj(entry.arr[i] ?? null);
        if (ao === null) {
          return { ok: false, code: "receipt-invalid", message: `path_coverage.${entry.label}[${String(i)}] must be an object` };
        }
        const badAo = checkAllowedKeys(ao, ["image_offset", "arm"], `path_coverage.${entry.label}[${String(i)}]`);
        if (badAo !== null) return { ok: false, code: "receipt-invalid", message: badAo };
        if (!isNonNegInt(objGet(ao, "image_offset"), 0) || !isNonNegInt(objGet(ao, "arm"), 0)) {
          return { ok: false, code: "receipt-invalid", message: `path_coverage.${entry.label}[${String(i)}] requires non-negative integer image_offset and arm` };
        }
      }
    }
  }

  const isThreadsLowering = base.lowering === "wasm32-threads-v1" || base.lowering === "wasm64-threads-v1";
  const cpNode = objGet(root, "caller_premises");
  let hasCallerPremises = false;
  if (cpNode !== null) {
    const cpArr = asArr(cpNode);
    if (cpArr === null || cpArr.length === 0) {
      return { ok: false, code: "receipt-invalid", message: "caller_premises must be a non-empty array when present" };
    }
    for (let i = 0; i < cpArr.length; i++) {
      const s = asString(cpArr[i] ?? null);
      if (s === null || s.length === 0) {
        return { ok: false, code: "receipt-invalid", message: `caller_premises[${String(i)}] must be a non-empty string` };
      }
    }
    hasCallerPremises = true;
  }
  if (hasCallerPremises && okVal && verdict !== "CONDITIONAL_PROVED") {
    return {
      ok: false,
      code: "receipt-invalid",
      message: `receipt with caller_premises and ok=true requires verdict 'CONDITIONAL_PROVED', got '${verdict}'`,
    };
  }

  if (isThreadsLowering) {
    const cm = asString(objGet(root, "concurrency_model"));
    const sm = asBool(objGet(root, "shared_memory"));
    const ac = objGet(root, "atomics_count");
    const ps = asString(objGet(root, "proof_scope"));
    const bc = asString(objGet(root, "blocking_context"));
    const ea = asBool(objGet(root, "entry_abi_granted"));
    const pa = objGet(root, "ptr_align");
    const hm = asBool(objGet(root, "host_memory_model_unverified"));
    if (
      cm !== "single-thread-atomics" &&
      cm !== "interference-havoc" &&
      cm !== "disjoint-regions" &&
      cm !== "rely-guarantee"
    ) {
      return {
        ok: false,
        code: "receipt-invalid",
        message: `threads lowering requires concurrency_model 'single-thread-atomics', 'interference-havoc', 'disjoint-regions', or 'rely-guarantee', got '${String(cm)}'`,
      };
    }
    const isConditionalCm = cm === "disjoint-regions" || cm === "rely-guarantee";
    if (isConditionalCm) {
      if (okVal && verdict !== "CONDITIONAL_PROVED") {
        return {
          ok: false,
          code: "receipt-invalid",
          message: `concurrency_model '${cm}' with ok=true requires verdict 'CONDITIONAL_PROVED', got '${verdict}'`,
        };
      }
      if (!isSha256Digest(asString(objGet(root, "ownership_partition_sha256")))) {
        return {
          ok: false,
          code: "receipt-invalid",
          message: `concurrency_model '${cm}' requires sha256 ownership_partition_sha256`,
        };
      }
      if (cm === "rely-guarantee" && !isSha256Digest(asString(objGet(root, "rely_guarantee_sha256")))) {
        return {
          ok: false,
          code: "receipt-invalid",
          message: "concurrency_model 'rely-guarantee' requires sha256 rely_guarantee_sha256",
        };
      }
      const assumpArr = asArr(objGet(root, "assumptions"));
      if (assumpArr === null || assumpArr.length === 0) {
        return {
          ok: false,
          code: "receipt-invalid",
          message: `concurrency_model '${cm}' requires non-empty assumptions array`,
        };
      }
      for (let i = 0; i < assumpArr.length; i++) {
        if (asString(assumpArr[i] ?? null) === null) {
          return {
            ok: false,
            code: "receipt-invalid",
            message: `assumptions[${String(i)}] must be a string`,
          };
        }
      }
    } else if (verdict === "CONDITIONAL_PROVED" && !hasCallerPremises) {
      return {
        ok: false,
        code: "receipt-invalid",
        message: `verdict 'CONDITIONAL_PROVED' is only valid for disjoint-regions, rely-guarantee, or caller_premises`,
      };
    }
    if (sm === null) {
      return { ok: false, code: "receipt-invalid", message: "threads lowering requires boolean shared_memory" };
    }
    if (cm === "single-thread-atomics" && sm !== false) {
      return { ok: false, code: "receipt-invalid", message: "single-thread-atomics lowering requires shared_memory: false" };
    }
    if (!isNonNegInt(ac, 0)) {
      return { ok: false, code: "receipt-invalid", message: "atomics_count must be an integer >= 0" };
    }
    if (ps !== "post-instantiation-invocation") {
      return { ok: false, code: "receipt-invalid", message: `threads lowering requires proof_scope 'post-instantiation-invocation', got '${String(ps)}'` };
    }
    if (bc !== "main" && bc !== "worker") {
      return { ok: false, code: "receipt-invalid", message: `threads lowering requires blocking_context 'main' or 'worker', got '${String(bc)}'` };
    }
    if (ea === null) {
      return { ok: false, code: "receipt-invalid", message: "threads lowering requires boolean entry_abi_granted" };
    }
    if (pa === null || pa.kind !== "num" || (pa.value !== 1 && pa.value !== 2 && pa.value !== 4 && pa.value !== 8 && pa.value !== 16)) {
      return { ok: false, code: "receipt-invalid", message: "threads lowering requires ptr_align in {1, 2, 4, 8, 16}" };
    }
    if (hm !== true) {
      return { ok: false, code: "receipt-invalid", message: "threads lowering requires host_memory_model_unverified: true" };
    }
  } else {
    const acNode = objGet(root, "assumed_callees");
    let hasAssumedCallees = false;
    if (acNode !== null) {
      const acArr = asArr(acNode);
      if (acArr === null || acArr.length === 0) {
        return { ok: false, code: "receipt-invalid", message: "assumed_callees must be a non-empty array when present" };
      }
      for (let i = 0; i < acArr.length; i++) {
        const entry = asObj(acArr[i] ?? null);
        if (entry === null) {
          return { ok: false, code: "receipt-invalid", message: `assumed_callees[${String(i)}] must be an object` };
        }
        for (let k = 0; k < entry.keys.length; k++) {
          const ek = entry.keys[k] as string;
          if (ek !== "func_index" && ek !== "spec_sha256" && ek !== "hints_sha256") {
            return { ok: false, code: "receipt-invalid", message: `assumed_callees[${String(i)}]: unknown property '${ek}'` };
          }
        }
        if (!isNonNegInt(objGet(entry, "func_index"), 0)) {
          return { ok: false, code: "receipt-invalid", message: `assumed_callees[${String(i)}].func_index must be an integer >= 0` };
        }
        if (!isSha256Digest(asString(objGet(entry, "spec_sha256")))) {
          return { ok: false, code: "receipt-invalid", message: `assumed_callees[${String(i)}].spec_sha256 must be a sha256 digest` };
        }
        if (!isNullableSha256(objGet(entry, "hints_sha256"))) {
          return { ok: false, code: "receipt-invalid", message: `assumed_callees[${String(i)}].hints_sha256 must be null or a sha256 digest` };
        }
      }
      hasAssumedCallees = true;
    }
    let hasCallerDisjointnessAssumed = false;
    const rawLedgerForCond = asArr(objGet(root, "assumption_ledger"));
    if (rawLedgerForCond !== null) {
      for (let i = 0; i < rawLedgerForCond.length; i++) {
        const le = asObj(rawLedgerForCond[i] ?? null);
        if (le !== null && asString(objGet(le, "id")) === "caller_disjointness_assumed" && asBool(objGet(le, "attested")) === false) {
          hasCallerDisjointnessAssumed = true;
          break;
        }
      }
    }
    if (hasAssumedCallees && okVal && verdict !== "CONDITIONAL_PROVED") {
      return {
        ok: false,
        code: "receipt-invalid",
        message: `receipt with assumed_callees and ok=true requires verdict 'CONDITIONAL_PROVED', got '${verdict}'`,
      };
    }
    if (hasCallerDisjointnessAssumed && okVal && verdict !== "CONDITIONAL_PROVED") {
      return {
        ok: false,
        code: "receipt-invalid",
        message: `receipt with caller_disjointness_assumed and ok=true requires verdict 'CONDITIONAL_PROVED', got '${verdict}'`,
      };
    }
    if (verdict === "CONDITIONAL_PROVED" && !hasAssumedCallees && !hasCallerDisjointnessAssumed && !hasCallerPremises) {
      return {
        ok: false,
        code: "receipt-invalid",
        message: "verdict 'CONDITIONAL_PROVED' on non-threads lowering requires non-empty assumed_callees, caller_disjointness_assumed, or caller_premises",
      };
    }
    if (
      okVal &&
      (target === "linux-x86_64" || target === "linux-aarch64") &&
      scChecked === true &&
      asString(objGet(root, "contract_sha256")) === null &&
      (!hasCallerDisjointnessAssumed || verdict !== "CONDITIONAL_PROVED")
    ) {
      return {
        ok: false,
        code: "receipt-invalid",
        message: "standalone native side-channel receipt without contract_sha256 requires verdict 'CONDITIONAL_PROVED' and caller_disjointness_assumed",
      };
    }
    for (let i = 0; i < THREADS_ONLY_RECEIPT_KEYS.length; i++) {
      const k = THREADS_ONLY_RECEIPT_KEYS[i] as string;
      if (objGet(root, k) !== null) {
        return { ok: false, code: "receipt-invalid", message: `field '${k}' is only allowed on wasm*-threads-v1 lowerings` };
      }
    }
  }

  const ledgerVal = objGet(root, "assumption_ledger");
  if (ledgerVal !== null) {
    const ledgerArr = asArr(ledgerVal);
    if (ledgerArr === null || ledgerArr.length === 0) {
      return { ok: false, code: "receipt-invalid", message: "assumption_ledger must be a non-empty array" };
    }
    for (let i = 0; i < ledgerArr.length; i++) {
      const entry = asObj(ledgerArr[i] ?? null);
      if (entry === null) {
        return { ok: false, code: "receipt-invalid", message: `assumption_ledger[${String(i)}] must be an object` };
      }
      const badEntry = checkAllowedKeys(
        entry,
        ["id", "category", "attested", "summary"],
        `assumption_ledger[${String(i)}]`,
      );
      if (badEntry !== null) return { ok: false, code: "receipt-invalid", message: badEntry };
      const eid = asString(objGet(entry, "id"));
      const ecat = asString(objGet(entry, "category"));
      const eattested = asBool(objGet(entry, "attested"));
      const esum = asString(objGet(entry, "summary"));
      if (eid === null || eid.length === 0) {
        return { ok: false, code: "receipt-invalid", message: `assumption_ledger[${String(i)}].id must be a non-empty string` };
      }
      if (
        ecat !== "platform" &&
        ecat !== "model_exclusion" &&
        ecat !== "hardware_timing" &&
        ecat !== "fp_env" &&
        ecat !== "caller_premise"
      ) {
        return {
          ok: false,
          code: "receipt-invalid",
          message: `assumption_ledger[${String(i)}].category must be platform, model_exclusion, hardware_timing, fp_env, or caller_premise`,
        };
      }
      if (eattested === null) {
        return { ok: false, code: "receipt-invalid", message: `assumption_ledger[${String(i)}].attested must be a boolean` };
      }
      if (esum === null || esum.length === 0) {
        return { ok: false, code: "receipt-invalid", message: `assumption_ledger[${String(i)}].summary must be a non-empty string` };
      }
    }
  }

  const provVal = objGet(root, "solver_provenance");
  if (provVal !== null) {
    const prov = asString(provVal);
    if (
      prov !== "compiled_pin" &&
      prov !== "local_self_pinned" &&
      prov !== "unpinned_path" &&
      prov !== "not_applicable"
    ) {
      return {
        ok: false,
        code: "receipt-invalid",
        message: "solver_provenance must be compiled_pin, local_self_pinned, unpinned_path, or not_applicable",
      };
    }
    const trustedBool = asBool(objGet(root, "solver_trusted")) === true;
    if ((prov === "compiled_pin" || prov === "local_self_pinned") && !trustedBool) {
      return {
        ok: false,
        code: "receipt-invalid",
        message: `solver_provenance '${prov}' requires solver_trusted=true`,
      };
    }
    if ((prov === "unpinned_path" || prov === "not_applicable") && trustedBool) {
      return {
        ok: false,
        code: "receipt-invalid",
        message: `solver_provenance '${prov}' requires solver_trusted=false`,
      };
    }
  }

  const rdivVal = objGet(root, "relaxed_divergence");
  if (rdivVal !== null) {
    const rdivObj = asObj(rdivVal);
    if (rdivObj === null) {
      return { ok: false, code: "receipt-invalid", message: "relaxed_divergence must be an object" };
    }
    const badRdiv = checkAllowedKeys(
      rdivObj,
      ["checked", "status", "sites", "queries_checked", "witness", "detail"],
      "relaxed_divergence",
    );
    if (badRdiv !== null) return { ok: false, code: "receipt-invalid", message: badRdiv };
    const rChecked = asBool(objGet(rdivObj, "checked"));
    const rStatus = asString(objGet(rdivObj, "status"));
    const rSites = asArr(objGet(rdivObj, "sites"));
    if (
      rChecked === null ||
      (rStatus !== "independent" && rStatus !== "divergent" && rStatus !== "unknown") ||
      rSites === null ||
      !isNonNegInt(objGet(rdivObj, "queries_checked"), 0)
    ) {
      return { ok: false, code: "receipt-invalid", message: "relaxed_divergence is missing required fields or has invalid types" };
    }
    const rDetail = objGet(rdivObj, "detail");
    if (rDetail !== null && rDetail.kind !== "str") {
      return { ok: false, code: "receipt-invalid", message: "relaxed_divergence.detail must be a string" };
    }
    if (okVal && rStatus !== "independent") {
      return { ok: false, code: "receipt-invalid", message: `ok=true incompatible with relaxed_divergence.status '${rStatus}'` };
    }
    const rWitness = objGet(rdivObj, "witness");
    if (rWitness === null) {
      return { ok: false, code: "receipt-invalid", message: "relaxed_divergence.witness must be null or an object" };
    }
    if (rWitness.kind !== "null") {
      if (rStatus !== "divergent") {
        return { ok: false, code: "receipt-invalid", message: "relaxed_divergence.witness must be null unless status is 'divergent'" };
      }
      const wObj = asObj(rWitness);
      if (wObj === null) {
        return { ok: false, code: "receipt-invalid", message: "relaxed_divergence.witness must be null or an object" };
      }
      const badW = checkAllowedKeys(
        wObj,
        ["query_name", "query_sha256", "solver", "scope", "kind", "inputs", "choice_a", "choice_b", "branch", "return_diff", "memory_diff"],
        "relaxed_divergence.witness",
      );
      if (badW !== null) return { ok: false, code: "receipt-invalid", message: badW };
      const wSolver = asString(objGet(wObj, "solver"));
      const wScope = asString(objGet(wObj, "scope"));
      const wKind = asString(objGet(wObj, "kind"));
      if (
        asString(objGet(wObj, "query_name")) === null ||
        !isSha256Digest(asString(objGet(wObj, "query_sha256"))) ||
        (wSolver !== "z3" && wSolver !== "bitwuzla" && wSolver !== "cvc5") ||
        (wScope !== "entry" && wScope !== "cutpoint") ||
        (wKind !== "branch" && wKind !== "return" && wKind !== "memory" && wKind !== "trap" && wKind !== "cutpoint_state") ||
        asArr(objGet(wObj, "inputs")) === null ||
        asArr(objGet(wObj, "choice_a")) === null ||
        asArr(objGet(wObj, "choice_b")) === null
      ) {
        return { ok: false, code: "receipt-invalid", message: "relaxed_divergence.witness has invalid required fields" };
      }
    }
  }

  return { ok: true, schema: base.schema, verdict };
}
