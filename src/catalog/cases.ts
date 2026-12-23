/**
 * The unified catalog case schema (`zerolang-catalog-cases-v2`).
 *
 * A case names contract parameters and returns, so the runner never needs a per-bundle
 * adapter: the contract says which register carries which parameter, and the case says
 * what value that parameter holds. Buffers are named images, and a span parameter points
 * into one with an offset and a length. A case can also state the expected post-run image
 * of a writable buffer.
 *
 * The parser fails closed. Unknown keys, missing or extra parameters, a span that leaves
 * its buffer, an unaligned span, an integer above its declared range, a post image for a
 * read-only span, and duplicate names are all refusals, never warnings.
 */
import { asArr, asObj, asBool, asSafeInt, asString, objGet, type JsonObject, type JsonValue } from "./json.ts";
import type { ContractParam, ContractReturn, RoutineContract } from "./schema.ts";

export type CaseScalar = { kind: "u64"; dec: string };
export type CaseSpan = { kind: "span"; buffer: string; offset: number; len: number };
export type CaseUnchecked = { kind: "unchecked" };
export type CaseF32 = { kind: "f32"; hex: string; tolerance?: number };
export type CaseVec4F = { kind: "vec4f"; hex: string; tolerance?: number };
export type CaseParamArg = CaseScalar | CaseSpan | CaseF32 | CaseVec4F;

export type CaseReturnExpectation =
  | CaseScalar
  | CaseSpan
  | { kind: "param"; param: string }
  | { kind: "null" }
  | CaseUnchecked
  | CaseF32
  | CaseVec4F;

export type CatalogCase = {
  name: string;
  buffers: Record<string, string>;
  params: Record<string, CaseParamArg>;
  returns: Record<string, CaseReturnExpectation>;
  post: Record<string, string>;
  /** When set, every post image is compared as 32-bit float lanes within this tolerance. */
  postTolerance?: number;
  /** A coverage case asserts nothing: it runs the routine and reports that it returned. */
  coverage: boolean;
};

export type ParsedCases = { cases: readonly CatalogCase[] };

export type CasesResult = { ok: true; value: ParsedCases } | { ok: false; code: string; message: string };

export const CASES_SCHEMA_V2 = "zerolang-catalog-cases-v2";
const MAX_CASES = 4096;
const MAX_BUFFER_BYTES = 65_536;
const U64_MAX_DEC = "18446744073709551615";

function refuse(code: string, message: string): CasesResult {
  return { ok: false, code, message };
}

function sortedKeys(obj: JsonObject): string[] {
  return [...obj.keys].sort();
}

function hexBytes(text: string): number[] | null {
  const clean = text.trim();
  if (clean.length === 0) return [];
  let out = "";
  for (let i = 0; i < clean.length; i++) {
    const ch = clean.charAt(i);
    if (ch === " " || ch === "\n" || ch === "\t" || ch === "\r" || ch === "_") continue;
    out += ch;
  }
  if ((out.length & 1) !== 0) return null;
  const bytes: number[] = [];
  for (let i = 0; i < out.length; i += 2) {
    const pair = out.slice(i, i + 2);
    if (!/^[0-9a-fA-F]{2}$/.test(pair)) return null;
    bytes.push(Number.parseInt(pair, 16));
  }
  return bytes;
}

function stripZeros(dec: string): string {
  const out = dec.replace(/^0+/, "");
  return out.length === 0 ? "0" : out;
}

function compareDec(a: string, b: string): number {
  const x = stripZeros(a);
  const y = stripZeros(b);
  if (x.length !== y.length) return x.length < y.length ? -1 : 1;
  return x < y ? -1 : x > y ? 1 : 0;
}

function mulAddDec(dec: string, mul: number, add: number): string {
  let carry = add;
  let out = "";
  for (let i = dec.length - 1; i >= 0; i--) {
    const v = Number(dec.charAt(i)) * mul + carry;
    out = String(v % 10) + out;
    carry = Math.floor(v / 10);
  }
  while (carry > 0) {
    out = String(carry % 10) + out;
    carry = Math.floor(carry / 10);
  }
  return stripZeros(out);
}

/** A non-negative integer no larger than u64 max, as a canonical decimal string. */
function subDec(a: string, b: string): string {
  let borrow = 0;
  let out = "";
  let i = a.length - 1;
  let j = b.length - 1;
  while (i >= 0) {
    let d = Number(a.charAt(i)) - borrow - (j >= 0 ? Number(b.charAt(j)) : 0);
    if (d < 0) {
      d += 10;
      borrow = 1;
    } else {
      borrow = 0;
    }
    out = String(d) + out;
    i -= 1;
    j -= 1;
  }
  return stripZeros(out);
}

/** A signed 64-bit value as the unsigned 64-bit pattern its register holds. */
function u64FromSigned(value: number): string | null {
  const abs = Math.abs(value);
  if (!Number.isSafeInteger(abs)) return null;
  return subDec("18446744073709551616", String(abs));
}

function scalarDec(raw: JsonValue): string | null {
  if (raw.kind !== "obj") {
    const num = asSafeInt(raw);
    if (num === null || num < 0) return null;
    return String(num);
  }
  const keys = sortedKeys(raw);
  if (keys.length !== 1 || keys[0] !== "u64") return null;
  const text = asString(objGet(raw, "u64"));
  if (text === null) return null;
  const trimmed = text.trim();
  let dec: string;
  if (trimmed.startsWith("0x") || trimmed.startsWith("0X")) {
    const digits = trimmed.slice(2);
    if (digits.length === 0 || !/^[0-9a-fA-F]+$/.test(digits)) return null;
    let acc = "0";
    for (const ch of digits) acc = mulAddDec(acc, 16, Number.parseInt(ch, 16));
    dec = acc;
  } else {
    if (!/^[0-9]+$/.test(trimmed)) return null;
    dec = stripZeros(trimmed);
  }
  if (compareDec(dec, U64_MAX_DEC) > 0) return null;
  return dec;
}

function paramByName(contract: RoutineContract, name: string): ContractParam | null {
  for (const p of contract.abi.params) {
    if (p.name === name) return p;
  }
  return null;
}

function returnByName(contract: RoutineContract, name: string): ContractReturn | null {
  for (const r of contract.abi.returns) {
    if (r.name === name) return r;
  }
  return null;
}

function parseParamArg(raw: JsonValue, param: ContractParam, buffers: Record<string, string>): CaseParamArg | null {
  if (param.kind === "int") {
    const dec = scalarDec(raw);
    return dec === null ? null : { kind: "u64", dec };
  }
  const obj = asObj(raw);
  if (obj === null) return null;
  const keys = sortedKeys(obj);
  if (param.kind === "ptr" || param.kind === "struct_ptr") {
    if (keys.length < 2 || keys.length > 3) return null;
    for (const key of keys) {
      if (key !== "buffer" && key !== "offset" && key !== "len") return null;
    }
    const buffer = asString(objGet(obj, "buffer"));
    const offset = asSafeInt(objGet(obj, "offset"));
    if (buffer === null || offset === null || offset < 0) return null;
    const image = buffers[buffer];
    if (image === undefined) return null;
    const bytes = hexBytes(image);
    if (bytes === null) return null;
    const span = param.span_bytes;
    const declared = span.op === "const" ? span.value : -1;
    const lenRaw = objGet(obj, "len");
    const len = lenRaw === null ? (declared >= 0 ? declared : bytes.length - offset) : asSafeInt(lenRaw);
    if (len === null || len < 0) return null;
    if (offset + len > bytes.length) return null;
    if (param.align > 1 && offset % param.align !== 0) return null;
    return { kind: "span", buffer, offset, len };
  }
  const bytesKind = param.kind === "f32" ? 4 : 16;
  if (keys.length !== 1 || keys[0] !== "bytes") return null;
  const hex = asString(objGet(obj, "bytes"));
  if (hex === null) return null;
  const bytes = hexBytes(hex);
  if (bytes === null || bytes.length !== bytesKind) return null;
  return param.kind === "f32" ? { kind: "f32", hex: hex.trim() } : { kind: "vec4f", hex: hex.trim() };
}

function parseReturnExpectation(raw: JsonValue, ret: ContractReturn, buffers: Record<string, string>): CaseReturnExpectation | null {
  if (ret.kind === "int") {
    if (raw.kind === "num" && raw.value < 0) {
      if (!ret.signed) return null;
      const dec = u64FromSigned(raw.value);
      return dec === null ? null : { kind: "u64", dec };
    }
    const dec = scalarDec(raw);
    return dec === null ? null : { kind: "u64", dec };
  }
  const obj = asObj(raw);
  if (obj === null) return null;
  const keys = sortedKeys(obj);
  if (ret.kind === "ptr") {
    if (keys.length === 1 && keys[0] === "null") {
      const isNull = objGet(obj, "null");
      return ret.nullable && isNull !== null && isNull.kind === "bool" && isNull.value === true ? { kind: "null" } : null;
    }
    if (keys.length !== 2 || keys[0] !== "buffer" || keys[1] !== "offset") return null;
    const buffer = asString(objGet(obj, "buffer"));
    const offset = asSafeInt(objGet(obj, "offset"));
    if (buffer === null || offset === null || offset < 0) return null;
    const image = buffers[buffer];
    if (image === undefined) return null;
    const bytes = hexBytes(image);
    if (bytes === null || offset > bytes.length) return null;
    return { kind: "span", buffer, offset, len: 0 };
  }
  if (ret.kind === "ptr_alias") {
    if (keys.length !== 1 || keys[0] !== "param") return null;
    const param = asString(objGet(obj, "param"));
    if (param === null) return null;
    return { kind: "param", param };
  }
  const bytesKind = ret.kind === "f32" ? 4 : 16;
  /* A case may state that a return is deliberately unchecked, which is how a miss case says
   * its hit distance is not part of the contract. It is explicit, so silence can never mean
   * "whatever the run produced". */
  if (keys.length === 1 && keys[0] === "unchecked" && asBool(objGet(obj, "unchecked")) === true) {
    return { kind: "unchecked" };
  }
  /* A float return may name a tolerance, because a routine the contract calls approximate
   * cannot be compared byte for byte against a reference computed in exact arithmetic. */
  const allowed = ["bytes", "tolerance"];
  for (const key of keys) {
    if (!allowed.includes(key)) return null;
  }
  const hex = asString(objGet(obj, "bytes"));
  if (hex === null) return null;
  const bytes = hexBytes(hex);
  if (bytes === null || bytes.length !== bytesKind) return null;
  const toleranceRaw = objGet(obj, "tolerance");
  let tolerance: number | undefined = undefined;
  if (toleranceRaw !== null) {
    const number = typeof toleranceRaw === "object" && toleranceRaw.kind === "num" ? (toleranceRaw as { value: number }).value : null;
    if (number === null || !(number >= 0) || !Number.isFinite(number)) return null;
    tolerance = number;
  }
  if (ret.kind === "f32") return { kind: "f32", hex, tolerance };
  return { kind: "vec4f", hex, tolerance };
}

/** Parses one bundle's `tests/public.json` against its contract, refusing anything ambiguous. */
export function parseCases(raw: JsonValue, contract: RoutineContract): CasesResult {
  const root = asObj(raw);
  if (root === null) return refuse("cases-not-object", "cases file must be a JSON object");
  const rootKeys = sortedKeys(root);
  if (rootKeys.length !== 2 || rootKeys[0] !== "cases" || rootKeys[1] !== "schema") {
    return refuse("cases-unknown-key", "cases file needs exactly schema and cases");
  }
  if (asString(objGet(root, "schema")) !== CASES_SCHEMA_V2) {
    return refuse("cases-schema", "schema must be " + CASES_SCHEMA_V2);
  }
  const list = asArr(objGet(root, "cases"));
  if (list === null) return refuse("cases-list", "cases must be an array");
  if (list.length > MAX_CASES) return refuse("cases-too-many", "cases exceeds " + String(MAX_CASES));

  let writableSpan = false;
  for (const p of contract.abi.params) {
    if ((p.kind === "ptr" || p.kind === "struct_ptr") && (p.access === "write" || p.access === "readwrite")) writableSpan = true;
  }

  const seen = new Set<string>();
  const out: CatalogCase[] = [];
  for (let i = 0; i < list.length; i++) {
    const at = "cases[" + String(i) + "]";
    const item = asObj(list[i] as JsonValue);
    if (item === null) return refuse("case-object", at + " must be an object");
    for (const key of item.keys) {
      if (
        key !== "name" &&
        key !== "buffers" &&
        key !== "params" &&
        key !== "returns" &&
        key !== "post" &&
        key !== "coverage" &&
        key !== "post_tolerance"
      ) {
        return refuse("case-unknown-key", at + " has unknown key " + key);
      }
    }
    const name = asString(objGet(item, "name"));
    if (name === null || name.trim().length === 0) return refuse("case-name", at + " needs a name");
    if (seen.has(name)) return refuse("case-duplicate-name", at + " repeats name " + name);
    seen.add(name);

    const buffers: Record<string, string> = {};
    const buffersRaw = objGet(item, "buffers");
    if (buffersRaw !== null) {
      const b = asObj(buffersRaw);
      if (b === null) return refuse("case-buffers", at + " buffers must be an object");
      for (const key of b.keys) {
        const image = asString(objGet(b, key));
        if (image === null) return refuse("case-buffer-image", at + " buffer " + key + " must be a hex string");
        const bytes = hexBytes(image);
        if (bytes === null) return refuse("case-buffer-hex", at + " buffer " + key + " is not hexadecimal");
        if (bytes.length > MAX_BUFFER_BYTES) return refuse("case-buffer-large", at + " buffer " + key + " exceeds " + String(MAX_BUFFER_BYTES));
        buffers[key] = image;
      }
    }

    const paramsRaw = asObj(objGet(item, "params"));
    if (paramsRaw === null) return refuse("case-params", at + " needs a params object");
    const params: Record<string, CaseParamArg> = {};
    for (const p of contract.abi.params) {
      const valueRaw = objGet(paramsRaw, p.name);
      if (valueRaw === null) return refuse("case-missing-param", at + " is missing parameter " + p.name);
      const parsed = parseParamArg(valueRaw, p, buffers);
      if (parsed === null) return refuse("case-param-value", at + " has an invalid value for parameter " + p.name);
      params[p.name] = parsed;
    }
    for (const key of paramsRaw.keys) {
      if (paramByName(contract, key) === null) return refuse("case-unknown-param", at + " names unknown parameter " + key);
    }

    const returns: Record<string, CaseReturnExpectation> = {};
    const returnsRaw = objGet(item, "returns");
    if (returnsRaw !== null) {
      const rObj = asObj(returnsRaw);
      if (rObj === null) return refuse("case-returns", at + " returns must be an object");
      const coverage = asBool(objGet(item, "coverage"));
      for (const r of contract.abi.returns) {
        const valueRaw = objGet(rObj, r.name);
        if (valueRaw === null) {
          if (coverage === true) continue;
          return refuse("case-missing-return", at + " is missing return " + r.name);
        }
        const parsed = parseReturnExpectation(valueRaw, r, buffers);
        if (parsed === null) return refuse("case-return-value", at + " has an invalid expectation for return " + r.name);
        returns[r.name] = parsed;
      }
      for (const key of rObj.keys) {
        if (returnByName(contract, key) === null) return refuse("case-unknown-return", at + " names unknown return " + key);
      }
    }

    const post: Record<string, string> = {};
    const postRaw = objGet(item, "post");
    if (postRaw !== null) {
      const pObj = asObj(postRaw);
      if (pObj === null) return refuse("case-post", at + " post must be an object");
      for (const key of pObj.keys) {
        const image = asString(objGet(pObj, key));
        if (image === null) return refuse("case-post-image", at + " post image for " + key + " must be a hex string");
        const bytes = hexBytes(image);
        if (bytes === null) return refuse("case-post-hex", at + " post image for " + key + " is not hexadecimal");
        const declared = buffers[key];
        if (declared === undefined) return refuse("case-post-buffer", at + " post names undeclared buffer " + key);
        const before = hexBytes(declared);
        if (before === null || before.length !== bytes.length) {
          return refuse("case-post-length", at + " post image for " + key + " must keep the buffer length");
        }
        if (!writableSpan) return refuse("case-post-readonly", at + " has a post image but no parameter is writable");
        post[key] = image;
      }
    }

    const toleranceRaw = objGet(item, "post_tolerance");
    let postTolerance: number | undefined = undefined;
    if (toleranceRaw !== null) {
      const number =
        typeof toleranceRaw === "object" && toleranceRaw.kind === "num" ? (toleranceRaw as { value: number }).value : null;
      if (number === null || !(number >= 0) || !Number.isFinite(number)) {
        return refuse("case-post-tolerance", at + " post_tolerance must be a non-negative number");
      }
      postTolerance = number;
    }
    if (postTolerance !== undefined) {
      /* A tolerant image is read as 32-bit lanes, so a partial lane would leave trailing bytes
       * that no comparison covers. Sizes are already bounded by MAX_BUFFER_BYTES, since a post
       * image must keep its buffer's length. */
      for (const key of Object.keys(post)) {
        const bytes = hexBytes(post[key] as string);
        if (bytes === null || bytes.length % 4 !== 0) {
          return refuse("case-post-tolerance-width", at + " post image for " + key + " is not a whole number of 32-bit lanes");
        }
      }
    }
    out.push({ name, buffers, params, returns, post, postTolerance, coverage: asBool(objGet(item, "coverage")) === true });
  }
  return { ok: true, value: { cases: out } };
}
