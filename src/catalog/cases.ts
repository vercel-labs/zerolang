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
export type CaseF64 = { kind: "f64"; hex: string; tolerance?: number };
export type CaseVec4F = { kind: "vec4f"; hex: string; tolerance?: number };
/** A pointer parameter given as a literal address, for a case that passes null or a bad base. */
export type CaseAddress = { kind: "address"; dec: string };

/**
 * A parameter naming the code the case supplies, by offset into it, and one naming a buffer's
 * address: a routine given a function pointer, and a worker told where to write, need both.
 */
export type CaseCodeRef = { kind: "code"; dec: string };
export type CaseBufferAddr = { kind: "buffer_addr"; buffer: string; offset: number };

/** The most code a case may supply: one page of it, which is what the helper maps. */
export const MAX_EXTRA_CODE = 2048;

export type CaseParamArg =
  | CaseScalar
  | CaseSpan
  | CaseF32
  | CaseF64
  | CaseVec4F
  | CaseAddress
  | CaseCodeRef
  | CaseBufferAddr;

export type CaseReturnExpectation =
  | CaseScalar
  | CaseSpan
  | { kind: "param"; param: string }
  | { kind: "null" }
  | CaseUnchecked
  | CaseF32
  | CaseF64
  | CaseVec4F;

/**
 * A buffer's bytes, given either as a hex string or as 8-byte words. A word may name a
 * pointer into the image, which is how a header that holds its own base and end is written:
 * the run then pins the input address, so the pointer cannot go stale.
 */
export type BufferWord = number | { buffer: string; offset: number };
export type BufferSpec = string | { size: number; words: readonly BufferWord[] };

/** One call: the parameters it takes, what it must return, and the image it must leave. */
export type CatalogStep = {
  params: Record<string, CaseParamArg>;
  returns: Record<string, CaseReturnExpectation>;
  post: Record<string, BufferSpec>;
  /** When set, every post image is compared as 32-bit float lanes within this tolerance. */
  postTolerance?: number;
};

export type CatalogCase = {
  name: string;
  buffers: Record<string, BufferSpec>;
  /**
   * Files the case needs in the guest's read-only fixture directory, by name and hex bytes. The
   * runner writes them where the guest sees /fixture, so a routine that opens a path needs the
   * guest to have a root; a host that cannot give one reports the case instead of failing it.
   */
  files?: Record<string, string>;
  /**
   * Code the case supplies for the routine to call, as plain hex. It is mapped read-execute at a
   * fixed base outside the bundle's own image, and a parameter given as `{"code": <offset>}`
   * names it, which is how a routine whose contract takes a function pointer is given one.
   */
  extraCode?: string;
  params: Record<string, CaseParamArg>;
  returns: Record<string, CaseReturnExpectation>;
  post: Record<string, BufferSpec>;
  /** When set, every post image is compared as 32-bit float lanes within this tolerance. */
  postTolerance?: number;
  /** A coverage case asserts nothing: it runs the routine and reports that it returned. */
  coverage: boolean;
  /**
   * Run the case's steps as calls of one process, so descriptor, pipe and futex state carries
   * between them. Only a case with steps may ask for this, and only its last step may post an
   * image, because the image is compared once, after the last call.
   */
  sameProcess?: boolean;
  /**
   * The bytes the case puts in the pipe its routine reads at fd 3, and what the routine must
   * write to fd 4. The input pipe holds exactly these bytes and then reports end of file, so no
   * case can leave the guest waiting on a pipe that never closes. An empty string is a pipe that
   * is empty and already closed.
   */
  pipeIn?: string;
  pipeOut?: string;
  /** Give the routine its output pipe and discard what it writes, for a routine whose output is
   *  larger than anything a case can state. The return is still checked. */
  pipeOutSink?: boolean;
  /** The routine's memory must be writable even though its contract reads it: a shared futex on
   *  a read-only mapping is refused by the kernel, so a waiting or waking call needs this. */
  rwInput?: boolean;
  /**
   * Syscalls the case lets its leaf call, beyond the leaf's own read, write, exit_group and
   * rt_sigreturn. The helper refuses a name a case may not declare, so this is a statement of
   * what the routine needs and not a way to widen the isolation.
   */
  syscalls?: readonly string[];
  /**
   * Several calls in a row, each made against the image the one before it left behind.
   * Present only when the case names steps; a single-call case keeps the fields above.
   */
  steps?: CatalogStep[];
};

export type ParsedCases = { cases: readonly CatalogCase[] };

export type CasesResult = { ok: true; value: ParsedCases } | { ok: false; code: string; message: string };

export const CASES_SCHEMA_V2 = "zerolang-catalog-cases-v2";
const MAX_CASES = 4096;
const MAX_BUFFER_BYTES = 65_536;
/* Files a case may place in the guest's fixture directory: enough for a directory listing, with
 * names a case can name literally and no path separators. */
const MAX_CASE_FILES = 16;
const CASE_FILE_NAME = /^[A-Za-z0-9._-]{1,64}$/;
/* Steps per case, and the planned images a whole file may ask for: buffers times steps. Both
 * bound the work a case file can ask the verifier to hold, whatever the input cap says. */
const MAX_STEPS = 64;
const MAX_PLANNED_BYTES = 8 << 20;
const MAX_DECODE_BYTES = 1 << 20;
const MAX_DECODE_CHARS = 4 << 20;
const U64_MAX_DEC = "18446744073709551615";

type DecodeBudget = {
  chars: number;
  bytes: number;
  exhausted: boolean;
};

type HexDecodeResult =
  | { ok: true; bytes: number[] }
  | { ok: false; code: "hex" | "large" | "budget" };

function refuse(code: string, message: string): CasesResult {
  return { ok: false, code, message };
}

function sortedKeys(obj: JsonObject): string[] {
  return [...obj.keys].sort();
}

function hexNibble(code: number): number {
  if (code >= 48 && code <= 57) return code - 48;
  if (code >= 65 && code <= 70) return code - 55;
  if (code >= 97 && code <= 102) return code - 87;
  return -1;
}

function decodeHex(
  text: string,
  budget: DecodeBudget,
  maxBytes: number,
  cache: Map<string, number[]>,
): HexDecodeResult {
  const cached = cache.get(text);
  if (cached !== undefined) {
    if (cached.length > maxBytes) return { ok: false, code: "large" };
    return { ok: true, bytes: cached };
  }
  if (budget.chars + text.length > MAX_DECODE_CHARS) {
    budget.exhausted = true;
    return { ok: false, code: "budget" };
  }
  budget.chars += text.length;
  const bytes: number[] = [];
  let hi = -1;
  for (let i = 0; i < text.length; i++) {
    const ch = text.charCodeAt(i);
    if (ch === 32 || ch === 10 || ch === 9 || ch === 13 || ch === 95) continue;
    const nib = hexNibble(ch);
    if (nib < 0) return { ok: false, code: "hex" };
    if (hi < 0) {
      hi = nib;
    } else {
      if (bytes.length >= maxBytes) return { ok: false, code: "large" };
      if (budget.bytes + 1 > MAX_DECODE_BYTES) {
        budget.exhausted = true;
        return { ok: false, code: "budget" };
      }
      budget.bytes += 1;
      bytes.push((hi << 4) | nib);
      hi = -1;
    }
  }
  if (hi >= 0) return { ok: false, code: "hex" };
  cache.set(text, bytes);
  return { ok: true, bytes };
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

/**
 * Reads the 8-byte word form: a size plus the words themselves, each a number or a pointer
 * into the image written as `<buffer>+<offset>`.
 */
function parseWords(raw: JsonValue): BufferSpec | null {
  const obj = asObj(raw);
  if (obj === null) return null;
  if (sortedKeys(obj).length !== 2) return null;
  const size = asSafeInt(objGet(obj, "size"));
  const list = asArr(objGet(obj, "words"));
  if (size === null || list === null) return null;
  if (size <= 0 || size % 8 !== 0 || size > MAX_BUFFER_BYTES) return null;
  if (list.length * 8 !== size) return null;
  const words: BufferWord[] = [];
  for (const entry of list) {
    if (typeof entry === "object" && entry !== null && "kind" in entry && entry.kind === "num") {
      /* A word is a 64-bit value, so a fraction or a value outside the safe integer range is
       * refused here rather than reaching the planner, where it would throw mid-run. */
      const value = (entry as { value: number }).value;
      if (!Number.isSafeInteger(value) || value < 0) return null;
      words.push(value);
      continue;
    }
    const text = asString(entry);
    if (text === null) return null;
    const plus = text.lastIndexOf("+");
    if (plus <= 0) return null;
    const offsetText = text.slice(plus + 1);
    const offset = /^0x[0-9a-fA-F]+$/.test(offsetText)
      ? Number.parseInt(offsetText.slice(2), 16)
      : /^[0-9]+$/.test(offsetText)
        ? Number.parseInt(offsetText, 10)
        : Number.NaN;
    if (!Number.isSafeInteger(offset)) return null;
    if (offset === null || offset < 0) return null;
    words.push({ buffer: text.slice(0, plus), offset });
  }
  return { size, words };
}

/** `{"code": <offset>}`: an address inside the code the case supplies, or null. */
function codeOffset(raw: JsonValue): bigint | null {
  const obj = asObj(raw);
  if (obj === null) return null;
  const keys = sortedKeys(obj);
  if (keys.length !== 1 || keys[0] !== "code") return null;
  const offset = asSafeInt(objGet(obj, "code"));
  if (offset === null || offset < 0) return null;
  return BigInt(offset);
}

function parseParamArg(
  raw: JsonValue,
  param: ContractParam,
  bufferSizes: ReadonlyMap<string, number>,
  budget: DecodeBudget,
  hexCache: Map<string, number[]>,
): CaseParamArg | null {
  if (param.kind === "int") {
    const codeRef = codeOffset(raw);
    if (codeRef !== null) return { kind: "code", dec: codeRef.toString(10) };
    const asObjRaw = asObj(raw);
    if (asObjRaw !== null) {
      const keys = sortedKeys(asObjRaw);
      if (keys.length === 2 && keys[0] === "buffer" && keys[1] === "offset") {
        const buffer = asString(objGet(asObjRaw, "buffer"));
        const offset = asSafeInt(objGet(asObjRaw, "offset"));
        if (buffer === null || offset === null || offset < 0) return null;
        const size = bufferSizes.get(buffer);
        if (size === undefined || offset > size) return null;
        return { kind: "buffer_addr", buffer, offset };
      }
    }
    const dec = scalarDec(raw);
    return dec === null ? null : { kind: "u64", dec };
  }
  const obj = asObj(raw);
  if (obj === null) return null;
  const keys = sortedKeys(obj);
  if (param.kind === "ptr" || param.kind === "struct_ptr") {
    /* A literal address is how a case passes a pointer the image cannot supply: null, or a
     * base outside the image that the routine must refuse. */
    if (keys.length === 1 && keys[0] === "addr") {
      const text = asString(objGet(obj, "addr"));
      if (text === null || !/^0x[0-9a-fA-F]+$/.test(text)) return null;
      return { kind: "address", dec: BigInt(text).toString(10) };
    }
    if (keys.length < 2 || keys.length > 3) return null;
    for (const key of keys) {
      if (key !== "buffer" && key !== "offset" && key !== "len") return null;
    }
    const buffer = asString(objGet(obj, "buffer"));
    const offset = asSafeInt(objGet(obj, "offset"));
    if (buffer === null || offset === null || offset < 0) return null;
    const size = bufferSizes.get(buffer);
    if (size === undefined || size < 0) return null;
    const span = param.span_bytes;
    const declared = span.op === "const" ? span.value : -1;
    const lenRaw = objGet(obj, "len");
    const len = lenRaw === null ? (declared >= 0 ? declared : size - offset) : asSafeInt(lenRaw);
    if (len === null || len < 0 || offset + len > size) return null;
    if (param.align > 1 && offset % param.align !== 0) return null;
    return { kind: "span", buffer, offset, len };
  }
  const bytesKind = param.kind === "f32" ? 4 : param.kind === "f64" ? 8 : 16;
  if (keys.length !== 1 || keys[0] !== "bytes") return null;
  const hex = asString(objGet(obj, "bytes"));
  if (hex === null) return null;
  const decoded = decodeHex(hex, budget, bytesKind, hexCache);
  if (!decoded.ok || decoded.bytes.length !== bytesKind) return null;
  if (param.kind === "f32") return { kind: "f32", hex: hex.trim() };
  if (param.kind === "f64") return { kind: "f64", hex: hex.trim() };
  return { kind: "vec4f", hex: hex.trim() };
}

function parseReturnExpectation(
  raw: JsonValue,
  ret: ContractReturn,
  bufferSizes: ReadonlyMap<string, number>,
  budget: DecodeBudget,
  hexCache: Map<string, number[]>,
): CaseReturnExpectation | null {
  if (ret.kind === "int") {
    const asObjRaw = asObj(raw);
    if (asObjRaw !== null) {
      const keys = sortedKeys(asObjRaw);
      if (keys.length === 1 && keys[0] === "unchecked" && asBool(objGet(asObjRaw, "unchecked")) === true) {
        return { kind: "unchecked" };
      }
    }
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
    const size = bufferSizes.get(buffer);
    if (size === undefined || size < 0 || offset > size) return null;
    return { kind: "span", buffer, offset, len: 0 };
  }
  if (ret.kind === "ptr_alias") {
    if (keys.length !== 1 || keys[0] !== "param") return null;
    const param = asString(objGet(obj, "param"));
    if (param === null) return null;
    return { kind: "param", param };
  }
  const bytesKind = ret.kind === "f32" ? 4 : ret.kind === "f64" ? 8 : 16;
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
  const decoded = decodeHex(hex, budget, bytesKind, hexCache);
  if (!decoded.ok || decoded.bytes.length !== bytesKind) return null;
  const toleranceRaw = objGet(obj, "tolerance");
  let tolerance: number | undefined = undefined;
  if (toleranceRaw !== null) {
    const number = typeof toleranceRaw === "object" && toleranceRaw.kind === "num" ? (toleranceRaw as { value: number }).value : null;
    if (number === null || !(number >= 0) || !Number.isFinite(number)) return null;
    tolerance = number;
  }
  if (ret.kind === "f32") return { kind: "f32", hex, tolerance };
  if (ret.kind === "f64") return { kind: "f64", hex, tolerance };
  return { kind: "vec4f", hex, tolerance };
}

/** Parses one bundle's `tests/public.json` against its contract, refusing anything ambiguous. */
/** One call's parameters, expectations and post image, checked against the contract. */
function parseStep(
  item: JsonObject,
  at: string,
  contract: RoutineContract,
  bufferSizes: ReadonlyMap<string, number>,
  writableSpan: boolean,
  caseWritesInput: boolean,
  coverage: boolean,
  budget: DecodeBudget,
  hexCache: Map<string, number[]>,
): { ok: true; step: CatalogStep } | { ok: false; code: string; message: string } {
  const bad = (code: string, message: string): { ok: false; code: string; message: string } => ({ ok: false, code, message });
  const paramsRaw = asObj(objGet(item, "params"));
  if (paramsRaw === null) return bad("case-params", at + " needs a params object");
  const params: Record<string, CaseParamArg> = {};
  for (const p of contract.abi.params) {
    const valueRaw = objGet(paramsRaw, p.name);
    if (valueRaw === null) return bad("case-missing-param", at + " is missing parameter " + p.name);
    const parsed = parseParamArg(valueRaw, p, bufferSizes, budget, hexCache);
    if (budget.exhausted) return bad("cases-decode-budget", "the cases exceed the hex decode work budget");
    if (parsed === null) return bad("case-param-value", at + " has an invalid value for parameter " + p.name);
    params[p.name] = parsed;
  }
  for (const key of paramsRaw.keys) {
    if (paramByName(contract, key) === null) return bad("case-unknown-param", at + " names unknown parameter " + key);
  }

  const returns: Record<string, CaseReturnExpectation> = {};
  const returnsRaw = objGet(item, "returns");
  if (returnsRaw !== null) {
    const rObj = asObj(returnsRaw);
    if (rObj === null) return bad("case-returns", at + " returns must be an object");
    for (const r of contract.abi.returns) {
      const valueRaw = objGet(rObj, r.name);
      if (valueRaw === null) {
        if (coverage === true) continue;
        return bad("case-missing-return", at + " is missing return " + r.name);
      }
      const parsed = parseReturnExpectation(valueRaw, r, bufferSizes, budget, hexCache);
      if (budget.exhausted) return bad("cases-decode-budget", "the cases exceed the hex decode work budget");
      if (parsed === null) return bad("case-return-value", at + " has an invalid expectation for return " + r.name);
      returns[r.name] = parsed;
    }
    for (const key of rObj.keys) {
      if (returnByName(contract, key) === null) return bad("case-unknown-return", at + " names unknown return " + key);
    }
  }

  const post: Record<string, BufferSpec> = {};
  const postRaw = objGet(item, "post");
  if (postRaw !== null) {
    const pObj = asObj(postRaw);
    if (pObj === null) return bad("case-post", at + " post must be an object");
    for (const key of pObj.keys) {
      const value = objGet(pObj, key) as JsonValue;
      const declaredSize = bufferSizes.get(key);
      if (declaredSize === undefined) return bad("case-post-buffer", at + " post names undeclared buffer " + key);
      const image = asString(value);
      let spec: BufferSpec | null = image;
      let specBytes = -1;
      if (image !== null) {
        const decoded = decodeHex(image, budget, MAX_BUFFER_BYTES, hexCache);
        if (!decoded.ok) {
          if (decoded.code === "budget") return bad("cases-decode-budget", "the cases exceed the hex decode work budget");
          if (decoded.code === "large") return bad("case-post-length", at + " post image for " + key + " must keep the buffer length");
          return bad("case-post-hex", at + " post image for " + key + " is not hexadecimal");
        }
        specBytes = decoded.bytes.length;
      } else {
        const words = parseWords(value);
        if (words === null) return bad("case-post-image", at + " post image for " + key + " is neither hex nor 8-byte words");
        spec = words;
        specBytes = typeof words === "string" ? -1 : words.size;
      }
      if (spec === null) return bad("case-post-image", at + " post image for " + key + " is missing");
      if (declaredSize !== specBytes) {
        return bad("case-post-length", at + " post image for " + key + " must keep the buffer length");
      }
      if (!writableSpan && !caseWritesInput) {
        return bad("case-post-readonly", at + " has a post image but no parameter is writable");
      }
      post[key] = spec;
    }
  }

  const toleranceRaw = objGet(item, "post_tolerance");
  let postTolerance: number | undefined = undefined;
  if (toleranceRaw !== null) {
    const number =
      typeof toleranceRaw === "object" && toleranceRaw.kind === "num" ? (toleranceRaw as { value: number }).value : null;
    if (number === null || !(number >= 0) || !Number.isFinite(number)) {
      return bad("case-post-tolerance", at + " post_tolerance must be a non-negative number");
    }
    postTolerance = number;
  }
  if (postTolerance !== undefined) {
    /* A tolerant image is read as 32-bit lanes, so a partial lane would leave trailing bytes
     * that no comparison covers. Sizes are already bounded by MAX_BUFFER_BYTES, since a post
     * image must keep its buffer's length. */
    for (const key of Object.keys(post)) {
      const size = bufferSizes.get(key) ?? -1;
      if (size < 0 || size % 4 !== 0) {
        return bad("case-post-tolerance-width", at + " post image for " + key + " is not a whole number of 32-bit lanes");
      }
    }
  }
  return { ok: true, step: { params, returns, post, postTolerance } };
}

/** The bytes a case's buffers occupy before any step is planned. */
function bufferBytes(bufferSizes: ReadonlyMap<string, number>): number {
  let total = 0;
  for (const size of bufferSizes.values()) total += Math.max(0, size);
  return total;
}

/** Bytes as plain lowercase hex, the one spelling the helper and the comparisons agree on. */
function plainHex(bytes: readonly number[]): string {
  let out = "";
  for (const byte of bytes) out += (byte < 16 ? "0" : "") + byte.toString(16);
  return out;
}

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
  const hexCache = new Map<string, number[]>();
  const decodeBudget: DecodeBudget = { chars: 0, bytes: 0, exhausted: false };
  let plannedBytes = 0;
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
        key !== "post_tolerance" &&
        key !== "steps" &&
        key !== "same_process" &&
        key !== "syscalls" &&
        key !== "files" &&
        key !== "extra_code" &&
        key !== "pipe_in" &&
        key !== "pipe_out" &&
        key !== "pipe_out_sink" &&
        key !== "rw_input"
      ) {
        return refuse("case-unknown-key", at + " has unknown key " + key);
      }
    }
    const name = asString(objGet(item, "name"));
    if (name === null || name.trim().length === 0) return refuse("case-name", at + " needs a name");
    if (seen.has(name)) return refuse("case-duplicate-name", at + " repeats name " + name);
    seen.add(name);

    const buffers: Record<string, BufferSpec> = {};
    const bufferSizes = new Map<string, number>();
    const buffersRaw = objGet(item, "buffers");
    if (buffersRaw !== null) {
      const b = asObj(buffersRaw);
      if (b === null) return refuse("case-buffers", at + " buffers must be an object");
      for (const key of b.keys) {
        const value = objGet(b, key) as JsonValue;
        const image = asString(value);
        if (image !== null) {
          const decoded = decodeHex(image, decodeBudget, MAX_BUFFER_BYTES, hexCache);
          if (!decoded.ok) {
            if (decoded.code === "budget") return refuse("cases-decode-budget", "the cases exceed the hex decode work budget");
            if (decoded.code === "large") return refuse("case-buffer-large", at + " buffer " + key + " exceeds " + String(MAX_BUFFER_BYTES));
            return refuse("case-buffer-hex", at + " buffer " + key + " is not hexadecimal");
          }
          buffers[key] = image;
          bufferSizes.set(key, decoded.bytes.length);
          continue;
        }
        const words = parseWords(value);
        if (words === null) return refuse("case-buffer-words", at + " buffer " + key + " is neither hex nor 8-byte words");
        buffers[key] = words;
        bufferSizes.set(key, typeof words === "string" ? 0 : words.size);
      }
      /* A pointer word names a buffer, so the check waits until every buffer is known. */
      for (const key of Object.keys(buffers)) {
        const spec = buffers[key] as BufferSpec;
        if (typeof spec === "string") continue;
        for (const word of spec.words) {
          if (typeof word === "number") continue;
          const size = bufferSizes.get(word.buffer);
          if (size === undefined) return refuse("case-buffer-pointer", at + " points buffer " + key + " at undeclared buffer " + word.buffer);
          if (size < 0 || word.offset > size) {
            return refuse("case-buffer-pointer", at + " points buffer " + key + " past the end of " + word.buffer);
          }
        }
      }
    }

    const coverage = asBool(objGet(item, "coverage")) === true;
    const filesRaw = objGet(item, "files");
    let files: Record<string, string> | undefined = undefined;
    if (filesRaw !== null) {
      const obj = asObj(filesRaw);
      if (obj === null || obj.keys.length === 0) return refuse("case-files", at + " files must be an object with at least one file");
      if (obj.keys.length > MAX_CASE_FILES) return refuse("case-files", at + " files holds more than " + String(MAX_CASE_FILES) + " files");
      const out: Record<string, string> = {};
      let total = 0;
      for (const name of obj.keys) {
        if (!CASE_FILE_NAME.test(name)) return refuse("case-file-name", at + " names a file the guest cannot open: " + name);
        const hex = asString(objGet(obj, name));
        if (hex === null) return refuse("case-file-bytes", at + " file " + name + " must be hex bytes");
        const decoded = decodeHex(hex, decodeBudget, MAX_BUFFER_BYTES, hexCache);
        if (decoded.ok === false) return refuse("case-file-bytes", at + " file " + name + " is not hex bytes");
        total += decoded.bytes.length;
        if (total > MAX_BUFFER_BYTES) return refuse("case-files", at + " files hold more than " + String(MAX_BUFFER_BYTES) + " bytes");
        out[name] = plainHex(decoded.bytes);
      }
      files = out;
    }
    const extraCodeRaw = asString(objGet(item, "extra_code"));
    let extraCode: string | undefined = undefined;
    if (extraCodeRaw !== null) {
      const decoded = decodeHex(extraCodeRaw, decodeBudget, MAX_BUFFER_BYTES, hexCache);
      if (decoded.ok === false || decoded.bytes.length === 0) {
        return refuse("case-extra-code", at + " extra_code must be hex bytes");
      }
      if (decoded.bytes.length > MAX_EXTRA_CODE) {
        return refuse("case-extra-code", at + " extra_code holds more than " + String(MAX_EXTRA_CODE) + " bytes");
      }
      extraCode = plainHex(decoded.bytes);
    }
    const pipeInRaw = asString(objGet(item, "pipe_in"));
    let pipeIn: string | undefined = undefined;
    if (pipeInRaw !== null) {
      const decoded = decodeHex(pipeInRaw, decodeBudget, MAX_BUFFER_BYTES, hexCache);
      if (decoded.ok === false) return refuse("case-pipe-in", at + " pipe_in must be hex bytes");
      pipeIn = plainHex(decoded.bytes);
    }
    const pipeOutRaw = asString(objGet(item, "pipe_out"));
    let pipeOut: string | undefined = undefined;
    if (pipeOutRaw !== null) {
      const decoded = decodeHex(pipeOutRaw, decodeBudget, MAX_BUFFER_BYTES, hexCache);
      if (decoded.ok === false) return refuse("case-pipe-out", at + " pipe_out must be hex bytes");
      pipeOut = plainHex(decoded.bytes);
    }
    const pipeOutSinkRaw = objGet(item, "pipe_out_sink");
    let pipeOutSink = false;
    if (pipeOutSinkRaw !== null) {
      if (asBool(pipeOutSinkRaw) !== true) return refuse("case-pipe-out-sink", at + " pipe_out_sink must be true when named");
      if (pipeOut !== undefined) return refuse("case-pipe-out-sink", at + " cannot both expect pipe bytes and discard them");
      pipeOutSink = true;
    }
    const rwInputRaw = objGet(item, "rw_input");
    let rwInput = false;
    if (rwInputRaw !== null) {
      if (asBool(rwInputRaw) !== true) return refuse("case-rw-input", at + " rw_input must be true when named");
      rwInput = true;
    }
    const sameProcessRaw = objGet(item, "same_process");
    let sameProcess = false;
    if (sameProcessRaw !== null) {
      const flag = asBool(sameProcessRaw);
      if (flag !== true) return refuse("case-same-process", at + " same_process must be true when named");
      sameProcess = true;
    }
    const syscallsRaw = objGet(item, "syscalls");
    let syscalls: string[] | undefined = undefined;
    if (syscallsRaw !== null) {
      const list = asArr(syscallsRaw);
      if (list === null || list.length === 0) return refuse("case-syscalls", at + " syscalls must be a non-empty list");
      const names: string[] = [];
      for (const entry of list) {
        const name = asString(entry);
        if (name === null || name.trim().length === 0) return refuse("case-syscalls", at + " syscalls must be names");
        names.push(name);
      }
      syscalls = names;
    }
    /* A routine that writes through the function the caller handed it does not declare that in
     * its parameters. A case that states its own input is writable may state a post image for it. */
    const caseWritesInput = asBool(objGet(item, "rw_input")) === true;
    const caseBufBytes = bufferBytes(bufferSizes);
    const stepsRaw = objGet(item, "steps");
    if (stepsRaw !== null) {
      if (objGet(item, "params") !== null || objGet(item, "returns") !== null || objGet(item, "post") !== null) {
        return refuse("case-steps-mixed", at + " names steps and also top-level params, returns or post");
      }
      const stepList = asArr(stepsRaw);
      if (stepList === null) return refuse("case-steps", at + " steps must be an array");
      if (stepList.length === 0) return refuse("case-steps-empty", at + " names no steps");
      if (stepList.length > MAX_STEPS) {
        return refuse("case-steps-too-many", at + " names " + String(stepList.length) + " steps, more than the " + String(MAX_STEPS) + " a case may have");
      }
      /* A file may ask for a bounded amount of planned work: every step plans the case's
       * buffers again, so buffers times steps is what the verifier would hold. */
      plannedBytes += caseBufBytes * stepList.length;
      if (plannedBytes > MAX_PLANNED_BYTES) {
        return refuse("cases-planned-bytes", "the cases ask for more than " + String(MAX_PLANNED_BYTES) + " planned bytes");
      }
      const steps: CatalogStep[] = [];
      for (let j = 0; j < stepList.length; j++) {
        const stepObj = asObj(stepList[j] as JsonValue);
        if (stepObj === null) return refuse("case-step-object", at + " step " + String(j) + " must be an object");
        for (const key of stepObj.keys) {
          if (key !== "params" && key !== "returns" && key !== "post" && key !== "post_tolerance") {
            return refuse("case-step-unknown-key", at + " step " + String(j) + " has unknown key " + key);
          }
        }
        const parsedStep = parseStep(stepObj, at + " step " + String(j), contract, bufferSizes, writableSpan, caseWritesInput, coverage, decodeBudget, hexCache);
        if (!parsedStep.ok) return refuse(parsedStep.code, parsedStep.message);
        steps.push(parsedStep.step);
      }
      if (sameProcess) {
        /* One image is compared after the run, so a post image belongs to the last step only.
         * A step before it that posts would be checked against the final bytes, which is not
         * what it wrote. */
        for (let j = 0; j < steps.length - 1; j++) {
          if (Object.keys((steps[j] as CatalogStep).post).length !== 0) {
            return refuse("case-same-process-post", at + " step " + String(j + 1) + " posts an image in a run with one image");
          }
        }
      }
      out.push({ name, buffers, params: {}, returns: {}, post: {}, coverage, steps, syscalls, sameProcess, pipeIn, pipeOut, pipeOutSink, rwInput, files, extraCode });
      continue;
    }
    plannedBytes += caseBufBytes;
    if (plannedBytes > MAX_PLANNED_BYTES) {
      return refuse("cases-planned-bytes", "the cases ask for more than " + String(MAX_PLANNED_BYTES) + " planned bytes");
    }
    const single = parseStep(item, at, contract, bufferSizes, writableSpan, caseWritesInput, coverage, decodeBudget, hexCache);
    if (!single.ok) return refuse(single.code, single.message);
    if (sameProcess) return refuse("case-same-process-steps", at + " asks for one process but names no steps");
    out.push({ name, buffers, ...single.step, coverage, syscalls, pipeIn, pipeOut, pipeOutSink, rwInput, files, extraCode });
  }
  return { ok: true, value: { cases: out } };
}
