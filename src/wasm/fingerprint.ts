/**
 * Structural + struct-offset WebAssembly function fingerprinting and read-only
 * fallback `call` relocation proposals (`zero wasm-patch-check`).
 *
 * This module is read-only lab equipment: it decodes a host `.wasm` module and an
 * optional replacement function body, verifies that a single function uniquely
 * matches the declared signature, constant immediates, and memory-access byte
 * offsets, and computes the exact `call <fallbackFuncIndex>` bytes for any
 * fallback call placeholder in the replacement body. It never writes, splices,
 * or rewrites bytes.
 */
import { createHash } from "node:crypto";

import {
  asArr,
  asObj,
  asSafeInt,
  asString,
  objGet,
  parseJson,
  type JsonObject,
  type JsonValue,
} from "../catalog/json.ts";
import { toHex } from "../verify/bytes.ts";
import { crossCheckWasmInstructions, crossCheckWasmModule } from "./cross-check.ts";
import {
  MAX_DECODE_MODULE_BYTES,
  decodeWasmInstructions,
  decodeWasmModule,
  type WasmDecodedCodeBody,
  type WasmDecodedModule,
} from "./decode.ts";
import { encodeMinimalU32Leb, encodePaddedU32Leb } from "./slot.ts";
import { valTypeFromCode, type WasmValType } from "./types.ts";

export const WASM_FINGERPRINT_SCHEMA = "zerolang-wasm-fingerprint-v1";
export const MAX_WASM_FINGERPRINT_FILE_BYTES = 64 * 1024;
export const MAX_WASM_FINGERPRINT_CONSTS = 64;
export const MAX_WASM_FINGERPRINT_MEM_OPS = 256;
export const MAX_WASM_REPLACEMENT_BODY_BYTES = 64 * 1024;
export const MAX_FINGERPRINT_NEAR_MISSES = 5;
export const MAX_FINGERPRINT_DIAG_ITEMS = 16;
export const MAX_FINGERPRINT_SCAN_FUNCS = 65_536;
export const MAX_FINGERPRINT_SCAN_INSNS = 1_000_000;
export const MAX_FINGERPRINT_AMBIGUOUS_MATCHES = 16;

export type WasmConstFingerprint = {
  type: "i32" | "i64";
  value: string;
  lo: number;
  hi: number;
};

export type WasmMemOpFingerprint = {
  mnemonic: string;
  offset: number;
  offsetHi: number;
  minCount: number;
};

export type WasmFingerprintSpec = {
  schema: "zerolang-wasm-fingerprint-v1";
  params: readonly WasmValType[];
  results: readonly WasmValType[];
  exportName: string | null;
  requiredConsts: readonly WasmConstFingerprint[];
  requiredMemOffsets: readonly WasmMemOpFingerprint[];
  minInsns: number | null;
  maxInsns: number | null;
  minLoops: number | null;
  maxLoops: number | null;
};

export type WasmFingerprintParseResult =
  | { ok: true; spec: WasmFingerprintSpec }
  | { ok: false; code: string; message: string };

export type WasmFallbackCallRelocation = {
  byteOffset: number;
  placeholderFuncIndex: number;
  fallbackFuncIndex: number;
  expectedHex: string;
  proposedHex: string;
  lengthDelta: number;
  inPlace: boolean;
  encoding: "minimal" | "padded5";
};

export type WasmFingerprintNearMiss = {
  funcIndex: number;
  insnCount: number;
  loopCount: number;
  missingConsts: readonly string[];
  missingMemOffsets: readonly string[];
};

export type WasmPatchCheckOptions = {
  memory64?: boolean;
  threads?: boolean;
  replacementBytes?: readonly number[] | null;
  fallbackCallPlaceholder?: number | null;
  maxScanInsns?: number;
  maxScanFuncs?: number;
};

export type WasmPatchCheckResult =
  | {
      ok: true;
      code: "matched";
      message: string;
      importedFuncs: number;
      definedFuncs: number;
      targetFuncIndex: number;
      targetTypeIndex: number;
      targetBodyOffset: number;
      targetBodySize: number;
      targetBodySha256: string;
      targetInsnCount: number;
      targetLoopCount: number;
      fallbackFuncIndex: number;
      fallbackCallBytesHex: string;
      fallbackCallPaddedBytesHex: string;
      relocations: readonly WasmFallbackCallRelocation[];
    }
  | {
      ok: false;
      code: string;
      message: string;
      importedFuncs: number;
      definedFuncs: number;
      matchedFuncIndices: readonly number[];
      nearMisses: readonly WasmFingerprintNearMiss[];
    };

function isValType(s: string): s is WasmValType {
  return (
    s === "i32" ||
    s === "i64" ||
    s === "f32" ||
    s === "f64" ||
    s === "v128" ||
    s === "funcref" ||
    s === "externref"
  );
}

/**
 * Parses an exact 32-bit or 64-bit signed/unsigned decimal or `0x` hex integer
 * into unsigned 32-bit `(lo, hi)` limbs without using `BigInt`.
 */
function parseIntLimbs(
  raw: string,
  bits: 32 | 64,
): { ok: true; lo: number; hi: number } | { ok: false; message: string } {
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return { ok: false, message: "empty integer literal" };
  }
  let negative = false;
  let body = trimmed;
  if (body.startsWith("-")) {
    negative = true;
    body = body.slice(1);
    if (body.length === 0) return { ok: false, message: `invalid integer literal '${raw}'` };
  }

  let lo = 0;
  let hi = 0;

  if (body.startsWith("0x") || body.startsWith("0X")) {
    const hex = body.slice(2);
    if (hex.length === 0 || !/^[0-9a-fA-F]+$/.test(hex)) {
      return { ok: false, message: `invalid hex integer literal '${raw}'` };
    }
    const maxHex = bits === 32 ? 8 : 16;
    if (hex.length > maxHex) {
      return { ok: false, message: `integer literal '${raw}' exceeds ${String(bits)} bits` };
    }
    for (let i = 0; i < hex.length; i++) {
      const nib = parseInt(hex.charAt(i), 16);
      hi = ((hi << 4) | (lo >>> 28)) >>> 0;
      lo = ((lo << 4) | nib) >>> 0;
    }
  } else {
    if (!/^[0-9]+$/.test(body)) {
      return { ok: false, message: `invalid decimal integer literal '${raw}'` };
    }
    for (let i = 0; i < body.length; i++) {
      const digit = body.charCodeAt(i) - 48;
      // Multiply 64-bit unsigned (hi, lo) by 10 and add digit using exact 16-bit limbs.
      const l0 = lo & 0xffff;
      const l1 = lo >>> 16;
      const h0 = hi & 0xffff;
      const h1 = hi >>> 16;

      const p0 = l0 * 10 + digit;
      const c0 = Math.floor(p0 / 65536);
      const p1 = l1 * 10 + c0;
      const c1 = Math.floor(p1 / 65536);
      const p2 = h0 * 10 + c1;
      const c2 = Math.floor(p2 / 65536);
      const p3 = h1 * 10 + c2;
      if (p3 >= 65536) {
        return { ok: false, message: `integer literal '${raw}' exceeds 64 bits` };
      }
      lo = (((p1 & 0xffff) << 16) | (p0 & 0xffff)) >>> 0;
      hi = (((p3 & 0xffff) << 16) | (p2 & 0xffff)) >>> 0;
    }
  }

  if (bits === 32) {
    if (!negative) {
      if (hi !== 0) {
        return { ok: false, message: `i32 constant '${raw}' exceeds 32 bits` };
      }
      return { ok: true, lo: lo >>> 0, hi: 0 };
    }
    // Signed i32 range: -2147483648..0
    if (hi !== 0 || lo > 0x80000000) {
      return { ok: false, message: `signed i32 constant '${raw}' is out of range` };
    }
    const negLo = ((~lo + 1) >>> 0);
    return { ok: true, lo: negLo, hi: 0 };
  }

  if (!negative) {
    return { ok: true, lo: lo >>> 0, hi: hi >>> 0 };
  }
  // Signed i64 range: -2^63..0
  if (hi > 0x80000000 || (hi === 0x80000000 && lo !== 0)) {
    return { ok: false, message: `signed i64 constant '${raw}' is out of range` };
  }
  // Two's complement negation of (hi, lo)
  const invLo = (~lo) >>> 0;
  const invHi = (~hi) >>> 0;
  const negLo = (invLo + 1) >>> 0;
  const carry = negLo === 0 ? 1 : 0;
  const negHi = (invHi + carry) >>> 0;
  return { ok: true, lo: negLo, hi: negHi };
}

function parseValTypeArray(
  node: JsonValue | null,
  field: string,
): { ok: true; types: WasmValType[] } | { ok: false; message: string } {
  const arr = asArr(node);
  if (arr === null) {
    return { ok: false, message: `fingerprint '${field}' must be an array of WebAssembly value types` };
  }
  const out: WasmValType[] = [];
  for (let i = 0; i < arr.length; i++) {
    const s = asString(arr[i] ?? null);
    if (s === null || !isValType(s)) {
      return { ok: false, message: `fingerprint '${field}[${String(i)}]' must be a valid WebAssembly value type` };
    }
    out.push(s);
  }
  return { ok: true, types: out };
}

function parseOptionalNonNegInt(
  obj: JsonObject,
  key: string,
): { ok: true; value: number | null } | { ok: false; message: string } {
  if (obj.keys.indexOf(key) < 0) return { ok: true, value: null };
  const node = objGet(obj, key);
  if (node !== null && node.kind === "null") return { ok: true, value: null };
  const n = asSafeInt(node);
  if (n === null || n < 0) {
    return { ok: false, message: `fingerprint '${key}' must be a non-negative integer` };
  }
  return { ok: true, value: n };
}

/**
 * Parses and validates a `zerolang-wasm-fingerprint-v1` JSON document.
 */
export function parseWasmFingerprintJson(text: string): WasmFingerprintParseResult {
  if (text.length > MAX_WASM_FINGERPRINT_FILE_BYTES) {
    return {
      ok: false,
      code: "fingerprint-invalid",
      message: `fingerprint file exceeds ${String(MAX_WASM_FINGERPRINT_FILE_BYTES)} bytes`,
    };
  }
  const parsed = parseJson(text);
  if (parsed.ok === false) {
    return {
      ok: false,
      code: "fingerprint-invalid",
      message: `invalid fingerprint JSON: ${parsed.message}`,
    };
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return { ok: false, code: "fingerprint-invalid", message: "fingerprint root must be a JSON object" };
  }
  const allowedRootKeys: readonly string[] = [
    "schema",
    "params",
    "results",
    "exportName",
    "requiredConsts",
    "requiredMemOffsets",
    "minInsns",
    "maxInsns",
    "minLoops",
    "maxLoops",
  ];
  for (let i = 0; i < root.keys.length; i++) {
    const k = root.keys[i] as string;
    if (allowedRootKeys.indexOf(k) < 0) {
      return { ok: false, code: "fingerprint-invalid", message: `unknown fingerprint property '${k}'` };
    }
  }
  const schema = asString(objGet(root, "schema"));
  if (schema !== WASM_FINGERPRINT_SCHEMA) {
    return {
      ok: false,
      code: "fingerprint-invalid",
      message: `fingerprint 'schema' must be '${WASM_FINGERPRINT_SCHEMA}'`,
    };
  }
  const paramsRes = parseValTypeArray(objGet(root, "params"), "params");
  if (!paramsRes.ok) return { ok: false, code: "fingerprint-invalid", message: paramsRes.message };
  const resultsRes = parseValTypeArray(objGet(root, "results"), "results");
  if (!resultsRes.ok) return { ok: false, code: "fingerprint-invalid", message: resultsRes.message };

  let exportName: string | null = null;
  if (root.keys.indexOf("exportName") >= 0) {
    const enNode = objGet(root, "exportName");
    if (enNode !== null && enNode.kind !== "null") {
      const s = asString(enNode);
      if (s === null || s.length === 0) {
        return { ok: false, code: "fingerprint-invalid", message: "fingerprint 'exportName' must be a non-empty string or null" };
      }
      exportName = s;
    }
  }

  const requiredConsts: WasmConstFingerprint[] = [];
  if (root.keys.indexOf("requiredConsts") >= 0) {
    const arr = asArr(objGet(root, "requiredConsts"));
    if (arr === null) {
      return { ok: false, code: "fingerprint-invalid", message: "fingerprint 'requiredConsts' must be an array" };
    }
    if (arr.length > MAX_WASM_FINGERPRINT_CONSTS) {
      return {
        ok: false,
        code: "fingerprint-invalid",
        message: `fingerprint 'requiredConsts' exceeds ${String(MAX_WASM_FINGERPRINT_CONSTS)} entries`,
      };
    }
    for (let i = 0; i < arr.length; i++) {
      const entry = asObj(arr[i] ?? null);
      if (entry === null) {
        return { ok: false, code: "fingerprint-invalid", message: `requiredConsts[${String(i)}] must be an object` };
      }
      for (let k = 0; k < entry.keys.length; k++) {
        const key = entry.keys[k] as string;
        if (key !== "type" && key !== "value") {
          return { ok: false, code: "fingerprint-invalid", message: `unknown property '${key}' in requiredConsts[${String(i)}]` };
        }
      }
      const typ = asString(objGet(entry, "type"));
      if (typ !== "i32" && typ !== "i64") {
        return { ok: false, code: "fingerprint-invalid", message: `requiredConsts[${String(i)}].type must be 'i32' or 'i64'` };
      }
      const valNode = objGet(entry, "value");
      let valStr: string | null = null;
      if (valNode !== null && valNode.kind === "str") {
        valStr = valNode.value;
      } else if (valNode !== null && valNode.kind === "num" && Number.isSafeInteger(valNode.value)) {
        valStr = String(valNode.value);
      }
      if (valStr === null) {
        return {
          ok: false,
          code: "fingerprint-invalid",
          message: `requiredConsts[${String(i)}].value must be a safe integer or integer string`,
        };
      }
      const limbs = parseIntLimbs(valStr, typ === "i32" ? 32 : 64);
      if (!limbs.ok) {
        return { ok: false, code: "fingerprint-invalid", message: `requiredConsts[${String(i)}]: ${limbs.message}` };
      }
      requiredConsts.push({ type: typ, value: valStr.trim(), lo: limbs.lo, hi: limbs.hi });
    }
  }

  const requiredMemOffsets: WasmMemOpFingerprint[] = [];
  if (root.keys.indexOf("requiredMemOffsets") >= 0) {
    const arr = asArr(objGet(root, "requiredMemOffsets"));
    if (arr === null) {
      return { ok: false, code: "fingerprint-invalid", message: "fingerprint 'requiredMemOffsets' must be an array" };
    }
    if (arr.length > MAX_WASM_FINGERPRINT_MEM_OPS) {
      return {
        ok: false,
        code: "fingerprint-invalid",
        message: `fingerprint 'requiredMemOffsets' exceeds ${String(MAX_WASM_FINGERPRINT_MEM_OPS)} entries`,
      };
    }
    for (let i = 0; i < arr.length; i++) {
      const entry = asObj(arr[i] ?? null);
      if (entry === null) {
        return { ok: false, code: "fingerprint-invalid", message: `requiredMemOffsets[${String(i)}] must be an object` };
      }
      for (let k = 0; k < entry.keys.length; k++) {
        const key = entry.keys[k] as string;
        if (key !== "mnemonic" && key !== "offset" && key !== "minCount") {
          return {
            ok: false,
            code: "fingerprint-invalid",
            message: `unknown property '${key}' in requiredMemOffsets[${String(i)}]`,
          };
        }
      }
      const mnemonic = asString(objGet(entry, "mnemonic"));
      if (mnemonic === null || mnemonic.length === 0) {
        return {
          ok: false,
          code: "fingerprint-invalid",
          message: `requiredMemOffsets[${String(i)}].mnemonic must be a non-empty string`,
        };
      }
      const offNode = objGet(entry, "offset");
      let offLo = 0;
      let offHi = 0;
      if (offNode !== null && offNode.kind === "num" && Number.isSafeInteger(offNode.value) && offNode.value >= 0) {
        offLo = offNode.value >>> 0;
        offHi = Math.floor(offNode.value / 4294967296) >>> 0;
      } else if (offNode !== null && offNode.kind === "str") {
        const limbs = parseIntLimbs(offNode.value, 64);
        if (!limbs.ok || offNode.value.trim().startsWith("-")) {
          return {
            ok: false,
            code: "fingerprint-invalid",
            message: `requiredMemOffsets[${String(i)}].offset must be an unsigned 64-bit integer`,
          };
        }
        offLo = limbs.lo;
        offHi = limbs.hi;
      } else {
        return {
          ok: false,
          code: "fingerprint-invalid",
          message: `requiredMemOffsets[${String(i)}].offset must be a non-negative integer or integer string`,
        };
      }
      let minCount = 1;
      if (entry.keys.indexOf("minCount") >= 0) {
        const mc = asSafeInt(objGet(entry, "minCount"));
        if (mc === null || mc < 1) {
          return {
            ok: false,
            code: "fingerprint-invalid",
            message: `requiredMemOffsets[${String(i)}].minCount must be a positive integer`,
          };
        }
        minCount = mc;
      }
      requiredMemOffsets.push({ mnemonic, offset: offLo, offsetHi: offHi, minCount });
    }
  }

  const minInsnsRes = parseOptionalNonNegInt(root, "minInsns");
  if (!minInsnsRes.ok) return { ok: false, code: "fingerprint-invalid", message: minInsnsRes.message };
  const maxInsnsRes = parseOptionalNonNegInt(root, "maxInsns");
  if (!maxInsnsRes.ok) return { ok: false, code: "fingerprint-invalid", message: maxInsnsRes.message };
  const minLoopsRes = parseOptionalNonNegInt(root, "minLoops");
  if (!minLoopsRes.ok) return { ok: false, code: "fingerprint-invalid", message: minLoopsRes.message };
  const maxLoopsRes = parseOptionalNonNegInt(root, "maxLoops");
  if (!maxLoopsRes.ok) return { ok: false, code: "fingerprint-invalid", message: maxLoopsRes.message };

  if (
    minInsnsRes.value !== null &&
    maxInsnsRes.value !== null &&
    minInsnsRes.value > maxInsnsRes.value
  ) {
    return { ok: false, code: "fingerprint-invalid", message: "fingerprint 'minInsns' exceeds 'maxInsns'" };
  }
  if (
    minLoopsRes.value !== null &&
    maxLoopsRes.value !== null &&
    minLoopsRes.value > maxLoopsRes.value
  ) {
    return { ok: false, code: "fingerprint-invalid", message: "fingerprint 'minLoops' exceeds 'maxLoops'" };
  }
  if (requiredConsts.length === 0 && requiredMemOffsets.length === 0 && exportName === null) {
    return {
      ok: false,
      code: "fingerprint-empty",
      message: "fingerprint must specify at least one of exportName, requiredConsts, or requiredMemOffsets",
    };
  }

  return {
    ok: true,
    spec: {
      schema: WASM_FINGERPRINT_SCHEMA,
      params: paramsRes.types,
      results: resultsRes.types,
      exportName,
      requiredConsts,
      requiredMemOffsets,
      minInsns: minInsnsRes.value,
      maxInsns: maxInsnsRes.value,
      minLoops: minLoopsRes.value,
      maxLoops: maxLoopsRes.value,
    },
  };
}

function sameValTypes(a: readonly WasmValType[], b: readonly WasmValType[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

function countImportedFuncs(mod: WasmDecodedModule): number {
  let count = 0;
  for (let i = 0; i < mod.imports.length; i++) {
    const imp = mod.imports[i];
    if (imp !== undefined && imp.desc.kind === "func") count += 1;
  }
  return count;
}

function memOpKey(mnemonic: string, offsetLo: number, offsetHi: number, memIdx: number = 0): string {
  const memPart = memIdx === 0 ? "" : "m" + String(memIdx) + "@";
  return mnemonic + "@" + memPart + String(offsetHi >>> 0) + ":" + String(offsetLo >>> 0);
}

function formatMemOp(m: WasmMemOpFingerprint): string {
  const offStr =
    m.offsetHi === 0
      ? String(m.offset)
      : "0x" + m.offsetHi.toString(16) + m.offset.toString(16).padStart(8, "0");
  return m.minCount > 1
    ? `${m.mnemonic}(offset=${offStr}, minCount=${String(m.minCount)})`
    : `${m.mnemonic}(offset=${offStr})`;
}

/**
 * Decodes the locals declaration prefix at the start of a standalone WebAssembly function body.
 */
function skipLocalsPrefix(
  bytes: readonly number[],
): { ok: true; insnsOffset: number } | { ok: false; code: string; message: string } {
  let pos = 0;
  const readUleb = (): number | null => {
    let result = 0;
    let shift = 0;
    for (let i = 0; i < 5; i++) {
      if (pos >= bytes.length) return null;
      const b = bytes[pos] as number;
      pos += 1;
      if (i === 4 && (b & 0xf0) !== 0) return null;
      result = (result | ((b & 0x7f) << shift)) >>> 0;
      if ((b & 0x80) === 0) return result;
      shift += 7;
    }
    return null;
  };
  const declCount = readUleb();
  if (declCount === null || declCount > 4096) {
    return { ok: false, code: "replacement-invalid-locals", message: "invalid locals declaration count in replacement body" };
  }
  for (let i = 0; i < declCount; i++) {
    const count = readUleb();
    if (count === null || pos >= bytes.length) {
      return { ok: false, code: "replacement-invalid-locals", message: "truncated locals declaration in replacement body" };
    }
    const vt = valTypeFromCode(bytes[pos] as number);
    if (vt === null) {
      return { ok: false, code: "replacement-invalid-locals", message: "invalid local value type in replacement body" };
    }
    pos += 1;
  }
  return { ok: true, insnsOffset: pos };
}

function computeRelocations(
  replacementBytes: readonly number[],
  placeholderFuncIndex: number,
  fallbackFuncIndex: number,
  memory64: boolean,
  threads: boolean,
):
  | { ok: true; relocations: WasmFallbackCallRelocation[] }
  | { ok: false; code: string; message: string } {
  if (replacementBytes.length === 0 || replacementBytes.length > MAX_WASM_REPLACEMENT_BODY_BYTES) {
    return {
      ok: false,
      code: "replacement-invalid",
      message: `replacement body length must be in 1..${String(MAX_WASM_REPLACEMENT_BODY_BYTES)} bytes`,
    };
  }
  const loc = skipLocalsPrefix(replacementBytes);
  if (!loc.ok) return loc;

  const decOpts = {
    simd: true,
    memory64,
    threads,
    startOffset: loc.insnsOffset,
    endOffset: replacementBytes.length,
    requireEnd: true,
  };
  const dec = decodeWasmInstructions(replacementBytes, decOpts);
  if (!dec.ok) {
    return {
      ok: false,
      code: "replacement-decode-failed",
      message: `failed to decode replacement body at offset ${String(dec.offset)}: ${dec.message}`,
    };
  }
  const xcheck = crossCheckWasmInstructions(replacementBytes, dec.insns, decOpts);
  if (!xcheck.ok) {
    return {
      ok: false,
      code: "replacement-crosscheck-failed",
      message: `replacement body dual-decoder cross-check failed: ${xcheck.message}`,
    };
  }

  const minLeb = encodeMinimalU32Leb(fallbackFuncIndex);
  const padLeb = encodePaddedU32Leb(fallbackFuncIndex);
  if (!minLeb.ok || !padLeb.ok) {
    return {
      ok: false,
      code: "fallback-index-out-of-range",
      message: `fallback function index ${String(fallbackFuncIndex)} cannot be encoded as u32 LEB128`,
    };
  }
  const minCallBytes = [0x10, ...minLeb.bytes];
  const padCallBytes = [0x10, ...padLeb.bytes];

  const relocations: WasmFallbackCallRelocation[] = [];
  for (let i = 0; i < dec.insns.length; i++) {
    const ins = dec.insns[i];
    if (ins === undefined) continue;
    if (ins.mnemonic === "call" && ins.imm.kind === "u32" && ins.imm.value === placeholderFuncIndex) {
      const usePadded = ins.length === 6;
      const proposedBytes = usePadded ? padCallBytes : minCallBytes;
      const lengthDelta = proposedBytes.length - ins.length;
      relocations.push({
        byteOffset: ins.offset,
        placeholderFuncIndex,
        fallbackFuncIndex,
        expectedHex: ins.bytesHex,
        proposedHex: toHex(proposedBytes),
        lengthDelta,
        inPlace: lengthDelta === 0,
        encoding: usePadded ? "padded5" : "minimal",
      });
    }
  }
  if (relocations.length === 0) {
    return {
      ok: false,
      code: "fallback-call-not-found",
      message: `replacement body contains no 'call ${String(placeholderFuncIndex)}' placeholder instruction`,
    };
  }
  return { ok: true, relocations };
}

/**
 * Verifies a structural + offset fingerprint against a host `.wasm` module and
 * optionally proposes read-only fallback `call` relocations for a replacement body.
 */
export function checkWasmPatchFingerprint(
  moduleBytes: readonly number[],
  spec: WasmFingerprintSpec,
  options: WasmPatchCheckOptions = {},
): WasmPatchCheckResult {
  const memory64 = options.memory64 === true;
  const threads = options.threads === true;
  if (moduleBytes.length === 0 || moduleBytes.length > MAX_DECODE_MODULE_BYTES) {
    return {
      ok: false,
      code: "module-size-limit",
      message: `module length must be in 1..${String(MAX_DECODE_MODULE_BYTES)} bytes`,
      importedFuncs: 0,
      definedFuncs: 0,
      matchedFuncIndices: [],
      nearMisses: [],
    };
  }

  const decOpts = { simd: true, memory64, threads };
  const dec = decodeWasmModule(moduleBytes, decOpts);
  if (!dec.ok) {
    return {
      ok: false,
      code: "module-decode-failed",
      message: `failed to decode host module at offset ${String(dec.offset)}: ${dec.message}`,
      importedFuncs: 0,
      definedFuncs: 0,
      matchedFuncIndices: [],
      nearMisses: [],
    };
  }
  const xcheck = crossCheckWasmModule(moduleBytes, dec.module, decOpts);
  if (!xcheck.ok) {
    return {
      ok: false,
      code: "module-crosscheck-failed",
      message: `host module dual-decoder cross-check failed: ${xcheck.message}`,
      importedFuncs: 0,
      definedFuncs: 0,
      matchedFuncIndices: [],
      nearMisses: [],
    };
  }

  const mod = dec.module;
  const importedFuncs = countImportedFuncs(mod);
  const definedFuncs = mod.codes.length;

  let requiredExportFuncIdx: number | null = null;
  if (spec.exportName !== null) {
    for (let i = 0; i < mod.exports.length; i++) {
      const ex = mod.exports[i];
      if (ex !== undefined && ex.kind === "func" && ex.name === spec.exportName) {
        requiredExportFuncIdx = ex.index;
        break;
      }
    }
    if (requiredExportFuncIdx === null) {
      return {
        ok: false,
        code: "fingerprint-no-match",
        message: `host module does not export function '${spec.exportName}'`,
        importedFuncs,
        definedFuncs,
        matchedFuncIndices: [],
        nearMisses: [],
      };
    }
  }

  type MatchedCandidate = {
    funcIndex: number;
    body: WasmDecodedCodeBody;
    typeIndex: number;
    insnCount: number;
    loopCount: number;
  };
  const maxScanInsns =
    options.maxScanInsns !== undefined && Number.isInteger(options.maxScanInsns) && options.maxScanInsns > 0
      ? options.maxScanInsns
      : MAX_FINGERPRINT_SCAN_INSNS;
  const maxScanFuncs =
    options.maxScanFuncs !== undefined && Number.isInteger(options.maxScanFuncs) && options.maxScanFuncs > 0
      ? options.maxScanFuncs
      : MAX_FINGERPRINT_SCAN_FUNCS;

  // Pre-index only the constants and memory-access keys referenced by the fingerprint
  // so per-function tracking stays strictly bounded to the fingerprint size.
  const wantedI32 = new Set<number>();
  const wantedI64 = new Set<string>();
  for (let i = 0; i < spec.requiredConsts.length; i++) {
    const rc = spec.requiredConsts[i] as WasmConstFingerprint;
    if (rc.type === "i32") wantedI32.add(rc.lo >>> 0);
    else wantedI64.add(String(rc.lo >>> 0) + ":" + String(rc.hi >>> 0));
  }
  const wantedMemKeys = new Set<string>();
  for (let i = 0; i < spec.requiredMemOffsets.length; i++) {
    const rm = spec.requiredMemOffsets[i] as WasmMemOpFingerprint;
    wantedMemKeys.add(memOpKey(rm.mnemonic, rm.offset, rm.offsetHi));
  }

  const matches: MatchedCandidate[] = [];
  // Maintain a bounded top-K (<= MAX_FINGERPRINT_NEAR_MISSES) inline while scanning so
  // modules with thousands of tiny partial matches cannot accumulate unbounded diagnostics.
  const topNearMisses: { score: number; miss: WasmFingerprintNearMiss }[] = [];
  const totalChecks = spec.requiredConsts.length + spec.requiredMemOffsets.length;

  const isBetterNearMiss = (scoreA: number, fnA: number, scoreB: number, fnB: number): boolean =>
    scoreA > scoreB || (scoreA === scoreB && fnA < fnB);

  const findWorstTopIdx = (): number => {
    let worstIdx = 0;
    for (let j = 1; j < topNearMisses.length; j++) {
      const w = topNearMisses[worstIdx]!;
      const cur = topNearMisses[j]!;
      if (isBetterNearMiss(w.score, w.miss.funcIndex, cur.score, cur.miss.funcIndex)) {
        worstIdx = j;
      }
    }
    return worstIdx;
  };

  let scannedFuncs = 0;
  let scannedInsns = 0;

  for (let codeIdx = 0; codeIdx < mod.codes.length; codeIdx++) {
    scannedFuncs += 1;
    if (scannedFuncs > maxScanFuncs) {
      return {
        ok: false,
        code: "fingerprint-work-limit",
        message: `host module function scan exceeded work limit (${String(maxScanFuncs)} functions)`,
        importedFuncs,
        definedFuncs,
        matchedFuncIndices: [],
        nearMisses: [],
      };
    }
    const body = mod.codes[codeIdx];
    const typeIdx = mod.functions[codeIdx];
    if (body === undefined || typeIdx === undefined) continue;
    const funcIndex = importedFuncs + codeIdx;
    if (requiredExportFuncIdx !== null && funcIndex !== requiredExportFuncIdx) continue;

    const sig = mod.types[typeIdx];
    if (sig === undefined) continue;
    if (!sameValTypes(sig.params, spec.params) || !sameValTypes(sig.results, spec.results)) {
      continue;
    }

    const insnCount = body.insns.length;
    scannedInsns += insnCount;
    if (scannedInsns > maxScanInsns) {
      return {
        ok: false,
        code: "fingerprint-work-limit",
        message: `host module instruction scan exceeded work limit (${String(maxScanInsns)} instructions)`,
        importedFuncs,
        definedFuncs,
        matchedFuncIndices: [],
        nearMisses: [],
      };
    }

    let loopCount = 0;
    const i32Consts = new Set<number>();
    const i64Consts = new Set<string>();
    const memCounts = new Map<string, number>();

    for (let i = 0; i < body.insns.length; i++) {
      const ins = body.insns[i];
      if (ins === undefined) continue;
      if (ins.mnemonic === "loop") {
        loopCount += 1;
      } else if (ins.mnemonic === "i32.const" && ins.imm.kind === "i32") {
        const v = ins.imm.value >>> 0;
        if (wantedI32.has(v)) i32Consts.add(v);
      } else if (ins.mnemonic === "i64.const" && ins.imm.kind === "i64") {
        const k = String(ins.imm.lo >>> 0) + ":" + String(ins.imm.hi >>> 0);
        if (wantedI64.has(k)) i64Consts.add(k);
      } else if (ins.imm.kind === "memarg" || ins.imm.kind === "memarg_lane") {
        const key = memOpKey(ins.mnemonic, ins.imm.offset, ins.imm.offsetHi, ins.imm.memIdx);
        if (wantedMemKeys.has(key)) {
          memCounts.set(key, (memCounts.get(key) ?? 0) + 1);
        }
      }
    }

    const boundsOk =
      (spec.minInsns === null || insnCount >= spec.minInsns) &&
      (spec.maxInsns === null || insnCount <= spec.maxInsns) &&
      (spec.minLoops === null || loopCount >= spec.minLoops) &&
      (spec.maxLoops === null || loopCount <= spec.maxLoops);

    let missingConstCount = 0;
    for (let i = 0; i < spec.requiredConsts.length; i++) {
      const rc = spec.requiredConsts[i] as WasmConstFingerprint;
      if (rc.type === "i32") {
        if (!i32Consts.has(rc.lo >>> 0)) missingConstCount += 1;
      } else {
        if (!i64Consts.has(String(rc.lo >>> 0) + ":" + String(rc.hi >>> 0))) missingConstCount += 1;
      }
    }

    let missingMemCount = 0;
    for (let i = 0; i < spec.requiredMemOffsets.length; i++) {
      const rm = spec.requiredMemOffsets[i] as WasmMemOpFingerprint;
      const got = memCounts.get(memOpKey(rm.mnemonic, rm.offset, rm.offsetHi)) ?? 0;
      if (got < rm.minCount) missingMemCount += 1;
    }

    if (boundsOk && missingConstCount === 0 && missingMemCount === 0) {
      if (matches.length < MAX_FINGERPRINT_AMBIGUOUS_MATCHES) {
        matches.push({ funcIndex, body, typeIndex: typeIdx, insnCount, loopCount });
      }
      if (matches.length >= MAX_FINGERPRINT_AMBIGUOUS_MATCHES) {
        break;
      }
    } else if (matches.length === 0) {
      const matchedChecks = totalChecks - missingConstCount - missingMemCount;
      if (matchedChecks > 0 || requiredExportFuncIdx === funcIndex) {
        let replaceIdx = -1;
        if (topNearMisses.length < MAX_FINGERPRINT_NEAR_MISSES) {
          replaceIdx = topNearMisses.length;
        } else {
          const worstIdx = findWorstTopIdx();
          const worst = topNearMisses[worstIdx]!;
          if (isBetterNearMiss(matchedChecks, funcIndex, worst.score, worst.miss.funcIndex)) {
            replaceIdx = worstIdx;
          }
        }
        if (replaceIdx >= 0) {
          const missingConsts: string[] = [];
          for (let i = 0; i < spec.requiredConsts.length && missingConsts.length < MAX_FINGERPRINT_DIAG_ITEMS; i++) {
            const rc = spec.requiredConsts[i] as WasmConstFingerprint;
            if (rc.type === "i32") {
              if (!i32Consts.has(rc.lo >>> 0)) missingConsts.push(`i32.const ${rc.value}`);
            } else {
              if (!i64Consts.has(String(rc.lo >>> 0) + ":" + String(rc.hi >>> 0))) missingConsts.push(`i64.const ${rc.value}`);
            }
          }
          const missingMemOffsets: string[] = [];
          for (let i = 0; i < spec.requiredMemOffsets.length && missingMemOffsets.length < MAX_FINGERPRINT_DIAG_ITEMS; i++) {
            const rm = spec.requiredMemOffsets[i] as WasmMemOpFingerprint;
            const got = memCounts.get(memOpKey(rm.mnemonic, rm.offset, rm.offsetHi)) ?? 0;
            if (got < rm.minCount) missingMemOffsets.push(formatMemOp(rm));
          }
          const entry = {
            score: matchedChecks,
            miss: {
              funcIndex,
              insnCount,
              loopCount,
              missingConsts,
              missingMemOffsets,
            },
          };
          if (replaceIdx === topNearMisses.length) topNearMisses.push(entry);
          else topNearMisses[replaceIdx] = entry;
        }
      }
    }
  }

  if (matches.length === 0) {
    topNearMisses.sort((a, b) => b.score - a.score || a.miss.funcIndex - b.miss.funcIndex);
    const topMisses: WasmFingerprintNearMiss[] = [];
    for (let i = 0; i < topNearMisses.length; i++) {
      const item = topNearMisses[i];
      if (item !== undefined) topMisses.push(item.miss);
    }
    return {
      ok: false,
      code: "fingerprint-no-match",
      message: "no function in host module satisfies the structural and offset fingerprint",
      importedFuncs,
      definedFuncs,
      matchedFuncIndices: [],
      nearMisses: topMisses,
    };
  }

  if (matches.length > 1) {
    const matchedIds: number[] = [];
    for (let i = 0; i < matches.length; i++) {
      const m = matches[i] as MatchedCandidate;
      matchedIds.push(m.funcIndex);
    }
    return {
      ok: false,
      code: "fingerprint-ambiguous",
      message: `fingerprint matched ${String(matches.length)} functions (${matchedIds.join(", ")}); tighten constants or memory offsets for a unique match`,
      importedFuncs,
      definedFuncs,
      matchedFuncIndices: matchedIds,
      nearMisses: [],
    };
  }

  const winner = matches[0] as MatchedCandidate;
  const fallbackFuncIndex = importedFuncs + definedFuncs;
  const minLeb = encodeMinimalU32Leb(fallbackFuncIndex);
  const padLeb = encodePaddedU32Leb(fallbackFuncIndex);
  if (!minLeb.ok || !padLeb.ok) {
    return {
      ok: false,
      code: "fallback-index-out-of-range",
      message: `fallback function index ${String(fallbackFuncIndex)} exceeds u32 range`,
      importedFuncs,
      definedFuncs,
      matchedFuncIndices: [winner.funcIndex],
      nearMisses: [],
    };
  }

  let relocations: WasmFallbackCallRelocation[] = [];
  if (options.replacementBytes !== undefined && options.replacementBytes !== null) {
    const placeholder = options.fallbackCallPlaceholder;
    if (placeholder === undefined || placeholder === null || !Number.isInteger(placeholder) || placeholder < 0) {
      return {
        ok: false,
        code: "fallback-placeholder-required",
        message: "replacement relocation requires a non-negative integer fallbackCallPlaceholder",
        importedFuncs,
        definedFuncs,
        matchedFuncIndices: [winner.funcIndex],
        nearMisses: [],
      };
    }
    const relocRes = computeRelocations(
      options.replacementBytes,
      placeholder,
      fallbackFuncIndex,
      memory64,
      threads,
    );
    if (!relocRes.ok) {
      return {
        ok: false,
        code: relocRes.code,
        message: relocRes.message,
        importedFuncs,
        definedFuncs,
        matchedFuncIndices: [winner.funcIndex],
        nearMisses: [],
      };
    }
    relocations = relocRes.relocations;
  }

  const bodySlice = Uint8Array.from(
    moduleBytes.slice(winner.body.bodyOffset, winner.body.bodyOffset + winner.body.bodySize),
  );
  const bodySha256 = "sha256:" + createHash("sha256").update(bodySlice).digest("hex");

  return {
    ok: true,
    code: "matched",
    message: `uniquely matched function ${String(winner.funcIndex)} (fallback index ${String(fallbackFuncIndex)})`,
    importedFuncs,
    definedFuncs,
    targetFuncIndex: winner.funcIndex,
    targetTypeIndex: winner.typeIndex,
    targetBodyOffset: winner.body.bodyOffset,
    targetBodySize: winner.body.bodySize,
    targetBodySha256: bodySha256,
    targetInsnCount: winner.insnCount,
    targetLoopCount: winner.loopCount,
    fallbackFuncIndex,
    fallbackCallBytesHex: toHex([0x10, ...minLeb.bytes]),
    fallbackCallPaddedBytesHex: toHex([0x10, ...padLeb.bytes]),
    relocations,
  };
}
