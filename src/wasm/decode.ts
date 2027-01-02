/**
 * Primary fail-closed WebAssembly (`wasm32`) binary decoder for Core and Fixed-Width SIMD.
 *
 * Decodes standalone WebAssembly instruction streams and complete `.wasm` binary modules
 * (magic, version, canonical section ordering, all standard sections 0..12, padded 5-byte
 * LEB128 size headers, Core opcodes 0x00..0xd2, 0xfc saturating/bulk/table opcodes 0..17,
 * and 0xfd Fixed-Width 128-bit SIMD opcodes 0..255).
 *
 * Decoding is independent of profile policy: every recognized Core and SIMD instruction
 * yields structured facts (`WasmInsn`), while unrecognized opcodes, reserved holes, invalid
 * LEB128 encodings, malformed UTF-8 names, truncated immediates, out-of-range lane indices,
 * invalid memarg flags (`>= 128`), and out-of-order or trailing section bytes fail closed.
 *
 * Nothing in this module assembles, synthesizes, or rewrites WebAssembly bytes.
 */
import { toHexByte } from "../verify/bytes.ts";
import {
  WASM_END_BYTE,
  WASM_MAGIC,
  WASM_PADDED_U32_LEB_BYTES,
  WASM_VERSION,
  normalizeWasmFeatures,
  requiredWasmFeatureForOpcode,
  sectionName,
  unsupportedWasmFeatureMessage,
  valTypeFromCode,
  type WasmExport,
  type WasmExportKind,
  type WasmFeatureName,
  type WasmFeatureSet,
  type WasmFuncType,
  type WasmGlobalType,
  type WasmImport,
  type WasmImportDesc,
  type WasmLimits,
  type WasmLocalDecl,
  type WasmMemoryType,
  type WasmRefType,
  type WasmSectionId,
  type WasmSectionName,
  type WasmTableType,
  type WasmValType,
} from "./types.ts";

export type WasmBlockType =
  | { kind: "empty" }
  | { kind: "valtype"; valType: WasmValType }
  | { kind: "typeidx"; typeIndex: number };

export type WasmImmediate =
  | { kind: "none" }
  | { kind: "blocktype"; blockType: WasmBlockType }
  | { kind: "u32"; value: number }
  | { kind: "br_table"; targets: number[]; defaultTarget: number }
  | { kind: "call_indirect"; typeIndex: number; tableIndex: number }
  | { kind: "select_typed"; valTypes: WasmValType[] }
  | { kind: "memarg"; align: number; offset: number; offsetHi: number; memIdx: number }
  | { kind: "memarg_lane"; align: number; offset: number; offsetHi: number; lane: number; memIdx: number }
  | { kind: "mem_zero"; memIdx: number }
  | { kind: "mem_copy"; dstMemIdx: number; srcMemIdx: number }
  | { kind: "mem_init"; dataIndex: number; memIdx: number }
  | { kind: "u32_pair"; first: number; second: number }
  | { kind: "i32"; value: number }
  | { kind: "i64"; lo: number; hi: number }
  | { kind: "f32"; bits: number }
  | { kind: "f64"; lo: number; hi: number }
  | { kind: "reftype"; refType: WasmRefType }
  | { kind: "v128"; bytes: number[] }
  | { kind: "shuffle"; lanes: number[] }
  | { kind: "lane"; lane: number };

export type WasmInsnCategory =
  | "control"
  | "parametric"
  | "variable"
  | "memory"
  | "const"
  | "numeric"
  | "reference"
  | "bulk"
  | "simd"
  | "atomic";

export type WasmInsn = {
  offset: number;
  length: number;
  bytesHex: string;
  opcode: number;
  subOpcode: number | null;
  mnemonic: string;
  category: WasmInsnCategory;
  simd: boolean;
  imm: WasmImmediate;
};

export type WasmDecodeFailure = {
  ok: false;
  code: string;
  offset: number;
  bytesHex: string;
  message: string;
  /** Opt-in feature required to accept the refused opcode, omitted for non-feature errors. */
  requiredFeature?: WasmFeatureName;
};

export type WasmInsnDecodeOptions = {
  simd?: boolean;
  /** Decode `memarg.offset` as unsigned 64-bit LEB128 (memory64). Defaults to false. */
  memory64?: boolean;
  /** Decode WebAssembly threads & atomics (`0xfe` prefix opcodes). Defaults to false. */
  threads?: boolean;
  /** Opt-in WebAssembly extension authorizations (default empty). */
  features?: WasmFeatureSet;
  startOffset?: number;
  endOffset?: number;
  requireEnd?: boolean;
  /** Enforce slice byte, instruction count, br_table, and block nesting caps (default true). */
  enforceResourceLimits?: boolean;
};

export type WasmInsnDecodeResult =
  | { ok: true; insns: WasmInsn[]; endOffset: number }
  | WasmDecodeFailure;

export type WasmDecodedSection = {
  id: WasmSectionId;
  name: WasmSectionName;
  offset: number;
  sizeOffset: number;
  sizeLength: number;
  payloadOffset: number;
  payloadSize: number;
  isPaddedSize: boolean;
};

export type WasmCustomSection = {
  name: string;
  offset: number;
  payloadOffset: number;
  payloadSize: number;
};

export type WasmDecodedGlobal = {
  globalType: WasmGlobalType;
  init: WasmInsn[];
};

export type WasmDecodedElement = {
  flags: number;
  mode: "active" | "passive" | "declarative";
  tableIndex: number | null;
  offsetExpr: WasmInsn[] | null;
  refType: WasmRefType;
  funcIndices: number[] | null;
  initExprs: WasmInsn[][] | null;
};

export type WasmDecodedCodeBody = {
  funcIndex: number;
  sizeOffset: number;
  sizeLength: number;
  bodySize: number;
  bodyOffset: number;
  isPaddedSize: boolean;
  locals: WasmLocalDecl[];
  instructionsOffset: number;
  insns: WasmInsn[];
};

export type WasmDecodedDataSegment = {
  flags: number;
  mode: "active" | "passive";
  memoryIndex: number | null;
  offsetExpr: WasmInsn[] | null;
  dataOffset: number;
  dataLength: number;
};

export type WasmDecodedModule = {
  version: number;
  byteLength: number;
  sections: WasmDecodedSection[];
  customSections: WasmCustomSection[];
  types: WasmFuncType[];
  imports: WasmImport[];
  functions: number[];
  tables: WasmTableType[];
  memories: WasmMemoryType[];
  globals: WasmDecodedGlobal[];
  exports: WasmExport[];
  start: number | null;
  elements: WasmDecodedElement[];
  dataCount: number | null;
  codes: WasmDecodedCodeBody[];
  data: WasmDecodedDataSegment[];
};

export type ResolveWasmFuncResult =
  | { ok: true; funcIndex: number; codeIndex: number }
  | { ok: false; code: "wasm-unknown-func" | "wasm-ambiguous-func"; message: string };

/**
 * Resolves a defined WebAssembly function selector (export name or numeric function index)
 * identically across verification, coverage mapping, and disassembly.
 *
 * Fails closed (`wasm-ambiguous-func`) whenever a numeric selector matches an export whose
 * target function index differs from the numeric index.
 */
export function resolveWasmDefinedFuncSelector(
  mod: WasmDecodedModule,
  selector: string | number,
): ResolveWasmFuncResult {
  let importedFuncs = 0;
  for (let i = 0; i < mod.imports.length; i++) {
    if (mod.imports[i]!.desc.kind === "func") importedFuncs += 1;
  }
  const definedStart = importedFuncs;
  const definedEnd = importedFuncs + mod.codes.length;

  if (typeof selector === "number") {
    if (!Number.isSafeInteger(selector) || selector < definedStart || selector >= definedEnd) {
      return {
        ok: false,
        code: "wasm-unknown-func",
        message: `function "${String(selector)}" is not a defined function in this module`,
      };
    }
    return { ok: true, funcIndex: selector, codeIndex: selector - importedFuncs };
  }

  const isNumeric = /^[0-9]+$/.test(selector);
  const numericIdx = isNumeric ? Number(selector) : -1;
  const numericValid =
    isNumeric && Number.isSafeInteger(numericIdx) && numericIdx >= definedStart && numericIdx < definedEnd;

  let exportIdx = -1;
  for (let i = 0; i < mod.exports.length; i++) {
    const exp = mod.exports[i]!;
    if (exp.kind === "func" && exp.name === selector) {
      exportIdx = exp.index;
      break;
    }
  }
  const exportValid = exportIdx >= definedStart && exportIdx < definedEnd;

  if (isNumeric && exportIdx >= 0 && exportIdx !== numericIdx) {
    return {
      ok: false,
      code: "wasm-ambiguous-func",
      message: `numeric function selector "${selector}" is ambiguous: matches both function index ${String(numericIdx)} and export "${selector}" (function ${String(exportIdx)})`,
    };
  }
  if (numericValid) {
    return { ok: true, funcIndex: numericIdx, codeIndex: numericIdx - importedFuncs };
  }
  if (exportValid) {
    return { ok: true, funcIndex: exportIdx, codeIndex: exportIdx - importedFuncs };
  }
  return {
    ok: false,
    code: "wasm-unknown-func",
    message: `function "${selector}" is not a defined function in this module`,
  };
}

export const MAX_DECODE_MODULE_BYTES: number = 16 * 1024 * 1024;
export const MAX_FUNC_LOCALS: number = 50_000;
export const MAX_MODULE_LOCALS: number = 262_144;
export const MAX_MODULE_INSNS: number = 1_000_000;
export const MAX_BLOCK_DEPTH: number = 4096;
export const MAX_DECODE_ELEM_SEGMENTS: number = 10_000;
export const MAX_DECODE_ELEM_ITEMS: number = 1_000_000;
export const MAX_DECODE_ELEM_EXPR_INSNS: number = 262_144;
export const MAX_SECTION_ITEMS: number = 1_000_000;
const MAX_FAIL_HEX_BYTES: number = 64;

export type WasmModuleDecodeOptions = {
  simd?: boolean;
  /** Allow WebAssembly Memory64 (`0x04`/`0x05`/`0x07` memory limits and 64-bit `memarg` offsets). Defaults to false. */
  memory64?: boolean;
  /** Allow WebAssembly threads & atomics (`0x03`/`0x07` shared memory limits and `0xfe` opcodes). Defaults to false. */
  threads?: boolean;
  /** Opt-in WebAssembly extension authorizations (default empty). */
  features?: WasmFeatureSet;
  /** Skip formatting per-instruction hex strings (`bytesHex: ""`) when callers do not display hex. */
  skipBytesHex?: boolean;
  /** Enforce module byte, local count, instruction count, and block nesting caps (default true). */
  enforceResourceLimits?: boolean;
};

export type WasmModuleDecodeResult =
  | { ok: true; module: WasmDecodedModule }
  | WasmDecodeFailure;

type ByteSource = {
  u8: Uint8Array | null;
  arr: readonly number[] | null;
  length: number;
};

type DecodeBudget = {
  enforce: boolean;
  remainingLocals: number;
  remainingLocalDecls: number;
  remainingInsns: number;
  remainingBrTableTargets: number;
  remainingTypeEntries: number;
};

type Cursor = {
  bytes: ByteSource;
  pos: number;
  end: number;
  skipBytesHex: boolean;
  memory64: boolean;
  memoryIs64: readonly boolean[] | null;
  threads: boolean;
  features: WasmFeatureSet;
  budget: DecodeBudget;
};

type ReadVal<T> = { ok: true; value: T } | WasmDecodeFailure;

function makeByteSource(bytes: readonly number[] | Uint8Array): ByteSource {
  if (bytes instanceof Uint8Array) {
    return { u8: bytes, arr: null, length: bytes.length };
  }
  return { u8: null, arr: bytes, length: bytes.length };
}

function byteAt(src: ByteSource, idx: number): number {
  if (src.u8 !== null) return src.u8[idx] as number;
  return (src.arr as readonly number[])[idx] as number;
}

function sliceHexSource(src: ByteSource, from: number, to: number): string {
  const parts: string[] = [];
  for (let i = from; i < to && i < src.length; i++) {
    parts.push(toHexByte(byteAt(src, i)));
  }
  return parts.join(" ");
}

function fail(
  bytes: ByteSource,
  code: string,
  offset: number,
  message: string,
  spanLen: number = 1,
  requiredFeature?: WasmFeatureName,
): WasmDecodeFailure {
  const safeOffset = offset < 0 ? 0 : offset;
  const cappedLen = spanLen < 0 ? 0 : spanLen > MAX_FAIL_HEX_BYTES ? MAX_FAIL_HEX_BYTES : spanLen;
  const end = safeOffset + cappedLen > bytes.length ? bytes.length : safeOffset + cappedLen;
  if (requiredFeature !== undefined) {
    return {
      ok: false,
      code,
      offset: safeOffset,
      bytesHex: sliceHexSource(bytes, safeOffset, end),
      message,
      requiredFeature,
    };
  }
  return {
    ok: false,
    code,
    offset: safeOffset,
    bytesHex: sliceHexSource(bytes, safeOffset, end),
    message,
  };
}

function readU8(cur: Cursor): ReadVal<number> {
  if (cur.pos >= cur.end) {
    return fail(cur.bytes, "wasm-truncated", cur.pos, `unexpected end of input at offset ${String(cur.pos)}`, 0);
  }
  const byte = byteAt(cur.bytes, cur.pos);
  if (cur.bytes.u8 === null && (Number.isInteger(byte) === false || byte < 0 || byte > 0xff)) {
    return fail(cur.bytes, "wasm-invalid-byte", cur.pos, `invalid byte value at offset ${String(cur.pos)}`);
  }
  cur.pos += 1;
  return { ok: true, value: byte };
}

function readU32(cur: Cursor): ReadVal<number> {
  const start = cur.pos;
  let acc = 0;
  for (let i = 0; i < 5; i++) {
    if (cur.pos >= cur.end) {
      return fail(cur.bytes, "leb128-truncated", cur.pos, `truncated u32 LEB128 at offset ${String(start)}`, cur.pos - start);
    }
    const b = byteAt(cur.bytes, cur.pos);
    cur.pos += 1;
    if (i === 4) {
      if ((b & 0x80) !== 0 || b > 0x0f) {
        return fail(cur.bytes, "leb128-overflow", start, `u32 LEB128 overflow at offset ${String(start)}`, cur.pos - start);
      }
      acc = (acc | (b << 28)) >>> 0;
      return { ok: true, value: acc };
    }
    acc = (acc | ((b & 0x7f) << (i * 7))) >>> 0;
    if ((b & 0x80) === 0) {
      return { ok: true, value: acc };
    }
  }
  return fail(cur.bytes, "leb128-overflow", start, `u32 LEB128 exceeds 5 bytes at offset ${String(start)}`, 5);
}

function readS32(cur: Cursor): ReadVal<number> {
  const start = cur.pos;
  let acc = 0;
  for (let i = 0; i < 5; i++) {
    if (cur.pos >= cur.end) {
      return fail(cur.bytes, "leb128-truncated", cur.pos, `truncated s32 LEB128 at offset ${String(start)}`, cur.pos - start);
    }
    const b = byteAt(cur.bytes, cur.pos);
    cur.pos += 1;
    if (i === 4) {
      if ((b & 0x80) !== 0) {
        return fail(cur.bytes, "leb128-overflow", start, `s32 LEB128 exceeds 5 bytes at offset ${String(start)}`, 5);
      }
      const signBit = (b & 0x08) !== 0;
      const upper = b & 0x70;
      if ((signBit && upper !== 0x70) || (!signBit && upper !== 0x00)) {
        return fail(cur.bytes, "leb128-overflow", start, `s32 LEB128 5th byte sign bits invalid at offset ${String(start)}`, 5);
      }
      acc = (acc | ((b & 0x0f) << 28)) | 0;
      return { ok: true, value: acc };
    }
    acc = acc | ((b & 0x7f) << (i * 7));
    if ((b & 0x80) === 0) {
      const shift = 32 - (i + 1) * 7;
      acc = (acc << shift) >> shift;
      return { ok: true, value: acc };
    }
  }
  return fail(cur.bytes, "leb128-overflow", start, `s32 LEB128 exceeds 5 bytes at offset ${String(start)}`, 5);
}

function readS64(cur: Cursor): ReadVal<{ lo: number; hi: number }> {
  const start = cur.pos;
  let lo = 0;
  let hi = 0;
  for (let i = 0; i < 10; i++) {
    if (cur.pos >= cur.end) {
      return fail(cur.bytes, "leb128-truncated", cur.pos, `truncated s64 LEB128 at offset ${String(start)}`, cur.pos - start);
    }
    const b = byteAt(cur.bytes, cur.pos);
    cur.pos += 1;
    if (i < 4) {
      lo = (lo | ((b & 0x7f) << (i * 7))) >>> 0;
    } else if (i === 4) {
      lo = (lo | ((b & 0x0f) << 28)) >>> 0;
      hi = (hi | ((b & 0x70) >>> 4)) >>> 0;
    } else if (i < 9) {
      hi = (hi | ((b & 0x7f) << ((i - 5) * 7 + 3))) >>> 0;
    } else {
      if ((b & 0x80) !== 0 || (b !== 0x00 && b !== 0x7f)) {
        return fail(cur.bytes, "leb128-overflow", start, `s64 LEB128 10th byte invalid at offset ${String(start)}`, 10);
      }
      hi = (hi | ((b & 0x01) << 31)) >>> 0;
      return { ok: true, value: { lo, hi } };
    }
    if ((b & 0x80) === 0) {
      if ((b & 0x40) !== 0) {
        const written = (i + 1) * 7;
        if (written < 32) {
          lo = (lo | (0xffffffff << written)) >>> 0;
          hi = 0xffffffff;
        } else {
          hi = (hi | (0xffffffff << (written - 32))) >>> 0;
        }
      }
      return { ok: true, value: { lo, hi } };
    }
  }
  return fail(cur.bytes, "leb128-overflow", start, `s64 LEB128 exceeds 10 bytes at offset ${String(start)}`, 10);
}

function readF32Bits(cur: Cursor): ReadVal<number> {
  const start = cur.pos;
  if (cur.pos + 4 > cur.end) {
    return fail(cur.bytes, "wasm-truncated", start, `truncated f32 immediate at offset ${String(start)}`, cur.end - start);
  }
  const b0 = byteAt(cur.bytes, cur.pos);
  const b1 = byteAt(cur.bytes, cur.pos + 1);
  const b2 = byteAt(cur.bytes, cur.pos + 2);
  const b3 = byteAt(cur.bytes, cur.pos + 3);
  cur.pos += 4;
  return { ok: true, value: (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0 };
}

function readF64Bits(cur: Cursor): ReadVal<{ lo: number; hi: number }> {
  const start = cur.pos;
  if (cur.pos + 8 > cur.end) {
    return fail(cur.bytes, "wasm-truncated", start, `truncated f64 immediate at offset ${String(start)}`, cur.end - start);
  }
  const lo =
    (byteAt(cur.bytes, cur.pos) |
      (byteAt(cur.bytes, cur.pos + 1) << 8) |
      (byteAt(cur.bytes, cur.pos + 2) << 16) |
      (byteAt(cur.bytes, cur.pos + 3) << 24)) >>>
    0;
  const hi =
    (byteAt(cur.bytes, cur.pos + 4) |
      (byteAt(cur.bytes, cur.pos + 5) << 8) |
      (byteAt(cur.bytes, cur.pos + 6) << 16) |
      (byteAt(cur.bytes, cur.pos + 7) << 24)) >>>
    0;
  cur.pos += 8;
  return { ok: true, value: { lo, hi } };
}

function readBlockType(cur: Cursor): ReadVal<WasmBlockType> {
  const start = cur.pos;
  if (cur.pos >= cur.end) {
    return fail(cur.bytes, "wasm-truncated", start, `truncated blocktype at offset ${String(start)}`, 0);
  }
  const first = byteAt(cur.bytes, cur.pos);
  if (first === 0x40) {
    cur.pos += 1;
    return { ok: true, value: { kind: "empty" } };
  }
  const vt = valTypeFromCode(first);
  if (vt !== null) {
    cur.pos += 1;
    return { ok: true, value: { kind: "valtype", valType: vt } };
  }
  // Signed 33-bit LEB128 encoding a non-negative type index (0..0xffffffff).
  let acc = 0;
  for (let i = 0; i < 5; i++) {
    if (cur.pos >= cur.end) {
      return fail(cur.bytes, "leb128-truncated", cur.pos, `truncated s33 blocktype at offset ${String(start)}`, cur.pos - start);
    }
    const b = byteAt(cur.bytes, cur.pos);
    cur.pos += 1;
    if (i === 4) {
      if ((b & 0x80) !== 0 || b > 0x0f) {
        return fail(cur.bytes, "wasm-invalid-blocktype", start, `invalid s33 blocktype at offset ${String(start)}`, cur.pos - start);
      }
      acc = (acc | (b << 28)) >>> 0;
      return { ok: true, value: { kind: "typeidx", typeIndex: acc } };
    }
    acc = (acc | ((b & 0x7f) << (i * 7))) >>> 0;
    if ((b & 0x80) === 0) {
      if ((b & 0x40) !== 0) {
        return fail(cur.bytes, "wasm-invalid-blocktype", start, `negative s33 blocktype at offset ${String(start)}`, cur.pos - start);
      }
      return { ok: true, value: { kind: "typeidx", typeIndex: acc } };
    }
  }
  return fail(cur.bytes, "wasm-invalid-blocktype", start, `invalid blocktype at offset ${String(start)}`, 5);
}

function readValType(cur: Cursor): ReadVal<WasmValType> {
  const start = cur.pos;
  const b = readU8(cur);
  if (b.ok === false) return b;
  const vt = valTypeFromCode(b.value);
  if (vt === null) {
    return fail(cur.bytes, "wasm-invalid-valtype", start, `unknown value type 0x${b.value.toString(16)} at offset ${String(start)}`);
  }
  return { ok: true, value: vt };
}

function readRefType(cur: Cursor): ReadVal<WasmRefType> {
  const start = cur.pos;
  const b = readU8(cur);
  if (b.ok === false) return b;
  if (b.value === 0x70) return { ok: true, value: "funcref" };
  if (b.value === 0x6f) return { ok: true, value: "externref" };
  return fail(cur.bytes, "wasm-invalid-reftype", start, `unknown reference type 0x${b.value.toString(16)} at offset ${String(start)}`);
}

function readU64(cur: Cursor): ReadVal<{ lo: number; hi: number }> {
  const start = cur.pos;
  let lo = 0;
  let hi = 0;
  for (let i = 0; i < 10; i++) {
    if (cur.pos >= cur.end) {
      return fail(cur.bytes, "leb128-truncated", cur.pos, `truncated u64 LEB128 at offset ${String(start)}`, cur.pos - start);
    }
    const b = byteAt(cur.bytes, cur.pos);
    cur.pos += 1;
    if (i < 4) {
      lo = (lo | ((b & 0x7f) << (i * 7))) >>> 0;
    } else if (i === 4) {
      lo = (lo | ((b & 0x0f) << 28)) >>> 0;
      hi = (hi | ((b & 0x70) >>> 4)) >>> 0;
    } else if (i < 9) {
      hi = (hi | ((b & 0x7f) << ((i - 5) * 7 + 3))) >>> 0;
    } else {
      if ((b & 0x80) !== 0 || b > 0x01) {
        return fail(cur.bytes, "leb128-overflow", start, `u64 LEB128 overflow at offset ${String(start)}`, 10);
      }
      hi = (hi | ((b & 0x01) << 31)) >>> 0;
      return { ok: true, value: { lo, hi } };
    }
    if ((b & 0x80) === 0) {
      return { ok: true, value: { lo, hi } };
    }
  }
  return fail(cur.bytes, "leb128-overflow", start, `u64 LEB128 exceeds 10 bytes at offset ${String(start)}`, 10);
}

function readTableLimits(cur: Cursor): ReadVal<WasmLimits> {
  const start = cur.pos;
  const flags = readU8(cur);
  if (flags.ok === false) return flags;
  if (flags.value !== 0x00 && flags.value !== 0x01) {
    return fail(cur.bytes, "wasm-invalid-limits", start, `unsupported limits flags 0x${flags.value.toString(16)} at offset ${String(start)}`);
  }
  const min = readU32(cur);
  if (min.ok === false) return min;
  if (flags.value === 0x00) {
    return { ok: true, value: { min: min.value, max: null, minHi: 0, maxHi: null, memory64: false } };
  }
  const max = readU32(cur);
  if (max.ok === false) return max;
  return { ok: true, value: { min: min.value, max: max.value, minHi: 0, maxHi: 0, memory64: false } };
}

function readMemoryLimits(cur: Cursor, allowMemory64: boolean, allowThreads: boolean): ReadVal<WasmLimits> {
  const start = cur.pos;
  const flags = readU8(cur);
  if (flags.ok === false) return flags;
  const fl = flags.value;
  if (fl === 0x00 || fl === 0x01) {
    const min = readU32(cur);
    if (min.ok === false) return min;
    if (fl === 0x00) {
      return { ok: true, value: { min: min.value, max: null, minHi: 0, maxHi: null, memory64: false, shared: false } };
    }
    const max = readU32(cur);
    if (max.ok === false) return max;
    return { ok: true, value: { min: min.value, max: max.value, minHi: 0, maxHi: 0, memory64: false, shared: false } };
  }
  if (allowThreads && fl === 0x03) {
    const min = readU32(cur);
    if (min.ok === false) return min;
    const max = readU32(cur);
    if (max.ok === false) return max;
    return { ok: true, value: { min: min.value, max: max.value, minHi: 0, maxHi: 0, memory64: false, shared: true } };
  }
  if (allowMemory64 && (fl === 0x04 || fl === 0x05)) {
    const min = readU64(cur);
    if (min.ok === false) return min;
    if (fl === 0x04) {
      return { ok: true, value: { min: min.value.lo, max: null, minHi: min.value.hi, maxHi: null, memory64: true, shared: false } };
    }
    const max = readU64(cur);
    if (max.ok === false) return max;
    return {
      ok: true,
      value: {
        min: min.value.lo,
        max: max.value.lo,
        minHi: min.value.hi,
        maxHi: max.value.hi,
        memory64: true,
        shared: false,
      },
    };
  }
  if (allowMemory64 && allowThreads && fl === 0x07) {
    const min = readU64(cur);
    if (min.ok === false) return min;
    const max = readU64(cur);
    if (max.ok === false) return max;
    return {
      ok: true,
      value: {
        min: min.value.lo,
        max: max.value.lo,
        minHi: min.value.hi,
        maxHi: max.value.hi,
        memory64: true,
        shared: true,
      },
    };
  }
  return fail(cur.bytes, "wasm-invalid-limits", start, `unsupported limits flags 0x${fl.toString(16)} at offset ${String(start)}`);
}

function readMemArg(cur: Cursor): ReadVal<{ align: number; offset: number; offsetHi: number; memIdx: number }> {
  const start = cur.pos;
  const align = readU32(cur);
  if (align.ok === false) return align;
  // W3C WebAssembly Core 3.0 §5.4.7 (Multi-Memory):
  //   0 <= n < 64   => align = n, memIdx = 0
  //   64 <= n < 128 => align = n - 64, followed by memIdx:u32
  //   n >= 128      => invalid (fail closed)
  if (align.value >= 128) {
    return fail(
      cur.bytes,
      "wasm-invalid-memarg",
      start,
      `memarg align ${String(align.value)} sets invalid bit >= 7 at offset ${String(start)}`,
      cur.pos - start,
    );
  }
  let realAlign = align.value;
  let memIdx = 0;
  if ((align.value & 0x40) !== 0) {
    realAlign = align.value & 0x3f;
    const mi = readU32(cur);
    if (mi.ok === false) return mi;
    memIdx = mi.value;
  }
  const useMem64 =
    cur.memoryIs64 !== null && memIdx < cur.memoryIs64.length
      ? (cur.memoryIs64[memIdx] === true)
      : cur.memory64;
  if (useMem64) {
    const offset = readU64(cur);
    if (offset.ok === false) return offset;
    return { ok: true, value: { align: realAlign, offset: offset.value.lo, offsetHi: offset.value.hi, memIdx } };
  }
  const offset = readU32(cur);
  if (offset.ok === false) return offset;
  return { ok: true, value: { align: realAlign, offset: offset.value, offsetHi: 0, memIdx } };
}

function readZeroByte(cur: Cursor, context: string): ReadVal<0> {
  const start = cur.pos;
  const b = readU8(cur);
  if (b.ok === false) return b;
  if (b.value !== 0x00) {
    return fail(cur.bytes, "wasm-invalid-reserved", start, `expected 0x00 byte for ${context}, got 0x${b.value.toString(16)} at offset ${String(start)}`);
  }
  return { ok: true, value: 0 };
}

/** Strict RFC 3629 UTF-8 decoder for WebAssembly `name` vectors. */
function readUtf8Name(cur: Cursor): ReadVal<string> {
  const start = cur.pos;
  const lenRes = readU32(cur);
  if (lenRes.ok === false) return lenRes;
  const len = lenRes.value;
  if (cur.pos + len > cur.end) {
    return fail(cur.bytes, "wasm-truncated", start, `UTF-8 name of ${String(len)} bytes overflows section at offset ${String(start)}`, cur.end - start);
  }
  let out = "";
  const stop = cur.pos + len;
  while (cur.pos < stop) {
    const b0 = byteAt(cur.bytes, cur.pos);
    if (b0 < 0x80) {
      out += String.fromCharCode(b0);
      cur.pos += 1;
      continue;
    }
    if (b0 >= 0xc2 && b0 <= 0xdf) {
      if (cur.pos + 2 > stop) {
        return fail(cur.bytes, "wasm-invalid-utf8", cur.pos, `truncated 2-byte UTF-8 sequence at offset ${String(cur.pos)}`);
      }
      const b1 = byteAt(cur.bytes, cur.pos + 1);
      if ((b1 & 0xc0) !== 0x80) {
        return fail(cur.bytes, "wasm-invalid-utf8", cur.pos, `invalid UTF-8 continuation byte at offset ${String(cur.pos + 1)}`);
      }
      const cp = ((b0 & 0x1f) << 6) | (b1 & 0x3f);
      out += String.fromCharCode(cp);
      cur.pos += 2;
      continue;
    }
    if (b0 >= 0xe0 && b0 <= 0xef) {
      if (cur.pos + 3 > stop) {
        return fail(cur.bytes, "wasm-invalid-utf8", cur.pos, `truncated 3-byte UTF-8 sequence at offset ${String(cur.pos)}`);
      }
      const b1 = byteAt(cur.bytes, cur.pos + 1);
      const b2 = byteAt(cur.bytes, cur.pos + 2);
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80) {
        return fail(cur.bytes, "wasm-invalid-utf8", cur.pos, `invalid 3-byte UTF-8 continuation at offset ${String(cur.pos)}`);
      }
      const cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
      if (cp < 0x800 || (cp >= 0xd800 && cp <= 0xdfff)) {
        return fail(cur.bytes, "wasm-invalid-utf8", cur.pos, `overlong or surrogate UTF-8 codepoint at offset ${String(cur.pos)}`);
      }
      out += String.fromCharCode(cp);
      cur.pos += 3;
      continue;
    }
    if (b0 >= 0xf0 && b0 <= 0xf4) {
      if (cur.pos + 4 > stop) {
        return fail(cur.bytes, "wasm-invalid-utf8", cur.pos, `truncated 4-byte UTF-8 sequence at offset ${String(cur.pos)}`);
      }
      const b1 = byteAt(cur.bytes, cur.pos + 1);
      const b2 = byteAt(cur.bytes, cur.pos + 2);
      const b3 = byteAt(cur.bytes, cur.pos + 3);
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80 || (b3 & 0xc0) !== 0x80) {
        return fail(cur.bytes, "wasm-invalid-utf8", cur.pos, `invalid 4-byte UTF-8 continuation at offset ${String(cur.pos)}`);
      }
      const cp = ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
      if (cp < 0x10000 || cp > 0x10ffff) {
        return fail(cur.bytes, "wasm-invalid-utf8", cur.pos, `out-of-range UTF-8 codepoint at offset ${String(cur.pos)}`);
      }
      const adj = cp - 0x10000;
      out += String.fromCharCode(0xd800 + (adj >>> 10), 0xdc00 + (adj & 0x3ff));
      cur.pos += 4;
      continue;
    }
    return fail(cur.bytes, "wasm-invalid-utf8", cur.pos, `invalid UTF-8 lead byte 0x${b0.toString(16)} at offset ${String(cur.pos)}`);
  }
  return { ok: true, value: out };
}

function makeInsn(
  cur: Cursor,
  start: number,
  opcode: number,
  subOpcode: number | null,
  mnemonic: string,
  category: WasmInsnCategory,
  simd: boolean,
  imm: WasmImmediate,
): WasmInsn {
  return {
    offset: start,
    length: cur.pos - start,
    bytesHex: cur.skipBytesHex ? "" : sliceHexSource(cur.bytes, start, cur.pos),
    opcode,
    subOpcode,
    mnemonic,
    category,
    simd,
    imm,
  };
}

/** Core zero-immediate numeric and sign-extension opcodes 0x45..0xc4. */
function coreNumericMnemonic(op: number): string | null {
  switch (op) {
    case 0x45: return "i32.eqz";
    case 0x46: return "i32.eq";
    case 0x47: return "i32.ne";
    case 0x48: return "i32.lt_s";
    case 0x49: return "i32.lt_u";
    case 0x4a: return "i32.gt_s";
    case 0x4b: return "i32.gt_u";
    case 0x4c: return "i32.le_s";
    case 0x4d: return "i32.le_u";
    case 0x4e: return "i32.ge_s";
    case 0x4f: return "i32.ge_u";
    case 0x50: return "i64.eqz";
    case 0x51: return "i64.eq";
    case 0x52: return "i64.ne";
    case 0x53: return "i64.lt_s";
    case 0x54: return "i64.lt_u";
    case 0x55: return "i64.gt_s";
    case 0x56: return "i64.gt_u";
    case 0x57: return "i64.le_s";
    case 0x58: return "i64.le_u";
    case 0x59: return "i64.ge_s";
    case 0x5a: return "i64.ge_u";
    case 0x5b: return "f32.eq";
    case 0x5c: return "f32.ne";
    case 0x5d: return "f32.lt";
    case 0x5e: return "f32.gt";
    case 0x5f: return "f32.le";
    case 0x60: return "f32.ge";
    case 0x61: return "f64.eq";
    case 0x62: return "f64.ne";
    case 0x63: return "f64.lt";
    case 0x64: return "f64.gt";
    case 0x65: return "f64.le";
    case 0x66: return "f64.ge";
    case 0x67: return "i32.clz";
    case 0x68: return "i32.ctz";
    case 0x69: return "i32.popcnt";
    case 0x6a: return "i32.add";
    case 0x6b: return "i32.sub";
    case 0x6c: return "i32.mul";
    case 0x6d: return "i32.div_s";
    case 0x6e: return "i32.div_u";
    case 0x6f: return "i32.rem_s";
    case 0x70: return "i32.rem_u";
    case 0x71: return "i32.and";
    case 0x72: return "i32.or";
    case 0x73: return "i32.xor";
    case 0x74: return "i32.shl";
    case 0x75: return "i32.shr_s";
    case 0x76: return "i32.shr_u";
    case 0x77: return "i32.rotl";
    case 0x78: return "i32.rotr";
    case 0x79: return "i64.clz";
    case 0x7a: return "i64.ctz";
    case 0x7b: return "i64.popcnt";
    case 0x7c: return "i64.add";
    case 0x7d: return "i64.sub";
    case 0x7e: return "i64.mul";
    case 0x7f: return "i64.div_s";
    case 0x80: return "i64.div_u";
    case 0x81: return "i64.rem_s";
    case 0x82: return "i64.rem_u";
    case 0x83: return "i64.and";
    case 0x84: return "i64.or";
    case 0x85: return "i64.xor";
    case 0x86: return "i64.shl";
    case 0x87: return "i64.shr_s";
    case 0x88: return "i64.shr_u";
    case 0x89: return "i64.rotl";
    case 0x8a: return "i64.rotr";
    case 0x8b: return "f32.abs";
    case 0x8c: return "f32.neg";
    case 0x8d: return "f32.ceil";
    case 0x8e: return "f32.floor";
    case 0x8f: return "f32.trunc";
    case 0x90: return "f32.nearest";
    case 0x91: return "f32.sqrt";
    case 0x92: return "f32.add";
    case 0x93: return "f32.sub";
    case 0x94: return "f32.mul";
    case 0x95: return "f32.div";
    case 0x96: return "f32.min";
    case 0x97: return "f32.max";
    case 0x98: return "f32.copysign";
    case 0x99: return "f64.abs";
    case 0x9a: return "f64.neg";
    case 0x9b: return "f64.ceil";
    case 0x9c: return "f64.floor";
    case 0x9d: return "f64.trunc";
    case 0x9e: return "f64.nearest";
    case 0x9f: return "f64.sqrt";
    case 0xa0: return "f64.add";
    case 0xa1: return "f64.sub";
    case 0xa2: return "f64.mul";
    case 0xa3: return "f64.div";
    case 0xa4: return "f64.min";
    case 0xa5: return "f64.max";
    case 0xa6: return "f64.copysign";
    case 0xa7: return "i32.wrap_i64";
    case 0xa8: return "i32.trunc_f32_s";
    case 0xa9: return "i32.trunc_f32_u";
    case 0xaa: return "i32.trunc_f64_s";
    case 0xab: return "i32.trunc_f64_u";
    case 0xac: return "i64.extend_i32_s";
    case 0xad: return "i64.extend_i32_u";
    case 0xae: return "i64.trunc_f32_s";
    case 0xaf: return "i64.trunc_f32_u";
    case 0xb0: return "i64.trunc_f64_s";
    case 0xb1: return "i64.trunc_f64_u";
    case 0xb2: return "f32.convert_i32_s";
    case 0xb3: return "f32.convert_i32_u";
    case 0xb4: return "f32.convert_i64_s";
    case 0xb5: return "f32.convert_i64_u";
    case 0xb6: return "f32.demote_f64";
    case 0xb7: return "f64.convert_i32_s";
    case 0xb8: return "f64.convert_i32_u";
    case 0xb9: return "f64.convert_i64_s";
    case 0xba: return "f64.convert_i64_u";
    case 0xbb: return "f64.promote_f32";
    case 0xbc: return "i32.reinterpret_f32";
    case 0xbd: return "i64.reinterpret_f64";
    case 0xbe: return "f32.reinterpret_i32";
    case 0xbf: return "f64.reinterpret_i64";
    case 0xc0: return "i32.extend8_s";
    case 0xc1: return "i32.extend16_s";
    case 0xc2: return "i64.extend8_s";
    case 0xc3: return "i64.extend16_s";
    case 0xc4: return "i64.extend32_s";
    default: return null;
  }
}

function coreMemMnemonic(op: number): string | null {
  switch (op) {
    case 0x28: return "i32.load";
    case 0x29: return "i64.load";
    case 0x2a: return "f32.load";
    case 0x2b: return "f64.load";
    case 0x2c: return "i32.load8_s";
    case 0x2d: return "i32.load8_u";
    case 0x2e: return "i32.load16_s";
    case 0x2f: return "i32.load16_u";
    case 0x30: return "i64.load8_s";
    case 0x31: return "i64.load8_u";
    case 0x32: return "i64.load16_s";
    case 0x33: return "i64.load16_u";
    case 0x34: return "i64.load32_s";
    case 0x35: return "i64.load32_u";
    case 0x36: return "i32.store";
    case 0x37: return "i64.store";
    case 0x38: return "f32.store";
    case 0x39: return "f64.store";
    case 0x3a: return "i32.store8";
    case 0x3b: return "i32.store16";
    case 0x3c: return "i64.store8";
    case 0x3d: return "i64.store16";
    case 0x3e: return "i64.store32";
    default: return null;
  }
}

function decodeFcPrefix(cur: Cursor, start: number): ReadVal<WasmInsn> {
  const sub = readU32(cur);
  if (sub.ok === false) return sub;
  const op = sub.value;
  switch (op) {
    case 0: return { ok: true, value: makeInsn(cur, start, 0xfc, op, "i32.trunc_sat_f32_s", "numeric", false, { kind: "none" }) };
    case 1: return { ok: true, value: makeInsn(cur, start, 0xfc, op, "i32.trunc_sat_f32_u", "numeric", false, { kind: "none" }) };
    case 2: return { ok: true, value: makeInsn(cur, start, 0xfc, op, "i32.trunc_sat_f64_s", "numeric", false, { kind: "none" }) };
    case 3: return { ok: true, value: makeInsn(cur, start, 0xfc, op, "i32.trunc_sat_f64_u", "numeric", false, { kind: "none" }) };
    case 4: return { ok: true, value: makeInsn(cur, start, 0xfc, op, "i64.trunc_sat_f32_s", "numeric", false, { kind: "none" }) };
    case 5: return { ok: true, value: makeInsn(cur, start, 0xfc, op, "i64.trunc_sat_f32_u", "numeric", false, { kind: "none" }) };
    case 6: return { ok: true, value: makeInsn(cur, start, 0xfc, op, "i64.trunc_sat_f64_s", "numeric", false, { kind: "none" }) };
    case 7: return { ok: true, value: makeInsn(cur, start, 0xfc, op, "i64.trunc_sat_f64_u", "numeric", false, { kind: "none" }) };
    case 8: {
      const dataIdx = readU32(cur);
      if (dataIdx.ok === false) return dataIdx;
      const memIdx = readU32(cur);
      if (memIdx.ok === false) return memIdx;
      return { ok: true, value: makeInsn(cur, start, 0xfc, op, "memory.init", "bulk", false, { kind: "mem_init", dataIndex: dataIdx.value, memIdx: memIdx.value }) };
    }
    case 9: {
      const dataIdx = readU32(cur);
      if (dataIdx.ok === false) return dataIdx;
      return { ok: true, value: makeInsn(cur, start, 0xfc, op, "data.drop", "bulk", false, { kind: "u32", value: dataIdx.value }) };
    }
    case 10: {
      const dstMem = readU32(cur);
      if (dstMem.ok === false) return dstMem;
      const srcMem = readU32(cur);
      if (srcMem.ok === false) return srcMem;
      return { ok: true, value: makeInsn(cur, start, 0xfc, op, "memory.copy", "bulk", false, { kind: "mem_copy", dstMemIdx: dstMem.value, srcMemIdx: srcMem.value }) };
    }
    case 11: {
      const memIdx = readU32(cur);
      if (memIdx.ok === false) return memIdx;
      return { ok: true, value: makeInsn(cur, start, 0xfc, op, "memory.fill", "bulk", false, { kind: "mem_zero", memIdx: memIdx.value }) };
    }
    case 12: {
      const elemIdx = readU32(cur);
      if (elemIdx.ok === false) return elemIdx;
      const tableIdx = readU32(cur);
      if (tableIdx.ok === false) return tableIdx;
      return { ok: true, value: makeInsn(cur, start, 0xfc, op, "table.init", "bulk", false, { kind: "u32_pair", first: elemIdx.value, second: tableIdx.value }) };
    }
    case 13: {
      const elemIdx = readU32(cur);
      if (elemIdx.ok === false) return elemIdx;
      return { ok: true, value: makeInsn(cur, start, 0xfc, op, "elem.drop", "bulk", false, { kind: "u32", value: elemIdx.value }) };
    }
    case 14: {
      const dst = readU32(cur);
      if (dst.ok === false) return dst;
      const src = readU32(cur);
      if (src.ok === false) return src;
      return { ok: true, value: makeInsn(cur, start, 0xfc, op, "table.copy", "bulk", false, { kind: "u32_pair", first: dst.value, second: src.value }) };
    }
    case 15: {
      const t = readU32(cur);
      if (t.ok === false) return t;
      return { ok: true, value: makeInsn(cur, start, 0xfc, op, "table.grow", "bulk", false, { kind: "u32", value: t.value }) };
    }
    case 16: {
      const t = readU32(cur);
      if (t.ok === false) return t;
      return { ok: true, value: makeInsn(cur, start, 0xfc, op, "table.size", "bulk", false, { kind: "u32", value: t.value }) };
    }
    case 17: {
      const t = readU32(cur);
      if (t.ok === false) return t;
      return { ok: true, value: makeInsn(cur, start, 0xfc, op, "table.fill", "bulk", false, { kind: "u32", value: t.value }) };
    }
    case 19:
      if (cur.features.wideArithmetic === true) {
        return { ok: true, value: makeInsn(cur, start, 0xfc, op, "i64.add128", "numeric", false, { kind: "none" }) };
      }
      break;
    case 20:
      if (cur.features.wideArithmetic === true) {
        return { ok: true, value: makeInsn(cur, start, 0xfc, op, "i64.sub128", "numeric", false, { kind: "none" }) };
      }
      break;
    case 21:
      if (cur.features.wideArithmetic === true) {
        return { ok: true, value: makeInsn(cur, start, 0xfc, op, "i64.mul_wide_s", "numeric", false, { kind: "none" }) };
      }
      break;
    case 22:
      if (cur.features.wideArithmetic === true) {
        return { ok: true, value: makeInsn(cur, start, 0xfc, op, "i64.mul_wide_u", "numeric", false, { kind: "none" }) };
      }
      break;
    default:
      break;
  }
  const reqFeat = requiredWasmFeatureForOpcode(0xfc, op);
  return fail(
    cur.bytes,
    "wasm-unknown-opcode",
    start,
    `unknown 0xfc sub-opcode ${String(op)} at offset ${String(start)}`,
    cur.pos - start,
    reqFeat !== null ? reqFeat : undefined,
  );
}

/** Zero-immediate Fixed-Width SIMD opcodes (0xfd sub-opcodes). */
function simdNoImmMnemonic(op: number): string | null {
  switch (op) {
    case 0x0e: return "i8x16.swizzle";
    case 0x0f: return "i8x16.splat";
    case 0x10: return "i16x8.splat";
    case 0x11: return "i32x4.splat";
    case 0x12: return "i64x2.splat";
    case 0x13: return "f32x4.splat";
    case 0x14: return "f64x2.splat";
    case 0x23: return "i8x16.eq";
    case 0x24: return "i8x16.ne";
    case 0x25: return "i8x16.lt_s";
    case 0x26: return "i8x16.lt_u";
    case 0x27: return "i8x16.gt_s";
    case 0x28: return "i8x16.gt_u";
    case 0x29: return "i8x16.le_s";
    case 0x2a: return "i8x16.le_u";
    case 0x2b: return "i8x16.ge_s";
    case 0x2c: return "i8x16.ge_u";
    case 0x2d: return "i16x8.eq";
    case 0x2e: return "i16x8.ne";
    case 0x2f: return "i16x8.lt_s";
    case 0x30: return "i16x8.lt_u";
    case 0x31: return "i16x8.gt_s";
    case 0x32: return "i16x8.gt_u";
    case 0x33: return "i16x8.le_s";
    case 0x34: return "i16x8.le_u";
    case 0x35: return "i16x8.ge_s";
    case 0x36: return "i16x8.ge_u";
    case 0x37: return "i32x4.eq";
    case 0x38: return "i32x4.ne";
    case 0x39: return "i32x4.lt_s";
    case 0x3a: return "i32x4.lt_u";
    case 0x3b: return "i32x4.gt_s";
    case 0x3c: return "i32x4.gt_u";
    case 0x3d: return "i32x4.le_s";
    case 0x3e: return "i32x4.le_u";
    case 0x3f: return "i32x4.ge_s";
    case 0x40: return "i32x4.ge_u";
    case 0x41: return "f32x4.eq";
    case 0x42: return "f32x4.ne";
    case 0x43: return "f32x4.lt";
    case 0x44: return "f32x4.gt";
    case 0x45: return "f32x4.le";
    case 0x46: return "f32x4.ge";
    case 0x47: return "f64x2.eq";
    case 0x48: return "f64x2.ne";
    case 0x49: return "f64x2.lt";
    case 0x4a: return "f64x2.gt";
    case 0x4b: return "f64x2.le";
    case 0x4c: return "f64x2.ge";
    case 0x4d: return "v128.not";
    case 0x4e: return "v128.and";
    case 0x4f: return "v128.andnot";
    case 0x50: return "v128.or";
    case 0x51: return "v128.xor";
    case 0x52: return "v128.bitselect";
    case 0x53: return "v128.any_true";
    case 0x5e: return "f32x4.demote_f64x2_zero";
    case 0x5f: return "f64x2.promote_low_f32x4";
    case 0x60: return "i8x16.abs";
    case 0x61: return "i8x16.neg";
    case 0x62: return "i8x16.popcnt";
    case 0x63: return "i8x16.all_true";
    case 0x64: return "i8x16.bitmask";
    case 0x65: return "i8x16.narrow_i16x8_s";
    case 0x66: return "i8x16.narrow_i16x8_u";
    case 0x67: return "f32x4.ceil";
    case 0x68: return "f32x4.floor";
    case 0x69: return "f32x4.trunc";
    case 0x6a: return "f32x4.nearest";
    case 0x6b: return "i8x16.shl";
    case 0x6c: return "i8x16.shr_s";
    case 0x6d: return "i8x16.shr_u";
    case 0x6e: return "i8x16.add";
    case 0x6f: return "i8x16.add_sat_s";
    case 0x70: return "i8x16.add_sat_u";
    case 0x71: return "i8x16.sub";
    case 0x72: return "i8x16.sub_sat_s";
    case 0x73: return "i8x16.sub_sat_u";
    case 0x74: return "f64x2.ceil";
    case 0x75: return "f64x2.floor";
    case 0x76: return "i8x16.min_s";
    case 0x77: return "i8x16.min_u";
    case 0x78: return "i8x16.max_s";
    case 0x79: return "i8x16.max_u";
    case 0x7a: return "f64x2.trunc";
    case 0x7b: return "i8x16.avgr_u";
    case 0x7c: return "i16x8.extadd_pairwise_i8x16_s";
    case 0x7d: return "i16x8.extadd_pairwise_i8x16_u";
    case 0x7e: return "i32x4.extadd_pairwise_i16x8_s";
    case 0x7f: return "i32x4.extadd_pairwise_i16x8_u";
    case 0x80: return "i16x8.abs";
    case 0x81: return "i16x8.neg";
    case 0x82: return "i16x8.q15mulr_sat_s";
    case 0x83: return "i16x8.all_true";
    case 0x84: return "i16x8.bitmask";
    case 0x85: return "i16x8.narrow_i32x4_s";
    case 0x86: return "i16x8.narrow_i32x4_u";
    case 0x87: return "i16x8.extend_low_i8x16_s";
    case 0x88: return "i16x8.extend_high_i8x16_s";
    case 0x89: return "i16x8.extend_low_i8x16_u";
    case 0x8a: return "i16x8.extend_high_i8x16_u";
    case 0x8b: return "i16x8.shl";
    case 0x8c: return "i16x8.shr_s";
    case 0x8d: return "i16x8.shr_u";
    case 0x8e: return "i16x8.add";
    case 0x8f: return "i16x8.add_sat_s";
    case 0x90: return "i16x8.add_sat_u";
    case 0x91: return "i16x8.sub";
    case 0x92: return "i16x8.sub_sat_s";
    case 0x93: return "i16x8.sub_sat_u";
    case 0x94: return "f64x2.nearest";
    case 0x95: return "i16x8.mul";
    case 0x96: return "i16x8.min_s";
    case 0x97: return "i16x8.min_u";
    case 0x98: return "i16x8.max_s";
    case 0x99: return "i16x8.max_u";
    case 0x9b: return "i16x8.avgr_u";
    case 0x9c: return "i16x8.extmul_low_i8x16_s";
    case 0x9d: return "i16x8.extmul_high_i8x16_s";
    case 0x9e: return "i16x8.extmul_low_i8x16_u";
    case 0x9f: return "i16x8.extmul_high_i8x16_u";
    case 0xa0: return "i32x4.abs";
    case 0xa1: return "i32x4.neg";
    case 0xa3: return "i32x4.all_true";
    case 0xa4: return "i32x4.bitmask";
    case 0xa7: return "i32x4.extend_low_i16x8_s";
    case 0xa8: return "i32x4.extend_high_i16x8_s";
    case 0xa9: return "i32x4.extend_low_i16x8_u";
    case 0xaa: return "i32x4.extend_high_i16x8_u";
    case 0xab: return "i32x4.shl";
    case 0xac: return "i32x4.shr_s";
    case 0xad: return "i32x4.shr_u";
    case 0xae: return "i32x4.add";
    case 0xb1: return "i32x4.sub";
    case 0xb5: return "i32x4.mul";
    case 0xb6: return "i32x4.min_s";
    case 0xb7: return "i32x4.min_u";
    case 0xb8: return "i32x4.max_s";
    case 0xb9: return "i32x4.max_u";
    case 0xba: return "i32x4.dot_i16x8_s";
    case 0xbc: return "i32x4.extmul_low_i16x8_s";
    case 0xbd: return "i32x4.extmul_high_i16x8_s";
    case 0xbe: return "i32x4.extmul_low_i16x8_u";
    case 0xbf: return "i32x4.extmul_high_i16x8_u";
    case 0xc0: return "i64x2.abs";
    case 0xc1: return "i64x2.neg";
    case 0xc3: return "i64x2.all_true";
    case 0xc4: return "i64x2.bitmask";
    case 0xc7: return "i64x2.extend_low_i32x4_s";
    case 0xc8: return "i64x2.extend_high_i32x4_s";
    case 0xc9: return "i64x2.extend_low_i32x4_u";
    case 0xca: return "i64x2.extend_high_i32x4_u";
    case 0xcb: return "i64x2.shl";
    case 0xcc: return "i64x2.shr_s";
    case 0xcd: return "i64x2.shr_u";
    case 0xce: return "i64x2.add";
    case 0xd1: return "i64x2.sub";
    case 0xd5: return "i64x2.mul";
    case 0xd6: return "i64x2.eq";
    case 0xd7: return "i64x2.ne";
    case 0xd8: return "i64x2.lt_s";
    case 0xd9: return "i64x2.gt_s";
    case 0xda: return "i64x2.le_s";
    case 0xdb: return "i64x2.ge_s";
    case 0xdc: return "i64x2.extmul_low_i32x4_s";
    case 0xdd: return "i64x2.extmul_high_i32x4_s";
    case 0xde: return "i64x2.extmul_low_i32x4_u";
    case 0xdf: return "i64x2.extmul_high_i32x4_u";
    case 0xe0: return "f32x4.abs";
    case 0xe1: return "f32x4.neg";
    case 0xe3: return "f32x4.sqrt";
    case 0xe4: return "f32x4.add";
    case 0xe5: return "f32x4.sub";
    case 0xe6: return "f32x4.mul";
    case 0xe7: return "f32x4.div";
    case 0xe8: return "f32x4.min";
    case 0xe9: return "f32x4.max";
    case 0xea: return "f32x4.pmin";
    case 0xeb: return "f32x4.pmax";
    case 0xec: return "f64x2.abs";
    case 0xed: return "f64x2.neg";
    case 0xef: return "f64x2.sqrt";
    case 0xf0: return "f64x2.add";
    case 0xf1: return "f64x2.sub";
    case 0xf2: return "f64x2.mul";
    case 0xf3: return "f64x2.div";
    case 0xf4: return "f64x2.min";
    case 0xf5: return "f64x2.max";
    case 0xf6: return "f64x2.pmin";
    case 0xf7: return "f64x2.pmax";
    case 0xf8: return "i32x4.trunc_sat_f32x4_s";
    case 0xf9: return "i32x4.trunc_sat_f32x4_u";
    case 0xfa: return "f32x4.convert_i32x4_s";
    case 0xfb: return "f32x4.convert_i32x4_u";
    case 0xfc: return "i32x4.trunc_sat_f64x2_s_zero";
    case 0xfd: return "i32x4.trunc_sat_f64x2_u_zero";
    case 0xfe: return "f64x2.convert_low_i32x4_s";
    case 0xff: return "f64x2.convert_low_i32x4_u";
    default: return null;
  }
}

function simdMemArgMnemonic(op: number): string | null {
  switch (op) {
    case 0x00: return "v128.load";
    case 0x01: return "v128.load8x8_s";
    case 0x02: return "v128.load8x8_u";
    case 0x03: return "v128.load16x4_s";
    case 0x04: return "v128.load16x4_u";
    case 0x05: return "v128.load32x2_s";
    case 0x06: return "v128.load32x2_u";
    case 0x07: return "v128.load8_splat";
    case 0x08: return "v128.load16_splat";
    case 0x09: return "v128.load32_splat";
    case 0x0a: return "v128.load64_splat";
    case 0x0b: return "v128.store";
    case 0x5c: return "v128.load32_zero";
    case 0x5d: return "v128.load64_zero";
    default: return null;
  }
}

function simdLaneInfo(op: number): { mnemonic: string; maxLane: number; hasMemArg: boolean } | null {
  switch (op) {
    case 0x15: return { mnemonic: "i8x16.extract_lane_s", maxLane: 16, hasMemArg: false };
    case 0x16: return { mnemonic: "i8x16.extract_lane_u", maxLane: 16, hasMemArg: false };
    case 0x17: return { mnemonic: "i8x16.replace_lane", maxLane: 16, hasMemArg: false };
    case 0x18: return { mnemonic: "i16x8.extract_lane_s", maxLane: 8, hasMemArg: false };
    case 0x19: return { mnemonic: "i16x8.extract_lane_u", maxLane: 8, hasMemArg: false };
    case 0x1a: return { mnemonic: "i16x8.replace_lane", maxLane: 8, hasMemArg: false };
    case 0x1b: return { mnemonic: "i32x4.extract_lane", maxLane: 4, hasMemArg: false };
    case 0x1c: return { mnemonic: "i32x4.replace_lane", maxLane: 4, hasMemArg: false };
    case 0x1d: return { mnemonic: "i64x2.extract_lane", maxLane: 2, hasMemArg: false };
    case 0x1e: return { mnemonic: "i64x2.replace_lane", maxLane: 2, hasMemArg: false };
    case 0x1f: return { mnemonic: "f32x4.extract_lane", maxLane: 4, hasMemArg: false };
    case 0x20: return { mnemonic: "f32x4.replace_lane", maxLane: 4, hasMemArg: false };
    case 0x21: return { mnemonic: "f64x2.extract_lane", maxLane: 2, hasMemArg: false };
    case 0x22: return { mnemonic: "f64x2.replace_lane", maxLane: 2, hasMemArg: false };
    case 0x54: return { mnemonic: "v128.load8_lane", maxLane: 16, hasMemArg: true };
    case 0x55: return { mnemonic: "v128.load16_lane", maxLane: 8, hasMemArg: true };
    case 0x56: return { mnemonic: "v128.load32_lane", maxLane: 4, hasMemArg: true };
    case 0x57: return { mnemonic: "v128.load64_lane", maxLane: 2, hasMemArg: true };
    case 0x58: return { mnemonic: "v128.store8_lane", maxLane: 16, hasMemArg: true };
    case 0x59: return { mnemonic: "v128.store16_lane", maxLane: 8, hasMemArg: true };
    case 0x5a: return { mnemonic: "v128.store32_lane", maxLane: 4, hasMemArg: true };
    case 0x5b: return { mnemonic: "v128.store64_lane", maxLane: 2, hasMemArg: true };
    default: return null;
  }
}

/**
 * Opt-in WebAssembly Relaxed SIMD (`0xfd 0x100..0x113`) mnemonics, pinned to the W3C
 * Candidate Recommendation Draft of 11 December 2026 (WebAssembly Core 3.0 §§4.3.5.10,
 * 4.3.6.8-4.3.6.9, post-WebAssembly/spec#2311). Decoded only when `features.relaxedSimd === true`.
 */
const RELAXED_SIMD_MNEMONICS: readonly string[] = [
  "i8x16.relaxed_swizzle",             // 0x100
  "i32x4.relaxed_trunc_f32x4_s",       // 0x101
  "i32x4.relaxed_trunc_f32x4_u",       // 0x102
  "i32x4.relaxed_trunc_f64x2_s_zero",  // 0x103
  "i32x4.relaxed_trunc_f64x2_u_zero",  // 0x104
  "f32x4.relaxed_madd",                // 0x105
  "f32x4.relaxed_nmadd",               // 0x106
  "f64x2.relaxed_madd",                // 0x107
  "f64x2.relaxed_nmadd",               // 0x108
  "i8x16.relaxed_laneselect",          // 0x109
  "i16x8.relaxed_laneselect",          // 0x10a
  "i32x4.relaxed_laneselect",          // 0x10b
  "i64x2.relaxed_laneselect",          // 0x10c
  "f32x4.relaxed_min",                 // 0x10d
  "f32x4.relaxed_max",                 // 0x10e
  "f64x2.relaxed_min",                 // 0x10f
  "f64x2.relaxed_max",                 // 0x110
  "i16x8.relaxed_q15mulr_s",           // 0x111
  "i16x8.relaxed_dot_i8x16_i7x16_s",   // 0x112
  "i32x4.relaxed_dot_i8x16_i7x16_add_s", // 0x113
];

function decodeFdPrefix(cur: Cursor, start: number, allowSimd: boolean): ReadVal<WasmInsn> {
  if (allowSimd === false) {
    return fail(cur.bytes, "simd-disallowed", start, `SIMD prefix 0xfd disallowed at offset ${String(start)}`);
  }
  const sub = readU32(cur);
  if (sub.ok === false) return sub;
  const op = sub.value;

  const memName = simdMemArgMnemonic(op);
  if (memName !== null) {
    const ma = readMemArg(cur);
    if (ma.ok === false) return ma;
    return {
      ok: true,
      value: makeInsn(cur, start, 0xfd, op, memName, "simd", true, {
        kind: "memarg",
        align: ma.value.align,
        offset: ma.value.offset,
        offsetHi: ma.value.offsetHi,
        memIdx: ma.value.memIdx,
      }),
    };
  }

  if (op === 0x0c) {
    if (cur.pos + 16 > cur.end) {
      return fail(cur.bytes, "wasm-truncated", start, `truncated v128.const immediate at offset ${String(start)}`, cur.end - start);
    }
    const vals: number[] = [];
    for (let i = 0; i < 16; i++) {
      vals.push(byteAt(cur.bytes, cur.pos + i));
    }
    cur.pos += 16;
    return { ok: true, value: makeInsn(cur, start, 0xfd, op, "v128.const", "simd", true, { kind: "v128", bytes: vals }) };
  }

  if (op === 0x0d) {
    if (cur.pos + 16 > cur.end) {
      return fail(cur.bytes, "wasm-truncated", start, `truncated i8x16.shuffle lanes at offset ${String(start)}`, cur.end - start);
    }
    const lanes: number[] = [];
    for (let i = 0; i < 16; i++) {
      const lane = byteAt(cur.bytes, cur.pos + i);
      if (lane >= 32) {
        return fail(cur.bytes, "wasm-invalid-lane", cur.pos + i, `i8x16.shuffle lane ${String(lane)} exceeds 31 at offset ${String(cur.pos + i)}`);
      }
      lanes.push(lane);
    }
    cur.pos += 16;
    return { ok: true, value: makeInsn(cur, start, 0xfd, op, "i8x16.shuffle", "simd", true, { kind: "shuffle", lanes }) };
  }

  const laneInfo = simdLaneInfo(op);
  if (laneInfo !== null) {
    if (laneInfo.hasMemArg) {
      const ma = readMemArg(cur);
      if (ma.ok === false) return ma;
      const lanePos = cur.pos;
      const lane = readU8(cur);
      if (lane.ok === false) return lane;
      if (lane.value >= laneInfo.maxLane) {
        return fail(
          cur.bytes,
          "wasm-invalid-lane",
          lanePos,
          `${laneInfo.mnemonic} lane ${String(lane.value)} out of range (max ${String(laneInfo.maxLane - 1)}) at offset ${String(lanePos)}`,
        );
      }
      return {
        ok: true,
        value: makeInsn(cur, start, 0xfd, op, laneInfo.mnemonic, "simd", true, {
          kind: "memarg_lane",
          align: ma.value.align,
          offset: ma.value.offset,
          offsetHi: ma.value.offsetHi,
          lane: lane.value,
          memIdx: ma.value.memIdx,
        }),
      };
    }
    const lanePos = cur.pos;
    const lane = readU8(cur);
    if (lane.ok === false) return lane;
    if (lane.value >= laneInfo.maxLane) {
      return fail(
        cur.bytes,
        "wasm-invalid-lane",
        lanePos,
        `${laneInfo.mnemonic} lane ${String(lane.value)} out of range (max ${String(laneInfo.maxLane - 1)}) at offset ${String(lanePos)}`,
      );
    }
    return {
      ok: true,
      value: makeInsn(cur, start, 0xfd, op, laneInfo.mnemonic, "simd", true, { kind: "lane", lane: lane.value }),
    };
  }

  const plain = simdNoImmMnemonic(op);
  if (plain !== null) {
    return { ok: true, value: makeInsn(cur, start, 0xfd, op, plain, "simd", true, { kind: "none" }) };
  }

  if (cur.features.relaxedSimd === true && op >= 0x100 && op <= 0x113) {
    const rName = RELAXED_SIMD_MNEMONICS[op - 0x100] as string;
    return { ok: true, value: makeInsn(cur, start, 0xfd, op, rName, "simd", true, { kind: "none" }) };
  }

  const reqFeat = requiredWasmFeatureForOpcode(0xfd, op);
  return fail(
    cur.bytes,
    "wasm-unknown-opcode",
    start,
    `unknown 0xfd SIMD sub-opcode ${String(op)} at offset ${String(start)}`,
    cur.pos - start,
    reqFeat !== null ? reqFeat : undefined,
  );
}

const ATOMIC_MEMARG_MNEMONICS: readonly (string | null)[] = [
  "memory.atomic.notify", // 0x00
  "memory.atomic.wait32", // 0x01
  "memory.atomic.wait64", // 0x02
  null, // 0x03 atomic.fence (handled separately)
  null, null, null, null, null, null, null, null, null, null, null, null, // 0x04..0x0f
  "i32.atomic.load", "i64.atomic.load", "i32.atomic.load8_u", "i32.atomic.load16_u",
  "i64.atomic.load8_u", "i64.atomic.load16_u", "i64.atomic.load32_u", // 0x10..0x16
  "i32.atomic.store", "i64.atomic.store", "i32.atomic.store8", "i32.atomic.store16",
  "i64.atomic.store8", "i64.atomic.store16", "i64.atomic.store32", // 0x17..0x1d
  "i32.atomic.rmw.add", "i64.atomic.rmw.add", "i32.atomic.rmw8.add_u", "i32.atomic.rmw16.add_u",
  "i64.atomic.rmw8.add_u", "i64.atomic.rmw16.add_u", "i64.atomic.rmw32.add_u", // 0x1e..0x24
  "i32.atomic.rmw.sub", "i64.atomic.rmw.sub", "i32.atomic.rmw8.sub_u", "i32.atomic.rmw16.sub_u",
  "i64.atomic.rmw8.sub_u", "i64.atomic.rmw16.sub_u", "i64.atomic.rmw32.sub_u", // 0x25..0x2b
  "i32.atomic.rmw.and", "i64.atomic.rmw.and", "i32.atomic.rmw8.and_u", "i32.atomic.rmw16.and_u",
  "i64.atomic.rmw8.and_u", "i64.atomic.rmw16.and_u", "i64.atomic.rmw32.and_u", // 0x2c..0x32
  "i32.atomic.rmw.or", "i64.atomic.rmw.or", "i32.atomic.rmw8.or_u", "i32.atomic.rmw16.or_u",
  "i64.atomic.rmw8.or_u", "i64.atomic.rmw16.or_u", "i64.atomic.rmw32.or_u", // 0x33..0x39
  "i32.atomic.rmw.xor", "i64.atomic.rmw.xor", "i32.atomic.rmw8.xor_u", "i32.atomic.rmw16.xor_u",
  "i64.atomic.rmw8.xor_u", "i64.atomic.rmw16.xor_u", "i64.atomic.rmw32.xor_u", // 0x3a..0x40
  "i32.atomic.rmw.xchg", "i64.atomic.rmw.xchg", "i32.atomic.rmw8.xchg_u", "i32.atomic.rmw16.xchg_u",
  "i64.atomic.rmw8.xchg_u", "i64.atomic.rmw16.xchg_u", "i64.atomic.rmw32.xchg_u", // 0x41..0x47
  "i32.atomic.rmw.cmpxchg", "i64.atomic.rmw.cmpxchg", "i32.atomic.rmw8.cmpxchg_u", "i32.atomic.rmw16.cmpxchg_u",
  "i64.atomic.rmw8.cmpxchg_u", "i64.atomic.rmw16.cmpxchg_u", "i64.atomic.rmw32.cmpxchg_u", // 0x48..0x4e
];

function decodeFePrefix(cur: Cursor, start: number): ReadVal<WasmInsn> {
  if (!cur.threads) {
    return fail(cur.bytes, "wasm-unknown-opcode", start, `unknown opcode 0xfe at offset ${String(start)}`);
  }
  const sub = readU32(cur);
  if (sub.ok === false) return sub;
  const op = sub.value;
  if (op === 0x03) {
    const z = readZeroByte(cur, "atomic.fence");
    if (z.ok === false) return z;
    return { ok: true, value: makeInsn(cur, start, 0xfe, op, "atomic.fence", "atomic", false, { kind: "none" }) };
  }
  const name = op < ATOMIC_MEMARG_MNEMONICS.length ? (ATOMIC_MEMARG_MNEMONICS[op] ?? null) : null;
  if (name !== null) {
    const ma = readMemArg(cur);
    if (ma.ok === false) return ma;
    return {
      ok: true,
      value: makeInsn(cur, start, 0xfe, op, name, "atomic", false, {
        kind: "memarg",
        align: ma.value.align,
        offset: ma.value.offset,
        offsetHi: ma.value.offsetHi,
        memIdx: ma.value.memIdx,
      }),
    };
  }
  return fail(cur.bytes, "wasm-unknown-opcode", start, `unknown 0xfe atomic sub-opcode ${String(op)} at offset ${String(start)}`, cur.pos - start);
}

function decodeOneInsn(cur: Cursor, allowSimd: boolean): ReadVal<WasmInsn> {
  const start = cur.pos;
  const opRes = readU8(cur);
  if (opRes.ok === false) return opRes;
  const op = opRes.value;

  if (op === 0x00) return { ok: true, value: makeInsn(cur, start, op, null, "unreachable", "control", false, { kind: "none" }) };
  if (op === 0x01) return { ok: true, value: makeInsn(cur, start, op, null, "nop", "control", false, { kind: "none" }) };
  if (op === 0x02 || op === 0x03 || op === 0x04) {
    const bt = readBlockType(cur);
    if (bt.ok === false) return bt;
    const name = op === 0x02 ? "block" : op === 0x03 ? "loop" : "if";
    return { ok: true, value: makeInsn(cur, start, op, null, name, "control", false, { kind: "blocktype", blockType: bt.value }) };
  }
  if (op === 0x05) return { ok: true, value: makeInsn(cur, start, op, null, "else", "control", false, { kind: "none" }) };
  if (op === 0x0b) return { ok: true, value: makeInsn(cur, start, op, null, "end", "control", false, { kind: "none" }) };
  if (op === 0x0c || op === 0x0d) {
    const lbl = readU32(cur);
    if (lbl.ok === false) return lbl;
    return { ok: true, value: makeInsn(cur, start, op, null, op === 0x0c ? "br" : "br_if", "control", false, { kind: "u32", value: lbl.value }) };
  }
  if (op === 0x0e) {
    const count = readU32(cur);
    if (count.ok === false) return count;
    if (cur.budget.enforce) {
      if (count.value > MAX_SECTION_ITEMS) {
        return fail(cur.bytes, "wasm-decode-limit", start, `br_table target count ${String(count.value)} exceeds limit ${String(MAX_SECTION_ITEMS)}`, cur.pos - start);
      }
      if (count.value > cur.budget.remainingBrTableTargets) {
        return fail(cur.bytes, "wasm-decode-limit", start, "module aggregate br_table target budget exceeded", cur.pos - start);
      }
    }
    if (count.value > cur.end - cur.pos) {
      return fail(cur.bytes, "wasm-truncated", start, `br_table target count ${String(count.value)} exceeds remaining bytes`, cur.end - start);
    }
    if (cur.budget.enforce) {
      cur.budget.remainingBrTableTargets -= count.value;
    }
    const targets: number[] = [];
    for (let i = 0; i < count.value; i++) {
      const t = readU32(cur);
      if (t.ok === false) return t;
      targets.push(t.value);
    }
    const def = readU32(cur);
    if (def.ok === false) return def;
    return { ok: true, value: makeInsn(cur, start, op, null, "br_table", "control", false, { kind: "br_table", targets, defaultTarget: def.value }) };
  }
  if (op === 0x0f) return { ok: true, value: makeInsn(cur, start, op, null, "return", "control", false, { kind: "none" }) };
  if (op === 0x10 || (op === 0x12 && cur.features.tailCall)) {
    const fn = readU32(cur);
    if (fn.ok === false) return fn;
    return { ok: true, value: makeInsn(cur, start, op, null, op === 0x12 ? "return_call" : "call", "control", false, { kind: "u32", value: fn.value }) };
  }
  if (op === 0x11 || (op === 0x13 && cur.features.tailCall)) {
    const typeIdx = readU32(cur);
    if (typeIdx.ok === false) return typeIdx;
    const tableIdx = readU32(cur);
    if (tableIdx.ok === false) return tableIdx;
    return { ok: true, value: makeInsn(cur, start, op, null, op === 0x13 ? "return_call_indirect" : "call_indirect", "control", false, { kind: "call_indirect", typeIndex: typeIdx.value, tableIndex: tableIdx.value }) };
  }

  if (op === 0x1a) return { ok: true, value: makeInsn(cur, start, op, null, "drop", "parametric", false, { kind: "none" }) };
  if (op === 0x1b) return { ok: true, value: makeInsn(cur, start, op, null, "select", "parametric", false, { kind: "none" }) };
  if (op === 0x1c) {
    const count = readU32(cur);
    if (count.ok === false) return count;
    if (cur.budget.enforce && count.value > MAX_SECTION_ITEMS) {
      return fail(cur.bytes, "wasm-decode-limit", start, `typed select count ${String(count.value)} exceeds limit ${String(MAX_SECTION_ITEMS)}`, cur.pos - start);
    }
    if (count.value > cur.end - cur.pos) {
      return fail(cur.bytes, "wasm-truncated", start, `typed select count ${String(count.value)} exceeds remaining bytes`, cur.end - start);
    }
    const valTypes: WasmValType[] = [];
    for (let i = 0; i < count.value; i++) {
      const vt = readValType(cur);
      if (vt.ok === false) return vt;
      valTypes.push(vt.value);
    }
    return { ok: true, value: makeInsn(cur, start, op, null, "select", "parametric", false, { kind: "select_typed", valTypes }) };
  }

  if (op >= 0x20 && op <= 0x26) {
    const idx = readU32(cur);
    if (idx.ok === false) return idx;
    const name =
      op === 0x20 ? "local.get"
      : op === 0x21 ? "local.set"
      : op === 0x22 ? "local.tee"
      : op === 0x23 ? "global.get"
      : op === 0x24 ? "global.set"
      : op === 0x25 ? "table.get"
      : "table.set";
    return { ok: true, value: makeInsn(cur, start, op, null, name, "variable", false, { kind: "u32", value: idx.value }) };
  }

  const memName = coreMemMnemonic(op);
  if (memName !== null) {
    const ma = readMemArg(cur);
    if (ma.ok === false) return ma;
    return {
      ok: true,
      value: makeInsn(cur, start, op, null, memName, "memory", false, {
        kind: "memarg",
        align: ma.value.align,
        offset: ma.value.offset,
        offsetHi: ma.value.offsetHi,
        memIdx: ma.value.memIdx,
      }),
    };
  }
  if (op === 0x3f || op === 0x40) {
    const memIdx = readU32(cur);
    if (memIdx.ok === false) return memIdx;
    return { ok: true, value: makeInsn(cur, start, op, null, op === 0x3f ? "memory.size" : "memory.grow", "memory", false, { kind: "mem_zero", memIdx: memIdx.value }) };
  }

  if (op === 0x41) {
    const v = readS32(cur);
    if (v.ok === false) return v;
    return { ok: true, value: makeInsn(cur, start, op, null, "i32.const", "const", false, { kind: "i32", value: v.value }) };
  }
  if (op === 0x42) {
    const v = readS64(cur);
    if (v.ok === false) return v;
    return { ok: true, value: makeInsn(cur, start, op, null, "i64.const", "const", false, { kind: "i64", lo: v.value.lo, hi: v.value.hi }) };
  }
  if (op === 0x43) {
    const v = readF32Bits(cur);
    if (v.ok === false) return v;
    return { ok: true, value: makeInsn(cur, start, op, null, "f32.const", "const", false, { kind: "f32", bits: v.value }) };
  }
  if (op === 0x44) {
    const v = readF64Bits(cur);
    if (v.ok === false) return v;
    return { ok: true, value: makeInsn(cur, start, op, null, "f64.const", "const", false, { kind: "f64", lo: v.value.lo, hi: v.value.hi }) };
  }

  const numName = coreNumericMnemonic(op);
  if (numName !== null) {
    return { ok: true, value: makeInsn(cur, start, op, null, numName, "numeric", false, { kind: "none" }) };
  }

  if (op === 0xd0) {
    const rt = readRefType(cur);
    if (rt.ok === false) return rt;
    return { ok: true, value: makeInsn(cur, start, op, null, "ref.null", "reference", false, { kind: "reftype", refType: rt.value }) };
  }
  if (op === 0xd1) {
    return { ok: true, value: makeInsn(cur, start, op, null, "ref.is_null", "reference", false, { kind: "none" }) };
  }
  if (op === 0xd2) {
    const fn = readU32(cur);
    if (fn.ok === false) return fn;
    return { ok: true, value: makeInsn(cur, start, op, null, "ref.func", "reference", false, { kind: "u32", value: fn.value }) };
  }

  if (op === 0xfc) {
    return decodeFcPrefix(cur, start);
  }
  if (op === 0xfd) {
    return decodeFdPrefix(cur, start, allowSimd);
  }
  if (op === 0xfe) {
    return decodeFePrefix(cur, start);
  }

  const reqFeat = requiredWasmFeatureForOpcode(op, null);
  return fail(
    cur.bytes,
    "wasm-unknown-opcode",
    start,
    `unknown opcode 0x${op.toString(16).padStart(2, "0")} at offset ${String(start)}`,
    1,
    reqFeat !== null ? reqFeat : undefined,
  );
}

/**
 * Decodes an expression terminated by a depth-0 `end` (`0x0b`), advancing `cur.pos`
 * immediately past the closing `end`.
 */
function decodeExpr(cur: Cursor, allowSimd: boolean): ReadVal<WasmInsn[]> {
  const insns: WasmInsn[] = [];
  // Track open structured blocks: 0 = block/loop, 1 = if (no else yet), 2 = if (else seen).
  const blocks: number[] = [];
  while (cur.pos < cur.end) {
    const decoded = decodeOneInsn(cur, allowSimd);
    if (decoded.ok === false) return decoded;
    const insn = decoded.value;
    if (cur.budget.enforce) {
      if (cur.budget.remainingInsns <= 0) {
        return fail(cur.bytes, "wasm-decode-limit", insn.offset, "module instruction count budget exceeded");
      }
      cur.budget.remainingInsns -= 1;
    }
    insns.push(insn);
    if (insn.opcode === 0x02 || insn.opcode === 0x03) {
      if (cur.budget.enforce && blocks.length + 1 >= MAX_BLOCK_DEPTH) {
        return fail(cur.bytes, "wasm-decode-limit", insn.offset, "control block nesting depth limit exceeded");
      }
      blocks.push(0);
    } else if (insn.opcode === 0x04) {
      if (cur.budget.enforce && blocks.length + 1 >= MAX_BLOCK_DEPTH) {
        return fail(cur.bytes, "wasm-decode-limit", insn.offset, "control block nesting depth limit exceeded");
      }
      blocks.push(1);
    } else if (insn.opcode === 0x05) {
      if (blocks.length === 0 || (blocks[blocks.length - 1] as number) !== 1) {
        return fail(cur.bytes, "wasm-unmatched-else", insn.offset, `unmatched else at offset ${String(insn.offset)}`);
      }
      blocks[blocks.length - 1] = 2;
    } else if (insn.opcode === WASM_END_BYTE) {
      if (blocks.length === 0) {
        return { ok: true, value: insns };
      }
      blocks.pop();
    }
  }
  return fail(cur.bytes, "wasm-missing-end", cur.pos, `expression ended without closing 0x0b (end) at offset ${String(cur.pos)}`, 0);
}

/**
 * Decodes a standalone WebAssembly instruction stream (`Core` and optionally `SIMD`).
 *
 * When `options.requireEnd` is true, decodes a single balanced expression terminated by a
 * depth-0 `end` (`0x0b`) and stops there (requiring exact end of slice). When false
 * (default), decodes linearly across `[startOffset, endOffset)`.
 */
export function decodeWasmInstructions(
  bytes: readonly number[] | Uint8Array,
  options: WasmInsnDecodeOptions = {},
): WasmInsnDecodeResult {
  const allowSimd = options.simd ?? true;
  const memory64 = options.memory64 ?? false;
  const threads = options.threads ?? false;
  const features = normalizeWasmFeatures(options.features);
  const startOffset = options.startOffset ?? 0;
  const endOffset = options.endOffset ?? bytes.length;
  const requireEnd = options.requireEnd ?? false;
  const enforceResourceLimits = options.enforceResourceLimits ?? true;
  const src = makeByteSource(bytes);

  const featErr = unsupportedWasmFeatureMessage(features);
  if (featErr !== null) {
    return fail(src, "wasm-feature-unsupported", 0, featErr, 0);
  }

  if (
    Number.isInteger(startOffset) === false ||
    Number.isInteger(endOffset) === false ||
    startOffset < 0 ||
    endOffset < startOffset ||
    endOffset > bytes.length
  ) {
    return fail(src, "wasm-invalid-range", 0, `invalid decode slice [${String(startOffset)}, ${String(endOffset)})`, 0);
  }
  if (enforceResourceLimits && endOffset - startOffset > MAX_DECODE_MODULE_BYTES) {
    return fail(
      src,
      "wasm-decode-limit",
      startOffset,
      `instruction slice (${String(endOffset - startOffset)} bytes) exceeds decode byte limit (${String(MAX_DECODE_MODULE_BYTES)} bytes)`,
      0,
    );
  }

  const cur: Cursor = {
    bytes: src,
    pos: startOffset,
    end: endOffset,
    skipBytesHex: false,
    memory64,
    memoryIs64: null,
    threads,
    features,
    budget: {
      enforce: enforceResourceLimits,
      remainingLocals: MAX_MODULE_LOCALS,
      remainingLocalDecls: MAX_SECTION_ITEMS,
      remainingInsns: MAX_MODULE_INSNS,
      remainingBrTableTargets: MAX_SECTION_ITEMS,
      remainingTypeEntries: MAX_SECTION_ITEMS,
    },
  };
  if (requireEnd) {
    const expr = decodeExpr(cur, allowSimd);
    if (expr.ok === false) return expr;
    if (cur.pos !== endOffset) {
      return fail(src, "wasm-trailing-bytes", cur.pos, `trailing bytes after closing end at offset ${String(cur.pos)}`);
    }
    return { ok: true, insns: expr.value, endOffset: cur.pos };
  }

  const insns: WasmInsn[] = [];
  while (cur.pos < cur.end) {
    const one = decodeOneInsn(cur, allowSimd);
    if (one.ok === false) return one;
    if (cur.budget.enforce) {
      if (cur.budget.remainingInsns <= 0) {
        return fail(cur.bytes, "wasm-decode-limit", one.value.offset, "instruction count budget exceeded");
      }
      cur.budget.remainingInsns -= 1;
    }
    insns.push(one.value);
  }
  return { ok: true, insns, endOffset: cur.pos };
}

/** Canonical ordering rank for non-custom WebAssembly sections (`data_count` sits between `element` and `code`). */
function sectionOrderRank(id: number): number {
  switch (id) {
    case 1: return 1;
    case 2: return 2;
    case 3: return 3;
    case 4: return 4;
    case 5: return 5;
    case 6: return 6;
    case 7: return 7;
    case 8: return 8;
    case 9: return 9;
    case 12: return 10;
    case 10: return 11;
    case 11: return 12;
    default: return -1;
  }
}

function decodeTypeSection(cur: Cursor, out: WasmFuncType[]): WasmDecodeFailure | null {
  const countPos = cur.pos;
  const count = readU32(cur);
  if (count.ok === false) return count;
  if (cur.budget.enforce && count.value > MAX_SECTION_ITEMS) {
    return fail(cur.bytes, "wasm-decode-limit", countPos, `type section count (${String(count.value)}) exceeds limit (${String(MAX_SECTION_ITEMS)})`);
  }
  for (let i = 0; i < count.value; i++) {
    const tagPos = cur.pos;
    const tag = readU8(cur);
    if (tag.ok === false) return tag;
    if (tag.value !== 0x60) {
      return fail(cur.bytes, "wasm-invalid-functype", tagPos, `expected functype 0x60 at offset ${String(tagPos)}, got 0x${tag.value.toString(16)}`);
    }
    const pCount = readU32(cur);
    if (pCount.ok === false) return pCount;
    if (cur.budget.enforce && pCount.value > MAX_FUNC_LOCALS) {
      return fail(cur.bytes, "wasm-decode-limit", cur.pos, "too many function parameters");
    }
    if (pCount.value > cur.end - cur.pos) {
      return fail(cur.bytes, "wasm-truncated", cur.pos, "function parameter count exceeds remaining section bytes");
    }
    if (cur.budget.enforce) {
      if (pCount.value > cur.budget.remainingTypeEntries) {
        return fail(cur.bytes, "wasm-decode-limit", cur.pos, "module aggregate type parameter/result budget exceeded");
      }
      cur.budget.remainingTypeEntries -= pCount.value;
    }
    const params: WasmValType[] = [];
    for (let j = 0; j < pCount.value; j++) {
      const vt = readValType(cur);
      if (vt.ok === false) return vt;
      params.push(vt.value);
    }
    const rCount = readU32(cur);
    if (rCount.ok === false) return rCount;
    if (cur.budget.enforce && rCount.value > MAX_FUNC_LOCALS) {
      return fail(cur.bytes, "wasm-decode-limit", cur.pos, "too many function results");
    }
    if (rCount.value > cur.end - cur.pos) {
      return fail(cur.bytes, "wasm-truncated", cur.pos, "function result count exceeds remaining section bytes");
    }
    if (cur.budget.enforce) {
      if (rCount.value > cur.budget.remainingTypeEntries) {
        return fail(cur.bytes, "wasm-decode-limit", cur.pos, "module aggregate type parameter/result budget exceeded");
      }
      cur.budget.remainingTypeEntries -= rCount.value;
    }
    const results: WasmValType[] = [];
    for (let j = 0; j < rCount.value; j++) {
      const vt = readValType(cur);
      if (vt.ok === false) return vt;
      results.push(vt.value);
    }
    out.push({ params, results });
  }
  return null;
}

function decodeImportSection(
  cur: Cursor,
  allowMemory64: boolean,
  out: WasmImport[],
): WasmDecodeFailure | null {
  const countPos = cur.pos;
  const count = readU32(cur);
  if (count.ok === false) return count;
  if (cur.budget.enforce && count.value > MAX_SECTION_ITEMS) {
    return fail(cur.bytes, "wasm-decode-limit", countPos, `import section count (${String(count.value)}) exceeds limit (${String(MAX_SECTION_ITEMS)})`);
  }
  for (let i = 0; i < count.value; i++) {
    const mod = readUtf8Name(cur);
    if (mod.ok === false) return mod;
    const field = readUtf8Name(cur);
    if (field.ok === false) return field;
    const kindPos = cur.pos;
    const kind = readU8(cur);
    if (kind.ok === false) return kind;
    let desc: WasmImportDesc;
    if (kind.value === 0x00) {
      const typeIdx = readU32(cur);
      if (typeIdx.ok === false) return typeIdx;
      desc = { kind: "func", typeIndex: typeIdx.value };
    } else if (kind.value === 0x01) {
      const elemType = readRefType(cur);
      if (elemType.ok === false) return elemType;
      const limits = readTableLimits(cur);
      if (limits.ok === false) return limits;
      desc = { kind: "table", tableType: { elemType: elemType.value, limits: limits.value } };
    } else if (kind.value === 0x02) {
      const limits = readMemoryLimits(cur, allowMemory64, cur.threads);
      if (limits.ok === false) return limits;
      desc = { kind: "memory", memoryType: { limits: limits.value } };
    } else if (kind.value === 0x03) {
      const valType = readValType(cur);
      if (valType.ok === false) return valType;
      const mutPos = cur.pos;
      const mut = readU8(cur);
      if (mut.ok === false) return mut;
      if (mut.value !== 0x00 && mut.value !== 0x01) {
        return fail(cur.bytes, "wasm-invalid-mutability", mutPos, `invalid global mutability 0x${mut.value.toString(16)} at offset ${String(mutPos)}`);
      }
      desc = { kind: "global", globalType: { valType: valType.value, mutable: mut.value === 0x01 } };
    } else {
      return fail(cur.bytes, "wasm-invalid-import-kind", kindPos, `unknown import kind 0x${kind.value.toString(16)} at offset ${String(kindPos)}`);
    }
    out.push({ module: mod.value, name: field.value, desc });
  }
  return null;
}

function decodeFunctionSection(cur: Cursor, out: number[]): WasmDecodeFailure | null {
  const countPos = cur.pos;
  const count = readU32(cur);
  if (count.ok === false) return count;
  if (cur.budget.enforce && count.value > MAX_SECTION_ITEMS) {
    return fail(cur.bytes, "wasm-decode-limit", countPos, `function section count (${String(count.value)}) exceeds limit (${String(MAX_SECTION_ITEMS)})`);
  }
  for (let i = 0; i < count.value; i++) {
    const idx = readU32(cur);
    if (idx.ok === false) return idx;
    out.push(idx.value);
  }
  return null;
}

function decodeTableSection(cur: Cursor, out: WasmTableType[]): WasmDecodeFailure | null {
  const countPos = cur.pos;
  const count = readU32(cur);
  if (count.ok === false) return count;
  if (cur.budget.enforce && count.value > MAX_SECTION_ITEMS) {
    return fail(cur.bytes, "wasm-decode-limit", countPos, `table section count (${String(count.value)}) exceeds limit (${String(MAX_SECTION_ITEMS)})`);
  }
  for (let i = 0; i < count.value; i++) {
    const elemType = readRefType(cur);
    if (elemType.ok === false) return elemType;
    const limits = readTableLimits(cur);
    if (limits.ok === false) return limits;
    out.push({ elemType: elemType.value, limits: limits.value });
  }
  return null;
}

function decodeMemorySection(
  cur: Cursor,
  allowMemory64: boolean,
  out: WasmMemoryType[],
): WasmDecodeFailure | null {
  const countPos = cur.pos;
  const count = readU32(cur);
  if (count.ok === false) return count;
  if (cur.budget.enforce && count.value > MAX_SECTION_ITEMS) {
    return fail(cur.bytes, "wasm-decode-limit", countPos, `memory section count (${String(count.value)}) exceeds limit (${String(MAX_SECTION_ITEMS)})`);
  }
  for (let i = 0; i < count.value; i++) {
    const limits = readMemoryLimits(cur, allowMemory64, cur.threads);
    if (limits.ok === false) return limits;
    out.push({ limits: limits.value });
  }
  return null;
}

function decodeGlobalSection(cur: Cursor, allowSimd: boolean, out: WasmDecodedGlobal[]): WasmDecodeFailure | null {
  const countPos = cur.pos;
  const count = readU32(cur);
  if (count.ok === false) return count;
  if (cur.budget.enforce && count.value > MAX_SECTION_ITEMS) {
    return fail(cur.bytes, "wasm-decode-limit", countPos, `global section count (${String(count.value)}) exceeds limit (${String(MAX_SECTION_ITEMS)})`);
  }
  for (let i = 0; i < count.value; i++) {
    const valType = readValType(cur);
    if (valType.ok === false) return valType;
    const mutPos = cur.pos;
    const mut = readU8(cur);
    if (mut.ok === false) return mut;
    if (mut.value !== 0x00 && mut.value !== 0x01) {
      return fail(cur.bytes, "wasm-invalid-mutability", mutPos, `invalid global mutability 0x${mut.value.toString(16)} at offset ${String(mutPos)}`);
    }
    const init = decodeExpr(cur, allowSimd);
    if (init.ok === false) return init;
    out.push({ globalType: { valType: valType.value, mutable: mut.value === 0x01 }, init: init.value });
  }
  return null;
}

function decodeExportSection(cur: Cursor, out: WasmExport[]): WasmDecodeFailure | null {
  const countPos = cur.pos;
  const count = readU32(cur);
  if (count.ok === false) return count;
  if (cur.budget.enforce && count.value > MAX_SECTION_ITEMS) {
    return fail(cur.bytes, "wasm-decode-limit", countPos, `export section count (${String(count.value)}) exceeds limit (${String(MAX_SECTION_ITEMS)})`);
  }
  for (let i = 0; i < count.value; i++) {
    const name = readUtf8Name(cur);
    if (name.ok === false) return name;
    const kindPos = cur.pos;
    const kindByte = readU8(cur);
    if (kindByte.ok === false) return kindByte;
    let kind: WasmExportKind;
    if (kindByte.value === 0x00) kind = "func";
    else if (kindByte.value === 0x01) kind = "table";
    else if (kindByte.value === 0x02) kind = "memory";
    else if (kindByte.value === 0x03) kind = "global";
    else {
      return fail(cur.bytes, "wasm-invalid-export-kind", kindPos, `unknown export kind 0x${kindByte.value.toString(16)} at offset ${String(kindPos)}`);
    }
    const index = readU32(cur);
    if (index.ok === false) return index;
    out.push({ name: name.value, kind, index: index.value });
  }
  return null;
}

function decodeElementSection(cur: Cursor, allowSimd: boolean, out: WasmDecodedElement[]): WasmDecodeFailure | null {
  const count = readU32(cur);
  if (count.ok === false) return count;
  if (count.value > MAX_DECODE_ELEM_SEGMENTS) {
    return fail(
      cur.bytes,
      "wasm-decode-limit",
      cur.pos,
      `element segment count (${String(count.value)}) exceeds limit of ${String(MAX_DECODE_ELEM_SEGMENTS)}`,
    );
  }
  let totalItems = 0;
  let totalElemExprInsns = 0;
  for (let i = 0; i < count.value; i++) {
    const flagPos = cur.pos;
    const flagsRes = readU32(cur);
    if (flagsRes.ok === false) return flagsRes;
    const flags = flagsRes.value;
    if (flags > 7) {
      return fail(cur.bytes, "wasm-invalid-elem", flagPos, `unknown element segment flags ${String(flags)} at offset ${String(flagPos)}`);
    }
    const isPassiveOrDecl = (flags & 1) !== 0;
    const hasExplicitTableOrDecl = (flags & 2) !== 0;
    const usesExprs = (flags & 4) !== 0;

    let mode: "active" | "passive" | "declarative";
    let tableIndex: number | null = null;
    let offsetExpr: WasmInsn[] | null = null;

    if (isPassiveOrDecl) {
      mode = hasExplicitTableOrDecl ? "declarative" : "passive";
    } else {
      mode = "active";
      if (hasExplicitTableOrDecl) {
        const ti = readU32(cur);
        if (ti.ok === false) return ti;
        tableIndex = ti.value;
      } else {
        tableIndex = 0;
      }
      const off = decodeExpr(cur, allowSimd);
      if (off.ok === false) return off;
      offsetExpr = off.value;
    }

    let refType: WasmRefType = "funcref";
    if (isPassiveOrDecl || hasExplicitTableOrDecl) {
      if (usesExprs) {
        const rt = readRefType(cur);
        if (rt.ok === false) return rt;
        refType = rt.value;
      } else {
        const ek = readZeroByte(cur, "elemkind");
        if (ek.ok === false) return ek;
        refType = "funcref";
      }
    }

    const itemCount = readU32(cur);
    if (itemCount.ok === false) return itemCount;
    if (itemCount.value > cur.end - cur.pos) {
      return fail(cur.bytes, "wasm-truncated", cur.pos, `element vector count (${String(itemCount.value)}) exceeds remaining section bytes`);
    }
    totalItems += itemCount.value;
    if (totalItems > MAX_DECODE_ELEM_ITEMS) {
      return fail(
        cur.bytes,
        "wasm-decode-limit",
        cur.pos,
        `total element items (${String(totalItems)}) exceed limit of ${String(MAX_DECODE_ELEM_ITEMS)}`,
      );
    }
    if (usesExprs) {
      const initExprs: WasmInsn[][] = [];
      for (let j = 0; j < itemCount.value; j++) {
        let savedRemaining = cur.budget.remainingInsns;
        let clamped = false;
        if (cur.budget.enforce) {
          const elemRem = MAX_DECODE_ELEM_EXPR_INSNS - totalElemExprInsns;
          if (elemRem <= 0) {
            return fail(
              cur.bytes,
              "wasm-decode-limit",
              cur.pos,
              `total element expression instructions (${String(totalElemExprInsns)}) exceed limit (${String(MAX_DECODE_ELEM_EXPR_INSNS)})`,
            );
          }
          if (elemRem < savedRemaining) {
            cur.budget.remainingInsns = elemRem;
            clamped = true;
          }
        }
        const ex = decodeExpr(cur, allowSimd);
        if (clamped) {
          const spent = (MAX_DECODE_ELEM_EXPR_INSNS - totalElemExprInsns) - cur.budget.remainingInsns;
          cur.budget.remainingInsns = savedRemaining - spent;
        }
        if (ex.ok === false) return ex;
        totalElemExprInsns += ex.value.length;
        if (cur.budget.enforce && totalElemExprInsns > MAX_DECODE_ELEM_EXPR_INSNS) {
          return fail(
            cur.bytes,
            "wasm-decode-limit",
            cur.pos,
            `total element expression instructions (${String(totalElemExprInsns)}) exceed limit (${String(MAX_DECODE_ELEM_EXPR_INSNS)})`,
          );
        }
        initExprs.push(ex.value);
      }
      out.push({ flags, mode, tableIndex, offsetExpr, refType, funcIndices: null, initExprs });
    } else {
      const funcIndices: number[] = [];
      for (let j = 0; j < itemCount.value; j++) {
        const fi = readU32(cur);
        if (fi.ok === false) return fi;
        funcIndices.push(fi.value);
      }
      out.push({ flags, mode, tableIndex, offsetExpr, refType, funcIndices, initExprs: null });
    }
  }
  return null;
}

function decodeCodeSection(
  cur: Cursor,
  allowSimd: boolean,
  types: readonly WasmFuncType[],
  functions: readonly number[],
  out: WasmDecodedCodeBody[],
): WasmDecodeFailure | null {
  const countPos = cur.pos;
  const count = readU32(cur);
  if (count.ok === false) return count;
  if (cur.budget.enforce && count.value > MAX_SECTION_ITEMS) {
    return fail(cur.bytes, "wasm-decode-limit", countPos, `code section count (${String(count.value)}) exceeds limit (${String(MAX_SECTION_ITEMS)})`);
  }
  if (count.value !== functions.length) {
    return fail(
      cur.bytes,
      "wasm-func-code-mismatch",
      0,
      `function section count (${String(functions.length)}) does not match code section count (${String(count.value)})`,
      8,
    );
  }
  for (let i = 0; i < count.value; i++) {
    const sizeOffset = cur.pos;
    const bodySizeRes = readU32(cur);
    if (bodySizeRes.ok === false) return bodySizeRes;
    const sizeLength = cur.pos - sizeOffset;
    const bodySize = bodySizeRes.value;
    const bodyOffset = cur.pos;
    const bodyEnd = bodyOffset + bodySize;
    if (bodyEnd > cur.end) {
      return fail(
        cur.bytes,
        "wasm-truncated",
        sizeOffset,
        `code body ${String(i)} of ${String(bodySize)} bytes overflows code section at offset ${String(bodyOffset)}`,
        cur.end - sizeOffset,
      );
    }
    const bodyCur: Cursor = {
      bytes: cur.bytes,
      pos: bodyOffset,
      end: bodyEnd,
      skipBytesHex: cur.skipBytesHex,
      memory64: cur.memory64,
      memoryIs64: cur.memoryIs64,
      threads: cur.threads,
      features: cur.features,
      budget: cur.budget,
    };
    const localDeclCount = readU32(bodyCur);
    if (localDeclCount.ok === false) return localDeclCount;
    if (localDeclCount.value > bodyEnd - bodyCur.pos) {
      return fail(cur.bytes, "wasm-truncated", bodyCur.pos, "local declaration count exceeds function body size");
    }
    if (cur.budget.enforce) {
      if (localDeclCount.value > MAX_SECTION_ITEMS) {
        return fail(cur.bytes, "wasm-locals-limit", bodyCur.pos, `too many local declarations in function ${String(i)}`);
      }
      if (localDeclCount.value > cur.budget.remainingLocalDecls) {
        return fail(cur.bytes, "wasm-locals-limit", bodyCur.pos, "module aggregate local declarations budget exceeded");
      }
      cur.budget.remainingLocalDecls -= localDeclCount.value;
    }
    const typeIdx = i < functions.length ? (functions[i] as number) : -1;
    const fnType = typeIdx >= 0 && typeIdx < types.length ? types[typeIdx] : undefined;
    const paramCount = fnType !== undefined ? fnType.params.length : 0;
    if (cur.budget.enforce && paramCount > MAX_FUNC_LOCALS) {
      return fail(cur.bytes, "wasm-locals-limit", bodyCur.pos, `too many parameters in function ${String(i)}`);
    }
    const locals: WasmLocalDecl[] = [];
    let totalLocals = 0;
    for (let j = 0; j < localDeclCount.value; j++) {
      const nPos = bodyCur.pos;
      const n = readU32(bodyCur);
      if (n.ok === false) return n;
      const vt = readValType(bodyCur);
      if (vt.ok === false) return vt;
      if (totalLocals + n.value > 0xffffffff) {
        return fail(cur.bytes, "wasm-locals-overflow", nPos, `total local count overflows u32 in function ${String(i)}`);
      }
      if (cur.budget.enforce) {
        if (n.value > MAX_FUNC_LOCALS || paramCount + totalLocals + n.value > MAX_FUNC_LOCALS) {
          return fail(cur.bytes, "wasm-locals-limit", nPos, `too many locals in function ${String(i)}`);
        }
        if (n.value > cur.budget.remainingLocals) {
          return fail(cur.bytes, "wasm-locals-limit", nPos, "module aggregate locals budget exceeded");
        }
        cur.budget.remainingLocals -= n.value;
      }
      totalLocals += n.value;
      if (n.value > 0) {
        locals.push({ count: n.value, valType: vt.value });
      }
    }
    const instructionsOffset = bodyCur.pos;
    const expr = decodeExpr(bodyCur, allowSimd);
    if (expr.ok === false) return expr;
    if (bodyCur.pos !== bodyEnd) {
      return fail(
        cur.bytes,
        "wasm-trailing-bytes",
        bodyCur.pos,
        `function ${String(i)} has ${String(bodyEnd - bodyCur.pos)} trailing byte(s) after closing end`,
      );
    }
    cur.pos = bodyEnd;
    out.push({
      funcIndex: i,
      sizeOffset,
      sizeLength,
      bodySize,
      bodyOffset,
      isPaddedSize: sizeLength === WASM_PADDED_U32_LEB_BYTES,
      locals,
      instructionsOffset,
      insns: expr.value,
    });
  }
  return null;
}

function decodeDataSection(
  cur: Cursor,
  allowSimd: boolean,
  dataCount: number | null,
  out: WasmDecodedDataSegment[],
): WasmDecodeFailure | null {
  const countPos = cur.pos;
  const count = readU32(cur);
  if (count.ok === false) return count;
  if (cur.budget.enforce && count.value > MAX_SECTION_ITEMS) {
    return fail(cur.bytes, "wasm-decode-limit", countPos, `data section count (${String(count.value)}) exceeds limit (${String(MAX_SECTION_ITEMS)})`);
  }
  if (dataCount !== null && count.value !== dataCount) {
    return fail(
      cur.bytes,
      "wasm-datacount-mismatch",
      0,
      `data_count section (${String(dataCount)}) does not match data section count (${String(count.value)})`,
      8,
    );
  }
  for (let i = 0; i < count.value; i++) {
    const flagPos = cur.pos;
    const flagsRes = readU32(cur);
    if (flagsRes.ok === false) return flagsRes;
    const flags = flagsRes.value;
    if (flags > 2) {
      return fail(cur.bytes, "wasm-invalid-data", flagPos, `unknown data segment flags ${String(flags)} at offset ${String(flagPos)}`);
    }
    let mode: "active" | "passive";
    let memoryIndex: number | null = null;
    let offsetExpr: WasmInsn[] | null = null;
    if (flags === 1) {
      mode = "passive";
    } else {
      mode = "active";
      if (flags === 2) {
        const mi = readU32(cur);
        if (mi.ok === false) return mi;
        memoryIndex = mi.value;
      } else {
        memoryIndex = 0;
      }
      const off = decodeExpr(cur, allowSimd);
      if (off.ok === false) return off;
      offsetExpr = off.value;
    }
    const lenPos = cur.pos;
    const len = readU32(cur);
    if (len.ok === false) return len;
    const dataOffset = cur.pos;
    if (dataOffset + len.value > cur.end) {
      return fail(cur.bytes, "wasm-truncated", lenPos, `data segment ${String(i)} of ${String(len.value)} bytes overflows data section`, cur.end - lenPos);
    }
    cur.pos = dataOffset + len.value;
    out.push({ flags, mode, memoryIndex, offsetExpr, dataOffset, dataLength: len.value });
  }
  return null;
}

/**
 * Decodes a complete WebAssembly 1.0 (+ Fixed-Width SIMD) binary `.wasm` module.
 * Fails closed on invalid magic/version, out-of-order or duplicate sections, unknown
 * section IDs, truncated or trailing section payloads, invalid UTF-8 names, and any
 * undecodable instruction in globals, element/data offsets, or code bodies.
 */
export function decodeWasmModule(
  bytes: readonly number[] | Uint8Array,
  options: WasmModuleDecodeOptions = {},
): WasmModuleDecodeResult {
  const allowSimd = options.simd ?? true;
  const allowMemory64 = options.memory64 ?? false;
  const allowThreads = options.threads ?? false;
  const features = normalizeWasmFeatures(options.features);
  const skipBytesHex = options.skipBytesHex ?? false;
  const enforceResourceLimits = options.enforceResourceLimits ?? true;
  const src = makeByteSource(bytes);

  const featErr = unsupportedWasmFeatureMessage(features);
  if (featErr !== null) {
    return fail(src, "wasm-feature-unsupported", 0, featErr, 0);
  }

  if (enforceResourceLimits && src.length > MAX_DECODE_MODULE_BYTES) {
    return fail(
      src,
      "wasm-decode-limit",
      0,
      `WebAssembly module (${String(src.length)} bytes) exceeds decode byte limit (${String(MAX_DECODE_MODULE_BYTES)} bytes)`,
      0,
    );
  }
  if (src.length < 8) {
    return fail(src, "wasm-truncated", 0, `wasm module requires at least 8 header bytes, got ${String(src.length)}`, src.length);
  }
  for (let i = 0; i < 4; i++) {
    if (byteAt(src, i) !== (WASM_MAGIC[i] as number)) {
      return fail(src, "wasm-bad-magic", 0, "invalid wasm magic header (expected 00 61 73 6d)", 4);
    }
  }
  for (let i = 0; i < 4; i++) {
    if (byteAt(src, 4 + i) !== (WASM_VERSION[i] as number)) {
      return fail(src, "wasm-bad-version", 4, "unsupported wasm binary version (expected 01 00 00 00)", 4);
    }
  }

  const budget: DecodeBudget = {
    enforce: enforceResourceLimits,
    remainingLocals: MAX_MODULE_LOCALS,
    remainingLocalDecls: MAX_SECTION_ITEMS,
    remainingInsns: MAX_MODULE_INSNS,
    remainingBrTableTargets: MAX_SECTION_ITEMS,
    remainingTypeEntries: MAX_SECTION_ITEMS,
  };
  const cur: Cursor = { bytes: src, pos: 8, end: src.length, skipBytesHex, memory64: false, memoryIs64: null, threads: allowThreads, features, budget };
  const sections: WasmDecodedSection[] = [];
  const customSections: WasmCustomSection[] = [];
  const types: WasmFuncType[] = [];
  const imports: WasmImport[] = [];
  const functions: number[] = [];
  const tables: WasmTableType[] = [];
  const memories: WasmMemoryType[] = [];
  const memoryIs64: boolean[] = [];
  const globals: WasmDecodedGlobal[] = [];
  const exports: WasmExport[] = [];
  let start: number | null = null;
  const elements: WasmDecodedElement[] = [];
  let dataCount: number | null = null;
  const codes: WasmDecodedCodeBody[] = [];
  const data: WasmDecodedDataSegment[] = [];

  let lastRank = 0;
  let mem0Resolved = false;
  let mem0Is64 = false;

  while (cur.pos < cur.end) {
    const secOffset = cur.pos;
    const idRes = readU8(cur);
    if (idRes.ok === false) return idRes;
    const id = idRes.value;
    const name = sectionName(id);
    if (name === null) {
      return fail(src, "wasm-unknown-section", secOffset, `unknown section ID ${String(id)} at offset ${String(secOffset)}`);
    }
    if (id !== 0) {
      const rank = sectionOrderRank(id);
      if (rank <= lastRank) {
        return fail(
          src,
          "wasm-section-order",
          secOffset,
          `section ${name} (id ${String(id)}) is duplicate or out of canonical order at offset ${String(secOffset)}`,
        );
      }
      lastRank = rank;
    }

    const sizeOffset = cur.pos;
    const sizeRes = readU32(cur);
    if (sizeRes.ok === false) return sizeRes;
    const sizeLength = cur.pos - sizeOffset;
    const payloadSize = sizeRes.value;
    const payloadOffset = cur.pos;
    const payloadEnd = payloadOffset + payloadSize;
    if (payloadEnd > cur.end) {
      return fail(
        src,
        "wasm-truncated",
        sizeOffset,
        `section ${name} of ${String(payloadSize)} bytes overflows module length ${String(src.length)}`,
        cur.end - sizeOffset,
      );
    }

    const secCur: Cursor = { bytes: src, pos: payloadOffset, end: payloadEnd, skipBytesHex, memory64: mem0Is64, memoryIs64, threads: allowThreads, features, budget };
    let problem: WasmDecodeFailure | null = null;

    if (id === 0) {
      if (enforceResourceLimits && customSections.length >= MAX_SECTION_ITEMS) {
        problem = fail(src, "wasm-decode-limit", secOffset, `custom section count exceeds limit (${String(MAX_SECTION_ITEMS)})`);
      } else {
        const customName = readUtf8Name(secCur);
        if (customName.ok === false) {
          problem = customName;
        } else {
          customSections.push({
            name: customName.value,
            offset: secOffset,
            payloadOffset: secCur.pos,
            payloadSize: payloadEnd - secCur.pos,
          });
          secCur.pos = payloadEnd;
        }
      }
    } else if (id === 1) {
      problem = decodeTypeSection(secCur, types);
    } else if (id === 2) {
      problem = decodeImportSection(secCur, allowMemory64, imports);
      if (problem === null) {
        for (let k = 0; k < imports.length; k++) {
          const imp = imports[k]!;
          if (imp.desc.kind === "memory") {
            const is64 = imp.desc.memoryType.limits.memory64 === true;
            memoryIs64.push(is64);
            if (!mem0Resolved) {
              mem0Resolved = true;
              mem0Is64 = is64;
            }
          }
        }
      }
    } else if (id === 3) {
      problem = decodeFunctionSection(secCur, functions);
    } else if (id === 4) {
      problem = decodeTableSection(secCur, tables);
    } else if (id === 5) {
      problem = decodeMemorySection(secCur, allowMemory64, memories);
      if (problem === null) {
        for (let k = 0; k < memories.length; k++) {
          const is64 = memories[k]!.limits.memory64 === true;
          memoryIs64.push(is64);
          if (!mem0Resolved) {
            mem0Resolved = true;
            mem0Is64 = is64;
          }
        }
      }
    } else if (id === 6) {
      problem = decodeGlobalSection(secCur, allowSimd, globals);
    } else if (id === 7) {
      problem = decodeExportSection(secCur, exports);
    } else if (id === 8) {
      const fnIdx = readU32(secCur);
      if (fnIdx.ok === false) {
        problem = fnIdx;
      } else {
        start = fnIdx.value;
      }
    } else if (id === 9) {
      problem = decodeElementSection(secCur, allowSimd, elements);
    } else if (id === 12) {
      const dc = readU32(secCur);
      if (dc.ok === false) {
        problem = dc;
      } else {
        dataCount = dc.value;
      }
    } else if (id === 10) {
      problem = decodeCodeSection(secCur, allowSimd, types, functions, codes);
    } else if (id === 11) {
      problem = decodeDataSection(secCur, allowSimd, dataCount, data);
    }

    if (problem !== null) {
      return problem;
    }
    if (secCur.pos !== payloadEnd) {
      return fail(
        src,
        "wasm-section-trailing",
        secCur.pos,
        `section ${name} has ${String(payloadEnd - secCur.pos)} unconsumed trailing byte(s)`,
      );
    }

    sections.push({
      id: id as WasmSectionId,
      name,
      offset: secOffset,
      sizeOffset,
      sizeLength,
      payloadOffset,
      payloadSize,
      isPaddedSize: sizeLength === WASM_PADDED_U32_LEB_BYTES,
    });
    cur.pos = payloadEnd;
  }

  if (functions.length !== codes.length) {
    return fail(
      src,
      "wasm-func-code-mismatch",
      0,
      `function section count (${String(functions.length)}) does not match code section count (${String(codes.length)})`,
      8,
    );
  }
  if (dataCount !== null && dataCount !== data.length) {
    return fail(
      src,
      "wasm-datacount-mismatch",
      0,
      `data_count section (${String(dataCount)}) does not match data section count (${String(data.length)})`,
      8,
    );
  }

  return {
    ok: true,
    module: {
      version: 1,
      byteLength: src.length,
      sections,
      customSections,
      types,
      imports,
      functions,
      tables,
      memories,
      globals,
      exports,
      start,
      elements,
      dataCount,
      codes,
      data,
    },
  };
}

export type WasmScannedBodySize = {
  funcIndex: number;
  sizeOffset: number;
  oldSizeLength: number;
  wasPlaceholder: boolean;
  oldSizeValue: number | null;
  bodyOffset: number;
  actualBodySize: number;
};

export type WasmScannedSectionSize = {
  id: WasmSectionId;
  name: WasmSectionName;
  offset: number;
  sizeOffset: number;
  oldSizeLength: number;
  wasPlaceholder: boolean;
  oldSizeValue: number | null;
  payloadOffset: number;
  rawPayloadSize: number;
  codeCountLength: number;
  bodies: WasmScannedBodySize[];
};

export type WasmSizeScanResult =
  | { ok: true; sections: WasmScannedSectionSize[] }
  | WasmDecodeFailure;

type SizeFieldRead =
  | { ok: true; length: number; wasPlaceholder: boolean; value: number | null }
  | WasmDecodeFailure;

function firstPlaceholderInRange(mask: readonly boolean[] | null, from: number, to: number): number {
  if (mask === null) return -1;
  const limit = to < mask.length ? to : mask.length;
  for (let i = from < 0 ? 0 : from; i < limit; i++) {
    if (mask[i] === true) return i;
  }
  return -1;
}

function readSizeField(cur: Cursor, placeholderMask: readonly boolean[] | null): SizeFieldRead {
  const start = cur.pos;
  if (start >= cur.end) {
    return fail(cur.bytes, "leb128-truncated", start, `truncated u32 LEB128 size at offset ${String(start)}`, 0);
  }
  if (placeholderMask !== null && placeholderMask[start] === true) {
    let count = 0;
    while (start + count < cur.end && placeholderMask[start + count] === true) {
      count += 1;
    }
    if (count > WASM_PADDED_U32_LEB_BYTES) {
      return fail(
        cur.bytes,
        "leb128-overflow",
        start,
        `placeholder length field at offset ${String(start)} exceeds 5 bytes`,
        count,
      );
    }
    cur.pos = start + count;
    return { ok: true, length: count, wasPlaceholder: true, value: null };
  }
  const val = readU32(cur);
  if (val.ok === false) return val;
  const badPh = firstPlaceholderInRange(placeholderMask, start, cur.pos);
  if (badPh >= 0) {
    return fail(
      cur.bytes,
      "wasm-invalid-placeholder",
      badPh,
      `placeholder byte at offset ${String(badPh)} cannot mix with numeric LEB128 bytes`,
    );
  }
  return { ok: true, length: cur.pos - start, wasPlaceholder: false, value: val.value };
}

function scanCodeSectionSizes(
  cur: Cursor,
  allowSimd: boolean,
  types: readonly WasmFuncType[],
  functions: readonly number[],
  placeholderMask: readonly boolean[] | null,
): { ok: true; countLength: number; bodies: WasmScannedBodySize[] } | WasmDecodeFailure {
  const countPos = cur.pos;
  const count = readU32(cur);
  if (count.ok === false) return count;
  const badCountPh = firstPlaceholderInRange(placeholderMask, countPos, cur.pos);
  if (badCountPh >= 0) {
    return fail(
      cur.bytes,
      "wasm-invalid-placeholder",
      badCountPh,
      `placeholder byte is only allowed in section or function body length fields (offset ${String(badCountPh)})`,
    );
  }
  if (cur.budget.enforce && count.value > MAX_SECTION_ITEMS) {
    return fail(cur.bytes, "wasm-decode-limit", countPos, `code section count (${String(count.value)}) exceeds limit (${String(MAX_SECTION_ITEMS)})`);
  }
  if (count.value !== functions.length) {
    return fail(
      cur.bytes,
      "wasm-func-code-mismatch",
      countPos,
      `function section count (${String(functions.length)}) does not match code section count (${String(count.value)})`,
    );
  }
  const countLength = cur.pos - countPos;
  const bodies: WasmScannedBodySize[] = [];

  for (let i = 0; i < count.value; i++) {
    const sizeOffset = cur.pos;
    const bodySizeRes = readSizeField(cur, placeholderMask);
    if (bodySizeRes.ok === false) return bodySizeRes;
    const bodyOffset = cur.pos;
    const bodyCur: Cursor = {
      bytes: cur.bytes,
      pos: bodyOffset,
      end: cur.end,
      skipBytesHex: true,
      memory64: cur.memory64,
      memoryIs64: cur.memoryIs64,
      threads: cur.threads,
      features: cur.features,
      budget: cur.budget,
    };
    const localDeclCount = readU32(bodyCur);
    if (localDeclCount.ok === false) {
      const ph = firstPlaceholderInRange(placeholderMask, bodyOffset, Math.max(bodyCur.pos, localDeclCount.offset + 1));
      if (ph >= 0) {
        return fail(cur.bytes, "wasm-invalid-placeholder", ph, `placeholder byte is only allowed in section or function body length fields (offset ${String(ph)})`);
      }
      return localDeclCount;
    }
    if (localDeclCount.value > bodyCur.end - bodyCur.pos) {
      return fail(cur.bytes, "wasm-truncated", bodyCur.pos, "local declaration count exceeds remaining module bytes");
    }
    if (cur.budget.enforce) {
      if (localDeclCount.value > MAX_SECTION_ITEMS) {
        return fail(cur.bytes, "wasm-locals-limit", bodyCur.pos, `too many local declarations in function ${String(i)}`);
      }
      if (localDeclCount.value > cur.budget.remainingLocalDecls) {
        return fail(cur.bytes, "wasm-locals-limit", bodyCur.pos, "module aggregate local declarations budget exceeded");
      }
      cur.budget.remainingLocalDecls -= localDeclCount.value;
    }
    const typeIdx = i < functions.length ? (functions[i] as number) : -1;
    const fnType = typeIdx >= 0 && typeIdx < types.length ? types[typeIdx] : undefined;
    const paramCount = fnType !== undefined ? fnType.params.length : 0;
    if (cur.budget.enforce && paramCount > MAX_FUNC_LOCALS) {
      return fail(cur.bytes, "wasm-locals-limit", bodyCur.pos, `too many parameters in function ${String(i)}`);
    }
    let totalLocals = 0;
    for (let j = 0; j < localDeclCount.value; j++) {
      const nPos = bodyCur.pos;
      const n = readU32(bodyCur);
      if (n.ok === false) {
        const ph = firstPlaceholderInRange(placeholderMask, bodyOffset, Math.max(bodyCur.pos, n.offset + 1));
        if (ph >= 0) {
          return fail(cur.bytes, "wasm-invalid-placeholder", ph, `placeholder byte is only allowed in section or function body length fields (offset ${String(ph)})`);
        }
        return n;
      }
      const vt = readValType(bodyCur);
      if (vt.ok === false) {
        const ph = firstPlaceholderInRange(placeholderMask, bodyOffset, Math.max(bodyCur.pos, vt.offset + 1));
        if (ph >= 0) {
          return fail(cur.bytes, "wasm-invalid-placeholder", ph, `placeholder byte is only allowed in section or function body length fields (offset ${String(ph)})`);
        }
        return vt;
      }
      if (totalLocals + n.value > 0xffffffff) {
        return fail(cur.bytes, "wasm-locals-overflow", nPos, `total local count overflows u32 in function ${String(i)}`);
      }
      if (cur.budget.enforce) {
        if (n.value > MAX_FUNC_LOCALS || paramCount + totalLocals + n.value > MAX_FUNC_LOCALS) {
          return fail(cur.bytes, "wasm-locals-limit", nPos, `too many locals in function ${String(i)}`);
        }
        if (n.value > cur.budget.remainingLocals) {
          return fail(cur.bytes, "wasm-locals-limit", nPos, "module aggregate locals budget exceeded");
        }
        cur.budget.remainingLocals -= n.value;
      }
      totalLocals += n.value;
    }
    const expr = decodeExpr(bodyCur, allowSimd);
    if (expr.ok === false) {
      const ph = firstPlaceholderInRange(placeholderMask, bodyOffset, Math.max(bodyCur.pos, expr.offset + 1));
      if (ph >= 0) {
        return fail(cur.bytes, "wasm-invalid-placeholder", ph, `placeholder byte is only allowed in section or function body length fields (offset ${String(ph)})`);
      }
      return expr;
    }
    const badBodyPh = firstPlaceholderInRange(placeholderMask, bodyOffset, bodyCur.pos);
    if (badBodyPh >= 0) {
      return fail(
        cur.bytes,
        "wasm-invalid-placeholder",
        badBodyPh,
        `placeholder byte is only allowed in section or function body length fields (offset ${String(badBodyPh)})`,
      );
    }
    const actualBodySize = bodyCur.pos - bodyOffset;
    cur.pos = bodyCur.pos;
    bodies.push({
      funcIndex: i,
      sizeOffset,
      oldSizeLength: bodySizeRes.length,
      wasPlaceholder: bodySizeRes.wasPlaceholder,
      oldSizeValue: bodySizeRes.value,
      bodyOffset,
      actualBodySize,
    });
  }
  return { ok: true, countLength, bodies };
}

/**
 * Single-pass structural scan of a WebAssembly module that locates every section size field
 * and every code body size field without relying on declared lengths (except for custom
 * sections, whose arbitrary payloads cannot be self-delimited). Accepts optional placeholder
 * byte masks exclusively at section size and function body size positions.
 */
export function scanWasmModuleSizes(
  bytes: readonly number[] | Uint8Array,
  placeholderMask: readonly boolean[] | null = null,
  options: WasmModuleDecodeOptions = {},
): WasmSizeScanResult {
  const allowSimd = options.simd ?? true;
  const allowMemory64 = options.memory64 ?? false;
  const allowThreads = options.threads ?? false;
  const features = normalizeWasmFeatures(options.features);
  const enforceResourceLimits = options.enforceResourceLimits ?? true;
  const src = makeByteSource(bytes);

  const featErr = unsupportedWasmFeatureMessage(features);
  if (featErr !== null) {
    return fail(src, "wasm-feature-unsupported", 0, featErr, 0);
  }

  if (enforceResourceLimits && src.length > MAX_DECODE_MODULE_BYTES) {
    return fail(
      src,
      "wasm-decode-limit",
      0,
      `WebAssembly module (${String(src.length)} bytes) exceeds decode byte limit (${String(MAX_DECODE_MODULE_BYTES)} bytes)`,
      0,
    );
  }
  const badHeaderPh = firstPlaceholderInRange(placeholderMask, 0, src.length < 8 ? src.length : 8);
  if (badHeaderPh >= 0) {
    return fail(
      src,
      "wasm-invalid-placeholder",
      badHeaderPh,
      `placeholder byte is not allowed in the wasm header (offset ${String(badHeaderPh)})`,
    );
  }
  if (src.length < 8) {
    return fail(src, "wasm-truncated", 0, `wasm module requires at least 8 header bytes, got ${String(src.length)}`, src.length);
  }
  for (let i = 0; i < 4; i++) {
    if (byteAt(src, i) !== (WASM_MAGIC[i] as number)) {
      return fail(src, "wasm-bad-magic", 0, "invalid wasm magic header (expected 00 61 73 6d)", 4);
    }
  }
  for (let i = 0; i < 4; i++) {
    if (byteAt(src, 4 + i) !== (WASM_VERSION[i] as number)) {
      return fail(src, "wasm-bad-version", 4, "unsupported wasm binary version (expected 01 00 00 00)", 4);
    }
  }

  const budget: DecodeBudget = {
    enforce: enforceResourceLimits,
    remainingLocals: MAX_MODULE_LOCALS,
    remainingLocalDecls: MAX_SECTION_ITEMS,
    remainingInsns: MAX_MODULE_INSNS,
    remainingBrTableTargets: MAX_SECTION_ITEMS,
    remainingTypeEntries: MAX_SECTION_ITEMS,
  };
  const cur: Cursor = { bytes: src, pos: 8, end: src.length, skipBytesHex: true, memory64: false, memoryIs64: null, threads: allowThreads, features, budget };
  const sections: WasmScannedSectionSize[] = [];
  const types: WasmFuncType[] = [];
  const imports: WasmImport[] = [];
  const functions: number[] = [];
  const tables: WasmTableType[] = [];
  const memories: WasmMemoryType[] = [];
  const memoryIs64: boolean[] = [];
  const globals: WasmDecodedGlobal[] = [];
  const exports: WasmExport[] = [];
  const elements: WasmDecodedElement[] = [];
  const data: WasmDecodedDataSegment[] = [];
  let dataCount: number | null = null;
  let customCount = 0;
  let codeBodyCount = 0;
  let lastRank = 0;
  let mem0Resolved = false;
  let mem0Is64 = false;

  while (cur.pos < cur.end) {
    const secOffset = cur.pos;
    if (placeholderMask !== null && placeholderMask[secOffset] === true) {
      return fail(
        src,
        "wasm-invalid-placeholder",
        secOffset,
        `placeholder byte is only allowed in section or function body length fields (offset ${String(secOffset)})`,
      );
    }
    const idRes = readU8(cur);
    if (idRes.ok === false) return idRes;
    const id = idRes.value;
    const name = sectionName(id);
    if (name === null) {
      return fail(src, "wasm-unknown-section", secOffset, `unknown section ID ${String(id)} at offset ${String(secOffset)}`);
    }
    if (id !== 0) {
      const rank = sectionOrderRank(id);
      if (rank <= lastRank) {
        return fail(
          src,
          "wasm-section-order",
          secOffset,
          `section ${name} (id ${String(id)}) is duplicate or out of canonical order at offset ${String(secOffset)}`,
        );
      }
      lastRank = rank;
    }

    const sizeOffset = cur.pos;
    const sizeRes = readSizeField(cur, placeholderMask);
    if (sizeRes.ok === false) return sizeRes;
    const payloadOffset = cur.pos;

    if (id === 0) {
      if (sizeRes.wasPlaceholder || sizeRes.value === null) {
        return fail(
          src,
          "wasm-custom-section-placeholder",
          sizeOffset,
          `cannot recompute size for custom section at offset ${String(secOffset)} from a placeholder length`,
        );
      }
      if (enforceResourceLimits && customCount >= MAX_SECTION_ITEMS) {
        return fail(src, "wasm-decode-limit", secOffset, `custom section count exceeds limit (${String(MAX_SECTION_ITEMS)})`);
      }
      const payloadEnd = payloadOffset + sizeRes.value;
      if (payloadEnd > cur.end) {
        return fail(
          src,
          "wasm-truncated",
          sizeOffset,
          `section custom of ${String(sizeRes.value)} bytes overflows module length ${String(src.length)}`,
          cur.end - sizeOffset,
        );
      }
      const badCustomPh = firstPlaceholderInRange(placeholderMask, payloadOffset, payloadEnd);
      if (badCustomPh >= 0) {
        return fail(
          src,
          "wasm-invalid-placeholder",
          badCustomPh,
          `placeholder byte is only allowed in section or function body length fields (offset ${String(badCustomPh)})`,
        );
      }
      const secCur: Cursor = { bytes: src, pos: payloadOffset, end: payloadEnd, skipBytesHex: true, memory64: mem0Is64, memoryIs64, threads: allowThreads, features, budget };
      const customName = readUtf8Name(secCur);
      if (customName.ok === false) return customName;
      customCount += 1;
      sections.push({
        id: 0,
        name: "custom",
        offset: secOffset,
        sizeOffset,
        oldSizeLength: sizeRes.length,
        wasPlaceholder: false,
        oldSizeValue: sizeRes.value,
        payloadOffset,
        rawPayloadSize: sizeRes.value,
        codeCountLength: 0,
        bodies: [],
      });
      cur.pos = payloadEnd;
      continue;
    }

    const secCur: Cursor = { bytes: src, pos: payloadOffset, end: cur.end, skipBytesHex: true, memory64: mem0Is64, memoryIs64, threads: allowThreads, features, budget };
    if (id === 10) {
      const scannedCode = scanCodeSectionSizes(secCur, allowSimd, types, functions, placeholderMask);
      if (scannedCode.ok === false) return scannedCode;
      codeBodyCount = scannedCode.bodies.length;
      sections.push({
        id: 10,
        name: "code",
        offset: secOffset,
        sizeOffset,
        oldSizeLength: sizeRes.length,
        wasPlaceholder: sizeRes.wasPlaceholder,
        oldSizeValue: sizeRes.value,
        payloadOffset,
        rawPayloadSize: secCur.pos - payloadOffset,
        codeCountLength: scannedCode.countLength,
        bodies: scannedCode.bodies,
      });
      cur.pos = secCur.pos;
      continue;
    }

    let problem: WasmDecodeFailure | null = null;
    if (id === 1) {
      problem = decodeTypeSection(secCur, types);
    } else if (id === 2) {
      problem = decodeImportSection(secCur, allowMemory64, imports);
      if (problem === null) {
        for (let k = 0; k < imports.length; k++) {
          const imp = imports[k]!;
          if (imp.desc.kind === "memory") {
            const is64 = imp.desc.memoryType.limits.memory64 === true;
            memoryIs64.push(is64);
            if (!mem0Resolved) {
              mem0Resolved = true;
              mem0Is64 = is64;
            }
          }
        }
      }
    } else if (id === 3) {
      problem = decodeFunctionSection(secCur, functions);
    } else if (id === 4) {
      problem = decodeTableSection(secCur, tables);
    } else if (id === 5) {
      problem = decodeMemorySection(secCur, allowMemory64, memories);
      if (problem === null) {
        for (let k = 0; k < memories.length; k++) {
          const is64 = memories[k]!.limits.memory64 === true;
          memoryIs64.push(is64);
          if (!mem0Resolved) {
            mem0Resolved = true;
            mem0Is64 = is64;
          }
        }
      }
    } else if (id === 6) {
      problem = decodeGlobalSection(secCur, allowSimd, globals);
    } else if (id === 7) {
      problem = decodeExportSection(secCur, exports);
    } else if (id === 8) {
      const fnIdx = readU32(secCur);
      if (fnIdx.ok === false) problem = fnIdx;
    } else if (id === 9) {
      problem = decodeElementSection(secCur, allowSimd, elements);
    } else if (id === 12) {
      const dc = readU32(secCur);
      if (dc.ok === false) problem = dc;
      else dataCount = dc.value;
    } else if (id === 11) {
      problem = decodeDataSection(secCur, allowSimd, dataCount, data);
    }

    if (problem !== null) {
      const badPh = firstPlaceholderInRange(placeholderMask, payloadOffset, Math.max(secCur.pos, problem.offset + 1));
      if (badPh >= 0) {
        return fail(
          src,
          "wasm-invalid-placeholder",
          badPh,
          `placeholder byte is only allowed in section or function body length fields (offset ${String(badPh)})`,
        );
      }
      return problem;
    }

    const badPh = firstPlaceholderInRange(placeholderMask, payloadOffset, secCur.pos);
    if (badPh >= 0) {
      return fail(
        src,
        "wasm-invalid-placeholder",
        badPh,
        `placeholder byte is only allowed in section or function body length fields (offset ${String(badPh)})`,
      );
    }

    sections.push({
      id: id as WasmSectionId,
      name,
      offset: secOffset,
      sizeOffset,
      oldSizeLength: sizeRes.length,
      wasPlaceholder: sizeRes.wasPlaceholder,
      oldSizeValue: sizeRes.value,
      payloadOffset,
      rawPayloadSize: secCur.pos - payloadOffset,
      codeCountLength: 0,
      bodies: [],
    });
    cur.pos = secCur.pos;
  }

  if (functions.length !== codeBodyCount) {
    return fail(
      src,
      "wasm-func-code-mismatch",
      0,
      `function section count (${String(functions.length)}) does not match code section count (${String(codeBodyCount)})`,
      8,
    );
  }
  if (dataCount !== null && dataCount !== data.length) {
    return fail(
      src,
      "wasm-datacount-mismatch",
      0,
      `data_count section (${String(dataCount)}) does not match data section count (${String(data.length)})`,
      8,
    );
  }

  return { ok: true, sections };
}

