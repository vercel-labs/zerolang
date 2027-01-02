/**
 * Fail-closed WebAssembly Component Model binary-layer decoder, structural/graph validator,
 * and Core WebAssembly module extractor (`0x00 0x61 0x73 0x6d 0x0d 0x00 0x01 0x00`).
 *
 * Implements the W3C Component Model `design/mvp/Binary.md` binary layer (sections 0..11,
 * nested components, embedded core modules, core/component types, core/component instances,
 * export/core-export/outer aliases, canonical lift/lower/resource definitions, optional start,
 * imports, and exports) with bounded safety caps and incremental index-space validation.
 *
 * Every embedded core module is extracted verbatim (zero synthesis, zero rewriting) and
 * decoded (and optionally validated via dual-decoder cross-check) using the existing core
 * WebAssembly decoder (`decode.ts`) and validator (`validate.ts`).
 *
 * Pure erasable TypeScript with zero `BigInt` and `scriptc --strict` clean.
 */
import { createHash } from "node:crypto";
import { toHexByte } from "../verify/bytes.ts";
import { decodeWasmModule, type WasmDecodedModule } from "./decode.ts";
import {
  EMPTY_WASM_FEATURES,
  WASM64_SPEC_MAX_PAGES_HI,
  WASM64_SPEC_MAX_PAGES_LO,
  WASM_COMPONENT_LAYER,
  WASM_COMPONENT_VERSION,
  WASM_MAGIC,
  WASM_VERSION,
  normalizeWasmFeatures,
  unsupportedWasmFeatureMessage,
  type WasmExportKind,
  type WasmFeatureSet,
  type WasmImportKind,
} from "./types.ts";
import { WASM_SPEC_MAX_PAGES, validateWasmModuleBytes } from "./validate.ts";

/** Hard upper cap on a WebAssembly Component binary accepted by the decoder (16 MiB). */
export const WASM_COMPONENT_MAX_BYTES = 16 * 1024 * 1024;

/** Maximum recursive nesting depth of nested components (section 4). */
export const WASM_COMPONENT_MAX_DEPTH = 32;

/** Maximum cumulative sections decoded across a component tree. */
export const WASM_COMPONENT_MAX_SECTIONS = 4096;

/** Maximum cumulative embedded core modules extracted across a component tree. */
export const WASM_COMPONENT_MAX_CORE_MODULES = 256;

/** Maximum cumulative vector / index-space items decoded across a component tree. */
export const WASM_COMPONENT_MAX_ITEMS = 65536;

/** Maximum recursive nesting depth of component/instance/value/core-module type definitions. */
export const WASM_COMPONENT_MAX_TYPE_DEPTH = 64;

/** Maximum raw UTF-8 byte length for any component or core name/label. */
export const WASM_COMPONENT_MAX_NAME_BYTES = 16384;

/** Maximum cumulative byte length of all embedded core modules decoded in one component tree (32 MiB). */
export const WASM_COMPONENT_MAX_AGGREGATE_MODULE_BYTES = 32 * 1024 * 1024;

const MAX_FAIL_HEX_BYTES = 16;

export const WASM_COMPONENT_VALIDATE_SCHEMA = "zerolang-wasm-component-validate-v1";

export type WasmComponentSectionId = 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12;

export type WasmComponentSectionName =
  | "custom"
  | "core:module"
  | "core:instance"
  | "core:type"
  | "component"
  | "instance"
  | "alias"
  | "type"
  | "canon"
  | "start"
  | "import"
  | "export"
  | "value";

export type WasmCoreSort =
  | "func"
  | "table"
  | "memory"
  | "global"
  | "tag"
  | "type"
  | "module"
  | "instance";

export type WasmComponentSort =
  | { readonly kind: "core"; readonly coreSort: WasmCoreSort }
  | { readonly kind: "func" }
  | { readonly kind: "value" }
  | { readonly kind: "type" }
  | { readonly kind: "component" }
  | { readonly kind: "instance" };

export type WasmCoreSortIdx = {
  readonly sort: WasmCoreSort;
  readonly index: number;
};

export type WasmComponentSortIdx = {
  readonly sort: WasmComponentSort;
  readonly index: number;
};

export type WasmComponentNameAttribute =
  | { readonly kind: "implements"; readonly value: string }
  | { readonly kind: "version-suffix"; readonly value: string }
  | { readonly kind: "external-id"; readonly value: string };

export type WasmComponentExternName = {
  readonly name: string;
  readonly attributes: readonly WasmComponentNameAttribute[];
};

export type WasmComponentDecodedSection = {
  readonly id: WasmComponentSectionId;
  readonly name: WasmComponentSectionName;
  readonly offset: number;
  readonly payloadOffset: number;
  readonly payloadSize: number;
};

export type WasmComponentCustomSection = {
  readonly name: string;
  readonly offset: number;
  readonly payloadOffset: number;
  readonly payloadSize: number;
};

export type WasmCoreImportSummary = {
  readonly module: string;
  readonly name: string;
  readonly kind: WasmImportKind | "tag";
};

export type WasmCoreExportSummary = {
  readonly name: string;
  readonly kind: WasmExportKind | "tag";
  readonly index: number;
};

export type WasmExtractedCoreModule = {
  readonly path: string;
  readonly componentPath: string;
  readonly coreModuleIndex: number;
  readonly sectionIndex: number;
  readonly byteOffset: number;
  readonly byteLength: number;
  readonly sha256: string;
  readonly bytes: Uint8Array;
  readonly decoded: WasmDecodedModule;
  readonly memory64: boolean;
  readonly imports: readonly WasmCoreImportSummary[];
  readonly exports: readonly WasmCoreExportSummary[];
};

export type WasmComponentCoreInstantiationArg = {
  readonly name: string;
  readonly instanceIndex: number;
};

export type WasmComponentCoreInstance =
  | {
      readonly kind: "instantiate";
      readonly index: number;
      readonly moduleIndex: number;
      readonly args: readonly WasmComponentCoreInstantiationArg[];
      readonly exportNames: readonly string[];
    }
  | {
      readonly kind: "inline-exports";
      readonly index: number;
      readonly exports: readonly { readonly name: string; readonly sort: WasmCoreSort; readonly index: number }[];
    };

export type WasmComponentInstantiationArg = {
  readonly name: string;
  readonly sort: WasmComponentSort;
  readonly index: number;
};

export type WasmComponentInstance =
  | {
      readonly kind: "instantiate";
      readonly index: number;
      readonly componentIndex: number;
      readonly args: readonly WasmComponentInstantiationArg[];
      readonly exportNames: readonly string[];
    }
  | {
      readonly kind: "inline-exports";
      readonly index: number;
      readonly exports: readonly { readonly name: WasmComponentExternName; readonly sort: WasmComponentSort; readonly index: number }[];
    };

export type WasmComponentAlias =
  | {
      readonly kind: "export";
      readonly sort: WasmComponentSort;
      readonly instanceIndex: number;
      readonly name: string;
      readonly targetIndex: number;
    }
  | {
      readonly kind: "core-export";
      readonly coreSort: WasmCoreSort;
      readonly coreInstanceIndex: number;
      readonly name: string;
      readonly targetIndex: number;
    }
  | {
      readonly kind: "outer";
      readonly sort: WasmComponentSort;
      readonly count: number;
      readonly index: number;
      readonly targetIndex: number;
    };

export type WasmComponentCanonOpt =
  | { readonly kind: "string-encoding"; readonly encoding: "utf8" | "utf16" | "latin1+utf16" }
  | { readonly kind: "memory"; readonly coreMemoryIndex: number }
  | { readonly kind: "realloc"; readonly coreFuncIndex: number }
  | { readonly kind: "post-return"; readonly coreFuncIndex: number };

export type WasmComponentCanon =
  | {
      readonly kind: "lift";
      readonly coreFuncIndex: number;
      readonly typeIndex: number;
      readonly options: readonly WasmComponentCanonOpt[];
      readonly definedFuncIndex: number;
    }
  | {
      readonly kind: "lower";
      readonly funcIndex: number;
      readonly options: readonly WasmComponentCanonOpt[];
      readonly definedCoreFuncIndex: number;
    }
  | {
      readonly kind: "resource.new" | "resource.drop" | "resource.rep";
      readonly resourceTypeIndex: number;
      readonly definedCoreFuncIndex: number;
    };

export type WasmComponentExternTypeSummary =
  | { readonly kind: "core-module"; readonly coreTypeIndex: number }
  | { readonly kind: "func"; readonly typeIndex: number }
  | { readonly kind: "value"; readonly boundKind: "eq" | "valtype" }
  | { readonly kind: "type"; readonly boundKind: "eq" | "sub-resource"; readonly eqTypeIndex: number | null }
  | { readonly kind: "component"; readonly typeIndex: number }
  | { readonly kind: "instance"; readonly typeIndex: number };

export type WasmComponentImport = {
  readonly name: WasmComponentExternName;
  readonly externType: WasmComponentExternTypeSummary;
  readonly assignedIndex: number;
};

export type WasmComponentExport = {
  readonly name: WasmComponentExternName;
  readonly sort: WasmComponentSort;
  readonly index: number;
  readonly ascribedType: WasmComponentExternTypeSummary | null;
  readonly assignedIndex: number;
};

export type WasmComponentStart = {
  readonly funcIndex: number;
  readonly argValueIndices: readonly number[];
  readonly resultCount: number;
};

export type WasmDecodedComponent = {
  readonly path: string;
  readonly depth: number;
  readonly byteOffset: number;
  readonly byteLength: number;
  readonly version: number;
  readonly layer: number;
  readonly sha256: string;
  readonly sections: readonly WasmComponentDecodedSection[];
  readonly customSections: readonly WasmComponentCustomSection[];
  readonly coreModules: readonly WasmExtractedCoreModule[];
  readonly nestedComponents: readonly WasmDecodedComponent[];
  readonly coreInstances: readonly WasmComponentCoreInstance[];
  readonly componentInstances: readonly WasmComponentInstance[];
  readonly aliases: readonly WasmComponentAlias[];
  readonly canons: readonly WasmComponentCanon[];
  readonly start: WasmComponentStart | null;
  readonly imports: readonly WasmComponentImport[];
  readonly exports: readonly WasmComponentExport[];
  readonly coreTypeCount: number;
  readonly typeCount: number;
};

export type WasmComponentDecodeFailure = {
  readonly ok: false;
  readonly code: string;
  readonly offset: number;
  readonly path: string;
  readonly bytesHex: string;
  readonly message: string;
  readonly nestedCode?: string;
};

export type WasmComponentDecodeOptions = {
  /** Maximum top-level component byte size (default `WASM_COMPONENT_MAX_BYTES` = 16 MiB). */
  readonly maxBytes?: number;
  /** Maximum nested component depth (default `WASM_COMPONENT_MAX_DEPTH` = 32). */
  readonly maxDepth?: number;
  /** Maximum embedded core modules across the component tree (default `WASM_COMPONENT_MAX_CORE_MODULES` = 256). */
  readonly maxCoreModules?: number;
  /** Allow Fixed-Width SIMD inside embedded core modules (default true). */
  readonly simd?: boolean;
  /** Allow Memory64 inside embedded core modules (default true). */
  readonly memory64?: boolean;
  /** Allow WebAssembly threads/atomics inside embedded core modules (default false). */
  readonly threads?: boolean;
  /** Opt-in WebAssembly extension features for embedded core modules. */
  readonly features?: WasmFeatureSet;
  /** Skip per-instruction hex strings when decoding embedded core modules (default true). */
  readonly skipBytesHex?: boolean;
};

export type WasmComponentDecodeResult =
  | {
      readonly ok: true;
      readonly component: WasmDecodedComponent;
      readonly coreModules: readonly WasmExtractedCoreModule[];
    }
  | WasmComponentDecodeFailure;

export type WasmComponentExtractResult =
  | {
      readonly ok: true;
      readonly componentSha256: string;
      readonly component: WasmDecodedComponent;
      readonly coreModules: readonly WasmExtractedCoreModule[];
    }
  | WasmComponentDecodeFailure;

export type WasmComponentCoreModuleReport = {
  readonly path: string;
  readonly component_path: string;
  readonly core_module_index: number;
  readonly byte_offset: number;
  readonly byte_length: number;
  readonly sha256: string;
  readonly memory64: boolean;
  readonly import_count: number;
  readonly export_count: number;
  readonly defined_func_count: number;
  readonly validated: boolean;
};

export type WasmComponentValidateReport =
  | {
      readonly schema: "zerolang-wasm-component-validate-v1";
      readonly ok: true;
      readonly code: "valid";
      readonly component_sha256: string;
      readonly byte_length: number;
      readonly version: number;
      readonly layer: number;
      readonly section_count: number;
      readonly nested_component_count: number;
      readonly core_module_count: number;
      readonly core_instance_count: number;
      readonly component_instance_count: number;
      readonly alias_count: number;
      readonly canon_count: number;
      readonly imports: readonly {
        readonly name: string;
        readonly kind: string;
        readonly attributes: readonly WasmComponentNameAttribute[];
      }[];
      readonly exports: readonly {
        readonly name: string;
        readonly sort: string;
        readonly index: number;
        readonly attributes: readonly WasmComponentNameAttribute[];
      }[];
      readonly core_modules: readonly WasmComponentCoreModuleReport[];
      readonly core_instantiations: readonly {
        readonly component_path: string;
        readonly instance_index: number;
        readonly module_index: number;
        readonly args: readonly WasmComponentCoreInstantiationArg[];
      }[];
      readonly component_instantiations: readonly {
        readonly component_path: string;
        readonly instance_index: number;
        readonly component_index: number;
        readonly args: readonly { readonly name: string; readonly sort: string; readonly index: number }[];
      }[];
      readonly canons: readonly {
        readonly component_path: string;
        readonly kind: string;
      }[];
    }
  | {
      readonly schema: "zerolang-wasm-component-validate-v1";
      readonly ok: false;
      readonly code: string;
      readonly offset: number;
      readonly path: string;
      readonly bytesHex: string;
      readonly message: string;
      readonly nestedCode?: string;
    };

// ---------------------------------------------------------------------------
// Internal cursor, budget, and binary decoding primitives
// ---------------------------------------------------------------------------

type ReadOk<T> = { readonly ok: true; readonly value: T };
type ReadRes<T> = ReadOk<T> | WasmComponentDecodeFailure;

type ComponentBudget = {
  remainingSections: number;
  remainingItems: number;
  remainingCoreModules: number;
  remainingAggregateModuleBytes: number;
  readonly maxDepth: number;
  readonly allowSimd: boolean;
  readonly allowMemory64: boolean;
  readonly allowThreads: boolean;
  readonly features: WasmFeatureSet;
  readonly skipBytesHex: boolean;
};

type ComponentCursor = {
  readonly bytes: Uint8Array;
  pos: number;
  readonly end: number;
  readonly baseOffset: number;
  readonly path: string;
  readonly budget: ComponentBudget;
};

function toUint8Array(input: readonly number[] | Uint8Array): { ok: true; value: Uint8Array } | { ok: false; offset: number } {
  if (input instanceof Uint8Array) {
    return { ok: true, value: input };
  }
  const out = new Uint8Array(input.length);
  for (let i = 0; i < input.length; i++) {
    const b = input[i] as number;
    if (Number.isInteger(b) === false || b < 0 || b > 0xff) {
      return { ok: false, offset: i };
    }
    out[i] = b;
  }
  return { ok: true, value: out };
}

function sliceHex(bytes: Uint8Array, start: number, len: number): string {
  const safeStart = start < 0 ? 0 : start;
  const capped = len < 0 ? 0 : len > MAX_FAIL_HEX_BYTES ? MAX_FAIL_HEX_BYTES : len;
  const end = safeStart + capped > bytes.length ? bytes.length : safeStart + capped;
  let out = "";
  for (let i = safeStart; i < end; i++) {
    if (i > safeStart) out += " ";
    out += toHexByte(bytes[i] as number);
  }
  return out;
}

function failComp(
  bytes: Uint8Array,
  code: string,
  offset: number,
  path: string,
  message: string,
  spanLen: number = 1,
  nestedCode?: string,
): WasmComponentDecodeFailure {
  if (nestedCode !== undefined) {
    return {
      ok: false,
      code,
      offset,
      path,
      bytesHex: sliceHex(bytes, offset, spanLen),
      message,
      nestedCode,
    };
  }
  return {
    ok: false,
    code,
    offset,
    path,
    bytesHex: sliceHex(bytes, offset, spanLen),
    message,
  };
}

function failCur(
  cur: ComponentCursor,
  code: string,
  relOffset: number,
  message: string,
  spanLen: number = 1,
  nestedCode?: string,
): WasmComponentDecodeFailure {
  return failComp(cur.bytes, code, cur.baseOffset + relOffset, cur.path, message, spanLen, nestedCode);
}

function consumeItemBudget(cur: ComponentCursor, count: number, what: string): WasmComponentDecodeFailure | null {
  if (count < 0 || count > cur.budget.remainingItems) {
    return failCur(
      cur,
      "wasm-component-limit",
      cur.pos,
      `${what} (${String(count)}) exceeds component item budget (${String(WASM_COMPONENT_MAX_ITEMS)})`,
      0,
    );
  }
  cur.budget.remainingItems -= count;
  return null;
}

function readU8(cur: ComponentCursor): ReadRes<number> {
  if (cur.pos >= cur.end) {
    return failCur(cur, "wasm-truncated", cur.pos, `unexpected end of component input at offset ${String(cur.baseOffset + cur.pos)}`, 0);
  }
  const b = cur.bytes[cur.pos] as number;
  cur.pos += 1;
  return { ok: true, value: b };
}

function readU32(cur: ComponentCursor): ReadRes<number> {
  const start = cur.pos;
  let acc = 0;
  for (let i = 0; i < 5; i++) {
    if (cur.pos >= cur.end) {
      return failCur(cur, "leb128-truncated", start, `truncated u32 LEB128 at offset ${String(cur.baseOffset + start)}`, cur.pos - start);
    }
    const b = cur.bytes[cur.pos] as number;
    cur.pos += 1;
    if (i === 4) {
      if ((b & 0x80) !== 0 || b > 0x0f) {
        return failCur(cur, "leb128-overflow", start, `u32 LEB128 overflow at offset ${String(cur.baseOffset + start)}`, cur.pos - start);
      }
      acc = (acc | (b << 28)) >>> 0;
      return { ok: true, value: acc };
    }
    acc = (acc | ((b & 0x7f) << (i * 7))) >>> 0;
    if ((b & 0x80) === 0) {
      return { ok: true, value: acc };
    }
  }
  return failCur(cur, "leb128-overflow", start, `u32 LEB128 exceeds 5 bytes at offset ${String(cur.baseOffset + start)}`, 5);
}

/**
 * Decodes a 33-bit signed LEB128 used by component `valtype` (negative values are primitive
 * type opcodes `-1..-128`; non-negative values `0..0xffffffff` are type indices).
 */
function readS33(cur: ComponentCursor): ReadRes<number> {
  const start = cur.pos;
  let lo = 0;
  for (let i = 0; i < 5; i++) {
    if (cur.pos >= cur.end) {
      return failCur(cur, "leb128-truncated", start, `truncated s33 LEB128 at offset ${String(cur.baseOffset + start)}`, cur.pos - start);
    }
    const b = cur.bytes[cur.pos] as number;
    cur.pos += 1;
    if (i === 4) {
      if ((b & 0x80) !== 0) {
        return failCur(cur, "leb128-overflow", start, `s33 LEB128 exceeds 5 bytes at offset ${String(cur.baseOffset + start)}`, 5);
      }
      const signBit = (b & 0x10) !== 0;
      const upper = b & 0x60;
      if ((signBit && upper !== 0x60) || (!signBit && upper !== 0x00)) {
        return failCur(cur, "leb128-overflow", start, `s33 LEB128 5th byte sign bits invalid at offset ${String(cur.baseOffset + start)}`, 5);
      }
      if (signBit) {
        // Negative s33: exact signed integer in [-2^32, -1].
        const unsigned32 = (lo | ((b & 0x0f) << 28)) >>> 0;
        return { ok: true, value: unsigned32 - 0x100000000 };
      }
      const unsigned32 = (lo | ((b & 0x0f) << 28)) >>> 0;
      return { ok: true, value: unsigned32 };
    }
    lo = (lo | ((b & 0x7f) << (i * 7))) >>> 0;
    if ((b & 0x80) === 0) {
      const bits = (i + 1) * 7;
      const signMask = 1 << (bits - 1);
      if ((lo & signMask) !== 0) {
        const shift = 32 - bits;
        return { ok: true, value: (lo << shift) >> shift };
      }
      return { ok: true, value: lo >>> 0 };
    }
  }
  return failCur(cur, "leb128-overflow", start, `s33 LEB128 exceeds 5 bytes at offset ${String(cur.baseOffset + start)}`, 5);
}

function decodeStrictUtf8(bytes: Uint8Array, start: number, len: number): string | null {
  const end = start + len;
  let out = "";
  let i = start;
  while (i < end) {
    const b0 = bytes[i] as number;
    if (b0 < 0x80) {
      out += String.fromCharCode(b0);
      i += 1;
      continue;
    }
    if (b0 >= 0xc2 && b0 <= 0xdf) {
      if (i + 1 >= end) return null;
      const b1 = bytes[i + 1] as number;
      if ((b1 & 0xc0) !== 0x80) return null;
      const cp = ((b0 & 0x1f) << 6) | (b1 & 0x3f);
      out += String.fromCharCode(cp);
      i += 2;
      continue;
    }
    if (b0 >= 0xe0 && b0 <= 0xef) {
      if (i + 2 >= end) return null;
      const b1 = bytes[i + 1] as number;
      const b2 = bytes[i + 2] as number;
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80) return null;
      if (b0 === 0xe0 && b1 < 0xa0) return null;
      if (b0 === 0xed && b1 >= 0xa0) return null; // UTF-16 surrogate range
      const cp = ((b0 & 0x0f) << 12) | ((b1 & 0x3f) << 6) | (b2 & 0x3f);
      out += String.fromCharCode(cp);
      i += 3;
      continue;
    }
    if (b0 >= 0xf0 && b0 <= 0xf4) {
      if (i + 3 >= end) return null;
      const b1 = bytes[i + 1] as number;
      const b2 = bytes[i + 2] as number;
      const b3 = bytes[i + 3] as number;
      if ((b1 & 0xc0) !== 0x80 || (b2 & 0xc0) !== 0x80 || (b3 & 0xc0) !== 0x80) return null;
      if (b0 === 0xf0 && b1 < 0x90) return null;
      if (b0 === 0xf4 && b1 > 0x8f) return null;
      const cp = ((b0 & 0x07) << 18) | ((b1 & 0x3f) << 12) | ((b2 & 0x3f) << 6) | (b3 & 0x3f);
      const adj = cp - 0x10000;
      out += String.fromCharCode(0xd800 + (adj >> 10), 0xdc00 + (adj & 0x3ff));
      i += 4;
      continue;
    }
    return null;
  }
  return out;
}

function readUtf8Name(cur: ComponentCursor): ReadRes<string> {
  const start = cur.pos;
  const lenRes = readU32(cur);
  if (lenRes.ok === false) return lenRes;
  const len = lenRes.value;
  if (len > WASM_COMPONENT_MAX_NAME_BYTES) {
    return failCur(
      cur,
      "wasm-component-limit",
      start,
      `UTF-8 name (${String(len)} bytes) exceeds ${String(WASM_COMPONENT_MAX_NAME_BYTES)}-byte cap`,
      cur.pos - start,
    );
  }
  if (cur.pos + len > cur.end) {
    return failCur(
      cur,
      "wasm-truncated",
      start,
      `UTF-8 name of length ${String(len)} runs past end of input at offset ${String(cur.baseOffset + start)}`,
      cur.end - start,
    );
  }
  const str = decodeStrictUtf8(cur.bytes, cur.pos, len);
  if (str === null) {
    return failCur(cur, "wasm-bad-utf8", cur.pos, `malformed UTF-8 name at offset ${String(cur.baseOffset + cur.pos)}`, len);
  }
  cur.pos += len;
  return { ok: true, value: str };
}

/**
 * Checks whether a word segment is a valid Component Model kebab-case label segment:
 * ASCII letters/digits, starting with a letter, where all letters within a word are
 * uniformly lowercase or uniformly uppercase (rejects mixed case like `Foo`).
 */
function isValidKebabWord(word: string): boolean {
  if (word.length === 0) return false;
  const c0 = word.charCodeAt(0);
  const isLower0 = c0 >= 0x61 && c0 <= 0x7a;
  const isUpper0 = c0 >= 0x41 && c0 <= 0x5a;
  if (!isLower0 && !isUpper0) return false;
  for (let i = 1; i < word.length; i++) {
    const c = word.charCodeAt(i);
    const isDigit = c >= 0x30 && c <= 0x39;
    const isLower = c >= 0x61 && c <= 0x7a;
    const isUpper = c >= 0x41 && c <= 0x5a;
    if (isDigit) continue;
    if (isLower0 && isLower) continue;
    if (isUpper0 && isUpper) continue;
    return false;
  }
  return true;
}

function isValidKebabLabel(label: string): boolean {
  if (label.length === 0) return false;
  const parts = label.split("-");
  for (let i = 0; i < parts.length; i++) {
    if (!isValidKebabWord(parts[i] as string)) return false;
  }
  return true;
}

function isValidSemverTail(ver: string): boolean {
  if (ver.length === 0) return false;
  for (let i = 0; i < ver.length; i++) {
    const c = ver.charCodeAt(i);
    const ok =
      (c >= 0x30 && c <= 0x39) ||
      (c >= 0x61 && c <= 0x7a) ||
      (c >= 0x41 && c <= 0x5a) ||
      c === 0x2e ||
      c === 0x2d ||
      c === 0x2b;
    if (!ok) return false;
  }
  return true;
}

/**
 * Validates Component Model `<externname>` syntax:
 * - plain kebab-case label (`foo-bar`, `f1`, `HTTP`)
 * - resource-method / constructor / static / drop / get / set annotations
 *   (`[constructor]res`, `[method]res.op`, `[static]res.op`, `[resource-drop]res`, `[get]...`, `[set]...`)
 * - interface name (`ns:pkg/iface`, `ns:pkg/iface@0.2.0`, `ns:pkg/iface@1`, with optional nested pkg segments)
 */
function isValidComponentExternName(name: string): boolean {
  if (name.length === 0) return false;
  if (name.startsWith("[")) {
    const prefixes = [
      "[constructor]",
      "[method]",
      "[static]",
      "[resource-drop]",
      "[get]",
      "[set]",
      "[method][get]",
      "[method][set]",
      "[async]",
      "[async method]",
      "[async static]",
    ];
    for (let i = 0; i < prefixes.length; i++) {
      const p = prefixes[i] as string;
      if (!name.startsWith(p)) continue;
      const rest = name.slice(p.length);
      if (p === "[constructor]" || p === "[resource-drop]") {
        return isValidKebabLabel(rest);
      }
      const dot = rest.indexOf(".");
      if (dot > 0) {
        return isValidKebabLabel(rest.slice(0, dot)) && isValidKebabLabel(rest.slice(dot + 1));
      }
      if (p === "[get]" || p === "[set]" || p === "[async]") {
        return isValidKebabLabel(rest);
      }
      return false;
    }
    return false;
  }
  const colon = name.indexOf(":");
  if (colon >= 0) {
    // Interface name: ns(:pkg)+(/iface)+(@ver)?
    const at = name.indexOf("@");
    const core = at >= 0 ? name.slice(0, at) : name;
    if (at >= 0 && !isValidSemverTail(name.slice(at + 1))) return false;
    const slash = core.indexOf("/");
    if (slash <= 0) return false;
    const pkgPart = core.slice(0, slash);
    const ifacePart = core.slice(slash + 1);
    const pkgSegs = pkgPart.split(":");
    if (pkgSegs.length < 2) return false;
    for (let i = 0; i < pkgSegs.length; i++) {
      if (!isValidKebabLabel(pkgSegs[i] as string)) return false;
    }
    if (ifacePart.length === 0) return false;
    const ifaceSegs = ifacePart.split("/");
    for (let i = 0; i < ifaceSegs.length; i++) {
      if (!isValidKebabLabel(ifaceSegs[i] as string)) return false;
    }
    return true;
  }
  return isValidKebabLabel(name);
}

/** Strong uniqueness key per Component Model Text.md (case-folded ASCII kebab/extern key). */
function strongUniqueKey(name: string): string {
  return name.toLowerCase();
}

function readNameAttributes(cur: ComponentCursor): ReadRes<WasmComponentExternName> {
  const start = cur.pos;
  const tagRes = readU8(cur);
  if (tagRes.ok === false) return tagRes;
  const tag = tagRes.value;
  if (tag !== 0x00 && tag !== 0x01 && tag !== 0x02) {
    return failCur(
      cur,
      "wasm-component-invalid-encoding",
      start,
      `invalid leading byte (0x${toHexByte(tag)}) for component name attributes`,
      1,
    );
  }
  const nameStart = cur.pos;
  const nameRes = readUtf8Name(cur);
  if (nameRes.ok === false) return nameRes;
  const name = nameRes.value;
  if (!isValidComponentExternName(name)) {
    return failCur(
      cur,
      "wasm-component-invalid-name",
      nameStart,
      `"${name}" is not a valid component extern name`,
      cur.pos - nameStart,
    );
  }
  if (tag !== 0x02) {
    return { ok: true, value: { name, attributes: [] } };
  }
  const countRes = readU32(cur);
  if (countRes.ok === false) return countRes;
  const budgetErr = consumeItemBudget(cur, countRes.value, "name attribute count");
  if (budgetErr !== null) return budgetErr;
  const attrs: WasmComponentNameAttribute[] = [];
  let seenImplements = false;
  let seenVersionSuffix = false;
  let seenExternalId = false;
  for (let i = 0; i < countRes.value; i++) {
    const attrStart = cur.pos;
    const attrTagRes = readU8(cur);
    if (attrTagRes.ok === false) return attrTagRes;
    const attrTag = attrTagRes.value;
    const valRes = readUtf8Name(cur);
    if (valRes.ok === false) return valRes;
    if (attrTag === 0x00) {
      if (seenImplements) {
        return failCur(cur, "wasm-component-duplicate-attribute", attrStart, "duplicate 'implements' attribute on component name", 1);
      }
      seenImplements = true;
      attrs.push({ kind: "implements", value: valRes.value });
    } else if (attrTag === 0x01) {
      if (seenVersionSuffix) {
        return failCur(cur, "wasm-component-duplicate-attribute", attrStart, "duplicate 'version-suffix' attribute on component name", 1);
      }
      seenVersionSuffix = true;
      attrs.push({ kind: "version-suffix", value: valRes.value });
    } else if (attrTag === 0x02) {
      if (seenExternalId) {
        return failCur(cur, "wasm-component-duplicate-attribute", attrStart, "duplicate 'external-id' attribute on component name", 1);
      }
      seenExternalId = true;
      attrs.push({ kind: "external-id", value: valRes.value });
    } else {
      return failCur(
        cur,
        "wasm-component-invalid-encoding",
        attrStart,
        `invalid leading byte (0x${toHexByte(attrTag)}) for component name attribute`,
        1,
      );
    }
  }
  return { ok: true, value: { name, attributes: attrs } };
}

function componentSectionName(id: number): WasmComponentSectionName | null {
  switch (id) {
    case 0: return "custom";
    case 1: return "core:module";
    case 2: return "core:instance";
    case 3: return "core:type";
    case 4: return "component";
    case 5: return "instance";
    case 6: return "alias";
    case 7: return "type";
    case 8: return "canon";
    case 9: return "start";
    case 10: return "import";
    case 11: return "export";
    case 12: return "value";
    default: return null;
  }
}

function decodeCoreSortByte(b: number): WasmCoreSort | null {
  switch (b) {
    case 0x00: return "func";
    case 0x01: return "table";
    case 0x02: return "memory";
    case 0x03: return "global";
    case 0x04: return "tag";
    case 0x10: return "type";
    case 0x11: return "module";
    case 0x12: return "instance";
    default: return null;
  }
}

function readCoreSort(cur: ComponentCursor): ReadRes<WasmCoreSort> {
  const start = cur.pos;
  const bRes = readU8(cur);
  if (bRes.ok === false) return bRes;
  const s = decodeCoreSortByte(bRes.value);
  if (s === null) {
    return failCur(
      cur,
      "wasm-component-invalid-encoding",
      start,
      `invalid core sort byte 0x${toHexByte(bRes.value)}`,
      1,
    );
  }
  return { ok: true, value: s };
}

function readComponentSort(cur: ComponentCursor): ReadRes<WasmComponentSort> {
  const start = cur.pos;
  const bRes = readU8(cur);
  if (bRes.ok === false) return bRes;
  const b = bRes.value;
  if (b === 0x00) {
    const csRes = readCoreSort(cur);
    if (csRes.ok === false) return csRes;
    return { ok: true, value: { kind: "core", coreSort: csRes.value } };
  }
  if (b === 0x01) return { ok: true, value: { kind: "func" } };
  if (b === 0x02) return { ok: true, value: { kind: "value" } };
  if (b === 0x03) return { ok: true, value: { kind: "type" } };
  if (b === 0x04) return { ok: true, value: { kind: "component" } };
  if (b === 0x05) return { ok: true, value: { kind: "instance" } };
  return failCur(
    cur,
    "wasm-component-invalid-encoding",
    start,
    `invalid component sort byte 0x${toHexByte(b)}`,
    1,
  );
}

function formatComponentSort(sort: WasmComponentSort): string {
  return sort.kind === "core" ? `core:${sort.coreSort}` : sort.kind;
}

function componentSortsEqual(a: WasmComponentSort, b: WasmComponentSort): boolean {
  if (a.kind !== b.kind) return false;
  if (a.kind === "core" && b.kind === "core") return a.coreSort === b.coreSort;
  return true;
}

function isExportableComponentSort(sort: WasmComponentSort): boolean {
  if (sort.kind === "core") return sort.coreSort === "module";
  return true;
}

// ---------------------------------------------------------------------------
// Internal scope & type metadata for incremental validation
// ---------------------------------------------------------------------------

type CoreModulePortInfo = {
  readonly imports: readonly WasmCoreImportSummary[];
  readonly importMap: ReadonlyMap<string, WasmImportKind | "tag">;
  readonly exports: ReadonlyMap<string, WasmCoreSort>;
};

type CoreTypeEntry =
  | { readonly kind: "func" }
  | { readonly kind: "subtype" }
  | { readonly kind: "module"; readonly portInfo: CoreModulePortInfo };

type CoreInstanceEntry = {
  readonly exports: ReadonlyMap<string, WasmCoreSort>;
};

type ComponentTypeKind =
  | "prim"
  | "defval"
  | "resource"
  | "abstract-resource"
  | "func"
  | "component"
  | "instance";

type ComponentExportEntry = {
  readonly sort: WasmComponentSort;
  readonly typeEntry: ComponentTypeEntry | null;
  readonly coreModulePortInfo: CoreModulePortInfo | null;
  readonly instanceExports: ReadonlyMap<string, ComponentExportEntry> | null;
  readonly componentInterface: ComponentInterfaceInfo | null;
};

type ComponentInterfaceInfo = {
  readonly imports: ReadonlyMap<string, ComponentExportEntry>;
  readonly exports: ReadonlyMap<string, ComponentExportEntry>;
};

type ComponentTypeEntry = {
  readonly kind: ComponentTypeKind;
  readonly isResource: boolean;
  readonly isLocalResource: boolean;
  readonly containsBorrow: boolean;
  /** Minimum enclosing scope depth of any free resource referenced by this type, or -1 if resource-free. */
  readonly minFreeResourceDepth: number;
  readonly instanceExports: ReadonlyMap<string, ComponentExportEntry> | null;
  readonly componentInterface: ComponentInterfaceInfo | null;
};

type ComponentInstanceEntry = {
  readonly exports: ReadonlyMap<string, ComponentExportEntry>;
};

type ComponentEntityEntry = {
  readonly iface: ComponentInterfaceInfo;
};

type ComponentValueEntry = {
  consumed: boolean;
};

type ScopeKind = "component" | "component-type" | "instance-type" | "core-module-type";

type ValidationScope = {
  readonly kind: ScopeKind;
  readonly depth: number;
  readonly coreTypes: CoreTypeEntry[];
  readonly coreModules: CoreModulePortInfo[];
  readonly coreInstances: CoreInstanceEntry[];
  coreFuncCount: number;
  coreTableCount: number;
  coreMemoryCount: number;
  coreGlobalCount: number;
  coreTagCount: number;
  readonly types: ComponentTypeEntry[];
  readonly components: ComponentEntityEntry[];
  readonly instances: ComponentInstanceEntry[];
  funcCount: number;
  readonly values: ComponentValueEntry[];
};

function combineResourceDepth(a: number, b: number): number {
  if (a < 0) return b;
  if (b < 0) return a;
  return a < b ? a : b;
}

function makeEmptyScope(kind: ScopeKind, depth: number): ValidationScope {
  return {
    kind,
    depth,
    coreTypes: [],
    coreModules: [],
    coreInstances: [],
    coreFuncCount: 0,
    coreTableCount: 0,
    coreMemoryCount: 0,
    coreGlobalCount: 0,
    coreTagCount: 0,
    types: [],
    components: [],
    instances: [],
    funcCount: 0,
    values: [],
  };
}

function makeSimpleType(
  kind: ComponentTypeKind,
  opts: {
    readonly isResource?: boolean;
    readonly isLocalResource?: boolean;
    readonly containsBorrow?: boolean;
    readonly minFreeResourceDepth?: number;
    readonly instanceExports?: ReadonlyMap<string, ComponentExportEntry> | null;
    readonly componentInterface?: ComponentInterfaceInfo | null;
  } = {},
): ComponentTypeEntry {
  return {
    kind,
    isResource: opts.isResource ?? false,
    isLocalResource: opts.isLocalResource ?? false,
    containsBorrow: opts.containsBorrow ?? false,
    minFreeResourceDepth: opts.minFreeResourceDepth ?? -1,
    instanceExports: opts.instanceExports ?? null,
    componentInterface: opts.componentInterface ?? null,
  };
}

// ---------------------------------------------------------------------------
// Scope index-space helpers
// ---------------------------------------------------------------------------

function coreSortCount(scope: ValidationScope, sort: WasmCoreSort): number {
  switch (sort) {
    case "func": return scope.coreFuncCount;
    case "table": return scope.coreTableCount;
    case "memory": return scope.coreMemoryCount;
    case "global": return scope.coreGlobalCount;
    case "tag": return scope.coreTagCount;
    case "type": return scope.coreTypes.length;
    case "module": return scope.coreModules.length;
    case "instance": return scope.coreInstances.length;
  }
}

function componentSortCount(scope: ValidationScope, sort: WasmComponentSort): number {
  if (sort.kind === "core") return coreSortCount(scope, sort.coreSort);
  switch (sort.kind) {
    case "func": return scope.funcCount;
    case "value": return scope.values.length;
    case "type": return scope.types.length;
    case "component": return scope.components.length;
    case "instance": return scope.instances.length;
  }
}

function resolveExportEntryFromScope(scope: ValidationScope, sort: WasmComponentSort, idx: number): ComponentExportEntry {
  if (sort.kind === "core") {
    if (sort.coreSort === "module") {
      return {
        sort,
        typeEntry: null,
        coreModulePortInfo: scope.coreModules[idx] ?? null,
        instanceExports: null,
        componentInterface: null,
      };
    }
    return { sort, typeEntry: null, coreModulePortInfo: null, instanceExports: null, componentInterface: null };
  }
  if (sort.kind === "type") {
    return {
      sort,
      typeEntry: scope.types[idx] ?? null,
      coreModulePortInfo: null,
      instanceExports: null,
      componentInterface: null,
    };
  }
  if (sort.kind === "instance") {
    const inst = scope.instances[idx];
    return {
      sort,
      typeEntry: null,
      coreModulePortInfo: null,
      instanceExports: inst !== undefined ? inst.exports : null,
      componentInterface: null,
    };
  }
  if (sort.kind === "component") {
    const comp = scope.components[idx];
    return {
      sort,
      typeEntry: null,
      coreModulePortInfo: null,
      instanceExports: null,
      componentInterface: comp !== undefined ? comp.iface : null,
    };
  }
  return { sort, typeEntry: null, coreModulePortInfo: null, instanceExports: null, componentInterface: null };
}

function pushCoreSortPlaceholder(scope: ValidationScope, sort: WasmCoreSort): number {
  switch (sort) {
    case "func": {
      const idx = scope.coreFuncCount;
      scope.coreFuncCount += 1;
      return idx;
    }
    case "table": {
      const idx = scope.coreTableCount;
      scope.coreTableCount += 1;
      return idx;
    }
    case "memory": {
      const idx = scope.coreMemoryCount;
      scope.coreMemoryCount += 1;
      return idx;
    }
    case "global": {
      const idx = scope.coreGlobalCount;
      scope.coreGlobalCount += 1;
      return idx;
    }
    case "tag": {
      const idx = scope.coreTagCount;
      scope.coreTagCount += 1;
      return idx;
    }
    case "type": {
      const idx = scope.coreTypes.length;
      scope.coreTypes.push({ kind: "func" });
      return idx;
    }
    case "module": {
      const idx = scope.coreModules.length;
      scope.coreModules.push({
        imports: [],
        importMap: new Map<string, WasmImportKind | "tag">(),
        exports: new Map<string, WasmCoreSort>(),
      });
      return idx;
    }
    case "instance": {
      const idx = scope.coreInstances.length;
      scope.coreInstances.push({ exports: new Map<string, WasmCoreSort>() });
      return idx;
    }
  }
}

function pushComponentSortEntry(
  scope: ValidationScope,
  entry: ComponentExportEntry,
  valueAlreadyConsumed: boolean = false,
): number {
  const sort = entry.sort;
  if (sort.kind === "core") {
    if (sort.coreSort === "module" && entry.coreModulePortInfo !== null) {
      const idx = scope.coreModules.length;
      scope.coreModules.push(entry.coreModulePortInfo);
      return idx;
    }
    return pushCoreSortPlaceholder(scope, sort.coreSort);
  }
  switch (sort.kind) {
    case "func": {
      const idx = scope.funcCount;
      scope.funcCount += 1;
      return idx;
    }
    case "value": {
      const idx = scope.values.length;
      scope.values.push({ consumed: valueAlreadyConsumed });
      return idx;
    }
    case "type": {
      const idx = scope.types.length;
      scope.types.push(entry.typeEntry ?? makeSimpleType("defval"));
      return idx;
    }
    case "component": {
      const idx = scope.components.length;
      scope.components.push({
        iface: entry.componentInterface ?? {
          imports: new Map<string, ComponentExportEntry>(),
          exports: new Map<string, ComponentExportEntry>(),
        },
      });
      return idx;
    }
    case "instance": {
      const idx = scope.instances.length;
      scope.instances.push({
        exports: entry.instanceExports ?? new Map<string, ComponentExportEntry>(),
      });
      return idx;
    }
  }
}

// ---------------------------------------------------------------------------
// Core type & module-type decoding (Section 3 & core:moduletype decls)
// ---------------------------------------------------------------------------

function isValidCoreValType(b: number): boolean {
  return (
    b === 0x7f || // i32
    b === 0x7e || // i64
    b === 0x7d || // f32
    b === 0x7c || // f64
    b === 0x7b || // v128
    b === 0x70 || // funcref
    b === 0x6f    // externref
  );
}

function readCoreValType(cur: ComponentCursor): ReadRes<number> {
  const start = cur.pos;
  const bRes = readU8(cur);
  if (bRes.ok === false) return bRes;
  if (!isValidCoreValType(bRes.value)) {
    return failCur(
      cur,
      "wasm-component-invalid-encoding",
      start,
      `invalid core value type byte 0x${toHexByte(bRes.value)}`,
      1,
    );
  }
  return bRes;
}

function readCoreFuncTypeBody(cur: ComponentCursor): ReadRes<null> {
  const pCountRes = readU32(cur);
  if (pCountRes.ok === false) return pCountRes;
  const pErr = consumeItemBudget(cur, pCountRes.value, "core functype params");
  if (pErr !== null) return pErr;
  for (let i = 0; i < pCountRes.value; i++) {
    const vt = readCoreValType(cur);
    if (vt.ok === false) return vt;
  }
  const rCountRes = readU32(cur);
  if (rCountRes.ok === false) return rCountRes;
  const rErr = consumeItemBudget(cur, rCountRes.value, "core functype results");
  if (rErr !== null) return rErr;
  for (let i = 0; i < rCountRes.value; i++) {
    const vt = readCoreValType(cur);
    if (vt.ok === false) return vt;
  }
  return { ok: true, value: null };
}

function u64Gt(aLo: number, aHi: number, bLo: number, bHi: number): boolean {
  const ah = aHi >>> 0;
  const bh = bHi >>> 0;
  if (ah !== bh) return ah > bh;
  return (aLo >>> 0) > (bLo >>> 0);
}

function readCoreU64Leb(cur: ComponentCursor): ReadRes<{ readonly lo: number; readonly hi: number }> {
  const start = cur.pos;
  let lo = 0;
  let hi = 0;
  for (let i = 0; i < 10; i++) {
    if (cur.pos >= cur.end) {
      return failCur(cur, "leb128-truncated", start, `truncated u64 LEB128 at offset ${String(cur.baseOffset + start)}`, cur.pos - start);
    }
    const b = cur.bytes[cur.pos] as number;
    cur.pos += 1;
    if (i < 4) {
      lo = (lo | ((b & 0x7f) << (i * 7))) >>> 0;
    } else if (i === 4) {
      lo = (lo | ((b & 0x0f) << 28)) >>> 0;
      hi = ((b & 0x70) >>> 4) >>> 0;
    } else if (i < 9) {
      hi = (hi | ((b & 0x7f) << ((i - 5) * 7 + 3))) >>> 0;
    } else {
      if ((b & 0x80) !== 0 || b > 0x01) {
        return failCur(cur, "leb128-overflow", start, `u64 LEB128 overflow at offset ${String(cur.baseOffset + start)}`, cur.pos - start);
      }
      hi = (hi | ((b & 0x01) << 31)) >>> 0;
      return { ok: true, value: { lo, hi } };
    }
    if ((b & 0x80) === 0) {
      return { ok: true, value: { lo, hi } };
    }
  }
  return failCur(cur, "leb128-overflow", start, `u64 LEB128 exceeds 10 bytes at offset ${String(cur.baseOffset + start)}`, 10);
}

function readCoreLimits(cur: ComponentCursor, isMemory: boolean): ReadRes<null> {
  const start = cur.pos;
  const flagRes = readU8(cur);
  if (flagRes.ok === false) return flagRes;
  const flag = flagRes.value;
  if (isMemory) {
    // 0x00 min, 0x01 min+max, 0x03 shared min+max, 0x04 mem64 min, 0x05 mem64 min+max, 0x07 shared mem64 min+max
    if (flag !== 0x00 && flag !== 0x01 && flag !== 0x03 && flag !== 0x04 && flag !== 0x05 && flag !== 0x07) {
      return failCur(cur, "wasm-invalid-limits", start, `invalid core memory limits flag 0x${toHexByte(flag)}`, 1);
    }
    const is64 = (flag & 0x04) !== 0;
    const hasMax = (flag & 0x01) !== 0;
    if (is64) {
      const minRes = readCoreU64Leb(cur);
      if (minRes.ok === false) return minRes;
      if (u64Gt(minRes.value.lo, minRes.value.hi, WASM64_SPEC_MAX_PAGES_LO, WASM64_SPEC_MAX_PAGES_HI)) {
        return failCur(cur, "wasm-invalid-limits", start, "core memory64 minimum page limit exceeds WebAssembly specification maximum", cur.pos - start);
      }
      if (hasMax) {
        const maxRes = readCoreU64Leb(cur);
        if (maxRes.ok === false) return maxRes;
        if (u64Gt(maxRes.value.lo, maxRes.value.hi, WASM64_SPEC_MAX_PAGES_LO, WASM64_SPEC_MAX_PAGES_HI)) {
          return failCur(cur, "wasm-invalid-limits", start, "core memory64 maximum page limit exceeds WebAssembly specification maximum", cur.pos - start);
        }
        if (u64Gt(minRes.value.lo, minRes.value.hi, maxRes.value.lo, maxRes.value.hi)) {
          return failCur(cur, "wasm-invalid-limits", start, "core memory64 minimum page limit exceeds maximum page limit", cur.pos - start);
        }
      }
      return { ok: true, value: null };
    }
    const minRes = readU32(cur);
    if (minRes.ok === false) return minRes;
    if (minRes.value > WASM_SPEC_MAX_PAGES) {
      return failCur(
        cur,
        "wasm-invalid-limits",
        start,
        `core memory minimum (${String(minRes.value)} pages) exceeds WebAssembly 32-bit maximum (${String(WASM_SPEC_MAX_PAGES)})`,
        cur.pos - start,
      );
    }
    if (hasMax) {
      const maxRes = readU32(cur);
      if (maxRes.ok === false) return maxRes;
      if (maxRes.value > WASM_SPEC_MAX_PAGES) {
        return failCur(
          cur,
          "wasm-invalid-limits",
          start,
          `core memory maximum (${String(maxRes.value)} pages) exceeds WebAssembly 32-bit maximum (${String(WASM_SPEC_MAX_PAGES)})`,
          cur.pos - start,
        );
      }
      if (minRes.value > maxRes.value) {
        return failCur(
          cur,
          "wasm-invalid-limits",
          start,
          `core memory minimum (${String(minRes.value)}) exceeds maximum (${String(maxRes.value)})`,
          cur.pos - start,
        );
      }
    }
    return { ok: true, value: null };
  }
  // Table limits: 0x00 min, 0x01 min+max
  if (flag !== 0x00 && flag !== 0x01) {
    return failCur(cur, "wasm-invalid-limits", start, `invalid core table limits flag 0x${toHexByte(flag)}`, 1);
  }
  const minRes = readU32(cur);
  if (minRes.ok === false) return minRes;
  if (flag === 0x01) {
    const maxRes = readU32(cur);
    if (maxRes.ok === false) return maxRes;
    if (minRes.value > maxRes.value) {
      return failCur(
        cur,
        "wasm-invalid-limits",
        start,
        `core table minimum (${String(minRes.value)}) exceeds maximum (${String(maxRes.value)})`,
        cur.pos - start,
      );
    }
  }
  return { ok: true, value: null };
}

function readCoreExternType(
  cur: ComponentCursor,
  localScope: ValidationScope,
): ReadRes<WasmImportKind | "tag"> {
  const start = cur.pos;
  const tagRes = readU8(cur);
  if (tagRes.ok === false) return tagRes;
  const tag = tagRes.value;
  if (tag === 0x00) {
    const idxStart = cur.pos;
    const idxRes = readU32(cur);
    if (idxRes.ok === false) return idxRes;
    if (idxRes.value >= localScope.coreTypes.length) {
      return failCur(
        cur,
        "wasm-component-index-oob",
        idxStart,
        `core type index ${String(idxRes.value)} out of bounds (${String(localScope.coreTypes.length)} defined)`,
        cur.pos - idxStart,
      );
    }
    return { ok: true, value: "func" };
  }
  if (tag === 0x01) {
    const elemStart = cur.pos;
    const elemRes = readU8(cur);
    if (elemRes.ok === false) return elemRes;
    if (elemRes.value !== 0x70 && elemRes.value !== 0x6f) {
      return failCur(cur, "wasm-component-invalid-encoding", elemStart, `invalid core table element type 0x${toHexByte(elemRes.value)}`, 1);
    }
    const limRes = readCoreLimits(cur, false);
    if (limRes.ok === false) return limRes;
    return { ok: true, value: "table" };
  }
  if (tag === 0x02) {
    const limRes = readCoreLimits(cur, true);
    if (limRes.ok === false) return limRes;
    return { ok: true, value: "memory" };
  }
  if (tag === 0x03) {
    const vtRes = readCoreValType(cur);
    if (vtRes.ok === false) return vtRes;
    const mutStart = cur.pos;
    const mutRes = readU8(cur);
    if (mutRes.ok === false) return mutRes;
    if (mutRes.value !== 0x00 && mutRes.value !== 0x01) {
      return failCur(cur, "wasm-component-invalid-encoding", mutStart, `invalid core global mutability 0x${toHexByte(mutRes.value)}`, 1);
    }
    return { ok: true, value: "global" };
  }
  if (tag === 0x04) {
    const attrStart = cur.pos;
    const attrRes = readU8(cur);
    if (attrRes.ok === false) return attrRes;
    if (attrRes.value !== 0x00) {
      return failCur(cur, "wasm-component-invalid-encoding", attrStart, `invalid core tag attribute 0x${toHexByte(attrRes.value)}`, 1);
    }
    const idxStart = cur.pos;
    const idxRes = readU32(cur);
    if (idxRes.ok === false) return idxRes;
    if (idxRes.value >= localScope.coreTypes.length) {
      return failCur(
        cur,
        "wasm-component-index-oob",
        idxStart,
        `core tag type index ${String(idxRes.value)} out of bounds`,
        cur.pos - idxStart,
      );
    }
    return { ok: true, value: "tag" };
  }
  return failCur(cur, "wasm-component-invalid-encoding", start, `invalid core externtype tag 0x${toHexByte(tag)}`, 1);
}

/**
 * Decodes a Core WebAssembly `core:rectype` / `core:comptype` inside a `core:moduletype`
 * (where `0x50` is a non-final `sub` and `0x00` is NOT allowed) or inside a top-level
 * `core:deftype` (where `0x50` is `core:moduletype` and `0x00 0x50` is a non-final `sub`).
 */
function readCoreSubTypeBody(cur: ComponentCursor, localScope: ValidationScope): ReadRes<CoreTypeEntry> {
  const supCountRes = readU32(cur);
  if (supCountRes.ok === false) return supCountRes;
  const supErr = consumeItemBudget(cur, supCountRes.value, "core subtype supertypes");
  if (supErr !== null) return supErr;
  for (let i = 0; i < supCountRes.value; i++) {
    const supStart = cur.pos;
    const supIdxRes = readU32(cur);
    if (supIdxRes.ok === false) return supIdxRes;
    if (supIdxRes.value >= localScope.coreTypes.length) {
      return failCur(
        cur,
        "wasm-component-index-oob",
        supStart,
        `core subtype supertype index ${String(supIdxRes.value)} out of bounds`,
        cur.pos - supStart,
      );
    }
  }
  const compStart = cur.pos;
  const compTagRes = readU8(cur);
  if (compTagRes.ok === false) return compTagRes;
  if (compTagRes.value !== 0x60) {
    return failCur(
      cur,
      "wasm-component-invalid-encoding",
      compStart,
      `unsupported core composite type tag 0x${toHexByte(compTagRes.value)} (expected 0x60 functype)`,
      1,
    );
  }
  const fnRes = readCoreFuncTypeBody(cur);
  if (fnRes.ok === false) return fnRes;
  return { ok: true, value: { kind: "subtype" } };
}

function readCoreTypeDef(
  cur: ComponentCursor,
  scopeStack: readonly ValidationScope[],
  typeDepth: number,
): ReadRes<CoreTypeEntry> {
  if (typeDepth > WASM_COMPONENT_MAX_TYPE_DEPTH) {
    return failCur(
      cur,
      "wasm-component-limit",
      cur.pos,
      `type nesting depth exceeds ${String(WASM_COMPONENT_MAX_TYPE_DEPTH)}`,
      0,
    );
  }
  const currentScope = scopeStack[scopeStack.length - 1] as ValidationScope;
  const start = cur.pos;
  const tagRes = readU8(cur);
  if (tagRes.ok === false) return tagRes;
  const tag = tagRes.value;

  if (tag === 0x60) {
    const fnRes = readCoreFuncTypeBody(cur);
    if (fnRes.ok === false) return fnRes;
    return { ok: true, value: { kind: "func" } };
  }
  if (tag === 0x00) {
    // Disambiguated non-final core:subtype (`0x00 0x50 ...`) per Binary.md.
    const nextStart = cur.pos;
    const nextRes = readU8(cur);
    if (nextRes.ok === false) return nextRes;
    if (nextRes.value !== 0x50) {
      return failCur(
        cur,
        "wasm-component-invalid-encoding",
        nextStart,
        `expected 0x50 after 0x00 core subtype prefix, got 0x${toHexByte(nextRes.value)}`,
        1,
      );
    }
    return readCoreSubTypeBody(cur, currentScope);
  }
  if (tag === 0x4f) {
    // Final core:subtype
    return readCoreSubTypeBody(cur, currentScope);
  }
  if (tag === 0x50) {
    // core:moduletype ::= 0x50 vec(<core:moduledecl>)
    const declCountRes = readU32(cur);
    if (declCountRes.ok === false) return declCountRes;
    const declErr = consumeItemBudget(cur, declCountRes.value, "core module type decls");
    if (declErr !== null) return declErr;

    const modScope = makeEmptyScope("core-module-type", scopeStack.length);
    const nestedStack = scopeStack.concat([modScope]);
    const imports: WasmCoreImportSummary[] = [];
    const importMap = new Map<string, WasmImportKind | "tag">();
    const exports = new Map<string, WasmCoreSort>();

    for (let i = 0; i < declCountRes.value; i++) {
      const declStart = cur.pos;
      const declTagRes = readU8(cur);
      if (declTagRes.ok === false) return declTagRes;
      const declTag = declTagRes.value;

      if (declTag === 0x00) {
        // core:import
        const modNameRes = readUtf8Name(cur);
        if (modNameRes.ok === false) return modNameRes;
        const fieldNameRes = readUtf8Name(cur);
        if (fieldNameRes.ok === false) return fieldNameRes;
        const extRes = readCoreExternType(cur, modScope);
        if (extRes.ok === false) return extRes;
        imports.push({ module: modNameRes.value, name: fieldNameRes.value, kind: extRes.value });
        importMap.set(`${modNameRes.value}\0${fieldNameRes.value}`, extRes.value);
      } else if (declTag === 0x01) {
        // core:rectype inside core:moduletype: bare 0x50 is sub, 0x60 is func, 0x4f is final sub; 0x00 is invalid!
        const rtStart = cur.pos;
        const rtTagRes = readU8(cur);
        if (rtTagRes.ok === false) return rtTagRes;
        const rtTag = rtTagRes.value;
        if (rtTag === 0x60) {
          const fnRes = readCoreFuncTypeBody(cur);
          if (fnRes.ok === false) return fnRes;
          modScope.coreTypes.push({ kind: "func" });
        } else if (rtTag === 0x50 || rtTag === 0x4f) {
          const subRes = readCoreSubTypeBody(cur, modScope);
          if (subRes.ok === false) return subRes;
          modScope.coreTypes.push(subRes.value);
        } else {
          return failCur(
            cur,
            "wasm-component-invalid-encoding",
            rtStart,
            `invalid leading byte (0x${toHexByte(rtTag)}) for core:rectype inside core:moduletype`,
            1,
          );
        }
      } else if (declTag === 0x02) {
        // core:alias ::= 0x10 0x01 ct:<u32> idx:<u32>
        const sortStart = cur.pos;
        const sortRes = readU8(cur);
        if (sortRes.ok === false) return sortRes;
        if (sortRes.value !== 0x10) {
          return failCur(
            cur,
            "wasm-component-invalid-alias",
            sortStart,
            `invalid core:alias sort byte 0x${toHexByte(sortRes.value)} (expected 0x10 type)`,
            1,
          );
        }
        const targetStart = cur.pos;
        const targetRes = readU8(cur);
        if (targetRes.ok === false) return targetRes;
        if (targetRes.value !== 0x01) {
          return failCur(
            cur,
            "wasm-component-invalid-alias",
            targetStart,
            `invalid core:alias target byte 0x${toHexByte(targetRes.value)} (expected 0x01 outer)`,
            1,
          );
        }
        const ctStart = cur.pos;
        const ctRes = readU32(cur);
        if (ctRes.ok === false) return ctRes;
        const idxStart = cur.pos;
        const idxRes = readU32(cur);
        if (idxRes.ok === false) return idxRes;
        const targetDepth = nestedStack.length - 1 - ctRes.value;
        if (targetDepth < 0 || targetDepth >= nestedStack.length) {
          return failCur(
            cur,
            "wasm-component-invalid-alias",
            ctStart,
            `core:alias outer count ${String(ctRes.value)} exceeds enclosing scope depth (${String(nestedStack.length - 1)})`,
            cur.pos - ctStart,
          );
        }
        const targetScope = nestedStack[targetDepth] as ValidationScope;
        if (idxRes.value >= targetScope.coreTypes.length) {
          return failCur(
            cur,
            "wasm-component-index-oob",
            idxStart,
            `core:alias target core type index ${String(idxRes.value)} out of bounds`,
            cur.pos - idxStart,
          );
        }
        const aliased = targetScope.coreTypes[idxRes.value] as CoreTypeEntry;
        if (aliased.kind === "module") {
          return failCur(
            cur,
            "wasm-component-invalid-alias",
            idxStart,
            "core:moduletype may not outer-alias another core:moduletype",
            cur.pos - idxStart,
          );
        }
        modScope.coreTypes.push(aliased);
      } else if (declTag === 0x03) {
        // core:exportdecl ::= n:<core:name> t:<core:externtype>
        const nameStart = cur.pos;
        const expNameRes = readUtf8Name(cur);
        if (expNameRes.ok === false) return expNameRes;
        const extRes = readCoreExternType(cur, modScope);
        if (extRes.ok === false) return extRes;
        if (exports.has(expNameRes.value)) {
          return failCur(
            cur,
            "wasm-component-duplicate-name",
            nameStart,
            `duplicate export "${expNameRes.value}" in core:moduletype`,
            1,
          );
        }
        exports.set(expNameRes.value, extRes.value);
      } else {
        return failCur(
          cur,
          "wasm-component-invalid-encoding",
          declStart,
          `invalid leading byte (0x${toHexByte(declTag)}) for core:moduledecl`,
          1,
        );
      }
    }
    return { ok: true, value: { kind: "module", portInfo: { imports, importMap, exports } } };
  }

  return failCur(
    cur,
    "wasm-component-invalid-encoding",
    start,
    `invalid leading byte (0x${toHexByte(tag)}) for core:type`,
    1,
  );
}

// ---------------------------------------------------------------------------
// Component type decoding (Section 7, componenttype, instancetype, externtype)
// ---------------------------------------------------------------------------

function isPrimValTypeNegative(v: number): boolean {
  // SLEB128 negative values for primvaltype:
  // 0x7f (-1) bool .. 0x73 (-13) string
  return v >= -13 && v <= -1;
}

type ValTypeInfo = {
  readonly containsBorrow: boolean;
  readonly minFreeResourceDepth: number;
};

function readComponentValType(cur: ComponentCursor, scope: ValidationScope): ReadRes<ValTypeInfo> {
  const start = cur.pos;
  const sRes = readS33(cur);
  if (sRes.ok === false) return sRes;
  const v = sRes.value;
  if (v < 0) {
    if (isPrimValTypeNegative(v)) {
      return { ok: true, value: { containsBorrow: false, minFreeResourceDepth: -1 } };
    }
    if (v === -28) {
      // 0x64 error-context (gated async/concurrency feature)
      return failCur(
        cur,
        "wasm-component-unsupported-feature",
        start,
        "error-context value type (0x64) is outside the supported MVP Component Model subset",
        cur.pos - start,
      );
    }
    return failCur(
      cur,
      "wasm-component-invalid-encoding",
      start,
      `invalid component primitive value type (${String(v)})`,
      cur.pos - start,
    );
  }
  // Non-negative typeidx
  if (v >= scope.types.length) {
    return failCur(
      cur,
      "wasm-component-index-oob",
      start,
      `component value type index ${String(v)} out of bounds (${String(scope.types.length)} defined)`,
      cur.pos - start,
    );
  }
  const entry = scope.types[v] as ComponentTypeEntry;
  if (entry.kind !== "prim" && entry.kind !== "defval") {
    return failCur(
      cur,
      "wasm-component-type-mismatch",
      start,
      `type index ${String(v)} (${entry.kind}) is not a value type`,
      cur.pos - start,
    );
  }
  return {
    ok: true,
    value: {
      containsBorrow: entry.containsBorrow,
      minFreeResourceDepth: entry.minFreeResourceDepth,
    },
  };
}

function readOptionalValType(cur: ComponentCursor, scope: ValidationScope): ReadRes<ValTypeInfo | null> {
  const start = cur.pos;
  const flagRes = readU8(cur);
  if (flagRes.ok === false) return flagRes;
  if (flagRes.value === 0x00) return { ok: true, value: null };
  if (flagRes.value === 0x01) return readComponentValType(cur, scope);
  return failCur(cur, "wasm-component-invalid-encoding", start, `invalid optional flag byte 0x${toHexByte(flagRes.value)}`, 1);
}

function readLabelLit(cur: ComponentCursor): ReadRes<string> {
  const start = cur.pos;
  const nameRes = readUtf8Name(cur);
  if (nameRes.ok === false) return nameRes;
  if (!isValidKebabLabel(nameRes.value)) {
    return failCur(
      cur,
      "wasm-component-invalid-name",
      start,
      `"${nameRes.value}" is not a valid component kebab-case label`,
      cur.pos - start,
    );
  }
  return nameRes;
}

function readExternType(
  cur: ComponentCursor,
  scope: ValidationScope,
): ReadRes<{
  readonly summary: WasmComponentExternTypeSummary;
  readonly exportEntry: ComponentExportEntry;
  readonly containsBorrowInValue: boolean;
  readonly minFreeResourceDepth: number;
}> {
  const start = cur.pos;
  const tagRes = readU8(cur);
  if (tagRes.ok === false) return tagRes;
  const tag = tagRes.value;

  if (tag === 0x00) {
    const subStart = cur.pos;
    const subRes = readU8(cur);
    if (subRes.ok === false) return subRes;
    if (subRes.value !== 0x11) {
      return failCur(
        cur,
        "wasm-component-invalid-encoding",
        subStart,
        `invalid leading byte (0x${toHexByte(subRes.value)}) for core externtype (expected 0x11 core module)`,
        1,
      );
    }
    const idxStart = cur.pos;
    const idxRes = readU32(cur);
    if (idxRes.ok === false) return idxRes;
    if (idxRes.value >= scope.coreTypes.length) {
      return failCur(
        cur,
        "wasm-component-index-oob",
        idxStart,
        `core module type index ${String(idxRes.value)} out of bounds`,
        cur.pos - idxStart,
      );
    }
    const ct = scope.coreTypes[idxRes.value] as CoreTypeEntry;
    if (ct.kind !== "module") {
      return failCur(
        cur,
        "wasm-component-type-mismatch",
        idxStart,
        `core type index ${String(idxRes.value)} is not a core module type`,
        cur.pos - idxStart,
      );
    }
    return {
      ok: true,
      value: {
        summary: { kind: "core-module", coreTypeIndex: idxRes.value },
        exportEntry: {
          sort: { kind: "core", coreSort: "module" },
          typeEntry: null,
          coreModulePortInfo: ct.portInfo,
          instanceExports: null,
          componentInterface: null,
        },
        containsBorrowInValue: false,
        minFreeResourceDepth: -1,
      },
    };
  }

  if (tag === 0x01) {
    // func (type i)
    const idxStart = cur.pos;
    const idxRes = readU32(cur);
    if (idxRes.ok === false) return idxRes;
    if (idxRes.value >= scope.types.length) {
      return failCur(cur, "wasm-component-index-oob", idxStart, `func type index ${String(idxRes.value)} out of bounds`, cur.pos - idxStart);
    }
    const te = scope.types[idxRes.value] as ComponentTypeEntry;
    if (te.kind !== "func") {
      return failCur(cur, "wasm-component-type-mismatch", idxStart, `type index ${String(idxRes.value)} is not a func type`, cur.pos - idxStart);
    }
    return {
      ok: true,
      value: {
        summary: { kind: "func", typeIndex: idxRes.value },
        exportEntry: {
          sort: { kind: "func" },
          typeEntry: te,
          coreModulePortInfo: null,
          instanceExports: null,
          componentInterface: null,
        },
        containsBorrowInValue: false,
        minFreeResourceDepth: te.minFreeResourceDepth,
      },
    };
  }

  if (tag === 0x02) {
    // value bound
    const bStart = cur.pos;
    const bTagRes = readU8(cur);
    if (bTagRes.ok === false) return bTagRes;
    if (bTagRes.value === 0x00) {
      const idxStart = cur.pos;
      const idxRes = readU32(cur);
      if (idxRes.ok === false) return idxRes;
      if (idxRes.value >= scope.values.length) {
        return failCur(cur, "wasm-component-index-oob", idxStart, `value index ${String(idxRes.value)} out of bounds`, cur.pos - idxStart);
      }
      return {
        ok: true,
        value: {
          summary: { kind: "value", boundKind: "eq" },
          exportEntry: {
            sort: { kind: "value" },
            typeEntry: null,
            coreModulePortInfo: null,
            instanceExports: null,
            componentInterface: null,
          },
          containsBorrowInValue: false,
          minFreeResourceDepth: -1,
        },
      };
    }
    if (bTagRes.value === 0x01) {
      const vtRes = readComponentValType(cur, scope);
      if (vtRes.ok === false) return vtRes;
      return {
        ok: true,
        value: {
          summary: { kind: "value", boundKind: "valtype" },
          exportEntry: {
            sort: { kind: "value" },
            typeEntry: null,
            coreModulePortInfo: null,
            instanceExports: null,
            componentInterface: null,
          },
          containsBorrowInValue: vtRes.value.containsBorrow,
          minFreeResourceDepth: vtRes.value.minFreeResourceDepth,
        },
      };
    }
    return failCur(cur, "wasm-component-invalid-encoding", bStart, `invalid valuebound tag 0x${toHexByte(bTagRes.value)}`, 1);
  }

  if (tag === 0x03) {
    // type bound
    const bStart = cur.pos;
    const bTagRes = readU8(cur);
    if (bTagRes.ok === false) return bTagRes;
    if (bTagRes.value === 0x00) {
      const idxStart = cur.pos;
      const idxRes = readU32(cur);
      if (idxRes.ok === false) return idxRes;
      if (idxRes.value >= scope.types.length) {
        return failCur(cur, "wasm-component-index-oob", idxStart, `typebound eq index ${String(idxRes.value)} out of bounds`, cur.pos - idxStart);
      }
      const target = scope.types[idxRes.value] as ComponentTypeEntry;
      return {
        ok: true,
        value: {
          summary: { kind: "type", boundKind: "eq", eqTypeIndex: idxRes.value },
          exportEntry: {
            sort: { kind: "type" },
            typeEntry: target,
            coreModulePortInfo: null,
            instanceExports: null,
            componentInterface: null,
          },
          containsBorrowInValue: false,
          minFreeResourceDepth: target.minFreeResourceDepth,
        },
      };
    }
    if (bTagRes.value === 0x01) {
      // (sub resource): fresh abstract resource type bound at `scope.depth`
      const freshRes = makeSimpleType("abstract-resource", {
        isResource: true,
        isLocalResource: false,
        minFreeResourceDepth: scope.depth,
      });
      return {
        ok: true,
        value: {
          summary: { kind: "type", boundKind: "sub-resource", eqTypeIndex: null },
          exportEntry: {
            sort: { kind: "type" },
            typeEntry: freshRes,
            coreModulePortInfo: null,
            instanceExports: null,
            componentInterface: null,
          },
          containsBorrowInValue: false,
          minFreeResourceDepth: scope.depth,
        },
      };
    }
    return failCur(cur, "wasm-component-invalid-encoding", bStart, `invalid typebound tag 0x${toHexByte(bTagRes.value)}`, 1);
  }

  if (tag === 0x04) {
    // component (type i)
    const idxStart = cur.pos;
    const idxRes = readU32(cur);
    if (idxRes.ok === false) return idxRes;
    if (idxRes.value >= scope.types.length) {
      return failCur(cur, "wasm-component-index-oob", idxStart, `component type index ${String(idxRes.value)} out of bounds`, cur.pos - idxStart);
    }
    const te = scope.types[idxRes.value] as ComponentTypeEntry;
    if (te.kind !== "component") {
      return failCur(cur, "wasm-component-type-mismatch", idxStart, `type index ${String(idxRes.value)} is not a component type`, cur.pos - idxStart);
    }
    return {
      ok: true,
      value: {
        summary: { kind: "component", typeIndex: idxRes.value },
        exportEntry: {
          sort: { kind: "component" },
          typeEntry: te,
          coreModulePortInfo: null,
          instanceExports: null,
          componentInterface: te.componentInterface,
        },
        containsBorrowInValue: false,
        minFreeResourceDepth: te.minFreeResourceDepth,
      },
    };
  }

  if (tag === 0x05) {
    // instance (type i)
    const idxStart = cur.pos;
    const idxRes = readU32(cur);
    if (idxRes.ok === false) return idxRes;
    if (idxRes.value >= scope.types.length) {
      return failCur(cur, "wasm-component-index-oob", idxStart, `instance type index ${String(idxRes.value)} out of bounds`, cur.pos - idxStart);
    }
    const te = scope.types[idxRes.value] as ComponentTypeEntry;
    if (te.kind !== "instance") {
      return failCur(cur, "wasm-component-type-mismatch", idxStart, `type index ${String(idxRes.value)} is not an instance type`, cur.pos - idxStart);
    }
    return {
      ok: true,
      value: {
        summary: { kind: "instance", typeIndex: idxRes.value },
        exportEntry: {
          sort: { kind: "instance" },
          typeEntry: te,
          coreModulePortInfo: null,
          instanceExports: te.instanceExports,
          componentInterface: null,
        },
        containsBorrowInValue: false,
        minFreeResourceDepth: te.minFreeResourceDepth,
      },
    };
  }

  return failCur(cur, "wasm-component-invalid-encoding", start, `invalid externtype tag 0x${toHexByte(tag)}`, 1);
}

function readAliasEntry(
  cur: ComponentCursor,
  scopeStack: readonly ValidationScope[],
  inTypeDecl: boolean,
): ReadRes<WasmComponentAlias> {
  const currentScope = scopeStack[scopeStack.length - 1] as ValidationScope;
  const aliasStart = cur.pos;
  const sortRes = readComponentSort(cur);
  if (sortRes.ok === false) return sortRes;
  const sort = sortRes.value;

  const targetStart = cur.pos;
  const targetRes = readU8(cur);
  if (targetRes.ok === false) return targetRes;
  const target = targetRes.value;

  if (target === 0x00) {
    // export alias: s:<sort> 0x00 i:<instanceidx> n:<name>
    if (inTypeDecl) {
      if (sort.kind !== "instance" && sort.kind !== "type") {
        return failCur(
          cur,
          "wasm-component-invalid-alias",
          aliasStart,
          `export alias inside type declarator may only alias instance or type sorts (got ${formatComponentSort(sort)})`,
          1,
        );
      }
    } else if (!isExportableComponentSort(sort)) {
      return failCur(
        cur,
        "wasm-component-invalid-alias",
        aliasStart,
        `component instance export alias cannot target sort ${formatComponentSort(sort)}`,
        1,
      );
    }
    const instStart = cur.pos;
    const instIdxRes = readU32(cur);
    if (instIdxRes.ok === false) return instIdxRes;
    const instIdx = instIdxRes.value;
    if (instIdx >= currentScope.instances.length) {
      return failCur(
        cur,
        "wasm-component-index-oob",
        instStart,
        `component instance index ${String(instIdx)} out of bounds (${String(currentScope.instances.length)} defined)`,
        cur.pos - instStart,
      );
    }
    const nameStart = cur.pos;
    const nameRes = readUtf8Name(cur);
    if (nameRes.ok === false) return nameRes;
    const inst = currentScope.instances[instIdx] as ComponentInstanceEntry;
    const exp = inst.exports.get(nameRes.value);
    if (exp === undefined) {
      return failCur(
        cur,
        "wasm-component-missing-export",
        nameStart,
        `component instance ${String(instIdx)} has no export named "${nameRes.value}"`,
        cur.pos - nameStart,
      );
    }
    if (!componentSortsEqual(exp.sort, sort)) {
      return failCur(
        cur,
        "wasm-component-sort-mismatch",
        aliasStart,
        `export "${nameRes.value}" of instance ${String(instIdx)} has sort ${formatComponentSort(exp.sort)}, expected ${formatComponentSort(sort)}`,
        1,
      );
    }
    const assigned = pushComponentSortEntry(currentScope, exp);
    return {
      ok: true,
      value: {
        kind: "export",
        sort,
        instanceIndex: instIdx,
        name: nameRes.value,
        targetIndex: assigned,
      },
    };
  }

  if (target === 0x01) {
    // core export alias: 0x00 cs:<core:sort> 0x01 i:<core:instanceidx> n:<core:name>
    if (inTypeDecl) {
      return failCur(
        cur,
        "wasm-component-invalid-alias",
        targetStart,
        "core export alias is not permitted inside component or instance type declarators",
        1,
      );
    }
    if (sort.kind !== "core") {
      return failCur(
        cur,
        "wasm-component-invalid-alias",
        aliasStart,
        `core export alias requires a core sort, got ${formatComponentSort(sort)}`,
        1,
      );
    }
    const instStart = cur.pos;
    const instIdxRes = readU32(cur);
    if (instIdxRes.ok === false) return instIdxRes;
    const instIdx = instIdxRes.value;
    if (instIdx >= currentScope.coreInstances.length) {
      return failCur(
        cur,
        "wasm-component-index-oob",
        instStart,
        `core instance index ${String(instIdx)} out of bounds (${String(currentScope.coreInstances.length)} defined)`,
        cur.pos - instStart,
      );
    }
    const nameStart = cur.pos;
    const nameRes = readUtf8Name(cur);
    if (nameRes.ok === false) return nameRes;
    const inst = currentScope.coreInstances[instIdx] as CoreInstanceEntry;
    const expSort = inst.exports.get(nameRes.value);
    if (expSort === undefined) {
      return failCur(
        cur,
        "wasm-component-missing-export",
        nameStart,
        `core instance ${String(instIdx)} has no export named "${nameRes.value}"`,
        cur.pos - nameStart,
      );
    }
    if (expSort !== sort.coreSort) {
      return failCur(
        cur,
        "wasm-component-sort-mismatch",
        aliasStart,
        `core export "${nameRes.value}" of core instance ${String(instIdx)} has sort ${expSort}, expected ${sort.coreSort}`,
        1,
      );
    }
    const assigned = pushCoreSortPlaceholder(currentScope, sort.coreSort);
    return {
      ok: true,
      value: {
        kind: "core-export",
        coreSort: sort.coreSort,
        coreInstanceIndex: instIdx,
        name: nameRes.value,
        targetIndex: assigned,
      },
    };
  }

  if (target === 0x02) {
    // outer alias: s:<sort> 0x02 ct:<u32> idx:<u32>
    const isOuterCoreType = sort.kind === "core" && sort.coreSort === "type";
    const isOuterCoreModule = sort.kind === "core" && sort.coreSort === "module";
    const isOuterType = sort.kind === "type";
    const isOuterComponent = sort.kind === "component";
    const allowed = inTypeDecl
      ? isOuterCoreType || isOuterType
      : isOuterCoreType || isOuterCoreModule || isOuterType || isOuterComponent;
    if (!allowed) {
      return failCur(
        cur,
        "wasm-component-invalid-alias",
        aliasStart,
        `sort ${formatComponentSort(sort)} is not valid for an outer alias`,
        1,
      );
    }
    const ctStart = cur.pos;
    const ctRes = readU32(cur);
    if (ctRes.ok === false) return ctRes;
    const ct = ctRes.value;
    const idxStart = cur.pos;
    const idxRes = readU32(cur);
    if (idxRes.ok === false) return idxRes;
    const idx = idxRes.value;

    const targetDepth = scopeStack.length - 1 - ct;
    if (targetDepth < 0 || targetDepth >= scopeStack.length) {
      return failCur(
        cur,
        "wasm-component-invalid-alias",
        ctStart,
        `outer alias count ${String(ct)} exceeds enclosing scope depth (${String(scopeStack.length - 1)})`,
        cur.pos - ctStart,
      );
    }
    const targetScope = scopeStack[targetDepth] as ValidationScope;
    const maxIdx = componentSortCount(targetScope, sort);
    if (idx >= maxIdx) {
      return failCur(
        cur,
        "wasm-component-index-oob",
        idxStart,
        `outer alias index ${String(idx)} out of bounds for ${formatComponentSort(sort)} (${String(maxIdx)} defined)`,
        cur.pos - idxStart,
      );
    }

    if (isOuterType) {
      const targetType = targetScope.types[idx] as ComponentTypeEntry;
      // Binary.md: if s is `type` and at least one of the `ct` scopes crossed (starting with current,
      // stopping before target) is a component definition or component type, target type may not
      // transitively refer to a resource type.
      if (targetType.minFreeResourceDepth >= 0) {
        let crossesComponentBoundary = false;
        for (let d = scopeStack.length - 1; d > targetDepth; d--) {
          const k = (scopeStack[d] as ValidationScope).kind;
          if (k === "component" || k === "component-type") {
            crossesComponentBoundary = true;
            break;
          }
        }
        if (crossesComponentBoundary) {
          return failCur(
            cur,
            "wasm-component-resource-escape",
            idxStart,
            "outer alias of a type referencing a resource cannot cross a component boundary",
            cur.pos - idxStart,
          );
        }
      }
      const assigned = currentScope.types.length;
      currentScope.types.push(targetType);
      return {
        ok: true,
        value: { kind: "outer", sort, count: ct, index: idx, targetIndex: assigned },
      };
    }

    if (isOuterCoreType) {
      const assigned = currentScope.coreTypes.length;
      currentScope.coreTypes.push(targetScope.coreTypes[idx] as CoreTypeEntry);
      return {
        ok: true,
        value: { kind: "outer", sort, count: ct, index: idx, targetIndex: assigned },
      };
    }

    if (isOuterCoreModule) {
      const assigned = currentScope.coreModules.length;
      currentScope.coreModules.push(targetScope.coreModules[idx] as CoreModulePortInfo);
      return {
        ok: true,
        value: { kind: "outer", sort, count: ct, index: idx, targetIndex: assigned },
      };
    }

    // isOuterComponent
    const assigned = currentScope.components.length;
    currentScope.components.push(targetScope.components[idx] as ComponentEntityEntry);
    return {
      ok: true,
      value: { kind: "outer", sort, count: ct, index: idx, targetIndex: assigned },
    };
  }

  return failCur(
    cur,
    "wasm-component-invalid-encoding",
    targetStart,
    `invalid leading byte (0x${toHexByte(target)}) for component alias target`,
    1,
  );
}

function readComponentTypeDef(
  cur: ComponentCursor,
  scopeStack: readonly ValidationScope[],
  typeDepth: number,
  inTypeDecl: boolean,
): ReadRes<ComponentTypeEntry> {
  if (typeDepth > WASM_COMPONENT_MAX_TYPE_DEPTH) {
    return failCur(
      cur,
      "wasm-component-limit",
      cur.pos,
      `component type nesting depth exceeds ${String(WASM_COMPONENT_MAX_TYPE_DEPTH)}`,
      0,
    );
  }
  const currentScope = scopeStack[scopeStack.length - 1] as ValidationScope;
  const start = cur.pos;
  const tagRes = readU8(cur);
  if (tagRes.ok === false) return tagRes;
  const tag = tagRes.value;

  // Primitive value types: 0x7f (bool) .. 0x73 (string)
  if (tag >= 0x73 && tag <= 0x7f) {
    return { ok: true, value: makeSimpleType("prim") };
  }

  // Record: 0x72 vec(<labelvaltype>), non-empty, strongly unique labels
  if (tag === 0x72) {
    const countRes = readU32(cur);
    if (countRes.ok === false) return countRes;
    if (countRes.value === 0) {
      return failCur(cur, "wasm-component-invalid-type", start, "record type must have at least one field", 1);
    }
    const err = consumeItemBudget(cur, countRes.value, "record fields");
    if (err !== null) return err;
    const seen = new Set<string>();
    let hasBorrow = false;
    let minResDepth = -1;
    for (let i = 0; i < countRes.value; i++) {
      const lStart = cur.pos;
      const lblRes = readLabelLit(cur);
      if (lblRes.ok === false) return lblRes;
      const key = strongUniqueKey(lblRes.value);
      if (seen.has(key)) {
        return failCur(cur, "wasm-component-duplicate-name", lStart, `duplicate record field "${lblRes.value}"`, 1);
      }
      seen.add(key);
      const vtRes = readComponentValType(cur, currentScope);
      if (vtRes.ok === false) return vtRes;
      if (vtRes.value.containsBorrow) hasBorrow = true;
      minResDepth = combineResourceDepth(minResDepth, vtRes.value.minFreeResourceDepth);
    }
    return { ok: true, value: makeSimpleType("defval", { containsBorrow: hasBorrow, minFreeResourceDepth: minResDepth }) };
  }

  // Variant: 0x71 vec(<case>), non-empty, strongly unique labels, trailing 0x00 byte per case
  if (tag === 0x71) {
    const countRes = readU32(cur);
    if (countRes.ok === false) return countRes;
    if (countRes.value === 0) {
      return failCur(cur, "wasm-component-invalid-type", start, "variant type must have at least one case", 1);
    }
    const err = consumeItemBudget(cur, countRes.value, "variant cases");
    if (err !== null) return err;
    const seen = new Set<string>();
    let hasBorrow = false;
    let minResDepth = -1;
    for (let i = 0; i < countRes.value; i++) {
      const lStart = cur.pos;
      const lblRes = readLabelLit(cur);
      if (lblRes.ok === false) return lblRes;
      const key = strongUniqueKey(lblRes.value);
      if (seen.has(key)) {
        return failCur(cur, "wasm-component-duplicate-name", lStart, `duplicate variant case "${lblRes.value}"`, 1);
      }
      seen.add(key);
      const payloadRes = readOptionalValType(cur, currentScope);
      if (payloadRes.ok === false) return payloadRes;
      if (payloadRes.value !== null) {
        if (payloadRes.value.containsBorrow) hasBorrow = true;
        minResDepth = combineResourceDepth(minResDepth, payloadRes.value.minFreeResourceDepth);
      }
      const zeroStart = cur.pos;
      const zeroRes = readU8(cur);
      if (zeroRes.ok === false) return zeroRes;
      if (zeroRes.value !== 0x00) {
        return failCur(
          cur,
          "wasm-component-invalid-encoding",
          zeroStart,
          `variant case immediate must be 0x00, got 0x${toHexByte(zeroRes.value)}`,
          1,
        );
      }
    }
    return { ok: true, value: makeSimpleType("defval", { containsBorrow: hasBorrow, minFreeResourceDepth: minResDepth }) };
  }

  // List: 0x70 <valtype>
  if (tag === 0x70) {
    const vtRes = readComponentValType(cur, currentScope);
    if (vtRes.ok === false) return vtRes;
    return {
      ok: true,
      value: makeSimpleType("defval", {
        containsBorrow: vtRes.value.containsBorrow,
        minFreeResourceDepth: vtRes.value.minFreeResourceDepth,
      }),
    };
  }

  // Fixed-size list: 0x67 <valtype> len:<u32> (len > 0)
  if (tag === 0x67) {
    const vtRes = readComponentValType(cur, currentScope);
    if (vtRes.ok === false) return vtRes;
    const lenStart = cur.pos;
    const lenRes = readU32(cur);
    if (lenRes.ok === false) return lenRes;
    if (lenRes.value === 0) {
      return failCur(cur, "wasm-component-invalid-type", lenStart, "fixed-length list must have length > 0", cur.pos - lenStart);
    }
    return {
      ok: true,
      value: makeSimpleType("defval", {
        containsBorrow: vtRes.value.containsBorrow,
        minFreeResourceDepth: vtRes.value.minFreeResourceDepth,
      }),
    };
  }

  // Tuple: 0x6f vec(<valtype>), non-empty
  if (tag === 0x6f) {
    const countRes = readU32(cur);
    if (countRes.ok === false) return countRes;
    if (countRes.value === 0) {
      return failCur(cur, "wasm-component-invalid-type", start, "tuple type must have at least one element", 1);
    }
    const err = consumeItemBudget(cur, countRes.value, "tuple elements");
    if (err !== null) return err;
    let hasBorrow = false;
    let minResDepth = -1;
    for (let i = 0; i < countRes.value; i++) {
      const vtRes = readComponentValType(cur, currentScope);
      if (vtRes.ok === false) return vtRes;
      if (vtRes.value.containsBorrow) hasBorrow = true;
      minResDepth = combineResourceDepth(minResDepth, vtRes.value.minFreeResourceDepth);
    }
    return { ok: true, value: makeSimpleType("defval", { containsBorrow: hasBorrow, minFreeResourceDepth: minResDepth }) };
  }

  // Flags: 0x6e vec(<labellit>), 1 <= count <= 32, strongly unique
  if (tag === 0x6e) {
    const countRes = readU32(cur);
    if (countRes.ok === false) return countRes;
    if (countRes.value === 0) {
      return failCur(cur, "wasm-component-invalid-type", start, "flags type must have at least one flag", 1);
    }
    if (countRes.value > 32) {
      return failCur(cur, "wasm-component-invalid-type", start, `flags type cannot have more than 32 flags (got ${String(countRes.value)})`, 1);
    }
    const seen = new Set<string>();
    for (let i = 0; i < countRes.value; i++) {
      const lStart = cur.pos;
      const lblRes = readLabelLit(cur);
      if (lblRes.ok === false) return lblRes;
      const key = strongUniqueKey(lblRes.value);
      if (seen.has(key)) {
        return failCur(cur, "wasm-component-duplicate-name", lStart, `duplicate flags label "${lblRes.value}"`, 1);
      }
      seen.add(key);
    }
    return { ok: true, value: makeSimpleType("defval") };
  }

  // Enum: 0x6d vec(<labellit>), non-empty, strongly unique
  if (tag === 0x6d) {
    const countRes = readU32(cur);
    if (countRes.ok === false) return countRes;
    if (countRes.value === 0) {
      return failCur(cur, "wasm-component-invalid-type", start, "enum type must have at least one case", 1);
    }
    const err = consumeItemBudget(cur, countRes.value, "enum cases");
    if (err !== null) return err;
    const seen = new Set<string>();
    for (let i = 0; i < countRes.value; i++) {
      const lStart = cur.pos;
      const lblRes = readLabelLit(cur);
      if (lblRes.ok === false) return lblRes;
      const key = strongUniqueKey(lblRes.value);
      if (seen.has(key)) {
        return failCur(cur, "wasm-component-duplicate-name", lStart, `duplicate enum label "${lblRes.value}"`, 1);
      }
      seen.add(key);
    }
    return { ok: true, value: makeSimpleType("defval") };
  }

  // Option: 0x6b <valtype>
  if (tag === 0x6b) {
    const vtRes = readComponentValType(cur, currentScope);
    if (vtRes.ok === false) return vtRes;
    return {
      ok: true,
      value: makeSimpleType("defval", {
        containsBorrow: vtRes.value.containsBorrow,
        minFreeResourceDepth: vtRes.value.minFreeResourceDepth,
      }),
    };
  }

  // Result: 0x6a <valtype>? <valtype>?
  if (tag === 0x6a) {
    const okRes = readOptionalValType(cur, currentScope);
    if (okRes.ok === false) return okRes;
    const errRes = readOptionalValType(cur, currentScope);
    if (errRes.ok === false) return errRes;
    const hasBorrow =
      (okRes.value !== null && okRes.value.containsBorrow) ||
      (errRes.value !== null && errRes.value.containsBorrow);
    let minResDepth = -1;
    if (okRes.value !== null) minResDepth = combineResourceDepth(minResDepth, okRes.value.minFreeResourceDepth);
    if (errRes.value !== null) minResDepth = combineResourceDepth(minResDepth, errRes.value.minFreeResourceDepth);
    return { ok: true, value: makeSimpleType("defval", { containsBorrow: hasBorrow, minFreeResourceDepth: minResDepth }) };
  }

  // Own (0x69) / Borrow (0x68): <typeidx> referring to a resource type
  if (tag === 0x69 || tag === 0x68) {
    const idxStart = cur.pos;
    const idxRes = readU32(cur);
    if (idxRes.ok === false) return idxRes;
    if (idxRes.value >= currentScope.types.length) {
      return failCur(
        cur,
        "wasm-component-index-oob",
        idxStart,
        `${tag === 0x69 ? "own" : "borrow"} resource type index ${String(idxRes.value)} out of bounds`,
        cur.pos - idxStart,
      );
    }
    const target = currentScope.types[idxRes.value] as ComponentTypeEntry;
    if (!target.isResource) {
      return failCur(
        cur,
        "wasm-component-type-mismatch",
        idxStart,
        `type index ${String(idxRes.value)} is not a resource type`,
        cur.pos - idxStart,
      );
    }
    return {
      ok: true,
      value: makeSimpleType("defval", {
        containsBorrow: tag === 0x68,
        minFreeResourceDepth: target.minFreeResourceDepth,
      }),
    };
  }

  // Gated async/concurrency types fail closed explicitly
  if (tag === 0x66 || tag === 0x65 || tag === 0x64 || tag === 0x43) {
    return failCur(
      cur,
      "wasm-component-unsupported-feature",
      start,
      `async/concurrency component type tag 0x${toHexByte(tag)} is outside the supported MVP Component Model subset`,
      1,
    );
  }

  // Resource type: 0x3f t:<core:valtype> f?:<core:funcidx>?
  if (tag === 0x3f) {
    if (inTypeDecl) {
      return failCur(
        cur,
        "wasm-component-invalid-type",
        start,
        "resource types can only be defined inside a concrete component, not a component or instance type",
        1,
      );
    }
    const repStart = cur.pos;
    const repRes = readU8(cur);
    if (repRes.ok === false) return repRes;
    if (repRes.value !== 0x7f) {
      return failCur(
        cur,
        "wasm-component-invalid-type",
        repStart,
        `resource representation must be i32 (0x7f), got 0x${toHexByte(repRes.value)}`,
        1,
      );
    }
    const dtorFlagStart = cur.pos;
    const dtorFlagRes = readU8(cur);
    if (dtorFlagRes.ok === false) return dtorFlagRes;
    if (dtorFlagRes.value !== 0x00 && dtorFlagRes.value !== 0x01) {
      return failCur(
        cur,
        "wasm-component-invalid-encoding",
        dtorFlagStart,
        `invalid resource destructor presence byte 0x${toHexByte(dtorFlagRes.value)}`,
        1,
      );
    }
    if (dtorFlagRes.value === 0x01) {
      const fnStart = cur.pos;
      const fnIdxRes = readU32(cur);
      if (fnIdxRes.ok === false) return fnIdxRes;
      if (fnIdxRes.value >= currentScope.coreFuncCount) {
        return failCur(
          cur,
          "wasm-component-index-oob",
          fnStart,
          `resource destructor core func index ${String(fnIdxRes.value)} out of bounds (${String(currentScope.coreFuncCount)} defined)`,
          cur.pos - fnStart,
        );
      }
    }
    return {
      ok: true,
      value: makeSimpleType("resource", {
        isResource: true,
        isLocalResource: true,
        minFreeResourceDepth: currentScope.depth,
      }),
    };
  }

  // Function type: 0x40 paramlist resultlist
  if (tag === 0x40) {
    const pCountRes = readU32(cur);
    if (pCountRes.ok === false) return pCountRes;
    const pErr = consumeItemBudget(cur, pCountRes.value, "component functype params");
    if (pErr !== null) return pErr;
    const seen = new Set<string>();
    let minResDepth = -1;
    for (let i = 0; i < pCountRes.value; i++) {
      const lStart = cur.pos;
      const lblRes = readLabelLit(cur);
      if (lblRes.ok === false) return lblRes;
      const key = strongUniqueKey(lblRes.value);
      if (seen.has(key)) {
        return failCur(cur, "wasm-component-duplicate-name", lStart, `duplicate function parameter "${lblRes.value}"`, 1);
      }
      seen.add(key);
      const vtRes = readComponentValType(cur, currentScope);
      if (vtRes.ok === false) return vtRes;
      minResDepth = combineResourceDepth(minResDepth, vtRes.value.minFreeResourceDepth);
    }
    const rTagStart = cur.pos;
    const rTagRes = readU8(cur);
    if (rTagRes.ok === false) return rTagRes;
    if (rTagRes.value === 0x00) {
      const rvStart = cur.pos;
      const rvRes = readComponentValType(cur, currentScope);
      if (rvRes.ok === false) return rvRes;
      if (rvRes.value.containsBorrow) {
        return failCur(
          cur,
          "wasm-component-invalid-type",
          rvStart,
          "component function result type may not transitively contain a borrow handle",
          cur.pos - rvStart,
        );
      }
      minResDepth = combineResourceDepth(minResDepth, rvRes.value.minFreeResourceDepth);
    } else if (rTagRes.value === 0x01) {
      const zStart = cur.pos;
      const zRes = readU8(cur);
      if (zRes.ok === false) return zRes;
      if (zRes.value !== 0x00) {
        return failCur(
          cur,
          "wasm-component-invalid-encoding",
          zStart,
          `expected 0x00 after 0x01 empty resultlist, got 0x${toHexByte(zRes.value)}`,
          1,
        );
      }
    } else {
      return failCur(
        cur,
        "wasm-component-invalid-encoding",
        rTagStart,
        `invalid leading byte (0x${toHexByte(rTagRes.value)}) for component function resultlist`,
        1,
      );
    }
    return { ok: true, value: makeSimpleType("func", { minFreeResourceDepth: minResDepth }) };
  }

  // Component type (0x41) and Instance type (0x42)
  if (tag === 0x41 || tag === 0x42) {
    const isComponentType = tag === 0x41;
    const declCountRes = readU32(cur);
    if (declCountRes.ok === false) return declCountRes;
    const dErr = consumeItemBudget(cur, declCountRes.value, isComponentType ? "componenttype decls" : "instancetype decls");
    if (dErr !== null) return dErr;

    const childScope = makeEmptyScope(isComponentType ? "component-type" : "instance-type", scopeStack.length);
    const nestedStack = scopeStack.concat([childScope]);
    const imports = new Map<string, ComponentExportEntry>();
    const importKeys = new Set<string>();
    const exports = new Map<string, ComponentExportEntry>();
    const exportKeys = new Set<string>();
    let freeResDepth = -1;

    for (let i = 0; i < declCountRes.value; i++) {
      const declStart = cur.pos;
      const declTagRes = readU8(cur);
      if (declTagRes.ok === false) return declTagRes;
      const declTag = declTagRes.value;

      if (declTag === 0x00) {
        // core:type
        const ctRes = readCoreTypeDef(cur, nestedStack, typeDepth + 1);
        if (ctRes.ok === false) return ctRes;
        childScope.coreTypes.push(ctRes.value);
      } else if (declTag === 0x01) {
        // component type
        const tRes = readComponentTypeDef(cur, nestedStack, typeDepth + 1, true);
        if (tRes.ok === false) return tRes;
        childScope.types.push(tRes.value);
      } else if (declTag === 0x02) {
        // alias declarator
        const aRes = readAliasEntry(cur, nestedStack, true);
        if (aRes.ok === false) return aRes;
      } else if (declTag === 0x03 && isComponentType) {
        // importdecl (componenttype only)
        const nameStart = cur.pos;
        const naRes = readNameAttributes(cur);
        if (naRes.ok === false) return naRes;
        const key = strongUniqueKey(naRes.value.name);
        if (importKeys.has(key)) {
          return failCur(cur, "wasm-component-duplicate-name", nameStart, `duplicate import "${naRes.value.name}" in componenttype`, 1);
        }
        importKeys.add(key);
        const etRes = readExternType(cur, childScope);
        if (etRes.ok === false) return etRes;
        if (etRes.value.minFreeResourceDepth >= 0 && etRes.value.minFreeResourceDepth < childScope.depth) {
          freeResDepth = combineResourceDepth(freeResDepth, etRes.value.minFreeResourceDepth);
        }
        imports.set(naRes.value.name, etRes.value.exportEntry);
        pushComponentSortEntry(childScope, etRes.value.exportEntry);
      } else if (declTag === 0x04) {
        // exportdecl
        const nameStart = cur.pos;
        const naRes = readNameAttributes(cur);
        if (naRes.ok === false) return naRes;
        const key = strongUniqueKey(naRes.value.name);
        if (exportKeys.has(key)) {
          return failCur(
            cur,
            "wasm-component-duplicate-name",
            nameStart,
            `duplicate export "${naRes.value.name}" in ${isComponentType ? "componenttype" : "instancetype"}`,
            1,
          );
        }
        exportKeys.add(key);
        const etRes = readExternType(cur, childScope);
        if (etRes.ok === false) return etRes;
        if (etRes.value.containsBorrowInValue) {
          return failCur(
            cur,
            "wasm-component-invalid-type",
            nameStart,
            `exported value "${naRes.value.name}" may not transitively contain a borrow handle`,
            1,
          );
        }
        if (etRes.value.minFreeResourceDepth >= 0 && etRes.value.minFreeResourceDepth < childScope.depth) {
          freeResDepth = combineResourceDepth(freeResDepth, etRes.value.minFreeResourceDepth);
        }
        exports.set(naRes.value.name, etRes.value.exportEntry);
        // Binary.md: exportdecl introduces a new index (used by subsequent type defs and aliases)
        pushComponentSortEntry(childScope, etRes.value.exportEntry);
      } else {
        return failCur(
          cur,
          "wasm-component-invalid-encoding",
          declStart,
          `invalid leading byte (0x${toHexByte(declTag)}) for ${isComponentType ? "componenttype" : "instancetype"} declaration`,
          1,
        );
      }
    }

    if (isComponentType) {
      return {
        ok: true,
        value: makeSimpleType("component", {
          minFreeResourceDepth: freeResDepth,
          componentInterface: { imports, exports },
        }),
      };
    }
    return {
      ok: true,
      value: makeSimpleType("instance", {
        minFreeResourceDepth: freeResDepth,
        instanceExports: exports,
      }),
    };
  }

  return failCur(
    cur,
    "wasm-component-invalid-encoding",
    start,
    `invalid leading byte (0x${toHexByte(tag)}) for component defined type`,
    1,
  );
}

// ---------------------------------------------------------------------------
// Canonical definitions (Section 8)
// ---------------------------------------------------------------------------

function readCanonOpts(
  cur: ComponentCursor,
  scope: ValidationScope,
  allowPostReturn: boolean,
): ReadRes<readonly WasmComponentCanonOpt[]> {
  const countRes = readU32(cur);
  if (countRes.ok === false) return countRes;
  const err = consumeItemBudget(cur, countRes.value, "canon options");
  if (err !== null) return err;
  const out: WasmComponentCanonOpt[] = [];
  let seenEncoding = false;
  let seenMemory = false;
  let seenRealloc = false;
  let seenPostReturn = false;

  for (let i = 0; i < countRes.value; i++) {
    const optStart = cur.pos;
    const tagRes = readU8(cur);
    if (tagRes.ok === false) return tagRes;
    const tag = tagRes.value;

    if (tag === 0x00 || tag === 0x01 || tag === 0x02) {
      if (seenEncoding) {
        return failCur(cur, "wasm-component-invalid-canon", optStart, "duplicate string-encoding canonical option", 1);
      }
      seenEncoding = true;
      const encoding: "utf8" | "utf16" | "latin1+utf16" =
        tag === 0x00 ? "utf8" : tag === 0x01 ? "utf16" : "latin1+utf16";
      out.push({ kind: "string-encoding", encoding });
    } else if (tag === 0x03) {
      if (seenMemory) {
        return failCur(cur, "wasm-component-invalid-canon", optStart, "duplicate memory canonical option", 1);
      }
      seenMemory = true;
      const idxStart = cur.pos;
      const idxRes = readU32(cur);
      if (idxRes.ok === false) return idxRes;
      if (idxRes.value >= scope.coreMemoryCount) {
        return failCur(
          cur,
          "wasm-component-index-oob",
          idxStart,
          `canon option core memory index ${String(idxRes.value)} out of bounds (${String(scope.coreMemoryCount)} defined)`,
          cur.pos - idxStart,
        );
      }
      out.push({ kind: "memory", coreMemoryIndex: idxRes.value });
    } else if (tag === 0x04) {
      if (seenRealloc) {
        return failCur(cur, "wasm-component-invalid-canon", optStart, "duplicate realloc canonical option", 1);
      }
      seenRealloc = true;
      const idxStart = cur.pos;
      const idxRes = readU32(cur);
      if (idxRes.ok === false) return idxRes;
      if (idxRes.value >= scope.coreFuncCount) {
        return failCur(
          cur,
          "wasm-component-index-oob",
          idxStart,
          `canon option realloc core func index ${String(idxRes.value)} out of bounds`,
          cur.pos - idxStart,
        );
      }
      out.push({ kind: "realloc", coreFuncIndex: idxRes.value });
    } else if (tag === 0x05) {
      if (!allowPostReturn) {
        return failCur(cur, "wasm-component-invalid-canon", optStart, "post-return canonical option is only valid on canon lift", 1);
      }
      if (seenPostReturn) {
        return failCur(cur, "wasm-component-invalid-canon", optStart, "duplicate post-return canonical option", 1);
      }
      seenPostReturn = true;
      const idxStart = cur.pos;
      const idxRes = readU32(cur);
      if (idxRes.ok === false) return idxRes;
      if (idxRes.value >= scope.coreFuncCount) {
        return failCur(
          cur,
          "wasm-component-index-oob",
          idxStart,
          `canon option post-return core func index ${String(idxRes.value)} out of bounds`,
          cur.pos - idxStart,
        );
      }
      out.push({ kind: "post-return", coreFuncIndex: idxRes.value });
    } else if (tag === 0x06 || tag === 0x07) {
      return failCur(
        cur,
        "wasm-component-unsupported-feature",
        optStart,
        `async canonical option 0x${toHexByte(tag)} is outside the supported MVP Component Model subset`,
        1,
      );
    } else {
      return failCur(
        cur,
        "wasm-component-invalid-encoding",
        optStart,
        `invalid leading byte (0x${toHexByte(tag)}) for canonical option`,
        1,
      );
    }
  }
  return { ok: true, value: out };
}

function readCanonEntry(cur: ComponentCursor, scope: ValidationScope): ReadRes<WasmComponentCanon> {
  const start = cur.pos;
  const tagRes = readU8(cur);
  if (tagRes.ok === false) return tagRes;
  const tag = tagRes.value;

  if (tag === 0x00) {
    // canon lift: 0x00 0x00 f:<core:funcidx> opts:<opts> ft:<typeidx>
    const subStart = cur.pos;
    const subRes = readU8(cur);
    if (subRes.ok === false) return subRes;
    if (subRes.value !== 0x00) {
      return failCur(
        cur,
        "wasm-component-invalid-encoding",
        subStart,
        `invalid leading byte (0x${toHexByte(subRes.value)}) for canonical function lift (expected 0x00)`,
        1,
      );
    }
    const fnStart = cur.pos;
    const fnIdxRes = readU32(cur);
    if (fnIdxRes.ok === false) return fnIdxRes;
    if (fnIdxRes.value >= scope.coreFuncCount) {
      return failCur(
        cur,
        "wasm-component-index-oob",
        fnStart,
        `canon lift core func index ${String(fnIdxRes.value)} out of bounds (${String(scope.coreFuncCount)} defined)`,
        cur.pos - fnStart,
      );
    }
    const optsRes = readCanonOpts(cur, scope, true);
    if (optsRes.ok === false) return optsRes;
    const tyStart = cur.pos;
    const tyIdxRes = readU32(cur);
    if (tyIdxRes.ok === false) return tyIdxRes;
    if (tyIdxRes.value >= scope.types.length) {
      return failCur(
        cur,
        "wasm-component-index-oob",
        tyStart,
        `canon lift func type index ${String(tyIdxRes.value)} out of bounds`,
        cur.pos - tyStart,
      );
    }
    const te = scope.types[tyIdxRes.value] as ComponentTypeEntry;
    if (te.kind !== "func") {
      return failCur(
        cur,
        "wasm-component-type-mismatch",
        tyStart,
        `canon lift type index ${String(tyIdxRes.value)} is not a func type`,
        cur.pos - tyStart,
      );
    }
    const definedFuncIndex = scope.funcCount;
    scope.funcCount += 1;
    return {
      ok: true,
      value: {
        kind: "lift",
        coreFuncIndex: fnIdxRes.value,
        typeIndex: tyIdxRes.value,
        options: optsRes.value,
        definedFuncIndex,
      },
    };
  }

  if (tag === 0x01) {
    // canon lower: 0x01 0x00 f:<funcidx> opts:<opts>
    const subStart = cur.pos;
    const subRes = readU8(cur);
    if (subRes.ok === false) return subRes;
    if (subRes.value !== 0x00) {
      return failCur(
        cur,
        "wasm-component-invalid-encoding",
        subStart,
        `invalid leading byte (0x${toHexByte(subRes.value)}) for canonical function lower (expected 0x00)`,
        1,
      );
    }
    const fnStart = cur.pos;
    const fnIdxRes = readU32(cur);
    if (fnIdxRes.ok === false) return fnIdxRes;
    if (fnIdxRes.value >= scope.funcCount) {
      return failCur(
        cur,
        "wasm-component-index-oob",
        fnStart,
        `canon lower component func index ${String(fnIdxRes.value)} out of bounds (${String(scope.funcCount)} defined)`,
        cur.pos - fnStart,
      );
    }
    const optsRes = readCanonOpts(cur, scope, false);
    if (optsRes.ok === false) return optsRes;
    const definedCoreFuncIndex = scope.coreFuncCount;
    scope.coreFuncCount += 1;
    return {
      ok: true,
      value: {
        kind: "lower",
        funcIndex: fnIdxRes.value,
        options: optsRes.value,
        definedCoreFuncIndex,
      },
    };
  }

  if (tag === 0x02 || tag === 0x03 || tag === 0x04) {
    // 0x02 resource.new, 0x03 resource.drop, 0x04 resource.rep
    const rtStart = cur.pos;
    const rtIdxRes = readU32(cur);
    if (rtIdxRes.ok === false) return rtIdxRes;
    if (rtIdxRes.value >= scope.types.length) {
      return failCur(
        cur,
        "wasm-component-index-oob",
        rtStart,
        `canon resource type index ${String(rtIdxRes.value)} out of bounds`,
        cur.pos - rtStart,
      );
    }
    const te = scope.types[rtIdxRes.value] as ComponentTypeEntry;
    if (!te.isResource) {
      return failCur(
        cur,
        "wasm-component-type-mismatch",
        rtStart,
        `canon resource type index ${String(rtIdxRes.value)} is not a resource type`,
        cur.pos - rtStart,
      );
    }
    if ((tag === 0x02 || tag === 0x04) && !te.isLocalResource) {
      return failCur(
        cur,
        "wasm-component-invalid-canon",
        rtStart,
        `canon ${tag === 0x02 ? "resource.new" : "resource.rep"} requires a locally defined resource type`,
        cur.pos - rtStart,
      );
    }
    const definedCoreFuncIndex = scope.coreFuncCount;
    scope.coreFuncCount += 1;
    const kind: "resource.new" | "resource.drop" | "resource.rep" =
      tag === 0x02 ? "resource.new" : tag === 0x03 ? "resource.drop" : "resource.rep";
    return {
      ok: true,
      value: {
        kind,
        resourceTypeIndex: rtIdxRes.value,
        definedCoreFuncIndex,
      },
    };
  }

  // Known gated async/concurrency/threads canon opcodes fail closed distinctly from unallocated tags
  if (
    (tag >= 0x05 && tag <= 0x06) ||
    (tag >= 0x09 && tag <= 0x2f) ||
    (tag >= 0x40 && tag <= 0x42)
  ) {
    return failCur(
      cur,
      "wasm-component-unsupported-canon",
      start,
      `canonical built-in opcode 0x${toHexByte(tag)} is outside the supported MVP Component Model subset`,
      1,
    );
  }

  return failCur(
    cur,
    "wasm-component-invalid-encoding",
    start,
    `invalid leading byte (0x${toHexByte(tag)}) for canonical function`,
    1,
  );
}

// ---------------------------------------------------------------------------
// Core module helper
// ---------------------------------------------------------------------------

function detectCoreModuleMemory64(mod: WasmDecodedModule): boolean {
  for (let i = 0; i < mod.imports.length; i++) {
    const imp = mod.imports[i]!;
    if (imp.desc.kind === "memory" && imp.desc.memoryType.limits.memory64 === true) {
      return true;
    }
  }
  for (let i = 0; i < mod.memories.length; i++) {
    if (mod.memories[i]!.limits.memory64 === true) {
      return true;
    }
  }
  return false;
}

function buildCoreModulePortInfo(mod: WasmDecodedModule): {
  readonly portInfo: CoreModulePortInfo;
  readonly imports: readonly WasmCoreImportSummary[];
  readonly exports: readonly WasmCoreExportSummary[];
} {
  const imports: WasmCoreImportSummary[] = [];
  const importMap = new Map<string, WasmImportKind | "tag">();
  for (let i = 0; i < mod.imports.length; i++) {
    const imp = mod.imports[i]!;
    imports.push({
      module: imp.module,
      name: imp.name,
      kind: imp.desc.kind,
    });
    importMap.set(`${imp.module}\0${imp.name}`, imp.desc.kind);
  }
  const exports: WasmCoreExportSummary[] = [];
  const exportMap = new Map<string, WasmCoreSort>();
  for (let i = 0; i < mod.exports.length; i++) {
    const exp = mod.exports[i]!;
    exports.push({
      name: exp.name,
      kind: exp.kind,
      index: exp.index,
    });
    exportMap.set(exp.name, exp.kind);
  }
  return {
    portInfo: { imports, importMap, exports: exportMap },
    imports,
    exports,
  };
}

function validateComponentArgEntry(
  cur: ComponentCursor,
  exprStart: number,
  argLabel: string,
  supplied: ComponentExportEntry,
  required: ComponentExportEntry,
  depth: number,
): WasmComponentDecodeFailure | null {
  if (depth > WASM_COMPONENT_MAX_TYPE_DEPTH) {
    return failCur(
      cur,
      "wasm-component-limit",
      exprStart,
      `component instantiation argument compatibility check exceeded max depth (${String(WASM_COMPONENT_MAX_TYPE_DEPTH)})`,
      1,
    );
  }
  const budgetErr = consumeItemBudget(cur, 1, "component instantiation compatibility checks");
  if (budgetErr !== null) return budgetErr;

  if (!componentSortsEqual(supplied.sort, required.sort)) {
    return failCur(
      cur,
      "wasm-component-sort-mismatch",
      exprStart,
      `component import "${argLabel}" requires ${formatComponentSort(required.sort)}, got ${formatComponentSort(supplied.sort)}`,
      1,
    );
  }

  if (required.sort.kind === "instance" && required.instanceExports !== null) {
    const reqExports = required.instanceExports;
    const supExports = supplied.instanceExports;
    if (reqExports.size > 0 && supExports === null) {
      return failCur(
        cur,
        "wasm-component-missing-export",
        exprStart,
        `instance argument "${argLabel}" does not provide required exports`,
        1,
      );
    }
    if (supExports !== null) {
      for (const [expName, reqExp] of reqExports) {
        const supExp = supExports.get(expName);
        if (supExp === undefined) {
          return failCur(
            cur,
            "wasm-component-missing-export",
            exprStart,
            `instance argument "${argLabel}" is missing required export "${expName}"`,
            1,
          );
        }
        const subErr = validateComponentArgEntry(
          cur,
          exprStart,
          `${argLabel}.${expName}`,
          supExp,
          reqExp,
          depth + 1,
        );
        if (subErr !== null) return subErr;
      }
    }
  } else if (
    required.sort.kind === "core" &&
    required.sort.coreSort === "module" &&
    required.coreModulePortInfo !== null
  ) {
    const reqPort = required.coreModulePortInfo;
    const supPort = supplied.coreModulePortInfo;
    if (supPort === null) {
      if (reqPort.exports.size > 0) {
        return failCur(
          cur,
          "wasm-component-missing-export",
          exprStart,
          `core module argument "${argLabel}" does not provide required exports`,
          1,
        );
      }
    } else {
      const portBudgetErr = consumeItemBudget(
        cur,
        reqPort.exports.size + supPort.imports.length,
        "core module argument compatibility checks",
      );
      if (portBudgetErr !== null) return portBudgetErr;
      for (const [expName, reqSort] of reqPort.exports) {
        const supSort = supPort.exports.get(expName);
        if (supSort === undefined) {
          return failCur(
            cur,
            "wasm-component-missing-export",
            exprStart,
            `core module argument "${argLabel}" is missing required export "${expName}"`,
            1,
          );
        }
        if (supSort !== reqSort) {
          return failCur(
            cur,
            "wasm-component-sort-mismatch",
            exprStart,
            `core module argument "${argLabel}" export "${expName}" has sort ${supSort}, expected ${reqSort}`,
            1,
          );
        }
      }
      const reqImpMap = reqPort.importMap;
      for (let i = 0; i < supPort.imports.length; i++) {
        const imp = supPort.imports[i]!;
        const reqKind = reqImpMap.get(`${imp.module}\0${imp.name}`);
        if (reqKind === undefined) {
          return failCur(
            cur,
            "wasm-component-missing-import-arg",
            exprStart,
            `core module argument "${argLabel}" requires undeclared import "${imp.module}.${imp.name}"`,
            1,
          );
        }
        if (reqKind !== imp.kind) {
          return failCur(
            cur,
            "wasm-component-sort-mismatch",
            exprStart,
            `core module argument "${argLabel}" import "${imp.module}.${imp.name}" has kind ${imp.kind}, expected ${reqKind}`,
            1,
          );
        }
      }
    }
  } else if (required.sort.kind === "component" && required.componentInterface !== null) {
    const reqIface = required.componentInterface;
    const supIface = supplied.componentInterface;
    if (reqIface.exports.size > 0 && supIface === null) {
      return failCur(
        cur,
        "wasm-component-missing-export",
        exprStart,
        `component argument "${argLabel}" does not provide required exports`,
        1,
      );
    }
    if (supIface !== null) {
      const compBudgetErr = consumeItemBudget(
        cur,
        reqIface.exports.size + supIface.imports.size,
        "component argument compatibility checks",
      );
      if (compBudgetErr !== null) return compBudgetErr;
      // Contravariant imports: every import required by the supplied component must be
      // declared by the expected component type and satisfy the supplied component's requirement.
      for (const [impName, supImp] of supIface.imports) {
        const reqImp = reqIface.imports.get(impName);
        if (reqImp === undefined) {
          return failCur(
            cur,
            "wasm-component-missing-import-arg",
            exprStart,
            `component argument "${argLabel}" requires undeclared import "${impName}"`,
            1,
          );
        }
        const subErr = validateComponentArgEntry(
          cur,
          exprStart,
          `${argLabel}.import:${impName}`,
          reqImp,
          supImp,
          depth + 1,
        );
        if (subErr !== null) return subErr;
      }
      // Covariant exports: every export required by the expected component type must be provided.
      for (const [expName, reqExp] of reqIface.exports) {
        const supExp = supIface.exports.get(expName);
        if (supExp === undefined) {
          return failCur(
            cur,
            "wasm-component-missing-export",
            exprStart,
            `component argument "${argLabel}" is missing required export "${expName}"`,
            1,
          );
        }
        const subErr = validateComponentArgEntry(
          cur,
          exprStart,
          `${argLabel}.${expName}`,
          supExp,
          reqExp,
          depth + 1,
        );
        if (subErr !== null) return subErr;
      }
    }
  } else if (
    required.sort.kind === "type" &&
    required.typeEntry !== null &&
    supplied.typeEntry !== null
  ) {
    if (required.typeEntry.isResource && !supplied.typeEntry.isResource) {
      return failCur(
        cur,
        "wasm-component-type-mismatch",
        exprStart,
        `component import "${argLabel}" requires a resource type`,
        1,
      );
    }
  }

  return null;
}

// ---------------------------------------------------------------------------
// Recursive Component Binary Decoder
// ---------------------------------------------------------------------------

function decodeComponentSlice(
  rootBytes: Uint8Array,
  startOffset: number,
  endOffset: number,
  depth: number,
  componentPath: string,
  enclosingScopes: readonly ValidationScope[],
  budget: ComponentBudget,
  allCoreModules: WasmExtractedCoreModule[],
): ReadRes<{ readonly decoded: WasmDecodedComponent; readonly iface: ComponentInterfaceInfo }> {
  if (depth > budget.maxDepth) {
    return failComp(
      rootBytes,
      "wasm-component-limit",
      startOffset,
      componentPath,
      `nested component depth (${String(depth)}) exceeds maximum allowed depth (${String(budget.maxDepth)})`,
      0,
    );
  }

  const sliceLen = endOffset - startOffset;
  if (sliceLen < 8) {
    return failComp(
      rootBytes,
      "wasm-truncated",
      startOffset,
      componentPath,
      `wasm component requires at least 8 preamble bytes, got ${String(sliceLen)}`,
      sliceLen,
    );
  }
  for (let i = 0; i < 4; i++) {
    if ((rootBytes[startOffset + i] as number) !== (WASM_MAGIC[i] as number)) {
      return failComp(
        rootBytes,
        "wasm-bad-magic",
        startOffset,
        componentPath,
        "invalid wasm magic header (expected 00 61 73 6d)",
        4,
      );
    }
  }
  // Check for core module preamble (01 00 00 00) explicitly so callers get an unambiguous layer error.
  let isCoreHeader = true;
  for (let i = 0; i < 4; i++) {
    if ((rootBytes[startOffset + 4 + i] as number) !== (WASM_VERSION[i] as number)) {
      isCoreHeader = false;
      break;
    }
  }
  if (isCoreHeader) {
    return failComp(
      rootBytes,
      "wasm-component-bad-layer",
      startOffset + 4,
      componentPath,
      "expected a WebAssembly Component preamble (0d 00 01 00), got a Core WebAssembly module header (01 00 00 00)",
      4,
    );
  }
  if (
    (rootBytes[startOffset + 4] as number) !== (WASM_COMPONENT_VERSION[0] as number) ||
    (rootBytes[startOffset + 5] as number) !== (WASM_COMPONENT_VERSION[1] as number)
  ) {
    return failComp(
      rootBytes,
      "wasm-component-bad-version",
      startOffset + 4,
      componentPath,
      `unsupported WebAssembly Component binary version (expected 0d 00, got ${toHexByte(rootBytes[startOffset + 4] as number)} ${toHexByte(rootBytes[startOffset + 5] as number)})`,
      2,
    );
  }
  if (
    (rootBytes[startOffset + 6] as number) !== (WASM_COMPONENT_LAYER[0] as number) ||
    (rootBytes[startOffset + 7] as number) !== (WASM_COMPONENT_LAYER[1] as number)
  ) {
    return failComp(
      rootBytes,
      "wasm-component-bad-layer",
      startOffset + 6,
      componentPath,
      `invalid WebAssembly Component binary layer (expected 01 00, got ${toHexByte(rootBytes[startOffset + 6] as number)} ${toHexByte(rootBytes[startOffset + 7] as number)})`,
      2,
    );
  }

  const sliceBytes = rootBytes.subarray(startOffset, endOffset);
  const compSha256 = "sha256:" + createHash("sha256").update(sliceBytes).digest("hex");

  const cur: ComponentCursor = {
    bytes: sliceBytes,
    pos: 8,
    end: sliceLen,
    baseOffset: startOffset,
    path: componentPath,
    budget,
  };

  const scope = makeEmptyScope("component", enclosingScopes.length);
  const scopeStack = enclosingScopes.concat([scope]);

  const sections: WasmComponentDecodedSection[] = [];
  const customSections: WasmComponentCustomSection[] = [];
  const localCoreModules: WasmExtractedCoreModule[] = [];
  const nestedComponents: WasmDecodedComponent[] = [];
  const coreInstances: WasmComponentCoreInstance[] = [];
  const componentInstances: WasmComponentInstance[] = [];
  const aliases: WasmComponentAlias[] = [];
  const canons: WasmComponentCanon[] = [];
  let startDef: WasmComponentStart | null = null;
  const imports: WasmComponentImport[] = [];
  const exports: WasmComponentExport[] = [];
  const importKeys = new Set<string>();
  const exportKeys = new Set<string>();
  const importEntryMap = new Map<string, ComponentExportEntry>();
  const exportEntryMap = new Map<string, ComponentExportEntry>();

  while (cur.pos < cur.end) {
    if (budget.remainingSections <= 0) {
      return failCur(
        cur,
        "wasm-component-limit",
        cur.pos,
        `component section count exceeds maximum (${String(WASM_COMPONENT_MAX_SECTIONS)})`,
        0,
      );
    }
    budget.remainingSections -= 1;

    const secStart = cur.pos;
    const idRes = readU8(cur);
    if (idRes.ok === false) return idRes;
    const id = idRes.value;
    const secName = componentSectionName(id);
    if (secName === null) {
      return failCur(
        cur,
        "wasm-component-unknown-section",
        secStart,
        `unknown WebAssembly Component section id ${String(id)} (0x${toHexByte(id)})`,
        1,
      );
    }

    const sizeStart = cur.pos;
    const sizeRes = readU32(cur);
    if (sizeRes.ok === false) return sizeRes;
    const payloadSize = sizeRes.value;
    const payloadStart = cur.pos;
    const payloadEnd = payloadStart + payloadSize;
    if (payloadEnd > cur.end) {
      return failCur(
        cur,
        "wasm-truncated",
        sizeStart,
        `component section ${secName} (${String(id)}) declared ${String(payloadSize)} bytes, exceeding input end`,
        cur.end - secStart,
      );
    }

    const sectionIndex = sections.length;
    sections.push({
      id: id as WasmComponentSectionId,
      name: secName,
      offset: startOffset + secStart,
      payloadOffset: startOffset + payloadStart,
      payloadSize,
    });

    const secCur: ComponentCursor = {
      bytes: sliceBytes,
      pos: payloadStart,
      end: payloadEnd,
      baseOffset: startOffset,
      path: componentPath,
      budget,
    };

    if (id === 0) {
      // Custom section: valid UTF-8 name followed by opaque payload bytes.
      const nameRes = readUtf8Name(secCur);
      if (nameRes.ok === false) return nameRes;
      customSections.push({
        name: nameRes.value,
        offset: startOffset + secStart,
        payloadOffset: startOffset + secCur.pos,
        payloadSize: payloadEnd - secCur.pos,
      });
      cur.pos = payloadEnd;
      continue;
    }

    if (id === 1) {
      // Core module section (exact Core Wasm 1.0 module bytes)
      if (budget.remainingCoreModules <= 0) {
        return failCur(
          cur,
          "wasm-component-limit",
          secStart,
          `embedded core module count exceeds maximum (${String(WASM_COMPONENT_MAX_CORE_MODULES)})`,
          0,
        );
      }
      if (payloadSize > budget.remainingAggregateModuleBytes) {
        return failCur(
          cur,
          "wasm-component-limit",
          secStart,
          `aggregate embedded core module bytes exceed ${String(WASM_COMPONENT_MAX_AGGREGATE_MODULE_BYTES)}-byte cap`,
          0,
        );
      }
      budget.remainingCoreModules -= 1;
      budget.remainingAggregateModuleBytes -= payloadSize;

      const coreModIndex = scope.coreModules.length;
      const modPath =
        componentPath === "root"
          ? `core_module[${String(coreModIndex)}]`
          : `${componentPath}/core_module[${String(coreModIndex)}]`;
      const modBytes = new Uint8Array(sliceBytes.subarray(payloadStart, payloadEnd));
      const decoded = decodeWasmModule(modBytes, {
        simd: budget.allowSimd,
        memory64: budget.allowMemory64,
        threads: budget.allowThreads,
        features: budget.features,
        skipBytesHex: budget.skipBytesHex,
      });
      if (decoded.ok === false) {
        return failComp(
          rootBytes,
          "wasm-component-invalid-core-module",
          startOffset + payloadStart + decoded.offset,
          modPath,
          `invalid embedded core module ${modPath}: ${decoded.message}`,
          4,
          decoded.code,
        );
      }
      const modSha256 = "sha256:" + createHash("sha256").update(modBytes).digest("hex");
      const portBudgetErr = consumeItemBudget(
        secCur,
        decoded.module.imports.length + decoded.module.exports.length,
        "core module imports/exports",
      );
      if (portBudgetErr !== null) return portBudgetErr;
      const ports = buildCoreModulePortInfo(decoded.module);
      const extracted: WasmExtractedCoreModule = {
        path: modPath,
        componentPath,
        coreModuleIndex: coreModIndex,
        sectionIndex,
        byteOffset: startOffset + payloadStart,
        byteLength: payloadSize,
        sha256: modSha256,
        bytes: modBytes,
        decoded: decoded.module,
        memory64: detectCoreModuleMemory64(decoded.module),
        imports: ports.imports,
        exports: ports.exports,
      };
      scope.coreModules.push(ports.portInfo);
      localCoreModules.push(extracted);
      allCoreModules.push(extracted);
      cur.pos = payloadEnd;
      continue;
    }

    if (id === 2) {
      // Core instance section: vec(<core:instance>)
      const countRes = readU32(secCur);
      if (countRes.ok === false) return countRes;
      const bErr = consumeItemBudget(secCur, countRes.value, "core instances");
      if (bErr !== null) return bErr;

      for (let i = 0; i < countRes.value; i++) {
        const exprStart = secCur.pos;
        const kindRes = readU8(secCur);
        if (kindRes.ok === false) return kindRes;
        const kind = kindRes.value;
        const instIndex = scope.coreInstances.length;

        if (kind === 0x00) {
          // 0x00 m:<moduleidx> arg*:vec(<core:instantiatearg>)
          const modIdxStart = secCur.pos;
          const modIdxRes = readU32(secCur);
          if (modIdxRes.ok === false) return modIdxRes;
          const modIdx = modIdxRes.value;
          if (modIdx >= scope.coreModules.length) {
            return failCur(
              secCur,
              "wasm-component-index-oob",
              modIdxStart,
              `core module index ${String(modIdx)} out of bounds (${String(scope.coreModules.length)} defined)`,
              secCur.pos - modIdxStart,
            );
          }
          const argCountRes = readU32(secCur);
          if (argCountRes.ok === false) return argCountRes;
          const argErr = consumeItemBudget(secCur, argCountRes.value, "core instantiate args");
          if (argErr !== null) return argErr;

          const args: WasmComponentCoreInstantiationArg[] = [];
          const argByName = new Map<string, number>();
          for (let a = 0; a < argCountRes.value; a++) {
            const argNameStart = secCur.pos;
            const argNameRes = readUtf8Name(secCur);
            if (argNameRes.ok === false) return argNameRes;
            if (argByName.has(argNameRes.value)) {
              return failCur(
                secCur,
                "wasm-component-duplicate-name",
                argNameStart,
                `duplicate core instantiate argument "${argNameRes.value}"`,
                1,
              );
            }
            const tagStart = secCur.pos;
            const tagRes = readU8(secCur);
            if (tagRes.ok === false) return tagRes;
            if (tagRes.value !== 0x12) {
              return failCur(
                secCur,
                "wasm-component-invalid-encoding",
                tagStart,
                `invalid core instantiate arg sort 0x${toHexByte(tagRes.value)} (expected 0x12 instance)`,
                1,
              );
            }
            const argInstStart = secCur.pos;
            const argInstRes = readU32(secCur);
            if (argInstRes.ok === false) return argInstRes;
            if (argInstRes.value >= scope.coreInstances.length) {
              return failCur(
                secCur,
                "wasm-component-index-oob",
                argInstStart,
                `core instantiate arg instance index ${String(argInstRes.value)} out of bounds`,
                secCur.pos - argInstStart,
              );
            }
            argByName.set(argNameRes.value, argInstRes.value);
            args.push({ name: argNameRes.value, instanceIndex: argInstRes.value });
          }

          // Validate core module import satisfaction against supplied core instance arguments
          const targetMod = scope.coreModules[modIdx] as CoreModulePortInfo;
          const impBudgetErr = consumeItemBudget(secCur, targetMod.imports.length, "core instantiation import checks");
          if (impBudgetErr !== null) return impBudgetErr;
          for (let m = 0; m < targetMod.imports.length; m++) {
            const imp = targetMod.imports[m]!;
            const argInstIdx = argByName.get(imp.module);
            if (argInstIdx === undefined) {
              return failCur(
                secCur,
                "wasm-component-missing-import-arg",
                exprStart,
                `core instantiation of module ${String(modIdx)} is missing argument for import module "${imp.module}"`,
                1,
              );
            }
            const supplied = scope.coreInstances[argInstIdx] as CoreInstanceEntry;
            const exportedSort = supplied.exports.get(imp.name);
            if (exportedSort === undefined) {
              return failCur(
                secCur,
                "wasm-component-missing-export",
                exprStart,
                `core instance ${String(argInstIdx)} supplied for "${imp.module}" has no export named "${imp.name}"`,
                1,
              );
            }
            if (exportedSort !== imp.kind) {
              return failCur(
                secCur,
                "wasm-component-sort-mismatch",
                exprStart,
                `core import "${imp.module}.${imp.name}" requires ${imp.kind}, but core instance ${String(argInstIdx)} exports ${exportedSort}`,
                1,
              );
            }
          }

          const expBudgetErr = consumeItemBudget(secCur, targetMod.exports.size, "core instantiation exports");
          if (expBudgetErr !== null) return expBudgetErr;
          scope.coreInstances.push({ exports: targetMod.exports });
          coreInstances.push({
            kind: "instantiate",
            index: instIndex,
            moduleIndex: modIdx,
            args,
            exportNames: Array.from(targetMod.exports.keys()),
          });
        } else if (kind === 0x01) {
          // 0x01 vec(<core:inlineexport>)
          const expCountRes = readU32(secCur);
          if (expCountRes.ok === false) return expCountRes;
          const expErr = consumeItemBudget(secCur, expCountRes.value, "core inline exports");
          if (expErr !== null) return expErr;

          const expMap = new Map<string, WasmCoreSort>();
          const expList: { readonly name: string; readonly sort: WasmCoreSort; readonly index: number }[] = [];
          for (let e = 0; e < expCountRes.value; e++) {
            const expNameStart = secCur.pos;
            const expNameRes = readUtf8Name(secCur);
            if (expNameRes.ok === false) return expNameRes;
            if (expMap.has(expNameRes.value)) {
              return failCur(
                secCur,
                "wasm-component-duplicate-name",
                expNameStart,
                `duplicate core inline export "${expNameRes.value}"`,
                1,
              );
            }
            const sortRes = readCoreSort(secCur);
            if (sortRes.ok === false) return sortRes;
            const idxStart = secCur.pos;
            const idxRes = readU32(secCur);
            if (idxRes.ok === false) return idxRes;
            const maxIdx = coreSortCount(scope, sortRes.value);
            if (idxRes.value >= maxIdx) {
              return failCur(
                secCur,
                "wasm-component-index-oob",
                idxStart,
                `core inline export ${sortRes.value} index ${String(idxRes.value)} out of bounds (${String(maxIdx)} defined)`,
                secCur.pos - idxStart,
              );
            }
            expMap.set(expNameRes.value, sortRes.value);
            expList.push({ name: expNameRes.value, sort: sortRes.value, index: idxRes.value });
          }
          scope.coreInstances.push({ exports: expMap });
          coreInstances.push({
            kind: "inline-exports",
            index: instIndex,
            exports: expList,
          });
        } else {
          return failCur(
            secCur,
            "wasm-component-invalid-encoding",
            exprStart,
            `invalid leading byte (0x${toHexByte(kind)}) for core instance`,
            1,
          );
        }
      }
    } else if (id === 3) {
      // Core type section: vec(<core:type>)
      const countRes = readU32(secCur);
      if (countRes.ok === false) return countRes;
      const bErr = consumeItemBudget(secCur, countRes.value, "core types");
      if (bErr !== null) return bErr;
      for (let i = 0; i < countRes.value; i++) {
        const ctRes = readCoreTypeDef(secCur, scopeStack, 0);
        if (ctRes.ok === false) return ctRes;
        scope.coreTypes.push(ctRes.value);
      }
    } else if (id === 4) {
      // Nested component section
      const nestedIndex = scope.components.length;
      const nestedPath =
        componentPath === "root"
          ? `component[${String(nestedIndex)}]`
          : `${componentPath}/component[${String(nestedIndex)}]`;
      const nestedRes = decodeComponentSlice(
        rootBytes,
        startOffset + payloadStart,
        startOffset + payloadEnd,
        depth + 1,
        nestedPath,
        scopeStack,
        budget,
        allCoreModules,
      );
      if (nestedRes.ok === false) return nestedRes;

      scope.components.push({ iface: nestedRes.value.iface });
      nestedComponents.push(nestedRes.value.decoded);
      cur.pos = payloadEnd;
      continue;
    } else if (id === 5) {
      // Component instance section: vec(<instance>)
      const countRes = readU32(secCur);
      if (countRes.ok === false) return countRes;
      const bErr = consumeItemBudget(secCur, countRes.value, "component instances");
      if (bErr !== null) return bErr;

      for (let i = 0; i < countRes.value; i++) {
        const exprStart = secCur.pos;
        const kindRes = readU8(secCur);
        if (kindRes.ok === false) return kindRes;
        const kind = kindRes.value;
        const instIndex = scope.instances.length;

        if (kind === 0x00) {
          // 0x00 c:<componentidx> arg*:vec(<instantiatearg>)
          const compIdxStart = secCur.pos;
          const compIdxRes = readU32(secCur);
          if (compIdxRes.ok === false) return compIdxRes;
          const compIdx = compIdxRes.value;
          if (compIdx >= scope.components.length) {
            return failCur(
              secCur,
              "wasm-component-index-oob",
              compIdxStart,
              `component index ${String(compIdx)} out of bounds (${String(scope.components.length)} defined)`,
              secCur.pos - compIdxStart,
            );
          }
          const argCountRes = readU32(secCur);
          if (argCountRes.ok === false) return argCountRes;
          const argErr = consumeItemBudget(secCur, argCountRes.value, "component instantiate args");
          if (argErr !== null) return argErr;

          const args: WasmComponentInstantiationArg[] = [];
          const argEntryByName = new Map<string, ComponentExportEntry>();
          for (let a = 0; a < argCountRes.value; a++) {
            const argNameStart = secCur.pos;
            const argNameRes = readUtf8Name(secCur);
            if (argNameRes.ok === false) return argNameRes;
            if (argEntryByName.has(argNameRes.value)) {
              return failCur(
                secCur,
                "wasm-component-duplicate-name",
                argNameStart,
                `duplicate component instantiate argument "${argNameRes.value}"`,
                1,
              );
            }
            const sortRes = readComponentSort(secCur);
            if (sortRes.ok === false) return sortRes;
            const idxStart = secCur.pos;
            const idxRes = readU32(secCur);
            if (idxRes.ok === false) return idxRes;
            const maxIdx = componentSortCount(scope, sortRes.value);
            if (idxRes.value >= maxIdx) {
              return failCur(
                secCur,
                "wasm-component-index-oob",
                idxStart,
                `component instantiate arg ${formatComponentSort(sortRes.value)} index ${String(idxRes.value)} out of bounds`,
                secCur.pos - idxStart,
              );
            }
            if (sortRes.value.kind === "value") {
              const val = scope.values[idxRes.value] as ComponentValueEntry;
              if (val.consumed) {
                return failCur(secCur, "wasm-component-value-consumed", idxStart, `value ${String(idxRes.value)} already consumed`, 1);
              }
              val.consumed = true;
            }
            argEntryByName.set(argNameRes.value, resolveExportEntryFromScope(scope, sortRes.value, idxRes.value));
            args.push({ name: argNameRes.value, sort: sortRes.value, index: idxRes.value });
          }

          // Validate required imports of component `compIdx` are supplied with matching sorts and structure
          const targetComp = scope.components[compIdx] as ComponentEntityEntry;
          const impBudgetErr = consumeItemBudget(secCur, targetComp.iface.imports.size, "component instantiation import checks");
          if (impBudgetErr !== null) return impBudgetErr;
          for (const [impName, impEntry] of targetComp.iface.imports) {
            const suppliedEntry = argEntryByName.get(impName);
            if (suppliedEntry === undefined) {
              return failCur(
                secCur,
                "wasm-component-missing-import-arg",
                exprStart,
                `instantiation of component ${String(compIdx)} is missing argument for import "${impName}"`,
                1,
              );
            }
            const compatErr = validateComponentArgEntry(secCur, exprStart, impName, suppliedEntry, impEntry, 0);
            if (compatErr !== null) return compatErr;
          }

          const expBudgetErr = consumeItemBudget(secCur, targetComp.iface.exports.size, "component instantiation exports");
          if (expBudgetErr !== null) return expBudgetErr;
          scope.instances.push({ exports: targetComp.iface.exports });
          componentInstances.push({
            kind: "instantiate",
            index: instIndex,
            componentIndex: compIdx,
            args,
            exportNames: Array.from(targetComp.iface.exports.keys()),
          });
        } else if (kind === 0x01) {
          // 0x01 vec(<inlineexport>)
          const expCountRes = readU32(secCur);
          if (expCountRes.ok === false) return expCountRes;
          const expErr = consumeItemBudget(secCur, expCountRes.value, "component inline exports");
          if (expErr !== null) return expErr;

          const expMap = new Map<string, ComponentExportEntry>();
          const seenKeys = new Set<string>();
          const expList: { readonly name: WasmComponentExternName; readonly sort: WasmComponentSort; readonly index: number }[] = [];
          for (let e = 0; e < expCountRes.value; e++) {
            const nameStart = secCur.pos;
            const naRes = readNameAttributes(secCur);
            if (naRes.ok === false) return naRes;
            const key = strongUniqueKey(naRes.value.name);
            if (seenKeys.has(key)) {
              return failCur(
                secCur,
                "wasm-component-duplicate-name",
                nameStart,
                `duplicate component inline export "${naRes.value.name}"`,
                1,
              );
            }
            seenKeys.add(key);
            const sortStart = secCur.pos;
            const sortRes = readComponentSort(secCur);
            if (sortRes.ok === false) return sortRes;
            if (!isExportableComponentSort(sortRes.value)) {
              return failCur(
                secCur,
                "wasm-component-invalid-export",
                sortStart,
                `sort ${formatComponentSort(sortRes.value)} cannot be exported from a component instance`,
                1,
              );
            }
            const idxStart = secCur.pos;
            const idxRes = readU32(secCur);
            if (idxRes.ok === false) return idxRes;
            const maxIdx = componentSortCount(scope, sortRes.value);
            if (idxRes.value >= maxIdx) {
              return failCur(
                secCur,
                "wasm-component-index-oob",
                idxStart,
                `component inline export ${formatComponentSort(sortRes.value)} index ${String(idxRes.value)} out of bounds`,
                secCur.pos - idxStart,
              );
            }
            if (sortRes.value.kind === "value") {
              const val = scope.values[idxRes.value] as ComponentValueEntry;
              if (val.consumed) {
                return failCur(secCur, "wasm-component-value-consumed", idxStart, `value ${String(idxRes.value)} already consumed`, 1);
              }
              val.consumed = true;
            }
            const entry = resolveExportEntryFromScope(scope, sortRes.value, idxRes.value);
            expMap.set(naRes.value.name, entry);
            expList.push({ name: naRes.value, sort: sortRes.value, index: idxRes.value });
          }
          scope.instances.push({ exports: expMap });
          componentInstances.push({
            kind: "inline-exports",
            index: instIndex,
            exports: expList,
          });
        } else {
          return failCur(
            secCur,
            "wasm-component-invalid-encoding",
            exprStart,
            `invalid leading byte (0x${toHexByte(kind)}) for component instance`,
            1,
          );
        }
      }
    } else if (id === 6) {
      // Alias section: vec(<alias>)
      const countRes = readU32(secCur);
      if (countRes.ok === false) return countRes;
      const bErr = consumeItemBudget(secCur, countRes.value, "aliases");
      if (bErr !== null) return bErr;
      for (let i = 0; i < countRes.value; i++) {
        const aRes = readAliasEntry(secCur, scopeStack, false);
        if (aRes.ok === false) return aRes;
        aliases.push(aRes.value);
      }
    } else if (id === 7) {
      // Component type section: vec(<type>)
      const countRes = readU32(secCur);
      if (countRes.ok === false) return countRes;
      const bErr = consumeItemBudget(secCur, countRes.value, "component types");
      if (bErr !== null) return bErr;
      for (let i = 0; i < countRes.value; i++) {
        const tRes = readComponentTypeDef(secCur, scopeStack, 0, false);
        if (tRes.ok === false) return tRes;
        scope.types.push(tRes.value);
      }
    } else if (id === 8) {
      // Canon section: vec(<canon>)
      const countRes = readU32(secCur);
      if (countRes.ok === false) return countRes;
      const bErr = consumeItemBudget(secCur, countRes.value, "canons");
      if (bErr !== null) return bErr;
      for (let i = 0; i < countRes.value; i++) {
        const cRes = readCanonEntry(secCur, scope);
        if (cRes.ok === false) return cRes;
        canons.push(cRes.value);
      }
    } else if (id === 9) {
      // Start section: f:<funcidx> arg*:vec(<valueidx>) r:<u32>
      if (startDef !== null) {
        return failCur(secCur, "wasm-component-duplicate-start", secCur.pos, "component may contain at most one start section", 1);
      }
      const fnStart = secCur.pos;
      const fnIdxRes = readU32(secCur);
      if (fnIdxRes.ok === false) return fnIdxRes;
      if (fnIdxRes.value >= scope.funcCount) {
        return failCur(
          secCur,
          "wasm-component-index-oob",
          fnStart,
          `start func index ${String(fnIdxRes.value)} out of bounds (${String(scope.funcCount)} defined)`,
          secCur.pos - fnStart,
        );
      }
      const argCountRes = readU32(secCur);
      if (argCountRes.ok === false) return argCountRes;
      const argErr = consumeItemBudget(secCur, argCountRes.value, "start args");
      if (argErr !== null) return argErr;
      const argIndices: number[] = [];
      for (let i = 0; i < argCountRes.value; i++) {
        const vStart = secCur.pos;
        const vIdxRes = readU32(secCur);
        if (vIdxRes.ok === false) return vIdxRes;
        if (vIdxRes.value >= scope.values.length) {
          return failCur(secCur, "wasm-component-index-oob", vStart, `start value index ${String(vIdxRes.value)} out of bounds`, secCur.pos - vStart);
        }
        const val = scope.values[vIdxRes.value] as ComponentValueEntry;
        if (val.consumed) {
          return failCur(secCur, "wasm-component-value-consumed", vStart, `start value ${String(vIdxRes.value)} already consumed`, 1);
        }
        val.consumed = true;
        argIndices.push(vIdxRes.value);
      }
      const rCountRes = readU32(secCur);
      if (rCountRes.ok === false) return rCountRes;
      const rErr = consumeItemBudget(secCur, rCountRes.value, "start results");
      if (rErr !== null) return rErr;
      for (let i = 0; i < rCountRes.value; i++) {
        scope.values.push({ consumed: false });
      }
      startDef = {
        funcIndex: fnIdxRes.value,
        argValueIndices: argIndices,
        resultCount: rCountRes.value,
      };
    } else if (id === 10) {
      // Import section: vec(<import>)
      const countRes = readU32(secCur);
      if (countRes.ok === false) return countRes;
      const bErr = consumeItemBudget(secCur, countRes.value, "component imports");
      if (bErr !== null) return bErr;
      for (let i = 0; i < countRes.value; i++) {
        const nameStart = secCur.pos;
        const naRes = readNameAttributes(secCur);
        if (naRes.ok === false) return naRes;
        const key = strongUniqueKey(naRes.value.name);
        if (importKeys.has(key)) {
          return failCur(secCur, "wasm-component-duplicate-name", nameStart, `duplicate component import "${naRes.value.name}"`, 1);
        }
        importKeys.add(key);
        const etRes = readExternType(secCur, scope);
        if (etRes.ok === false) return etRes;
        const assignedIndex = pushComponentSortEntry(scope, etRes.value.exportEntry);
        importEntryMap.set(naRes.value.name, etRes.value.exportEntry);
        imports.push({
          name: naRes.value,
          externType: etRes.value.summary,
          assignedIndex,
        });
      }
    } else if (id === 11) {
      // Export section: vec(<export>)
      const countRes = readU32(secCur);
      if (countRes.ok === false) return countRes;
      const bErr = consumeItemBudget(secCur, countRes.value, "component exports");
      if (bErr !== null) return bErr;
      for (let i = 0; i < countRes.value; i++) {
        const nameStart = secCur.pos;
        const naRes = readNameAttributes(secCur);
        if (naRes.ok === false) return naRes;
        const key = strongUniqueKey(naRes.value.name);
        if (exportKeys.has(key)) {
          return failCur(secCur, "wasm-component-duplicate-name", nameStart, `duplicate component export "${naRes.value.name}"`, 1);
        }
        exportKeys.add(key);
        const sortStart = secCur.pos;
        const sortRes = readComponentSort(secCur);
        if (sortRes.ok === false) return sortRes;
        if (!isExportableComponentSort(sortRes.value)) {
          return failCur(
            secCur,
            "wasm-component-invalid-export",
            sortStart,
            `sort ${formatComponentSort(sortRes.value)} cannot be exported from a component`,
            1,
          );
        }
        const idxStart = secCur.pos;
        const idxRes = readU32(secCur);
        if (idxRes.ok === false) return idxRes;
        const maxIdx = componentSortCount(scope, sortRes.value);
        if (idxRes.value >= maxIdx) {
          return failCur(
            secCur,
            "wasm-component-index-oob",
            idxStart,
            `component export ${formatComponentSort(sortRes.value)} index ${String(idxRes.value)} out of bounds (${String(maxIdx)} defined)`,
            secCur.pos - idxStart,
          );
        }
        if (sortRes.value.kind === "value") {
          const val = scope.values[idxRes.value] as ComponentValueEntry;
          if (val.consumed) {
            return failCur(secCur, "wasm-component-value-consumed", idxStart, `value ${String(idxRes.value)} already consumed`, 1);
          }
          val.consumed = true;
        }
        const optFlagStart = secCur.pos;
        const optFlagRes = readU8(secCur);
        if (optFlagRes.ok === false) return optFlagRes;
        let ascribed: WasmComponentExternTypeSummary | null = null;
        let exportEntry = resolveExportEntryFromScope(scope, sortRes.value, idxRes.value);
        if (optFlagRes.value === 0x01) {
          const etRes = readExternType(secCur, scope);
          if (etRes.ok === false) return etRes;
          if (!componentSortsEqual(etRes.value.exportEntry.sort, sortRes.value)) {
            return failCur(
              secCur,
              "wasm-component-sort-mismatch",
              optFlagStart,
              `export "${naRes.value.name}" ascribed type sort ${formatComponentSort(etRes.value.exportEntry.sort)} does not match exported sort ${formatComponentSort(sortRes.value)}`,
              1,
            );
          }
          if (etRes.value.containsBorrowInValue) {
            return failCur(
              secCur,
              "wasm-component-invalid-type",
              optFlagStart,
              `exported value "${naRes.value.name}" may not transitively contain a borrow handle`,
              1,
            );
          }
          ascribed = etRes.value.summary;
          exportEntry = etRes.value.exportEntry;
        } else if (optFlagRes.value !== 0x00) {
          return failCur(
            secCur,
            "wasm-component-invalid-encoding",
            optFlagStart,
            `invalid leading byte (0x${toHexByte(optFlagRes.value)}) for optional component export type`,
            1,
          );
        }
        // Binary.md: every export introduces a new index in its sort's index space
        // (for value exports, the exported value is already consumed).
        const assignedIndex = pushComponentSortEntry(scope, exportEntry, true);
        exportEntryMap.set(naRes.value.name, exportEntry);
        exports.push({
          name: naRes.value,
          sort: sortRes.value,
          index: idxRes.value,
          ascribedType: ascribed,
          assignedIndex,
        });
      }
    } else if (id === 12) {
      // Value section (gated feature) fails closed explicitly rather than skipping
      return failCur(
        secCur,
        "wasm-component-unsupported-section",
        secStart,
        "component value section (id 12) is a gated non-MVP feature not supported by this decoder",
        1,
      );
    }

    if (secCur.pos !== payloadEnd) {
      return failCur(
        secCur,
        "wasm-section-trailing",
        secCur.pos,
        `component section ${secName} (${String(id)}) has ${String(payloadEnd - secCur.pos)} trailing unconsumed bytes`,
        payloadEnd - secCur.pos,
      );
    }
    cur.pos = payloadEnd;
  }

  // Binary.md § Start Definitions: every value in the value index space must be consumed exactly once.
  for (let i = 0; i < scope.values.length; i++) {
    if ((scope.values[i] as ComponentValueEntry).consumed === false) {
      return failComp(
        rootBytes,
        "wasm-component-value-unconsumed",
        endOffset,
        componentPath,
        `component value index ${String(i)} was not consumed`,
        0,
      );
    }
  }

  return {
    ok: true,
    value: {
      decoded: {
        path: componentPath,
        depth,
        byteOffset: startOffset,
        byteLength: sliceLen,
        version: 0x0d,
        layer: 0x01,
        sha256: compSha256,
        sections,
        customSections,
        coreModules: localCoreModules,
        nestedComponents,
        coreInstances,
        componentInstances,
        aliases,
        canons,
        start: startDef,
        imports,
        exports,
        coreTypeCount: scope.coreTypes.length,
        typeCount: scope.types.length,
      },
      iface: {
        imports: importEntryMap,
        exports: exportEntryMap,
      },
    },
  };
}

// ---------------------------------------------------------------------------
// Public Entry Points
// ---------------------------------------------------------------------------

/**
 * Decodes and structurally validates a WebAssembly Component Model binary
 * (`0x00 0x61 0x73 0x6d 0x0d 0x00 0x01 0x00`), recursively validating nested components,
 * core/component types, aliases, instantiation graphs, canonicals, imports, exports, and
 * extracting & decoding every embedded Core WebAssembly module.
 */
export function decodeWasmComponent(
  bytes: readonly number[] | Uint8Array,
  options: WasmComponentDecodeOptions = {},
): WasmComponentDecodeResult {
  const maxBytes = options.maxBytes ?? WASM_COMPONENT_MAX_BYTES;
  const maxDepth = options.maxDepth ?? WASM_COMPONENT_MAX_DEPTH;
  const maxCoreModules = options.maxCoreModules ?? WASM_COMPONENT_MAX_CORE_MODULES;
  const features = normalizeWasmFeatures(options.features ?? EMPTY_WASM_FEATURES);

  const featErr = unsupportedWasmFeatureMessage(features);
  if (featErr !== null) {
    return {
      ok: false,
      code: "wasm-feature-unsupported",
      offset: 0,
      path: "root",
      bytesHex: "",
      message: featErr,
    };
  }

  const normalized = toUint8Array(bytes);
  if (normalized.ok === false) {
    return {
      ok: false,
      code: "wasm-invalid-byte",
      offset: normalized.offset,
      path: "root",
      bytesHex: "",
      message: `invalid byte value at offset ${String(normalized.offset)}`,
    };
  }
  const u8 = normalized.value;
  if (u8.length > maxBytes) {
    return failComp(
      u8,
      "wasm-component-limit",
      0,
      "root",
      `WebAssembly Component (${String(u8.length)} bytes) exceeds ${String(maxBytes)}-byte cap`,
      0,
    );
  }

  const budget: ComponentBudget = {
    remainingSections: WASM_COMPONENT_MAX_SECTIONS,
    remainingItems: WASM_COMPONENT_MAX_ITEMS,
    remainingCoreModules: maxCoreModules,
    remainingAggregateModuleBytes: WASM_COMPONENT_MAX_AGGREGATE_MODULE_BYTES,
    maxDepth,
    allowSimd: options.simd ?? true,
    allowMemory64: options.memory64 ?? true,
    allowThreads: options.threads ?? false,
    features,
    skipBytesHex: options.skipBytesHex ?? true,
  };

  const allCoreModules: WasmExtractedCoreModule[] = [];
  const res = decodeComponentSlice(u8, 0, u8.length, 0, "root", [], budget, allCoreModules);
  if (res.ok === false) return res;
  return {
    ok: true,
    component: res.value.decoded,
    coreModules: allCoreModules,
  };
}

/**
 * Extracts every embedded Core WebAssembly module across a Component Model binary tree
 * (after fail-closed component binary decoding, alias resolution, and instantiation-graph validation).
 */
export function extractWasmComponentCoreModules(
  bytes: readonly number[] | Uint8Array,
  options: WasmComponentDecodeOptions = {},
): WasmComponentExtractResult {
  const decoded = decodeWasmComponent(bytes, options);
  if (decoded.ok === false) return decoded;
  return {
    ok: true,
    componentSha256: decoded.component.sha256,
    component: decoded.component,
    coreModules: decoded.coreModules,
  };
}

function collectComponentTreeStats(
  comp: WasmDecodedComponent,
  out: {
    sectionCount: number;
    nestedComponentCount: number;
    coreInstanceCount: number;
    componentInstanceCount: number;
    aliasCount: number;
    canonCount: number;
    coreInstantiations: {
      readonly component_path: string;
      readonly instance_index: number;
      readonly module_index: number;
      readonly args: readonly WasmComponentCoreInstantiationArg[];
    }[];
    componentInstantiations: {
      readonly component_path: string;
      readonly instance_index: number;
      readonly component_index: number;
      readonly args: readonly { readonly name: string; readonly sort: string; readonly index: number }[];
    }[];
    canons: { readonly component_path: string; readonly kind: string }[];
  },
): void {
  out.sectionCount += comp.sections.length;
  out.coreInstanceCount += comp.coreInstances.length;
  out.componentInstanceCount += comp.componentInstances.length;
  out.aliasCount += comp.aliases.length;
  out.canonCount += comp.canons.length;

  for (let i = 0; i < comp.coreInstances.length; i++) {
    const ci = comp.coreInstances[i]!;
    if (ci.kind === "instantiate") {
      out.coreInstantiations.push({
        component_path: comp.path,
        instance_index: ci.index,
        module_index: ci.moduleIndex,
        args: ci.args,
      });
    }
  }
  for (let i = 0; i < comp.componentInstances.length; i++) {
    const ci = comp.componentInstances[i]!;
    if (ci.kind === "instantiate") {
      const mappedArgs: { readonly name: string; readonly sort: string; readonly index: number }[] = [];
      for (let a = 0; a < ci.args.length; a++) {
        const arg = ci.args[a]!;
        mappedArgs.push({
          name: arg.name,
          sort: formatComponentSort(arg.sort),
          index: arg.index,
        });
      }
      out.componentInstantiations.push({
        component_path: comp.path,
        instance_index: ci.index,
        component_index: ci.componentIndex,
        args: mappedArgs,
      });
    }
  }
  for (let i = 0; i < comp.canons.length; i++) {
    out.canons.push({
      component_path: comp.path,
      kind: comp.canons[i]!.kind,
    });
  }
  for (let i = 0; i < comp.nestedComponents.length; i++) {
    out.nestedComponentCount += 1;
    collectComponentTreeStats(comp.nestedComponents[i]!, out);
  }
}

/**
 * Full fail-closed structural validation of a WebAssembly Component Model binary:
 * decodes and validates the component binary layer (sections, types, aliases, instantiation
 * graphs, canonicals, imports, exports) AND validates every extracted embedded Core WebAssembly
 * module through `validateWasmModuleBytes` (dual-decoder cross-check + WebAssembly 2.0/3.0 typing).
 *
 * Note: This validates the binary layer and embedded core modules only; WASI 0.2 Canonical ABI
 * capability grants and policy enforcement are separate from binary-layer validation.
 */
export function validateWasmComponentBytes(
  bytes: readonly number[] | Uint8Array,
  options: WasmComponentDecodeOptions = {},
): WasmComponentValidateReport {
  const decoded = decodeWasmComponent(bytes, options);
  if (decoded.ok === false) {
    if (decoded.nestedCode !== undefined) {
      return {
        schema: WASM_COMPONENT_VALIDATE_SCHEMA,
        ok: false,
        code: decoded.code,
        offset: decoded.offset,
        path: decoded.path,
        bytesHex: decoded.bytesHex,
        message: decoded.message,
        nestedCode: decoded.nestedCode,
      };
    }
    return {
      schema: WASM_COMPONENT_VALIDATE_SCHEMA,
      ok: false,
      code: decoded.code,
      offset: decoded.offset,
      path: decoded.path,
      bytesHex: decoded.bytesHex,
      message: decoded.message,
    };
  }

  const allowSimd = options.simd ?? true;
  const allowMemory64 = options.memory64 ?? true;
  const allowThreads = options.threads ?? false;
  const features = normalizeWasmFeatures(options.features ?? EMPTY_WASM_FEATURES);
  const coreReports: WasmComponentCoreModuleReport[] = [];

  for (let i = 0; i < decoded.coreModules.length; i++) {
    const mod = decoded.coreModules[i]!;
    // Validate every extracted core module with full WebAssembly typing & dual-decoder cross-check.
    const modArr: number[] = [];
    for (let b = 0; b < mod.bytes.length; b++) {
      modArr.push(mod.bytes[b] as number);
    }
    const val = validateWasmModuleBytes(modArr, {
      simd: allowSimd,
      memory64: mod.memory64 && allowMemory64,
      threads: allowThreads,
      maxModuleBytes: Math.max(mod.byteLength, 1048576),
      features,
    });
    if (val.ok === false) {
      return {
        schema: WASM_COMPONENT_VALIDATE_SCHEMA,
        ok: false,
        code: "wasm-component-invalid-core-module",
        offset: mod.byteOffset + (val.offset ?? 0),
        path: mod.path,
        bytesHex: val.bytesHex ?? "",
        message: `embedded core module ${mod.path} failed WebAssembly validation: ${val.message}`,
        nestedCode: val.code,
      };
    }
    coreReports.push({
      path: mod.path,
      component_path: mod.componentPath,
      core_module_index: mod.coreModuleIndex,
      byte_offset: mod.byteOffset,
      byte_length: mod.byteLength,
      sha256: mod.sha256,
      memory64: mod.memory64,
      import_count: mod.imports.length,
      export_count: mod.exports.length,
      defined_func_count: mod.decoded.codes.length,
      validated: true,
    });
  }

  const stats = {
    sectionCount: 0,
    nestedComponentCount: 0,
    coreInstanceCount: 0,
    componentInstanceCount: 0,
    aliasCount: 0,
    canonCount: 0,
    coreInstantiations: [] as {
      readonly component_path: string;
      readonly instance_index: number;
      readonly module_index: number;
      readonly args: readonly WasmComponentCoreInstantiationArg[];
    }[],
    componentInstantiations: [] as {
      readonly component_path: string;
      readonly instance_index: number;
      readonly component_index: number;
      readonly args: readonly { readonly name: string; readonly sort: string; readonly index: number }[];
    }[],
    canons: [] as { readonly component_path: string; readonly kind: string }[],
  };
  collectComponentTreeStats(decoded.component, stats);

  const rootImports: {
    readonly name: string;
    readonly kind: string;
    readonly attributes: readonly WasmComponentNameAttribute[];
  }[] = [];
  for (let i = 0; i < decoded.component.imports.length; i++) {
    const imp = decoded.component.imports[i]!;
    rootImports.push({
      name: imp.name.name,
      kind: imp.externType.kind,
      attributes: imp.name.attributes,
    });
  }

  const rootExports: {
    readonly name: string;
    readonly sort: string;
    readonly index: number;
    readonly attributes: readonly WasmComponentNameAttribute[];
  }[] = [];
  for (let i = 0; i < decoded.component.exports.length; i++) {
    const exp = decoded.component.exports[i]!;
    rootExports.push({
      name: exp.name.name,
      sort: formatComponentSort(exp.sort),
      index: exp.index,
      attributes: exp.name.attributes,
    });
  }

  return {
    schema: WASM_COMPONENT_VALIDATE_SCHEMA,
    ok: true,
    code: "valid",
    component_sha256: decoded.component.sha256,
    byte_length: decoded.component.byteLength,
    version: decoded.component.version,
    layer: decoded.component.layer,
    section_count: stats.sectionCount,
    nested_component_count: stats.nestedComponentCount,
    core_module_count: coreReports.length,
    core_instance_count: stats.coreInstanceCount,
    component_instance_count: stats.componentInstanceCount,
    alias_count: stats.aliasCount,
    canon_count: stats.canonCount,
    imports: rootImports,
    exports: rootExports,
    core_modules: coreReports,
    core_instantiations: stats.coreInstantiations,
    component_instantiations: stats.componentInstantiations,
    canons: stats.canons,
  };
}
