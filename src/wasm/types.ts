/**
 * Core WebAssembly (wasm32) binary format constants, module structure types,
 * target identifiers, and profile shapes.
 *
 * All wasm-specific definitions live under `src/wasm/` so they plug cleanly into
 * a shared architecture descriptor registry without modifying x86_64 internals.
 */

export type WasmTargetId =
  | "wasm32-core"
  | "wasm32-wasi"
  | "wasm32-browser"
  | "wasm64-core"
  | "wasm64-wasi"
  | "wasm64-browser"
  | "wasm32-core-threads"
  | "wasm32-browser-threads"
  | "wasm64-core-threads"
  | "wasm64-browser-threads";

export const WASM_TARGETS: readonly WasmTargetId[] = [
  "wasm32-core",
  "wasm32-wasi",
  "wasm32-browser",
  "wasm64-core",
  "wasm64-wasi",
  "wasm64-browser",
  "wasm32-core-threads",
  "wasm32-browser-threads",
  "wasm64-core-threads",
  "wasm64-browser-threads",
];

export type WasmAddressType = "i32" | "i64";

export type WasmProfileId =
  | "zerolang-wasm32-leaf-v1"
  | "zerolang-wasm32-simd-v1"
  | "zerolang-wasm32-wasi-v1"
  | "zerolang-wasm32-browser-v1"
  | "zerolang-wasm32-kernel-v1"
  | "zerolang-wasm64-leaf-v1"
  | "zerolang-wasm64-simd-v1"
  | "zerolang-wasm64-wasi-v1"
  | "zerolang-wasm64-browser-v1"
  | "zerolang-wasm32-threads-v1"
  | "zerolang-wasm32-browser-threads-v1"
  | "zerolang-wasm32-kernel-threads-v1"
  | "zerolang-wasm64-threads-v1"
  | "zerolang-wasm64-browser-threads-v1";

export const WASM_PROFILE_IDS: readonly WasmProfileId[] = [
  "zerolang-wasm32-leaf-v1",
  "zerolang-wasm32-simd-v1",
  "zerolang-wasm32-wasi-v1",
  "zerolang-wasm32-browser-v1",
  "zerolang-wasm32-kernel-v1",
  "zerolang-wasm64-leaf-v1",
  "zerolang-wasm64-simd-v1",
  "zerolang-wasm64-wasi-v1",
  "zerolang-wasm64-browser-v1",
  "zerolang-wasm32-threads-v1",
  "zerolang-wasm32-browser-threads-v1",
  "zerolang-wasm32-kernel-threads-v1",
  "zerolang-wasm64-threads-v1",
  "zerolang-wasm64-browser-threads-v1",
];

/** WebAssembly 1.0 binary magic header (`\0asm`). */
export const WASM_MAGIC: readonly number[] = [0x00, 0x61, 0x73, 0x6d];

/** WebAssembly 1.0 binary version header (version 1, little-endian u32; layer 0). */
export const WASM_VERSION: readonly number[] = [0x01, 0x00, 0x00, 0x00];

/** WebAssembly Component Model binary version bytes (`0x000d`, little-endian u16). */
export const WASM_COMPONENT_VERSION: readonly number[] = [0x0d, 0x00];

/** WebAssembly Component Model binary layer bytes (`0x0001`, little-endian u16). */
export const WASM_COMPONENT_LAYER: readonly number[] = [0x01, 0x00];

/** Complete 8-byte WebAssembly Component Model preamble (`\0asm` + version `0x000d` + layer `0x0001`). */
export const WASM_COMPONENT_PREAMBLE: readonly number[] = [0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x00];

export type WasmBinaryKind = "core-module" | "component" | "unknown";

/**
 * Discriminates an 8-byte WebAssembly preamble between a Core WebAssembly 1.0 module
 * (`00 61 73 6d 01 00 00 00`), a Component Model binary (`00 61 73 6d 0d 00 01 00`),
 * or `"unknown"` for any truncated or unrecognized header.
 */
export function detectWasmBinaryKind(bytes: readonly number[] | Uint8Array): WasmBinaryKind {
  if (bytes.length < 8) return "unknown";
  for (let i = 0; i < 4; i++) {
    if ((bytes[i] as number) !== (WASM_MAGIC[i] as number)) return "unknown";
  }
  let isCore = true;
  for (let i = 0; i < 4; i++) {
    if ((bytes[4 + i] as number) !== (WASM_VERSION[i] as number)) {
      isCore = false;
      break;
    }
  }
  if (isCore) return "core-module";
  if (
    (bytes[4] as number) === (WASM_COMPONENT_VERSION[0] as number) &&
    (bytes[5] as number) === (WASM_COMPONENT_VERSION[1] as number) &&
    (bytes[6] as number) === (WASM_COMPONENT_LAYER[0] as number) &&
    (bytes[7] as number) === (WASM_COMPONENT_LAYER[1] as number)
  ) {
    return "component";
  }
  return "unknown";
}

/** Size of one WebAssembly linear memory page in bytes (64 KiB). */
export const WASM_PAGE_BYTES = 65536;

/** Slack and trap padding byte inside wasm32 slots (`unreachable`). */
export const WASM_TRAP_BYTE = 0x00;

/** Block and function body closing opcode (`end`). */
export const WASM_END_BYTE = 0x0b;

/** Explicit function return opcode (`return`). */
export const WASM_RETURN_BYTE = 0x0f;

/** Fixed width of padded unsigned 32-bit LEB128 sizes (`ceil(32 / 7)`). */
export const WASM_PADDED_U32_LEB_BYTES = 5;

/** Maximum byte size of a wasm32 project image (1 MiB, matching `MAX_IMAGE_BYTES`). */
export const WASM_MAX_MODULE_BYTES = 1048576;

/** Hard upper ceiling for opt-in `--max-module-bytes` overrides on foreign `.wasm` modules (16 MiB). */
export const WASM_HARD_MAX_MODULE_BYTES = 16 * 1024 * 1024;

/**
 * Maximum byte size of a `wasm32-core` / `wasm64-core` scalar leaf function slot (4 KiB).
 * Precedent: native `zerolang-func-v2`/`zerolang-simd-v1` (4 KiB) and WebAssembly JS API
 * Implementation Limits (`maxFunctionBodySize = 128 KiB`).
 */
export const WASM_CORE_LEAF_MAX_BYTES = 4096;

/**
 * Maximum byte size of a `wasm32-core` / `wasm64-core` SIMD or threads function slot (64 KiB).
 * Precedent: native `zerolang-module-v1` / `MAX_FOREIGN_LEAF_BYTES` (64 KiB) and WebAssembly
 * JS API Implementation Limits (`128 KiB`, V8 `kV8MaxWasmFunctionSize = 7,654,321`).
 */
export const WASM_CORE_SIMD_MAX_BYTES = 65536;

/**
 * Maximum byte size of a `wasm32-wasi`, `wasm*-browser`, or kernel function slot (64 KiB).
 * Precedent: native `zerolang-module-v1` (64 KiB) and WebAssembly JS API Implementation Limits (`128 KiB`).
 */
export const WASM_MODULE_SLOT_MAX_BYTES = 65536;

/**
 * Hard upper ceiling for opt-in `--max-func-bytes` overrides on `verify-wasm-leaf` (128 KiB).
 * Precedent: WebAssembly JS API Implementation Limits (`maxFunctionBodySize = 128 KiB`).
 */
export const WASM_HARD_MAX_SLOT_BYTES = 131072;

/** Default bounded linear memory ceiling in pages for WASI and wasm32 browser modules (16 MiB). */
export const WASM_DEFAULT_MAX_MEMORY_PAGES = 256;

/** Default bounded memory count cap for Wasm 3.0 Multi-Memory profiles (local engineering choice). */
export const WASM_DEFAULT_MAX_MEMORIES = 16;

/** Maximum linear memory count for unprofiled Wasm 3.0 Multi-Memory validation (matches V8 kV8MaxWasmMemories = 100). */
export const WASM_UNPROFILED_MAX_MEMORIES = 100;

/** Bounded linear memory ceiling in pages for opt-in wasm32 kernel modules (4 GiB). */
export const WASM32_KERNEL_MAX_MEMORY_PAGES = 65536;

/**
 * Portable bounded linear memory ceiling in pages for wasm64 browser modules (16 GiB = 262,144 pages).
 * Precedent: V8 (`kV8MaxWasmMemory64Pages = 262,144`) and SpiderMonkey
 * (`MaxMemory64PagesValidation = 262,144`) browser Memory64 ceilings.
 */
export const WASM64_BROWSER_MAX_MEMORY_PAGES = 262144;

/**
 * Largest Memory64 page count whose byte length (`pages * 65536`) is an exact IEEE-754 safe
 * integer (`<= Number.MAX_SAFE_INTEGER = 2^53 - 1`, ~8 PiB): `floor((2^53 - 1) / 65536) = 2^37 - 1`.
 */
export const WASM64_SAFE_MAX_PAGES = 137438953471;
export const WASM64_SAFE_MAX_PAGES_LO = 0xffffffff;
export const WASM64_SAFE_MAX_PAGES_HI = 0x1f;

/**
 * Converts a 64-bit `(lo, hi)` WebAssembly page count to an exact safe JS integer in
 * `[0, WASM64_SAFE_MAX_PAGES]` (so `pages * WASM_PAGE_BYTES <= Number.MAX_SAFE_INTEGER`),
 * or returns `null` if negative, non-integer, or above `WASM64_SAFE_MAX_PAGES`.
 */
export function safeU64Pages(lo: number, hi: number = 0): number | null {
  if (!Number.isInteger(lo) || !Number.isInteger(hi) || lo < 0 || hi < 0 || lo > 0xffffffff || hi > WASM64_SAFE_MAX_PAGES_HI) {
    return null;
  }
  const pages = hi * 4294967296 + lo;
  if (!Number.isSafeInteger(pages) || pages > WASM64_SAFE_MAX_PAGES) return null;
  return pages;
}

/** Portable bounded linear memory ceiling in pages for wasm64 WASI modules (4 GiB, fitting 32-bit WASI preview1 pointers). */
export const WASM64_WASI_MAX_MEMORY_PAGES = 65536;

/** WebAssembly Memory64 spec ceiling in pages (2^48 = 0x1_0000_0000_0000 as u32 lo/hi). */
export const WASM64_SPEC_MAX_PAGES_LO = 0;
export const WASM64_SPEC_MAX_PAGES_HI = 0x10000;

export type WasmNumType = "i32" | "i64" | "f32" | "f64";
export type WasmVecType = "v128";
export type WasmRefType = "funcref" | "externref";
export type WasmValType = WasmNumType | WasmVecType | WasmRefType;

/** Binary encoding byte for a WebAssembly value type. */
export function valTypeCode(valType: WasmValType): number {
  if (valType === "i32") return 0x7f;
  if (valType === "i64") return 0x7e;
  if (valType === "f32") return 0x7d;
  if (valType === "f64") return 0x7c;
  if (valType === "v128") return 0x7b;
  if (valType === "funcref") return 0x70;
  return 0x6f;
}

/** Decodes a WebAssembly value type byte, or returns null for an unknown byte. */
export function valTypeFromCode(byte: number): WasmValType | null {
  if (byte === 0x7f) return "i32";
  if (byte === 0x7e) return "i64";
  if (byte === 0x7d) return "f32";
  if (byte === 0x7c) return "f64";
  if (byte === 0x7b) return "v128";
  if (byte === 0x70) return "funcref";
  if (byte === 0x6f) return "externref";
  return null;
}

export type WasmSectionId = 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12;

export type WasmSectionName =
  | "custom"
  | "type"
  | "import"
  | "function"
  | "table"
  | "memory"
  | "global"
  | "export"
  | "start"
  | "element"
  | "code"
  | "data"
  | "data_count";

export function sectionName(id: number): WasmSectionName | null {
  if (id === 0) return "custom";
  if (id === 1) return "type";
  if (id === 2) return "import";
  if (id === 3) return "function";
  if (id === 4) return "table";
  if (id === 5) return "memory";
  if (id === 6) return "global";
  if (id === 7) return "export";
  if (id === 8) return "start";
  if (id === 9) return "element";
  if (id === 10) return "code";
  if (id === 11) return "data";
  if (id === 12) return "data_count";
  return null;
}

export type WasmLimits = {
  min: number;
  max: number | null;
  /** High 32 bits of `min` for 64-bit memory64 limits (0 for wasm32 and tables). */
  minHi?: number;
  /** High 32 bits of `max` when `max !== null` (0 for wasm32 and tables). */
  maxHi?: number | null;
  /** True when the binary limits flags carry bit 2 (`0x04`, `0x05`, `0x07`, memory64). */
  memory64?: boolean;
  /** True when the binary limits flags carry bit 1 (`0x03` or `0x07`, shared memory). */
  shared?: boolean;
};

export type WasmFuncType = {
  params: readonly WasmValType[];
  results: readonly WasmValType[];
};

export type WasmTableType = {
  elemType: WasmRefType;
  limits: WasmLimits;
};

export type WasmMemoryType = {
  limits: WasmLimits;
};

export type WasmGlobalType = {
  valType: WasmValType;
  mutable: boolean;
};

export type WasmImportKind = "func" | "table" | "memory" | "global";

export type WasmImportDesc =
  | { kind: "func"; typeIndex: number }
  | { kind: "table"; tableType: WasmTableType }
  | { kind: "memory"; memoryType: WasmMemoryType }
  | { kind: "global"; globalType: WasmGlobalType };

export type WasmImport = {
  module: string;
  name: string;
  desc: WasmImportDesc;
};

export type WasmExportKind = "func" | "table" | "memory" | "global";

export type WasmExport = {
  name: string;
  kind: WasmExportKind;
  index: number;
};

export type WasmLocalDecl = {
  count: number;
  valType: WasmValType;
};

/**
 * Location and capacity of one fixed-size function slot inside a `.wasm` Code section.
 *
 * `sizeOffset` points to the 5-byte padded unsigned 32-bit LEB128 encoding `capacity`,
 * and `bodyOffset` equals `sizeOffset + 5`. Bytes `0 .. usedLength - 1` hold the local
 * declarations and authored instructions, bytes `usedLength .. capacity - 2` hold
 * `unreachable` (`0x00`) slack, and byte `capacity - 1` holds the closing `end` (`0x0b`).
 */
export type WasmSlotSpec = {
  funcIndex: number;
  sizeOffset: number;
  bodyOffset: number;
  capacity: number;
  usedLength: number;
};

export type WasmMemoryPolicy = {
  addressType: WasmAddressType;
  maxPages: number;
  requireExplicitMax: boolean;
  allowMemoryGrow: boolean;
  maxMemories: number;
  /** True when shared linear memories (`0x03` / `0x07`) are allowed by this profile. */
  allowShared?: boolean;
  /** True when linear memory 0 must be shared (`0x03` / `0x07`). */
  requireShared?: boolean;
  /** Maximum configured finite timeout (in ns) admitted for bounded atomic waits. */
  maxWaitTimeoutNs?: number;
};

export type WasmImportPolicyKind = "none" | "wasi-preview1" | "browser-none";

export type WasmImportPolicy = {
  kind: WasmImportPolicyKind;
  allowWasi: boolean;
  allowedModules: readonly string[];
  /** True when importing unshared `env.memory` (`0x01`) is permitted. */
  allowUnsharedMemoryImport?: boolean;
  /** True when importing shared `env.memory` (`0x03`/`0x07`) is permitted. */
  allowSharedMemoryImport?: boolean;
};

export type WasmRuntimeKind = "ts-interpreter";

export type WasmProfile = {
  id: WasmProfileId;
  target: WasmTargetId;
  abi: WasmProfileId;
  maxSlotBytes: number;
  maxModuleBytes: number;
  maxInputBytes: number;
  maxStackDepth: number;
  maxCallDepth: number;
  maxLocals: number;
  trapByte: number;
  endByte: number;
  paddedLebBytes: number;
  simd: boolean;
  /** True when WebAssembly threads & atomics (`0xfe` + shared memory) are enabled. */
  threads?: boolean;
  /** True for strict host-heap kernel profiles: forbids start, active data, mutable globals, and unproved trapping scalar ops. */
  strictKernel?: boolean;
  memory: WasmMemoryPolicy;
  imports: WasmImportPolicy;
  allowedSideEffects: readonly string[];
  fixtureMountPath: string | null;
  fixtureReadOnly: boolean;
};

export type WasmTargetDescriptor = {
  id: WasmTargetId;
  arch: "wasm32" | "wasm64";
  container: "wasm";
  defaultAbi: WasmProfileId;
  profiles: readonly WasmProfileId[];
  trapByte: number;
  maxMemoryPages: number;
  requireBoundedMemory: boolean;
  allowWasiImports: boolean;
  /** True when this target enables WebAssembly threads & atomics. */
  threads?: boolean;
  fixtureMountPath: string | null;
  fixtureReadOnly: boolean;
  runtime: WasmRuntimeKind;
};

/** Opt-in WebAssembly extension names controlled independently of target and profile. */
export type WasmFeatureName = "tail-call" | "relaxed-simd" | "wide-arithmetic";

export const WASM_FEATURE_NAMES: readonly WasmFeatureName[] = ["tail-call", "relaxed-simd", "wide-arithmetic"];

/** Authorization set for opt-in WebAssembly extensions (default empty). */
export type WasmFeatureSet = {
  readonly tailCall: boolean;
  readonly relaxedSimd: boolean;
  readonly wideArithmetic: boolean;
};

export const EMPTY_WASM_FEATURES: WasmFeatureSet = {
  tailCall: false,
  relaxedSimd: false,
  wideArithmetic: false,
};

export function normalizeWasmFeatures(features?: Partial<WasmFeatureSet> | null): WasmFeatureSet {
  if (features === undefined || features === null) return EMPTY_WASM_FEATURES;
  const tailCall = features.tailCall === true;
  const relaxedSimd = features.relaxedSimd === true;
  const wideArithmetic = features.wideArithmetic === true;
  if (!tailCall && !relaxedSimd && !wideArithmetic) return EMPTY_WASM_FEATURES;
  return { tailCall, relaxedSimd, wideArithmetic };
}

export function hasAnyWasmFeature(features?: Partial<WasmFeatureSet> | null): boolean {
  return (
    features !== undefined &&
    features !== null &&
    (features.tailCall === true || features.relaxedSimd === true || features.wideArithmetic === true)
  );
}

export function isEmptyWasmFeatures(features?: Partial<WasmFeatureSet> | null): boolean {
  return !hasAnyWasmFeature(features);
}

export function wasmFeatureList(features?: Partial<WasmFeatureSet> | null): WasmFeatureName[] {
  const out: WasmFeatureName[] = [];
  if (features !== undefined && features !== null) {
    if (features.tailCall === true) out.push("tail-call");
    if (features.relaxedSimd === true) out.push("relaxed-simd");
    if (features.wideArithmetic === true) out.push("wide-arithmetic");
  }
  return out;
}

/**
 * Returns an error message when a caller requests a WebAssembly feature that is not yet
 * enabled in this build, or null when the requested feature set is supported.
 *
 * Supported opt-in features: `tail-call`, `relaxed-simd` (W3C Candidate Recommendation Draft,
 * 11 December 2026, WebAssembly Core 3.0 §§4.3.5.10, 4.3.6.8-4.3.6.9, post-WebAssembly/spec#2311),
 * and `wide-arithmetic` (WebAssembly Wide Arithmetic proposal, Phase 4: `0xfc 19..22`).
 */
export function unsupportedWasmFeatureMessage(_features?: Partial<WasmFeatureSet> | null): string | null {
  return null;
}

export type ParseWasmFeaturesResult =
  | { readonly ok: true; readonly features: WasmFeatureSet }
  | { readonly ok: false; readonly code: "usage" | "wasm-feature-unsupported"; readonly message: string };

/**
 * Parses one or more `--wasm-features <csv>` flag values into a canonical `WasmFeatureSet`.
 * Rejects empty lists, unknown feature names, duplicate names, and features not yet enabled.
 */
export function parseWasmFeaturesFlags(values: readonly string[]): ParseWasmFeaturesResult {
  if (values.length === 0) {
    return { ok: true, features: EMPTY_WASM_FEATURES };
  }
  let tailCall = false;
  let relaxedSimd = false;
  let wideArithmetic = false;
  for (let i = 0; i < values.length; i++) {
    const raw = (values[i] as string).trim();
    if (raw.length === 0) {
      return {
        ok: false,
        code: "usage",
        message: "--wasm-features requires a non-empty comma-separated list of WebAssembly feature names (e.g. tail-call)",
      };
    }
    const parts = raw.split(",");
    for (let j = 0; j < parts.length; j++) {
      const tok = (parts[j] as string).trim();
      if (tok.length === 0) {
        return {
          ok: false,
          code: "usage",
          message: `--wasm-features contains an empty entry in "${raw}"`,
        };
      }
      if (tok === "tail-call") {
        if (tailCall) {
          return {
            ok: false,
            code: "usage",
            message: 'duplicate WebAssembly feature "tail-call" in --wasm-features',
          };
        }
        tailCall = true;
      } else if (tok === "relaxed-simd") {
        if (relaxedSimd) {
          return {
            ok: false,
            code: "usage",
            message: 'duplicate WebAssembly feature "relaxed-simd" in --wasm-features',
          };
        }
        relaxedSimd = true;
      } else if (tok === "wide-arithmetic") {
        if (wideArithmetic) {
          return {
            ok: false,
            code: "usage",
            message: 'duplicate WebAssembly feature "wide-arithmetic" in --wasm-features',
          };
        }
        wideArithmetic = true;
      } else {
        return {
          ok: false,
          code: "usage",
          message: `unknown WebAssembly feature "${tok}" (expected: ${WASM_FEATURE_NAMES.join(", ")})`,
        };
      }
    }
  }
  const features = normalizeWasmFeatures({ tailCall, relaxedSimd, wideArithmetic });
  const unsupported = unsupportedWasmFeatureMessage(features);
  if (unsupported !== null) {
    return { ok: false, code: "wasm-feature-unsupported", message: unsupported };
  }
  return { ok: true, features };
}

export function parseWasmFeaturesArg(raw: string | null | undefined): ParseWasmFeaturesResult {
  if (raw === null || raw === undefined) {
    return { ok: true, features: EMPTY_WASM_FEATURES };
  }
  return parseWasmFeaturesFlags([raw]);
}

/**
 * Extracts and parses all `--wasm-features <csv>` / `--wasm-features=<csv>` occurrences from a CLI argv slice.
 * Rejects missing values, empty values, unknown names, duplicate names, and unsupported features.
 */
export function parseWasmFeaturesFromArgv(args: readonly string[]): ParseWasmFeaturesResult {
  const values: string[] = [];
  for (let i = 0; i < args.length; i++) {
    const a = args[i] as string;
    if (a === "--wasm-features") {
      if (i + 1 >= args.length) {
        return {
          ok: false,
          code: "usage",
          message: "--wasm-features requires a feature list (e.g. tail-call)",
        };
      }
      i += 1;
      values.push(args[i] as string);
    } else if (a.startsWith("--wasm-features=")) {
      values.push(a.slice("--wasm-features=".length));
    }
  }
  return parseWasmFeaturesFlags(values);
}

/**
 * Hardware nondeterminism choices permitted by W3C WebAssembly Core 3.0 (11 Dec 2026 CRD)
 * for Relaxed SIMD (`0xfd 0x100..0x113`). Tests enumerate combinations of these parameters
 * to verify cross-architecture determinism rather than pinning one engine's implementation.
 */
export type RelaxedSimdMode = {
  /** `i8x16.relaxed_swizzle` (`0x100`) on index lanes `16..127`: `0` -> zero (ARM64 TBL), `1` -> `a[idx & 15]` (x86 PSHUFB-masked). */
  readonly rSwizzle: 0 | 1;
  /** `i16x8.relaxed_dot_i8x16_i7x16_s` (`0x112`) and `i32x4.relaxed_dot_i8x16_i7x16_add_s` (`0x113`) when operand `b` bit 7 is set: `0` -> unsigned `b`, `1` -> signed `b`. */
  readonly rIdot: 0 | 1;
  /** `i32x4.relaxed_dot_i8x16_i7x16_add_s` (`0x113`, post-`WebAssembly/spec#2311`): `0` -> exact 32-bit pair sum (AVX-VNNI `vpdpbusd`), `1` -> saturated signed `i16` pair sum (`pmaddubsw`). */
  readonly rIdotAdd: 0 | 1;
  /** `f32x4`/`f64x2.relaxed_{madd,nmadd}` (`0x105..0x108`): `"fused"` single rounding vs `"unfused"` separate multiply + add rounding. */
  readonly rFmadd: "fused" | "unfused";
  /** `i16x8.relaxed_q15mulr_s` (`0x111`) on `(-32768) * (-32768)`: `0` -> `+32767` (saturating), `1` -> `-32768` (wrapping). */
  readonly rQ15: 0 | 1;
  /** `i*x*.relaxed_laneselect` (`0x109..0x10c`) on non-uniform masks: `0` -> bitwise select, `1` -> MSB-of-mask lane select. */
  readonly rLaneselect: 0 | 1;
  /** `f32x4`/`f64x2.relaxed_{min,max}` (`0x10d..0x110`) on NaN/`±0.0`: `0` -> `pmin`/`pmax`, `1` -> IEEE min/max. */
  readonly rFminmax: 0 | 1;
  /** `i32x4.relaxed_trunc_*` (`0x101..0x104`) on NaN or out-of-range: `0` -> saturating trunc, `1` -> `0` on NaN / min-int on overflow. */
  readonly rTrunc: 0 | 1;
};

export const DEFAULT_RELAXED_SIMD_MODE: RelaxedSimdMode = {
  rSwizzle: 0,
  rIdot: 0,
  rIdotAdd: 0,
  rFmadd: "unfused",
  rQ15: 0,
  rLaneselect: 0,
  rFminmax: 0,
  rTrunc: 0,
};

export function normalizeRelaxedSimdMode(mode?: Partial<RelaxedSimdMode> | null): RelaxedSimdMode {
  if (mode === undefined || mode === null) return DEFAULT_RELAXED_SIMD_MODE;
  return {
    rSwizzle: mode.rSwizzle === 1 ? 1 : 0,
    rIdot: mode.rIdot === 1 ? 1 : 0,
    rIdotAdd: mode.rIdotAdd === 1 ? 1 : 0,
    rFmadd: mode.rFmadd === "fused" ? "fused" : "unfused",
    rQ15: mode.rQ15 === 1 ? 1 : 0,
    rLaneselect: mode.rLaneselect === 1 ? 1 : 0,
    rFminmax: mode.rFminmax === 1 ? 1 : 0,
    rTrunc: mode.rTrunc === 1 ? 1 : 0,
  };
}

/**
 * Maps an opt-in WebAssembly opcode to the feature required to decode it, or null when the
 * opcode is not governed by an opt-in feature (including always-refused opcodes like `0x14`
 * `call_ref` and `0x15` `return_call_ref`).
 */
export function requiredWasmFeatureForOpcode(
  opcode: number,
  subOpcode: number | null,
): WasmFeatureName | null {
  if (opcode === 0x12 || opcode === 0x13) {
    return "tail-call";
  }
  if (opcode === 0xfc && subOpcode !== null && subOpcode >= 19 && subOpcode <= 22) {
    return "wide-arithmetic";
  }
  if (opcode === 0xfd && subOpcode !== null && subOpcode >= 0x100 && subOpcode <= 0x113) {
    return "relaxed-simd";
  }
  return null;
}
