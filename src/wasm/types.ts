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
  "zerolang-wasm64-browser-v1",
  "zerolang-wasm32-threads-v1",
  "zerolang-wasm32-browser-threads-v1",
  "zerolang-wasm32-kernel-threads-v1",
  "zerolang-wasm64-threads-v1",
  "zerolang-wasm64-browser-threads-v1",
];

/** WebAssembly 1.0 binary magic header (`\0asm`). */
export const WASM_MAGIC: readonly number[] = [0x00, 0x61, 0x73, 0x6d];

/** WebAssembly 1.0 binary version header (version 1, little-endian u32). */
export const WASM_VERSION: readonly number[] = [0x01, 0x00, 0x00, 0x00];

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

/** Maximum byte size of a `wasm32-core` scalar leaf function slot. */
export const WASM_CORE_LEAF_MAX_BYTES = 256;

/** Maximum byte size of a `wasm32-core` SIMD profile function slot (8 KiB). */
export const WASM_CORE_SIMD_MAX_BYTES = 8192;

/** Maximum byte size of a `wasm32-wasi` or `wasm32-browser` function slot (8 KiB). */
export const WASM_MODULE_SLOT_MAX_BYTES = 8192;

/** Default bounded linear memory ceiling in pages for WASI and wasm32 browser modules (16 MiB). */
export const WASM_DEFAULT_MAX_MEMORY_PAGES = 256;

/** Bounded linear memory ceiling in pages for opt-in wasm32 kernel modules (4 GiB). */
export const WASM32_KERNEL_MAX_MEMORY_PAGES = 65536;

/** Portable bounded linear memory ceiling in pages for wasm64 browser modules (4 GiB). */
export const WASM64_BROWSER_MAX_MEMORY_PAGES = 65536;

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
export type WasmFeatureName = "tail-call" | "relaxed-simd";

export const WASM_FEATURE_NAMES: readonly WasmFeatureName[] = ["tail-call", "relaxed-simd"];

/** Authorization set for opt-in WebAssembly extensions (default empty). */
export type WasmFeatureSet = {
  readonly tailCall: boolean;
  readonly relaxedSimd: boolean;
};

export const EMPTY_WASM_FEATURES: WasmFeatureSet = {
  tailCall: false,
  relaxedSimd: false,
};

export function normalizeWasmFeatures(features?: Partial<WasmFeatureSet> | null): WasmFeatureSet {
  if (features === undefined || features === null) return EMPTY_WASM_FEATURES;
  const tailCall = features.tailCall === true;
  const relaxedSimd = features.relaxedSimd === true;
  if (!tailCall && !relaxedSimd) return EMPTY_WASM_FEATURES;
  return { tailCall, relaxedSimd };
}

export function hasAnyWasmFeature(features?: Partial<WasmFeatureSet> | null): boolean {
  return (
    features !== undefined &&
    features !== null &&
    (features.tailCall === true || features.relaxedSimd === true)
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
  }
  return out;
}

/**
 * Returns an error message when a caller requests a WebAssembly feature that is not yet
 * enabled in this build, or null when the requested feature set is supported.
 */
export function unsupportedWasmFeatureMessage(features?: Partial<WasmFeatureSet> | null): string | null {
  const list = wasmFeatureList(features);
  if (list.length === 0) return null;
  return `WebAssembly feature(s) not supported in this build: ${list.join(", ")}`;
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
  if (opcode === 0xfd && subOpcode !== null && subOpcode >= 0x100 && subOpcode <= 0x113) {
    return "relaxed-simd";
  }
  return null;
}
