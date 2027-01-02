/**
 * WebAssembly (wasm32) target descriptors, profiles, memory/import policy checks,
 * and architecture-registry plug-in entries.
 *
 * Three targets are defined:
 *   - `wasm32-core`: leaf profile (256 B slot, scalar) and SIMD profile (8 KiB slot, v128)
 *   - `wasm32-wasi`: WASI preview1, 18-function allowlist, read-only `/fixture`
 *   - `wasm32-browser`: no WASI imports, bounded linear memory
 *
 * `zero` links no native WebAssembly engine. `.wasm` modules execute in `zero`'s own
 * TypeScript interpreter, while Wasmtime, V8, and `wasm-tools` serve as CI references only.
 */
import {
  browserHostImportMatchesSignature,
  findBrowserHostImport,
  type BrowserHostImportSpec,
} from "./host-imports.ts";
import {
  WASM32_KERNEL_MAX_MEMORY_PAGES,
  WASM64_BROWSER_MAX_MEMORY_PAGES,
  WASM64_WASI_MAX_MEMORY_PAGES,
  WASM_CORE_LEAF_MAX_BYTES,
  WASM_CORE_SIMD_MAX_BYTES,
  WASM_DEFAULT_MAX_MEMORIES,
  WASM_DEFAULT_MAX_MEMORY_PAGES,
  WASM_END_BYTE,
  WASM_MAX_MODULE_BYTES,
  WASM_MODULE_SLOT_MAX_BYTES,
  WASM_PADDED_U32_LEB_BYTES,
  WASM_TARGETS,
  WASM_TRAP_BYTE,
  safeU64Pages,
  type WasmFuncType,
  type WasmImport,
  type WasmLimits,
  type WasmProfile,
  type WasmProfileId,
  type WasmTargetDescriptor,
  type WasmTargetId,
} from "./types.ts";
import {
  WASI_FIXTURE_PATH,
  WASI_PREVIEW1_MODULE,
  checkWasiImport,
  isWasiModuleName,
  normalizeWasiGrants,
  type WasiCapabilityGrant,
} from "./wasi.ts";

/**
 * Profile stack/call/local caps aligned with WebAssembly JS API Implementation Limits
 * and production engines (V8 / SpiderMonkey / Wasmtime allow >= 1,000 control depth,
 * >= 1,024 operand stack slots, >= 1,000 call frames, and up to 50,000 locals).
 */
export const WASM32_LEAF_PROFILE: WasmProfile = {
  id: "zerolang-wasm32-leaf-v1",
  target: "wasm32-core",
  abi: "zerolang-wasm32-leaf-v1",
  maxSlotBytes: WASM_CORE_LEAF_MAX_BYTES,
  maxModuleBytes: WASM_MAX_MODULE_BYTES,
  maxInputBytes: 4096,
  maxStackDepth: 256,
  maxCallDepth: 64,
  maxLocals: 256,
  trapByte: WASM_TRAP_BYTE,
  endByte: WASM_END_BYTE,
  paddedLebBytes: WASM_PADDED_U32_LEB_BYTES,
  simd: false,
  memory: {
    addressType: "i32",
    maxPages: 1,
    requireExplicitMax: true,
    allowMemoryGrow: false,
    maxMemories: WASM_DEFAULT_MAX_MEMORIES,
  },
  imports: {
    kind: "none",
    allowWasi: false,
    allowedModules: [],
  },
  allowedSideEffects: ["pure"],
  fixtureMountPath: null,
  fixtureReadOnly: false,
};

export const WASM32_SIMD_PROFILE: WasmProfile = {
  id: "zerolang-wasm32-simd-v1",
  target: "wasm32-core",
  abi: "zerolang-wasm32-simd-v1",
  maxSlotBytes: WASM_CORE_SIMD_MAX_BYTES,
  maxModuleBytes: WASM_MAX_MODULE_BYTES,
  maxInputBytes: 4096,
  maxStackDepth: 1024,
  maxCallDepth: 256,
  maxLocals: 1024,
  trapByte: WASM_TRAP_BYTE,
  endByte: WASM_END_BYTE,
  paddedLebBytes: WASM_PADDED_U32_LEB_BYTES,
  simd: true,
  memory: {
    addressType: "i32",
    maxPages: 16,
    requireExplicitMax: true,
    allowMemoryGrow: false,
    maxMemories: WASM_DEFAULT_MAX_MEMORIES,
  },
  imports: {
    kind: "none",
    allowWasi: false,
    allowedModules: [],
  },
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  fixtureMountPath: null,
  fixtureReadOnly: false,
};

export const WASM32_WASI_PROFILE: WasmProfile = {
  id: "zerolang-wasm32-wasi-v1",
  target: "wasm32-wasi",
  abi: "zerolang-wasm32-wasi-v1",
  maxSlotBytes: WASM_MODULE_SLOT_MAX_BYTES,
  maxModuleBytes: WASM_MAX_MODULE_BYTES,
  maxInputBytes: 4096,
  maxStackDepth: 1024,
  maxCallDepth: 256,
  maxLocals: 1024,
  trapByte: WASM_TRAP_BYTE,
  endByte: WASM_END_BYTE,
  paddedLebBytes: WASM_PADDED_U32_LEB_BYTES,
  simd: true,
  memory: {
    addressType: "i32",
    maxPages: WASM_DEFAULT_MAX_MEMORY_PAGES,
    requireExplicitMax: true,
    allowMemoryGrow: true,
    maxMemories: WASM_DEFAULT_MAX_MEMORIES,
  },
  imports: {
    kind: "wasi-preview1",
    allowWasi: true,
    allowedModules: [WASI_PREVIEW1_MODULE],
  },
  allowedSideEffects: ["pure", "mem_write", "stateful_arena", "wasi:preview1"],
  fixtureMountPath: WASI_FIXTURE_PATH,
  fixtureReadOnly: true,
};

export const WASM32_BROWSER_PROFILE: WasmProfile = {
  id: "zerolang-wasm32-browser-v1",
  target: "wasm32-browser",
  abi: "zerolang-wasm32-browser-v1",
  maxSlotBytes: WASM_MODULE_SLOT_MAX_BYTES,
  maxModuleBytes: WASM_MAX_MODULE_BYTES,
  maxInputBytes: 4096,
  maxStackDepth: 1024,
  maxCallDepth: 256,
  maxLocals: 1024,
  trapByte: WASM_TRAP_BYTE,
  endByte: WASM_END_BYTE,
  paddedLebBytes: WASM_PADDED_U32_LEB_BYTES,
  simd: true,
  memory: {
    addressType: "i32",
    maxPages: WASM_DEFAULT_MAX_MEMORY_PAGES,
    requireExplicitMax: true,
    allowMemoryGrow: false,
    maxMemories: WASM_DEFAULT_MAX_MEMORIES,
  },
  imports: {
    kind: "browser-none",
    allowWasi: false,
    allowedModules: [],
  },
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  fixtureMountPath: null,
  fixtureReadOnly: false,
};

export const WASM32_KERNEL_PROFILE: WasmProfile = {
  id: "zerolang-wasm32-kernel-v1",
  target: "wasm32-browser",
  abi: "zerolang-wasm32-kernel-v1",
  maxSlotBytes: WASM_MODULE_SLOT_MAX_BYTES,
  maxModuleBytes: WASM_MAX_MODULE_BYTES,
  maxInputBytes: 4096,
  maxStackDepth: 1024,
  maxCallDepth: 256,
  maxLocals: 1024,
  trapByte: WASM_TRAP_BYTE,
  endByte: WASM_END_BYTE,
  paddedLebBytes: WASM_PADDED_U32_LEB_BYTES,
  simd: true,
  strictKernel: true,
  memory: {
    addressType: "i32",
    maxPages: WASM32_KERNEL_MAX_MEMORY_PAGES,
    requireExplicitMax: true,
    allowMemoryGrow: false,
    maxMemories: WASM_DEFAULT_MAX_MEMORIES,
  },
  imports: {
    kind: "browser-none",
    allowWasi: false,
    allowedModules: [],
    allowUnsharedMemoryImport: true,
  },
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  fixtureMountPath: null,
  fixtureReadOnly: false,
};

export const WASM64_LEAF_PROFILE: WasmProfile = {
  id: "zerolang-wasm64-leaf-v1",
  target: "wasm64-core",
  abi: "zerolang-wasm64-leaf-v1",
  maxSlotBytes: WASM_CORE_LEAF_MAX_BYTES,
  maxModuleBytes: WASM_MAX_MODULE_BYTES,
  maxInputBytes: 4096,
  maxStackDepth: 256,
  maxCallDepth: 64,
  maxLocals: 256,
  trapByte: WASM_TRAP_BYTE,
  endByte: WASM_END_BYTE,
  paddedLebBytes: WASM_PADDED_U32_LEB_BYTES,
  simd: false,
  memory: {
    addressType: "i64",
    maxPages: 1,
    requireExplicitMax: true,
    allowMemoryGrow: false,
    maxMemories: WASM_DEFAULT_MAX_MEMORIES,
  },
  imports: {
    kind: "none",
    allowWasi: false,
    allowedModules: [],
  },
  allowedSideEffects: ["pure"],
  fixtureMountPath: null,
  fixtureReadOnly: false,
};

export const WASM64_SIMD_PROFILE: WasmProfile = {
  id: "zerolang-wasm64-simd-v1",
  target: "wasm64-core",
  abi: "zerolang-wasm64-simd-v1",
  maxSlotBytes: WASM_CORE_SIMD_MAX_BYTES,
  maxModuleBytes: WASM_MAX_MODULE_BYTES,
  maxInputBytes: 4096,
  maxStackDepth: 1024,
  maxCallDepth: 256,
  maxLocals: 1024,
  trapByte: WASM_TRAP_BYTE,
  endByte: WASM_END_BYTE,
  paddedLebBytes: WASM_PADDED_U32_LEB_BYTES,
  simd: true,
  memory: {
    addressType: "i64",
    maxPages: 16,
    requireExplicitMax: true,
    allowMemoryGrow: false,
    maxMemories: WASM_DEFAULT_MAX_MEMORIES,
  },
  imports: {
    kind: "none",
    allowWasi: false,
    allowedModules: [],
  },
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  fixtureMountPath: null,
  fixtureReadOnly: false,
};

export const WASM64_WASI_PROFILE: WasmProfile = {
  id: "zerolang-wasm64-wasi-v1",
  target: "wasm64-wasi",
  abi: "zerolang-wasm64-wasi-v1",
  maxSlotBytes: WASM_MODULE_SLOT_MAX_BYTES,
  maxModuleBytes: WASM_MAX_MODULE_BYTES,
  maxInputBytes: 4096,
  maxStackDepth: 1024,
  maxCallDepth: 256,
  maxLocals: 1024,
  trapByte: WASM_TRAP_BYTE,
  endByte: WASM_END_BYTE,
  paddedLebBytes: WASM_PADDED_U32_LEB_BYTES,
  simd: true,
  memory: {
    addressType: "i64",
    maxPages: WASM64_WASI_MAX_MEMORY_PAGES,
    requireExplicitMax: true,
    allowMemoryGrow: true,
    maxMemories: WASM_DEFAULT_MAX_MEMORIES,
  },
  imports: {
    kind: "wasi-preview1",
    allowWasi: true,
    allowedModules: [WASI_PREVIEW1_MODULE],
  },
  allowedSideEffects: ["pure", "mem_write", "stateful_arena", "wasi:preview1"],
  fixtureMountPath: WASI_FIXTURE_PATH,
  fixtureReadOnly: true,
};

export const WASM64_BROWSER_PROFILE: WasmProfile = {
  id: "zerolang-wasm64-browser-v1",
  target: "wasm64-browser",
  abi: "zerolang-wasm64-browser-v1",
  maxSlotBytes: WASM_MODULE_SLOT_MAX_BYTES,
  maxModuleBytes: WASM_MAX_MODULE_BYTES,
  maxInputBytes: 4096,
  maxStackDepth: 1024,
  maxCallDepth: 256,
  maxLocals: 1024,
  trapByte: WASM_TRAP_BYTE,
  endByte: WASM_END_BYTE,
  paddedLebBytes: WASM_PADDED_U32_LEB_BYTES,
  simd: true,
  memory: {
    addressType: "i64",
    maxPages: WASM64_BROWSER_MAX_MEMORY_PAGES,
    requireExplicitMax: true,
    allowMemoryGrow: false,
    maxMemories: WASM_DEFAULT_MAX_MEMORIES,
  },
  imports: {
    kind: "browser-none",
    allowWasi: false,
    allowedModules: [],
  },
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  fixtureMountPath: null,
  fixtureReadOnly: false,
};

export const WASM32_THREADS_PROFILE: WasmProfile = {
  id: "zerolang-wasm32-threads-v1",
  target: "wasm32-core-threads",
  abi: "zerolang-wasm32-threads-v1",
  maxSlotBytes: WASM_CORE_SIMD_MAX_BYTES,
  maxModuleBytes: WASM_MAX_MODULE_BYTES,
  maxInputBytes: 4096,
  maxStackDepth: 1024,
  maxCallDepth: 256,
  maxLocals: 1024,
  trapByte: WASM_TRAP_BYTE,
  endByte: WASM_END_BYTE,
  paddedLebBytes: WASM_PADDED_U32_LEB_BYTES,
  simd: true,
  threads: true,
  memory: {
    addressType: "i32",
    maxPages: 16,
    requireExplicitMax: true,
    allowMemoryGrow: false,
    maxMemories: WASM_DEFAULT_MAX_MEMORIES,
    allowShared: true,
    requireShared: false,
    maxWaitTimeoutNs: 1_000_000_000,
  },
  imports: {
    kind: "none",
    allowWasi: false,
    allowedModules: [],
    allowSharedMemoryImport: true,
  },
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  fixtureMountPath: null,
  fixtureReadOnly: false,
};

export const WASM32_BROWSER_THREADS_PROFILE: WasmProfile = {
  id: "zerolang-wasm32-browser-threads-v1",
  target: "wasm32-browser-threads",
  abi: "zerolang-wasm32-browser-threads-v1",
  maxSlotBytes: WASM_MODULE_SLOT_MAX_BYTES,
  maxModuleBytes: WASM_MAX_MODULE_BYTES,
  maxInputBytes: 4096,
  maxStackDepth: 1024,
  maxCallDepth: 256,
  maxLocals: 1024,
  trapByte: WASM_TRAP_BYTE,
  endByte: WASM_END_BYTE,
  paddedLebBytes: WASM_PADDED_U32_LEB_BYTES,
  simd: true,
  threads: true,
  memory: {
    addressType: "i32",
    maxPages: WASM_DEFAULT_MAX_MEMORY_PAGES,
    requireExplicitMax: true,
    allowMemoryGrow: false,
    maxMemories: WASM_DEFAULT_MAX_MEMORIES,
    allowShared: true,
    requireShared: true,
    maxWaitTimeoutNs: 1_000_000_000,
  },
  imports: {
    kind: "browser-none",
    allowWasi: false,
    allowedModules: [],
    allowSharedMemoryImport: true,
  },
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  fixtureMountPath: null,
  fixtureReadOnly: false,
};

export const WASM32_KERNEL_THREADS_PROFILE: WasmProfile = {
  id: "zerolang-wasm32-kernel-threads-v1",
  target: "wasm32-browser-threads",
  abi: "zerolang-wasm32-kernel-threads-v1",
  maxSlotBytes: WASM_MODULE_SLOT_MAX_BYTES,
  maxModuleBytes: WASM_MAX_MODULE_BYTES,
  maxInputBytes: 4096,
  maxStackDepth: 1024,
  maxCallDepth: 256,
  maxLocals: 1024,
  trapByte: WASM_TRAP_BYTE,
  endByte: WASM_END_BYTE,
  paddedLebBytes: WASM_PADDED_U32_LEB_BYTES,
  simd: true,
  threads: true,
  strictKernel: true,
  memory: {
    addressType: "i32",
    maxPages: WASM32_KERNEL_MAX_MEMORY_PAGES,
    requireExplicitMax: true,
    allowMemoryGrow: false,
    maxMemories: WASM_DEFAULT_MAX_MEMORIES,
    allowShared: true,
    requireShared: true,
    maxWaitTimeoutNs: 1_000_000_000,
  },
  imports: {
    kind: "browser-none",
    allowWasi: false,
    allowedModules: [],
    allowSharedMemoryImport: true,
  },
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  fixtureMountPath: null,
  fixtureReadOnly: false,
};

export const WASM64_THREADS_PROFILE: WasmProfile = {
  id: "zerolang-wasm64-threads-v1",
  target: "wasm64-core-threads",
  abi: "zerolang-wasm64-threads-v1",
  maxSlotBytes: WASM_CORE_SIMD_MAX_BYTES,
  maxModuleBytes: WASM_MAX_MODULE_BYTES,
  maxInputBytes: 4096,
  maxStackDepth: 1024,
  maxCallDepth: 256,
  maxLocals: 1024,
  trapByte: WASM_TRAP_BYTE,
  endByte: WASM_END_BYTE,
  paddedLebBytes: WASM_PADDED_U32_LEB_BYTES,
  simd: true,
  threads: true,
  memory: {
    addressType: "i64",
    maxPages: 16,
    requireExplicitMax: true,
    allowMemoryGrow: false,
    maxMemories: WASM_DEFAULT_MAX_MEMORIES,
    allowShared: true,
    requireShared: false,
    maxWaitTimeoutNs: 1_000_000_000,
  },
  imports: {
    kind: "none",
    allowWasi: false,
    allowedModules: [],
    allowSharedMemoryImport: true,
  },
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  fixtureMountPath: null,
  fixtureReadOnly: false,
};

export const WASM64_BROWSER_THREADS_PROFILE: WasmProfile = {
  id: "zerolang-wasm64-browser-threads-v1",
  target: "wasm64-browser-threads",
  abi: "zerolang-wasm64-browser-threads-v1",
  maxSlotBytes: WASM_MODULE_SLOT_MAX_BYTES,
  maxModuleBytes: WASM_MAX_MODULE_BYTES,
  maxInputBytes: 4096,
  maxStackDepth: 1024,
  maxCallDepth: 256,
  maxLocals: 1024,
  trapByte: WASM_TRAP_BYTE,
  endByte: WASM_END_BYTE,
  paddedLebBytes: WASM_PADDED_U32_LEB_BYTES,
  simd: true,
  threads: true,
  memory: {
    addressType: "i64",
    maxPages: WASM64_BROWSER_MAX_MEMORY_PAGES,
    requireExplicitMax: true,
    allowMemoryGrow: false,
    maxMemories: WASM_DEFAULT_MAX_MEMORIES,
    allowShared: true,
    requireShared: true,
    maxWaitTimeoutNs: 1_000_000_000,
  },
  imports: {
    kind: "browser-none",
    allowWasi: false,
    allowedModules: [],
    allowSharedMemoryImport: true,
  },
  allowedSideEffects: ["pure", "mem_write", "stateful_arena"],
  fixtureMountPath: null,
  fixtureReadOnly: false,
};

export const WASM_PROFILES: readonly WasmProfile[] = [
  WASM32_LEAF_PROFILE,
  WASM32_SIMD_PROFILE,
  WASM32_WASI_PROFILE,
  WASM32_BROWSER_PROFILE,
  WASM32_KERNEL_PROFILE,
  WASM64_LEAF_PROFILE,
  WASM64_SIMD_PROFILE,
  WASM64_WASI_PROFILE,
  WASM64_BROWSER_PROFILE,
  WASM32_THREADS_PROFILE,
  WASM32_BROWSER_THREADS_PROFILE,
  WASM32_KERNEL_THREADS_PROFILE,
  WASM64_THREADS_PROFILE,
  WASM64_BROWSER_THREADS_PROFILE,
];

export const WASM32_CORE_TARGET: WasmTargetDescriptor = {
  id: "wasm32-core",
  arch: "wasm32",
  container: "wasm",
  defaultAbi: "zerolang-wasm32-leaf-v1",
  profiles: ["zerolang-wasm32-leaf-v1", "zerolang-wasm32-simd-v1"],
  trapByte: WASM_TRAP_BYTE,
  maxMemoryPages: 16,
  requireBoundedMemory: true,
  allowWasiImports: false,
  fixtureMountPath: null,
  fixtureReadOnly: false,
  runtime: "ts-interpreter",
};

export const WASM32_WASI_TARGET: WasmTargetDescriptor = {
  id: "wasm32-wasi",
  arch: "wasm32",
  container: "wasm",
  defaultAbi: "zerolang-wasm32-wasi-v1",
  profiles: ["zerolang-wasm32-wasi-v1"],
  trapByte: WASM_TRAP_BYTE,
  maxMemoryPages: WASM_DEFAULT_MAX_MEMORY_PAGES,
  requireBoundedMemory: true,
  allowWasiImports: true,
  fixtureMountPath: WASI_FIXTURE_PATH,
  fixtureReadOnly: true,
  runtime: "ts-interpreter",
};

export const WASM32_BROWSER_TARGET: WasmTargetDescriptor = {
  id: "wasm32-browser",
  arch: "wasm32",
  container: "wasm",
  defaultAbi: "zerolang-wasm32-browser-v1",
  profiles: ["zerolang-wasm32-browser-v1", "zerolang-wasm32-kernel-v1"],
  trapByte: WASM_TRAP_BYTE,
  maxMemoryPages: WASM_DEFAULT_MAX_MEMORY_PAGES,
  requireBoundedMemory: true,
  allowWasiImports: false,
  fixtureMountPath: null,
  fixtureReadOnly: false,
  runtime: "ts-interpreter",
};

export const WASM64_CORE_TARGET: WasmTargetDescriptor = {
  id: "wasm64-core",
  arch: "wasm64",
  container: "wasm",
  defaultAbi: "zerolang-wasm64-leaf-v1",
  profiles: ["zerolang-wasm64-leaf-v1", "zerolang-wasm64-simd-v1"],
  trapByte: WASM_TRAP_BYTE,
  maxMemoryPages: 16,
  requireBoundedMemory: true,
  allowWasiImports: false,
  fixtureMountPath: null,
  fixtureReadOnly: false,
  runtime: "ts-interpreter",
};

export const WASM64_WASI_TARGET: WasmTargetDescriptor = {
  id: "wasm64-wasi",
  arch: "wasm64",
  container: "wasm",
  defaultAbi: "zerolang-wasm64-wasi-v1",
  profiles: ["zerolang-wasm64-wasi-v1"],
  trapByte: WASM_TRAP_BYTE,
  maxMemoryPages: WASM64_WASI_MAX_MEMORY_PAGES,
  requireBoundedMemory: true,
  allowWasiImports: true,
  fixtureMountPath: WASI_FIXTURE_PATH,
  fixtureReadOnly: true,
  runtime: "ts-interpreter",
};

export const WASM64_BROWSER_TARGET: WasmTargetDescriptor = {
  id: "wasm64-browser",
  arch: "wasm64",
  container: "wasm",
  defaultAbi: "zerolang-wasm64-browser-v1",
  profiles: ["zerolang-wasm64-browser-v1"],
  trapByte: WASM_TRAP_BYTE,
  maxMemoryPages: WASM64_BROWSER_MAX_MEMORY_PAGES,
  requireBoundedMemory: true,
  allowWasiImports: false,
  fixtureMountPath: null,
  fixtureReadOnly: false,
  runtime: "ts-interpreter",
};

export const WASM32_CORE_THREADS_TARGET: WasmTargetDescriptor = {
  id: "wasm32-core-threads",
  arch: "wasm32",
  container: "wasm",
  defaultAbi: "zerolang-wasm32-threads-v1",
  profiles: ["zerolang-wasm32-threads-v1"],
  trapByte: WASM_TRAP_BYTE,
  maxMemoryPages: 16,
  requireBoundedMemory: true,
  allowWasiImports: false,
  threads: true,
  fixtureMountPath: null,
  fixtureReadOnly: false,
  runtime: "ts-interpreter",
};

export const WASM32_BROWSER_THREADS_TARGET: WasmTargetDescriptor = {
  id: "wasm32-browser-threads",
  arch: "wasm32",
  container: "wasm",
  defaultAbi: "zerolang-wasm32-browser-threads-v1",
  profiles: ["zerolang-wasm32-browser-threads-v1", "zerolang-wasm32-kernel-threads-v1"],
  trapByte: WASM_TRAP_BYTE,
  maxMemoryPages: WASM_DEFAULT_MAX_MEMORY_PAGES,
  requireBoundedMemory: true,
  allowWasiImports: false,
  threads: true,
  fixtureMountPath: null,
  fixtureReadOnly: false,
  runtime: "ts-interpreter",
};

export const WASM64_CORE_THREADS_TARGET: WasmTargetDescriptor = {
  id: "wasm64-core-threads",
  arch: "wasm64",
  container: "wasm",
  defaultAbi: "zerolang-wasm64-threads-v1",
  profiles: ["zerolang-wasm64-threads-v1"],
  trapByte: WASM_TRAP_BYTE,
  maxMemoryPages: 16,
  requireBoundedMemory: true,
  allowWasiImports: false,
  threads: true,
  fixtureMountPath: null,
  fixtureReadOnly: false,
  runtime: "ts-interpreter",
};

export const WASM64_BROWSER_THREADS_TARGET: WasmTargetDescriptor = {
  id: "wasm64-browser-threads",
  arch: "wasm64",
  container: "wasm",
  defaultAbi: "zerolang-wasm64-browser-threads-v1",
  profiles: ["zerolang-wasm64-browser-threads-v1"],
  trapByte: WASM_TRAP_BYTE,
  maxMemoryPages: WASM64_BROWSER_MAX_MEMORY_PAGES,
  requireBoundedMemory: true,
  allowWasiImports: false,
  threads: true,
  fixtureMountPath: null,
  fixtureReadOnly: false,
  runtime: "ts-interpreter",
};

export const WASM_TARGET_DESCRIPTORS: readonly WasmTargetDescriptor[] = [
  WASM32_CORE_TARGET,
  WASM32_WASI_TARGET,
  WASM32_BROWSER_TARGET,
  WASM64_CORE_TARGET,
  WASM64_WASI_TARGET,
  WASM64_BROWSER_TARGET,
  WASM32_CORE_THREADS_TARGET,
  WASM32_BROWSER_THREADS_TARGET,
  WASM64_CORE_THREADS_TARGET,
  WASM64_BROWSER_THREADS_TARGET,
];

/**
 * Self-contained plug-in record for a shared architecture registry (`ArchDescriptor`).
 * Keeping this adapter inside `src/wasm/` lets the wasm targets register beside
 * `linux-x86_64` and `linux-arm64` without duplicating target constants.
 */
export type WasmArchEntry = {
  target: WasmTargetId;
  arch: "wasm32" | "wasm64";
  container: "wasm";
  trapByte: number;
  defaultAbi: WasmProfileId;
  maxLeafBytes: number;
  profiles: readonly WasmProfile[];
  runtime: "ts-interpreter";
};

export const WASM_ARCH_ENTRIES: readonly WasmArchEntry[] = [
  {
    target: "wasm32-core",
    arch: "wasm32",
    container: "wasm",
    trapByte: WASM_TRAP_BYTE,
    defaultAbi: "zerolang-wasm32-leaf-v1",
    maxLeafBytes: WASM_CORE_LEAF_MAX_BYTES,
    profiles: [WASM32_LEAF_PROFILE, WASM32_SIMD_PROFILE],
    runtime: "ts-interpreter",
  },
  {
    target: "wasm32-wasi",
    arch: "wasm32",
    container: "wasm",
    trapByte: WASM_TRAP_BYTE,
    defaultAbi: "zerolang-wasm32-wasi-v1",
    maxLeafBytes: WASM_MODULE_SLOT_MAX_BYTES,
    profiles: [WASM32_WASI_PROFILE],
    runtime: "ts-interpreter",
  },
  {
    target: "wasm32-browser",
    arch: "wasm32",
    container: "wasm",
    trapByte: WASM_TRAP_BYTE,
    defaultAbi: "zerolang-wasm32-browser-v1",
    maxLeafBytes: WASM_MODULE_SLOT_MAX_BYTES,
    profiles: [WASM32_BROWSER_PROFILE, WASM32_KERNEL_PROFILE],
    runtime: "ts-interpreter",
  },
  {
    target: "wasm64-core",
    arch: "wasm64",
    container: "wasm",
    trapByte: WASM_TRAP_BYTE,
    defaultAbi: "zerolang-wasm64-leaf-v1",
    maxLeafBytes: WASM_CORE_LEAF_MAX_BYTES,
    profiles: [WASM64_LEAF_PROFILE, WASM64_SIMD_PROFILE],
    runtime: "ts-interpreter",
  },
  {
    target: "wasm64-wasi",
    arch: "wasm64",
    container: "wasm",
    trapByte: WASM_TRAP_BYTE,
    defaultAbi: "zerolang-wasm64-wasi-v1",
    maxLeafBytes: WASM_MODULE_SLOT_MAX_BYTES,
    profiles: [WASM64_WASI_PROFILE],
    runtime: "ts-interpreter",
  },
  {
    target: "wasm64-browser",
    arch: "wasm64",
    container: "wasm",
    trapByte: WASM_TRAP_BYTE,
    defaultAbi: "zerolang-wasm64-browser-v1",
    maxLeafBytes: WASM_MODULE_SLOT_MAX_BYTES,
    profiles: [WASM64_BROWSER_PROFILE],
    runtime: "ts-interpreter",
  },
  {
    target: "wasm32-core-threads",
    arch: "wasm32",
    container: "wasm",
    trapByte: WASM_TRAP_BYTE,
    defaultAbi: "zerolang-wasm32-threads-v1",
    maxLeafBytes: WASM_CORE_SIMD_MAX_BYTES,
    profiles: [WASM32_THREADS_PROFILE],
    runtime: "ts-interpreter",
  },
  {
    target: "wasm32-browser-threads",
    arch: "wasm32",
    container: "wasm",
    trapByte: WASM_TRAP_BYTE,
    defaultAbi: "zerolang-wasm32-browser-threads-v1",
    maxLeafBytes: WASM_MODULE_SLOT_MAX_BYTES,
    profiles: [WASM32_BROWSER_THREADS_PROFILE, WASM32_KERNEL_THREADS_PROFILE],
    runtime: "ts-interpreter",
  },
  {
    target: "wasm64-core-threads",
    arch: "wasm64",
    container: "wasm",
    trapByte: WASM_TRAP_BYTE,
    defaultAbi: "zerolang-wasm64-threads-v1",
    maxLeafBytes: WASM_CORE_SIMD_MAX_BYTES,
    profiles: [WASM64_THREADS_PROFILE],
    runtime: "ts-interpreter",
  },
  {
    target: "wasm64-browser-threads",
    arch: "wasm64",
    container: "wasm",
    trapByte: WASM_TRAP_BYTE,
    defaultAbi: "zerolang-wasm64-browser-threads-v1",
    maxLeafBytes: WASM_MODULE_SLOT_MAX_BYTES,
    profiles: [WASM64_BROWSER_THREADS_PROFILE],
    runtime: "ts-interpreter",
  },
];

export function isWasmTarget(target: string): target is WasmTargetId {
  for (let i = 0; i < WASM_TARGETS.length; i++) {
    if (WASM_TARGETS[i] === target) {
      return true;
    }
  }
  return false;
}

export function isWasm64Target(target: string): boolean {
  const desc = wasmTargetById(target);
  return desc !== null && desc.arch === "wasm64";
}

export function isWasm32Target(target: string): boolean {
  const desc = wasmTargetById(target);
  return desc !== null && desc.arch === "wasm32";
}

export function isWasmThreadsTarget(target: string): boolean {
  const desc = wasmTargetById(target);
  return desc !== null && desc.threads === true;
}

export function isWasm64Profile(profile: WasmProfile): boolean {
  return profile.memory.addressType === "i64";
}

export function isWasmThreadsProfile(profile: WasmProfile): boolean {
  return profile.threads === true;
}

export function wasmTargetById(target: string): WasmTargetDescriptor | null {
  for (let i = 0; i < WASM_TARGET_DESCRIPTORS.length; i++) {
    const desc = WASM_TARGET_DESCRIPTORS[i] as WasmTargetDescriptor;
    if (desc.id === target) {
      return desc;
    }
  }
  return null;
}

export function wasmProfileById(profileId: string): WasmProfile | null {
  for (let i = 0; i < WASM_PROFILES.length; i++) {
    const profile = WASM_PROFILES[i] as WasmProfile;
    if (profile.id === profileId) {
      return profile;
    }
  }
  return null;
}

export function wasmProfilesForTarget(target: WasmTargetId): readonly WasmProfile[] {
  const out: WasmProfile[] = [];
  for (let i = 0; i < WASM_PROFILES.length; i++) {
    const profile = WASM_PROFILES[i] as WasmProfile;
    if (profile.target === target) {
      out.push(profile);
    }
  }
  return out;
}

export type WasmTargetAbiCheck =
  | { ok: true; target: WasmTargetDescriptor; profile: WasmProfile }
  | { ok: false; code: string; message: string };

/** Checks that `target` is a wasm32 target and that `abi` belongs to it. */
export function validateWasmTargetAndAbi(target: string, abi: string): WasmTargetAbiCheck {
  const desc = wasmTargetById(target);
  if (desc === null) {
    return {
      ok: false,
      code: "unknown-target",
      message: `unknown wasm target "${target}"`,
    };
  }
  const profile = wasmProfileById(abi);
  if (profile === null) {
    return {
      ok: false,
      code: "unknown-abi",
      message: `unknown wasm abi "${abi}" for target ${target}`,
    };
  }
  if (profile.target !== desc.id) {
    return {
      ok: false,
      code: "target-abi-mismatch",
      message: `abi ${abi} belongs to target ${profile.target}, not ${desc.id}`,
    };
  }
  return { ok: true, target: desc, profile };
}

export type WasmPolicyCheck =
  | { ok: true }
  | { ok: false; code: string; message: string };

/**
 * Validates linear memory limits against a wasm32 or wasm64 profile's bounded-memory policy.
 * Fails closed on address-type mismatch, negative or non-integer page counts, missing explicit
 * `max` when required, `min > max` (full 64-bit), or `max > profile.memory.maxPages`.
 */
export function validateWasmMemoryLimits(
  limits: WasmLimits,
  profile: WasmProfile,
  allowUnboundedMemory: boolean = false,
  memIndex: number = 0,
): WasmPolicyCheck {
  const isMem64 = limits.memory64 === true;
  if (isMem64 && profile.memory.addressType === "i32") {
    return {
      ok: false,
      code: "wasm-invalid-limits",
      message: `profile ${profile.id} requires 32-bit linear memory; memory64 limits are disallowed`,
    };
  }
  if (!isMem64 && profile.memory.addressType === "i64") {
    return {
      ok: false,
      code: "memory-address-type-mismatch",
      message: `profile ${profile.id} requires 64-bit linear memory (memory64 flags 0x05)`,
    };
  }
  const isShared = limits.shared === true;
  if (isShared && profile.memory.allowShared !== true) {
    return {
      ok: false,
      code: "shared-memory-disallowed",
      message: `profile ${profile.id} does not allow shared linear memory`,
    };
  }
  if (memIndex === 0 && !isShared && profile.memory.requireShared === true) {
    return {
      ok: false,
      code: "shared-memory-required",
      message: `profile ${profile.id} requires shared linear memory`,
    };
  }
  const minHi = limits.minHi ?? 0;
  if (
    Number.isInteger(limits.min) === false ||
    limits.min < 0 ||
    Number.isInteger(minHi) === false ||
    minHi < 0
  ) {
    return {
      ok: false,
      code: "memory-limit-invalid",
      message: `memory min pages must be a non-negative integer, got ${String(limits.min)}`,
    };
  }
  if (limits.max === null) {
    const canRelaxNoMax =
      allowUnboundedMemory &&
      profile.threads !== true &&
      limits.shared !== true &&
      (limits.memory64 === true) === (profile.memory.addressType === "i64");
    if (profile.memory.requireExplicitMax && !canRelaxNoMax) {
      return {
        ok: false,
        code: "memory-unbounded",
        message: `profile ${profile.id} requires an explicit memory max limit (<= ${String(profile.memory.maxPages)} pages)`,
      };
    }
    const minPages64 = safeU64Pages(limits.min, minHi);
    if (minPages64 === null || minPages64 > profile.memory.maxPages) {
      return {
        ok: false,
        code: "memory-limit-exceeded",
        message: `memory min exceeds profile ${profile.id} ceiling of ${String(profile.memory.maxPages)} pages`,
      };
    }
    return { ok: true };
  }
  const maxHi = limits.maxHi ?? 0;
  if (
    Number.isInteger(limits.max) === false ||
    limits.max < 0 ||
    Number.isInteger(maxHi) === false ||
    maxHi < 0
  ) {
    return {
      ok: false,
      code: "memory-limit-invalid",
      message: `memory max pages must be a non-negative integer, got ${String(limits.max)}`,
    };
  }
  if (minHi > maxHi || (minHi === maxHi && limits.min > limits.max)) {
    return {
      ok: false,
      code: "memory-limit-invalid",
      message: `memory min (${String(limits.min)}) exceeds memory max (${String(limits.max)})`,
    };
  }
  const maxPages64 = safeU64Pages(limits.max, maxHi);
  if (maxPages64 === null || maxPages64 > profile.memory.maxPages) {
    return {
      ok: false,
      code: "memory-limit-exceeded",
      message: `memory max (${maxPages64 !== null ? String(maxPages64) : `hi=${String(maxHi)},lo=${String(limits.max)}`} pages) exceeds profile ${profile.id} ceiling of ${String(profile.memory.maxPages)} pages`,
    };
  }
  return { ok: true };
}

/**
 * Validates one module import against a wasm32/wasm64 profile's import policy.
 *
 * - `wasm32-core` / `wasm64-core` refuses every import.
 * - `wasm32-browser` / `wasm64-browser` refuses all WASI imports (`wasi_snapshot_preview1`,
 *   `wasi_unstable`, `wasi:*`) and all host imports unless attested via `--host-imports-file`.
 * - `wasm32-wasi` / `wasm64-wasi` permits only function imports in the 22-function
 *   `wasi_snapshot_preview1` baseline allowlist (plus opt-in functions matching `wasiGrants`)
 *   whose declared type matches the exact WASI preview1 signature.
 */
/** True when `profile` is a non-threads browser profile eligible for opt-in `--host-imports-file`. */
export function isBrowserHostImportsProfile(profile: WasmProfile): boolean {
  return profile.id === WASM32_BROWSER_PROFILE.id || profile.id === WASM64_BROWSER_PROFILE.id;
}

/** True when `profile` is a WASI preview1 profile eligible for opt-in `--wasi-grant`. */
export function isWasiProfile(profile: WasmProfile): boolean {
  return profile.imports.kind === "wasi-preview1" && profile.imports.allowWasi === true;
}

export function validateWasmImportForProfile(
  imp: WasmImport,
  funcType: WasmFuncType | null,
  profile: WasmProfile,
  hostImports?: readonly BrowserHostImportSpec[],
  allowUnboundedMemory: boolean = false,
  wasiGrants?: readonly WasiCapabilityGrant[],
): WasmPolicyCheck {
  const normGrants = normalizeWasiGrants(wasiGrants);
  if (normGrants.ok === false) {
    return {
      ok: false,
      code: "wasi-grant-disallowed",
      message: normGrants.message,
    };
  }
  if (normGrants.grants.length > 0 && !isWasiProfile(profile)) {
    return {
      ok: false,
      code: "wasi-grant-disallowed",
      message: `profile ${profile.id} does not support --wasi-grant`,
    };
  }
  if (profile.imports.allowWasi === false && isWasiModuleName(imp.module)) {
    return {
      ok: false,
      code: "wasi-import-disallowed",
      message: `target ${profile.target} forbids WASI import ${imp.module}.${imp.name}`,
    };
  }
  if (
    profile.imports.allowUnsharedMemoryImport === true &&
    imp.desc.kind === "memory" &&
    imp.module === "env" &&
    imp.name === "memory"
  ) {
    if (imp.desc.memoryType.limits.shared === true) {
      return {
        ok: false,
        code: "shared-memory-disallowed",
        message: `profile ${profile.id} allows env.memory import only when declared unshared`,
      };
    }
    return validateWasmMemoryLimits(imp.desc.memoryType.limits, profile, allowUnboundedMemory);
  }
  if (
    profile.imports.allowSharedMemoryImport === true &&
    imp.desc.kind === "memory" &&
    imp.module === "env" &&
    imp.name === "memory"
  ) {
    if (imp.desc.memoryType.limits.shared !== true) {
      return {
        ok: false,
        code: "shared-memory-required",
        message: `profile ${profile.id} allows env.memory import only when declared shared`,
      };
    }
    return validateWasmMemoryLimits(imp.desc.memoryType.limits, profile);
  }
  if (profile.imports.kind === "browser-none" && hostImports !== undefined && hostImports.length > 0) {
    if (!isBrowserHostImportsProfile(profile)) {
      return {
        ok: false,
        code: "host-imports-disallowed",
        message: `profile ${profile.id} does not support browser --host-imports-file`,
      };
    }
    if (imp.desc.kind !== "func") {
      return {
        ok: false,
        code: "import-not-allowed",
        message: `profile ${profile.id} browser host-imports allows only function imports, got ${imp.desc.kind} ${imp.module}.${imp.name}`,
      };
    }
    if (funcType === null) {
      return {
        ok: false,
        code: "import-signature-mismatch",
        message: `import ${imp.module}.${imp.name} has no resolved function type`,
      };
    }
    const spec = findBrowserHostImport(hostImports, imp.module, imp.name);
    if (spec === null) {
      return {
        ok: false,
        code: "import-not-allowed",
        message: `import ${imp.module}.${imp.name} is not declared in --host-imports-file`,
      };
    }
    if (!browserHostImportMatchesSignature(spec, funcType)) {
      return {
        ok: false,
        code: "import-signature-mismatch",
        message: `import ${imp.module}.${imp.name} signature does not match --host-imports-file declaration`,
      };
    }
    return { ok: true };
  }
  if (profile.imports.kind === "none" || profile.imports.kind === "browser-none") {
    return {
      ok: false,
      code: "import-not-allowed",
      message: `profile ${profile.id} does not allow import ${imp.module}.${imp.name}`,
    };
  }
  if (imp.desc.kind !== "func") {
    return {
      ok: false,
      code: "import-not-allowed",
      message: `profile ${profile.id} allows only function imports from ${WASI_PREVIEW1_MODULE}, got ${imp.desc.kind} ${imp.module}.${imp.name}`,
    };
  }
  if (funcType === null) {
    return {
      ok: false,
      code: "import-signature-mismatch",
      message: `import ${imp.module}.${imp.name} has no resolved function type`,
    };
  }
  const checked = checkWasiImport(imp.module, imp.name, funcType, normGrants.grants);
  if (checked.ok === false) {
    return { ok: false, code: checked.code, message: checked.message };
  }
  return { ok: true };
}

/**
 * Resolves whether bounded `memory.grow` is permitted for a WebAssembly profile.
 *
 * - Shared / threads profiles (`profile.threads === true`) ALWAYS forbid `memory.grow`.
 * - Strict kernel profiles (`profile.strictKernel === true`, importing host-provided memory) ALWAYS forbid `memory.grow`.
 * - Minimal leaf profiles (`zerolang-wasm32-leaf-v1`, `zerolang-wasm64-leaf-v1`) ALWAYS forbid `memory.grow`.
 * - Profiles with `profile.memory.allowMemoryGrow === true` (e.g., `wasm32-wasi`) allow bounded `memory.grow` by default.
 * - Other non-leaf, non-shared module profiles (`wasm32-simd`, `wasm32-browser`, `wasm64-simd`, `wasm64-browser`)
 *   enable bounded `memory.grow` only when explicitly requested via `allowBoundedMemoryGrow === true`.
 */
export function resolveEffectiveAllowMemoryGrow(
  profile: WasmProfile,
  allowBoundedMemoryGrow?: boolean,
): boolean {
  if (profile.threads === true) return false;
  if (profile.strictKernel === true) return false;
  if (profile.id === WASM32_LEAF_PROFILE.id || profile.id === WASM64_LEAF_PROFILE.id) return false;
  if (profile.memory.allowMemoryGrow) return true;
  return allowBoundedMemoryGrow === true;
}
