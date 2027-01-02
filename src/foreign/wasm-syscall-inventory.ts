/**
 * Conditional whole-module WASI Preview 1 syscall & host-import inventory for foreign `.wasm`
 * binaries (`zero syscalls-inventory --wasm <path>`).
 *
 * Classifies every imported function against canonical WASI Preview 1 capability tiers
 * (`t0-safe`, `t0-ext`, `t1-fs-ro`, `t2-fs-rw`, `t5-net`), separates explicitly forbidden
 * host-escape imports (`forbidden`) from unmodeled non-WASI-P1 interfaces (`non-wasi-unmodeled`,
 * including WASI Preview 2 `wasi:*` and custom `env.*` imports) and unknown WASI Preview 1 names
 * (`unknown`), auto-detects `memory64` (`wasm64-wasi` vs `wasm32-wasi`), attributes direct
 * `call`/`return_call` sites across all defined functions, and reports `call_indirect` counts
 * so callers know whether the call graph is closed.
 *
 * Pure erasable TypeScript with zero `BigInt` and zero imports from `src/experimental/`.
 */
import { createHash } from "node:crypto";
import { PERMANENTLY_FORBIDDEN_SYSCALLS, type SyscallTier } from "../verify/syscall-catalog.ts";
import {
  decodeWasmComponent,
  type WasmDecodedComponent,
} from "../wasm/component.ts";
import { decodeWasmModule, type WasmDecodedModule } from "../wasm/decode.ts";
import { EMPTY_WASM_FEATURES, type WasmFeatureSet } from "../wasm/types.ts";

export const FOREIGN_WASM_SYSCALL_INVENTORY_SCHEMA = "zerolang-foreign-wasm-syscall-inventory-v1";
export const FOREIGN_WASM_COMPONENT_INVENTORY_SCHEMA = "zerolang-foreign-wasm-component-inventory-v1";
export const MAX_WASM_INVENTORY_BYTES = 16 * 1024 * 1024;
const MAX_WASM_CALL_SITES = 4096;
const MAX_WASM_IMPORTS_LISTED = 16384;
const MAX_WASM_NAME_CHARS = 256;
/** Fail-closed ceiling on raw import/module/export identifier length before matching. */
export const MAX_WASM_RAW_NAME_CHARS = 16384;
const MAX_WASM_SCAN_INSNS = 2_000_000;

function sanitizeWasmName(raw: string): string {
  const sliced = raw.length > MAX_WASM_NAME_CHARS ? raw.slice(0, MAX_WASM_NAME_CHARS) : raw;
  let out = "";
  for (let i = 0; i < sliced.length; i++) {
    const code = sliced.charCodeAt(i);
    out += code < 0x20 || code === 0x7f ? "?" : sliced[i]!;
  }
  return out;
}

export type WasiSyscallCatalogEntry = {
  readonly name: string;
  readonly tier: SyscallTier;
};

/** Canonical WASI Preview 1 (`wasi_snapshot_preview1` / `wasi_unstable`) syscall capability tiers. */
export const WASI_PREVIEW1_CATALOG: readonly WasiSyscallCatalogEntry[] = [
  // t0-safe: stdio/stream I/O, args/env, clocks, entropy, exit, cooperative yield
  { name: "proc_exit", tier: "t0-safe" },
  { name: "fd_read", tier: "t0-safe" },
  { name: "fd_write", tier: "t0-safe" },
  { name: "fd_close", tier: "t0-safe" },
  { name: "fd_seek", tier: "t0-safe" },
  { name: "fd_tell", tier: "t0-safe" },
  { name: "fd_pread", tier: "t0-safe" },
  { name: "fd_pwrite", tier: "t0-safe" },
  { name: "fd_fdstat_get", tier: "t0-safe" },
  { name: "fd_filestat_get", tier: "t0-safe" },
  { name: "fd_advise", tier: "t0-safe" },
  { name: "args_get", tier: "t0-safe" },
  { name: "args_sizes_get", tier: "t0-safe" },
  { name: "environ_get", tier: "t0-safe" },
  { name: "environ_sizes_get", tier: "t0-safe" },
  { name: "clock_time_get", tier: "t0-safe" },
  { name: "clock_res_get", tier: "t0-safe" },
  { name: "random_get", tier: "t0-safe" },
  { name: "sched_yield", tier: "t0-safe" },

  // t0-ext: polling, fd flags/rights/sync/renumber, signals
  { name: "poll_oneoff", tier: "t0-ext" },
  { name: "fd_fdstat_set_flags", tier: "t0-ext" },
  { name: "fd_fdstat_set_rights", tier: "t0-ext" },
  { name: "fd_sync", tier: "t0-ext" },
  { name: "fd_datasync", tier: "t0-ext" },
  { name: "fd_renumber", tier: "t0-ext" },
  { name: "proc_raise", tier: "t0-ext" },

  // t1-fs-ro: preopens, read-only path lookup & directory enumeration
  { name: "fd_prestat_get", tier: "t1-fs-ro" },
  { name: "fd_prestat_dir_name", tier: "t1-fs-ro" },
  { name: "fd_readdir", tier: "t1-fs-ro" },
  { name: "path_open", tier: "t1-fs-ro" },
  { name: "path_filestat_get", tier: "t1-fs-ro" },
  { name: "path_readlink", tier: "t1-fs-ro" },

  // t2-fs-rw: mutating filesystem operations
  { name: "path_create_directory", tier: "t2-fs-rw" },
  { name: "path_unlink_file", tier: "t2-fs-rw" },
  { name: "path_remove_directory", tier: "t2-fs-rw" },
  { name: "path_rename", tier: "t2-fs-rw" },
  { name: "path_link", tier: "t2-fs-rw" },
  { name: "path_symlink", tier: "t2-fs-rw" },
  { name: "path_filestat_set_times", tier: "t2-fs-rw" },
  { name: "fd_filestat_set_size", tier: "t2-fs-rw" },
  { name: "fd_filestat_set_times", tier: "t2-fs-rw" },
  { name: "fd_allocate", tier: "t2-fs-rw" },

  // t5-net: WASI Preview 1 sockets
  { name: "sock_accept", tier: "t5-net" },
  { name: "sock_recv", tier: "t5-net" },
  { name: "sock_send", tier: "t5-net" },
  { name: "sock_shutdown", tier: "t5-net" },
];

const WASI_BY_NAME = new Map<string, WasiSyscallCatalogEntry>();
for (let i = 0; i < WASI_PREVIEW1_CATALOG.length; i++) {
  const e = WASI_PREVIEW1_CATALOG[i]!;
  WASI_BY_NAME.set(e.name, e);
}

/**
 * Closed, audited deny-list of Wasm host-import names that represent process creation,
 * shell/dynamic-code execution, or Linux kernel-escape surfaces (precedent: Linux seccomp /
 * `PERMANENTLY_FORBIDDEN_SYSCALLS`, Emscripten JS-eval escapes, and WASIX process-spawn escapes).
 *
 * Non-WASI-Preview-1 imports NOT in this set (such as WASI Preview 2 `wasi:*` interfaces or
 * custom `env.*` / application host functions) are classified as `"non-wasi-unmodeled"` with
 * `permanently_forbidden: false` and surfaced in `unmodeled_imports`, rather than falsely
 * conflated with permanently forbidden escapes.
 */
const EXTRA_FORBIDDEN_WASM_IMPORT_NAMES: readonly string[] = [
  // POSIX / libc process-creation & dynamic-loader escapes
  "system",
  "popen",
  "posix_spawn",
  "posix_spawnp",
  "execv",
  "execvp",
  "execvpe",
  "execl",
  "execlp",
  "execle",
  "fexecve",
  "dlopen",
  "dlmopen",
  "dlsym",
  // WASIX process-creation escapes
  "proc_fork",
  "proc_exec",
  "proc_exec2",
  "proc_exec3",
  "proc_spawn",
  "proc_spawn2",
  // Emscripten JS-eval / arbitrary host-code execution escapes
  "emscripten_run_script",
  "_emscripten_run_script",
  "emscripten_run_script_int",
  "emscripten_run_script_string",
  "emscripten_asm_const_int",
  "emscripten_asm_const_double",
  "emscripten_asm_const_async_on_main_thread",
  // Explicit host-exec / dynamic-eval escapes
  "host_exec",
  "eval",
  "Function",
];

export const FORBIDDEN_WASM_IMPORT_NAMES: readonly string[] = (() => {
  const out: string[] = [];
  const seen = new Set<string>();
  for (let i = 0; i < PERMANENTLY_FORBIDDEN_SYSCALLS.length; i++) {
    const n = PERMANENTLY_FORBIDDEN_SYSCALLS[i]!;
    if (!seen.has(n)) {
      seen.add(n);
      out.push(n);
    }
  }
  for (let i = 0; i < EXTRA_FORBIDDEN_WASM_IMPORT_NAMES.length; i++) {
    const n = EXTRA_FORBIDDEN_WASM_IMPORT_NAMES[i]!;
    if (!seen.has(n)) {
      seen.add(n);
      out.push(n);
    }
  }
  return out;
})();

const FORBIDDEN_WASM_IMPORT_SET: ReadonlySet<string> = new Set<string>(FORBIDDEN_WASM_IMPORT_NAMES);

export function isWasiPreview1Module(modName: string): boolean {
  return modName === "wasi_snapshot_preview1" || modName === "wasi_unstable";
}

export function lookupWasiSyscall(name: string): WasiSyscallCatalogEntry | null {
  return WASI_BY_NAME.get(name) ?? null;
}

/** True when `(modName, importName)` is an explicitly forbidden host/process/eval escape. */
export function isPermanentlyForbiddenWasmImport(modName: string, importName: string): boolean {
  if (isWasiPreview1Module(modName) && WASI_BY_NAME.has(importName)) {
    return false;
  }
  return FORBIDDEN_WASM_IMPORT_SET.has(importName);
}

/** Detects whether any imported or defined linear memory uses W3C WebAssembly Memory64 (`i64`). */
function detectMemory64(mod: WasmDecodedModule): boolean {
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

export type WasmImportTier = SyscallTier | "non-wasi-unmodeled" | "unknown";

export type WasmImportedSyscallSummary = {
  readonly func_index: number;
  readonly module: string;
  readonly name: string;
  readonly wasi_standard: boolean;
  readonly tier: WasmImportTier;
  readonly permanently_forbidden: boolean;
  readonly call_count: number;
};

export type WasmSyscallCallSite = {
  readonly caller_func_index: number;
  readonly caller_name: string;
  readonly offset: number;
  readonly opcode: "call" | "return_call";
  readonly target_func_index: number;
  readonly module: string;
  readonly name: string;
  readonly wasi_standard: boolean;
  readonly tier: WasmImportTier;
  readonly permanently_forbidden: boolean;
};

export type ForeignWasmSyscallInventoryReport = {
  readonly schema: "zerolang-foreign-wasm-syscall-inventory-v1";
  readonly ok: true;
  readonly code: "inventory";
  readonly verified: false;
  readonly whole_image_status: "unknown";
  readonly inventory_status: "conditional";
  readonly wasm_sha256: string;
  readonly target: "wasm32-wasi" | "wasm64-wasi";
  readonly memory64: boolean;
  readonly imported_func_count: number;
  readonly defined_func_count: number;
  readonly call_site_count: number;
  readonly indirect_call_count: number;
  readonly non_wasi_import_count: number;
  readonly unmodeled_import_count: number;
  readonly forbidden_import_count: number;
  readonly conditional_syscalls: readonly string[];
  readonly unmodeled_imports: readonly string[];
  readonly forbidden_imports: readonly string[];
  readonly imports: readonly WasmImportedSyscallSummary[];
  readonly call_sites: readonly WasmSyscallCallSite[];
  readonly truncated: boolean;
};

export type ForeignWasmSyscallInventoryResult =
  | ForeignWasmSyscallInventoryReport
  | { readonly ok: false; readonly code: string; readonly message: string };

/**
 * Builds a conditional WASI Preview 1 & host-import syscall inventory for a `.wasm` binary.
 * Auto-detects `memory64` by default per the W3C WebAssembly Memory64 specification (pass
 * `memory64: false` to refuse memory64 modules fail-closed).
 */
export function buildForeignWasmSyscallInventory(
  bytes: Uint8Array,
  opts: {
    readonly matchFilter?: string | null;
    readonly features?: WasmFeatureSet;
    readonly memory64?: boolean;
  } = {},
): ForeignWasmSyscallInventoryResult {
  if (bytes.length > MAX_WASM_INVENTORY_BYTES) {
    return {
      ok: false,
      code: "module-too-large",
      message: `WebAssembly module (${String(bytes.length)} bytes) exceeds ${String(MAX_WASM_INVENTORY_BYTES)}-byte cap`,
    };
  }
  const allowMemory64 = opts.memory64 ?? true;
  const decoded = decodeWasmModule(bytes, {
    simd: true,
    memory64: allowMemory64,
    features: opts.features ?? EMPTY_WASM_FEATURES,
  });
  if (decoded.ok === false) {
    return {
      ok: false,
      code: decoded.code,
      message: decoded.message,
    };
  }

  const mod = decoded.module;
  const isMemory64 = detectMemory64(mod);
  const wasmSha256 = "sha256:" + createHash("sha256").update(bytes).digest("hex");
  const matchFilter = opts.matchFilter ?? null;

  // Map imported function index -> classified import info (matching each distinct import ONCE).
  type ImportedFuncInfo = {
    readonly funcIndex: number;
    readonly module: string;
    readonly name: string;
    readonly matchesFilter: boolean;
    readonly wasiStandard: boolean;
    readonly tier: WasmImportTier;
    readonly permanentlyForbidden: boolean;
    callCount: number;
  };
  const hasFilter = matchFilter !== null && matchFilter.length > 0;
  const importedFuncs: ImportedFuncInfo[] = [];
  for (let i = 0; i < mod.imports.length; i++) {
    const imp = mod.imports[i]!;
    if (imp.desc.kind !== "func") continue;
    if (imp.module.length > MAX_WASM_RAW_NAME_CHARS || imp.name.length > MAX_WASM_RAW_NAME_CHARS) {
      return {
        ok: false,
        code: "wasm-name-too-long",
        message: `WebAssembly import identifier exceeds ${String(MAX_WASM_RAW_NAME_CHARS)}-character ceiling`,
      };
    }
    const funcIndex = importedFuncs.length;
    const isWasiMod = isWasiPreview1Module(imp.module);
    const catalogEntry = isWasiMod ? lookupWasiSyscall(imp.name) : null;
    const wasiStandard = isWasiMod && catalogEntry !== null;
    const permanentlyForbidden = !wasiStandard && isPermanentlyForbiddenWasmImport(imp.module, imp.name);
    const tier: WasmImportTier = wasiStandard
      ? catalogEntry!.tier
      : permanentlyForbidden
        ? "forbidden"
        : isWasiMod
          ? "unknown"
          : "non-wasi-unmodeled";
    const matchesFilter =
      !hasFilter ||
      imp.name.indexOf(matchFilter!) >= 0 ||
      imp.module.indexOf(matchFilter!) >= 0;
    importedFuncs.push({
      funcIndex,
      module: sanitizeWasmName(imp.module),
      name: sanitizeWasmName(imp.name),
      matchesFilter,
      wasiStandard,
      tier,
      permanentlyForbidden,
      callCount: 0,
    });
  }

  const exportByFunc = new Map<number, { readonly sanitized: string; readonly matchesFilter: boolean }>();
  for (let i = 0; i < mod.exports.length; i++) {
    const exp = mod.exports[i]!;
    if (exp.kind === "func" && !exportByFunc.has(exp.index)) {
      if (exp.name.length > MAX_WASM_RAW_NAME_CHARS) {
        return {
          ok: false,
          code: "wasm-name-too-long",
          message: `WebAssembly export identifier exceeds ${String(MAX_WASM_RAW_NAME_CHARS)}-character ceiling`,
        };
      }
      exportByFunc.set(exp.index, {
        sanitized: sanitizeWasmName(exp.name),
        matchesFilter: !hasFilter || exp.name.indexOf(matchFilter!) >= 0,
      });
    }
  }

  const callSites: WasmSyscallCallSite[] = [];
  let indirectCallCount = 0;
  let scannedInsns = 0;
  let truncated = false;
  const importedFuncCount = importedFuncs.length;

  for (let ci = 0; ci < mod.codes.length; ci++) {
    if (scannedInsns >= MAX_WASM_SCAN_INSNS) {
      truncated = true;
      break;
    }
    const body = mod.codes[ci]!;
    const callerIdx = importedFuncCount + ci;
    const expInfo = exportByFunc.get(callerIdx);
    const fallbackName = `func_${String(callerIdx)}`;
    const callerName = expInfo !== undefined ? expInfo.sanitized : fallbackName;
    const callerMatches =
      expInfo !== undefined
        ? expInfo.matchesFilter
        : !hasFilter || fallbackName.indexOf(matchFilter!) >= 0;

    for (let k = 0; k < body.insns.length; k++) {
      scannedInsns += 1;
      if (scannedInsns > MAX_WASM_SCAN_INSNS) {
        truncated = true;
        break;
      }
      const insn = body.insns[k]!;
      const op = insn.opcode;
      if (op === 0x11 || op === 0x13) {
        if (callerMatches) indirectCallCount += 1;
        continue;
      }
      if ((op === 0x10 || op === 0x12) && insn.imm.kind === "u32") {
        const targetIdx = insn.imm.value;
        if (targetIdx < 0 || targetIdx >= importedFuncCount) continue;
        const target = importedFuncs[targetIdx]!;
        if (!callerMatches && !target.matchesFilter) continue;
        target.callCount += 1;
        if (callSites.length < MAX_WASM_CALL_SITES) {
          callSites.push({
            caller_func_index: callerIdx,
            caller_name: callerName,
            offset: insn.offset,
            opcode: op === 0x12 ? "return_call" : "call",
            target_func_index: targetIdx,
            module: target.module,
            name: target.name,
            wasi_standard: target.wasiStandard,
            tier: target.tier,
            permanently_forbidden: target.permanentlyForbidden,
          });
        } else {
          truncated = true;
        }
      }
    }
  }

  const importsOut: WasmImportedSyscallSummary[] = [];
  const conditionalSet = new Set<string>();
  const unmodeledSet = new Set<string>();
  const forbiddenSet = new Set<string>();
  let nonWasiCount = 0;
  let unmodeledCount = 0;
  let forbiddenCount = 0;

  for (let i = 0; i < importedFuncs.length; i++) {
    const info = importedFuncs[i]!;
    if (hasFilter && info.callCount === 0 && !info.matchesFilter) {
      continue;
    }
    if (!info.wasiStandard) nonWasiCount += 1;
    if (info.permanentlyForbidden) {
      forbiddenCount += 1;
      forbiddenSet.add(`${info.module}.${info.name}`);
    } else if (info.wasiStandard) {
      conditionalSet.add(info.name);
    } else {
      unmodeledCount += 1;
      unmodeledSet.add(`${info.module}.${info.name}`);
    }
    if (importsOut.length < MAX_WASM_IMPORTS_LISTED) {
      importsOut.push({
        func_index: info.funcIndex,
        module: info.module,
        name: info.name,
        wasi_standard: info.wasiStandard,
        tier: info.tier,
        permanently_forbidden: info.permanentlyForbidden,
        call_count: info.callCount,
      });
    } else {
      truncated = true;
    }
  }

  return {
    schema: FOREIGN_WASM_SYSCALL_INVENTORY_SCHEMA,
    ok: true,
    code: "inventory",
    verified: false,
    whole_image_status: "unknown",
    inventory_status: "conditional",
    wasm_sha256: wasmSha256,
    target: isMemory64 ? "wasm64-wasi" : "wasm32-wasi",
    memory64: isMemory64,
    imported_func_count: importedFuncCount,
    defined_func_count: mod.codes.length,
    call_site_count: callSites.length,
    indirect_call_count: indirectCallCount,
    non_wasi_import_count: nonWasiCount,
    unmodeled_import_count: unmodeledCount,
    forbidden_import_count: forbiddenCount,
    conditional_syscalls: Array.from(conditionalSet).sort(),
    unmodeled_imports: Array.from(unmodeledSet).sort(),
    forbidden_imports: Array.from(forbiddenSet).sort(),
    imports: importsOut,
    call_sites: callSites,
    truncated,
  };
}

export type ForeignWasmComponentCoreModuleInventory = {
  readonly path: string;
  readonly component_path: string;
  readonly core_module_index: number;
  readonly byte_offset: number;
  readonly byte_length: number;
  readonly sha256: string;
  readonly inventory: ForeignWasmSyscallInventoryReport;
};

export type ForeignWasmComponentInventoryReport = {
  readonly schema: "zerolang-foreign-wasm-component-inventory-v1";
  readonly ok: true;
  readonly code: "inventory";
  readonly verified: false;
  readonly whole_image_status: "unknown";
  readonly inventory_status: "conditional";
  readonly component_sha256: string;
  readonly version: number;
  readonly layer: number;
  readonly nested_component_count: number;
  readonly core_module_count: number;
  readonly component_imports: readonly { readonly name: string; readonly kind: string }[];
  readonly component_exports: readonly { readonly name: string; readonly sort: string; readonly index: number }[];
  readonly total_imported_func_count: number;
  readonly total_defined_func_count: number;
  readonly total_call_site_count: number;
  readonly total_indirect_call_count: number;
  readonly total_unmodeled_import_count: number;
  readonly total_forbidden_import_count: number;
  readonly conditional_syscalls: readonly string[];
  readonly unmodeled_imports: readonly string[];
  readonly forbidden_imports: readonly string[];
  readonly core_modules: readonly ForeignWasmComponentCoreModuleInventory[];
  readonly truncated: boolean;
};

export type ForeignWasmComponentInventoryResult =
  | ForeignWasmComponentInventoryReport
  | { readonly ok: false; readonly code: string; readonly message: string; readonly offset?: number; readonly path?: string };

function countNestedComponents(comp: WasmDecodedComponent): number {
  let count = 0;
  for (let i = 0; i < comp.nestedComponents.length; i++) {
    count += 1 + countNestedComponents(comp.nestedComponents[i]!);
  }
  return count;
}

/**
 * Builds a conditional read-only syscall & import inventory for a WebAssembly Component Model
 * binary (`00 61 73 6d 0d 00 01 00`) by fail-closed decoding the component binary layer,
 * validating nested components/aliases/instantiations, extracting every embedded Core Wasm
 * module, and running `buildForeignWasmSyscallInventory` over each extracted module.
 */
export function buildForeignWasmComponentSyscallInventory(
  bytes: Uint8Array,
  opts: {
    readonly matchFilter?: string | null;
    readonly features?: WasmFeatureSet;
    readonly memory64?: boolean;
  } = {},
): ForeignWasmComponentInventoryResult {
  if (bytes.length > MAX_WASM_INVENTORY_BYTES) {
    return {
      ok: false,
      code: "module-too-large",
      message: `WebAssembly component (${String(bytes.length)} bytes) exceeds ${String(MAX_WASM_INVENTORY_BYTES)}-byte cap`,
    };
  }
  const allowMemory64 = opts.memory64 ?? true;
  const features = opts.features ?? EMPTY_WASM_FEATURES;
  const decoded = decodeWasmComponent(bytes, {
    maxBytes: MAX_WASM_INVENTORY_BYTES,
    simd: true,
    memory64: allowMemory64,
    features,
  });
  if (decoded.ok === false) {
    return {
      ok: false,
      code: decoded.code,
      message: decoded.message,
      offset: decoded.offset,
      path: decoded.path,
    };
  }

  const componentImports: { readonly name: string; readonly kind: string }[] = [];
  for (let i = 0; i < decoded.component.imports.length; i++) {
    const imp = decoded.component.imports[i]!;
    if (imp.name.name.length > MAX_WASM_RAW_NAME_CHARS) {
      return {
        ok: false,
        code: "wasm-name-too-long",
        message: `WebAssembly component import identifier exceeds ${String(MAX_WASM_RAW_NAME_CHARS)}-character ceiling`,
      };
    }
    componentImports.push({
      name: sanitizeWasmName(imp.name.name),
      kind: imp.externType.kind,
    });
  }

  const componentExports: { readonly name: string; readonly sort: string; readonly index: number }[] = [];
  for (let i = 0; i < decoded.component.exports.length; i++) {
    const exp = decoded.component.exports[i]!;
    if (exp.name.name.length > MAX_WASM_RAW_NAME_CHARS) {
      return {
        ok: false,
        code: "wasm-name-too-long",
        message: `WebAssembly component export identifier exceeds ${String(MAX_WASM_RAW_NAME_CHARS)}-character ceiling`,
      };
    }
    const sortStr = exp.sort.kind === "core" ? `core:${exp.sort.coreSort}` : exp.sort.kind;
    componentExports.push({
      name: sanitizeWasmName(exp.name.name),
      sort: sortStr,
      index: exp.index,
    });
  }

  const coreModulesOut: ForeignWasmComponentCoreModuleInventory[] = [];
  const conditionalSet = new Set<string>();
  const unmodeledSet = new Set<string>();
  const forbiddenSet = new Set<string>();
  let totalImportedFuncs = 0;
  let totalDefinedFuncs = 0;
  let totalCallSites = 0;
  let totalIndirectCalls = 0;
  let totalUnmodeled = 0;
  let totalForbidden = 0;
  let truncated = false;

  for (let i = 0; i < decoded.coreModules.length; i++) {
    const cm = decoded.coreModules[i]!;
    const inv = buildForeignWasmSyscallInventory(cm.bytes, {
      matchFilter: opts.matchFilter,
      features,
      memory64: allowMemory64,
    });
    if (inv.ok === false) {
      return {
        ok: false,
        code: inv.code,
        message: `embedded core module ${cm.path}: ${inv.message}`,
        offset: cm.byteOffset,
        path: cm.path,
      };
    }
    totalImportedFuncs += inv.imported_func_count;
    totalDefinedFuncs += inv.defined_func_count;
    totalCallSites += inv.call_site_count;
    totalIndirectCalls += inv.indirect_call_count;
    totalUnmodeled += inv.unmodeled_import_count;
    totalForbidden += inv.forbidden_import_count;
    if (inv.truncated) truncated = true;

    for (let k = 0; k < inv.conditional_syscalls.length; k++) {
      conditionalSet.add(inv.conditional_syscalls[k]!);
    }
    for (let k = 0; k < inv.unmodeled_imports.length; k++) {
      unmodeledSet.add(inv.unmodeled_imports[k]!);
    }
    for (let k = 0; k < inv.forbidden_imports.length; k++) {
      forbiddenSet.add(inv.forbidden_imports[k]!);
    }
    coreModulesOut.push({
      path: cm.path,
      component_path: cm.componentPath,
      core_module_index: cm.coreModuleIndex,
      byte_offset: cm.byteOffset,
      byte_length: cm.byteLength,
      sha256: cm.sha256,
      inventory: inv,
    });
  }

  return {
    schema: FOREIGN_WASM_COMPONENT_INVENTORY_SCHEMA,
    ok: true,
    code: "inventory",
    verified: false,
    whole_image_status: "unknown",
    inventory_status: "conditional",
    component_sha256: decoded.component.sha256,
    version: decoded.component.version,
    layer: decoded.component.layer,
    nested_component_count: countNestedComponents(decoded.component),
    core_module_count: coreModulesOut.length,
    component_imports: componentImports,
    component_exports: componentExports,
    total_imported_func_count: totalImportedFuncs,
    total_defined_func_count: totalDefinedFuncs,
    total_call_site_count: totalCallSites,
    total_indirect_call_count: totalIndirectCalls,
    total_unmodeled_import_count: totalUnmodeled,
    total_forbidden_import_count: totalForbidden,
    conditional_syscalls: Array.from(conditionalSet).sort(),
    unmodeled_imports: Array.from(unmodeledSet).sort(),
    forbidden_imports: Array.from(forbiddenSet).sort(),
    core_modules: coreModulesOut,
    truncated,
  };
}
