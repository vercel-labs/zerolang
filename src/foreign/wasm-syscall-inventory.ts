/**
 * Conditional whole-module WASI Preview 1 syscall & host-import inventory for foreign `.wasm`
 * binaries (`zero syscalls-inventory --wasm <path>`).
 *
 * Classifies every imported function against canonical WASI Preview 1 capability tiers
 * (`t0-safe`, `t0-ext`, `t1-fs-ro`, `t2-fs-rw`, `t5-net`, `forbidden`), flags non-WASI host
 * escape imports, attributes direct `call`/`return_call` sites across all defined functions,
 * and reports `call_indirect` counts so callers know whether the call graph is closed.
 *
 * Pure erasable TypeScript with zero `BigInt` and zero imports from `src/experimental/`.
 */
import { createHash } from "node:crypto";
import type { SyscallTier } from "../verify/syscall-catalog.ts";
import { decodeWasmModule } from "../wasm/decode.ts";
import { EMPTY_WASM_FEATURES, type WasmFeatureSet } from "../wasm/types.ts";

export const FOREIGN_WASM_SYSCALL_INVENTORY_SCHEMA = "zerolang-foreign-wasm-syscall-inventory-v1";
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

export function isWasiPreview1Module(modName: string): boolean {
  return modName === "wasi_snapshot_preview1" || modName === "wasi_unstable";
}

export function lookupWasiSyscall(name: string): WasiSyscallCatalogEntry | null {
  return WASI_BY_NAME.get(name) ?? null;
}

export type WasmImportedSyscallSummary = {
  readonly func_index: number;
  readonly module: string;
  readonly name: string;
  readonly wasi_standard: boolean;
  readonly tier: SyscallTier | "unknown";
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
  readonly tier: SyscallTier | "unknown";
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
  readonly target: "wasm32-wasi";
  readonly imported_func_count: number;
  readonly defined_func_count: number;
  readonly call_site_count: number;
  readonly indirect_call_count: number;
  readonly non_wasi_import_count: number;
  readonly forbidden_import_count: number;
  readonly conditional_syscalls: readonly string[];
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
 */
export function buildForeignWasmSyscallInventory(
  bytes: Uint8Array,
  opts: {
    readonly matchFilter?: string | null;
    readonly features?: WasmFeatureSet;
  } = {},
): ForeignWasmSyscallInventoryResult {
  if (bytes.length > MAX_WASM_INVENTORY_BYTES) {
    return {
      ok: false,
      code: "module-too-large",
      message: `WebAssembly module (${String(bytes.length)} bytes) exceeds ${String(MAX_WASM_INVENTORY_BYTES)}-byte cap`,
    };
  }
  const decoded = decodeWasmModule(bytes, {
    simd: true,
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
  const wasmSha256 = "sha256:" + createHash("sha256").update(bytes).digest("hex");
  const matchFilter = opts.matchFilter ?? null;

  // Map imported function index -> classified import info (matching each distinct import ONCE).
  type ImportedFuncInfo = {
    readonly funcIndex: number;
    readonly module: string;
    readonly name: string;
    readonly matchesFilter: boolean;
    readonly wasiStandard: boolean;
    readonly tier: SyscallTier | "unknown";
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
    const tier: SyscallTier | "unknown" = wasiStandard
      ? catalogEntry!.tier
      : !isWasiMod
        ? "forbidden"
        : "unknown";
    const permanentlyForbidden = !isWasiMod;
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
  const forbiddenSet = new Set<string>();
  let nonWasiCount = 0;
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
    target: "wasm32-wasi",
    imported_func_count: importedFuncCount,
    defined_func_count: mod.codes.length,
    call_site_count: callSites.length,
    indirect_call_count: indirectCallCount,
    non_wasi_import_count: nonWasiCount,
    forbidden_import_count: forbiddenCount,
    conditional_syscalls: Array.from(conditionalSet).sort(),
    forbidden_imports: Array.from(forbiddenSet).sort(),
    imports: importsOut,
    call_sites: callSites,
    truncated,
  };
}
