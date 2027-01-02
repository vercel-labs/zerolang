/**
 * Full WebAssembly module execution-lifecycle gate (`P3.1` / `A2-04`).
 *
 * Enforces whole-module lifecycle safety beyond single-function verification:
 *   1. `start` function (`module.start !== null`): refused unless explicitly verified in
 *      `verified_start_func_index` (prevents unexported failing `start` traps).
 *   2. Tables & escaped `funcref`s (`module.tables`, `module.elements`, imported tables,
 *      `ref.func`/`call_indirect`/`return_call_indirect`): refused unless explicitly allowed.
 *   3. Multi-call store-invariant preservation: mutable globals or linear memory require
 *      `store_invariant_witnessed: true` when `multi_call_required: true`.
 *   4. Host function imports & callback re-entry: every imported function must appear in
 *      `non_reentrant_imports` (`"module.name"`), failing closed on undeclared imports.
 */
import { decodeWasmModule } from "./decode.ts";
import type { BrowserHostImportSpec } from "./host-imports.ts";
import type { WasmFeatureSet, WasmProfile } from "./types.ts";
import { validateWasmModuleBytes } from "./validate.ts";
import type { WasiCapabilityGrant } from "./wasi.ts";

export type WasmLifecycleDecodeOptions = {
  readonly simd?: boolean;
  readonly memory64?: boolean;
  readonly threads?: boolean;
  readonly features?: WasmFeatureSet;
  readonly profile?: WasmProfile;
  readonly allowBoundedMemoryGrow?: boolean;
  readonly allowUnboundedMemory?: boolean;
  readonly hostImports?: readonly BrowserHostImportSpec[];
  readonly wasiGrants?: readonly WasiCapabilityGrant[];
  readonly skipOracle?: boolean;
};

export type WasmImportId = {
  readonly module: string;
  readonly name: string;
};

export type WasmLifecyclePolicy = {
  readonly verified_start_func_index?: number | null;
  readonly allow_tables_and_elements?: boolean;
  readonly multi_call_required?: boolean;
  readonly store_invariant_witnessed?: boolean;
  readonly non_reentrant_imports?: readonly WasmImportId[];
};

export type WasmLifecycleViolation = {
  readonly code:
    | "wasm-decode-or-validate-failed"
    | "wasm-unverified-start-function"
    | "wasm-dynamic-table-or-funcref"
    | "wasm-reentrant-or-undeclared-import"
    | "wasm-multicall-store-invariant-unproved";
  readonly message: string;
};

export type WasmLifecycleGateReport = {
  readonly ok: boolean;
  readonly has_start_function: boolean;
  readonly table_count: number;
  readonly element_count: number;
  readonly mutable_global_count: number;
  readonly memory_count: number;
  readonly imported_func_count: number;
  readonly violations: readonly WasmLifecycleViolation[];
};

export function evaluateWasmLifecycleGate(
  moduleBytes: readonly number[] | Uint8Array,
  policy: WasmLifecyclePolicy = {},
  decodeOptions: WasmLifecycleDecodeOptions = {},
): WasmLifecycleGateReport {
  const violations: WasmLifecycleViolation[] = [];
  const arr: number[] = [];
  for (let i = 0; i < moduleBytes.length; i++) {
    arr.push(moduleBytes[i] as number);
  }
  const opts = {
    simd: decodeOptions.simd ?? true,
    memory64: decodeOptions.memory64 ?? false,
    threads: decodeOptions.threads ?? false,
    features: decodeOptions.features,
    profile: decodeOptions.profile,
    allowBoundedMemoryGrow: decodeOptions.allowBoundedMemoryGrow,
    allowUnboundedMemory: decodeOptions.allowUnboundedMemory,
    hostImports: decodeOptions.hostImports,
    wasiGrants: decodeOptions.wasiGrants,
    skipOracle: decodeOptions.skipOracle,
  };
  const val = validateWasmModuleBytes(arr, opts);
  const dec = decodeWasmModule(arr, {
    simd: opts.simd,
    memory64: opts.memory64,
    threads: opts.threads,
    features: opts.features,
  });

  if (!val.ok || !dec.ok) {
    violations.push({
      code: "wasm-decode-or-validate-failed",
      message: !val.ok
        ? `validation failed: ${val.code} (${val.message})`
        : !dec.ok
          ? `decode failed: ${dec.code}`
          : "decode or validation failed",
    });
    return {
      ok: false,
      has_start_function: false,
      table_count: 0,
      element_count: 0,
      mutable_global_count: 0,
      memory_count: 0,
      imported_func_count: 0,
      violations,
    };
  }

  const m = dec.module;
  const importedFuncCount = m.imports.filter((imp) => imp.desc.kind === "func").length;
  const hasStart = m.start !== null;
  if (m.start !== null) {
    if (
      policy.verified_start_func_index === undefined ||
      policy.verified_start_func_index !== m.start ||
      m.start < importedFuncCount
    ) {
      violations.push({
        code: "wasm-unverified-start-function",
        message:
          m.start < importedFuncCount
            ? `module start function ${String(m.start)} targets an imported host function`
            : `module defines start function ${String(m.start)} without matching verified_start_func_index`,
      });
    }
  }

  const allowTables = policy.allow_tables_and_elements === true;
  const importedTables = m.imports.filter((imp) => imp.desc.kind === "table").length;
  const totalTables = m.tables.length + importedTables;
  if (!allowTables && (totalTables > 0 || m.elements.length > 0)) {
    violations.push({
      code: "wasm-dynamic-table-or-funcref",
      message: `module uses ${String(totalTables)} table(s) and ${String(m.elements.length)} elem segment(s)`,
    });
  }
  if (!allowTables) {
    for (let ci = 0; ci < m.codes.length; ci++) {
      const insns = m.codes[ci]!.insns;
      for (let ii = 0; ii < insns.length; ii++) {
        const mnem = insns[ii]!.mnemonic;
        if (mnem === "ref.func" || mnem === "call_indirect" || mnem === "return_call_indirect") {
          violations.push({
            code: "wasm-dynamic-table-or-funcref",
            message: `code body #${String(ci)} contains dynamic dispatch/funcref op '${mnem}'`,
          });
          break;
        }
      }
    }
    for (let gi = 0; gi < m.globals.length; gi++) {
      const g = m.globals[gi]!;
      const hasRefFuncInit = g.init.some((ins) => ins.mnemonic === "ref.func");
      if (g.globalType.valType === "funcref" || hasRefFuncInit) {
        violations.push({
          code: "wasm-dynamic-table-or-funcref",
          message: `global #${String(gi)} uses funcref type or ref.func initializer`,
        });
      }
    }
    for (let ii = 0; ii < m.imports.length; ii++) {
      const imp = m.imports[ii]!;
      if (imp.desc.kind === "global" && imp.desc.globalType.valType === "funcref") {
        violations.push({
          code: "wasm-dynamic-table-or-funcref",
          message: `imported global (${JSON.stringify(imp.module)}, ${JSON.stringify(imp.name)}) has funcref type`,
        });
      }
    }
  }

  const allowedImports = new Set<string>();
  const rawAllowed = policy.non_reentrant_imports ?? [];
  for (let i = 0; i < rawAllowed.length; i++) {
    allowedImports.add(JSON.stringify([rawAllowed[i]!.module, rawAllowed[i]!.name]));
  }
  let importedFuncs = 0;
  let importedMems = 0;
  let mutableGlobals = 0;
  for (let i = 0; i < m.imports.length; i++) {
    const imp = m.imports[i]!;
    if (imp.desc.kind === "func") {
      importedFuncs += 1;
      const key = JSON.stringify([imp.module, imp.name]);
      if (!allowedImports.has(key)) {
        violations.push({
          code: "wasm-reentrant-or-undeclared-import",
          message: `imported host function (${JSON.stringify(imp.module)}, ${JSON.stringify(imp.name)}) is not declared non-reentrant`,
        });
      }
    } else if (imp.desc.kind === "memory") {
      importedMems += 1;
    } else if (imp.desc.kind === "global" && imp.desc.globalType.mutable) {
      mutableGlobals += 1;
    }
  }

  for (let i = 0; i < m.globals.length; i++) {
    if (m.globals[i]!.globalType.mutable) mutableGlobals += 1;
  }
  const totalMemories = m.memories.length + importedMems;

  const multiCall = policy.multi_call_required ?? true;
  if (multiCall && (mutableGlobals > 0 || totalMemories > 0) && policy.store_invariant_witnessed !== true) {
    violations.push({
      code: "wasm-multicall-store-invariant-unproved",
      message: `module has ${String(mutableGlobals)} mutable global(s) and ${String(totalMemories)} memory(ies) without store_invariant_witnessed`,
    });
  }

  return {
    ok: violations.length === 0,
    has_start_function: hasStart,
    table_count: totalTables,
    element_count: m.elements.length,
    mutable_global_count: mutableGlobals,
    memory_count: totalMemories,
    imported_func_count: importedFuncs,
    violations,
  };
}
