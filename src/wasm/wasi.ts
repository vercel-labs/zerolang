/**
 * WASI preview1 (`wasi_snapshot_preview1`) 18-function allowlist for `wasm32-wasi`.
 *
 * The allowlist mirrors the read-only `/fixture` plus stdio, argv, empty environment,
 * clock, random, and process exit boundary of the Linux guest runner. Mutating file
 * operations, directory creation or removal, sockets, signals, and polling are refused.
 */
import type { WasmFuncType, WasmIndexType, WasmValType } from "./types.ts";

export const WASI_PREVIEW1_MODULE = "wasi_snapshot_preview1";
export const WASI_UNSTABLE_MODULE = "wasi_unstable";
export const WASI_FIXTURE_PATH = "/fixture";
export const WASI_FIXTURE_FD = 3;

export type WasiCategory = "args" | "environ" | "clock" | "random" | "fd" | "path" | "proc";

export type WasiAllowedFunction =
  | "args_get"
  | "args_sizes_get"
  | "environ_get"
  | "environ_sizes_get"
  | "clock_time_get"
  | "fd_close"
  | "fd_fdstat_get"
  | "fd_filestat_get"
  | "fd_prestat_get"
  | "fd_prestat_dir_name"
  | "fd_read"
  | "fd_readdir"
  | "fd_seek"
  | "fd_write"
  | "path_filestat_get"
  | "path_open"
  | "proc_exit"
  | "random_get";

export type WasiImportSpec = {
  module: typeof WASI_PREVIEW1_MODULE;
  name: WasiAllowedFunction;
  params: readonly WasmValType[];
  results: readonly WasmValType[];
  category: WasiCategory;
  readOnlyFixture: boolean;
};

/**
 * The exact 18-function `wasi_snapshot_preview1` allowlist for `wasm32-wasi`.
 * Every function signature matches the WASI snapshot preview1 ABI.
 */
export const WASI_PREVIEW1_ALLOWLIST: readonly WasiImportSpec[] = [
  {
    module: WASI_PREVIEW1_MODULE,
    name: "args_get",
    params: ["i32", "i32"],
    results: ["i32"],
    category: "args",
    readOnlyFixture: false,
  },
  {
    module: WASI_PREVIEW1_MODULE,
    name: "args_sizes_get",
    params: ["i32", "i32"],
    results: ["i32"],
    category: "args",
    readOnlyFixture: false,
  },
  {
    module: WASI_PREVIEW1_MODULE,
    name: "environ_get",
    params: ["i32", "i32"],
    results: ["i32"],
    category: "environ",
    readOnlyFixture: false,
  },
  {
    module: WASI_PREVIEW1_MODULE,
    name: "environ_sizes_get",
    params: ["i32", "i32"],
    results: ["i32"],
    category: "environ",
    readOnlyFixture: false,
  },
  {
    module: WASI_PREVIEW1_MODULE,
    name: "clock_time_get",
    params: ["i32", "i64", "i32"],
    results: ["i32"],
    category: "clock",
    readOnlyFixture: false,
  },
  {
    module: WASI_PREVIEW1_MODULE,
    name: "fd_close",
    params: ["i32"],
    results: ["i32"],
    category: "fd",
    readOnlyFixture: true,
  },
  {
    module: WASI_PREVIEW1_MODULE,
    name: "fd_fdstat_get",
    params: ["i32", "i32"],
    results: ["i32"],
    category: "fd",
    readOnlyFixture: true,
  },
  {
    module: WASI_PREVIEW1_MODULE,
    name: "fd_filestat_get",
    params: ["i32", "i32"],
    results: ["i32"],
    category: "fd",
    readOnlyFixture: true,
  },
  {
    module: WASI_PREVIEW1_MODULE,
    name: "fd_prestat_get",
    params: ["i32", "i32"],
    results: ["i32"],
    category: "fd",
    readOnlyFixture: true,
  },
  {
    module: WASI_PREVIEW1_MODULE,
    name: "fd_prestat_dir_name",
    params: ["i32", "i32", "i32"],
    results: ["i32"],
    category: "fd",
    readOnlyFixture: true,
  },
  {
    module: WASI_PREVIEW1_MODULE,
    name: "fd_read",
    params: ["i32", "i32", "i32", "i32"],
    results: ["i32"],
    category: "fd",
    readOnlyFixture: true,
  },
  {
    module: WASI_PREVIEW1_MODULE,
    name: "fd_readdir",
    params: ["i32", "i32", "i32", "i64", "i32"],
    results: ["i32"],
    category: "fd",
    readOnlyFixture: true,
  },
  {
    module: WASI_PREVIEW1_MODULE,
    name: "fd_seek",
    params: ["i32", "i64", "i32", "i32"],
    results: ["i32"],
    category: "fd",
    readOnlyFixture: true,
  },
  {
    module: WASI_PREVIEW1_MODULE,
    name: "fd_write",
    params: ["i32", "i32", "i32", "i32"],
    results: ["i32"],
    category: "fd",
    readOnlyFixture: false,
  },
  {
    module: WASI_PREVIEW1_MODULE,
    name: "path_filestat_get",
    params: ["i32", "i32", "i32", "i32", "i32"],
    results: ["i32"],
    category: "path",
    readOnlyFixture: true,
  },
  {
    module: WASI_PREVIEW1_MODULE,
    name: "path_open",
    params: ["i32", "i32", "i32", "i32", "i32", "i64", "i64", "i32", "i32"],
    results: ["i32"],
    category: "path",
    readOnlyFixture: true,
  },
  {
    module: WASI_PREVIEW1_MODULE,
    name: "proc_exit",
    params: ["i32"],
    results: [],
    category: "proc",
    readOnlyFixture: false,
  },
  {
    module: WASI_PREVIEW1_MODULE,
    name: "random_get",
    params: ["i32", "i32"],
    results: ["i32"],
    category: "random",
    readOnlyFixture: false,
  },
];

export const WASI_PREVIEW1_ALLOWED_NAMES: readonly WasiAllowedFunction[] = WASI_PREVIEW1_ALLOWLIST.map(
  (entry) => entry.name,
);

/**
 * Parameter lists for the same 18 names under the memory64 ABI. Pointer and
 * `size_t` parameters are `i64`. File descriptors, flags, file offsets, and
 * `errno` stay as they are in the wasm32 allowlist.
 */
const WASI_MEMORY64_PARAMS: readonly (readonly WasmValType[])[] = [
  ["i64", "i64"],
  ["i64", "i64"],
  ["i64", "i64"],
  ["i64", "i64"],
  ["i32", "i64", "i64"],
  ["i32"],
  ["i32", "i64"],
  ["i32", "i64"],
  ["i32", "i64"],
  ["i32", "i64", "i64"],
  ["i32", "i64", "i64", "i64"],
  ["i32", "i64", "i64", "i64", "i64"],
  ["i32", "i64", "i32", "i64"],
  ["i32", "i64", "i64", "i64"],
  ["i32", "i32", "i64", "i64", "i64"],
  ["i32", "i32", "i64", "i64", "i32", "i64", "i64", "i32", "i64"],
  ["i32"],
  ["i64", "i64"],
];

function memory64Spec(index: number): WasiImportSpec {
  const base = WASI_PREVIEW1_ALLOWLIST[index] as WasiImportSpec;
  return {
    module: base.module,
    name: base.name,
    params: WASI_MEMORY64_PARAMS[index] as readonly WasmValType[],
    results: base.results,
    category: base.category,
    readOnlyFixture: base.readOnlyFixture,
  };
}

function buildMemory64Allowlist(): WasiImportSpec[] {
  const out: WasiImportSpec[] = [];
  for (let i = 0; i < WASI_PREVIEW1_ALLOWLIST.length; i++) {
    out.push(memory64Spec(i));
  }
  return out;
}

export const WASI_PREVIEW1_MEMORY64_ALLOWLIST: readonly WasiImportSpec[] = buildMemory64Allowlist();

/** True when `moduleName` names any WASI import namespace (preview1, unstable, or preview2). */
export function isWasiModuleName(moduleName: string): boolean {
  return (
    moduleName === WASI_PREVIEW1_MODULE ||
    moduleName === WASI_UNSTABLE_MODULE ||
    moduleName.startsWith("wasi:")
  );
}

/** Looks up an allowed `wasi_snapshot_preview1` function by name, or returns null. */
export function findWasiImport(name: string, indexType: WasmIndexType = "i32"): WasiImportSpec | null {
  const list = indexType === "i64" ? WASI_PREVIEW1_MEMORY64_ALLOWLIST : WASI_PREVIEW1_ALLOWLIST;
  for (let i = 0; i < list.length; i++) {
    const entry = list[i] as WasiImportSpec;
    if (entry.name === name) {
      return entry;
    }
  }
  return null;
}

function sameTypeList(a: readonly WasmValType[], b: readonly WasmValType[]): boolean {
  if (a.length !== b.length) {
    return false;
  }
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) {
      return false;
    }
  }
  return true;
}

/** Checks that a module's declared function type matches the exact WASI preview1 signature. */
export function wasiImportMatchesSignature(spec: WasiImportSpec, funcType: WasmFuncType): boolean {
  return sameTypeList(spec.params, funcType.params) && sameTypeList(spec.results, funcType.results);
}

export type WasiImportCheck =
  | { ok: true; spec: WasiImportSpec }
  | { ok: false; code: string; message: string };

/**
 * Validates one function import against the preview1 allowlist for the memory index type.
 * `i32` uses the wasm32 signatures. `i64` uses the memory64 signatures.
 * Fails closed on any other module name, any unlisted function, or any signature mismatch.
 */
export function checkWasiImport(
  moduleName: string,
  fieldName: string,
  funcType: WasmFuncType,
  indexType: WasmIndexType = "i32",
): WasiImportCheck {
  const abiName = indexType === "i64" ? "wasm64-wasi" : "wasm32-wasi";
  if (moduleName !== WASI_PREVIEW1_MODULE) {
    return {
      ok: false,
      code: "import-not-allowed",
      message: `${abiName} permits imports only from ${WASI_PREVIEW1_MODULE}, got ${moduleName}.${fieldName}`,
    };
  }
  const spec = findWasiImport(fieldName, indexType);
  if (spec === null) {
    return {
      ok: false,
      code: "import-not-allowed",
      message: `${moduleName}.${fieldName} is not in the 18-function ${abiName} preview1 allowlist`,
    };
  }
  if (wasiImportMatchesSignature(spec, funcType) === false) {
    return {
      ok: false,
      code: "import-signature-mismatch",
      message: `${moduleName}.${fieldName} signature does not match the ${abiName} WASI preview1 allowlist`,
    };
  }
  return { ok: true, spec };
}
