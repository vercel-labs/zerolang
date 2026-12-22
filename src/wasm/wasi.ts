/**
 * WASI preview1 (`wasi_snapshot_preview1`) 18-function allowlist for `wasm32-wasi`.
 *
 * The allowlist mirrors the read-only `/fixture` plus stdio, argv, empty environment,
 * clock, random, and process exit boundary of the Linux guest runner. Mutating file
 * operations, directory creation or removal, sockets, signals, and polling are refused.
 */
import type { WasmFuncType, WasmValType } from "./types.ts";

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

/** True when `moduleName` names any WASI import namespace (preview1, unstable, or preview2). */
export function isWasiModuleName(moduleName: string): boolean {
  return (
    moduleName === WASI_PREVIEW1_MODULE ||
    moduleName === WASI_UNSTABLE_MODULE ||
    moduleName.startsWith("wasi:")
  );
}

/** Looks up an allowed `wasi_snapshot_preview1` function by name, or returns null. */
export function findWasiImport(name: string): WasiImportSpec | null {
  for (let i = 0; i < WASI_PREVIEW1_ALLOWLIST.length; i++) {
    const entry = WASI_PREVIEW1_ALLOWLIST[i] as WasiImportSpec;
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
 * Validates one function import against the `wasm32-wasi` preview1 18-function allowlist.
 * Fails closed on any other module name, any unlisted function, or any signature mismatch.
 */
export function checkWasiImport(
  moduleName: string,
  fieldName: string,
  funcType: WasmFuncType,
): WasiImportCheck {
  if (moduleName !== WASI_PREVIEW1_MODULE) {
    return {
      ok: false,
      code: "import-not-allowed",
      message: `wasm32-wasi permits imports only from ${WASI_PREVIEW1_MODULE}, got ${moduleName}.${fieldName}`,
    };
  }
  const spec = findWasiImport(fieldName);
  if (spec === null) {
    return {
      ok: false,
      code: "import-not-allowed",
      message: `${moduleName}.${fieldName} is not in the 18-function wasm32-wasi preview1 allowlist`,
    };
  }
  if (wasiImportMatchesSignature(spec, funcType) === false) {
    return {
      ok: false,
      code: "import-signature-mismatch",
      message: `${moduleName}.${fieldName} signature does not match WASI preview1`,
    };
  }
  return { ok: true, spec };
}
