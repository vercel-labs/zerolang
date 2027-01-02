/**
 * Operator-attested Browser WebAssembly host-import manifests (`--host-imports-file`)
 * and bounded trusted `mem0` runtime adapters for `wasm32-browser` / `wasm64-browser`.
 *
 * Every browser host import declares four independent effect axes (never inferring
 * global, table, or re-entry behavior from `memory_effect`):
 *   1. `memory_effect`: `"none" | "read_declared" | "write_declared"`
 *   2. `global_effect`: `"none" | "read" | "write"`
 *   3. `table_effect`:  `"none" | "read" | "write"`
 *   4. `reentry`:       `"none" | "may_reenter"`
 *
 * WASI namespaces (`wasi_snapshot_preview1`, `wasi_unstable`, `wasi:*`) are always refused.
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import { asArr, asObj, asSafeInt, asString, objGet, parseJson } from "../catalog/json.ts";
import { WASM_DEFAULT_MAX_MEMORIES, type WasmFuncType, type WasmValType } from "./types.ts";
import { isWasiModuleName } from "./wasi.ts";
import {
  VAL_EXTERNREF,
  VAL_F32,
  VAL_F64,
  VAL_I32,
  VAL_I64,
  type HostFunc,
  type HostFuncResult,
  type WasmValue,
} from "./interp/types.ts";

export const BROWSER_HOST_IMPORTS_SCHEMA: string = "zerolang-wasm-host-imports-v1";
export const MAX_BROWSER_HOST_IMPORTS: number = 64;
export const MAX_DECLARED_HOST_SPANS: number = 8;
export const MAX_HOST_IMPORTS_FILE_BYTES: number = 256 * 1024;

export type HostMemoryEffect = "none" | "read_declared" | "write_declared";
export type HostStateEffect = "none" | "read" | "write";
export type HostReentryEffect = "none" | "may_reenter";
export type HostSpanAccess = "read" | "write";

export type BrowserHostMemorySpan = {
  readonly ptrParam: number;
  readonly lenParam: number;
  readonly access: HostSpanAccess;
  /** Target linear memory index (defaults to `0`). */
  readonly memIdx?: number;
};

export type BrowserHostImportSpec = {
  readonly module: string;
  readonly name: string;
  readonly params: readonly WasmValType[];
  readonly results: readonly WasmValType[];
  readonly memoryEffect: HostMemoryEffect;
  readonly globalEffect: HostStateEffect;
  readonly tableEffect: HostStateEffect;
  readonly reentry: HostReentryEffect;
  readonly declaredSpans: readonly BrowserHostMemorySpan[];
};

export type BrowserHostImportAssumption = {
  readonly module: string;
  readonly name: string;
  readonly memory_effect: HostMemoryEffect;
  readonly global_effect: HostStateEffect;
  readonly table_effect: HostStateEffect;
  readonly reentry: HostReentryEffect;
  readonly declared_spans: number;
};

export type ParseHostImportsResult =
  | { readonly ok: true; readonly imports: readonly BrowserHostImportSpec[] }
  | { readonly ok: false; readonly code: string; readonly message: string };

const VALID_VAL_TYPES: ReadonlySet<string> = new Set<string>([
  "i32",
  "i64",
  "f32",
  "f64",
  "v128",
  "funcref",
  "externref",
]);

function parseValTypeList(
  raw: unknown,
  label: string,
): { ok: true; types: WasmValType[] } | { ok: false; message: string } {
  const arr = asArr(raw as never);
  if (arr === null) return { ok: false, message: `${label} must be an array of WebAssembly value types` };
  if (arr.length > 32) return { ok: false, message: `${label} exceeds 32 value types` };
  const out: WasmValType[] = [];
  for (let i = 0; i < arr.length; i++) {
    const s = asString(arr[i]!);
    if (s === null || !VALID_VAL_TYPES.has(s)) {
      return { ok: false, message: `${label}[${String(i)}] is not a valid WebAssembly value type` };
    }
    out.push(s as WasmValType);
  }
  return { ok: true, types: out };
}

function parseMemoryEffect(s: string | null): HostMemoryEffect | null {
  if (s === "none" || s === "read_declared" || s === "write_declared") return s;
  return null;
}

function parseStateEffect(s: string | null): HostStateEffect | null {
  if (s === "none" || s === "read" || s === "write") return s;
  return null;
}

function parseReentryEffect(s: string | null): HostReentryEffect | null {
  if (s === "none" || s === "may_reenter") return s;
  return null;
}

/**
 * Parses and validates an operator-attested `zerolang-wasm-host-imports-v1` JSON manifest.
 * Fails closed on any WASI namespace, duplicate `(module, name)`, missing effect axis,
 * mismatched declared span parameter types, or out-of-range parameter index.
 */
export function parseBrowserHostImportsJson(
  jsonText: string,
  isMemory64: boolean,
): ParseHostImportsResult {
  if (jsonText.length > MAX_HOST_IMPORTS_FILE_BYTES) {
    return {
      ok: false,
      code: "host-imports-invalid",
      message: `host-imports manifest exceeds ${String(MAX_HOST_IMPORTS_FILE_BYTES)} byte cap`,
    };
  }
  const parsed = parseJson(jsonText);
  if (parsed.ok === false) {
    return { ok: false, code: "host-imports-invalid", message: `invalid JSON: ${parsed.message}` };
  }
  const root = asObj(parsed.value);
  if (root === null) {
    return { ok: false, code: "host-imports-invalid", message: "host-imports manifest must be a JSON object" };
  }
  const schema = asString(objGet(root, "schema"));
  if (schema !== BROWSER_HOST_IMPORTS_SCHEMA) {
    return {
      ok: false,
      code: "host-imports-invalid",
      message: `host-imports schema must be "${BROWSER_HOST_IMPORTS_SCHEMA}"`,
    };
  }
  const rawList = asArr(objGet(root, "imports"));
  if (rawList === null || rawList.length === 0) {
    return { ok: false, code: "host-imports-invalid", message: "host-imports.imports must be a non-empty array" };
  }
  if (rawList.length > MAX_BROWSER_HOST_IMPORTS) {
    return {
      ok: false,
      code: "host-imports-invalid",
      message: `host-imports.imports exceeds cap of ${String(MAX_BROWSER_HOST_IMPORTS)} entries`,
    };
  }

  const addrType: WasmValType = isMemory64 ? "i64" : "i32";
  const seen = new Set<string>();
  const out: BrowserHostImportSpec[] = [];

  for (let i = 0; i < rawList.length; i++) {
    const item = asObj(rawList[i]!);
    if (item === null) {
      return { ok: false, code: "host-imports-invalid", message: `imports[${String(i)}] must be an object` };
    }
    const mod = asString(objGet(item, "module"));
    const name = asString(objGet(item, "name"));
    if (mod === null || mod.length === 0 || name === null || name.length === 0) {
      return {
        ok: false,
        code: "host-imports-invalid",
        message: `imports[${String(i)}] requires non-empty string module and name`,
      };
    }
    if (isWasiModuleName(mod)) {
      return {
        ok: false,
        code: "wasi-import-disallowed",
        message: `browser host-imports forbids WASI namespace ${mod}.${name}`,
      };
    }
    const key = mod + "\0" + name;
    if (seen.has(key)) {
      return {
        ok: false,
        code: "host-imports-invalid",
        message: `duplicate host import declaration for ${mod}.${name}`,
      };
    }
    seen.add(key);

    const paramsRes = parseValTypeList(objGet(item, "params"), `imports[${String(i)}].params`);
    if (paramsRes.ok === false) {
      return { ok: false, code: "host-imports-invalid", message: paramsRes.message };
    }
    const resultsRes = parseValTypeList(objGet(item, "results"), `imports[${String(i)}].results`);
    if (resultsRes.ok === false) {
      return { ok: false, code: "host-imports-invalid", message: resultsRes.message };
    }

    const memEff = parseMemoryEffect(asString(objGet(item, "memory_effect")));
    if (memEff === null) {
      return {
        ok: false,
        code: "host-imports-invalid",
        message: `${mod}.${name}: memory_effect must be "none", "read_declared", or "write_declared"`,
      };
    }
    const globEff = parseStateEffect(asString(objGet(item, "global_effect")));
    if (globEff === null) {
      return {
        ok: false,
        code: "host-imports-invalid",
        message: `${mod}.${name}: global_effect must be "none", "read", or "write"`,
      };
    }
    const tblEff = parseStateEffect(asString(objGet(item, "table_effect")));
    if (tblEff === null) {
      return {
        ok: false,
        code: "host-imports-invalid",
        message: `${mod}.${name}: table_effect must be "none", "read", or "write"`,
      };
    }
    const reentryEff = parseReentryEffect(asString(objGet(item, "reentry")));
    if (reentryEff === null) {
      return {
        ok: false,
        code: "host-imports-invalid",
        message: `${mod}.${name}: reentry must be "none" or "may_reenter"`,
      };
    }

    const spans: BrowserHostMemorySpan[] = [];
    const rawSpans = objGet(item, "declared_spans");
    if (rawSpans !== undefined && rawSpans !== null) {
      const spanArr = asArr(rawSpans);
      if (spanArr === null || spanArr.length > MAX_DECLARED_HOST_SPANS) {
        return {
          ok: false,
          code: "host-imports-invalid",
          message: `${mod}.${name}: declared_spans must be an array of at most ${String(MAX_DECLARED_HOST_SPANS)} entries`,
        };
      }
      for (let si = 0; si < spanArr.length; si++) {
        const spObj = asObj(spanArr[si]!);
        if (spObj === null) {
          return {
            ok: false,
            code: "host-imports-invalid",
            message: `${mod}.${name}: declared_spans[${String(si)}] must be an object`,
          };
        }
        const ptrP = asSafeInt(objGet(spObj, "ptr_param"));
        const lenP = asSafeInt(objGet(spObj, "len_param"));
        const acc = asString(objGet(spObj, "access"));
        if (
          ptrP === null ||
          lenP === null ||
          ptrP < 0 ||
          ptrP >= paramsRes.types.length ||
          lenP < 0 ||
          lenP >= paramsRes.types.length ||
          ptrP === lenP ||
          (acc !== "read" && acc !== "write")
        ) {
          return {
            ok: false,
            code: "host-imports-invalid",
            message: `${mod}.${name}: declared_spans[${String(si)}] has invalid ptr_param/len_param/access`,
          };
        }
        if (paramsRes.types[ptrP] !== addrType || paramsRes.types[lenP] !== addrType) {
          return {
            ok: false,
            code: "host-imports-invalid",
            message: `${mod}.${name}: declared_spans[${String(si)}] params must have type ${addrType}`,
          };
        }
        if (acc === "write" && memEff !== "write_declared") {
          return {
            ok: false,
            code: "host-imports-invalid",
            message: `${mod}.${name}: write span requires memory_effect === "write_declared"`,
          };
        }
        const rawMemIdx = objGet(spObj, "mem_idx");
        let memIdx = 0;
        if (rawMemIdx !== undefined && rawMemIdx !== null) {
          const parsedMemIdx = asSafeInt(rawMemIdx);
          if (parsedMemIdx === null || parsedMemIdx < 0 || parsedMemIdx >= WASM_DEFAULT_MAX_MEMORIES) {
            return {
              ok: false,
              code: "host-imports-invalid",
              message: `${mod}.${name}: declared_spans[${String(si)}].mem_idx must be an integer in [0, ${String(WASM_DEFAULT_MAX_MEMORIES - 1)}]`,
            };
          }
          memIdx = parsedMemIdx;
        }
        spans.push(memIdx === 0 ? { ptrParam: ptrP, lenParam: lenP, access: acc } : { ptrParam: ptrP, lenParam: lenP, access: acc, memIdx });
      }
    }

    if (memEff === "none" && spans.length > 0) {
      return {
        ok: false,
        code: "host-imports-invalid",
        message: `${mod}.${name}: memory_effect === "none" cannot declare memory spans`,
      };
    }
    if (memEff !== "none" && spans.length === 0) {
      return {
        ok: false,
        code: "host-imports-invalid",
        message: `${mod}.${name}: memory_effect === "${memEff}" requires at least one declared_spans entry`,
      };
    }

    out.push({
      module: mod,
      name,
      params: paramsRes.types,
      results: resultsRes.types,
      memoryEffect: memEff,
      globalEffect: globEff,
      tableEffect: tblEff,
      reentry: reentryEff,
      declaredSpans: spans,
    });
  }

  return { ok: true, imports: out };
}

/** Finds an attested browser host import matching `(module, name)`, or null. */
export function findBrowserHostImport(
  hostImports: readonly BrowserHostImportSpec[] | undefined,
  moduleName: string,
  fieldName: string,
): BrowserHostImportSpec | null {
  if (hostImports === undefined) return null;
  for (let i = 0; i < hostImports.length; i++) {
    const entry = hostImports[i]!;
    if (entry.module === moduleName && entry.name === fieldName) return entry;
  }
  return null;
}

/** Checks exact function-signature match for an attested browser host import. */
export function browserHostImportMatchesSignature(
  spec: BrowserHostImportSpec,
  funcType: WasmFuncType,
): boolean {
  if (spec.params.length !== funcType.params.length) return false;
  if (spec.results.length !== funcType.results.length) return false;
  for (let i = 0; i < spec.params.length; i++) {
    if (spec.params[i] !== funcType.params[i]) return false;
  }
  for (let i = 0; i < spec.results.length; i++) {
    if (spec.results[i] !== funcType.results[i]) return false;
  }
  return true;
}

/** Converts attested host imports into deterministic receipt-assumption records. */
export function buildHostImportAssumptions(
  specs: readonly BrowserHostImportSpec[],
): BrowserHostImportAssumption[] {
  const out: BrowserHostImportAssumption[] = [];
  for (let i = 0; i < specs.length; i++) {
    const s = specs[i]!;
    out.push({
      module: s.module,
      name: s.name,
      memory_effect: s.memoryEffect,
      global_effect: s.globalEffect,
      table_effect: s.tableEffect,
      reentry: s.reentry,
      declared_spans: s.declaredSpans.length,
    });
  }
  return out;
}

export type BoundedHostSpanView = {
  readonly access: HostSpanAccess;
  readonly ptr: number;
  readonly len: number;
  /** Isolated copy of the declared `[ptr, ptr + len)` linear-memory slice (never raw `mem0`). */
  readonly bytes: Uint8Array;
};

export type BoundedBrowserCallback = (
  args: readonly WasmValue[],
  spans: readonly BoundedHostSpanView[],
) => HostFuncResult;

function valTypeToInterpTag(t: WasmValType): number | null {
  if (t === "i32") return VAL_I32;
  if (t === "i64") return VAL_I64;
  if (t === "f32") return VAL_F32;
  if (t === "f64") return VAL_F64;
  if (t === "externref") return VAL_EXTERNREF;
  return null;
}

function sanitizeOpaqueExternRef(v: WasmValue): WasmValue | null {
  if (v.tag !== VAL_EXTERNREF) return null;
  if (v.b !== 0 && v.b !== 1) return null;
  if (v.b === 0) {
    return { tag: VAL_EXTERNREF, a: 0, b: 0, c: 0, d: 0 };
  }
  return { tag: VAL_EXTERNREF, a: v.a >>> 0, b: 1, c: 0, d: 0 };
}

function readAddrFromArg(v: WasmValue, isMemory64: boolean): number | null {
  if (v.tag === VAL_EXTERNREF) return null;
  if (!isMemory64) {
    if (v.tag !== VAL_I32) return null;
    return v.a >>> 0;
  }
  if (v.tag !== VAL_I64) return null;
  const hi = v.b >>> 0;
  const lo = v.a >>> 0;
  if (hi > 0x001fffff) return null; // exceeds exact JS safe integer cap (2^53 - 1)
  return hi * 4294967296 + lo;
}

/**
 * Wraps a browser host callback in a bounded trusted `mem0` adapter:
 * - Never exposes the raw live `mem0` buffer to the callback.
 * - Passes `externref` parameters and results opaquely (never allowing an `externref`
 *   to index `declaredSpans` or dereference linear memory).
 * - For `memory_effect === "none"`, passes an empty span list.
 * - For `read_declared` / `write_declared`, validates every declared `[ptr, ptr + len)`
 *   against `mem0.length` before invocation (failing closed on OOB), passes isolated
 *   slice copies, and copies back ONLY `"write"` spans strictly within `[ptr, ptr + len)`.
 */
export function wrapBoundedBrowserHostCallback(
  spec: BrowserHostImportSpec,
  callback: BoundedBrowserCallback,
  isMemory64: boolean = false,
): HostFunc | null {
  const params: number[] = [];
  for (let i = 0; i < spec.params.length; i++) {
    const tag = valTypeToInterpTag(spec.params[i]!);
    if (tag === null) return null;
    params.push(tag);
  }
  const results: number[] = [];
  for (let i = 0; i < spec.results.length; i++) {
    const tag = valTypeToInterpTag(spec.results[i]!);
    if (tag === null) return null;
    results.push(tag);
  }
  const addrTag = isMemory64 ? VAL_I64 : VAL_I32;
  for (let si = 0; si < spec.declaredSpans.length; si++) {
    const sp = spec.declaredSpans[si]!;
    if (
      sp.ptrParam < 0 ||
      sp.ptrParam >= params.length ||
      sp.lenParam < 0 ||
      sp.lenParam >= params.length ||
      sp.ptrParam === sp.lenParam ||
      params[sp.ptrParam] !== addrTag ||
      params[sp.lenParam] !== addrTag
    ) {
      return null;
    }
  }

  return {
    params,
    results,
    call: (args: WasmValue[], mem0: Uint8Array | null): HostFuncResult => {
      if (args.length !== spec.params.length) {
        return { ok: false, trap: "host-trap", detail: `host import ${spec.module}.${spec.name}: arity mismatch` };
      }
      const forwardedArgs: WasmValue[] = [];
      for (let i = 0; i < params.length; i++) {
        const arg = args[i]!;
        if (arg.tag !== params[i]) {
          return {
            ok: false,
            trap: "host-trap",
            detail: `host import ${spec.module}.${spec.name}: arg type mismatch at index ${String(i)}`,
          };
        }
        if (params[i] === VAL_EXTERNREF) {
          const clean = sanitizeOpaqueExternRef(arg);
          if (clean === null) {
            return {
              ok: false,
              trap: "host-trap",
              detail: `host import ${spec.module}.${spec.name}: invalid opaque externref at arg ${String(i)}`,
            };
          }
          forwardedArgs.push(Object.freeze(clean));
        } else {
          forwardedArgs.push(Object.freeze({ tag: arg.tag, a: arg.a, b: arg.b, c: arg.c, d: arg.d }));
        }
      }
      const authorized: {
        readonly access: HostSpanAccess;
        readonly ptr: number;
        readonly len: number;
        readonly buf: Uint8Array;
      }[] = [];
      const views: BoundedHostSpanView[] = [];
      if (spec.memoryEffect !== "none") {
        if (mem0 === null) {
          return { ok: false, trap: "host-trap", detail: `host import ${spec.module}.${spec.name}: missing linear memory 0` };
        }
        for (let si = 0; si < spec.declaredSpans.length; si++) {
          const sp = spec.declaredSpans[si]!;
          if ((sp.memIdx ?? 0) !== 0) {
            return {
              ok: false,
              trap: "host-trap",
              detail: `host import ${spec.module}.${spec.name}: declared span targets memory ${String(sp.memIdx)} but runtime adapter binds memory 0 only`,
            };
          }
          const ptr = readAddrFromArg(forwardedArgs[sp.ptrParam]!, isMemory64);
          const len = readAddrFromArg(forwardedArgs[sp.lenParam]!, isMemory64);
          if (ptr === null || len === null || ptr < 0 || len < 0 || ptr + len > mem0.length) {
            return {
              ok: false,
              trap: "host-trap",
              detail: `host import ${spec.module}.${spec.name}: declared memory span [${String(ptr)}, +${String(len)}) out of bounds (${String(mem0.length)} bytes)`,
            };
          }
          // Isolated copy: host callback never holds a reference to raw `mem0`, and authorized
          // writeback metadata lives in adapter-private state unreachable from the callback.
          const copy = new Uint8Array(len);
          copy.set(mem0.subarray(ptr, ptr + len), 0);
          authorized.push({ access: sp.access, ptr, len, buf: copy });
          views.push(Object.freeze({ access: sp.access, ptr, len, bytes: copy }));
        }
      }

      const res = callback(Object.freeze(forwardedArgs), Object.freeze(views));
      if (!res.ok) return res;
      if (res.values.length !== results.length) {
        return {
          ok: false,
          trap: "host-trap",
          detail: `host import ${spec.module}.${spec.name}: return arity mismatch`,
        };
      }
      const outValues: WasmValue[] = [];
      for (let i = 0; i < results.length; i++) {
        const rv = res.values[i]!;
        if (rv.tag !== results[i]) {
          return {
            ok: false,
            trap: "host-trap",
            detail: `host import ${spec.module}.${spec.name}: return type mismatch at index ${String(i)}`,
          };
        }
        if (results[i] === VAL_EXTERNREF) {
          const clean = sanitizeOpaqueExternRef(rv);
          if (clean === null) {
            return {
              ok: false,
              trap: "host-trap",
              detail: `host import ${spec.module}.${spec.name}: invalid opaque externref return at index ${String(i)}`,
            };
          }
          outValues.push(clean);
        } else {
          outValues.push(rv);
        }
      }

      // Copy back ONLY originally authorized write spans using adapter-private metadata
      // (never consulting any object or array handed to the callback).
      if (spec.memoryEffect === "write_declared" && mem0 !== null) {
        for (let si = 0; si < authorized.length; si++) {
          const auth = authorized[si]!;
          if (auth.access !== "write") continue;
          if (auth.buf.length !== auth.len || auth.ptr + auth.len > mem0.length) {
            return {
              ok: false,
              trap: "host-trap",
              detail: `host import ${spec.module}.${spec.name}: write span no longer matches linear memory bounds`,
            };
          }
          mem0.set(auth.buf, auth.ptr);
        }
      }

      return { ok: true, values: outValues };
    },
  };
}
