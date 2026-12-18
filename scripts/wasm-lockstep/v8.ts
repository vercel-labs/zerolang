/**
 * Typed wrapper around Node's built-in V8 WebAssembly engine for lockstep tests.
 * Kept outside `src/` so `tsconfig.json` stays on `lib: ["ES2024"]` without DOM types.
 */
import type { ArgSpec } from "./corpus.ts";

type WasmModuleCtor = new (bytes: Uint8Array) => object;
type WasmInstanceObj = { exports: Record<string, unknown> };
type WasmInstanceCtor = new (mod: object, imports?: Record<string, Record<string, unknown>>) => WasmInstanceObj;
type V8WasmApi = {
  Module: WasmModuleCtor;
  Instance: WasmInstanceCtor;
};

export type V8Outcome =
  | { trapped: false; values: bigint[] }
  | { trapped: true; detail: string };

export function runV8Export(
  wasm: Uint8Array,
  exportName: string,
  args: readonly ArgSpec[],
): V8Outcome {
  const api = (globalThis as unknown as { WebAssembly: V8WasmApi }).WebAssembly;
  try {
    const mod = new api.Module(wasm);
    const inst = new api.Instance(mod, {});
    const fn = inst.exports[exportName];
    if (typeof fn !== "function") {
      return { trapped: true, detail: `missing export ${exportName}` };
    }
    const callArgs = args.map((a) => (a.type === "i32" ? (a.value | 0) : BigInt.asIntN(64, a.value)));
    const raw = (fn as (...xs: unknown[]) => unknown)(...callArgs);
    if (raw === undefined) return { trapped: false, values: [] };
    const arr = Array.isArray(raw) ? raw : [raw];
    const values = arr.map((x) => {
      if (typeof x === "bigint") return BigInt.asIntN(64, x);
      if (typeof x === "number") return BigInt(x | 0);
      throw new Error(`unexpected V8 value type ${typeof x}`);
    });
    return { trapped: false, values };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return { trapped: true, detail: msg };
  }
}
