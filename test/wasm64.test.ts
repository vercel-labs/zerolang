/**
 * memory64 checks that remain after merging upstream `wasm64-core` and `wasm64-browser`.
 *
 * Upstream already covers target policy, dual decoding, and the interpreter lockstep suite.
 * This file keeps the soundness cases from the fork submission: an effective address is an
 * unbounded unsigned sum, a wasm32 memarg offset that does not fit in 32 bits is rejected,
 * the leaf verifier refuses wasm64 rather than proving it with 32-bit bounds, and the WASI
 * allowlist stays the 18-function wasm32 preview1 list.
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  WASM32_LEAF_PROFILE,
  WASM32_WASI_PROFILE,
  WASM64_BROWSER_PROFILE,
  WASM64_LEAF_PROFILE,
  WASM_TARGETS,
  WASI_PREVIEW1_MODULE,
  checkWasiImport,
  decodeWasmModule,
  validateWasmMemoryLimits,
  validateWasmModuleBytes,
  verifyWasmModuleLeaf,
} from "../src/wasm/index.ts";
import {
  callExport,
  decodeWasmModule as decodeInterp,
  instantiateModule,
  validateWasmModule as validateInterp,
} from "../src/wasm/interp/index.ts";

const I32 = 0x7f;

function uleb(value: number): number[] {
  const out: number[] = [];
  let n = value >>> 0;
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n !== 0) b |= 0x80;
    out.push(b);
  } while (n !== 0);
  return out;
}

function uleb64(value: bigint): number[] {
  const out: number[] = [];
  let n = value;
  do {
    let b = Number(n & 0x7fn);
    n >>= 7n;
    if (n !== 0n) b |= 0x80;
    out.push(b);
  } while (n !== 0n);
  return out;
}

function section(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function bytesOf(parts: readonly number[]): Uint8Array {
  return Uint8Array.from(parts);
}

function moduleOf(
  memory: readonly number[],
  typePayload: readonly number[],
  body: readonly number[],
  data?: readonly number[],
): number[] {
  const parts = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    ...section(1, typePayload),
    ...section(3, [1, 0]),
    ...section(5, memory),
    ...section(7, [1, 1, 0x66, 0x00, 0]),
    ...section(10, [1, ...uleb(body.length), ...body]),
  ];
  if (data !== undefined) parts.push(...section(11, data));
  return parts;
}

function memory64(min: number, max: number): number[] {
  return [1, 0x05, ...uleb64(BigInt(min)), ...uleb64(BigInt(max))];
}

function memory32(min: number, max: number): number[] {
  return [1, 0x01, min, max];
}

function expectOk<T extends { ok: boolean }>(result: T): asserts result is Extract<T, { ok: true }> {
  if (result.ok === false) {
    const rec = result as { message?: string; detail?: string; error?: string };
    assert.fail(rec.message ?? rec.detail ?? rec.error ?? "expected success");
  }
}

type WasmRuntime = {
  validate(bytes: Uint8Array): boolean;
  instantiate(bytes: Uint8Array): Promise<{ instance: { exports: Record<string, (...args: never[]) => unknown> } }>;
  RuntimeError: new () => Error;
};

function webAssembly(): WasmRuntime {
  return (globalThis as unknown as { WebAssembly: WasmRuntime }).WebAssembly;
}

test("wasm64 profiles require memory64 and wasm32 profiles refuse it", () => {
  assert.equal(WASM64_LEAF_PROFILE.memory.addressType, "i64");
  assert.equal(WASM64_BROWSER_PROFILE.memory.maxPages, 65536);
  assert.equal(WASM_TARGETS.includes("wasm64-wasi" as (typeof WASM_TARGETS)[number]), false);

  const accepted = validateWasmMemoryLimits(
    { min: 1, max: 1, minHi: 0, maxHi: 0, memory64: true },
    WASM64_LEAF_PROFILE,
  );
  assert.equal(accepted.ok, true, accepted.ok ? "" : accepted.message);

  const refused64 = validateWasmMemoryLimits(
    { min: 1, max: 1, minHi: 0, maxHi: 0, memory64: true },
    WASM32_LEAF_PROFILE,
  );
  assert.equal(refused64.ok, false);
  if (refused64.ok === false) assert.equal(refused64.code, "wasm-invalid-limits");

  const refused32 = validateWasmMemoryLimits(
    { min: 1, max: 1, minHi: 0, maxHi: 0, memory64: false },
    WASM64_LEAF_PROFILE,
  );
  assert.equal(refused32.ok, false);
  if (refused32.ok === false) assert.equal(refused32.code, "memory-address-type-mismatch");
});

test("a wasm32 memarg offset that does not fit in 32 bits is rejected", () => {
  const wide = [...uleb64(1n << 32n)];
  const wasm32Wide = moduleOf(
    memory32(1, 1),
    [1, 0x60, 0, 1, I32],
    [0x00, 0x41, 0x00, 0x28, 0x02, ...wide, 0x0b],
  );
  const decoded = decodeWasmModule(bytesOf(wasm32Wide));
  assert.equal(decoded.ok, false);

  const validated = validateWasmModuleBytes(wasm32Wide, { profile: WASM32_LEAF_PROFILE });
  assert.equal(validated.ok, false);

  const interpDecoded = decodeInterp(bytesOf(wasm32Wide));
  assert.equal(interpDecoded.ok, false);

  const api = webAssembly();
  assert.equal(api.validate(bytesOf(wasm32Wide)), false);

  const wasm64Wide = moduleOf(
    memory64(1, 1),
    [1, 0x60, 0, 1, I32],
    [0x00, 0x42, 0x00, 0x28, 0x02, ...wide, 0x0b],
  );
  const wasm64Ok = validateWasmModuleBytes(wasm64Wide, { profile: WASM64_LEAF_PROFILE });
  assert.equal(wasm64Ok.ok, true, wasm64Ok.ok ? "" : wasm64Ok.message);
  assert.equal(api.validate(bytesOf(wasm64Wide)), true);
});

test("the interpreter traps memory64 address overflow and matches V8", async () => {
  const data = [1, 0x00, 0x42, 0x00, 0x0b, 1, 0x2a];
  const inBounds = moduleOf(memory64(1, 1), [1, 0x60, 0, 1, I32], [0x00, 0x42, 0x00, 0x2d, 0x00, 0x00, 0x0b], data);
  const overflow = moduleOf(memory64(1, 1), [1, 0x60, 0, 1, I32], [0x00, 0x42, 0x7f, 0x2d, 0x00, 0x01, 0x0b], data);
  const lowOverflow = moduleOf(
    memory64(1, 1),
    [1, 0x60, 0, 1, I32],
    [0x00, 0x42, ...uleb64(0xffffffffn), 0x2d, 0x00, 0x01, 0x0b],
    data,
  );

  function trapKind(bytes: number[]): string {
    const decoded = decodeInterp(bytesOf(bytes));
    expectOk(decoded);
    const inst = instantiateModule(decoded.module, { limits: null, imports: null, hooks: null });
    expectOk(inst);
    const result = callExport(inst.instance, "f", []);
    assert.equal(result.status, "trapped");
    return result.status === "trapped" ? result.trap : "";
  }

  const decodedIn = decodeInterp(bytesOf(inBounds));
  expectOk(decodedIn);
  const instIn = instantiateModule(decodedIn.module, { limits: null, imports: null, hooks: null });
  expectOk(instIn);
  const loaded = callExport(instIn.instance, "f", []);
  assert.equal(loaded.status, "returned");
  if (loaded.status === "returned") assert.equal(loaded.values[0]?.a, 0x2a);

  assert.equal(trapKind(overflow), "out-of-bounds-memory-access");
  assert.equal(trapKind(lowOverflow), "out-of-bounds-memory-access");

  const api = webAssembly();
  const v8In = await api.instantiate(bytesOf(inBounds));
  assert.equal((v8In.instance.exports.f as () => number)(), 0x2a);
  for (const bytes of [overflow, lowOverflow]) {
    assert.equal(api.validate(bytesOf(bytes)), true);
    const v8 = await api.instantiate(bytesOf(bytes));
    assert.throws(() => (v8.instance.exports.f as () => number)(), api.RuntimeError);
  }

  const fill = (body: readonly number[]) => moduleOf(memory64(1, 1), [1, 0x60, 0, 0], body);
  const fillEnd = fill([0x00, 0x42, 0x80, 0x80, 0x04, 0x41, 0x00, 0x42, 0x00, 0xfc, 0x0b, 0x00, 0x0b]);
  const fillHigh = fill([0x00, 0x42, 0x7f, 0x41, 0x00, 0x42, 0x00, 0xfc, 0x0b, 0x00, 0x0b]);
  const decodedEnd = decodeInterp(bytesOf(fillEnd));
  expectOk(decodedEnd);
  const instEnd = instantiateModule(decodedEnd.module, { limits: null, imports: null, hooks: null });
  expectOk(instEnd);
  assert.equal(callExport(instEnd.instance, "f", []).status, "returned");
  assert.equal(trapKind(fillHigh), "out-of-bounds-memory-access");

  const v8End = await api.instantiate(bytesOf(fillEnd));
  assert.doesNotThrow(() => (v8End.instance.exports.f as () => void)());
  const v8High = await api.instantiate(bytesOf(fillHigh));
  assert.throws(() => (v8High.instance.exports.f as () => void)(), api.RuntimeError);
});

test("wasm64 leaf verification fails closed and the wasm32 WASI allowlist stays intact", () => {
  const leaf = moduleOf(memory64(1, 1), [1, 0x60, 0, 1, I32], [0x00, 0x42, 0x00, 0x2d, 0x00, 0x00, 0x0b]);
  const verified = verifyWasmModuleLeaf(leaf, { profile: WASM64_LEAF_PROFILE });
  assert.equal(verified.ok, false);
  assert.equal(verified.code, "target-not-implemented");

  const wrong = checkWasiImport("wasi_unstable", "fd_write", {
    params: ["i32", "i32", "i32", "i32"],
    results: ["i32"],
  });
  assert.equal(wrong.ok, false);
  if (wrong.ok === false) assert.match(wrong.message, /^wasm32-wasi permits imports only/);

  const fdWrite = checkWasiImport(WASI_PREVIEW1_MODULE, "fd_write", {
    params: ["i32", "i32", "i32", "i32"],
    results: ["i32"],
  });
  assert.equal(fdWrite.ok, true);
  assert.equal(WASM32_WASI_PROFILE.imports.allowWasi, true);

  const interp = decodeInterp(bytesOf(leaf));
  expectOk(interp);
  assert.equal(validateInterp(interp.module).ok, true);
});
