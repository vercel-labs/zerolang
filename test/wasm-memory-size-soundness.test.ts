/**
 * PR 0 regression tests: conservative `[min, max]` `memory.size` modeling for externally
 * visible (exported, imported, or standalone raw-leaf) linear memories across `wasm32`
 * and `wasm64`, plus a no-store-to-load-forwarding (TOCTOU) regression guard.
 */
import assert from "node:assert/strict";
import { test } from "node:test";

import {
  WASM32_BROWSER_PROFILE,
  WASM32_LEAF_PROFILE,
  WASM64_BROWSER_PROFILE,
  WASM64_LEAF_PROFILE,
  verifyWasmLeaf,
  verifyWasmModuleLeaf,
} from "../src/wasm/index.ts";

const I32 = 0x7f;
const I64 = 0x7e;

function uleb(n: number): number[] {
  const out: number[] = [];
  let v = n >>> 0;
  do {
    let b = v & 0x7f;
    v >>>= 7;
    if (v !== 0) b |= 0x80;
    out.push(b);
  } while (v !== 0);
  return out;
}

function sleb(n: number): number[] {
  const out: number[] = [];
  let v = n;
  for (;;) {
    let b = v & 0x7f;
    v >>= 7;
    const done = (v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0);
    if (!done) b |= 0x80;
    out.push(b);
    if (done) break;
  }
  return out;
}

function sec(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function strBytes(s: string): number[] {
  const bytes = [...Buffer.from(s, "utf8")];
  return [...uleb(bytes.length), ...bytes];
}

function funcType(params: readonly number[], results: readonly number[]): number[] {
  return [0x60, ...uleb(params.length), ...params, ...uleb(results.length), ...results];
}

function codeBody(locals: readonly (readonly [number, number])[], insns: readonly number[]): number[] {
  const body: number[] = [...uleb(locals.length)];
  for (const [count, valType] of locals) {
    body.push(...uleb(count), valType);
  }
  body.push(...insns, 0x0b);
  return [...uleb(body.length), ...body];
}

function wasm(...sections: readonly (readonly number[])[]): number[] {
  const out: number[] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  for (const s of sections) out.push(...s);
  return out;
}

const wasmRuntime = (
  globalThis as unknown as {
    WebAssembly: {
      Module: new (bytes: Uint8Array) => object;
      Instance: new (mod: object) => {
        exports: {
          f: () => number;
          memory: { grow: (delta: number | bigint) => number | bigint };
        };
      };
    };
  }
).WebAssembly;

// `load8_u((memory.size - 1) * 131072)` in wasm32:
// At 1 page: (1 - 1) * 131072 = 0 (in bounds).
// After host grows to 2 pages: (2 - 1) * 131072 = 131072 (exact OOB on 131072-byte memory!).
const WASM32_HOST_GROW_INSNS: readonly number[] = [
  0x3f, 0x00, // memory.size 0
  0x41, 0x01, // i32.const 1
  0x6b, // i32.sub
  0x41, ...sleb(131072), // i32.const 131072
  0x6c, // i32.mul
  0x2d, 0x00, 0x00, // i32.load8_u align=0 offset=0
];

// Same probe in wasm64 (`i64` addressing): `i32.load8_u((memory.size - 1i64) * 131072i64)`
const WASM64_HOST_GROW_INSNS: readonly number[] = [
  0x3f, 0x00, // memory.size 0 -> i64
  0x42, 0x01, // i64.const 1
  0x7d, // i64.sub
  0x42, ...sleb(131072), // i64.const 131072
  0x7e, // i64.mul
  0x2d, 0x00, 0x00, // i32.load8_u align=0 offset=0 (u64 LEB128 0)
];

function buildMemSizeMod(opts: {
  is64: boolean;
  min: number;
  max: number;
  exportMem: boolean;
  insns: readonly number[];
}): number[] {
  const flags = opts.is64 ? 0x05 : 0x01;
  const exportsPayload: number[] = opts.exportMem
    ? [2, ...strBytes("f"), 0x00, 0, ...strBytes("memory"), 0x02, 0]
    : [1, ...strBytes("f"), 0x00, 0];
  return wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [1, 0]),
    sec(5, [1, flags, ...uleb(opts.min), ...uleb(opts.max)]),
    sec(7, exportsPayload),
    sec(10, [1, ...codeBody([], opts.insns)]),
  );
}

test("wasm32 module verifier models memory.size as [min, max] on exported growable memories", () => {
  const exportedGrowable = buildMemSizeMod({
    is64: false,
    min: 1,
    max: 2,
    exportMem: true,
    insns: WASM32_HOST_GROW_INSNS,
  });

  // Negative control: exported min=1, max=2 must NOT fold memory.size to constant 1.
  const neg = verifyWasmModuleLeaf(exportedGrowable, { profile: WASM32_BROWSER_PROFILE });
  assert.equal(neg.ok, false);
  assert.equal(neg.code, "memory-out-of-bounds");

  // Confirm in V8 that host memory.grow(1) genuinely triggers an OOB trap on this exact module.
  const inst = new wasmRuntime.Instance(new wasmRuntime.Module(new Uint8Array(exportedGrowable)));
  assert.equal(inst.exports.f(), 0);
  assert.equal(inst.exports.memory.grow(1), 1);
  assert.throws(() => inst.exports.f(), /out of bounds/);

  // Positive control 1: unexported private memory (min=1, max=2, no memory.grow) stays constant 1.
  const privateMem = buildMemSizeMod({
    is64: false,
    min: 1,
    max: 2,
    exportMem: false,
    insns: WASM32_HOST_GROW_INSNS,
  });
  assert.equal(verifyWasmModuleLeaf(privateMem, { profile: WASM32_BROWSER_PROFILE }).ok, true);

  // Positive control 2: exported fixed-size memory (min=1, max=1) stays constant 1.
  const fixedExported = buildMemSizeMod({
    is64: false,
    min: 1,
    max: 1,
    exportMem: true,
    insns: WASM32_HOST_GROW_INSNS,
  });
  assert.equal(verifyWasmModuleLeaf(fixedExported, { profile: WASM32_BROWSER_PROFILE }).ok, true);

  // Positive control 3: exported growable memory (min=1, max=2) whose access stays in [0, 100] <= 65535.
  const boundedExported = buildMemSizeMod({
    is64: false,
    min: 1,
    max: 2,
    exportMem: true,
    insns: [
      0x3f, 0x00,
      0x41, 0x01,
      0x6b,
      0x41, ...sleb(100),
      0x6c,
      0x2d, 0x00, 0x00,
    ],
  });
  assert.equal(verifyWasmModuleLeaf(boundedExported, { profile: WASM32_BROWSER_PROFILE }).ok, true);
});

test("wasm64 module verifier models memory.size as [min, max] on exported growable memories", () => {
  const exportedGrowable64 = buildMemSizeMod({
    is64: true,
    min: 1,
    max: 2,
    exportMem: true,
    insns: WASM64_HOST_GROW_INSNS,
  });

  // Negative control: exported wasm64 min=1, max=2 must NOT fold memory.size to constant 1.
  const neg = verifyWasmModuleLeaf(exportedGrowable64, { profile: WASM64_BROWSER_PROFILE });
  assert.equal(neg.ok, false);
  assert.equal(neg.code, "memory-out-of-bounds");

  // Confirm in V8 that host memory.grow(1n) genuinely triggers an OOB trap on this wasm64 module.
  const inst = new wasmRuntime.Instance(new wasmRuntime.Module(new Uint8Array(exportedGrowable64)));
  assert.equal(inst.exports.f(), 0);
  assert.equal(inst.exports.memory.grow(1n), 1n);
  assert.throws(() => inst.exports.f(), /out of bounds/);

  // Positive control 1: unexported private wasm64 memory (min=1, max=2) stays constant 1.
  const private64 = buildMemSizeMod({
    is64: true,
    min: 1,
    max: 2,
    exportMem: false,
    insns: WASM64_HOST_GROW_INSNS,
  });
  assert.equal(verifyWasmModuleLeaf(private64, { profile: WASM64_BROWSER_PROFILE }).ok, true);

  // Positive control 2: exported fixed-size wasm64 memory (min=1, max=1) stays constant 1.
  const fixed64 = buildMemSizeMod({
    is64: true,
    min: 1,
    max: 1,
    exportMem: true,
    insns: WASM64_HOST_GROW_INSNS,
  });
  assert.equal(verifyWasmModuleLeaf(fixed64, { profile: WASM64_BROWSER_PROFILE }).ok, true);
});

test("standalone verifyWasmLeaf models memory.size over [memoryPages, memoryMaxPages ?? profile.maxPages]", () => {
  const raw32 = [0x00, ...WASM32_HOST_GROW_INSNS, 0x0b];
  const raw64 = [0x00, ...WASM64_HOST_GROW_INSNS, 0x0b];
  const sig = { params: [] as const, results: ["i32"] as const };

  // Negative controls: without explicit memoryMaxPages, browser profiles range up to profile.memory.maxPages.
  const neg32 = verifyWasmLeaf(raw32, {
    profile: WASM32_BROWSER_PROFILE,
    signature: sig,
    memoryPages: 1,
  });
  assert.equal(neg32.ok, false);
  assert.equal(neg32.code, "memory-out-of-bounds");

  const neg64 = verifyWasmLeaf(raw64, {
    profile: WASM64_BROWSER_PROFILE,
    signature: sig,
    memoryPages: 1,
  });
  assert.equal(neg64.ok, false);
  assert.equal(neg64.code, "memory-out-of-bounds");

  // Positive controls: explicit memoryMaxPages=1 pins [1, 1], and 1-page leaf profiles have maxPages=1.
  assert.equal(
    verifyWasmLeaf(raw32, {
      profile: WASM32_BROWSER_PROFILE,
      signature: sig,
      memoryPages: 1,
      memoryMaxPages: 1,
    }).ok,
    true,
  );
  assert.equal(
    verifyWasmLeaf(raw64, {
      profile: WASM64_BROWSER_PROFILE,
      signature: sig,
      memoryPages: 1,
      memoryMaxPages: 1,
    }).ok,
    true,
  );
  assert.equal(
    verifyWasmLeaf(raw32, { profile: WASM32_LEAF_PROFILE, signature: sig, memoryPages: 1 }).ok,
    true,
  );
  assert.equal(
    verifyWasmLeaf(raw64, { profile: WASM64_LEAF_PROFILE, signature: sig, memoryPages: 1 }).ok,
    true,
  );

  // Negative control: invalid memoryMaxPages (< memoryPages) fails closed.
  const badLow = verifyWasmLeaf(raw32, {
    profile: WASM32_BROWSER_PROFILE,
    signature: sig,
    memoryPages: 2,
    memoryMaxPages: 1,
  });
  assert.equal(badLow.ok, false);
  assert.equal(badLow.code, "memory-limit-invalid");

  // Negative control: explicit memoryMaxPages > memoryPages widens memory.size to [1, 2] -> OOB.
  const wideMax = verifyWasmLeaf(raw32, {
    profile: WASM32_LEAF_PROFILE,
    signature: sig,
    memoryPages: 1,
    memoryMaxPages: 2,
  });
  assert.equal(wideMax.ok, false);
  assert.equal(wideMax.code, "memory-out-of-bounds");
});

test("memory loads never forward previously stored values (TOCTOU regression guard)", () => {
  // Store 0 at [0..4), reload via i32.load(0), then index linear memory without re-checking.
  // Must fail closed so concurrent/external writes between store and load cannot bypass bounds.
  const toctou32 = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [1, 0]),
    sec(5, [1, 0x01, 1, 1]),
    sec(7, [1, ...strBytes("f"), 0x00, 0]),
    sec(10, [
      1,
      ...codeBody([], [
        0x41, 0x00, 0x41, 0x00, 0x36, 0x02, 0x00, // i32.store [0] = 0
        0x41, 0x00, 0x28, 0x02, 0x00, // i32.load [0]
        0x2d, 0x00, 0x00, // i32.load8_u (unchecked!)
      ]),
    ]),
  );
  const res32 = verifyWasmModuleLeaf(toctou32, { profile: WASM32_BROWSER_PROFILE });
  assert.equal(res32.ok, false);
  assert.equal(res32.code, "memory-out-of-bounds");

  // Positive control: reload into local 0, check `local0 <u 65536`, then load from local 0.
  const checked32 = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [1, 0]),
    sec(5, [1, 0x01, 1, 1]),
    sec(7, [1, ...strBytes("f"), 0x00, 0]),
    sec(10, [
      1,
      ...codeBody([[1, I32]], [
        0x41, 0x00, 0x41, 0x00, 0x36, 0x02, 0x00, // i32.store [0] = 0
        0x41, 0x00, 0x28, 0x02, 0x00, 0x22, 0x00, // local.tee 0 = i32.load [0]
        0x41, ...sleb(65536), 0x49, // local0 <u 65536
        0x04, I32,
          0x20, 0x00, 0x2d, 0x00, 0x00, // i32.load8_u [local0]
        0x05,
          0x41, 0x00,
        0x0b,
      ]),
    ]),
  );
  assert.equal(verifyWasmModuleLeaf(checked32, { profile: WASM32_BROWSER_PROFILE }).ok, true);

  // Same TOCTOU negative control on wasm64.
  const toctou64 = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [1, 0]),
    sec(5, [1, 0x05, 1, 1]),
    sec(7, [1, ...strBytes("f"), 0x00, 0]),
    sec(10, [
      1,
      ...codeBody([], [
        0x42, 0x00, 0x42, 0x00, 0x37, 0x03, 0x00, // i64.store [0] = 0
        0x42, 0x00, 0x29, 0x03, 0x00, // i64.load [0]
        0x2d, 0x00, 0x00, // i32.load8_u (unchecked!)
      ]),
    ]),
  );
  const res64 = verifyWasmModuleLeaf(toctou64, { profile: WASM64_BROWSER_PROFILE });
  assert.equal(res64.ok, false);
  assert.equal(res64.code, "memory-out-of-bounds");
});
