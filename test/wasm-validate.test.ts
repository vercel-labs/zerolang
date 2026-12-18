/**
 * Tests for the full WebAssembly 2.0 Core + Fixed-Width SIMD validator
 * (`src/wasm/validate.ts`), interpreter validator spec checks (`src/wasm/interp/validate.ts`),
 * and the `zero validate-wasm` CLI command.
 */
import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { decodeWasmModule as interpDecode, validateWasmModule as interpValidate } from "../src/wasm/interp/index.ts";
import {
  WASM32_BROWSER_PROFILE,
  WASM32_LEAF_PROFILE,
  WASM32_SIMD_PROFILE,
  WASM32_WASI_PROFILE,
  WASM_TEMPLATES,
  decodeWasmModule,
  materializeWasmTemplate,
  validateDecodedWasmModule,
  validateWasmModuleBytes,
} from "../src/wasm/index.ts";
import { runCli } from "./harness.ts";

function fresh(): string {
  return mkdtempSync(join(tmpdir(), "zerolang-wasm-validate-"));
}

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

function sec(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function str(s: string): number[] {
  const b = Buffer.from(s, "utf8");
  const arr: number[] = [];
  for (let i = 0; i < b.length; i++) arr.push(b[i] as number);
  return [...uleb(arr.length), ...arr];
}

function funcType(params: readonly number[], results: readonly number[]): number[] {
  return [0x60, ...uleb(params.length), ...params, ...uleb(results.length), ...results];
}

function codeBody(locals: readonly (readonly [number, number])[], body: readonly number[]): number[] {
  const payload: number[] = [...uleb(locals.length)];
  for (const [count, vt] of locals) {
    payload.push(...uleb(count), vt);
  }
  payload.push(...body, 0x0b);
  return [...uleb(payload.length), ...payload];
}

function wasm(...sections: (readonly number[])[]): number[] {
  const out: number[] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  for (const s of sections) {
    for (let i = 0; i < s.length; i++) out.push(s[i] as number);
  }
  return out;
}

const wasmApi = (globalThis as unknown as { WebAssembly: { validate(bytes: Uint8Array): boolean } }).WebAssembly;

function v8Valid(bytes: readonly number[]): boolean {
  return wasmApi.validate(new Uint8Array(bytes));
}

function simdOp(sub: number, extra: readonly number[] = []): number[] {
  return [0xfd, ...uleb(sub), ...extra];
}

function bytesToHexSpaced(bytes: readonly number[]): string {
  const parts: string[] = [];
  for (let i = 0; i < bytes.length; i++) {
    parts.push((bytes[i] as number).toString(16).padStart(2, "0"));
  }
  return parts.join(" ");
}

const I32 = 0x7f;
const I64 = 0x7e;
const F32 = 0x7d;
const F64 = 0x7c;
const V128 = 0x7b;
const FUNCREF = 0x70;
const EXTERNREF = 0x6f;

test("validates Core modules and matches V8 WebAssembly.validate across control, numeric, memory, table, reference, and bulk ops", () => {
  // Rich Core module exercising multi-value blocks, loops, if/else, br/br_if/br_table,
  // polymorphic unreachable, globals, memory, tables, declared ref.func, DataCount + memory.init/data.drop,
  // table.init/elem.drop/table.copy/table.grow/table.size/table.fill, and saturating truncs.
  const coreMod = wasm(
    sec(1, [
      4,
      ...funcType([I32, I32], [I32]),             // type 0: (i32, i32) -> i32
      ...funcType([I32], [I32, I32]),             // type 1: multi-value block
      ...funcType([], []),                        // type 2: () -> ()
      ...funcType([F32, F64], [I32, I64]),        // type 3: float -> int trunc_sat
    ]),
    sec(3, [4, 0, 2, 3, 0]),
    sec(4, [2, FUNCREF, 0x01, 2, 4, FUNCREF, 0x00, 1]),
    sec(5, [1, 0x01, 1, 2]),
    sec(6, [
      2,
      I32, 0x01, 0x41, 0x07, 0x0b,
      FUNCREF, 0x00, 0xd2, 0x00, 0x0b,            // declares func 0
    ]),
    sec(7, [
      2,
      ...str("main"), 0x00, 0,
      ...str("mem"), 0x02, 0,
    ]),
    sec(8, [1]),                                  // start func 1 (() -> ())
    sec(9, [
      2,
      // active elem at table 0 offset 0 with func 0
      0x00, 0x41, 0x00, 0x0b, 1, 0,
      // passive elem with func 3 (declares func 3)
      0x01, 0x00, 1, 3,
    ]),
    sec(12, [1]),                                 // DataCount = 1
    sec(10, [
      4,
      // func 0: multi-value block, loop, if/else, br_table, memory load/store, ref.func 0/3, typed select, unreachable
      ...codeBody([[1, I32], [1, FUNCREF]], [
        // multi-value block (type 1): (i32) -> (i32, i32)
        0x20, 0x00,
        0x02, 0x01,
          0x20, 0x01,
          0x04, I32,
            0x41, 0x01,
          0x05,
            0x41, 0x02,
          0x0b,
        0x0b,
        0x6a, // i32.add
        // memory load/store
        0x41, 0x00, 0x28, 0x02, 0x00,
        0x6a,
        // ref.func 0 & ref.func 3 (both declared) + typed select
        0xd2, 0x00,
        0xd2, 0x03,
        0x41, 0x01,
        0x1c, 0x01, FUNCREF,
        0xd1, // ref.is_null -> i32
        0x6a,
        // call_indirect type 0 table 0
        0x20, 0x00, 0x20, 0x01, 0x41, 0x00,
        0x11, 0x00, 0x00,
        0x6a,
        // unreachable polymorphic br_table with equal-arity differing-type targets
        0x02, I32,
          0x02, I64,
            0x00, // unreachable
            0x0e, 0x01, 0x00, 0x01, // br_table [0] default 1
          0x0b,
          0xa7, // i32.wrap_i64
        0x0b,
        0x6a,
      ]),
      // func 1: start () -> (), exercises memory.init, data.drop, memory.copy, memory.fill, table ops
      ...codeBody([], [
        0x41, 0x00, 0x41, 0x00, 0x41, 0x01, 0xfc, 0x08, 0x00, 0x00, // memory.init 0
        0xfc, 0x09, 0x00,                                           // data.drop 0
        0x41, 0x00, 0x41, 0x04, 0x41, 0x04, 0xfc, 0x0a, 0x00, 0x00, // memory.copy
        0x41, 0x00, 0x41, 0xaa, 0x01, 0x41, 0x04, 0xfc, 0x0b, 0x00, // memory.fill
        0x41, 0x00, 0x41, 0x00, 0x41, 0x01, 0xfc, 0x0c, 0x01, 0x00, // table.init 1 0
        0xfc, 0x0d, 0x01,                                           // elem.drop 1
        0x41, 0x00, 0x41, 0x00, 0x41, 0x01, 0xfc, 0x0e, 0x00, 0x01, // table.copy 0 1
        0xd0, FUNCREF, 0x41, 0x00, 0xfc, 0x0f, 0x00, 0x1a,          // table.grow 0; drop
        0xfc, 0x10, 0x00, 0x1a,                                     // table.size 0; drop
        0x41, 0x00, 0xd0, FUNCREF, 0x41, 0x01, 0xfc, 0x11, 0x00,    // table.fill 0
      ]),
      // func 2: saturating truncs (0xfc 0..7)
      ...codeBody([], [
        0x20, 0x00, 0xfc, 0x00,
        0x20, 0x00, 0xfc, 0x01, 0x6a,
        0x20, 0x01, 0xfc, 0x02, 0x6a,
        0x20, 0x01, 0xfc, 0x03, 0x6a,
        0x20, 0x00, 0xfc, 0x04,
        0x20, 0x00, 0xfc, 0x05, 0x7c,
        0x20, 0x01, 0xfc, 0x06, 0x7c,
        0x20, 0x01, 0xfc, 0x07, 0x7c,
      ]),
      // func 3: (i32, i32) -> i32
      ...codeBody([], [0x20, 0x00, 0x20, 0x01, 0x6a]),
    ]),
    sec(11, [1, 0x01, 0x01, 0x42]), // 1 passive data segment
  );

  assert.equal(v8Valid(coreMod), true, "V8 accepts rich Core module");
  const res = validateWasmModuleBytes(coreMod);
  assert.equal(res.ok, true, res.message);
  assert.equal(res.code, "valid");
  assert.equal(res.oracle.used, true);
  assert.equal(res.facts?.definedFuncs, 4);
  assert.equal(res.facts?.usesSimd, false);

  const decodedInterp = interpDecode(new Uint8Array(coreMod));
  assert.equal(decodedInterp.ok, true);
  if (decodedInterp.ok) {
    assert.equal(interpValidate(decodedInterp.module).ok, true);
  }
});

test("validates every single Fixed-Width 128-bit SIMD opcode (all 236 sub-opcodes) in agreement with V8", () => {
  const zeroV128 = simdOp(12, new Array(16).fill(0));
  const body: number[] = [];
  let testedCount = 0;

  // Memory loads (0..10, 92, 93): (i32) -> (v128)
  const memLoads: readonly [number, number][] = [
    [0, 4], [1, 3], [2, 3], [3, 3], [4, 3], [5, 3], [6, 3],
    [7, 0], [8, 1], [9, 2], [10, 3], [92, 2], [93, 3],
  ];
  for (const [sub, align] of memLoads) {
    body.push(0x41, 0x00, ...simdOp(sub, [align, 0x00]), 0x1a);
    testedCount += 1;
  }

  // v128.store (11): (i32, v128) -> ()
  body.push(0x41, 0x00, ...zeroV128, ...simdOp(11, [4, 0x00]));
  testedCount += 1;

  // v128.const (12)
  body.push(...zeroV128, 0x1a);
  testedCount += 1;

  // i8x16.shuffle (13) & i8x16.swizzle (14)
  body.push(...zeroV128, ...zeroV128, ...simdOp(13, [0, 1, 2, 3, 4, 5, 6, 7, 16, 17, 18, 19, 20, 21, 22, 31]), 0x1a);
  body.push(...zeroV128, ...zeroV128, ...simdOp(14), 0x1a);
  testedCount += 2;

  // Splats (15..20)
  for (const sub of [15, 16, 17]) {
    body.push(0x41, 0x01, ...simdOp(sub), 0x1a);
    testedCount += 1;
  }
  body.push(0x42, 0x01, ...simdOp(18), 0x1a);
  body.push(0x43, 0, 0, 0, 0, ...simdOp(19), 0x1a);
  body.push(0x44, 0, 0, 0, 0, 0, 0, 0, 0, ...simdOp(20), 0x1a);
  testedCount += 3;

  // Extract & replace lane (21..34)
  const extractOps = [21, 22, 24, 25, 27, 29, 31, 33];
  for (const sub of extractOps) {
    body.push(...zeroV128, ...simdOp(sub, [0]), 0x1a);
    testedCount += 1;
  }
  for (const sub of [23, 26, 28]) {
    body.push(...zeroV128, 0x41, 0x01, ...simdOp(sub, [0]), 0x1a);
    testedCount += 1;
  }
  body.push(...zeroV128, 0x42, 0x01, ...simdOp(30, [0]), 0x1a);
  body.push(...zeroV128, 0x43, 0, 0, 0, 0, ...simdOp(32, [0]), 0x1a);
  body.push(...zeroV128, 0x44, 0, 0, 0, 0, 0, 0, 0, 0, ...simdOp(34, [0]), 0x1a);
  testedCount += 3;

  // Lane loads (84..87) & lane stores (88..91)
  const laneLoads: readonly [number, number][] = [[84, 0], [85, 1], [86, 2], [87, 3]];
  for (const [sub, align] of laneLoads) {
    body.push(0x41, 0x00, ...zeroV128, ...simdOp(sub, [align, 0x00, 0x00]), 0x1a);
    testedCount += 1;
  }
  const laneStores: readonly [number, number][] = [[88, 0], [89, 1], [90, 2], [91, 3]];
  for (const [sub, align] of laneStores) {
    body.push(0x41, 0x00, ...zeroV128, ...simdOp(sub, [align, 0x00, 0x00]));
    testedCount += 1;
  }

  // Ternary bitselect (82)
  body.push(...zeroV128, ...zeroV128, ...zeroV128, ...simdOp(82), 0x1a);
  testedCount += 1;

  // Reductions -> i32
  for (const sub of [83, 99, 100, 131, 132, 163, 164, 195, 196]) {
    body.push(...zeroV128, ...simdOp(sub), 0x1a);
    testedCount += 1;
  }

  // Vector shifts (v128, i32) -> v128
  for (const sub of [107, 108, 109, 139, 140, 141, 171, 172, 173, 203, 204, 205]) {
    body.push(...zeroV128, 0x41, 0x01, ...simdOp(sub), 0x1a);
    testedCount += 1;
  }

  // Unary v128 -> v128
  const unaryOps = [
    77, 94, 95, 96, 97, 98, 103, 104, 105, 106,
    116, 117, 122, 124, 125, 126, 127, 128, 129,
    135, 136, 137, 138, 148, 160, 161, 167, 168, 169, 170,
    192, 193, 199, 200, 201, 202, 224, 225, 227,
    236, 237, 239, 248, 249, 250, 251, 252, 253, 254, 255,
  ];
  for (const sub of unaryOps) {
    body.push(...zeroV128, ...simdOp(sub), 0x1a);
    testedCount += 1;
  }

  // Binary (v128, v128) -> v128
  const binaryOps: number[] = [];
  for (let s = 35; s <= 76; s++) binaryOps.push(s);
  for (let s = 78; s <= 81; s++) binaryOps.push(s);
  binaryOps.push(101, 102);
  for (let s = 110; s <= 115; s++) binaryOps.push(s);
  binaryOps.push(118, 119, 120, 121, 123, 130, 133, 134);
  for (let s = 142; s <= 147; s++) binaryOps.push(s);
  for (let s = 149; s <= 153; s++) binaryOps.push(s);
  for (let s = 155; s <= 159; s++) binaryOps.push(s);
  binaryOps.push(174, 177);
  for (let s = 181; s <= 186; s++) binaryOps.push(s);
  for (let s = 188; s <= 191; s++) binaryOps.push(s);
  binaryOps.push(206, 209);
  for (let s = 213; s <= 223; s++) binaryOps.push(s);
  for (let s = 228; s <= 235; s++) binaryOps.push(s);
  for (let s = 240; s <= 247; s++) binaryOps.push(s);
  for (const sub of binaryOps) {
    body.push(...zeroV128, ...zeroV128, ...simdOp(sub), 0x1a);
    testedCount += 1;
  }

  assert.equal(testedCount, 236, "covers all 236 Fixed-Width SIMD opcodes");

  const simdMod = wasm(
    sec(1, [1, ...funcType([], [])]),
    sec(3, [1, 0]),
    sec(5, [1, 0x01, 1, 1]),
    sec(10, [1, ...codeBody([], body)]),
  );

  assert.equal(v8Valid(simdMod), true, "V8 accepts all-236-SIMD module");
  const res = validateWasmModuleBytes(simdMod);
  assert.equal(res.ok, true, res.message);
  assert.equal(res.facts?.usesSimd, true);

  const decodedInterp = interpDecode(new Uint8Array(simdMod));
  assert.equal(decodedInterp.ok, true);
  if (decodedInterp.ok) {
    assert.equal(interpValidate(decodedInterp.module).ok, true);
  }
});

test("negative Core + SIMD fixtures fail closed in our validator, interp validator, and V8 WebAssembly.validate", () => {
  const zeroV128 = simdOp(12, new Array(16).fill(0));
  const cases: { name: string; bytes: number[]; expectCode?: string }[] = [
    {
      name: "operand stack underflow",
      bytes: wasm(sec(1, [1, ...funcType([], [I32])]), sec(3, [1, 0]), sec(10, [1, ...codeBody([], [])])),
      expectCode: "wasm-type-mismatch",
    },
    {
      name: "extra value left on operand stack at end",
      bytes: wasm(sec(1, [1, ...funcType([], [])]), sec(3, [1, 0]), sec(10, [1, ...codeBody([], [0x41, 0x01])])),
      expectCode: "wasm-type-mismatch",
    },
    {
      name: "i32 vs i64 result mismatch",
      bytes: wasm(sec(1, [1, ...funcType([], [I64])]), sec(3, [1, 0]), sec(10, [1, ...codeBody([], [0x41, 0x01])])),
      expectCode: "wasm-type-mismatch",
    },
    {
      name: "if without else with non-empty result",
      bytes: wasm(sec(1, [1, ...funcType([], [I32])]), sec(3, [1, 0]), sec(10, [1, ...codeBody([], [0x41, 0x01, 0x04, I32, 0x41, 0x02, 0x0b])])),
      expectCode: "wasm-type-mismatch",
    },
    {
      name: "br depth out of range",
      bytes: wasm(sec(1, [1, ...funcType([], [])]), sec(3, [1, 0]), sec(10, [1, ...codeBody([], [0x0c, 0x01])])),
      expectCode: "wasm-unknown-label",
    },
    {
      name: "br_table targets with differing arities",
      bytes: wasm(
        sec(1, [1, ...funcType([], [])]),
        sec(3, [1, 0]),
        sec(10, [1, ...codeBody([], [0x02, I32, 0x41, 0x00, 0x0e, 0x01, 0x00, 0x01, 0x0b, 0x1a])]),
      ),
      expectCode: "wasm-type-mismatch",
    },
    {
      name: "unknown local index",
      bytes: wasm(sec(1, [1, ...funcType([], [I32])]), sec(3, [1, 0]), sec(10, [1, ...codeBody([], [0x20, 0x00])])),
      expectCode: "wasm-unknown-local",
    },
    {
      name: "global.set on immutable global",
      bytes: wasm(
        sec(1, [1, ...funcType([], [])]),
        sec(3, [1, 0]),
        sec(6, [1, I32, 0x00, 0x41, 0x00, 0x0b]),
        sec(10, [1, ...codeBody([], [0x41, 0x01, 0x24, 0x00])]),
      ),
      expectCode: "wasm-immutable-global",
    },
    {
      name: "untyped select on funcref",
      bytes: wasm(
        sec(1, [1, ...funcType([], [FUNCREF])]),
        sec(3, [1, 0]),
        sec(10, [1, ...codeBody([], [0xd0, FUNCREF, 0xd0, FUNCREF, 0x41, 0x01, 0x1b])]),
      ),
      expectCode: "wasm-type-mismatch",
    },
    {
      name: "undeclared ref.func in body",
      bytes: wasm(
        sec(1, [1, ...funcType([], [FUNCREF])]),
        sec(3, [1, 0]),
        sec(10, [1, ...codeBody([], [0xd2, 0x00])]),
      ),
      expectCode: "wasm-undeclared-func-ref",
    },
    {
      name: "data.drop without DataCount section",
      bytes: wasm(
        sec(1, [1, ...funcType([], [])]),
        sec(3, [1, 0]),
        sec(10, [1, ...codeBody([], [0xfc, 0x09, 0x00])]),
        sec(11, [1, 0x01, 0x01, 0x42]),
      ),
      expectCode: "wasm-datacount-required",
    },
    {
      name: "memory.init without DataCount section",
      bytes: wasm(
        sec(1, [1, ...funcType([], [])]),
        sec(3, [1, 0]),
        sec(5, [1, 0x01, 1, 1]),
        sec(10, [1, ...codeBody([], [0x41, 0, 0x41, 0, 0x41, 1, 0xfc, 0x08, 0x00, 0x00])]),
        sec(11, [1, 0x01, 0x01, 0x42]),
      ),
      expectCode: "wasm-datacount-required",
    },
    {
      name: "scalar load alignment exceeds natural alignment",
      bytes: wasm(
        sec(1, [1, ...funcType([], [I32])]),
        sec(3, [1, 0]),
        sec(5, [1, 0x01, 1, 1]),
        sec(10, [1, ...codeBody([], [0x41, 0x00, 0x28, 0x03, 0x00])]),
      ),
      expectCode: "wasm-alignment-exceeded",
    },
    {
      name: "SIMD v128.load alignment exceeds 4",
      bytes: wasm(
        sec(1, [1, ...funcType([], [V128])]),
        sec(3, [1, 0]),
        sec(5, [1, 0x01, 1, 1]),
        sec(10, [1, ...codeBody([], [0x41, 0x00, ...simdOp(0, [5, 0x00])])]),
      ),
      expectCode: "wasm-alignment-exceeded",
    },
    {
      name: "SIMD v128.load32_lane alignment exceeds 2",
      bytes: wasm(
        sec(1, [1, ...funcType([], [V128])]),
        sec(3, [1, 0]),
        sec(5, [1, 0x01, 1, 1]),
        sec(10, [1, ...codeBody([], [0x41, 0x00, ...zeroV128, ...simdOp(86, [3, 0x00, 0x00])])]),
      ),
      expectCode: "wasm-alignment-exceeded",
    },
    {
      name: "SIMD extract_lane out of bounds",
      bytes: wasm(
        sec(1, [1, ...funcType([], [I32])]),
        sec(3, [1, 0]),
        sec(10, [1, ...codeBody([], [...zeroV128, ...simdOp(27, [4])])]),
      ),
    },
    {
      name: "SIMD i8x16.shuffle lane >= 32",
      bytes: wasm(
        sec(1, [1, ...funcType([], [V128])]),
        sec(3, [1, 0]),
        sec(10, [1, ...codeBody([], [...zeroV128, ...zeroV128, ...simdOp(13, [32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0])])]),
      ),
    },
    {
      name: "SIMD operand type mismatch (i32 passed to i8x16.add)",
      bytes: wasm(
        sec(1, [1, ...funcType([], [V128])]),
        sec(3, [1, 0]),
        sec(10, [1, ...codeBody([], [0x41, 0x00, ...zeroV128, ...simdOp(110)])]),
      ),
      expectCode: "wasm-type-mismatch",
    },
    {
      name: "SIMD reserved sub-opcode hole (0xfd 175)",
      bytes: wasm(
        sec(1, [1, ...funcType([], [V128])]),
        sec(3, [1, 0]),
        sec(10, [1, ...codeBody([], [...zeroV128, ...zeroV128, ...simdOp(175)])]),
      ),
    },
    {
      name: "duplicate export names",
      bytes: wasm(
        sec(1, [1, ...funcType([], [])]),
        sec(3, [1, 0]),
        sec(7, [2, ...str("dup"), 0x00, 0, ...str("dup"), 0x00, 0]),
        sec(10, [1, ...codeBody([], [])]),
      ),
      expectCode: "wasm-duplicate-export",
    },
    {
      name: "invalid start function signature",
      bytes: wasm(
        sec(1, [1, ...funcType([], [I32])]),
        sec(3, [1, 0]),
        sec(8, [0]),
        sec(10, [1, ...codeBody([], [0x41, 0x00])]),
      ),
      expectCode: "wasm-invalid-start",
    },
    {
      name: "memory min > max",
      bytes: wasm(sec(5, [1, 0x01, 2, 1])),
      expectCode: "memory-limit-invalid",
    },
    {
      name: "memory max > 65536",
      bytes: wasm(sec(5, [1, 0x01, 1, ...uleb(65537)])),
      expectCode: "memory-limit-invalid",
    },
    {
      name: "table min > max",
      bytes: wasm(sec(4, [1, FUNCREF, 0x01, 5, 2])),
      expectCode: "wasm-table-limit-invalid",
    },
    {
      name: "function count does not match code count",
      bytes: wasm(sec(1, [1, ...funcType([], [])]), sec(3, [2, 0, 0]), sec(10, [1, ...codeBody([], [])])),
      expectCode: "wasm-func-code-mismatch",
    },
    {
      name: "DataCount does not match Data section",
      bytes: wasm(sec(12, [2]), sec(11, [1, 0x01, 0x01, 0x42])),
      expectCode: "wasm-datacount-mismatch",
    },
    {
      name: "mutable imported global in const expr",
      bytes: wasm(
        sec(2, [1, ...str("env"), ...str("g"), 0x03, I32, 0x01]),
        sec(6, [1, I32, 0x00, 0x23, 0x00, 0x0b]),
      ),
      expectCode: "wasm-const-expr-invalid",
    },
    {
      name: "call_indirect against externref table",
      bytes: wasm(
        sec(1, [1, ...funcType([], [])]),
        sec(3, [1, 0]),
        sec(4, [1, EXTERNREF, 0x01, 1, 1]),
        sec(10, [1, ...codeBody([], [0x41, 0x00, 0x11, 0x00, 0x00])]),
      ),
      expectCode: "wasm-type-mismatch",
    },
  ];

  for (const c of cases) {
    assert.equal(v8Valid(c.bytes), false, `V8 rejects: ${c.name}`);
    const res = validateWasmModuleBytes(c.bytes);
    assert.equal(res.ok, false, `validator rejects: ${c.name}`);
    if (c.expectCode !== undefined) {
      assert.equal(res.code, c.expectCode, `code for ${c.name}`);
    }
    // Interpreter decoder+validator must also fail closed.
    const dec = interpDecode(new Uint8Array(c.bytes));
    const interpOk = dec.ok && interpValidate(dec.module).ok;
    assert.equal(interpOk, false, `interp rejects: ${c.name}`);
  }
});

test("profile policies enforce SIMD, memory bounds, memory.grow, imports, and padded LEB128 containers", () => {
  // All four shipped wasm32 templates pass with their own profile + requirePadded.
  const profiles = [
    WASM32_LEAF_PROFILE,
    WASM32_SIMD_PROFILE,
    WASM32_WASI_PROFILE,
    WASM32_BROWSER_PROFILE,
  ];
  for (const tpl of WASM_TEMPLATES) {
    const mat = materializeWasmTemplate(tpl);
    assert.equal(mat.ok, true, tpl.name);
    if (!mat.ok) continue;
    const profile = profiles.find((p) => p.id === tpl.abi)!;
    const res = validateWasmModuleBytes(mat.bytes, { profile, requirePadded: true });
    assert.equal(res.ok, true, `${tpl.name}: ${res.message}`);
    assert.equal(res.facts?.allPaddedSizes, true);
  }

  // SIMD instruction refused by leaf profile, allowed by simd profile.
  const simdBytes = wasm(
    sec(1, [1, ...funcType([], [V128])]),
    sec(3, [1, 0]),
    sec(5, [1, 0x01, 1, 1]),
    sec(10, [1, ...codeBody([], simdOp(12, new Array(16).fill(0)))]),
  );
  assert.equal(validateWasmModuleBytes(simdBytes, { profile: WASM32_LEAF_PROFILE }).code, "simd-disallowed");
  assert.equal(validateWasmModuleBytes(simdBytes, { profile: WASM32_SIMD_PROFILE }).ok, true);

  // memory.grow refused on leaf/simd/browser, allowed on wasi.
  const growBytes = wasm(
    sec(1, [1, ...funcType([], [I32])]),
    sec(3, [1, 0]),
    sec(5, [1, 0x01, 1, 1]),
    sec(10, [1, ...codeBody([], [0x41, 0x01, 0x40, 0x00])]),
  );
  assert.equal(validateWasmModuleBytes(growBytes, { profile: WASM32_LEAF_PROFILE }).code, "memory-grow-disallowed");
  assert.equal(validateWasmModuleBytes(growBytes, { profile: WASM32_SIMD_PROFILE }).code, "memory-grow-disallowed");
  assert.equal(validateWasmModuleBytes(growBytes, { profile: WASM32_BROWSER_PROFILE }).code, "memory-grow-disallowed");
  assert.equal(validateWasmModuleBytes(growBytes, { profile: WASM32_WASI_PROFILE }).ok, true);

  // Unbounded memory (flags = 0x00) refused by all profiles.
  const unboundedMem = wasm(sec(5, [1, 0x00, 1]));
  assert.equal(validateWasmModuleBytes(unboundedMem, { profile: WASM32_LEAF_PROFILE }).code, "memory-unbounded");
  assert.equal(validateWasmModuleBytes(unboundedMem, { profile: WASM32_BROWSER_PROFILE }).code, "memory-unbounded");
  assert.equal(validateWasmModuleBytes(unboundedMem, { profile: WASM32_WASI_PROFILE }).code, "memory-unbounded");
  // Without a profile, standard Wasm allows unbounded memory.
  assert.equal(validateWasmModuleBytes(unboundedMem).ok, true);

  // WASI import allowed on wasi profile (exact signature), refused on browser/core.
  const wasiExit = wasm(
    sec(1, [1, ...funcType([I32], [])]),
    sec(2, [1, ...str("wasi_snapshot_preview1"), ...str("proc_exit"), 0x00, 0]),
    sec(5, [1, 0x01, 1, 4]),
  );
  assert.equal(validateWasmModuleBytes(wasiExit, { profile: WASM32_WASI_PROFILE }).ok, true);
  assert.equal(validateWasmModuleBytes(wasiExit, { profile: WASM32_BROWSER_PROFILE }).code, "wasi-import-disallowed");
  assert.equal(validateWasmModuleBytes(wasiExit, { profile: WASM32_LEAF_PROFILE }).code, "wasi-import-disallowed");

  // Non-WASI import refused on core, browser, and wasi profiles.
  const hostImp = wasm(
    sec(1, [1, ...funcType([], [])]),
    sec(2, [1, ...str("env"), ...str("ping"), 0x00, 0]),
    sec(5, [1, 0x01, 1, 1]),
  );
  assert.equal(validateWasmModuleBytes(hostImp, { profile: WASM32_LEAF_PROFILE }).code, "import-not-allowed");
  assert.equal(validateWasmModuleBytes(hostImp, { profile: WASM32_BROWSER_PROFILE }).code, "import-not-allowed");

  // Unpadded minimal LEB128 module fails requirePadded.
  const minimalMod = wasm(sec(1, [1, ...funcType([], [])]), sec(3, [1, 0]), sec(10, [1, ...codeBody([], [])]));
  assert.equal(validateWasmModuleBytes(minimalMod, { requirePadded: true }).code, "leb128-unpadded");

  // Direct validateDecodedWasmModule enforces maxModuleBytes and profile.maxModuleBytes.
  const decodedMinimal = decodeWasmModule(minimalMod);
  assert.equal(decodedMinimal.ok, true);
  if (decodedMinimal.ok) {
    assert.equal(validateDecodedWasmModule(decodedMinimal.module, { maxModuleBytes: 4 }).code, "module-too-large");
    const fakeHuge = { ...decodedMinimal.module, byteLength: WASM32_LEAF_PROFILE.maxModuleBytes + 1 };
    assert.equal(validateDecodedWasmModule(fakeHuge, { profile: WASM32_LEAF_PROFILE }).code, "module-too-large");
  }
});

test("zero validate-wasm CLI validates files, hex, targets, profiles, and padded containers", () => {
  const dir = fresh();
  const tpl = WASM_TEMPLATES[0]!;
  const mat = materializeWasmTemplate(tpl);
  assert.equal(mat.ok, true);
  if (!mat.ok) return;

  const wasmFile = join(dir, "core.wasm");
  writeFileSync(wasmFile, Buffer.from(mat.bytes));

  const okFile = runCli([
    "validate-wasm",
    "--wasm", wasmFile,
    "--target", "wasm32-core",
    "--require-padded",
    "--json",
  ]);
  assert.equal(okFile.status, 0, okFile.stdout + okFile.stderr);
  const okBody = JSON.parse(okFile.stdout) as { ok: boolean; code: string; facts: { allPaddedSizes: boolean }; oracle: { used: boolean } };
  assert.equal(okBody.ok, true);
  assert.equal(okBody.code, "valid");
  assert.equal(okBody.facts.allPaddedSizes, true);
  assert.equal(okBody.oracle.used, true);

  // Hex input of invalid module (missing return i32).
  const badBytes = wasm(sec(1, [1, ...funcType([], [I32])]), sec(3, [1, 0]), sec(10, [1, ...codeBody([], [])]));
  const badRes = runCli(["validate-wasm", "--hex", bytesToHexSpaced(badBytes)]);
  assert.equal(badRes.status, 1);
  const badBody = JSON.parse(badRes.stdout) as { ok: boolean; code: string };
  assert.equal(badBody.ok, false);
  assert.equal(badBody.code, "wasm-type-mismatch");

  // Missing input exits 2.
  assert.equal(runCli(["validate-wasm"]).status, 2);
  // Unknown profile exits 2.
  assert.equal(runCli(["validate-wasm", "--wasm", wasmFile, "--profile", "bogus"]).status, 2);
});
