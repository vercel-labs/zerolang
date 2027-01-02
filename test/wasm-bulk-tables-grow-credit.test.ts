/**
 * Tests for WebAssembly bulk `memory.init`/`data.drop`, table bulk ops
 * (`table.init`/`elem.drop`/`table.copy`/`table.fill`), extended constant expressions,
 * immutable table `ref.null` holes with static trap proofs, exported per-table mutation
 * analysis (preserving unknown-host-writer veto), and flow-sensitive `memory.grow` credit.
 */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  WASM32_BROWSER_PROFILE,
  WASM32_KERNEL_PROFILE,
  WASM32_LEAF_PROFILE,
  WASM32_SIMD_PROFILE,
  WASM64_BROWSER_PROFILE,
  WASM64_LEAF_PROFILE,
  analyzeWasmTableMutations,
  decodeWasmModule,
  evalWasmConstExprI32,
  evalWasmConstExprI64,
  isWasmTableImmutablyClosed,
  validateWasmModuleBytes,
  verifyWasmModuleLeaf,
  type BrowserHostImportSpec,
} from "../src/wasm/index.ts";
import { createVerifyCacheCapability } from "../src/verify/cache.ts";
import {
  callExport,
  decodeWasmModule as decodeInterpWasmModule,
  instantiateModule,
} from "../src/wasm/interp/index.ts";

const wasmGlobal = (globalThis as unknown as { WebAssembly: { validate(bytes: Uint8Array): boolean } }).WebAssembly;

const I32 = 0x7f;
const I64 = 0x7e;
const FUNCREF = 0x70;
const EXTERNREF = 0x6f;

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

function sleb32(n: number): number[] {
  const out: number[] = [];
  let v = n | 0;
  let more = true;
  while (more) {
    let b = v & 0x7f;
    v >>= 7;
    if ((v === 0 && (b & 0x40) === 0) || (v === -1 && (b & 0x40) !== 0)) {
      more = false;
    } else {
      b |= 0x80;
    }
    out.push(b);
  }
  return out;
}

function sleb64(loIn: number, hiIn: number): number[] {
  const out: number[] = [];
  let lo = loIn >>> 0;
  let hi = hiIn | 0;
  for (let i = 0; i < 10; i++) {
    let b = lo & 0x7f;
    const newLo = ((lo >>> 7) | ((hi & 0x7f) << 25)) >>> 0;
    const newHi = hi >> 7;
    lo = newLo;
    hi = newHi;
    const done =
      (hi === 0 && lo === 0 && (b & 0x40) === 0) ||
      (hi === -1 && lo === 0xffffffff && (b & 0x40) !== 0);
    if (!done) b |= 0x80;
    out.push(b);
    if (done) break;
  }
  return out;
}

function i32Const(n: number): number[] {
  return [0x41, ...sleb32(n)];
}

function i64ConstParts(lo: number, hi: number): number[] {
  return [0x42, ...sleb64(lo, hi)];
}

function i64ConstSmall(n: number): number[] {
  return i64ConstParts(n >>> 0, n < 0 ? -1 : 0);
}

function utf8(s: string): number[] {
  const buf = Buffer.from(s, "utf8");
  const out = [...uleb(buf.length)];
  for (let i = 0; i < buf.length; i++) out.push(buf[i]!);
  return out;
}

function section(id: number, payload: readonly number[]): number[] {
  return [id, ...uleb(payload.length), ...payload];
}

function vec(items: readonly (readonly number[])[]): number[] {
  const out = [...uleb(items.length)];
  for (const it of items) out.push(...it);
  return out;
}

function funcType(params: readonly number[], results: readonly number[]): number[] {
  return [0x60, ...uleb(params.length), ...params, ...uleb(results.length), ...results];
}

function expItem(name: string, kind: number, index: number): number[] {
  return [...utf8(name), kind, ...uleb(index)];
}

function codeBody(locals: readonly (readonly [number, number])[], insns: readonly number[]): number[] {
  const inner: number[] = [...uleb(locals.length)];
  for (const [count, t] of locals) {
    inner.push(...uleb(count), t);
  }
  inner.push(...insns, 0x0b);
  return [...uleb(inner.length), ...inner];
}

function buildModule(sections: readonly (readonly number[])[]): number[] {
  const out = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  for (const s of sections) out.push(...s);
  return out;
}

// ============================================================================
// 1. Extended Constant Expressions
// ============================================================================

test("extended const exprs: i32/i64 add/sub/mul work in globals, active data, and active elem offsets, and fail closed on OOB or invalid exprs", () => {
  // Positive 1: wasm32 global init (10 * 3 + 5 = 35), active data offset (16 + 32 = 48),
  // active elem offset (1 + 1 = 2) on an immutable funcref table.
  const ok32 = buildModule([
    section(1, vec([funcType([], [I32])])),
    section(3, [...uleb(2), 0, 0]),
    section(4, vec([[FUNCREF, 0x01, 3, 3]])),
    section(5, vec([[0x01, 1, 1]])),
    section(
      6,
      vec([
        // immutable i32 global = (10 * 3) + 5
        [I32, 0x00, ...i32Const(10), ...i32Const(3), 0x6c, ...i32Const(5), 0x6a, 0x0b],
      ]),
    ),
    section(7, vec([expItem("main", 0x00, 1)])),
    section(
      9,
      vec([
        // Active elem at offset (1 + 1 = 2), writing func 0 to slot 2
        [0x00, ...i32Const(1), ...i32Const(1), 0x6a, 0x0b, 1, 0],
      ]),
    ),
    section(10, vec([
      codeBody([], [...i32Const(42)]),
      // main: call_indirect slot 2 + global.get 0 + i32.load8_u(48)
      codeBody([], [...i32Const(2), 0x11, 0x00, 0x00, 0x23, 0x00, 0x6a, ...i32Const(48), 0x2d, 0x00, 0x00, 0x6a]),
    ])),
    section(
      11,
      vec([
        // Active data segment at offset (16 + 32 = 48), 4 bytes
        [0x00, ...i32Const(16), ...i32Const(32), 0x6a, 0x0b, 4, 7, 8, 9, 10],
      ]),
    ),
  ]);
  assert.equal(wasmGlobal.validate(new Uint8Array(ok32)), true);
  assert.equal(validateWasmModuleBytes(ok32, { profile: WASM32_SIMD_PROFILE }).ok, true);
  const res32 = verifyWasmModuleLeaf(ok32, { profile: WASM32_SIMD_PROFILE, funcSelector: "main" });
  assert.equal(res32.ok, true, `${res32.code}: ${res32.message}`);
  assert.equal(res32.assumptions?.indirect_null_trap_possible, undefined);

  // Positive 2: wasm64 extended const i64 active data offset ((1024 * 2) - 64 = 1984) and 2^32 * 2^32 mod 2^64 = 0.
  const ok64 = buildModule([
    section(1, vec([funcType([], [I64])])),
    section(3, [...uleb(1), 0]),
    section(5, vec([[0x05, 1, 1]])),
    section(
      6,
      vec([
        // immutable i64 global = 2^32 * 2^32 (wraps mod 2^64 to 0)
        [I64, 0x00, ...i64ConstParts(0, 1), ...i64ConstParts(0, 1), 0x7e, 0x0b],
      ]),
    ),
    section(7, vec([expItem("main", 0x00, 0)])),
    section(10, vec([codeBody([], [0x23, 0x00])])),
    section(
      11,
      vec([
        // Active data at (1024 * 2 - 64 = 1984), 4 bytes
        [0x00, ...i64ConstSmall(1024), ...i64ConstSmall(2), 0x7e, ...i64ConstSmall(64), 0x7d, 0x0b, 4, 1, 2, 3, 4],
      ]),
    ),
  ]);
  const res64 = verifyWasmModuleLeaf(ok64, { profile: WASM64_BROWSER_PROFILE });
  assert.equal(res64.ok, true, `${res64.code}: ${res64.message}`);

  // Unit check for evalWasmConstExprI32 and evalWasmConstExprI64 exactness.
  const dec32 = decodeWasmModule(ok32);
  assert.equal(dec32.ok, true);
  if (dec32.ok) {
    assert.equal(evalWasmConstExprI32(dec32.module.globals[0]!.init), 35);
    assert.equal(evalWasmConstExprI32(dec32.module.data[0]!.offsetExpr!), 48);
    assert.equal(evalWasmConstExprI32(dec32.module.elements[0]!.offsetExpr!), 2);
  }
  const dec64 = decodeWasmModule(ok64, { memory64: true });
  assert.equal(dec64.ok, true);
  if (dec64.ok) {
    assert.deepEqual(evalWasmConstExprI64(dec64.module.globals[0]!.init), { lo: 0, hi: 0 });
    assert.deepEqual(evalWasmConstExprI64(dec64.module.data[0]!.offsetExpr!), { lo: 1984, hi: 0 });
  }

  // Negative 1: extended const active data offset exceeds memory (65500 + 64 = 65564 > 65536).
  const oob32 = buildModule([
    section(1, vec([funcType([], [])])),
    section(3, [...uleb(1), 0]),
    section(5, vec([[0x01, 1, 1]])),
    section(7, vec([expItem("main", 0x00, 0)])),
    section(10, vec([codeBody([], [])])),
    section(11, vec([[0x00, ...i32Const(65500), ...i32Const(64), 0x6a, 0x0b, 4, 1, 2, 3, 4]])),
  ]);
  assert.equal(verifyWasmModuleLeaf(oob32, { profile: WASM32_SIMD_PROFILE }).code, "memory-out-of-bounds");

  // Negative 2: disallowed opcode (`i32.div_u` 0x6e) in const expr -> wasm-invalid-const-expr.
  const badOp = buildModule([
    section(1, vec([funcType([], [])])),
    section(3, [...uleb(1), 0]),
    section(5, vec([[0x01, 1, 1]])),
    section(6, vec([[I32, 0x00, ...i32Const(10), ...i32Const(2), 0x6e, 0x0b]])),
    section(7, vec([expItem("main", 0x00, 0)])),
    section(10, vec([codeBody([], [])])),
  ]);
  assert.equal(verifyWasmModuleLeaf(badOp, { profile: WASM32_SIMD_PROFILE }).code, "wasm-invalid-const-expr");

  // Negative 3: type mismatch (`i32.const 1; i64.const 2; i32.add`) in const expr -> wasm-type-mismatch.
  const badType = buildModule([
    section(1, vec([funcType([], [])])),
    section(3, [...uleb(1), 0]),
    section(5, vec([[0x01, 1, 1]])),
    section(6, vec([[I32, 0x00, ...i32Const(1), ...i64ConstSmall(2), 0x6a, 0x0b]])),
    section(7, vec([expItem("main", 0x00, 0)])),
    section(10, vec([codeBody([], [])])),
  ]);
  assert.equal(verifyWasmModuleLeaf(badType, { profile: WASM32_SIMD_PROFILE }).code, "wasm-type-mismatch");
});

// ============================================================================
// 2. Bulk `memory.init` and `data.drop` (wasm32, wasm64, multi-memory, drops)
// ============================================================================

test("bulk memory.init and data.drop: verifies bounded passive init across wasm32/wasm64/multi-memory and refuses dropped, active, OOB, pure, and missing DataCount", () => {
  // Positive 1: wasm32 passive data segment + memory.init (verified AND executed in interpreter).
  const passive32 = buildModule([
    section(1, vec([funcType([], [I32])])),
    section(3, [...uleb(1), 0]),
    section(5, vec([[0x01, 1, 1]])),
    section(7, vec([expItem("run", 0x00, 0)])),
    section(12, [...uleb(1)]), // DataCount = 1
    section(
      10,
      vec([
        codeBody([], [
          ...i32Const(64), // dst
          ...i32Const(1),  // src
          ...i32Const(3),  // n
          0xfc, 0x08, 0x00, 0x00, // memory.init seg=0 mem=0
          ...i32Const(64),
          0x2d, 0x00, 0x00, // i32.load8_u(64) -> byte 1 of passive data = 0xbb
        ]),
      ]),
    ),
    section(11, vec([[0x01, 4, 0xaa, 0xbb, 0xcc, 0xdd]])),
  ]);
  assert.equal(wasmGlobal.validate(new Uint8Array(passive32)), true);
  const v32 = verifyWasmModuleLeaf(passive32, { profile: WASM32_SIMD_PROFILE });
  assert.equal(v32.ok, true, `${v32.code}: ${v32.message}`);
  const dec = decodeInterpWasmModule(new Uint8Array(passive32));
  assert.equal(dec.ok, true);
  if (dec.ok) {
    const inst = instantiateModule(dec.module, { limits: { fuel: 10000, timeoutMs: 2000 }, imports: null, hooks: null });
    assert.equal(inst.ok, true);
    if (inst.ok) {
      const r = callExport(inst.instance, "run", []);
      assert.equal(r.status, "returned");
      if (r.status === "returned") assert.equal(r.values[0]!.a, 0xbb);
    }
  }

  // Positive 2: wasm64 passive data segment + memory.init (d: i64, s: i32, n: i32).
  const passive64 = buildModule([
    section(1, vec([funcType([], [I64])])),
    section(3, [...uleb(1), 0]),
    section(5, vec([[0x05, 1, 1]])),
    section(7, vec([expItem("run", 0x00, 0)])),
    section(12, [...uleb(1)]),
    section(
      10,
      vec([
        codeBody([], [
          ...i64ConstSmall(128),
          ...i32Const(0),
          ...i32Const(4),
          0xfc, 0x08, 0x00, 0x00,
          ...i64ConstSmall(128),
          0x31, 0x00, 0x00,
        ]),
      ]),
    ),
    section(11, vec([[0x01, 4, 0x11, 0x22, 0x33, 0x44]])),
  ]);
  const v64 = verifyWasmModuleLeaf(passive64, { profile: WASM64_BROWSER_PROFILE });
  assert.equal(v64.ok, true, `${v64.code}: ${v64.message}`);

  // Positive 3: multi-memory `memory.init` writing into memory #1 (size 2 pages) past memory #0 (1 page).
  const multiMemInit = buildModule([
    section(1, vec([funcType([], [])])),
    section(3, [...uleb(1), 0]),
    section(5, vec([[0x01, 1, 1], [0x01, 2, 2]])),
    section(7, vec([expItem("run", 0x00, 0)])),
    section(12, [...uleb(1)]),
    section(
      10,
      vec([
        codeBody([], [
          ...i32Const(70000), // > 65536 (mem0) but < 131072 (mem1)
          ...i32Const(0),
          ...i32Const(4),
          0xfc, 0x08, 0x00, 0x01, // memory.init seg=0 mem=1
        ]),
      ]),
    ),
    section(11, vec([[0x01, 4, 1, 2, 3, 4]])),
  ]);
  const vMulti = verifyWasmModuleLeaf(multiMemInit, { profile: WASM32_SIMD_PROFILE });
  assert.equal(vMulti.ok, true, `${vMulti.code}: ${vMulti.message}`);

  // Positive 4: unique non-exported `start` performs `memory.init 0 0` then `data.drop 0`.
  const startInitDrop = buildModule([
    section(1, vec([funcType([], [])])),
    section(3, [...uleb(2), 0, 0]),
    section(5, vec([[0x01, 1, 1]])),
    section(7, vec([expItem("entry", 0x00, 1)])),
    section(8, [0]), // start = func 0
    section(12, [...uleb(1)]),
    section(
      10,
      vec([
        codeBody([], [
          ...i32Const(0), ...i32Const(0), ...i32Const(4),
          0xfc, 0x08, 0x00, 0x00, // memory.init 0 0
          0xfc, 0x09, 0x00,       // data.drop 0
        ]),
        codeBody([], []),
      ]),
    ),
    section(11, vec([[0x01, 4, 1, 2, 3, 4]])),
  ]);
  const vStartOk = verifyWasmModuleLeaf(startInitDrop, { profile: WASM32_SIMD_PROFILE });
  assert.equal(vStartOk.ok, true, `${vStartOk.code}: ${vStartOk.message}`);

  // Negative 1: pure profile refuses `memory.init` and `data.drop`.
  assert.equal(verifyWasmModuleLeaf(passive32, { profile: WASM32_LEAF_PROFILE }).code, "side-effect-disallowed");
  assert.equal(verifyWasmModuleLeaf(passive64, { profile: WASM64_LEAF_PROFILE }).code, "side-effect-disallowed");

  // Negative 2: missing DataCount section -> wasm-datacount-required.
  const noDataCount = buildModule([
    section(1, vec([funcType([], [])])),
    section(3, [...uleb(1), 0]),
    section(5, vec([[0x01, 1, 1]])),
    section(7, vec([expItem("run", 0x00, 0)])),
    section(10, vec([codeBody([], [...i32Const(0), ...i32Const(0), ...i32Const(1), 0xfc, 0x08, 0x00, 0x00])])),
    section(11, vec([[0x01, 4, 1, 2, 3, 4]])),
  ]);
  assert.equal(verifyWasmModuleLeaf(noDataCount, { profile: WASM32_SIMD_PROFILE }).code, "wasm-datacount-required");

  // Negative 3: source OOB (`s + n = 5 > 4`) -> memory-out-of-bounds.
  const srcOob = buildModule([
    section(1, vec([funcType([], [])])),
    section(3, [...uleb(1), 0]),
    section(5, vec([[0x01, 1, 1]])),
    section(7, vec([expItem("run", 0x00, 0)])),
    section(12, [...uleb(1)]),
    section(10, vec([codeBody([], [...i32Const(0), ...i32Const(1), ...i32Const(4), 0xfc, 0x08, 0x00, 0x00])])),
    section(11, vec([[0x01, 4, 1, 2, 3, 4]])),
  ]);
  assert.equal(verifyWasmModuleLeaf(srcOob, { profile: WASM32_SIMD_PROFILE }).code, "memory-out-of-bounds");

  // Negative 4: destination OOB (`65534 + 4 > 65536`) -> memory-out-of-bounds.
  const dstOob = buildModule([
    section(1, vec([funcType([], [])])),
    section(3, [...uleb(1), 0]),
    section(5, vec([[0x01, 1, 1]])),
    section(7, vec([expItem("run", 0x00, 0)])),
    section(12, [...uleb(1)]),
    section(10, vec([codeBody([], [...i32Const(65534), ...i32Const(0), ...i32Const(4), 0xfc, 0x08, 0x00, 0x00])])),
    section(11, vec([[0x01, 4, 1, 2, 3, 4]])),
  ]);
  assert.equal(verifyWasmModuleLeaf(dstOob, { profile: WASM32_SIMD_PROFILE }).code, "memory-out-of-bounds");

  // Negative 5: active data segment is already dropped at instantiation -> memory.init with n=1 refused!
  const activeInit = buildModule([
    section(1, vec([funcType([], [])])),
    section(3, [...uleb(1), 0]),
    section(5, vec([[0x01, 1, 1]])),
    section(7, vec([expItem("run", 0x00, 0)])),
    section(12, [...uleb(1)]),
    section(10, vec([codeBody([], [...i32Const(0), ...i32Const(0), ...i32Const(1), 0xfc, 0x08, 0x00, 0x00])])),
    section(11, vec([[0x00, ...i32Const(0), 0x0b, 4, 1, 2, 3, 4]])),
  ]);
  assert.equal(verifyWasmModuleLeaf(activeInit, { profile: WASM32_SIMD_PROFILE }).code, "memory-out-of-bounds");

  // Negative 6: `memory.init` AFTER `data.drop` in `start` -> memory-out-of-bounds.
  const initAfterDropStart = buildModule([
    section(1, vec([funcType([], [])])),
    section(3, [...uleb(2), 0, 0]),
    section(5, vec([[0x01, 1, 1]])),
    section(7, vec([expItem("entry", 0x00, 1)])),
    section(8, [0]),
    section(12, [...uleb(1)]),
    section(
      10,
      vec([
        codeBody([], [
          0xfc, 0x09, 0x00,       // data.drop 0
          ...i32Const(0), ...i32Const(0), ...i32Const(1),
          0xfc, 0x08, 0x00, 0x00, // traps because seg 0 was dropped!
        ]),
        codeBody([], []),
      ]),
    ),
    section(11, vec([[0x01, 4, 1, 2, 3, 4]])),
  ]);
  assert.equal(verifyWasmModuleLeaf(initAfterDropStart, { profile: WASM32_SIMD_PROFILE }).code, "memory-out-of-bounds");

  // Negative 7: exported function doing `memory.init 0 0` THEN `data.drop 0` would trap on 2nd call -> refused!
  const exportInitThenDrop = buildModule([
    section(1, vec([funcType([], [])])),
    section(3, [...uleb(1), 0]),
    section(5, vec([[0x01, 1, 1]])),
    section(7, vec([expItem("run", 0x00, 0)])),
    section(12, [...uleb(1)]),
    section(
      10,
      vec([
        codeBody([], [
          ...i32Const(0), ...i32Const(0), ...i32Const(1),
          0xfc, 0x08, 0x00, 0x00,
          0xfc, 0x09, 0x00,
        ]),
      ]),
    ),
    section(11, vec([[0x01, 4, 1, 2, 3, 4]])),
  ]);
  assert.equal(verifyWasmModuleLeaf(exportInitThenDrop, { profile: WASM32_SIMD_PROFILE }).code, "memory-out-of-bounds");

  // Negative 8: `memory.init` writing to read-only memory #1 with `requireReadOnlyMemory1: true` -> refused!
  assert.equal(
    verifyWasmModuleLeaf(multiMemInit, { profile: WASM32_SIMD_PROFILE, requireReadOnlyMemory1: true }).code,
    "wasm-rodata-mem1-bulk-write",
  );
});

// ============================================================================
// 3. Bulk Table Ops (`table.init`, `elem.drop`, `table.copy`, `table.fill`)
// ============================================================================

test("bulk table ops: verifies bounded table.init/copy/fill and elem.drop, keeps table.grow refused, and preserves per-table immutability", () => {
  // Positive 1: `table.init` (passive elem -> table 1), `table.copy` (table 0 -> table 1),
  // `table.fill` (table 1), while table 0 remains immutable for `call_indirect`!
  const tableOpsOk = buildModule([
    section(1, vec([funcType([I32], [I32]), funcType([], [I32])])),
    section(3, [...uleb(3), 0, 0, 1]),
    section(
      4,
      vec([
        [FUNCREF, 0x01, 2, 2], // table 0: immutable dispatch table
        [FUNCREF, 0x01, 4, 4], // table 1: mutable scratch table
      ]),
    ),
    section(5, vec([[0x01, 1, 1]])),
    section(7, vec([expItem("entry", 0x00, 2)])),
    section(
      9,
      vec([
        // elem 0: active on table 0 -> [func 0, func 1]
        [0x00, ...i32Const(0), 0x0b, 2, 0, 1],
        // elem 1: passive funcref -> [func 0, func 1]
        [0x01, 0x00, 2, 0, 1],
      ]),
    ),
    section(
      10,
      vec([
        codeBody([], [0x20, 0x00, ...i32Const(1), 0x6a]),
        codeBody([], [0x20, 0x00, ...i32Const(2), 0x6a]),
        codeBody([], [
          // table.init elem=1 -> table=1: d=0, s=0, n=2
          ...i32Const(0), ...i32Const(0), ...i32Const(2), 0xfc, 0x0c, 0x01, 0x01,
          // table.copy dst=1 src=0: d=2, s=0, n=2 (reads table 0, mutates table 1 only!)
          ...i32Const(2), ...i32Const(0), ...i32Const(2), 0xfc, 0x0e, 0x01, 0x00,
          // table.fill tbl=1: d=1, val=ref.null funcref, n=2
          ...i32Const(1), 0xd0, FUNCREF, ...i32Const(2), 0xfc, 0x11, 0x01,
          // call_indirect on table 0 (still provably immutable!) slot 1 with arg 40 -> 42
          ...i32Const(40), ...i32Const(1), 0x11, 0x00, 0x00,
        ]),
      ]),
    ),
  ]);
  assert.equal(wasmGlobal.validate(new Uint8Array(tableOpsOk)), true);
  const vOk = verifyWasmModuleLeaf(tableOpsOk, { profile: WASM32_SIMD_PROFILE, funcSelector: "entry" });
  assert.equal(vOk.ok, true, `${vOk.code}: ${vOk.message}`);

  // Verify exported per-table mutation analysis directly!
  const dec = decodeWasmModule(tableOpsOk);
  assert.equal(dec.ok, true);
  if (dec.ok) {
    const mutRes = analyzeWasmTableMutations(dec.module);
    assert.equal(mutRes.ok, true);
    if (mutRes.ok) {
      assert.equal(isWasmTableImmutablyClosed(mutRes.analysis, 0), true);
      assert.equal(isWasmTableImmutablyClosed(mutRes.analysis, 1), false);
      assert.equal(mutRes.analysis.mutatedTables.has(0), false);
      assert.equal(mutRes.analysis.mutatedTables.has(1), true);
      assert.equal(mutRes.analysis.allTablesVetoed, false);
    }
    // Unknown-host-writer veto MUST poison ALL tables (including table 0)!
    const vetoRes = analyzeWasmTableMutations(dec.module, { hasHostTableWriter: true });
    assert.equal(vetoRes.ok, true);
    if (vetoRes.ok) {
      assert.equal(vetoRes.analysis.allTablesVetoed, true);
      assert.equal(isWasmTableImmutablyClosed(vetoRes.analysis, 0), false);
      assert.equal(isWasmTableImmutablyClosed(vetoRes.analysis, 1), false);
    }
  }

  // Positive 2: unique non-exported, non-table-referenced `start` does `table.init` then `elem.drop`.
  const startTableInitDrop = buildModule([
    section(1, vec([funcType([], [])])),
    section(3, [...uleb(2), 0, 0]),
    section(4, vec([[FUNCREF, 0x01, 2, 2]])),
    section(5, vec([[0x01, 1, 1]])),
    section(7, vec([expItem("entry", 0x00, 1)])),
    section(8, [0]),
    section(9, vec([[0x01, 0x00, 2, 1, 1]])), // references func 1 only, NOT start (func 0)
    section(
      10,
      vec([
        codeBody([], [
          ...i32Const(0), ...i32Const(0), ...i32Const(2), 0xfc, 0x0c, 0x00, 0x00,
          0xfc, 0x0d, 0x00, // elem.drop 0
        ]),
        codeBody([], []),
      ]),
    ),
  ]);
  const vStartTbl = verifyWasmModuleLeaf(startTableInitDrop, { profile: WASM32_SIMD_PROFILE });
  assert.equal(vStartTbl.ok, true, `${vStartTbl.code}: ${vStartTbl.message}`);

  // Negative 0: if `start` itself is placed in an element segment (re-callable!), `table.init` + `elem.drop` MUST fail closed!
  const startRecallableElemDrop = buildModule([
    section(1, vec([funcType([], [])])),
    section(3, [...uleb(2), 0, 0]),
    section(4, vec([[FUNCREF, 0x01, 2, 2]])),
    section(5, vec([[0x01, 1, 1]])),
    section(7, vec([expItem("entry", 0x00, 1)])),
    section(8, [0]),
    section(9, vec([[0x01, 0x00, 2, 0, 1]])), // references start (func 0)!
    section(
      10,
      vec([
        codeBody([], [
          ...i32Const(0), ...i32Const(0), ...i32Const(2), 0xfc, 0x0c, 0x00, 0x00,
          0xfc, 0x0d, 0x00,
        ]),
        codeBody([], []),
      ]),
    ),
  ]);
  assert.equal(verifyWasmModuleLeaf(startRecallableElemDrop, { profile: WASM32_SIMD_PROFILE }).code, "table-out-of-bounds");

  // Negative 1: pure profile refuses table.init, elem.drop, table.copy, table.fill.
  assert.equal(verifyWasmModuleLeaf(tableOpsOk, { profile: WASM32_LEAF_PROFILE }).code, "side-effect-disallowed");

  // Negative 2: `call_indirect` on table #1 (mutated by table.fill) fails closed!
  const callMutatedTbl = buildModule([
    section(1, vec([funcType([], [])])),
    section(3, [...uleb(2), 0, 0]),
    section(4, vec([[FUNCREF, 0x01, 2, 2]])),
    section(5, vec([[0x01, 1, 1]])),
    section(7, vec([expItem("entry", 0x00, 1)])),
    section(9, vec([[0x00, ...i32Const(0), 0x0b, 1, 0]])),
    section(
      10,
      vec([
        codeBody([], []),
        codeBody([], [
          ...i32Const(0), 0xd0, FUNCREF, ...i32Const(1), 0xfc, 0x11, 0x00,
          ...i32Const(0), 0x11, 0x00, 0x00,
        ]),
      ]),
    ),
  ]);
  assert.equal(verifyWasmModuleLeaf(callMutatedTbl, { profile: WASM32_SIMD_PROFILE }).code, "indirect-call-disallowed");

  // Negative 3: OOB `table.fill` (d=3, n=2 on size 4) -> table-out-of-bounds.
  const oobFill = buildModule([
    section(1, vec([funcType([], [])])),
    section(3, [...uleb(1), 0]),
    section(4, vec([[EXTERNREF, 0x01, 4, 4]])),
    section(5, vec([[0x01, 1, 1]])),
    section(7, vec([expItem("entry", 0x00, 0)])),
    section(10, vec([codeBody([], [...i32Const(3), 0xd0, EXTERNREF, ...i32Const(2), 0xfc, 0x11, 0x00])])),
  ]);
  assert.equal(verifyWasmModuleLeaf(oobFill, { profile: WASM32_SIMD_PROFILE }).code, "table-out-of-bounds");

  // Negative 4: OOB `table.copy` source (`s=2, n=3 > 4`) -> table-out-of-bounds.
  const oobCopy = buildModule([
    section(1, vec([funcType([], [])])),
    section(3, [...uleb(1), 0]),
    section(4, vec([[EXTERNREF, 0x01, 4, 4]])),
    section(5, vec([[0x01, 1, 1]])),
    section(7, vec([expItem("entry", 0x00, 0)])),
    section(10, vec([codeBody([], [...i32Const(0), ...i32Const(2), ...i32Const(3), 0xfc, 0x0e, 0x00, 0x00])])),
  ]);
  assert.equal(verifyWasmModuleLeaf(oobCopy, { profile: WASM32_SIMD_PROFILE }).code, "table-out-of-bounds");

  // Negative 5: `table.init` from active elem segment (dropped at instantiation!) -> table-out-of-bounds.
  const activeTableInit = buildModule([
    section(1, vec([funcType([], [])])),
    section(3, [...uleb(1), 0]),
    section(4, vec([[FUNCREF, 0x01, 2, 2]])),
    section(5, vec([[0x01, 1, 1]])),
    section(7, vec([expItem("entry", 0x00, 0)])),
    section(9, vec([[0x00, ...i32Const(0), 0x0b, 1, 0]])),
    section(10, vec([codeBody([], [...i32Const(0), ...i32Const(0), ...i32Const(1), 0xfc, 0x0c, 0x00, 0x00])])),
  ]);
  assert.equal(verifyWasmModuleLeaf(activeTableInit, { profile: WASM32_SIMD_PROFILE }).code, "table-out-of-bounds");

  // Negative 6: `table.init` after `elem.drop` in `start` -> table-out-of-bounds.
  const initAfterElemDrop = buildModule([
    section(1, vec([funcType([], [])])),
    section(3, [...uleb(2), 0, 0]),
    section(4, vec([[FUNCREF, 0x01, 2, 2]])),
    section(5, vec([[0x01, 1, 1]])),
    section(7, vec([expItem("entry", 0x00, 1)])),
    section(8, [0]),
    section(9, vec([[0x01, 0x00, 2, 0, 1]])),
    section(
      10,
      vec([
        codeBody([], [
          0xfc, 0x0d, 0x00,
          ...i32Const(0), ...i32Const(0), ...i32Const(1), 0xfc, 0x0c, 0x00, 0x00,
        ]),
        codeBody([], []),
      ]),
    ),
  ]);
  assert.equal(verifyWasmModuleLeaf(initAfterElemDrop, { profile: WASM32_SIMD_PROFILE }).code, "table-out-of-bounds");

  // Negative 7: `table.copy` type mismatch (funcref vs externref) -> wasm-type-mismatch.
  const copyTypeMismatch = buildModule([
    section(1, vec([funcType([], [])])),
    section(3, [...uleb(1), 0]),
    section(4, vec([[FUNCREF, 0x01, 2, 2], [EXTERNREF, 0x01, 2, 2]])),
    section(5, vec([[0x01, 1, 1]])),
    section(7, vec([expItem("entry", 0x00, 0)])),
    section(10, vec([codeBody([], [...i32Const(0), ...i32Const(0), ...i32Const(1), 0xfc, 0x0e, 0x01, 0x00])])),
  ]);
  assert.equal(verifyWasmModuleLeaf(copyTypeMismatch, { profile: WASM32_SIMD_PROFILE }).code, "wasm-type-mismatch");
});

// ============================================================================
// 4. Immutable Table `ref.null` Holes with Trap Proof & Host-Writer Veto
// ============================================================================

test("immutable tables with ref.null holes: proves non-null reachability via interval/tnum, refuses unproved holes in strictKernel, records indirect_null_trap_possible outside strictKernel, and preserves host-writer veto", () => {
  // Helper builds a module with immutable size-4 funcref table `[fn0, ref.null, fn1, ref.null]`
  // encoded with elem flags=4 (active table 0 with initExprs!).
  const makeSparseTableMod = (dispatchBody: readonly number[], opts?: { importedMem?: boolean; hostImport?: boolean }): number[] => {
    const types = [funcType([I32], [I32]), funcType([I32, I32], [I32]), funcType([], [])];
    const imports: number[][] = [];
    let fnOffset = 0;
    if (opts?.importedMem) {
      imports.push([...utf8("env"), ...utf8("memory"), 0x02, 0x01, 1, 1]);
    }
    if (opts?.hostImport) {
      imports.push([...utf8("env"), ...utf8("tick"), 0x00, 2]);
      fnOffset = 1;
    }
    const fn0 = fnOffset;
    const fn1 = fnOffset + 1;
    const fnDispatch = fnOffset + 2;

    // Element segment flags=4 (active, table 0, exprs): [ref.func fn0, ref.null funcref, ref.func fn1, ref.null funcref]
    const elemSeg = [
      0x04,
      ...i32Const(0), 0x0b,
      ...uleb(4),
      0xd2, ...uleb(fn0), 0x0b,
      0xd0, FUNCREF, 0x0b,
      0xd2, ...uleb(fn1), 0x0b,
      0xd0, FUNCREF, 0x0b,
    ];

    const secs: number[][] = [
      section(1, vec(types)),
    ];
    if (imports.length > 0) secs.push(section(2, vec(imports)));
    secs.push(section(3, [...uleb(3), 0, 0, 1]));
    secs.push(section(4, vec([[FUNCREF, 0x01, 4, 4]])));
    if (!opts?.importedMem) secs.push(section(5, vec([[0x01, 1, 1]])));
    secs.push(section(7, vec([expItem("dispatch", 0x00, fnDispatch)])));
    secs.push(section(9, vec([elemSeg])));
    secs.push(
      section(
        10,
        vec([
          codeBody([], [0x20, 0x00, ...i32Const(10), 0x6a]),
          codeBody([], [0x20, 0x00, ...i32Const(20), 0x6a]),
          codeBody([], dispatchBody),
        ]),
      ),
    );
    return buildModule(secs);
  };

  // Positive 1: `(idx & 1) << 1` hits ONLY even slots `{0, 2}` (proved via interval `[0, 2]` + `tnum32` even bit)!
  // Must verify cleanly in BOTH strictKernel AND leaf profile with ZERO `indirect_null_trap_possible` premise!
  const evenOnlyBody = [
    0x20, 0x00, // arg x
    0x20, 0x01, ...i32Const(1), 0x71, ...i32Const(1), 0x74, // (idx & 1) << 1 -> {0, 2}
    0x11, 0x00, 0x00,
  ];
  const evenMod = makeSparseTableMod(evenOnlyBody);
  assert.equal(wasmGlobal.validate(new Uint8Array(evenMod)), true);
  const evenLeaf = verifyWasmModuleLeaf(evenMod, { profile: WASM32_LEAF_PROFILE, funcSelector: "dispatch" });
  assert.equal(evenLeaf.ok, true, `${evenLeaf.code}: ${evenLeaf.message}`);
  assert.equal(evenLeaf.assumptions?.indirect_null_trap_possible, undefined);

  const evenKernelMod = makeSparseTableMod(evenOnlyBody, { importedMem: true });
  const evenKernel = verifyWasmModuleLeaf(evenKernelMod, { profile: WASM32_KERNEL_PROFILE, funcSelector: "dispatch" });
  assert.equal(evenKernel.ok, true, `${evenKernel.code}: ${evenKernel.message}`);
  assert.equal(evenKernel.assumptions?.indirect_null_trap_possible, undefined);

  // Positive 2 (outside strictKernel) & Negative 1 (strictKernel):
  // `idx & 3` covers `{0, 1, 2, 3}`, which CAN reach `ref.null` slots `1` and `3`!
  const reachNullBody = [
    0x20, 0x00,
    0x20, 0x01, ...i32Const(3), 0x71, // idx & 3 -> [0, 3], hits null slots 1 and 3!
    0x11, 0x00, 0x00,
  ];
  const reachNullMod = makeSparseTableMod(reachNullBody);
  const leafWithPremise = verifyWasmModuleLeaf(reachNullMod, { profile: WASM32_LEAF_PROFILE, funcSelector: "dispatch" });
  assert.equal(leafWithPremise.ok, true, `${leafWithPremise.code}: ${leafWithPremise.message}`);
  assert.equal(leafWithPremise.assumptions?.indirect_null_trap_possible, true);

  // Cache MUST NOT silently drop `assumptions.indirect_null_trap_possible` on repeat verification!
  const cacheTmp = mkdtempSync(join(tmpdir(), "zl-wasm-null-cache-"));
  try {
    const cache = createVerifyCacheCapability({
      command: "verify-wasm-leaf",
      cacheDir: cacheTmp,
      keyPathOverride: join(cacheTmp, "key"),
      fingerprintOverride: "sha256:test-wasm-null-cache",
      platform: "linux",
      env: { ZERO_NO_CACHE: "0" },
    });
    assert.notEqual(cache, null);
    if (cache !== null) {
      const c1 = verifyWasmModuleLeaf(reachNullMod, { profile: WASM32_LEAF_PROFILE, funcSelector: "dispatch", verifyCache: cache });
      const c2 = verifyWasmModuleLeaf(reachNullMod, { profile: WASM32_LEAF_PROFILE, funcSelector: "dispatch", verifyCache: cache });
      assert.equal(c1.ok, true);
      assert.equal(c2.ok, true);
      assert.equal(c1.assumptions?.indirect_null_trap_possible, true);
      assert.equal(c2.assumptions?.indirect_null_trap_possible, true);
      assert.equal(cache.stats.writes, 0);
    }
  } finally {
    rmSync(cacheTmp, { recursive: true, force: true });
  }

  // In strictKernel, reachable null hole MUST fail closed!
  const kernelReachNullMod = makeSparseTableMod(reachNullBody, { importedMem: true });
  const kernelBad = verifyWasmModuleLeaf(kernelReachNullMod, { profile: WASM32_KERNEL_PROFILE, funcSelector: "dispatch" });
  assert.equal(kernelBad.ok, false);
  assert.equal(kernelBad.code, "indirect-call-null-slot");

  // Negative 2: constant `call_indirect` targeting a `ref.null` slot (slot 1) fails closed everywhere!
  const constNullMod = makeSparseTableMod([0x20, 0x00, ...i32Const(1), 0x11, 0x00, 0x00]);
  assert.equal(verifyWasmModuleLeaf(constNullMod, { profile: WASM32_LEAF_PROFILE, funcSelector: "dispatch" }).code, "indirect-call-disallowed");

  // Negative 3: unknown-host-writer veto (`tableEffect: "write"`) MUST still fail closed!
  const hostMod = makeSparseTableMod(evenOnlyBody, { hostImport: true });
  const writerHost: BrowserHostImportSpec[] = [
    {
      module: "env",
      name: "tick",
      params: [],
      results: [],
      memoryEffect: "none",
      globalEffect: "none",
      tableEffect: "write",
      reentry: "none",
      declaredSpans: [],
    },
  ];
  assert.equal(
    verifyWasmModuleLeaf(hostMod, { profile: WASM32_BROWSER_PROFILE, hostImports: writerHost, funcSelector: "dispatch" }).code,
    "host-import-table-mutation-disallowed",
  );
});

// ============================================================================
// 5. Flow-Sensitive `memory.grow` Credit (`curMinPages`, joined via `min`)
// ============================================================================

test("flow-sensitive memory.grow credit: credits curMinPages on prev != -1 (if/else/early-return/br_if/signed/wasm64/multi-memory), joins via min, and fails closed on unchecked or wrong-arm accesses", () => {
  const mkGrowMod32 = (
    minPages: number,
    maxPages: number,
    params: readonly number[],
    results: readonly number[],
    locals: readonly (readonly [number, number])[],
    insns: readonly number[],
  ): number[] =>
    buildModule([
      section(1, vec([funcType(params, results)])),
      section(3, [...uleb(1), 0]),
      section(5, vec([[0x01, ...uleb(minPages), ...uleb(maxPages)]])),
      section(7, vec([expItem("run", 0x00, 0)])),
      section(10, vec([codeBody(locals, insns)])),
    ]);

  // Positive 1: `if (memory.grow(1) != -1) { store at 65536; load at 65536; }`
  const ifNeOk = mkGrowMod32(
    1,
    4,
    [],
    [I32],
    [],
    [
      ...i32Const(1), 0x40, 0x00, // memory.grow 0
      ...i32Const(-1), 0x47,      // i32.ne
      0x04, I32,
        ...i32Const(65536), ...i32Const(99), 0x36, 0x02, 0x00, // i32.store at page 1
        ...i32Const(65536), 0x28, 0x02, 0x00,                  // i32.load at page 1
      0x05,
        ...i32Const(0),
      0x0b,
    ],
  );
  const rIfNe = verifyWasmModuleLeaf(ifNeOk, { profile: WASM32_BROWSER_PROFILE, allowBoundedMemoryGrow: true });
  assert.equal(rIfNe.ok, true, `${rIfNe.code}: ${rIfNe.message}`);

  // Execute in interpreter to verify runtime matches!
  const decIfNe = decodeInterpWasmModule(new Uint8Array(ifNeOk));
  assert.equal(decIfNe.ok, true);
  if (decIfNe.ok) {
    const inst = instantiateModule(decIfNe.module, { limits: { fuel: 10000, timeoutMs: 2000 }, imports: null, hooks: null });
    assert.equal(inst.ok, true);
    if (inst.ok) {
      const r = callExport(inst.instance, "run", []);
      assert.equal(r.status, "returned");
      if (r.status === "returned") assert.equal(r.values[0]!.a, 99);
    }
  }

  // Positive 2: early-return guard + sequential second grow -> accesses page 2 (131072)!
  const seqTwoGrows = mkGrowMod32(
    1,
    4,
    [],
    [I32],
    [[1, I32]], // local 0 = prev
    [
      ...i32Const(1), 0x40, 0x00, 0x22, 0x00, // local.tee 0 = memory.grow(1)
      ...i32Const(-1), 0x46,                  // prev == -1
      0x04, 0x40, ...i32Const(-1), 0x0f, 0x0b, // if (prev == -1) return -1
      // Now curMinPages[0] == 2; grow 1 more page!
      ...i32Const(1), 0x40, 0x00,
      ...i32Const(-1), 0x46,
      0x04, 0x40, ...i32Const(-1), 0x0f, 0x0b, // if (prev2 == -1) return -1
      // Now curMinPages[0] == 3 (196608 B): store & load at byte 131072 (page 2)!
      ...i32Const(131072), ...i32Const(77), 0x36, 0x02, 0x00,
      ...i32Const(131072), 0x28, 0x02, 0x00,
    ],
  );
  const rSeq = verifyWasmModuleLeaf(seqTwoGrows, { profile: WASM32_BROWSER_PROFILE, allowBoundedMemoryGrow: true });
  assert.equal(rSeq.ok, true, `${rSeq.code}: ${rSeq.message}`);

  // Positive 3: `br_if` guard (`block { br_if(grow(1) == -1); load(65536); }`) + `i32.ge_s(prev, 0)` + `i32.eqz(prev == -1)`.
  const brIfOk = mkGrowMod32(
    1,
    4,
    [],
    [I32],
    [],
    [
      0x02, 0x40,
        ...i32Const(1), 0x40, 0x00,
        ...i32Const(0), 0x48, // prev <s 0 (true iff -1)
        0x0d, 0x00,           // br_if 0 (exit block on failure)
        // fallthrough: curMinPages == 2!
        ...i32Const(65536), 0x28, 0x02, 0x00,
        0x0f, // return
      0x0b,
      ...i32Const(0),
    ],
  );
  const rBrIf = verifyWasmModuleLeaf(brIfOk, { profile: WASM32_BROWSER_PROFILE, allowBoundedMemoryGrow: true });
  assert.equal(rBrIf.ok, true, `${rBrIf.code}: ${rBrIf.message}`);

  // Positive 4 & Negative 1: `if/else` join via `min`:
  // then grows 2 pages (curMinPages=3), else grows 1 page (curMinPages=2) -> after end, curMinPages=min(3,2)=2!
  const mkBranchJoin = (loadAddr: number): number[] =>
    mkGrowMod32(
      1,
      4,
      [I32],
      [I32],
      [],
      [
        0x20, 0x00,
        0x04, 0x40,
          ...i32Const(2), 0x40, 0x00, ...i32Const(-1), 0x46, 0x04, 0x40, ...i32Const(0), 0x0f, 0x0b,
        0x05,
          ...i32Const(1), 0x40, 0x00, ...i32Const(-1), 0x46, 0x04, 0x40, ...i32Const(0), 0x0f, 0x0b,
        0x0b,
        // After join: curMinPages = min(3, 2) = 2 (131072 bytes).
        ...i32Const(loadAddr), 0x28, 0x02, 0x00,
      ],
    );
  assert.equal(
    verifyWasmModuleLeaf(mkBranchJoin(65536), { profile: WASM32_BROWSER_PROFILE, allowBoundedMemoryGrow: true }).ok,
    true,
  );
  assert.equal(
    verifyWasmModuleLeaf(mkBranchJoin(131072), { profile: WASM32_BROWSER_PROFILE, allowBoundedMemoryGrow: true }).code,
    "memory-out-of-bounds",
  );

  // Positive 5: wasm64 `memory.grow` with `i64.const -1; i64.ne` credits page 1!
  const grow64Ok = buildModule([
    section(1, vec([funcType([], [I64])])),
    section(3, [...uleb(1), 0]),
    section(5, vec([[0x05, 1, 4]])),
    section(7, vec([expItem("run", 0x00, 0)])),
    section(
      10,
      vec([
        codeBody([], [
          ...i64ConstSmall(1), 0x40, 0x00,
          ...i64ConstParts(0xffffffff, 0xffffffff), 0x52, // i64.ne -1
          0x04, I64,
            ...i64ConstSmall(65536), 0x29, 0x03, 0x00, // i64.load at page 1
          0x05,
            ...i64ConstSmall(0),
          0x0b,
        ]),
      ]),
    ),
  ]);
  const r64 = verifyWasmModuleLeaf(grow64Ok, { profile: WASM64_BROWSER_PROFILE, allowBoundedMemoryGrow: true });
  assert.equal(r64.ok, true, `${r64.code}: ${r64.message}`);

  // Positive 6 & Negative 2: Multi-memory identity — growing mem1 credits ONLY mem1, NOT mem0!
  const mkMultiMemGrow = (loadMemIdx: number): number[] =>
    buildModule([
      section(1, vec([funcType([], [I32])])),
      section(3, [...uleb(1), 0]),
      section(5, vec([[0x01, 1, 4], [0x01, 1, 4]])),
      section(7, vec([expItem("run", 0x00, 0)])),
      section(
        10,
        vec([
          codeBody([], [
            ...i32Const(1), 0x40, 0x01, // memory.grow mem=1
            ...i32Const(-1), 0x46,
            0x04, 0x40, ...i32Const(0), 0x0f, 0x0b,
            // Load at page 1 of `loadMemIdx` (memarg flags bit 6 set for multi-memory).
            ...i32Const(65536), 0x28, 0x42, loadMemIdx, 0x00,
          ]),
        ]),
      ),
    ]);
  assert.equal(
    verifyWasmModuleLeaf(mkMultiMemGrow(1), { profile: WASM32_BROWSER_PROFILE, allowBoundedMemoryGrow: true }).ok,
    true,
  );
  assert.equal(
    verifyWasmModuleLeaf(mkMultiMemGrow(0), { profile: WASM32_BROWSER_PROFILE, allowBoundedMemoryGrow: true }).code,
    "memory-out-of-bounds",
  );

  // Positive 7: idiomatic `(prev << 16) + 0` when min=1, max=2, delta=1 refines `prev` to `[1, 1]`!
  const prevPtrOk = mkGrowMod32(
    1,
    2,
    [],
    [I32],
    [[1, I32]],
    [
      ...i32Const(1), 0x40, 0x00, 0x22, 0x00, // local.tee 0 = memory.grow(1)
      ...i32Const(-1), 0x46,
      0x04, 0x40, ...i32Const(0), 0x0f, 0x0b,
      // prev is refined to [1, 1]; prev << 16 == 65536, within curMinPages=2 (131072 B)!
      0x20, 0x00, ...i32Const(16), 0x74, 0x28, 0x02, 0x00,
    ],
  );
  const rPrevPtr = verifyWasmModuleLeaf(prevPtrOk, { profile: WASM32_BROWSER_PROFILE, allowBoundedMemoryGrow: true });
  assert.equal(rPrevPtr.ok, true, `${rPrevPtr.code}: ${rPrevPtr.message}`);

  // Negative 3: unchecked `memory.grow(1); drop; load(65536)` MUST fail closed!
  const uncheckedGrow = mkGrowMod32(
    1,
    4,
    [],
    [I32],
    [],
    [
      ...i32Const(1), 0x40, 0x00, 0x1a,
      ...i32Const(65536), 0x28, 0x02, 0x00,
    ],
  );
  assert.equal(
    verifyWasmModuleLeaf(uncheckedGrow, { profile: WASM32_BROWSER_PROFILE, allowBoundedMemoryGrow: true }).code,
    "memory-out-of-bounds",
  );

  // Negative 4: wrong arm (`if (prev == -1) { load(65536) }`) MUST fail closed!
  const wrongArmGrow = mkGrowMod32(
    1,
    4,
    [],
    [I32],
    [],
    [
      ...i32Const(1), 0x40, 0x00, ...i32Const(-1), 0x46,
      0x04, I32,
        ...i32Const(65536), 0x28, 0x02, 0x00,
      0x05,
        ...i32Const(0),
      0x0b,
    ],
  );
  assert.equal(
    verifyWasmModuleLeaf(wrongArmGrow, { profile: WASM32_BROWSER_PROFILE, allowBoundedMemoryGrow: true }).code,
    "memory-out-of-bounds",
  );

  // Negative 5: `if` without `else` where only `then` grows -> after `end`, curMinPages = min(2, 1) = 1 -> MUST fail closed!
  const oneArmGrow = mkGrowMod32(
    1,
    4,
    [I32],
    [I32],
    [],
    [
      0x20, 0x00,
      0x04, 0x40,
        ...i32Const(1), 0x40, 0x00, ...i32Const(-1), 0x46, 0x04, 0x40, ...i32Const(0), 0x0f, 0x0b,
      0x0b,
      ...i32Const(65536), 0x28, 0x02, 0x00,
    ],
  );
  assert.equal(
    verifyWasmModuleLeaf(oneArmGrow, { profile: WASM32_BROWSER_PROFILE, allowBoundedMemoryGrow: true }).code,
    "memory-out-of-bounds",
  );

  // Negative 6: joined `$prev` exploit (`if (c) p = grow(1) else p = 0; if (p != -1) load(65536)`) -> MUST fail closed!
  const joinedPrevExploit = mkGrowMod32(
    1,
    4,
    [I32],
    [I32],
    [[1, I32]], // local 1 = p
    [
      0x20, 0x00,
      0x04, 0x40,
        ...i32Const(1), 0x40, 0x00, 0x21, 0x01,
      0x05,
        ...i32Const(0), 0x21, 0x01,
      0x0b,
      0x20, 0x01, ...i32Const(-1), 0x47,
      0x04, I32,
        ...i32Const(65536), 0x28, 0x02, 0x00,
      0x05,
        ...i32Const(0),
      0x0b,
    ],
  );
  assert.equal(
    verifyWasmModuleLeaf(joinedPrevExploit, { profile: WASM32_BROWSER_PROFILE, allowBoundedMemoryGrow: true }).code,
    "memory-out-of-bounds",
  );

  // Negative 7: dynamic delta in `[1, 2]` credits ONLY `delta.lo = 1` page (page 1 ok, page 2 refused!).
  const mkDynDelta = (loadAddr: number): number[] =>
    mkGrowMod32(
      1,
      4,
      [I32],
      [I32],
      [],
      [
        // delta = (param0 & 1) + 1 -> [1, 2]
        0x20, 0x00, ...i32Const(1), 0x71, ...i32Const(1), 0x6a,
        0x40, 0x00,
        ...i32Const(-1), 0x46,
        0x04, 0x40, ...i32Const(0), 0x0f, 0x0b,
        ...i32Const(loadAddr), 0x28, 0x02, 0x00,
      ],
    );
  assert.equal(
    verifyWasmModuleLeaf(mkDynDelta(65536), { profile: WASM32_BROWSER_PROFILE, allowBoundedMemoryGrow: true }).ok,
    true,
  );
  assert.equal(
    verifyWasmModuleLeaf(mkDynDelta(131072), { profile: WASM32_BROWSER_PROFILE, allowBoundedMemoryGrow: true }).code,
    "memory-out-of-bounds",
  );
});

// ============================================================================
// 6. Security Review Regression: COW Dropped-Segment State & Budget Charging
// ============================================================================

test("dropped-segment state uses copy-on-write sharing and charges allocations to verifier budgets (prevents active-segment x nested-if OOM DoS)", () => {
  // Helper: build N deeply nested void `if` blocks (`depth` <= 1000).
  const nestedVoidIfs = (depth: number): number[] => {
    const insns: number[] = [];
    for (let i = 0; i < depth; i++) {
      insns.push(0x20, 0x00, 0x04, 0x40); // local.get 0; if (void)
    }
    for (let i = 0; i < depth; i++) {
      insns.push(0x0b); // end
    }
    return insns;
  };

  // 1. Exact DoS scenario: 10,000 empty active data segments + 1,000 nested void `if`s.
  //    Active segments are checked via `seg.mode === "active"` and never cloned per frame.
  const activeSegs: number[][] = [];
  for (let i = 0; i < 10_000; i++) {
    activeSegs.push([0x00, ...i32Const(0), 0x0b, 0x00]); // active, mem 0, offset 0, len 0
  }
  const activeDosMod = buildModule([
    section(1, vec([funcType([I32], [])])),
    section(3, [...uleb(1), 0]),
    section(5, vec([[0x01, 1, 1]])),
    section(7, vec([expItem("run", 0x00, 0)])),
    section(10, vec([codeBody([], nestedVoidIfs(1000))])),
    section(11, vec(activeSegs)),
  ]);
  const t0 = Date.now();
  const rActive = verifyWasmModuleLeaf(activeDosMod, { profile: WASM32_SIMD_PROFILE, skipOracle: true });
  const elapsedActive = Date.now() - t0;
  assert.equal(rActive.ok, true, `${rActive.code}: ${rActive.message}`);
  assert.ok(elapsedActive < 5000, `10k active segments x 1000 nested ifs took too long (${String(elapsedActive)}ms)`);

  // 2. Shared immutable base set: 4,000 passive data segments dropped in another function + 1,000 nested void `if`s.
  const passiveSegs: number[][] = [];
  const dropAllBody: number[] = [];
  for (let i = 0; i < 4000; i++) {
    passiveSegs.push([0x01, 0x00]); // passive, len 0
    dropAllBody.push(0xfc, 0x09, ...uleb(i)); // data.drop i
  }
  const sharedBaseMod = buildModule([
    section(1, vec([funcType([I32], []), funcType([], [])])),
    section(3, [...uleb(2), 0, 1]),
    section(5, vec([[0x01, 1, 1]])),
    section(7, vec([expItem("nested", 0x00, 0), expItem("drop_all", 0x00, 1)])),
    section(12, [...uleb(4000)]),
    section(10, vec([codeBody([], nestedVoidIfs(1000)), codeBody([], dropAllBody)])),
    section(11, vec(passiveSegs)),
  ]);
  const t1 = Date.now();
  const rShared = verifyWasmModuleLeaf(sharedBaseMod, { profile: WASM32_SIMD_PROFILE, skipOracle: true });
  const elapsedShared = Date.now() - t1;
  assert.equal(rShared.ok, true, `${rShared.code}: ${rShared.message}`);
  assert.ok(elapsedShared < 5000, `4k dropped passive segments x 1000 nested ifs took too long (${String(elapsedShared)}ms)`);

  // 3. Budget fail-closed: unique `start` dynamically dropping 800 distinct passive data segments
  //    allocates COW sets totaling 800*801/2 = 320,400 slots (> MAX_LOCAL_SNAPSHOT_SLOTS) and fails closed.
  const manyPassive: number[][] = [];
  const startDrops: number[] = [];
  for (let i = 0; i < 800; i++) {
    manyPassive.push([0x01, 0x01, 0x00]); // passive, len 1
    startDrops.push(0xfc, 0x09, ...uleb(i));
  }
  const budgetMod = buildModule([
    section(1, vec([funcType([], [])])),
    section(3, [...uleb(2), 0, 0]),
    section(5, vec([[0x01, 1, 1]])),
    section(7, vec([expItem("entry", 0x00, 1)])),
    section(8, [0]), // start = func 0
    section(12, [...uleb(800)]),
    section(10, vec([codeBody([], startDrops), codeBody([], [])])),
    section(11, vec(manyPassive)),
  ]);
  const rBudget = verifyWasmModuleLeaf(budgetMod, { profile: WASM32_SIMD_PROFILE, skipOracle: true });
  assert.equal(rBudget.ok, false);
  assert.equal(rBudget.code, "wasm-verify-budget");
});

// ============================================================================
// 7. Review Regression: `start` Exposed Through `funcref` Global or `declaredFuncs`
// ============================================================================

test("start function exposed through a funcref global or declarative elem is not classified as unique", () => {
  // Negative 1: `start` (func 0) performs `memory.init 0 0; data.drop 0`, AND an exported
  // `funcref` global initializes to `ref.func 0` -> host can invoke `start` again after drop!
  const startGlobalDataDrop = buildModule([
    section(1, vec([funcType([], [])])),
    section(3, [...uleb(2), 0, 0]),
    section(5, vec([[0x01, 1, 1]])),
    section(6, vec([[FUNCREF, 0x00, 0xd2, 0x00, 0x0b]])), // immutable funcref global = ref.func 0
    section(7, vec([expItem("entry", 0x00, 1), expItem("g_start", 0x03, 0)])),
    section(8, [0]), // start = func 0
    section(12, [...uleb(1)]),
    section(
      10,
      vec([
        codeBody([], [
          ...i32Const(0), ...i32Const(0), ...i32Const(4),
          0xfc, 0x08, 0x00, 0x00, // memory.init 0 0
          0xfc, 0x09, 0x00,       // data.drop 0
        ]),
        codeBody([], []),
      ]),
    ),
    section(11, vec([[0x01, 4, 1, 2, 3, 4]])),
  ]);
  assert.equal(wasmGlobal.validate(new Uint8Array(startGlobalDataDrop)), true);
  assert.equal(
    verifyWasmModuleLeaf(startGlobalDataDrop, { profile: WASM32_SIMD_PROFILE }).code,
    "memory-out-of-bounds",
  );

  // Negative 2: `start` (func 0) performs `table.init 0 0; elem.drop 0`, AND a `funcref` global
  // references `ref.func 0` -> must also fail closed!
  const startGlobalElemDrop = buildModule([
    section(1, vec([funcType([], [])])),
    section(3, [...uleb(2), 0, 0]),
    section(4, vec([[FUNCREF, 0x01, 2, 2]])),
    section(5, vec([[0x01, 1, 1]])),
    section(6, vec([[FUNCREF, 0x00, 0xd2, 0x00, 0x0b]])), // global 0 = ref.func 0 (start)
    section(7, vec([expItem("entry", 0x00, 1), expItem("g_start", 0x03, 0)])),
    section(8, [0]),
    section(9, vec([[0x01, 0x00, 2, 1, 1]])), // passive elem referencing func 1 only
    section(
      10,
      vec([
        codeBody([], [
          ...i32Const(0), ...i32Const(0), ...i32Const(2),
          0xfc, 0x0c, 0x00, 0x00, // table.init 0 0
          0xfc, 0x0d, 0x00,       // elem.drop 0
        ]),
        codeBody([], []),
      ]),
    ),
  ]);
  assert.equal(wasmGlobal.validate(new Uint8Array(startGlobalElemDrop)), true);
  assert.equal(
    verifyWasmModuleLeaf(startGlobalElemDrop, { profile: WASM32_SIMD_PROFILE }).code,
    "table-out-of-bounds",
  );

  // Negative 3: `start` (func 0) declared in a declarative element segment (allowing `ref.func 0` in code) -> fail closed!
  const startDeclElemDrop = buildModule([
    section(1, vec([funcType([], [])])),
    section(3, [...uleb(2), 0, 0]),
    section(5, vec([[0x01, 1, 1]])),
    section(7, vec([expItem("entry", 0x00, 1)])),
    section(8, [0]),
    section(9, vec([[0x03, 0x00, 1, 0]])), // declarative elem declaring func 0
    section(12, [...uleb(1)]),
    section(
      10,
      vec([
        codeBody([], [
          ...i32Const(0), ...i32Const(0), ...i32Const(4),
          0xfc, 0x08, 0x00, 0x00,
          0xfc, 0x09, 0x00,
        ]),
        codeBody([], []),
      ]),
    ),
    section(11, vec([[0x01, 4, 1, 2, 3, 4]])),
  ]);
  assert.equal(wasmGlobal.validate(new Uint8Array(startDeclElemDrop)), true);
  assert.equal(
    verifyWasmModuleLeaf(startDeclElemDrop, { profile: WASM32_SIMD_PROFILE }).code,
    "memory-out-of-bounds",
  );

  // Positive control: `funcref` global exposes func 1 (NOT start func 0) -> `start` remains unique and verifies!
  const unrelatedGlobalOk = buildModule([
    section(1, vec([funcType([], [])])),
    section(3, [...uleb(2), 0, 0]),
    section(5, vec([[0x01, 1, 1]])),
    section(6, vec([[FUNCREF, 0x00, 0xd2, 0x01, 0x0b]])), // global 0 = ref.func 1 (NOT start)
    section(7, vec([expItem("entry", 0x00, 1), expItem("g_entry", 0x03, 0)])),
    section(8, [0]),
    section(12, [...uleb(1)]),
    section(
      10,
      vec([
        codeBody([], [
          ...i32Const(0), ...i32Const(0), ...i32Const(4),
          0xfc, 0x08, 0x00, 0x00,
          0xfc, 0x09, 0x00,
        ]),
        codeBody([], []),
      ]),
    ),
    section(11, vec([[0x01, 4, 1, 2, 3, 4]])),
  ]);
  assert.equal(wasmGlobal.validate(new Uint8Array(unrelatedGlobalOk)), true);
  const rOk = verifyWasmModuleLeaf(unrelatedGlobalOk, { profile: WASM32_SIMD_PROFILE });
  assert.equal(rOk.ok, true, `${rOk.code}: ${rOk.message}`);
});

// ============================================================================
// 8. Regression: Growth-Success Refinement Must Not Fabricate `maxMinusLen`
// ============================================================================

test("memory.grow prev != -1 refinement keeps maxMinusLen null so local index 0 never gains entry-buffer bounds", () => {
  // Exploit 1 (wasm32): entry ABI (ptr: i32, len: i32) -> i32.
  // Saves ptr into local 2, stores memory.grow(1) into local 0 (localIdx === 0), checks local 0 != -1,
  // then executes `memory.fill(saved_ptr, 0, local 0)` — which writes 1+ bytes even when len === 0!
  const exploitFill32 = buildModule([
    section(1, vec([funcType([I32, I32], [I32])])),
    section(3, [...uleb(1), 0]),
    section(5, vec([[0x01, 1, 4]])),
    section(7, vec([expItem("entry", 0x00, 0)])),
    section(
      10,
      vec([
        codeBody([[1, I32]], [
          0x20, 0x00, 0x21, 0x02, // local.set 2 = ptr
          ...i32Const(1), 0x40, 0x00, 0x22, 0x00, // local.tee 0 = memory.grow(1)
          ...i32Const(-1), 0x46,
          0x04, 0x40, ...i32Const(0), 0x0f, 0x0b, // if (prev == -1) return 0
          // memory.fill(dst = saved_ptr, val = 0, n = local 0) -> OOB when len === 0!
          0x20, 0x02, ...i32Const(0), 0x20, 0x00, 0xfc, 0x0b, 0x00,
          ...i32Const(1),
        ]),
      ]),
    ),
  ]);
  assert.equal(wasmGlobal.validate(new Uint8Array(exploitFill32)), true);
  assert.equal(
    verifyWasmModuleLeaf(exploitFill32, { profile: WASM32_BROWSER_PROFILE, allowBoundedMemoryGrow: true }).code,
    "memory-out-of-bounds",
  );

  // Exploit 2 (wasm32): arithmetic `saved_ptr + (local 0 - 1)` followed by `i32.load8_u` MUST fail closed!
  const exploitPtrLoad32 = buildModule([
    section(1, vec([funcType([I32, I32], [I32])])),
    section(3, [...uleb(1), 0]),
    section(5, vec([[0x01, 1, 4]])),
    section(7, vec([expItem("entry", 0x00, 0)])),
    section(
      10,
      vec([
        codeBody([[1, I32]], [
          0x20, 0x00, 0x21, 0x02, // local.set 2 = ptr
          ...i32Const(1), 0x40, 0x00, 0x22, 0x00, // local.tee 0 = memory.grow(1)
          ...i32Const(-1), 0x46,
          0x04, 0x40, ...i32Const(0), 0x0f, 0x0b,
          // saved_ptr + (local 0 - 1) -> must NOT inherit maxMinusLen = -1!
          0x20, 0x02, 0x20, 0x00, ...i32Const(1), 0x6b, 0x6a,
          0x2d, 0x00, 0x00,
        ]),
      ]),
    ),
  ]);
  assert.equal(wasmGlobal.validate(new Uint8Array(exploitPtrLoad32)), true);
  assert.equal(
    verifyWasmModuleLeaf(exploitPtrLoad32, { profile: WASM32_BROWSER_PROFILE, allowBoundedMemoryGrow: true }).code,
    "memory-out-of-bounds",
  );

  // Exploit 3 (wasm64): same bug with `makeInt64` on entry ABI (ptr: i64, len: i64) -> i64!
  const exploitFill64 = buildModule([
    section(1, vec([funcType([I64, I64], [I64])])),
    section(3, [...uleb(1), 0]),
    section(5, vec([[0x05, 1, 4]])),
    section(7, vec([expItem("entry", 0x00, 0)])),
    section(
      10,
      vec([
        codeBody([[1, I64]], [
          0x20, 0x00, 0x21, 0x02, // local.set 2 = ptr
          ...i64ConstSmall(1), 0x40, 0x00, 0x22, 0x00, // local.tee 0 = memory.grow(1)
          ...i64ConstParts(0xffffffff, 0xffffffff), 0x51, // i64.eq -1
          0x04, 0x40, ...i64ConstSmall(0), 0x0f, 0x0b,
          // memory.fill(dst = saved_ptr, val = 0, n = local 0) -> OOB when len === 0!
          0x20, 0x02, ...i32Const(0), 0x20, 0x00, 0xfc, 0x0b, 0x00,
          ...i64ConstSmall(1),
        ]),
      ]),
    ),
  ]);
  assert.equal(
    verifyWasmModuleLeaf(exploitFill64, { profile: WASM64_BROWSER_PROFILE, allowBoundedMemoryGrow: true }).code,
    "memory-out-of-bounds",
  );
});

// ============================================================================
// 9. Regression: Precomputed Imported-Global Signatures & Const-Expr Budgeting
// ============================================================================

test("const-expr validation builds imported-global signatures once per module and charges workBudget fail-closed", () => {
  // Foreign patch-mode module with 6,000 repeated immutable global imports (`env.g`)
  // and 6,000 local globals initialized via `global.get 0`, plus 1,000 passive elem init exprs.
  // Rebuilding signatures per expression would perform 6,000 * 7,000 = 42M iterations;
  // precomputing once per module keeps verification strictly O(N).
  const nImpGlobals = 6000;
  const nLocalGlobals = 6000;
  const nElemExprs = 1000;
  const imports: number[][] = [];
  for (let i = 0; i < nImpGlobals; i++) {
    imports.push([...utf8("env"), ...utf8("g"), 0x03, I32, 0x00]); // immutable i32 global import
  }
  const globals: number[][] = [];
  for (let i = 0; i < nLocalGlobals; i++) {
    globals.push([I32, 0x00, 0x23, 0x00, 0x0b]); // global.get 0; end
  }
  const elemSeg: number[] = [0x05, FUNCREF, ...uleb(nElemExprs)]; // passive elem with exprs
  for (let i = 0; i < nElemExprs; i++) {
    elemSeg.push(0xd0, FUNCREF, 0x0b); // ref.null funcref; end
  }
  const modBytes = buildModule([
    section(1, vec([funcType([], [I32])])),
    section(2, vec(imports)),
    section(3, [...uleb(1), 0]),
    section(5, vec([[0x01, 1, 1]])),
    section(6, vec(globals)),
    section(7, vec([expItem("entry", 0x00, 0)])),
    section(9, vec([elemSeg])),
    section(10, vec([codeBody([], [0x23, 0x00])])),
  ]);

  const t0 = Date.now();
  const okRes = verifyWasmModuleLeaf(modBytes, {
    profile: WASM32_SIMD_PROFILE,
    patchMode: true,
    funcSelector: "entry",
    allowedImports: ["env.g"],
    skipOracle: true,
  });
  const elapsedMs = Date.now() - t0;
  assert.equal(okRes.ok, true, `${okRes.code}: ${okRes.message}`);
  assert.ok(elapsedMs < 5000, `precomputed importedGlobalSigs took too long (${String(elapsedMs)}ms)`);

  // Fail closed when budget is exhausted during global import signature construction.
  const impBudget = verifyWasmModuleLeaf(modBytes, {
    profile: WASM32_SIMD_PROFILE,
    patchMode: true,
    funcSelector: "entry",
    allowedImports: ["env.g"],
    skipOracle: true,
    workBudget: { remaining: 500 },
  });
  assert.equal(impBudget.ok, false);
  assert.equal(impBudget.code, "wasm-verify-budget");

  // Fail closed when budget passes imports (6000) but is exhausted during global initializers.
  const globBudget = verifyWasmModuleLeaf(modBytes, {
    profile: WASM32_SIMD_PROFILE,
    patchMode: true,
    funcSelector: "entry",
    allowedImports: ["env.g"],
    skipOracle: true,
    workBudget: { remaining: nImpGlobals + 50 },
  });
  assert.equal(globBudget.ok, false);
  assert.equal(globBudget.code, "wasm-verify-budget");
});
