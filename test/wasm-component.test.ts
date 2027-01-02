/**
 * Comprehensive unit + CLI tests for WebAssembly Component Model binary-layer decoding,
 * alias/instantiation-graph validation, core-module extraction, and component inventory
 * (`src/wasm/component.ts` and `src/foreign/wasm-syscall-inventory.ts`).
 */
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  WASM_COMPONENT_PREAMBLE,
  decodeWasmComponent,
  decodeWasmModule,
  detectWasmBinaryKind,
  extractWasmComponentCoreModules,
  validateWasmComponentBytes,
} from "../src/wasm/index.ts";
import {
  buildForeignWasmComponentSyscallInventory,
  buildForeignWasmSyscallInventory,
} from "../src/foreign/wasm-syscall-inventory.ts";
import { runCli } from "./harness.ts";

// ---------------------------------------------------------------------------
// Minimal binary encoding helpers (test fixtures only)
// ---------------------------------------------------------------------------

function uleb(v: number): number[] {
  const out: number[] = [];
  let n = v >>> 0;
  do {
    let b = n & 0x7f;
    n >>>= 7;
    if (n !== 0) b |= 0x80;
    out.push(b);
  } while (n !== 0);
  return out;
}

function uleb64(lo: number, hi: number = 0): number[] {
  const out: number[] = [];
  let curLo = lo >>> 0;
  let curHi = hi >>> 0;
  while (true) {
    let b = curLo & 0x7f;
    curLo = ((curLo >>> 7) | ((curHi & 0x7f) << 25)) >>> 0;
    curHi = curHi >>> 7;
    if (curLo !== 0 || curHi !== 0) b |= 0x80;
    out.push(b);
    if (curLo === 0 && curHi === 0) break;
  }
  return out;
}

function encStr(s: string): number[] {
  const b = Array.from(Buffer.from(s, "utf8"));
  return [...uleb(b.length), ...b];
}

function encExternName(s: string, tag: number = 0x00): number[] {
  return [tag, ...encStr(s)];
}

function sec(id: number, body: readonly number[]): number[] {
  return [id, ...uleb(body.length), ...body];
}

function comp(sections: readonly (readonly number[])[]): Uint8Array {
  const bytes: number[] = [...WASM_COMPONENT_PREAMBLE];
  for (const s of sections) {
    for (let i = 0; i < s.length; i++) bytes.push(s[i]!);
  }
  return new Uint8Array(bytes);
}

function coreMod(sections: readonly (readonly number[])[]): number[] {
  const bytes: number[] = [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00];
  for (const s of sections) {
    for (let i = 0; i < s.length; i++) bytes.push(s[i]!);
  }
  return bytes;
}

/** Core module exporting func `f` `()->()`, func `g` `(i32)->()`, `mem` (min 1 max 2), `tbl` (funcref min 1), `glob` (i32). */
function buildRichCoreModule(): number[] {
  return coreMod([
    sec(1, [0x02, 0x60, 0x00, 0x00, 0x60, 0x01, 0x7f, 0x00]), // types: ()->(), (i32)->()
    sec(3, [0x02, 0x00, 0x01]), // 2 funcs
    sec(4, [0x01, 0x70, 0x00, 0x01]), // 1 table
    sec(5, [0x01, 0x01, 0x01, 0x02]), // 1 memory (min 1, max 2)
    sec(6, [0x01, 0x7f, 0x00, 0x41, 0x00, 0x0b]), // 1 global
    sec(7, [
      0x05,
      ...encStr("f"), 0x00, 0x00,
      ...encStr("g"), 0x00, 0x01,
      ...encStr("mem"), 0x02, 0x00,
      ...encStr("tbl"), 0x01, 0x00,
      ...encStr("glob"), 0x03, 0x00,
    ]),
    sec(10, [0x02, 0x02, 0x00, 0x0b, 0x02, 0x00, 0x0b]),
  ]);
}

/** Core module importing `("wasi:io/streams@0.2.0", "write")` and `("env", "host_exec")`, exporting `run` and `memory` and `cabi_realloc`. */
function buildWasiLikeCoreModule(): number[] {
  // Type 0: () -> ()
  // Type 1: (i32, i32, i32, i32) -> (i32) (cabi_realloc)
  return coreMod([
    sec(1, [
      0x02,
      0x60, 0x00, 0x00,
      0x60, 0x04, 0x7f, 0x7f, 0x7f, 0x7f, 0x01, 0x7f,
    ]),
    sec(2, [
      0x02,
      ...encStr("wasi:io/streams@0.2.0"), ...encStr("write"), 0x00, 0x00,
      ...encStr("env"), ...encStr("host_exec"), 0x00, 0x00,
    ]),
    sec(3, [0x02, 0x00, 0x01]), // func 2: run, func 3: cabi_realloc
    sec(5, [0x01, 0x01, 0x01, 0x04]), // memory 0 (min 1, max 4)
    sec(7, [
      0x03,
      ...encStr("run"), 0x00, 0x02,
      ...encStr("cabi_realloc"), 0x00, 0x03,
      ...encStr("memory"), 0x02, 0x00,
    ]),
    sec(10, [
      0x02,
      // func 2 (run): call 0; call 1; end
      0x06, 0x00, 0x10, 0x00, 0x10, 0x01, 0x0b,
      // func 3 (cabi_realloc): i32.const 0; end
      0x04, 0x00, 0x41, 0x00, 0x0b,
    ]),
  ]);
}

// ---------------------------------------------------------------------------
// 1. Preamble & Section Framing Tests
// ---------------------------------------------------------------------------

test("detectWasmBinaryKind and preamble validation accept valid components and fail closed on malformed headers", () => {
  const emptyComp = comp([]);
  assert.equal(detectWasmBinaryKind(emptyComp), "component");
  assert.equal(detectWasmBinaryKind(new Uint8Array([0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00])), "core-module");
  assert.equal(detectWasmBinaryKind(new Uint8Array([0x00, 0x61, 0x73])), "unknown");

  const ok = decodeWasmComponent(emptyComp);
  assert.equal(ok.ok, true);
  if (!ok.ok) return;
  assert.equal(ok.component.version, 0x0d);
  assert.equal(ok.component.layer, 0x01);
  assert.equal(ok.coreModules.length, 0);

  // Core module decoder still refuses component binary fail-closed
  const coreAttempt = decodeWasmModule(emptyComp);
  assert.equal(coreAttempt.ok, false);
  if (!coreAttempt.ok) assert.equal(coreAttempt.code, "wasm-bad-version");

  // Negative preambles
  const cases: readonly { readonly bytes: readonly number[]; readonly code: string }[] = [
    { bytes: [], code: "wasm-truncated" },
    { bytes: [0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01], code: "wasm-truncated" },
    { bytes: [0x00, 0x41, 0x53, 0x4d, 0x0d, 0x00, 0x01, 0x00], code: "wasm-bad-magic" },
    { bytes: [0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00], code: "wasm-component-bad-layer" },
    { bytes: [0x00, 0x61, 0x73, 0x6d, 0x0c, 0x00, 0x01, 0x00], code: "wasm-component-bad-version" },
    { bytes: [0x00, 0x61, 0x73, 0x6d, 0x0e, 0x00, 0x01, 0x00], code: "wasm-component-bad-version" },
    { bytes: [0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x02, 0x00], code: "wasm-component-bad-layer" },
    { bytes: [0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x00, 0x00], code: "wasm-component-bad-layer" },
    { bytes: [0x00, 0x61, 0x73, 0x6d, 0x0d, 0x00, 0x01, 0x01], code: "wasm-component-bad-layer" },
  ];
  for (const c of cases) {
    const r = decodeWasmComponent(new Uint8Array(c.bytes));
    assert.equal(r.ok, false, `expected failure for ${c.bytes.join(",")}`);
    if (!r.ok) assert.equal(r.code, c.code);
  }
});

test("custom sections, LEB128 bounds, unknown section IDs, and trailing section bytes", () => {
  // Positive: custom sections + overlong 5-byte zero-padded u32 LEB section size
  const validCustom = new Uint8Array([
    ...WASM_COMPONENT_PREAMBLE,
    ...sec(0, [...encStr("component-name"), 0xff, 0xfe, 0x01]),
    ...sec(0, [...encStr("producers"), 0x00]),
    0x07, 0x81, 0x80, 0x80, 0x80, 0x00, // 5-byte padded LEB size = 1
    0x00, // 0 types
  ]);
  const rOk = decodeWasmComponent(validCustom);
  assert.equal(rOk.ok, true);
  if (!rOk.ok) return;
  assert.equal(rOk.component.customSections.length, 2);
  assert.equal(rOk.component.customSections[0]!.name, "component-name");

  // Negative: invalid UTF-8 in custom section name
  const badUtf8 = comp([sec(0, [0x02, 0xff, 0xfe])]);
  const rUtf8 = decodeWasmComponent(badUtf8);
  assert.equal(rUtf8.ok, false);
  if (!rUtf8.ok) assert.equal(rUtf8.code, "wasm-bad-utf8");

  // Negative: truncated custom section name
  const truncCustom = comp([sec(0, [0x05, 0x61, 0x62])]);
  const rTrunc = decodeWasmComponent(truncCustom);
  assert.equal(rTrunc.ok, false);
  if (!rTrunc.ok) assert.equal(rTrunc.code, "wasm-truncated");

  // Negative: unknown section id 13 and 255
  for (const badId of [13, 60, 0xff]) {
    const r = decodeWasmComponent(new Uint8Array([...WASM_COMPONENT_PREAMBLE, badId, 0x00]));
    assert.equal(r.ok, false);
    if (!r.ok) assert.equal(r.code, "wasm-component-unknown-section");
  }

  // Negative: LEB128 >32-bit overflow
  const lebOver = new Uint8Array([...WASM_COMPONENT_PREAMBLE, 0x07, 0x81, 0x80, 0x80, 0x80, 0x70, 0x00]);
  const rOver = decodeWasmComponent(lebOver);
  assert.equal(rOver.ok, false);
  if (!rOver.ok) assert.equal(rOver.code, "leb128-overflow");

  // Negative: trailing unconsumed bytes in section
  const trailing = comp([sec(7, [0x00, 0x73])]);
  const rTrail = decodeWasmComponent(trailing);
  assert.equal(rTrail.ok, false);
  if (!rTrail.ok) assert.equal(rTrail.code, "wasm-section-trailing");

  // Negative: section declared size exceeds EOF
  const secEof = new Uint8Array([...WASM_COMPONENT_PREAMBLE, 0x07, 0x05, 0x00]);
  const rEof = decodeWasmComponent(secEof);
  assert.equal(rEof.ok, false);
  if (!rEof.ok) assert.equal(rEof.code, "wasm-truncated");
});

// ---------------------------------------------------------------------------
// 2. Core Module Section, Extractor, Multi-Memory, Memory64, and Validation
// ---------------------------------------------------------------------------

test("extracts embedded core modules (including multi-memory and memory64) and validates them fail-closed", () => {
  const multiMemCore = coreMod([
    sec(1, [0x01, 0x60, 0x00, 0x01, 0x7f]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x02, 0x01, 0x01, 0x02, 0x01, 0x01, 0x02]), // 2 linear memories
    sec(7, [0x01, ...encStr("load_mem1"), 0x00, 0x00]),
    sec(10, [0x01, 0x08, 0x00, 0x41, 0x00, 0x28, 0x42, 0x01, 0x00, 0x0b]), // i32.load mem=1 align=2 offset=0
  ]);
  const mem64Core = coreMod([
    sec(1, [0x01, 0x60, 0x00, 0x00]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x01, 0x05, ...uleb64(1), ...uleb64(4)]), // memory64 min=1 max=4
    sec(7, [0x01, ...encStr("touch64"), 0x00, 0x00]),
    sec(10, [0x01, 0x08, 0x00, 0x42, 0x00, 0x29, 0x03, 0x00, 0x1a, 0x0b]), // i64.const 0; i64.load align=3 off=0; drop
  ]);

  const bin = comp([sec(1, multiMemCore), sec(1, mem64Core)]);
  const extracted = extractWasmComponentCoreModules(bin);
  assert.equal(extracted.ok, true);
  if (!extracted.ok) return;
  assert.equal(extracted.coreModules.length, 2);
  assert.equal(extracted.coreModules[0]!.path, "core_module[0]");
  assert.equal(extracted.coreModules[0]!.memory64, false);
  assert.deepEqual(Array.from(extracted.coreModules[0]!.bytes), multiMemCore);
  assert.equal(
    extracted.coreModules[0]!.sha256,
    "sha256:" + createHash("sha256").update(new Uint8Array(multiMemCore)).digest("hex"),
  );
  assert.equal(extracted.coreModules[1]!.path, "core_module[1]");
  assert.equal(extracted.coreModules[1]!.memory64, true);

  // Full validation passes both multi-memory wasm32 and memory64 embedded core modules
  const val = validateWasmComponentBytes(bin);
  assert.equal(val.ok, true, val.ok ? "" : val.message);
  if (!val.ok) return;
  assert.equal(val.core_module_count, 2);
  assert.equal(val.core_modules[0]!.validated, true);
  assert.equal(val.core_modules[1]!.validated, true);
  assert.equal(val.core_modules[1]!.memory64, true);

  // Negative 1: component preamble nested inside core module section 1
  const compInCore = comp([sec(1, WASM_COMPONENT_PREAMBLE)]);
  const rCompInCore = decodeWasmComponent(compInCore);
  assert.equal(rCompInCore.ok, false);
  if (!rCompInCore.ok) {
    assert.equal(rCompInCore.code, "wasm-component-invalid-core-module");
    assert.equal(rCompInCore.nestedCode, "wasm-bad-version");
  }

  // Negative 2: core module with out-of-order sections
  const badOrderCore = coreMod([sec(11, [0x00]), sec(1, [0x00])]);
  const rBadOrder = decodeWasmComponent(comp([sec(1, badOrderCore)]));
  assert.equal(rBadOrder.ok, false);
  if (!rBadOrder.ok) assert.equal(rBadOrder.code, "wasm-component-invalid-core-module");

  // Negative 3: structurally decodable but ill-typed core module (wasm32 AND memory64) rejected by validateWasmComponentBytes
  const illTypedCore = coreMod([
    sec(1, [0x01, 0x60, 0x00, 0x01, 0x7f]), // () -> i32
    sec(3, [0x01, 0x00]),
    sec(10, [0x01, 0x04, 0x00, 0x42, 0x00, 0x0b]), // returns i64 instead of i32!
  ]);
  const rIll = validateWasmComponentBytes(comp([sec(1, illTypedCore)]));
  assert.equal(rIll.ok, false);
  if (!rIll.ok) assert.equal(rIll.code, "wasm-component-invalid-core-module");

  const illTypedMem64 = coreMod([
    sec(1, [0x01, 0x60, 0x00, 0x00]),
    sec(3, [0x01, 0x00]),
    sec(5, [0x01, 0x05, ...uleb64(1), ...uleb64(4)]),
    sec(10, [0x01, 0x08, 0x00, 0x41, 0x00, 0x29, 0x03, 0x00, 0x1a, 0x0b]), // i32 addr into memory64 i64.load!
  ]);
  const rIll64 = validateWasmComponentBytes(comp([sec(1, illTypedMem64)]));
  assert.equal(rIll64.ok, false);
  if (!rIll64.ok) assert.equal(rIll64.code, "wasm-component-invalid-core-module");
});

// ---------------------------------------------------------------------------
// 3. Core Instantiation Graphs & Core Types
// ---------------------------------------------------------------------------

test("validates core instantiation graphs, core inline exports, and core:moduletype declarations", () => {
  // Module 0 imports ("i", "mem") memory; Module 1 exports "mem" memory
  const modImporting = coreMod([
    sec(2, [0x01, ...encStr("i"), ...encStr("mem"), 0x02, 0x01, 0x01, 0x02]),
  ]);
  const modExporting = coreMod([
    sec(5, [0x01, 0x01, 0x01, 0x02]),
    sec(7, [0x01, ...encStr("mem"), 0x02, 0x00]),
  ]);

  // Positive: instantiate mod 1 -> inst 0; instantiate mod 0 with ("i", inst 0) -> inst 1
  const validGraph = comp([
    sec(1, modImporting),
    sec(1, modExporting),
    sec(2, [
      0x02,
      0x00, 0x01, 0x00, // instantiate mod 1, 0 args
      0x00, 0x00, 0x01, ...encStr("i"), 0x12, 0x00, // instantiate mod 0, arg "i" = inst 0
    ]),
  ]);
  const rGraph = validateWasmComponentBytes(validGraph);
  assert.equal(rGraph.ok, true, rGraph.ok ? "" : rGraph.message);
  if (!rGraph.ok) return;
  assert.equal(rGraph.core_instantiations.length, 2);
  assert.deepEqual(rGraph.core_instantiations[1]!.args, [{ name: "i", instanceIndex: 0 }]);

  // Negative: missing import module arg
  const missingArg = comp([
    sec(1, modImporting),
    sec(2, [0x01, 0x00, 0x00, 0x00]),
  ]);
  const rMissing = decodeWasmComponent(missingArg);
  assert.equal(rMissing.ok, false);
  if (!rMissing.ok) assert.equal(rMissing.code, "wasm-component-missing-import-arg");

  // Negative: arg instance lacks required export "mem"
  const missingExp = comp([
    sec(1, modImporting),
    sec(2, [
      0x02,
      0x01, 0x00, // inst 0: empty inline exports
      0x00, 0x00, 0x01, ...encStr("i"), 0x12, 0x00,
    ]),
  ]);
  const rMissingExp = decodeWasmComponent(missingExp);
  assert.equal(rMissingExp.ok, false);
  if (!rMissingExp.ok) assert.equal(rMissingExp.code, "wasm-component-missing-export");

  // Negative: arg instance exports "mem" as func instead of memory (sort mismatch)
  const modExportingFunc = coreMod([
    sec(1, [0x01, 0x60, 0x00, 0x00]),
    sec(3, [0x01, 0x00]),
    sec(7, [0x01, ...encStr("mem"), 0x00, 0x00]), // func, not memory!
    sec(10, [0x01, 0x02, 0x00, 0x0b]),
  ]);
  const sortMismatch = comp([
    sec(1, modImporting),
    sec(1, modExportingFunc),
    sec(2, [
      0x02,
      0x00, 0x01, 0x00,
      0x00, 0x00, 0x01, ...encStr("i"), 0x12, 0x00,
    ]),
  ]);
  const rMismatch = decodeWasmComponent(sortMismatch);
  assert.equal(rMismatch.ok, false);
  if (!rMismatch.ok) assert.equal(rMismatch.code, "wasm-component-sort-mismatch");

  // Negative: invalid core instantiate arg sort tag (0x00 instead of 0x12)
  const badArgTag = comp([
    sec(1, coreMod([])),
    sec(2, [0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, ...encStr("i"), 0x00, 0x00]),
  ]);
  const rBadArgTag = decodeWasmComponent(badArgTag);
  assert.equal(rBadArgTag.ok, false);
  if (!rBadArgTag.ok) assert.equal(rBadArgTag.code, "wasm-component-invalid-encoding");

  // Positive: core:type section with functype, 0x00 0x50 subtype, and core:moduletype imported & instantiated
  const coreTypeComp = comp([
    sec(3, [
      0x03,
      0x60, 0x00, 0x00, // core type 0: functype ()->()
      0x00, 0x50, 0x00, 0x60, 0x00, 0x00, // core type 1: disambiguated sub ()->()
      0x50, 0x04, // core type 2: core:moduletype with 4 decls
      0x01, 0x60, 0x00, 0x00, // local core type 0: ()->()
      0x02, 0x10, 0x01, 0x01, 0x00, // outer alias ct=1 idx=0 (core type 0 from component)
      0x01, 0x50, 0x00, 0x60, 0x00, 0x00, // bare 0x50 sub inside core:moduletype
      0x03, ...encStr("e"), 0x00, 0x00, // export "e" (func (type 0))
    ]),
    sec(10, [0x01, ...encExternName("m"), 0x00, 0x11, 0x02]), // import "m" (core module (type 2))
    sec(2, [0x01, 0x00, 0x00, 0x00]), // instantiate imported core module 0
    sec(6, [0x01, 0x00, 0x00, 0x01, 0x00, ...encStr("e")]), // alias core export 0 "e" (func)
  ]);
  const rCoreType = decodeWasmComponent(coreTypeComp);
  assert.equal(rCoreType.ok, true, rCoreType.ok ? "" : rCoreType.message);

  // Negative: core:moduletype outer-aliasing another core:moduletype
  const badModTypeAlias = comp([
    sec(3, [
      0x02,
      0x50, 0x00, // core type 0: empty core:moduletype
      0x50, 0x01, 0x02, 0x10, 0x01, 0x01, 0x00, // tries to outer-alias core type 0 (a moduletype!)
    ]),
  ]);
  const rBadModAlias = decodeWasmComponent(badModTypeAlias);
  assert.equal(rBadModAlias.ok, false);
  if (!rBadModAlias.ok) assert.equal(rBadModAlias.code, "wasm-component-invalid-alias");

  // Negative: 0x00 prefix inside core:moduletype type decl is invalid
  const badSubInMod = comp([
    sec(3, [0x01, 0x50, 0x01, 0x01, 0x00, 0x50, 0x00, 0x60, 0x00, 0x00]),
  ]);
  const rBadSub = decodeWasmComponent(badSubInMod);
  assert.equal(rBadSub.ok, false);
  if (!rBadSub.ok) assert.equal(rBadSub.code, "wasm-component-invalid-encoding");
});

// ---------------------------------------------------------------------------
// 4. Nested Components, Component Instances, and Aliases
// ---------------------------------------------------------------------------

test("validates nested components, component instantiation graphs, export/core-export/outer aliases, and resource boundary rules", () => {
  // Inner nested component: imports func "x", defines a core module, exports an instance containing func "x"
  const innerCore = coreMod([
    sec(1, [0x01, 0x60, 0x00, 0x00]),
    sec(3, [0x01, 0x00]),
    sec(10, [0x01, 0x02, 0x00, 0x0b]),
  ]);
  const innerComp = comp([
    sec(1, innerCore), // core_module[0] inside component[0]
    sec(7, [0x01, 0x40, 0x00, 0x01, 0x00]), // type 0: ()->()
    sec(10, [0x01, ...encExternName("x"), 0x01, 0x00]), // import "x" func (type 0) -> func 0
    sec(5, [0x01, 0x01, 0x01, ...encExternName("inner-fn"), 0x01, 0x00]), // inst 0: inline export "inner-fn" -> func 0
    sec(11, [0x01, ...encExternName("sub"), 0x05, 0x00, 0x00]), // export "sub" (instance 0)
  ]);

  // Outer component: imports func "f", embeds innerComp, instantiates it with "x" = func 0,
  // aliases exported instance "sub", then aliases func "inner-fn" from "sub", plus outer aliases
  const outerComp = comp([
    sec(1, buildRichCoreModule()), // core_module[0] at root
    sec(3, [0x01, 0x60, 0x00, 0x00]), // core type 0
    sec(7, [0x02, 0x73, 0x40, 0x00, 0x01, 0x00]), // type 0: string, type 1: ()->()
    sec(10, [0x01, ...encExternName("f"), 0x01, 0x01]), // func 0
    sec(4, Array.from(innerComp)), // component 0
    sec(5, [0x01, 0x00, 0x00, 0x01, ...encStr("x"), 0x01, 0x00]), // instance 0: instantiate comp 0 with "x"=func 0
    sec(6, [
      0x06,
      0x05, 0x00, 0x00, ...encStr("sub"), // export alias: instance 0 "sub" -> instance 1
      0x01, 0x00, 0x01, ...encStr("inner-fn"), // export alias: instance 1 "inner-fn" -> func 1
      0x00, 0x11, 0x02, 0x00, 0x00, // outer alias: core module ct=0 idx=0
      0x00, 0x10, 0x02, 0x00, 0x00, // outer alias: core type ct=0 idx=0
      0x03, 0x02, 0x00, 0x00, // outer alias: type ct=0 idx=0
      0x04, 0x02, 0x00, 0x00, // outer alias: component ct=0 idx=0
    ]),
    sec(11, [0x01, ...encExternName("reexport-fn"), 0x01, 0x01, 0x00]), // export aliased func 1
  ]);

  const res = validateWasmComponentBytes(outerComp);
  assert.equal(res.ok, true, res.ok ? "" : res.message);
  if (!res.ok) return;
  assert.equal(res.nested_component_count, 1);
  assert.equal(res.core_module_count, 2);
  assert.equal(res.core_modules[0]!.path, "core_module[0]");
  assert.equal(res.core_modules[1]!.path, "component[0]/core_module[0]");
  assert.equal(res.component_instantiations.length, 1);
  assert.equal(res.alias_count, 6);

  // Negative 1: missing required import arg when instantiating nested component
  const missingCompArg = comp([
    sec(4, Array.from(innerComp)),
    sec(5, [0x01, 0x00, 0x00, 0x00]), // 0 args, but innerComp requires "x"
  ]);
  const rMissingCompArg = decodeWasmComponent(missingCompArg);
  assert.equal(rMissingCompArg.ok, false);
  if (!rMissingCompArg.ok) assert.equal(rMissingCompArg.code, "wasm-component-missing-import-arg");

  // Negative 2: sort mismatch on nested component instantiate arg
  const badSortCompArg = comp([
    sec(7, [0x01, 0x73]), // type 0
    sec(4, Array.from(innerComp)),
    sec(5, [0x01, 0x00, 0x00, 0x01, ...encStr("x"), 0x03, 0x00]), // type instead of func!
  ]);
  const rBadSort = decodeWasmComponent(badSortCompArg);
  assert.equal(rBadSort.ok, false);
  if (!rBadSort.ok) assert.equal(rBadSort.code, "wasm-component-sort-mismatch");

  // Negative 3: outer alias of disallowed sort (instance 0x05 or func 0x01)
  const badOuterSort = comp([
    sec(5, [0x01, 0x01, 0x00]),
    sec(6, [0x01, 0x05, 0x02, 0x00, 0x00]),
  ]);
  const rBadOuter = decodeWasmComponent(badOuterSort);
  assert.equal(rBadOuter.ok, false);
  if (!rBadOuter.ok) assert.equal(rBadOuter.code, "wasm-component-invalid-alias");

  // Negative 4: outer alias ct=1 at root scope (no enclosing scope)
  const badOuterDepth = comp([
    sec(7, [0x01, 0x73]),
    sec(6, [0x01, 0x03, 0x02, 0x01, 0x00]),
  ]);
  const rBadDepth = decodeWasmComponent(badOuterDepth);
  assert.equal(rBadDepth.ok, false);
  if (!rBadDepth.ok) assert.equal(rBadDepth.code, "wasm-component-invalid-alias");

  // Negative 5: outer alias of a resource type crossing a nested component boundary
  const innerStealsResource = comp([
    sec(6, [0x01, 0x03, 0x02, 0x01, 0x00]), // outer alias type ct=1 idx=0 (which is a resource in outer!)
  ]);
  const resourceEscape = comp([
    sec(7, [0x01, 0x3f, 0x7f, 0x00]), // type 0: resource (rep i32)
    sec(4, Array.from(innerStealsResource)),
  ]);
  const rEscape = decodeWasmComponent(resourceEscape);
  assert.equal(rEscape.ok, false);
  if (!rEscape.ok) assert.equal(rEscape.code, "wasm-component-resource-escape");

  // Negative 6: missing export on component instance & core instance
  const missingInstExp = comp([
    sec(5, [0x01, 0x01, 0x00]),
    sec(6, [0x01, 0x03, 0x00, 0x00, ...encStr("nope")]),
  ]);
  const rMissingInstExp = decodeWasmComponent(missingInstExp);
  assert.equal(rMissingInstExp.ok, false);
  if (!rMissingInstExp.ok) assert.equal(rMissingInstExp.code, "wasm-component-missing-export");
});

// ---------------------------------------------------------------------------
// 5. Component Types (Section 7) — Positive & Negative Fixtures
// ---------------------------------------------------------------------------

test("validates all MVP component types and rejects malformed or invalid types fail-closed", () => {
  // Positive: all 13 primitives + resource + record + variant + list + fixed list + tuple + flags + enum + option + result + own + borrow + func + componenttype + instancetype
  const allTypes = comp([
    sec(7, [
      0x1f, // 31 types (0..30)
      0x7f, 0x7e, 0x7d, 0x7c, 0x7b, 0x7a, 0x79, 0x78, 0x77, 0x76, 0x75, 0x74, 0x73, // 0..12: primitives
      0x3f, 0x7f, 0x00, // 13: resource (rep i32)
      0x72, 0x02, ...encStr("a"), 0x7f, ...encStr("b"), 0x7d, // 14: record
      0x71, 0x02, ...encStr("x"), 0x01, 0x7e, 0x00, ...encStr("y"), 0x00, 0x00, // 15: variant
      0x70, 0x7b, // 16: list u16
      0x67, 0x7d, 0x04, // 17: fixed list (list u8 4)
      0x6f, 0x02, 0x7c, 0x79, // 18: tuple
      0x6e, 0x02, ...encStr("f1"), ...encStr("f2"), // 19: flags
      0x6d, 0x02, ...encStr("e1"), ...encStr("e2"), // 20: enum
      0x6b, 0x7a, // 21: option s32
      0x6a, 0x00, 0x00, // 22: result
      0x6a, 0x01, 0x77, 0x00, // 23: result u64
      0x6a, 0x00, 0x01, 0x78, // 24: result (error s64)
      0x6a, 0x01, 0x76, 0x01, 0x75, // 25: result f32 (error f64)
      0x69, 0x0d, // 26: own 13 (resource)
      0x68, 0x0d, // 27: borrow 13 (resource)
      0x40, 0x01, ...encStr("p"), 0x1b, 0x00, 0x1a, // 28: func (param "p" borrow 13) -> (result own 13)
      0x41, 0x04, // 29: componenttype
        0x01, 0x73, // local type 0: string
        0x03, ...encExternName("a"), 0x03, 0x00, 0x00, // import "a" (type (eq 0)) -> local type 1
        0x01, 0x40, 0x00, 0x01, 0x00, // local type 2: func
        0x04, ...encExternName("b"), 0x01, 0x02, // export "b" (func (type 2))
      0x42, 0x03, // 30: instancetype
        0x00, 0x60, 0x00, 0x00, // core type 0
        0x02, 0x03, 0x02, 0x01, 0x0c, // outer alias type ct=1 idx=12 (string) -> local type 0
        0x04, ...encExternName("t"), 0x03, 0x00, 0x00, // export "t" (type (eq 0))
    ]),
  ]);
  const rAll = decodeWasmComponent(allTypes);
  assert.equal(rAll.ok, true, rAll.ok ? "" : rAll.message);
  if (!rAll.ok) return;
  assert.equal(rAll.component.typeCount, 31);

  // Negative type fixtures
  const badTypes: readonly { readonly label: string; readonly bytes: readonly number[]; readonly code: string }[] = [
    { label: "empty record", bytes: sec(7, [0x01, 0x72, 0x00]), code: "wasm-component-invalid-type" },
    { label: "empty variant", bytes: sec(7, [0x01, 0x71, 0x00]), code: "wasm-component-invalid-type" },
    { label: "variant nonzero immediate", bytes: sec(7, [0x01, 0x71, 0x01, ...encStr("c"), 0x00, 0x01]), code: "wasm-component-invalid-encoding" },
    { label: "empty tuple", bytes: sec(7, [0x01, 0x6f, 0x00]), code: "wasm-component-invalid-type" },
    { label: "empty flags", bytes: sec(7, [0x01, 0x6e, 0x00]), code: "wasm-component-invalid-type" },
    {
      label: "33 flags",
      bytes: sec(7, [0x01, 0x6e, 0x21, ...Array.from({ length: 33 }, (_, i) => encStr(`f${String(i)}`)).flat()]),
      code: "wasm-component-invalid-type",
    },
    { label: "empty enum", bytes: sec(7, [0x01, 0x6d, 0x00]), code: "wasm-component-invalid-type" },
    { label: "fixed list len 0", bytes: sec(7, [0x01, 0x67, 0x7d, 0x00]), code: "wasm-component-invalid-type" },
    { label: "own non-resource", bytes: sec(7, [0x02, 0x73, 0x69, 0x00]), code: "wasm-component-type-mismatch" },
    { label: "borrow in func result", bytes: sec(7, [0x03, 0x3f, 0x7f, 0x00, 0x68, 0x00, 0x40, 0x00, 0x00, 0x01]), code: "wasm-component-invalid-type" },
    { label: "resource inside componenttype", bytes: sec(7, [0x01, 0x41, 0x01, 0x01, 0x3f, 0x7f, 0x00]), code: "wasm-component-invalid-type" },
    { label: "importdecl inside instancetype", bytes: sec(7, [0x01, 0x42, 0x01, 0x03, ...encExternName("a"), 0x03, 0x01]), code: "wasm-component-invalid-encoding" },
    { label: "invalid resultlist tag", bytes: sec(7, [0x01, 0x40, 0x00, 0x01, 0x01]), code: "wasm-component-invalid-encoding" },
    { label: "unallocated tag 0x62", bytes: sec(7, [0x01, 0x62]), code: "wasm-component-invalid-encoding" },
    { label: "gated async func 0x43", bytes: sec(7, [0x01, 0x43, 0x00, 0x01, 0x00]), code: "wasm-component-unsupported-feature" },
    { label: "gated stream 0x66", bytes: sec(7, [0x01, 0x66, 0x00]), code: "wasm-component-unsupported-feature" },
  ];
  for (const tc of badTypes) {
    const r = decodeWasmComponent(comp([tc.bytes]));
    assert.equal(r.ok, false, `expected failure for ${tc.label}`);
    if (!r.ok) assert.equal(r.code, tc.code, `${tc.label}: got ${r.code} (${r.message})`);
  }
});

// ---------------------------------------------------------------------------
// 6. Canon, Start, Imports, Exports, Name Attributes
// ---------------------------------------------------------------------------

test("validates canonical lift/lower/resource ops, nameattributes, exports introducing indices, and start/value consumption", () => {
  // Positive: full canon lift/lower/resource + nameattributes with implements/version-suffix/external-id + export aliasing
  const canonComp = comp([
    sec(1, buildRichCoreModule()), // core_module 0
    sec(2, [0x01, 0x00, 0x00, 0x00]), // core_instance 0
    sec(6, [
      0x03,
      0x00, 0x00, 0x01, 0x00, ...encStr("f"), // core func 0: ()->()
      0x00, 0x00, 0x01, 0x00, ...encStr("g"), // core func 1: (i32)->()
      0x00, 0x02, 0x01, 0x00, ...encStr("mem"), // core memory 0
    ]),
    sec(7, [
      0x03,
      0x40, 0x00, 0x01, 0x00, // type 0: func ()->()
      0x3f, 0x7f, 0x01, 0x01, // type 1: resource (rep i32) (dtor core func 1)
      0x42, 0x00, // type 2: empty instancetype
    ]),
    sec(10, [
      0x03,
      // 0x02 nameattributes with implements
      0x02, ...encStr("i1"), 0x01, 0x00, ...encStr("my:dep/iface"), 0x05, 0x02,
      // 0x02 nameattributes with version-suffix
      0x02, ...encStr("a:b/c@1"), 0x01, 0x01, ...encStr(".2.3"), 0x05, 0x02,
      // 0x02 nameattributes with external-id
      0x02, ...encStr("i2"), 0x01, 0x02, ...encStr("ext-id"), 0x05, 0x02,
    ]),
    sec(8, [
      0x05,
      0x00, 0x00, 0x00, 0x03, 0x00, 0x03, 0x00, 0x05, 0x00, 0x00, // lift core func 0, utf8 + mem 0 + post-return 0, type 0 -> func 0
      0x01, 0x00, 0x00, 0x01, 0x01, // lower func 0, utf16 -> core func 2
      0x02, 0x01, // resource.new type 1 -> core func 3
      0x03, 0x01, // resource.drop type 1 -> core func 4
      0x04, 0x01, // resource.rep type 1 -> core func 5
    ]),
    sec(11, [
      0x02,
      ...encExternName("e1"), 0x01, 0x00, 0x00, // export func 0 -> introduces func 1!
      ...encExternName("e2"), 0x01, 0x01, 0x01, 0x01, 0x00, // export func 1 (the index introduced by e1!) with ascribed type 0
    ]),
  ]);
  const rCanon = validateWasmComponentBytes(canonComp);
  assert.equal(rCanon.ok, true, rCanon.ok ? "" : rCanon.message);
  if (!rCanon.ok) return;
  assert.equal(rCanon.canon_count, 5);
  assert.equal(rCanon.exports.length, 2);

  // Positive: start section consumes imported value 0 and produces result value 1 which is exported
  const startComp = comp([
    sec(7, [0x01, 0x40, 0x01, ...encStr("x"), 0x79, 0x00, 0x79]), // type 0: (x: u32) -> u32
    sec(10, [
      0x02,
      ...encExternName("init"), 0x01, 0x00, // func 0
      ...encExternName("seed"), 0x02, 0x01, 0x79, // value 0: u32
    ]),
    sec(9, [0x00, 0x01, 0x00, 0x01]), // start func 0 (value 0) -> 1 result (value 1)
    sec(11, [0x01, ...encExternName("out"), 0x02, 0x01, 0x00]), // export value 1
  ]);
  const rStart = decodeWasmComponent(startComp);
  assert.equal(rStart.ok, true, rStart.ok ? "" : rStart.message);

  // Negative: unconsumed value fails closed
  const unconsumed = comp([
    sec(10, [0x01, ...encExternName("seed"), 0x02, 0x01, 0x79]),
  ]);
  const rUncons = decodeWasmComponent(unconsumed);
  assert.equal(rUncons.ok, false);
  if (!rUncons.ok) assert.equal(rUncons.code, "wasm-component-value-unconsumed");

  // Negative: post-return on canon lower is invalid
  const badLowerOpt = comp([
    sec(1, buildRichCoreModule()),
    sec(2, [0x01, 0x00, 0x00, 0x00]),
    sec(6, [0x01, 0x00, 0x00, 0x01, 0x00, ...encStr("f")]),
    sec(7, [0x01, 0x40, 0x00, 0x01, 0x00]),
    sec(10, [0x01, ...encExternName("fn"), 0x01, 0x00]),
    sec(8, [0x01, 0x01, 0x00, 0x00, 0x01, 0x05, 0x00]),
  ]);
  const rBadLower = decodeWasmComponent(badLowerOpt);
  assert.equal(rBadLower.ok, false);
  if (!rBadLower.ok) assert.equal(rBadLower.code, "wasm-component-invalid-canon");

  // Negative: resource.new on imported abstract resource (sub resource)
  const badResNew = comp([
    sec(10, [0x01, ...encExternName("res"), 0x03, 0x01]), // abstract resource type 0
    sec(8, [0x01, 0x02, 0x00]), // resource.new on non-local resource!
  ]);
  const rBadResNew = decodeWasmComponent(badResNew);
  assert.equal(rBadResNew.ok, false);
  if (!rBadResNew.ok) assert.equal(rBadResNew.code, "wasm-component-invalid-canon");

  // Negative: gated async canon opcode fails closed
  const gatedCanon = comp([sec(8, [0x01, 0x24])]); // backpressure.inc
  const rGated = decodeWasmComponent(gatedCanon);
  assert.equal(rGated.ok, false);
  if (!rGated.ok) assert.equal(rGated.code, "wasm-component-unsupported-canon");

  // Negative: value section 12 fails closed
  const valSec = comp([sec(12, [0x00])]);
  const rValSec = decodeWasmComponent(valSec);
  assert.equal(rValSec.ok, false);
  if (!rValSec.ok) assert.equal(rValSec.code, "wasm-component-unsupported-section");

  // Negative: duplicate name attribute, invalid extern name ("Foo" / ""), exporting core func
  const dupAttr = comp([
    sec(7, [0x01, 0x42, 0x00]),
    sec(10, [0x01, 0x02, ...encStr("i"), 0x02, 0x00, ...encStr("a:b/x"), 0x00, ...encStr("a:b/y"), 0x05, 0x00]),
  ]);
  assert.equal((decodeWasmComponent(dupAttr) as { ok: false; code: string }).code, "wasm-component-duplicate-attribute");

  const badName = comp([
    sec(7, [0x01, 0x40, 0x00, 0x01, 0x00]),
    sec(10, [0x01, ...encExternName("Foo"), 0x01, 0x00]),
  ]);
  assert.equal((decodeWasmComponent(badName) as { ok: false; code: string }).code, "wasm-component-invalid-name");

  const expCoreFunc = comp([
    sec(1, buildRichCoreModule()),
    sec(2, [0x01, 0x00, 0x00, 0x00]),
    sec(6, [0x01, 0x00, 0x00, 0x01, 0x00, ...encStr("f")]),
    sec(11, [0x01, ...encExternName("bad"), 0x00, 0x00, 0x00, 0x00]), // core func cannot be exported
  ]);
  assert.equal((decodeWasmComponent(expCoreFunc) as { ok: false; code: string }).code, "wasm-component-invalid-export");
});

// ---------------------------------------------------------------------------
// 7. Realistic WASI 0.2 Component Fixture, Foreign Inventory, CLI, and Safety Limits
// ---------------------------------------------------------------------------

test("realistic WASI 0.2 component passes validation, core-module extraction, component inventory, and CLI checks while core-only paths fail closed", () => {
  // Build a realistic WASI 0.2-shaped component:
  // - Imports `wasi:io/streams@0.2.0` instance exporting `write: ()->()`
  // - Imports `env-host` instance exporting `host-exec: ()->()`
  // - Aliases & lowers both imported functions into core functions
  // - Wraps lowered core funcs into two core inline-export instances ("wasi:io/streams@0.2.0" and "env")
  // - Instantiates embedded core module 0 (`buildWasiLikeCoreModule`) with those core instances
  // - Aliases `run`, `cabi_realloc`, `memory` from core instance 2
  // - Lifts `run` into component export `run`
  const wasiComponent = comp([
    // Type 0: func ()->()
    // Type 1: instancetype exporting "write" (func 0)
    // Type 2: instancetype exporting "host-exec" (func 0)
    sec(7, [
      0x03,
      0x40, 0x00, 0x01, 0x00,
      0x42, 0x02, 0x02, 0x03, 0x02, 0x01, 0x00, 0x04, ...encExternName("write"), 0x01, 0x00,
      0x42, 0x02, 0x02, 0x03, 0x02, 0x01, 0x00, 0x04, ...encExternName("host-exec"), 0x01, 0x00,
    ]),
    // Imports: instance 0 = "wasi:io/streams@0.2.0", instance 1 = "env-host"
    sec(10, [
      0x02,
      ...encExternName("wasi:io/streams@0.2.0"), 0x05, 0x01,
      ...encExternName("env-host"), 0x05, 0x02,
    ]),
    // Embedded core module 0
    sec(1, buildWasiLikeCoreModule()),
    // Alias imported funcs from instances 0 and 1 -> func 0, func 1
    sec(6, [
      0x02,
      0x01, 0x00, 0x00, ...encStr("write"),
      0x01, 0x00, 0x01, ...encStr("host-exec"),
    ]),
    // Lower func 0 and func 1 -> core func 0, core func 1
    sec(8, [
      0x02,
      0x01, 0x00, 0x00, 0x00,
      0x01, 0x00, 0x01, 0x00,
    ]),
    // Core instances:
    // 0: inline-export "write" -> core func 0
    // 1: inline-export "host_exec" -> core func 1
    // 2: instantiate core module 0 with "wasi:io/streams@0.2.0"=0, "env"=1
    sec(2, [
      0x03,
      0x01, 0x01, ...encStr("write"), 0x00, 0x00,
      0x01, 0x01, ...encStr("host_exec"), 0x00, 0x01,
      0x00, 0x00, 0x02,
        ...encStr("wasi:io/streams@0.2.0"), 0x12, 0x00,
        ...encStr("env"), 0x12, 0x01,
    ]),
    // Alias core exports from core instance 2:
    // core func 2 = "run", core func 3 = "cabi_realloc", core memory 0 = "memory"
    sec(6, [
      0x03,
      0x00, 0x00, 0x01, 0x02, ...encStr("run"),
      0x00, 0x00, 0x01, 0x02, ...encStr("cabi_realloc"),
      0x00, 0x02, 0x01, 0x02, ...encStr("memory"),
    ]),
    // Lift core func 2 with memory 0 + realloc 3 + utf8 as type 0 -> func 2
    sec(8, [
      0x01,
      0x00, 0x00, 0x02, 0x03, 0x00, 0x03, 0x00, 0x04, 0x03, 0x00,
    ]),
    // Export "run" -> func 2
    sec(11, [
      0x01,
      ...encExternName("run"), 0x01, 0x02, 0x00,
    ]),
  ]);

  // 1. Structural & embedded core validation
  const val = validateWasmComponentBytes(wasiComponent);
  assert.equal(val.ok, true, val.ok ? "" : val.message);
  if (!val.ok) return;
  assert.equal(val.schema, "zerolang-wasm-component-validate-v1");
  assert.equal(val.core_module_count, 1);
  assert.equal(val.core_modules[0]!.validated, true);
  assert.equal(val.imports.length, 2);
  assert.equal(val.imports[0]!.name, "wasi:io/streams@0.2.0");
  assert.equal(val.exports.length, 1);
  assert.equal(val.exports[0]!.name, "run");

  // 2. Foreign component syscall inventory (aggregates core module findings!)
  const inv = buildForeignWasmComponentSyscallInventory(wasiComponent);
  assert.equal(inv.ok, true, inv.ok ? "" : inv.message);
  if (!inv.ok) return;
  assert.equal(inv.schema, "zerolang-foreign-wasm-component-inventory-v1");
  assert.equal(inv.verified, false);
  assert.equal(inv.whole_image_status, "unknown");
  assert.equal(inv.inventory_status, "conditional");
  assert.equal(inv.core_module_count, 1);
  assert.deepEqual(inv.unmodeled_imports, ["wasi:io/streams@0.2.0.write"]);
  assert.deepEqual(inv.forbidden_imports, ["env.host_exec"]);
  assert.equal(inv.total_forbidden_import_count, 1);
  assert.equal(inv.total_unmodeled_import_count, 1);
  assert.equal(inv.total_call_site_count, 2);

  // 3. Core-only inventory STILL fails closed on component binary!
  const coreOnlyInv = buildForeignWasmSyscallInventory(wasiComponent);
  assert.equal(coreOnlyInv.ok, false);
  if (!coreOnlyInv.ok) assert.equal(coreOnlyInv.code, "wasm-bad-version");

  // 4. End-to-end CLI checks
  const dir = mkdtempSync(join(tmpdir(), "zerolang-wasm-component-"));
  try {
    const compPath = join(dir, "wasi02.wasm");
    writeFileSync(compPath, wasiComponent);

    // validate-wasm --component succeeds (exit 0)
    const cliVal = runCli(["validate-wasm", "--component", "--wasm", compPath]);
    assert.equal(cliVal.status, 0, cliVal.stderr + cliVal.stdout);
    const cliValJson = JSON.parse(cliVal.stdout) as { ok: boolean; schema: string; core_module_count: number };
    assert.equal(cliValJson.ok, true);
    assert.equal(cliValJson.schema, "zerolang-wasm-component-validate-v1");
    assert.equal(cliValJson.core_module_count, 1);

    // validate-wasm WITHOUT --component fails closed (exit 1, wasm-bad-version)
    const cliNoFlag = runCli(["validate-wasm", "--wasm", compPath]);
    assert.equal(cliNoFlag.status, 1);
    const cliNoFlagJson = JSON.parse(cliNoFlag.stdout) as { ok: boolean; code: string };
    assert.equal(cliNoFlagJson.ok, false);
    assert.equal(cliNoFlagJson.code, "wasm-bad-version");

    // validate-wasm --component with core profile flag refuses with usage error (exit 2)
    assert.equal(runCli(["validate-wasm", "--component", "--wasm", compPath, "--target", "wasm32-wasi"]).status, 2);

    // syscalls-inventory --wasm --component succeeds (exit 0)
    const cliInv = runCli(["syscalls-inventory", "--wasm", compPath, "--component", "--compact"]);
    assert.equal(cliInv.status, 0, cliInv.stderr + cliInv.stdout);
    const cliInvJson = JSON.parse(cliInv.stdout) as { ok: boolean; schema: string; forbidden_imports: string[] };
    assert.equal(cliInvJson.ok, true);
    assert.equal(cliInvJson.schema, "zerolang-foreign-wasm-component-inventory-v1");
    assert.deepEqual(cliInvJson.forbidden_imports, ["env.host_exec"]);

    // syscalls-inventory --wasm WITHOUT --component still refuses component binary (exit 1)
    assert.equal(runCli(["syscalls-inventory", "--wasm", compPath, "--compact"]).status, 1);

    // syscalls-inventory --elf ... --component refuses with usage error (exit 2)
    assert.equal(runCli(["syscalls-inventory", "--elf", compPath, "--component"]).status, 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("enforces bounded safety limits (maxBytes, maxDepth, maxCoreModules) fail-closed", () => {
  // 1. maxBytes limit
  const small = comp([sec(1, coreMod([]))]);
  const rBytes = decodeWasmComponent(small, { maxBytes: 8 });
  assert.equal(rBytes.ok, false);
  if (!rBytes.ok) assert.equal(rBytes.code, "wasm-component-limit");

  // 2. maxDepth limit (nested component chain)
  let nested: Uint8Array = comp([]);
  for (let d = 0; d < 5; d++) {
    nested = comp([sec(4, Array.from(nested))]);
  }
  assert.equal(decodeWasmComponent(nested, { maxDepth: 5 }).ok, true);
  const rDepth = decodeWasmComponent(nested, { maxDepth: 4 });
  assert.equal(rDepth.ok, false);
  if (!rDepth.ok) assert.equal(rDepth.code, "wasm-component-limit");

  // 3. maxCoreModules limit
  const threeMods = comp([sec(1, coreMod([])), sec(1, coreMod([])), sec(1, coreMod([]))]);
  assert.equal(decodeWasmComponent(threeMods, { maxCoreModules: 3 }).ok, true);
  const rMods = decodeWasmComponent(threeMods, { maxCoreModules: 2 });
  assert.equal(rMods.ok, false);
  if (!rMods.ok) assert.equal(rMods.code, "wasm-component-limit");
});

test("rejects compact instantiation x export amplification bombs under cumulative item budget", () => {
  // 1. Core instantiation amplification: 1 core module exporting 200 names x 400 instantiations
  //    (80,000 export snapshot entries > WASM_COMPONENT_MAX_ITEMS = 65,536, in a < 3 KiB binary).
  const coreExpBody: number[] = [...uleb(200)];
  for (let i = 0; i < 200; i++) {
    coreExpBody.push(...encStr(`e${String(i)}`), 0x00, 0x00); // all export func 0 under distinct names
  }
  const manyExportCore = coreMod([
    sec(1, [0x01, 0x60, 0x00, 0x00]),
    sec(3, [0x01, 0x00]),
    sec(7, coreExpBody),
    sec(10, [0x01, 0x02, 0x00, 0x0b]),
  ]);
  const coreInstBody: number[] = [...uleb(400)];
  for (let i = 0; i < 400; i++) {
    coreInstBody.push(0x00, 0x00, 0x00); // instantiate module 0, 0 args
  }
  const coreBomb = comp([sec(1, manyExportCore), sec(2, coreInstBody)]);
  assert.ok(coreBomb.length < 4096, `expected compact core bomb < 4 KiB, got ${String(coreBomb.length)}`);
  const rCoreBomb = decodeWasmComponent(coreBomb);
  assert.equal(rCoreBomb.ok, false);
  if (!rCoreBomb.ok) assert.equal(rCoreBomb.code, "wasm-component-limit");

  // 2. Component instantiation amplification: 1 nested component exporting 200 names x 400 instantiations.
  const compExpBody: number[] = [...uleb(200)];
  for (let i = 0; i < 200; i++) {
    compExpBody.push(...encExternName(`t${String(i)}`), 0x03, 0x00, 0x00);
  }
  const manyExportComp = comp([sec(7, [0x01, 0x73]), sec(11, compExpBody)]);
  // Positive control: 200 exports x 5 instantiations = 1,000 items (well within budget) succeeds.
  const compSmallBody: number[] = [...uleb(5)];
  for (let i = 0; i < 5; i++) compSmallBody.push(0x00, 0x00, 0x00);
  const rCompSmall = decodeWasmComponent(comp([sec(4, Array.from(manyExportComp)), sec(5, compSmallBody)]));
  assert.equal(rCompSmall.ok, true, rCompSmall.ok ? "" : rCompSmall.message);

  const compInstBody: number[] = [...uleb(400)];
  for (let i = 0; i < 400; i++) {
    compInstBody.push(0x00, 0x00, 0x00); // instantiate component 0, 0 args
  }
  const compBomb = comp([sec(4, Array.from(manyExportComp)), sec(5, compInstBody)]);
  assert.ok(compBomb.length < 6144, `expected compact component bomb < 6 KiB, got ${String(compBomb.length)}`);
  const rCompBomb = decodeWasmComponent(compBomb);
  assert.equal(rCompBomb.ok, false);
  if (!rCompBomb.ok) assert.equal(rCompBomb.code, "wasm-component-limit");
});

test("validates structural instance exports on component instantiation arguments", () => {
  // Inner component requires an instance `i` that exports func `"f"`.
  const innerNeedsFuncInst = comp([
    sec(7, [
      0x02,
      0x40, 0x00, 0x01, 0x00, // type 0: func ()->()
      0x42, 0x02, 0x02, 0x03, 0x02, 0x01, 0x00, 0x04, ...encExternName("f"), 0x01, 0x00, // type 1: instance exporting func "f"
    ]),
    sec(10, [0x01, ...encExternName("i"), 0x05, 0x01]), // import "i" (instance (type 1))
  ]);

  // Negative 1: empty inline-export instance fails closed (`wasm-component-missing-export`).
  const emptyInstArg = comp([
    sec(4, Array.from(innerNeedsFuncInst)),
    sec(5, [
      0x02,
      0x01, 0x00, // instance 0: empty inline exports
      0x00, 0x00, 0x01, ...encStr("i"), 0x05, 0x00, // instantiate comp 0 with empty instance 0
    ]),
  ]);
  const rEmpty = decodeWasmComponent(emptyInstArg);
  assert.equal(rEmpty.ok, false);
  if (!rEmpty.ok) assert.equal(rEmpty.code, "wasm-component-missing-export");

  // Negative 2: instance exporting "f" with wrong sort (type instead of func) fails closed (`wasm-component-sort-mismatch`).
  const wrongSortInstArg = comp([
    sec(7, [0x01, 0x73]), // type 0: string
    sec(4, Array.from(innerNeedsFuncInst)),
    sec(5, [
      0x02,
      0x01, 0x01, ...encExternName("f"), 0x03, 0x00, // instance 0 exports "f" as type, not func!
      0x00, 0x00, 0x01, ...encStr("i"), 0x05, 0x00,
    ]),
  ]);
  const rWrongSort = decodeWasmComponent(wrongSortInstArg);
  assert.equal(rWrongSort.ok, false);
  if (!rWrongSort.ok) assert.equal(rWrongSort.code, "wasm-component-sort-mismatch");

  // Positive: instance exporting "f" as func satisfies the import cleanly.
  const validInstArg = comp([
    sec(7, [0x01, 0x40, 0x00, 0x01, 0x00]), // type 0: func ()->()
    sec(10, [0x01, ...encExternName("host-f"), 0x01, 0x00]), // func 0
    sec(4, Array.from(innerNeedsFuncInst)),
    sec(5, [
      0x02,
      0x01, 0x01, ...encExternName("f"), 0x01, 0x00, // instance 0 exports func "f"
      0x00, 0x00, 0x01, ...encStr("i"), 0x05, 0x00,
    ]),
  ]);
  const rValid = decodeWasmComponent(validInstArg);
  assert.equal(rValid.ok, true, rValid.ok ? "" : rValid.message);
});

test("rejects inverted or out-of-range memory and table limits in core:moduletype declarations", () => {
  // Negative 1: 32-bit memory min > max (10 > 5)
  const mem32Inverted = comp([
    sec(3, [0x01, 0x50, 0x01, 0x03, ...encStr("m"), 0x02, 0x01, 0x0a, 0x05]),
  ]);
  assert.equal((decodeWasmComponent(mem32Inverted) as { ok: false; code: string }).code, "wasm-invalid-limits");

  // Negative 2: 32-bit memory min > 65536
  const mem32OverSpec = comp([
    sec(3, [0x01, 0x50, 0x01, 0x03, ...encStr("m"), 0x02, 0x00, ...uleb(70000)]),
  ]);
  assert.equal((decodeWasmComponent(mem32OverSpec) as { ok: false; code: string }).code, "wasm-invalid-limits");

  // Negative 3: 64-bit memory min > max (10 > 5)
  const mem64Inverted = comp([
    sec(3, [0x01, 0x50, 0x01, 0x03, ...encStr("m"), 0x02, 0x05, ...uleb64(10), ...uleb64(5)]),
  ]);
  assert.equal((decodeWasmComponent(mem64Inverted) as { ok: false; code: string }).code, "wasm-invalid-limits");

  // Negative 4: table min > max (10 > 5)
  const tableInverted = comp([
    sec(3, [0x01, 0x50, 0x01, 0x03, ...encStr("t"), 0x01, 0x70, 0x01, 0x0a, 0x05]),
  ]);
  assert.equal((decodeWasmComponent(tableInverted) as { ok: false; code: string }).code, "wasm-invalid-limits");

  // Positive: valid memory (min=1, max=4) and table (min=1, max=2)
  const validLimits = comp([
    sec(3, [
      0x01, 0x50, 0x02,
      0x03, ...encStr("m"), 0x02, 0x01, 0x01, 0x04,
      0x03, ...encStr("t"), 0x01, 0x70, 0x01, 0x01, 0x02,
    ]),
  ]);
  const rOk = decodeWasmComponent(validLimits);
  assert.equal(rOk.ok, true, rOk.ok ? "" : rOk.message);
});

test("rejects outer-aliasing an instance type capturing an outer resource across a component boundary while allowing self-contained resource instance types", () => {
  // Negative 1: outer component defines resource R (type 0) and instance type U (type 1)
  // exporting `(type (eq R))`; nested component tries `(alias outer 1 1 (type))` -> wasm-component-resource-escape.
  const nestedAliasesType1 = comp([
    sec(6, [0x01, 0x03, 0x02, 0x01, 0x01]),
  ]);
  const instEqOuterRes = comp([
    sec(7, [
      0x02,
      0x3f, 0x7f, 0x00, // type 0: resource (rep i32)
      0x42, 0x02, // type 1: instancetype
        0x02, 0x03, 0x02, 0x01, 0x00, // outer alias ct=1 idx=0 -> R (local type 0)
        0x04, ...encExternName("a"), 0x03, 0x00, 0x00, // export "a" (type (eq 0))
    ]),
    sec(4, Array.from(nestedAliasesType1)),
  ]);
  const rInstEq = decodeWasmComponent(instEqOuterRes);
  assert.equal(rInstEq.ok, false);
  if (!rInstEq.ok) assert.equal(rInstEq.code, "wasm-component-resource-escape");

  // Negative 2: instance type exports a function taking `(own R)` where R is from outer component.
  const instFuncOuterRes = comp([
    sec(7, [
      0x02,
      0x3f, 0x7f, 0x00, // type 0: resource (rep i32)
      0x42, 0x04, // type 1: instancetype
        0x02, 0x03, 0x02, 0x01, 0x00, // local type 0: R
        0x01, 0x69, 0x00, // local type 1: (own 0)
        0x01, 0x40, 0x01, ...encStr("x"), 0x01, 0x01, 0x00, // local type 2: func (x: own R) -> ()
        0x04, ...encExternName("f"), 0x01, 0x02, // export "f" (func (type 2))
    ]),
    sec(4, Array.from(nestedAliasesType1)),
  ]);
  const rInstFunc = decodeWasmComponent(instFuncOuterRes);
  assert.equal(rInstFunc.ok, false);
  if (!rInstFunc.ok) assert.equal(rInstFunc.code, "wasm-component-resource-escape");

  // Positive: WASI-style self-contained instance type declaring its OWN `(export "stream" (type (sub resource)))`
  // and using `(borrow 0)` in a method export has no free outer resources and CAN be outer-aliased by a nested component.
  const nestedAliasesType0 = comp([
    sec(6, [0x01, 0x03, 0x02, 0x01, 0x00]),
  ]);
  const selfContainedResInst = comp([
    sec(7, [
      0x01,
      0x42, 0x04, // type 0: instancetype
        0x04, ...encExternName("stream"), 0x03, 0x01, // export "stream" (type (sub resource)) -> local type 0
        0x01, 0x68, 0x00, // local type 1: (borrow 0)
        0x01, 0x40, 0x01, ...encStr("s"), 0x01, 0x01, 0x00, // local type 2: func (s: borrow 0) -> ()
        0x04, ...encExternName("write"), 0x01, 0x02, // export "write" (func (type 2))
    ]),
    sec(4, Array.from(nestedAliasesType0)),
  ]);
  const rSelf = decodeWasmComponent(selfContainedResInst);
  assert.equal(rSelf.ok, true, rSelf.ok ? "" : rSelf.message);
});

test("core:module component instantiation arguments use cached import maps, enforce cumulative budget, and reject undeclared imports", () => {
  // Helper: build a nested component importing a core:module whose core:moduletype declares `importCount` func imports.
  function buildNestedImportingCoreMod(importCount: number): Uint8Array {
    const modTypeDecls: number[] = [
      ...uleb(1 + importCount),
      0x01, 0x60, 0x00, 0x00, // local core type 0: ()->()
    ];
    for (let i = 0; i < importCount; i++) {
      modTypeDecls.push(0x00, ...encStr("env"), ...encStr(`f${String(i)}`), 0x00, 0x00);
    }
    return comp([
      sec(3, [0x01, 0x50, ...modTypeDecls]), // core type 0: core:moduletype
      sec(10, [0x01, ...encExternName("m"), 0x00, 0x11, 0x00]), // import "m" (core module (type 0))
    ]);
  }

  // 1. Cached importMap: 2,000 required imports x 2,000 instantiations with an empty core module
  //    stays linear in instantiation count (no per-instantiation import map rebuild).
  const nested2000 = buildNestedImportingCoreMod(2000);
  const inst2000Body: number[] = [...uleb(2000)];
  for (let i = 0; i < 2000; i++) {
    inst2000Body.push(0x00, 0x00, 0x01, ...encStr("m"), 0x00, 0x11, 0x00);
  }
  const manyInstEmptyCore = comp([
    sec(1, coreMod([])), // core module 0 (0 imports, 0 exports)
    sec(4, Array.from(nested2000)), // component 0
    sec(5, inst2000Body), // 2,000 component instantiations
  ]);
  const t0 = Date.now();
  const rLinear = decodeWasmComponent(manyInstEmptyCore);
  const elapsedMs = Date.now() - t0;
  assert.equal(rLinear.ok, true, rLinear.ok ? "" : rLinear.message);
  assert.ok(elapsedMs < 2000, `expected cached importMap lookup under 2s, took ${String(elapsedMs)}ms`);

  // 2. Cumulative budget enforcement: 200 supplied core imports x 400 instantiations (80,000 > 65,536) fails closed.
  const nested200 = buildNestedImportingCoreMod(200);
  const supImpBody: number[] = [...uleb(200)];
  for (let i = 0; i < 200; i++) {
    supImpBody.push(...encStr("env"), ...encStr(`f${String(i)}`), 0x00, 0x00);
  }
  const supCore200 = coreMod([
    sec(1, [0x01, 0x60, 0x00, 0x00]),
    sec(2, supImpBody),
  ]);
  const inst400Body: number[] = [...uleb(400)];
  for (let i = 0; i < 400; i++) {
    inst400Body.push(0x00, 0x00, 0x01, ...encStr("m"), 0x00, 0x11, 0x00);
  }
  const importBudgetBomb = comp([
    sec(1, supCore200),
    sec(4, Array.from(nested200)),
    sec(5, inst400Body),
  ]);
  const rBomb = decodeWasmComponent(importBudgetBomb);
  assert.equal(rBomb.ok, false);
  if (!rBomb.ok) assert.equal(rBomb.code, "wasm-component-limit");

  // 3. Negative control: supplied core module with an undeclared import fails closed.
  const nested1 = buildNestedImportingCoreMod(1);
  const badSupCore = coreMod([
    sec(1, [0x01, 0x60, 0x00, 0x00]),
    sec(2, [0x01, ...encStr("env"), ...encStr("undeclared"), 0x00, 0x00]),
  ]);
  const rUndeclared = decodeWasmComponent(
    comp([
      sec(1, badSupCore),
      sec(4, Array.from(nested1)),
      sec(5, [0x01, 0x00, 0x00, 0x01, ...encStr("m"), 0x00, 0x11, 0x00]),
    ]),
  );
  assert.equal(rUndeclared.ok, false);
  if (!rUndeclared.ok) assert.equal(rUndeclared.code, "wasm-component-missing-import-arg");
});

test("component-valued instantiation arguments enforce contravariant import compatibility", () => {
  // Inner component `host` expects a component argument `c` whose componenttype has NO imports.
  const hostExpectsZeroImports = comp([
    sec(7, [0x01, 0x41, 0x00]), // type 0: empty componenttype
    sec(10, [0x01, ...encExternName("c"), 0x04, 0x00]), // import "c" (component (type 0))
  ]);
  // Candidate component `needsExtra` requires an import "extra" (func).
  const needsExtra = comp([
    sec(7, [0x01, 0x40, 0x00, 0x01, 0x00]),
    sec(10, [0x01, ...encExternName("extra"), 0x01, 0x00]),
  ]);

  // Negative 1: passing `needsExtra` to `hostExpectsZeroImports` fails closed (`wasm-component-missing-import-arg`).
  const rUndeclared = decodeWasmComponent(
    comp([
      sec(4, Array.from(hostExpectsZeroImports)), // component 0
      sec(4, Array.from(needsExtra)), // component 1
      sec(5, [0x01, 0x00, 0x00, 0x01, ...encStr("c"), 0x04, 0x01]),
    ]),
  );
  assert.equal(rUndeclared.ok, false);
  if (!rUndeclared.ok) assert.equal(rUndeclared.code, "wasm-component-missing-import-arg");

  // Negative 2: contravariant instance import check — `host` only supplies an empty instance for "i",
  // while `suppliedComp` demands an instance for "i" exporting func "f".
  const hostWithEmptyInstImport = comp([
    sec(7, [
      0x01,
      0x41, 0x02, // componenttype:
        0x01, 0x42, 0x00, // local type 0: empty instancetype
        0x03, ...encExternName("i"), 0x05, 0x00, // import "i" (instance (type 0))
    ]),
    sec(10, [0x01, ...encExternName("c"), 0x04, 0x00]),
  ]);
  const suppliedNeedsFuncOnInst = comp([
    sec(7, [
      0x02,
      0x40, 0x00, 0x01, 0x00,
      0x42, 0x02, 0x02, 0x03, 0x02, 0x01, 0x00, 0x04, ...encExternName("f"), 0x01, 0x00,
    ]),
    sec(10, [0x01, ...encExternName("i"), 0x05, 0x01]),
  ]);
  const rContravariant = decodeWasmComponent(
    comp([
      sec(4, Array.from(hostWithEmptyInstImport)), // component 0
      sec(4, Array.from(suppliedNeedsFuncOnInst)), // component 1
      sec(5, [0x01, 0x00, 0x00, 0x01, ...encStr("c"), 0x04, 0x01]),
    ]),
  );
  assert.equal(rContravariant.ok, false);
  if (!rContravariant.ok) assert.equal(rContravariant.code, "wasm-component-missing-export");

  // Positive: `host` supplies an instance exporting func "f" for "i", satisfying `suppliedNeedsFuncOnInst`.
  const hostWithFuncInstImport = comp([
    sec(7, [
      0x01,
      0x41, 0x03, // componenttype:
        0x01, 0x40, 0x00, 0x01, 0x00, // local type 0: func ()->()
        0x01, 0x42, 0x02, 0x02, 0x03, 0x02, 0x01, 0x00, 0x04, ...encExternName("f"), 0x01, 0x00, // local type 1: inst exporting func "f"
        0x03, ...encExternName("i"), 0x05, 0x01, // import "i" (instance (type 1))
    ]),
    sec(10, [0x01, ...encExternName("c"), 0x04, 0x00]),
  ]);
  const rOk = decodeWasmComponent(
    comp([
      sec(4, Array.from(hostWithFuncInstImport)), // component 0
      sec(4, Array.from(suppliedNeedsFuncOnInst)), // component 1
      sec(5, [0x01, 0x00, 0x00, 0x01, ...encStr("c"), 0x04, 0x01]),
    ]),
  );
  assert.equal(rOk.ok, true, rOk.ok ? "" : rOk.message);
});
