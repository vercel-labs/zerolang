import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";

import { parseHexWithMap } from "../src/verify/source-map.ts";
import {
  classifyWasmScalarLeafFragment,
  measureWasmCatalogFragmentCoverage,
  WASM32_SCALAR_LEAF_V1_FRAGMENT,
  WASM32_SCALAR_LEAF_V1_ID,
  WASM64_SCALAR_LEAF_V1_FRAGMENT,
  WASM64_SCALAR_LEAF_V1_ID,
} from "../src/wasm/certified-fragments.ts";

const REPO_ROOT = join(import.meta.dirname, "..");

function loadHex(relPath: string): readonly number[] {
  const full = join(REPO_ROOT, relPath);
  const parsed = parseHexWithMap(readFileSync(full, "utf8"), full);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) throw new Error("unreachable");
  return parsed.map.bytes;
}

test("classifyWasmScalarLeafFragment admits pure-scalar Wasm catalog routines and fails closed on memory, FP, SIMD, imports, and invalid modules", () => {
  // Positive: pure integer scalar Wasm routine (`math-wasm/clz_u64@0.0.0`)
  const clzBytes = loadHex("catalog/math-wasm/clz_u64@0.0.0/src/wasm32/clz_u64.hex");
  const pos32 = classifyWasmScalarLeafFragment(clzBytes, "wasm32");
  assert.equal(pos32.admitted, true, pos32.admitted ? "" : pos32.reason);
  if (pos32.admitted) {
    assert.equal(pos32.fragmentId, WASM32_SCALAR_LEAF_V1_ID);
    assert.equal(pos32.theoryDigest, WASM32_SCALAR_LEAF_V1_FRAGMENT.theoryDigest);
    assert.equal(pos32.functionCount, 1);
    assert.ok(pos32.insnCount > 0);
  }

  // Same pure scalar module also classifies under wasm64-scalar-leaf-v1 with distinct theoryDigest.
  const pos64 = classifyWasmScalarLeafFragment(clzBytes, "wasm64");
  assert.equal(pos64.admitted, true, pos64.admitted ? "" : pos64.reason);
  if (pos64.admitted) {
    assert.equal(pos64.fragmentId, WASM64_SCALAR_LEAF_V1_ID);
    assert.equal(pos64.theoryDigest, WASM64_SCALAR_LEAF_V1_FRAGMENT.theoryDigest);
    assert.notEqual(pos64.theoryDigest, WASM32_SCALAR_LEAF_V1_FRAGMENT.theoryDigest);
  }

  // Negative 1: empty & truncated bytes
  const negEmpty = classifyWasmScalarLeafFragment([], "wasm32");
  assert.equal(negEmpty.admitted, false);
  if (!negEmpty.admitted) assert.equal(negEmpty.code, "fragment-empty-input");

  const negBad = classifyWasmScalarLeafFragment([0x00, 0x61, 0x73, 0x6d], "wasm32");
  assert.equal(negBad.admitted, false);
  if (!negBad.admitted) assert.equal(negBad.code, "fragment-decode-failed");

  // Negative 2: linear memory load routine (`buf-wasm/u64_max@0.0.0`) -> refused!
  const memBytes = loadHex("catalog/buf-wasm/u64_max@0.0.0/src/wasm32/u64_max.hex");
  const negMem = classifyWasmScalarLeafFragment(memBytes, "wasm32");
  assert.equal(negMem.admitted, false);
  if (!negMem.admitted) assert.equal(negMem.code, "fragment-disallowed-opcode");

  // Negative 3: floating-point routine (`math-wasm/silu_f32@0.0.0` or synthetic f32.add module) -> refused!
  const fpModule: number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00, // magic + version
    0x01, 0x07, 0x01, 0x60, 0x02, 0x7d, 0x7d, 0x01, 0x7d, // type: (f32, f32) -> f32
    0x03, 0x02, 0x01, 0x00, // func 0: type 0
    0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x92, 0x0b, // local.get 0; local.get 1; f32.add; end
  ];
  const negFp = classifyWasmScalarLeafFragment(fpModule, "wasm32");
  assert.equal(negFp.admitted, false);
  if (!negFp.admitted) assert.equal(negFp.code, "fragment-non-integer-type");

  // Negative 4: module with an import -> refused!
  const impModule: number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00, // type: () -> ()
    0x02, 0x07, 0x01, 0x01, 0x65, 0x01, 0x66, 0x00, 0x00, // import "e"."f" func 0
    0x03, 0x02, 0x01, 0x00, // func 1: type 0
    0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b, // body: end
  ];
  const negImp = classifyWasmScalarLeafFragment(impModule, "wasm32");
  assert.equal(negImp.admitted, false);
  if (!negImp.admitted) assert.equal(negImp.code, "fragment-imports-unsupported");

  // Negative 5: module with `start` function -> refused!
  const startModule: number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
    0x03, 0x02, 0x01, 0x00,
    0x08, 0x01, 0x00, // start func 0
    0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b,
  ];
  const negStart = classifyWasmScalarLeafFragment(startModule, "wasm32");
  assert.equal(negStart.admitted, false);
  if (!negStart.admitted) assert.equal(negStart.code, "fragment-start-unsupported");

  // Negative 6: `unreachable` trap instruction -> refused!
  const trapModule: number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
    0x03, 0x02, 0x01, 0x00,
    0x0a, 0x05, 0x01, 0x03, 0x00, 0x00, 0x0b, // unreachable; end
  ];
  const negTrap = classifyWasmScalarLeafFragment(trapModule, "wasm32");
  assert.equal(negTrap.admitted, false);
  if (!negTrap.admitted) assert.equal(negTrap.code, "fragment-disallowed-opcode");

  // Positive (wasm64) + Negative (wasm32): scalar module declaring an explicit memory64 section
  // (memory flags = 0x05: memory64 + max, min=1, max=2) MUST be admitted under wasm64 and refused under wasm32!
  const mem64ScalarModule: number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x06, 0x01, 0x60, 0x01, 0x7e, 0x01, 0x7e, // type: (i64) -> i64
    0x03, 0x02, 0x01, 0x00, // func 0: type 0
    0x05, 0x04, 0x01, 0x05, 0x01, 0x02, // memory 0: memory64 (flags=0x05), min=1, max=2
    0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x42, 0x01, 0x7c, 0x0b, // local.get 0; i64.const 1; i64.add; end
  ];
  const okMem64 = classifyWasmScalarLeafFragment(mem64ScalarModule, "wasm64");
  assert.equal(okMem64.admitted, true, okMem64.admitted ? "" : okMem64.reason);
  const rejMem64On32 = classifyWasmScalarLeafFragment(mem64ScalarModule, "wasm32");
  assert.equal(rejMem64On32.admitted, false, "wasm32 must refuse memory64 module");
});

test("measureWasmCatalogFragmentCoverage reports exact executable-byte coverage for wasm32 and wasm64 catalog bundles", () => {
  const rep32 = measureWasmCatalogFragmentCoverage(join(REPO_ROOT, "catalog"), "wasm32");
  assert.equal(rep32.fragmentId, WASM32_SCALAR_LEAF_V1_ID);
  assert.ok(rep32.totalBundles >= 50, `expected >= 50 wasm32 bundles, got ${String(rep32.totalBundles)}`);
  assert.ok(rep32.admittedBundles >= 5, `expected >= 5 pure-scalar wasm32 bundles, got ${String(rep32.admittedBundles)}`);
  assert.ok(rep32.admittedExecBytes > 0 && rep32.admittedExecBytes <= rep32.totalExecBytes);
  assert.ok(rep32.admittedBundleIds.includes("math-wasm/clz_u64@0.0.0"));

  const rep64 = measureWasmCatalogFragmentCoverage(join(REPO_ROOT, "catalog"), "wasm64");
  assert.equal(rep64.fragmentId, WASM64_SCALAR_LEAF_V1_ID);
  assert.ok(rep64.totalBundles >= 1, `expected >= 1 wasm64 bundle, got ${String(rep64.totalBundles)}`);
  assert.ok(rep64.admittedExecBytes >= 0 && rep64.admittedExecBytes <= rep64.totalExecBytes);
});
