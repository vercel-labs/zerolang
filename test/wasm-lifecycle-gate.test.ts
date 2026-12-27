import assert from "node:assert/strict";
import { test } from "node:test";

import { evaluateWasmLifecycleGate } from "../src/wasm/lifecycle-gate.ts";

const PURE_LEAF_MODULE: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x07, 0x06, 0x01, 0x02, 0x69, 0x64, 0x00, 0x00,
  0x0a, 0x06, 0x01, 0x04, 0x00, 0x20, 0x00, 0x0b,
];

const MODULE_WITH_START: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
  0x03, 0x02, 0x01, 0x00,
  0x08, 0x01, 0x00,
  0x0a, 0x05, 0x01, 0x03, 0x00, 0x01, 0x0b,
];

const MODULE_WITH_MUTABLE_GLOBAL: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
  0x03, 0x02, 0x01, 0x00,
  0x06, 0x06, 0x01, 0x7f, 0x01, 0x41, 0x00, 0x0b,
  0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,
  0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b,
];

const MODULE_WITH_HOST_IMPORT: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
  0x02, 0x0a, 0x01, 0x03, 0x65, 0x6e, 0x76, 0x02, 0x63, 0x62, 0x00, 0x00,
  0x03, 0x02, 0x01, 0x00,
  0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,
  0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b,
];

test("evaluateWasmLifecycleGate accepts pure stateless Wasm leaf modules and explicitly verified start/imports", () => {
  const pure = evaluateWasmLifecycleGate(PURE_LEAF_MODULE);
  assert.equal(pure.ok, true, JSON.stringify(pure.violations));
  assert.equal(pure.has_start_function, false);
  assert.equal(pure.mutable_global_count, 0);

  const verifiedStart = evaluateWasmLifecycleGate(MODULE_WITH_START, { verified_start_func_index: 0 });
  assert.equal(verifiedStart.ok, true, JSON.stringify(verifiedStart.violations));

  const witnessedGlobal = evaluateWasmLifecycleGate(MODULE_WITH_MUTABLE_GLOBAL, { store_invariant_witnessed: true });
  assert.equal(witnessedGlobal.ok, true, JSON.stringify(witnessedGlobal.violations));

  const declaredImport = evaluateWasmLifecycleGate(MODULE_WITH_HOST_IMPORT, { non_reentrant_imports: ["env.cb"] });
  assert.equal(declaredImport.ok, true, JSON.stringify(declaredImport.violations));
});

test("evaluateWasmLifecycleGate negative controls refuse unverified start, unwitnessed mutable globals, and undeclared host imports", () => {
  const badStart = evaluateWasmLifecycleGate(MODULE_WITH_START);
  assert.equal(badStart.ok, false);
  assert.ok(badStart.violations.some((v) => v.code === "wasm-unverified-start-function"));

  const badGlobal = evaluateWasmLifecycleGate(MODULE_WITH_MUTABLE_GLOBAL);
  assert.equal(badGlobal.ok, false);
  assert.ok(badGlobal.violations.some((v) => v.code === "wasm-multicall-store-invariant-unproved"));

  const badImport = evaluateWasmLifecycleGate(MODULE_WITH_HOST_IMPORT);
  assert.equal(badImport.ok, false);
  assert.ok(badImport.violations.some((v) => v.code === "wasm-reentrant-or-undeclared-import"));
});
