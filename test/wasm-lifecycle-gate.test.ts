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

  const declaredImport = evaluateWasmLifecycleGate(MODULE_WITH_HOST_IMPORT, {
    non_reentrant_imports: [{ module: "env", name: "cb" }],
  });
  assert.equal(declaredImport.ok, true, JSON.stringify(declaredImport.violations));
});

// Wasm module importing host callback `("a.b", "c")` () -> ().
const MODULE_WITH_DOTTED_IMPORT: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
  0x02, 0x09, 0x01, 0x03, 0x61, 0x2e, 0x62, 0x01, 0x63, 0x00, 0x00,
  0x03, 0x02, 0x01, 0x00,
  0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,
  0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b,
];

// Wasm module with an immutable funcref global initialized by `ref.func 0` (no table/elem/code ref.func).
const MODULE_WITH_GLOBAL_REFFUNC: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
  0x03, 0x02, 0x01, 0x00,
  // Global section (6): 1 immutable funcref (0x70, 0x00) = ref.func 0 (0xd2 0x00) end (0x0b)
  0x06, 0x06, 0x01, 0x70, 0x00, 0xd2, 0x00, 0x0b,
  // Export "f" -> func 0 (declares func 0 for ref.func per Wasm 2.0)
  0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,
  0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b,
];

test("evaluateWasmLifecycleGate negative controls refuse unverified start, unwitnessed mutable globals, global ref.func, and import tuple collisions", () => {
  const badStart = evaluateWasmLifecycleGate(MODULE_WITH_START);
  assert.equal(badStart.ok, false);
  assert.ok(badStart.violations.some((v) => v.code === "wasm-unverified-start-function"));

  const badGlobal = evaluateWasmLifecycleGate(MODULE_WITH_MUTABLE_GLOBAL);
  assert.equal(badGlobal.ok, false);
  assert.ok(badGlobal.violations.some((v) => v.code === "wasm-multicall-store-invariant-unproved"));

  const badImport = evaluateWasmLifecycleGate(MODULE_WITH_HOST_IMPORT);
  assert.equal(badImport.ok, false);
  assert.ok(badImport.violations.some((v) => v.code === "wasm-reentrant-or-undeclared-import"));

  // Immutable global `ref.func 0` MUST be caught even without tables/elements or code-body `ref.func`.
  const globalRefFunc = evaluateWasmLifecycleGate(MODULE_WITH_GLOBAL_REFFUNC);
  assert.equal(globalRefFunc.ok, false);
  assert.ok(globalRefFunc.violations.some((v) => v.code === "wasm-dynamic-table-or-funcref"));

  // Tuple `("a.b", "c")` MUST NOT match allowlist entry `("a", "b.c")`.
  const dotCollision = evaluateWasmLifecycleGate(MODULE_WITH_DOTTED_IMPORT, {
    non_reentrant_imports: [{ module: "a", name: "b.c" }],
  });
  assert.equal(dotCollision.ok, false);
  assert.ok(dotCollision.violations.some((v) => v.code === "wasm-reentrant-or-undeclared-import"));
});

const MODULE_WITH_TAIL_CALL: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
  0x03, 0x03, 0x02, 0x00, 0x00,
  0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x01,
  0x0a, 0x09, 0x02, 0x02, 0x00, 0x0b, 0x04, 0x00, 0x12, 0x00, 0x0b,
];

const MODULE_WITH_RETURN_CALL_INDIRECT: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
  0x03, 0x02, 0x01, 0x00,
  0x04, 0x05, 0x01, 0x70, 0x01, 0x01, 0x01,
  0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,
  0x0a, 0x09, 0x01, 0x07, 0x00, 0x41, 0x00, 0x13, 0x00, 0x00, 0x0b,
];

const MODULE_WITH_MEM64: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x05, 0x01, 0x01,
  0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,
  0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b,
];

const MODULE_WITH_SHARED_MEM: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x03, 0x01, 0x01,
  0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,
  0x0a, 0x04, 0x01, 0x02, 0x00, 0x0b,
];

const MODULE_WITH_V128_LOCAL: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
  0x03, 0x02, 0x01, 0x00,
  0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,
  0x0a, 0x06, 0x01, 0x04, 0x01, 0x01, 0x7b, 0x0b,
];

test("evaluateWasmLifecycleGate forwards simd, memory64, threads, and feature flags fail-closed", () => {
  // Tail calls stay refused by default and pass once opted in; indirect tail calls remain refused unless tables are allowed.
  const tcDefault = evaluateWasmLifecycleGate(MODULE_WITH_TAIL_CALL);
  assert.equal(tcDefault.ok, false);
  assert.ok(tcDefault.violations.some((v) => v.code === "wasm-decode-or-validate-failed"));

  const tcAllowed = evaluateWasmLifecycleGate(MODULE_WITH_TAIL_CALL, {
    features: { tailCall: true },
  });
  assert.equal(tcAllowed.ok, true, JSON.stringify(tcAllowed.violations));

  const tcIndirectRefused = evaluateWasmLifecycleGate(MODULE_WITH_RETURN_CALL_INDIRECT, {
    features: { tailCall: true },
  });
  assert.equal(tcIndirectRefused.ok, false);
  assert.ok(tcIndirectRefused.violations.some((v) => v.code === "wasm-dynamic-table-or-funcref"));

  const tcIndirectAllowed = evaluateWasmLifecycleGate(MODULE_WITH_RETURN_CALL_INDIRECT, {
    features: { tailCall: true },
    allow_tables_and_elements: true,
  });
  assert.equal(tcIndirectAllowed.ok, true, JSON.stringify(tcIndirectAllowed.violations));

  // Memory64 and shared memory stay refused by default and still require store_invariant_witnessed when enabled.
  assert.equal(evaluateWasmLifecycleGate(MODULE_WITH_MEM64).ok, false);
  const mem64NoWitness = evaluateWasmLifecycleGate(MODULE_WITH_MEM64, { memory64: true });
  assert.equal(mem64NoWitness.ok, false);
  assert.ok(mem64NoWitness.violations.some((v) => v.code === "wasm-multicall-store-invariant-unproved"));
  const mem64Ok = evaluateWasmLifecycleGate(MODULE_WITH_MEM64, {
    memory64: true,
    store_invariant_witnessed: true,
  });
  assert.equal(mem64Ok.ok, true, JSON.stringify(mem64Ok.violations));

  assert.equal(evaluateWasmLifecycleGate(MODULE_WITH_SHARED_MEM).ok, false);
  const sharedOk = evaluateWasmLifecycleGate(MODULE_WITH_SHARED_MEM, {
    threads: true,
    store_invariant_witnessed: true,
  });
  assert.equal(sharedOk.ok, true, JSON.stringify(sharedOk.violations));

  // SIMD defaults to true and can be disabled explicitly.
  const simdDefault = evaluateWasmLifecycleGate(MODULE_WITH_V128_LOCAL);
  assert.equal(simdDefault.ok, true, JSON.stringify(simdDefault.violations));
  const simdDisabled = evaluateWasmLifecycleGate(MODULE_WITH_V128_LOCAL, { simd: false });
  assert.equal(simdDisabled.ok, false);
  assert.ok(simdDisabled.violations.some((v) => v.code === "wasm-decode-or-validate-failed"));
});
