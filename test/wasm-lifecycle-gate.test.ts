import assert from "node:assert/strict";
import { test } from "node:test";

import { evaluateWasmLifecycleGate } from "../src/wasm/lifecycle-gate.ts";
import { verifyWasmReadOnlyMemory1 } from "../src/wasm/rodata-memory.ts";
import { WASM32_LEAF_PROFILE } from "../src/wasm/targets.ts";
import { verifyWasmModuleLeaf } from "../src/wasm/verify-leaf.ts";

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

test("verifyWasmModuleLeaf wires lifecyclePolicy and requireReadOnlyMemory1 fail-closed", () => {
  // 1. Pure leaf module passes verifyWasmModuleLeaf with lifecyclePolicy: {}.
  const pureOk = verifyWasmModuleLeaf(PURE_LEAF_MODULE, {
    profile: WASM32_LEAF_PROFILE,
    lifecyclePolicy: {},
  });
  assert.equal(pureOk.ok, true, pureOk.message);
  assert.equal(pureOk.lifecycle_gate?.ok, true);
  assert.equal(pureOk.lifecycle_gate?.has_start_function, false);

  // 2. Module with mutable global fails closed under lifecyclePolicy without store_invariant_witnessed,
  //    and passes when store_invariant_witnessed: true is explicitly supplied.
  const globalBlocked = verifyWasmModuleLeaf(MODULE_WITH_MUTABLE_GLOBAL, {
    profile: WASM32_LEAF_PROFILE,
    lifecyclePolicy: { multi_call_required: true },
  });
  assert.equal(globalBlocked.ok, false, "unwitnessed mutable global must fail closed under lifecyclePolicy");
  assert.equal(globalBlocked.code, "wasm-multicall-store-invariant-unproved");

  const globalOk = verifyWasmModuleLeaf(MODULE_WITH_MUTABLE_GLOBAL, {
    profile: WASM32_LEAF_PROFILE,
    lifecyclePolicy: { multi_call_required: true, store_invariant_witnessed: true },
  });
  assert.equal(globalOk.ok, true, globalOk.message);
  assert.equal(globalOk.lifecycle_gate?.mutable_global_count, 1);

  // 3. Module with two functions where func 0 is `start` and func 1 is exported `f`:
  //    a) Without verified_start_func_index, lifecyclePolicy fails closed (`wasm-unverified-start-function`).
  //    b) With verified_start_func_index: 0 in normal mode (where verifyWasmModuleLeaf verifies start), it passes.
  //    c) In patchMode selecting only `f` (which skips verifying func 0), even passing verified_start_func_index: 0
  //       fails closed because start was not statically verified in orderedCodeIndices!
  const TWO_FUNC_START_MODULE: readonly number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
    0x03, 0x03, 0x02, 0x00, 0x00,
    0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x01, // export "f" -> func 1
    0x08, 0x01, 0x00,                         // start -> func 0
    0x0a, 0x07, 0x02, 0x02, 0x00, 0x0b, 0x02, 0x00, 0x0b,
  ];
  const unverifiedStart = verifyWasmModuleLeaf(TWO_FUNC_START_MODULE, {
    profile: WASM32_LEAF_PROFILE,
    lifecyclePolicy: {},
  });
  assert.equal(unverifiedStart.ok, false, "unverified start function must fail closed under lifecyclePolicy");
  assert.equal(unverifiedStart.code, "wasm-unverified-start-function");

  const verifiedStartOk = verifyWasmModuleLeaf(TWO_FUNC_START_MODULE, {
    profile: WASM32_LEAF_PROFILE,
    lifecyclePolicy: { verified_start_func_index: 0 },
  });
  assert.equal(verifiedStartOk.ok, true, verifiedStartOk.message);
  assert.equal(verifiedStartOk.lifecycle_gate?.has_start_function, true);

  const wrongStartIndex = verifyWasmModuleLeaf(TWO_FUNC_START_MODULE, {
    profile: WASM32_LEAF_PROFILE,
    lifecyclePolicy: { verified_start_func_index: 1 },
  });
  assert.equal(wrongStartIndex.ok, false, "mismatched verified_start_func_index must fail closed");
  assert.equal(wrongStartIndex.code, "wasm-unverified-start-function");

  // 4. requireReadOnlyMemory1 fails closed on a module without read-only memory #1.
  const noMem1 = verifyWasmModuleLeaf(PURE_LEAF_MODULE, {
    profile: WASM32_LEAF_PROFILE,
    requireReadOnlyMemory1: true,
  });
  assert.equal(noMem1.ok, false, "requireReadOnlyMemory1 must fail closed when memory #1 is absent");
  assert.match(noMem1.code, /^wasm-rodata-mem1-/);

  // 5. Enabling BOTH lifecyclePolicy and requireReadOnlyMemory1 on a valid 2-memory module
  //    (mem #0 mutable, mem #1 store-free read-only with max <= 4 pages) MUST succeed together!
  const TWO_MEM_RODATA_MODULE: readonly number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    // Type section: (i32) -> (i32)
    0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
    // Function section: func 0 -> type 0
    0x03, 0x02, 0x01, 0x00,
    // Memory section: 2 memories — mem #0 [1..1], mem #1 [1..1] (read-only table memory, not exported)
    0x05, 0x07, 0x02, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    // Export section: export "id" -> func 0, export "memory" -> mem 0
    0x07, 0x0f, 0x02, 0x02, 0x69, 0x64, 0x00, 0x00, 0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
    // Code section: local.get 0; end
    0x0a, 0x06, 0x01, 0x04, 0x00, 0x20, 0x00, 0x0b,
  ];
  const twoMemProfile = {
    ...WASM32_LEAF_PROFILE,
    memory: { ...WASM32_LEAF_PROFILE.memory, maxMemories: 2 },
  };
  const bothOk = verifyWasmModuleLeaf(TWO_MEM_RODATA_MODULE, {
    profile: twoMemProfile,
    lifecyclePolicy: { multi_call_required: true, store_invariant_witnessed: true },
    requireReadOnlyMemory1: true,
  });
  assert.equal(bothOk.ok, true, `expected both lifecyclePolicy + requireReadOnlyMemory1 to succeed: ${bothOk.message}`);
  assert.equal(bothOk.lifecycle_gate?.memory_count, 2);
  assert.equal(bothOk.rodata_memory1?.mem1MaxPages, 1);

  // 6. Caller-authorized `allowUnboundedMemory: true` MUST be forwarded into lifecycle revalidation
  //    so a memory without an explicit max limit is not falsely rejected by `lifecyclePolicy`.
  const UNBOUNDED_MEM_MODULE: readonly number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
    0x03, 0x02, 0x01, 0x00,
    // Memory section: 1 memory with flags=0x00 (no max), min=1 page
    0x05, 0x03, 0x01, 0x00, 0x01,
    0x07, 0x0f, 0x02, 0x02, 0x69, 0x64, 0x00, 0x00, 0x06, 0x6d, 0x65, 0x6d, 0x6f, 0x72, 0x79, 0x02, 0x00,
    0x0a, 0x06, 0x01, 0x04, 0x00, 0x20, 0x00, 0x0b,
  ];
  const unboundedOk = verifyWasmModuleLeaf(UNBOUNDED_MEM_MODULE, {
    profile: WASM32_LEAF_PROFILE,
    allowUnboundedMemory: true,
    lifecyclePolicy: { multi_call_required: true, store_invariant_witnessed: true },
  });
  assert.equal(
    unboundedOk.ok,
    true,
    `expected allowUnboundedMemory + lifecyclePolicy to succeed: ${unboundedOk.message}`,
  );
  assert.equal(unboundedOk.lifecycle_gate?.memory_count, 1);

  // 7. Negative: lifecyclePolicy with partial funcSelector (verifying only 1 of 2 functions) MUST fail closed.
  const TWO_FUNC_NO_START: readonly number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
    0x03, 0x03, 0x02, 0x00, 0x00,
    0x07, 0x09, 0x02, 0x01, 0x61, 0x00, 0x00, 0x01, 0x62, 0x00, 0x01,
    0x0a, 0x07, 0x02, 0x02, 0x00, 0x0b, 0x02, 0x00, 0x0b,
  ];
  const partialRes = verifyWasmModuleLeaf(TWO_FUNC_NO_START, {
    profile: WASM32_LEAF_PROFILE,
    funcSelector: "a",
    lifecyclePolicy: {},
  });
  assert.equal(partialRes.ok, false, "partial funcSelector with lifecyclePolicy must fail closed");
  assert.equal(partialRes.code, "wasm-lifecycle-partial-verification");

  // 8. Negative: start targeting an imported host function MUST fail closed even with verified_start_func_index: 0.
  const IMPORTED_START_MODULE: readonly number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
    0x02, 0x0a, 0x01, 0x03, 0x65, 0x6e, 0x76, 0x02, 0x63, 0x62, 0x00, 0x00,
    0x08, 0x01, 0x00, // start -> imported func 0
  ];
  const importedStartRes = evaluateWasmLifecycleGate(IMPORTED_START_MODULE, {
    verified_start_func_index: 0,
    non_reentrant_imports: [{ module: "env", name: "cb" }],
  });
  assert.equal(importedStartRes.ok, false, "imported host function as start must fail closed");
  assert.ok(importedStartRes.violations.some((v) => v.code === "wasm-unverified-start-function"));

  // 9. Negative: verifyWasmReadOnlyMemory1 refuses duplicate code sections and unknown 0xfe atomic sub-opcodes.
  const dupCodeModule: number[] = [...TWO_MEM_RODATA_MODULE, 0x0a, 0x06, 0x01, 0x04, 0x00, 0x20, 0x00, 0x0b];
  const dupCodeRes = verifyWasmReadOnlyMemory1(dupCodeModule);
  assert.equal(dupCodeRes.ok, false, "duplicate code section must fail closed");
  if (!dupCodeRes.ok) assert.equal(dupCodeRes.code, "wasm-duplicate-section");

  const unknownAtomicModule: readonly number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
    0x03, 0x02, 0x01, 0x00,
    0x05, 0x07, 0x02, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
    // Code: 0xfe 0x50 (unknown atomic sub-opcode)
    0x0a, 0x07, 0x01, 0x05, 0x00, 0xfe, 0x50, 0x00, 0x0b,
  ];
  const unknownAtomicRes = verifyWasmReadOnlyMemory1(unknownAtomicModule);
  assert.equal(unknownAtomicRes.ok, false, "unknown 0xfe atomic sub-opcode must fail closed");
  if (!unknownAtomicRes.ok) assert.equal(unknownAtomicRes.code, "wasm-rodata-unsupported-op");

  // 10. Negative & positive (patchMode security regression): patchMode MUST run BOTH whole-module
  //     lifecyclePolicy and requireReadOnlyMemory1 gates on its success path instead of returning early!
  const patchBadStart = verifyWasmModuleLeaf(TWO_FUNC_START_MODULE, {
    profile: WASM32_LEAF_PROFILE,
    patchMode: true,
    funcSelector: "f",
    lifecyclePolicy: {},
  });
  assert.equal(patchBadStart.ok, false, "patchMode with lifecyclePolicy must refuse unverified start function");
  assert.equal(patchBadStart.code, "wasm-unverified-start-function");

  const patchSkippedStart = verifyWasmModuleLeaf(TWO_FUNC_START_MODULE, {
    profile: WASM32_LEAF_PROFILE,
    patchMode: true,
    funcSelector: "f",
    lifecyclePolicy: { verified_start_func_index: 0 },
  });
  assert.equal(patchSkippedStart.ok, false, "patchMode verifying only func 1 must refuse unchecked start func 0");
  assert.equal(patchSkippedStart.code, "wasm-unverified-start-function");

  const patchBadGlobal = verifyWasmModuleLeaf(MODULE_WITH_MUTABLE_GLOBAL, {
    profile: WASM32_LEAF_PROFILE,
    patchMode: true,
    funcSelector: "f",
    lifecyclePolicy: { multi_call_required: true },
  });
  assert.equal(patchBadGlobal.ok, false, "patchMode with lifecyclePolicy must refuse unwitnessed mutable global");
  assert.equal(patchBadGlobal.code, "wasm-multicall-store-invariant-unproved");

  const patchNoMem1 = verifyWasmModuleLeaf(PURE_LEAF_MODULE, {
    profile: WASM32_LEAF_PROFILE,
    patchMode: true,
    funcSelector: "id",
    requireReadOnlyMemory1: true,
  });
  assert.equal(patchNoMem1.ok, false, "patchMode with requireReadOnlyMemory1 must refuse module lacking memory #1");
  assert.equal(patchNoMem1.code, "wasm-rodata-mem1-missing");

  const patchBothOk = verifyWasmModuleLeaf(TWO_MEM_RODATA_MODULE, {
    profile: twoMemProfile,
    patchMode: true,
    funcSelector: "id",
    lifecyclePolicy: { multi_call_required: true, store_invariant_witnessed: true },
    requireReadOnlyMemory1: true,
  });
  assert.equal(patchBothOk.ok, true, `patchMode with valid lifecycle + rodata mem1 must pass: ${patchBothOk.message}`);
  assert.equal(patchBothOk.lifecycle_gate?.memory_count, 2);
  assert.equal(patchBothOk.rodata_memory1?.mem1MaxPages, 1);
});
