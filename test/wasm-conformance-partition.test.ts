import assert from "node:assert/strict";
import { test } from "node:test";

import {
  classifyWasmConformanceVector,
  runWasmConformancePartition,
  type WasmConformanceVector,
} from "../src/wasm/conformance-partition.ts";

// Minimal valid Wasm 2.0 module exporting `id(i32) -> i32 { local.get 0 }` (leaf-accepted).
const VALID_LEAF_I32_ID: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  // Type section: 1 type (i32) -> i32
  0x01, 0x06, 0x01, 0x60, 0x01, 0x7f, 0x01, 0x7f,
  // Function section: func 0 has type 0
  0x03, 0x02, 0x01, 0x00,
  // Export section: export "id" -> func 0
  0x07, 0x06, 0x01, 0x02, 0x69, 0x64, 0x00, 0x00,
  // Code section: 1 body: 0 locals, local.get 0, end
  0x0a, 0x06, 0x01, 0x04, 0x00, 0x20, 0x00, 0x0b,
];

// Valid Wasm 2.0 module with an infinite unguarded loop `(loop br 0 end)` -> spec-valid, profile-refused.
const VALID_SPEC_INFINITE_LOOP: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  // Type section: 1 type () -> ()
  0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
  // Function section: func 0 has type 0
  0x03, 0x02, 0x01, 0x00,
  // Export section: export "spin" -> func 0
  0x07, 0x08, 0x01, 0x04, 0x73, 0x70, 0x69, 0x6e, 0x00, 0x00,
  // Code section: loop (void), br 0, end, end
  0x0a, 0x09, 0x01, 0x07, 0x00, 0x03, 0x40, 0x0c, 0x00, 0x0b, 0x0b,
];

// Invalid Wasm binary: bad magic bytes.
const INVALID_MAGIC: readonly number[] = [0x00, 0x61, 0x73, 0x00, 0x01, 0x00, 0x00, 0x00];

// Invalid Wasm binary: type mismatch (func returns i32, body pushes i64.const 0).
const INVALID_TYPE_MISMATCH: readonly number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x05, 0x01, 0x60, 0x00, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x07, 0x05, 0x01, 0x01, 0x66, 0x00, 0x00,
  0x0a, 0x06, 0x01, 0x04, 0x00, 0x42, 0x00, 0x0b,
];

test("runWasmConformancePartition separates spec-valid accepted, spec-valid profile-refused, and spec-invalid modules", () => {
  const vectors: WasmConformanceVector[] = [
    { id: "valid-i32-id", bytes: VALID_LEAF_I32_ID, expected_bucket: "spec_valid_profile_accepted" },
    { id: "valid-unguarded-loop", bytes: VALID_SPEC_INFINITE_LOOP, expected_bucket: "spec_valid_profile_refused" },
    { id: "invalid-magic", bytes: INVALID_MAGIC, expected_bucket: "spec_invalid_refused" },
    { id: "invalid-type-mismatch", bytes: INVALID_TYPE_MISMATCH, expected_bucket: "spec_invalid_refused" },
  ];
  const report = runWasmConformancePartition(vectors);
  assert.equal(report.ok, true, JSON.stringify(report.mismatches));
  assert.equal(report.counts.spec_valid_profile_accepted, 1);
  assert.equal(report.counts.spec_valid_profile_refused, 1);
  assert.equal(report.counts.spec_invalid_refused, 2);
  assert.equal(report.counts.soundness_violation_invalid_accepted, 0);
});

test("runWasmConformancePartition negative control flags misclassified bucket expectations", () => {
  const wrongExpectation = runWasmConformancePartition([
    { id: "loop-mislabelled-invalid", bytes: VALID_SPEC_INFINITE_LOOP, expected_bucket: "spec_invalid_refused" },
  ]);
  assert.equal(wrongExpectation.ok, false);
  assert.equal(wrongExpectation.mismatches.length, 1);

  const single = classifyWasmConformanceVector({ id: "bad-magic", bytes: INVALID_MAGIC });
  assert.equal(single.bucket, "spec_invalid_refused");
  assert.equal(single.spec_valid, false);
  assert.equal(single.profile_accepted, false);
});
