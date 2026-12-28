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

  // Valid Wasm 2.0 module exceeding validator control-depth cap (1025 nested `block ... end`)
  // MUST be classified as `validator_limit_inconclusive` (NEVER `spec_invalid_refused`) and fail `ok`.
  const depth = 1025;
  const bodyBytes: number[] = [0x00]; // 0 local groups
  for (let i = 0; i < depth; i++) bodyBytes.push(0x02, 0x40); // block (void)
  for (let i = 0; i < depth + 1; i++) bodyBytes.push(0x0b); // end * (depth + 1)
  const encodeUleb = (n: number): number[] => {
    const out: number[] = [];
    let v = n;
    do {
      let b = v & 0x7f;
      v >>>= 7;
      if (v !== 0) b |= 0x80;
      out.push(b);
    } while (v !== 0);
    return out;
  };
  const bodyLenLeb = encodeUleb(bodyBytes.length);
  const codeSectionPayload = [0x01, ...bodyLenLeb, ...bodyBytes];
  const deepValidModule: number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
    0x03, 0x02, 0x01, 0x00,
    0x07, 0x05, 0x01, 0x01, 0x64, 0x00, 0x00,
    0x0a, ...encodeUleb(codeSectionPayload.length), ...codeSectionPayload,
  ];
  const deepEntry = classifyWasmConformanceVector({ id: "valid-deep-blocks", bytes: deepValidModule });
  assert.equal(deepEntry.bucket, "validator_limit_inconclusive");
  assert.equal(deepEntry.spec_code, "wasm-control-depth");

  const deepReport = runWasmConformancePartition([{ id: "valid-deep-blocks", bytes: deepValidModule }]);
  assert.equal(deepReport.ok, false);
  assert.equal(deepReport.counts.spec_invalid_refused, 0);
  assert.equal(deepReport.counts.validator_limit_inconclusive, 1);

  // Valid Wasm 2.0 module exceeding 1 MiB (`module-too-large`) MUST enter `validator_limit_inconclusive`
  // and fail `ok` (NEVER `spec_invalid_refused` — `#discussion_r5067012746`).
  const bigPayloadLen = 1024 * 1024 + 16;
  // Custom section id=0, name="pad" (len 3), followed by zero bytes
  const customSectionLen = 1 + 3 + bigPayloadLen;
  const bigModule: number[] = [
    0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
    0x00, ...encodeUleb(customSectionLen), 0x03, 0x70, 0x61, 0x64,
    ...new Array<number>(bigPayloadLen).fill(0),
  ];
  const bigEntry = classifyWasmConformanceVector({ id: "valid-over-1mib", bytes: bigModule });
  assert.equal(bigEntry.spec_code, "module-too-large");
  assert.equal(bigEntry.bucket, "validator_limit_inconclusive");

  const bigReport = runWasmConformancePartition([{ id: "valid-over-1mib", bytes: bigModule }]);
  assert.equal(bigReport.ok, false);
  assert.equal(bigReport.counts.spec_invalid_refused, 0);
  assert.equal(bigReport.counts.validator_limit_inconclusive, 1);
});
