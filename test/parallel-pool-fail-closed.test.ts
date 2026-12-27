import assert from "node:assert/strict";
import { test } from "node:test";

import {
  parseAuthoredRangeWorkerOutput,
  type ParallelAuthoredRangeInput,
} from "../src/verify/parallel-pool.ts";

const BUCKET: readonly ParallelAuthoredRangeInput[] = [
  { rangeId: "r0", fileOffset: 0, usedLength: 16, codeVa: 0x401000, allowedSyscalls: null },
  { rangeId: "r1", fileOffset: 16, usedLength: 32, codeVa: 0x401010, allowedSyscalls: null },
];

test("parseAuthoredRangeWorkerOutput accepts exact valid worker output and rejects malformed, cross-bucket, duplicate, or length-mismatched payloads", () => {
  const good = JSON.stringify({
    ok: true,
    results: [
      { rangeId: "r0", ok: true, code: "ok", offset: null, message: "ok", bytes: 16 },
      { rangeId: "r1", ok: true, code: "ok", offset: null, message: "ok", bytes: 32 },
    ],
  });
  const okRes = parseAuthoredRangeWorkerOutput(good, BUCKET);
  assert.equal(okRes.ok, true);
  if (okRes.ok) {
    assert.equal(okRes.outcomes.size, 2);
  }

  // 1. Malformed JSON -> fail closed.
  const badJson = parseAuthoredRangeWorkerOutput("{not-json", BUCKET);
  assert.equal(badJson.ok, false);

  // 2. Worker reported ok: false -> fail closed.
  const errRoot = parseAuthoredRangeWorkerOutput(JSON.stringify({ ok: false, results: [] }), BUCKET);
  assert.equal(errRoot.ok, false);

  // 3. Cross-bucket forged rangeId ("r99" not assigned to this worker) -> MUST fail closed!
  const crossBucket = parseAuthoredRangeWorkerOutput(
    JSON.stringify({
      ok: true,
      results: [
        { rangeId: "r0", ok: true, code: "ok", offset: null, message: "ok", bytes: 16 },
        { rangeId: "r99", ok: true, code: "ok", offset: null, message: "ok", bytes: 32 },
      ],
    }),
    BUCKET,
  );
  assert.equal(crossBucket.ok, false);
  if (!crossBucket.ok) assert.equal(crossBucket.fallbackReason, "worker-unexpected-range");

  // 4. Duplicate rangeId overwriting earlier result -> MUST fail closed!
  const dup = parseAuthoredRangeWorkerOutput(
    JSON.stringify({
      ok: true,
      results: [
        { rangeId: "r0", ok: true, code: "ok", offset: null, message: "ok", bytes: 16 },
        { rangeId: "r0", ok: true, code: "ok", offset: null, message: "ok", bytes: 16 },
      ],
    }),
    BUCKET,
  );
  assert.equal(dup.ok, false);
  if (!dup.ok) assert.equal(dup.fallbackReason, "worker-duplicate-range");

  // 5. Byte-count mismatch (worker claims 0 bytes verified for 16-byte range) -> MUST fail closed!
  const badBytes = parseAuthoredRangeWorkerOutput(
    JSON.stringify({
      ok: true,
      results: [
        { rangeId: "r0", ok: true, code: "ok", offset: null, message: "ok", bytes: 0 },
        { rangeId: "r1", ok: true, code: "ok", offset: null, message: "ok", bytes: 32 },
      ],
    }),
    BUCKET,
  );
  assert.equal(badBytes.ok, false);
  if (!badBytes.ok) assert.equal(badBytes.fallbackReason, "worker-bytes-mismatch");

  // 6. Missing range from worker bucket -> MUST fail closed!
  const missing = parseAuthoredRangeWorkerOutput(
    JSON.stringify({
      ok: true,
      results: [{ rangeId: "r0", ok: true, code: "ok", offset: null, message: "ok", bytes: 16 }],
    }),
    BUCKET,
  );
  assert.equal(missing.ok, false);
  if (!missing.ok) assert.equal(missing.fallbackReason, "worker-missing-range");

  // 7. Refusal item triggers sequential replay fallback.
  const refused = parseAuthoredRangeWorkerOutput(
    JSON.stringify({
      ok: true,
      results: [
        { rangeId: "r0", ok: false, code: "verify-failed", offset: 4, message: "bad", bytes: 16 },
        { rangeId: "r1", ok: true, code: "ok", offset: null, message: "ok", bytes: 32 },
      ],
    }),
    BUCKET,
  );
  assert.equal(refused.ok, false);
  if (!refused.ok) assert.equal(refused.fallbackReason, "refusal-replay-sequential");
});
