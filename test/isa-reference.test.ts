import assert from "node:assert/strict";
import { test } from "node:test";

import {
  evaluateIsaReferenceCoverage,
  ISA_REFERENCE_TABLE,
  lookupIsaExtensionReference,
} from "../src/verify/isa-reference.ts";

test("evaluateIsaReferenceCoverage allows mechanized_certified on specification-grade extensions", () => {
  assert.ok(ISA_REFERENCE_TABLE.length >= 10);

  const x64Scalar = evaluateIsaReferenceCoverage("x86_64", ["base", "sse2", "avx2", "bmi"]);
  assert.equal(x64Scalar.mechanized_certified_allowed, true);
  assert.equal(x64Scalar.kernel_checked_allowed, true);
  assert.deepEqual(x64Scalar.premises, []);
  assert.deepEqual(x64Scalar.blocking_reasons, []);

  const arm64 = evaluateIsaReferenceCoverage("aarch64", ["base", "neon", "lse", "pauth_bti", "crc32", "aes", "pmull", "sha1", "sha256"]);
  assert.equal(arm64.mechanized_certified_allowed, true);
  assert.deepEqual(arm64.premises, []);

  const wasm = evaluateIsaReferenceCoverage("wasm32", ["core", "simd128"]);
  assert.equal(wasm.mechanized_certified_allowed, true);
  assert.deepEqual(wasm.premises, []);
});

test("evaluateIsaReferenceCoverage negative controls block mechanized_certified on AVX-512 sampled preprint and unknown/blank extensions", () => {
  const avx512 = evaluateIsaReferenceCoverage("x86_64", ["base", "AVX512"]);
  assert.equal(avx512.mechanized_certified_allowed, false);
  assert.equal(avx512.kernel_checked_allowed, true);
  assert.deepEqual(avx512.premises, ["isa_reference_sampled:avx512"]);
  assert.ok(avx512.blocking_reasons.some((r) => r.includes("arxiv-2611.40606")));

  const unknown = evaluateIsaReferenceCoverage("x86_64", ["base", "amx_tile"]);
  assert.equal(unknown.mechanized_certified_allowed, false);
  assert.equal(unknown.kernel_checked_allowed, false);
  assert.deepEqual(unknown.premises, ["isa_reference_unmodeled:amx_tile"]);
  assert.equal(lookupIsaExtensionReference("x86_64", "amx_tile").grade, "unmodeled");

  const empty = evaluateIsaReferenceCoverage("x86_64", []);
  assert.equal(empty.mechanized_certified_allowed, false);
  assert.equal(empty.kernel_checked_allowed, false);
  assert.ok(empty.blocking_reasons.includes("no-extensions-declared"));

  const blankEntry = evaluateIsaReferenceCoverage("x86_64", ["base", "   "]);
  assert.equal(blankEntry.mechanized_certified_allowed, false);
  assert.equal(blankEntry.kernel_checked_allowed, false);
});
