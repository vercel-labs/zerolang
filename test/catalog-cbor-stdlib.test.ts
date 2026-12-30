import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const CBOR_STDLIB_ROUTINES = [
  "addl_info",
  "arg_addl_info",
  "arg_encoded_len",
  "arg_extra_bytes",
  "decode_bool",
  "decode_head_u32",
  "encode_bool",
  "encode_head_u64",
  "encode_null",
  "head_len",
  "is_break",
  "is_canonical_head",
  "is_float_head",
  "is_indef_start",
  "major_type",
  "make_initial_byte",
  "simple_value_kind",
  "tag_is_standard",
] as const;

test("all 18 catalog/cbor routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of CBOR_STDLIB_ROUTINES) {
    for (const prefix of ["cbor", "cbor-arm64", "cbor-wasm"] as const) {
      const ref = `${prefix}/${name}@0.0.0`;
      const dir = resolveCatalogRef(ref);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${ref} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${ref} verify failed: ${ver.ok ? "" : ver.message}`);
      assert.equal(ver.cases?.failed ?? 0, 0, `${ref} had failing cases`);
      const totalCases = (ver.cases?.executed ?? 0) + (ver.cases?.skipped ?? 0);
      assert.ok(totalCases >= 4, `${ref} expected >= 4 public cases`);
      if (prefix.endsWith("-wasm")) {
        assert.ok((ver.cases?.executed ?? 0) >= 4, `${ref} expected >= 4 executed wasm cases`);
      }
    }
  }
});

test("all 18 catalog/cbor native x86_64 and arm64 bundles pass xplat-qualify", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of CBOR_STDLIB_ROUTINES) {
    assert.equal(qualIds.has(`cbor/${name}`), true, `cbor/${name} must be qualified`);
    assert.equal(qualIds.has(`cbor-arm64/${name}`), true, `cbor-arm64/${name} must be qualified`);
  }
});
