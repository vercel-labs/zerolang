import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const MPACK_STDLIB_ROUTINES = [
  "decode_bool",
  "decode_fixint",
  "encode_bool",
  "encode_nil",
  "ext_header_len",
  "fixarray_len",
  "fixext_payload_len",
  "fixmap_len",
  "fixstr_len",
  "fixstr_total_len",
  "head_extra_bytes",
  "int_encoded_len",
  "is_fixint",
  "is_nil",
  "is_valid_format",
  "kind_of",
  "str_head_len",
  "uint_encoded_len",
] as const;

test("all 18 catalog/mpack routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of MPACK_STDLIB_ROUTINES) {
    for (const prefix of ["mpack", "mpack-arm64", "mpack-wasm"] as const) {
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

test("all 18 catalog/mpack native x86_64 and arm64 bundles pass xplat-qualify", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of MPACK_STDLIB_ROUTINES) {
    assert.equal(qualIds.has(`mpack/${name}`), true, `mpack/${name} must be qualified`);
    assert.equal(qualIds.has(`mpack-arm64/${name}`), true, `mpack-arm64/${name} must be qualified`);
  }
});
