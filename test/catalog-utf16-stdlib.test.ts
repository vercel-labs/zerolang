import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const UTF16_STDLIB_ROUTINES = [
  "bom_kind",
  "decode_first_be",
  "decode_first_le",
  "decode_surrogate_pair",
  "encode_scalar_be",
  "encode_scalar_le",
  "encode_surrogate_pair",
  "is_bmp",
  "is_high_surrogate",
  "is_low_surrogate",
  "is_noncharacter",
  "is_private_use",
  "is_punycode_ace_label",
  "is_surrogate",
  "is_unicode_control",
  "is_unicode_whitespace",
  "is_valid_scalar",
  "punycode_digit_decode",
  "punycode_digit_encode",
  "units_for_scalar",
] as const;

test("all 20 catalog/utf16 routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of UTF16_STDLIB_ROUTINES) {
    for (const prefix of ["utf16", "utf16-arm64", "utf16-wasm"] as const) {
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

test("all 20 catalog/utf16 native x86_64 and arm64 bundles pass xplat-qualify", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of UTF16_STDLIB_ROUTINES) {
    assert.equal(qualIds.has(`utf16/${name}`), true, `utf16/${name} must be qualified`);
    assert.equal(qualIds.has(`utf16-arm64/${name}`), true, `utf16-arm64/${name} must be qualified`);
  }
});
