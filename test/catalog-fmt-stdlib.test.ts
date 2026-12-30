import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const FMT_STDLIB_ROUTINES = [
  "ascii_escape_byte",
  "detect_int_radix",
  "digit_to_ascii",
  "f32_bits_classify",
  "f64_bits_classify",
  "hex_byte_pair",
  "i64_dec_len",
  "is_float_special",
  "parse_bool",
  "printf_flag_mask",
  "printf_spec_kind",
  "radix_digit_val",
  "u32_dec_len",
  "u32_hex_fixed8",
  "u64_bin_len",
  "u64_dec_len",
  "u64_hex_fixed16",
  "u64_hex_len",
  "u64_oct_len",
  "write_bool",
] as const;

test("all 20 catalog/fmt routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of FMT_STDLIB_ROUTINES) {
    for (const prefix of ["fmt", "fmt-arm64", "fmt-wasm"] as const) {
      const ref = `${prefix}/${name}@0.0.0`;
      const dir = resolveCatalogRef(ref);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${ref} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${ref} verify failed: ${ver.ok ? "" : ver.message}`);
      assert.equal(ver.cases?.failed ?? 0, 0, `${ref} had failing cases`);
      const totalCases = (ver.cases?.executed ?? 0) + (ver.cases?.skipped ?? 0);
      assert.ok(totalCases >= 5, `${ref} expected >= 5 public cases`);
      if (prefix.endsWith("-wasm")) {
        assert.ok((ver.cases?.executed ?? 0) >= 5, `${ref} expected >= 5 executed wasm cases`);
      }
    }
  }
});

test("all 20 catalog/fmt native x86_64 and arm64 bundles pass xplat-qualify", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of FMT_STDLIB_ROUTINES) {
    assert.equal(qualIds.has(`fmt/${name}`), true, `fmt/${name} must be qualified`);
    assert.equal(qualIds.has(`fmt-arm64/${name}`), true, `fmt-arm64/${name} must be qualified`);
  }
});
