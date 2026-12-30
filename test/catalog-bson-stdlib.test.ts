import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const BSON_STDLIB_ROUTINES = [
  "avro_has_magic",
  "avro_zigzag_dec_u32",
  "avro_zigzag_enc_u32",
  "bin_subtype_is_uuid",
  "bin_subtype_valid",
  "capnp_list_elem_bits",
  "capnp_ptr_kind",
  "doc_has_valid_frame",
  "doc_len_le",
  "elem_fixed_len",
  "elem_is_container",
  "elem_is_deprecated",
  "elem_is_numeric",
  "elem_type_valid",
  "fb_has_ident",
  "fb_root_table_off",
  "oid_timestamp_be",
  "write_empty_doc",
] as const;

const BSON_STDLIB_REFS = BSON_STDLIB_ROUTINES.flatMap((name) => [
  `bson/${name}@0.0.0`,
  `bson-arm64/${name}@0.0.0`,
  `bson-wasm/${name}@0.0.0`,
]);

test("all 54 bson stdlib bundles (18 routines x 3 archs) validate, verify, and pass xplat-qualify", () => {
  for (const ref of BSON_STDLIB_REFS) {
    const dir = resolveCatalogRef(ref);
    const val = validateBundleDir(dir);
    assert.equal(val.ok, true, `${ref} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
    const ver = verifyCatalogBundle(dir, true);
    assert.equal(ver.ok, true, `${ref} verify failed: ${ver.ok ? "" : ver.message}`);
    assert.equal(ver.cases?.failed ?? 0, 0, `${ref} had failing cases`);
    const totalCases = (ver.cases?.executed ?? 0) + (ver.cases?.skipped ?? 0);
    assert.ok(totalCases >= 4, `${ref} expected >= 4 public cases, got ${totalCases}`);
    if (ref.startsWith("bson-wasm/")) {
      assert.ok((ver.cases?.executed ?? 0) >= 4, `${ref} expected >= 4 executed wasm cases`);
    }
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `xplat-qualify failed: ${JSON.stringify(qual.entries.filter((e) => e.status !== "qualified").slice(0, 5))}`);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const ref of BSON_STDLIB_REFS) {
    if (ref.startsWith("bson-wasm/")) continue;
    const id = ref.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});
