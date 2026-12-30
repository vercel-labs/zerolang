import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const ARCHIVE_BUNDLES = [
  "tar/is_ustar_magic@0.0.0",
  "tar/typeflag_kind@0.0.0",
  "tar/is_zero_block@0.0.0",
  "tar/octal_parse@0.0.0",
  "tar/header_checksum@0.0.0",
  "tar/padded_blocks@0.0.0",
  "tar/entry_next_off@0.0.0",
  "tar/base256_parse@0.0.0",
  "tar/format_classify@0.0.0",
  "tar/octal_format@0.0.0",
  "tar/pax_record_next@0.0.0",
  "tar/safe_path_check@0.0.0",
  "zip/is_local_sig@0.0.0",
  "zip/is_cd_sig@0.0.0",
  "zip/is_eocd_sig@0.0.0",
  "zip/method_kind@0.0.0",
  "zip/local_data_off@0.0.0",
  "zip/dos_time_valid@0.0.0",
  "zip/dos_date_valid@0.0.0",
  "zip/dos_datetime_pack@0.0.0",
  "zip/cd_entry_size@0.0.0",
  "zip/zip64_eocd_loc_parse@0.0.0",
  "zip/data_desc_size@0.0.0",
  "zip/bomb_ratio_ok@0.0.0",
  "zip/eocd_find@0.0.0",
  "zip/extra_field_find@0.0.0",
] as const;

const ARCH_SUFFIXES = ["", "-arm64", "-wasm"] as const;

test("all 26 archive (tar + zip) bundles validate and verify across x86_64, arm64, and wasm32", () => {
  const allRefs: string[] = [];
  for (const rel of ARCHIVE_BUNDLES) {
    const slash = rel.indexOf("/");
    const area = rel.slice(0, slash);
    const rest = rel.slice(slash + 1);
    for (const suffix of ARCH_SUFFIXES) {
      const ref = `${area}${suffix}/${rest}`;
      allRefs.push(ref);
      const dir = resolveCatalogRef(ref);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `${ref} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `${ref} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const ref of allRefs) {
    if (ref.includes("-wasm/")) continue;
    const id = ref.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});
