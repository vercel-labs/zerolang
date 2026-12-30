import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const PB_STDLIB_BUNDLES = [
  "pb/bool_varint_valid@0.0.0",
  "pb/fixed32_read@0.0.0",
  "pb/len_delim_total@0.0.0",
  "pb/sint32_zigzag_dec@0.0.0",
  "pb/sint32_zigzag_enc@0.0.0",
  "pb/tag_encode_size@0.0.0",
  "pb/tag_field_num@0.0.0",
  "pb/tag_is_valid@0.0.0",
  "pb/tag_make@0.0.0",
  "pb/tag_parse_u32@0.0.0",
  "pb/tag_wire_type@0.0.0",
  "pb/varint_decode_u32@0.0.0",
  "pb/varint_encode_size_u32@0.0.0",
  "pb/varint_encode_size_u64@0.0.0",
  "pb/varint_encode_u32@0.0.0",
  "pb/varint_len@0.0.0",
  "pb/varint_len_u32@0.0.0",
  "pb/wire_fixed_size@0.0.0",
] as const;

const ARCH_SUFFIXES = ["", "-arm64", "-wasm"] as const;

test("all 18 Protocol Buffers wire-format bundles validate and verify across x86_64, arm64, and wasm32", () => {
  const allRefs: string[] = [];
  for (const rel of PB_STDLIB_BUNDLES) {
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
