import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const DER_STDLIB_BUNDLES = [
  "der/bit_string_valid@0.0.0",
  "der/bool_parse@0.0.0",
  "der/gentime_valid@0.0.0",
  "der/integer_canonical@0.0.0",
  "der/is_universal_string@0.0.0",
  "der/len_byte_count@0.0.0",
  "der/len_encode_size@0.0.0",
  "der/len_parse@0.0.0",
  "der/len_write@0.0.0",
  "der/null_check@0.0.0",
  "der/oid_arc_len@0.0.0",
  "der/oid_first_arc@0.0.0",
  "der/tag_class@0.0.0",
  "der/tag_is_constructed@0.0.0",
  "der/tag_number@0.0.0",
  "der/tlv_header_len@0.0.0",
  "der/tlv_total_len@0.0.0",
  "der/utctime_valid@0.0.0",
] as const;

const ARCH_SUFFIXES = ["", "-arm64", "-wasm"] as const;

test("all 18 ASN.1 DER / OID / X.509 bundles validate and verify across x86_64, arm64, and wasm32", () => {
  const allRefs: string[] = [];
  for (const rel of DER_STDLIB_BUNDLES) {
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
