import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const COSE_STDLIB_ROUTINES = [
  "age_has_header",
  "age_is_mac_prefix",
  "age_is_stanza_prefix",
  "curve_coord_bytes",
  "curve_is_ec2",
  "curve_is_okp",
  "curve_valid",
  "hdr_label_is_std",
  "key_op_valid",
  "kty_valid",
  "pgp_is_new_format",
  "pgp_is_pkt_hdr",
  "pgp_new_len_bytes",
  "pgp_old_len_bytes",
  "pgp_pkt_tag",
  "tag_is_multi_recip",
  "tag_is_single_recip",
  "tag_kind",
] as const;

const COSE_STDLIB_REFS = COSE_STDLIB_ROUTINES.flatMap((name) => [
  `cose/${name}@0.0.0`,
  `cose-arm64/${name}@0.0.0`,
  `cose-wasm/${name}@0.0.0`,
]);

test("all 54 cose stdlib bundles (18 routines x 3 archs) validate, verify, and pass xplat-qualify", () => {
  for (const ref of COSE_STDLIB_REFS) {
    const dir = resolveCatalogRef(ref);
    const val = validateBundleDir(dir);
    assert.equal(val.ok, true, `${ref} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
    const ver = verifyCatalogBundle(dir, true);
    assert.equal(ver.ok, true, `${ref} verify failed: ${ver.ok ? "" : ver.message}`);
    assert.equal(ver.cases?.failed ?? 0, 0, `${ref} had failing cases`);
    const totalCases = (ver.cases?.executed ?? 0) + (ver.cases?.skipped ?? 0);
    assert.ok(totalCases >= 4, `${ref} expected >= 4 public cases, got ${totalCases}`);
    if (ref.startsWith("cose-wasm/")) {
      assert.ok((ver.cases?.executed ?? 0) >= 4, `${ref} expected >= 4 executed wasm cases`);
    }
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `xplat-qualify failed: ${JSON.stringify(qual.entries.filter((e) => e.status !== "qualified").slice(0, 5))}`);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const ref of COSE_STDLIB_REFS) {
    if (ref.startsWith("cose-wasm/")) continue;
    const id = ref.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});
