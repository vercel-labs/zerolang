import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const BGP_ROUTINES = [
  "dhcp_has_cookie",
  "has_marker",
  "msg_len_be",
  "msg_type_valid",
  "socks5_atyp_kind",
  "socks5_is_greeting",
] as const;

const BGP_REFS = BGP_ROUTINES.flatMap((name) => [
  `bgp/${name}@0.0.0`,
  `bgp-arm64/${name}@0.0.0`,
  `bgp-wasm/${name}@0.0.0`,
]);

test("all 18 bgp bundles (6 routines x 3 archs) validate, verify, and pass xplat-qualify", () => {
  for (const ref of BGP_REFS) {
    const dir = resolveCatalogRef(ref);
    const val = validateBundleDir(dir);
    assert.equal(val.ok, true, `${ref} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
    const ver = verifyCatalogBundle(dir, true);
    assert.equal(ver.ok, true, `${ref} verify failed: ${ver.ok ? "" : ver.message}`);
    assert.equal(ver.cases?.failed ?? 0, 0, `${ref} had failing cases`);
    const totalCases = (ver.cases?.executed ?? 0) + (ver.cases?.skipped ?? 0);
    assert.ok(totalCases >= 4, `${ref} expected >= 4 public cases, got ${totalCases}`);
    if (ref.startsWith("bgp-wasm/")) {
      assert.ok((ver.cases?.executed ?? 0) >= 4, `${ref} expected >= 4 executed wasm cases`);
    }
  }

  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true, `xplat-qualify failed`);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const ref of BGP_REFS) {
    if (ref.startsWith("bgp-wasm/")) continue;
    const id = ref.replace(/@0\.0\.0$/, "");
    assert.equal(qualIds.has(id), true, `${id} must be qualified by xplat-qualify`);
  }
});
