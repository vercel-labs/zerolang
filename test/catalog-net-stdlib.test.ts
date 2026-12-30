import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const NET_STDLIB_BUNDLES = [
  "net/ipv4_cidr_mask@0.0.0",
  "net/ipv4_fmt@0.0.0",
  "net/ipv4_in_cidr@0.0.0",
  "net/ipv4_is_cgnat@0.0.0",
  "net/ipv4_is_link_local@0.0.0",
  "net/ipv4_is_loopback@0.0.0",
  "net/ipv4_is_multicast@0.0.0",
  "net/ipv4_is_private@0.0.0",
  "net/ipv4_parse@0.0.0",
  "net/ipv6_fmt_full@0.0.0",
  "net/ipv6_fmt_hextet@0.0.0",
  "net/ipv6_parse_full@0.0.0",
  "net/ipv6_parse_hextet@0.0.0",
  "net/mac_valid@0.0.0",
] as const;

const ARCH_SUFFIXES = ["", "-arm64", "-wasm"] as const;

test("all 14 networking stdlib bundles validate and verify across x86_64, arm64, and wasm32", () => {
  const allRefs: string[] = [];
  for (const rel of NET_STDLIB_BUNDLES) {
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
