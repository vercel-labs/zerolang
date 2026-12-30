import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const STR_STDLIB_BUNDLES = [
  "str/ascii_eq_ci@0.0.0",
  "str/ascii_eq_nocase@0.0.0",
  "str/ascii_is_alnum@0.0.0",
  "str/ascii_is_alpha@0.0.0",
  "str/ascii_is_digit@0.0.0",
  "str/ascii_is_ident@0.0.0",
  "str/ascii_is_lower@0.0.0",
  "str/ascii_is_print@0.0.0",
  "str/ascii_is_space@0.0.0",
  "str/ascii_is_upper@0.0.0",
  "str/ascii_is_xdigit@0.0.0",
  "str/ascii_lcp_len@0.0.0",
  "str/ascii_lower@0.0.0",
  "str/ascii_lower_inplace@0.0.0",
  "str/ascii_to_lower@0.0.0",
  "str/ascii_to_upper@0.0.0",
  "str/ascii_trim_left@0.0.0",
  "str/ascii_trim_right@0.0.0",
  "str/ascii_upper@0.0.0",
  "str/ascii_upper_inplace@0.0.0",
  "str/split_byte@0.0.0",
] as const;

const ARCH_SUFFIXES = ["", "-arm64", "-wasm"] as const;

test("all 21 string stdlib bundles validate and verify across x86_64, arm64, and wasm32", () => {
  const allRefs: string[] = [];
  for (const rel of STR_STDLIB_BUNDLES) {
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
