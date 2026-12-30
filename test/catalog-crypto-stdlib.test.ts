import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const CRYPTO_STDLIB_BUNDLES = [
  "crypto/chacha20_qr@0.0.0",
  "crypto/ct_eq_u64@0.0.0",
  "crypto/ct_gt_u64@0.0.0",
  "crypto/ct_is_zero@0.0.0",
  "crypto/ct_lt_u64@0.0.0",
  "crypto/ct_max_u64@0.0.0",
  "crypto/ct_memeq@0.0.0",
  "crypto/ct_memzero@0.0.0",
  "crypto/ct_min_u64@0.0.0",
  "crypto/ct_select_u64@0.0.0",
  "crypto/ct_select_u8@0.0.0",
  "crypto/ct_swap_u64@0.0.0",
  "crypto/ct_xor_buf@0.0.0",
  "crypto/rotl32@0.0.0",
  "crypto/rotl64@0.0.0",
  "crypto/rotr64@0.0.0",
  "crypto/sha256_big_sigma0@0.0.0",
  "crypto/sha256_big_sigma1@0.0.0",
  "crypto/sha256_ch@0.0.0",
  "crypto/sha256_maj@0.0.0",
  "crypto/sha256_small_sigma0@0.0.0",
  "crypto/sha256_small_sigma1@0.0.0",
] as const;

const ARCH_SUFFIXES = ["", "-arm64", "-wasm"] as const;

test("all 22 crypto stdlib bundles validate and verify across x86_64, arm64, and wasm32", () => {
  const allRefs: string[] = [];
  for (const rel of CRYPTO_STDLIB_BUNDLES) {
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
