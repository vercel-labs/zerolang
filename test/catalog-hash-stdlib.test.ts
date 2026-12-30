import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const HASH_STDLIB_BUNDLES = [
  "hash/adler32_zlib@0.0.0",
  "hash/crc32_ieee@0.0.0",
  "hash/crc32c@0.0.0",
  "hash/djb2_64@0.0.0",
  "hash/fletcher16@0.0.0",
  "hash/fletcher32_u8@0.0.0",
  "hash/fnv1_64@0.0.0",
  "hash/fnv1a_32@0.0.0",
  "hash/fnv1a_64@0.0.0",
  "hash/jenkins_oaat@0.0.0",
  "hash/murmur3_fmix32@0.0.0",
  "hash/murmur3_fmix64@0.0.0",
  "hash/sdbm_64@0.0.0",
  "hash/siphash_finalize@0.0.0",
  "hash/siphash_init@0.0.0",
  "hash/siphash_step_a@0.0.0",
  "hash/siphash_step_b@0.0.0",
  "hash/splitmix64_mix@0.0.0",
  "hash/xxh32_avalanche@0.0.0",
  "hash/xxh64_avalanche@0.0.0",
] as const;

const ARCH_SUFFIXES = ["", "-arm64", "-wasm"] as const;

test("all 20 hash bundles validate and verify across x86_64, arm64, and wasm32", () => {
  const allRefs: string[] = [];
  for (const rel of HASH_STDLIB_BUNDLES) {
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
