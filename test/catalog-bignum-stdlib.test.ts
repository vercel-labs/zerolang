import assert from "node:assert/strict";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";
import { resolveCatalogRef } from "./harness.ts";

const BIGNUM_RAT_BUNDLES = [
  "rat/cmp_u32@0.0.0",
  "rat/dec_pow10_u32@0.0.0",
  "rat/dec_scale_valid@0.0.0",
  "rat/is_proper@0.0.0",
  "rat/is_unit_frac@0.0.0",
  "rat/is_valid_denom@0.0.0",
  "rat/dec_round_half_even_u64@0.0.0",
  "rat/dec_round_half_up_u64@0.0.0",
  "rat/dec_round_half_down_u64@0.0.0",
  "rat/bigfloat_exp_add@0.0.0",
  "rat/limb_adc_u64@0.0.0",
  "rat/limb_sbb_u64@0.0.0",
  "rat/limb_mac_u32@0.0.0",
  "rat/dec_pow10_u64@0.0.0",
  "rat/dec_rescale_ok@0.0.0",
  "rat/rat_norm_sign@0.0.0",
  "rat/bigint_is_zero@0.0.0",
  "rat/bigint_cmp@0.0.0",
  "rat/bigint_add@0.0.0",
  "rat/bigint_sub@0.0.0",
  "rat/bigint_shl1@0.0.0",
  "rat/bigint_shr1@0.0.0",
  "rat/bigint_bitlen@0.0.0",
  "rat/bigint_mul_u8@0.0.0",
] as const;

const ARCH_SUFFIXES = ["", "-arm64", "-wasm"] as const;

test("all 24 bignum/decimal/rational bundles validate and verify across x86_64, arm64, and wasm32", () => {
  const allRefs: string[] = [];
  for (const rel of BIGNUM_RAT_BUNDLES) {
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
