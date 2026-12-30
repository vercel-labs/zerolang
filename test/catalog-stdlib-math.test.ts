import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const MATH_ROUTINES = [
  "abs_diff_u64",
  "abs_i64_sat",
  "align_down_u64",
  "align_up_u64",
  "bit_extract_u64",
  "bit_reverse_u64",
  "clamp_i64",
  "gcd_u64",
  "ilog2_u64",
  "is_pow2_u64",
  "midpoint_u64",
  "next_pow2_u64",
  "popcnt_u64",
  "sat_add_i64",
  "sat_sub_i64",
  "u128_add",
  "u128_cmp",
  "u128_shl1",
  "u128_shr1",
  "u128_sub",
] as const;

const ARCHES = ["x86_64", "arm64", "wasm32"] as const;

test("all 20 integer/u128 catalog/math routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of MATH_ROUTINES) {
    for (const arch of ARCHES) {
      const dir = join("catalog", "math", `${name}@0.0.0`, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `math/${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `math/${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("all 20 integer/u128 catalog/math native bundles remain xplat-qualified", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of MATH_ROUTINES) {
    assert.equal(qualIds.has(`math/${name}`), true, `math/${name} must be qualified`);
    assert.equal(qualIds.has(`math-arm64/${name}`), true, `math-arm64/${name} must be qualified`);
  }
});

test("catalog/math wasm32 bundle fails closed when code.hex is tampered", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-math-tamper-"));
  try {
    const copyDir = join(tmp, "u128_add@0.0.0");
    cpSync(join("catalog", "math", "u128_add@0.0.0"), copyDir, { recursive: true });
    const hexPath = join(copyDir, "wasm32", "code.hex");
    const orig = readFileSync(hexPath, "utf8");
    writeFileSync(hexPath, orig.replace("54 72 0b", "56 72 0b"));
    const res = validateBundleDir(join(copyDir, "wasm32"));
    assert.equal(res.ok, false, "tampered wasm32 code.hex must fail validation");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
