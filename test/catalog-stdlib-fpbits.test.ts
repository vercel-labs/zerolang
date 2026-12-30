import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const FPBITS_ROUTINES = [
  "f32_classify",
  "f32_is_finite",
  "f32_is_inf",
  "f32_is_nan",
  "f32_is_subnormal",
  "f64_is_nan",
] as const;

const ARCHES = ["x86_64", "arm64", "wasm32"] as const;

test("all 6 catalog/fpbits routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of FPBITS_ROUTINES) {
    for (const arch of ARCHES) {
      const dir = join("catalog", "fpbits", `${name}@0.0.0`, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `fpbits/${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `fpbits/${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("all 6 catalog/fpbits native bundles remain xplat-qualified", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of FPBITS_ROUTINES) {
    assert.equal(qualIds.has(`fpbits/${name}`), true, `fpbits/${name} must be qualified`);
    assert.equal(qualIds.has(`fpbits-arm64/${name}`), true, `fpbits-arm64/${name} must be qualified`);
  }
});

test("catalog/fpbits wasm32 bundle fails closed when code.hex is tampered", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-fpbits-tamper-"));
  try {
    const copyDir = join(tmp, "f64_is_nan@0.0.0");
    cpSync(join("catalog", "fpbits", "f64_is_nan@0.0.0"), copyDir, { recursive: true });
    const hexPath = join(copyDir, "wasm32", "code.hex");
    const orig = readFileSync(hexPath, "utf8");
    writeFileSync(hexPath, orig.replace("42 00 52 71 0b", "42 00 51 71 0b"));
    const res = validateBundleDir(join(copyDir, "wasm32"));
    assert.equal(res.ok, false, "tampered wasm32 code.hex must fail validation");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
