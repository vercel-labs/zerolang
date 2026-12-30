import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const JPEG_ROUTINES = [
  "has_soi",
  "is_exif_app1",
  "is_jfif_app0",
  "is_standalone_marker",
  "marker_kind",
  "seg_total_len",
] as const;

const ARCHES = ["x86_64", "arm64", "wasm32"] as const;

test("all 6 catalog/jpeg routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of JPEG_ROUTINES) {
    for (const arch of ARCHES) {
      const dir = join("catalog", "jpeg", `${name}@0.0.0`, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `jpeg/${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `jpeg/${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("all 6 catalog/jpeg native bundles remain xplat-qualified", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of JPEG_ROUTINES) {
    assert.equal(qualIds.has(`jpeg/${name}`), true, `jpeg/${name} must be qualified`);
    assert.equal(qualIds.has(`jpeg-arm64/${name}`), true, `jpeg-arm64/${name} must be qualified`);
  }
});

test("catalog/jpeg wasm32 bundle fails closed when code.hex is tampered", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-jpeg-tamper-"));
  try {
    const copyDir = join(tmp, "seg_total_len@0.0.0");
    cpSync(join("catalog", "jpeg", "seg_total_len@0.0.0"), copyDir, { recursive: true });
    const hexPath = join(copyDir, "wasm32", "code.hex");
    const orig = readFileSync(hexPath, "utf8");
    writeFileSync(hexPath, orig.replace("41 02 4f 1b 0b", "41 03 4f 1b 0b"));
    const res = validateBundleDir(join(copyDir, "wasm32"));
    assert.equal(res.ok, false, "tampered wasm32 code.hex must fail validation");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
