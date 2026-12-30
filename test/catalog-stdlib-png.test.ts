import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const PNG_ROUTINES = [
  "chunk_total_len",
  "chunk_type_valid",
  "color_depth_valid",
  "filter_type_valid",
  "has_signature",
  "ihdr_parse_dims",
  "is_critical_chunk",
  "paeth_predictor",
  "unfilter_row",
] as const;

const ARCHES = ["x86_64", "arm64", "wasm32"] as const;

test("all 9 catalog/png routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of PNG_ROUTINES) {
    for (const arch of ARCHES) {
      const dir = join("catalog", "png", `${name}@0.0.0`, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `png/${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `png/${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("all 9 catalog/png native bundles remain xplat-qualified", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of PNG_ROUTINES) {
    assert.equal(qualIds.has(`png/${name}`), true, `png/${name} must be qualified`);
    assert.equal(qualIds.has(`png-arm64/${name}`), true, `png-arm64/${name} must be qualified`);
  }
});

test("catalog/png wasm32 bundle fails closed when code.hex is tampered", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-png-tamper-"));
  try {
    const copyDir = join(tmp, "unfilter_row@0.0.0");
    cpSync(join("catalog", "png", "unfilter_row@0.0.0"), copyDir, { recursive: true });
    const hexPath = join(copyDir, "wasm32", "code.hex");
    const orig = readFileSync(hexPath, "utf8");
    writeFileSync(hexPath, orig.replace("0b 0b 41 00 0b", "0b 0b 41 01 0b"));
    const res = validateBundleDir(join(copyDir, "wasm32"));
    assert.equal(res.ok, false, "tampered wasm32 code.hex must fail validation");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
