import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const MACHO_ROUTINES = [
  "cputype_arch",
  "filetype_kind",
  "is_macho64_le",
  "magic_kind",
  "ncmds_le64",
  "sizeofcmds_le64",
] as const;

const ARCHES = ["x86_64", "arm64", "wasm32"] as const;

test("all 6 catalog/macho routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of MACHO_ROUTINES) {
    for (const arch of ARCHES) {
      const dir = join("catalog", "macho", `${name}@0.0.0`, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `macho/${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `macho/${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("all 6 catalog/macho native bundles remain xplat-qualified", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of MACHO_ROUTINES) {
    assert.equal(qualIds.has(`macho/${name}`), true, `macho/${name} must be qualified`);
    assert.equal(qualIds.has(`macho-arm64/${name}`), true, `macho-arm64/${name} must be qualified`);
  }
});

test("catalog/macho wasm32 bundle fails closed when code.hex is tampered", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-macho-tamper-"));
  try {
    const copyDir = join(tmp, "ncmds_le64@0.0.0");
    cpSync(join("catalog", "macho", "ncmds_le64@0.0.0"), copyDir, { recursive: true });
    const hexPath = join(copyDir, "wasm32", "code.hex");
    const orig = readFileSync(hexPath, "utf8");
    writeFileSync(hexPath, orig.replace("35 00 10 0b", "35 00 14 0b"));
    const res = validateBundleDir(join(copyDir, "wasm32"));
    assert.equal(res.ok, false, "tampered wasm32 code.hex must fail validation");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
