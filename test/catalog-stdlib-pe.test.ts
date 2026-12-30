import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const PE_ROUTINES = [
  "dos_lfanew",
  "is_dll_char",
  "is_dos_mz",
  "is_pe_sig",
  "machine_arch",
  "opt_magic_kind",
] as const;

const ARCHES = ["x86_64", "arm64", "wasm32"] as const;

test("all 6 catalog/pe routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of PE_ROUTINES) {
    for (const arch of ARCHES) {
      const dir = join("catalog", "pe", `${name}@0.0.0`, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `pe/${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `pe/${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("all 6 catalog/pe native bundles remain xplat-qualified", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of PE_ROUTINES) {
    assert.equal(qualIds.has(`pe/${name}`), true, `pe/${name} must be qualified`);
    assert.equal(qualIds.has(`pe-arm64/${name}`), true, `pe-arm64/${name} must be qualified`);
  }
});

test("catalog/pe wasm32 bundle fails closed when code.hex is tampered", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-pe-tamper-"));
  try {
    const copyDir = join(tmp, "dos_lfanew@0.0.0");
    cpSync(join("catalog", "pe", "dos_lfanew@0.0.0"), copyDir, { recursive: true });
    const hexPath = join(copyDir, "wasm32", "code.hex");
    const orig = readFileSync(hexPath, "utf8");
    writeFileSync(hexPath, orig.replace("41 c0 00 4e 1b 0b", "41 c0 00 4f 1b 0b"));
    const res = validateBundleDir(join(copyDir, "wasm32"));
    assert.equal(res.ok, false, "tampered wasm32 code.hex must fail validation");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
