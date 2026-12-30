import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { qualifyCatalog } from "../src/xplat/qualify-catalog.ts";

const CRON_ROUTINES = [
  "bit_test",
  "count_bits",
  "dow_normalize",
  "field_chars_valid",
  "first_set",
  "last_set",
  "matches_5field",
  "next_set",
  "prev_set",
  "range_mask",
  "sched_init_any",
  "sched_is_empty",
] as const;

const ARCHES = ["x86_64", "arm64", "wasm32"] as const;

test("all 12 catalog/cron routines validate and verify with live cases across x86_64, arm64, and wasm32", () => {
  for (const name of CRON_ROUTINES) {
    for (const arch of ARCHES) {
      const dir = join("catalog", "cron", `${name}@0.0.0`, arch);
      const val = validateBundleDir(dir);
      assert.equal(val.ok, true, `cron/${name}/${arch} validate failed: ${val.ok ? "" : JSON.stringify(val.errors)}`);
      const ver = verifyCatalogBundle(dir, true);
      assert.equal(ver.ok, true, `cron/${name}/${arch} verify failed: ${ver.ok ? "" : ver.message}`);
    }
  }
});

test("all 12 catalog/cron native bundles remain xplat-qualified", () => {
  const qual = qualifyCatalog("catalog");
  assert.equal(qual.ok, true);
  assert.equal(qual.unqualified, 0);
  const qualIds = new Set(qual.entries.filter((e) => e.status === "qualified").map((e) => e.id));
  for (const name of CRON_ROUTINES) {
    assert.equal(qualIds.has(`cron/${name}`), true, `cron/${name} must be qualified`);
    assert.equal(qualIds.has(`cron-arm64/${name}`), true, `cron-arm64/${name} must be qualified`);
  }
});

test("catalog/cron wasm32 bundle fails closed when code.hex is tampered", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-cron-tamper-"));
  try {
    const copyDir = join(tmp, "sched_init_any@0.0.0");
    cpSync(join("catalog", "cron", "sched_init_any@0.0.0"), copyDir, { recursive: true });
    const hexPath = join(copyDir, "wasm32", "code.hex");
    const orig = readFileSync(hexPath, "utf8");
    writeFileSync(hexPath, orig.replace("41 00 0b", "41 01 0b"));
    const res = validateBundleDir(join(copyDir, "wasm32"));
    assert.equal(res.ok, false, "tampered wasm32 code.hex must fail validation");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
