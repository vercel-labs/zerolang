import assert from "node:assert/strict";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  buildAuditedCatalogPins,
  verifyAuditedCatalogPins,
} from "../src/catalog/audited-pins.ts";

const CATALOG_DIR = join(import.meta.dirname, "../catalog");

test("buildAuditedCatalogPins and verifyAuditedCatalogPins verify all 37 audited syscall bundles deterministically", () => {
  const m1 = buildAuditedCatalogPins(CATALOG_DIR);
  const m2 = buildAuditedCatalogPins(CATALOG_DIR);
  assert.deepEqual(m1, m2);
  assert.equal(m1.bundle_count, 37);
  assert.match(m1.catalog_root_sha256, /^[0-9a-f]{64}$/);

  const okRes = verifyAuditedCatalogPins(CATALOG_DIR, m1);
  assert.equal(okRes.ok, true);
  if (okRes.ok) assert.equal(okRes.verified_bundles, 37);
});

test("verifyAuditedCatalogPins negative controls reject 1-byte tamper, missing bundle, and self-declared custom syscall primitive", () => {
  const pinned = buildAuditedCatalogPins(CATALOG_DIR);
  const work = mkdtempSync(join(tmpdir(), "zerolang-cat-pins-"));
  try {
    cpSync(join(CATALOG_DIR, "sys"), join(work, "sys"), { recursive: true });
    cpSync(join(CATALOG_DIR, "sys-arm64"), join(work, "sys-arm64"), { recursive: true });
    assert.equal(verifyAuditedCatalogPins(work, pinned).ok, true);

    const evilDir = join(work, "sys/evil@0.0.0/x86_64");
    mkdirSync(evilDir, { recursive: true });
    writeFileSync(join(evilDir, "code.hex"), "c3\n", "utf8");
    const unpinned = verifyAuditedCatalogPins(work, pinned);
    assert.equal(unpinned.ok, false);
    if (!unpinned.ok) {
      assert.equal(unpinned.code, "catalog-bundle-unpinned");
      assert.equal(unpinned.bundle_id, "sys/evil@0.0.0");
    }
    rmSync(join(work, "sys/evil@0.0.0"), { recursive: true, force: true });

    const writeHexPath = join(work, "sys/write@0.0.0/x86_64/code.hex");
    const origWrite = readFileSync(writeHexPath, "utf8");
    writeFileSync(writeHexPath, origWrite + "\n90\n", "utf8");
    const tampered = verifyAuditedCatalogPins(work, pinned);
    assert.equal(tampered.ok, false);
    if (!tampered.ok) {
      assert.equal(tampered.code, "catalog-bundle-tampered");
      assert.equal(tampered.bundle_id, "sys/write@0.0.0");
    }
    writeFileSync(writeHexPath, origWrite, "utf8");

    rmSync(join(work, "sys-arm64/write@0.0.0"), { recursive: true, force: true });
    const missing = verifyAuditedCatalogPins(work, pinned);
    assert.equal(missing.ok, false);
    if (!missing.ok) {
      assert.equal(missing.code, "catalog-bundle-missing");
      assert.equal(missing.bundle_id, "sys-arm64/write@0.0.0");
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
