import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { ROOT, readCatalogManifestEntry, copyCatalogBundle } from "./harness.ts";
import { parseJson } from "../src/catalog/json.ts";
import { validateManifest, validateV3ArchManifest, type ManifestFileEntry } from "../src/catalog/schema.ts";
import {
  computeBundleDigest,
  computeTestsDigest,
  sha256Buffer,
  validateBundleDir,
} from "../src/catalog/validate.ts";

const BUNDLE = join(ROOT, "catalog/arena/alloc@0.0.0/x86_64");

function entriesOf(dir: string): ManifestFileEntry[] {
  const raw = readCatalogManifestEntry(dir) as {
    files: Record<string, string>;
  };
  return Object.keys(raw.files).map((path) => ({ path, sha256: raw.files[path] as string }));
}

test("catalog seal excludes test fixtures and still binds code, rodata, contract, and intent", () => {
  const entries = entriesOf(BUNDLE);
  const base = computeBundleDigest(entries);
  assert.equal(computeBundleDigest(entries), base, "the seal is deterministic");

  const sealedPaths = ["intent.md", "x86_64/code.hex"];
  for (const path of sealedPaths) {
    const mutated = entries.map((e) => (e.path === path ? { path, sha256: sha256Buffer(Buffer.from("mutated " + path, "utf8")) } : e));
    assert.notEqual(computeBundleDigest(mutated), base, `${path} must change bundle_digest`);
  }

  const testsEntry = entries.find((e) => e.path === "tests/public.json");
  assert.ok(testsEntry !== undefined);
  const testsMutated = entries.map((e) =>
    e.path === "tests/public.json" ? { path: e.path, sha256: sha256Buffer(Buffer.from("migrated cases", "utf8")) } : e,
  );
  assert.equal(computeBundleDigest(testsMutated), base, "a test fixture alone must not change bundle_digest");

  const testsBefore = computeTestsDigest(entries);
  assert.ok(testsBefore !== null);
  assert.notEqual(computeTestsDigest(testsMutated), testsBefore, "a test fixture change must change tests_digest");
  assert.equal(computeTestsDigest(entries.filter((e) => !e.path.startsWith("tests/"))), null);
});

test("catalog seal keeps the v2 kind line and the sorted canonical form", () => {
  const files: ManifestFileEntry[] = [
    { path: "tests/public.json", sha256: "sha256:" + "1".repeat(64) },
    { path: "b.txt", sha256: "sha256:" + "2".repeat(64) },
    { path: "a.txt", sha256: "sha256:" + "3".repeat(64) },
  ];
  const routine = computeBundleDigest(files, "routine");
  const set = computeBundleDigest(files, "set");
  assert.notEqual(routine, set, "kind is bound");
  assert.equal(routine, computeBundleDigest(files.slice().reverse(), "routine"), "order does not matter");
});

test("catalog validate fails closed when tests_digest is stale or missing", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-seal-"));
  try {
    copyCatalogBundle(BUNDLE, dir);
    const ok = validateBundleDir(dir);
    assert.equal(ok.ok, true, ok.ok ? "" : `${ok.code}: ${ok.message}`);

    const manifestPath = join(dir, "manifest.json");
    const raw = JSON.parse(readFileSync(manifestPath, "utf8")) as Record<string, unknown>;
    const casesPath = join(dir, "tests/public.json");
    const migrated = readFileSync(casesPath, "utf8") + "\n";
    writeFileSync(casesPath, migrated, "utf8");
    const files = raw["files"] as Record<string, string>;
    files["tests/public.json"] = sha256Buffer(Buffer.from(migrated, "utf8"));
    writeFileSync(manifestPath, JSON.stringify(raw, null, 2) + "\n", "utf8");

    const stale = validateBundleDir(dir);
    assert.equal(stale.ok, false, "a migrated case file with a stale tests_digest must be refused");
    assert.ok(
      stale.errors.some((e) => e.path.indexOf("tests_digest") >= 0),
      "the refusal names tests_digest: " + JSON.stringify(stale.errors),
    );

    delete raw["tests_digest"];
    writeFileSync(manifestPath, JSON.stringify(raw, null, 2) + "\n", "utf8");
    const missing = validateBundleDir(dir);
    assert.equal(missing.ok, false, "a bundle that lists tests without tests_digest must be refused");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("catalog manifest records tests_digest and refuses a malformed one", () => {
  const rootManifestText = readFileSync(join(BUNDLE, "..", "manifest.json"), "utf8");
  const parsed = parseJson(rootManifestText);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  const manifest = validateV3ArchManifest(parsed.value, "x86_64");
  assert.equal(manifest.ok, true, manifest.ok ? "" : JSON.stringify(manifest.errors));
  if (!manifest.ok) return;
  assert.ok(manifest.value.manifest.tests_digest !== null, "arena/alloc records a tests_digest");

  const malformed = JSON.parse(rootManifestText) as { arches: { x86_64: { tests_digest: string } } };
  malformed.arches.x86_64.tests_digest = "sha256:not-hex";
  const reParsed = parseJson(JSON.stringify(malformed));
  assert.equal(reParsed.ok, true);
  if (reParsed.ok) assert.equal(validateV3ArchManifest(reParsed.value, "x86_64").ok, false);
});
