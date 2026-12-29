import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  bundleSharedDir,
  discoverCatalogBundleDirs,
  findForbiddenCatalogTopDirs,
  isShareableBundleRelPath,
  resolveCatalogBundleDir,
} from "../src/catalog/layout.ts";
import { checkTrustedPosixCatalogTree } from "../src/catalog/place.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { copyCatalogBundle, ROOT } from "./harness.ts";

const CATALOG_DIR = join(ROOT, "catalog");

test("catalog/ has no forbidden top-level -arm64 or -wasm folders", () => {
  assert.deepEqual(findForbiddenCatalogTopDirs(CATALOG_DIR), []);
  const bundles = discoverCatalogBundleDirs(CATALOG_DIR);
  assert.ok(bundles.length >= 2174, `expected >= 2174 bundles, got ${String(bundles.length)}`);
  for (let i = 0; i < bundles.length; i++) {
    const b = bundles[i]!;
    assert.ok(b.archDir !== null, `bundle ${b.relDir} must live under an arch subfolder`);
  }
});

test("negative control: top-level -arm64 and -wasm folders fail layout check and shard reconciliation", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-cat-layout-neg-"));
  try {
    mkdirSync(join(tmp, "audio", "x86_64"), { recursive: true });
    copyCatalogBundle(
      join(CATALOG_DIR, "audio", "x86_64", "biquad_filter_stereo@0.0.0"),
      join(tmp, "audio", "x86_64", "biquad_filter_stereo@0.0.0"),
    );
    mkdirSync(join(tmp, "audio-arm64"), { recursive: true });
    mkdirSync(join(tmp, "buf-wasm"), { recursive: true });

    assert.deepEqual(findForbiddenCatalogTopDirs(tmp), ["audio-arm64", "buf-wasm"]);

    const rec = spawnSync(
      process.execPath,
      ["scripts/catalog-verify-shard.ts", "--reconcile", "--shards", "1", "--catalog-dir", tmp, "--json"],
      { cwd: ROOT, encoding: "utf8" },
    );
    assert.equal(rec.status, 1, `expected reconcile to fail closed, got status ${String(rec.status)}: ${rec.stdout}`);
    const parsed = JSON.parse(rec.stdout) as { ok: boolean; forbiddenTopDirs: string[] };
    assert.equal(parsed.ok, false);
    assert.deepEqual(parsed.forbiddenTopDirs, ["audio-arm64", "buf-wasm"]);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("existing bundle IDs resolve across x86_64, arm64, wasm32, wasm64, and cross-arch base IDs", () => {
  const cases: readonly (readonly [string, string, string])[] = [
    ["core/find_byte", "0.0.0", join(CATALOG_DIR, "core", "x86_64", "find_byte@0.0.0")],
    ["core-arm64/find_byte", "0.0.0", join(CATALOG_DIR, "core", "arm64", "find_byte@0.0.0")],
    ["audio-arm64/biquad_filter_stereo", "0.0.0", join(CATALOG_DIR, "audio", "arm64", "biquad_filter_stereo@0.0.0")],
    ["audio-arm64/fft_butterfly_f32", "0.0.0", join(CATALOG_DIR, "audio", "arm64", "fft_butterfly_f32@0.0.0")],
    ["fpbits-arm64/f32_classify", "0.0.0", join(CATALOG_DIR, "fpbits", "arm64", "f32_classify@0.0.0")],
    ["buf-wasm/bitset_first_set", "0.0.0", join(CATALOG_DIR, "buf", "wasm32", "bitset_first_set@0.0.0")],
    ["wasm/bounded_wait32", "0.0.0", join(CATALOG_DIR, "wasm", "wasm32", "bounded_wait32@0.0.0")],
    ["wasm/json_skip_ws64", "0.0.0", join(CATALOG_DIR, "wasm", "wasm64", "json_skip_ws64@0.0.0")],
    ["img/row_dirty_mask64", "0.0.0", join(CATALOG_DIR, "img", "arm64", "row_dirty_mask64@0.0.0")],
  ];
  for (const [id, ver, expected] of cases) {
    const resolved = resolveCatalogBundleDir(CATALOG_DIR, id, ver);
    assert.equal(resolved, expected, `resolveCatalogBundleDir(${id}@${ver})`);
    const val = validateBundleDir(expected);
    assert.equal(val.ok, true, `${id}@${ver} validate failed: ${val.message}`);
  }
  // Wrong arch ID for an arm64-only bundle must not resolve.
  assert.equal(resolveCatalogBundleDir(CATALOG_DIR, "core/memchr_neon", "0.0.0"), null);
});

test("shared-file overlay validates cleanly and fails closed on symlinks, world-writable shared dirs, and non-shareable paths", () => {
  assert.equal(isShareableBundleRelPath("tests/public.json"), true);
  assert.equal(isShareableBundleRelPath("intent.md"), true);
  assert.equal(isShareableBundleRelPath("spec.json"), true);
  assert.equal(isShareableBundleRelPath("contract.json"), false);
  assert.equal(isShareableBundleRelPath("manifest.json"), false);
  assert.equal(isShareableBundleRelPath("x86_64/code.hex"), false);
  assert.equal(isShareableBundleRelPath("../escape"), false);

  // Positive: bundle with shared tests/public.json validates and verifies.
  const bdir = join(CATALOG_DIR, "audio", "x86_64", "biquad_filter_stereo@0.0.0");
  assert.equal(bundleSharedDir(bdir), join(CATALOG_DIR, "audio", "biquad_filter_stereo@0.0.0"));
  assert.equal(validateBundleDir(bdir).ok, true);
  assert.equal(verifyCatalogBundle(bdir, true).ok, true);

  const tmp = mkdtempSync(join(tmpdir(), "zl-cat-shared-neg-"));
  chmodSync(tmp, 0o755);
  try {
    const areaDir = join(tmp, "audio");
    const archDir = join(areaDir, "x86_64");
    const bundleDir = join(archDir, "biquad_filter_stereo@0.0.0");
    const sharedDir = join(areaDir, "biquad_filter_stereo@0.0.0");
    mkdirSync(archDir, { recursive: true });
    mkdirSync(join(sharedDir, "tests"), { recursive: true });
    copyCatalogBundle(bdir, bundleDir);
    // Move tests/public.json into sharedDir
    const pubData = join(bundleDir, "tests", "public.json");
    const sharedPub = join(sharedDir, "tests", "public.json");
    copyCatalogBundle(join(CATALOG_DIR, "audio", "biquad_filter_stereo@0.0.0"), sharedDir);
    unlinkSync(pubData);
    rmSync(join(bundleDir, "tests"), { recursive: true, force: true });

    assert.equal(validateBundleDir(bundleDir).ok, true);

    // Negative 1: symlink in sharedDir is refused.
    const outside = join(tmp, "outside.json");
    writeFileSync(outside, "{}", "utf8");
    unlinkSync(sharedPub);
    symlinkSync(outside, sharedPub);
    assert.equal(validateBundleDir(bundleDir).ok, false);
    assert.equal(checkTrustedPosixCatalogTree(bundleDir, tmp).ok, false);
    unlinkSync(sharedPub);

    // Restore valid shared file, then test Negative 2: world-writable sharedDir on POSIX.
    copyCatalogBundle(join(CATALOG_DIR, "audio", "biquad_filter_stereo@0.0.0"), sharedDir);
    if (process.platform !== "win32") {
      chmodSync(sharedDir, 0o777);
      assert.equal(validateBundleDir(bundleDir).ok, false);
      assert.equal(checkTrustedPosixCatalogTree(bundleDir, tmp).ok, false);
      chmodSync(sharedDir, 0o755);
    }

    // Negative 3: non-shareable file (x86_64/code.hex) cannot resolve from sharedDir.
    mkdirSync(join(sharedDir, "x86_64"), { recursive: true });
    writeFileSync(join(sharedDir, "x86_64", "code.hex"), "c3\n", "utf8");
    unlinkSync(join(bundleDir, "x86_64", "code.hex"));
    assert.equal(validateBundleDir(bundleDir).ok, false);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
