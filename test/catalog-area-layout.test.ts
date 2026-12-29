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
import { MAX_JSON_CHARS } from "../src/catalog/json.ts";
import { checkTrustedPosixCatalogTree } from "../src/catalog/place.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { discoverCatalogProofObligations } from "../scripts/catalog-prove-shard.ts";
import { discoverCatalogBundles, runCatalogVerifyShard } from "../scripts/catalog-verify-shard.ts";
import { copyCatalogBundle, ROOT, runCli } from "./harness.ts";
import { prepareTaskWorkspace } from "../bench/gate-eval/oracles.ts";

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

test("security regression: shard discovery and layout lookup fail closed on symlinked, oversized, and FIFO manifests without hanging or OOM", () => {
  const mkHostileCatalog = (
    label: string,
    mutateManifest: (manifestPath: string, outsideDir: string) => void,
  ): { root: string; bundleDir: string; cleanup: () => void } => {
    const tmp = mkdtempSync(join(tmpdir(), `zl-cat-sec-${label}-`));
    chmodSync(tmp, 0o755);
    const cat = join(tmp, "catalog");
    const outside = join(tmp, "outside");
    mkdirSync(outside, { recursive: true });
    const bundleDir = join(cat, "math", "arm64", "rotl_u64@0.0.0");
    mkdirSync(join(cat, "math", "arm64"), { recursive: true });
    copyCatalogBundle(join(CATALOG_DIR, "math", "arm64", "rotl_u64@0.0.0"), bundleDir);
    const manifestPath = join(bundleDir, "manifest.json");
    unlinkSync(manifestPath);
    mutateManifest(manifestPath, outside);
    return {
      root: cat,
      bundleDir,
      cleanup: () => rmSync(tmp, { recursive: true, force: true }),
    };
  };

  // 1. Symlinked manifest.json
  {
    const fx = mkHostileCatalog("symlink", (manifestPath, outside) => {
      const target = join(outside, "fake-manifest.json");
      writeFileSync(target, JSON.stringify({ id: "math/rotl_u64", version: "0.0.0" }), "utf8");
      symlinkSync(target, manifestPath);
    });
    try {
      // Cross-arch lookup must NOT follow the symlinked manifest to match id.
      assert.equal(resolveCatalogBundleDir(fx.root, "math/rotl_u64", "0.0.0"), null);
      // Verify-shard discovery uses fallback id (does not read symlink target) and shard verify fails closed.
      const discovered = discoverCatalogBundles(fx.root);
      assert.equal(discovered.length, 1);
      assert.equal(discovered[0]?.id, "math/rotl_u64");
      const verifyRep = runCatalogVerifyShard({ shard: 1, shards: 1, catalogDir: fx.root, noCache: true, runCases: false });
      assert.equal(verifyRep.ok, false);
      assert.equal(verifyRep.failed, 1);
      // Prove-shard discovery fails closed before opening symlinked manifest.
      assert.throws(() => discoverCatalogProofObligations(fx.root, fx.root), /symlink/i);
    } finally {
      fx.cleanup();
    }
  }

  // 2. Oversized manifest.json (> MAX_JSON_CHARS)
  {
    const fx = mkHostileCatalog("oversized", (manifestPath) => {
      writeFileSync(manifestPath, " ".repeat(MAX_JSON_CHARS + 1024), "utf8");
    });
    try {
      assert.equal(resolveCatalogBundleDir(fx.root, "math/rotl_u64", "0.0.0"), null);
      const discovered = discoverCatalogBundles(fx.root);
      assert.equal(discovered.length, 1);
      const verifyRep = runCatalogVerifyShard({ shard: 1, shards: 1, catalogDir: fx.root, noCache: true, runCases: false });
      assert.equal(verifyRep.ok, false);
      assert.equal(verifyRep.failed, 1);
      assert.throws(() => discoverCatalogProofObligations(fx.root, fx.root), /maximum size|exceeds/i);
    } finally {
      fx.cleanup();
    }
  }

  // 3. FIFO at manifest.json (POSIX): discovery must NOT block/hang opening the FIFO.
  if (process.platform !== "win32") {
    const mkfifoCheck = spawnSync("mkfifo", ["--version"], { encoding: "utf8" });
    if (mkfifoCheck.status === 0) {
      const fx = mkHostileCatalog("fifo", (manifestPath) => {
        const created = spawnSync("mkfifo", [manifestPath], { encoding: "utf8" });
        assert.equal(created.status, 0, created.stderr);
      });
      try {
        const t0 = Date.now();
        assert.equal(resolveCatalogBundleDir(fx.root, "math/rotl_u64", "0.0.0"), null);
        const discovered = discoverCatalogBundles(fx.root);
        assert.equal(discovered.length, 1);
        const verifyRep = runCatalogVerifyShard({ shard: 1, shards: 1, catalogDir: fx.root, noCache: true, runCases: false });
        assert.equal(verifyRep.ok, false);
        assert.equal(verifyRep.failed, 1);
        assert.throws(() => discoverCatalogProofObligations(fx.root, fx.root), /regular file/i);
        assert.ok(Date.now() - t0 < 5000, "FIFO manifest checks must complete immediately without blocking");
      } finally {
        fx.cleanup();
      }
    }
  }
});

test("catalog place --bundle enforces yanked.json from a second area-layout catalog root and G4-B02 workspace receives a valid sealed bundle", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-cat-yank-area-"));
  chmodSync(tmp, 0o755);
  try {
    // 1. Second area-layout catalog root with yanked.json revoking core/find_byte@0.0.0
    const secondCat = join(tmp, "second-catalog");
    const bundleDst = join(secondCat, "core", "x86_64", "find_byte@0.0.0");
    mkdirSync(join(secondCat, "core", "x86_64"), { recursive: true });
    chmodSync(secondCat, 0o755);
    chmodSync(join(secondCat, "core"), 0o755);
    chmodSync(join(secondCat, "core", "x86_64"), 0o755);
    copyCatalogBundle(join(CATALOG_DIR, "core", "x86_64", "find_byte@0.0.0"), bundleDst);
    const val = validateBundleDir(bundleDst);
    assert.equal(val.ok, true, val.message);
    writeFileSync(
      join(secondCat, "yanked.json"),
      JSON.stringify({
        schema: "zerolang-yanked-v1",
        entries: [
          {
            bundle_digest: val.bundleDigest,
            id: "core/find_byte",
            version: "0.0.0",
            advisory_id: "ZL-TEST-AREA-YANK",
            reason: "revoked in second area-layout catalog",
          },
        ],
      }) + "\n",
      "utf8",
    );

    const projDir = join(tmp, "proj");
    const created = runCli([
      "create",
      projDir,
      "--range",
      "entry:4096:64",
      "--range",
      "helper:4160:64",
      "--leaf",
      "31 c0 c3",
    ]);
    assert.equal(created.status, 0, created.stdout + created.stderr);

    // Active catalog is repo catalog/ (unrevoked), while --bundle points into secondCat (revoked).
    const placed = runCli([
      "catalog",
      "place",
      "--project",
      projDir,
      "--bundle",
      bundleDst,
      "--range",
      "helper",
      "--json",
    ]);
    assert.equal(placed.status, 1, `expected yanked refusal, got ${placed.stdout}${placed.stderr}`);
    const rep = JSON.parse(placed.stdout) as { ok: boolean; code: string };
    assert.equal(rep.ok, false);
    assert.equal(rep.code, "catalog-bundle-yanked");

    // 2. G4-B02 workspace fixture receives a complete sealed cli/opt_split_eq@0.0.0 bundle.
    const g4Dir = join(tmp, "g4-b02");
    prepareTaskWorkspace(
      {
        id: "G4-B02",
        gate: 4,
        name: "G4-B02",
        kind: "build",
        target: "linux-x86_64",
        profile: "zerolang-func-v2",
        deliverable: "multi_proj",
        intent: "",
        fixture: "catalog-bundle-split-eq",
        oracle: "g4_b02_multi_range_catalog_split_eq",
      } as Parameters<typeof prepareTaskWorkspace>[0],
      g4Dir,
    );
    const g4Bundle = join(g4Dir, "catalog", "cli", "opt_split_eq@0.0.0");
    const g4Val = validateBundleDir(g4Bundle);
    assert.equal(g4Val.ok, true, `G4-B02 fixture bundle must validate: ${g4Val.message}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
