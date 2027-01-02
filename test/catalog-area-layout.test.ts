import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  cpSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  realpathSync,
  rmSync,
  symlinkSync,
  unlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  discoverCatalogBundleDirs,
  findForbiddenCatalogAarch64Dirs,
  findForbiddenCatalogAreaArchDirs,
  findForbiddenCatalogTopDirs,
  resolveBundleFileOnDisk,
  resolveCatalogBundleDir,
  resolveV3BundleContext,
} from "../src/catalog/layout.ts";
import { MAX_JSON_CHARS, parseJson } from "../src/catalog/json.ts";
import { checkTrustedPosixCatalogTree } from "../src/catalog/place.ts";
import { validateV3ArchManifest } from "../src/catalog/schema.ts";
import { computeV3BundleDigest, validateBundleDir } from "../src/catalog/validate.ts";
import { verifyCatalogBundle } from "../src/catalog/verify.ts";
import { discoverAnatomyProofTarget } from "../src/experimental/prove/anatomy.ts";
import { discoverCatalogProofObligations } from "../scripts/catalog-prove-shard.ts";
import { discoverCatalogBundles, runCatalogVerifyShard } from "../scripts/catalog-verify-shard.ts";
import { ROOT, runCli } from "./harness.ts";
import { prepareTaskWorkspace } from "../bench/gate-eval/oracles.ts";

const CATALOG_DIR = join(ROOT, "catalog");

test("catalog/ uses unified v3 layout with no forbidden top-level -arm64/-wasm, <area>/<arch>/, or aarch64 folders", () => {
  assert.deepEqual(findForbiddenCatalogTopDirs(CATALOG_DIR), []);
  assert.deepEqual(findForbiddenCatalogAreaArchDirs(CATALOG_DIR), []);
  assert.deepEqual(findForbiddenCatalogAarch64Dirs(CATALOG_DIR), []);
  const bundles = discoverCatalogBundleDirs(CATALOG_DIR);
  assert.ok(bundles.length >= 2174, `expected >= 2174 bundles, got ${String(bundles.length)}`);
  for (let i = 0; i < bundles.length; i++) {
    const b = bundles[i]!;
    assert.ok(b.archDir !== null, `bundle ${b.relDir} must live under an arch subfolder inside its bundle dir`);
    assert.equal(
      b.relDir,
      `${b.area}/${b.bundleName}/${b.archDir}`,
      `bundle ${b.relDir} must use catalog/<area>/<bundle>@<ver>/<arch> layout`,
    );
    const v3 = resolveV3BundleContext(b.absDir);
    assert.ok(v3 !== null, `bundle ${b.relDir} must use a single root zerolang-manifest-v3 manifest.json`);
    assert.equal(existsSync(join(b.absDir, "code.hex")), true, `${b.relDir} must hold flat code.hex`);
    assert.equal(existsSync(join(b.absDir, "manifest.json")), false, `${b.relDir} must not duplicate manifest.json`);
    assert.equal(existsSync(join(b.absDir, "contract.json")), false, `${b.relDir} must not duplicate contract.json`);
  }
});

test("negative control: top-level -arm64/-wasm, <area>/<arch>/, and aarch64 folders fail layout guards and shard reconciliation", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-cat-layout-neg-"));
  try {
    const bundleDst = join(tmp, "audio", "biquad_filter_stereo@0.0.0");
    mkdirSync(join(tmp, "audio"), { recursive: true });
    cpSync(join(CATALOG_DIR, "audio", "biquad_filter_stereo@0.0.0"), bundleDst, { recursive: true });

    // 1. Forbidden top-level -arm64 and -wasm dirs
    mkdirSync(join(tmp, "audio-arm64"), { recursive: true });
    mkdirSync(join(tmp, "buf-wasm"), { recursive: true });
    assert.deepEqual(findForbiddenCatalogTopDirs(tmp), ["audio-arm64", "buf-wasm"]);
    assert.deepEqual(findForbiddenCatalogAreaArchDirs(tmp), []);
    assert.deepEqual(findForbiddenCatalogAarch64Dirs(tmp), []);

    const recTop = spawnSync(
      process.execPath,
      ["scripts/catalog-verify-shard.ts", "--reconcile", "--shards", "1", "--catalog-dir", tmp, "--json"],
      { cwd: ROOT, encoding: "utf8" },
    );
    assert.equal(recTop.status, 1, `expected reconcile to fail closed on top dirs: ${recTop.stdout}`);
    const parsedTop = JSON.parse(recTop.stdout) as { ok: boolean; forbiddenTopDirs: string[] };
    assert.equal(parsedTop.ok, false);
    assert.deepEqual(parsedTop.forbiddenTopDirs, ["audio-arm64", "buf-wasm"]);

    // 2. Forbidden <area>/<arch>/ dirs directly under areas
    rmSync(join(tmp, "audio-arm64"), { recursive: true, force: true });
    rmSync(join(tmp, "buf-wasm"), { recursive: true, force: true });
    mkdirSync(join(tmp, "audio", "x86_64"), { recursive: true });
    mkdirSync(join(tmp, "core", "arm64"), { recursive: true });
    assert.deepEqual(findForbiddenCatalogAreaArchDirs(tmp), ["audio/x86_64", "core/arm64"]);

    const recAreaArch = spawnSync(
      process.execPath,
      ["scripts/catalog-verify-shard.ts", "--reconcile", "--shards", "1", "--catalog-dir", tmp, "--json"],
      { cwd: ROOT, encoding: "utf8" },
    );
    assert.equal(recAreaArch.status, 1, `expected reconcile to fail closed on <area>/<arch>: ${recAreaArch.stdout}`);
    const parsedAreaArch = JSON.parse(recAreaArch.stdout) as { ok: boolean; forbiddenAreaArchDirs: string[] };
    assert.equal(parsedAreaArch.ok, false);
    assert.deepEqual(parsedAreaArch.forbiddenAreaArchDirs, ["audio/x86_64", "core/arm64"]);

    // 3. Forbidden `aarch64` folder name anywhere under catalog/ (must use `arm64`)
    rmSync(join(tmp, "audio", "x86_64"), { recursive: true, force: true });
    rmSync(join(tmp, "core"), { recursive: true, force: true });
    mkdirSync(join(bundleDst, "aarch64"), { recursive: true });
    assert.deepEqual(findForbiddenCatalogAarch64Dirs(tmp), ["audio/biquad_filter_stereo@0.0.0/aarch64"]);

    const recAarch64 = spawnSync(
      process.execPath,
      ["scripts/catalog-verify-shard.ts", "--reconcile", "--shards", "1", "--catalog-dir", tmp, "--json"],
      { cwd: ROOT, encoding: "utf8" },
    );
    assert.equal(recAarch64.status, 1, `expected reconcile to fail closed on aarch64 dir: ${recAarch64.stdout}`);
    const parsedAarch64 = JSON.parse(recAarch64.stdout) as { ok: boolean; forbiddenAarch64Dirs: string[] };
    assert.equal(parsedAarch64.ok, false);
    assert.deepEqual(parsedAarch64.forbiddenAarch64Dirs, ["audio/biquad_filter_stereo@0.0.0/aarch64"]);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("existing bundle IDs resolve across x86_64, arm64, wasm32, wasm64, and cross-arch base IDs", () => {
  const cases: readonly (readonly [string, string, string])[] = [
    ["core/find_byte", "0.0.0", join(CATALOG_DIR, "core", "find_byte@0.0.0", "x86_64")],
    ["core-arm64/find_byte", "0.0.0", join(CATALOG_DIR, "core", "find_byte@0.0.0", "arm64")],
    ["core-wasm/find_byte", "0.0.0", join(CATALOG_DIR, "core", "find_byte@0.0.0", "wasm32")],
    ["audio-arm64/biquad_filter_stereo", "0.0.0", join(CATALOG_DIR, "audio", "biquad_filter_stereo@0.0.0", "arm64")],
    ["audio-arm64/fft_butterfly_f32", "0.0.0", join(CATALOG_DIR, "audio", "fft_butterfly_f32@0.0.0", "arm64")],
    ["fpbits-arm64/f32_classify", "0.0.0", join(CATALOG_DIR, "fpbits", "f32_classify@0.0.0", "arm64")],
    ["buf-wasm/bitset_first_set", "0.0.0", join(CATALOG_DIR, "buf", "bitset_first_set@0.0.0", "wasm32")],
    ["wasm/bounded_wait32", "0.0.0", join(CATALOG_DIR, "wasm", "bounded_wait32@0.0.0", "wasm32")],
    ["wasm/json_skip_ws64", "0.0.0", join(CATALOG_DIR, "wasm", "json_skip_ws64@0.0.0", "wasm64")],
    ["img/row_dirty_mask64", "0.0.0", join(CATALOG_DIR, "img", "row_dirty_mask64@0.0.0", "x86_64")],
  ];
  for (const [id, ver, expected] of cases) {
    const resolved = resolveCatalogBundleDir(CATALOG_DIR, id, ver);
    assert.equal(resolved, expected, `resolveCatalogBundleDir(${id}@${ver})`);
    const val = validateBundleDir(expected);
    assert.equal(val.ok, true, `${id}@${ver} validate failed: ${val.message}`);
  }
  assert.equal(resolveCatalogBundleDir(CATALOG_DIR, "core/memchr_neon", "0.0.0"), null);
});

test("v3 single root manifest validates cleanly and fails closed on contract tamper, symlinks, and world-writable dirs", () => {
  // Positive: both bundle root and per-arch dir validate & verify.
  const bundleRoot = join(CATALOG_DIR, "audio", "biquad_filter_stereo@0.0.0");
  const archDir = join(bundleRoot, "x86_64");
  assert.equal(validateBundleDir(bundleRoot).ok, true);
  assert.equal(validateBundleDir(archDir).ok, true);
  assert.equal(verifyCatalogBundle(archDir, true).ok, true);

  const tmp = mkdtempSync(join(tmpdir(), "zl-cat-v3-neg-"));
  chmodSync(tmp, 0o755);
  try {
    const copyRoot = join(tmp, "audio", "biquad_filter_stereo@0.0.0");
    mkdirSync(join(tmp, "audio"), { recursive: true });
    chmodSync(join(tmp, "audio"), 0o755);
    cpSync(bundleRoot, copyRoot, { recursive: true });
    chmodSync(copyRoot, 0o755);
    const copyX64 = join(copyRoot, "x86_64");
    assert.equal(validateBundleDir(copyX64).ok, true);

    // Negative 1: mutating a field inside arches.x86_64.contract breaks bundle_digest fail-closed.
    const mPath = join(copyRoot, "manifest.json");
    const origManifest = readFileSync(mPath, "utf8");
    const mutated = JSON.parse(origManifest) as { arches: { x86_64: { contract: { abi: { stack_bytes: number } } } } };
    mutated.arches.x86_64.contract.abi.stack_bytes = 64;
    writeFileSync(mPath, JSON.stringify(mutated, null, 2) + "\n", "utf8");
    const badContract = validateBundleDir(copyX64);
    assert.equal(badContract.ok, false);
    assert.equal(badContract.code, "catalog-digest-mismatch");
    writeFileSync(mPath, origManifest, "utf8");

    // Negative 2: symlink in shared tests/public.json is refused.
    const outside = join(tmp, "outside.json");
    writeFileSync(outside, "{}", "utf8");
    const sharedPub = join(copyRoot, "tests", "public.json");
    const origPub = readFileSync(sharedPub);
    unlinkSync(sharedPub);
    symlinkSync(outside, sharedPub);
    assert.equal(validateBundleDir(copyX64).ok, false);
    assert.equal(checkTrustedPosixCatalogTree(copyX64, tmp).ok, false);
    unlinkSync(sharedPub);
    writeFileSync(sharedPub, origPub);

    // Negative 3: world-writable bundle root on POSIX is refused.
    if (process.platform !== "win32") {
      chmodSync(copyRoot, 0o777);
      assert.equal(validateBundleDir(copyX64).ok, false);
      assert.equal(checkTrustedPosixCatalogTree(copyX64, tmp).ok, false);
      chmodSync(copyRoot, 0o755);
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("security regression: shard discovery and layout lookup fail closed on symlinked, oversized, and FIFO root manifests without hanging or OOM", () => {
  const mkHostileCatalog = (
    label: string,
    mutateManifest: (manifestPath: string, outsideDir: string) => void,
  ): { root: string; bundleDir: string; cleanup: () => void } => {
    const tmp = mkdtempSync(join(tmpdir(), `zl-cat-sec-${label}-`));
    chmodSync(tmp, 0o755);
    const cat = join(tmp, "catalog");
    const outside = join(tmp, "outside");
    mkdirSync(outside, { recursive: true });
    const containerDst = join(cat, "math", "rotl_u64@0.0.0");
    mkdirSync(join(cat, "math"), { recursive: true });
    cpSync(join(CATALOG_DIR, "math", "rotl_u64@0.0.0"), containerDst, { recursive: true });
    // Keep only arm64 subdir to test cross-arch lookup refusal cleanly
    rmSync(join(containerDst, "x86_64"), { recursive: true, force: true });
    rmSync(join(containerDst, "wasm32"), { recursive: true, force: true });
    const manifestPath = join(containerDst, "manifest.json");
    unlinkSync(manifestPath);
    mutateManifest(manifestPath, outside);
    return {
      root: cat,
      bundleDir: join(containerDst, "arm64"),
      cleanup: () => rmSync(tmp, { recursive: true, force: true }),
    };
  };

  // 1. Symlinked manifest.json
  {
    const fx = mkHostileCatalog("symlink", (manifestPath, outside) => {
      const target = join(outside, "fake-manifest.json");
      writeFileSync(target, JSON.stringify({ schema: "zerolang-manifest-v3", arches: { arm64: { id: "math/rotl_u64" } } }), "utf8");
      symlinkSync(target, manifestPath);
    });
    try {
      assert.equal(resolveCatalogBundleDir(fx.root, "math/rotl_u64", "0.0.0"), null);
      const discovered = discoverCatalogBundles(fx.root);
      assert.equal(discovered.length, 1);
      const verifyRep = runCatalogVerifyShard({ shard: 1, shards: 1, catalogDir: fx.root, noCache: true, runCases: false });
      assert.equal(verifyRep.ok, false);
      assert.equal(verifyRep.failed, 1);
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

test("catalog place --bundle enforces yanked.json from a second v3 catalog root and G4-B02 workspace receives a valid sealed bundle", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-cat-yank-v3-"));
  chmodSync(tmp, 0o755);
  try {
    // 1. Second v3 catalog root with yanked.json revoking core/find_byte@0.0.0
    const secondCat = join(tmp, "second-catalog");
    const containerDst = join(secondCat, "core", "find_byte@0.0.0");
    mkdirSync(join(secondCat, "core"), { recursive: true });
    chmodSync(secondCat, 0o755);
    chmodSync(join(secondCat, "core"), 0o755);
    cpSync(join(CATALOG_DIR, "core", "find_byte@0.0.0"), containerDst, { recursive: true });
    chmodSync(containerDst, 0o755);
    const bundleDst = join(containerDst, "x86_64");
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
            advisory_id: "ZL-TEST-V3-YANK",
            reason: "revoked in second v3 catalog",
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
    const g4Bundle = join(g4Dir, "catalog", "cli", "opt_split_eq@0.0.0", "x86_64");
    const g4Val = validateBundleDir(g4Bundle);
    assert.equal(g4Val.ok, true, `G4-B02 fixture bundle must validate: ${g4Val.message}`);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("security regression: unsealed arch-local spec/tests/intent/contract overrides fail closed and are never resolved", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zl-sec-unsealed-override-"));
  try {
    const fakeCatalog = join(tmp, "catalog");
    const bundleRoot = join(fakeCatalog, "core", "find_byte@0.0.0");
    cpSync(join(ROOT, "catalog", "core", "find_byte@0.0.0"), bundleRoot, { recursive: true });
    const x64Dir = join(bundleRoot, "x86_64");
    const wasmDir = join(bundleRoot, "wasm32");

    // Strip any sealed wasm32 spec/proof in the temp fixture so section 3 tests planting
    // an unsealed wasm32/spec.json on an arch that does not seal one.
    const tmpManifestPath = join(bundleRoot, "manifest.json");
    const tmpManifest = JSON.parse(readFileSync(tmpManifestPath, "utf8")) as {
      kind: "routine";
      arches: { wasm32: { contract: unknown; deps?: unknown; files: Record<string, string>; bundle_digest: string } };
    };
    for (const rel of ["wasm32/spec.json", "wasm32/proof.json"]) {
      delete tmpManifest.arches.wasm32.files[rel];
      const abs = join(bundleRoot, rel);
      if (existsSync(abs)) unlinkSync(abs);
    }
    const parsedWasmContract = parseJson(JSON.stringify(tmpManifest.arches.wasm32.contract));
    assert.equal(parsedWasmContract.ok, true);
    if (parsedWasmContract.ok && parsedWasmContract.value.kind === "obj") {
      const wasmEntries = Object.entries(tmpManifest.arches.wasm32.files)
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
        .map(([path, sha256]) => ({ path, sha256 }));
      tmpManifest.arches.wasm32.bundle_digest = computeV3BundleDigest(
        tmpManifest.kind,
        parsedWasmContract.value,
        null,
        wasmEntries,
      );
    }
    writeFileSync(tmpManifestPath, JSON.stringify(tmpManifest, null, 2) + "\n", "utf8");

    // Baseline: untouched v3 bundle validates cleanly and resolves sealed shared/arch files.
    assert.equal(validateBundleDir(x64Dir).ok, true);
    assert.equal(validateBundleDir(wasmDir).ok, true);
    const sealedRootSpec = realpathSync(join(bundleRoot, "spec.json"));
    const sealedRootTests = realpathSync(join(bundleRoot, "tests", "public.json"));
    const sealedWasmTests = realpathSync(join(wasmDir, "tests", "public.json"));
    assert.equal(realpathSync(resolveBundleFileOnDisk(x64Dir, "spec.json")!.path), sealedRootSpec);
    assert.equal(realpathSync(resolveBundleFileOnDisk(x64Dir, "tests/public.json")!.path), sealedRootTests);
    assert.equal(realpathSync(resolveBundleFileOnDisk(wasmDir, "tests/public.json")!.path), sealedWasmTests);
    assert.equal(resolveBundleFileOnDisk(wasmDir, "spec.json"), null, "wasm32 does not seal spec.json");

    // 1. Plant an unsealed arch-local `x86_64/spec.json` trying to shadow root `spec.json`.
    const plantedSpec = join(x64Dir, "spec.json");
    writeFileSync(
      plantedSpec,
      JSON.stringify({ schema: "zerolang-spec-v1", params: [], returns: [], requires: [], ensures: [] }) + "\n",
      "utf8",
    );
    const valSpec = validateBundleDir(x64Dir);
    assert.equal(valSpec.ok, false, "unsealed x86_64/spec.json must fail validation closed");
    assert.equal(
      valSpec.errors.some((e) => e.message.includes("unsealed file")),
      true,
      `expected unsealed file diagnostic, got: ${JSON.stringify(valSpec.errors)}`,
    );
    assert.equal(
      realpathSync(resolveBundleFileOnDisk(x64Dir, "spec.json")!.path),
      sealedRootSpec,
      "resolveBundleFileOnDisk must ignore unsealed x86_64/spec.json and return sealed root spec.json",
    );
    const discSpec = discoverAnatomyProofTarget({
      dir: x64Dir,
      arch: "x86_64",
      routine: null,
      hexPath: null,
      specPath: null,
      contractPath: null,
      hintsPath: null,
    });
    assert.equal(discSpec.ok, true);
    if (discSpec.ok) {
      assert.equal(
        realpathSync(discSpec.specPath),
        sealedRootSpec,
        "prove anatomy discovery must never pick unsealed x86_64/spec.json",
      );
    }
    assert.throws(
      () => discoverCatalogProofObligations(fakeCatalog, fakeCatalog),
      /unsealed|validation/i,
      "discoverCatalogProofObligations must fail closed on unsealed x86_64/spec.json",
    );
    unlinkSync(plantedSpec);

    // 2. Plant an unsealed arch-local `x86_64/tests/public.json` trying to shadow root `tests/public.json`.
    const plantedTestsDir = join(x64Dir, "tests");
    mkdirSync(plantedTestsDir, { recursive: true });
    writeFileSync(
      join(plantedTestsDir, "public.json"),
      JSON.stringify({ schema: "zerolang-cases-v2", cases: [] }) + "\n",
      "utf8",
    );
    const valTests = validateBundleDir(x64Dir);
    assert.equal(valTests.ok, false, "unsealed x86_64/tests/public.json must fail validation closed");
    assert.equal(
      realpathSync(resolveBundleFileOnDisk(x64Dir, "tests/public.json")!.path),
      sealedRootTests,
      "resolveBundleFileOnDisk must ignore unsealed x86_64/tests/public.json",
    );
    rmSync(plantedTestsDir, { recursive: true, force: true });

    // 3. Plant an unsealed `wasm32/spec.json` on an arch that does NOT seal any spec.json.
    const plantedWasmSpec = join(wasmDir, "spec.json");
    writeFileSync(plantedWasmSpec, "{}\n", "utf8");
    assert.equal(validateBundleDir(wasmDir).ok, false, "unsealed wasm32/spec.json must fail validation closed");
    assert.equal(resolveBundleFileOnDisk(wasmDir, "spec.json"), null, "unsealed wasm32/spec.json must never resolve");
    const discWasm = discoverAnatomyProofTarget({
      dir: wasmDir,
      arch: "wasm32",
      routine: null,
      hexPath: null,
      specPath: null,
      contractPath: null,
      hintsPath: null,
    });
    assert.equal(discWasm.ok, false, "unsealed wasm32/spec.json must fail closed in anatomy discovery");
    unlinkSync(plantedWasmSpec);

    // 4. Plant an unsealed `x86_64/contract.json`.
    const plantedContract = join(x64Dir, "contract.json");
    writeFileSync(plantedContract, "{}\n", "utf8");
    assert.equal(validateBundleDir(x64Dir).ok, false, "unsealed x86_64/contract.json must fail closed");
    const discContract = discoverAnatomyProofTarget({
      dir: x64Dir,
      arch: "x86_64",
      routine: null,
      hexPath: null,
      specPath: null,
      contractPath: null,
      hintsPath: null,
    });
    assert.equal(discContract.ok, true);
    if (discContract.ok) {
      assert.equal(discContract.contractPath, realpathSync(x64Dir));
    }
    unlinkSync(plantedContract);

    // 5. Dual-sealed manifest listing both shared `spec.json` and `x86_64/spec.json` is rejected.
    const rawManifest = JSON.parse(readFileSync(join(bundleRoot, "manifest.json"), "utf8")) as {
      arches: { x86_64: { files: Record<string, string> } };
    };
    rawManifest.arches.x86_64.files["x86_64/spec.json"] = rawManifest.arches.x86_64.files["spec.json"]!;
    const parsedDual = parseJson(JSON.stringify(rawManifest));
    assert.equal(parsedDual.ok, true);
    if (parsedDual.ok) {
      const dualRes = validateV3ArchManifest(parsedDual.value, "x86_64");
      assert.equal(dualRes.ok, false, "manifest listing both spec.json and x86_64/spec.json must fail closed");
    }
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
