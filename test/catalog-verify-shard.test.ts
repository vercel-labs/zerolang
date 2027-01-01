import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { cpSync, existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative } from "node:path";
import test from "node:test";

import {
  CATALOG_VERIFY_CACHE_SCHEMA,
  CATALOG_VERIFY_SHARD_SCHEMA,
  computeVerifierTreeFingerprint,
  discoverCatalogBundles,
  reconcileBundleShards,
  selectChangedBundles,
  runCatalogVerifyShard,
} from "../scripts/catalog-verify-shard.ts";
import { computeBundleDigest, computeTestsDigest, sha256Buffer, validateBundleDir } from "../src/catalog/validate.ts";
import { ROOT, copyCatalogBundle } from "./harness.ts";

test("reconcileBundleShards partitions the live catalog disjointly with zero omissions or empty shards", () => {
  const all = discoverCatalogBundles(join(ROOT, "catalog"));
  assert.ok(all.length >= 300, `expected >= 300 catalog bundles, got ${String(all.length)}`);

  for (const shards of [4, 8]) {
    const rec = reconcileBundleShards(all, shards);
    assert.equal(rec.schema, CATALOG_VERIFY_SHARD_SCHEMA);
    assert.equal(rec.ok, true);
    assert.equal(rec.totalBundles, all.length);
    assert.deepEqual(rec.duplicateIds, []);
    assert.deepEqual(rec.missingIds, []);
    assert.deepEqual(rec.emptyShards, []);
    const sum = rec.shardCounts.reduce((a, b) => a + b, 0);
    assert.equal(sum, all.length);
  }

  // Negative: empty catalog fails closed.
  const emptyRec = reconcileBundleShards([], 4);
  assert.equal(emptyRec.ok, false);
  assert.equal(emptyRec.emptyShards.length, 4);
});

test("runCatalogVerifyShard caches untouched bundles by (verifier_fp, bundle_digest), invalidates on fingerprint change, and fails closed on 1-byte tamper", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-cat-verify-shard-"));
  try {
    const miniCat = join(tmp, "catalog");
    const cacheDir = join(tmp, "cache");
    mkdirSync(join(miniCat, "core"), { recursive: true });
    mkdirSync(join(miniCat, "math"), { recursive: true });
    copyCatalogBundle(join(ROOT, "catalog/core/memchr@0.0.0/x86_64"), join(miniCat, "core/memchr@0.0.0"));
    copyCatalogBundle(join(ROOT, "catalog/math/rotl_u64@0.0.0/x86_64"), join(miniCat, "math/rotl_u64@0.0.0"));

    const fp1 = computeVerifierTreeFingerprint(ROOT);
    assert.match(fp1, /^sha256:[0-9a-f]{64}$/);

    // 1. Cold run populates cache (0 cached, 2 verified).
    const cold = runCatalogVerifyShard({
      shard: 1,
      shards: 1,
      catalogDir: miniCat,
      cacheDir,
      runCases: false,
      verifierFingerprintOverride: fp1,
    });
    assert.equal(cold.ok, true, JSON.stringify(cold.results));
    assert.equal(cold.verified, 2);
    assert.equal(cold.cached, 0);
    assert.equal(cold.failed, 0);

    // 2. Warm run with identical fingerprint hits cache (2 cached, 0 failed).
    const warm = runCatalogVerifyShard({
      shard: 1,
      shards: 1,
      catalogDir: miniCat,
      cacheDir,
      runCases: false,
      verifierFingerprintOverride: fp1,
    });
    assert.equal(warm.ok, true);
    assert.equal(warm.verified, 2);
    assert.equal(warm.cached, 2);
    assert.equal(warm.failed, 0);

    // 3. Negative: changing verifier fingerprint MUST invalidate warm cache (0 cached).
    const fpChanged = runCatalogVerifyShard({
      shard: 1,
      shards: 1,
      catalogDir: miniCat,
      cacheDir,
      runCases: false,
      verifierFingerprintOverride: "sha256:" + "1".repeat(64),
    });
    assert.equal(fpChanged.ok, true);
    assert.equal(fpChanged.verified, 2);
    assert.equal(fpChanged.cached, 0);

    // Re-warm under fp1, then tamper 1 byte of code.hex in math/rotl_u64@0.0.0!
    runCatalogVerifyShard({
      shard: 1,
      shards: 1,
      catalogDir: miniCat,
      cacheDir,
      runCases: false,
      verifierFingerprintOverride: fp1,
    });
    const hexPath = join(miniCat, "core/memchr@0.0.0/x86_64/code.hex");
    writeFileSync(hexPath, readFileSync(hexPath, "utf8") + "\n90\n", "utf8");

    // 4. Negative: 1-byte tamper MUST fail closed even with a warm cache!
    const tampered = runCatalogVerifyShard({
      shard: 1,
      shards: 1,
      catalogDir: miniCat,
      cacheDir,
      runCases: false,
      verifierFingerprintOverride: fp1,
    });
    assert.equal(tampered.ok, false);
    assert.equal(tampered.failed, 1);
    assert.equal(tampered.verified, 1);
    assert.equal(tampered.cached, 1);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("catalog-verify-shard CLI validates arguments and reconciles live shards", () => {
  const rec = spawnSync(
    process.execPath,
    ["scripts/catalog-verify-shard.ts", "--reconcile", "--shards", "4", "--json"],
    { cwd: ROOT, encoding: "utf8" },
  );
  assert.equal(rec.status, 0, rec.stderr || rec.stdout);
  const recJson = JSON.parse(rec.stdout) as { ok: boolean; shards: number; totalBundles: number };
  assert.equal(recJson.ok, true);
  assert.equal(recJson.shards, 4);
  assert.ok(recJson.totalBundles >= 300);

  // Negative: shard > shards exits 2.
  const bad = spawnSync(
    process.execPath,
    ["scripts/catalog-verify-shard.ts", "--shard", "5", "--shards", "4"],
    { cwd: ROOT, encoding: "utf8" },
  );
  assert.equal(bad.status, 2);
});

test("selectChangedBundles keeps only the bundles a change path touches, per arch and per version", () => {
  const all = discoverCatalogBundles(join(ROOT, "catalog"));
  assert.ok(all.length >= 300, `expected >= 300 catalog bundles, got ${String(all.length)}`);

  const target = all.find((b) => b.bundleDir.endsWith("/x86_64") || b.bundleDir.includes("@"));
  assert.ok(target !== undefined, "expected at least one catalog bundle");
  const relDir = relative(ROOT, target.bundleDir).split("\\").join("/");
  const versionDir = relDir.slice(0, relDir.lastIndexOf("/"));

  // A change to one file in a bundle selects that bundle and nothing else.
  const one = selectChangedBundles(all, [`${relDir}/manifest.json`], ROOT);
  assert.ok(one.selected.length >= 1, "a changed bundle file must select its bundle");
  assert.ok(
    one.selected.every((b) => b.bundleId === target.bundleId || b.bundleDir.startsWith(join(ROOT, versionDir))),
    "a change inside one bundle must not select an unrelated bundle",
  );
  assert.deepEqual(one.unmatched, []);

  // A change to the versioned bundle root reaches every arch bundle under it.
  const atRoot = selectChangedBundles(all, [`${versionDir}/contract.json`], ROOT);
  const underVersion = all.filter((b) => b.bundleDir === join(ROOT, versionDir) || b.bundleDir.startsWith(`${join(ROOT, versionDir)}/`));
  assert.equal(atRoot.selected.length, underVersion.length, "a version-root change must select every arch bundle");

  // Catalog paths outside any bundle are reported, and a change outside the catalog selects nothing.
  const outside = selectChangedBundles(all, ["catalog/yanked.json", "src/cli.ts"], ROOT);
  assert.deepEqual(outside.selected, []);
  assert.deepEqual(outside.unmatched, ["catalog/yanked.json", "src/cli.ts"]);

  // Negative control: the selection is never the whole catalog.
  assert.ok(one.selected.length < all.length, "a single changed bundle must not select the whole catalog");
});

test("catalog-verify-shard --paths-from verifies only the named bundles and fails closed on a missing file", () => {
  const all = discoverCatalogBundles(join(ROOT, "catalog"));
  const target = all[0]!;
  const relFile = `${relative(ROOT, target.bundleDir).split("\\").join("/")}/manifest.json`;

  const tmp = mkdtempSync(join(tmpdir(), "zerolang-paths-from-"));
  try {
    const pathsFile = join(tmp, "changed.txt");
    writeFileSync(pathsFile, `${relFile}\n`, "utf8");
    const run = spawnSync(
      process.execPath,
      ["scripts/catalog-verify-shard.ts", "--paths-from", pathsFile, "--static-only", "--json"],
      { cwd: ROOT, encoding: "utf8" },
    );
    assert.equal(run.status, 0, run.stderr || run.stdout);
    const parsed = JSON.parse(run.stdout) as {
      ok: boolean;
      selectedBundles: number;
      shardBundles: number;
      selectionPaths: string[] | null;
      totalBundles: number;
    };
    assert.equal(parsed.ok, true);
    assert.equal(parsed.selectionPaths?.[0], relFile);
    assert.ok(parsed.selectedBundles !== null && parsed.selectedBundles >= 1);
    assert.equal(parsed.shardBundles, parsed.selectedBundles);
    assert.ok(parsed.selectedBundles! < parsed.totalBundles, "the run must not fall back to the whole catalog");

    // A change that touches no bundle is a pass with nothing verified, not an error.
    const emptyFile = join(tmp, "none.txt");
    writeFileSync(emptyFile, "catalog/yanked.json\n", "utf8");
    const none = spawnSync(
      process.execPath,
      ["scripts/catalog-verify-shard.ts", "--paths-from", emptyFile, "--static-only", "--json"],
      { cwd: ROOT, encoding: "utf8" },
    );
    assert.equal(none.status, 0, none.stderr || none.stdout);
    const noneJson = JSON.parse(none.stdout) as { ok: boolean; selectedBundles: number; shardBundles: number };
    assert.equal(noneJson.ok, true);
    assert.equal(noneJson.selectedBundles, 0);
    assert.equal(noneJson.shardBundles, 0);

    // Negative: a missing paths file exits 2 instead of silently verifying nothing.
    const missing = spawnSync(
      process.execPath,
      ["scripts/catalog-verify-shard.ts", "--paths-from", join(tmp, "absent.txt")],
      { cwd: ROOT, encoding: "utf8" },
    );
    assert.equal(missing.status, 2);
    assert.match(missing.stderr, /--paths-from/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("computeVerifierTreeFingerprint invalidates when src/host, src/arm64/emu, or native changes", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-fp-dirs-"));
  try {
    mkdirSync(join(tmp, "src/host"), { recursive: true });
    mkdirSync(join(tmp, "src/arm64/emu"), { recursive: true });
    mkdirSync(join(tmp, "native"), { recursive: true });
    writeFileSync(join(tmp, "src/host/guest-exec.ts"), "// v1\n", "utf8");
    writeFileSync(join(tmp, "src/arm64/emu/runner.ts"), "// v1\n", "utf8");
    writeFileSync(join(tmp, "native/guest-exec.c"), "/* v1 */\n", "utf8");

    const baseFp = computeVerifierTreeFingerprint(tmp);

    writeFileSync(join(tmp, "src/host/guest-exec.ts"), "// v2\n", "utf8");
    const hostFp = computeVerifierTreeFingerprint(tmp);
    assert.notEqual(hostFp, baseFp, "src/host change must invalidate fingerprint");

    writeFileSync(join(tmp, "src/arm64/emu/runner.ts"), "// v2\n", "utf8");
    const emuFp = computeVerifierTreeFingerprint(tmp);
    assert.notEqual(emuFp, hostFp, "src/arm64/emu change must invalidate fingerprint");

    writeFileSync(join(tmp, "native/guest-exec.c"), "/* v2 */\n", "utf8");
    const nativeFp = computeVerifierTreeFingerprint(tmp);
    assert.notEqual(nativeFp, emuFp, "native/ change must invalidate fingerprint");
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("catalog-verify-shard refuses in-repo cache directories and forged unauthenticated cache files", () => {
  const tmp = mkdtempSync(join(tmpdir(), "zerolang-cat-cache-sec-"));
  try {
    const fakeRepo = join(tmp, "repo");
    const miniCat = join(fakeRepo, "catalog");
    const outCacheDir = join(tmp, "external-cache");
    const inRepoCacheDir = join(fakeRepo, ".zerolang-catalog-verify-cache");
    const keyPath = join(tmp, "keys", "cache-key");
    mkdirSync(join(fakeRepo, ".git"), { recursive: true });
    mkdirSync(join(miniCat, "math"), { recursive: true });
    copyCatalogBundle(join(ROOT, "catalog/math/rotl_u64@0.0.0/x86_64"), join(miniCat, "math/rotl_u64@0.0.0"));

    // Create a sealed-but-unverifiable bundle (raw `syscall` `0f 05 c3` sealed in manifest.json + contract.json).
    const bundleDir = join(miniCat, "math/rotl_u64@0.0.0");
    const badHex = "0f 05 c3\n";
    const badCodeBytes = Buffer.from([0x0f, 0x05, 0xc3]);
    const badCodeSha = sha256Buffer(badCodeBytes);
    const hexRel = existsSync(join(bundleDir, "src/x86_64/rotl_u64.hex")) ? "src/x86_64/rotl_u64.hex" : "x86_64/code.hex";
    writeFileSync(join(bundleDir, hexRel), badHex, "utf8");
    const contractPath = join(bundleDir, "contract.json");
    const contractObj = JSON.parse(readFileSync(contractPath, "utf8")) as Record<string, unknown>;
    contractObj["code_sha256"] = badCodeSha;
    contractObj["code_bytes"] = badCodeBytes.length;
    writeFileSync(contractPath, JSON.stringify(contractObj, null, 2) + "\n", "utf8");
    const manifestPath = join(bundleDir, "manifest.json");
    const manifestObj = JSON.parse(readFileSync(manifestPath, "utf8")) as {
      schema?: string;
      files: Record<string, string>;
      bundle_digest: string;
      tests_digest: string | null;
    };
    const entries: Array<{ path: string; sha256: string }> = [];
    for (const rel of Object.keys(manifestObj.files)) {
      const sha = sha256Buffer(readFileSync(join(bundleDir, rel)));
      manifestObj.files[rel] = sha;
      entries.push({ path: rel, sha256: sha });
    }
    manifestObj.bundle_digest =
      manifestObj.schema === "zerolang-manifest-v2"
        ? computeBundleDigest(entries, "routine")
        : computeBundleDigest(entries);
    manifestObj.tests_digest = computeTestsDigest(entries);
    writeFileSync(manifestPath, JSON.stringify(manifestObj, null, 2) + "\n", "utf8");

    const sealed = validateBundleDir(bundleDir);
    assert.equal(sealed.ok, true, `forged test bundle must be validly sealed: ${JSON.stringify(sealed)}`);
    const fp = "sha256:" + "a".repeat(64);
    const forgedKey = createHash("sha256")
      .update(fp)
      .update("\0")
      .update("cases:0")
      .update("\0")
      .update("math/rotl_u64@0.0.0")
      .update("\0")
      .update(manifestObj.bundle_digest)
      .update("\0")
      .update(manifestObj.tests_digest ?? "")
      .digest("hex");

    // 1. Forged cache INSIDE the checkout MUST NEVER be trusted (recomputes and fails closed).
    mkdirSync(inRepoCacheDir, { recursive: true });
    writeFileSync(
      join(inRepoCacheDir, "catalog-verify-shard-cache-v1.json"),
      JSON.stringify({
        schema: CATALOG_VERIFY_CACHE_SCHEMA,
        verifier_fingerprint: fp,
        hmac: "0".repeat(64),
        verified_keys: [forgedKey],
      }),
      "utf8",
    );
    const inRepoRes = runCatalogVerifyShard({
      shard: 1,
      shards: 1,
      repoRoot: fakeRepo,
      catalogDir: miniCat,
      cacheDir: inRepoCacheDir,
      cacheKeyPath: keyPath,
      runCases: false,
      verifierFingerprintOverride: fp,
    });
    assert.equal(inRepoRes.ok, false, "in-repo forged cache must never certify an invalid bundle");
    assert.equal(inRepoRes.cached, 0);
    assert.equal(inRepoRes.failed, 1);

    // 2. Forged cache OUTSIDE the checkout with invalid or missing HMAC MUST NEVER be trusted!
    mkdirSync(outCacheDir, { recursive: true });
    writeFileSync(
      join(outCacheDir, "catalog-verify-shard-cache-v1.json"),
      JSON.stringify({
        schema: CATALOG_VERIFY_CACHE_SCHEMA,
        verifier_fingerprint: fp,
        hmac: "f".repeat(64),
        verified_keys: [forgedKey],
      }),
      "utf8",
    );
    const badMacRes = runCatalogVerifyShard({
      shard: 1,
      shards: 1,
      repoRoot: fakeRepo,
      catalogDir: miniCat,
      cacheDir: outCacheDir,
      cacheKeyPath: keyPath,
      runCases: false,
      verifierFingerprintOverride: fp,
    });
    assert.equal(badMacRes.ok, false, "forged external cache with invalid HMAC must fail closed");
    assert.equal(badMacRes.cached, 0);
    assert.equal(badMacRes.failed, 1);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

test("catalog-verify-shard --paths-json decodes the list CI publishes and refuses unsafe paths", () => {
  const all = discoverCatalogBundles(join(ROOT, "catalog"));
  const target = all[0]!;
  const relFile = `${relative(ROOT, target.bundleDir).split("\\").join("/")}/manifest.json`;

  const tmp = mkdtempSync(join(tmpdir(), "zerolang-paths-json-"));
  try {
    const jsonFile = join(tmp, "changed.json");
    writeFileSync(jsonFile, JSON.stringify([relFile]), "utf8");
    const run = spawnSync(
      process.execPath,
      ["scripts/catalog-verify-shard.ts", "--paths-json", jsonFile, "--static-only", "--json"],
      { cwd: ROOT, encoding: "utf8" },
    );
    assert.equal(run.status, 0, run.stderr || run.stdout);
    const parsed = JSON.parse(run.stdout) as { ok: boolean; selectedBundles: number; selectionPaths: string[] | null };
    assert.equal(parsed.ok, true);
    assert.deepEqual(parsed.selectionPaths, [relFile]);
    assert.ok(parsed.selectedBundles !== null && parsed.selectedBundles >= 1);

    // A path a pull request controls may not reach git or a log with a control character in it.
    const controlFile = join(tmp, "control.json");
    writeFileSync(controlFile, JSON.stringify([`catalog/evil\nrun_ci=false`]), "utf8");
    const control = spawnSync(
      process.execPath,
      ["scripts/catalog-verify-shard.ts", "--paths-json", controlFile, "--static-only", "--json"],
      { cwd: ROOT, encoding: "utf8" },
    );
    assert.equal(control.status, 2, control.stdout);
    assert.match(control.stderr, /control character/);

    // Negative controls: malformed JSON and a non-string entry fail closed.
    const badJson = join(tmp, "bad.json");
    writeFileSync(badJson, "{not json", "utf8");
    const malformed = spawnSync(
      process.execPath,
      ["scripts/catalog-verify-shard.ts", "--paths-json", badJson],
      { cwd: ROOT, encoding: "utf8" },
    );
    assert.equal(malformed.status, 2);

    const badEntry = join(tmp, "entry.json");
    writeFileSync(badEntry, JSON.stringify([7]), "utf8");
    const entry = spawnSync(
      process.execPath,
      ["scripts/catalog-verify-shard.ts", "--paths-json", badEntry],
      { cwd: ROOT, encoding: "utf8" },
    );
    assert.equal(entry.status, 2);
    assert.match(entry.stderr, /not a string/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});
