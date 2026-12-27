import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  CATALOG_VERIFY_SHARD_SCHEMA,
  computeVerifierTreeFingerprint,
  discoverCatalogBundles,
  reconcileBundleShards,
  runCatalogVerifyShard,
} from "../scripts/catalog-verify-shard.ts";
import { ROOT } from "./harness.ts";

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
    cpSync(join(ROOT, "catalog/core/memchr@0.0.0"), join(miniCat, "core/memchr@0.0.0"), { recursive: true });
    cpSync(join(ROOT, "catalog/math/rotl_u64@0.0.0"), join(miniCat, "math/rotl_u64@0.0.0"), { recursive: true });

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
