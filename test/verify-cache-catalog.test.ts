import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { cpSync, existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import {
  auditedSyscallPrimitives,
  catalogRoot,
  createCatalogSnapshotRegistry,
  resolveBundle,
} from "../src/catalog/place.ts";
import { validateBundleDir } from "../src/catalog/validate.ts";
import { createVerifyCacheCapability } from "../src/verify/cache.ts";
import { VERIFY_CACHE_FILENAME } from "../src/verify/safe-cache-io.ts";
import { ROOT, cli } from "./harness.ts";

function runZero(args: readonly string[], extraEnv: Record<string, string>): { status: number; stdout: string; stderr: string } {
  const { file, prefix } = cli();
  const r = spawnSync(file, [...prefix, ...args], {
    cwd: ROOT,
    env: { ...process.env, ...extraEnv },
    encoding: "utf8",
    timeout: 30_000,
  });
  return { status: r.status ?? -1, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

function withTempDir<T>(prefix: string, fn: (dir: string) => T): T {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  try {
    return fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("catalog-v1 cache: exact hit/miss/0-hit-write identities on auditedSyscallPrimitives and resolveBundle", () => {
  withTempDir("zl-cat-cache-", (root) => {
    const cacheDir = join(root, "cache");
    const keyPath = join(root, "cache-key");
    const fp = "sha256:test-catalog-v1-fp";
    const env = { ZERO_NO_CACHE: "0" };

    // Cold run: misses on every audited syscall primitive, writes & flushes once.
    const cap1 = createVerifyCacheCapability({
      command: "verify",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(cap1 !== null);
    const reg1 = createCatalogSnapshotRegistry(catalogRoot(), cap1);
    const audited1 = auditedSyscallPrimitives(reg1);
    assert.ok(audited1.size > 0, "catalog should contain audited syscall primitives");
    assert.equal(cap1.stats.hits, 0);
    assert.equal(cap1.stats.misses, audited1.size);
    assert.equal(cap1.stats.writes, audited1.size);
    assert.equal(cap1.flush(), true);

    const cachePath = join(cacheDir, VERIFY_CACHE_FILENAME);
    assert.ok(existsSync(cachePath));
    const mtimeAfterCold = statSync(cachePath).mtimeMs;

    // Warm run with brand-new capability & brand-new CatalogSnapshotRegistry:
    // 100% hits, 0 misses, 0 writes, 0 disk flushes, identical map contents.
    const cap2 = createVerifyCacheCapability({
      command: "verify-elf",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(cap2 !== null);
    const reg2 = createCatalogSnapshotRegistry(catalogRoot(), cap2);
    const audited2 = auditedSyscallPrimitives(reg2);
    assert.equal(audited2.size, audited1.size);
    for (const [sha, entry1] of audited1) {
      assert.deepEqual(audited2.get(sha), entry1);
    }
    assert.equal(cap2.stats.hits, audited1.size);
    assert.equal(cap2.stats.misses, 0);
    assert.equal(cap2.stats.writes, 0);
    assert.equal(cap2.flush(), false);
    assert.equal(statSync(cachePath).mtimeMs, mtimeAfterCold, "pure hits must not rewrite cache file");
  });
});

test("catalog-v1 cache: mutation of sealed bundle bytes and cache MAC tamper both fail closed", () => {
  withTempDir("zl-cat-mut-", (root) => {
    const fakeCatalog = join(root, "catalog");
    const srcBundleDir = join(catalogRoot(), "core", "strlen@0.0.0");
    const dstBundleDir = join(fakeCatalog, "core", "strlen@0.0.0");
    cpSync(srcBundleDir, dstBundleDir, { recursive: true });

    const validated = validateBundleDir(dstBundleDir);
    assert.equal(validated.ok, true);
    const bundleDigest = validated.bundleDigest as string;
    const record = { id: "core/strlen", version: "0.0.0", bundle_digest: bundleDigest };

    const cacheDir = join(root, "cache");
    const keyPath = join(root, "cache-key");
    const fp = "sha256:test-catalog-mut-fp";
    const env = { ZERO_NO_CACHE: "0" };

    // Warm the cache on the intact copied bundle.
    const cap1 = createVerifyCacheCapability({
      command: "verify",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(cap1 !== null);
    const reg1 = createCatalogSnapshotRegistry(fakeCatalog, cap1);
    const res1 = resolveBundle(record, reg1);
    assert.equal(res1.ok, true);
    assert.equal(cap1.stats.misses, 1);
    assert.equal(cap1.flush(), true);

    // Tamper 1 byte in verify-v3.cache -> MAC rejected, live verification still runs and succeeds.
    const cachePath = join(cacheDir, VERIFY_CACHE_FILENAME);
    const rawCache = readFileSync(cachePath, "utf8");
    const tampered = rawCache.replace("self_verified", "self_verifieX");
    assert.notEqual(tampered, rawCache);
    writeFileSync(cachePath, tampered, "utf8");
    const capTamper = createVerifyCacheCapability({
      command: "verify",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capTamper !== null);
    const regTamper = createCatalogSnapshotRegistry(fakeCatalog, capTamper);
    const resTamper = resolveBundle(record, regTamper);
    assert.equal(resTamper.ok, true);
    assert.equal(capTamper.stats.hits, 0);
    assert.equal(capTamper.stats.misses, 1);
    assert.ok(capTamper.stats.rejectedMacs > 0, "tampered MAC must be rejected");

    // Mutate 1 byte in code.hex on disk -> validateBundleDir runs fresh and refuses even with warm cache.
    const codeHexPath = join(dstBundleDir, "x86_64", "code.hex");
    const origHex = readFileSync(codeHexPath, "utf8");
    writeFileSync(codeHexPath, origHex + "\n; mutated\n", "utf8");
    const capMut = createVerifyCacheCapability({
      command: "verify",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capMut !== null);
    const regMut = createCatalogSnapshotRegistry(fakeCatalog, capMut);
    const resMut = resolveBundle(record, regMut);
    assert.equal(resMut.ok, false, "mutated bundle must be refused by live validateBundleDir");
    assert.equal(capMut.stats.hits, 0);
  });
});

test("catalog-v1 CLI equivalence & allowlist: cache ON matches cache OFF byte-for-byte; --full and non-allowlisted commands perform zero cache I/O", () => {
  withTempDir("zl-cat-cli-", (root) => {
    const projDir = join(root, "proj");
    const cacheDir = join(root, "cache");
    const cacheKey = join(root, "cache-key");
    const receiptKey = join(root, "receipt-key");

    const createRes = runZero(
      ["create", projDir, "--range", "call:4096:128", "--range", "strlen:4224:128", "--leaf", "31 c0 c3"],
      { ZEROLANG_KEY_FILE: receiptKey },
    );
    assert.equal(createRes.status, 0, createRes.stdout + createRes.stderr);

    // Place a catalog bundle into the empty `strlen` range so `verify` and `verify-elf` exercise `resolveBundle` + `catalog-v1`.
    const placeRes = runZero(["catalog", "place", "--project", projDir, "--id", "core/strlen", "--range", "strlen"], {
      ZERO_NO_CACHE: "0",
      ZERO_CACHE_DIR: cacheDir,
      ZEROLANG_KEY_FILE: receiptKey,
      ZEROLANG_CACHE_KEY_FILE: cacheKey,
    });
    assert.equal(placeRes.status, 0, placeRes.stdout + placeRes.stderr);
    assert.equal(
      existsSync(join(cacheDir, VERIFY_CACHE_FILENAME)),
      false,
      "non-allowlisted `catalog place` must perform zero cache writes",
    );

    // Baseline with cache OFF (ZERO_NO_CACHE=1) on placed-catalog `verify` and `elf64-pie` `verify-elf`.
    const offVerify = runZero(["verify", "--project", projDir], {
      ZERO_NO_CACHE: "1",
      ZEROLANG_KEY_FILE: receiptKey,
      ZEROLANG_CACHE_KEY_FILE: cacheKey,
    });
    assert.equal(offVerify.status, 0, offVerify.stdout + offVerify.stderr);

    const elfProjDir = join(root, "elf-proj");
    const createElf = runZero(["create", elfProjDir, "--template", "elf64-pie"], {
      ZEROLANG_KEY_FILE: receiptKey,
    });
    assert.equal(createElf.status, 0, createElf.stdout + createElf.stderr);

    const offElf = runZero(["verify-elf", "--elf", join(elfProjDir, "app"), "--project", elfProjDir], {
      ZERO_NO_CACHE: "1",
      ZEROLANG_KEY_FILE: receiptKey,
      ZEROLANG_CACHE_KEY_FILE: cacheKey,
    });
    assert.equal(offElf.status, 0, offElf.stdout + offElf.stderr);

    // Non-allowlisted command (`audit`) with cache opted-in must NOT create the cache file.
    const auditRes = runZero(["audit", "--project", projDir], {
      ZERO_NO_CACHE: "0",
      ZERO_CACHE_DIR: cacheDir,
      ZEROLANG_KEY_FILE: receiptKey,
      ZEROLANG_CACHE_KEY_FILE: cacheKey,
    });
    assert.equal(auditRes.status, 0, auditRes.stdout + auditRes.stderr);
    assert.equal(existsSync(join(cacheDir, VERIFY_CACHE_FILENAME)), false, "non-allowlisted audit must not write cache");

    // Hard bypass (`verify --full --cache-dir ...`) must NOT create the cache file.
    const fullBypass = runZero(["verify", "--project", projDir, "--full", "--cache-dir", cacheDir], {
      ZERO_NO_CACHE: "0",
      ZEROLANG_KEY_FILE: receiptKey,
      ZEROLANG_CACHE_KEY_FILE: cacheKey,
    });
    assert.equal(fullBypass.status, 0, fullBypass.stdout + fullBypass.stderr);
    assert.equal(existsSync(join(cacheDir, VERIFY_CACHE_FILENAME)), false, "--full must bypass cache even with --cache-dir");

    // Cold + warm `verify` with cache ON must match cache OFF byte-for-byte.
    const onVerifyCold = runZero(["verify", "--project", projDir, "--cache-dir", cacheDir], {
      ZERO_NO_CACHE: "0",
      ZEROLANG_KEY_FILE: receiptKey,
      ZEROLANG_CACHE_KEY_FILE: cacheKey,
    });
    assert.equal(onVerifyCold.status, 0, onVerifyCold.stdout + onVerifyCold.stderr);
    assert.equal(onVerifyCold.stdout, offVerify.stdout, "cold cache ON must match cache OFF byte-for-byte");
    assert.equal(existsSync(join(cacheDir, VERIFY_CACHE_FILENAME)), true, "verify must populate cache file");

    const mtime1 = statSync(join(cacheDir, VERIFY_CACHE_FILENAME)).mtimeMs;
    const onVerifyWarm = runZero(["verify", "--project", projDir, "--cache-dir", cacheDir], {
      ZERO_NO_CACHE: "0",
      ZEROLANG_KEY_FILE: receiptKey,
      ZEROLANG_CACHE_KEY_FILE: cacheKey,
    });
    assert.equal(onVerifyWarm.status, 0, onVerifyWarm.stdout + onVerifyWarm.stderr);
    assert.equal(onVerifyWarm.stdout, offVerify.stdout, "warm cache ON must match cache OFF byte-for-byte");
    assert.equal(statSync(join(cacheDir, VERIFY_CACHE_FILENAME)).mtimeMs, mtime1, "warm verify must do 0 cache writes");

    // Cold + warm `verify-elf` with cache ON must match cache OFF byte-for-byte.
    const onElfCold = runZero(["verify-elf", "--elf", join(elfProjDir, "app"), "--project", elfProjDir, "--cache-dir", cacheDir], {
      ZERO_NO_CACHE: "0",
      ZEROLANG_KEY_FILE: receiptKey,
      ZEROLANG_CACHE_KEY_FILE: cacheKey,
    });
    assert.equal(onElfCold.status, 0, onElfCold.stdout + onElfCold.stderr);
    assert.equal(onElfCold.stdout, offElf.stdout, "cold verify-elf with cache ON must match cache OFF byte-for-byte");

    const mtime2 = statSync(join(cacheDir, VERIFY_CACHE_FILENAME)).mtimeMs;
    const onElfWarm = runZero(["verify-elf", "--elf", join(elfProjDir, "app"), "--project", elfProjDir, "--cache-dir", cacheDir], {
      ZERO_NO_CACHE: "0",
      ZEROLANG_KEY_FILE: receiptKey,
      ZEROLANG_CACHE_KEY_FILE: cacheKey,
    });
    assert.equal(onElfWarm.status, 0, onElfWarm.stdout + onElfWarm.stderr);
    assert.equal(onElfWarm.stdout, offElf.stdout, "warm verify-elf with cache ON must match cache OFF byte-for-byte");
    assert.equal(statSync(join(cacheDir, VERIFY_CACHE_FILENAME)).mtimeMs, mtime2, "warm verify-elf must do 0 cache writes");
  });
});
