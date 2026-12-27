import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { ROOT } from "./harness.ts";
import { VERIFIER_BUILD_FINGERPRINT } from "../src/verify/build-fingerprint.ts";
import {
  ALLOWED_VERIFY_CACHE_COMMANDS,
  computeVerifyCacheKey,
  createVerifyCacheCapability,
  evictToBudget,
  type VerifyCacheEntry,
} from "../src/verify/cache.ts";
import { verifyProject } from "../src/verify/project-verify.ts";
import {
  VERIFY_CACHE_FILENAME,
  VERIFY_CACHE_LOCK_FILENAME,
  VERIFY_CACHE_STAGING_FILENAME,
  openVerifyCacheKey,
  readVerifyCacheKey,
} from "../src/verify/safe-cache-io.ts";

function makeTempDir(prefix: string): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  if (process.platform !== "win32") {
    chmodSync(dir, 0o700);
  }
  return dir;
}

test("command allowlist: only the 4 read-only verify commands obtain a cache capability", () => {
  const base = makeTempDir("zl-cache-allow-");
  try {
    const cacheDir = join(base, "cache");
    const keyPath = join(base, "keydir", "cache-key");
    const env = { ZERO_NO_CACHE: "0" };

    for (const cmd of ALLOWED_VERIFY_CACHE_COMMANDS) {
      const cap = createVerifyCacheCapability({
        command: cmd,
        cacheDir,
        keyPathOverride: keyPath,
        cwd: base,
        env,
        fingerprintOverride: "sha256:testfp",
      });
      assert.notEqual(cap, null, `${cmd} must be allowed`);
      assert.equal(cap?.command, cmd);
    }

    const disallowed = [
      "create",
      "init",
      "new",
      "edit",
      "write",
      "catalog",
      "catalog place",
      "test",
      "run-leaf",
      "run-elf",
      "fuzz",
      "coverage",
      "audit",
      "observe",
      "rollback",
      "prove",
    ];
    for (const cmd of disallowed) {
      const cap = createVerifyCacheCapability({
        command: cmd,
        cacheDir,
        keyPathOverride: keyPath,
        cwd: base,
        env,
        fingerprintOverride: "sha256:testfp",
      });
      assert.equal(cap, null, `${cmd} must not obtain a cache capability`);
    }
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test("hard bypasses (--full, ZERO_NO_CACHE=1, ZERO_IR_SHADOW=1, ZERO_CACHE_MAX_KB=0, Windows default, Node dev default) disable caching", () => {
  const base = makeTempDir("zl-cache-bypass-");
  try {
    const cacheDir = join(base, "cache");
    const keyPath = join(base, "keydir", "cache-key");

    assert.equal(
      createVerifyCacheCapability({
        command: "verify",
        full: true,
        cacheDir,
        keyPathOverride: keyPath,
        cwd: base,
        env: { ZERO_NO_CACHE: "0" },
        fingerprintOverride: "sha256:testfp",
      }),
      null,
      "--full must always bypass",
    );

    assert.equal(
      createVerifyCacheCapability({
        command: "verify",
        cacheDir,
        keyPathOverride: keyPath,
        cwd: base,
        env: { ZERO_NO_CACHE: "1" },
        fingerprintOverride: "sha256:testfp",
      }),
      null,
      "ZERO_NO_CACHE=1 must override explicit cacheDir",
    );

    assert.equal(
      createVerifyCacheCapability({
        command: "verify",
        cacheDir,
        keyPathOverride: keyPath,
        cwd: base,
        env: { ZERO_NO_CACHE: "0", ZERO_IR_SHADOW: "1" },
        fingerprintOverride: "sha256:testfp",
      }),
      null,
      "ZERO_IR_SHADOW=1 must bypass",
    );

    assert.equal(
      createVerifyCacheCapability({
        command: "verify",
        cacheDir,
        keyPathOverride: keyPath,
        cwd: base,
        env: { ZERO_NO_CACHE: "0", ZERO_CACHE_MAX_KB: "0" },
        fingerprintOverride: "sha256:testfp",
      }),
      null,
      "ZERO_CACHE_MAX_KB=0 must disable cache",
    );

    assert.equal(
      createVerifyCacheCapability({
        command: "verify",
        cacheDir,
        keyPathOverride: keyPath,
        cwd: base,
        platform: "win32",
        env: {},
        fingerprintOverride: "sha256:testfp",
      }),
      null,
      "Windows must be disabled by default",
    );

    assert.equal(
      createVerifyCacheCapability({
        command: "verify",
        cacheDir,
        keyPathOverride: keyPath,
        cwd: base,
        env: {},
        fingerprintOverride: null,
      }),
      null,
      "Node dev mode (null fingerprint) must be disabled without explicit ZERO_NO_CACHE=0",
    );
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test("mandatory HMAC-SHA256 authentication, tamper rejection, wrong-key discard, waiver bypass, and zero hit writes", () => {
  const base = makeTempDir("zl-cache-hmac-");
  try {
    const cacheDir = join(base, "cache");
    const keyPath = join(base, "keydir", "cache-key");
    const keyPath2 = join(base, "keydir2", "cache-key");
    const env = { ZERO_NO_CACHE: "0" };

    const key = computeVerifyCacheKey({
      verifierFp: "sha256:fp1",
      unit: "leaf-v1",
      toolVersion: "0.18.1",
      target: "linux-x86_64",
      optionsDigest: "sha256:opts",
      inputDigest: "sha256:in",
    });

    // Write 1 entry and verify key created with 0600 + dir 0700.
    const cap1 = createVerifyCacheCapability({
      command: "verify-leaf",
      cacheDir,
      keyPathOverride: keyPath,
      cwd: base,
      env,
      fingerprintOverride: "sha256:fp1",
    });
    assert.notEqual(cap1, null);
    assert.equal(cap1!.get(key, "leaf-v1"), null);
    assert.equal(cap1!.stats.misses, 1);

    // Waiver bypass must never store or return cached entries.
    cap1!.set(key, "leaf-v1", '{"ok":true,"waived":true}', { waived: true });
    assert.equal(cap1!.stats.bypasses, 1);
    assert.equal(cap1!.flush(), false);

    cap1!.set(key, "leaf-v1", '{"ok":true,"code":"verified"}');
    assert.equal(cap1!.flush(), true);

    if (process.platform !== "win32") {
      assert.equal(statSync(keyPath).mode & 0o777, 0o600, "cache key must be 0600");
      assert.equal(statSync(join(base, "keydir")).mode & 0o777, 0o700, "key dir must be 0700");
      assert.equal(statSync(cacheDir).mode & 0o777, 0o700, "cache dir must be 0700");
      assert.equal(statSync(join(cacheDir, VERIFY_CACHE_FILENAME)).mode & 0o777, 0o600, "cache file must be 0600");
    }

    // Pure hit in a fresh capability performs 0 disk writes (ino + mtimeMs unchanged).
    const beforeStat = statSync(join(cacheDir, VERIFY_CACHE_FILENAME));
    const cap2 = createVerifyCacheCapability({
      command: "verify-leaf",
      cacheDir,
      keyPathOverride: keyPath,
      cwd: base,
      env,
      fingerprintOverride: "sha256:fp1",
    });
    assert.equal(cap2!.get(key, "leaf-v1"), '{"ok":true,"code":"verified"}');
    assert.equal(cap2!.get(key, "leaf-v1", { waived: true }), null, "waived lookup must bypass hit");
    assert.equal(cap2!.flush(), false, "pure hit must not flush to disk");
    const afterStat = statSync(join(cacheDir, VERIFY_CACHE_FILENAME));
    assert.equal(afterStat.ino, beforeStat.ino);
    assert.equal(afterStat.mtimeMs, beforeStat.mtimeMs);

    // Wrong key rejects entry and NEVER merges or re-signs it when writing a new entry.
    const capWrong = createVerifyCacheCapability({
      command: "verify-leaf",
      cacheDir,
      keyPathOverride: keyPath2,
      cwd: base,
      env,
      fingerprintOverride: "sha256:fp1",
    });
    assert.equal(capWrong!.get(key, "leaf-v1"), null);
    const key2 = computeVerifyCacheKey({
      verifierFp: "sha256:fp1",
      unit: "leaf-v1",
      toolVersion: "0.18.1",
      target: "linux-x86_64",
      optionsDigest: "sha256:opts2",
      inputDigest: "sha256:in2",
    });
    capWrong!.set(key2, "leaf-v1", '{"ok":true,"second":true}');
    assert.equal(capWrong!.flush(), true);
    const rawAfterWrong = readFileSync(join(cacheDir, VERIFY_CACHE_FILENAME), "utf8");
    assert.equal(rawAfterWrong.includes(key), false, "untrusted old entry must never be merged or re-signed");
    assert.equal(rawAfterWrong.includes(key2), true);

    // Tampering 1 byte of payload invalidates MAC.
    const tampered = rawAfterWrong.replace('\\"second\\":true', '\\"second\\":false');
    assert.notEqual(tampered, rawAfterWrong);
    writeFileSync(join(cacheDir, VERIFY_CACHE_FILENAME), tampered, { mode: 0o600 });
    const capTamper = createVerifyCacheCapability({
      command: "verify-leaf",
      cacheDir,
      keyPathOverride: keyPath2,
      cwd: base,
      env,
      fingerprintOverride: "sha256:fp1",
    });
    assert.equal(capTamper!.get(key2, "leaf-v1"), null);
    assert.ok(capTamper!.stats.rejectedMacs >= 1);
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test("safe-cache-io rejects symlinks, group/world-accessible dirs, and in-project / in-repo cache paths", () => {
  if (process.platform === "win32") return;
  const base = makeTempDir("zl-cache-safeio-");
  try {
    const realTarget = join(base, "real-dir");
    mkdirSync(realTarget, { mode: 0o700 });
    const symDir = join(base, "sym-dir");
    symlinkSync(realTarget, symDir);

    const keyPath = join(base, "keydir", "cache-key");
    const env = { ZERO_NO_CACHE: "0" };

    // Symlink cache directory refused.
    assert.equal(
      createVerifyCacheCapability({
        command: "verify",
        cacheDir: symDir,
        keyPathOverride: keyPath,
        cwd: base,
        env,
        fingerprintOverride: "sha256:fp1",
      }),
      null,
    );

    // Group/world-accessible directory refused.
    const looseDir = join(base, "loose-dir");
    mkdirSync(looseDir, { mode: 0o755 });
    chmodSync(looseDir, 0o755);
    assert.equal(
      createVerifyCacheCapability({
        command: "verify",
        cacheDir: looseDir,
        keyPathOverride: keyPath,
        cwd: base,
        env,
        fingerprintOverride: "sha256:fp1",
      }),
      null,
    );

    // Cache directory inside active project or git root refused.
    const fakeRepo = join(base, "repo");
    mkdirSync(join(fakeRepo, ".git"), { recursive: true });
    assert.equal(
      createVerifyCacheCapability({
        command: "verify",
        cacheDir: join(fakeRepo, ".cache-inside"),
        projectDir: fakeRepo,
        keyPathOverride: keyPath,
        cwd: fakeRepo,
        env,
        fingerprintOverride: "sha256:fp1",
      }),
      null,
    );

    // Symlink key file refused.
    const realKey = join(base, "real-key");
    writeFileSync(realKey, "a".repeat(64) + "\n", { mode: 0o600 });
    const symKeyDir = join(base, "symkeydir");
    mkdirSync(symKeyDir, { mode: 0o700 });
    const symKey = join(symKeyDir, "cache-key");
    symlinkSync(realKey, symKey);
    assert.equal(readVerifyCacheKey([], symKey), null);
    assert.equal(openVerifyCacheKey([], symKey), null);
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test("512 KiB default cap, FIFO oldest-first eviction down to 85%, dead-PID lock recovery, and single fixed staging file", () => {
  const base = makeTempDir("zl-cache-evict-");
  try {
    const cacheDir = join(base, "cache");
    const keyPath = join(base, "keydir", "cache-key");
    const env = { ZERO_NO_CACHE: "0" };

    // Use 64 KiB cap override to verify FIFO eviction deterministically and quickly.
    const cap = createVerifyCacheCapability({
      command: "verify-elf",
      cacheDir,
      keyPathOverride: keyPath,
      cwd: base,
      env,
      maxKbOverride: 64,
      fingerprintOverride: "sha256:fp1",
    });
    assert.notEqual(cap, null);
    assert.equal(cap!.maxBytes, 64 * 1024);

    // Plant a dead-PID lockfile and leftover staging file before flushing; both must be recovered cleanly.
    writeFileSync(
      join(cacheDir, VERIFY_CACHE_LOCK_FILENAME),
      JSON.stringify({ pid: 999_999_999, createdAtMs: Date.now() }) + "\n",
      { mode: 0o600 },
    );
    writeFileSync(join(cacheDir, VERIFY_CACHE_STAGING_FILENAME), "leftover", { mode: 0o600 });

    const payload = "x".repeat(4000);
    const keys: string[] = [];
    for (let i = 0; i < 24; i++) {
      const k = computeVerifyCacheKey({
        verifierFp: "sha256:fp1",
        unit: "catalog-v1",
        toolVersion: "0.18.1",
        target: "linux-x86_64",
        optionsDigest: `opt-${String(i)}`,
        inputDigest: `in-${String(i)}`,
      });
      keys.push(k);
      cap!.set(k, "catalog-v1", payload);
    }
    assert.equal(cap!.flush(), true);

    const cachePath = join(cacheDir, VERIFY_CACHE_FILENAME);
    const size = statSync(cachePath).size;
    assert.ok(size <= 64 * 1024, `cache size ${String(size)} exceeded 64 KiB cap`);
    assert.ok(size <= Math.floor(64 * 1024 * 0.85) + 512, `expected eviction to ~85% budget, got ${String(size)}`);
    assert.equal(existsSync(join(cacheDir, VERIFY_CACHE_STAGING_FILENAME)), false, "staging file cleaned");
    assert.equal(existsSync(join(cacheDir, VERIFY_CACHE_LOCK_FILENAME)), false, "lock file cleaned");
    assert.deepEqual(readdirSync(cacheDir), [VERIFY_CACHE_FILENAME]);

    // Oldest entry evicted, newest entry preserved.
    const capRead = createVerifyCacheCapability({
      command: "verify-elf",
      cacheDir,
      keyPathOverride: keyPath,
      cwd: base,
      env,
      maxKbOverride: 64,
      fingerprintOverride: "sha256:fp1",
    });
    assert.equal(capRead!.get(keys[0]!, "catalog-v1"), null, "oldest entry must be evicted first");
    assert.equal(capRead!.get(keys[keys.length - 1]!, "catalog-v1"), payload, "newest entry must survive");

    // Live-PID lockfile must not be stolen.
    writeFileSync(
      join(cacheDir, VERIFY_CACHE_LOCK_FILENAME),
      JSON.stringify({ pid: process.pid, createdAtMs: Date.now() }) + "\n",
      { mode: 0o600 },
    );
    capRead!.set("live-lock-key", "catalog-v1", "ok");
    assert.equal(capRead!.flush(), false, "must not steal lock held by live PID");
    rmSync(join(cacheDir, VERIFY_CACHE_LOCK_FILENAME), { force: true });
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});

test("build fingerprint: Node dev stub stays null and scripts/build-zero.ts computes deterministic sha256", () => {
  assert.equal(VERIFIER_BUILD_FINGERPRINT, null);
  const r1 = spawnSync(process.execPath, ["scripts/build-zero.ts", "--print-fingerprint"], {
    cwd: ROOT,
    encoding: "utf8",
  });
  const r2 = spawnSync(process.execPath, ["scripts/build-zero.ts", "--print-fingerprint"], {
    cwd: ROOT,
    encoding: "utf8",
  });
  assert.equal(r1.status, 0, r1.stderr);
  assert.equal(r2.status, 0, r2.stderr);
  assert.match(r1.stdout.trim(), /^sha256:[0-9a-f]{64}$/);
  assert.equal(r1.stdout.trim(), r2.stdout.trim());
});

test("bulk eviction bounds work to one serialization on 4,000 entries and a 1,500-range verifyProject run", () => {
  const base = makeTempDir("zl-cache-many-ranges-");
  try {
    // 1. Direct evictToBudget work bound on 4,000 entries with a 64 KiB cap:
    //    must serialize at most the newest entries that fit (+1 that trips cap), never all 4,000.
    const capBytes = 64 * 1024;
    const synthetic: VerifyCacheEntry[] = [];
    const payload = '{"ok":true,"code":"verified","pad":"' + "a".repeat(200) + '"}';
    const fakeMac = "0".repeat(64);
    for (let i = 0; i < 4000; i++) {
      synthetic.push({
        key: String(i).padStart(64, "0"),
        unit: "leaf-v1",
        verifier_fp: "sha256:fp1",
        gen: i + 1,
        payload,
        mac: fakeMac,
      });
    }
    const evRes = evictToBudget(synthetic, capBytes);
    assert.ok(evRes.buf.length <= capBytes, `size ${String(evRes.buf.length)} exceeded cap`);
    assert.ok(
      evRes.buf.length <= Math.floor(capBytes * 0.85),
      `expected eviction <= 85% budget, got ${String(evRes.buf.length)}`,
    );
    assert.ok(
      evRes.serializedEntries <= 250,
      `expected O(cap) serialized entries, got ${String(evRes.serializedEntries)}`,
    );
    assert.ok(evRes.evicted > 3750, `expected > 3750 evicted entries, got ${String(evRes.evicted)}`);

    // 2. VerifyCacheCapability flush on 4,000 pending entries performs exactly 1 full serialization.
    const unitCacheDir = join(base, "unit-cache");
    const keyPath = join(base, "keydir", "cache-key");
    const env = { ZERO_NO_CACHE: "0" };
    const capBulk = createVerifyCacheCapability({
      command: "verify",
      cacheDir: unitCacheDir,
      keyPathOverride: keyPath,
      cwd: base,
      env,
      maxKbOverride: 64,
      fingerprintOverride: "sha256:fp1",
    });
    assert.notEqual(capBulk, null);
    let firstKey = "";
    let lastKey = "";
    for (let i = 0; i < 4000; i++) {
      const k = computeVerifyCacheKey({
        verifierFp: "sha256:fp1",
        unit: "leaf-v1",
        toolVersion: "0.18.1",
        target: "linux-x86_64",
        optionsDigest: "opt",
        inputDigest: `in-${String(i)}`,
      });
      if (i === 0) firstKey = k;
      if (i === 3999) lastKey = k;
      capBulk!.set(k, "leaf-v1", payload);
    }
    assert.equal(capBulk!.flush(), true);
    assert.equal(capBulk!.stats.flushSerializations, 1, "flush must serialize the cache file exactly once");
    assert.ok(
      capBulk!.stats.serializedEntries <= 250,
      `expected bounded serializedEntries, got ${String(capBulk!.stats.serializedEntries)}`,
    );
    assert.ok(statSync(join(unitCacheDir, VERIFY_CACHE_FILENAME)).size <= capBytes);

    const capVerifyBulk = createVerifyCacheCapability({
      command: "verify",
      cacheDir: unitCacheDir,
      keyPathOverride: keyPath,
      cwd: base,
      env,
      maxKbOverride: 64,
      fingerprintOverride: "sha256:fp1",
    });
    assert.equal(capVerifyBulk!.get(firstKey, "leaf-v1"), null, "oldest key must be evicted");
    assert.equal(capVerifyBulk!.get(lastKey, "leaf-v1"), payload, "newest key must survive and pass HMAC");

    // 3. End-to-end many-range project: 1,500 distinct authored leaf ranges verified in one run.
    const projDir = join(base, "many-range-proj");
    mkdirSync(join(projDir, "tests"), { recursive: true });
    const rangeCount = 1500;
    const stride = 6; // `mov eax, imm32; ret` (`b8 <4 bytes> c3`) — unique bytes per range -> 1,500 distinct keys!
    const appBuf = Buffer.alloc(rangeCount * stride);
    const ranges: {
      range_id: string;
      file_offset: number;
      capacity: number;
      used_length: number;
      allowed_edges: string[];
    }[] = [];
    for (let i = 0; i < rangeCount; i++) {
      const off = i * stride;
      appBuf[off] = 0xb8;
      appBuf.writeUInt32LE(i, off + 1);
      appBuf[off + 5] = 0xc3;
      ranges.push({
        range_id: `r${String(i)}`,
        file_offset: off,
        capacity: stride,
        used_length: stride,
        allowed_edges: [],
      });
    }
    writeFileSync(join(projDir, "app"), appBuf);
    writeFileSync(join(projDir, "intent.md"), "# many-range verify cache eviction test\n");
    writeFileSync(
      join(projDir, "tests", "public.json"),
      JSON.stringify({ schema: "zerolang-tests-v1", cases: [] }) + "\n",
    );
    writeFileSync(
      join(projDir, "project.json"),
      JSON.stringify(
        {
          schema: "zerolang-project-v1",
          target: "linux-x86_64",
          abi: "zerolang-leaf-v1",
          ranges,
        },
        null,
        2,
      ) + "\n",
    );

    const projCacheDir = join(base, "proj-cache");
    const capProj1 = createVerifyCacheCapability({
      command: "verify",
      cacheDir: projCacheDir,
      projectDir: projDir,
      keyPathOverride: keyPath,
      cwd: base,
      env,
      maxKbOverride: 64,
      fingerprintOverride: "sha256:fp1",
    });
    assert.notEqual(capProj1, null);
    const rep1 = verifyProject({
      projectDir: projDir,
      verifierVersion: "0.18.1",
      verifyCache: capProj1,
    });
    assert.equal(rep1.ok, true, rep1.message);
    assert.equal(rep1.ranges.length, rangeCount);
    assert.equal(capProj1!.flush(), true);
    assert.equal(capProj1!.stats.flushSerializations, 1, "many-range flush must serialize once");
    assert.ok(
      capProj1!.stats.serializedEntries <= 300,
      `many-range flush serialized too many entries: ${String(capProj1!.stats.serializedEntries)}`,
    );
    assert.ok(capProj1!.stats.evictions > 1000, "oldest ranges beyond 64 KiB cap must be evicted");
    assert.ok(statSync(join(projCacheDir, VERIFY_CACHE_FILENAME)).size <= capBytes);

    // Follow-up verifyProject hits the surviving newest entries and stays bounded.
    const capProj2 = createVerifyCacheCapability({
      command: "verify",
      cacheDir: projCacheDir,
      projectDir: projDir,
      keyPathOverride: keyPath,
      cwd: base,
      env,
      maxKbOverride: 64,
      fingerprintOverride: "sha256:fp1",
    });
    assert.notEqual(capProj2, null);
    const rep2 = verifyProject({
      projectDir: projDir,
      verifierVersion: "0.18.1",
      verifyCache: capProj2,
    });
    assert.equal(rep2.ok, true, rep2.message);
    assert.ok(capProj2!.stats.hits > 50, `expected surviving newest ranges to hit, got ${String(capProj2!.stats.hits)}`);
    assert.ok(capProj2!.stats.misses > 1000, "evicted oldest ranges must miss and re-verify live");
    assert.equal(capProj2!.flush(), true);
    assert.equal(capProj2!.stats.flushSerializations, 1);
    assert.ok(statSync(join(projCacheDir, VERIFY_CACHE_FILENAME)).size <= capBytes);
  } finally {
    rmSync(base, { recursive: true, force: true });
  }
});
