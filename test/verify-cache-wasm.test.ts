import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { createVerifyCacheCapability } from "../src/verify/cache.ts";
import { verifyProject } from "../src/verify/project-verify.ts";
import { VERIFY_CACHE_FILENAME } from "../src/verify/safe-cache-io.ts";
import {
  WASM32_BROWSER_PROFILE,
  WASM32_LEAF_PROFILE,
  WASM32_THREADS_PROFILE,
  WASM64_LEAF_PROFILE,
} from "../src/wasm/targets.ts";
import { verifyWasmModuleLeaf, type WasmWaiverChecker } from "../src/wasm/verify-leaf.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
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

// Valid minimal wasm32 module: (module (memory 1 1) (func (export "add") (param i32 i32) (result i32) local.get 0 local.get 1 i32.add))
const ADD_WASM_MODULE: number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  0x07, 0x07, 0x01, 0x03, 0x61, 0x64, 0x64, 0x00, 0x00,
  0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0b,
];

// Wasm32 module with a `non-monotone-back-edge` loop (+1 then -1 on local 0) that passes ONLY when waived by `waiverChecker`.
const WAIVABLE_LOOP_BODY: number[] = [
  0x01, 0x01, 0x7f,
  0x03, 0x40,
  0x20, 0x00, 0x41, 0x01, 0x6a, 0x21, 0x00,
  0x20, 0x00, 0x41, 0x01, 0x6b, 0x21, 0x00,
  0x20, 0x00, 0x0d, 0x00,
  0x0b,
  0x0b,
];
const WAIVABLE_LOOP_WASM_MODULE: number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  0x01, 0x04, 0x01, 0x60, 0x00, 0x00,
  0x03, 0x02, 0x01, 0x00,
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  0x07, 0x08, 0x01, 0x04, 0x73, 0x70, 0x69, 0x6e, 0x00, 0x00,
  0x0a, WAIVABLE_LOOP_BODY.length + 2, 0x01, WAIVABLE_LOOP_BODY.length, ...WAIVABLE_LOOP_BODY,
];

test("wasm-mod-v1 cache: exact hit/miss/0-hit-write identities and full WasmLeafVerifyResult reconstruction", () => {
  withTempDir("zl-wasm-cache-", (root) => {
    const cacheDir = join(root, "cache");
    const keyPath = join(root, "cache-key");
    const fp = "sha256:test-wasm-v1-fp";
    const env = { ZERO_NO_CACHE: "0" };

    const offRes = verifyWasmModuleLeaf(ADD_WASM_MODULE, { profile: WASM32_LEAF_PROFILE });
    assert.equal(offRes.ok, true);

    const capCold = createVerifyCacheCapability({
      command: "verify-wasm-leaf",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capCold !== null);
    const coldRes = verifyWasmModuleLeaf(ADD_WASM_MODULE, {
      profile: WASM32_LEAF_PROFILE,
      verifyCache: capCold,
    });
    assert.deepEqual(coldRes, offRes);
    assert.equal(capCold.stats.hits, 0);
    assert.equal(capCold.stats.misses, 1);
    assert.equal(capCold.stats.writes, 1);
    assert.equal(capCold.flush(), true);

    const cacheFile = join(cacheDir, VERIFY_CACHE_FILENAME);
    const mtimeAfterCold = statSync(cacheFile).mtimeMs;

    const capWarm = createVerifyCacheCapability({
      command: "verify-wasm-leaf",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capWarm !== null);
    const warmRes = verifyWasmModuleLeaf(ADD_WASM_MODULE, {
      profile: WASM32_LEAF_PROFILE,
      verifyCache: capWarm,
    });
    assert.deepEqual(warmRes, offRes, "reconstructed WasmLeafVerifyResult must match uncached result deeply");
    assert.equal(capWarm.stats.hits, 1);
    assert.equal(capWarm.stats.misses, 0);
    assert.equal(capWarm.stats.writes, 0);
    assert.equal(capWarm.flush(), false);
    assert.equal(statSync(cacheFile).mtimeMs, mtimeAfterCold, "pure warm hit must do 0 disk writes");
  });
});

test("wasm-mod-v1 soundness: waiverChecker hard bypass, tri-state assumeLeafAbi, entryAbiPrecondition/entryExportName, option mutations, and threads/wasm64 exclusions", () => {
  withTempDir("zl-wasm-sound-", (root) => {
    const cacheDir = join(root, "cache");
    const keyPath = join(root, "cache-key");
    const fp = "sha256:test-wasm-sound-fp";
    const env = { ZERO_NO_CACHE: "0" };

    // 1. Hard bypass when waiverChecker !== null: waiving a violation must NEVER store a cache entry,
    //    and removing the waiver immediately refuses.
    const waiveAll: WasmWaiverChecker = () => "exc-wasm-1";
    const capWaiv = createVerifyCacheCapability({
      command: "verify",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capWaiv !== null);
    const waivedRes = verifyWasmModuleLeaf(WAIVABLE_LOOP_WASM_MODULE, {
      profile: WASM32_LEAF_PROFILE,
      waiverChecker: waiveAll,
      verifyCache: capWaiv,
    });
    assert.equal(waivedRes.ok, true, "waived loop passes with waiverChecker");
    assert.equal(capWaiv.stats.hits, 0);
    assert.equal(capWaiv.stats.writes, 0, "waiverChecker !== null must never store cache entry");
    assert.equal(capWaiv.stats.bypasses, 1);

    // Removing the waiver must refuse immediately with 0 hits.
    const capNoWaiv = createVerifyCacheCapability({
      command: "verify",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capNoWaiv !== null);
    const unwaivedRes = verifyWasmModuleLeaf(WAIVABLE_LOOP_WASM_MODULE, {
      profile: WASM32_LEAF_PROFILE,
      waiverChecker: null,
      verifyCache: capNoWaiv,
    });
    assert.equal(unwaivedRes.ok, false, "removing exception must immediately refuse");
    assert.equal(capNoWaiv.stats.hits, 0);

    // 2. Tri-state assumeLeafAbi (undefined vs true vs false) & entryAbiPrecondition / entryExportName must all get distinct keys.
    const capTri = createVerifyCacheCapability({
      command: "verify-wasm-leaf",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capTri !== null);
    assert.equal(
      verifyWasmModuleLeaf(ADD_WASM_MODULE, { profile: WASM32_LEAF_PROFILE, verifyCache: capTri }).ok,
      true,
    );
    assert.equal(
      verifyWasmModuleLeaf(ADD_WASM_MODULE, { profile: WASM32_LEAF_PROFILE, assumeLeafAbi: true, verifyCache: capTri }).ok,
      true,
    );
    assert.equal(
      verifyWasmModuleLeaf(ADD_WASM_MODULE, { profile: WASM32_LEAF_PROFILE, assumeLeafAbi: false, verifyCache: capTri }).ok,
      true,
    );
    assert.equal(
      verifyWasmModuleLeaf(ADD_WASM_MODULE, {
        profile: WASM32_LEAF_PROFILE,
        entryAbiPrecondition: { kind: "none" },
        verifyCache: capTri,
      }).ok,
      true,
    );
    assert.equal(
      verifyWasmModuleLeaf(ADD_WASM_MODULE, {
        profile: WASM32_LEAF_PROFILE,
        entryExportName: "add",
        verifyCache: capTri,
      }).ok,
      true,
    );
    assert.equal(
      verifyWasmModuleLeaf(ADD_WASM_MODULE, {
        profile: WASM32_LEAF_PROFILE,
        funcSelector: "add",
        verifyCache: capTri,
      }).ok,
      true,
    );
    assert.equal(
      verifyWasmModuleLeaf(ADD_WASM_MODULE, {
        profile: WASM32_LEAF_PROFILE,
        funcSelector: 0,
        verifyCache: capTri,
      }).ok,
      true,
    );
    assert.equal(
      verifyWasmModuleLeaf(ADD_WASM_MODULE, {
        profile: WASM32_LEAF_PROFILE,
        ptrAlign: 4,
        verifyCache: capTri,
      }).ok,
      true,
    );
    assert.equal(
      verifyWasmModuleLeaf(ADD_WASM_MODULE, {
        profile: WASM32_LEAF_PROFILE,
        workerOnly: true,
        verifyCache: capTri,
      }).ok,
      true,
    );
    assert.equal(capTri.stats.hits, 0, "every distinct WasmModuleVerifyOptions combination must miss");
    assert.equal(capTri.stats.misses, 9);

    // 2b. Lone UTF-16 surrogate vs U+FFFD in entryExportName must produce distinct keys (0 hits).
    assert.equal(
      verifyWasmModuleLeaf(ADD_WASM_MODULE, {
        profile: WASM32_LEAF_PROFILE,
        entryExportName: "\uD800",
        verifyCache: capTri,
      }).ok,
      true,
    );
    assert.equal(
      verifyWasmModuleLeaf(ADD_WASM_MODULE, {
        profile: WASM32_LEAF_PROFILE,
        entryExportName: "\uFFFD",
        verifyCache: capTri,
      }).ok,
      true,
    );
    assert.equal(capTri.stats.hits, 0, "lone surrogate \\uD800 and \\uFFFD must never collide in wasm-mod-v1 key");
    assert.equal(capTri.stats.misses, 11);

    // 3. Excluded targets (wasm32-threads, wasm64) skip cache fail-closed (0 hits, 0 writes).
    const capExcl = createVerifyCacheCapability({
      command: "verify-wasm-leaf",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capExcl !== null);
    verifyWasmModuleLeaf(ADD_WASM_MODULE, { profile: WASM32_THREADS_PROFILE, verifyCache: capExcl });
    verifyWasmModuleLeaf(ADD_WASM_MODULE, { profile: WASM64_LEAF_PROFILE, verifyCache: capExcl });
    assert.equal(capExcl.stats.hits, 0);
    assert.equal(capExcl.stats.writes, 0, "wasm32-threads and wasm64 must be excluded from wasm-mod-v1 cache");
  });
});

test("wasm-mod-v1 CLI equivalence: verify-wasm-leaf --wasm with cache ON matches cache OFF byte-for-byte", () => {
  withTempDir("zl-wasm-cli-", (root) => {
    const cacheDir = join(root, "cache");
    const cacheKey = join(root, "cache-key");
    const wasmFile = join(root, "add.wasm");
    writeFileSync(wasmFile, Uint8Array.from(ADD_WASM_MODULE));

    const off = runZero(["verify-wasm-leaf", "--wasm", wasmFile], {
      ZERO_NO_CACHE: "1",
      ZEROLANG_CACHE_KEY_FILE: cacheKey,
    });
    assert.equal(off.status, 0, off.stdout + off.stderr);

    // Hard bypass (--full) must not create cache file.
    const fullBypass = runZero(["verify-wasm-leaf", "--wasm", wasmFile, "--full", "--cache-dir", cacheDir], {
      ZERO_NO_CACHE: "0",
      ZEROLANG_CACHE_KEY_FILE: cacheKey,
    });
    assert.equal(fullBypass.status, 0, fullBypass.stdout + fullBypass.stderr);
    assert.equal(fullBypass.stdout, off.stdout);
    assert.equal(existsSync(join(cacheDir, VERIFY_CACHE_FILENAME)), false);

    // Cold + warm cache ON must match cache OFF byte-for-byte.
    const onCold = runZero(["verify-wasm-leaf", "--wasm", wasmFile, "--cache-dir", cacheDir], {
      ZERO_NO_CACHE: "0",
      ZEROLANG_CACHE_KEY_FILE: cacheKey,
    });
    assert.equal(onCold.status, 0, onCold.stdout + onCold.stderr);
    assert.equal(onCold.stdout, off.stdout);
    const cacheFile = join(cacheDir, VERIFY_CACHE_FILENAME);
    assert.equal(existsSync(cacheFile), true);

    const mtime1 = statSync(cacheFile).mtimeMs;
    const onWarm = runZero(["verify-wasm-leaf", "--wasm", wasmFile, "--cache-dir", cacheDir], {
      ZERO_NO_CACHE: "0",
      ZEROLANG_CACHE_KEY_FILE: cacheKey,
    });
    assert.equal(onWarm.status, 0, onWarm.stdout + onWarm.stderr);
    assert.equal(onWarm.stdout, off.stdout);
    assert.equal(statSync(cacheFile).mtimeMs, mtime1, "warm verify-wasm-leaf must do 0 disk writes");

    // Also test real ocean-wasm browser module byte-for-byte!
    const oceanWasm = join(ROOT, "examples", "ocean-wasm", "ocean.wasm");
    if (existsSync(oceanWasm)) {
      const oceanOff = runZero(
        ["verify-wasm-leaf", "--wasm", oceanWasm, "--target", WASM32_BROWSER_PROFILE.target],
        { ZERO_NO_CACHE: "1", ZEROLANG_CACHE_KEY_FILE: cacheKey },
      );
      assert.equal(oceanOff.status, 0, oceanOff.stdout + oceanOff.stderr);
      const oceanOnCold = runZero(
        ["verify-wasm-leaf", "--wasm", oceanWasm, "--target", WASM32_BROWSER_PROFILE.target, "--cache-dir", cacheDir],
        { ZERO_NO_CACHE: "0", ZEROLANG_CACHE_KEY_FILE: cacheKey },
      );
      assert.equal(oceanOnCold.status, 0, oceanOnCold.stdout + oceanOnCold.stderr);
      assert.equal(oceanOnCold.stdout, oceanOff.stdout);
      const oceanOnWarm = runZero(
        ["verify-wasm-leaf", "--wasm", oceanWasm, "--target", WASM32_BROWSER_PROFILE.target, "--cache-dir", cacheDir],
        { ZERO_NO_CACHE: "0", ZEROLANG_CACHE_KEY_FILE: cacheKey },
      );
      assert.equal(oceanOnWarm.status, 0, oceanOnWarm.stdout + oceanOnWarm.stderr);
      assert.equal(oceanOnWarm.stdout, oceanOff.stdout);
    }
  });
});

// Wasm32 module with 1 function `add` (code section) AND 1 active data segment (index 0)
// writing 4 bytes [0xde, 0xad, 0xbe, 0xef] at linear memory offset 64 (0x40).
const ADD_WITH_DATA_WASM_MODULE: number[] = [
  0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00,
  // Type section (id=1): 1 func (i32, i32) -> i32
  0x01, 0x07, 0x01, 0x60, 0x02, 0x7f, 0x7f, 0x01, 0x7f,
  // Function section (id=3): func 0 -> type 0
  0x03, 0x02, 0x01, 0x00,
  // Memory section (id=5): 1 memory, min=1, max=1
  0x05, 0x04, 0x01, 0x01, 0x01, 0x01,
  // Export section (id=7): "add" -> func 0
  0x07, 0x07, 0x01, 0x03, 0x61, 0x64, 0x64, 0x00, 0x00,
  // Code section (id=10, offset=36): 1 body, len=7 (sizeOffset=39, bodyOffset=40..47)
  0x0a, 0x09, 0x01, 0x07, 0x00, 0x20, 0x00, 0x20, 0x01, 0x6a, 0x0b,
  // Data section (id=11, offset=47): 1 active segment, mem=0, offset=i32.const 32 (0x41 0x20 0x0b),
  // payload len=4 (offset=54), payload bytes at file offsets [55, 59)
  0x0b, 0x0a, 0x01, 0x00, 0x41, 0x20, 0x0b, 0x04, 0xde, 0xad, 0xbe, 0xef,
];

test("wasm-mod-v1 security regression: all 5 verifyWasmDataRange checks run live even when wasm-mod-v1 cache is warm", () => {
  withTempDir("zl-wasm-forged-data-", (root) => {
    const cacheDir = join(root, "cache");
    const keyPath = join(root, "cache-key");
    const fp = "sha256:test-wasm-forged-data-fp";
    const env = { ZERO_NO_CACHE: "0" };

    // 1. Warm the wasm-mod-v1 cache for ADD_WITH_DATA_WASM_MODULE so any cache bypass of
    //    verifyWasmDataRange would erroneously return a cached PASS.
    const capPrime = createVerifyCacheCapability({
      command: "verify",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capPrime !== null);
    const warmRes = verifyWasmModuleLeaf(ADD_WITH_DATA_WASM_MODULE, {
      profile: WASM32_LEAF_PROFILE,
      verifyCache: capPrime,
    });
    assert.equal(warmRes.ok, true, warmRes.message);
    assert.equal(capPrime.flush(), true);

    const runDataCase = (
      name: string,
      dataRange: Record<string, unknown>,
      memorySubRegions?: { name: string; base: number; size: number; access: "read" | "read_write" }[],
    ) => {
      const projDir = join(root, name);
      mkdirSync(join(projDir, "tests"), { recursive: true });
      writeFileSync(join(projDir, "app"), Uint8Array.from(ADD_WITH_DATA_WASM_MODULE));
      writeFileSync(join(projDir, "intent.md"), `# ${name}\n`);
      writeFileSync(
        join(projDir, "tests", "public.json"),
        JSON.stringify({ schema: "zerolang-tests-v1", cases: [] }) + "\n",
      );
      writeFileSync(
        join(projDir, "project.json"),
        JSON.stringify(
          {
            schema: "zerolang-project-v1",
            target: "wasm32-core",
            abi: "zerolang-wasm32-leaf-v1",
            ranges: [dataRange],
          },
          null,
          2,
        ) + "\n",
      );
      const cap = createVerifyCacheCapability({
        command: "verify",
        cacheDir,
        projectDir: projDir,
        keyPathOverride: keyPath,
        fingerprintOverride: fp,
        platform: "linux",
        env,
      });
      assert.ok(cap !== null);
      const report = verifyProject({
        projectDir: projDir,
        verifierVersion: "0.18.1",
        memorySubRegions,
        verifyCache: cap,
      });
      return { report, cap };
    };

    // Case 1: nonexistent data segment index
    const missingSeg = runDataCase("missing-seg", {
      range_id: "d_missing",
      kind: "data",
      file_offset: 55,
      capacity: 4,
      used_length: 4,
      allowed_edges: [],
      wasm_data_segment: 1,
      segment_mode: "active",
      memory_index: 0,
      memory_offset: 32,
      access: "read",
    });
    assert.equal(missingSeg.report.ok, false);
    assert.equal(missingSeg.report.ranges[0]?.code, "wasm-data-segment-missing");
    assert.equal(missingSeg.cap.stats.hits, 0);

    // Case 2: data range overlaps executable code body ([39, 47))
    const overlapCode = runDataCase("overlap-code", {
      range_id: "d_code",
      kind: "data",
      file_offset: 40,
      capacity: 4,
      used_length: 4,
      allowed_edges: [],
      wasm_data_segment: 0,
      segment_mode: "active",
      memory_index: 0,
      memory_offset: 32,
      access: "read",
    });
    assert.equal(overlapCode.report.ok, false);
    assert.equal(overlapCode.report.ranges[0]?.code, "data-range-covers-code");
    assert.equal(overlapCode.cap.stats.hits, 0);

    // Case 3: data range capacity lies outside segment 0 payload ([55, 59))
    const outOfSeg = runDataCase("out-of-seg", {
      range_id: "d_oos",
      kind: "data",
      file_offset: 53,
      capacity: 6,
      used_length: 6,
      allowed_edges: [],
      wasm_data_segment: 0,
      segment_mode: "active",
      memory_index: 0,
      memory_offset: 32,
      access: "read",
    });
    assert.equal(outOfSeg.report.ok, false);
    assert.equal(outOfSeg.report.ranges[0]?.code, "wasm-data-range-out-of-segment");
    assert.equal(outOfSeg.cap.stats.hits, 0);

    // Case 4: active memory_offset mismatch (declared 128 vs decoded 32)
    const badOffset = runDataCase("bad-offset", {
      range_id: "d_off",
      kind: "data",
      file_offset: 55,
      capacity: 4,
      used_length: 4,
      allowed_edges: [],
      wasm_data_segment: 0,
      segment_mode: "active",
      memory_index: 0,
      memory_offset: 128,
      access: "read",
    });
    assert.equal(badOffset.report.ok, false);
    assert.equal(badOffset.report.ranges[0]?.code, "wasm-data-memory-offset-mismatch");
    assert.equal(badOffset.cap.stats.hits, 0);

    // Case 5: subregion incompatibility (range requires read_write, subregion only grants read)
    const badSubRegion = runDataCase(
      "bad-subregion",
      {
        range_id: "d_sr",
        kind: "data",
        file_offset: 55,
        capacity: 4,
        used_length: 4,
        allowed_edges: [],
        wasm_data_segment: 0,
        segment_mode: "active",
        memory_index: 0,
        memory_offset: 32,
        access: "read_write",
      },
      [{ name: "ro_table", base: 32, size: 16, access: "read" }],
    );
    assert.equal(badSubRegion.report.ok, false);
    assert.equal(badSubRegion.report.ranges[0]?.code, "wasm-data-subregion-mismatch");
    assert.equal(badSubRegion.cap.stats.hits, 0);

    // Positive control: genuine active data range covered by a compatible subregion passes!
    const validData = runDataCase(
      "valid-data",
      {
        range_id: "d_ok",
        kind: "data",
        file_offset: 55,
        capacity: 4,
        used_length: 4,
        allowed_edges: [],
        wasm_data_segment: 0,
        segment_mode: "active",
        memory_index: 0,
        memory_offset: 32,
        access: "read",
      },
      [{ name: "ro_table", base: 32, size: 16, access: "read" }],
    );
    assert.equal(validData.report.ok, true, validData.report.message);
    assert.equal(validData.cap.stats.hits, 0);
  });
});
