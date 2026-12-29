import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { createVerifyCacheCapability } from "../src/verify/cache.ts";
import { serializeCallContext } from "../src/verify/leaf-cache.ts";
import { VERIFY_CACHE_FILENAME } from "../src/verify/safe-cache-io.ts";
import { FUNC_V2_PROFILE, LEAF_PROFILE, verifyLeaf, type CallContext, type LeafProfile } from "../src/verify/index.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { verifyProject } from "../src/verify/project-verify.ts";
import type { JumpTableContext } from "../src/verify/jump-tables.ts";
import type { AllowedRangeSyscalls } from "../src/verify/syscalls.ts";
import { resolveSealedRoutinePaths } from "../src/catalog/validate.ts";
import type { RoutineContract } from "../src/catalog/schema.ts";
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

function buildMultiRangeElf(root: string, count: number, receiptKey: string): { projDir: string; baseOff: number; slotCap: number } {
  const projDir = join(root, "elf-multi");
  const created = runZero(["create", projDir, "--template", "elf64-pie-simd"], { ZEROLANG_KEY_FILE: receiptKey });
  assert.equal(created.status, 0, created.stdout + created.stderr);

  const projPath = join(projDir, "project.json");
  const appPath = join(projDir, "app");
  const proj = JSON.parse(readFileSync(projPath, "utf8")) as {
    ranges: Array<{ range_id: string; file_offset: number; capacity: number; used_length: number; allowed_edges: string[]; catalog?: unknown }>;
  };
  const app = Buffer.from(readFileSync(appPath));
  const authored0 = proj.ranges.find((r) => r.catalog === undefined)!;
  const baseOff = authored0.file_offset;
  const totalCap = authored0.capacity;
  const slotCap = Math.floor(totalCap / count);
  app.fill(0xcc, baseOff, baseOff + totalCap);

  const newRanges: typeof proj.ranges = [];
  for (let i = 0; i < count; i++) {
    const off = baseOff + i * slotCap;
    const cap = i === count - 1 ? baseOff + totalCap - off : slotCap;
    // Distinct valid leaf per range: `mov eax, (i+1); ret` (6 bytes: b8 <imm> 00 00 00 c3)
    const body = Buffer.from([0xb8, (i + 1) & 0x7f, 0x00, 0x00, 0x00, 0xc3]);
    body.copy(app, off);
    newRanges.push({
      range_id: `r${i}`,
      file_offset: off,
      capacity: cap,
      used_length: body.length,
      allowed_edges: [],
    });
  }
  proj.ranges = [...proj.ranges.filter((r) => r.catalog !== undefined), ...newRanges];
  writeFileSync(projPath, JSON.stringify(proj, null, 2) + "\n", "utf8");
  writeFileSync(appPath, app);
  return { projDir, baseOff, slotCap };
}

test("leaf-v1 sibling ELF edit: unchanged sibling ranges HIT while edited range MISSES and re-verifies live", () => {
  withTempDir("zl-leaf-sibling-", (root) => {
    const cacheDir = join(root, "cache");
    const keyPath = join(root, "cache-key");
    const receiptKey = join(root, "receipt-key");
    const fp = "sha256:test-leaf-sibling-fp";
    const env = { ZERO_NO_CACHE: "0" };

    const { projDir, baseOff } = buildMultiRangeElf(root, 8, receiptKey);

    // 1. Cold verifyProject (--full receipt bypass, leaf cache ON): 8 misses, 8 writes.
    const capCold = createVerifyCacheCapability({
      command: "verify",
      cacheDir,
      projectDir: projDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capCold !== null);
    const coldReport = verifyProject({
      projectDir: projDir,
      verifierVersion: "0.18.1",
      full: true,
      verifyCache: capCold,
    });
    assert.equal(coldReport.ok, true);
    assert.equal(capCold.stats.hits, 0);
    assert.equal(capCold.stats.misses, 8);
    assert.equal(capCold.stats.writes, 8);
    assert.equal(capCold.flush(), true);

    // 2. Edit 1 byte in r0 (`mov eax, 1` -> `mov eax, 99`) and re-verify with a fresh capability.
    //    All 7 untouched sibling ranges (r1..r7) must HIT; edited r0 must MISS and write once.
    const appPath = join(projDir, "app");
    const app = Buffer.from(readFileSync(appPath));
    app[baseOff + 1] = 99;
    writeFileSync(appPath, app);

    const capEdit = createVerifyCacheCapability({
      command: "verify",
      cacheDir,
      projectDir: projDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capEdit !== null);
    const editReport = verifyProject({
      projectDir: projDir,
      verifierVersion: "0.18.1",
      full: true,
      verifyCache: capEdit,
    });
    assert.equal(editReport.ok, true);
    assert.equal(capEdit.stats.hits, 7, "all 7 unchanged ELF sibling ranges must hit leaf-v1");
    assert.equal(capEdit.stats.misses, 1, "only edited r0 must miss leaf-v1");
    assert.equal(capEdit.stats.writes, 1);
    assert.equal(capEdit.flush(), true);

    // 3. Pure warm re-verify: 8 hits, 0 misses, 0 writes, 0 flushes.
    const cacheFile = join(cacheDir, VERIFY_CACHE_FILENAME);
    const mtimeBefore = statSync(cacheFile).mtimeMs;
    const capWarm = createVerifyCacheCapability({
      command: "verify",
      cacheDir,
      projectDir: projDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capWarm !== null);
    const warmReport = verifyProject({
      projectDir: projDir,
      verifierVersion: "0.18.1",
      full: true,
      verifyCache: capWarm,
    });
    assert.equal(warmReport.ok, true);
    assert.equal(capWarm.stats.hits, 8);
    assert.equal(capWarm.stats.misses, 0);
    assert.equal(capWarm.stats.writes, 0);
    assert.equal(capWarm.flush(), false);
    assert.equal(statSync(cacheFile).mtimeMs, mtimeBefore);

    // Exact equivalence: warm report matches cache-OFF report deeply.
    const offReport = verifyProject({
      projectDir: projDir,
      verifierVersion: "0.18.1",
      full: true,
      verifyCache: null,
    });
    assert.deepEqual(warmReport, offReport);
  });
});

test("leaf-v1 soundness: profile mutation, RO slice mutation, AllowedRangeSyscalls mutation, waiver bypass, and live sourceTargets replay", () => {
  withTempDir("zl-leaf-sound-", (root) => {
    const cacheDir = join(root, "cache");
    const keyPath = join(root, "cache-key");
    const fp = "sha256:test-leaf-sound-fp";
    const env = { ZERO_NO_CACHE: "0" };

    // 1. 18-field LeafProfile mutation under same profile.id must MISS.
    const bytes = [0x31, 0xc0, 0xc3]; // xor eax, eax; ret
    const cap1 = createVerifyCacheCapability({
      command: "verify-leaf",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(cap1 !== null);
    const r1 = verifyLeaf(bytes, LEAF_PROFILE, null, null, null, "bytes", null, null, null, null, null, cap1);
    assert.equal(r1.ok, true);
    assert.equal(cap1.stats.misses, 1);
    assert.equal(cap1.flush(), true);

    const customProfile: LeafProfile = { ...LEAF_PROFILE, widenCap: LEAF_PROFILE.widenCap + 1 };
    const capProf = createVerifyCacheCapability({
      command: "verify-leaf",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capProf !== null);
    const rProf = verifyLeaf(bytes, customProfile, null, null, null, "bytes", null, null, null, null, null, capProf);
    assert.equal(rProf.ok, true);
    assert.equal(capProf.stats.hits, 0, "mutating widenCap under same profile.id must miss");
    assert.equal(capProf.stats.misses, 1);

    // 2. Waiver bypass: non-empty waiverWindows must record bypass and perform 0 hits/writes.
    const capWaiv = createVerifyCacheCapability({
      command: "verify-leaf",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capWaiv !== null);
    verifyLeaf(
      bytes,
      LEAF_PROFILE,
      null,
      null,
      null,
      "bytes",
      [{ start: 0, end: 2, exceptionId: "exc-1" }],
      null,
      null,
      null,
      null,
      capWaiv,
    );
    assert.equal(capWaiv.stats.hits, 0);
    assert.equal(capWaiv.stats.writes, 0);
    assert.equal(capWaiv.stats.bypasses, 1);

    // 3. Contextual leaf with AllowedRangeSyscalls Set/Map: mutating syscall name or offset must MISS.
    //    `mov eax, 39; syscall; ret` (`b8 27 00 00 00 0f 05 c3`) where offset 5 is `getpid`.
    const sysBytes = [0xb8, 0x27, 0x00, 0x00, 0x00, 0x0f, 0x05, 0xc3];
    const allowed1: AllowedRangeSyscalls = {
      offsets: new Set<number>([5]),
      terminatingOffsets: new Set<number>(),
      namesByOffset: new Map<number, string>([[5, "getpid"]]),
    };
    const capSys1 = createVerifyCacheCapability({
      command: "verify-leaf",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capSys1 !== null);
    const rs1 = verifyLeaf(sysBytes, FUNC_V2_PROFILE, null, null, null, "bytes", null, null, null, allowed1, null, capSys1);
    assert.equal(rs1.ok, true, rs1.message);
    assert.equal(capSys1.stats.misses, 1);
    assert.equal(capSys1.flush(), true);

    // Same Set/Map -> HIT.
    const capSysHit = createVerifyCacheCapability({
      command: "verify-leaf",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capSysHit !== null);
    const rsHit = verifyLeaf(sysBytes, FUNC_V2_PROFILE, null, null, null, "bytes", null, null, null, allowed1, null, capSysHit);
    assert.equal(rsHit.ok, true);
    assert.equal(capSysHit.stats.hits, 1);

    // Mutate Map entry (`getpid` -> `unknown_syscall`) -> MISS & REFUSED!
    const allowedMut: AllowedRangeSyscalls = {
      offsets: new Set<number>([5]),
      terminatingOffsets: new Set<number>(),
      namesByOffset: new Map<number, string>([[5, "execve"]]),
    };
    const capSysMut = createVerifyCacheCapability({
      command: "verify-leaf",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capSysMut !== null);
    const rsMut = verifyLeaf(sysBytes, FUNC_V2_PROFILE, null, null, null, "bytes", null, null, null, allowedMut, null, capSysMut);
    assert.equal(rsMut.ok, false, "mutated AllowedRangeSyscalls must not hit stale PASS");
    assert.equal(capSysMut.stats.hits, 0);

    // 4. Contextual leaf with RIP-relative RO data: mutating 1 byte of roRegions must MISS.
    //    `mov eax, dword ptr [rip + 0x100]; ret` (`8b 05 00 01 00 00 c3`, codeVa = 0x1000, target = 0x1106)
    const roBytes = [0x8b, 0x05, 0x00, 0x01, 0x00, 0x00, 0xc3];
    const jt1: JumpTableContext = {
      codeVa: 0x1000,
      roRegions: [{ va: 0x1100, bytes: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12] }],
      isPie: true,
    };
    const capRo1 = createVerifyCacheCapability({
      command: "verify-leaf",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capRo1 !== null);
    const rRo1 = verifyLeaf(roBytes, FUNC_V2_PROFILE, null, null, null, "bytes", null, jt1, null, null, null, capRo1);
    assert.equal(rRo1.ok, true, rRo1.message);
    assert.equal(capRo1.stats.misses, 1);
    assert.equal(capRo1.flush(), true);

    // Mutate 1 byte in roRegions -> MISS.
    const jtMut: JumpTableContext = {
      codeVa: 0x1000,
      roRegions: [{ va: 0x1100, bytes: [1, 2, 3, 4, 5, 6, 99, 8, 9, 10, 11, 12] }],
      isPie: true,
    };
    const capRoMut = createVerifyCacheCapability({
      command: "verify-leaf",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capRoMut !== null);
    const rRoMut = verifyLeaf(roBytes, FUNC_V2_PROFILE, null, null, null, "bytes", null, jtMut, null, null, null, capRoMut);
    assert.equal(rRoMut.ok, true);
    assert.equal(capRoMut.stats.hits, 0, "mutated RO slice must miss contextual leaf-v1");

    // 5. Live sourceTargets replay on hit: broken label comment in source must still fail even on warm hit!
    const badSrc = parseHexInput("0000: 31 c0 ; xor eax, eax\n0002: eb 00 ; jmp nonexistent_label\n0004: c3 ; ret\n");
    assert.equal(badSrc.ok, true);
    const goodSrc = parseHexInput("0000: 31 c0 ; xor eax, eax\n0002: eb 00 ; jmp done\n0004: c3 ; done: ret\n");
    assert.equal(goodSrc.ok, true);
    const capSrc = createVerifyCacheCapability({
      command: "verify-leaf",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capSrc !== null);
    const rGoodSrc = verifyLeaf(goodSrc.bytes, LEAF_PROFILE, null, null, goodSrc.lines, "bytes", null, null, null, null, null, capSrc);
    assert.equal(rGoodSrc.ok, true);
    assert.equal(capSrc.flush(), true);

    const capBadSrc = createVerifyCacheCapability({
      command: "verify-leaf",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capBadSrc !== null);
    const rBadSrc = verifyLeaf(badSrc.bytes, LEAF_PROFILE, null, null, badSrc.lines, "bytes", null, null, null, null, null, capBadSrc);
    assert.equal(rBadSrc.ok, false, "live sourceTargets check must still reject invalid label on warm cache hit");
    assert.equal(capBadSrc.stats.hits, 1);
  });
});

test("leaf-v1 CLI equivalence: verify-leaf and verify --project with cache ON match cache OFF byte-for-byte", () => {
  withTempDir("zl-leaf-cli-", (root) => {
    const cacheDir = join(root, "cache");
    const cacheKey = join(root, "cache-key");
    const receiptKey = join(root, "receipt-key");

    const leafArgs = ["verify-leaf", "--hex", "31 c0 48 85 f6 74 13 31 d2 80 3c 17 0a 75 03 48 ff c0 48 ff c2 48 39 f2 72 ef c3"];
    const offLeaf = runZero(leafArgs, { ZERO_NO_CACHE: "1", ZEROLANG_CACHE_KEY_FILE: cacheKey });
    assert.equal(offLeaf.status, 0, offLeaf.stdout + offLeaf.stderr);

    const onLeafCold = runZero([...leafArgs, "--cache-dir", cacheDir], { ZERO_NO_CACHE: "0", ZEROLANG_CACHE_KEY_FILE: cacheKey });
    assert.equal(onLeafCold.status, 0, onLeafCold.stdout + onLeafCold.stderr);
    assert.equal(onLeafCold.stdout, offLeaf.stdout, "cold verify-leaf cache ON must match cache OFF byte-for-byte");
    assert.equal(existsSync(join(cacheDir, VERIFY_CACHE_FILENAME)), true);

    const mtime1 = statSync(join(cacheDir, VERIFY_CACHE_FILENAME)).mtimeMs;
    const onLeafWarm = runZero([...leafArgs, "--cache-dir", cacheDir], { ZERO_NO_CACHE: "0", ZEROLANG_CACHE_KEY_FILE: cacheKey });
    assert.equal(onLeafWarm.status, 0, onLeafWarm.stdout + onLeafWarm.stderr);
    assert.equal(onLeafWarm.stdout, offLeaf.stdout, "warm verify-leaf cache ON must match cache OFF byte-for-byte");
    assert.equal(statSync(join(cacheDir, VERIFY_CACHE_FILENAME)).mtimeMs, mtime1, "warm verify-leaf must do 0 cache writes");

    const { projDir } = buildMultiRangeElf(root, 4, receiptKey);
    const offProj = runZero(["verify", "--project", projDir], {
      ZERO_NO_CACHE: "1",
      ZEROLANG_KEY_FILE: receiptKey,
      ZEROLANG_CACHE_KEY_FILE: cacheKey,
    });
    assert.equal(offProj.status, 0, offProj.stdout + offProj.stderr);
    const onProjWarm = runZero(["verify", "--project", projDir, "--cache-dir", cacheDir], {
      ZERO_NO_CACHE: "0",
      ZEROLANG_KEY_FILE: receiptKey,
      ZEROLANG_CACHE_KEY_FILE: cacheKey,
    });
    assert.equal(onProjWarm.status, 0, onProjWarm.stdout + onProjWarm.stderr);
    assert.equal(onProjWarm.stdout, offProj.stdout, "verify --project with leaf-v1 cache ON must match cache OFF byte-for-byte");
  });
});

test("leaf-v1 security regressions: call-context delimiter collision and overlapping RO region skip cache fail-closed", () => {
  withTempDir("zl-leaf-sec-", (root) => {
    const cacheDir = join(root, "cache");
    const keyPath = join(root, "cache-key");
    const fp = "sha256:test-leaf-sec-fp";
    const env = { ZERO_NO_CACHE: "0" };

    // 1. Comma-containing callee ID (`["caller,other"]`) must NOT collide with multi-element list (`["caller", "other"]`).
    const loadedHelper = resolveSealedRoutinePaths(join(ROOT, "catalog", "core", "strlen@0.0.0", "x86_64"));
    assert.equal(loadedHelper.ok, true);
    const pureContract: RoutineContract = loadedHelper.contract;

    const acyclicCtx: CallContext = {
      callerRangeId: "caller",
      callerVa: 0x1000,
      targets: [
        {
          rangeId: "helper",
          entryVa: 0x1100,
          allowedOffsets: [0],
          contract: pureContract,
          callees: ["caller,other"],
        },
      ],
    };
    const cyclicCtx: CallContext = {
      callerRangeId: "caller",
      callerVa: 0x1000,
      targets: [
        {
          rangeId: "helper",
          entryVa: 0x1100,
          allowedOffsets: [0],
          contract: pureContract,
          callees: ["caller", "other"],
        },
      ],
    };
    assert.notEqual(
      serializeCallContext(acyclicCtx),
      serializeCallContext(cyclicCtx),
      "length-prefixed call-context key must distinguish comma-in-id from multi-element callee list",
    );

    // `call +0xfb` (0x1000 + 5 + 0xfb = 0x1100); `ret`
    const callBytes = [0xe8, 0xfb, 0x00, 0x00, 0x00, 0xc3];
    const capAcyclic = createVerifyCacheCapability({
      command: "verify-leaf",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capAcyclic !== null);
    const resAcyclic = verifyLeaf(callBytes, FUNC_V2_PROFILE, acyclicCtx, null, null, "bytes", null, null, null, null, null, capAcyclic);
    assert.equal(resAcyclic.ok, true, resAcyclic.message);
    assert.equal(capAcyclic.flush(), true);

    // Re-verifying with cyclicCtx MUST miss (0 hits) and be refused by live call-graph cycle check!
    const capCyclic = createVerifyCacheCapability({
      command: "verify-leaf",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capCyclic !== null);
    const resCyclic = verifyLeaf(callBytes, FUNC_V2_PROFILE, cyclicCtx, null, null, "bytes", null, null, null, null, null, capCyclic);
    assert.equal(resCyclic.ok, false, "cyclic callee graph must never reuse acyclic cached PASS");
    assert.equal(capCyclic.stats.hits, 0);

    // 1b. Lone UTF-16 surrogate (`"\uD800"`) vs U+FFFD (`"\uFFFD"`) must NOT collide under UTF-8 hashing:
    //     warming an acyclic table pointing at `"\uD800"` must never allow a cyclic table pointing at `"\uFFFD"` to hit.
    const surrogateAcyclicCtx: CallContext = {
      callerRangeId: "\uFFFD",
      callerVa: 0x1000,
      targets: [
        {
          rangeId: "helper",
          entryVa: 0x1100,
          allowedOffsets: [0],
          contract: pureContract,
          callees: ["\uD800"],
        },
      ],
    };
    const fffdCyclicCtx: CallContext = {
      callerRangeId: "\uFFFD",
      callerVa: 0x1000,
      targets: [
        {
          rangeId: "helper",
          entryVa: 0x1100,
          allowedOffsets: [0],
          contract: pureContract,
          callees: ["\uFFFD"],
        },
      ],
    };
    assert.notEqual(
      serializeCallContext(surrogateAcyclicCtx),
      serializeCallContext(fffdCyclicCtx),
      "UTF-16 code-unit key encoding must distinguish lone surrogate \\uD800 from \\uFFFD",
    );
    const capSurr = createVerifyCacheCapability({
      command: "verify-leaf",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capSurr !== null);
    const resSurr = verifyLeaf(callBytes, FUNC_V2_PROFILE, surrogateAcyclicCtx, null, null, "bytes", null, null, null, null, null, capSurr);
    assert.equal(resSurr.ok, true, resSurr.message);
    assert.equal(capSurr.flush(), true);

    const capFffd = createVerifyCacheCapability({
      command: "verify-leaf",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capFffd !== null);
    const resFffd = verifyLeaf(callBytes, FUNC_V2_PROFILE, fffdCyclicCtx, null, null, "bytes", null, null, null, null, null, capFffd);
    assert.equal(resFffd.ok, false, "U+FFFD cyclic call graph must never reuse lone-surrogate acyclic cached PASS");
    assert.equal(capFffd.stats.hits, 0);

    // 2. Overlapping RO region: an RO region overlapping `[codeVa, codeVa + bytes.length)` and extending
    //    past the leaf must skip the cache fail-closed (0 hits, 0 writes) so outside-leaf bytes are never dropped.
    const roBytes = [0x8b, 0x05, 0x00, 0x00, 0x00, 0x00, 0xc3]; // mov eax, [rip + 0]; ret (reads at 0x1006..0x100a)
    const overlappingJt1: JumpTableContext = {
      codeVa: 0x1000,
      roRegions: [{ va: 0x1000, bytes: [...roBytes, 1, 2, 3, 4, 5, 6, 7, 8] }],
      isPie: true,
    };
    const capOverlap1 = createVerifyCacheCapability({
      command: "verify-leaf",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capOverlap1 !== null);
    const rOv1 = verifyLeaf(roBytes, FUNC_V2_PROFILE, null, null, null, "bytes", null, overlappingJt1, null, null, null, capOverlap1);
    assert.equal(rOv1.ok, true, rOv1.message);
    assert.equal(capOverlap1.stats.hits, 0);
    assert.equal(capOverlap1.stats.writes, 0, "overlapping RO region must skip cache rather than dropping outside-leaf bytes");

    // Shrinking the overlapping RO region so the load is now out-of-bounds must be refused live!
    const overlappingJtShrunk: JumpTableContext = {
      codeVa: 0x1000,
      roRegions: [{ va: 0x1000, bytes: [...roBytes] }],
      isPie: true,
    };
    const capOverlap2 = createVerifyCacheCapability({
      command: "verify-leaf",
      cacheDir,
      keyPathOverride: keyPath,
      fingerprintOverride: fp,
      platform: "linux",
      env,
    });
    assert.ok(capOverlap2 !== null);
    const rOv2 = verifyLeaf(roBytes, FUNC_V2_PROFILE, null, null, null, "bytes", null, overlappingJtShrunk, null, null, null, capOverlap2);
    assert.equal(rOv2.ok, false, "shrunk overlapping RO region must be refused live");
    assert.equal(capOverlap2.stats.hits, 0);
  });
});
