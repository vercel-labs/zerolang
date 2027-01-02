import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";

import { createVerifyCacheCapability } from "../src/verify/cache.ts";
import {
  serializeCallContext,
  serializeForeignAbiContext,
  serializeRoutineContract,
} from "../src/verify/leaf-cache.ts";
import { VERIFY_CACHE_FILENAME } from "../src/verify/safe-cache-io.ts";
import { FUNC_V2_PROFILE, LEAF_PROFILE, SIMD_PROFILE, verifyLeaf, type CallContext, type LeafProfile } from "../src/verify/index.ts";
import { LEAF_ARM64_PROFILE } from "../src/verify/isa-arm64.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { verifyProject } from "../src/verify/project-verify.ts";
import { resolveForeignAbiContext } from "../src/foreign/abi.ts";
import { intVal, type ForeignAbiVerifyContext, type RegVal } from "../src/verify/domain.ts";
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

test("leaf-v1 contract cache key: x86-64 and AArch64 hits, contract-vs-null isolation, mutation misses, and waiver/source safety", () => {
  withTempDir("zl-leaf-contract-cache-", (root) => {
    const cacheDir = join(root, "cache");
    const keyPath = join(root, "cache-key");
    const fp = "sha256:test-leaf-contract-fp";
    const env = { ZERO_NO_CACHE: "0" };
    const mkCap = () => {
      const cap = createVerifyCacheCapability({
        command: "verify-leaf",
        cacheDir,
        keyPathOverride: keyPath,
        fingerprintOverride: fp,
        platform: "linux",
        env,
      });
      assert.ok(cap !== null);
      return cap;
    };

    const x64RetZero = [0x31, 0xc0, 0xc3]; // xor eax, eax; ret
    const baseContract: RoutineContract = {
      schema: "zerolang-contract-v1",
      id: "test/ret_zero",
      version: "0.0.0",
      target: "linux-x86_64",
      isa_profile: "zerolang-leaf-v1",
      verification_mode: "self_verified",
      code_sha256: "sha256:" + "0".repeat(64),
      code_bytes: x64RetZero.length,
      rodata: null,
      allowed_entry_offsets: [0],
      abi: {
        params: [],
        returns: [{ reg: "rax", name: "res", kind: "int", width: 64, signed: false, min: 0, max: 10 }],
        clobbers: ["rax", "flags"],
        preserves: ["rbx", "rbp", "r12", "r13", "r14", "r15"],
        stack_bytes: 0,
        stack_align: 16,
      },
      memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    };

    // 1. Warm context-independent cache with contract === null (`leaf-v1:ci`).
    const capNull = mkCap();
    const rNull = verifyLeaf(x64RetZero, LEAF_PROFILE, null, null, null, "bytes", null, null, null, null, null, capNull);
    assert.equal(rNull.ok, true);
    assert.equal(capNull.stats.misses, 1);
    assert.equal(capNull.flush(), true);

    // 2. Verifying SAME bytes with a stricter contract requiring rax in [1, 10] MUST MISS & REFUSE!
    const strictContract: RoutineContract = {
      ...baseContract,
      abi: {
        ...baseContract.abi,
        returns: [{ reg: "rax", name: "res", kind: "int", width: 64, signed: false, min: 1, max: 10 }],
      },
    };
    const capStrict = mkCap();
    const rStrict = verifyLeaf(x64RetZero, LEAF_PROFILE, null, strictContract, null, "bytes", null, null, null, null, null, capStrict);
    assert.equal(rStrict.ok, false, "strict contract must never reuse contract===null cached PASS");
    assert.equal(capStrict.stats.hits, 0);
    assert.equal(capStrict.stats.writes, 0);

    // 3. Verify with permissive contract -> cold MISS (1 write), then warm HIT (0 writes) matching cache-OFF deeply.
    const capC1 = mkCap();
    const rC1 = verifyLeaf(x64RetZero, LEAF_PROFILE, null, baseContract, null, "bytes", null, null, null, null, null, capC1);
    assert.equal(rC1.ok, true, rC1.message);
    assert.equal(capC1.stats.misses, 1);
    assert.equal(capC1.stats.writes, 1);
    assert.equal(capC1.flush(), true);

    const capC2 = mkCap();
    const rC2 = verifyLeaf(x64RetZero, LEAF_PROFILE, null, baseContract, null, "bytes", null, null, null, null, null, capC2);
    const rCOff = verifyLeaf(x64RetZero, LEAF_PROFILE, null, baseContract);
    assert.equal(rC2.ok, true);
    assert.equal(capC2.stats.hits, 1);
    assert.equal(capC2.stats.writes, 0);
    assert.deepEqual(rC2, rCOff);

    // 4. Mutate `preserves` to require `rcx` preserved on `31 c9 31 c0 c3` (`xor ecx, ecx; xor eax, eax; ret`) -> MUST MISS & REFUSE!
    const x64ClobberRcx = [0x31, 0xc9, 0x31, 0xc0, 0xc3];
    const allowRcxClobber: RoutineContract = {
      ...baseContract,
      code_bytes: x64ClobberRcx.length,
      abi: {
        ...baseContract.abi,
        clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
        preserves: ["rbx", "rbp", "r12", "r13", "r14", "r15"],
      },
    };
    const capRcxOk = mkCap();
    assert.equal(verifyLeaf(x64ClobberRcx, LEAF_PROFILE, null, allowRcxClobber, null, "bytes", null, null, null, null, null, capRcxOk).ok, true);
    assert.equal(capRcxOk.flush(), true);

    const preserveRcxContract: RoutineContract = {
      ...allowRcxClobber,
      abi: {
        ...allowRcxClobber.abi,
        clobbers: ["rax", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
        preserves: ["rcx", "rbx", "rbp", "r12", "r13", "r14", "r15"],
      },
    };
    const capPres = mkCap();
    const rPres = verifyLeaf(x64ClobberRcx, LEAF_PROFILE, null, preserveRcxContract, null, "bytes", null, null, null, null, null, capPres);
    assert.equal(rPres.ok, false, "mutated contract preserves must miss and refuse");
    assert.equal(capPres.stats.hits, 0);

    // 5. AArch64 contract + standalone `contract.rodata`: cold MISS -> warm HIT, shrinking rodata.bytes MUST MISS & REFUSE!
    const arm64Ro = [0x62, 0x00, 0x00, 0x10, 0x40, 0x00, 0x40, 0xb9, 0xc0, 0x03, 0x5f, 0xd6];
    const arm64Contract: RoutineContract = {
      schema: "zerolang-contract-v1",
      id: "test/arm64_ro_cache",
      version: "0.0.0",
      target: "linux-aarch64",
      isa_profile: "zerolang-leaf-arm64-v1",
      verification_mode: "self_verified",
      code_sha256: "sha256:" + "0".repeat(64),
      code_bytes: arm64Ro.length,
      rodata: { sha256: "sha256:" + "2".repeat(64), bytes: 8, align: 4 },
      allowed_entry_offsets: [0],
      abi: {
        params: [],
        returns: [{ reg: "x0", name: "res", kind: "int", width: 32, signed: false, min: 0, max: "profile.max_tracked" }],
        clobbers: ["x0", "x2"],
        preserves: ["x19", "x20", "x21", "x22", "x23", "x24", "x25", "x26", "x27", "x28", "x29"],
        stack_bytes: 0,
        stack_align: 16,
      },
      memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
      termination: { kind: "straight_line", max_iterations: null },
    };
    const capArm1 = mkCap();
    const rArm1 = verifyLeaf(arm64Ro, LEAF_ARM64_PROFILE, null, arm64Contract, null, "bytes", null, null, null, null, null, capArm1);
    assert.equal(rArm1.ok, true, rArm1.message);
    assert.equal(capArm1.stats.misses, 1);
    assert.equal(capArm1.flush(), true);

    const capArm2 = mkCap();
    const rArm2 = verifyLeaf(arm64Ro, LEAF_ARM64_PROFILE, null, arm64Contract, null, "bytes", null, null, null, null, null, capArm2);
    assert.equal(rArm2.ok, true);
    assert.equal(capArm2.stats.hits, 1);
    assert.equal(capArm2.stats.writes, 0);

    const arm64ContractShrunk: RoutineContract = {
      ...arm64Contract,
      rodata: { sha256: "sha256:" + "2".repeat(64), bytes: 2, align: 4 },
    };
    const capArmShrunk = mkCap();
    const rArmShrunk = verifyLeaf(arm64Ro, LEAF_ARM64_PROFILE, null, arm64ContractShrunk, null, "bytes", null, null, null, null, null, capArmShrunk);
    assert.equal(rArmShrunk.ok, false, "shrinking contract.rodata.bytes must miss and refuse");
    assert.equal(capArmShrunk.stats.hits, 0);

    // 6. Waiver bypass and live sourceTargets replay still hold when contract !== null.
    const capWaiv = mkCap();
    verifyLeaf(
      x64RetZero,
      LEAF_PROFILE,
      null,
      baseContract,
      null,
      "bytes",
      [{ start: 0, end: 2, exceptionId: "exc-contract" }],
      null,
      null,
      null,
      null,
      capWaiv,
    );
    assert.equal(capWaiv.stats.hits, 0);
    assert.equal(capWaiv.stats.writes, 0);
    assert.equal(capWaiv.stats.bypasses, 1);

    const badSrc = parseHexInput("0000: 31 c0 ; xor eax, eax\n0002: c3 ; jmp missing_label\n");
    assert.equal(badSrc.ok, true);
    const capSrc = mkCap();
    const rBadSrc = verifyLeaf(x64RetZero, LEAF_PROFILE, null, baseContract, badSrc.lines, "bytes", null, null, null, null, null, capSrc);
    assert.equal(rBadSrc.ok, false, "broken source label must fail live even on warm contract cache hit");
    assert.equal(capSrc.stats.hits, 1);

    // 7. Canonical serializer distinguishes every contract field and lone UTF-16 surrogates.
    assert.notEqual(
      serializeRoutineContract({ ...baseContract, id: "test/\uD800" }),
      serializeRoutineContract({ ...baseContract, id: "test/\uFFFD" }),
    );
    assert.notEqual(
      serializeRoutineContract(baseContract),
      serializeRoutineContract({ ...baseContract, status_abi: "library_status_v1" }),
    );
    assert.notEqual(
      serializeRoutineContract(baseContract),
      serializeRoutineContract({ ...baseContract, abi: { ...baseContract.abi, stack_align: 8 } }),
    );
    assert.notEqual(
      serializeRoutineContract(baseContract),
      serializeRoutineContract({ ...baseContract, abi: { ...baseContract.abi, recursion: { measure_reg: "rdi", max_depth: 8 } } }),
    );
    assert.notEqual(
      serializeRoutineContract({ ...baseContract, abi: { ...baseContract.abi, recursion: { measure_reg: "rdi", max_depth: 8 } } }),
      serializeRoutineContract({
        ...baseContract,
        abi: { ...baseContract.abi, recursion: { measure_expr: { op: "sub", hi_reg: "rsi", lo_reg: "rdi" }, max_depth: 8 } },
      }),
    );
    assert.notEqual(
      serializeRoutineContract({
        ...baseContract,
        abi: { ...baseContract.abi, recursion: { measure_expr: { op: "sub", hi_reg: "rsi", lo_reg: "rdi" }, max_depth: 8 } },
      }),
      serializeRoutineContract({
        ...baseContract,
        abi: { ...baseContract.abi, recursion: { measure_expr: { op: "sub", hi_reg: "rdx", lo_reg: "rdi" }, max_depth: 8 } },
      }),
    );
    assert.notEqual(
      serializeRoutineContract({ ...baseContract, abi: { ...baseContract.abi, recursion: { measure_reg: "rdi", max_depth: 8 } } }),
      serializeRoutineContract({
        ...baseContract,
        abi: { ...baseContract.abi, recursion: { measure_reg: "rdi", max_depth: 8, frame_bytes: 32 } },
      }),
    );
    assert.notEqual(
      serializeRoutineContract({
        ...baseContract,
        abi: { ...baseContract.abi, recursion: { measure_reg: "rdi", max_depth: 8, frame_bytes: 0 } },
      }),
      serializeRoutineContract({ ...baseContract, abi: { ...baseContract.abi, recursion: { measure_reg: "rdi", max_depth: 8 } } }),
    );
    assert.notEqual(
      serializeRoutineContract(baseContract),
      serializeRoutineContract({ ...baseContract, memory: { ...baseContract.memory, writes_only_declared_params: false } }),
    );
  });
});

test("leaf-v1 foreign ABI cache key: x86-64/AArch64 hits, cross-ABI refusal misses, canonical Map order, and CLI equivalence", () => {
  withTempDir("zl-leaf-abi-cache-", (root) => {
    const cacheDir = join(root, "cache");
    const keyPath = join(root, "cache-key");
    const fp = "sha256:test-leaf-abi-fp";
    const env = { ZERO_NO_CACHE: "0" };
    const mkCap = () => {
      const cap = createVerifyCacheCapability({
        command: "verify-leaf",
        cacheDir,
        keyPathOverride: keyPath,
        fingerprintOverride: fp,
        platform: "linux",
        env,
      });
      assert.ok(cap !== null);
      return cap;
    };

    const sysv16 = resolveForeignAbiContext({
      abi: "sysv",
      target: "linux-x86_64",
      signature: null,
      callerStackBytes: 16,
      profile: SIMD_PROFILE,
      hasExplicitContract: false,
    });
    const sysv0 = resolveForeignAbiContext({
      abi: "sysv",
      target: "linux-x86_64",
      signature: null,
      callerStackBytes: 0,
      profile: SIMD_PROFILE,
      hasExplicitContract: false,
    });
    const win64 = resolveForeignAbiContext({
      abi: "win64",
      target: "linux-x86_64",
      signature: null,
      callerStackBytes: 0,
      profile: SIMD_PROFILE,
      hasExplicitContract: false,
    });
    const goInternal = resolveForeignAbiContext({
      abi: "go-internal",
      target: "linux-x86_64",
      signature: null,
      callerStackBytes: 0,
      profile: SIMD_PROFILE,
      hasExplicitContract: false,
    });
    assert.equal(sysv16.ok, true);
    assert.equal(sysv0.ok, true);
    assert.equal(win64.ok, true);
    assert.equal(goInternal.ok, true);

    // 1. x86-64 caller stack load: cold MISS -> warm HIT under sysv(16), MISS & REFUSE under sysv(0) and abiCtx===null.
    const x64CallerLoad = [0x48, 0x8b, 0x44, 0x24, 0x08, 0xc3]; // mov rax, [rsp + 8]; ret
    const capS1 = mkCap();
    const rS1 = verifyLeaf(x64CallerLoad, SIMD_PROFILE, null, null, null, "bytes", null, null, sysv16.verifyCtx, null, null, capS1);
    assert.equal(rS1.ok, true, rS1.message);
    assert.equal(capS1.stats.misses, 1);
    assert.equal(capS1.flush(), true);

    const capS2 = mkCap();
    const rS2 = verifyLeaf(x64CallerLoad, SIMD_PROFILE, null, null, null, "bytes", null, null, sysv16.verifyCtx, null, null, capS2);
    const rSOff = verifyLeaf(x64CallerLoad, SIMD_PROFILE, null, null, null, "bytes", null, null, sysv16.verifyCtx);
    assert.equal(rS2.ok, true);
    assert.equal(capS2.stats.hits, 1);
    assert.equal(capS2.stats.writes, 0);
    assert.deepEqual(rS2, rSOff);

    const capS0 = mkCap();
    const rS0 = verifyLeaf(x64CallerLoad, SIMD_PROFILE, null, null, null, "bytes", null, null, sysv0.verifyCtx, null, null, capS0);
    assert.equal(rS0.ok, false, "reducing callerStackBytes must miss and refuse");
    assert.equal(capS0.stats.hits, 0);

    const capSNull = mkCap();
    const rSNull = verifyLeaf(x64CallerLoad, SIMD_PROFILE, null, null, null, "bytes", null, null, null, null, null, capSNull);
    assert.equal(rSNull.ok, false, "dropping abiCtx must miss and refuse");
    assert.equal(capSNull.stats.hits, 0);

    // 2. Cross-ABI SIMD preservation: `xorps xmm6, xmm6; ret` passes under sysv, MUST MISS & REFUSE under win64!
    const clobberXmm6 = [0x0f, 0x57, 0xf6, 0xc3];
    const capXmmSysv = mkCap();
    assert.equal(verifyLeaf(clobberXmm6, SIMD_PROFILE, null, null, null, "bytes", null, null, sysv0.verifyCtx, null, null, capXmmSysv).ok, true);
    assert.equal(capXmmSysv.flush(), true);

    const capXmmWin = mkCap();
    const rXmmWin = verifyLeaf(clobberXmm6, SIMD_PROFILE, null, null, null, "bytes", null, null, win64.verifyCtx, null, null, capXmmWin);
    assert.equal(rXmmWin.ok, false, "win64 must never reuse sysv cached PASS when xmm6 is clobbered");
    assert.equal(capXmmWin.stats.hits, 0);

    // 3. Go ABIInternal xmm15-zero: `pcmpeqd xmm15, xmm15; ret` (`66 45 0f 76 ff c3`) passes under sysv, MUST MISS & REFUSE under go-internal!
    const dirtyXmm15 = [0x66, 0x45, 0x0f, 0x76, 0xff, 0xc3];
    const capGoSysv = mkCap();
    assert.equal(verifyLeaf(dirtyXmm15, SIMD_PROFILE, null, null, null, "bytes", null, null, sysv0.verifyCtx, null, null, capGoSysv).ok, true);
    assert.equal(capGoSysv.flush(), true);

    const capGoBad = mkCap();
    const rGoBad = verifyLeaf(dirtyXmm15, SIMD_PROFILE, null, null, null, "bytes", null, null, goInternal.verifyCtx, null, null, capGoBad);
    assert.equal(rGoBad.ok, false, "go-internal must never reuse sysv cached PASS when xmm15 is non-zero at ret");
    assert.equal(capGoBad.stats.hits, 0);

    // 4. AArch64 AAPCS64 caller stack load: cold MISS -> warm HIT under aapcs64(16), MISS & REFUSE under aapcs64(0).
    const aapcs16 = resolveForeignAbiContext({
      abi: "aapcs64",
      target: "linux-aarch64",
      signature: null,
      callerStackBytes: 16,
      profile: LEAF_ARM64_PROFILE,
      hasExplicitContract: false,
    });
    const aapcs0 = resolveForeignAbiContext({
      abi: "aapcs64",
      target: "linux-aarch64",
      signature: null,
      callerStackBytes: 0,
      profile: LEAF_ARM64_PROFILE,
      hasExplicitContract: false,
    });
    assert.equal(aapcs16.ok, true);
    assert.equal(aapcs0.ok, true);
    const arm64CallerLoad = [0xe0, 0x03, 0x40, 0xf9, 0xc0, 0x03, 0x5f, 0xd6]; // ldr x0, [sp]; ret
    const capA1 = mkCap();
    assert.equal(verifyLeaf(arm64CallerLoad, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, null, aapcs16.verifyCtx, null, null, capA1).ok, true);
    assert.equal(capA1.stats.misses, 1);
    assert.equal(capA1.flush(), true);

    const capA2 = mkCap();
    assert.equal(verifyLeaf(arm64CallerLoad, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, null, aapcs16.verifyCtx, null, null, capA2).ok, true);
    assert.equal(capA2.stats.hits, 1);
    assert.equal(capA2.stats.writes, 0);

    const capA0 = mkCap();
    const rA0 = verifyLeaf(arm64CallerLoad, LEAF_ARM64_PROFILE, null, null, null, "bytes", null, null, aapcs0.verifyCtx, null, null, capA0);
    assert.equal(rA0.ok, false, "aapcs64(0) must miss and refuse caller-stack load cached under aapcs64(16)");
    assert.equal(capA0.stats.hits, 0);

    // 5. Canonical ForeignAbiVerifyContext serializer: Map insertion order invariant + UTF-16 lone surrogate separation.
    const regsA = new Map<string, RegVal>([
      ["rdi", intVal(0, 10, null, null)],
      ["rsi", intVal(1, 20, null, null)],
    ]);
    const regsB = new Map<string, RegVal>([
      ["rsi", intVal(1, 20, null, null)],
      ["rdi", intVal(0, 10, null, null)],
    ]);
    const ctxA: ForeignAbiVerifyContext = { ...sysv0.verifyCtx, entryRegs: regsA };
    const ctxB: ForeignAbiVerifyContext = { ...sysv0.verifyCtx, entryRegs: regsB };
    assert.equal(
      serializeForeignAbiContext(ctxA),
      serializeForeignAbiContext(ctxB),
      "entryRegs Map insertion order must canonicalize identically",
    );
    assert.notEqual(
      serializeForeignAbiContext({ ...sysv0.verifyCtx, abiId: "abi/\uD800" }),
      serializeForeignAbiContext({ ...sysv0.verifyCtx, abiId: "abi/\uFFFD" }),
    );

    // 6. CLI end-to-end equivalence & fail-closed cross-ABI check for `--contract` and `--abi`.
    const cliCacheDir = join(root, "cli-cache");
    const cliCacheKey = join(root, "cli-cache-key");
    const contractPath = join(root, "ret-zero.contract.json");
    writeFileSync(
      contractPath,
      JSON.stringify({
        schema: "zerolang-contract-v1",
        id: "test/cli_ret_zero",
        version: "0.0.0",
        target: "linux-x86_64",
        isa_profile: "zerolang-leaf-v1",
        verification_mode: "self_verified",
        code_sha256: "sha256:31c0c30000000000000000000000000000000000000000000000000000000000",
        code_bytes: 3,
        rodata: null,
        allowed_entry_offsets: [0],
        abi: {
          params: [],
          returns: [{ reg: "rax", name: "res", kind: "int", width: 64, signed: false, min: 0, max: 10 }],
          clobbers: ["rax", "rcx", "rdx", "rsi", "rdi", "r8", "r9", "r10", "r11", "flags"],
          preserves: ["rbx", "rbp", "rsp", "r12", "r13", "r14", "r15"],
          stack_bytes: 0,
          stack_align: 16,
        },
        memory: { side_effect_class: "pure", disjoint_pairs: [], writes_only_declared_params: true },
        termination: { kind: "straight_line", max_iterations: null },
      }),
      "utf8",
    );
    const contractArgs = ["verify-leaf", "--hex", "31 c0 c3", "--contract", contractPath];
    const offContract = runZero(contractArgs, { ZERO_NO_CACHE: "1", ZEROLANG_CACHE_KEY_FILE: cliCacheKey });
    assert.equal(offContract.status, 0, offContract.stdout + offContract.stderr);
    const coldContract = runZero([...contractArgs, "--cache-dir", cliCacheDir], { ZERO_NO_CACHE: "0", ZEROLANG_CACHE_KEY_FILE: cliCacheKey });
    assert.equal(coldContract.status, 0, coldContract.stdout + coldContract.stderr);
    assert.equal(coldContract.stdout, offContract.stdout);
    const cacheFile = join(cliCacheDir, VERIFY_CACHE_FILENAME);
    assert.equal(existsSync(cacheFile), true);
    const mtimeAfterContract = statSync(cacheFile).mtimeMs;
    const warmContract = runZero([...contractArgs, "--cache-dir", cliCacheDir], { ZERO_NO_CACHE: "0", ZEROLANG_CACHE_KEY_FILE: cliCacheKey });
    assert.equal(warmContract.status, 0, warmContract.stdout + warmContract.stderr);
    assert.equal(warmContract.stdout, offContract.stdout);
    assert.equal(statSync(cacheFile).mtimeMs, mtimeAfterContract, "warm --contract verify-leaf must do 0 cache writes");

    const abiArgs = ["verify-leaf", "--hex", "0f 57 f6 c3", "--profile", "zerolang-simd-v1", "--abi", "sysv"];
    const offAbi = runZero(abiArgs, { ZERO_NO_CACHE: "1", ZEROLANG_CACHE_KEY_FILE: cliCacheKey });
    assert.equal(offAbi.status, 0, offAbi.stdout + offAbi.stderr);
    const coldAbi = runZero([...abiArgs, "--cache-dir", cliCacheDir], { ZERO_NO_CACHE: "0", ZEROLANG_CACHE_KEY_FILE: cliCacheKey });
    assert.equal(coldAbi.status, 0, coldAbi.stdout + coldAbi.stderr);
    assert.equal(coldAbi.stdout, offAbi.stdout);
    const mtimeAfterAbi = statSync(cacheFile).mtimeMs;
    const warmAbi = runZero([...abiArgs, "--cache-dir", cliCacheDir], { ZERO_NO_CACHE: "0", ZEROLANG_CACHE_KEY_FILE: cliCacheKey });
    assert.equal(warmAbi.status, 0, warmAbi.stdout + warmAbi.stderr);
    assert.equal(warmAbi.stdout, offAbi.stdout);
    assert.equal(statSync(cacheFile).mtimeMs, mtimeAfterAbi, "warm --abi verify-leaf must do 0 cache writes");

    const win64Cli = runZero(
      ["verify-leaf", "--hex", "0f 57 f6 c3", "--profile", "zerolang-simd-v1", "--abi", "win64", "--cache-dir", cliCacheDir],
      { ZERO_NO_CACHE: "0", ZEROLANG_CACHE_KEY_FILE: cliCacheKey },
    );
    assert.notEqual(win64Cli.status, 0, "CLI --abi win64 must fail closed even after warming --abi sysv");
  });
});
