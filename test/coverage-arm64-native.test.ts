/**
 * Positive and negative tests for native Linux `aarch64` `guest-exec --coverage` dispatch
 * and exact counter parity between the built-in AArch64 emulator and `(from, to)` transition
 * ingestion from `native/guest-exec.c`.
 */
import assert from "node:assert/strict";
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { runArm64LeafEmu } from "../src/arm64/emu/index.ts";
import { CoverageAccumulator } from "../src/coverage/collect.ts";
import { buildLeafCoverageMap } from "../src/coverage/map.ts";
import { summarizeCoverage } from "../src/coverage/summary.ts";
import {
  DEFAULT_LIMITS,
  guestBinaryPath,
  isNativeGuestCoverageBackend,
} from "../src/host/guest-exec.ts";
import type { GuestCoverage } from "../src/host/protocol.ts";
import { KEY_PATH_ENV } from "../src/receipt/key.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { runCli } from "./harness.ts";

// AArch64 count-newlines (10 insns, 40 bytes, 3 branches / 6 arms).
const ARM64_COUNT_NL_HEX =
  "020080d2 e10000b4 03144038 7f280071 41000054 42040091 210400f1 61ffff54 e00302aa c0035fd6";

// AArch64 leaf with loop backedge to offset 0 (countdown):
// 0000: e1 00 00 b4  cbz x1, +0x0c (0x0c)
// 0004: 21 04 00 f1  subs x1, x1, #1
// 0008: c1 ff ff 54  b.ne -0x08 (0x00)
// 000c: e0 03 01 aa  mov x0, x1
// 0010: c0 03 5f d6  ret
const ARM64_LOOP_AT_ZERO_HEX = "610000b4 210400f1 c1ffff54 e00301aa c0035fd6";

/**
 * Builds the exact `GuestCoverage` payload (`insns` + `(from, to, hits)` edges) that
 * `native/guest-exec.c --coverage` records from a `PTRACE_SINGLESTEP` offset sequence.
 */
function buildGuestCoverageFromPcTrace(pcs: readonly number[]): GuestCoverage {
  const insnCounts = new Map<number, number>();
  const edgeCounts = new Map<string, [number, number, number]>();
  for (let i = 0; i < pcs.length; i++) {
    const off = pcs[i]!;
    insnCounts.set(off, (insnCounts.get(off) ?? 0) + 1);
    if (i > 0) {
      const prev = pcs[i - 1]!;
      const key = String(prev) + ":" + String(off);
      const cur = edgeCounts.get(key);
      if (cur === undefined) edgeCounts.set(key, [prev, off, 1]);
      else cur[2] += 1;
    }
  }
  const insns: [number, number][] = [];
  insnCounts.forEach((hits, off) => insns.push([off, hits]));
  insns.sort((a, b) => a[0] - b[0]);
  const edges: [number, number, number][] = [];
  edgeCounts.forEach((e) => edges.push(e));
  edges.sort((a, b) => (a[0] !== b[0] ? a[0] - b[0] : a[1] - b[1]));
  return {
    steps: pcs.length,
    truncated: false,
    saturated: false,
    insns,
    edges,
  };
}

test("isNativeGuestCoverageBackend accepts matching Linux x86_64 and aarch64 hosts and refuses mismatches", () => {
  assert.equal(isNativeGuestCoverageBackend("linux-aarch64", "linux", "arm64", true), true);
  assert.equal(isNativeGuestCoverageBackend("linux-x86_64", "linux", "x64", true), true);
  // Missing helper or wrong host OS / arch must fail closed
  assert.equal(isNativeGuestCoverageBackend("linux-aarch64", "linux", "arm64", false), false);
  assert.equal(isNativeGuestCoverageBackend("linux-aarch64", "linux", "x64", true), false);
  assert.equal(isNativeGuestCoverageBackend("linux-x86_64", "linux", "arm64", true), false);
  assert.equal(isNativeGuestCoverageBackend("linux-aarch64", "darwin", "arm64", true), false);
  /* Windows reaches the helper through WSL, so the backend is there only when the helper path
   * and the WSL probe are both present. */
  assert.equal(isNativeGuestCoverageBackend("linux-x86_64", "win32", "x64", true, false), false);
  assert.equal(isNativeGuestCoverageBackend("linux-x86_64", "win32", "x64", true, true), true);
  assert.equal(isNativeGuestCoverageBackend("linux-aarch64", "win32", "arm64", true, true), true);
  assert.equal(isNativeGuestCoverageBackend("linux-x86_64", "win32", "x64", false, true), false);
  assert.equal(isNativeGuestCoverageBackend("wasm32-core", "linux", "arm64", true), false);

  // Confirm native/guest-exec.c enables --coverage on both __x86_64__ and __aarch64__ builds.
  const guestSrc = readFileSync("native/guest-exec.c", "utf8");
  assert.ok(guestSrc.includes("#if !defined(__x86_64__) && !defined(__aarch64__)"));
});

test("AArch64 native guest-exec (from, to) ingestion matches built-in arm64-emu counters bit-for-bit across single, multi-case, and loop-at-zero leaves", () => {
  const parsed = parseHexInput(ARM64_COUNT_NL_HEX);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  const built = buildLeafCoverageMap(parsed.bytes, "linux-aarch64", "leaf_main");
  assert.equal(built.ok, true);
  if (!built.ok) return;
  const map = built.map;

  const emuAcc = new CoverageAccumulator(map);
  const nativeAcc = new CoverageAccumulator(map);

  const inputs = [
    new Uint8Array(0), // empty -> cbz taken
    Uint8Array.from([0x61, 0x62]), // "ab" -> b.ne skip taken twice, loop backedge taken + fallthrough
    Uint8Array.from([0x61, 0x0a, 0x0a]), // "a\n\n" -> hits add x2, x2, #1 twice
  ];

  for (let i = 0; i < inputs.length; i++) {
    const stdin = inputs[i]!;
    const pcs: number[] = [];
    const baseSink = emuAcc.makeArm64LeafSink(0);
    const emu = runArm64LeafEmu({
      code: Uint8Array.from(parsed.bytes),
      stdin,
      limits: DEFAULT_LIMITS,
      trace: false,
      maxSteps: 0,
      requireNamespaces: false,
      verified: true,
      coverage: {
        onEntry: (off) => baseSink.onEntry(off),
        onInsn: (off) => {
          pcs.push(off);
          baseSink.onInsn(off);
        },
        onBranch: (off, taken) => baseSink.onBranch(off, taken),
      },
    });
    assert.equal(emu.error, "", emu.detail);
    emuAcc.commitCase("test");

    const guestCov = buildGuestCoverageFromPcTrace(pcs);
    nativeAcc.recordNativeLeafCoverage(0, guestCov);
    nativeAcc.commitCase("test");
  }

  const baseManifest = {
    tests_digest: null,
    expected_cases: inputs.length,
    completed_cases: inputs.length,
    expected_shards: 1,
    completed_shards: 1,
    all_cases_passed: true,
    complete: true,
    truncated: false,
    tool_version: "0.15.0",
    backend: "parity-check",
  };
  const emuFile = emuAcc.finalize({
    provenance: "direct",
    sliceOffset: 0,
    sliceLength: parsed.bytes.length,
    wasmFuncIndex: null,
    exclusionsDigest: null,
    manifest: baseManifest,
    evaluatorKey: null,
  });
  const nativeFile = nativeAcc.finalize({
    provenance: "direct",
    sliceOffset: 0,
    sliceLength: parsed.bytes.length,
    wasmFuncIndex: null,
    exclusionsDigest: null,
    manifest: baseManifest,
    evaluatorKey: null,
  });

  assert.deepEqual(nativeFile.entries, emuFile.entries);
  assert.deepEqual(nativeFile.insns, emuFile.insns);
  assert.deepEqual(nativeFile.branches, emuFile.branches);
  assert.deepEqual(summarizeCoverage(map, nativeFile).summary, summarizeCoverage(map, emuFile).summary);

  // Loop backedge jumping to offset 0 must still record entry_hits === 1 (never 3!)
  const lp = parseHexInput(ARM64_LOOP_AT_ZERO_HEX);
  assert.equal(lp.ok, true);
  if (!lp.ok) return;
  const lpBuilt = buildLeafCoverageMap(lp.bytes, "linux-aarch64", "loop_zero");
  assert.equal(lpBuilt.ok, true);
  if (!lpBuilt.ok) return;

  const lpEmuAcc = new CoverageAccumulator(lpBuilt.map);
  const lpNativeAcc = new CoverageAccumulator(lpBuilt.map);
  const lpPcs: number[] = [];
  const lpSink = lpEmuAcc.makeArm64LeafSink(0);
  const lpRun = runArm64LeafEmu({
    code: Uint8Array.from(lp.bytes),
    stdin: Uint8Array.from([1, 2, 3]), // len = 3 -> loops back to offset 0 twice!
    limits: DEFAULT_LIMITS,
    trace: false,
    maxSteps: 0,
    requireNamespaces: false,
    verified: true,
    coverage: {
      onEntry: (off) => lpSink.onEntry(off),
      onInsn: (off) => {
        lpPcs.push(off);
        lpSink.onInsn(off);
      },
      onBranch: (off, taken) => lpSink.onBranch(off, taken),
    },
  });
  assert.equal(lpRun.error, "", lpRun.detail);
  lpEmuAcc.commitCase("test");
  lpNativeAcc.recordNativeLeafCoverage(0, buildGuestCoverageFromPcTrace(lpPcs));
  lpNativeAcc.commitCase("test");

  const lpEmuCov = lpEmuAcc.finalize({
    provenance: "direct",
    sliceOffset: 0,
    sliceLength: lp.bytes.length,
    wasmFuncIndex: null,
    exclusionsDigest: null,
    manifest: baseManifest,
    evaluatorKey: null,
  });
  const lpNativeCov = lpNativeAcc.finalize({
    provenance: "direct",
    sliceOffset: 0,
    sliceLength: lp.bytes.length,
    wasmFuncIndex: null,
    exclusionsDigest: null,
    manifest: baseManifest,
    evaluatorKey: null,
  });
  assert.equal(lpEmuCov.entries[0]!.test_entries, 1);
  assert.equal(lpNativeCov.entries[0]!.test_entries, 1);
  assert.equal(lpNativeCov.insns[0]!.test_hits, 3); // offset 0 ran 3 times, entry_hits is still 1!
  assert.deepEqual(lpNativeCov.insns, lpEmuCov.insns);
  assert.deepEqual(lpNativeCov.branches, lpEmuCov.branches);
});

test("native Linux aarch64 guest-exec --coverage runs end-to-end when on arm64 Linux", (t) => {
  if (!isNativeGuestCoverageBackend("linux-aarch64", process.platform, process.arch, guestBinaryPath() !== "")) {
    t.skip("requires native Linux aarch64 host with dist/guest-exec");
    return;
  }
  const work = mkdtempSync(join(tmpdir(), "zerolang-cov-arm64-native-"));
  const prev = process.env[KEY_PATH_ENV];
  process.env[KEY_PATH_ENV] = join(work, "eval.key");
  try {
    const projDir = join(work, "arm64-proj");
    const testsPath = join(work, "tests.json");
    writeFileSync(
      testsPath,
      JSON.stringify({ cases: [{ name: "no_nl", stdin_hex: "6162", stdout: "0\n", exit: 0 }] }),
      "utf8",
    );
    assert.equal(
      runCli([
        "new",
        projDir,
        "--template",
        "elf64-pie-arm64",
        "--leaf",
        ARM64_COUNT_NL_HEX,
        "--tests-file",
        testsPath,
      ]).status,
      0,
    );
    const rep = runCli(["coverage", "--project", projDir, "--require-sealed"]);
    assert.equal(rep.status, 0, rep.stderr || rep.stdout);
    const json = JSON.parse(rep.stdout) as {
      summary: { bytes: { covered: number; total: number }; branches: { covered: number; total: number } };
    };
    assert.equal(json.summary.bytes.covered, 36);
    assert.equal(json.summary.bytes.total, 40);
    assert.equal(json.summary.branches.covered, 4);
    assert.equal(json.summary.branches.total, 6);
  } finally {
    if (prev === undefined) delete process.env[KEY_PATH_ENV];
    else process.env[KEY_PATH_ENV] = prev;
    rmSync(work, { recursive: true, force: true });
  }
});
