/**
 * Positive and negative tests for Linux `x86_64` leaf coverage collection via
 * `native/guest-exec.c --coverage` and `--max-coverage-steps`.
 */
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { runProjectLeafCasesWithCoverage } from "../src/coverage/collect.ts";
import { parseCovRawJson } from "../src/coverage/covraw.ts";
import { buildProjectCoverageMap } from "../src/coverage/map.ts";
import { DEFAULT_LIMITS, isLeafCoverageBackendAvailable, runGuest } from "../src/host/guest-exec.ts";
import { loadProject } from "../src/project/project.ts";
import { KEY_PATH_ENV } from "../src/receipt/key.ts";
import { runCli } from "./harness.ts";

// 25-byte leaf_sum (10 instructions, 2 conditional branches = 4 branch arms)
const LEAF_SUM_HEX =
  "31 c0 48 85 f6 74 11 31 d2 0f b6 0c 17 48 01 c8 48 ff c2 48 39 f2 72 f1 c3";

// 17-byte leaf_clamp (5 instructions, 1 conditional branch = 2 branch arms)
const LEAF_CLAMP_HEX = "48 89 f0 48 3d ff 00 00 00 76 05 b8 ff 00 00 00 c3";

function withTempKey<T>(fn: (work: string) => T): T {
  const work = mkdtempSync(join(tmpdir(), "zerolang-cov-x64-"));
  const keyFile = join(work, "eval.key");
  const prev = process.env[KEY_PATH_ENV];
  process.env[KEY_PATH_ENV] = keyFile;
  try {
    return fn(work);
  } finally {
    if (prev === undefined) delete process.env[KEY_PATH_ENV];
    else process.env[KEY_PATH_ENV] = prev;
    rmSync(work, { recursive: true, force: true });
  }
}

test("x86-64 guest-exec --coverage collects exact instruction, branch-arc, and true entry counts on leaf_sum and leaf_clamp", (t) => {
  if (!isLeafCoverageBackendAvailable("linux-x86_64")) {
    t.skip("requires Linux x86_64 host with dist/guest-exec");
    return;
  }
  withTempKey((work) => {
    // 1. leaf_sum with "a" (97) and "abc" (294): misses empty-input jz taken arm -> 3/4 branch arms
    const sumDir = join(work, "x64-sum");
    const sumTests = join(work, "sum-tests.json");
    writeFileSync(
      sumTests,
      JSON.stringify({
        cases: [
          { name: "one_byte", stdin_hex: "61", stdout: "97\n", exit: 0 },
          { name: "three_bytes", stdin_hex: "616263", stdout: "294\n", exit: 0 },
        ],
      }),
      "utf8",
    );
    const cSum = runCli(["new", sumDir, "--leaf", LEAF_SUM_HEX, "--tests-file", sumTests]);
    assert.equal(cSum.status, 0, cSum.stderr || cSum.stdout);

    const covDir = join(work, "cov-sum");
    const tested = runCli(["test", "--project", sumDir, "--coverage", "--coverage-dir", covDir]);
    assert.equal(tested.status, 0, tested.stderr || tested.stdout);
    const tJson = JSON.parse(tested.stdout) as { ok: boolean; coverage_file: string };
    assert.equal(tJson.ok, true);
    assert.equal(existsSync(tJson.coverage_file), true);

    const loaded = loadProject(sumDir);
    assert.equal(loaded.ok, true);
    if (!loaded.ok) return;
    const mapRes = buildProjectCoverageMap(loaded.project);
    assert.equal(mapRes.ok, true);
    if (!mapRes.ok) return;

    const rawParsed = parseCovRawJson(readFileSync(tJson.coverage_file, "utf8"), mapRes.map);
    assert.equal(rawParsed.ok, true);
    if (!rawParsed.ok) return;
    assert.equal(rawParsed.file.manifest.backend, "guest-exec-x64");
    // Exact per-instruction counts matching zero trace-leaf: 2,2,2,2,4,4,4,4,4,2
    const hits = rawParsed.file.insns.map((x) => x.test_hits);
    assert.deepEqual(hits, [2, 2, 2, 2, 4, 4, 4, 4, 4, 2]);
    // True entry count is 2 (never inflated by loop iterations)
    assert.equal(rawParsed.file.entries[0]!.test_entries, 2);

    const rep = runCli(["coverage", "report", "--project", sumDir, "--counters", covDir, "--require-sealed"]);
    assert.equal(rep.status, 0, rep.stderr || rep.stdout);
    const rJson = JSON.parse(rep.stdout) as {
      summary: {
        bytes: { covered: number; total: number };
        instructions: { covered: number; total: number };
        branches: { covered: number; total: number };
      };
      routines: { entry_hits: number }[];
    };
    assert.equal(rJson.summary.bytes.total, 25);
    assert.equal(rJson.summary.bytes.covered, 25);
    assert.equal(rJson.summary.instructions.covered, 10);
    assert.equal(rJson.summary.branches.total, 4);
    assert.equal(rJson.summary.branches.covered, 3);
    assert.equal(rJson.routines[0]!.entry_hits, 2);

    // 2. leaf_clamp with len 0 and len 2 (both <= 255): leaves 5-byte clamp body and fallthrough arm uncovered
    const clampDir = join(work, "x64-clamp");
    const clampTests = join(work, "clamp-tests.json");
    writeFileSync(
      clampTests,
      JSON.stringify({
        cases: [
          { name: "zero", stdin_hex: "", stdout: "0\n", exit: 0 },
          { name: "two", stdin_hex: "6162", stdout: "2\n", exit: 0 },
        ],
      }),
      "utf8",
    );
    const cClamp = runCli(["new", clampDir, "--leaf", LEAF_CLAMP_HEX, "--tests-file", clampTests]);
    assert.equal(cClamp.status, 0, cClamp.stderr || cClamp.stdout);

    const oneStep = runCli(["coverage", "--project", clampDir]);
    assert.equal(oneStep.status, 0, oneStep.stderr || oneStep.stdout);
    const cJson = JSON.parse(oneStep.stdout) as {
      summary: {
        bytes: { covered: number; total: number; pct_covered: number };
        instructions: { covered: number; total: number };
        branches: { covered: number; total: number };
      };
    };
    assert.equal(cJson.summary.bytes.total, 17);
    assert.equal(cJson.summary.bytes.covered, 12);
    assert.equal(cJson.summary.bytes.pct_covered, 70.6);
    assert.equal(cJson.summary.instructions.covered, 4);
    assert.equal(cJson.summary.branches.total, 2);
    assert.equal(cJson.summary.branches.covered, 1);
  });
});

test("x86-64 guest-exec --max-coverage-steps fails closed with cov-truncated when step budget is exceeded", (t) => {
  if (!isLeafCoverageBackendAvailable("linux-x86_64")) {
    t.skip("requires Linux x86_64 host with dist/guest-exec");
    return;
  }
  withTempKey((work) => {
    const sumDir = join(work, "x64-trunc");
    const sumTests = join(work, "trunc-tests.json");
    writeFileSync(
      sumTests,
      JSON.stringify({ cases: [{ name: "loop_case", stdin_hex: "6162636465", stdout: "495\n", exit: 0 }] }),
      "utf8",
    );
    const created = runCli(["new", sumDir, "--leaf", LEAF_SUM_HEX, "--tests-file", sumTests]);
    assert.equal(created.status, 0, created.stderr || created.stdout);

    const loaded = loadProject(sumDir);
    assert.equal(loaded.ok, true);
    if (!loaded.ok) return;
    const mapRes = buildProjectCoverageMap(loaded.project);
    assert.equal(mapRes.ok, true);
    if (!mapRes.ok) return;

    // 5-byte loop executes ~30 instructions; cap at 5 steps -> must fail closed as cov-truncated
    const truncRes = runProjectLeafCasesWithCoverage(
      loaded.project,
      loaded.project.file.ranges[0]!,
      mapRes.map,
      "0.15.0",
      5,
    );
    assert.equal(truncRes.ok, false);
    if (!truncRes.ok) {
      assert.equal(truncRes.code, "cov-truncated");
      assert.equal(truncRes.status, 1);
    }
  });
});

test("x86-64 guest-exec marks coverage truncated when distinct transitions exceed 4096 edge slots", (t) => {
  if (!isLeafCoverageBackendAvailable("linux-x86_64")) {
    t.skip("requires Linux x86_64 host with dist/guest-exec");
    return;
  }
  // 4097 single-byte NOPs (0x90) + xor eax, eax (31 c0) + ret (c3) = 4099 instructions,
  // producing 4098 distinct (from, to) transitions (> COV_MAX_EDGES = 4096).
  const code = new Uint8Array(4097 + 3);
  code.fill(0x90, 0, 4097);
  code[4097] = 0x31;
  code[4098] = 0xc0;
  code[4099] = 0xc3;

  const ran = runGuest({
    code,
    stdin: new Uint8Array(0),
    limits: DEFAULT_LIMITS,
    trace: false,
    maxSteps: 0,
    unverified: true,
    requireNamespaces: false,
    targetArch: "linux-x86_64",
    collectCoverage: true,
    maxCoverageSteps: 10000,
  });
  assert.equal(ran.error, "", ran.detail);
  assert.equal(ran.run.outcome, "returned");
  assert.ok(ran.run.coverage !== undefined);
  assert.equal(ran.run.coverage.edges.length, 4096);
  assert.equal(ran.run.coverage.truncated, true);
  assert.equal(ran.run.coverage.saturated, false);
});
