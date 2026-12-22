/**
 * Positive and negative tests for LCOV 2.0 export (`zero coverage export --format lcov`)
 * and annotated hex view (`zero coverage show`), including real `lcov` and `genhtml`
 * round-trip validation when installed on PATH.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { existsSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { emitLcovTested, sanitizeLcovTestName, sanitizeListingFilename } from "../src/coverage/lcov.ts";
import { buildLeafCoverageMap } from "../src/coverage/map.ts";
import { isLeafCoverageBackendAvailable } from "../src/host/guest-exec.ts";
import { KEY_PATH_ENV } from "../src/receipt/key.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { runCli } from "./harness.ts";

const LEAF_SUM_HEX =
  "31 c0 48 85 f6 74 11 31 d2 0f b6 0c 17 48 01 c8 48 ff c2 48 39 f2 72 f1 c3";
const LEAF_CLAMP_HEX = "48 89 f0 48 3d ff 00 00 00 76 05 b8 ff 00 00 00 c3";
const ARM64_COUNT_NL_HEX =
  "020080d2 e10000b4 03144038 7f280071 41000054 42040091 210400f1 61ffff54 e00302aa c0035fd6";

function hasCommand(name: string): boolean {
  const res = spawnSync(name, ["--version"], { encoding: "utf8" });
  return res.error === undefined && res.status === 0;
}

function withTempKey<T>(fn: (work: string) => T): T {
  const work = mkdtempSync(join(tmpdir(), "zerolang-cov-lcov-"));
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

test("LCOV helpers sanitize TN and listing filenames and emit '-' for unevaluated branches", () => {
  assert.equal(sanitizeLcovTestName("core/adler32@0.0.0"), "core_adler32_0_0_0");
  assert.equal(sanitizeListingFilename("core/memchr"), "core_memchr.hex");

  const parsed = parseHexInput(LEAF_CLAMP_HEX);
  assert.equal(parsed.ok, true);
  if (!parsed.ok) return;
  const built = buildLeafCoverageMap(parsed.bytes, "linux-x86_64", "leaf_clamp");
  assert.equal(built.ok, true);
  if (!built.ok) return;

  // With null counters (never executed), BRDA must emit '-' (unevaluated) and DA must emit 0.
  const lcov = emitLcovTested(built.map, null, {
    listingDir: "/tmp/unused",
    writeListings: false,
    useRelativeSf: true,
  });
  assert.equal(lcov.linesFound, 5);
  assert.equal(lcov.linesHit, 0);
  assert.equal(lcov.branchesFound, 2);
  assert.equal(lcov.branchesHit, 0);
  assert.ok(lcov.text.includes("FN:2,6,leaf_clamp\n"));
  assert.ok(lcov.text.includes("FNDA:0,leaf_clamp\n"));
  assert.ok(lcov.text.includes("BRDA:4,0,0,-\n"));
  assert.ok(lcov.text.includes("BRDA:4,0,1,-\n"));
  assert.ok(lcov.text.includes("DA:4,0\n"));
});

test("zero coverage export --format lcov round-trips cleanly through lcov and genhtml with exact counts, and show marks uncovered lines", () => {
  withTempKey((work) => {
    // Use AArch64 so the test runs on every host OS and CPU.
    const projDir = join(work, "arm64-lcov");
    const testsPath = join(work, "tests.json");
    writeFileSync(
      testsPath,
      JSON.stringify({ cases: [{ name: "no_nl", stdin_hex: "6162", stdout: "0\n", exit: 0 }] }),
      "utf8",
    );
    const created = runCli([
      "new",
      projDir,
      "--template",
      "elf64-pie-arm64",
      "--leaf",
      ARM64_COUNT_NL_HEX,
      "--tests-file",
      testsPath,
    ]);
    assert.equal(created.status, 0, created.stderr || created.stdout);

    const covDir = join(work, "cov");
    const tested = runCli(["test", "--project", projDir, "--coverage", "--coverage-dir", covDir]);
    assert.equal(tested.status, 0, tested.stderr || tested.stdout);

    // 1. Annotated hex view (full and --only-uncovered)
    const shown = runCli(["coverage", "show", "--project", projDir, "--counters", covDir, "--require-sealed"]);
    assert.equal(shown.status, 0, shown.stderr || shown.stdout);
    assert.ok(shown.stdout.includes("Range: leaf_main"));
    assert.ok(shown.stdout.includes("Bytes: 36/40 covered (90.0%)"));
    assert.ok(shown.stdout.includes("#####"));
    assert.ok(shown.stdout.includes("UNCOVERED (0)"));
    assert.ok(shown.stdout.includes("T ("));

    const shownOnly = runCli([
      "coverage",
      "show",
      "--project",
      projDir,
      "--counters",
      covDir,
      "--only-uncovered",
      "--context",
      "1",
    ]);
    assert.equal(shownOnly.status, 0, shownOnly.stderr || shownOnly.stdout);
    assert.ok(shownOnly.stdout.includes("#####"));
    assert.ok(shownOnly.stdout.includes("branch "));

    // 2. Export LCOV 2.0 tracefile + real listing files
    const infoPath = join(work, "tested.info");
    const listingDir = join(work, "listings");
    const exported = runCli([
      "coverage",
      "export",
      "--project",
      projDir,
      "--counters",
      covDir,
      "--require-sealed",
      "--format",
      "lcov",
      "--listing-dir",
      listingDir,
      "-o",
      infoPath,
    ]);
    assert.equal(exported.status, 0, exported.stderr || exported.stdout);
    const expJson = JSON.parse(exported.stdout) as {
      ok: boolean;
      format: string;
      lines_found: number;
      lines_hit: number;
      branches_found: number;
      branches_hit: number;
    };
    assert.equal(expJson.ok, true);
    assert.equal(expJson.format, "lcov");
    assert.equal(expJson.lines_found, 10);
    assert.equal(expJson.lines_hit, 9);
    assert.equal(expJson.branches_found, 6);
    assert.equal(expJson.branches_hit, 4);

    assert.equal(existsSync(join(listingDir, "leaf_main.hex")), true);
    const infoText = readFileSync(infoPath, "utf8");
    assert.ok(infoText.includes("TN:tested\n"));
    assert.ok(infoText.includes("FN:2,11,leaf_main\n"));
    assert.ok(infoText.includes("FNDA:1,leaf_main\n"));
    assert.ok(infoText.includes("BRF:6\nBRH:4\n"));
    assert.ok(infoText.includes("LF:10\nLH:9\n"));
    // Reached branch arm never taken emits '0' (not '-')
    assert.ok(infoText.includes("BRDA:3,0,1,0\n"));

    // 3. Round-trip through real lcov and genhtml when installed
    if (hasCommand("lcov")) {
      const sumRes = spawnSync("lcov", ["--rc", "branch_coverage=1", "--summary", infoPath], { encoding: "utf8" });
      assert.equal(sumRes.status, 0, sumRes.stderr || sumRes.stdout);
      const combined = (sumRes.stdout ?? "") + (sumRes.stderr ?? "");
      assert.ok(combined.includes("9 of 10 lines"), combined);
      assert.ok(combined.includes("4 of 6 branches"), combined);
    }
    if (hasCommand("genhtml")) {
      const htmlDir = join(work, "html-out");
      const genRes = spawnSync("genhtml", ["--branch-coverage", infoPath, "-o", htmlDir], { encoding: "utf8" });
      assert.equal(genRes.status, 0, genRes.stderr || genRes.stdout);
      assert.equal(existsSync(join(htmlDir, "index.html")), true);
    }

    // 4. Negative CLI checks
    assert.equal(runCli(["coverage", "show"]).status, 2);
    assert.equal(runCli(["coverage", "export", "--project", projDir, "--counters", covDir, "--format", "bogus", "-o", infoPath]).status, 2);
  });
});

test("x86-64 leaf_sum and leaf_clamp LCOV export matches exact hit counts and passes lcov", (t) => {
  if (!isLeafCoverageBackendAvailable("linux-x86_64")) {
    t.skip("requires Linux x86_64 host with dist/guest-exec");
    return;
  }
  withTempKey((work) => {
    const sumDir = join(work, "x64-sum");
    const sumTests = join(work, "sum-tests.json");
    writeFileSync(
      sumTests,
      JSON.stringify({
        cases: [
          { name: "a", stdin_hex: "61", stdout: "97\n", exit: 0 },
          { name: "abc", stdin_hex: "616263", stdout: "294\n", exit: 0 },
        ],
      }),
      "utf8",
    );
    assert.equal(runCli(["new", sumDir, "--leaf", LEAF_SUM_HEX, "--tests-file", sumTests]).status, 0);
    const covDir = join(work, "x64-cov");
    assert.equal(runCli(["test", "--project", sumDir, "--coverage", "--coverage-dir", covDir]).status, 0);

    const infoPath = join(work, "x64-tested.info");
    const exp = runCli(["coverage", "export", "--project", sumDir, "--counters", covDir, "--format", "lcov", "-o", infoPath]);
    assert.equal(exp.status, 0, exp.stderr || exp.stdout);
    const text = readFileSync(infoPath, "utf8");
    assert.ok(text.includes("FNDA:2,leaf_main\n"));
    assert.ok(text.includes("BRDA:4,0,0,2\n"));
    assert.ok(text.includes("BRDA:4,0,1,0\n"));
    assert.ok(text.includes("BRDA:10,0,0,2\n"));
    assert.ok(text.includes("BRDA:10,0,1,2\n"));
    assert.ok(text.includes("DA:2,2\n"));
    assert.ok(text.includes("DA:6,4\n"));
    assert.ok(text.includes("BRF:4\nBRH:3\n"));
    assert.ok(text.includes("LF:10\nLH:10\n"));

    if (hasCommand("lcov")) {
      const sumRes = spawnSync("lcov", ["--rc", "branch_coverage=1", "--summary", infoPath], { encoding: "utf8" });
      assert.equal(sumRes.status, 0, sumRes.stderr || sumRes.stdout);
      const combined = (sumRes.stdout ?? "") + (sumRes.stderr ?? "");
      assert.ok(combined.includes("10 of 10 lines"), combined);
      assert.ok(combined.includes("3 of 4 branches"), combined);
    }
  });
});
