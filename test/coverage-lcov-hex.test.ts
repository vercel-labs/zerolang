/**
 * Positive and negative tests for LCOV 2.0 export (`zero coverage export --format lcov`)
 * and annotated hex view (`zero coverage show`), including real `lcov` and `genhtml`
 * round-trip validation when installed on PATH.
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { closeSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import { buildCovRawFile } from "../src/coverage/covraw.ts";
import { emitLcovTested, sanitizeLcovFnName, sanitizeLcovTestName, sanitizeListingFilename } from "../src/coverage/lcov.ts";
import {
  isAbsoluteOrDriveQualified,
  isTrustedEvaluatorRootPath,
  isWithinRoot,
  normalizeDarwinSystemPath,
  openSafeDirFd,
  writeFileInSafeDirFd,
  writeFileSafeNoFollow,
} from "../src/coverage/safe-io.ts";
import { buildLeafCoverageMap } from "../src/coverage/map.ts";
import { isLeafCoverageBackendAvailable } from "../src/host/guest-exec.ts";
import { KEY_PATH_ENV } from "../src/receipt/key.ts";
import { parseHexInput } from "../src/verify/parse-hex.ts";
import { parseHexWithMap } from "../src/verify/source-map.ts";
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

test("LCOV helpers sanitize TN and listing filenames injectively and emit '-' for unevaluated branches", () => {
  assert.equal(sanitizeLcovTestName("core/adler32@0.0.0"), "core_adler32_0_0_0");
  // Distinct range IDs must never collapse to the same listing filename.
  const f1 = sanitizeListingFilename("core/memchr");
  const f2 = sanitizeListingFilename("core_memchr");
  const f3 = sanitizeListingFilename("foo");
  const f4 = sanitizeListingFilename("foo.hex");
  const f5 = sanitizeListingFilename("Foo");
  assert.ok(f1.startsWith("core_memchr-") && f1.endsWith(".hex"));
  assert.notEqual(f1, f2);
  assert.notEqual(f3, f4);
  assert.notEqual(f3.toLowerCase(), f5.toLowerCase());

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

    assert.equal(existsSync(join(listingDir, sanitizeListingFilename("leaf_main"))), true);
    const infoText = readFileSync(infoPath, "utf8");
    assert.ok(infoText.includes("TN:tested\n"));
    assert.ok(infoText.includes("FN:2,11,leaf_main\n"));
    assert.ok(infoText.includes("FNDA:1,leaf_main\n"));
    assert.ok(infoText.includes("BRF:6\nBRH:4\n"));
    assert.ok(infoText.includes("LF:10\nLH:9\n"));
    // Reached branch arm never taken emits '0' (not '-')
    assert.ok(infoText.includes("BRDA:3,0,1,0\n"));

    // 2b. A `--source` line holding both executed and unexecuted instructions stays a hit
    // line, so `lcov` accepts a tracefile whose function is hit.
    const mixedSrcPath = join(work, "mixed-source.hex");
    writeFileSync(mixedSrcPath, "0000: " + ARM64_COUNT_NL_HEX + "\n", "utf8");
    const mixedInfoPath = join(work, "mixed-source.info");
    const mixedExport = runCli([
      "coverage",
      "export",
      "--project",
      projDir,
      "--counters",
      covDir,
      "--require-sealed",
      "--source",
      mixedSrcPath,
      "--format",
      "lcov",
      "-o",
      mixedInfoPath,
    ]);
    assert.equal(mixedExport.status, 0, mixedExport.stderr || mixedExport.stdout);
    const mixedInfoText = readFileSync(mixedInfoPath, "utf8");
    assert.ok(mixedInfoText.includes("FNDA:1,leaf_main\n"), mixedInfoText);
    assert.ok(!mixedInfoText.includes("DA:1,0\n"), mixedInfoText);
    assert.ok(mixedInfoText.includes("LF:1\nLH:1\n"), mixedInfoText);

    // 3. Round-trip through real lcov and genhtml when installed
    if (hasCommand("lcov")) {
      const sumRes = spawnSync("lcov", ["--rc", "branch_coverage=1", "--summary", infoPath], { encoding: "utf8" });
      assert.equal(sumRes.status, 0, sumRes.stderr || sumRes.stdout);
      const combined = (sumRes.stdout ?? "") + (sumRes.stderr ?? "");
      assert.ok(combined.includes("9 of 10 lines"), combined);
      assert.ok(combined.includes("4 of 6 branches"), combined);
      const mixedSum = spawnSync("lcov", ["--rc", "branch_coverage=1", "--summary", mixedInfoPath], { encoding: "utf8" });
      assert.equal(mixedSum.status, 0, mixedSum.stderr || mixedSum.stdout);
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

    // 5. Unwritable --listing-dir (path is an existing regular file) returns structured cov-write-failed instead of throwing
    const blockingFile = join(work, "not-a-dir");
    writeFileSync(blockingFile, "x", "utf8");
    const badListing = runCli([
      "coverage",
      "export",
      "--project",
      projDir,
      "--counters",
      covDir,
      "--format",
      "lcov",
      "--listing-dir",
      blockingFile,
      "-o",
      join(work, "blocked.info"),
    ]);
    assert.equal(badListing.status, 1);
    assert.equal((JSON.parse(badListing.stdout) as { code: string }).code, "cov-write-failed");

    // 6. Symlink planted inside --listing-dir pointing to an outside file must be refused and never truncate the target
    const symListingDir = join(work, "sym-listings");
    mkdirSync(symListingDir, { recursive: true });
    const outsideVictim = join(work, "outside-victim.txt");
    writeFileSync(outsideVictim, "DO NOT TRUNCATE\n", "utf8");
    symlinkSync(outsideVictim, join(symListingDir, sanitizeListingFilename("leaf_main")));
    const symFileRes = runCli([
      "coverage",
      "export",
      "--project",
      projDir,
      "--counters",
      covDir,
      "--format",
      "lcov",
      "--listing-dir",
      symListingDir,
      "-o",
      join(work, "sym-file.info"),
    ]);
    assert.equal(symFileRes.status, 1);
    assert.equal((JSON.parse(symFileRes.stdout) as { code: string }).code, "cov-write-failed");
    assert.equal(readFileSync(outsideVictim, "utf8"), "DO NOT TRUNCATE\n");

    // 7. Symlink passed as --listing-dir itself must also be refused
    const realTargetDir = join(work, "real-dir");
    mkdirSync(realTargetDir, { recursive: true });
    const symlinkDir = join(work, "symlink-dir");
    symlinkSync(realTargetDir, symlinkDir);
    const symDirRes = runCli([
      "coverage",
      "export",
      "--project",
      projDir,
      "--counters",
      covDir,
      "--format",
      "lcov",
      "--listing-dir",
      symlinkDir,
      "-o",
      join(work, "sym-dir.info"),
    ]);
    assert.equal(symDirRes.status, 1);
    assert.equal((JSON.parse(symDirRes.stdout) as { code: string }).code, "cov-write-failed");

    // 7b. Symlinked ANCESTOR directory for --listing-dir AND for -o (both lcov and json) must be refused
    const symAncListing = runCli([
      "coverage",
      "export",
      "--project",
      projDir,
      "--counters",
      covDir,
      "--format",
      "lcov",
      "--listing-dir",
      join(symlinkDir, "nested", "listings"),
      "-o",
      join(work, "sym-anc.info"),
    ]);
    assert.equal(symAncListing.status, 1);
    assert.equal((JSON.parse(symAncListing.stdout) as { code: string }).code, "cov-write-failed");
    assert.equal(existsSync(join(realTargetDir, "nested")), false);

    const symAncOut = runCli([
      "coverage",
      "export",
      "--project",
      projDir,
      "--counters",
      covDir,
      "--format",
      "lcov",
      "--listing-dir",
      join(work, "ok-listings-anc"),
      "-o",
      join(symlinkDir, "nested", "tested.info"),
    ]);
    assert.equal(symAncOut.status, 1);
    assert.equal((JSON.parse(symAncOut.stdout) as { code: string }).code, "cov-write-failed");
    assert.equal(existsSync(join(realTargetDir, "nested")), false);

    // 7c. Leaf symlink at -o for BOTH lcov and json export must be refused without touching outside file
    const outVictim = join(work, "out-victim.txt");
    writeFileSync(outVictim, "KEEP-OUT-VICTIM\n", "utf8");
    const outLink = join(work, "export-link.json");
    symlinkSync(outVictim, outLink);
    const symJsonOut = runCli([
      "coverage",
      "export",
      "--project",
      projDir,
      "--counters",
      covDir,
      "--format",
      "json",
      "-o",
      outLink,
    ]);
    assert.equal(symJsonOut.status, 1);
    assert.equal((JSON.parse(symJsonOut.stdout) as { code: string }).code, "cov-write-failed");
    assert.equal(readFileSync(outVictim, "utf8"), "KEEP-OUT-VICTIM\n");

    // 8. Multi-range project with range IDs `foo` and `foo.hex` produces two distinct SF files and never merges counts
    const multiDir = join(work, "arm64-injective");
    const mCreate = runCli([
      "create",
      multiDir,
      "--target",
      "linux-aarch64",
      "--range",
      "foo:0:128",
      "--range",
      "foo.hex:128:128",
      "--leaf",
      ARM64_COUNT_NL_HEX,
      "--tests-file",
      testsPath,
    ]);
    assert.equal(mCreate.status, 0, mCreate.stderr || mCreate.stdout);
    const mCov = join(work, "multi-cov");
    assert.equal(runCli(["test", "--project", multiDir, "--range", "foo", "--coverage", "--coverage-dir", mCov]).status, 0);
    const mList = join(work, "multi-listings");
    const mInfo = join(work, "multi.info");
    const mExp = runCli([
      "coverage",
      "export",
      "--project",
      multiDir,
      "--counters",
      mCov,
      "--format",
      "lcov",
      "--listing-dir",
      mList,
      "-o",
      mInfo,
    ]);
    assert.equal(mExp.status, 0, mExp.stderr || mExp.stdout);
    assert.equal(existsSync(join(mList, sanitizeListingFilename("foo"))), true);
    assert.equal(existsSync(join(mList, sanitizeListingFilename("foo.hex"))), true);
    const mInfoText = readFileSync(mInfo, "utf8");
    assert.ok(mInfoText.includes(sanitizeListingFilename("foo")));
    assert.ok(mInfoText.includes(sanitizeListingFilename("foo.hex")));

    // 9. Swapped-ancestor symlink refusal via real C openat(O_DIRECTORY|O_NOFOLLOW) + macOS /tmp and /var alias normalization
    if (process.platform === "linux") {
      const raceSub = join(work, "lcov-race-sub");
      const raceMoved = join(work, "lcov-race-moved");
      const raceVictim = join(work, "lcov-race-victim");
      mkdirSync(raceSub, { recursive: true });
      mkdirSync(raceVictim, { recursive: true });
      const handle = openSafeDirFd(raceSub, work);
      try {
        renameSync(raceSub, raceMoved);
        symlinkSync(raceVictim, raceSub);
        assert.throws(() => writeFileInSafeDirFd(handle, "anchored.hex", "0000: c3\n"));
      } finally {
        if (handle.fd >= 0) closeSync(handle.fd);
      }
      assert.equal(readdirSync(raceVictim).length, 0);
    }
    assert.equal(normalizeDarwinSystemPath("/tmp/listings", "darwin"), "/private/tmp/listings");
    assert.equal(normalizeDarwinSystemPath("/var/folders/x", "darwin"), "/private/var/folders/x");
    // Bare /tmp is never a trusted fallback root; only private 0700 evaluator-owned roots qualify!
    assert.equal(isTrustedEvaluatorRootPath("/tmp/listings", "darwin", ["/private/tmp"]), false);
    assert.equal(
      isTrustedEvaluatorRootPath("/tmp/zerolang-coverage-1000/listings", "darwin", ["/private/tmp/zerolang-coverage-1000"]),
      true,
    );
    assert.equal(
      isTrustedEvaluatorRootPath("/Users/dev/untrusted-repo/listings", "darwin", ["/private/tmp/zerolang-coverage-1000"]),
      false,
    );
    // Windows cross-drive, UNC, bare volume root, and traversal containment regressions (must all fail closed!)
    assert.equal(isAbsoluteOrDriveQualified("D:\\evil\\out.json"), true);
    assert.equal(isAbsoluteOrDriveQualified("\\\\evil\\share\\out.json"), true);
    assert.equal(isWithinRoot("D:\\evil\\out.json", "C:\\Users\\eval\\cov"), false);
    assert.equal(isWithinRoot("\\\\evil\\share\\out.json", "C:\\Users\\eval\\cov"), false);
    assert.equal(isWithinRoot("C:\\Users\\eval\\cov2\\out.json", "C:\\Users\\eval\\cov"), false);
    assert.equal(isWithinRoot("C:\\Users\\eval\\cov\\..\\escape.json", "C:\\Users\\eval\\cov"), false);
    assert.equal(isWithinRoot("C:\\Users\\eval\\cov\\sub\\out.json", "C:\\Users\\eval\\cov"), true);
    assert.equal(isWithinRoot("c:\\users\\eval\\cov\\sub\\out.json", "C:\\Users\\eval\\cov"), true);
    assert.equal(isTrustedEvaluatorRootPath("D:\\evil\\out.json", "win32", ["C:\\Users\\eval\\cov"]), false);
    assert.equal(isTrustedEvaluatorRootPath("\\\\evil\\share\\out.json", "win32", ["C:\\Users\\eval\\cov"]), false);
    assert.equal(isTrustedEvaluatorRootPath("C:\\any\\out.json", "win32", ["C:\\"]), false);
    assert.equal(isTrustedEvaluatorRootPath("C:\\Users\\eval\\cov\\out.json", "win32", ["C:\\Users\\eval\\cov"]), true);
    // Helper-absent writes inside a project checkout or bare /tmp MUST fail closed!
    assert.throws(
      () => writeFileSafeNoFollow(join(projDir, "lcov.info"), "TN:tested\n", projDir, ""),
      /refusing path-based coverage write/,
    );
    assert.throws(
      () => writeFileSafeNoFollow(join(work, "bare-tmp.info"), "TN:tested\n", null, ""),
      /refusing path-based coverage write/,
    );
    // LCOV FN/FNDA name sanitizer strips newlines, control chars, and commas against record injection
    assert.equal(sanitizeLcovFnName("evil\nDA:1,999,x").includes("\n"), false);
    assert.equal(sanitizeLcovFnName("evil\nDA:1,999,x").includes(","), false);
    // LCOV SF path rejects control characters (newline injection)
    const leafMapRes = buildLeafCoverageMap([0x31, 0xc0, 0xc3], "linux-x86_64", "r0");
    assert.equal(leafMapRes.ok, true);
    if (leafMapRes.ok) {
      const dummyCov = buildCovRawFile({
        provenance: "direct",
        subject: {
          target: "linux-x86_64",
          image_sha256: leafMapRes.map.image_sha256,
          slice_offset: 0,
          slice_length: 3,
          wasm_func_index: null,
          map_digest: leafMapRes.map.map_digest,
          selector_mode: "distinct-arcs",
          exclusions_digest: null,
        },
        manifest: {
          tests_digest: null,
          expected_cases: 0,
          completed_cases: 0,
          expected_shards: 1,
          completed_shards: 1,
          all_cases_passed: true,
          complete: true,
          truncated: false,
          saturated: false,
          tool_version: "0.0.0",
          backend: "test",
        },
        entries: [],
        insns: [],
        branches: [],
        evaluatorKey: null,
      });
      assert.throws(
        () =>
          emitLcovTested(leafMapRes.map, dummyCov, {
            listingDir: join(work, "bad\nDA:1,999"),
            writeListings: false,
          }),
        /refusing control characters in LCOV SF path/,
      );

      // Multi-range shared --source line regression (PR #791): two ranges whose branch sites share
      // the same SF path and hex line number MUST get distinct gapless BRDA block IDs (0 and 1),
      // never colliding on block 0!
      const sharedHex = join(work, "shared-line.hex");
      writeFileSync(sharedHex, "0000: 48 85 f6 74 02 31 c0 c3 48 85 f6 74 02 31 c0 c3\n", "utf8");
      const r1 = buildLeafCoverageMap([0x48, 0x85, 0xf6, 0x74, 0x02, 0x31, 0xc0, 0xc3], "linux-x86_64", "rng_a");
      const r2 = buildLeafCoverageMap([0x48, 0x85, 0xf6, 0x74, 0x02, 0x31, 0xc0, 0xc3], "linux-x86_64", "rng_b");
      assert.equal(r1.ok && r2.ok, true);
      if (r1.ok && r2.ok) {
        const routA = r1.map.routines[0]!;
        const routB = r2.map.routines[0]!;
        for (const ln of routA.lines) {
          ln.file = sharedHex;
          ln.line = 1;
        }
        for (const br of routA.branches) br.line = 1;
        for (const ln of routB.lines) {
          ln.file = sharedHex;
          ln.line = 1;
        }
        for (const br of routB.branches) {
          br.line = 1;
          br.image_offset += 8;
        }
        const sharedMap = {
          ...r1.map,
          routines: [routA, routB],
        };
        const sharedLcov = emitLcovTested(sharedMap, dummyCov, {
          listingDir: join(work, "unused-listings"),
          writeListings: false,
        });
        const brdaLines = sharedLcov.text.split("\n").filter((l) => l.startsWith("BRDA:1,"));
        // Range A gets block 0 (arms 0,1) and Range B gets block 1 (arms 0,1) — zero collisions!
        assert.equal(brdaLines.filter((l) => l.startsWith("BRDA:1,0,")).length, 2, sharedLcov.text);
        assert.equal(brdaLines.filter((l) => l.startsWith("BRDA:1,1,")).length, 2, sharedLcov.text);
      }

      // Mixed --source line regression (PR #791): a line holding both executed and
      // unexecuted instructions is a hit line, so a hit function never ends up with LH:0,
      // which makes `lcov` refuse the whole tracefile as inconsistent.
      const mixedSrc = join(work, "mixed-line.hex");
      writeFileSync(mixedSrc, "0000: 48 85 f6 74 02 31 c0 c3\n", "utf8");
      const mixedSourceMap = parseHexWithMap("0000: 48 85 f6 74 02 31 c0 c3\n", mixedSrc);
      assert.equal(mixedSourceMap.ok, true);
      const mixedBytes = [0x48, 0x85, 0xf6, 0x74, 0x02, 0x31, 0xc0, 0xc3];
      const mixedLeaf = mixedSourceMap.ok
        ? buildLeafCoverageMap(mixedBytes, "linux-x86_64", "rng_mixed", mixedSourceMap.map)
        : null;
      assert.equal(mixedLeaf !== null && mixedLeaf.ok, true);
      if (mixedLeaf !== null && mixedLeaf.ok) {
        const mixedRoutine = mixedLeaf.map.routines[0]!;
        const mixedSubject = {
          target: "linux-x86_64",
          image_sha256: mixedLeaf.map.image_sha256,
          slice_offset: 0,
          slice_length: mixedBytes.length,
          wasm_func_index: null,
          map_digest: mixedLeaf.map.map_digest,
          selector_mode: "distinct-arcs" as const,
          exclusions_digest: null,
        };
        const mixedCov = buildCovRawFile({
          provenance: "direct",
          subject: mixedSubject,
          manifest: {
            tests_digest: null,
            expected_cases: 1,
            completed_cases: 1,
            expected_shards: 1,
            completed_shards: 1,
            all_cases_passed: true,
            complete: true,
            truncated: false,
            saturated: false,
            tool_version: "0.0.0",
            backend: "test",
          },
          entries: [{ range_id: "rng_mixed", test_entries: 3, fuzz_entries: 0 }],
          // The compare and the branch ran three times; the taken arm and the return did not.
          insns: [
            { image_offset: 0, test_hits: 3, fuzz_hits: 0 },
            { image_offset: 3, test_hits: 3, fuzz_hits: 0 },
            { image_offset: 5, test_hits: 0, fuzz_hits: 0 },
            { image_offset: 7, test_hits: 0, fuzz_hits: 0 },
          ],
          branches: [],
          evaluatorKey: null,
        });
        const mixedMap = { ...mixedLeaf.map, routines: [mixedRoutine] };
        const mixedLcov = emitLcovTested(mixedMap, mixedCov, {
          listingDir: join(work, "unused-listings"),
          writeListings: false,
        });
        assert.ok(mixedLcov.text.includes("FNDA:3,rng_mixed\n"), mixedLcov.text);
        assert.ok(mixedLcov.text.includes("DA:1,3\n"), mixedLcov.text);
        assert.ok(mixedLcov.text.includes("LF:1\nLH:1\n"), mixedLcov.text);
        assert.equal(mixedLcov.linesHit, 1);

        // An entry counter with no instruction counter still yields a hit line: the entry
        // instruction sits on it, and a hit function with no hit line is what lcov refuses.
        const entryOnlyCov = buildCovRawFile({
          provenance: "direct",
          subject: mixedSubject,
          manifest: {
            tests_digest: null,
            expected_cases: 1,
            completed_cases: 1,
            expected_shards: 1,
            completed_shards: 1,
            all_cases_passed: true,
            complete: true,
            truncated: false,
            saturated: false,
            tool_version: "0.0.0",
            backend: "test",
          },
          entries: [{ range_id: "rng_mixed", test_entries: 5, fuzz_entries: 0 }],
          insns: [],
          branches: [],
          evaluatorKey: null,
        });
        const entryOnlyLcov = emitLcovTested(mixedMap, entryOnlyCov, {
          listingDir: join(work, "unused-listings"),
          writeListings: false,
        });
        assert.ok(entryOnlyLcov.text.includes("FNDA:5,rng_mixed\n"), entryOnlyLcov.text);
        assert.ok(entryOnlyLcov.text.includes("DA:1,5\n"), entryOnlyLcov.text);
        assert.ok(entryOnlyLcov.text.includes("LH:1\n"), entryOnlyLcov.text);
      }
    }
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
