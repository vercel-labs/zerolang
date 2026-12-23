/**
 * Positive and negative tests for whole-ELF `guest-exec --elf --coverage`, multi-range
 * project test cases, the `ZERO_COVERAGE_DIR` unsealed script tier (`--allow-script-counters`
 * vs `cov-script-untrusted` / `cov-untrusted-evidence`), and read-only MCP Option A tools
 * (`zero_coverage_report` and `zero_coverage_show`).
 */
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { closeSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, symlinkSync, unlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

import {
  defaultEvaluatorCoverageDir,
  ensureSafeDirNoSymlink,
  flushStagedCoverageDir,
  isAbsoluteOrDriveQualified,
  isTrustedEvaluatorRootPath,
  isWithinRoot,
  pinSafeDirIdentity,
  verifySafeDirIdentity,
  writeFileSafeNoFollow,
} from "../src/coverage/safe-io.ts";
import { PG_SUPERVISOR_SCRIPT, runProjectTestScripts } from "../src/test-runner/scripts.ts";

import { DEFAULT_LIMITS, ELF_DEFAULT_MAX_CODE, ELF_DEFAULT_MAX_INPUT, ELF_DEFAULT_STACK, isElfCoverageBackendAvailable, runElf } from "../src/host/guest-exec.ts";
import { findTool, toolArgv } from "../src/mcp/tools.ts";
import { KEY_PATH_ENV } from "../src/receipt/key.ts";
import { runCli } from "./harness.ts";

const LEAF_SUM_HEX =
  "31 c0 48 85 f6 74 11 31 d2 0f b6 0c 17 48 01 c8 48 ff c2 48 39 f2 72 f1 c3";
const ARM64_COUNT_NL_HEX =
  "020080d2 e10000b4 03144038 7f280071 41000054 42040091 210400f1 61ffff54 e00302aa c0035fd6";
const ARM64_RET_LEN_HEX = "e00301aa c0035fd6";

function withTempKey<T>(fn: (work: string) => T): T {
  const work = mkdtempSync(join(tmpdir(), "zerolang-cov-elf-mcp-"));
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

test("whole-ELF x86-64 guest-exec --elf --coverage works during zero fuzz --project --coverage", (t) => {
  if (!isElfCoverageBackendAvailable("linux-x86_64")) {
    t.skip("requires Linux x86_64 host with dist/guest-exec");
    return;
  }
  withTempKey((work) => {
    const projDir = join(work, "x64-elf-fuzz");
    const testsPath = join(work, "tests.json");
    writeFileSync(
      testsPath,
      JSON.stringify({ cases: [{ name: "a", stdin_hex: "61", stdout: "97\n", exit: 0 }] }),
      "utf8",
    );
    const created = runCli(["new", projDir, "--leaf", LEAF_SUM_HEX, "--tests-file", testsPath]);
    assert.equal(created.status, 0, created.stderr || created.stdout);

    const fuzzCovDir = join(work, "x64-fuzz-cov");
    const fuzzRes = runCli([
      "fuzz",
      "--project",
      projDir,
      "--iterations",
      "4",
      "--seed",
      "7",
      "--coverage",
      "--coverage-dir",
      fuzzCovDir,
    ]);
    assert.equal(fuzzRes.status, 0, fuzzRes.stderr || fuzzRes.stdout);
    const fuzzJson = JSON.parse(fuzzRes.stdout) as { ok: boolean; coverage_file?: string };
    assert.equal(fuzzJson.ok, true);
    assert.ok(fuzzJson.coverage_file !== undefined);

    const rep = runCli([
      "coverage",
      "report",
      "--project",
      projDir,
      "--counters",
      fuzzCovDir,
      "--require-sealed",
    ]);
    assert.equal(rep.status, 0, rep.stderr || rep.stdout);
    const repJson = JSON.parse(rep.stdout) as {
      ok: boolean;
      summary: { bytes: { covered: number; total: number }; routines: { covered: number } };
    };
    assert.equal(repJson.ok, true);
    assert.ok(repJson.summary.bytes.covered > 0);
    assert.equal(repJson.summary.routines.covered, 1);
  });
});

test("multi-range cases, ZERO_COVERAGE_DIR script tier, and read-only MCP coverage tools work end-to-end", () => {
  withTempKey((work) => {
    // 1. Multi-range AArch64 project with per-case `range` targeting two ranges in one test --coverage run
    const multiDir = join(work, "arm64-multi-case");
    const multiTests = join(work, "multi-tests.json");
    writeFileSync(
      multiTests,
      JSON.stringify({
        cases: [
          { name: "r1_nl", range: "r1", stdin_hex: "610a", stdout: "1\n", exit: 0 },
          { name: "r2_len", range: "r2", stdin_hex: "616263", stdout: "3\n", exit: 0 },
        ],
      }),
      "utf8",
    );
    const cMulti = runCli([
      "create",
      multiDir,
      "--target",
      "linux-aarch64",
      "--range",
      "r1:0:128",
      "--range",
      "r2:128:128",
      "--leaf",
      ARM64_COUNT_NL_HEX,
    ]);
    assert.equal(cMulti.status, 0, cMulti.stderr || cMulti.stdout);
    const r2Write = runCli([
      "write",
      "--project",
      multiDir,
      "--range",
      "r2",
      "--leaf",
      ARM64_RET_LEN_HEX,
    ]);
    assert.equal(r2Write.status, 0, r2Write.stderr || r2Write.stdout);
    // Remove current revision pointer and install the multi-range public test suite.
    rmSync(join(multiDir, "revisions"), { recursive: true, force: true });
    rmSync(join(multiDir, "current.json"), { force: true });
    writeFileSync(
      join(multiDir, "tests", "public.json"),
      JSON.stringify({
        cases: [
          { name: "r1_nl", range: "r1", stdin_hex: "610a", stdout: "1\n", exit: 0 },
          { name: "r2_len", range: "r2", stdin_hex: "616263", stdout: "3\n", exit: 0 },
        ],
      }),
      "utf8",
    );

    const mCov = join(work, "multi-cov");
    const ran = runCli(["test", "--project", multiDir, "--range", "r1", "--coverage", "--coverage-dir", mCov]);
    assert.equal(ran.status, 0, ran.stderr || ran.stdout);

    const mRep = runCli(["coverage", "report", "--project", multiDir, "--counters", mCov, "--require-sealed"]);
    assert.equal(mRep.status, 0, mRep.stderr || mRep.stdout);
    const mRepJson = JSON.parse(mRep.stdout) as {
      summary: { routines: { covered: number; total: number } };
    };
    assert.equal(mRepJson.summary.routines.total, 2);
    assert.equal(mRepJson.summary.routines.covered, 2);

    // 2. ZERO_COVERAGE_DIR script tier on verified `zero run-elf --project` produces unsealed script counters
    const elfProj = join(work, "arm64-elf-script");
    const elfTests = join(work, "elf-tests.json");
    writeFileSync(
      elfTests,
      JSON.stringify({ cases: [{ name: "one_nl", stdin_hex: "610a", stdout: "1\n", exit: 0 }] }),
      "utf8",
    );
    assert.equal(
      runCli([
        "new",
        elfProj,
        "--template",
        "elf64-pie-arm64",
        "--leaf",
        ARM64_COUNT_NL_HEX,
        "--tests-file",
        elfTests,
      ]).status,
      0,
    );
    const scriptCovDir = join(work, "script-cov");
    const prevCovEnv = process.env["ZERO_COVERAGE_DIR"];
    process.env["ZERO_COVERAGE_DIR"] = scriptCovDir;
    try {
      const elfRun = runCli(["run-elf", "--elf", join(elfProj, "app"), "--project", elfProj, "--stdin-hex", "610a"]);
      assert.equal(elfRun.status, 0, elfRun.stderr || elfRun.stdout);
    } finally {
      if (prevCovEnv === undefined) delete process.env["ZERO_COVERAGE_DIR"];
      else process.env["ZERO_COVERAGE_DIR"] = prevCovEnv;
    }
    const files = readdirSync(scriptCovDir).filter((f) => f.endsWith(".covraw.json"));
    assert.equal(files.length, 1);

    // Default report MUST refuse unsealed script counters with cov-script-untrusted
    const refusedScript = runCli(["coverage", "report", "--project", elfProj, "--counters", scriptCovDir]);
    assert.equal(refusedScript.status, 1);
    assert.equal((JSON.parse(refusedScript.stdout) as { code: string }).code, "cov-script-untrusted");

    // --require-sealed MUST still refuse script counters with cov-untrusted-evidence even with --allow-script-counters
    const sealedScript = runCli([
      "coverage",
      "report",
      "--project",
      elfProj,
      "--counters",
      scriptCovDir,
      "--require-sealed",
      "--allow-script-counters",
    ]);
    assert.equal(sealedScript.status, 1);
    assert.equal((JSON.parse(sealedScript.stdout) as { code: string }).code, "cov-untrusted-evidence");

    // Non-gate developer inspection with --allow-script-counters succeeds!
    const allowedScript = runCli([
      "coverage",
      "report",
      "--project",
      elfProj,
      "--counters",
      scriptCovDir,
      "--allow-script-counters",
    ]);
    assert.equal(allowedScript.status, 0, allowedScript.stderr || allowedScript.stdout);
    assert.ok((JSON.parse(allowedScript.stdout) as { summary: { bytes: { covered: number } } }).summary.bytes.covered > 0);

    // Any --min* gate flag implies sealed-only inputs: script counters that would otherwise pass --min 1 MUST FAIL!
    const scriptGateRefused = runCli([
      "coverage",
      "report",
      "--project",
      elfProj,
      "--counters",
      scriptCovDir,
      "--allow-script-counters",
      "--min",
      "1",
    ]);
    assert.equal(scriptGateRefused.status, 1);
    assert.equal((JSON.parse(scriptGateRefused.stdout) as { code: string }).code, "cov-untrusted-evidence");

    // 3. Read-only MCP Option A tools (`zero_coverage_report` and `zero_coverage_show`)
    const repTool = findTool("zero_coverage_report");
    const showTool = findTool("zero_coverage_show");
    assert.ok(repTool !== null);
    assert.ok(showTool !== null);
    assert.equal(findTool("zero_coverage_merge"), null);
    assert.equal(findTool("zero_coverage_export"), null);

    const repArgv = toolArgv(repTool, {
      project: multiDir,
      counters: [mCov],
      require_sealed: true,
      min: "100",
    });
    const mcpRepRun = runCli(repArgv);
    assert.equal(mcpRepRun.status, 0, mcpRepRun.stderr || mcpRepRun.stdout);
    assert.equal((JSON.parse(mcpRepRun.stdout) as { ok: boolean }).ok, true);

    const showArgv = toolArgv(showTool, {
      project: multiDir,
      counters: [mCov],
      only_uncovered: true,
      context: 1,
    });
    const mcpShowRun = runCli(showArgv);
    assert.equal(mcpShowRun.status, 0, mcpShowRun.stderr || mcpShowRun.stdout);
    assert.ok(mcpShowRun.stdout.includes("Range: r1"));

    // 4. Regression: ZERO_COVERAGE_DIR must NOT write counters when --elf points to a different image than project/app
    const otherProj = join(work, "arm64-elf-other");
    const otherTests = join(work, "other-tests.json");
    writeFileSync(
      otherTests,
      JSON.stringify({ cases: [{ name: "len2", stdin_hex: "610a", stdout: "2\n", exit: 0 }] }),
      "utf8",
    );
    assert.equal(
      runCli([
        "new",
        otherProj,
        "--template",
        "elf64-pie-arm64",
        "--leaf",
        ARM64_RET_LEN_HEX,
        "--tests-file",
        otherTests,
      ]).status,
      0,
    );
    const mismatchCovDir = join(work, "mismatch-script-cov");
    const prevEnv2 = process.env["ZERO_COVERAGE_DIR"];
    process.env["ZERO_COVERAGE_DIR"] = mismatchCovDir;
    try {
      const misRun = runCli([
        "run-elf",
        "--elf",
        join(otherProj, "app"),
        "--project",
        elfProj,
        "--stdin-hex",
        "610a",
      ]);
      // Even if otherProj/app verifies against elfProj's range layout, image bytes differ so ZERO_COVERAGE_DIR must remain empty!
      assert.equal(misRun.status === 0 || misRun.status === 1, true);
    } finally {
      if (prevEnv2 === undefined) delete process.env["ZERO_COVERAGE_DIR"];
      else process.env["ZERO_COVERAGE_DIR"] = prevEnv2;
    }
    let mismatchFiles: string[] = [];
    try {
      mismatchFiles = readdirSync(mismatchCovDir).filter((f) => f.endsWith(".covraw.json"));
    } catch {
      mismatchFiles = [];
    }
    assert.equal(mismatchFiles.length, 0);

    // 5. Security regression: JSON export, merge -o, and ensureSafeDirNoSymlink refuse symlinks via openat/renameat,
    // and helper-absent writes fail closed on project/bare-tmp paths!
    const outsideSecret = join(work, "outside-secret.txt");
    writeFileSync(outsideSecret, "UNTOUCHED\n", "utf8");
    const jsonLink = join(multiDir, "report-link.json");
    symlinkSync(outsideSecret, jsonLink);
    const symJsonExp = runCli([
      "coverage",
      "export",
      "--project",
      multiDir,
      "--counters",
      mCov,
      "--format",
      "json",
      "-o",
      jsonLink,
    ]);
    assert.equal(symJsonExp.status, 1);
    assert.equal((JSON.parse(symJsonExp.stdout) as { code: string }).code, "cov-write-failed");
    assert.equal(readFileSync(outsideSecret, "utf8"), "UNTOUCHED\n");

    const symDirTarget = join(work, "sym-dir-target");
    mkdirSync(symDirTarget, { recursive: true });
    const symScriptDir = join(work, "sym-script-cov");
    symlinkSync(symDirTarget, symScriptDir);
    assert.throws(() => ensureSafeDirNoSymlink(symScriptDir, null));
    assert.throws(
      () => writeFileSafeNoFollow(join(multiDir, "no-helper.json"), "{}\n", multiDir, ""),
      /refusing path-based coverage write/,
    );

    // 6. Windows cross-drive containment regression (D:\... vs C:\... must fail closed)
    assert.equal(isAbsoluteOrDriveQualified("D:\\evil\\out.json"), true);
    assert.equal(isWithinRoot("D:\\evil\\out.json", "C:\\Users\\eval\\cov"), false);
    assert.equal(isWithinRoot("\\\\evil\\share\\out.json", "C:\\Users\\eval\\cov"), false);
    assert.equal(isWithinRoot("C:\\Users\\eval\\cov\\sub\\out.json", "C:\\Users\\eval\\cov"), true);
    assert.equal(isTrustedEvaluatorRootPath("D:\\evil\\out.json", "win32", ["C:\\Users\\eval\\cov"]), false);
    assert.equal(isTrustedEvaluatorRootPath("C:\\Users\\eval\\cov\\out.json", "win32", ["C:\\Users\\eval\\cov"]), true);

    // 7. Script coverage ancestor-swap & evaluator-key overlap regressions
    const swapProj = join(work, "swap-proj");
    assert.equal(runCli(["new", swapProj, "--leaf", "31 c0 c3"]).status, 0);
    const nestedParent = join(swapProj, "nested-parent");
    const nestedCov = join(nestedParent, "cov");
    mkdirSync(nestedCov, { recursive: true });
    const hostSecretDir = join(work, "host-secret-dir");
    mkdirSync(hostSecretDir, { recursive: true });
    writeFileSync(join(hostSecretDir, "secret.txt"), "HOST_SECRET\n", "utf8");
    mkdirSync(join(swapProj, "author-tests"), { recursive: true });
    writeFileSync(
      join(swapProj, "author-tests", "01-swap.test.ts"),
      [
        'import { renameSync, symlinkSync } from "node:fs";',
        'import { test } from "node:test";',
        'test("swap ancestor", () => {',
        `  renameSync(${JSON.stringify(nestedParent)}, ${JSON.stringify(join(swapProj, "nested-moved"))});`,
        `  symlinkSync(${JSON.stringify(hostSecretDir)}, ${JSON.stringify(nestedParent)});`,
        "});",
        "",
      ].join("\n"),
      "utf8",
    );
    writeFileSync(
      join(swapProj, "author-tests", "02-read.test.ts"),
      [
        'import { existsSync } from "node:fs";',
        'import { test } from "node:test";',
        'test("must not run or see host secret", () => {',
        `  if (existsSync(${JSON.stringify(join(hostSecretDir, "secret.txt"))})) throw new Error("LEAKED");`,
        "});",
        "",
      ].join("\n"),
      "utf8",
    );

    // 7a. Script coverage MUST refuse any coverageDir overlapping an evaluator key path BEFORE sandbox probe
    const keyDir = join(work, ".zerolang");
    mkdirSync(keyDir, { recursive: true });
    const fakeKey = join(keyDir, "evaluator.key");
    writeFileSync(fakeKey, "0".repeat(64) + "\n", "utf8");
    const prevKeyEnv = process.env[KEY_PATH_ENV];
    process.env[KEY_PATH_ENV] = fakeKey;
    try {
      const overlapRes = runProjectTestScripts(swapProj, 10_000, keyDir);
      assert.equal(overlapRes.ok, false);
      assert.equal(overlapRes.code, "cov-write-failed");
      assert.equal(overlapRes.suites.length, 0);
      const childOverlap = runProjectTestScripts(swapProj, 10_000, join(keyDir, "nested-cov"));
      assert.equal(childOverlap.ok, false);
      assert.equal(childOverlap.code, "cov-write-failed");
      assert.equal(childOverlap.suites.length, 0);
    } finally {
      if (prevKeyEnv === undefined) delete process.env[KEY_PATH_ENV];
      else process.env[KEY_PATH_ENV] = prevKeyEnv;
    }

    // 7b. Direct pin/verify regression: swapping a nested project coverage dir ancestor to a symlink
    // pointing outside MUST fail verifySafeDirIdentity (and runProjectTestScripts fails closed)!
    const directParent = join(swapProj, "direct-parent");
    const directCov = join(directParent, "cov");
    mkdirSync(directCov, { recursive: true });
    const pinnedDir = pinSafeDirIdentity(directCov, swapProj);
    try {
      verifySafeDirIdentity(directCov, swapProj, pinnedDir.dev, pinnedDir.ino);
      renameSync(directParent, join(swapProj, "direct-moved"));
      symlinkSync(hostSecretDir, directParent);
      assert.throws(() => verifySafeDirIdentity(directCov, swapProj, pinnedDir.dev, pinnedDir.ino));
    } finally {
      closeSync(pinnedDir.fd);
    }

    const swapRes = runProjectTestScripts(swapProj, 10_000, nestedCov);
    assert.equal(swapRes.ok, false);
    assert.ok(swapRes.code === "cov-write-failed" || swapRes.code === "test-script-unsafe", swapRes.code);
    if (swapRes.code === "cov-write-failed") {
      assert.equal(swapRes.suites.length, 1);
    }
    assert.equal(readFileSync(join(hostSecretDir, "secret.txt"), "utf8"), "HOST_SECRET\n");
    assert.equal(readdirSync(hostSecretDir).length, 1);

    // 7c. Staging-dir symlink/ancestor swap regression (PR #756): if a suite swaps the staging dir
    // (or its parent ancestor) for a symlink to a host dir containing `.covraw.json`,
    // flushStagedCoverageDir MUST refuse via openat(O_DIRECTORY|O_NOFOLLOW) + (dev, ino) check,
    // copy ZERO files, and NOT unlink the host file!
    const hostCovDir = join(work, "host-hidden-cov");
    mkdirSync(hostCovDir, { recursive: true, mode: 0o700 });
    writeFileSync(join(hostCovDir, "hidden.covraw.json"), "{\"secret\":true}\n", "utf8");

    const stageHome = join(work, "fake-isolated-home");
    const stageSub = join(stageHome, "zero-cov-stage");
    mkdirSync(stageSub, { recursive: true, mode: 0o700 });
    const flushDest = join(work, "flush-dest");
    mkdirSync(flushDest, { recursive: true, mode: 0o700 });
    const pinStage = pinSafeDirIdentity(stageSub, stageHome);
    const pinDest = pinSafeDirIdentity(flushDest, work);
    try {
      // Positive: legitimate staged .covraw.json transfers and unlinks cleanly via openat/renameat/unlinkat
      writeFileSync(join(stageSub, "legit.covraw.json"), "{\"ok\":1}\n", "utf8");
      flushStagedCoverageDir({
        stageDir: stageSub,
        stageRoot: stageHome,
        stageDev: pinStage.dev,
        stageIno: pinStage.ino,
        destDir: flushDest,
        destRoot: work,
        destDev: pinDest.dev,
        destIno: pinDest.ino,
      });
      assert.equal(readFileSync(join(flushDest, "legit.covraw.json"), "utf8"), "{\"ok\":1}\n");
      assert.equal(readdirSync(stageSub).length, 0);

      // Negative (FIFO DoS regression, PR #756): a FIFO named *.covraw.json MUST fail closed immediately
      // without blocking via fstatat(AT_SYMLINK_NOFOLLOW) + O_NONBLOCK!
      if (process.platform !== "win32") {
        const fifoPath = join(stageSub, "hang.covraw.json");
        const mkf = spawnSync("mkfifo", [fifoPath], { encoding: "utf8" });
        assert.equal(mkf.status, 0, mkf.stderr);
        const t0 = Date.now();
        assert.throws(() =>
          flushStagedCoverageDir({
            stageDir: stageSub,
            stageRoot: stageHome,
            stageDev: pinStage.dev,
            stageIno: pinStage.ino,
            destDir: flushDest,
            destRoot: work,
            destDev: pinDest.dev,
            destIno: pinDest.ino,
          }),
        );
        assert.ok(Date.now() - t0 < 5_000, "FIFO flush took too long / blocked");
        assert.equal(readdirSync(flushDest).includes("hang.covraw.json"), false);
        unlinkSync(fifoPath);
      }

      // Negative: swap stageSub for a symlink to hostCovDir -> MUST fail closed and leave hostCovDir untouched!
      renameSync(stageSub, join(stageHome, "stage-moved"));
      symlinkSync(hostCovDir, stageSub);
      assert.throws(() =>
        flushStagedCoverageDir({
          stageDir: stageSub,
          stageRoot: stageHome,
          stageDev: pinStage.dev,
          stageIno: pinStage.ino,
          destDir: flushDest,
          destRoot: work,
          destDev: pinDest.dev,
          destIno: pinDest.ino,
        }),
      );
      assert.equal(readFileSync(join(hostCovDir, "hidden.covraw.json"), "utf8"), "{\"secret\":true}\n");
      assert.equal(readdirSync(flushDest).includes("hidden.covraw.json"), false);
    } finally {
      closeSync(pinStage.fd);
      closeSync(pinDest.fd);
    }

    // 7d. Helper-absent (macOS) flush MUST fail closed (zero path-based reads/copies/deletes!)
    const macHome = mkdtempSync(join(tmpdir(), "zerolang-test-home-mac-"));
    const macStage = join(macHome, "zero-cov-stage");
    mkdirSync(macStage, { mode: 0o700 });
    const macDest = defaultEvaluatorCoverageDir(join(work, "mac-proj"));
    const macPinStage = pinSafeDirIdentity(macStage, null, {
      helperPathOverride: "",
      extraTrustedRoot: macHome,
    });
    const macPinDest = pinSafeDirIdentity(macDest, null, { helperPathOverride: "" });
    try {
      const macStagedFile = join(macStage, "ok.covraw.json");
      writeFileSync(macStagedFile, "{\"mac\":1}\n", "utf8");
      // Without descriptor-anchored guest-exec (--safe-flush-cov), flushStagedCoverageDir MUST refuse
      // and leave both staging and destination completely untouched!
      assert.throws(() =>
        flushStagedCoverageDir({
          stageDir: macPinStage.path,
          stageRoot: null,
          stageExtraTrustedRoot: macHome,
          stageDev: macPinStage.dev,
          stageIno: macPinStage.ino,
          destDir: macPinDest.path,
          destRoot: null,
          destDev: macPinDest.dev,
          destIno: macPinDest.ino,
          helperPathOverride: "",
        }),
      );
      assert.equal(readFileSync(macStagedFile, "utf8"), "{\"mac\":1}\n");
      assert.equal(readdirSync(macDest).includes("ok.covraw.json"), false);
      // Project-root boundary STILL fails closed on helperless hosts!
      assert.throws(() => pinSafeDirIdentity(macStage, macHome, { helperPathOverride: "" }));
    } finally {
      closeSync(macPinStage.fd);
      closeSync(macPinDest.fd);
      rmSync(macHome, { recursive: true, force: true });
      rmSync(macDest, { recursive: true, force: true });
    }

    // 7e. Swapped-ancestor directory regression: if an ancestor above zero-cov-stage is swapped for
    // a symlink to a host directory containing zero-cov-stage/hidden.covraw.json, guest-exec
    // --safe-flush-cov refuses via walk_dir_nofollow(O_DIRECTORY|O_NOFOLLOW) and leaves host untouched!
    const ancHostRoot = join(work, "anc-host-root");
    const ancHostStage = join(ancHostRoot, "zero-cov-stage");
    mkdirSync(ancHostStage, { recursive: true, mode: 0o700 });
    writeFileSync(join(ancHostStage, "hidden.covraw.json"), "{\"anc_secret\":true}\n", "utf8");
    const ancParent = join(work, "anc-parent");
    const ancStage = join(ancParent, "zero-cov-stage");
    mkdirSync(ancStage, { recursive: true, mode: 0o700 });
    const ancDest = join(work, "anc-dest");
    mkdirSync(ancDest, { recursive: true, mode: 0o700 });
    const ancPinStage = pinSafeDirIdentity(ancStage, null, { extraTrustedRoot: ancParent });
    const ancPinDest = pinSafeDirIdentity(ancDest, work);
    try {
      renameSync(ancParent, join(work, "anc-parent-moved"));
      symlinkSync(ancHostRoot, ancParent);
      assert.throws(() =>
        flushStagedCoverageDir({
          stageDir: ancStage,
          stageRoot: null,
          stageExtraTrustedRoot: ancParent,
          stageDev: ancPinStage.dev,
          stageIno: ancPinStage.ino,
          destDir: ancDest,
          destRoot: work,
          destDev: ancPinDest.dev,
          destIno: ancPinDest.ino,
        }),
      );
      assert.equal(readFileSync(join(ancHostStage, "hidden.covraw.json"), "utf8"), "{\"anc_secret\":true}\n");
      assert.equal(readdirSync(ancDest).includes("hidden.covraw.json"), false);
    } finally {
      closeSync(ancPinStage.fd);
      closeSync(ancPinDest.fd);
    }

    // 7f. Surviving-grandchild kill/reap regression: a script suite that spawns a background child
    // sleeping for 30s and exits 0 MUST have its entire process group SIGKILLed & reaped before return!
    const pidFile = join(work, "bg-child.pid");
    const spawnBgCode =
      "const { spawn } = require('node:child_process');" +
      "const { writeFileSync } = require('node:fs');" +
      "const c = spawn(process.execPath, ['-e', 'setTimeout(() => {}, 30000)'], { stdio: 'ignore' });" +
      "writeFileSync(" + JSON.stringify(pidFile) + ", String(c.pid), 'utf8');" +
      "c.unref();";
    const supRes = spawnSync(
      process.execPath,
      ["-e", PG_SUPERVISOR_SCRIPT, "--", "15000", "65536", process.execPath, "-e", spawnBgCode],
      { encoding: "utf8", timeout: 10_000 },
    );
    assert.equal(supRes.status, 0, supRes.stderr || supRes.stdout);
    const bgPid = Number(readFileSync(pidFile, "utf8").trim());
    assert.ok(Number.isInteger(bgPid) && bgPid > 0);
    let bgAlive = false;
    try {
      process.kill(bgPid, 0);
      bgAlive = true;
    } catch {
      bgAlive = false;
    }
    assert.equal(bgAlive, false, "background grandchild process must be SIGKILLed and reaped before flush");
  });
});

test("regression: whole-ELF guest-exec --elf --coverage reports trap outcome instead of stepping past int3", (t) => {
  if (!isElfCoverageBackendAvailable("linux-x86_64")) {
    t.skip("requires Linux x86_64 host with dist/guest-exec");
    return;
  }
  withTempKey((work) => {
    const projDir = join(work, "x64-trap-elf");
    const testsPath = join(work, "trap-tests.json");
    writeFileSync(
      testsPath,
      JSON.stringify({ cases: [{ name: "a", stdin_hex: "61", stdout: "97\n", exit: 0 }] }),
      "utf8",
    );
    assert.equal(runCli(["new", projDir, "--leaf", LEAF_SUM_HEX, "--tests-file", testsPath]).status, 0);
    // Patch the first byte of the verified leaf inside a scratch copy of app to `0xcc` (`int3`) and run unverified with --coverage!
    const elfBuf = Uint8Array.from(readFileSync(join(projDir, "app")));
    // Find LEAF_SUM_HEX prefix `31 c0 48 85 f6` inside the ELF image
    let leafOff = -1;
    for (let k = 0; k + 5 < elfBuf.length; k++) {
      if (elfBuf[k] === 0x31 && elfBuf[k + 1] === 0xc0 && elfBuf[k + 2] === 0x48 && elfBuf[k + 3] === 0x85 && elfBuf[k + 4] === 0xf6) {
        leafOff = k;
        break;
      }
    }
    assert.ok(leafOff >= 0);
    elfBuf[leafOff] = 0xcc; // int3 trap!
    const res = runElf({
      elf: elfBuf,
      argv: [],
      stdin: Uint8Array.from([0x61]),
      fixtureDir: null,
      allowSyscalls: "elf-static",
      limits: DEFAULT_LIMITS,
      maxCode: ELF_DEFAULT_MAX_CODE,
      maxInput: ELF_DEFAULT_MAX_INPUT,
      stackBytes: ELF_DEFAULT_STACK,
      requireNamespaces: false,
      unverified: true,
      collectCoverage: true,
    });
    assert.equal(res.error, "", res.detail);
    assert.equal(res.run.outcome, "trap");
  });
});
